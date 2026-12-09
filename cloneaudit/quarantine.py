"""Quarantine, restore and the off-repo allowlist.

This is the only module that moves or writes files, so it is deliberately
paranoid: every path is confined to the repo root, symlinks and NTFS junctions
are refused, state changes happen under a file lock, and restores are
verified by SHA-256 before anything goes back in place.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cloneaudit import utc_now
from cloneaudit.repo_scan import Finding

QUARANTINE_DIRNAME = ".cloneaudit-quarantine"
MANIFEST_FILENAME = "manifest.json"
ALLOWLIST_FILENAME = ".cloneaudit-allowlist.json"
LOCK_FILENAME = ".cloneaudit.lock"
_QID_RE = re.compile(r"^[0-9a-f]{12}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# Opening/creating these on Windows talks to a device instead of a file.
_WIN_RESERVED = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


class QuarantineError(ValueError):
    """Raised whenever we refuse an operation. The message is safe to show to the user."""
    pass


def _is_link_or_junction(p: Path) -> bool:
    """True for symlinks and for Windows reparse points (junctions), which is_symlink() misses."""
    try:
        if p.is_symlink():
            return True
        st = os.lstat(p)
        attrs = getattr(st, "st_file_attributes", 0)
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        return bool(attrs & reparse)
    except OSError:
        return False


def _allowlist_file(root: Path) -> Path:
    """Where this repo's allowlist lives.

    It's kept outside the repo on purpose: if the allowlist were committed, a
    malicious repo could just ship one that approves its own payload.
    """
    base_env = os.environ.get("CLONEAUDIT_HOME", "").strip()
    base = Path(base_env).expanduser() if base_env else (Path.home() / ".cloneaudit")
    allow_dir = base / "allowlists"
    key = hashlib.sha256(str(root.resolve()).encode("utf-8", errors="surrogateescape")).hexdigest()[:24]
    return allow_dir / f"{key}.json"


def _safe_qdir(root: Path, create: bool = False) -> Path:
    """Return the quarantine dir, making sure it hasn't been swapped for a link."""
    resolved_root = root.resolve()
    qdir = resolved_root / QUARANTINE_DIRNAME
    if _is_link_or_junction(qdir):
        raise QuarantineError("Refusing to use symlinked quarantine directory")
    if create:
        qdir.mkdir(parents=True, exist_ok=True)
        if _is_link_or_junction(qdir):
            raise QuarantineError("Refusing to use symlinked quarantine directory")
    if qdir.exists():
        try:
            qdir.resolve().relative_to(resolved_root)
        except ValueError as err:
            raise QuarantineError("Quarantine directory escapes repository root") from err
    return qdir


def _parse_rel(rel_path: str) -> tuple[str, str | None, tuple[str, ...]]:
    """Validate a user-supplied relative path.

    Returns (normalised container path, archive member or None, path parts).
    Accepts the `archive.whl::member` form the scanners produce.
    """
    if not rel_path or "\x00" in rel_path:
        raise QuarantineError("Empty or invalid path")
    # `foo.whl::pkg/x.pth` -> container `foo.whl`, member `pkg/x.pth`.
    container_raw, sep, member = rel_path.partition("::")
    member_val = member if sep else None
    if not container_raw:
        raise QuarantineError("Empty path")
    if container_raw.startswith(("/", "\\")) or _WIN_DRIVE_RE.match(container_raw) or container_raw.startswith("//"):
        raise QuarantineError("Absolute or drive-qualified paths are not allowed")
    norm = container_raw.replace("\\", "/")
    parts = tuple(p for p in norm.split("/") if p and p != ".")
    if not parts:
        raise QuarantineError("Refusing to operate on repository root")
    for p in parts:
        # Trailing dots/spaces get silently stripped by Windows; ':' would open an NTFS stream.
        if p == ".." or ":" in p or p.endswith((" ", ".")):
            raise QuarantineError("Unsafe path segment")
        # NUL.txt is still NUL as far as Windows is concerned.
        stem = p.split(".", 1)[0].rstrip(" ").upper()
        if stem in _WIN_RESERVED:
            raise QuarantineError("Reserved Windows device name is not allowed")
    first_low = parts[0].rstrip(" .").lower()
    if first_low.startswith(".cloneaudit-") or first_low == LOCK_FILENAME:
        raise QuarantineError("Refusing to operate on internal CloneAudit state")
    return "/".join(parts), member_val, parts


def _reject_link_ancestors(root: Path, parts: tuple[str, ...]) -> None:
    """Walk the path one segment at a time and bail on the first link."""
    cur = root
    for part in parts:
        cur = cur / part
        if _is_link_or_junction(cur):
            raise QuarantineError("Refusing to operate on or through a symlink or junction")


def _confined_path(root: Path, rel_path: str) -> tuple[Path, str, str | None]:
    """Resolve rel_path under root, or raise if it escapes or touches our own state."""
    resolved_root = root.resolve()
    container_rel, member, parts = _parse_rel(rel_path)
    _reject_link_ancestors(resolved_root, parts)
    candidate = resolved_root.joinpath(*parts)
    resolved_target = candidate.resolve()
    try:
        rel_resolved = resolved_target.relative_to(resolved_root)
    except ValueError as err:
        raise QuarantineError("Path escapes repository root") from err
    if rel_resolved.parts and (
        rel_resolved.parts[0].lower().startswith(".cloneaudit-") or rel_resolved.parts[0].lower() == LOCK_FILENAME
    ):
        raise QuarantineError("Refusing to operate on internal CloneAudit state")
    return candidate, container_rel, member


def _sha256_regular(path: Path) -> str:
    """Hash a regular file through a no-follow fd, so it can't be swapped under us mid-hash."""
    if _is_link_or_junction(path):
        raise QuarantineError("Refusing to hash symlink or junction")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as err:
        raise QuarantineError(f"Cannot open target file: {err}") from err
    try:
        # Check type on the open fd, not the path - avoids a check-then-open race.
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise QuarantineError("Target is not a regular file")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


@contextmanager
def _state_lock(root: Path):
    """Exclusive cross-process lock around anything that touches the manifest or allowlist."""
    qdir = _safe_qdir(root, create=True)
    lock_path = qdir / LOCK_FILENAME
    if _is_link_or_junction(lock_path):
        raise QuarantineError("Refusing to use symlinked lock file")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    fh = os.fdopen(fd, "r+b")
    try:
        if os.name == "nt":
            import msvcrt

            fh.seek(0)
            # Lock the first byte; msvcrt has no whole-file lock.
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def _atomic_write_json(path: Path, payload: Any, mode: int = 0o644) -> None:
    """Temp file + fsync + os.replace, so a crash never leaves half a manifest behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if _is_link_or_junction(path.parent) or _is_link_or_junction(path):
        raise QuarantineError("Refusing to write through a symlink or junction")
    data = json.dumps(payload, indent=2).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".ca_tmp_", dir=str(path.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.replace(tmp_name, path)
        except PermissionError:
            if os.name == "nt" and not _is_link_or_junction(path) and path.exists():
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
                os.replace(tmp_name, path)
            else:
                raise
        if os.name != "nt":
            try:
                # fsync the directory too, otherwise the rename itself may not survive a power cut.
                dir_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _move_safe(src: Path, dst: Path) -> None:
    """shutil.move, retrying once after clearing a read-only bit (common on Windows)."""
    try:
        shutil.move(str(src), str(dst))
    except PermissionError:
        if _is_link_or_junction(src):
            raise QuarantineError("Refusing to modify symlink permissions")
        os.chmod(src, stat.S_IWRITE | stat.S_IREAD)
        shutil.move(str(src), str(dst))


def load_allowlist(root: Path, strict: bool = False) -> dict[str, dict[str, str]]:
    """Read the allowlist. Lenient by default (scans shouldn't die on a bad file); strict for writes."""
    p = _allowlist_file(root)
    if not p.exists():
        return {}
    if _is_link_or_junction(p):
        if strict:
            raise QuarantineError("Allowlist file is a symlink")
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        if strict:
            raise QuarantineError("Allowlist JSON root is not an object")
    except (OSError, json.JSONDecodeError) as err:
        if strict:
            raise QuarantineError(f"Allowlist is unreadable or corrupt: {err}") from err
    return {}


def apply_allowlist(root: Path, findings: list[Finding]) -> list[Finding]:
    """Mark findings whose file hash still matches an approved entry. Any edit voids the approval."""
    al = load_allowlist(root)
    if not al:
        return findings
    for f in findings:
        entry = al.get(f.path)
        # An approval for the archive covers every finding inside it.
        if not entry and "::" in f.path:
            entry = al.get(f.path.partition("::")[0])
        if isinstance(entry, dict) and entry.get("sha256") and entry["sha256"] == f.sha256:
            f.allowlisted = True
    return findings


def allowlist_path(root: Path, rel_path: str, expected_sha256: str = "") -> dict[str, str]:
    """Approve the file's current contents. Pass expected_sha256 to make sure it hasn't changed since the scan."""
    with _state_lock(root):
        target, container_rel, member = _confined_path(root, rel_path)
        digest = _sha256_regular(target)
        if expected_sha256 and digest != expected_sha256:
            raise QuarantineError("File content changed since scan (SHA-256 mismatch)")
        key = f"{container_rel}::{member}" if member else container_rel
        al = load_allowlist(root, strict=True)
        entry = {"sha256": digest, "approved_at": utc_now()}
        al[key] = entry
        _atomic_write_json(_allowlist_file(root), al, mode=0o600)
        return entry


def load_manifest(root: Path, strict: bool = False) -> list[dict[str, Any]]:
    """Read the quarantine manifest (a list of records). Same lenient/strict split as the allowlist."""
    try:
        qdir = _safe_qdir(root, create=False)
    except QuarantineError:
        if strict:
            raise
        return []
    m = qdir / MANIFEST_FILENAME
    if not m.exists():
        return []
    if _is_link_or_junction(m):
        if strict:
            raise QuarantineError("Quarantine manifest is a symlink")
        return []
    try:
        data = json.loads(m.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data
        if strict:
            raise QuarantineError("Quarantine manifest JSON root is not a list")
    except (OSError, json.JSONDecodeError) as err:
        if strict:
            raise QuarantineError(f"Quarantine manifest is unreadable or corrupt: {err}") from err
    return []


def quarantine_file(root: Path, rel_path: str, reason: str = "") -> dict[str, Any]:
    """Move a file into .cloneaudit-quarantine/<id>/ and record it. Rolls back if the manifest write fails."""
    root = root.resolve()
    with _state_lock(root):
        target, container_rel, member = _confined_path(root, rel_path)
        if member is not None:
            raise QuarantineError("Cannot quarantine individual archive member; pass the container archive path instead")
        digest = _sha256_regular(target)
        # 12 hex chars is plenty for a per-repo id, and short enough to type.
        qid = uuid.uuid4().hex[:12]
        qdir = _safe_qdir(root, create=True) / qid
        qdir.mkdir(parents=True, exist_ok=True)
        dest = qdir / target.name
        _move_safe(target, dest)
        record = {
            "id": qid,
            "original_rel": container_rel,
            "stored_rel": dest.relative_to(root).as_posix(),
            "sha256": digest,
            "reason": reason[:200],
            "quarantined_at": utc_now(),
        }
        try:
            manifest = load_manifest(root, strict=True)
            manifest.append(record)
            _atomic_write_json(root / QUARANTINE_DIRNAME / MANIFEST_FILENAME, manifest)
        except Exception:
            # Manifest write failed - put the file back so we never orphan it.
            if dest.exists() and not target.exists():
                _move_safe(dest, target)
            shutil.rmtree(qdir, ignore_errors=True)
            raise
        return record


def restore_file(root: Path, qid: str) -> dict[str, Any]:
    """Put a quarantined file back, but only if its hash matches what we recorded."""
    root = root.resolve()
    if not isinstance(qid, str) or not _QID_RE.match(qid):
        raise QuarantineError("Invalid quarantine record ID")
    with _state_lock(root):
        qroot = _safe_qdir(root, create=False).resolve()
        manifest = load_manifest(root, strict=True)
        rec = next((r for r in manifest if isinstance(r, dict) and r.get("id") == qid), None)
        if not rec:
            raise QuarantineError(f"Quarantine record not found: {qid}")
        stored_rel = rec.get("stored_rel")
        orig_rel = rec.get("original_rel")
        rec_sha = rec.get("sha256")
        if not all(isinstance(v, str) and v for v in (stored_rel, orig_rel, rec_sha)):
            raise QuarantineError("Malformed quarantine manifest record")
        if stored_rel.startswith(("/", "\\")) or _WIN_DRIVE_RE.match(stored_rel) or ".." in stored_rel.replace("\\", "/").split("/"):
            raise QuarantineError("Unsafe stored_rel in quarantine manifest")
        stored = (root / stored_rel).resolve()
        try:
            rel_stored = stored.relative_to(qroot)
        except ValueError as err:
            raise QuarantineError("Invalid quarantine record storage path") from err
        # Must be exactly <qid>/<file>; anything else means the manifest was edited.
        if len(rel_stored.parts) != 2 or rel_stored.parts[0] != qid or rel_stored.parts[1] in (MANIFEST_FILENAME, LOCK_FILENAME):
            raise QuarantineError("Quarantine record points to unexpected internal path")
        if _is_link_or_junction(stored) or not stored.is_file():
            raise QuarantineError("Quarantined payload is missing on disk")
        if _sha256_regular(stored) != rec_sha:
            raise QuarantineError("Quarantined file SHA-256 mismatch; refusing to restore tampered payload")

        orig, _, _ = _confined_path(root, orig_rel)
        if orig.exists() or _is_link_or_junction(orig):
            raise QuarantineError(f"Destination already exists: {orig_rel}")
        orig.parent.mkdir(parents=True, exist_ok=True)
        # Re-check after mkdir in case a parent got swapped for a link in between.
        _confined_path(root, orig_rel)
        _move_safe(stored, orig)
        try:
            stored.parent.rmdir()
        except OSError:
            pass
        new_manifest = [r for r in manifest if not (isinstance(r, dict) and r.get("id") == qid)]
        _atomic_write_json(root / QUARANTINE_DIRNAME / MANIFEST_FILENAME, new_manifest)
        return rec
