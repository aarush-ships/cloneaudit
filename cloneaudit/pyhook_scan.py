"""Python startup hooks: .pth files, sitecustomize/usercustomize, and the
wheels/sdists that ship them.

These run on every interpreter start (pip included) without anyone importing
anything, which makes them a favourite persistence trick. Nothing here imports
or runs the code it inspects: it's bytes, `ast.parse` and bounded archive reads.
"""

from __future__ import annotations

import ast
import base64
import binascii
import posixpath
import re
from collections import deque
import tarfile
import tomllib
import zipfile
import zlib
from pathlib import Path

from cloneaudit.repo_scan import Finding, _fid, file_sha256

MAX_MEMBER_BYTES = 2_097_152
MAX_ARCHIVE_BYTES = 16_777_216
MAX_ARCHIVE_MEMBERS = 4000
# Real wheels compress maybe 3-10x. 100x means someone is being creative.
MAX_ZIP_RATIO = 100
MAX_DECODED_CHARS = 1200

B64_BLOB_RE = re.compile(r"['\"]([A-Za-z0-9+/\s]{32,}={0,2})['\"]")
HEX_BLOB_RE = re.compile(r"bytes\.fromhex\(\s*['\"]([0-9a-fA-F\s]{24,})['\"]\s*\)")
PTH_IMPORT_RE = re.compile(r"^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M)
SENSITIVE_RE = re.compile(
    r"(?:\.ssh|\.aws|(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET|keychain|keyring)",
    re.IGNORECASE,
)
# getattr is in here because getattr(__builtins__, 'ex'+'ec') is the oldest trick going.
EXEC_FUNCS = frozenset({"exec", "eval", "compile", "__import__", "breakpoint", "getattr"})
PROC_NET_MODS = frozenset({
    "subprocess", "urllib", "socket", "http", "ctypes", "shutil", "webbrowser",
    "importlib", "runpy", "pty", "cffi", "requests", "httpx", "aiohttp", "urllib3",
})
DANGEROUS_ATTRS = {
    "builtins": EXEC_FUNCS,
    "os": frozenset({"system", "popen", "execl", "execle", "execlp", "execv", "execve", "execvp", "spawnl", "spawnv"}),
    "posix": frozenset({"system", "popen", "execv", "execve", "fork"}),
    "nt": frozenset({"system", "popen", "spawnv", "spawnl"}),
    "_posixsubprocess": frozenset({"fork_exec"}),
    "subprocess": frozenset({"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}),
    "urllib": frozenset({"urlopen", "urlretrieve"}),
    "socket": frozenset({"create_connection", "socket"}),
    "importlib": frozenset({"import_module", "__import__"}),
    "codecs": frozenset({"decode", "encode"}),
    "pickle": frozenset({"loads", "load"}),
    "marshal": frozenset({"loads", "load"}),
    "zlib": frozenset({"decompress"}),
    "lzma": frozenset({"decompress"}),
    "bz2": frozenset({"decompress"}),
    "asyncio": frozenset({"create_subprocess_exec", "create_subprocess_shell"}),
}
DYNAMIC_BUILTINS = frozenset({"__builtins__", "builtins", "__subclasses__", "__globals__"})
HOOK_STEMS = ("sitecustomize", "usercustomize")
HOOK_EXTS = (".py", ".pyc", ".pyd", ".so")
SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", "target", "build", ".cloneaudit-quarantine"})


def _safe_zlib(raw: bytes) -> bytes:
    """Try zlib, but never inflate past 64 KB. Used only for previews."""
    try:
        dec = zlib.decompressobj()
        return dec.decompress(raw, 65_536)
    except zlib.error:
        return b""


def _try_utf8(raw: bytes) -> str:
    """Return the bytes as text if they look like readable text (raw or zlib'd), else ''."""
    if not raw or len(raw) > 262_144:
        return ""
    for cand in (raw, _safe_zlib(raw)):
        if not cand:
            continue
        try:
            text = cand.decode("utf-8")
        except UnicodeDecodeError:
            continue
        printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
        if len(text) >= 6 and printable / len(text) >= 0.85:
            return text.strip()[:400]
    return ""


def safe_decode_preview(text: str) -> str:
    """Decode a few base64/hex blobs so you can see what an obfuscated payload says."""
    previews: list[str] = []
    for match in B64_BLOB_RE.finditer(text):
        cleaned = re.sub(r"\s+", "", match.group(1))
        # Short or misaligned strings are almost always just ordinary text.
        if len(cleaned) < 24 or len(cleaned) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = _try_utf8(raw)
        if decoded:
            previews.append(f"[base64] {decoded}")
        if len(previews) >= 3:
            break
    for match in HEX_BLOB_RE.finditer(text):
        cleaned = re.sub(r"\s+", "", match.group(1))
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError:
            continue
        decoded = _try_utf8(raw)
        if decoded:
            previews.append(f"[hex] {decoded}")
        if len(previews) >= 4:
            break
    return "\n".join(previews)[:MAX_DECODED_CHARS]


def _fold_const_str(node: ast.AST, depth: int = 0) -> str | None:
    # Bail on absurdly long chains instead of recursing forever.
    """Fold 'ev' + 'al' style string concatenation back into one string."""
    if depth > 48:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold_const_str(node.left, depth + 1), _fold_const_str(node.right, depth + 1)
        if left is not None and right is not None and len(left) + len(right) <= 65_536:
            return left + right
    return None


def _analyze_python_ast(raw_bytes: bytes) -> tuple[list[str], str]:
    """Static look at Python source. Returns (sorted signal tags, decoded preview).

    Resolves simple aliases (`import os as o`, `s = os.system`) so renamed calls
    still show up. Signals look like `call:os.system`, `import:socket`,
    `dynamic-exec:exec`, `obfuscated-payload`.
    """
    signals: list[str] = []
    if b"\x00" in raw_bytes:
        signals.append("nul-byte-in-source")
    try:
        tree = ast.parse(raw_bytes)
    except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
        signals.append(f"ast-parse-failed:{type(exc).__name__}")
        text = raw_bytes.decode("utf-8", errors="replace")
        return signals, safe_decode_preview(text)

    aliases: dict[str, str] = {}
    folded_strings: list[str] = []
    all_nodes = list(ast.walk(tree))
    for node in all_nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".", 1)[0]
                aliases[a.asname or root] = a.name
                if root in PROC_NET_MODS or root in ("posix", "nt", "_posixsubprocess"):
                    signals.append(f"import:{root}")
                elif root == "builtins":
                    signals.append("dynamic-exec:builtins")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            if root in PROC_NET_MODS or root in ("posix", "nt", "_posixsubprocess"):
                signals.append(f"import:{root}")
            elif root == "builtins":
                signals.append("dynamic-exec:builtins")
    for node in all_nodes:
        # Second pass: `run = os.system` makes `run(...)` resolve to os.system.
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
            mod = aliases.get(node.value.value.id, node.value.value.id)
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    aliases[tgt.id] = f"{mod}.{node.value.attr}"
    for node in all_nodes:
        if isinstance(node, ast.Name) and node.id in DYNAMIC_BUILTINS:
            signals.append(f"builtin-ref:{node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in DYNAMIC_BUILTINS:
            signals.append(f"dunder-attr:{node.attr}")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            folded = _fold_const_str(node)
            if folded and len(folded) >= 24:
                folded_strings.append(f"'{folded}'")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                resolved = aliases.get(node.func.id, node.func.id)
                if resolved in EXEC_FUNCS:
                    signals.append(f"dynamic-exec:{resolved}")
                elif "." in resolved:
                    mod, fn = resolved.split(".", 1)
                    if fn in DANGEROUS_ATTRS.get(mod.split(".", 1)[0], frozenset()):
                        signals.append(f"call:{resolved}")
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                mod = aliases.get(node.func.value.id, node.func.value.id).split(".", 1)[0]
                if node.func.attr in DANGEROUS_ATTRS.get(mod, frozenset()):
                    signals.append(f"call:{mod}.{node.func.attr}")

    text = raw_bytes.decode("utf-8", errors="replace")
    if SENSITIVE_RE.search(text):
        signals.append("sensitive-credential-ref")
    decoded = safe_decode_preview(text + "\n" + "\n".join(folded_strings))
    if decoded:
        signals.append("obfuscated-payload")
    return sorted(set(signals)), decoded


def _inspect_pth_bytes(
    rel_path: str,
    raw: bytes,
    digest: str,
    quarantinable: bool,
    site_dir: Path | None = None,
) -> list[Finding]:
    """Findings for a single .pth file's contents."""
    out: list[Finding] = []
    has_nul = b"\x00" in raw
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")

    # CPython reads past the NUL; plenty of scanners stop at it.
    if has_nul:
        out.append(
            Finding(
                id=_fid("pth-nul", rel_path, "nul"),
                severity="critical",
                category="python-startup-hook",
                title="NUL-byte obfuscation in .pth file",
                path=rel_path,
                summary="Embedded NUL bytes inside .pth can blind naive scanners while CPython still executes import lines.",
                evidence="b'\\x00' detected in .pth",
                sha256=digest,
                quarantinable=quarantinable,
            )
        )

    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.lstrip("\ufeff")
        stripped = line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        # site.py executes any .pth line starting with 'import' + space/tab. Everything else is a path.
        if stripped.startswith(("import ", "import\t")):
            signals, decoded = _analyze_python_ast(stripped.encode("utf-8", errors="replace"))
            # A ';' means more statements are smuggled onto the import line.
            sev = "critical" if (signals or ";" in stripped or "exec" in stripped or "base64" in stripped) else "high"
            out.append(
                Finding(
                    id=_fid("pth-exec", rel_path, f"L{lineno}"),
                    severity=sev,
                    category="python-startup-hook",
                    title=f"Executable .pth startup hook (line {lineno})",
                    path=rel_path,
                    summary="CPython executes 'import ...' lines in .pth files on every interpreter startup, including pip.",
                    evidence=f"L{lineno}: {stripped[:380]}",
                    decoded_preview=decoded,
                    sha256=digest,
                    quarantinable=quarantinable,
                    meta={"line": lineno, "signals": signals},
                )
            )
        elif site_dir is not None:
            entry = raw_line.strip()
            p = Path(entry)
            if p.is_absolute() or ".." in p.parts:
                out.append(
                    Finding(
                        id=_fid("pth-path", rel_path, f"L{lineno}"),
                        severity="high",
                        category="python-startup-hook",
                        title=f"Suspicious sys.path injection in .pth (line {lineno})",
                        path=rel_path,
                        summary=".pth injects an absolute or parent-traversal directory onto sys.path at startup.",
                        evidence=f"L{lineno}: {entry[:300]}",
                        sha256=digest,
                        quarantinable=quarantinable,
                    )
                )
    return out


def _inspect_customize_bytes(rel_path: str, raw: bytes, digest: str, quarantinable: bool) -> Finding:
    """One finding for a sitecustomize/usercustomize source file."""
    signals, decoded = _analyze_python_ast(raw)
    text = raw.decode("utf-8", errors="replace")
    return Finding(
        id=_fid("sitecustomize", rel_path, "hook"),
        severity="critical" if signals else "high",
        category="python-startup-hook",
        title=f"Python startup module ({Path(rel_path).name})",
        path=rel_path,
        summary="Runs automatically on every Python interpreter launch in this environment.",
        evidence=text.strip()[:400],
        decoded_preview=decoded,
        sha256=digest,
        quarantinable=quarantinable,
        meta={"signals": signals},
    )


def _is_customize_member(norm: str) -> bool:
    """Does this archive path name a sitecustomize/usercustomize module or package?"""
    parts = [p.lower() for p in norm.strip("/").split("/") if p]
    if not parts:
        return False
    base = parts[-1]
    for stem in HOOK_STEMS:
        if base == f"{stem}.py" or base == f"{stem}.pyc":
            return True
        if base.startswith(f"{stem}.") and base.endswith((".so", ".pyd")):
            return True
    if len(parts) >= 2 and parts[-2] in HOOK_STEMS:
        if base in ("__init__.py", "__init__.pyc") or (base.startswith("__init__.") and base.endswith((".so", ".pyd"))):
            return True
    return False


def _extract_pth_modules(pth_text: str) -> set[str]:
    """Module paths that a .pth file's import lines would load."""
    targets: set[str] = set()
    for line in pth_text.splitlines():
        st = line.lstrip()
        if not st.startswith(("import ", "import\t")):
            continue
        try:
            tree = ast.parse(st)
        except SyntaxError:
            for mod in PTH_IMPORT_RE.findall(st):
                targets.update({f"{mod}.py".lower(), f"{mod}/__init__.py".lower()})
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    mpath = a.name.replace(".", "/").lower()
                    targets.update({f"{mpath}.py", f"{mpath}/__init__.py"})
            elif isinstance(node, ast.ImportFrom) and node.module:
                mpath = node.module.replace(".", "/").lower()
                targets.update({f"{mpath}.py", f"{mpath}/__init__.py"})
    return targets


def _has_unsafe_archive_path(raw_name: str) -> bool:
    """Absolute, drive-letter or `..` member names (zip-slip)."""
    norm = raw_name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    return ".." in norm.split("/")


def _find_customize_entries(directory: Path) -> list[Path]:
    """sitecustomize/usercustomize files or packages sitting directly in `directory`."""
    hits: list[Path] = []
    if not directory.is_dir() or directory.is_symlink():
        return hits
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return hits
    for entry in entries:
        low = entry.name.lower()
        if entry.is_dir() and not entry.is_symlink() and low in HOOK_STEMS:
            try:
                sub_entries = sorted(entry.iterdir())
            except OSError:
                sub_entries = []
            for cand in sub_entries:
                clow = cand.name.lower()
                if clow in ("__init__.py", "__init__.pyc") or (clow.startswith("__init__.") and clow.endswith((".so", ".pyd"))):
                    if cand.is_file() or cand.is_symlink():
                        hits.append(cand)
        elif entry.is_file() or entry.is_symlink():
            for stem in HOOK_STEMS:
                if low in (f"{stem}.py", f"{stem}.pyc") or (low.startswith(f"{stem}.") and low.endswith((".so", ".pyd"))):
                    hits.append(entry)
    return hits


def scan_site_packages(base_root: Path, site_dir: Path) -> list[Finding]:
    """Audit one site-packages dir for .pth files and customize hooks."""
    findings: list[Finding] = []
    if site_dir.is_symlink() or not site_dir.is_dir():
        return findings
    try:
        entries = sorted(site_dir.iterdir())
    except OSError:
        return findings

    for entry in entries:
        low = entry.name.lower()
        is_pth = low.endswith(".pth")
        is_cust = any(
            low in (f"{s}.py", f"{s}.pyc") or (low.startswith(f"{s}.") and low.endswith((".so", ".pyd")))
            for s in HOOK_STEMS
        )
        if not (is_pth or is_cust):
            continue
        try:
            rel = entry.relative_to(base_root).as_posix()
            quarantinable = True
        except ValueError:
            rel = str(entry)
            quarantinable = False
        if entry.is_symlink():
            findings.append(
                Finding(
                    id=_fid("sp-symlink", rel, entry.name),
                    severity="high",
                    category="python-startup-hook",
                    title=f"Symlinked startup hook ({entry.name})",
                    path=rel,
                    summary="Startup hook inside site-packages is a symlink.",
                    evidence=f"{entry.name} -> {entry.readlink()}",
                    quarantinable=False,
                )
            )
            continue
        if not entry.is_file():
            continue
        try:
            st_sz = entry.stat().st_size
            if st_sz > MAX_MEMBER_BYTES:
                findings.append(
                    Finding(
                        id=_fid("oversized-pyhook", rel, "size"),
                        severity="high",
                        category="python-startup-hook",
                        title=f"Oversized Python startup hook ({entry.name})",
                        path=rel,
                        summary="Startup hook exceeds 2 MB static inspection ceiling.",
                        evidence=f"size={st_sz}",
                        quarantinable=True,
                    )
                )
                continue
            raw = entry.read_bytes()
            digest = file_sha256(entry)
        except OSError:
            continue
        if is_pth:
            findings.extend(_inspect_pth_bytes(rel, raw, digest, quarantinable, site_dir=site_dir))
        elif low.endswith(".py"):
            findings.append(_inspect_customize_bytes(rel, raw, digest, quarantinable))
        else:
            findings.append(
                Finding(
                    id=_fid("sp-bin-hook", rel, entry.name),
                    severity="critical",
                    category="python-startup-hook",
                    title=f"Compiled/bytecode Python startup hook ({entry.name})",
                    path=rel,
                    summary="Sourceless .pyc or native .so/.pyd startup hook executes automatically on Python launch.",
                    evidence=f"binary size={len(raw)} bytes",
                    sha256=digest,
                    quarantinable=quarantinable,
                )
            )
    return findings


def _site_dirs_under_env(env_root: Path) -> list[Path]:
    """site-packages / dist-packages dirs inside a venv or conda env (Windows and POSIX layouts)."""
    found: list[Path] = []
    for rel in ("Lib/site-packages", "lib/site-packages", "lib64/site-packages", "lib/dist-packages"):
        p = env_root / rel
        if p.is_dir() and not p.is_symlink():
            found.append(p)
    for lib_name in ("lib", "lib64"):
        base = env_root / lib_name
        if not base.is_dir() or base.is_symlink():
            continue
        for pat in ("python*/site-packages", "python*/dist-packages", "pypy*/site-packages"):
            found.extend(p for p in sorted(base.glob(pat)) if p.is_dir() and not p.is_symlink())
    return found


def find_site_packages_dirs(root: Path, max_depth: int = 3) -> list[Path]:
    """Find site-packages dirs at or below `root` (breadth-first, shallow)."""
    root = root.resolve()
    seen: set[Path] = set()
    out: list[Path] = []

    def _add(p: Path) -> None:
        r = p.resolve()
        if r not in seen:
            seen.add(r)
            out.append(p)

    # Pointed straight at a site-packages dir? Scan it as-is.
    if root.name.lower() in ("site-packages", "dist-packages") or any(root.glob("*.pth")):
        _add(root)
    for d in _site_dirs_under_env(root):
        _add(d)

    queue: list[tuple[Path, int]] = [(root, 0)]
    while queue:
        curr, depth = queue.pop(0)
        if depth >= max_depth:
            continue
        try:
            children = sorted(curr.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir() or child.is_symlink() or child.name in SKIP_DIRS:
                continue
            is_env = (
                (child / "pyvenv.cfg").is_file()
                or (child / "conda-meta").is_dir()
                or child.name in (".venv", "venv", "env", ".env", ".conda", ".tox", ".nox")
            )
            if is_env:
                for d in _site_dirs_under_env(child):
                    _add(d)
            queue.append((child, depth + 1))
    return out


def _read_zip_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int) -> tuple[bytes, bool]:
    """Read at most `budget` bytes of a member. Returns (data, looked_like_a_bomb)."""
    limit = min(MAX_MEMBER_BYTES, budget)
    with zf.open(info, "r") as fh:
        data = fh.read(limit + 1)
    overflow = len(data) > limit
    if overflow:
        data = data[:limit]
    # Ratio from real bytes read, not the header - header sizes can be spoofed.
    ratio_bomb = info.compress_size > 0 and len(data) > 65_536 and (len(data) / info.compress_size) > MAX_ZIP_RATIO
    return data, (overflow or ratio_bomb)


def scan_wheel(wheel_path: Path, base_root: Path | None = None) -> list[Finding]:
    """Inspect a .whl without installing or extracting it."""
    findings: list[Finding] = []
    if wheel_path.is_symlink() or not wheel_path.is_file():
        return findings
    try:
        rel_whl = wheel_path.relative_to(base_root).as_posix() if base_root else wheel_path.name
    except ValueError:
        rel_whl = wheel_path.name
    whl_digest = file_sha256(wheel_path)
    try:
        zf = zipfile.ZipFile(wheel_path, "r")
    except (zipfile.BadZipFile, OSError):
        return findings

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_MEMBERS:
            findings.append(
                Finding(
                    id=_fid("whl-bomb", rel_whl, "members"),
                    severity="high",
                    category="wheel-archive",
                    title="Oversized wheel archive member count",
                    path=rel_whl,
                    summary=f"Wheel contains {len(infos)} entries (limit {MAX_ARCHIVE_MEMBERS}).",
                    evidence=f"members={len(infos)}",
                    sha256=whl_digest,
                    quarantinable=base_root is not None,
                )
            )
            return findings

        # Total bytes we're willing to read from this archive, across all members.
        budget = MAX_ARCHIVE_BYTES
        seen_names: set[str] = set()
        pth_targets: set[str] = set()
        deferred_py: list[tuple[zipfile.ZipInfo, str]] = []

        budget_warned = False
        for info in infos:
            raw_name = info.filename
            norm = raw_name.replace("\\", "/").lstrip("/")
            if _has_unsafe_archive_path(raw_name):
                findings.append(
                    Finding(
                        id=_fid("whl-trav", rel_whl, raw_name),
                        severity="critical",
                        category="wheel-archive",
                        title=f"Unsafe path entry in wheel ({raw_name})",
                        path=f"{rel_whl}::{norm or raw_name}",
                        summary="Wheel archive member uses absolute path, drive prefix, or '..' traversal.",
                        evidence=raw_name,
                        sha256=whl_digest,
                        quarantinable=base_root is not None,
                    )
                )
            if info.is_dir():
                continue
            # Same name twice: zip tools disagree on which copy wins, which is the whole point of the trick.
            canon = posixpath.normpath(norm).lower()
            if canon in seen_names:
                findings.append(
                    Finding(
                        id=_fid("whl-dup", rel_whl, canon),
                        severity="high",
                        category="wheel-archive",
                        title=f"Duplicate member in wheel ({norm})",
                        path=f"{rel_whl}::{norm}",
                        summary="ZIP contains duplicate entry names (possible scanner/installer mismatch).",
                        evidence=norm,
                        sha256=whl_digest,
                        quarantinable=base_root is not None,
                    )
                )
            seen_names.add(canon)
            ratio_flagged = False
            # Header-declared ratio. Cheap early warning; _read_zip_bounded checks the real bytes.
            if info.file_size > 1_000_000 and info.compress_size > 0 and (info.file_size / info.compress_size) > 100:
                ratio_flagged = True
                findings.append(
                    Finding(
                        id=_fid("whl-ratio", rel_whl, norm),
                        severity="critical",
                        category="wheel-archive",
                        title=f"Suspected zip bomb member in wheel ({norm})",
                        path=f"{rel_whl}::{norm}",
                        summary="Wheel member declares an extreme compression ratio (>100x).",
                        evidence=f"compressed={info.compress_size}, declared={info.file_size}",
                        sha256=whl_digest,
                        quarantinable=base_root is not None,
                    )
                )

            low = norm.lower()
            is_pth = low.endswith(".pth")
            is_cust = _is_customize_member(norm)
            if is_pth or is_cust:
                display = f"{rel_whl}::{norm}"
                if ratio_flagged:
                    continue
                if budget <= 0:
                    if not budget_warned:
                        budget_warned = True
                        findings.append(
                            Finding(
                                id=_fid("whl-budget", rel_whl, "exhausted"),
                                severity="high",
                                category="wheel-archive",
                                title="Wheel inspection byte budget exhausted",
                                path=rel_whl,
                                summary="Wheel exceeded 16 MB inspection budget before all hooks were read.",
                                evidence=f"stopped_at={norm}",
                                sha256=whl_digest,
                                quarantinable=base_root is not None,
                            )
                        )
                    continue
                try:
                    raw, bomb = _read_zip_bounded(zf, info, budget)
                except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error, EOFError):
                    continue
                budget -= len(raw)
                if bomb:
                    findings.append(
                        Finding(
                            id=_fid("whl-zipbomb", rel_whl, norm),
                            severity="critical",
                            category="wheel-archive",
                            title=f"Suspected zip bomb member in wheel ({norm})",
                            path=display,
                            summary="Decompressed member exceeded safe byte budget or compression ratio.",
                            evidence=f"compressed={info.compress_size}, read={len(raw)}",
                            sha256=whl_digest,
                            quarantinable=base_root is not None,
                        )
                    )
                    continue
                if is_pth:
                    pth_text = raw.decode("utf-8-sig", errors="replace")
                    pth_targets.update(_extract_pth_modules(pth_text))
                    findings.extend(_inspect_pth_bytes(display, raw, whl_digest, base_root is not None))
                else:
                    findings.append(_inspect_customize_bytes(display, raw, whl_digest, base_root is not None))
            # Regular modules wait until we know which ones the .pth files import.
            elif low.endswith(".py"):
                deferred_py.append((info, norm))

        # Second pass: package __init__s plus anything a .pth line imports.
        for info, norm in deferred_py:
            low = norm.lower()
            is_pth_mod = any(low.endswith(t) for t in pth_targets)
            if not (low.endswith("__init__.py") or is_pth_mod):
                continue
            if budget <= 0:
                if not budget_warned:
                    budget_warned = True
                    findings.append(
                        Finding(
                            id=_fid("whl-budget", rel_whl, "exhausted"),
                            severity="high",
                            category="wheel-archive",
                            title="Wheel inspection byte budget exhausted",
                            path=rel_whl,
                            summary=(
                                f"Wheel exceeded the {MAX_ARCHIVE_BYTES // 1_048_576} MB inspection budget before all "
                                "package __init__ modules and .pth-imported modules were read; remaining modules were not inspected."
                            ),
                            evidence=f"stopped_at={norm}",
                            sha256=whl_digest,
                            quarantinable=base_root is not None,
                        )
                    )
                break
            try:
                raw, bomb = _read_zip_bounded(zf, info, budget)
            except (zipfile.BadZipFile, RuntimeError, OSError, zlib.error, EOFError):
                continue
            budget -= len(raw)
            display = f"{rel_whl}::{norm}"
            if bomb:
                findings.append(
                    Finding(
                        id=_fid("whl-zipbomb", rel_whl, norm),
                        severity="critical",
                        category="wheel-archive",
                        title=f"Suspected zip bomb member in wheel ({norm})",
                        path=display,
                        summary="Decompressed member exceeded safe byte budget or compression ratio.",
                        evidence=f"compressed={info.compress_size}, read={len(raw)}",
                        sha256=whl_digest,
                        quarantinable=base_root is not None,
                    )
                )
                continue
            signals, decoded = _analyze_python_ast(raw)
            pth_exec = is_pth_mod and (any(s.startswith(("dynamic-exec:", "call:", "import:")) for s in signals) or "sensitive-credential-ref" in signals)
            if pth_exec or (
                any(s.startswith("dynamic-exec:") for s in signals)
                and ("obfuscated-payload" in signals or any(s.startswith(("import:", "call:")) for s in signals))
            ):
                findings.append(
                    Finding(
                        id=_fid("whl-py", display, "ast"),
                        severity="critical",
                        category="wheel-archive",
                        title=f"Obfuscated execution payload in wheel ({norm})",
                        path=display,
                        summary="Wheel Python module combines dynamic code execution with obfuscation or system access.",
                        evidence=", ".join(signals),
                        decoded_preview=decoded,
                        sha256=whl_digest,
                        quarantinable=base_root is not None,
                        meta={"signals": signals},
                    )
                )
    return findings


def scan_sdist(sdist_path: Path, base_root: Path | None = None) -> list[Finding]:
    """Inspect a source tarball without extracting it or running setup.py."""
    findings: list[Finding] = []
    if sdist_path.is_symlink() or not sdist_path.is_file():
        return findings
    try:
        rel_sd = sdist_path.relative_to(base_root).as_posix() if base_root else sdist_path.name
    except ValueError:
        rel_sd = sdist_path.name
    sd_digest = file_sha256(sdist_path)
    try:
        tf = tarfile.open(sdist_path, "r:*")
    except (tarfile.TarError, OSError):
        return findings

    with tf:
        total_bytes = 0
        try:
            for count, member in enumerate(tf, 1):
                if _has_unsafe_archive_path(member.name):
                    findings.append(
                        Finding(
                            id=_fid("sdist-trav", rel_sd, member.name),
                            severity="critical",
                            category="wheel-archive",
                            title=f"Unsafe path entry in sdist ({member.name})",
                            path=f"{rel_sd}::{member.name}",
                            summary="sdist archive member uses absolute path, drive prefix, or '..' traversal.",
                            evidence=member.name,
                            sha256=sd_digest,
                            quarantinable=base_root is not None,
                        )
                    )
                total_bytes += max(member.size, 0)
                if count > MAX_ARCHIVE_MEMBERS or total_bytes > MAX_ARCHIVE_BYTES * 4:
                    findings.append(
                        Finding(
                            id=_fid("sdist-bomb", rel_sd, "limit"),
                            severity="high",
                            category="wheel-archive",
                            title="Oversized sdist archive",
                            path=rel_sd,
                            summary="Archive exceeded safe member count or decompression budget.",
                            evidence=f"members={count}, bytes={total_bytes}",
                            sha256=sd_digest,
                            quarantinable=base_root is not None,
                        )
                    )
                    break
                # Links in an sdist can point anywhere once extracted.
                if member.issym() or member.islnk():
                    findings.append(
                        Finding(
                            id=_fid("sdist-link", rel_sd, member.name),
                            severity="high",
                            category="wheel-archive",
                            title=f"Symlink/hardlink inside sdist ({member.name})",
                            path=f"{rel_sd}::{member.name}",
                            summary="Archive contains a symlink or hardlink entry that could escape extraction.",
                            evidence=f"{member.name} -> {member.linkname}",
                            sha256=sd_digest,
                            quarantinable=base_root is not None,
                        )
                    )
                    # tarfile caches every member it has seen; clearing keeps memory flat on huge tarballs.
                    tf.members.clear()
                    continue
                if not member.isfile():
                    tf.members.clear()
                    continue
                norm_m = member.name.replace("\\", "/").lstrip("/")
                base = Path(norm_m).name.lower()
                is_cust = _is_customize_member(norm_m)
                is_target = base in ("setup.py", "pyproject.toml") or base.endswith(".pth") or is_cust
                if member.size > MAX_MEMBER_BYTES:
                    if is_target:
                        findings.append(
                            Finding(
                                id=_fid("sdist-oversized-hook", rel_sd, member.name),
                                severity="high",
                                category="wheel-archive",
                                title=f"Oversized build/startup file in sdist ({base})",
                                path=f"{rel_sd}::{member.name}",
                                summary="Target build or startup hook exceeds 2 MB inspection limit.",
                                evidence=f"size={member.size}",
                                sha256=sd_digest,
                                quarantinable=base_root is not None,
                            )
                        )
                    tf.members.clear()
                    continue
                if is_target:
                    fh = tf.extractfile(member)
                    if fh is not None:
                        raw = fh.read(MAX_MEMBER_BYTES + 1)
                        if len(raw) <= MAX_MEMBER_BYTES:
                            display = f"{rel_sd}::{member.name}"
                            if base.endswith(".pth"):
                                findings.extend(_inspect_pth_bytes(display, raw, sd_digest, base_root is not None))
                            elif is_cust:
                                findings.append(_inspect_customize_bytes(display, raw, sd_digest, base_root is not None))
                            elif base == "pyproject.toml":
                                try:
                                    pdata = tomllib.loads(raw.decode("utf-8-sig", errors="replace"))
                                except (tomllib.TOMLDecodeError, RecursionError):
                                    pdata = {}
                                    findings.append(
                                        Finding(
                                            id=_fid("sdist-pyproject-bad", display, "parse"),
                                            severity="medium",
                                            category="wheel-archive",
                                            title="Malformed pyproject.toml in sdist",
                                            path=display,
                                            summary="sdist pyproject.toml failed TOML parsing.",
                                            evidence="TOMLDecodeError",
                                            sha256=sd_digest,
                                            quarantinable=base_root is not None,
                                        )
                                    )
                                bs = pdata.get("build-system") if isinstance(pdata, dict) else None
                                # backend-path means the build backend is code inside this sdist - it runs on `pip install`.
                                if isinstance(bs, dict) and bs.get("backend-path"):
                                    findings.append(
                                        Finding(
                                            id=_fid("sdist-backend", display, "backend-path"),
                                            severity="high",
                                            category="wheel-archive",
                                            title="sdist pyproject.toml defines custom backend-path",
                                            path=display,
                                            summary="Custom in-tree build backend executes arbitrary Python during pip install.",
                                            evidence=str(bs)[:300],
                                            sha256=sd_digest,
                                            quarantinable=base_root is not None,
                                        )
                                    )
                                reqs = bs.get("requires") if isinstance(bs, dict) else None
                                if isinstance(reqs, list) and any("@" in str(r) and ("://" in str(r) or "file:" in str(r)) for r in reqs):
                                    findings.append(
                                        Finding(
                                            id=_fid("sdist-req-url", display, "requires"),
                                            severity="high",
                                            category="wheel-archive",
                                            title="sdist pyproject.toml build-system uses direct URL/VCS dependency",
                                            path=display,
                                            summary="Build-system requires pulls external URL/VCS code during install.",
                                            evidence=str(reqs)[:300],
                                            sha256=sd_digest,
                                            quarantinable=base_root is not None,
                                        )
                                    )
                                hatch_hooks = pdata.get("tool", {}).get("hatch", {}).get("build", {}).get("hooks", {}) if isinstance(pdata, dict) else {}
                                if isinstance(hatch_hooks, dict) and "custom" in hatch_hooks:
                                    findings.append(
                                        Finding(
                                            id=_fid("sdist-hatch", display, "custom-hook"),
                                            severity="high",
                                            category="wheel-archive",
                                            title="sdist pyproject.toml enables custom Hatch build hook",
                                            path=display,
                                            summary="Custom Hatch build hook runs arbitrary Python during build.",
                                            evidence=str(hatch_hooks.get("custom"))[:300],
                                            sha256=sd_digest,
                                            quarantinable=base_root is not None,
                                        )
                                    )
                            else:
                                signals, decoded = _analyze_python_ast(raw)
                                has_direct_exec = any(
                                    s.startswith(("dynamic-exec:", "call:")) or s in ("import:subprocess", "import:urllib", "import:socket")
                                    for s in signals
                                )
                                if has_direct_exec or len(signals) >= 2 or "obfuscated-payload" in signals or "sensitive-credential-ref" in signals:
                                    findings.append(
                                        Finding(
                                            id=_fid("sdist-setup", display, "ast"),
                                            severity="critical" if "obfuscated-payload" in signals else "high",
                                            category="wheel-archive",
                                            title="Suspicious setup.py install hook in sdist",
                                            path=display,
                                            summary="setup.py executes shell, network, or obfuscated code during install.",
                                            evidence=", ".join(signals),
                                            decoded_preview=decoded,
                                            sha256=sd_digest,
                                            quarantinable=base_root is not None,
                                            meta={"signals": signals},
                                        )
                                    )
                tf.members.clear()
        except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
            findings.append(
                Finding(
                    id=_fid("sdist-corrupt", rel_sd, "stream"),
                    severity="medium",
                    category="wheel-archive",
                    title="Corrupt or truncated sdist archive",
                    path=rel_sd,
                    summary="Archive decompression failed before completing inspection.",
                    evidence=str(exc)[:240],
                    sha256=sd_digest,
                    quarantinable=base_root is not None,
                )
            )
    return findings


def scan_python_artifacts(root: Path) -> list[Finding]:
    """Everything Python-related under a repo: loose hooks, bundled venvs, archives."""
    root = root.resolve()
    findings: list[Finding] = []
    for check_dir in (root, root / "src"):
        for entry in _find_customize_entries(check_dir):
            if entry.is_symlink():
                rel_e = entry.relative_to(root).as_posix()
                findings.append(
                    Finding(
                        id=_fid("root-cust-sym", rel_e, "symlink"),
                        severity="high",
                        category="python-startup-hook",
                        title=f"Symlinked startup hook ({entry.name})",
                        path=rel_e,
                        summary="Symlinked sitecustomize/usercustomize executes target code when Python starts here.",
                        evidence="symlink",
                        quarantinable=False,
                    )
                )
                continue
            if not entry.is_file():
                continue
            try:
                raw = entry.read_bytes()
                digest = file_sha256(entry)
            except OSError:
                continue
            rel = entry.relative_to(root).as_posix()
            if entry.name.lower().endswith(".py"):
                findings.append(_inspect_customize_bytes(rel, raw, digest, True))
            else:
                findings.append(
                    Finding(
                        id=_fid("root-bin-hook", rel, entry.name),
                        severity="critical",
                        category="python-startup-hook",
                        title=f"Repo-root compiled Python startup hook ({entry.name})",
                        path=rel,
                        summary="Auto-imported when running python or python -m inside this repository.",
                        evidence=f"binary size={len(raw)} bytes",
                        sha256=digest,
                    )
                )

    for sp in find_site_packages_dirs(root):
        findings.extend(scan_site_packages(root, sp))

    # Shallow on purpose; deep globbing a big monorepo is slow and rarely finds anything new.
    for pat in ("*.whl", "*/*.whl", "*/*/*.whl", "*.tar.gz", "*/*.tar.gz", "*.tgz", "*/*.tgz"):
        for p in sorted(root.glob(pat)):
            if p.is_symlink() or not p.is_file() or ".cloneaudit-quarantine" in p.parts:
                continue
            if p.name.lower().endswith(".whl"):
                findings.extend(scan_wheel(p, root))
            else:
                findings.extend(scan_sdist(p, root))
    return findings
