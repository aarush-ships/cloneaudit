"""Command-line entry point.

Everything user-facing goes through here, and every string that came from a
scanned repo is scrubbed before it hits the terminal or a report. A hostile
repo shouldn't get to paint on your terminal just because we printed its config.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from cloneaudit import __version__, utc_now
from cloneaudit.pyhook_scan import find_site_packages_dirs, scan_python_artifacts, scan_sdist, scan_site_packages, scan_wheel
from cloneaudit.quarantine import QuarantineError, allowlist_path, apply_allowlist, quarantine_file, restore_file
from cloneaudit.repo_scan import Finding, scan_repo

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# CSI/OSC/single-char escapes - enough to stop colour tricks and title rewrites.
_ANSI_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
# Same as above but keeps \n/\t, for multi-line evidence blocks.
_CTRL_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_MD_ESC_RE = re.compile(r"([\\`*_\[\]()#!<>])")
SDIST_EXTS = (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")


def _safe_term(text: str) -> str:
    """Drop ANSI escapes and control/BiDi chars so findings can't spoof terminal output."""
    return _CTRL_RE.sub(" ", _ANSI_RE.sub("", text))


def _safe_stream_write(stream, text: str) -> None:
    """Write text without crashing on consoles that can't encode it (looking at you, cp1252)."""
    enc = getattr(stream, "encoding", None) or "utf-8"
    stream.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))


def _write_stdout(text: str) -> None:
    _safe_stream_write(sys.stdout, text)


def _write_stderr(text: str) -> None:
    _safe_stream_write(sys.stderr, _safe_term(text) + "\n")


def _write_out_file(out_arg: str, text: str) -> None:
    """Write a report to --out, refusing to follow a symlink planted at that path."""
    out_path = Path(out_arg)
    if out_path.is_symlink():
        raise QuarantineError(f"Refusing to overwrite symlink: {out_arg}")
    # O_NOFOLLOW doesn't exist on Windows, hence the getattr.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(out_path, flags, 0o644)
    with os.fdopen(fd, "wb") as fh:
        fh.write(text.encode("utf-8", errors="replace"))


def _md_line(text: str) -> str:
    """Single-line Markdown text with formatting characters escaped."""
    clean = re.sub(r"[\r\n]+", " ", _safe_term(text)).strip()
    return _MD_ESC_RE.sub(r"\\\1", clean)


def _md_inline(text: str) -> str:
    """Wrap text in an inline code span whose fence is longer than any backtick run inside it."""
    clean = re.sub(r"[\r\n]+", " ", _safe_term(text)).strip()
    runs = re.findall(r"`+", clean)
    fence = "`" * (max((len(r) for r in runs), default=0) + 1)
    # CommonMark needs a space of padding when the content itself starts/ends with a backtick.
    if clean.startswith("`") or clean.endswith("`"):
        return f"{fence} {clean} {fence}"
    return f"{fence}{clean}{fence}"


def _md_block(text: str) -> list[str]:
    """Fenced block that the content can't break out of, however many backticks it has."""
    clean = _CTRL_KEEP_NL_RE.sub(" ", _ANSI_RE.sub("", text.replace("\r\n", "\n").replace("\r", "\n")))
    runs = re.findall(r"`{3,}", clean)
    fence = "`" * (max((len(r) for r in runs), default=2) + 1)
    return [f"{fence}text", clean, fence]


def run_full_scan(root: Path) -> list[Finding]:
    """Repo + Python-hook scan, allowlist applied, sorted worst-first (allowlisted items sink)."""
    root = root.resolve()
    findings = scan_repo(root) + scan_python_artifacts(root)
    apply_allowlist(root, findings)
    findings.sort(key=lambda f: (f.allowlisted, SEV_RANK.get(f.severity, 9), f.path, f.title))
    return findings


def render_markdown_report(root: Path, findings: list[Finding]) -> str:
    """Markdown report for --format md and the workbench export button."""
    active = [f for f in findings if not f.allowlisted]
    crit = sum(1 for f in active if f.severity == "critical")
    high = sum(1 for f in active if f.severity == "high")
    lines = [
        f"# CloneAudit Report — {_md_line(root.name)}",
        "",
        f"- Scanned: {_md_inline(str(root))}",
        f"- Timestamp: {utc_now()}",
        f"- Active findings: {len(active)} (critical: {crit}, high: {high})",
        f"- Safe to open: {'NO' if (crit or high) else 'YES'}",
        "",
    ]
    if not findings:
        lines.append("No pre-open repo triggers or Python startup hooks detected.")
        return "\n".join(lines) + "\n"
    for f in findings:
        tag = " [ALLOWLISTED]" if f.allowlisted else ""
        lines.append(f"## [{_md_line(f.severity)}] {_md_line(f.title)}{tag}")
        lines.append(f"- Path: {_md_inline(f.path)}")
        lines.append(f"- Category: {_md_inline(f.category)}")
        lines.append(f"- Summary: {_md_line(f.summary)}")
        if f.evidence:
            lines.extend(_md_block(f.evidence))
        if f.decoded_preview:
            lines.append("- Decoded preview:")
            lines.extend(_md_block(f.decoded_preview))
        lines.append("")
    return "\n".join(lines)


def _format_findings(findings: list[Finding], fmt: str) -> str:
    """Plain-text or JSON output for the scan/venv/wheel commands."""
    if fmt == "json":
        return json.dumps([f.to_dict() for f in findings], indent=2) + "\n"
    if not findings:
        return "CloneAudit: clean (0 triggers detected).\nSafe to open: YES\n"
    active = [f for f in findings if not f.allowlisted]
    crit = sum(1 for f in active if f.severity == "critical")
    high = sum(1 for f in active if f.severity == "high")
    out: list[str] = []
    for f in findings:
        al = " [ALLOWLISTED]" if f.allowlisted else ""
        out.append(f"[{_safe_term(f.severity).upper()}] {_safe_term(f.title)}{al}")
        out.append(f"  path: {_safe_term(f.path)}")
        out.append(f"  info: {_safe_term(f.summary)}")
        if f.evidence:
            out.append(f"  evid: {_safe_term(f.evidence)[:200]}")
        if f.decoded_preview:
            out.append(f"  deco: {_safe_term(f.decoded_preview)[:200]}")
    verdict = "NO" if (crit or high) else "YES (review warnings)"
    out.append(f"\nSummary: {len(active)} active ({crit} critical, {high} high) | Safe to open: {verdict}")
    return "\n".join(out) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cloneaudit", description="Zero-execution pre-open repo and Python startup-hook firewall")
    p.add_argument("-V", "--version", action="version", version=f"cloneaudit {__version__}")
    sub = p.add_subparsers(dest="cmd")

    s_scan = sub.add_parser("scan", help="Scan a repository before opening it")
    s_scan.add_argument("path", nargs="?", default=".")
    s_scan.add_argument("--format", choices=("text", "json", "md"), default="text")
    s_scan.add_argument("--out", default="")

    s_venv = sub.add_parser("venv", help="Audit site-packages .pth and sitecustomize hooks")
    s_venv.add_argument("path", nargs="?", default=".")
    s_venv.add_argument("--format", choices=("text", "json"), default="text")
    s_venv.add_argument("--out", default="")

    s_whl = sub.add_parser("wheel", help="Inspect a .whl or .tar.gz archive without executing it")
    s_whl.add_argument("archive")
    s_whl.add_argument("--format", choices=("text", "json"), default="text")
    s_whl.add_argument("--out", default="")

    s_q = sub.add_parser("quarantine", help="Move a flagged file into .cloneaudit-quarantine")
    s_q.add_argument("target_file")
    s_q.add_argument("--root", default=".")
    s_q.add_argument("--reason", default="manual quarantine")

    s_r = sub.add_parser("restore", help="Restore a quarantined file by ID")
    s_r.add_argument("qid")
    s_r.add_argument("--root", default=".")

    s_al = sub.add_parser("allowlist", help="Pin a reviewed file SHA-256 in the local user allowlist")
    s_al.add_argument("target_file")
    s_al.add_argument("--root", default=".")
    s_al.add_argument("--sha256", default="")

    s_ui = sub.add_parser("ui", help="Launch local 127.0.0.1 Quarantine Workbench")
    s_ui.add_argument("path", nargs="?", default=".")
    s_ui.add_argument("--host", default="127.0.0.1")
    s_ui.add_argument("--port", type=int, default=8765)
    s_ui.add_argument("--readonly", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    """Run the CLI.

    Exit codes: 0 = clean (or only warnings), 1 = critical/high findings,
    2 = bad input or an operation we refused, 130 = Ctrl-C.
    """
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0

    try:
        if args.cmd == "scan":
            root = Path(args.path).resolve()
            if not root.is_dir():
                _write_stderr(f"error: not a directory: {root}")
                return 2
            findings = run_full_scan(root)
            out_text = render_markdown_report(root, findings) if args.format == "md" else _format_findings(findings, args.format)
            if args.out:
                _write_out_file(args.out, out_text)
            else:
                _write_stdout(out_text)
            # Non-zero only for criticals/highs you haven't reviewed, so this works as a CI gate.
            return 1 if any(not f.allowlisted and f.severity in ("critical", "high") for f in findings) else 0

        if args.cmd == "venv":
            target = Path(args.path).resolve()
            if not target.is_dir():
                _write_stderr(f"error: not a directory: {target}")
                return 2
            findings: list[Finding] = []
            for sp in find_site_packages_dirs(target):
                findings.extend(scan_site_packages(target, sp))
            findings.sort(key=lambda f: (SEV_RANK.get(f.severity, 9), f.path, f.title))
            out_text = _format_findings(findings, args.format)
            if args.out:
                _write_out_file(args.out, out_text)
            else:
                _write_stdout(out_text)
            return 1 if any(f.severity in ("critical", "high") for f in findings) else 0

        if args.cmd == "wheel":
            arc = Path(args.archive).resolve()
            if not arc.is_file():
                _write_stderr(f"error: archive not found: {arc}")
                return 2
            low = arc.name.lower()
            if low.endswith(".whl"):
                findings = scan_wheel(arc)
            elif low.endswith(SDIST_EXTS):
                findings = scan_sdist(arc)
            else:
                _write_stderr(f"error: unsupported archive format (expected .whl or .tar.gz/.tgz): {arc.name}")
                return 2
            findings.sort(key=lambda f: (SEV_RANK.get(f.severity, 9), f.path, f.title))
            out_text = _format_findings(findings, args.format)
            if args.out:
                _write_out_file(args.out, out_text)
            else:
                _write_stdout(out_text)
            return 1 if any(f.severity in ("critical", "high") for f in findings) else 0

        if args.cmd in ("quarantine", "restore", "allowlist"):
            root = Path(args.root).resolve()
            if not root.is_dir():
                _write_stderr(f"error: not a directory: {root}")
                return 2
            if args.cmd == "quarantine":
                res = quarantine_file(root, args.target_file, args.reason)
            elif args.cmd == "restore":
                res = restore_file(root, args.qid)
            else:
                res = {"path": args.target_file, **allowlist_path(root, args.target_file, args.sha256)}
            _write_stdout(json.dumps(res, indent=2) + "\n")
            return 0

        if args.cmd == "ui":
            # Imported lazily so plain `scan` never loads the HTTP stack.
            from cloneaudit.server import run_server

            if not (0 <= args.port <= 65535):
                _write_stderr(f"error: port must be between 0 and 65535: {args.port}")
                return 2
            root = Path(args.path).resolve()
            if not root.is_dir():
                _write_stderr(f"error: not a directory: {root}")
                return 2
            run_server(root, host=args.host, port=args.port, readonly=args.readonly)
            return 0
    # e.g. `cloneaudit scan | head` - not an error worth shouting about.
    except BrokenPipeError:
        return 0
    except (QuarantineError, ValueError, OSError) as err:
        _write_stderr(f"error: {err}")
        return 2
    except KeyboardInterrupt:
        return 130
    return 0
