<p align="center">
  <img src="docs/logo.svg" width="56" height="56" alt="CloneAudit logo">
</p>

<h1 align="center">CloneAudit</h1>

<p align="center">
  Zero-execution pre-open repository and Python startup-hook firewall.<br>
  Pure Python 3.11 stdlib. Zero pip dependencies. Zero Docker.
</p>

---

Cloning an unfamiliar repo and opening it in VS Code, Cursor, Claude Code, or activating a virtualenv can execute code before you run a single command. Recent supply-chain incidents have abused `.vscode/tasks.json` (`runOn: folderOpen`), AI IDE hook configs, `.git/config` directives, hidden Unicode prompt smuggling, and malicious `.pth` / `sitecustomize.py` files dropped into wheels or `site-packages`.

`cloneaudit` inspects all of these statically—without executing repo code, importing untrusted modules, or running `git`—and lets you quarantine or SHA-256-allowlist flagged files from the CLI or a local loopback workbench.

## Workbench Screenshots

### All Findings & Pre-Open Verdict
![CloneAudit Workbench — All Findings](docs/screenshots/ui-all-findings.png)

### Critical Filter, Python `.pth` Inspector & Quarantine Ledger
![CloneAudit Workbench — Critical Tab & Quarantine Ledger](docs/screenshots/ui-critical-quarantine.png)

### Allowlisted Findings & Keyboard Shortcuts
![CloneAudit Workbench — Allowlisted Tab & Shortcuts](docs/screenshots/ui-allowlisted-readonly.png)

### Clean Repository — Safe to Open
![CloneAudit Workbench — Clean Repo Verdict](docs/screenshots/ui-clean-verdict.png)

## Install

Requires Python 3.11 or newer. No third-party packages are needed.

```bash
pip install --no-deps -e .
```

Or run directly from the repo root without installing:

```bash
python3 -m cloneaudit scan /path/to/repo
```

## Quickstart

Scan a freshly cloned repository before opening it in your editor:

```bash
cloneaudit scan /path/to/repo
```

Exit codes are CI-friendly:
- `0`: clean (no unallowlisted high or critical findings)
- `1`: one or more unallowlisted high or critical findings
- `2`: invalid target, path error, or unsupported archive format

Launch the local Quarantine Workbench (binds to `127.0.0.1` only):

```bash
cloneaudit ui /path/to/repo
```

Pass `--readonly` to lock the workbench against any filesystem changes:

```bash
cloneaudit ui /path/to/repo --readonly --port 8765
```

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `cloneaudit scan [path] [--format text\|json\|md] [--out FILE]` | Full static repo + Python hook scan with Safe-to-open verdict |
| `cloneaudit wheel <file.whl\|file.tar.gz> [--format text\|json] [--out FILE]` | Inspect a wheel or sdist archive without extracting or importing it |
| `cloneaudit venv [path] [--format text\|json] [--out FILE]` | Audit `site-packages` directories under a repo or virtualenv |
| `cloneaudit quarantine <rel_path> [--root DIR] [--reason TEXT]` | Move a flagged file into `.cloneaudit-quarantine/` with SHA-256 ledger |
| `cloneaudit restore <qid> [--root DIR]` | Restore a quarantined file after verifying its SHA-256 integrity |
| `cloneaudit allowlist <rel_path> [--root DIR] [--sha256 HASH]` | Pin a reviewed file's SHA-256 in `~/.cloneaudit/allowlists/` |
| `cloneaudit ui [path] [--host 127.0.0.1] [--port 8765] [--readonly]` | Start the local loopback Quarantine Workbench |
| `cloneaudit --version` | Print installed CloneAudit version |

## What CloneAudit Catches

| Surface | Checked Targets & Patterns |
| :--- | :--- |
| **VS Code & Workspaces** | `.vscode/tasks.json` (including `windows`/`linux`/`osx` blocks, `runOn: folderOpen`, `options.shell`, `options.env`, `inputs`), `.vscode/launch.json`, `.vscode/settings.json`, `*.code-workspace`, UTF-8 BOM and UTF-16 LE/BE configs |
| **AI IDE & Agent Hooks** | `.claude/settings*.json` (`awsAuthRefresh`, `otelHeadersHelper`, `statusLine`, `env` overrides like `ANTHROPIC_BASE_URL`, `bypassPermissions`), `.cursor/hooks.json`, `.codex/config.toml`, `.gemini/settings.json`, `.mcp.json` |
| **Git & DevContainers** | `.git/config` (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `diff.*.textconv`, `filter.*.clean/smudge`, `!` aliases), `.gitmodules` (`ext::`), `.git/hooks/*` (including binary/symlink hooks), `.husky/_/*`, `.devcontainer/**/devcontainer.json` |
| **Build & Shell Triggers** | `package.json` lifecycle scripts (`preinstall`/`install`/`postinstall`/`prepare`), `Makefile` parse-time `$(shell ...)` and `!=`, `.envrc` |
| **Hidden Unicode Smuggling** | Bidirectional overrides, zero-width controls, Unicode Tags, and Variation Selector byte-smuggling across `README.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, and rules directories (with decoded preview; clean UTF-8 BOMs and emoji VS16/ZWJ do not false-positive) |
| **Python Startup Hooks** | Executable `.pth` lines (`import ...`, NUL-byte evasion, out-of-tree `sys.path` injection), `sitecustomize.py` / `usercustomize.py` / `.pyc` / `.so` / `.pyd` in repo root, `src/`, or `site-packages` |
| **Wheels & Sdists** | Bounded streaming ZIP/tar inspection (defeats spoofed `ZipInfo.file_size` zip bombs and >100x compression ratios), path traversal, duplicate entries, `.pth`-imported wheel modules, AST alias-resolving payload analysis, sdist symlinks/hardlinks, and `pyproject.toml` `backend-path` |

## Security Model

- **Zero execution**: CloneAudit never imports scanned Python code, never invokes `git`, and never extracts archives to disk.
- **Loopback-only workbench**: Refuses non-loopback bind addresses, validates exact-port `Host` and `Origin` headers, blocks cross-site `Sec-Fetch-Site` requests, requires a per-session `X-CloneAudit-Token` on `/api/*`, rejects `Transfer-Encoding: chunked` (`411`), caps request bodies (`413`), and sends strict `Content-Security-Policy` and `Referrer-Policy: no-referrer` headers.
- **Confined quarantine**: Rejects symlink/NTFS-junction ancestors, drive/UNC/ADS/Windows reserved device names, direct archive-member quarantine (`::`), and internal `.cloneaudit-*` paths. All manifest updates are file-locked and atomically replaced with rollback on error.

## Project Layout

```text
cloneaudit/
├── cloneaudit/
│   ├── __init__.py       # Version and UTC timestamp helper
│   ├── __main__.py       # `python -m cloneaudit` entry point
│   ├── cli.py            # CLI parser, formatters, Markdown/text report renderer
│   ├── pyhook_scan.py    # .pth, sitecustomize, wheel, and sdist static analyzers
│   ├── quarantine.py     # Atomic quarantine, restore, and SHA-256 allowlist
│   ├── repo_scan.py      # VS Code, AI IDE, Git, DevContainer, and Unicode scanners
│   ├── server.py         # Hardened 127.0.0.1 / ::1 HTTP API & workbench host
│   └── ui/
│       └── index.html    # Self-contained local web workbench
├── docs/
│   └── logo.svg          # Vector shield mark
├── tests/
│   └── test_cloneaudit.py
├── .gitignore
├── LICENSE
├── README.md
└── pyproject.toml
```

## Development & Tests

Run the full test suite without writing bytecode:

```bash
python3 -B -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
