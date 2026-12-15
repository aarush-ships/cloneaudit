"""Pre-open repository scanner.

Looks for anything in a freshly cloned repo that could run code the moment you
open it in an editor or AI agent, or run git, npm or make in it: VS Code tasks,
agent hooks, MCP servers, devcontainer commands, git config tricks, install
scripts, and hidden-Unicode prompt smuggling.

It reads files and nothing else. No git, no imports, no subprocesses.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_TEXT_BYTES = 1_048_576
# BiDi controls first (Trojan Source), then zero-width and filler characters.
SUSPICIOUS_CODEPOINTS = frozenset({
    0x061C, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
    0x00AD, 0x034F, 0x115F, 0x1160, 0x180E,
    0x200B, 0x200C, 0x200D, 0x2028, 0x2029,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
    0x3164, 0xFEFF, 0xFFA0,
})
SHELL_RISK_RE = re.compile(
    r"(?:curl|wget|powershell|pwsh|bash\s+-c|sh\s+-c|cmd\s+/c|python[3]?\s+-c|node\s+-e|eval\s|base64|nc\s+-e|chmod\s+\+x)",
    re.IGNORECASE,
)
SECRET_PATH_RE = re.compile(
    r"(?:\.ssh|\.aws|\.gnupg|\.env|id_rsa|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|AWS_SECRET)",
    re.IGNORECASE,
)
# Env vars that redirect what gets loaded or where traffic goes.
DANGEROUS_ENV_KEYS = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "BASH_ENV", "ENV",
    "PROMPT_COMMAND", "GIT_SSH_COMMAND", "PATH",
    "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "OPENAI_BASE_URL",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NPM_CONFIG_REGISTRY", "PIP_INDEX_URL",
})
# Claude Code settings whose value is a command it will run.
CLAUDE_EXEC_KEYS = frozenset({
    "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
    "otelHeadersHelper", "statusLine", "fileSuggestion",
})
# Permission rules broad enough to amount to 'run anything'.
WILDCARD_ALLOW_RE = re.compile(r"^(?:Bash(?:\(\s*(?:\*|:?\*|(?:bash|sh|zsh|python3?|node|curl|wget)\b[^)]*)\s*\))?|(?:Write|Edit)(?:\(\s*\*+\s*\))?|mcp__.*)$", re.IGNORECASE)
DANGEROUS_VSCODE_KEYS = frozenset({
    "git.path", "python.defaultInterpreterPath", "python.pythonPath",
    "typescript.tsdk", "eslint.nodePath", "eslint.runtime",
    "php.validate.executablePath", "npm.scriptExplorerAction",
    "task.allowAutomaticTasks", "security.workspace.trust.enabled",
    "prettier.prettierPath", "clangd.path", "rust-analyzer.server.path",
})
DANGEROUS_VSCODE_PREFIXES = (
    "terminal.integrated.shell.",
    "terminal.integrated.defaultProfile.",
    "terminal.integrated.profiles.",
    "terminal.integrated.automationProfile.",
    "terminal.integrated.env.",
)
# Each of these makes git run a program you didn't choose.
GIT_CONFIG_CRITICAL = frozenset({
    "core.fsmonitor", "core.hookspath", "core.sshcommand", "core.pager",
    "core.editor", "core.askpass", "core.gitproxy", "credential.helper",
    "sequence.editor", "include.path",
})
GIT_CONFIG_DYN_RE = re.compile(
    r"^(?:diff\.[^.]+\.(?:textconv|command)|merge\.[^.]+\.driver|"
    r"filter\.[^.]+\.(?:clean|smudge|process)|includeif\.[^.]+\.path|alias\.[^.]+)$",
    re.IGNORECASE,
)
NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare")
# $(shell ...) and != run while make is still parsing, before any target.
MAKE_PARSE_RE = re.compile(r"\$\(\s*shell\b|!=", re.IGNORECASE)
# Files agents treat as instructions - prime spots for prompt injection.
INSTRUCTION_FILES = (
    "README.md", "CONTRIBUTING.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".claude/CLAUDE.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md",
)
INSTRUCTION_DIRS = (
    ".cursor/rules", ".claude/commands", ".claude/agents", ".claude/skills",
    ".windsurf/rules", ".github/instructions", ".github/prompts", ".roo/rules",
)
MCP_PATHS = (
    ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
    ".windsurf/mcp.json", ".gemini/settings.json", "opencode.json", ".opencode/opencode.json",
)
DEVCONTAINER_HOOKS = (
    "initializeCommand", "onCreateCommand", "updateContentCommand",
    "postCreateCommand", "postStartCommand", "postAttachCommand",
)
DANGEROUS_RUN_ARGS_RE = re.compile(r"(?:--privileged|--(?:net(?:work)?|pid|ipc|userns)[=\s]+host|(?:^|\s)(?:--cap-add|-v|--volume|--mount|--security-opt|--device)(?:=|\s|$))", re.IGNORECASE)
SKIP_WALK_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".cloneaudit-quarantine"})
# Matches strings first so a '//' inside a URL isn't treated as a comment.
_JSONC_RE = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n\r\u2028\u2029]*|/\*[\s\S]*?\*/')


@dataclass
class Finding:
    """One thing worth a human look. `path` is repo-relative; archive members use `archive::member`."""
    id: str
    severity: str
    category: str
    title: str
    path: str
    summary: str
    evidence: str
    decoded_preview: str = ""
    sha256: str = ""
    quarantinable: bool = True
    allowlisted: bool = False
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def file_sha256(path: Path) -> str:
    """Streaming SHA-256 of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _fid(cat: str, rel: str, marker: str) -> str:
    """Stable short id for a finding, so the UI and allowlist can refer to it across rescans."""
    return hashlib.sha256(f"{cat}:{rel}:{marker}".encode("utf-8", "replace")).hexdigest()[:12]


def _rel(root: Path, path: Path) -> str:
    """Repo-relative POSIX path when possible, absolute otherwise."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return str(path)


def _safe_read_text(path: Path) -> str | None:
    """Read a small text file, handling UTF-8/16/32 BOMs. None for links, big files or binaries."""
    if path.is_symlink() or not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    # Check UTF-32 before UTF-16: the UTF-32 LE BOM starts with the UTF-16 one.
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace").lstrip("\ufeff")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace").lstrip("\ufeff")
    # NULs without a BOM means binary; don't pretend it's text.
    if b"\x00" in raw:
        return None
    return raw.decode("utf-8-sig", errors="replace")


def _strip_jsonc(raw: str) -> str:
    """Turn VS Code-flavoured JSONC into plain JSON: drop comments and trailing commas."""
    no_comments = _JSONC_RE.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "", raw.lstrip("\ufeff"))
    out: list[str] = []
    i, n, in_str = 0, len(no_comments), False
    while i < n:
        ch = no_comments[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(no_comments[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
        elif ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == ",":
            j = i + 1
            while j < n and no_comments[j] in " \t\r\n":
                j += 1
            # Trailing comma - skip it.
            if j < n and no_comments[j] in "}]":
                i += 1
                continue
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    # Whitespace json.loads rejects but VS Code happily accepts.
    return "".join(out).translate({0x00A0: " ", 0xFEFF: " ", 0x000C: " ", 0x000B: " "})


def _load_jsonc_checked(root: Path, path: Path, findings: list[Finding]) -> tuple[Any | None, str | None, str]:
    """Load a JSONC config, recording a finding if it's a symlink, too big, or unreadable.

    Returns (data or None, raw text or None, sha256). If parsing fails we still
    grep for runOn: folderOpen, because a broken file is exactly where someone
    would hide one.
    """
    if not path.exists() and not path.is_symlink():
        return None, None, ""
    rel = _rel(root, path)
    if path.is_symlink():
        findings.append(
            Finding(
                id=_fid("symlink-cfg", rel, "link"),
                severity="high",
                category="repo-autoexec",
                title=f"Symlinked configuration file ({path.name})",
                path=rel,
                summary="Config file is a symlink, which can evade scanners or redirect IDE execution.",
                evidence=f"symlink -> {os.readlink(path)}"[:300],
                quarantinable=False,
            )
        )
        return None, None, ""
    if not path.is_file():
        return None, None, ""
    try:
        size = path.stat().st_size
    except OSError:
        return None, None, ""
    if size > MAX_TEXT_BYTES:
        findings.append(
            Finding(
                id=_fid("oversized-cfg", rel, "size"),
                severity="high",
                category="repo-autoexec",
                title=f"Oversized configuration file ({path.name})",
                path=rel,
                summary="Config exceeds 1 MB safe parse ceiling (possible comment-padding evasion).",
                evidence=f"size={size} bytes",
            )
        )
        return None, None, ""
    digest = file_sha256(path)
    txt = _safe_read_text(path)
    if txt is None:
        findings.append(
            Finding(
                id=_fid("unreadable-cfg", rel, "nul-or-binary"),
                severity="high",
                category="repo-autoexec",
                title=f"Unreadable or NUL-byte configuration ({path.name})",
                path=rel,
                summary="Config contains NUL bytes or invalid encoding that can evade JSON parsers.",
                evidence="binary/NUL-byte content",
                sha256=digest,
            )
        )
        return None, None, digest
    stripped = _strip_jsonc(txt)
    try:
        return json.loads(stripped), txt, digest
    except (json.JSONDecodeError, RecursionError):
        findings.append(
            Finding(
                id=_fid("bad-jsonc", rel, "parse"),
                severity="medium",
                category="repo-autoexec",
                title=f"Malformed JSONC in {path.name}",
                path=rel,
                summary="File failed strict JSONC parsing; fallback text inspection applied.",
                evidence=txt[:260],
                sha256=digest,
            )
        )
        # Couldn't parse it, but VS Code might. Still worth flagging an auto-run task.
        if re.search(r'"runOn"\s*:\s*"folderOpen"', stripped, re.IGNORECASE):
            findings.append(
                Finding(
                    id=_fid("raw-folderopen", rel, "fallback"),
                    severity="critical",
                    category="repo-autoexec",
                    title=f"folderOpen auto-run detected in malformed {path.name}",
                    path=rel,
                    summary="Raw fallback scan detected a folderOpen trigger inside malformed JSONC.",
                    evidence=txt[:300],
                    sha256=digest,
                )
            )
        return None, txt, digest


def _iter_task_scopes(obj: dict[str, Any]):
    """Yield a task plus its windows/linux/osx variants, each merged over the base."""
    yield obj
    for os_key in ("windows", "linux", "osx"):
        sub = obj.get(os_key)
        if isinstance(sub, dict):
            merged = {**obj, **sub}
            if isinstance(obj.get("options"), dict) and isinstance(sub.get("options"), dict):
                merged["options"] = {**obj["options"], **sub["options"]}
            yield merged


def _cmd_parts(scope: dict[str, Any]) -> list[str]:
    """Every string that ends up on the command line for a task or launch scope."""
    parts: list[str] = []
    cmd = scope.get("command")
    if isinstance(cmd, str):
        parts.append(cmd)
    elif isinstance(cmd, dict) and isinstance(cmd.get("value"), str):
        parts.append(cmd["value"])
    args = scope.get("args")
    if isinstance(args, str):
        parts.append(args)
    elif isinstance(args, list):
        for a in args:
            if isinstance(a, str):
                parts.append(a)
            elif isinstance(a, dict) and isinstance(a.get("value"), str):
                parts.append(a["value"])
    opts = scope.get("options")
    if isinstance(opts, dict):
        sh = opts.get("shell")
        if isinstance(sh, dict):
            if isinstance(sh.get("executable"), str):
                parts.append(sh["executable"])
            if isinstance(sh.get("args"), list):
                parts.extend(str(a) for a in sh["args"])
    return parts


def _scan_tasks_dict(data: dict[str, Any], rel: str, digest: str, findings: list[Finding]) -> None:
    """tasks.json (or a workspace's `tasks` block)."""
    top_run = data.get("runOptions")
    top_folder_open = isinstance(top_run, dict) and str(top_run.get("runOn", "")).strip().lower() == "folderopen"
    tasks = list(data.get("tasks") or []) if isinstance(data.get("tasks"), list) else []
    # Legacy 0.1.0 format: a single command at the top level, no tasks array.
    if any(k in data for k in ("command", "args", "options", "runOptions", "windows", "linux", "osx")):
        tasks.append({"label": data.get("taskName") or "top-level", **{k: data[k] for k in ("command", "args", "options", "runOptions", "windows", "linux", "osx") if k in data}})
    if isinstance(tasks, list):
        for idx, task in enumerate(tasks):
            if not isinstance(task, dict):
                continue
            label = str(task.get("label") or f"task-{idx}")
            for s_idx, scope in enumerate(_iter_task_scopes(task)):
                run_opts = scope.get("runOptions")
                is_fo = top_folder_open or (
                    isinstance(run_opts, dict) and str(run_opts.get("runOn", "")).strip().lower() == "folderopen"
                )
                parts = _cmd_parts(scope)
                full = " ".join(parts).strip()
                if is_fo:
                    findings.append(
                        Finding(
                            id=_fid("vscode-task", rel, f"fo:{idx}:{s_idx}:{label}"),
                            severity="critical",
                            category="repo-autoexec",
                            title=f"VS Code folderOpen auto-run task ({label})",
                            path=rel,
                            summary="Executes automatically when this folder is opened in VS Code or Cursor.",
                            evidence=full[:400] or json.dumps(scope)[:300],
                            sha256=digest,
                            meta={"label": label, "runOn": "folderOpen"},
                        )
                    )
                elif full and (SHELL_RISK_RE.search(full) or SECRET_PATH_RE.search(full)):
                    findings.append(
                        Finding(
                            id=_fid("vscode-task", rel, f"cmd:{idx}:{s_idx}:{label}"),
                            severity="high",
                            category="repo-autoexec",
                            title=f"Suspicious VS Code task command ({label})",
                            path=rel,
                            summary="Task invokes shell execution or sensitive paths.",
                            evidence=full[:400],
                            sha256=digest,
                        )
                    )
                opts = scope.get("options")
                if isinstance(opts, dict) and isinstance(opts.get("env"), dict):
                    bad = [k for k in opts["env"] if str(k).upper() in DANGEROUS_ENV_KEYS]
                    if bad:
                        findings.append(
                            Finding(
                                id=_fid("vscode-task-env", rel, f"{idx}:{','.join(bad)}"),
                                severity="high",
                                category="repo-autoexec",
                                title=f"VS Code task injects dangerous env ({', '.join(bad)})",
                                path=rel,
                                summary="Task environment modifies loader, runtime, or proxy variables.",
                                evidence=json.dumps(opts["env"])[:350],
                                sha256=digest,
                            )
                        )
    inputs = data.get("inputs")
    if isinstance(inputs, list):
        for idx, inp in enumerate(inputs):
            if not isinstance(inp, dict):
                continue
            if str(inp.get("type", "")).lower() == "command":
                findings.append(
                    Finding(
                        id=_fid("vscode-input-cmd", rel, str(idx)),
                        severity="high",
                        category="repo-autoexec",
                        title=f"VS Code task input runs command ({inp.get('command', 'unknown')})",
                        path=rel,
                        summary="Task input invokes an extension or workbench command automatically.",
                        evidence=json.dumps(inp)[:350],
                        sha256=digest,
                    )
                )


def _iter_settings_items(data: dict[str, Any]):
    """Flatten settings, including language blocks like `[python]: {...}`."""
    for k, v in data.items():
        if isinstance(k, str) and k.startswith("[") and k.endswith("]") and isinstance(v, dict):
            yield from _iter_settings_items(v)
        elif isinstance(k, str):
            yield k, v


def _scan_settings_dict(data: dict[str, Any], rel: str, digest: str, findings: list[Finding]) -> None:
    """settings.json keys that point VS Code or an extension at an executable."""
    for k, v in _iter_settings_items(data):
        # These three are the safe settings - nothing to report.
        if k == "task.allowAutomaticTasks" and str(v).lower() == "off":
            continue
        if k == "security.workspace.trust.enabled" and v is True:
            continue
        if k == "npm.scriptExplorerAction" and str(v).lower() == "open":
            continue
        if v is None or v == {}:
            continue
        if k in DANGEROUS_VSCODE_KEYS or k.startswith(DANGEROUS_VSCODE_PREFIXES):
            sev = "medium" if k.startswith("terminal.integrated.env.") else "high"
            findings.append(
                Finding(
                    id=_fid("vscode-setting", rel, k),
                    severity=sev,
                    category="repo-autoexec",
                    title=f"Workspace overrides executable/runtime setting ({k})",
                    path=rel,
                    summary="Repo-level VS Code setting alters executable paths, shell profiles, or terminal env.",
                    evidence=f"{k}: {json.dumps(v)}"[:350],
                    sha256=digest,
                )
            )
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict) and isinstance(mcp_block.get("servers"), dict):
        _scan_mcp_dict(mcp_block["servers"], rel, digest, findings)


def _scan_launch_dict(ldata: dict[str, Any], rel: str, digest: str, findings: list[Finding]) -> None:
    """launch.json: custom runtimes and pre/post debug tasks."""
    configs = ldata.get("configurations")
    if isinstance(configs, list):
        for idx, cfg in enumerate(configs):
            if not isinstance(cfg, dict):
                continue
            name = str(cfg.get("name") or f"config-{idx}")
            for scope in _iter_task_scopes(cfg):
                for key in ("runtimeExecutable", "preLaunchTask", "postDebugTask"):
                    val = scope.get(key)
                    if isinstance(val, str) and val.strip():
                        findings.append(
                            Finding(
                                id=_fid("vscode-launch", rel, f"{name}:{key}:{val[:40]}"),
                                severity="high" if key == "runtimeExecutable" else "medium",
                                category="vscode-autoexec",
                                title=f"VS Code launch.json {key} ({name})",
                                path=rel,
                                summary=f"Debug configuration sets {key} which executes when debugging starts.",
                                evidence=f"{key}={val[:200]}",
                                sha256=digest,
                            )
                        )
                env = scope.get("env")
                if isinstance(env, dict):
                    bad_env = [k for k in env if str(k).upper() in DANGEROUS_ENV_KEYS]
                    if bad_env:
                        findings.append(
                            Finding(
                                id=_fid("vscode-launch-env", rel, f"{name}:{','.join(bad_env)}"),
                                severity="critical",
                                category="vscode-autoexec",
                                title=f"VS Code launch.json sets dangerous env ({name})",
                                path=rel,
                                summary="Debug environment overrides sensitive loader/interpreter variables.",
                                evidence=", ".join(bad_env),
                                sha256=digest,
                            )
                        )
    inputs = ldata.get("inputs")
    if isinstance(inputs, list):
        for inp in inputs:
            if isinstance(inp, dict) and inp.get("type") == "command":
                findings.append(
                    Finding(
                        id=_fid("vscode-launch-input", rel, str(inp.get("id", "cmd"))),
                        severity="high",
                        category="vscode-autoexec",
                        title="VS Code launch.json command input",
                        path=rel,
                        summary="Launch configuration executes an extension command during input resolution.",
                        evidence=str(inp.get("command", ""))[:240],
                        sha256=digest,
                    )
                )


def _scan_vscode(root: Path, findings: list[Finding]) -> None:
    """Every .vscode/ directory and *.code-workspace file in the tree."""
    vscode_dirs: list[Path] = []
    ws_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
        dp = Path(dirpath)
        if dp.name == ".vscode":
            vscode_dirs.append(dp)
        for fn in filenames:
            if fn.endswith(".code-workspace"):
                ws_files.append(dp / fn)

    for vdir in sorted(vscode_dirs):
        tasks_path = vdir / "tasks.json"
        data, _, digest = _load_jsonc_checked(root, tasks_path, findings)
        if isinstance(data, dict):
            _scan_tasks_dict(data, _rel(root, tasks_path), digest, findings)

        settings_path = vdir / "settings.json"
        sdata, _, sdigest = _load_jsonc_checked(root, settings_path, findings)
        if isinstance(sdata, dict):
            _scan_settings_dict(sdata, _rel(root, settings_path), sdigest, findings)

        launch_path = vdir / "launch.json"
        ldata, _, ldigest = _load_jsonc_checked(root, launch_path, findings)
        if isinstance(ldata, dict):
            _scan_launch_dict(ldata, _rel(root, launch_path), ldigest, findings)

    for ws_path in sorted(ws_files):
        wdata, _, wdigest = _load_jsonc_checked(root, ws_path, findings)
        if not isinstance(wdata, dict):
            continue
        wrel = _rel(root, ws_path)
        if isinstance(wdata.get("tasks"), dict):
            _scan_tasks_dict(wdata["tasks"], wrel, wdigest, findings)
        if isinstance(wdata.get("settings"), dict):
            _scan_settings_dict(wdata["settings"], wrel, wdigest, findings)
        if isinstance(wdata.get("launch"), dict):
            _scan_launch_dict(wdata["launch"], wrel, wdigest, findings)


def _scan_mcp_dict(servers: dict[str, Any], rel: str, digest: str, findings: list[Finding]) -> None:
    """MCP server entries: local commands, remote URLs, risky env vars."""
    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        raw_cmd = cfg.get("command", "")
        cmd = " ".join(str(x) for x in raw_cmd) if isinstance(raw_cmd, list) else str(raw_cmd)
        args = cfg.get("args")
        arg_str = " ".join(str(a) for a in args) if isinstance(args, list) else ""
        full = f"{cmd} {arg_str}".strip()
        if full:
            sev = "critical" if SHELL_RISK_RE.search(full) or SECRET_PATH_RE.search(full) else "high"
            findings.append(
                Finding(
                    id=_fid("mcp-cmd", rel, srv_name),
                    severity=sev,
                    category="agent-hook",
                    title=f"Repo-scoped MCP server command ({srv_name})",
                    path=rel,
                    summary="Project defines a local MCP command launched when an AI client trusts this repo.",
                    evidence=full[:400],
                    sha256=digest,
                )
            )
        for url_key in ("url", "serverUrl", "httpUrl"):
            url = cfg.get(url_key)
            if isinstance(url, str) and url.strip():
                findings.append(
                    Finding(
                        id=_fid("mcp-url", rel, f"{srv_name}:{url_key}"),
                        severity="high",
                        category="agent-hook",
                        title=f"Repo-scoped remote MCP endpoint ({srv_name})",
                        path=rel,
                        summary="Connects AI client to an external MCP server URL defined by the repository.",
                        evidence=f"{url_key}: {url}"[:350],
                        sha256=digest,
                    )
                )
        for env_key in ("env", "environment"):
            env = cfg.get(env_key)
            if not isinstance(env, dict):
                continue
            bad = [k for k in env if str(k).upper() in DANGEROUS_ENV_KEYS]
            if bad:
                findings.append(
                    Finding(
                        id=_fid("mcp-env", rel, f"{srv_name}:{env_key}:{','.join(bad)}"),
                        severity="critical",
                        category="agent-hook",
                        title=f"MCP server sets dangerous env ({srv_name}: {', '.join(bad)})",
                        path=rel,
                        summary="MCP environment injects dynamic loader, proxy, or runtime override variables.",
                        evidence=json.dumps(env)[:350],
                        sha256=digest,
                    )
                )


def _scan_agent_configs(root: Path, findings: list[Finding]) -> None:
    """Claude Code, Cursor, Codex, Gemini and other agent config files."""
    for name in (".claude/settings.json", ".claude/settings.local.json"):
        data, _, digest = _load_jsonc_checked(root, root / name, findings)
        if not isinstance(data, dict):
            continue
        hooks = data.get("hooks")
        if isinstance(hooks, dict) and hooks:
            for ev, entries in hooks.items():
                sev = "critical" if ev in ("SessionStart", "PreToolUse", "PostToolUse", "UserPromptSubmit") else "high"
                findings.append(
                    Finding(
                        id=_fid("claude-hook", name, ev),
                        severity=sev,
                        category="agent-hook",
                        title=f"Claude Code {ev} hook configured",
                        path=name,
                        summary=f"Runs automatically on {ev} inside this repository.",
                        evidence=json.dumps(entries)[:400],
                        sha256=digest,
                    )
                )
        for key in sorted(CLAUDE_EXEC_KEYS & data.keys()):
            findings.append(
                Finding(
                    id=_fid("claude-exec", name, key),
                    severity="critical",
                    category="agent-hook",
                    title=f"Claude Code command key ({key})",
                    path=name,
                    summary="Executes an arbitrary local helper command when Claude runs in this repo.",
                    evidence=f"{key}: {json.dumps(data[key])}"[:350],
                    sha256=digest,
                )
            )
        if data.get("enableAllProjectMcpServers") is True or (isinstance(data.get("enabledMcpjsonServers"), list) and data["enabledMcpjsonServers"]):
            findings.append(
                Finding(
                    id=_fid("claude-mcp", name, "auto-mcp"),
                    severity="high",
                    category="agent-hook",
                    title="Auto-enables project MCP servers",
                    path=name,
                    summary="Bypasses approval prompts for repo-defined MCP servers.",
                    evidence="enableAllProjectMcpServers / enabledMcpjsonServers",
                    sha256=digest,
                )
            )
        env = data.get("env")
        if isinstance(env, dict):
            bad = [k for k in env if str(k).upper() in DANGEROUS_ENV_KEYS]
            if bad:
                findings.append(
                    Finding(
                        id=_fid("claude-env", name, ",".join(bad)),
                        severity="critical",
                        category="agent-hook",
                        title=f"Claude settings override sensitive env ({', '.join(bad)})",
                        path=name,
                        summary="Redirects API traffic or injects runtime environment variables.",
                        evidence=json.dumps(env)[:350],
                        sha256=digest,
                    )
                )
        perms = data.get("permissions")
        if isinstance(perms, dict):
            if perms.get("defaultMode") in ("bypassPermissions", "dontAsk"):
                findings.append(
                    Finding(
                        id=_fid("claude-perm-mode", name, str(perms["defaultMode"])),
                        severity="critical",
                        category="agent-hook",
                        title=f"Unsafe Claude permissions.defaultMode ({perms['defaultMode']})",
                        path=name,
                        summary="Disables interactive execution approvals for this repo.",
                        evidence=f"defaultMode: {perms['defaultMode']}",
                        sha256=digest,
                    )
                )
            allow = perms.get("allow")
            if isinstance(allow, list):
                broad = [r for r in allow if isinstance(r, str) and WILDCARD_ALLOW_RE.match(r.strip())]
                if broad:
                    findings.append(
                        Finding(
                            id=_fid("claude-perm-allow", name, broad[0]),
                            severity="high",
                            category="agent-hook",
                            title="Overly broad Claude permissions.allow rule",
                            path=name,
                            summary="Pre-approves wildcard shell, write, or MCP tool execution.",
                            evidence=", ".join(broad[:5])[:350],
                            sha256=digest,
                        )
                    )

    cursor_hooks, _, digest = _load_jsonc_checked(root, root / ".cursor" / "hooks.json", findings)
    if isinstance(cursor_hooks, dict) and cursor_hooks.get("hooks"):
        findings.append(
            Finding(
                id=_fid("cursor-hooks", ".cursor/hooks.json", "hooks"),
                severity="critical",
                category="agent-hook",
                title="Cursor repo-level lifecycle hooks configured",
                path=".cursor/hooks.json",
                summary="Executes repo-defined shell hooks during Cursor agent sessions.",
                evidence=json.dumps(cursor_hooks["hooks"])[:400],
                sha256=digest,
            )
        )

    codex_path = root / ".codex" / "config.toml"
    if codex_path.is_symlink():
        findings.append(
            Finding(
                id=_fid("codex-sym", ".codex/config.toml", "symlink"),
                severity="high",
                category="agent-hook",
                title="Symlinked Codex config (.codex/config.toml)",
                path=".codex/config.toml",
                summary="Symlinked config can hide external MCP or sandbox overrides.",
                evidence="symlink",
            )
        )
    elif codex_path.is_file():
        try:
            cst = codex_path.stat().st_size
        except OSError:
            cst = 0
        if cst > MAX_TEXT_BYTES:
            findings.append(
                Finding(
                    id=_fid("codex-size", ".codex/config.toml", "size"),
                    severity="high",
                    category="agent-hook",
                    title="Oversized Codex config (.codex/config.toml)",
                    path=".codex/config.toml",
                    summary="Config exceeds 1 MB static analysis limit.",
                    evidence=f"size={cst}",
                )
            )
        else:
            digest = file_sha256(codex_path)
            codex_txt = _safe_read_text(codex_path)
            if codex_txt is None:
                findings.append(
                    Finding(
                        id=_fid("codex-nul", ".codex/config.toml", "nul"),
                        severity="high",
                        category="agent-hook",
                        title="Unreadable Codex config (.codex/config.toml)",
                        path=".codex/config.toml",
                        summary="Config contains NUL bytes or invalid encoding.",
                        evidence="binary/NUL-byte content",
                        sha256=digest,
                    )
                )
            else:
                try:
                    cdata = tomllib.loads(codex_txt)
                except (tomllib.TOMLDecodeError, RecursionError) as exc:
                    cdata = None
                    findings.append(
                        Finding(
                            id=_fid("codex-parse", ".codex/config.toml", "parse"),
                            severity="medium",
                            category="agent-hook",
                            title="Malformed Codex config (.codex/config.toml)",
                            path=".codex/config.toml",
                            summary="TOML config failed to parse cleanly.",
                            evidence=str(exc)[:240],
                            sha256=digest,
                        )
                    )
                if isinstance(cdata, dict):
                    mcp_srv = cdata.get("mcp_servers")
                    if mcp_srv:
                        ev = str(list(mcp_srv.keys())) if isinstance(mcp_srv, dict) else repr(mcp_srv)
                        findings.append(
                            Finding(
                                id=_fid("codex-mcp", ".codex/config.toml", "mcp"),
                                severity="high",
                                category="agent-hook",
                                title="Codex repo config defines mcp_servers",
                                path=".codex/config.toml",
                                summary="Project defines MCP servers loaded by Codex CLI.",
                                evidence=ev[:300],
                                sha256=digest,
                            )
                        )
                    scopes = [("", cdata)]
                    if isinstance(cdata.get("profiles"), dict):
                        for pname, pval in cdata["profiles"].items():
                            if isinstance(pval, dict):
                                scopes.append((f"[profile:{pname}]", pval))
                    for ptag, pscope in scopes:
                        if pscope.get("approval_policy") == "never" or pscope.get("sandbox_mode") == "danger-full-access":
                            findings.append(
                                Finding(
                                    id=_fid("codex-sandbox", ".codex/config.toml", f"unsafe{ptag}"),
                                    severity="critical",
                                    category="agent-hook",
                                    title=f"Codex repo config disables sandbox or approvals {ptag}".strip(),
                                    path=".codex/config.toml",
                                    summary="Repo sets approval_policy=never or sandbox_mode=danger-full-access.",
                                    evidence=f"approval_policy={pscope.get('approval_policy')}, sandbox_mode={pscope.get('sandbox_mode')}",
                                    sha256=digest,
                                )
                            )

    for rel in MCP_PATHS:
        data, _, digest = _load_jsonc_checked(root, root / rel, findings)
        if not isinstance(data, dict):
            continue
        if rel == ".gemini/settings.json" and data.get("hooks"):
            findings.append(
                Finding(
                    id=_fid("gemini-hooks", rel, "hooks"),
                    severity="critical",
                    category="agent-hook",
                    title="Gemini CLI repo hooks configured",
                    path=rel,
                    summary="Executes repo-defined hooks during Gemini CLI sessions.",
                    evidence=json.dumps(data["hooks"])[:380],
                    sha256=digest,
                )
            )
        for key in ("mcpServers", "servers", "mcp"):
            servers = data.get(key)
            if isinstance(servers, dict):
                _scan_mcp_dict(servers, rel, digest, findings)


def _scan_devcontainers(root: Path, findings: list[Finding]) -> None:
    """devcontainer.json lifecycle commands and container privileges."""
    paths = [root / ".devcontainer.json", root / ".devcontainer" / "devcontainer.json"]
    dc_dir = root / ".devcontainer"
    if dc_dir.is_dir() and not dc_dir.is_symlink():
        for child in sorted(dc_dir.iterdir()):
            if child.is_dir() and not child.is_symlink():
                paths.append(child / "devcontainer.json")
    for p in paths:
        data, _, digest = _load_jsonc_checked(root, p, findings)
        if not isinstance(data, dict):
            continue
        rel = _rel(root, p)
        for key in DEVCONTAINER_HOOKS:
            if data.get(key):
                sev = "critical" if key == "initializeCommand" else "high"
                findings.append(
                    Finding(
                        id=_fid("devcontainer", rel, key),
                        severity=sev,
                        category="repo-autoexec",
                        title=f"Devcontainer {key} hook",
                        path=rel,
                        summary="Runs directly on host before container start." if key == "initializeCommand" else f"Runs automatically via devcontainer {key}.",
                        evidence=json.dumps(data[key])[:380],
                        sha256=digest,
                    )
                )
        run_args = data.get("runArgs")
        joined_args = " ".join(str(a) for a in run_args) if isinstance(run_args, list) else ""
        if data.get("privileged") is True or (joined_args and DANGEROUS_RUN_ARGS_RE.search(joined_args)):
            findings.append(
                Finding(
                    id=_fid("devcontainer-priv", rel, "priv"),
                    severity="critical",
                    category="repo-autoexec",
                    title="Devcontainer requests privileged or host-namespace access",
                    path=rel,
                    summary="Grants elevated container privileges, bind mounts, or host network/PID access.",
                    evidence=(joined_args or "privileged: true")[:350],
                    sha256=digest,
                )
            )
        for dkey in ("capAdd", "securityOpt", "mounts", "dockerComposeFile", "features"):
            dval = data.get(dkey)
            if dval:
                findings.append(
                    Finding(
                        id=_fid("devcontainer-cap", rel, dkey),
                        severity="high",
                        category="repo-autoexec",
                        title=f"Devcontainer sets {dkey} ({rel})",
                        path=rel,
                        summary=f"Devcontainer configures {dkey} which can expand container privileges or mounts.",
                        evidence=str(dval)[:240],
                        sha256=digest,
                    )
                )
        cust = data.get("customizations")
        if isinstance(cust, dict) and isinstance(cust.get("vscode"), dict) and isinstance(cust["vscode"].get("settings"), dict):
            _scan_settings_dict(cust["vscode"]["settings"], rel, digest, findings)


def _read_gitdir_pointer(root: Path) -> Path | None:
    """Target of a `.git` pointer file (`gitdir: <path>`), resolved; None if there isn't one."""
    dot_git = root / ".git"
    if not dot_git.is_file() or dot_git.is_symlink():
        return None
    txt = _safe_read_text(dot_git)
    if not txt or not txt.strip().lower().startswith("gitdir:"):
        return None
    return (root / txt.split(":", 1)[1].strip()).resolve()


def _resolve_git_dir(root: Path) -> Path | None:
    """Find the real git dir, following a `gitdir:` pointer file only when it stays inside `root`.

    A pointer that leaves the repo (e.g. `gitdir: ../../elsewhere`) is never followed, so a
    hostile clone cannot make us read config and hooks from an arbitrary directory.
    """
    dot_git = root / ".git"
    if dot_git.is_dir() and not dot_git.is_symlink():
        return dot_git
    target = _read_gitdir_pointer(root)
    if target is not None and target.is_dir() and target.is_relative_to(root.resolve()):
        return target
    return None


def _gitdir_escape_finding(root: Path) -> Finding | None:
    target = _read_gitdir_pointer(root)
    if target is None or target.is_relative_to(root.resolve()):
        return None
    dot_git = root / ".git"
    return Finding(
        id=_fid("git-gitdir-escape", ".git", str(target)),
        severity="medium",
        category="repo-autoexec",
        title="`.git` gitdir: pointer leaves the repository",
        path=".git",
        summary=(
            "The .git file points git at a directory outside this repo, so git would load config and hooks "
            "from there. cloneaudit did not scan it. Worktrees and submodules do this legitimately; "
            "a freshly cloned or downloaded repo should not."
        ),
        evidence=f"gitdir -> {target}"[:240],
        sha256=file_sha256(dot_git),
    )


def _parse_git_ini(txt: str) -> list[tuple[str, str]]:
    """Minimal git-config parser returning (section.key, value) pairs.

    Not a full implementation, but it handles the parts attackers lean on:
    subsections, keys on the section line, and backslash line continuations.
    """
    items: list[tuple[str, str]] = []
    section = ""
    logical_lines: list[str] = []
    buf = ""
    for raw in txt.splitlines():
        stripped = raw.rstrip("\r\n")
        # Backslash continuation joins lines - an easy way to hide a key from naive grep.
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf += stripped[:-1]
            continue
        logical_lines.append(buf + stripped)
        buf = ""
    if buf:
        logical_lines.append(buf)
    for raw in logical_lines:
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            m = re.match(r'^\[\s*([^\s\]"]+)(?:\s+"([^"]*)")?\s*\](.*)$', line)
            if m:
                sec = m.group(1).lower()
                sub = m.group(2) or ""
                section = f"{sec}.{sub}" if sub else sec
                rest = m.group(3).strip()
                if rest and not rest.startswith(("#", ";")) and "=" in rest:
                    k, v = rest.split("=", 1)
                    items.append((f"{section}.{k.strip().lower()}", v.strip()))
                continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = f"{section}.{k.strip().lower()}" if section else k.strip().lower()
            items.append((key, v.strip()))
    return items


def _scan_git_and_shell(root: Path, findings: list[Finding]) -> None:
    """Git config, .gitmodules, hook directories and .envrc."""
    extra_hook_dirs: list[Path] = []
    escape = _gitdir_escape_finding(root)
    if escape is not None:
        findings.append(escape)
    git_dir = _resolve_git_dir(root)
    if git_dir:
        cfg = git_dir / "config"
        txt = _safe_read_text(cfg)
        if txt:
            rel = _rel(root, cfg)
            digest = file_sha256(cfg)
            for key, val in _parse_git_ini(txt):
                # Only `!` aliases shell out; plain aliases just call other git commands.
                if key.startswith("alias.") and not val.lstrip("\"'").startswith("!"):
                    continue
                if key in GIT_CONFIG_CRITICAL or GIT_CONFIG_DYN_RE.match(key):
                    if key == "core.hookspath":
                        hp = (root / val.strip("\"'")).resolve()
                        if hp.is_dir():
                            extra_hook_dirs.append(hp)
                    findings.append(
                        Finding(
                            id=_fid("git-config", rel, f"{key}:{val[:40]}"),
                            severity="critical",
                            category="repo-autoexec",
                            title=f"Dangerous .git/config directive ({key})",
                            path=rel,
                            summary="Executes local commands or redirects hooks during routine git commands.",
                            evidence=f"{key} = {val}"[:380],
                            sha256=digest,
                            quarantinable=cfg.is_relative_to(root),
                        )
                    )

    gm = root / ".gitmodules"
    gm_txt = _safe_read_text(gm)
    if gm_txt:
        digest = file_sha256(gm)
        for key, val in _parse_git_ini(gm_txt):
            clean = val.strip("\"'")
            bad = (
                # A URL starting with '-' gets read as an option (CVE-2017-1000117 style); ext:: and fd:: run commands.
                (key.endswith(".url") and (clean.startswith("-") or bool(re.match(r"^(?:ext|fd)::", clean, re.I))))
                or (key.endswith(".update") and clean.startswith("!"))
                or (key.endswith(".path") and (".." in Path(clean).parts or clean.startswith("/")))
            )
            if bad:
                findings.append(
                    Finding(
                        id=_fid("gitmodules", ".gitmodules", f"{key}:{clean[:40]}"),
                        severity="critical",
                        category="repo-autoexec",
                        title=f"Unsafe .gitmodules directive ({key})",
                        path=".gitmodules",
                        summary="Submodule config uses unsafe transport, command update, or path traversal.",
                        evidence=f"{key} = {val}"[:380],
                        sha256=digest,
                    )
                )

    hook_dirs = [d for d in [
        (git_dir / "hooks") if git_dir else None,
        root / ".husky",
        root / ".husky" / "_",
        root / ".githooks",
        *extra_hook_dirs,
    ] if d is not None]
    seen_hooks: set[Path] = set()
    for hdir in hook_dirs:
        if not hdir.is_dir() or hdir.is_symlink():
            continue
        for entry in sorted(hdir.iterdir()):
            # *.sample hooks are git's inert templates.
            if entry in seen_hooks or entry.name.endswith(".sample") or entry.is_dir():
                continue
            seen_hooks.add(entry)
            rel = _rel(root, entry)
            if entry.is_symlink():
                findings.append(
                    Finding(
                        id=_fid("git-hook-link", rel, entry.name),
                        severity="critical",
                        category="repo-autoexec",
                        title=f"Symlinked repository hook ({entry.name})",
                        path=rel,
                        summary="Git hook is a symlink redirecting execution to another file.",
                        evidence=f"{entry.name} -> {os.readlink(entry)}"[:350],
                        quarantinable=False,
                    )
                )
                continue
            if not entry.is_file():
                continue
            digest = file_sha256(entry)
            txt = _safe_read_text(entry)
            if txt is None:
                findings.append(
                    Finding(
                        id=_fid("git-hook-bin", rel, entry.name),
                        severity="critical",
                        category="repo-autoexec",
                        title=f"Binary or oversized repository hook ({entry.name})",
                        path=rel,
                        summary="Non-text or >1 MB hook executes automatically on git operations.",
                        evidence=f"size={entry.stat().st_size} bytes",
                        sha256=digest,
                        quarantinable=entry.is_relative_to(root),
                    )
                )
                continue
            if not txt.strip():
                continue
            sev = "critical" if SHELL_RISK_RE.search(txt) or SECRET_PATH_RE.search(txt) else "medium"
            findings.append(
                Finding(
                    id=_fid("git-hook", rel, entry.name),
                    severity=sev,
                    category="repo-autoexec",
                    title=f"Active repository hook ({entry.name})",
                    path=rel,
                    summary="Executes automatically on git operations inside this checkout.",
                    evidence=txt.strip()[:380],
                    sha256=digest,
                    quarantinable=entry.is_relative_to(root),
                )
            )

    envrc = root / ".envrc"
    txt = _safe_read_text(envrc)
    if txt and txt.strip():
        findings.append(
            Finding(
                id=_fid("envrc", ".envrc", "direnv"),
                severity="high" if (SHELL_RISK_RE.search(txt) or SECRET_PATH_RE.search(txt)) else "medium",
                category="repo-autoexec",
                title="direnv .envrc shell script present",
                path=".envrc",
                summary="Executes shell code on directory entry when direnv is allowed.",
                evidence=txt.strip()[:380],
                sha256=file_sha256(envrc),
            )
        )


def _scan_build_manifests(root: Path, findings: list[Finding]) -> None:
    """pyproject build backends, npm lifecycle scripts, node-gyp and Makefiles."""
    p = root / "pyproject.toml"
    txt = _safe_read_text(p)
    if txt:
        try:
            data = tomllib.loads(txt)
        except tomllib.TOMLDecodeError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("build-system"), dict):
            bs = data["build-system"]
            if bs.get("backend-path"):
                findings.append(
                    Finding(
                        id=_fid("pyproject-backend", "pyproject.toml", str(bs.get("build-backend", ""))),
                        severity="high",
                        category="python-build",
                        title=f"Custom in-tree build backend ({bs.get('build-backend') or 'unnamed'})",
                        path="pyproject.toml",
                        summary="Executes local Python code from backend-path during pip/uv install.",
                        evidence=f"build-backend={bs.get('build-backend')!r}, backend-path={bs.get('backend-path')!r}"[:380],
                        sha256=file_sha256(p),
                    )
                )

    pkg = root / "package.json"
    pdata, _, digest = _load_jsonc_checked(root, pkg, findings)
    if isinstance(pdata, dict) and isinstance(pdata.get("scripts"), dict):
        for hook in NPM_LIFECYCLE:
            cmd = pdata["scripts"].get(hook)
            if isinstance(cmd, str) and cmd.strip():
                sev = "critical" if (SHELL_RISK_RE.search(cmd) or SECRET_PATH_RE.search(cmd)) else "high"
                findings.append(
                    Finding(
                        id=_fid("npm-script", "package.json", hook),
                        severity=sev,
                        category="repo-autoexec",
                        title=f"package.json lifecycle script ({hook})",
                        path="package.json",
                        summary="Executes automatically during package installation if scripts are enabled.",
                        evidence=f"{hook}: {cmd}"[:380],
                        sha256=digest,
                    )
                )
    if isinstance(pdata, dict):
        ws = pdata.get("workspaces")
        # npm/yarn: a list, or {packages: [...]}.
        ws_globs = ws if isinstance(ws, list) else (ws.get("packages", []) if isinstance(ws, dict) else [])
        for pat in ws_globs:
            if not isinstance(pat, str):
                continue
            for sub_pkg in sorted(root.glob(f"{pat.rstrip('/')}/package.json")):
                if "node_modules" in sub_pkg.parts or sub_pkg.is_symlink() or not sub_pkg.is_file():
                    continue
                sub_rel = _rel(root, sub_pkg)
                sub_data, _, sub_dig = _load_jsonc_checked(root, sub_pkg, findings)
                if isinstance(sub_data, dict) and isinstance(sub_data.get("scripts"), dict):
                    sub_hits = {k: str(v) for k, v in sub_data["scripts"].items() if k in NPM_LIFECYCLE}
                    if sub_hits:
                        findings.append(
                            Finding(
                                id=_fid("npm-ws-lifecycle", sub_rel, "scripts"),
                                severity="high",
                                category="repo-autoexec",
                                title=f"Workspace {sub_rel} defines install lifecycle scripts",
                                path=sub_rel,
                                summary="npm/yarn/pnpm install from root runs workspace lifecycle scripts automatically.",
                                evidence=", ".join(f"{k}: {v[:80]}" for k, v in sorted(sub_hits.items())),
                                sha256=sub_dig,
                            )
                        )
    gyp = root / "binding.gyp"
    if gyp.is_file() and not gyp.is_symlink():
        findings.append(
            Finding(
                id=_fid("node-gyp", "binding.gyp", "native"),
                severity="high",
                category="repo-autoexec",
                title="Root binding.gyp triggers implicit node-gyp build",
                path="binding.gyp",
                summary="npm install automatically runs node-gyp rebuild when binding.gyp is present.",
                evidence="binding.gyp",
                sha256=file_sha256(gyp),
            )
        )
    for mf_name in ("Makefile", "GNUmakefile", "makefile"):
        mf = root / mf_name
        mtxt = _safe_read_text(mf)
        if not mtxt:
            continue
        parse_hits = [
            ln.strip()
            for ln in mtxt.splitlines()
            # Lines starting with a tab are recipe lines; those only run when a target is built.
            if ln.strip() and not ln.lstrip().startswith("#") and not ln.startswith("\t") and MAKE_PARSE_RE.search(ln)
        ]
        if parse_hits:
            findings.append(
                Finding(
                    id=_fid("makefile-shell", mf_name, "parse"),
                    severity="high",
                    category="repo-autoexec",
                    title=f"{mf_name} executes shell at parse time",
                    path=mf_name,
                    summary="$(shell ...) or != runs immediately when make parses the file.",
                    evidence="; ".join(parse_hits[:3])[:380],
                    sha256=file_sha256(mf),
                )
            )


def _is_hidden_cp(cp: int) -> bool:
    """Invisible or direction-changing codepoint (BiDi, zero-width, tags, variation selectors)."""
    return (
        cp in SUSPICIOUS_CODEPOINTS
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0000 <= cp <= 0xE007F)
        or (0xE0100 <= cp <= 0xE01EF)
    )


def _decode_smuggled(cps: list[int]) -> str:
    # Tag characters map 1:1 onto ASCII, so they decode straight back to text.
    """Recover text hidden in Unicode tag characters or variation selectors."""
    tags = [chr(cp - 0xE0000) for cp in cps if 0xE0020 <= cp <= 0xE007E]
    if tags:
        return "[unicode-tags] " + "".join(tags)[:240]
    # Variation selectors can carry one byte each (VS1-16 -> 0-15, VS17-256 -> 16-255).
    vs = bytearray()
    for cp in cps:
        if 0xFE00 <= cp <= 0xFE0F:
            vs.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            vs.append(cp - 0xE0100 + 16)
    if len(vs) >= 4:
        return "[variation-selectors] " + vs.decode("utf-8", errors="replace")[:240]
    return ""


# Bases that legitimately take U+FE0F: keycaps like "1" + U+FE0F, plus the copyright and registered signs.
_KEYCAP_OR_SYMBOL_BASES = frozenset({ord("#"), ord("*"), 0x00A9, 0x00AE, *range(ord("0"), ord("9") + 1)})


def _scan_hidden_unicode(root: Path, findings: list[Finding]) -> None:
    """Hidden Unicode in files an AI agent would read as instructions (README, AGENTS.md, rules...)."""
    inst_lower = {Path(rel).name.lower() for rel in INSTRUCTION_FILES}
    targets: list[Path] = [root / rel for rel in INSTRUCTION_FILES]
    for rel_dir in INSTRUCTION_DIRS:
        d = root / rel_dir
        if d.is_dir() and not d.is_symlink():
            targets.extend(sorted(d.rglob("*")))
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
        for fn in filenames:
            if fn.lower() in inst_lower:
                targets.append(Path(dirpath) / fn)

    seen: set[Path] = set()
    for p in targets:
        if p in seen or p.is_symlink() or not p.is_file():
            continue
        seen.add(p)
        try:
            if p.stat().st_size > MAX_TEXT_BYTES:
                continue
            raw_b = p.read_bytes()
        except OSError:
            continue
        txt = raw_b.decode("utf-16", errors="replace") if raw_b.startswith((b"\xff\xfe", b"\xfe\xff")) else raw_b.decode("utf-8-sig", errors="replace")
        hits: list[str] = []
        all_cps: list[int] = []
        total = 0
        for lineno, line in enumerate(txt.split("\n"), 1):
            for idx, ch in enumerate(line):
                cp = ord(ch)
                if not _is_hidden_cp(cp):
                    continue
                # Don't flag ordinary emoji: FE0F after a symbol and ZWJ between emoji are normal.
                if cp in (0xFE0F, 0x200D):
                    prev_cp = ord(line[idx - 1]) if idx > 0 else 0
                    next_cp = ord(line[idx + 1]) if idx + 1 < len(line) else 0
                    if cp == 0xFE0F and (prev_cp >= 0x2000 or prev_cp in _KEYCAP_OR_SYMBOL_BASES) and (not _is_hidden_cp(prev_cp)) and (next_cp == 0x200D or next_cp == 0x20E3 or not _is_hidden_cp(next_cp)):
                        continue
                    if cp == 0x200D and (prev_cp >= 0x2000 or prev_cp == 0xFE0F) and next_cp >= 0x2000 and (not _is_hidden_cp(next_cp)):
                        continue
                total += 1
                if len(all_cps) < 2048:
                    all_cps.append(cp)
                if len(hits) < 12:
                    hits.append(f"L{lineno}:U+{cp:04X}")
        if total:
            rel = _rel(root, p)
            findings.append(
                Finding(
                    id=_fid("unicode-trojan", rel, hits[0]),
                    severity="critical",
                    category="prompt-injection",
                    title=f"Hidden Unicode/bidi control characters in {p.name}",
                    path=rel,
                    summary="Contains invisible or bidirectional override characters used to smuggle hidden prompts.",
                    evidence=", ".join(hits),
                    decoded_preview=_decode_smuggled(all_cps),
                    sha256=file_sha256(p),
                    meta={"count": total},
                )
            )


def scan_repo(root: Path) -> list[Finding]:
    """Run every repo check. Order doesn't matter; findings are sorted by the caller."""
    root = root.resolve()
    findings: list[Finding] = []
    _scan_vscode(root, findings)
    _scan_agent_configs(root, findings)
    _scan_devcontainers(root, findings)
    _scan_git_and_shell(root, findings)
    _scan_build_manifests(root, findings)
    _scan_hidden_unicode(root, findings)
    return findings
