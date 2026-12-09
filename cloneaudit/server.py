"""The local workbench: a tiny HTTP server for the UI.

It only ever binds to loopback, but "it's only localhost" isn't a security
model - any web page you visit can fire requests at 127.0.0.1. So every request
has to pass exact Host/Origin checks (stops DNS rebinding), cross-site fetches
are refused, and every /api call needs the per-session token baked into the page.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import secrets
import socket
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cloneaudit import utc_now
from cloneaudit.cli import render_markdown_report, run_full_scan
from cloneaudit.quarantine import QuarantineError, allowlist_path, load_manifest, quarantine_file, restore_file
from cloneaudit.repo_scan import Finding

MAX_BODY_BYTES = 65_536
UI_HTML_PATH = Path(__file__).resolve().parent / "ui" / "index.html"
DEFAULT_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"


def _html_csp(nonce: str) -> str:
    """CSP for the HTML page: only our own nonce'd script runs, no external anything."""
    return (
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        f"script-src 'nonce-{nonce}'; "
        "img-src data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'"
    )


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    """Daemon threads so Ctrl-C doesn't hang on a half-open browser connection."""
    daemon_threads = True


class _IPv6ThreadingHTTPServer(_DaemonThreadingHTTPServer):
    address_family = socket.AF_INET6


def _is_loopback_host(host: str) -> bool:
    """True for localhost, 127.0.0.0/8 and ::1 (brackets allowed)."""
    h = host.strip().lower()
    if h == "localhost":
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _valid_host_header(header_val: str | None, expected_port: int) -> bool:
    """Host must be a loopback name on our exact port. This is what kills DNS rebinding."""
    if not header_val or any(c in header_val for c in ("@", "/", " ", "\t", "?", "#")):
        return False
    try:
        parsed = urlsplit(f"http://{header_val}")
        port = parsed.port
    except ValueError:
        return False
    if parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
        return False
    if not parsed.hostname or not _is_loopback_host(parsed.hostname):
        return False
    effective_port = port if port is not None else 80
    return effective_port == expected_port


def _valid_origin_header(origin_val: str | None, expected_port: int) -> bool:
    """No Origin is fine (same-origin GETs, curl). If present it must be us, exactly."""
    if origin_val is None:
        return True
    if not origin_val or origin_val.strip().lower() == "null":
        return False
    try:
        parsed = urlsplit(origin_val)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "http" or not parsed.hostname:
        return False
    if parsed.username or parsed.password or parsed.path != "" or parsed.query or parsed.fragment:
        return False
    if not _is_loopback_host(parsed.hostname):
        return False
    effective_port = port if port is not None else 80
    return effective_port == expected_port


class AuditState:
    """Shared state for one workbench session. Mutate only while holding `lock`."""
    def __init__(self, root: Path, readonly: bool = False) -> None:
        self.root = root.resolve()
        # Fresh token per run; it only lives in the served page and in memory.
        self.token = secrets.token_urlsafe(24)
        self.hard_readonly = readonly
        self.soft_readonly = readonly
        self.lock = threading.Lock()
        self.scanning = False
        self.findings: list[Finding] = []
        self.scanned_at = utc_now()
        self.rescan()

    @property
    def readonly(self) -> bool:
        """Locked if either the CLI flag (hard, permanent) or the UI toggle (soft) says so."""
        return self.hard_readonly or self.soft_readonly

    def rescan(self) -> None:
        # Scan outside the lock so the UI can still read the old state meanwhile.
        fresh = run_full_scan(self.root)
        with self.lock:
            self.findings = fresh
            self.scanned_at = utc_now()

    def snapshot_unlocked(self) -> dict[str, Any]:
        """Serialisable view of the state. Caller must already hold the lock."""
        return {
            "root": str(self.root),
            "root_name": self.root.name,
            "scanned_at": self.scanned_at,
            "readonly": self.readonly,
            "hard_readonly": self.hard_readonly,
            "findings": [f.to_dict() for f in self.findings],
            "quarantine": load_manifest(self.root),
        }

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return self.snapshot_unlocked()


def create_server(root: Path, host: str = "127.0.0.1", port: int = 8765, readonly: bool = False) -> tuple[ThreadingHTTPServer, AuditState]:
    """Build the server and its state without starting it (the tests drive it directly)."""
    if not _is_loopback_host(host):
        raise ValueError("Refusing to bind non-loopback address")
    clean_host = host.strip().strip("[]")
    is_v6 = False
    try:
        is_v6 = ipaddress.ip_address(clean_host).version == 6
    except ValueError:
        is_v6 = False

    state = AuditState(root, readonly=readonly)
    html_template = UI_HTML_PATH.read_text(encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = "CloneAudit"
        sys_version = ""
        timeout = 10

        def log_message(self, fmt: str, *args: Any) -> None:
            """Stay quiet; request logs would just echo paths from the scanned repo."""
            return

        def _send_bytes(
            self,
            code: int,
            content_type: str,
            body: bytes,
            extra_headers: dict[str, str] | None = None,
            head_only: bool = False,
        ) -> None:
            try:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                if not extra_headers or "Content-Security-Policy" not in extra_headers:
                    self.send_header("Content-Security-Policy", DEFAULT_CSP)
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                if not head_only and body:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                return

        def _send_json(self, code: int, payload: Any, head_only: bool = False) -> None:
            self._send_bytes(code, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"), head_only=head_only)

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            """Route the stdlib's own errors through our JSON + security headers."""
            self._send_json(code, {"error": message or "Request error"})

        def _check_headers(self) -> bool:
            """Host/Origin/Sec-Fetch-Site gate. Runs before anything else on every request."""
            port_num = self.server.server_port
            hosts = self.headers.get_all("Host") or []
            # Duplicate headers are a classic way to confuse parsers - reject outright.
            if len(hosts) != 1 or not _valid_host_header(hosts[0], port_num):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header"})
                return False
            origins = self.headers.get_all("Origin") or []
            if len(origins) > 1 or (origins and not _valid_origin_header(origins[0], port_num)):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Origin header"})
                return False
            sec_sites = self.headers.get_all("Sec-Fetch-Site") or []
            if len(sec_sites) > 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Duplicate Sec-Fetch-Site header"})
                return False
            sec_site = sec_sites[0].strip().lower() if sec_sites else ""
            # Browsers send this on their own; old ones don't, which is why the token exists too.
            if sec_site and sec_site not in ("same-origin", "none"):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-site request blocked"})
                return False
            return True

        def _check_token(self) -> bool:
            """Constant-time compare against the session token."""
            supplied = self.headers.get("X-CloneAudit-Token", "")
            if not hmac.compare_digest(supplied, state.token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid session token"})
                return False
            return True

        def _read_json_body(self) -> dict[str, Any] | None:
            # Keeps body handling dead simple: Content-Length or nothing.
            """Read a small JSON object body. Strict about lengths; no chunked encoding."""
            if self.headers.get_all("Transfer-Encoding"):
                self._send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Chunked transfer not supported"})
                return None
            cl_vals = self.headers.get_all("Content-Length") or []
            if len(cl_vals) > 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Duplicate Content-Length header"})
                return None
            if not cl_vals:
                length = 0
            else:
                raw_len = cl_vals[0].strip()
                if not (raw_len.isascii() and raw_len.isdigit()):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                    return None
                length = int(raw_len)
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body too large"})
                return None
            if length == 0:
                return {}
            try:
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON body"})
                return None
            if not isinstance(data, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
                return None
            return data

        def _handle_get(self, head_only: bool = False) -> None:
            if not self._check_headers():
                return
            parsed = urlsplit(self.path)
            if parsed.path in ("/", "/index.html"):
                nonce = secrets.token_urlsafe(16)
                page = (
                    # New nonce per page load; token stays the same for the session.
                    html_template.replace("__CLONEAUDIT_TOKEN__", state.token)
                    .replace("__CLONEAUDIT_NONCE__", nonce)
                    .encode("utf-8")
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    page,
                    extra_headers={"Content-Security-Policy": _html_csp(nonce)},
                    head_only=head_only,
                )
                return
            if parsed.path == "/api/state":
                if not self._check_token():
                    return
                self._send_json(HTTPStatus.OK, state.snapshot(), head_only=head_only)
                return
            if parsed.path == "/api/export":
                if not self._check_token():
                    return
                fmt = (parse_qs(parsed.query).get("format") or ["md"])[0].lower()
                if fmt == "json":
                    snap = state.snapshot()
                    self._send_bytes(
                        HTTPStatus.OK,
                        "application/json; charset=utf-8",
                        json.dumps(snap, indent=2).encode("utf-8"),
                        extra_headers={"Content-Disposition": 'attachment; filename="cloneaudit-report.json"'},
                        head_only=head_only,
                    )
                    return
                with state.lock:
                    md = render_markdown_report(state.root, list(state.findings))
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/markdown; charset=utf-8",
                    md.encode("utf-8"),
                    extra_headers={"Content-Disposition": 'attachment; filename="cloneaudit-report.md"'},
                    head_only=head_only,
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"}, head_only=head_only)

        def do_GET(self) -> None:
            self._handle_get(head_only=False)

        def do_HEAD(self) -> None:
            self._handle_get(head_only=True)

        def do_OPTIONS(self) -> None:
            if not self._check_headers():
                return
            self._send_bytes(HTTPStatus.NO_CONTENT, "text/plain; charset=utf-8", b"", extra_headers={"Allow": "GET, HEAD, POST, OPTIONS"})

        def do_POST(self) -> None:
            if not self._check_headers() or not self._check_token():
                return
            body = self._read_json_body()
            if body is None:
                return
            parsed = urlsplit(self.path)

            if parsed.path == "/api/rescan":
                with state.lock:
                    # Claim the scan slot under the lock, then do the slow part without it.
                    if state.scanning:
                        busy = True
                    else:
                        busy = False
                        state.scanning = True
                if busy:
                    self._send_json(HTTPStatus.CONFLICT, {"error": "Scan already in progress"})
                    return
                try:
                    fresh = run_full_scan(state.root)
                except Exception:
                    with state.lock:
                        state.scanning = False
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Disk rescan failed"})
                    return
                with state.lock:
                    state.findings = fresh
                    state.scanned_at = utc_now()
                    snap = state.snapshot_unlocked()
                    state.scanning = False
                self._send_json(HTTPStatus.OK, snap)
                return

            # Toggle-lock is allowed even while read-only - that's how you unlock.
            if parsed.path == "/api/toggle-lock":
                status = HTTPStatus.OK
                payload: dict[str, Any]
                with state.lock:
                    if state.hard_readonly:
                        status = HTTPStatus.FORBIDDEN
                        payload = {"error": "Locked by CLI --readonly"}
                    else:
                        state.soft_readonly = bool(body.get("readonly", not state.soft_readonly))
                        payload = state.snapshot_unlocked()
                self._send_json(status, payload)
                return

            status = HTTPStatus.NOT_FOUND
            payload = {"error": "Not found"}
            try:
                with state.lock:
                    # Everything below changes files on disk, so check the lock and scan state first.
                    if state.readonly:
                        status = HTTPStatus.FORBIDDEN
                        payload = {"error": "Session is locked in read-only mode"}
                    elif state.scanning:
                        status = HTTPStatus.CONFLICT
                        payload = {"error": "Scan already in progress"}
                    elif parsed.path == "/api/quarantine":
                        rec = quarantine_file(state.root, str(body.get("path", "")), str(body.get("reason", "Quarantined from workbench")))
                        state.findings = run_full_scan(state.root)
                        state.scanned_at = utc_now()
                        status = HTTPStatus.OK
                        payload = {"record": rec, "state": state.snapshot_unlocked()}
                    elif parsed.path == "/api/restore":
                        rec = restore_file(state.root, str(body.get("id", "")))
                        state.findings = run_full_scan(state.root)
                        state.scanned_at = utc_now()
                        status = HTTPStatus.OK
                        payload = {"record": rec, "state": state.snapshot_unlocked()}
                    elif parsed.path == "/api/allowlist":
                        entry = allowlist_path(state.root, str(body.get("path", "")), str(body.get("sha256", "")))
                        state.findings = run_full_scan(state.root)
                        state.scanned_at = utc_now()
                        status = HTTPStatus.OK
                        payload = {"entry": entry, "state": state.snapshot_unlocked()}
            except QuarantineError as err:
                status = HTTPStatus.BAD_REQUEST
                payload = {"error": str(err)}
            self._send_json(status, payload)

    # IPv6 needs its own class because address_family is a class attribute.
    srv_cls = _IPv6ThreadingHTTPServer if is_v6 else _DaemonThreadingHTTPServer
    srv = srv_cls((clean_host, port), Handler)
    return srv, state


def run_server(root: Path, host: str = "127.0.0.1", port: int = 8765, readonly: bool = False) -> None:
    """Start the workbench and block until Ctrl-C."""
    srv, _ = create_server(root, host=host, port=port, readonly=readonly)
    clean_host = host.strip().strip("[]")
    disp = f"[{clean_host}]" if ":" in clean_host else clean_host
    mode = " (hard read-only)" if readonly else ""
    print(f"CloneAudit workbench listening at http://{disp}:{srv.server_port}/{mode}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
