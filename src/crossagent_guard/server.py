"""Local-only, zero-dependency Web UI HTTP server for CrossAgent Guard.

Security architecture (Local Web Security 4-Piece Suite):
  1. Loopback-only binding: hardcoded to ``127.0.0.1`` (never ``0.0.0.0``),
     using an OS-assigned ephemeral port by default (``port=0``).
  2. Host & Origin validation (DNS Rebinding / CSRF defense): every request
     must carry a strict ``Host`` header matching ``127.0.0.1`` or
     ``localhost`` (and the bound port when specified). State-changing /
     API requests with an ``Origin`` header must also match the local origin.
  3. Per-session CSPRNG token authentication: generated via
     ``secrets.token_urlsafe(32)`` and verified in constant time using
     ``secrets.compare_digest``. Missing or invalid tokens return ``401``.
     API endpoints require an explicit token header (``X-CrossGuard-Token``
     or ``Authorization: Bearer``) or query param (``?token=...``), never
     relying on cookies alone.
  4. Static asset containment & strict response headers: URL paths are
     iteratively unquoted, checked against traversal/symlink escapes, and
     restricted to allowlisted static extensions inside ``webui/``. No
     arbitrary file read endpoint exists; scanning reuses the read-only,
     zero-execution, offline, redacting engine. All responses carry strict
     ``Content-Security-Policy``, ``X-Content-Type-Options: nosniff``,
     ``Referrer-Policy: no-referrer``, and ``X-Frame-Options: DENY``.
"""

from __future__ import annotations

import json
import secrets
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__
from .engine import analyze_workspace
from .models import ScanReport
from .reporter import format_json_report, format_markdown_report

LOOPBACK_HOST = "127.0.0.1"
WEBUI_DIR = Path(__file__).resolve().parent / "webui"

TOKEN_HEADER = "X-CrossGuard-Token"
TOKEN_COOKIE = "crossguard_token"
MAX_REQUEST_BODY_BYTES = 64 * 1024

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
)

STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


def generate_session_token() -> str:
    """Generate a high-entropy URL-safe session token (256 bits)."""
    return secrets.token_urlsafe(32)


def is_valid_host_header(host_header: str | None, server_port: int) -> bool:
    """Validate HTTP Host header against DNS rebinding attacks.

    Accepts only ``127.0.0.1`` or ``localhost`` (case-insensitive), and if a
    port component is present it must exactly match ``server_port``.
    """
    if not host_header:
        return False
    raw = host_header.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return False
    if any(ch in raw for ch in ("/", "\\", "@", "?", "#")):
        return False
    if raw.count(":") > 1:
        return False

    if ":" in raw:
        hostname, port_str = raw.rsplit(":", 1)
        if not port_str.isdigit():
            return False
        if int(port_str) != server_port:
            return False
    else:
        hostname = raw

    return hostname.lower() in {"127.0.0.1", "localhost"}


def is_valid_origin_header(origin_header: str | None, server_port: int) -> bool:
    """Validate optional browser Origin header against cross-site requests.

    Non-browser clients (e.g. CLI tools or tests) omit ``Origin`` and are
    still gated by the per-session random token. When ``Origin`` is present,
    it must strictly match ``http://127.0.0.1:<port>`` or
    ``http://localhost:<port>``.
    """
    if origin_header is None:
        return True
    raw = origin_header.strip()
    if not raw or raw.lower() == "null":
        return False

    parsed = urlsplit(raw)
    if parsed.scheme != "http":
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False

    hostname = (parsed.hostname or "").lower()
    if hostname not in {"127.0.0.1", "localhost"}:
        return False

    port = parsed.port if parsed.port is not None else 80
    return port == server_port


def resolve_static_asset(raw_url_path: str, webui_root: Path) -> Path | None:
    """Resolve a static URL path strictly inside ``webui_root``.

    Returns ``None`` whenever any traversal pattern, encoded dot-segment,
    backslash, NUL byte, drive designator, hidden dotfile, or symlink escape
    is detected. Returns a resolved ``Path`` inside ``webui_root`` if safe
    (caller still verifies existence and allowed file extension).
    """
    candidate = raw_url_path
    # Iteratively unquote to catch single- and double-encoded traversal (%2e%2e, %252e%252e, %5c)
    for _ in range(3):
        if (
            ".." in candidate
            or "\\" in candidate
            or "\x00" in candidate
            or ":" in candidate
        ):
            return None
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded

    if (
        ".." in candidate
        or "\\" in candidate
        or "\x00" in candidate
        or ":" in candidate
        or "//" in candidate
    ):
        return None

    rel = candidate.lstrip("/")
    if rel == "":
        rel = "index.html"

    parts = PurePosixPath(rel).parts
    if not parts:
        return None
    for part in parts:
        if part in ("", ".", "..") or part.startswith("."):
            return None

    root_resolved = webui_root.resolve()
    current = root_resolved
    for part in parts:
        current = current / part
        if current.is_symlink():
            return None

    resolved = current.resolve()
    if not resolved.is_relative_to(root_resolved):
        return None
    return resolved


class CrossGuardHTTPServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server holding session token and scan state."""

    allow_reuse_address = False
    daemon_threads = True

    def __init__(
        self,
        *,
        port: int = 0,
        token: str | None = None,
        initial_path: str | None = None,
        webui_dir: Path | None = None,
        quiet: bool = False,
    ) -> None:
        if not (0 <= port <= 65535):
            raise ValueError(f"Port must be between 0 and 65535, got {port}")
        self.token: str = token if token is not None else generate_session_token()
        self.initial_path: str = initial_path or ""
        self.webui_dir: Path = (webui_dir or WEBUI_DIR).resolve()
        self.quiet: bool = quiet
        self._report_lock = threading.Lock()
        self._last_report: ScanReport | None = None
        super().__init__((LOOPBACK_HOST, port), CrossGuardRequestHandler)

    @property
    def bind_host(self) -> str:
        return str(self.server_address[0])

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{LOOPBACK_HOST}:{self.port}/?token={self.token}"

    def set_last_report(self, report: ScanReport) -> None:
        with self._report_lock:
            self._last_report = report

    def get_last_report(self) -> ScanReport | None:
        with self._report_lock:
            return self._last_report

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Silently ignore benign client disconnects on keep-alive sockets."""
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


class CrossGuardRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing Host, Origin, Token, and Path defenses."""

    server: CrossGuardHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress noisy stderr logs and prevent accidental token leakage."""
        if self.server.quiet:
            return
        # Intentionally silent by default for clean CLI output and token safety.
        return

    # ------------------------------------------------------------------
    # Security checks
    # ------------------------------------------------------------------

    def _check_host(self) -> bool:
        if not is_valid_host_header(self.headers.get("Host"), self.server.port):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: invalid Host header (only 127.0.0.1 and localhost are allowed)."},
            )
            return False
        return True

    def _check_origin(self) -> bool:
        if not is_valid_origin_header(self.headers.get("Origin"), self.server.port):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: cross-origin request rejected."},
            )
            return False
        return True

    def _extract_explicit_token(self, query_params: dict[str, list[str]]) -> str | None:
        header_token = self.headers.get(TOKEN_HEADER)
        if header_token:
            return header_token.strip()

        auth_header = self.headers.get("Authorization")
        if auth_header:
            parts = auth_header.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return parts[1].strip()

        query_tokens = query_params.get("token")
        if query_tokens:
            return query_tokens[0]

        return None

    def _extract_cookie_token(self) -> str | None:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        cookie: SimpleCookie[str] = SimpleCookie()
        try:
            cookie.load(cookie_header)
        except Exception:
            return None
        morsel = cookie.get(TOKEN_COOKIE)
        return morsel.value if morsel is not None else None

    def _is_authenticated(
        self,
        query_params: dict[str, list[str]],
        *,
        allow_cookie: bool,
    ) -> tuple[bool, bool]:
        """Verify session token in constant time.

        Returns ``(is_valid, authenticated_via_explicit_token)``.
        """
        explicit = self._extract_explicit_token(query_params)
        if explicit is not None and secrets.compare_digest(explicit, self.server.token):
            return True, True

        if allow_cookie:
            cookie_val = self._extract_cookie_token()
            if cookie_val is not None and secrets.compare_digest(
                cookie_val, self.server.token
            ):
                return True, False

        return False, False

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------

    def _write_security_headers(self) -> None:
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(int(status))
        self._write_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: HTTPStatus,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            raw,
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
        )

    def _send_unauthorized(self) -> None:
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "Unauthorized: missing or invalid session token."},
        )

    # ------------------------------------------------------------------
    # HTTP method dispatch
    # ------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return

        parsed = urlsplit(self.path)
        raw_path = parsed.path
        query_params = parse_qs(parsed.query, keep_blank_values=False)

        if raw_path.startswith("/api/"):
            if not self._check_origin():
                return
            is_auth, _ = self._is_authenticated(query_params, allow_cookie=False)
            if not is_auth:
                self._send_unauthorized()
                return
            self._handle_api_get(raw_path, query_params)
            return

        is_auth, via_explicit = self._is_authenticated(query_params, allow_cookie=True)
        if not is_auth:
            self._send_unauthorized()
            return

        self._handle_static_get(raw_path, set_session_cookie=via_explicit)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        if not self._check_origin():
            return

        parsed = urlsplit(self.path)
        raw_path = parsed.path
        query_params = parse_qs(parsed.query, keep_blank_values=False)

        is_auth, _ = self._is_authenticated(query_params, allow_cookie=False)
        if not is_auth:
            self._send_unauthorized()
            return

        if raw_path == "/api/scan":
            self._handle_api_scan()
            return

        if raw_path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
            return

        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "Method not allowed."},
        )

    def do_HEAD(self) -> None:  # noqa: N802
        self._reject_method()

    def do_PUT(self) -> None:  # noqa: N802
        self._reject_method()

    def do_DELETE(self) -> None:  # noqa: N802
        self._reject_method()

    def do_PATCH(self) -> None:  # noqa: N802
        self._reject_method()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._reject_method()

    def _reject_method(self) -> None:
        if not self._check_host():
            return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "Method not allowed."},
        )

    # ------------------------------------------------------------------
    # Route handlers
    # ------------------------------------------------------------------

    def _handle_static_get(self, raw_path: str, *, set_session_cookie: bool) -> None:
        resolved = resolve_static_asset(raw_path, self.server.webui_dir)
        if resolved is None:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: invalid or disallowed static asset path."},
            )
            return

        content_type = STATIC_CONTENT_TYPES.get(resolved.suffix.lower())
        if content_type is None:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "Forbidden: file type is not served as a static asset."},
            )
            return

        if not resolved.exists() or not resolved.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found."})
            return

        try:
            body = resolved.read_bytes()
        except OSError:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Failed to read static asset."},
            )
            return

        extra_headers: list[tuple[str, str]] = []
        if set_session_cookie:
            extra_headers.append(
                (
                    "Set-Cookie",
                    f"{TOKEN_COOKIE}={self.server.token}; HttpOnly; SameSite=Strict; Path=/",
                )
            )
        self._send_bytes(
            HTTPStatus.OK,
            body,
            content_type,
            extra_headers=extra_headers,
        )

    def _handle_api_get(
        self, raw_path: str, query_params: dict[str, list[str]]
    ) -> None:
        if raw_path == "/api/config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "version": __version__,
                    "initial_path": self.server.initial_path,
                },
            )
            return

        if raw_path == "/api/export":
            self._handle_api_export(query_params)
            return

        if raw_path == "/api/scan":
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Use POST /api/scan with a JSON body."},
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})

    def _handle_api_scan(self) -> None:
        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Missing Content-Length header."},
            )
            return

        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Invalid Content-Length header."},
            )
            return

        if content_length <= 0 or content_length > MAX_REQUEST_BODY_BYTES:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": (
                        f"Request body must be between 1 and {MAX_REQUEST_BODY_BYTES} bytes."
                    )
                },
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Request body must be valid UTF-8 JSON."},
            )
            return

        if not isinstance(payload, dict):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "JSON body must be an object with 'path' and optional 'excludes'."},
            )
            return

        raw_target = payload.get("path")
        if not isinstance(raw_target, str) or not raw_target.strip():
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Field 'path' must be a non-empty directory path."},
            )
            return
        target_path = raw_target.strip()

        raw_excludes = payload.get("excludes", [])
        if raw_excludes is None:
            raw_excludes = []
        if not isinstance(raw_excludes, list) or not all(
            isinstance(item, str) for item in raw_excludes
        ):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Field 'excludes' must be a list of glob pattern strings."},
            )
            return
        excludes = [item.strip() for item in raw_excludes if item.strip()]

        try:
            report = analyze_workspace(target_path, exclude=excludes)
        except FileNotFoundError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Target path does not exist: {target_path}"},
            )
            return
        except NotADirectoryError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Target path is not a directory: {target_path}"},
            )
            return
        except PermissionError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Permission denied accessing target path: {target_path}"},
            )
            return
        except OSError as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"Unable to scan target path: {exc.strerror or 'OS error'}"},
            )
            return

        self.server.set_last_report(report)
        self._send_json(HTTPStatus.OK, report.to_dict(tool_version=__version__))

    def _handle_api_export(self, query_params: dict[str, list[str]]) -> None:
        formats = query_params.get("format")
        fmt = formats[0].strip().lower() if formats else ""
        if fmt not in ("markdown", "json"):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "Query parameter 'format' must be 'markdown' or 'json'."},
            )
            return

        report = self.server.get_last_report()
        if report is None:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "No scan report available yet. Run a scan first."},
            )
            return

        if fmt == "json":
            content = format_json_report(report).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                content,
                "application/json; charset=utf-8",
                extra_headers=[
                    (
                        "Content-Disposition",
                        'attachment; filename="crossguard-report.json"',
                    )
                ],
            )
            return

        content = format_markdown_report(report).encode("utf-8")
        self._send_bytes(
            HTTPStatus.OK,
            content,
            "text/markdown; charset=utf-8",
            extra_headers=[
                (
                    "Content-Disposition",
                    'attachment; filename="crossguard-report.md"',
                )
            ],
        )


def run_ui_server(
    *,
    port: int = 0,
    open_browser: bool = True,
    initial_path: str | None = None,
) -> int:
    """Start the local CrossAgent Guard Web UI server until Ctrl+C."""
    resolved_initial = ""
    if initial_path:
        resolved_initial = str(Path(initial_path).expanduser().resolve())

    server = CrossGuardHTTPServer(
        port=port,
        initial_path=resolved_initial,
        quiet=True,
    )
    print(f"CrossAgent Guard v{__version__} Local Web UI", flush=True)
    print(f"  URL:  {server.url}", flush=True)
    print(f"  Bind: {server.bind_host}:{server.port} (loopback only)", flush=True)
    print("  Press Ctrl+C to stop.", flush=True)

    if open_browser:
        webbrowser.open(server.url)

    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nShutting down CrossAgent Guard Local Web UI...", flush=True)
    finally:
        server.server_close()

    return 0
