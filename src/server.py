#!/usr/bin/python3
from __future__ import annotations

"""Hardened localhost-only HTTP JSON daemon for mail-keygate.

Runs as dedicated unprivileged OS system account `_mailgate`
(`/usr/bin/python3 -I -B /usr/local/libexec/mail-keygate/server.py`).
Policies are loaded from root-owned `/etc/mail-keygate/policies.json` (`0644`).
Credentials live in `/etc/mail-keygate/keys/<key_id>.key` (`0640 root:_mailgate`).

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import hmac
import http.server
import json
import os
import re
import signal
import socket
import stat
import sys
import threading
import time
import urllib.parse
from typing import Any

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import config as cfg_mod
    from . import imap_client as imap_mod
    from . import redact as redact_mod
    from . import smtp_client as smtp_mod
else:
    import config as cfg_mod  # noqa: E402
    import imap_client as imap_mod  # noqa: E402
    import redact as redact_mod  # noqa: E402
    import smtp_client as smtp_mod  # noqa: E402

BIND_HOST = "127.0.0.1"
CONFIG_PATH = os.environ.get("MAIL_KEYGATE_CONFIG") or cfg_mod.DEFAULT_CONFIG_PATH
KEY_DIR = os.environ.get("MAIL_KEYGATE_KEY_DIR") or cfg_mod.DEFAULT_KEY_DIR
CALLER_DIR = os.environ.get("MAIL_KEYGATE_CALLER_DIR") or cfg_mod.DEFAULT_CALLER_DIR

MIN_CALLER_TOKEN_LEN = 32
MAX_CALLER_TOKEN_BYTES = 4096

MAX_REQ_BYTES = 10 * 1024 * 1024   # 10 MB
MAX_RESP_BYTES = 20 * 1024 * 1024  # 20 MB
CLIENT_READ_TIMEOUT = 30
MAX_CONCURRENT_REQUESTS = 16
SATURATION_WRITE_TIMEOUT = 2
MIN_TIMEOUT = 5
MAX_TIMEOUT = 120
DEFAULT_OP_TIMEOUT = 30

PROFILE_ROUTE_RE = re.compile(
    r"\A/v1/profiles/([a-z0-9][a-z0-9_-]{0,63})/(imap/list-folders|imap/search|imap/fetch|smtp/send)\Z"
)

ALLOWED_ACTION_KEYS: dict[str, frozenset[str]] = {
    "imap/list-folders": frozenset(),
    "imap/search": frozenset({
        "folder",
        "since_date",
        "query",
        "limit",
        "order",
        "include_metadata",
        "include_headers",
    }),
    "imap/fetch": frozenset({
        "folder",
        "uids",
        "max_body_bytes",
        "include_raw",
    }),
    "smtp/send": frozenset({
        "to",
        "subject",
        "text_body",
        "html_body",
        "attachments",
    }),
}


_DARWIN_SYSTEM_SYMLINK_ROOTS = frozenset({"/var", "/tmp", "/etc"})


def _is_darwin_system_alias(path: str) -> bool:
    if sys.platform != "darwin" or path not in _DARWIN_SYSTEM_SYMLINK_ROOTS:
        return False
    try:
        target = os.readlink(path)
        expected = f"private/{path.lstrip('/')}"
        if target != expected:
            return False
        real_target = os.path.join("/", expected)
        st = os.lstat(real_target)
        return stat.S_ISDIR(st.st_mode) and st.st_uid == 0
    except OSError:
        return False


def _has_symlink_parent(full_path: str) -> bool:
    """Return True if the immediate parent or any ancestor directory is a symlink/reparse point."""
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    parent = os.path.dirname(full_path)
    if not parent:
        return True
    try:
        imm = os.lstat(parent)
    except OSError:
        return True
    if bool(getattr(imm, "st_file_attributes", 0) & reparse_flag) or stat.S_ISLNK(imm.st_mode) or not stat.S_ISDIR(imm.st_mode):
        return True

    cur = parent
    while True:
        try:
            st = os.lstat(cur)
        except OSError:
            return True
        if bool(getattr(st, "st_file_attributes", 0) & reparse_flag):
            return True
        if stat.S_ISLNK(st.st_mode):
            if _is_darwin_system_alias(cur):
                return False
            return True
        if not stat.S_ISDIR(st.st_mode):
            return True
        nxt = os.path.dirname(cur)
        if nxt == cur:
            break
        cur = nxt
    return False


def read_caller_token(token_file: str, caller_dir: str | None = None) -> str | None:
    """Load a per-caller Bearer token safely, returning None on any error.

    Validates token_file syntax via config.validate_caller_token_file(), refuses
    symlink parent directories, symlinks, NTFS reparse points, hardlinks,
    world-accessible or writable POSIX modes, unexpected owners, non-regular
    files, oversized files, non-printable/whitespace/control characters, and
    tokens shorter than 32 bytes.
    """
    try:
        validated = cfg_mod.validate_caller_token_file(token_file)
    except cfg_mod.ConfigError:
        return None

    if os.path.isabs(validated):
        full_path = validated
    else:
        base_dir = CALLER_DIR if caller_dir is None else caller_dir
        if not isinstance(base_dir, str) or not base_dir:
            return None
        full_path = os.path.join(base_dir, validated)

    if _has_symlink_parent(full_path):
        return None

    try:
        lstat_res = os.lstat(full_path)
    except OSError:
        return None

    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    is_reparse = bool(getattr(lstat_res, "st_file_attributes", 0) & reparse_flag)
    if is_reparse or stat.S_ISLNK(lstat_res.st_mode) or not stat.S_ISREG(lstat_res.st_mode):
        return None

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(full_path, flags)
    except OSError:
        return None

    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode) or fstat_res.st_size > MAX_CALLER_TOKEN_BYTES:
            return None
        if os.name == "posix":
            if lstat_res.st_dev != fstat_res.st_dev or lstat_res.st_ino != fstat_res.st_ino:
                return None
            if fstat_res.st_mode & 0o007:
                return None
            if fstat_res.st_mode & 0o222:
                return None
            if fstat_res.st_nlink != 1:
                return None
            if fstat_res.st_uid not in (os.geteuid(), 0):
                return None
        with os.fdopen(fd, "rb") as f:
            fd = -1  # owned by file object now
            raw_bytes = f.read(MAX_CALLER_TOKEN_BYTES + 1)
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw_bytes) > MAX_CALLER_TOKEN_BYTES:
        return None
    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None

    # Strip at most one trailing line terminator written by openssl/shell tools
    if text.endswith("\r\n"):
        token = text[:-2]
    elif text.endswith("\n"):
        token = text[:-1]
    else:
        token = text

    if len(token) < MIN_CALLER_TOKEN_LEN:
        return None
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        return None
    return token


def _extract_bearer_token(auth_headers: list[str]) -> str | None:
    """Return the token from a single valid 'Bearer <token>' header, else None."""
    if len(auth_headers) != 1:
        return None
    raw = auth_headers[0]
    if len(raw) <= 7 or raw[:7].lower() != "bearer ":
        return None
    token = raw[7:]
    if not token or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        return None
    return token


def log_request(method: str, path: str, profile: str, status: int, elapsed_ms: int) -> None:
    if sys.stdout is None:
        return
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    m_s = redact_mod.sanitize_log_field(method, 16)
    p_s = redact_mod.sanitize_log_field(path, 96)
    prof_s = redact_mod.sanitize_log_field(profile, 64)
    try:
        sys.stdout.write(f"{ts} {m_s} {p_s} {prof_s} {status} {elapsed_ms}ms\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def log_info(msg: str) -> None:
    if sys.stdout is None:
        return
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        sys.stdout.write(f"{ts} [mail-keygate] {redact_mod.sanitize_log_field(msg, 200)}\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


class MailKeygateHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = CLIENT_READ_TIMEOUT

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_port
        return {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _send_json(
        self,
        status: int,
        obj: dict[str, Any],
        *,
        check_resp_limit: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> int:
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        if check_resp_limit and len(body) > MAX_RESP_BYTES:
            err_body = json.dumps(
                {"error": "response_too_large", "message": "response exceeds 20 MB cap"},
                separators=(",", ":"),
            ).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err_body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(err_body)
            return 502

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for hname, hval in extra_headers.items():
                self.send_header(hname, hval)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        return status

    def _check_host_and_origin(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in self._allowed_hosts():
            self._send_json(403, {"error": "forbidden", "message": "forbidden host"})
            return False
        if self.headers.get("Origin") is not None:
            self._send_json(403, {"error": "forbidden", "message": "browser origins not allowed"})
            return False
        return True

    def _parse_url_path(self) -> tuple[str | None, int]:
        raw_url = self.path or ""
        if not raw_url.startswith("/") or "\r" in raw_url or "\n" in raw_url or "\x00" in raw_url:
            status = self._send_json(400, {"error": "bad_request", "message": "malformed request target"})
            return None, status
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme or parsed.netloc:
            status = self._send_json(400, {"error": "bad_request", "message": "malformed request target"})
            return None, status
        if parsed.fragment or "#" in raw_url or ".." in parsed.path or "?" in raw_url or parsed.query:
            status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
            return None, status
        return parsed.path, 200

    def do_GET(self) -> None:
        started = time.monotonic()
        if not self._check_host_and_origin():
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("GET", self.path or "/", "-", 403, elapsed_ms)
            return
        path, parse_status = self._parse_url_path()
        if path is None:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("GET", self.path or "/", "-", parse_status, elapsed_ms)
            return

        key_dir = self.server.key_dir

        if path == "/health":
            accounts_out: dict[str, str] = {}
            for aid, acfg in self.server.accounts.items():
                try:
                    redact_mod.load_key_file(key_dir, acfg["key_id"])
                    accounts_out[aid] = "present"
                except redact_mod.KeyMissingError:
                    accounts_out[aid] = "absent"

            profiles_out: dict[str, dict[str, bool]] = {}
            for pid, pcfg in self.server.profiles.items():
                profiles_out[pid] = {
                    "imap_read": pcfg["imap_read"] is not None,
                    "smtp_send": pcfg["smtp_send"] is not None,
                }

            status = self._send_json(
                200,
                {"status": "ok", "accounts": accounts_out, "profiles": profiles_out},
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("GET", path, "-", status, elapsed_ms)
            return

        if path == "/v1/canary/status":
            try:
                redact_mod.load_key_file(key_dir, "canary", is_canary=True)
                status = self._send_json(200, {"status": "present"})
            except redact_mod.KeyMissingError:
                status = self._send_json(503, {"status": "absent"})
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("GET", path, "-", status, elapsed_ms)
            return

        status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
        elapsed_ms = int((time.monotonic() - started) * 1000)
        log_request("GET", path, "-", status, elapsed_ms)

    def _check_caller_auth(self, profile_cfg: dict[str, Any]) -> int | None:
        """Enforce optional per-profile Bearer token auth; return HTTP status on rejection, else None."""
        token_file = profile_cfg.get("caller_token_file")
        if not token_file:
            return None
        expected = read_caller_token(token_file, self.server.caller_dir)
        if expected is None:
            return self._send_json(
                503,
                {"error": "caller_auth_unavailable", "message": "caller authentication unavailable"},
            )
        provided = _extract_bearer_token(self.headers.get_all("Authorization") or [])
        if provided is None:
            return self._send_json(
                401,
                {"error": "unauthorized", "message": "missing or malformed Authorization header"},
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
        if not hmac.compare_digest(provided, expected):
            return self._send_json(
                403,
                {"error": "forbidden", "message": "invalid caller token"},
            )
        return None

    def do_POST(self) -> None:
        started = time.monotonic()
        if not self._check_host_and_origin():
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("POST", self.path or "/", "-", 403, elapsed_ms)
            return

        path, parse_status = self._parse_url_path()
        if path is None:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("POST", self.path or "/", "-", parse_status, elapsed_ms)
            return

        m = PROFILE_ROUTE_RE.match(path)
        if m is None:
            status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("POST", path, "-", status, elapsed_ms)
            return

        profile_id, action = m.group(1), m.group(2)
        profile_cfg = self.server.profiles.get(profile_id)
        if profile_cfg is None:
            status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
            elapsed_ms = int((time.monotonic() - started) * 1000)
            log_request("POST", path, profile_id, status, elapsed_ms)
            return

        # Opt-in per-caller Bearer token authentication (fail-closed before reading credentials or body)
        auth_status = self._check_caller_auth(profile_cfg)
        if auth_status is not None:
            log_request("POST", path, profile_id, auth_status, int((time.monotonic() - started) * 1000))
            return

        # Anti-smuggling: reject Transfer-Encoding and missing/duplicate/invalid Content-Length
        if self.headers.get_all("Transfer-Encoding"):
            status = self._send_json(400, {"error": "bad_request", "message": "transfer-encoding not supported"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) != 1:
            status = self._send_json(400, {"error": "bad_request", "message": "invalid content-length"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        cl_raw = cl_headers[0].strip()
        if not cl_raw or not cl_raw.isascii() or not cl_raw.isdigit():
            status = self._send_json(400, {"error": "bad_request", "message": "invalid content-length"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        cl = int(cl_raw)
        if cl > MAX_REQ_BYTES:
            status = self._send_json(413, {"error": "request_too_large", "message": "request too large"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        # Validate optional X-Mail-Keygate-Timeout (5..120)
        cap_key = "smtp_send" if action == "smtp/send" else "imap_read"
        cap_cfg = profile_cfg.get(cap_key)
        timeout = cap_cfg["default_timeout_seconds"] if cap_cfg is not None else DEFAULT_OP_TIMEOUT

        timeout_headers = self.headers.get_all("X-Mail-Keygate-Timeout") or []
        if len(timeout_headers) > 1:
            status = self._send_json(400, {"error": "bad_request", "message": "duplicate timeout header"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return
        if len(timeout_headers) == 1:
            raw_to = timeout_headers[0].strip()
            if not raw_to or not raw_to.isascii() or not raw_to.isdigit():
                status = self._send_json(400, {"error": "bad_request", "message": "invalid X-Mail-Keygate-Timeout"})
                log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
                return
            timeout = int(raw_to)
            if timeout < MIN_TIMEOUT or timeout > MAX_TIMEOUT:
                status = self._send_json(400, {"error": "bad_request", "message": "invalid X-Mail-Keygate-Timeout"})
                log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
                return

        body = self.rfile.read(cl) if cl > 0 else b""
        if len(body) != cl:
            status = self._send_json(400, {"error": "bad_request", "message": "truncated request body"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        try:
            text_body = body.decode("utf-8")
            payload = cfg_mod.parse_strict_json(text_body)
        except (UnicodeDecodeError, json.JSONDecodeError, cfg_mod.ConfigError):
            status = self._send_json(400, {"error": "bad_request", "message": "invalid JSON request body"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        if not isinstance(payload, dict):
            status = self._send_json(400, {"error": "bad_request", "message": "request body must be a JSON object"})
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        allowed_keys = ALLOWED_ACTION_KEYS[action]
        extra_keys = set(payload.keys()) - allowed_keys
        if extra_keys:
            status = self._send_json(
                400,
                {"error": "bad_request", "message": f"unknown request keys: {sorted(extra_keys)}"},
            )
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        account_cfg = self.server.accounts[profile_cfg["account"]]
        key_dir = self.server.key_dir

        try:
            if action == "imap/list-folders":
                result = imap_mod.list_folders(
                    profile_id, profile_cfg, account_cfg, key_dir, timeout
                )
            elif action == "imap/search":
                result = imap_mod.search_messages(
                    profile_id, profile_cfg, account_cfg, key_dir, payload, timeout
                )
            elif action == "imap/fetch":
                result = imap_mod.fetch_messages(
                    profile_id, profile_cfg, account_cfg, key_dir, payload, timeout
                )
            elif action == "smtp/send":
                result = smtp_mod.send_message(
                    profile_id,
                    profile_cfg,
                    account_cfg,
                    key_dir,
                    payload,
                    timeout,
                    rate_limiter=self.server.rate_limiter,
                )
            else:
                status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
                log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
                return
        except redact_mod.OperationError as exc:
            err_body: dict[str, Any] = {"error": exc.error_code, "message": exc.message}
            err_body.update(exc.extra)
            status = self._send_json(exc.status_code, err_body)
            log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))
            return

        status = self._send_json(200, result, check_resp_limit=True)
        log_request("POST", path, profile_id, status, int((time.monotonic() - started) * 1000))

    def _reject_other_method(self) -> None:
        started = time.monotonic()
        if not self._check_host_and_origin():
            log_request(self.command or "OTHER", self.path or "/", "-", 403, int((time.monotonic() - started) * 1000))
            return
        status = self._send_json(403, {"error": "forbidden", "message": "forbidden"})
        log_request(self.command or "OTHER", self.path or "/", "-", status, int((time.monotonic() - started) * 1000))

    do_PUT = _reject_other_method
    do_DELETE = _reject_other_method
    do_PATCH = _reject_other_method
    do_HEAD = _reject_other_method
    do_OPTIONS = _reject_other_method


class MailKeygateServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        cfg: dict[str, Any],
        key_dir: str = KEY_DIR,
        max_concurrent: int = MAX_CONCURRENT_REQUESTS,
        rate_limiter: smtp_mod._SendRateLimiter | None = None,
        caller_dir: str | None = None,
    ) -> None:
        self.accounts: dict[str, dict[str, Any]] = cfg["accounts"]
        self.profiles: dict[str, dict[str, Any]] = cfg["profiles"]
        self.key_dir = key_dir
        self.caller_dir = CALLER_DIR if caller_dir is None else caller_dir
        self._concurrency_sem = threading.BoundedSemaphore(max_concurrent)
        self.rate_limiter = smtp_mod._SendRateLimiter() if rate_limiter is None else rate_limiter
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._concurrency_sem.acquire(blocking=False):
            body = b'{"error":"server_busy","message":"server busy"}'
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            try:
                request.settimeout(SATURATION_WRITE_TIMEOUT)
                request.sendall(resp)
                request.shutdown(socket.SHUT_WR)
                request.settimeout(0.1)
                if request.recv(4096):
                    request.setblocking(False)
                    for _ in range(3):
                        if not request.recv(4096):
                            break
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._concurrency_sem.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_sem.release()


def build_server(
    config_path: str | None = None,
    key_dir: str | None = None,
    caller_dir: str | None = None,
) -> MailKeygateServer:
    """Load and validate config and construct a bound MailKeygateServer."""
    resolved_config = (
        config_path
        if config_path is not None
        else (os.environ.get("MAIL_KEYGATE_CONFIG") or cfg_mod.DEFAULT_CONFIG_PATH)
    )
    resolved_key_dir = (
        key_dir
        if key_dir is not None
        else (os.environ.get("MAIL_KEYGATE_KEY_DIR") or cfg_mod.DEFAULT_KEY_DIR)
    )
    resolved_caller_dir = (
        caller_dir
        if caller_dir is not None
        else (os.environ.get("MAIL_KEYGATE_CALLER_DIR") or cfg_mod.DEFAULT_CALLER_DIR)
    )
    cfg = cfg_mod.load_config(resolved_config)
    port = cfg["port"]
    return MailKeygateServer(
        (BIND_HOST, port),
        MailKeygateHandler,
        cfg=cfg,
        key_dir=resolved_key_dir,
        caller_dir=resolved_caller_dir,
    )


def main() -> int:
    try:
        server = build_server()
    except cfg_mod.ConfigError as exc:
        log_info(f"FATAL config error: {exc}")
        return 1

    port = server.server_port

    def _handle_sig(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    log_info(
        f"listening on http://{BIND_HOST}:{port} "
        f"(accounts={len(server.accounts)} profiles={len(server.profiles)})"
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()
        log_info("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
