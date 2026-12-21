#!/usr/bin/python3
from __future__ import annotations

"""Reusable zero-dependency Python Client SDK for mail-keygate.

Enforces:
- ProxyHandler({}) to bypass HTTP_PROXY / HTTPS_PROXY / ALL_PROXY.
- Loopback-only 127.0.0.1:<port> addressing (port > MAIL_KEYGATE_PORT > 4196).
- X-Mail-Keygate-Timeout forwarding with +5s socket headroom.
- Typed exception hierarchy mapped from HTTP status codes.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import http.client
import json
import os
import re
import socket
import stat
import unicodedata
import urllib.error
import urllib.request
from typing import Any

DEFAULT_PORT = 4196
MIN_PORT = 1024
MAX_PORT = 65535
DEFAULT_TIMEOUT = 35
MIN_TIMEOUT = 5
MAX_TIMEOUT = 120
SOCKET_HEADROOM_SECONDS = 5
MIN_CALLER_TOKEN_LEN = 32
MAX_CALLER_TOKEN_BYTES = 4096
MAX_RESP_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_ERR_BYTES = 65536
MAX_ERR_CODE_LEN = 64
MAX_ERR_MSG_LEN = 256

_ANSI_CSI_OSC_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _sanitize_error_text(val: str, limit: int) -> str:
    cleaned = _ANSI_CSI_OSC_RE.sub("", val)
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) not in ("Cc", "Cf"))
    return cleaned[:limit]

_PROFILE_SEGMENT_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\Z")


class MailKeygateError(Exception):
    """Base exception for all mail-keygate client failures."""

    def __init__(self, status_code: int | None, error_code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message


class BadRequestError(MailKeygateError):
    """Raised on HTTP 400 or 413."""


class UnauthorizedError(MailKeygateError):
    """Raised on HTTP 401."""


class PolicyRefusedError(MailKeygateError):
    """Raised on HTTP 403."""


class RateLimitError(MailKeygateError):
    """Raised on HTTP 429."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        message: str,
        retry_after_seconds: int = 1,
    ) -> None:
        super().__init__(status_code, error_code, message)
        self.retry_after_seconds = retry_after_seconds


class UpstreamMailError(MailKeygateError):
    """Raised on HTTP 502 or 504."""


class ServiceUnavailableError(MailKeygateError):
    """Raised on HTTP 503."""


class DaemonUnreachableError(MailKeygateError):
    """Raised when 127.0.0.1:<port> cannot be reached."""

    def __init__(self, message: str) -> None:
        super().__init__(None, "daemon_unreachable", message)


def _resolve_client_port(port: int | None) -> int:
    if port is not None:
        if isinstance(port, bool) or not isinstance(port, int) or port < MIN_PORT or port > MAX_PORT:
            raise ValueError(f"port must be an integer in {MIN_PORT}..{MAX_PORT}, got: {port!r}")
        return port
    env_raw = os.environ.get("MAIL_KEYGATE_PORT")
    if env_raw is not None and env_raw.strip() != "":
        s = env_raw.strip()
        if not s.isascii() or not s.isdigit():
            raise ValueError(f"invalid MAIL_KEYGATE_PORT: {env_raw!r}")
        parsed = int(s)
        if parsed < MIN_PORT or parsed > MAX_PORT:
            raise ValueError(f"MAIL_KEYGATE_PORT out of range {MIN_PORT}..{MAX_PORT}: {parsed}")
        return parsed
    return DEFAULT_PORT


def _validate_timeout(timeout: int) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < MIN_TIMEOUT or timeout > MAX_TIMEOUT:
        raise ValueError(f"timeout must be an integer in {MIN_TIMEOUT}..{MAX_TIMEOUT}, got: {timeout!r}")
    return timeout


def _validate_caller_token(token: object) -> str:
    if not isinstance(token, str) or not token:
        raise ValueError("caller_token must be a non-empty string")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        raise ValueError("caller_token must contain printable ASCII characters only (no whitespace or control chars)")
    if len(token) < MIN_CALLER_TOKEN_LEN:
        raise ValueError(f"caller_token must be at least {MIN_CALLER_TOKEN_LEN} characters")
    return token


def _read_caller_token_file(path: object) -> str:
    if not isinstance(path, str) or not path or any(ch in path for ch in ("\r", "\n", "\x00")):
        raise ValueError("caller_token_file must be a valid non-empty path")
    lstat_res = os.lstat(path)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    is_reparse = bool(getattr(lstat_res, "st_file_attributes", 0) & reparse_flag)
    if is_reparse or stat.S_ISLNK(lstat_res.st_mode) or not stat.S_ISREG(lstat_res.st_mode):
        raise ValueError("caller_token_file must be a regular non-symlink file")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise ValueError("caller_token_file must be a regular file")
        if fstat_res.st_size > MAX_CALLER_TOKEN_BYTES:
            raise ValueError("caller_token_file exceeds maximum size")
        with os.fdopen(fd, "rb") as f:
            fd = -1
            raw_bytes = f.read(MAX_CALLER_TOKEN_BYTES + 1)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw_bytes) > MAX_CALLER_TOKEN_BYTES:
        raise ValueError("caller_token_file exceeds maximum size")
    try:
        text = raw_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("caller_token_file must contain ASCII characters only") from exc
    if text.endswith("\r\n"):
        token = text[:-2]
    elif text.endswith("\n"):
        token = text[:-1]
    else:
        token = text
    return _validate_caller_token(token)


def _validate_profile_segment(profile: object) -> str:
    if not isinstance(profile, str) or not _PROFILE_SEGMENT_RE.match(profile) or ".." in profile:
        raise ValueError(f"invalid profile identifier: {profile!r}")
    return profile


def _map_http_error(exc: urllib.error.HTTPError) -> MailKeygateError:
    status = exc.code
    raw_body = b""
    try:
        raw_body = exc.read(MAX_ERR_BYTES + 1)
    except OSError:
        pass
    parsed: dict[str, Any] = {}
    if raw_body and len(raw_body) <= MAX_ERR_BYTES:
        try:
            obj = json.loads(raw_body.decode("utf-8"))
            if isinstance(obj, dict):
                parsed = obj
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

    raw_code = str(parsed.get("error") or parsed.get("status") or f"http_{status}")
    raw_msg = str(
        parsed.get("message") or parsed.get("error") or parsed.get("status") or exc.reason or f"HTTP {status}"
    )
    error_code = _sanitize_error_text(raw_code, MAX_ERR_CODE_LEN) or f"http_{status}"
    message = _sanitize_error_text(raw_msg, MAX_ERR_MSG_LEN) or f"HTTP {status}"

    if status in (400, 413):
        return BadRequestError(status, error_code, message)
    if status == 401:
        return UnauthorizedError(status, error_code, message)
    if status == 403:
        return PolicyRefusedError(status, error_code, message)
    if status == 429:
        retry_raw = parsed.get("retry_after_seconds", 1)
        retry_after = retry_raw if isinstance(retry_raw, int) and not isinstance(retry_raw, bool) else 1
        return RateLimitError(status, error_code, message, retry_after_seconds=retry_after)
    if status in (502, 504):
        return UpstreamMailError(status, error_code, message)
    if status == 503:
        return ServiceUnavailableError(status, error_code, message)
    return MailKeygateError(status, error_code, message)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects (even on loopback)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if fp is not None:
            try:
                fp.close()
            except OSError:
                pass
        raise UpstreamMailError(code, "redirect_refused", f"HTTP redirect ({code}) refused by client")


class MailKeygateClient:
    """Zero-dependency loopback HTTP JSON client for mail-keygate."""

    def __init__(
        self,
        port: int | None = None,
        default_timeout: int = DEFAULT_TIMEOUT,
        *,
        caller_token: str | None = None,
        caller_token_file: str | None = None,
    ) -> None:
        if caller_token is not None and caller_token_file is not None:
            raise ValueError("specify at most one of caller_token or caller_token_file")
        if caller_token is not None:
            self._caller_token: str | None = _validate_caller_token(caller_token)
        elif caller_token_file is not None:
            self._caller_token = _read_caller_token_file(caller_token_file)
        else:
            self._caller_token = None
        self.port = _resolve_client_port(port)
        self.default_timeout = _validate_timeout(default_timeout)
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler(),
        )

    def _request_json(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        eff_timeout = self.default_timeout if timeout is None else _validate_timeout(timeout)
        url = f"{self.base_url}{path}"
        headers: dict[str, str] = {"Accept": "application/json"}
        if self._caller_token is not None and method == "POST" and path.startswith("/v1/profiles/"):
            headers["Authorization"] = f"Bearer {self._caller_token}"
        data: bytes | None = None
        if method == "POST":
            body_obj = {} if payload is None else payload
            data = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["X-Mail-Keygate-Timeout"] = str(eff_timeout)

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=eff_timeout + SOCKET_HEADROOM_SECONDS) as resp:
                raw_cl = resp.headers.get("Content-Length") if resp.headers is not None else None
                expected_cl: int | None = None
                if raw_cl is not None:
                    s_cl = raw_cl.strip()
                    if s_cl.isascii() and s_cl.isdigit():
                        expected_cl = int(s_cl)
                        if expected_cl > MAX_RESP_BYTES:
                            raise UpstreamMailError(502, "response_too_large", "response exceeds 20 MB cap")
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(min(65536, (MAX_RESP_BYTES + 1) - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > MAX_RESP_BYTES:
                        raise UpstreamMailError(502, "response_too_large", "response exceeds 20 MB cap")
                if expected_cl is not None and total < expected_cl:
                    raise http.client.IncompleteRead(b"".join(chunks), expected_cl - total)
                raw = b"".join(chunks)
        except urllib.error.HTTPError as exc:
            raise _map_http_error(exc) from exc
        except http.client.HTTPException as exc:
            raise UpstreamMailError(502, "http_protocol_error", f"HTTP protocol error from daemon: {exc}") from exc
        except (urllib.error.URLError, OSError, socket.timeout, TimeoutError) as exc:
            raise DaemonUnreachableError(f"cannot reach mail-keygate at {self.base_url}: {exc}") from exc

        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpstreamMailError(502, "invalid_json", f"invalid JSON from daemon: {exc}") from exc
        if not isinstance(decoded, dict):
            raise UpstreamMailError(502, "invalid_response", "daemon returned non-object JSON")
        return decoded

    def health(self, *, timeout: int | None = None) -> dict[str, Any]:
        """Query GET /health."""
        return self._request_json("GET", "/health", timeout=timeout)

    def canary_status(self, *, timeout: int | None = None) -> dict[str, Any]:
        """Query GET /v1/canary/status."""
        return self._request_json("GET", "/v1/canary/status", timeout=timeout)

    def list_folders(self, profile: str, *, timeout: int | None = None) -> dict[str, Any]:
        """List IMAP folders permitted for profile."""
        prof = _validate_profile_segment(profile)
        return self._request_json("POST", f"/v1/profiles/{prof}/imap/list-folders", {}, timeout=timeout)

    def search(
        self,
        profile: str,
        folder: str,
        *,
        since_date: str | None = None,
        query: str | None = None,
        limit: int | None = None,
        order: str = "desc",
        include_metadata: bool = False,
        include_headers: bool = False,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Search messages in a read-only IMAP folder."""
        prof = _validate_profile_segment(profile)
        body: dict[str, Any] = {
            "folder": folder,
            "order": order,
            "include_metadata": include_metadata,
            "include_headers": include_headers,
        }
        if since_date is not None:
            body["since_date"] = since_date
        if query is not None:
            body["query"] = query
        if limit is not None:
            body["limit"] = limit
        return self._request_json("POST", f"/v1/profiles/{prof}/imap/search", body, timeout=timeout)

    def fetch(
        self,
        profile: str,
        folder: str,
        uids: list[str],
        *,
        max_body_bytes: int | None = None,
        include_raw: bool = False,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Fetch bounded read-only IMAP messages by UID."""
        prof = _validate_profile_segment(profile)
        body: dict[str, Any] = {
            "folder": folder,
            "uids": list(uids),
            "include_raw": include_raw,
        }
        if max_body_bytes is not None:
            body["max_body_bytes"] = max_body_bytes
        return self._request_json("POST", f"/v1/profiles/{prof}/imap/fetch", body, timeout=timeout)

    def send(
        self,
        profile: str,
        *,
        subject: str,
        text_body: str,
        to: str | None = None,
        html_body: str | None = None,
        attachments: list[dict[str, Any]] | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Send an email via a policy-pinned SMTP profile."""
        prof = _validate_profile_segment(profile)
        body: dict[str, Any] = {
            "subject": subject,
            "text_body": text_body,
        }
        if to is not None:
            body["to"] = to
        if html_body is not None:
            body["html_body"] = html_body
        if attachments is not None:
            body["attachments"] = attachments
        return self._request_json("POST", f"/v1/profiles/{prof}/smtp/send", body, timeout=timeout)
