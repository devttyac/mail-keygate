#!/usr/bin/python3
from __future__ import annotations

"""Secret loading, recursive redaction, and operation error types for mail-keygate.

Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import base64
import os
import quopri
import re
import stat
import unicodedata
import urllib.parse
from typing import Any

MIN_KEY_LEN = 12
MAX_KEY_BYTES = 4096


class OperationError(Exception):
    """Structured error mapped to an HTTP response by server.py."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        message: str,
        extra: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        self.extra = dict(extra) if extra else {}


class KeyMissingError(OperationError):
    """Raised when a required key file is absent, unreadable, or malformed."""

    def __init__(self, message: str = "key not configured") -> None:
        super().__init__(503, "key_not_configured", message)


class BadRequestOperationError(OperationError):
    def __init__(self, message: str, error_code: str = "bad_request") -> None:
        super().__init__(400, error_code, message)


class PolicyRefusedOperationError(OperationError):
    def __init__(self, message: str, error_code: str = "policy_refused") -> None:
        super().__init__(403, error_code, message)


class PayloadTooLargeOperationError(OperationError):
    def __init__(self, message: str, error_code: str = "payload_too_large") -> None:
        super().__init__(413, error_code, message)


class RateLimitOperationError(OperationError):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            429,
            "rate_limit_exceeded",
            "rate limit exceeded",
            extra={"retry_after_seconds": retry_after_seconds},
        )
        self.retry_after_seconds = retry_after_seconds


class UpstreamOperationError(OperationError):
    def __init__(self, message: str, error_code: str = "upstream_error") -> None:
        super().__init__(502, error_code, message)


class UpstreamTimeoutOperationError(OperationError):
    def __init__(self, message: str = "upstream timeout") -> None:
        super().__init__(504, "upstream_timeout", message)


def load_key_file(key_dir: str, key_id: str, is_canary: bool = False) -> str:
    """Load a key file safely, refusing symlinks, special files, and undersized keys."""
    if is_canary:
        filename = "canary.key"
    else:
        if (
            not isinstance(key_id, str)
            or not key_id
            or key_id == "canary"
            or "/" in key_id
            or "\\" in key_id
            or ".." in key_id
            or "\x00" in key_id
        ):
            raise KeyMissingError("invalid key identifier")
        filename = f"{key_id}.key"

    full_path = os.path.join(key_dir, filename)
    try:
        lstat_res = os.lstat(full_path)
    except OSError as exc:
        raise KeyMissingError("key file unavailable") from exc

    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    is_reparse = bool(getattr(lstat_res, "st_file_attributes", 0) & reparse_flag)
    if is_reparse or stat.S_ISLNK(lstat_res.st_mode) or not stat.S_ISREG(lstat_res.st_mode):
        raise KeyMissingError("key file must be a regular non-symlink file")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(full_path, flags)
    except OSError as exc:
        raise KeyMissingError("key file unavailable") from exc

    try:
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise KeyMissingError("key file must be a regular file")
        if fstat_res.st_size > MAX_KEY_BYTES:
            raise KeyMissingError("key file exceeds maximum size")
        with os.fdopen(fd, "rb") as f:
            fd = -1  # owned by file object now
            raw_bytes = f.read(MAX_KEY_BYTES + 1)
    except KeyMissingError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise KeyMissingError("key file read error") from exc

    if len(raw_bytes) > MAX_KEY_BYTES:
        raise KeyMissingError("key file exceeds maximum size")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KeyMissingError("key file is not valid UTF-8") from exc

    secret = text.strip()
    if not secret or any(ch in secret for ch in ("\r", "\n", "\x00")):
        raise KeyMissingError("key file is empty or contains invalid characters")
    if not is_canary and len(secret) < MIN_KEY_LEN:
        raise KeyMissingError("key file shorter than minimum length")
    return secret


def has_unsafe_control_chars(val: str) -> bool:
    """Return True if val contains C0/C1 controls, DEL, line/para separators, Cf, or Tag-block chars."""
    for ch in val:
        code = ord(ch)
        if (
            code < 0x20
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or code in (0x2028, 0x2029)
            or (0xE0000 <= code <= 0xE007F)
            or unicodedata.category(ch) == "Cf"
        ):
            return True
    return False


def strip_unsafe_chars(val: str, *, allow_body_whitespace: bool = False) -> str:
    """Strip C0/C1 controls, DEL, line/para separators, Unicode Cf, and Tag-block characters."""
    text = val.replace("\r\n", "\n") if allow_body_whitespace else val
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if allow_body_whitespace and ch in ("\t", "\n"):
            out.append(ch)
            continue
        if (
            code < 0x20
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or code in (0x2028, 0x2029)
            or (0xE0000 <= code <= 0xE007F)
            or unicodedata.category(ch) == "Cf"
        ):
            continue
        out.append(ch)
    return "".join(out)


def _secret_variants(secret: str) -> list[str]:
    if not secret:
        return []
    raw_bytes = secret.encode("utf-8")
    b64_padded = base64.b64encode(raw_bytes).decode("ascii")
    url_upper = urllib.parse.quote(secret, safe="")
    url_lower = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), url_upper)
    qp_str = quopri.encodestring(raw_bytes).decode("ascii").strip()

    variants = {secret, b64_padded, url_upper, url_lower, qp_str}

    # Include unpadded/mid-stream base64 substrings at byte offsets 0, 1, 2
    for offset, drop_lead in ((0, 0), (1, 2), (2, 3)):
        enc = base64.b64encode((b"\x00" * offset) + raw_bytes).decode("ascii").rstrip("=")
        core_exact = enc[drop_lead:]
        if len(core_exact) >= 8:
            variants.add(core_exact)
        if (offset + len(raw_bytes)) % 3 != 0:
            core_mid = enc[drop_lead:-1]
            if len(core_mid) >= 8:
                variants.add(core_mid)

    variants.discard("")
    return sorted(variants, key=len, reverse=True)


def redact_secret(obj: Any, secret: str) -> Any:
    """Recursively scrub exact UTF-8, base64, and URL-encoded secret variants."""
    variants = _secret_variants(secret)
    if not variants:
        return obj
    byte_variants = [v.encode("utf-8") for v in variants]
    return _redact_with_variants(obj, variants, byte_variants)


def _redact_with_variants(obj: Any, variants: list[str], byte_variants: list[bytes]) -> Any:
    if isinstance(obj, str):
        out = obj
        for v in variants:
            if v in out:
                out = out.replace(v, "[REDACTED]")
        return out
    if isinstance(obj, bytes):
        out_b = obj
        for bv in byte_variants:
            if bv in out_b:
                out_b = out_b.replace(bv, b"[REDACTED]")
        return out_b
    if isinstance(obj, dict):
        return {
            _redact_with_variants(k, variants, byte_variants): _redact_with_variants(
                v, variants, byte_variants
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact_with_variants(item, variants, byte_variants) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_with_variants(item, variants, byte_variants) for item in obj)
    return obj


def sanitize_log_field(text: str, limit: int = 120) -> str:
    """Sanitize untrusted strings for single-line ASCII log output."""
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in (text or ""))
    return cleaned[:limit]
