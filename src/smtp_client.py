#!/usr/bin/python3
from __future__ import annotations

"""Policy-pinned SMTP over TLS 1.2+ engine for mail-keygate.

Hard invariants:
- Uses smtplib.SMTP_SSL over TLS 1.2+ exclusively.
- Enforces fixed_from and single allowed recipient per message.
- Unconditionally forbids Cc, Bcc, Reply-To, In-Reply-To, References,
  Resent-*, Return-Receipt-To, Disposition-Notification-To, X-Original-To,
  and Delivered-To headers.
- Checks credential existence (503) before acquiring a rate-limiter slot (429).
- Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import collections
import email.message
import math
import os
import smtplib
import socket
import ssl
import sys
import threading
import time
from typing import Any

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import redact as redact_mod
else:
    import redact as redact_mod  # noqa: E402

ALLOWED_ATTACHMENT_KEYS = frozenset({"filename", "content_type", "content"})
FORBIDDEN_HEADERS = frozenset({
    "cc",
    "bcc",
    "reply-to",
    "in-reply-to",
    "references",
    "return-receipt-to",
    "disposition-notification-to",
    "x-original-to",
    "delivered-to",
})


class _SendRateLimiter:
    """In-memory per-profile sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, collections.deque[float]] = {}

    def acquire(
        self,
        profile_id: str,
        max_sends: int,
        window_seconds: int,
        *,
        now: float | None = None,
    ) -> None:
        ts = time.monotonic() if now is None else now
        cutoff = ts - float(window_seconds)
        with self._lock:
            dq = self._windows.setdefault(profile_id, collections.deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_sends:
                retry_after = max(1, int(math.ceil((dq[0] + float(window_seconds)) - ts)))
                raise redact_mod.RateLimitOperationError(retry_after)
            dq.append(ts)

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()


DEFAULT_RATE_LIMITER = _SendRateLimiter()


def _has_header_break(val: str) -> bool:
    return redact_mod.has_unsafe_control_chars(val)


def _validate_filename(name: object) -> str:
    if not isinstance(name, str) or not name or len(name) > 255:
        raise redact_mod.BadRequestOperationError("attachment filename must be a non-empty string up to 255 chars")
    if redact_mod.has_unsafe_control_chars(name):
        raise redact_mod.BadRequestOperationError("attachment filename contains unsafe control or formatting characters")
    if "/" in name or "\\" in name or ".." in name:
        raise redact_mod.BadRequestOperationError("attachment filename cannot contain path separators or '..'")
    return name


def _verify_message_invariants(
    msg: email.message.EmailMessage,
    fixed_from: str,
    recipient: str,
) -> None:
    from_vals = msg.get_all("From") or []
    to_vals = msg.get_all("To") or []
    if from_vals != [fixed_from]:
        raise redact_mod.BadRequestOperationError("From header invariant mismatch")
    if to_vals != [recipient]:
        raise redact_mod.BadRequestOperationError("To header invariant mismatch")
    for hdr_name in msg.keys():
        low = hdr_name.lower()
        if low in FORBIDDEN_HEADERS or low.startswith("resent-"):
            raise redact_mod.PolicyRefusedOperationError(f"forbidden header present: {hdr_name}")


def _close_smtp(conn: smtplib.SMTP_SSL | None) -> None:
    if conn is None:
        return
    try:
        conn.quit()
    except (OSError, smtplib.SMTPException, ssl.SSLError):
        try:
            conn.close()
        except OSError:
            pass


def send_message(
    profile_id: str,
    profile_cfg: dict[str, Any],
    account_cfg: dict[str, Any],
    key_dir: str,
    payload: dict[str, Any],
    timeout_seconds: int,
    *,
    rate_limiter: _SendRateLimiter | None = None,
) -> dict[str, Any]:
    """Validate policy, check key, acquire rate-limit slot, and send via SMTP_SSL."""
    smtp_send = profile_cfg.get("smtp_send")
    if smtp_send is None or account_cfg.get("smtp") is None:
        raise redact_mod.PolicyRefusedOperationError("profile does not allow smtp_send")

    allowed_recipients: list[str] = smtp_send["allowed_recipients"]
    allowed_map = {addr.lower(): addr for addr in allowed_recipients}

    raw_to = payload.get("to")
    if raw_to is None:
        if len(allowed_recipients) == 1:
            to_addr = allowed_recipients[0]
        else:
            raise redact_mod.BadRequestOperationError(
                "to is required when multiple allowed_recipients are configured"
            )
    else:
        if not isinstance(raw_to, str) or not raw_to:
            raise redact_mod.BadRequestOperationError("to must be a non-empty string")
        if _has_header_break(raw_to) or any(ch.isspace() for ch in raw_to):
            raise redact_mod.BadRequestOperationError("to contains invalid whitespace or control characters")
        matched = allowed_map.get(raw_to.lower())
        if matched is None:
            raise redact_mod.PolicyRefusedOperationError("recipient not allowed by profile policy")
        to_addr = matched

    subject = payload.get("subject")
    if not isinstance(subject, str) or not subject:
        raise redact_mod.BadRequestOperationError("subject must be a non-empty string")
    if _has_header_break(subject):
        raise redact_mod.BadRequestOperationError("subject cannot contain CR, LF, or NUL")

    text_body = payload.get("text_body")
    if not isinstance(text_body, str):
        raise redact_mod.BadRequestOperationError("text_body must be a string")

    html_body = payload.get("html_body")
    if html_body is not None and not isinstance(html_body, str):
        raise redact_mod.BadRequestOperationError("html_body must be a string or null")

    raw_attachments = payload.get("attachments")
    parsed_attachments: list[tuple[str, str, str, bytes]] = []
    if raw_attachments is not None:
        if not isinstance(raw_attachments, list):
            raise redact_mod.BadRequestOperationError("attachments must be a list")
        if raw_attachments and not smtp_send["allow_attachments"]:
            raise redact_mod.PolicyRefusedOperationError("attachments are disabled for this profile")

        total_att_bytes = 0
        allowed_mimes = set(smtp_send["allowed_attachment_mime_types"])
        for att in raw_attachments:
            if not isinstance(att, dict):
                raise redact_mod.BadRequestOperationError("each attachment must be a JSON object")
            keys = set(att.keys())
            if keys != ALLOWED_ATTACHMENT_KEYS:
                raise redact_mod.BadRequestOperationError(
                    "attachment must contain exact keys: filename, content_type, content"
                )
            filename = _validate_filename(att["filename"])
            ctype_raw = att["content_type"]
            if not isinstance(ctype_raw, str) or not ctype_raw or _has_header_break(ctype_raw):
                raise redact_mod.BadRequestOperationError("attachment content_type must be a valid MIME string")
            ctype_low = ctype_raw.lower()
            if ctype_low not in allowed_mimes:
                raise redact_mod.PolicyRefusedOperationError(
                    f"attachment content_type {ctype_low!r} not allowed by profile policy"
                )
            maintype, subtype = ctype_low.split("/", 1)
            content_str = att["content"]
            if not isinstance(content_str, str):
                raise redact_mod.BadRequestOperationError("attachment content must be a string")
            content_bytes = content_str.encode("utf-8")
            total_att_bytes += len(content_bytes)
            parsed_attachments.append((filename, maintype, subtype, content_bytes))

        if total_att_bytes > smtp_send["max_attachment_bytes"]:
            raise redact_mod.PayloadTooLargeOperationError(
                f"total attachment size {total_att_bytes} exceeds max_attachment_bytes "
                f"({smtp_send['max_attachment_bytes']})"
            )

    fixed_from = smtp_send["fixed_from"]
    limiter = DEFAULT_RATE_LIMITER if rate_limiter is None else rate_limiter

    password: str | None = None
    conn: smtplib.SMTP_SSL | None = None
    try:
        # Step 2: verify credential exists and meets MIN_KEY_LEN BEFORE consuming rate-limit quota
        password = redact_mod.load_key_file(key_dir, account_cfg["key_id"])

        # Step 3: acquire sliding-window quota slot
        limiter.acquire(
            profile_id,
            smtp_send["max_sends_per_window"],
            smtp_send["window_seconds"],
        )

        # Step 4: construct EmailMessage and verify strict header invariants
        msg = email.message.EmailMessage()
        msg["From"] = fixed_from
        msg["To"] = to_addr
        msg["Subject"] = subject
        msg.set_content(text_body)
        if html_body is not None:
            msg.add_alternative(html_body, subtype="html")
        for filename, maintype, subtype, content_bytes in parsed_attachments:
            msg.add_attachment(
                content_bytes,
                maintype=maintype,
                subtype=subtype,
                filename=os.path.basename(filename),
            )
        _verify_message_invariants(msg, fixed_from, to_addr)

        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        smtp_cfg = account_cfg["smtp"]
        conn = smtplib.SMTP_SSL(
            smtp_cfg["host"],
            smtp_cfg["port"],
            context=ctx,
            timeout=timeout_seconds,
        )
        conn.login(account_cfg["username"], password)
        conn.sendmail(fixed_from, [to_addr], msg.as_bytes())

        accepted_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        result = {"accepted_at": accepted_at, "recipient": to_addr}
        return redact_mod.redact_secret(result, password)
    except redact_mod.OperationError as exc:
        if password:
            exc.message = redact_mod.redact_secret(exc.message, password)
        raise
    except (socket.timeout, TimeoutError) as exc:
        msg_err = redact_mod.redact_secret(f"SMTP timeout: {exc}", password or "")
        raise redact_mod.UpstreamTimeoutOperationError(msg_err) from exc
    except (OSError, smtplib.SMTPException, ssl.SSLError, ValueError) as exc:
        msg_err = redact_mod.redact_secret(f"SMTP error: {exc}", password or "")
        raise redact_mod.UpstreamOperationError(msg_err) from exc
    finally:
        password = None
        _close_smtp(conn)
