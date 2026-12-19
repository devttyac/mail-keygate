#!/usr/bin/python3
from __future__ import annotations

"""Read-only IMAP over TLS 1.2+ engine for mail-keygate.

Hard invariants:
- Zero smtplib imports.
- Zero mutating IMAP commands.
- Every folder is opened exclusively via EXAMINE (conn.is_readonly = True).
- All message reads use BODY.PEEK[] / BODY.PEEK[HEADER.FIELDS (...)].
- Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import base64
import datetime
import email
import email.errors
import email.header
import email.message
import email.policy
import imaplib
import json
import os
import re
import socket
import ssl
import sys
from typing import Any

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import redact as redact_mod
else:
    import redact as redact_mod  # noqa: E402

MAX_FETCH_CUMULATIVE_BYTES = 18 * 1024 * 1024  # 18 MiB
MAX_RAW_RFC822_BYTES = 2097152  # 2 MiB
MAX_FOLDER_LEN = 256
MAX_SEARCH_QUERY_LEN = 500

UID_RE = re.compile(r"\A[1-9][0-9]{0,19}\Z")
DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
UID_RESP_RE = re.compile(rb"\bUID\s+(\d+)")
GM_MSGID_RESP_RE = re.compile(rb"\bX-GM-MSGID\s+(\d+)")
INTERNALDATE_RESP_RE = re.compile(rb'\bINTERNALDATE\s+"([^"]*)"')
LIST_LINE_RE = re.compile(r'\A\(([^)]*)\)\s+(?:"((?:\\.|[^"\\])*)"|NIL)\s+(.*)\Z')

_IMAP_MONTHS = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


def _has_control_chars(val: str) -> bool:
    return redact_mod.has_unsafe_control_chars(val)


def _encode_modified_utf7(name: str) -> str:
    """Encode folder name into IMAP modified UTF-7 (RFC 3501 Section 5.1.3)."""
    out: list[str] = []
    non_ascii: list[str] = []

    def _flush() -> None:
        if not non_ascii:
            return
        raw_utf16 = "".join(non_ascii).encode("utf-16-be")
        b64 = base64.b64encode(raw_utf16).decode("ascii").rstrip("=").replace("/", ",")
        out.append(f"&{b64}-")
        non_ascii.clear()

    for ch in name:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            _flush()
            if ch == "&":
                out.append("&-")
            else:
                out.append(ch)
        else:
            non_ascii.append(ch)
    _flush()
    return "".join(out)


def _decode_modified_utf7(raw: str) -> str:
    """Decode IMAP modified UTF-7 folder name cleanly."""
    if "&" not in raw:
        return raw
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch != "&":
            out.append(ch)
            idx += 1
            continue
        end = raw.find("-", idx + 1)
        if end == -1:
            out.append(raw[idx:])
            break
        if end == idx + 1:
            out.append("&")
        else:
            b64_part = raw[idx + 1 : end].replace(",", "/")
            pad = (-len(b64_part)) % 4
            try:
                decoded = base64.b64decode(b64_part + ("=" * pad), validate=True)
                out.append(decoded.decode("utf-16-be"))
            except (ValueError, UnicodeDecodeError):
                out.append(raw[idx : end + 1])
        idx = end + 1
    return "".join(out)


def _quote_imap_string(val: str) -> str:
    escaped = val.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _quote_imap_folder(folder: str) -> str:
    return _quote_imap_string(_encode_modified_utf7(folder))


def _unquote_imap_name(raw_name: str) -> str:
    s = raw_name.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        chars: list[str] = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                chars.append(inner[i + 1])
                i += 2
            else:
                chars.append(inner[i])
                i += 1
        s = "".join(chars)
    return _decode_modified_utf7(s)


def _parse_list_entry(item: Any) -> dict[str, str] | None:
    if isinstance(item, tuple) and len(item) == 2:
        prefix_b, literal_b = item
        if not isinstance(prefix_b, (bytes, bytearray)):
            return None
        prefix_s = bytes(prefix_b).decode("utf-8", errors="replace").strip()
        m = re.match(r'\A\(([^)]*)\)\s+(?:"((?:\\.|[^"\\])*)"|NIL)(?:\s+\{\d+\})?\Z', prefix_s)
        if not m:
            return None
        flags = " ".join(m.group(1).split())
        if isinstance(literal_b, (bytes, bytearray)):
            raw_folder = bytes(literal_b).decode("utf-8", errors="replace")
        else:
            raw_folder = str(literal_b)
        return {
            "name": redact_mod.strip_unsafe_chars(_decode_modified_utf7(raw_folder)),
            "flags": flags,
        }

    if isinstance(item, (bytes, bytearray)):
        line = bytes(item).decode("utf-8", errors="replace").strip()
        if not line:
            return None
        m = LIST_LINE_RE.match(line)
        if not m:
            return None
        flags = " ".join(m.group(1).split())
        return {
            "name": redact_mod.strip_unsafe_chars(_unquote_imap_name(m.group(3))),
            "flags": flags,
        }

    return None


def _validate_folder_arg(folder: object, imap_read: dict[str, Any]) -> str:
    if not isinstance(folder, str) or not folder or len(folder) > MAX_FOLDER_LEN:
        raise redact_mod.BadRequestOperationError("folder must be a non-empty string up to 256 characters")
    if _has_control_chars(folder):
        raise redact_mod.BadRequestOperationError("folder contains invalid control characters")
    if not imap_read["allow_any_folder"] and folder not in imap_read["allowed_folders"]:
        raise redact_mod.PolicyRefusedOperationError(f"folder not allowed by profile policy: {folder!r}")
    return folder


def _open_imap_connection(imap_cfg: dict[str, Any], timeout_seconds: int) -> imaplib.IMAP4_SSL:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return imaplib.IMAP4_SSL(
        imap_cfg["host"],
        imap_cfg["port"],
        ssl_context=ctx,
        timeout=timeout_seconds,
    )


def _examine_folder(conn: imaplib.IMAP4_SSL, folder: str) -> None:
    quoted_folder = _quote_imap_folder(folder)
    typ, _data = conn._simple_command("EXAMINE", quoted_folder)
    if typ != "OK":
        raise redact_mod.UpstreamOperationError(f"IMAP EXAMINE failed: {typ}")
    conn.is_readonly = True
    conn.state = "SELECTED"


def _close_imap(conn: imaplib.IMAP4_SSL | None) -> None:
    if conn is None:
        return
    try:
        conn.logout()
    except (OSError, imaplib.IMAP4.error, ssl.SSLError, EOFError):
        try:
            conn.shutdown()
        except OSError:
            pass


def _decode_rfc2047_raw(raw_val: str) -> str:
    try:
        chunks = email.header.decode_header(raw_val)
    except (ValueError, LookupError, email.errors.HeaderParseError):
        return raw_val
    parts: list[str] = []
    for chunk, charset in chunks:
        if isinstance(chunk, bytes):
            cs = charset or "utf-8"
            try:
                parts.append(chunk.decode(cs, errors="replace"))
            except (LookupError, UnicodeDecodeError):
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts)


def _decode_header_str(msg: email.message.Message, header_name: str) -> str:
    val_str: str | None = None
    try:
        raw = msg.get(header_name)
        if raw is not None:
            val_str = raw if isinstance(raw, str) else str(raw)
    except (IndexError, KeyError, TypeError, ValueError, LookupError):
        val_str = None

    if val_str is None:
        try:
            raw_items = msg.raw_items()
        except Exception:
            raw_items = []
        target = header_name.lower()
        for k, v in raw_items:
            if k.lower() == target:
                val_str = _decode_rfc2047_raw(v)
                break

    if val_str is None:
        try:
            base_raw = email.message.Message.get(msg, header_name)
            if base_raw is not None:
                val_str = _decode_rfc2047_raw(str(base_raw))
        except Exception:
            val_str = None

    if not val_str:
        return ""
    cleaned = redact_mod.strip_unsafe_chars(
        val_str.replace("\r", " ").replace("\n", " "),
        allow_body_whitespace=False,
    )
    return " ".join(cleaned.split())


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text, False
    sliced = raw[:max_bytes]
    # Trim incomplete trailing UTF-8 sequence cleanly
    while sliced and (sliced[-1] & 0xC0) == 0x80:
        sliced = sliced[:-1]
    if sliced and (sliced[-1] & 0x80) != 0:
        # Check whether the leading byte sequence is complete
        try:
            return sliced.decode("utf-8"), True
        except UnicodeDecodeError:
            while sliced:
                sliced = sliced[:-1]
                try:
                    return sliced.decode("utf-8"), True
                except UnicodeDecodeError:
                    continue
    return sliced.decode("utf-8", errors="ignore"), True


def _iter_inline_leaf_parts(part: email.message.Message):
    """Yield non-attachment, non-embedded-RFC822 leaf MIME parts."""
    disp = (part.get_content_disposition() or "").lower()
    if disp == "attachment":
        return
    ctype = (part.get_content_type() or "").lower()
    if ctype == "message/rfc822":
        return
    if part.is_multipart():
        subparts = part.get_payload()
        if isinstance(subparts, list):
            for child in subparts:
                if isinstance(child, email.message.Message):
                    yield from _iter_inline_leaf_parts(child)
        return
    yield part


def _decode_part_text(part: email.message.Message) -> str:
    try:
        content = part.get_content()
    except (LookupError, UnicodeDecodeError, ValueError, TypeError, KeyError, AttributeError):
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)):
            raw_p = part.get_payload()
            return raw_p if isinstance(raw_p, str) else str(raw_p or "")
        charset = part.get_content_charset() or "utf-8"
        try:
            content = bytes(payload).decode(charset, errors="replace")
        except (LookupError, UnicodeDecodeError):
            content = bytes(payload).decode("utf-8", errors="replace")
    if not isinstance(content, str):
        content = str(content)
    return redact_mod.strip_unsafe_chars(content, allow_body_whitespace=True)


def _extract_bodies(msg: email.message.Message, max_body_bytes: int) -> tuple[str, str | None, bool]:
    text_parts: list[str] = []
    html_parts: list[str] = []

    for part in _iter_inline_leaf_parts(msg):
        ctype = (part.get_content_type() or "text/plain").lower()
        if ctype not in ("text/plain", "text/html"):
            continue
        content = _decode_part_text(part)
        if ctype == "text/plain":
            text_parts.append(content)
        else:
            html_parts.append(content)

    raw_text = "\n".join(text_parts)
    text_body, text_trunc = _truncate_utf8(raw_text, max_body_bytes)

    html_body: str | None = None
    html_trunc = False
    if html_parts:
        raw_html = "\n".join(html_parts)
        html_body, html_trunc = _truncate_utf8(raw_html, max_body_bytes)

    return text_body, html_body, (text_trunc or html_trunc)


def _parse_fetch_items(data: list[Any]) -> list[tuple[bytes, bytes]]:
    """Normalize imaplib FETCH responses into (meta_bytes, payload_bytes) pairs."""
    items: list[tuple[bytes, bytes]] = []
    for entry in data or []:
        if isinstance(entry, tuple) and len(entry) == 2:
            meta_b = bytes(entry[0]) if isinstance(entry[0], (bytes, bytearray)) else b""
            body_b = bytes(entry[1]) if isinstance(entry[1], (bytes, bytearray)) else b""
            items.append((meta_b, body_b))
        elif isinstance(entry, (bytes, bytearray)):
            raw_b = bytes(entry).strip()
            if not raw_b or raw_b == b")":
                continue
            if b"UID" in raw_b or b"INTERNALDATE" in raw_b or b"X-GM-MSGID" in raw_b:
                items.append((raw_b, b""))
    return items


def _uid_fetch_with_gm_fallback(
    conn: imaplib.IMAP4_SSL,
    uid_set: str,
    *,
    with_gm_spec: str,
    without_gm_spec: str,
) -> tuple[bool, list[Any]]:
    try:
        typ, data = conn.uid("FETCH", uid_set, with_gm_spec)
        if typ == "OK":
            return True, data or []
    except imaplib.IMAP4.error:
        pass
    typ, data = conn.uid("FETCH", uid_set, without_gm_spec)
    if typ != "OK":
        raise redact_mod.UpstreamOperationError(f"IMAP UID FETCH failed: {typ}")
    return False, data or []


def list_folders(
    profile_id: str,
    profile_cfg: dict[str, Any],
    account_cfg: dict[str, Any],
    key_dir: str,
    timeout_seconds: int,
) -> dict[str, Any]:
    """List IMAP folders cleanly if permitted by profile policy."""
    imap_read = profile_cfg.get("imap_read")
    if imap_read is None or account_cfg.get("imap") is None:
        raise redact_mod.PolicyRefusedOperationError("profile does not allow imap_read")
    if not imap_read["allow_list_folders"]:
        raise redact_mod.PolicyRefusedOperationError("allow_list_folders is disabled for this profile")

    password: str | None = None
    conn: imaplib.IMAP4_SSL | None = None
    try:
        password = redact_mod.load_key_file(key_dir, account_cfg["key_id"])
        conn = _open_imap_connection(account_cfg["imap"], timeout_seconds)
        typ, _ = conn.login(account_cfg["username"], password)
        if typ != "OK":
            raise redact_mod.UpstreamOperationError(f"IMAP login failed: {typ}")
        typ, data = conn.list('""', '"*"')
        if typ != "OK":
            raise redact_mod.UpstreamOperationError(f"IMAP LIST failed: {typ}")
        folders: list[dict[str, str]] = []
        for item in data or []:
            parsed = _parse_list_entry(item)
            if parsed is not None:
                folders.append(parsed)
        result = {"profile": profile_id, "folders": folders}
        return redact_mod.redact_secret(result, password)
    except redact_mod.OperationError as exc:
        if password:
            exc.message = redact_mod.redact_secret(exc.message, password)
        raise
    except (socket.timeout, TimeoutError) as exc:
        msg = redact_mod.redact_secret(f"IMAP timeout: {exc}", password or "")
        raise redact_mod.UpstreamTimeoutOperationError(msg) from exc
    except (OSError, imaplib.IMAP4.error, ssl.SSLError, ValueError) as exc:
        msg = redact_mod.redact_secret(f"IMAP error: {exc}", password or "")
        raise redact_mod.UpstreamOperationError(msg) from exc
    finally:
        password = None
        _close_imap(conn)


def search_messages(
    profile_id: str,
    profile_cfg: dict[str, Any],
    account_cfg: dict[str, Any],
    key_dir: str,
    payload: dict[str, Any],
    timeout_seconds: int,
) -> dict[str, Any]:
    """Execute read-only IMAP UID SEARCH with optional metadata/headers."""
    imap_read = profile_cfg.get("imap_read")
    if imap_read is None or account_cfg.get("imap") is None:
        raise redact_mod.PolicyRefusedOperationError("profile does not allow imap_read")

    folder = _validate_folder_arg(payload.get("folder"), imap_read)

    since_date = payload.get("since_date")
    since_imap_str: str | None = None
    if since_date is not None:
        if not isinstance(since_date, str) or not DATE_RE.match(since_date):
            raise redact_mod.BadRequestOperationError("since_date must match YYYY-MM-DD")
        try:
            dt = datetime.date.fromisoformat(since_date)
        except ValueError as exc:
            raise redact_mod.BadRequestOperationError("since_date is not a valid calendar date") from exc
        since_imap_str = f"{dt.day:02d}-{_IMAP_MONTHS[dt.month]}-{dt.year:04d}"

    query = payload.get("query")
    if query is not None:
        if not isinstance(query, str):
            raise redact_mod.BadRequestOperationError("query must be a string")
        if not imap_read["allow_search_query"]:
            raise redact_mod.PolicyRefusedOperationError("allow_search_query is disabled for this profile")
        if len(query) > MAX_SEARCH_QUERY_LEN or _has_control_chars(query):
            raise redact_mod.BadRequestOperationError("query exceeds 500 characters or contains control characters")

    raw_limit = payload.get("limit")
    max_msgs = imap_read["max_messages_per_request"]
    if raw_limit is None:
        limit = max_msgs
    else:
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            raise redact_mod.BadRequestOperationError("limit must be an integer")
        limit = max(1, min(raw_limit, max_msgs))

    order = payload.get("order", "desc")
    if order not in ("desc", "asc"):
        raise redact_mod.BadRequestOperationError("order must be 'desc' or 'asc'")

    include_metadata = payload.get("include_metadata", False)
    if not isinstance(include_metadata, bool):
        raise redact_mod.BadRequestOperationError("include_metadata must be a boolean")

    include_headers = payload.get("include_headers", False)
    if not isinstance(include_headers, bool):
        raise redact_mod.BadRequestOperationError("include_headers must be a boolean")

    password: str | None = None
    conn: imaplib.IMAP4_SSL | None = None
    try:
        password = redact_mod.load_key_file(key_dir, account_cfg["key_id"])
        conn = _open_imap_connection(account_cfg["imap"], timeout_seconds)
        typ, _ = conn.login(account_cfg["username"], password)
        if typ != "OK":
            raise redact_mod.UpstreamOperationError(f"IMAP login failed: {typ}")
        _examine_folder(conn, folder)

        criteria: list[str] = []
        if since_imap_str is not None:
            criteria.extend(["SINCE", since_imap_str])

        use_query = query is not None and query != ""
        if use_query:
            conn.literal = query.encode("utf-8")
            typ, search_data = conn.uid("SEARCH", "CHARSET", "UTF-8", *criteria, "X-GM-RAW")
        else:
            if not criteria:
                criteria = ["ALL"]
            typ, search_data = conn.uid("SEARCH", None, *criteria)

        if typ != "OK":
            raise redact_mod.UpstreamOperationError(f"IMAP UID SEARCH failed: {typ}")

        raw_tokens: list[str] = []
        for entry in search_data or []:
            if isinstance(entry, (bytes, bytearray)):
                decoded = bytes(entry).decode("ascii", errors="ignore")
                raw_tokens.extend(decoded.split())
        all_uids = [tok for tok in raw_tokens if UID_RE.match(tok)]
        # Deduplicate while preserving numeric sort
        unique_uids = sorted(set(all_uids), key=int, reverse=(order == "desc"))
        total_matched = len(unique_uids)
        selected_uids = unique_uids[:limit]

        used_gm_msgid = False
        messages_by_uid: dict[str, dict[str, Any]] = {}
        if selected_uids and (include_metadata or include_headers):
            header_fields: list[str] = []
            if include_headers:
                header_fields = ["FROM", "TO", "SUBJECT", "DATE", "MESSAGE-ID"]
            elif include_metadata:
                header_fields = ["MESSAGE-ID"]

            fetch_parts = ["UID", "X-GM-MSGID", "INTERNALDATE"] if include_metadata else ["UID"]
            fallback_parts = ["UID", "INTERNALDATE"] if include_metadata else ["UID"]
            if header_fields:
                hdr_spec = f"BODY.PEEK[HEADER.FIELDS ({' '.join(header_fields)})]"
                fetch_parts.append(hdr_spec)
                fallback_parts.append(hdr_spec)

            uid_set = ",".join(selected_uids)
            if include_metadata:
                used_gm_msgid, fetch_data = _uid_fetch_with_gm_fallback(
                    conn,
                    uid_set,
                    with_gm_spec=f"({' '.join(fetch_parts)})",
                    without_gm_spec=f"({' '.join(fallback_parts)})",
                )
            else:
                typ, fetch_data = conn.uid("FETCH", uid_set, f"({' '.join(fallback_parts)})")
                if typ != "OK":
                    raise redact_mod.UpstreamOperationError(f"IMAP UID FETCH failed: {typ}")

            for meta_b, body_b in _parse_fetch_items(fetch_data or []):
                uid_m = UID_RESP_RE.search(meta_b)
                if not uid_m:
                    continue
                uid_val = uid_m.group(1).decode("ascii")
                msg_entry: dict[str, Any] = {"uid": uid_val}
                parsed_hdrs = (
                    email.message_from_bytes(body_b, policy=email.policy.default)
                    if body_b
                    else email.message.Message()
                )
                rfc_mid = _decode_header_str(parsed_hdrs, "Message-ID") or None

                if include_metadata:
                    gm_m = GM_MSGID_RESP_RE.search(meta_b)
                    idate_m = INTERNALDATE_RESP_RE.search(meta_b)
                    msg_entry["gmail_msgid"] = gm_m.group(1).decode("ascii") if gm_m else None
                    msg_entry["rfc_message_id"] = rfc_mid
                    msg_entry["internal_date"] = (
                        idate_m.group(1).decode("utf-8", errors="replace") if idate_m else ""
                    )

                if include_headers:
                    msg_entry["rfc_message_id"] = rfc_mid
                    msg_entry["from"] = _decode_header_str(parsed_hdrs, "From")
                    msg_entry["to"] = _decode_header_str(parsed_hdrs, "To")
                    msg_entry["subject"] = _decode_header_str(parsed_hdrs, "Subject")
                    msg_entry["date"] = _decode_header_str(parsed_hdrs, "Date")

                messages_by_uid[uid_val] = msg_entry

        messages = [messages_by_uid.get(u, {"uid": u}) for u in selected_uids]
        result = {
            "profile": profile_id,
            "folder": folder,
            "total_matched": total_matched,
            "returned": len(selected_uids),
            "used_gm_msgid": used_gm_msgid,
            "uids": selected_uids,
            "messages": messages,
        }
        return redact_mod.redact_secret(result, password)
    except redact_mod.OperationError as exc:
        if password:
            exc.message = redact_mod.redact_secret(exc.message, password)
        raise
    except (socket.timeout, TimeoutError) as exc:
        msg = redact_mod.redact_secret(f"IMAP timeout: {exc}", password or "")
        raise redact_mod.UpstreamTimeoutOperationError(msg) from exc
    except (OSError, imaplib.IMAP4.error, ssl.SSLError, ValueError) as exc:
        msg = redact_mod.redact_secret(f"IMAP error: {exc}", password or "")
        raise redact_mod.UpstreamOperationError(msg) from exc
    finally:
        password = None
        _close_imap(conn)


def fetch_messages(
    profile_id: str,
    profile_cfg: dict[str, Any],
    account_cfg: dict[str, Any],
    key_dir: str,
    payload: dict[str, Any],
    timeout_seconds: int,
) -> dict[str, Any]:
    """Fetch bounded read-only message bodies and optional RFC822 payload."""
    imap_read = profile_cfg.get("imap_read")
    if imap_read is None or account_cfg.get("imap") is None:
        raise redact_mod.PolicyRefusedOperationError("profile does not allow imap_read")

    folder = _validate_folder_arg(payload.get("folder"), imap_read)

    raw_uids = payload.get("uids")
    if not isinstance(raw_uids, list) or not raw_uids:
        raise redact_mod.BadRequestOperationError("uids must be a non-empty list of UID strings")
    if len(raw_uids) > imap_read["max_messages_per_request"]:
        raise redact_mod.PolicyRefusedOperationError(
            f"uids count {len(raw_uids)} exceeds max_messages_per_request ({imap_read['max_messages_per_request']})"
        )
    clean_uids: list[str] = []
    seen_uids: set[str] = set()
    for u in raw_uids:
        if not isinstance(u, str) or not UID_RE.match(u):
            raise redact_mod.BadRequestOperationError(f"invalid UID string: {u!r}")
        if u not in seen_uids:
            seen_uids.add(u)
            clean_uids.append(u)

    raw_max_body = payload.get("max_body_bytes")
    cap_body = imap_read["max_body_bytes"]
    if raw_max_body is None:
        max_body_bytes = cap_body
    else:
        if isinstance(raw_max_body, bool) or not isinstance(raw_max_body, int):
            raise redact_mod.BadRequestOperationError("max_body_bytes must be an integer")
        max_body_bytes = max(1024, min(raw_max_body, cap_body))

    include_raw = payload.get("include_raw", False)
    if not isinstance(include_raw, bool):
        raise redact_mod.BadRequestOperationError("include_raw must be a boolean")
    if include_raw and not imap_read["allow_raw_rfc822"]:
        raise redact_mod.PolicyRefusedOperationError("allow_raw_rfc822 is disabled for this profile")

    password: str | None = None
    conn: imaplib.IMAP4_SSL | None = None
    try:
        password = redact_mod.load_key_file(key_dir, account_cfg["key_id"])
        conn = _open_imap_connection(account_cfg["imap"], timeout_seconds)
        typ, _ = conn.login(account_cfg["username"], password)
        if typ != "OK":
            raise redact_mod.UpstreamOperationError(f"IMAP login failed: {typ}")
        _examine_folder(conn, folder)

        uid_set = ",".join(clean_uids)
        used_gm_msgid, fetch_data = _uid_fetch_with_gm_fallback(
            conn,
            uid_set,
            with_gm_spec="(UID X-GM-MSGID INTERNALDATE BODY.PEEK[])",
            without_gm_spec="(UID INTERNALDATE BODY.PEEK[])",
        )

        cumulative_bytes = 0
        parsed_by_uid: dict[str, dict[str, Any]] = {}
        for meta_b, raw_rfc822 in _parse_fetch_items(fetch_data or []):
            uid_m = UID_RESP_RE.search(meta_b)
            if not uid_m:
                continue
            uid_val = uid_m.group(1).decode("ascii")
            gm_m = GM_MSGID_RESP_RE.search(meta_b)
            idate_m = INTERNALDATE_RESP_RE.search(meta_b)

            parsed_msg = email.message_from_bytes(raw_rfc822, policy=email.policy.default)
            text_body, html_body, truncated = _extract_bodies(parsed_msg, max_body_bytes)
            rfc_mid = _decode_header_str(parsed_msg, "Message-ID") or None

            msg_obj: dict[str, Any] = {
                "uid": uid_val,
                "gmail_msgid": gm_m.group(1).decode("ascii") if gm_m else None,
                "rfc_message_id": rfc_mid,
                "internal_date": idate_m.group(1).decode("utf-8", errors="replace") if idate_m else "",
                "from": _decode_header_str(parsed_msg, "From"),
                "to": _decode_header_str(parsed_msg, "To"),
                "subject": _decode_header_str(parsed_msg, "Subject"),
                "date": _decode_header_str(parsed_msg, "Date"),
                "text_body": text_body,
                "html_body": html_body,
                "truncated": truncated,
            }

            if include_raw:
                if len(raw_rfc822) > MAX_RAW_RFC822_BYTES:
                    msg_obj["raw_rfc822_omitted"] = True
                    msg_obj["raw_rfc822_reason"] = "exceeds_2mib_cap"
                else:
                    redacted_raw = redact_mod.redact_secret(raw_rfc822, password)
                    msg_obj["raw_rfc822_b64"] = base64.b64encode(redacted_raw).decode("ascii")

            entry_bytes = len(json.dumps(msg_obj, separators=(",", ":")).encode("utf-8"))
            cumulative_bytes += entry_bytes
            if cumulative_bytes > MAX_FETCH_CUMULATIVE_BYTES:
                raise redact_mod.UpstreamOperationError(
                    f"IMAP fetch response exceeded {MAX_FETCH_CUMULATIVE_BYTES} byte cumulative cap"
                )
            parsed_by_uid[uid_val] = msg_obj

        messages = [parsed_by_uid[u] for u in clean_uids if u in parsed_by_uid]
        result = {
            "profile": profile_id,
            "folder": folder,
            "returned": len(messages),
            "used_gm_msgid": used_gm_msgid,
            "messages": messages,
        }
        return redact_mod.redact_secret(result, password)
    except redact_mod.OperationError as exc:
        if password:
            exc.message = redact_mod.redact_secret(exc.message, password)
        raise
    except (socket.timeout, TimeoutError) as exc:
        msg = redact_mod.redact_secret(f"IMAP timeout: {exc}", password or "")
        raise redact_mod.UpstreamTimeoutOperationError(msg) from exc
    except (OSError, imaplib.IMAP4.error, ssl.SSLError, ValueError) as exc:
        msg = redact_mod.redact_secret(f"IMAP error: {exc}", password or "")
        raise redact_mod.UpstreamOperationError(msg) from exc
    finally:
        password = None
        _close_imap(conn)
