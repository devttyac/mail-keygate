#!/usr/bin/python3
from __future__ import annotations

"""Fail-closed policy validator and CLI resolver for mail-keygate.

Zero third-party dependencies (Python 3.9+ stdlib only).
Used by server.py, doctor.py, install.sh, and set-key.sh.
"""

import ipaddress
import json
import os
import re
import sys
from typing import Any

DEFAULT_PORT = 4196
if sys.platform == "win32":
    _PROGRAM_DATA = os.environ.get("ProgramData") or r"C:\ProgramData"
    DEFAULT_CONFIG_PATH = os.path.join(_PROGRAM_DATA, "mail-keygate", "policies.json")
    DEFAULT_KEY_DIR = os.path.join(_PROGRAM_DATA, "mail-keygate", "keys")
    DEFAULT_CALLER_DIR = os.path.join(_PROGRAM_DATA, "mail-keygate", "callers")
else:
    DEFAULT_CONFIG_PATH = "/etc/mail-keygate/policies.json"
    DEFAULT_KEY_DIR = "/etc/mail-keygate/keys"
    DEFAULT_CALLER_DIR = "/etc/mail-keygate/callers"
CANARY_KEY_FILE = "canary.key"
MAX_CONFIG_BYTES = 1024 * 1024  # 1 MB

ALLOWED_TOP_KEYS = frozenset({"port", "accounts", "profiles"})
ALLOWED_ACCOUNT_KEYS = frozenset({"username", "key_id", "imap", "smtp"})
ALLOWED_ENDPOINT_KEYS = frozenset({"host", "port"})
ALLOWED_PROFILE_KEYS = frozenset({"account", "imap_read", "smtp_send", "caller_token_file"})
ALLOWED_IMAP_READ_KEYS = frozenset({
    "allowed_folders",
    "allow_any_folder",
    "allow_list_folders",
    "allow_search_query",
    "allow_raw_rfc822",
    "max_messages_per_request",
    "max_body_bytes",
    "default_timeout_seconds",
})
ALLOWED_SMTP_SEND_KEYS = frozenset({
    "fixed_from",
    "allowed_recipients",
    "allow_attachments",
    "allowed_attachment_mime_types",
    "max_attachment_bytes",
    "max_sends_per_window",
    "window_seconds",
    "default_timeout_seconds",
})
ALLOWED_ATTACHMENT_MIME_TYPES = frozenset({
    "text/plain",
    "text/csv",
    "application/json",
})

IMAP_TLS_PORT = 993
SMTP_TLS_PORT = 465

ID_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
CALLER_TOKEN_FILENAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\.token\Z")
HOST_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
TLD_RE = re.compile(r"\A(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})\Z")
EMAIL_LOCAL_RE = re.compile(r"\A[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]{1,64}\Z")


class ConfigError(ValueError):
    """Raised when policies.json fails strict schema validation."""


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) >= 127 for ch in val)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _check_int_range(val: Any, low: int, high: int, field: str) -> int:
    if not _is_strict_int(val) or val < low or val > high:
        raise ConfigError(f"{field} must be an integer in {low}..{high}, got: {val!r}")
    return val


def _check_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"{field} must be a boolean, got: {val!r}")
    return val


def validate_id(identifier: object, kind: str = "id") -> str:
    """Validate account_id, key_id, or profile_id strictly."""
    if not isinstance(identifier, str) or not ID_RE.match(identifier):
        raise ConfigError(f"invalid {kind}: {identifier!r}")
    if identifier == "canary" or "__" in identifier or ".." in identifier:
        raise ConfigError(f"forbidden pattern or reserved id in {kind}: {identifier!r}")
    return identifier


def key_filename(key_id: str) -> str:
    """Validate key_id and return its deterministic key filename (<key_id>.key)."""
    validate_id(key_id, "key_id")
    return f"{key_id}.key"


def validate_caller_token_file(value: object, field: str = "caller_token_file") -> str:
    """Validate optional per-profile caller_token_file strictly.

    Accepts either:
    - a safe filename matching ``^[a-z0-9][a-z0-9._-]{0,63}\\.token$`` (resolved inside CALLER_DIR), or
    - a clean normalized absolute path ending in ``.token`` with no ``..`` traversal.
    """
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{field} must be a non-empty string, got: {value!r}")
    if not value.isascii():
        raise ConfigError(f"{field} must contain ASCII characters only: {value!r}")
    if value != value.strip():
        raise ConfigError(f"{field} must not have leading or trailing whitespace: {value!r}")
    if _has_control_chars(value):
        raise ConfigError(f"{field} contains control characters: {value!r}")
    if ".." in value:
        raise ConfigError(f"{field} must not contain '..': {value!r}")
    if "//" in value or value.startswith("\\\\"):
        raise ConfigError(f"{field} must not contain empty path segments or UNC prefixes: {value!r}")
    if CALLER_TOKEN_FILENAME_RE.match(value):
        return value
    if (
        os.path.isabs(value)
        and value.endswith(".token")
        and len(os.path.basename(value)) > len(".token")
        and os.path.normpath(value) == value
    ):
        return value
    raise ConfigError(
        f"{field} must be a safe '<name>.token' filename or clean absolute '.token' path, got: {value!r}"
    )


def validate_hostname(host: object, field: str = "host") -> str:
    """Validate a strict lowercase public DNS hostname (no IP literals or localhost)."""
    if not isinstance(host, str) or not host or len(host) > 253:
        raise ConfigError(f"invalid {field}: {host!r}")
    low = host.lower()
    if low != host:
        raise ConfigError(f"{field} must be lowercase: {host!r}")
    if low in ("localhost", "localhost.localdomain") or low.endswith(".localhost"):
        raise ConfigError(f"local {field} not allowed: {host!r}")
    if any(ch in host for ch in ("/", ":", "@", "?", "#", " ", "\r", "\n", "\x00")):
        raise ConfigError(f"invalid characters in {field}: {host!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ConfigError(f"IP literal {field} not allowed: {host!r}")
    labels = host.split(".")
    if len(labels) < 2 or any(not HOST_LABEL_RE.match(lbl) for lbl in labels):
        raise ConfigError(f"invalid DNS hostname in {field}: {host!r}")
    if not TLD_RE.match(labels[-1]):
        raise ConfigError(f"invalid TLD in {field}: {host!r}")
    return host


def validate_email_addr(addr: object, field: str = "email") -> str:
    """Validate strict bare local@domain address (no display names, wildcards, or whitespace)."""
    if not isinstance(addr, str) or not addr or len(addr) > 254:
        raise ConfigError(f"invalid {field}: {addr!r}")
    if any(ord(ch) <= 32 or ord(ch) >= 127 for ch in addr):
        raise ConfigError(f"invalid characters or whitespace in {field}: {addr!r}")
    if any(ch in addr for ch in ("<", ">", "(", ")", ",", ";", ":", "\\", '"', "*")):
        raise ConfigError(f"forbidden characters in {field}: {addr!r}")
    local, sep, domain = addr.partition("@")
    if sep != "@" or "@" in domain:
        raise ConfigError(f"{field} must be bare local@domain: {addr!r}")
    if not EMAIL_LOCAL_RE.match(local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise ConfigError(f"invalid local-part in {field}: {addr!r}")
    validate_hostname(domain.lower(), field=f"{field} domain")
    return addr


def _validate_mail_endpoint(raw: object, *, expected_port: int, field: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"{field} must be a JSON object")
    extra = set(raw.keys()) - ALLOWED_ENDPOINT_KEYS
    if extra:
        raise ConfigError(f"{field} has unknown keys: {sorted(extra)}")
    if "host" not in raw:
        raise ConfigError(f"{field} missing required key: 'host'")
    host = validate_hostname(raw["host"], field=f"{field}.host")
    port = raw.get("port", expected_port)
    if not _is_strict_int(port) or port != expected_port:
        raise ConfigError(f"{field}.port must equal {expected_port}, got: {port!r}")
    return {"host": host, "port": port}


def _validate_imap_read(raw: object, profile_id: str) -> dict[str, Any]:
    field = f"profile {profile_id!r} imap_read"
    if not isinstance(raw, dict):
        raise ConfigError(f"{field} must be a JSON object")
    extra = set(raw.keys()) - ALLOWED_IMAP_READ_KEYS
    if extra:
        raise ConfigError(f"{field} has unknown keys: {sorted(extra)}")

    allow_any_folder = _check_bool(raw.get("allow_any_folder", False), f"{field}.allow_any_folder")
    allow_list_folders = _check_bool(raw.get("allow_list_folders", False), f"{field}.allow_list_folders")
    allow_search_query = _check_bool(raw.get("allow_search_query", False), f"{field}.allow_search_query")
    allow_raw_rfc822 = _check_bool(raw.get("allow_raw_rfc822", False), f"{field}.allow_raw_rfc822")
    max_messages = _check_int_range(
        raw.get("max_messages_per_request", 50), 1, 200, f"{field}.max_messages_per_request"
    )
    max_body_bytes = _check_int_range(
        raw.get("max_body_bytes", 262144), 1024, 2097152, f"{field}.max_body_bytes"
    )
    default_timeout = _check_int_range(
        raw.get("default_timeout_seconds", 30), 5, 120, f"{field}.default_timeout_seconds"
    )

    if "allowed_folders" not in raw:
        raise ConfigError(f"{field} missing required key: 'allowed_folders'")
    raw_folders = raw["allowed_folders"]
    if not isinstance(raw_folders, list) or not raw_folders or len(raw_folders) > 50:
        raise ConfigError(f"{field}.allowed_folders must be a non-empty list of 1..50 folder names")

    clean_folders: list[str] = []
    seen_folders: set[str] = set()
    for folder in raw_folders:
        if not isinstance(folder, str) or not folder or len(folder) > 256:
            raise ConfigError(f"{field}.allowed_folders contains invalid folder name: {folder!r}")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in folder):
            raise ConfigError(f"{field}.allowed_folders contains control characters: {folder!r}")
        if folder in seen_folders:
            raise ConfigError(f"{field}.allowed_folders contains duplicate folder: {folder!r}")
        seen_folders.add(folder)
        clean_folders.append(folder)

    if allow_any_folder:
        if clean_folders != ["*"]:
            raise ConfigError(f"{field}.allowed_folders must be exactly ['*'] when allow_any_folder is true")
    else:
        if "*" in clean_folders:
            raise ConfigError(f"{field}.allowed_folders cannot contain '*' when allow_any_folder is false")

    return {
        "allowed_folders": clean_folders,
        "allow_any_folder": allow_any_folder,
        "allow_list_folders": allow_list_folders,
        "allow_search_query": allow_search_query,
        "allow_raw_rfc822": allow_raw_rfc822,
        "max_messages_per_request": max_messages,
        "max_body_bytes": max_body_bytes,
        "default_timeout_seconds": default_timeout,
    }


def _validate_smtp_send(raw: object, profile_id: str, account_username: str) -> dict[str, Any]:
    field = f"profile {profile_id!r} smtp_send"
    if not isinstance(raw, dict):
        raise ConfigError(f"{field} must be a JSON object")
    extra = set(raw.keys()) - ALLOWED_SMTP_SEND_KEYS
    if extra:
        raise ConfigError(f"{field} has unknown keys: {sorted(extra)}")

    if "fixed_from" not in raw:
        raise ConfigError(f"{field} missing required key: 'fixed_from'")
    fixed_from = validate_email_addr(raw["fixed_from"], field=f"{field}.fixed_from")
    if fixed_from.lower() != account_username.lower():
        raise ConfigError(
            f"{field}.fixed_from ({fixed_from!r}) must match account username ({account_username!r})"
        )

    if "allowed_recipients" not in raw:
        raise ConfigError(f"{field} missing required key: 'allowed_recipients'")
    raw_recips = raw["allowed_recipients"]
    if not isinstance(raw_recips, list) or not raw_recips or len(raw_recips) > 25:
        raise ConfigError(f"{field}.allowed_recipients must be a non-empty list of 1..25 addresses")
    clean_recips: list[str] = []
    seen_recips: set[str] = set()
    for recip in raw_recips:
        addr = validate_email_addr(recip, field=f"{field}.allowed_recipients")
        low = addr.lower()
        if low in seen_recips:
            raise ConfigError(f"{field}.allowed_recipients contains duplicate address: {addr!r}")
        seen_recips.add(low)
        clean_recips.append(addr)

    allow_attachments = _check_bool(raw.get("allow_attachments", False), f"{field}.allow_attachments")

    raw_mimes = raw.get("allowed_attachment_mime_types", ["text/plain"])
    if not isinstance(raw_mimes, list) or not raw_mimes:
        raise ConfigError(f"{field}.allowed_attachment_mime_types must be a non-empty list")
    clean_mimes: list[str] = []
    seen_mimes: set[str] = set()
    for mt in raw_mimes:
        if not isinstance(mt, str) or mt not in ALLOWED_ATTACHMENT_MIME_TYPES:
            raise ConfigError(
                f"{field}.allowed_attachment_mime_types entry {mt!r} not in allowlist "
                f"{sorted(ALLOWED_ATTACHMENT_MIME_TYPES)}"
            )
        if mt in seen_mimes:
            raise ConfigError(f"{field}.allowed_attachment_mime_types contains duplicate: {mt!r}")
        seen_mimes.add(mt)
        clean_mimes.append(mt)

    max_attachment_bytes = _check_int_range(
        raw.get("max_attachment_bytes", 131072), 0, 1048576, f"{field}.max_attachment_bytes"
    )
    if "max_sends_per_window" not in raw:
        raise ConfigError(f"{field} missing required key: 'max_sends_per_window'")
    max_sends_per_window = _check_int_range(
        raw["max_sends_per_window"], 1, 100, f"{field}.max_sends_per_window"
    )
    if "window_seconds" not in raw:
        raise ConfigError(f"{field} missing required key: 'window_seconds'")
    window_seconds = _check_int_range(
        raw["window_seconds"], 60, 86400, f"{field}.window_seconds"
    )
    default_timeout = _check_int_range(
        raw.get("default_timeout_seconds", 30), 5, 120, f"{field}.default_timeout_seconds"
    )

    return {
        "fixed_from": fixed_from,
        "allowed_recipients": clean_recips,
        "allow_attachments": allow_attachments,
        "allowed_attachment_mime_types": clean_mimes,
        "max_attachment_bytes": max_attachment_bytes,
        "max_sends_per_window": max_sends_per_window,
        "window_seconds": window_seconds,
        "default_timeout_seconds": default_timeout,
    }


def validate_config(data: object) -> dict[str, Any]:
    """Validate parsed policies.json object and return normalized config."""
    if not isinstance(data, dict):
        raise ConfigError("config root must be a JSON object")
    extra_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if extra_top:
        raise ConfigError(f"unknown top-level config keys: {sorted(extra_top)}")

    port = _check_int_range(data.get("port", DEFAULT_PORT), 1024, 65535, "port")

    raw_accounts = data.get("accounts")
    if not isinstance(raw_accounts, dict) or not raw_accounts:
        raise ConfigError("accounts must be a non-empty JSON object")

    norm_accounts: dict[str, dict[str, Any]] = {}
    shared_key_defs: dict[str, dict[str, Any]] = {}

    for account_id, entry in raw_accounts.items():
        validate_id(account_id, "account_id")
        if not isinstance(entry, dict):
            raise ConfigError(f"account {account_id!r} must be a JSON object")
        extra_acc = set(entry.keys()) - ALLOWED_ACCOUNT_KEYS
        if extra_acc:
            raise ConfigError(f"account {account_id!r} has unknown keys: {sorted(extra_acc)}")
        if "username" not in entry:
            raise ConfigError(f"account {account_id!r} missing required key: 'username'")

        username = validate_email_addr(entry["username"], field=f"account {account_id!r} username")
        key_id = entry.get("key_id", account_id)
        key_file = key_filename(key_id)

        imap_cfg = None
        if "imap" in entry:
            imap_cfg = _validate_mail_endpoint(
                entry["imap"], expected_port=IMAP_TLS_PORT, field=f"account {account_id!r} imap"
            )
        smtp_cfg = None
        if "smtp" in entry:
            smtp_cfg = _validate_mail_endpoint(
                entry["smtp"], expected_port=SMTP_TLS_PORT, field=f"account {account_id!r} smtp"
            )
        if imap_cfg is None and smtp_cfg is None:
            raise ConfigError(f"account {account_id!r} must configure at least one of 'imap' or 'smtp'")

        identity_tuple = {
            "username": username.lower(),
            "username_raw": username,
            "imap": imap_cfg,
            "smtp": smtp_cfg,
        }
        if key_id in shared_key_defs:
            prev = shared_key_defs[key_id]
            if (
                prev["username"] != identity_tuple["username"]
                or prev["username_raw"] != identity_tuple["username_raw"]
                or prev["imap"] != identity_tuple["imap"]
                or prev["smtp"] != identity_tuple["smtp"]
            ):
                raise ConfigError(
                    f"accounts sharing key_id {key_id!r} must specify identical username, imap, and smtp"
                )
        else:
            shared_key_defs[key_id] = identity_tuple

        norm_accounts[account_id] = {
            "username": username,
            "key_id": key_id,
            "key_file": key_file,
            "imap": imap_cfg,
            "smtp": smtp_cfg,
        }

    # Prevent cross-account ambiguity: account_id A must not collide with key_id B when A uses a different key_id
    all_key_ids = {acc["key_id"] for acc in norm_accounts.values()}
    for aid, acfg in norm_accounts.items():
        if aid in all_key_ids and acfg["key_id"] != aid:
            raise ConfigError(
                f"ambiguous account_id {aid!r} matches another account's key_id while using key_id {acfg['key_id']!r}"
            )

    raw_profiles = data.get("profiles")
    if not isinstance(raw_profiles, dict) or not raw_profiles:
        raise ConfigError("profiles must be a non-empty JSON object")

    norm_profiles: dict[str, dict[str, Any]] = {}
    for profile_id, pentry in raw_profiles.items():
        validate_id(profile_id, "profile_id")
        if not isinstance(pentry, dict):
            raise ConfigError(f"profile {profile_id!r} must be a JSON object")
        extra_prof = set(pentry.keys()) - ALLOWED_PROFILE_KEYS
        if extra_prof:
            raise ConfigError(f"profile {profile_id!r} has unknown keys: {sorted(extra_prof)}")
        if "account" not in pentry:
            raise ConfigError(f"profile {profile_id!r} missing required key: 'account'")

        acc_ref = pentry["account"]
        if not isinstance(acc_ref, str) or acc_ref not in norm_accounts:
            raise ConfigError(f"profile {profile_id!r} references unknown account: {acc_ref!r}")
        acc_cfg = norm_accounts[acc_ref]

        imap_read = None
        if "imap_read" in pentry:
            if acc_cfg["imap"] is None:
                raise ConfigError(
                    f"profile {profile_id!r} defines imap_read but account {acc_ref!r} has no imap endpoint"
                )
            imap_read = _validate_imap_read(pentry["imap_read"], profile_id)

        smtp_send = None
        if "smtp_send" in pentry:
            if acc_cfg["smtp"] is None:
                raise ConfigError(
                    f"profile {profile_id!r} defines smtp_send but account {acc_ref!r} has no smtp endpoint"
                )
            smtp_send = _validate_smtp_send(pentry["smtp_send"], profile_id, acc_cfg["username"])

        if imap_read is None and smtp_send is None:
            raise ConfigError(
                f"profile {profile_id!r} must configure at least one of 'imap_read' or 'smtp_send'"
            )

        caller_token_file = None
        if "caller_token_file" in pentry:
            caller_token_file = validate_caller_token_file(
                pentry["caller_token_file"],
                field=f"profile {profile_id!r} caller_token_file",
            )

        norm_profiles[profile_id] = {
            "account": acc_ref,
            "imap_read": imap_read,
            "smtp_send": smtp_send,
            "caller_token_file": caller_token_file,
        }

    return {"port": port, "accounts": norm_accounts, "profiles": norm_profiles}


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ConfigError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_non_finite(val: str) -> Any:
    raise ConfigError(f"non-finite JSON constant not allowed: {val!r}")


def parse_strict_json(text: str) -> Any:
    """Parse JSON text while rejecting duplicate object keys and non-finite constants."""
    return json.loads(
        text,
        object_pairs_hook=_no_duplicate_keys_hook,
        parse_constant=_reject_non_finite,
    )


def resolve_config_path(path: str | None = None) -> str:
    """Resolve config path argument or MAIL_KEYGATE_CONFIG env var."""
    if path is not None:
        return path
    env_path = os.environ.get("MAIL_KEYGATE_CONFIG")
    if env_path is not None and env_path.strip():
        return env_path.strip()
    return DEFAULT_CONFIG_PATH


def load_config(path: str | None = None) -> dict[str, Any]:
    """Read and strictly validate a policies.json file."""
    target = resolve_config_path(path)
    try:
        with open(target, "rb") as f:
            raw_bytes = f.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config {target}: {exc}") from exc
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise ConfigError(f"config {target} exceeds {MAX_CONFIG_BYTES} byte limit")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"config {target} is not valid UTF-8: {exc}") from exc
    try:
        raw_obj = parse_strict_json(text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in {target}: {exc}") from exc
    return validate_config(raw_obj)


def resolve_key_target(cfg: dict[str, Any], identifier: str) -> tuple[str, str, list[str]] | None:
    """Resolve an account_id or key_id to (key_id, key_file, [backing_account_ids]) or None."""
    accounts = cfg["accounts"]
    if identifier in accounts:
        target_key_id = accounts[identifier]["key_id"]
        target_key_file = accounts[identifier]["key_file"]
        backing = sorted(aid for aid, acc in accounts.items() if acc["key_id"] == target_key_id)
        return target_key_id, target_key_file, backing
    backing = sorted(aid for aid, acc in accounts.items() if acc["key_id"] == identifier)
    if backing:
        target_key_file = accounts[backing[0]]["key_file"]
        return identifier, target_key_file, backing
    return None


def resolve_port(config_path: str | None = None, cli_port: int | None = None) -> int:
    """Resolve port with precedence: --port > MAIL_KEYGATE_PORT > policies.json > 4196."""
    if cli_port is not None:
        return _check_int_range(cli_port, 1024, 65535, "port")
    env_port = os.environ.get("MAIL_KEYGATE_PORT")
    if env_port is not None and env_port.strip() != "":
        raw_str = env_port.strip()
        if not raw_str.isascii() or not raw_str.isdigit():
            raise ConfigError(f"invalid MAIL_KEYGATE_PORT: {env_port!r}")
        p = int(raw_str)
        if p < 1024 or p > 65535:
            raise ConfigError(f"MAIL_KEYGATE_PORT out of range: {p}")
        return p
    target = resolve_config_path(config_path)
    if os.path.isfile(target):
        return load_config(target)["port"]
    return DEFAULT_PORT


def _cli(argv: list[str]) -> int:
    if len(argv) in (2, 3) and argv[1] == "--validate":
        cfg = load_config(argv[2] if len(argv) == 3 else None)
        print(
            f"OK port={cfg['port']} accounts={len(cfg['accounts'])} "
            f"profiles={len(cfg['profiles'])}"
        )
        return 0
    if len(argv) in (2, 3) and argv[1] == "--port":
        print(load_config(argv[2] if len(argv) == 3 else None)["port"])
        return 0
    if len(argv) in (2, 3) and argv[1] == "--list-keys":
        cfg = load_config(argv[2] if len(argv) == 3 else None)
        for kid in sorted({acc["key_id"] for acc in cfg["accounts"].values()}):
            print(kid)
        return 0
    if len(argv) in (2, 3) and argv[1] == "--list-profiles":
        cfg = load_config(argv[2] if len(argv) == 3 else None)
        for pid in sorted(cfg["profiles"]):
            print(pid)
        return 0
    if len(argv) == 4 and argv[1] == "--accounts-for-key":
        cfg = load_config(argv[2])
        resolved = resolve_key_target(cfg, argv[3])
        if resolved is None:
            print(f"unknown account or key_id: {argv[3]}", file=sys.stderr)
            return 2
        for aid in resolved[2]:
            print(aid)
        return 0
    if len(argv) == 4 and argv[1] == "--key-file":
        cfg = load_config(argv[2])
        resolved = resolve_key_target(cfg, argv[3])
        if resolved is None:
            print(f"unknown account or key_id: {argv[3]}", file=sys.stderr)
            return 2
        print(resolved[1])
        return 0
    print(
        "usage: config.py --validate [<file>] | --port [<file>] | --list-keys [<file>] | "
        "--list-profiles [<file>] | --accounts-for-key <file> <key_id> | --key-file <file> <id>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(_cli(sys.argv))
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
