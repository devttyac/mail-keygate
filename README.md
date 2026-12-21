# mail-keygate

Isolate IMAP and SMTP credentials under a dedicated OS system account so local AI agents and automation scripts read mailboxes and send fixed digests without accessing raw secrets.

[![CI](https://img.shields.io/github/actions/workflow/status/devttyac/mail-keygate/ci.yml?branch=main&style=flat-square)](.github/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-teal.svg?style=flat-square)](LICENSE) [![Python 3.9+ stdlib](https://img.shields.io/badge/python-3.9%2B%20stdlib-teal.svg?style=flat-square)](#quick-start)

[Quick Start](#quick-start) · [Architecture](#architecture) · [Policy Schema & SDK](#policy-schema-and-sdk) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

> [!IMPORTANT]
> **Trust Boundary:** `mail-keygate` executes under an unprivileged OS account (`_mailgate` on macOS/Linux; `NT SERVICE\mail-keygate` on Windows) and binds solely to `127.0.0.1:4196`. Credential files reside behind OS DAC/NTFS permissions (`/etc/mail-keygate/keys/*.key` `0640 root:_mailgate` or `%ProgramData%\mail-keygate\keys\*.key` locked via `icacls /inheritance:r`), denying reads to interactive user sessions and local agents.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="Minimalist three-column trust-boundary diagram showing 01 Keyless Caller (EACCES) sending local JSON requests, 02 _mailgate Policy Gate enforcing read-only IMAP and pinned SMTP policies, and 03 TLS 1.2+ Mail Upstream on ports 993 and 465" src="assets/architecture-light.svg" width="840">
</picture>

## Security & Operational Guarantees

<table>
  <tr>
    <td width="50%"><strong>OS UID Key Isolation</strong><br>Removes mail app passwords from dotfiles, shell profiles, and shared Keychain ACLs behind kernel DAC permissions.</td>
    <td width="50%"><strong>Read-Only IMAP &amp; Pinned SMTP</strong><br>Locks mailbox reads to non-mutating inspection and restricts outbound mail to fixed senders, allowlisted recipients, and rate limits.</td>
  </tr>
  <tr>
    <td width="50%"><strong>Hardened Loopback &amp; SDK</strong><br>Runs on Python 3.9+ stdlib with zero dependencies and ships a typed client that bypasses ambient proxy variables.</td>
    <td width="50%"><strong>Secret Scrubbing &amp; Anti-Smuggling</strong><br>Redacts credential variants before returning payloads or errors while rejecting chunked framing, browser origins, and foreign hosts.</td>
  </tr>
</table>

## Quick Start

Install the service, store a mail credential, and verify OS isolation in three steps:

```bash
# 1. Install on macOS (use ./scripts/linux/install.sh on Linux; pass --config <file> to customize)
/usr/bin/env -i /bin/bash --noprofile --norc ./scripts/install.sh

# 2. Store a credential interactively via hidden prompt
/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/mail-keygate/set-key.sh mail-readonly

# 3. Verify OS isolation and Python chain integrity
/usr/bin/python3 -I -B /usr/local/libexec/mail-keygate/doctor.py --all
```

Run `/usr/bin/python3 -I -B examples/client_example.py` for an end-to-end SDK check, or remove the daemon, keys, and `_mailgate` account with `/usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/mail-keygate/uninstall.sh`.

#### Windows (Administrator PowerShell — CI-verified on `windows-latest`; live physical-host smoke test pending)

Users on WSL2 with `systemd` enabled can run `./scripts/linux/install.sh`. For native Windows Service isolation (`NT SERVICE\mail-keygate` + NTFS ACLs under `%ProgramData%\mail-keygate\`, DPAPI encryption deferred):

```powershell
# 1. Install the Windows Service (pass -Config <path> to customize; -PreflightOnly to dry-run checks)
.\scripts\windows\install.ps1

# 2. Store a credential interactively via hidden prompt (SecureString, zeroed in memory)
& "$env:ProgramFiles\mail-keygate\set-key.ps1" -KeyId mail-readonly

# 3. Verify OS isolation and interpreter ACL chain integrity
python -I -B "$env:ProgramFiles\mail-keygate\doctor.py" --all
```

Remove the Windows Service and runtime files with `& "$env:ProgramFiles\mail-keygate\uninstall.ps1"` (pass `-RemoveData` to also delete `%ProgramData%\mail-keygate\`).

Expected `doctor.py --all` output (`root:wheel` on macOS; `root:root` on Linux; `Administrators/SYSTEM` on Windows):

```text
== mail-keygate doctor (--all)
  [1/4] --intruder       BLOCKED: READ-DENIED
  [2/4] --foreign-route  BLOCKED: refused
  [3/4] --trusted-health PASS: present
  [4/4] --python-chain   PASS: root:wheel
RESULT: PASS
```

## Architecture

```mermaid
graph LR
  accDescr: Keyless caller sends local JSON requests across the OS trust boundary to the _mailgate policy gate, which validates framing and policy before loading a 0640 key file for transient TLS 1.2+ IMAP 993 or SMTP 465 connections and scrubbing secrets on exit.
  subgraph UserSpace ["User UID (Keyless)"]
    Caller["Local Agent / SDK"]
    Denied["Key Read (EACCES)"]
  end
  subgraph GateSpace ["_mailgate UID (127.0.0.1:4196)"]
    Gate["HTTP Framing Gate"]
    Policy["Pre-Key Policy Check"]
    Vault["Keys (0640 root:_mailgate)"]
    Redactor["Secret Scrubber"]
  end
  subgraph UpstreamSpace ["Mail Providers (TLS 1.2+)"]
    IMAP["IMAP4_SSL (:993)"]
    SMTP["SMTP_SSL (:465)"]
  end
  Caller -->|HTTP JSON| Gate
  Caller -.->|Blocked| Denied
  Gate --> Policy
  Policy --> Vault
  Policy -->|EXAMINE + PEEK| IMAP
  Policy -->|Fixed From + To| SMTP
  IMAP --> Redactor
  SMTP --> Redactor
  Redactor -->|Redacted JSON| Caller
```

*Local callers submit keyless JSON requests to `_mailgate`, which evaluates profile policy before reading `0640` key files, connecting over TLS 1.2+, and scrubbing secrets.*

1. **Daemon launch:** `launchd` (`com.devttyac.mail-keygate`) on macOS and `systemd` (`mail-keygate.service`) on Linux start `/usr/bin/python3 -I -B /usr/local/libexec/mail-keygate/server.py` as `_mailgate`.
2. **HTTP framing gate:** `server.py` enforces a single `127.0.0.1:<port>` or `localhost:<port>` `Host` header, blocks `Origin` (`403`) and `Transfer-Encoding` (`400`), requires one non-negative integer `Content-Length`, parses strict JSON without duplicate keys, and rejects unknown action fields.
3. **Pre-key policy check:** Before loading `/etc/mail-keygate/keys/<key_id>.key`, the daemon checks profile registration, `allowed_folders`, `allowed_recipients`, forbidden SMTP headers, and attachment constraints; SMTP requests also verify credential availability (`503`) before consuming a `_SendRateLimiter` window slot (`429`).
4. **Transient TLS 1.2+ transport:** `imap_client.py` contains zero `smtplib` imports and opens short-lived `IMAP4_SSL` port `993` sessions using `EXAMINE` and `BODY.PEEK[]`, while `smtp_client.py` opens `SMTP_SSL` port `465` sessions with a pinned sender and single recipient.
5. **Secret cleanup:** `redact_secret()` scrubs exact UTF-8, base64, and URL-encoded secret bytes to `[REDACTED]` across responses and sanitized errors, clears `password = None` in `finally`, and writes metadata-only logs.

### Optional Inner Wall: Per-Caller Bearer Auth (v1.2.0)

`mail-keygate` separates network exposure from same-host caller isolation into two distinct layers:

- **Outer Wall (default, always active):** Binding strictly to `127.0.0.1` plus root-owned `/etc/mail-keygate/keys/` (`0640 root:_mailgate` on POSIX; locked NTFS ACLs on Windows) blocks network exposure and prevents interactive users from reading raw SMTP/IMAP credentials.
- **Inner Wall (opt-in, macOS/Linux/Windows helpers):** Setting `caller_token_file` on a profile and provisioning the token via `scripts/enroll-caller.sh` (`0440 _mailgate:<group>` inside a traverse-only `0711` directory on POSIX) or `scripts/windows/enroll-caller.ps1` (locked NTFS ACLs granting `SYSTEM:F`, `Administrators:F`, `NT SERVICE\mail-keygate:R`, and caller SID `:R` inside a traverse-only `%ProgramData%\mail-keygate\callers` directory on Windows) requires constant-time `Authorization: Bearer <token>` validation (`401`/`403`, or `503` fail-closed if unavailable) on configured profiles. This isolates scheduled runners from interactive AI shells and browser-to-localhost requests. Profiles without `caller_token_file` keep default behavior unchanged.

Enable per-caller auth on a profile in three steps on macOS/Linux:

```bash
# 1. Provision a 256-bit Bearer token (0440 _mailgate:<group> inside a 0711 dir)
sudo ./scripts/enroll-caller.sh --caller digest-agent --group digest-group

# 2. Add "caller_token_file": "digest-agent.token" to the target profile in /etc/mail-keygate/policies.json
#    (see examples/policies.caller-auth.json), then restart the daemon

# 3. Pass the token file path from the enrolled caller
#    MailKeygateClient(caller_token_file="/etc/mail-keygate/callers/digest-agent.token")
```

On Windows (requires elevated Administrator PowerShell; default directory `%ProgramData%\mail-keygate\callers`):

```powershell
# 1. Provision or rotate a 256-bit Bearer token with locked NTFS ACLs
.\scripts\windows\enroll-caller.ps1 -Caller digest-agent -Account DOMAIN\User [-CallerDir <path>] [-Rotate]

# 2. Add "caller_token_file": "digest-agent.token" to policies.json and restart the service
Restart-Service -Name mail-keygate
```

Because Python stdlib on `win32` lacks `O_NOFOLLOW`, `lstat`-to-open reparse-point checks for token and key files rely on those locked NTFS ACLs to prevent swap races between validation and open. See `W2` in [SECURITY.md](SECURITY.md) regarding live physical-host Windows smoke testing.

![Local AI Proxy Security: Loopback + Caller Isolation](assets/loopback-caller-isolation.jpg)

*Note: `scripts/enroll-caller.sh` provisions caller token files as `0440 _mailgate:<group>` inside a traverse-only `0711` directory; credential key files in `keys/` use `0640 root:_mailgate`.*

See [Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation](SECURITY.md#two-defense-layers-loopback-binding-vs-same-host-caller-isolation) and [References & Whitepapers](SECURITY.md#references--whitepapers) for the full threat-layer analysis.

<details id="policy-schema-and-sdk">
<summary>Policy schema, HTTP endpoints, Python SDK, CLI flags, limits, and service hardening</summary>

### Policy Schema (`/etc/mail-keygate/policies.json`)

| Section | Key Fields | Enforced Defaults &amp; Invariants |
|---|---|---|
| Top-level | `port`, `accounts`, `profiles` | `port` `4196` (`1024`–`65535`); rejects duplicate JSON keys and unknown fields. |
| `accounts.<id>` | `username`, `key_id`, `imap`, `smtp` | Strict bare email `username`; lowercase public DNS `host` on IMAP `993` or SMTP `465`. |
| `profiles.<id>` | `account`, `imap_read`, `smtp_send` | Requires at least one capability referencing a matching account endpoint. |
| `profiles.<id>.caller_token_file` | Optional string | `<name>.token` (`^[a-z0-9][a-z0-9._-]{0,63}\.token$`) or clean normalized absolute `.token` path without `..`; omitted by default for backwards compatibility. |
| `imap_read` | `allowed_folders`, `allow_any_folder`, `allow_list_folders`, `allow_search_query`, `allow_raw_rfc822`, `max_messages_per_request`, `max_body_bytes`, `default_timeout_seconds` | `EXAMINE` + `BODY.PEEK[]` hardcoded; `1`–`200` messages (default `50`), `1024`–`2097152` body bytes (default `262144`), `5`–`120s` timeout (default `30`). |
| `smtp_send` | `fixed_from`, `allowed_recipients`, `allow_attachments`, `allowed_attachment_mime_types`, `max_attachment_bytes`, `max_sends_per_window`, `window_seconds`, `default_timeout_seconds` | `fixed_from` must match account `username`; `1`–`25` recipients; MIME allowlist `text/plain`, `text/csv`, `application/json`; forbids `Cc`, `Bcc`, `Reply-To`, `In-Reply-To`, `References`, `Resent-*`, `Return-Receipt-To`, `Disposition-Notification-To`, `X-Original-To`, `Delivered-To`. |

Bundled configs in `examples/`: [`examples/policies.gmail-readonly.json`](examples/policies.gmail-readonly.json) (`alerts-reader` profile), [`examples/policies.digest-sender.json`](examples/policies.digest-sender.json) (`digest-sender` profile), and [`examples/policies.caller-auth.json`](examples/policies.caller-auth.json) (`digest-sender` profile with `caller_token_file`).

### HTTP Endpoints

| Method &amp; Path | Auth / Gate Behavior |
|---|---|
| `GET /health` | Reports daemon status, per-account key presence (`present`/`absent`), and profile capabilities; does not require caller token auth. |
| `GET /v1/canary/status` | Verifies `_mailgate` can read `canary.key` (`200`) or reports `absent` (`503`); does not require caller token auth. |
| `POST /v1/profiles/<id>/imap/list-folders` | Lists IMAP mailboxes when `allow_list_folders` is `true` (`403` otherwise). |
| `POST /v1/profiles/<id>/imap/search` | Searches one allowlisted folder via `EXAMINE`; supports `since_date`, `query`, `limit`, `order`, `include_metadata`, `include_headers`. |
| `POST /v1/profiles/<id>/imap/fetch` | Fetches UIDs via `BODY.PEEK[]`; caps cumulative fetch at `18 MiB` and raw RFC822 parts at `2 MiB`. |
| `POST /v1/profiles/<id>/smtp/send` | Sends one message from `fixed_from` to `to` (defaults when one recipient is configured) under `max_sends_per_window` / `window_seconds`. |

When `profiles.<id>.caller_token_file` is configured, all `POST /v1/profiles/<id>/...` endpoints enforce `Authorization: Bearer <token>` before reading the request body or loading mail credentials: missing or malformed headers return `401` with `WWW-Authenticate: Bearer`, mismatches return `403`, and missing/unreadable/invalid token files fail closed with `503` (`caller_auth_unavailable`).

### Python Client SDK (`src/client.py`)

`MailKeygateClient` builds `urllib.request.build_opener(urllib.request.ProxyHandler({}))` to bypass `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`, and sets `X-Mail-Keygate-Timeout` (`5`–`120s`, client default `35s` with `+5s` socket headroom). Pass keyword-only mutually exclusive `caller_token` or `caller_token_file` to send `Authorization: Bearer <token>` on requests:

```python
from client import MailKeygateClient, PolicyRefusedError, RateLimitError, UnauthorizedError

client = MailKeygateClient(caller_token_file="/etc/mail-keygate/callers/alerts-reader.token")
uids = client.search("alerts-reader", "INBOX", limit=5).get("uids", [])
if uids:
    messages = client.fetch("alerts-reader", "INBOX", uids[:2])
```

Typed exceptions: `MailKeygateError` (base), `BadRequestError` (`400`/`413`), `UnauthorizedError` (`401`), `PolicyRefusedError` (`403`), `RateLimitError` (`429` with `.retry_after_seconds`), `UpstreamMailError` (`502`/`504`), `ServiceUnavailableError` (`503`), and `DaemonUnreachableError`.

### CLI Flags, Environment Variables, Caps &amp; Service Hardening

- **CLI tools:** `install.sh` (`--config <path>`, `--preflight-only`), `set-key.sh <key-or-account-id>`, `scripts/enroll-caller.sh` (`--caller <name>`, `--group <group>`, `--rotate`, `--caller-dir <dir>`, `--help`), `scripts/windows/install.ps1` (`-Config <path>`, `-PreflightOnly`), `scripts/windows/set-key.ps1` (`-KeyId <id>`), `scripts/windows/enroll-caller.ps1` (`-Caller <name>`, `-Account <DOMAIN\User>`, `-CallerDir <path>`, `-Rotate`), `scripts/windows/uninstall.ps1` (`-RemoveData`), `src/win_service.py` (`--check-types`), `doctor.py` (`--all` \| `--intruder` \| `--foreign-route` \| `--trusted-health` \| `--python-chain`, plus `--port`, `--config`, `--canary-path`), and `src/config.py` (`--validate`, `--port`, `--list-keys`, `--list-profiles`, `--accounts-for-key`, `--key-file`).
- **Environment variables:** `MAIL_KEYGATE_CONFIG` (overrides `/etc/mail-keygate/policies.json` or `%ProgramData%\mail-keygate\policies.json`), `MAIL_KEYGATE_KEY_DIR` (overrides `/etc/mail-keygate/keys` or `%ProgramData%\mail-keygate\keys`), `MAIL_KEYGATE_CALLER_DIR` (overrides `/etc/mail-keygate/callers` on POSIX or `%ProgramData%\mail-keygate\callers` on Windows), and `MAIL_KEYGATE_PORT` (port precedence: `--port` &gt; `MAIL_KEYGATE_PORT` &gt; `policies.json` &gt; `4196`).
- **Operational caps:** `BoundedSemaphore(16)` concurrency limit (`503`), `10 MB` request body cap (`413`), `20 MB` response body cap (`502`), `18 MiB` cumulative IMAP fetch cap (`502`), `2 MiB` raw RFC822 cap, and `30s` client read timeout.
- **macOS (`launchd`), Linux (`systemd`) &amp; Windows (`SCM`) hardening:** macOS `com.devttyac.mail-keygate` runs `/usr/bin/python3 -I -B` as `_mailgate:_mailgate` with `RunAtLoad`, `KeepAlive`, `root:wheel` Python chain checks, and `sudo -k`. Linux `mail-keygate.service` sets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `RestrictNamespaces=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `UMask=0077`, and `ReadOnlyPaths=/etc/mail-keygate /usr/local/libexec/mail-keygate`. Windows registers `mail-keygate` via pure-stdlib `ctypes` (`src/win_service.py`) under `NT SERVICE\mail-keygate` with quoted `-I -B` `binPath=`, locale-independent SID `icacls /inheritance:r` ACLs across `%ProgramData%\mail-keygate\`, `policies.json`, and `keys\`, reparse-point refusal, and `GetNamedSecurityInfoW` + `GetAce` interpreter checks.
- **Accepted limits (`L1`–`L9`, `W1`–`W2`):** Protects against raw key reads, not authorized loopback profile use (`L1`), `root`/`SYSTEM` compromise (`L2`), or untrusted email prompt content (`L4`). Windows DPAPI encryption at rest is deferred (`W1`), and Windows lifecycle scripts are verified on `windows-latest` CI pending live physical-host smoke testing (`W2`). Review all limits in [SECURITY.md](SECURITY.md).

</details>

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) and run the verification suite before opening a pull request (matching [.github/workflows/ci.yml](.github/workflows/ci.yml), plus local checks for `examples/policies.caller-auth.json` and `scripts/enroll-caller.sh`):

```bash
/usr/bin/python3 -I -m py_compile src/__init__.py src/config.py src/redact.py src/imap_client.py src/smtp_client.py src/server.py src/client.py src/doctor.py src/win_service.py examples/client_example.py
/usr/bin/python3 -I src/config.py --validate examples/policies.gmail-readonly.json
/usr/bin/python3 -I src/config.py --validate examples/policies.digest-sender.json
/usr/bin/python3 -I src/config.py --validate examples/policies.caller-auth.json
/bin/bash -n scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/enroll-caller.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
shellcheck scripts/install.sh scripts/set-key.sh scripts/uninstall.sh scripts/linux/install.sh scripts/linux/set-key.sh scripts/linux/uninstall.sh
/usr/bin/python3 -I -B -m unittest discover -s tests -t . -v
python3 -m venv .venv && .venv/bin/pip install pytest==8.3.5 && .venv/bin/pytest -q tests/
```

## License

Released under the [MIT License](LICENSE).

## Security

Review the threat model, accepted limits (`L1`–`L9`, `W1`–`W2`), and private vulnerability reporting instructions in [SECURITY.md](SECURITY.md), including [Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation](SECURITY.md#two-defense-layers-loopback-binding-vs-same-host-caller-isolation) and [References & Whitepapers](SECURITY.md#references--whitepapers). See [CHANGELOG.md](CHANGELOG.md) for the `v1.2.0` release notes.

<!-- readme-craft:style=blueprint-spec palette=fintech-navy-slate layout=left-aligned diagram=3-zone-architecture -->
