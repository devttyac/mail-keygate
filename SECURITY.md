# Security Policy & Threat Model

## Security Objective

`mail-keygate` isolates IMAP and SMTP mail credentials from interactive macOS, Linux, or Windows user accounts (and all AI coding agents, CLI tools, and scripts running under those accounts) using Layer 1 OS discretionary access control (DAC) and a hardened localhost daemon running under a dedicated unprivileged system identity (`_mailgate` on macOS/Linux, `NT SERVICE\mail-keygate` on Windows).

---

## Threat Model

### In Scope (Defended)

1. **Direct credential exfiltration by interactive users or AI agents:** On macOS/Linux, `/etc/mail-keygate/keys` is `0750 root:_mailgate` and each credential file is `0640 root:_mailgate`, so interactive users receive `EACCES`. On Windows, `%ProgramData%\mail-keygate\keys` and each `<key_id>.key` file are owned by `Administrators` (`*S-1-5-32-544`) and locked via `icacls /inheritance:r` to `SYSTEM` (`*S-1-5-18`), `Administrators` (`*S-1-5-32-544`), and read-only `NT SERVICE\mail-keygate`, so interactive users receive `PermissionError` (Access Denied) on read, directory listing, modification, or deletion; `src/redact.py` also refuses symlinks and NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
2. **Environment variable scraping:** Mail passwords are never exported into shell profiles, `.env` files, or child process environments.
3. **SSRF, arbitrary endpoint routing, and credential forwarding:** `policies.json` is `root:wheel 0644` (macOS) or `root:root 0644` (Linux). On Windows, `%ProgramData%\mail-keygate\policies.json` (and its parent `%ProgramData%\mail-keygate\`) are owned by `Administrators` (`*S-1-5-32-544`) and locked via `icacls /inheritance:r` (read-only to `NT SERVICE\mail-keygate`). Only strictly validated public DNS hostnames on TLS-only IMAP port `993` and SMTP port `465` are permitted (no IP literals, no `localhost`, no starttls, no environment proxies).
4. **Mailbox mutation and unauthorized folder access:** The IMAP engine contains zero `smtplib` imports and zero mutating IMAP commands. Every folder is opened strictly via `EXAMINE` and read via `BODY.PEEK[]` / `BODY.PEEK[HEADER.FIELDS (...)]`, gated against per-profile `allowed_folders` before reading any credential file.
5. **Recipient abuse and header injection:** SMTP profiles pin `fixed_from` to the account username, enforce an explicit `allowed_recipients` allowlist, reject forbidden headers (`Cc`, `Bcc`, `Reply-To`, `In-Reply-To`, `References`, `Resent-*`, `Return-Receipt-To`, `Disposition-Notification-To`, `X-Original-To`, `Delivered-To`), validate attachment MIME types and sizes, and enforce sliding-window per-profile send rate limits.
6. **Browser CSRF and DNS rebinding:** Requests containing an `Origin` header are rejected (`403`). Only a single `Host` header matching `127.0.0.1:<port>` or `localhost:<port>` is accepted.
7. **HTTP request smuggling and DoS:** `Transfer-Encoding` is rejected (`400`); missing, duplicate, negative, or non-integer `Content-Length` is rejected (`400`); truncated bodies are rejected (`400`); request bodies are capped at 10 MB (`413`), response bodies at 20 MB (`502`), IMAP fetches at 18 MiB cumulative (`502`), client sockets time out after 30s, and concurrent handler threads are capped at 16 (`503` on saturation).
8. **Credential reflection in responses or logs:** `redact_secret()` scrubs exact UTF-8, base64, and URL-encoded credential forms to `[REDACTED]` in responses and sanitized errors before clearing `password = None` in `finally`. Logs emit sanitized metadata only.
9. **Interpreter and installer tampering:** On macOS/Linux, the daemon executes OS-owned `/usr/bin/python3 -I -B`; lifecycle scripts require clean-environment invocation (`env -i /bin/bash --noprofile --norc`), verify `root:wheel` (macOS) or `root:root` (Linux) across `/usr/bin/python3`'s symlink chain, stage files atomically in `0700`/`0600` directories, display SHA-256 fingerprints before `sudo`, and revoke cached `sudo` credentials on exit (`sudo -k`). On Windows, the service executes a validated system-wide `python.exe -I -B` via a quoted `binPath=` from read-only `C:\Program Files\mail-keygate\`; `scripts/windows/*.ps1` enforce `#Requires -RunAsAdministrator`; `install.ps1` and `set-key.ps1` reject `%LOCALAPPDATA%` and `WindowsApps` interpreters and verify reparse-point chains across every path component plus trusted owner SIDs (`Administrators`/`SYSTEM`/`TrustedInstaller`) and absence of untrusted write ACEs across every non-root path component (`Assert-SafePythonInterpreter`); `install.ps1` also verifies and resets destination ownership (`Assert-DestinationSafe` with `/setowner *S-1-5-32-544`) and displays SHA-256 fingerprints (`Get-FileHash`) before installing; and `set-key.ps1` resolves the active service interpreter via `sc.exe qc`.

---

## Accepted Limits (`L1`–`L9`)

`mail-keygate` does not claim to solve every threat class. Review these nine accepted limits before deploying:

- **L1 — Authorized loopback usage and RAM rate-limit state:** By default (when `caller_token_file` is omitted for backwards compatibility), any local process under the interactive user account can invoke authorized profiles on `127.0.0.1:4196`. Opt-in `v1.2.0` per-caller Bearer token authentication (`caller_token_file` + `scripts/enroll-caller.sh` on POSIX or `scripts/windows/enroll-caller.ps1` on Windows) gates individual profiles behind constant-time `Authorization: Bearer <token>` checks (returning `401`/`403`, or `503` fail-closed when the token file is unavailable). `_SendRateLimiter` counters live in daemon memory and reset on daemon restart, `set-key.sh` kickstart (which requires `sudo`), or `set-key.ps1` service restart (which requires Administrator). Mitigate further by separating `imap_read` and `smtp_send` across distinct profiles, disabling `smtp_send` on interactive profiles, and pinning narrow folder and recipient allowlists.
- **L2 — Root or Administrator/SYSTEM compromise:** OS UID/SID isolation is defeated if an attacker obtains `root` (macOS/Linux) or `Administrator`/`SYSTEM` (Windows). Never run AI agents with `sudo`, passwordless `sudo`, or an elevated Windows Administrator shell.
- **L3 — Same-host `sudo` or Administrator elevation social engineering:** Installs and upgrades trust reviewed code approved at `sudo` or Windows UAC Administrator elevation. Verify reported SHA-256 fingerprints before approving `install.sh` or `install.ps1`.
- **L4 — Untrusted email payloads and unencrypted loopback traffic:** Email bodies and headers retrieved via `imap/search` and `imap/fetch` originate from untrusted external senders; clients must apply prompt-injection boundaries and `mail-keygate` enforces byte caps. Loopback HTTP traffic (`127.0.0.1:4196`) never carries stored passwords, but callers must disable ambient proxy variables (`ProxyHandler({})`, as implemented in `MailKeygateClient`) to prevent `HTTP_PROXY`/`ALL_PROXY` redirection. If the daemon is stopped, another unprivileged local process could bind the plaintext loopback port and capture an opt-in caller Bearer token sent on a subsequent `POST /v1/profiles/...` request (mitigate by keeping the daemon supervised via `launchd`/`systemd`/SCM and never attaching Bearer tokens to `/health` or `/v1/canary/status`).
- **L5 — Exact/encoded redaction boundaries:** `redact_secret()` scrubs exact UTF-8, base64, and URL-encoded credential variants. Exotic encodings (such as hex or reversed strings) or truncated substrings are not heuristically matched.
- **L6 — Daemon and upstream availability dependency:** Mail transport depends on the local daemon (`127.0.0.1:4196`) and upstream TLS ports `993`/`465`. Clients must fail closed rather than falling back to plaintext local credential files.
- **L7 — Externally leaked credentials:** Host `policies.json` cannot constrain remote logins made using a credential leaked outside the host. `0640 root:_mailgate` (macOS/Linux) and locked `NT SERVICE\mail-keygate` NTFS ACLs (Windows) prevent local interactive-user reads.
- **L8 — Legacy plaintext key retirement:** During migration from user-readable credential files, plaintext files remain exposed until deleted. Operators must retire legacy plaintext `.key` files immediately after verifying `mail-keygate` operation.
- **L9 — Interactive elevation posture and platform scope:** On POSIX, `install.sh` and `set-key.sh` run `sudo` interactively under `env -i /bin/bash --noprofile --norc`, printing parent process chains and shell RC timestamps, reading secrets silently (`read -rs`), and running `sudo -k` on exit. On Windows, `scripts/windows/*.ps1` enforce `#Requires -RunAsAdministrator`, reject `%LOCALAPPDATA%` / `WindowsApps` Python interpreters, read secrets via `Read-Host -AsSecureString` with `Marshal::ZeroFreeBSTR`, and apply locale-independent `icacls /inheritance:r` SID grants. Supports macOS (`launchd` + `dscl`), Linux (`systemd` + `useradd`), and Windows (`NT SERVICE\mail-keygate` + NTFS ACLs).

---

## Two Defense Layers: Loopback Binding vs. Same-Host Caller Isolation

Loopback binding and same-host caller authentication solve different threat classes. `mail-keygate` separates them into two distinct walls:

- **Outer Wall (default, always enforced):** Binding exclusively to `127.0.0.1` plus root-owned `/etc/mail-keygate/keys/` (`0640 root:_mailgate` on POSIX; locked NTFS ACLs on Windows) blocks beyond-loopback exposure (`0.0.0.0`, LAN, or internet) and prevents raw SMTP/IMAP credential theft by interactive users.
- **Inner Wall (opt-in in `v1.2.0`):** Setting `"caller_token_file"` on a profile and provisioning the token with `scripts/enroll-caller.sh` (`0440 _mailgate:<group>` inside a traverse-only, non-listable `0711` directory on POSIX) or `scripts/windows/enroll-caller.ps1` (`SYSTEM:F`, `Administrators:F`, `NT SERVICE\mail-keygate:R`, caller SID:`R` inside a traverse-only `(X)` directory on Windows) enforces constant-time `Authorization: Bearer <token>` validation (`hmac.compare_digest`) before reading any request body, loading mail credentials, or running an action. Unauthenticated local calls from interactive AI coding sessions, stray scripts, or browser-to-localhost/DNS-rebinding requests receive `401 Unauthorized` (with `WWW-Authenticate: Bearer`) or `403 Forbidden`; missing, unreadable, symlinked, or malformed token files fail closed with `503 Service Unavailable` (`caller_auth_unavailable`).

![Local AI Proxy Security: Loopback + Caller Isolation](assets/loopback-caller-isolation.jpg)

**Residual boundaries:**
- Loopback HTTP remains plaintext (`L4`) unless TLS or Unix domain sockets are deployed in front of or in place of TCP loopback.
- Same-host bearer tokens isolate callers only across OS account/group boundaries. Interactive sessions running with the same UID or supplementary group as the authorized caller can read that caller's token file; use a dedicated OS service account and group for high-value profiles (especially `smtp_send`).
- On Windows, the stdlib `O_NOFOLLOW` gap noted under Windows Isolation applies to `caller_token_file` as well, relying on locked NTFS ACLs to prevent reparse-point swaps between `lstat` and open; on POSIX, caller tokens (`0440 _mailgate:<group>`) are owned by the daemon UID (`_mailgate`), so a compromised daemon process owns the token inode and can `chmod` and modify its contents even though it cannot unlink the file from the root-owned `0711` directory.

### References & Whitepapers

1. Norm Hardy (1988), *"The Confused Deputy (or why capabilities might have been invented)"*, *ACM SIGOPS Operating Systems Review* 22(4), pp. 36–38 — https://doi.org/10.1145/54289.871709
2. MITRE `CWE-441` — Unintended Proxy or Intermediary / "Confused Deputy" — https://cwe.mitre.org/data/definitions/441.html
3. MITRE `CWE-306` — Missing Authentication for Critical Function — https://cwe.mitre.org/data/definitions/306.html
4. Debenedetti et al. (2025), *"Defeating Prompt Injections by Design (CaMeL)"* — https://arxiv.org/abs/2503.18813
5. OWASP GenAI Security Project — Top 10 for Agentic Applications (`ASI03`: Identity and Privilege Abuse) — https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/

---

## Windows Isolation & Accepted Limits (`W1`–`W2`)

On Windows, `mail-keygate` runs as a native Windows Service under the virtual service account `NT SERVICE\mail-keygate` via a pure-stdlib `ctypes` Service Control Manager shim (`src/win_service.py`). Runtime binaries in `C:\Program Files\mail-keygate\` are read-only to non-administrators and the service account. `%ProgramData%\mail-keygate\`, `policies.json`, and `keys\` are locked with `icacls /inheritance:r` granting access exclusively to `SYSTEM` (`*S-1-5-18`), `Administrators` (`*S-1-5-32-544`), and read-only access to `NT SERVICE\mail-keygate`. `src/redact.py` refuses NTFS reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) alongside symlinks; because Python stdlib on `win32` lacks `O_NOFOLLOW`, this `lstat`-to-open check relies on locked `%ProgramData%\mail-keygate\keys\` NTFS ACLs to prevent symlink/reparse swaps between check and open. `src/doctor.py --python-chain` verifies the registered service `binPath`, owner SID (`Administrators`/`SYSTEM`/`TrustedInstaller`) on every non-root chain component, reparse-point chain, and DACL `ACCESS_ALLOWED_ACE` entries via `GetNamedSecurityInfoW` + `GetAce` (denying write/modify/full/delete/delete-child/DAC/owner masks to `Users`, `Authenticated Users`, `Everyone`, and `INTERACTIVE`, freeing buffers via `LocalFree`).

- **W1 — DPAPI encryption deferred:** Stored credentials on Windows are protected by locked NTFS ACLs (`icacls /inheritance:r`) rather than DPAPI encryption. An administrator with offline disk access to an unencrypted volume can read key bytes. Enable BitLocker on production hosts; DPAPI (`CryptProtectData` scoped to the service account) is deferred as optional future hardening.
- **W2 — Verification scope (CI vs live Windows host):** Native Windows behavior is verified via GitHub Actions `windows-latest` CI (compilation, `PSScriptAnalyzer`, `win_service.py --check-types`, `unittest`, and `pytest`). Live physical Windows workstation smoke-testing (antivirus, AppLocker, Group Policy interactions) remains pending.

---

## App Passwords vs OAuth Testing Mode

For personal IMAP/SMTP automation, isolating a mail App Password under `_mailgate` (macOS/Linux) or `NT SERVICE\mail-keygate` (Windows) avoids Google Cloud OAuth `Testing` publishing status, where unverified apps expire refresh tokens every 7 days and require repeated manual re-consent. Storing the App Password in `/etc/mail-keygate/keys/<key_id>.key` (`0640 root:_mailgate` on macOS/Linux) or `%ProgramData%\mail-keygate\keys\<key_id>.key` (locked NTFS ACLs on Windows) keeps the credential out of user dotfiles and avoids blanket macOS Keychain or Windows Credential Manager access for `/usr/bin/python3`, `/usr/bin/security`, or `python.exe`.

---

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub Security Advisories on `https://github.com/devttyac/mail-keygate/security/advisories/new`. Include:
- Affected file(s) and commit SHA or release tag.
- Minimal reproduction steps or proof of concept.
- Impact assessment relative to the threat model above.

You can expect an acknowledgement within 72 hours.
