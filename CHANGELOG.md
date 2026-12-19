# Changelog

All notable changes to `mail-keygate` are documented in this file.

## [1.0.0] - Unreleased

### Planned
- **Declarative multi-profile policy validator (`src/config.py`):** Fail-closed schema validation for `/etc/mail-keygate/policies.json`, rejecting duplicate keys, non-finite JSON constants, unknown keys, reserved `canary` IDs, IP literal hosts, non-TLS ports, and inconsistent shared `key_id` definitions.
- **Read-only IMAP and policy-pinned SMTP engines (`src/imap_client.py`, `src/smtp_client.py`, `src/redact.py`):** TLS 1.2+ only `IMAP4_SSL` (`EXAMINE` + `BODY.PEEK[]`) and `SMTP_SSL` (`fixed_from`, `allowed_recipients`, forbidden-header blocking, MIME allowlist, sliding-window rate limiter), transient key loading (`MIN_KEY_LEN = 12`), and raw/base64/URL-encoded redaction.
- **Hardened localhost HTTP JSON daemon (`src/server.py`):** Loopback `127.0.0.1:4196` `ThreadingHTTPServer` with `BoundedSemaphore(16)`, `Host`/`Origin` enforcement, anti-smuggling framing guards, 10 MB / 20 MB caps, `X-Mail-Keygate-Timeout`, `/health`, `/v1/canary/status`, and `/v1/profiles/<id>/{imap/*,smtp/send}` endpoints.
- **Zero-dependency Python Client SDK (`src/client.py`):** `MailKeygateClient` enforcing `ProxyHandler({})`, loopback-only addressing, timeout forwarding, and typed exceptions.
- **Dual-OS lifecycle scripts, self-check CLI, and CI (`scripts/`, `scripts/linux/`, `src/doctor.py`, `.github/workflows/ci.yml`):** Clean-env macOS `launchd` and Linux `systemd` installers, `doctor.py` isolation checks, generic examples, and dual-OS verification.
