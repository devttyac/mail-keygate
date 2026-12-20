# Changelog

All notable changes to `mail-keygate` are documented in this file.

## [1.1.1] - 2026-12-20

### Fixed
- **Windows `System32` explicit executable pinning (`scripts/windows/*.ps1`, `src/doctor.py`):** Resolved `sc.exe` and `icacls.exe` from `[Environment]::GetFolderPath([Environment+SpecialFolder]::System)` with fail-closed `Test-Path -PathType Leaf` checks across `install.ps1`, `set-key.ps1`, and `uninstall.ps1`. Added `_windows_system_exe()` (`kernel32.GetSystemDirectoryW`, buffer-growth safe, guarded behind `sys.platform == "win32"`) in `src/doctor.py` and fail-closed on missing `sc.exe` in `_resolve_windows_python_bin()`.
- **Atomic key replacement with ACL re-lock (`scripts/windows/set-key.ps1`):** Replaced `Move-Item -Force` with `[System.IO.File]::Replace($tmpPath, $finalPath, $null)` followed by `Invoke-IcaclsChecked` re-locking `*S-1-5-18:F`, `*S-1-5-32-544:F`, and `NT SERVICE\mail-keygate:R` when overwriting an existing key, and `[System.IO.File]::Move($tmpPath, $finalPath)` when creating a new key.
- **Reparse-point check on uninstall (`scripts/windows/uninstall.ps1`):** Added `Assert-NoReparsePoint` and enforced it before recursive removal of `$InstallDir` and `$DataDir`.
- **Non-blocking key-file open (`src/redact.py`):** Added `getattr(os, "O_NONBLOCK", 0)` to `os.open()` flags in `load_key_file()`.
- **Dead field cleanup (`src/win_service.py`):** Removed unused `_stop_pending_emitted` field from `ServiceController`.

## [1.1.0] - 2026-12-19

### Added
- **Pure-stdlib Windows Service Control Manager shim (`src/win_service.py`, `tests/test_win_service.py`):** Native Windows Service host (`SERVICE_NAME = "mail-keygate"`) using `ctypes` only (zero third-party dependencies, no `pywin32`, no `NSSM`), guarded behind `sys.platform == "win32"`, with `--check-types` self-check seam and clean worker-thread lifecycle (`SERVICE_START_PENDING` -> `SERVICE_RUNNING` -> `SERVICE_STOP_PENDING` -> `SERVICE_STOPPED`).
- **Cross-platform Windows branches (`src/server.py`, `src/config.py`, `src/redact.py`, `src/doctor.py`):** Extracted `build_server()` factory shared by CLI and SCM; `%ProgramData%\mail-keygate\{policies.json,keys}` defaults on `win32`; NTFS reparse-point refusal (`FILE_ATTRIBUTE_REPARSE_POINT`) in `load_key_file()`; 5-step Windows `doctor.py --python-chain` (`sc.exe qc` `binPath` resolution, `%LOCALAPPDATA%`/`WindowsApps` refusal, reparse-point chain check, `GetNamedSecurityInfoW` owner SID check, and `GetAce` DACL write-denial check with `LocalFree`).
- **Hardened PowerShell lifecycle scripts (`scripts/windows/install.ps1`, `set-key.ps1`, `uninstall.ps1`):** Elevated installers/uninstaller enforcing Store-stub rejection, SHA-256 fingerprint printing, locale-independent `icacls /inheritance:r` SID ACLs, quoted `-I -B` `sc.exe create` `binPath=`, restart policy, `SecureString` + `Marshal::ZeroFreeBSTR` credential clearing, and `doctor.py --all`.
- **Triple-OS CI & leak scan updates (`.github/workflows/ci.yml`, `tests/test_examples_and_leaks.py`):** Added `verify-windows` (`windows-latest`) with `PSScriptAnalyzer`, `win_service.py --check-types`, `unittest`, `pytest`, and Windows user-profile path leak checks. Bumped `actions/checkout` pin to `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`, Node 24 compatible). Updated `SECURITY.md` with Windows isolation and accepted limits `W1`–`W2`.

## [1.0.0] - Unreleased

### Planned
- **Declarative multi-profile policy validator (`src/config.py`):** Fail-closed schema validation for `/etc/mail-keygate/policies.json`, rejecting duplicate keys, non-finite JSON constants, unknown keys, reserved `canary` IDs, IP literal hosts, non-TLS ports, and inconsistent shared `key_id` definitions.
- **Read-only IMAP and policy-pinned SMTP engines (`src/imap_client.py`, `src/smtp_client.py`, `src/redact.py`):** TLS 1.2+ only `IMAP4_SSL` (`EXAMINE` + `BODY.PEEK[]`) and `SMTP_SSL` (`fixed_from`, `allowed_recipients`, forbidden-header blocking, MIME allowlist, sliding-window rate limiter), transient key loading (`MIN_KEY_LEN = 12`), and raw/base64/URL-encoded redaction.
- **Hardened localhost HTTP JSON daemon (`src/server.py`):** Loopback `127.0.0.1:4196` `ThreadingHTTPServer` with `BoundedSemaphore(16)`, `Host`/`Origin` enforcement, anti-smuggling framing guards, 10 MB / 20 MB caps, `X-Mail-Keygate-Timeout`, `/health`, `/v1/canary/status`, and `/v1/profiles/<id>/{imap/*,smtp/send}` endpoints.
- **Zero-dependency Python Client SDK (`src/client.py`):** `MailKeygateClient` enforcing `ProxyHandler({})`, loopback-only addressing, timeout forwarding, and typed exceptions.
- **Dual-OS lifecycle scripts, self-check CLI, and CI (`scripts/`, `scripts/linux/`, `src/doctor.py`, `.github/workflows/ci.yml`):** Clean-env macOS `launchd` and Linux `systemd` installers, `doctor.py` isolation checks, generic examples, and dual-OS verification.
