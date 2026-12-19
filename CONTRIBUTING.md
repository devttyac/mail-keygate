# Contributing to `mail-keygate`

Contributions that improve security, reliability, documentation, or cross-platform support (macOS `launchd` and Linux `systemd`) are welcome.

## Development Setup

`mail-keygate` has zero runtime dependencies outside the Python 3.9+ standard library. Tests use Python stdlib `unittest` and also run cleanly under `pytest`:

```bash
python3 -m venv .venv
.venv/bin/pip install pytest
```

## Local Verification Checklist

Run all checks before opening a pull request:

```bash
/usr/bin/python3 -I -m py_compile src/__init__.py src/config.py src/redact.py src/imap_client.py src/smtp_client.py src/server.py src/client.py src/doctor.py
/usr/bin/python3 -I -B -m unittest discover -s tests -v
pytest -q tests/
```

Validate example policy configs:

```bash
/usr/bin/python3 -I src/config.py --validate examples/policies.gmail-readonly.json
/usr/bin/python3 -I src/config.py --validate examples/policies.digest-sender.json
```

## Security PR Rules

1. **Zero third-party runtime dependencies:** All modules in `src/` must run on `/usr/bin/python3 -I -B` (Python 3.9+) using only the standard library.
2. **Fail closed on validation:** Any new configuration field, JSON request key, header, or path must reject unknown or malformed inputs explicitly.
3. **Preserve protocol invariants:** Never introduce mutating IMAP commands, `smtplib` imports in the IMAP engine, plain SMTP/`STARTTLS`, or JSON bypass toggles for read-only IMAP or forbidden SMTP headers.
4. **Never weaken OS boundaries:** Changes to lifecycle scripts must preserve clean-env checks, `root:wheel`/`root:root` Python verification, `0750`/`0640` key permissions, symlink refusal, and `sudo -k` cleanup.
5. **Tests for every security invariant:** Any fix or feature touching config validation, redaction, IMAP/SMTP policy checks, HTTP framing, SDK behavior, or script preflight must include regression tests in `tests/`.
