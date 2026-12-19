#!/usr/bin/python3
from __future__ import annotations

"""Example usage of MailKeygateClient (Python 3.9+ stdlib only)."""

import json
import os
import sys

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from client import (  # noqa: E402
    DaemonUnreachableError,
    MailKeygateClient,
    MailKeygateError,
    PolicyRefusedError,
    RateLimitError,
)


def main() -> int:
    client = MailKeygateClient()

    try:
        health = client.health()
        canary = client.canary_status()
        print("Health:", json.dumps(health))
        print("Canary:", json.dumps(canary))
    except DaemonUnreachableError as exc:
        print(f"Daemon unavailable: {exc}", file=sys.stderr)
        return 1
    except MailKeygateError as exc:
        print(f"Status check error ({exc.status_code}): {exc.message}", file=sys.stderr)
        return 1

    # Read-only IMAP search and fetch example (requires configured 'alerts-reader' profile).
    # Security note (L4): Fetched email headers and bodies come from untrusted external senders.
    # Never feed unframed or unspotlighted fetched email content into automated LLM prompt
    # templates that also hold write/send capabilities; keep read and send profiles separated.
    try:
        search_res = client.search(
            "alerts-reader",
            "INBOX",
            since_date="2026-12-01",
            limit=5,
            order="desc",
            include_metadata=True,
        )
        print("Matched UIDs:", search_res.get("uids", []))
        if search_res.get("uids"):
            fetch_res = client.fetch("alerts-reader", "INBOX", search_res["uids"][:2])
            print("Fetched count:", fetch_res.get("returned", 0))
    except PolicyRefusedError as exc:
        print(f"Policy refused IMAP call: {exc.message}")
    except MailKeygateError as exc:
        print(f"IMAP error ({exc.status_code}): {exc.message}")

    # Policy-pinned SMTP send example (requires configured 'digest-sender' profile)
    try:
        send_res = client.send(
            "digest-sender",
            subject="Daily Digest",
            text_body="Summary report attached.",
        )
        print("Sent:", json.dumps(send_res))
    except RateLimitError as exc:
        print(f"Rate limit hit; retry after {exc.retry_after_seconds}s")
    except PolicyRefusedError as exc:
        print(f"Policy refused SMTP call: {exc.message}")
    except MailKeygateError as exc:
        print(f"SMTP error ({exc.status_code}): {exc.message}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
