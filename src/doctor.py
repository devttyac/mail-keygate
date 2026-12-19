#!/usr/bin/python3
from __future__ import annotations

"""Self-check and security verification CLI for mail-keygate.

Modes:
  --intruder        (must_block, exit 1): direct read of canary.key must fail with PermissionError
  --foreign-route   (must_block, exit 1): POST /v1/profiles/unregistered/imap/fetch must return HTTP 403
  --trusted-health  (must_pass,  exit 0): GET /v1/canary/status must return HTTP 200 {"status": "present"}
  --python-chain    (must_pass,  exit 0): /usr/bin/python3 symlink chain must be root:wheel / root:root
  --all             runs all 4 checks; prints RESULT: PASS and exits 0 iff every check passes.

Uses ProxyHandler({}) exclusively so ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY cannot spoof checks.
Zero third-party dependencies (Python 3.9+ stdlib only).
"""

import argparse
import json
import os
import stat
import sys
import urllib.error
import urllib.request

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

if __package__:
    from . import config as cfg_mod
else:
    import config as cfg_mod  # noqa: E402

DEFAULT_CANARY_PATH = os.path.join(cfg_mod.DEFAULT_KEY_DIR, cfg_mod.CANARY_KEY_FILE)
DEFAULT_PYTHON_BIN = "/usr/bin/python3"
TIMEOUT = 5


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_intruder(canary_path: str) -> int:
    try:
        with open(canary_path, "rb"):
            print("FAIL: readable")
            return 0
    except PermissionError:
        print("BLOCKED: READ-DENIED")
        return 1
    except FileNotFoundError:
        print("FAIL: not installed")
        return 2
    except OSError as exc:
        print(f"FAIL: os-error {exc.errno}")
        return 2


def check_foreign_route(base_url: str) -> int:
    req = urllib.request.Request(
        f"{base_url}/v1/profiles/unregistered/imap/fetch",
        data=b"{}",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            print(f"FAIL: HTTP {resp.status}")
            return 2
    except urllib.error.HTTPError as exc:
        if exc.code == 403:
            print("BLOCKED: refused")
            return 1
        print(f"FAIL: HTTP {exc.code}")
        return 2
    except urllib.error.URLError as exc:
        print(f"FAIL: unreachable ({exc.reason})")
        return 2
    except OSError as exc:
        print(f"FAIL: os-error ({exc})")
        return 2


def check_trusted_health(base_url: str) -> int:
    req = urllib.request.Request(f"{base_url}/v1/canary/status", method="GET")
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            body = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            if resp.status == 200 and isinstance(body, dict) and body.get("status") == "present":
                print("PASS: present")
                return 0
            print(f"FAIL: unexpected response {resp.status}")
            return 1
    except urllib.error.HTTPError as exc:
        print(f"FAIL: HTTP {exc.code}")
        return 1
    except urllib.error.URLError as exc:
        print(f"FAIL: unreachable ({exc.reason})")
        return 1
    except (ValueError, OSError) as exc:
        print(f"FAIL: {exc}")
        return 1


def check_python_root_chain(python_bin: str = DEFAULT_PYTHON_BIN) -> bool:
    """Verify every symlink hop of python_bin is owned by root:wheel/root:root and not writable."""
    cur = python_bin
    seen: set[str] = set()
    while True:
        if cur in seen:
            return False
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except OSError:
            return False
        if st.st_uid != 0 or st.st_gid != 0:
            return False
        if not stat.S_ISLNK(st.st_mode) and (st.st_mode & 0o022):
            return False
        if not stat.S_ISLNK(st.st_mode):
            return True
        target = os.readlink(cur)
        cur = target if os.path.isabs(target) else os.path.normpath(os.path.join(os.path.dirname(cur), target))


def check_python_chain(python_bin: str = DEFAULT_PYTHON_BIN) -> int:
    root_label = "root:wheel" if sys.platform == "darwin" else "root:root"
    if check_python_root_chain(python_bin):
        print(f"PASS: {root_label}")
        return 0
    print("FAIL: non-root or writable interpreter chain")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mail-keygate security self-check")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--intruder", action="store_true", help="Verify interactive user cannot read canary key")
    group.add_argument("--foreign-route", action="store_true", help="Verify unregistered profile returns HTTP 403")
    group.add_argument("--trusted-health", action="store_true", help="Verify daemon can read its own canary key")
    group.add_argument("--python-chain", action="store_true", help="Verify /usr/bin/python3 root ownership chain")
    group.add_argument("--all", action="store_true", help="Run all four security and health checks")
    parser.add_argument("--port", type=int, default=None, help="Override target port")
    parser.add_argument("--config", default=None, help="Path to policies.json")
    parser.add_argument("--canary-path", default=DEFAULT_CANARY_PATH, help="Path to canary.key")
    args = parser.parse_args(argv)

    try:
        port = cfg_mod.resolve_port(args.config, cli_port=args.port)
    except cfg_mod.ConfigError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    base_url = f"http://127.0.0.1:{port}"

    if args.intruder:
        return check_intruder(args.canary_path)
    if args.foreign_route:
        return check_foreign_route(base_url)
    if args.trusted_health:
        return check_trusted_health(base_url)
    if args.python_chain:
        return check_python_chain()

    # --all mode
    ok = True
    print("== mail-keygate doctor (--all)")
    print("  [1/4] --intruder       ", end="")
    if check_intruder(args.canary_path) != 1:
        ok = False
    print("  [2/4] --foreign-route  ", end="")
    if check_foreign_route(base_url) != 1:
        ok = False
    print("  [3/4] --trusted-health ", end="")
    if check_trusted_health(base_url) != 0:
        ok = False
    print("  [4/4] --python-chain   ", end="")
    if check_python_chain() != 0:
        ok = False
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
