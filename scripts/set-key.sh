#!/bin/bash
# Hardened macOS credential onboarding / rotation helper for mail-keygate.
# Reads allowed accounts and key filenames dynamically from root-owned /etc/mail-keygate/policies.json.
# Run in Terminal.app ONLY with:
#   /usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/mail-keygate/set-key.sh <key-or-account-id>

set -u
set -o pipefail
umask 077

fail() { echo "STOP: $1" >&2; exit 2; }

# 1. Clean environment check (before setting PATH)
for v in $(compgen -e); do
  case "$v" in
    PWD|SHLVL|_|OLDPWD) ;;
    *) fail "environment variable $v is set: run with /usr/bin/env -i /bin/bash --noprofile --norc $0 <key-or-account-id>" ;;
  esac
done
export PATH=/usr/bin:/bin

DIR="/usr/local/libexec/mail-keygate"
POLICIES_FILE="/etc/mail-keygate/policies.json"
KEYS_DIR="/etc/mail-keygate/keys"
LABEL="com.devttyac.mail-keygate"
USER_NAME="_mailgate"
PYTHON_BIN="/usr/bin/python3"

if [ $# -ne 1 ]; then
  echo "usage: set-key.sh <key-or-account-id>" >&2
  if [ -r "$POLICIES_FILE" ] && [ -r "$DIR/config.py" ]; then
    echo "configured key IDs:" >&2
    "$PYTHON_BIN" -I -B "$DIR/config.py" --list-keys "$POLICIES_FILE" >&2 || true
  fi
  exit 2
fi

TARGET="$1"
[ -r "$DIR/config.py" ] || fail "mail-keygate is not installed ($DIR/config.py missing)"
[ -r "$POLICIES_FILE" ] || fail "missing policies config: $POLICIES_FILE"

KEY_FILE=$("$PYTHON_BIN" -I -B "$DIR/config.py" --key-file "$POLICIES_FILE" "$TARGET") \
  || fail "unknown account or key_id '$TARGET' in $POLICIES_FILE"
BACKING_ACCOUNTS_RAW=$("$PYTHON_BIN" -I -B "$DIR/config.py" --accounts-for-key "$POLICIES_FILE" "$TARGET") \
  || fail "could not resolve backing accounts for '$TARGET' in $POLICIES_FILE"
PORT=$("$PYTHON_BIN" -I -B "$DIR/config.py" --port "$POLICIES_FILE") \
  || fail "could not read port from $POLICIES_FILE"

# 2. Require an interactive terminal (refuse piped stdin) and unsandboxed execution
if [ ! -t 0 ] || ! /usr/bin/tty >/dev/null 2>&1; then
  fail "run this interactively in Terminal.app (stdin must be a terminal)"
fi

"$PYTHON_BIN" -I -c 'import ctypes, os, sys
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
if libc.sandbox_check(os.getpid(), None, 0) != 0:
    sys.exit(1)' || fail "running inside an OS sandbox: run in Terminal.app, not an AI tool"

# 3. Pre-sudo environment visibility
USER_ME=$(/usr/bin/id -un)
HOME_DIR=$(/usr/bin/dscl . -read "/Users/$USER_ME" NFSHomeDirectory | /usr/bin/awk '{print $2}')
[ -n "$HOME_DIR" ] || fail "could not determine home directory"

echo "Parent processes (nearest first):"
p=$$
while [ "$p" -gt 1 ]; do
  line=$(/bin/ps -p "$p" -o ppid=,comm= 2>/dev/null) || break
  ppid=$(echo "$line" | /usr/bin/awk '{print $1}')
  comm=$(echo "$line" | /usr/bin/awk '{$1=""; sub(/^ +/, ""); print}')
  echo "  $comm"
  if [ -z "$ppid" ] || [ "$ppid" = "$p" ]; then
    break
  fi
  p="$ppid"
done

echo "Terminal startup files, newest first:"
"$PYTHON_BIN" -I -c 'import os, sys, time
h = sys.argv[1]
paths = [
    ".zshrc", ".zprofile", ".zshenv", ".zlogin",
    ".bash_profile", ".bashrc", ".profile",
    "Library/Preferences/com.apple.Terminal.plist",
]
rows = []
for rel in paths:
    full = os.path.join(h, rel)
    if os.path.exists(full):
        st = os.stat(full)
        rows.append((st.st_mtime, rel))
for mt, rel in sorted(rows, reverse=True):
    ts = time.strftime("%Y-%m-%d %H:%M", time.localtime(mt))
    print(f"{ts}  ~/{rel}")' "$HOME_DIR" || fail "startup-file check failed"

# 4. Read credential hidden (never echoed, never in argv or shell history)
printf 'Paste mail credential for %s (input hidden): ' "$TARGET"
IFS= read -rs RAW_KEY || fail "aborted"
echo

# Trim leading/trailing whitespace and validate length >= 12 (MIN_KEY_LEN) and no control chars
CLEAN_KEY=$(printf '%s' "$RAW_KEY" | "$PYTHON_BIN" -I -c 'import sys
s = sys.stdin.read().strip()
if len(s) < 12 or any(c in s for c in ("\r", "\n", "\x00")):
    sys.exit(1)
sys.stdout.write(s)') || fail "credential must be at least 12 characters with no CR/LF/NUL"
unset RAW_KEY

TMP_FILE=""
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$TMP_FILE" ] && /usr/bin/sudo -n true 2>/dev/null; then
    /usr/bin/sudo -n /bin/rm -f "$TMP_FILE" 2>/dev/null || true
  fi
  unset CLEAN_KEY
  /usr/bin/sudo -k 2>/dev/null || true
}
trap cleanup EXIT

# 5. Atomic write into /etc/mail-keygate/keys/ (0640 root:_mailgate)
/usr/bin/sudo -v || fail "administrator approval failed"
TMP_FILE=$(/usr/bin/sudo /usr/bin/mktemp "$KEYS_DIR/.tmp.XXXXXX") || fail "mktemp in $KEYS_DIR failed"
printf '%s\n' "$CLEAN_KEY" | /usr/bin/sudo /usr/bin/tee "$TMP_FILE" >/dev/null || fail "write key failed"
unset CLEAN_KEY
/usr/bin/sudo /usr/sbin/chown "root:$USER_NAME" "$TMP_FILE" || fail "chown failed"
/usr/bin/sudo /bin/chmod 640 "$TMP_FILE" || fail "chmod failed"
/usr/bin/sudo /bin/mv -f "$TMP_FILE" "$KEYS_DIR/$KEY_FILE" || fail "atomic install failed"
TMP_FILE=""

# 6. Restart daemon and drop sudo immediately
/usr/bin/sudo /bin/launchctl kickstart -k "system/$LABEL" || fail "launchctl kickstart failed"
/usr/bin/sudo -k

# 7. Verify via GET /health (up to 5s, bypassing proxy env vars)
STATUS=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  STATUS=$("$PYTHON_BIN" -I -c 'import json, sys, urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
targets = [t for t in sys.argv[2].splitlines() if t]
try:
    with op.open(f"http://127.0.0.1:{sys.argv[1]}/health", timeout=2) as r:
        accounts = json.loads(r.read().decode("utf-8")).get("accounts", {})
        if targets and all(accounts.get(t) == "present" for t in targets):
            print("present")
        else:
            print("absent")
except Exception:
    pass' "$PORT" "$BACKING_ACCOUNTS_RAW")
  if [ "$STATUS" = "present" ]; then
    echo "Stored $TARGET ($KEYS_DIR/$KEY_FILE) — /health reports: present"
    exit 0
  fi
  /bin/sleep 0.5
done

fail "credential written, but /health did not report '$TARGET: present' within 5s (got: '${STATUS:-unreachable}')"
