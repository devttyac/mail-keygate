#!/bin/bash
# Hardened macOS installer/reinstaller for mail-keygate (OS-user mail credential isolation daemon).
# Run in Terminal.app ONLY with:
#   First install: /usr/bin/env -i /bin/bash --noprofile --norc "<repo>/scripts/install.sh" [--config <policies.json>]
#   Reinstall:     /usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/mail-keygate/install.sh [--config <policies.json>]
# Test seam: --preflight-only runs step 1 only (no sudo, no writes, no prompts).

set -u
set -o pipefail
umask 077

fail() { echo "STOP: $1" >&2; exit 1; }

PREFLIGHT=0
CUSTOM_CONFIG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --preflight-only)
      PREFLIGHT=1
      shift
      ;;
    --config)
      [ $# -ge 2 ] || fail "--config requires a file path"
      CUSTOM_CONFIG="$2"
      shift 2
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

# 1. Clean environment check (before setting PATH)
for v in $(compgen -e); do
  case "$v" in
    PWD|SHLVL|_|OLDPWD) ;;
    *) fail "environment variable $v is set: run with /usr/bin/env -i /bin/bash --noprofile --norc <installer>" ;;
  esac
done
export PATH=/usr/bin:/bin

DIR="/usr/local/libexec/mail-keygate"
ETC_DIR="/etc/mail-keygate"
KEYS_DIR="/etc/mail-keygate/keys"
POLICIES_DEST="/etc/mail-keygate/policies.json"
LOG_FILE="/var/log/mail-keygate.log"
PLIST="/Library/LaunchDaemons/com.devttyac.mail-keygate.plist"
LABEL="com.devttyac.mail-keygate"
USER_NAME="_mailgate"
PYTHON_BIN="/usr/bin/python3"

# Map of installed basename -> relative path inside repository root
SRC_FILES=(
  __init__.py
  config.py
  redact.py
  imap_client.py
  smtp_client.py
  server.py
  client.py
  doctor.py
  install.sh
  set-key.sh
  uninstall.sh
)
rel_path_for() {
  case "$1" in
    __init__.py|config.py|redact.py|imap_client.py|smtp_client.py|server.py|client.py|doctor.py)
      echo "src/$1"
      ;;
    install.sh|set-key.sh|uninstall.sh)
      echo "scripts/$1"
      ;;
    *)
      fail "internal file mapping error: $1"
      ;;
  esac
}

SELF_DIR=$(/usr/bin/dirname "$0")
SELF_ABS=$(cd "$SELF_DIR" && /bin/pwd -P)
SELF_FILE="$SELF_ABS/$(/usr/bin/basename "$0")"

# 2. Enforce installed copy on reinstall (skipped only for read-only --preflight-only test seam)
if [ "$PREFLIGHT" = 0 ] && [ -x "$DIR/install.sh" ] && [ "$SELF_FILE" != "$DIR/install.sh" ]; then
  fail "an installed copy exists: run /usr/bin/env -i /bin/bash --noprofile --norc $DIR/install.sh"
fi

# Resolve repository root
if [ "$SELF_FILE" = "$DIR/install.sh" ]; then
  [ -r "$DIR/REPO-SOURCE-PATH" ] || fail "missing $DIR/REPO-SOURCE-PATH"
  REPO=$(/bin/cat "$DIR/REPO-SOURCE-PATH")
else
  REPO=$(cd "$SELF_ABS/.." && /bin/pwd -P)
fi

# 3. TTY & sandbox check (skip TTY check in --preflight-only for automated tests)
if [ "$PREFLIGHT" = 0 ]; then
  /usr/bin/tty >/dev/null 2>&1 || fail "run this in Terminal.app (no terminal attached)"
fi

"$PYTHON_BIN" -I -c 'import ctypes, os, sys
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
if libc.sandbox_check(os.getpid(), None, 0) != 0:
    sys.exit(1)' || fail "running inside an OS sandbox: run in Terminal.app, not an AI tool"

# 4. Verify Apple system Python and every symlink hop is root:wheel and non-writable by group/other
"$PYTHON_BIN" -I -c 'import os, stat, sys
p = "/usr/bin/python3"
seen = set()
while True:
    if p in seen:
        sys.exit("symlink loop")
    seen.add(p)
    st = os.lstat(p)
    if st.st_uid != 0 or st.st_gid != 0:
        sys.exit(f"non-root ownership on {p}: uid={st.st_uid} gid={st.st_gid}")
    if not stat.S_ISLNK(st.st_mode) and (st.st_mode & 0o022):
        sys.exit(f"writable by group/other: {p}")
    if not stat.S_ISLNK(st.st_mode):
        break
    t = os.readlink(p)
    p = t if os.path.isabs(t) else os.path.normpath(os.path.join(os.path.dirname(p), t))' \
  || fail "/usr/bin/python3 chain is not root:wheel"

# 5. Verify all runtime and script source files exist, are regular non-symlinks, and are plain text
for f in "${SRC_FILES[@]}"; do
  rel=$(rel_path_for "$f")
  p="$REPO/$rel"
  [ ! -L "$p" ] || fail "symlink refused: $p"
  if [ ! -f "$p" ] || [ ! -r "$p" ]; then
    fail "missing source file: $p"
  fi
  "$PYTHON_BIN" -I -c 'import sys
data = open(sys.argv[1], "rb").read()
if b"\x00" in data:
    sys.exit(1)' "$p" || fail "source file contains NUL bytes: $p"
done

# Resolve and validate policies.json config (fresh install defaults to examples/policies.gmail-readonly.json)
CONFIG_TO_INSTALL=""
if [ -n "$CUSTOM_CONFIG" ]; then
  [ ! -L "$CUSTOM_CONFIG" ] || fail "symlink refused for --config: $CUSTOM_CONFIG"
  if [ ! -f "$CUSTOM_CONFIG" ] || [ ! -r "$CUSTOM_CONFIG" ]; then
    fail "missing --config file: $CUSTOM_CONFIG"
  fi
  CONFIG_TO_INSTALL="$CUSTOM_CONFIG"
elif [ ! -f "$POLICIES_DEST" ]; then
  DEFAULT_CFG="$REPO/examples/policies.gmail-readonly.json"
  [ ! -L "$DEFAULT_CFG" ] || fail "symlink refused: $DEFAULT_CFG"
  if [ ! -f "$DEFAULT_CFG" ] || [ ! -r "$DEFAULT_CFG" ]; then
    fail "missing default config: $DEFAULT_CFG"
  fi
  CONFIG_TO_INSTALL="$DEFAULT_CFG"
fi

CFG_FOR_PORT="$POLICIES_DEST"
if [ -n "$CONFIG_TO_INSTALL" ]; then
  "$PYTHON_BIN" -I -B "$REPO/src/config.py" --validate "$CONFIG_TO_INSTALL" >/dev/null \
    || fail "policies config failed validation: $CONFIG_TO_INSTALL"
  CFG_FOR_PORT="$CONFIG_TO_INSTALL"
fi

TARGET_PORT=$("$PYTHON_BIN" -I -B "$REPO/src/config.py" --port "$CFG_FOR_PORT") \
  || fail "failed to read port from $CFG_FOR_PORT"

# --- Step 1: Unprivileged preflight visibility ---
echo "== Step 1: checks before anything is changed"
echo "Python interpreter: $PYTHON_BIN (root:wheel)"
echo "Target loopback port: 127.0.0.1:$TARGET_PORT"
if [ -n "$CONFIG_TO_INSTALL" ]; then
  echo "Policies config to install: $CONFIG_TO_INSTALL"
else
  echo "Policies config: preserving existing $POLICIES_DEST"
fi

USER_ME=$(/usr/bin/id -un)
HOME_DIR=$(/usr/bin/dscl . -read "/Users/$USER_ME" NFSHomeDirectory | /usr/bin/awk '{print $2}')
[ -n "$HOME_DIR" ] || fail "could not determine home directory"

echo "This installer is running inside (parent processes, nearest first):"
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

echo "Terminal startup files, newest first (an unexpected recent change is a warning sign):"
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

echo "Fingerprints of the files in $REPO:"
for f in "${SRC_FILES[@]}"; do
  rel=$(rel_path_for "$f")
  fp=$(/usr/bin/shasum -a 256 "$REPO/$rel" | /usr/bin/awk '{print $1}')
  echo "  $fp  $rel"
done

if [ "$PREFLIGHT" = 1 ]; then
  exit 0
fi

REINSTALL=0
[ -d "$DIR/source" ] && REINSTALL=1

# On fresh install, fail closed if TARGET_PORT is already occupied on 127.0.0.1
if [ "$REINSTALL" = 0 ]; then
  "$PYTHON_BIN" -I -c 'import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.5)
try:
    if s.connect_ex(("127.0.0.1", port)) == 0:
        sys.exit(1)
finally:
    s.close()' "$TARGET_PORT" || fail "port $TARGET_PORT is already in use on 127.0.0.1"
fi

ask_yes() {
  printf '%s Type yes to continue: ' "$1"
  read -r ans || fail "aborted"
  [ "$ans" = "yes" ] || fail "aborted by user"
}

ask_yes "Nothing above is unexpected (parent processes, startup-file dates)?"

STAGING="$DIR/.staging"
STAGED=0
CANARY_TMP=""
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$CANARY_TMP" ] && /usr/bin/sudo -n true 2>/dev/null; then
    /usr/bin/sudo -n /bin/rm -f "$CANARY_TMP" 2>/dev/null || true
  fi
  if [ "$STAGED" = 1 ] && /usr/bin/sudo -n true 2>/dev/null; then
    /usr/bin/sudo -n /bin/rm -rf "$STAGING" 2>/dev/null || true
  fi
  /usr/bin/sudo -k 2>/dev/null || true
}
trap cleanup EXIT

# --- Step 2: Stage sources into root-owned 0700 folder ---
echo "== Step 2: staging sources as administrator"
echo "macOS will ask for your Mac password (administrator approval)."
/usr/bin/sudo -v || fail "administrator approval failed"

/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 755 /usr/local/libexec || fail "create /usr/local/libexec"
/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 755 "$DIR" || fail "create $DIR"
/usr/bin/sudo /bin/rm -rf "$STAGING"
/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 700 "$STAGING" || fail "create staging"
STAGED=1

for f in "${SRC_FILES[@]}"; do
  rel=$(rel_path_for "$f")
  [ ! -L "$REPO/$rel" ] || fail "symlink refused: $REPO/$rel"
  /usr/bin/sudo /usr/bin/install -o root -g wheel -m 600 "$REPO/$rel" "$STAGING/$f" || fail "stage $f"
done

if [ -n "$CONFIG_TO_INSTALL" ]; then
  [ ! -L "$CONFIG_TO_INSTALL" ] || fail "symlink refused: $CONFIG_TO_INSTALL"
  /usr/bin/sudo /usr/bin/install -o root -g wheel -m 600 "$CONFIG_TO_INSTALL" "$STAGING/policies.json" || fail "stage policies.json"
  /usr/bin/sudo "$PYTHON_BIN" -I -B "$STAGING/config.py" --validate "$STAGING/policies.json" >/dev/null \
    || fail "staged policies.json failed validation"
fi

# --- Step 3: Diff & fingerprint confirmation on staged root-owned copies ---
echo "== Step 3: what will be installed"
if [ "$REINSTALL" = 1 ]; then
  for f in "${SRC_FILES[@]}"; do
    echo "--- diff $f ---"
    /usr/bin/sudo /usr/bin/diff -u "$DIR/source/$f" "$STAGING/$f" || true
  done
else
  echo "First install: no previous version to compare with."
fi

echo ""
echo "Fingerprints (compare with the ones reported to you when this release was built/reviewed):"
for f in "${SRC_FILES[@]}"; do
  fp=$(/usr/bin/sudo /usr/bin/shasum -a 256 "$STAGING/$f" | /usr/bin/awk '{print $1}')
  short=$(echo "$fp" | /usr/bin/cut -c1-12)
  echo "  $f  $short  ($fp)"
done

ask_yes "All fingerprints match the expected values?"

# --- Provision dedicated unprivileged _mailgate account if absent ---
if ! /usr/bin/id -u "$USER_NAME" >/dev/null 2>&1; then
  echo "== Creating dedicated system account $USER_NAME (UID/GID in 400..499)"
  FREE_ID=""
  for candidate in $(/usr/bin/seq 499 -1 400); do
    u_match=$(/usr/bin/dscl . -search /Users UniqueID "$candidate")
    g_match=$(/usr/bin/dscl . -search /Groups PrimaryGroupID "$candidate")
    if ! /usr/bin/grep -q "$candidate" <<< "$u_match" \
       && ! /usr/bin/grep -q "$candidate" <<< "$g_match"; then
      FREE_ID="$candidate"
      break
    fi
  done
  [ -n "$FREE_ID" ] || fail "no free UID/GID found in 400..499"

  /usr/bin/sudo /usr/bin/dscl . -create "/Groups/$USER_NAME" || fail "create group $USER_NAME"
  /usr/bin/sudo /usr/bin/dscl . -create "/Groups/$USER_NAME" PrimaryGroupID "$FREE_ID" || fail "set group GID"
  /usr/bin/sudo /usr/bin/dscl . -create "/Groups/$USER_NAME" RealName "mail-keygate Daemon Group" || true

  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" || fail "create user $USER_NAME"
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" UniqueID "$FREE_ID" || fail "set user UID"
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" PrimaryGroupID "$FREE_ID" || fail "set user PrimaryGroupID"
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" UserShell /usr/bin/false || fail "set user shell"
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" NFSHomeDirectory /var/empty || fail "set user home"
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" RealName "mail-keygate Daemon" || true
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" Password "*" || true
  /usr/bin/sudo /usr/bin/dscl . -create "/Users/$USER_NAME" IsHidden 1 || true
fi

# --- Install code, source archive, SHA256SUMS, policies.json, key dir, canary, plist ---
echo "== Installing files and LaunchDaemon"
/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 755 "$DIR/source" || fail "create $DIR/source"
for f in "${SRC_FILES[@]}"; do
  case "$f" in
    *.py)
      /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 "$STAGING/$f" "$DIR/$f" || fail "install $f"
      ;;
    *.sh)
      /usr/bin/sudo /usr/bin/install -o root -g wheel -m 755 "$STAGING/$f" "$DIR/$f" || fail "install $f"
      ;;
  esac
  /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 "$STAGING/$f" "$DIR/source/$f" || fail "archive $f"
done

(
  cd "$DIR/source" && /usr/bin/shasum -a 256 "${SRC_FILES[@]}"
) | /usr/bin/sudo /usr/bin/tee "$DIR/source/SHA256SUMS" >/dev/null || fail "write SHA256SUMS"
/usr/bin/sudo /usr/sbin/chown root:wheel "$DIR/source/SHA256SUMS"
/usr/bin/sudo /bin/chmod 644 "$DIR/source/SHA256SUMS"

printf '%s\n' "$REPO" | /usr/bin/sudo /usr/bin/tee "$DIR/REPO-SOURCE-PATH" >/dev/null || fail "write REPO-SOURCE-PATH"
/usr/bin/sudo /usr/sbin/chown root:wheel "$DIR/REPO-SOURCE-PATH"
/usr/bin/sudo /bin/chmod 644 "$DIR/REPO-SOURCE-PATH"

# Config & key directories
/usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 755 "$ETC_DIR" || fail "create $ETC_DIR"
/usr/bin/sudo /usr/bin/install -d -o root -g "$USER_NAME" -m 750 "$KEYS_DIR" || fail "create $KEYS_DIR"

if [ -n "$CONFIG_TO_INSTALL" ]; then
  /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 "$STAGING/policies.json" "$POLICIES_DEST" || fail "install policies.json"
fi

# Provision fake 32-hex canary key if absent (0640 root:_mailgate)
if ! /usr/bin/sudo /bin/test -f "$KEYS_DIR/canary.key"; then
  CANARY_TMP=$(/usr/bin/sudo /usr/bin/mktemp "$KEYS_DIR/.canary.XXXXXX") || fail "mktemp canary"
  "$PYTHON_BIN" -I -c 'import secrets; print(secrets.token_hex(16))' \
    | /usr/bin/sudo /usr/bin/tee "$CANARY_TMP" >/dev/null || fail "write canary"
  /usr/bin/sudo /usr/sbin/chown "root:$USER_NAME" "$CANARY_TMP" || fail "chown canary"
  /usr/bin/sudo /bin/chmod 640 "$CANARY_TMP" || fail "chmod canary"
  /usr/bin/sudo /bin/mv -f "$CANARY_TMP" "$KEYS_DIR/canary.key" || fail "install canary"
  CANARY_TMP=""
fi

# Log file owned by _mailgate
/usr/bin/sudo /usr/bin/touch "$LOG_FILE" || fail "create log file"
/usr/bin/sudo /usr/sbin/chown "$USER_NAME:$USER_NAME" "$LOG_FILE" || fail "chown log file"
/usr/bin/sudo /bin/chmod 640 "$LOG_FILE" || fail "chmod log file"

# LaunchDaemon plist staged inside root-owned 0700 $STAGING (never /tmp)
/usr/bin/sudo /usr/bin/tee "$STAGING/$LABEL.plist" >/dev/null <<EOF || fail "stage plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>UserName</key>
  <string>$USER_NAME</string>
  <key>GroupName</key>
  <string>$USER_NAME</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PYTHON_BIN</string>
    <string>-I</string>
    <string>-B</string>
    <string>$DIR/server.py</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$LOG_FILE</string>
  <key>StandardErrorPath</key>
  <string>$LOG_FILE</string>
</dict>
</plist>
EOF
/usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 "$STAGING/$LABEL.plist" "$PLIST" || fail "install plist"

# Bootout existing job and wait up to 5s for launchd unload to settle
if /usr/bin/sudo /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
  /usr/bin/sudo /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ! /usr/bin/sudo /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
      break
    fi
    /bin/sleep 0.5
  done
fi

/usr/bin/sudo /bin/launchctl bootstrap system "$PLIST" || fail "launchctl bootstrap"
/usr/bin/sudo /bin/launchctl kickstart -k "system/$LABEL" || fail "launchctl kickstart"

/usr/bin/sudo /bin/rm -rf "$STAGING"
STAGED=0
/usr/bin/sudo -k
echo "Administrator approval ended."

# --- Step 4: Unprivileged verification checks ---
PORT=$("$PYTHON_BIN" -I -B "$DIR/config.py" --port "$POLICIES_DEST")
echo "== Step 4: waiting for mail-keygate on 127.0.0.1:$PORT"
READY=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if "$PYTHON_BIN" -I -B "$DIR/doctor.py" --trusted-health >/dev/null 2>&1; then
    READY=1
    break
  fi
  /bin/sleep 0.5
done
[ "$READY" = 1 ] || echo "WARNING: daemon did not report ready within 5s (check $LOG_FILE)"

"$PYTHON_BIN" -I -B "$DIR/doctor.py" --all || true

echo "== Health endpoint:"
"$PYTHON_BIN" -I -c 'import sys, urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with op.open(f"http://127.0.0.1:{sys.argv[1]}/health", timeout=5) as r:
    print(r.read().decode("utf-8"))' "$PORT" || echo "(health endpoint unreachable)"

echo ""
echo "== Next steps"
echo "Add or rotate a credential only in Terminal.app via:"
echo "  /usr/bin/env -i /bin/bash --noprofile --norc $DIR/set-key.sh <key-or-account-id>"
echo "Configured key IDs in $POLICIES_DEST:"
"$PYTHON_BIN" -I -B "$DIR/config.py" --list-keys "$POLICIES_DEST" | /usr/bin/sed 's/^/  - /'
echo "Done."
