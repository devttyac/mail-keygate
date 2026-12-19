#!/bin/bash
# Clean macOS uninstaller for mail-keygate.
# Run in Terminal.app ONLY with:
#   /usr/bin/env -i /bin/bash --noprofile --norc /usr/local/libexec/mail-keygate/uninstall.sh

set -u
set -o pipefail
umask 077

fail() { echo "STOP: $1" >&2; exit 1; }

# 1. Clean environment check
for v in $(compgen -e); do
  case "$v" in
    PWD|SHLVL|_|OLDPWD) ;;
    *) fail "environment variable $v is set: run with /usr/bin/env -i /bin/bash --noprofile --norc $0" ;;
  esac
done
export PATH=/usr/bin:/bin

DIR="/usr/local/libexec/mail-keygate"
ETC_DIR="/etc/mail-keygate"
LOG_FILE="/var/log/mail-keygate.log"
PLIST="/Library/LaunchDaemons/com.devttyac.mail-keygate.plist"
LABEL="com.devttyac.mail-keygate"
USER_NAME="_mailgate"

if [ ! -t 0 ] || ! /usr/bin/tty >/dev/null 2>&1; then
  fail "run this interactively in Terminal.app (stdin must be a terminal)"
fi

/usr/bin/python3 -I -c 'import ctypes, os, sys
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
if libc.sandbox_check(os.getpid(), None, 0) != 0:
    sys.exit(1)' || fail "running inside an OS sandbox: run in Terminal.app, not an AI tool"

# shellcheck disable=SC2329
cleanup() {
  /usr/bin/sudo -k 2>/dev/null || true
}
trap cleanup EXIT

echo "== Uninstall mail-keygate"
echo "This will stop $LABEL and remove:"
echo "  - $PLIST"
echo "  - $DIR"
echo "  - $LOG_FILE"
printf 'Proceed with uninstalling daemon and binaries? Type yes to continue: '
read -r ans || fail "aborted"
[ "$ans" = "yes" ] || fail "aborted by user"

/usr/bin/sudo -v || fail "administrator approval failed"

if /usr/bin/sudo /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
  /usr/bin/sudo /bin/launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
fi
/usr/bin/sudo /bin/rm -f "$PLIST" "$LOG_FILE"
/usr/bin/sudo /bin/rm -rf "$DIR"
echo "Removed LaunchDaemon, binaries, and log file."

if /usr/bin/sudo /bin/test -d "$ETC_DIR"; then
  printf 'Also delete %s (policies.json and all stored credentials)? Type yes to delete: ' "$ETC_DIR"
  read -r del_etc || del_etc=""
  if [ "$del_etc" = "yes" ]; then
    /usr/bin/sudo /bin/rm -rf "$ETC_DIR"
    echo "Removed $ETC_DIR."
  else
    echo "Kept $ETC_DIR."
  fi
fi

if /usr/bin/id -u "$USER_NAME" >/dev/null 2>&1; then
  printf 'Also remove dedicated system account %s? Type yes to remove: ' "$USER_NAME"
  read -r del_user || del_user=""
  if [ "$del_user" = "yes" ]; then
    /usr/bin/sudo /usr/bin/dscl . -delete "/Users/$USER_NAME" || true
    /usr/bin/sudo /usr/bin/dscl . -delete "/Groups/$USER_NAME" || true
    echo "Removed $USER_NAME account and group."
  else
    echo "Kept $USER_NAME account."
  fi
fi

/usr/bin/sudo -k
echo "Administrator approval ended. Uninstall complete."
