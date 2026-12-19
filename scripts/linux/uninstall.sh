#!/bin/bash
# Clean Linux systemd uninstaller for mail-keygate.
# Run in an interactive terminal ONLY with:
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
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DIR="/usr/local/libexec/mail-keygate"
ETC_DIR="/etc/mail-keygate"
UNIT_NAME="mail-keygate.service"
UNIT_DEST="/etc/systemd/system/$UNIT_NAME"
USER_NAME="_mailgate"

if [ ! -t 0 ] || ! tty >/dev/null 2>&1; then
  fail "run this interactively in a terminal (stdin must be a terminal)"
fi

# shellcheck disable=SC2329
cleanup() {
  sudo -k 2>/dev/null || true
}
trap cleanup EXIT

echo "== Uninstall mail-keygate (Linux systemd)"
echo "This will stop/disable $UNIT_NAME and remove:"
echo "  - $UNIT_DEST"
echo "  - $DIR"
printf 'Proceed with uninstalling service and binaries? Type yes to continue: '
read -r ans || fail "aborted"
[ "$ans" = "yes" ] || fail "aborted by user"

sudo -v || fail "administrator approval failed"

if systemctl list-unit-files "$UNIT_NAME" >/dev/null 2>&1; then
  sudo systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
fi
sudo rm -f "$UNIT_DEST"
sudo systemctl daemon-reload >/dev/null 2>&1 || true
sudo rm -rf "$DIR"
echo "Removed systemd service and binaries."

if sudo test -d "$ETC_DIR"; then
  printf 'Also delete %s (policies.json and all stored credentials)? Type yes to delete: ' "$ETC_DIR"
  read -r del_etc || del_etc=""
  if [ "$del_etc" = "yes" ]; then
    sudo rm -rf "$ETC_DIR"
    echo "Removed $ETC_DIR."
  else
    echo "Kept $ETC_DIR."
  fi
fi

if id -u "$USER_NAME" >/dev/null 2>&1 || getent group "$USER_NAME" >/dev/null 2>&1; then
  printf 'Also remove dedicated system account/group %s? Type yes to remove: ' "$USER_NAME"
  read -r del_user || del_user=""
  if [ "$del_user" = "yes" ]; then
    if id -u "$USER_NAME" >/dev/null 2>&1; then
      sudo userdel "$USER_NAME" || true
    fi
    if getent group "$USER_NAME" >/dev/null 2>&1; then
      sudo groupdel "$USER_NAME" || true
    fi
    echo "Removed $USER_NAME account and group."
  else
    echo "Kept $USER_NAME account/group."
  fi
fi

sudo -k
echo "Administrator approval ended. Uninstall complete."
