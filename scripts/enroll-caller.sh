#!/bin/bash
# Hardened POSIX caller-token enrollment / rotation helper for mail-keygate.
# Generates a 256-bit Bearer token into <caller-dir>/<caller>.token (0440 _mailgate:<group>)
# inside a traverse-only 0711 directory without printing or logging the token value.
#
# Run as root on macOS or Linux, e.g.:
#   sudo ./scripts/enroll-caller.sh --caller digest-agent --group digest-svc
#   sudo ./scripts/enroll-caller.sh --caller digest-agent --group digest-svc --rotate

set -euo pipefail
umask 077

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

DEFAULT_CALLER_DIR="/etc/mail-keygate/callers"
DAEMON_USER="_mailgate"
PYTHON_BIN="/usr/bin/python3"

usage() {
  cat <<'EOF'
Usage: enroll-caller.sh --caller <name> --group <group> [--rotate] [--caller-dir <dir>]

Options:
  --caller <name>      Caller identifier matching ^[a-z0-9][a-z0-9._-]{0,63}$ (no '..')
  --group <group>      Existing dedicated OS group granted read-only (0440) access
  --rotate             Replace an existing <caller>.token atomically
  --caller-dir <dir>   Target directory (default: /etc/mail-keygate/callers)
  --help, -h           Show this help and exit without requiring root
EOF
}

fail() {
  printf 'STOP: %s\n' "$1" >&2
  exit 1
}

CALLER=""
GROUP=""
ROTATE=0
CALLER_DIR="$DEFAULT_CALLER_DIR"

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --caller)
      [ $# -ge 2 ] || fail "--caller requires a value"
      CALLER="$2"
      shift 2
      ;;
    --group)
      [ $# -ge 2 ] || fail "--group requires a value"
      GROUP="$2"
      shift 2
      ;;
    --rotate)
      ROTATE=1
      shift
      ;;
    --caller-dir)
      [ $# -ge 2 ] || fail "--caller-dir requires a path"
      CALLER_DIR="$2"
      shift 2
      ;;
    *)
      fail "unknown argument: $1 (try --help)"
      ;;
  esac
done

[ -n "$CALLER" ] || fail "--caller is required"
[ -n "$GROUP" ] || fail "--group is required"

# Strict caller identifier validation: ^[a-z0-9][a-z0-9._-]{0,63}$ and no '..'
if ! printf '%s' "$CALLER" | grep -Eq '^[a-z0-9][a-z0-9._-]{0,63}$'; then
  fail "invalid --caller '$CALLER' (must match ^[a-z0-9][a-z0-9._-]{0,63}\$)"
fi
case "$CALLER" in
  *..*) fail "invalid --caller '$CALLER' (must not contain '..')" ;;
esac

# Validate --caller-dir (absolute, ASCII, no control chars, no '..', no '//', not / or system dirs)
CLEAN_CALLER_DIR="$("$PYTHON_BIN" -I -c 'import os, sys
d = sys.argv[1]
if not d or not d.isascii() or d != d.strip():
    sys.exit(1)
if any(ord(c) < 32 or ord(c) >= 127 for c in d):
    sys.exit(1)
if not os.path.isabs(d) or ".." in d or "//" in d or "\\" in d:
    sys.exit(1)
if d == "/" or d.rstrip("/") == "":
    sys.exit(1)
d = d.rstrip("/")
if os.path.normpath(d) != d:
    sys.exit(1)
blocked = {
    "/", "/etc", "/tmp", "/usr", "/var", "/bin", "/sbin",
    "/opt", "/home", "/Users", "/root",
    "/private", "/private/etc", "/private/tmp", "/private/var", "/private/var/tmp",
}
if d in blocked:
    sys.exit(2)
sys.stdout.write(d)' "$CALLER_DIR")" || fail "invalid or disallowed --caller-dir"
CALLER_DIR="$CLEAN_CALLER_DIR"

# Reject broad shared OS groups and numeric GIDs before OS lookup or privilege checks
if ! "$PYTHON_BIN" -I -c 'import re, sys
g = sys.argv[1]
if not re.match(r"\A[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}\Z", g):
    sys.exit(1)
if re.match(r"\A[0-9]+\Z", g):
    sys.exit(3)
if g.lower() in {"staff", "wheel", "users", "admin", "sudo", "everyone", "root"}:
    sys.exit(2)' "$GROUP"; then
  fail "group '$GROUP' is invalid or too broad (use a dedicated caller group)"
fi

# Check caller dir and existing ancestors: no symlinks, root-owned, not group/world writable
# (allowing verified root-owned non-writable macOS /etc, /var, /tmp -> private/<name> aliases,
# and continuing the walk through /private and /)
check_no_symlink_ancestors() {
  "$PYTHON_BIN" -I -c 'import os, stat, sys
target = sys.argv[1]
darwin_aliases = {"/var", "/tmp", "/etc"}
cur = target
while True:
    if os.path.lexists(cur):
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            if sys.platform == "darwin" and cur in darwin_aliases:
                exp = "private/" + cur.lstrip("/")
                if os.readlink(cur) == exp:
                    real_t = os.path.join("/", exp)
                    rst = os.lstat(real_t)
                    if stat.S_ISDIR(rst.st_mode) and rst.st_uid == 0 and (rst.st_mode & 0o022) == 0:
                        cur = os.path.dirname(real_t)
                        continue
            sys.exit(1)
        if not stat.S_ISDIR(st.st_mode):
            sys.exit(2)
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            sys.exit(3)
    nxt = os.path.dirname(cur)
    if nxt == cur:
        break
    cur = nxt' "$1" || fail "refusing symlink, non-directory, or non-root/writable ancestor in caller-dir path: $1"
}

check_no_symlink_ancestors "$CALLER_DIR"

TOKEN_NAME="${CALLER}.token"
TOKEN_FILE="${CALLER_DIR}/${TOKEN_NAME}"

# Fail closed if target token path is a directory or symlink (even before root check)
if [ -d "$TOKEN_FILE" ] && [ ! -L "$TOKEN_FILE" ]; then
  fail "refusing to overwrite directory at token path: $TOKEN_FILE"
fi
if [ -L "$TOKEN_FILE" ]; then
  fail "refusing symlink target token file: $TOKEN_FILE"
fi

[ "$(id -u)" -eq 0 ] || fail "must be run as root (use sudo)"

# Validate group exists, is non-zero GID, and is not a broad alias using stdlib grp
"$PYTHON_BIN" -I -c 'import grp, sys
try:
    gr = grp.getgrnam(sys.argv[1])
except KeyError:
    sys.exit(1)
if gr.gr_gid == 0 or gr.gr_name.lower() in {"staff", "wheel", "users", "admin", "sudo", "everyone", "root"}:
    sys.exit(2)' "$GROUP" || fail "group '$GROUP' does not exist or is too broad (use a dedicated caller group)"

id -u "$DAEMON_USER" >/dev/null 2>&1 || fail "daemon user '$DAEMON_USER' does not exist (run install.sh first)"

OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ]; then
  ROOT_GROUP="wheel"
else
  ROOT_GROUP="root"
fi

# Re-check symlink ancestors as root right before creating/tightening directory
check_no_symlink_ancestors "$CALLER_DIR"

# Create or tighten traverse-only (non-listable) caller directory: 0711 root:<wheel|root>
install -d -o root -g "$ROOT_GROUP" -m 711 "$CALLER_DIR" || fail "failed to create $CALLER_DIR"
chown "root:$ROOT_GROUP" "$CALLER_DIR" || fail "failed to chown $CALLER_DIR"
chmod 0711 "$CALLER_DIR" || fail "failed to chmod 0711 $CALLER_DIR"

# Re-check target token path as root before writing (TOCTOU defense-in-depth)
if [ -L "$TOKEN_FILE" ]; then
  fail "refusing symlink target token file: $TOKEN_FILE"
fi
if [ -d "$TOKEN_FILE" ]; then
  fail "refusing to overwrite directory at token path: $TOKEN_FILE"
fi
if [ -e "$TOKEN_FILE" ] && [ "$ROTATE" -ne 1 ]; then
  fail "token file already exists ($TOKEN_FILE); pass --rotate to replace it"
fi

TMP_FILE=""
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$TMP_FILE" ] && [ -e "$TMP_FILE" ]; then
    rm -f "$TMP_FILE" 2>/dev/null || true
  fi
}
trap cleanup EXIT

TMP_FILE="$(mktemp "${CALLER_DIR}/.${CALLER}.tmp.XXXXXX")" || fail "mktemp failed in $CALLER_DIR"

# Generate 256-bit random hex token directly into temp file; never echo or log it
openssl rand -hex 32 > "$TMP_FILE" || fail "failed to generate token via openssl rand -hex 32"
chmod 0440 "$TMP_FILE" || fail "chmod 0440 failed"
chown "${DAEMON_USER}:${GROUP}" "$TMP_FILE" || fail "chown ${DAEMON_USER}:${GROUP} failed"
if [ -d "$TOKEN_FILE" ]; then
  fail "refusing to move token into directory: $TOKEN_FILE"
fi
mv -f "$TMP_FILE" "$TOKEN_FILE" || fail "atomic install of $TOKEN_FILE failed"
TMP_FILE=""

if [ "$CALLER_DIR" = "$DEFAULT_CALLER_DIR" ]; then
  POLICY_VALUE="$TOKEN_NAME"
else
  POLICY_VALUE="$TOKEN_FILE"
fi

printf 'Enrolled caller token: %s (mode 0440, owner %s:%s)\n' "$TOKEN_FILE" "$DAEMON_USER" "$GROUP"
printf '\nAdd this field to the profile in policies.json:\n'
printf '  "caller_token_file": "%s"\n' "$POLICY_VALUE"
printf '\nRestart/reload mail-keygate if you modified policies.json:\n'
if [ "$OS_NAME" = "Darwin" ]; then
  printf '  sudo /bin/launchctl kickstart -k system/com.devttyac.mail-keygate\n'
else
  printf '  sudo systemctl restart mail-keygate\n'
fi
