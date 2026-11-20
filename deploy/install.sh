#!/bin/sh
# selfchat-server installer: the one command the app shows.
#
#   curl -fsSL https://github.com/selfchat/releases/releases/download/server-vX.Y.Z/install.sh | sh
#
# Detects the CPU, installs the binary and a systemd service, makes the
# storage and backup keys, starts it and prints a pairing QR code. Run
# again to update. SELFCHAT_VERSION=0.11.0 picks a version; the newest
# otherwise. With SELFCHAT_SETUP (a setup token the app puts in the
# command) the server pairs with the app by itself, with no QR code.
set -eu

REPO="selfchat/releases"
PREFIX="/usr/local/bin"

say() { printf '%s\n' "$*"; }
fail() { say "selfchat: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || fail "selfchat-server runs on Linux. On Windows or macOS, use the built-in mailbox in the app instead."
command -v curl >/dev/null 2>&1 || fail "This needs curl. Install it and run this again."

case "$(uname -m)" in
  x86_64 | amd64) ARCH="x86_64" ;;
  aarch64 | arm64) ARCH="aarch64" ;;
  *) fail "This CPU ($(uname -m)) isn't supported yet. x86-64 and ARM64 are (a Raspberry Pi 3 or newer with a 64-bit system)." ;;
esac

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || fail "Run this as root, or install sudo."
  SUDO="sudo"
fi

# The releases repository also holds the app's releases, so look for the
# newest server-v* release rather than "latest".
if [ -n "${SELFCHAT_VERSION:-}" ]; then
  TAG="server-v${SELFCHAT_VERSION#v}"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=100" \
    | grep -o '"tag_name": *"server-v[^"]*"' | head -n 1 | sed 's/.*"\(server-v[^"]*\)"/\1/')"
  [ -n "$TAG" ] || fail "Couldn't find a selfchat-server release. Check your internet connection."
fi
BASE="https://github.com/$REPO/releases/download/$TAG"

say "Downloading selfchat-server ${TAG#server-v} for $ARCH…"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="selfchat-server-$ARCH-linux"
curl -fsSL "$BASE/$BIN" -o "$TMP/$BIN" || fail "Couldn't download $BASE/$BIN."
curl -fsSL "$BASE/$BIN.sha256" -o "$TMP/$BIN.sha256" || fail "Couldn't download the checksum."
(cd "$TMP" && sha256sum -c "$BIN.sha256" >/dev/null 2>&1) || fail "The download didn't match its checksum, so it wasn't installed."
$SUDO install -m 0755 "$TMP/$BIN" "$PREFIX/selfchat-server"

if ! id selfchat >/dev/null 2>&1; then
  $SUDO useradd --system --home /var/lib/selfchat --create-home --shell /usr/sbin/nologin selfchat
fi

# The storage key encrypts what the server keeps, and the backup key its
# backups. They live outside the data folder, so a copy of
# /var/lib/selfchat alone reveals nothing.
$SUDO install -d -m 0700 -o selfchat -g selfchat /etc/selfchat
$SUDO -u selfchat "$PREFIX/selfchat-server" --storage-key-file /etc/selfchat/storage.key init-key

# The app's setup token, for the service to pick up. Once used it does
# nothing, so it can stay.
if [ -n "${SELFCHAT_SETUP:-}" ]; then
  printf 'SELFCHAT_SETUP=%s\n' "$SELFCHAT_SETUP" > "$TMP/setup.env"
  $SUDO install -m 0600 -o selfchat -g selfchat "$TMP/setup.env" /etc/selfchat/setup.env
fi

if command -v systemctl >/dev/null 2>&1; then
  curl -fsSL "$BASE/selfchat.service" -o "$TMP/selfchat.service" || fail "Couldn't download the service file."
  $SUDO install -m 0644 "$TMP/selfchat.service" /etc/systemd/system/selfchat.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable selfchat >/dev/null 2>&1
  $SUDO systemctl restart selfchat
  say "selfchat is running and starts with this machine."
else
  if [ -n "${SELFCHAT_SETUP:-}" ]; then
    say "No systemd found. Start it with: SELFCHAT_SETUP=<the token from the app> selfchat-server run"
  else
    say "No systemd found. Start it with: selfchat-server run"
  fi
fi

say ""
say "Keep a copy of /etc/selfchat somewhere safe: it holds the keys your data and backups need."
say ""
if [ -n "${SELFCHAT_SETUP:-}" ]; then
  say "It's connecting to your app now. Keep the app open: it shows the server once they've paired."
else
  say "Last step: pair it with your app."
  $SUDO -u selfchat env SELFCHAT_DATA_DIR=/var/lib/selfchat "$PREFIX/selfchat-server" pair
fi
