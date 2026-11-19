#!/bin/sh
# selfchat-server installer: the one command the app shows.
#
#   curl -fsSL https://<release host>/install.sh | sh
#
# Detects the CPU, installs the binary and a systemd service, starts it and
# prints a pairing QR code. Run again to update.
set -eu

REPO="selfchat/server"
VERSION="${SELFCHAT_VERSION:-latest}"
PREFIX="/usr/local/bin"

say() { printf '%s\n' "$*"; }
fail() { say "selfchat: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || fail "selfchat-server runs on Linux. On Windows or macOS, use \"Use this PC as my personal node\" in the app."

case "$(uname -m)" in
  x86_64 | amd64) ARCH="x86_64" ;;
  aarch64 | arm64) ARCH="aarch64" ;;
  *) fail "This CPU ($(uname -m)) isn't supported yet. x86-64 and ARM64 are." ;;
esac

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || fail "Run this as root, or install sudo."
  SUDO="sudo"
fi

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/$REPO/releases/latest/download/selfchat-server-$ARCH-linux"
else
  URL="https://github.com/$REPO/releases/download/$VERSION/selfchat-server-$ARCH-linux"
fi

say "Downloading selfchat-server for $ARCH…"
TMP="$(mktemp)"
curl -fsSL "$URL" -o "$TMP" || fail "Couldn't download $URL. Check your internet connection."
curl -fsSL "$URL.sha256" -o "$TMP.sha256" || fail "Couldn't download the checksum."
EXPECTED="$(cut -d' ' -f1 "$TMP.sha256")"
ACTUAL="$(sha256sum "$TMP" | cut -d' ' -f1)"
[ "$EXPECTED" = "$ACTUAL" ] || fail "The download didn't match its checksum, so it wasn't installed."
$SUDO install -m 0755 "$TMP" "$PREFIX/selfchat-server"
rm -f "$TMP" "$TMP.sha256"

if ! id selfchat >/dev/null 2>&1; then
  $SUDO useradd --system --home /var/lib/selfchat --create-home --shell /usr/sbin/nologin selfchat
fi

# The storage key encrypts what the server keeps. It lives outside the data
# folder, so a copy of /var/lib/selfchat alone reveals nothing.
$SUDO install -d -m 0700 -o selfchat -g selfchat /etc/selfchat
$SUDO -u selfchat "$PREFIX/selfchat-server" --storage-key-file /etc/selfchat/storage.key init-key

if command -v systemctl >/dev/null 2>&1; then
  $SUDO curl -fsSL "https://raw.githubusercontent.com/$REPO/main/deploy/selfchat.service" -o /etc/systemd/system/selfchat.service
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable --now selfchat
  say "selfchat is running and starts with this machine."
else
  say "No systemd found. Start it with: selfchat-server run"
fi

PUBLIC_IP="$(curl -fsS https://api.ipify.org 2>/dev/null || hostname -I | cut -d' ' -f1)"
say ""
say "Last step: pair it with your app."
$SUDO -u selfchat env SELFCHAT_DATA_DIR=/var/lib/selfchat "$PREFIX/selfchat-server" pair --public-url "http://$PUBLIC_IP:7480"
say "Port 7480 must be reachable from your devices. The browser setup wizard (HTTPS, ports, backups) arrives in a later release."
