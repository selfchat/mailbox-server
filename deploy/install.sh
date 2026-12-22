#!/bin/sh
# selfchat-server installer: the one command the app shows.
#
#   curl -fsSL https://github.com/selfchat/mailbox-server/releases/latest/download/install.sh | sh
#
# Detects the CPU, installs the binary and a systemd service, makes the
# storage and backup keys, starts it and prints a pairing QR code. Run
# again to update. SELFCHAT_VERSION=0.11.0 picks a version; the newest
# otherwise. With SELFCHAT_SETUP (a setup token the app puts in the
# command) the server pairs with the app by itself, with no QR code.
set -eu

REPO="selfchat/mailbox-server"
# Versions before 0.35.0 are here instead, tagged server-vX.Y.Z.
OLD_REPO="selfchat/mailbox-server-releases"
PREFIX="/usr/local/bin"

# The key selfchat's releases are signed with (Ed25519). Every download is
# checked against it before it's installed, so a changed file on the way
# or on the download server is refused.
SIGNING_KEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAcPlI8HIgisf5KvMF14EDD37oC/z+T6bUPKpRGxSjvlE=
-----END PUBLIC KEY-----"
# Versions up to 0.35.0 were signed with this one. It's trusted for those
# versions only.
OLD_SIGNING_KEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAoP77+3xpFYlLPzHM5ZSFUQVyqFrHGOCByfo9QSZD8mk=
-----END PUBLIC KEY-----"
OLD_KEY_UNTIL="0.35.0"

say() { printf '%s\n' "$*"; }
fail() { say "selfchat: $*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || fail "selfchat-server runs on Linux. On Windows or macOS, use the built-in mailbox in the app instead."
command -v curl >/dev/null 2>&1 || fail "This needs curl. Install it and run this again."
command -v openssl >/dev/null 2>&1 || fail "This needs openssl (3.0 or newer) to check the download. Install it and run this again."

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

# Runs a command as the selfchat user. Root may have no sudo.
as_selfchat() {
  if [ -n "$SUDO" ]; then
    sudo -u selfchat "$@"
  elif command -v runuser >/dev/null 2>&1; then
    runuser -u selfchat -- "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u selfchat "$@"
  else
    fail "This needs runuser (from util-linux) or sudo. Install one and run this again."
  fi
}

if [ -n "${SELFCHAT_VERSION:-}" ]; then
  VERSION="${SELFCHAT_VERSION#v}"
  BASE="https://github.com/$REPO/releases/download/v$VERSION"
  curl -fsSLI "$BASE/selfchat-server-$ARCH-linux" >/dev/null 2>&1 \
    || BASE="https://github.com/$OLD_REPO/releases/download/server-v$VERSION"
else
  # This repository's releases are all server releases, so "latest" is the newest.
  # Read from where that link leads: GitHub's API allows only 60 requests an
  # hour per internet connection, shared with everyone else on it.
  TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" \
    | sed -n 's|.*/releases/tag/\(v[0-9][0-9.]*\)$|\1|p')"
  [ -n "$TAG" ] || fail "Couldn't find a selfchat-server release. Check your internet connection."
  VERSION="${TAG#v}"
  BASE="https://github.com/$REPO/releases/download/$TAG"
fi

# A version that isn't plain numbers never gets the old key.
case "$VERSION" in
  *[!0-9.]*) ;;
  *)
    NEWEST="$(printf '%s\n' "$VERSION" "$OLD_KEY_UNTIL" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
    if [ "$NEWEST" = "$OLD_KEY_UNTIL" ]; then SIGNING_KEY="$OLD_SIGNING_KEY"; fi
    ;;
esac

say "Downloading selfchat-server $VERSION for $ARCH…"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf '%s\n' "$SIGNING_KEY" > "$TMP/signing.pub"

# Downloads a release file and its signature, and checks it.
fetch() {
  curl -fsSL "$BASE/$1" -o "$TMP/$1" || fail "Couldn't download $BASE/$1."
  curl -fsSL "$BASE/$1.sig" -o "$TMP/$1.sig" || fail "Couldn't download the signature for $1."
  openssl pkeyutl -verify -pubin -inkey "$TMP/signing.pub" -rawin -in "$TMP/$1" -sigfile "$TMP/$1.sig" >/dev/null 2>&1 \
    || fail "$1 isn't signed by selfchat, so it wasn't installed. (With openssl older than 3.0 this check can't run: update it and try again.)"
}

BIN="selfchat-server-$ARCH-linux"
fetch "$BIN"
$SUDO install -m 0755 "$TMP/$BIN" "$PREFIX/selfchat-server"

if ! id selfchat >/dev/null 2>&1; then
  $SUDO useradd --system --home /var/lib/selfchat --create-home --shell /usr/sbin/nologin selfchat
fi

# The storage key encrypts what the server keeps, and the backup key its
# backups. They live outside the data folder, so a copy of
# /var/lib/selfchat alone reveals nothing.
$SUDO install -d -m 0700 -o selfchat -g selfchat /etc/selfchat
as_selfchat "$PREFIX/selfchat-server" --storage-key-file /etc/selfchat/storage.key init-key

# The app's setup token, for the service to pick up. Once used it does
# nothing, so it can stay.
if [ -n "${SELFCHAT_SETUP:-}" ]; then
  printf 'SELFCHAT_SETUP=%s\n' "$SELFCHAT_SETUP" > "$TMP/setup.env"
  $SUDO install -m 0600 -o selfchat -g selfchat "$TMP/setup.env" /etc/selfchat/setup.env
fi

if command -v systemctl >/dev/null 2>&1; then
  fetch selfchat.service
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
  as_selfchat env SELFCHAT_DATA_DIR=/var/lib/selfchat "$PREFIX/selfchat-server" pair
fi
