# Run a personal node

A personal node is a machine that stays on and holds your messages while
you're away. It only ever stores encrypted data: it can't read your messages,
photos or backups, even if someone else runs it.

Good places for one: a Linux PC that stays on, a Raspberry Pi, a NAS, or a
small VPS. On Windows or macOS, use **Settings → Personal node → Use this PC
as my personal node** in the app instead.

## One command

```sh
curl -fsSL https://github.com/selfchat/server/releases/latest/download/install.sh | sh
```

It installs `selfchat-server`, starts it with your machine, and shows a QR
code. In the app, open **Settings → Personal node** and paste or scan it.

The node is reached by its own key over iroh, like your devices, so it works
behind a home router: no domain, certificate or port forwarding needed.

## Docker

```sh
cd deploy
SELFCHAT_DOMAIN=node.example.com docker compose up -d
docker compose exec selfchat selfchat-server pair --public-url https://node.example.com
```

Caddy gets an HTTPS certificate for your domain automatically.

## What it keeps

| Data | How long |
| --- | --- |
| Messages for your devices | Until every one of your devices has them, or 30 days |
| Photos, videos and files you sent | Until your friends' devices have them, or 30 days |
| Your latest backup | Until a newer one replaces it |

Everything is encrypted on your devices before it arrives. Your recovery
words unlock it; the node never has them.

The node also encrypts what it stores with its own **storage key**, so a
copy of its data folder shows neither your messages nor whose they are.
The key lives outside the data folder: `/etc/selfchat/storage.key` (made by
the installer), the `selfchat-key` volume with Docker, or the
`SELFCHAT_STORAGE_KEY` variable. Back it up with your data: without it,
the data can't be read. Logs never name people, inboxes or sizes.

## Settings

Every setting has a default. Flags and environment variables:

| Flag | Variable | Default |
| --- | --- | --- |
| `--data-dir` | `SELFCHAT_DATA_DIR` | `/var/lib/selfchat` |
| `--listen` | `SELFCHAT_LISTEN` | `0.0.0.0:7480` |
| `--max-file-mb` | `SELFCHAT_MAX_FILE_MB` | `2048` |
| `--public-url` (pair) | `SELFCHAT_PUBLIC_URL` | `http://localhost:7480` |
| `--storage-key-file` | `SELFCHAT_STORAGE_KEY_FILE` | `/etc/selfchat/storage.key` |
| `--storage-key` | `SELFCHAT_STORAGE_KEY` | read from the key file |
