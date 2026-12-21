# Run a mailbox server

A mailbox server is selfchat-server running as a mailbox for you: a machine
that stays on and holds your messages while you're away. It only ever holds
encrypted data: it can't read your messages, photos or backups, even if
someone else runs it.

Good places for one: a Linux PC that stays on, a Raspberry Pi, a NAS, or a
small VPS. On Windows or macOS, you can turn on **Settings › Mailbox › Built-in
mailbox** in the app instead.

Step-by-step for a Raspberry Pi, a NAS or a VPS: [setup.md](setup.md),
published with each release on the releases page. To try one quickly in
Docker: [docker.md](docker.md).

## One command

In the app, open **Settings › Mailbox › Add a mailbox server**, choose
**Raspberry Pi or Linux** and copy the setup command it shows. It holds a
one-time setup token, so the server finds your app and pairs with it by
itself.

Without the app's command, run the installer on its own:

```sh
curl -fsSL https://github.com/selfchat/mailbox-server/releases/latest/download/install.sh | sh
```

It installs `selfchat-server`, starts it with your machine, and shows a
pairing link and its QR code. In the app, open **Settings › Mailbox › Add a
mailbox server**, choose **Pairing link**, paste the link and choose **Pair**.

The mailbox server is reached by its own key over iroh, like your devices, so
it works behind a home router: no domain, certificate or port forwarding
needed.

## Docker

The image is `ghcr.io/selfchat/server`, for x86-64 and ARM64.

```sh
cd deploy
docker compose up -d
docker compose exec selfchat selfchat-server pair
```

No web server or domain is needed: the app reaches the mailbox server over
iroh.

To let anyone with a link use a server, each with their own room, see
[open-sign-up.md](open-sign-up.md).

## What it keeps

| Data | How long |
| --- | --- |
| Messages for your devices | Until every one of your devices has them, or 30 days |
| Messages for friends you hold mail for | Until their devices have them, or the time you chose |
| Photos, videos and files you sent | Until every recipient's device has them, or 30 days (you can choose longer, or forever) |
| Your backups | The last three (you can choose 1 to 30) |
| Recovery words locked with your passkeys, which the server can't open | Until you forget the passkey or replace your words. On a server anyone can join, also until it forgets you for being out of touch |

Everything is encrypted on your devices before it arrives. Your recovery
words unlock it; the mailbox server never has them.

The mailbox server also encrypts what it holds with its own **storage key**,
so a copy of its data folder shows neither your messages nor whose they are.
The key lives outside the data folder: `/etc/selfchat/storage.key` (made by
the installer), the `selfchat-key` volume with Docker, or the
`SELFCHAT_STORAGE_KEY` variable. Back it up with your data: without it,
the data can't be read. Logs never name people, inboxes or sizes.

Every change is checked for this automatically: a privacy check in CI runs
a full session between two mailbox servers and two people over iroh, then
confirms that no identity, device, inbox, file name or message text can be
read in either server's data folder, in the logs, or in a capture of the
network traffic.

## What it's doing

```sh
selfchat-server status            # devices, last contact, mail waiting, files, backups, disk
selfchat-server forget 3fQ9xK     # forget a lost device (its id, or the start of it)
```

A forgotten device is refused from then on, even though it's still yours,
until you pair it again with a new pairing link. The app's Mailbox settings
show the same numbers.

## Holding mail for friends

Your mailbox server can also hold mail for friends you choose, so they get
messages while their own devices are off. Offer it from the app; once a
friend accepts, your app adds them. Mail for anyone else is refused before
anything is held.

Friends are listed by an inbox id, not by name: the mailbox server can't tell
who they are, only your app can. To see and change it on the server:

```sh
selfchat-server mailbox show                       # who, how much, limits
selfchat-server mailbox limits --per-person-mb 512 --keep-days 14
selfchat-server mailbox limits --total-mb unlimited --when-full delete-oldest
selfchat-server mailbox hold <inbox id> --keep-forever
selfchat-server mailbox clear <inbox id>           # delete what's held
selfchat-server mailbox release <inbox id>         # stop, and delete it
```

When a limit is reached the mailbox server refuses new mail, so the sender's
app tries your friend's next mailbox. Choose `delete-oldest` to make room
instead.

The same limits can go in the config file (`/etc/selfchat/config.toml`, or
`--config`). What's set there stays over whatever the app sets: the app's
other changes still count, and leaving a total or per-person limit out means
unlimited. Restart the server after editing the file:

```toml
[mailbox]
total_mb = 4096          # leave out for unlimited
per_person_mb = 512      # leave out for unlimited
keep_days = 30           # or: keep_forever = true
when_full = "refuse"     # or "delete-oldest"
backups_kept = 3         # backups kept for each person, 1 to 30
```

How many backups it keeps for you can also be changed in the app, in
Settings › Backups.

## Backups of the server

The server backs itself up every day to its own disk
(`/var/lib/selfchat-backups`), keeping the last seven. Each backup is one
encrypted file holding everything needed to rebuild the server, including
its storage key. It's encrypted to the server's **backup key**
(`/etc/selfchat/backup.age`, made by the installer): keep a copy of that
key somewhere else, because restoring needs it.

A disk dying takes its backups with it, so send them somewhere else too.
Any of these work, in the config file:

```toml
[backup]
every_hours = 24      # 0 turns scheduled backups off
keep = 7              # at each destination
# recipient = "age1…" # encrypt to your own age key instead of the server's

[[backup.to]]
kind = "fs"           # a disk or network share mounted here
root = "/mnt/usb/selfchat"

[[backup.to]]
kind = "s3"           # any S3-compatible storage
bucket = "my-backups"
region = "auto"
endpoint = "https://s3.example.com"
access_key_id = "…"
secret_access_key = "…"
root = "/selfchat"
```

`kind` can also be `sftp` (Linux and macOS), `webdav`, `gdrive`,
`onedrive` or `dropbox`; the other settings are that service's OpenDAL
options. Naming any `[[backup.to]]` replaces the default folder; list it
too to keep both.

```sh
selfchat-server backup now            # make one now
selfchat-server backup list           # what's at each destination
selfchat-server backup test-restore   # restore the newest into a temporary folder and open it
selfchat-server backup restore --into /var/lib/selfchat-new --key-out /etc/selfchat/storage.key.new
```

## More than one mailbox server

Pair a second mailbox server (say, one at home and a small VPS) and the app
tells each about the other. They copy mail, your backups and your mailbox
settings to each other every minute over iroh, so one being down changes
nothing. To replace a lost mailbox server, pair a new one: it copies
everything from the others.

Files you sent aren't copied between mailbox servers; your friends fetch them
from whichever one has them, or from your devices.

## Metrics

The server can answer [Prometheus](https://prometheus.io) with how much it
holds: messages waiting, files, backups, devices and disk space. Never whose,
or which. It's off until you choose an address for it:

```sh
selfchat-server run --metrics-listen 127.0.0.1:9480
```

The numbers are then at `http://127.0.0.1:9480/metrics`. There's no password
on that address, so keep it to this machine or your own network. In
Prometheus:

```yaml
scrape_configs:
  - job_name: selfchat
    static_configs:
      - targets: ["127.0.0.1:9480"]
```

[deploy/grafana-dashboard.json](../deploy/grafana-dashboard.json) is an example
dashboard: in Grafana, choose **Dashboards › New › Import**, then your
Prometheus.

## Limits on strangers

Anyone may leave mail for you (envelopes don't say who sent them), so the
mailbox server limits how fast each sender can: 120 messages a minute per
address or device, with short bursts allowed. Asking for chat keys and
attempts to pair are limited too. Senders over the limit are told to wait.

To go further, your app can limit deposits to your friends' devices only.
Mail from anything else, and every deposit over HTTP, is then refused.

## Settings

Every setting has a default. Flags and environment variables:

| Flag | Variable | Default |
| --- | --- | --- |
| `--data-dir` | `SELFCHAT_DATA_DIR` | `/var/lib/selfchat` |
| `--listen` | `SELFCHAT_LISTEN` | `0.0.0.0:7480` |
| `--metrics-listen` | `SELFCHAT_METRICS_LISTEN` | off |
| `--mode` | `SELFCHAT_MODE` | `mailbox` (`community` and `both` come with community servers) |
| `--max-file-mb` | `SELFCHAT_MAX_FILE_MB` | `2048` |
| `--public-url` (pair) | `SELFCHAT_PUBLIC_URL` | `http://localhost:7480` |
| `--config` | `SELFCHAT_CONFIG` | `/etc/selfchat/config.toml` if it's there |
| `--storage-key-file` | `SELFCHAT_STORAGE_KEY_FILE` | `/etc/selfchat/storage.key` |
| `--storage-key` | `SELFCHAT_STORAGE_KEY` | read from the key file |
| `--backup-key-file` | `SELFCHAT_BACKUP_KEY_FILE` | `/etc/selfchat/backup.age` |
| `--backup-dir` | `SELFCHAT_BACKUP_DIR` | `/var/lib/selfchat-backups` |
| `--klipy-key` | `SELFCHAT_KLIPY_KEY` | none: no GIF search |

### GIF search

Set `SELFCHAT_KLIPY_KEY` to a KLIPY app key (from https://partner.klipy.com)
to offer GIF search to your devices. Searches and the GIFs themselves go
through the server, so KLIPY sees the server's address and one id for the
whole server, never who is searching or who they chat with. Only your own
devices can search. Without a key, the app shows the GIF button greyed out and explains what it needs.

Where to put the key:

- **Installed with the installer** (Raspberry Pi, VPS):
  `echo 'SELFCHAT_KLIPY_KEY=your-key' | sudo tee -a /etc/selfchat/selfchat.env`,
  then `sudo systemctl restart selfchat`.
- **Docker Compose:** put `SELFCHAT_KLIPY_KEY=your-key` in a `.env` file next
  to `docker-compose.yml`, then `docker compose up -d`.
- **A NAS:** add the environment variable `SELFCHAT_KLIPY_KEY` to the
  container in its settings, then restart it.

**Sharing GIF search with friends.** In the app, under Settings › Mailbox ›
your mailbox server, you can let the friends it holds mail for search GIFs
through it too. They prove it with the inbox key they already use to collect
their mail; the server learns nothing more about them, and KLIPY sees only the
server. Each friend can make up to 120 GIF requests a minute. It's off until
you turn it on.
