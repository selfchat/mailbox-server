# Set up a mailbox server

A mailbox server is selfchat-server running as a mailbox for you, on a
machine that's on all the time. While your phone is off or your laptop is
asleep, it holds what friends send you, and hands it over when your devices
come back. It can also hold mail for friends you choose. It only ever holds
encrypted data: it can't read your messages, photos or backups, even if
someone else runs it.

You don't need a domain name, a certificate or port forwarding: devices
reach it by its own key, through your router.

## Raspberry Pi

A Raspberry Pi 3, 4 or 5 with the 64-bit Raspberry Pi OS works well. Use a
good SD card or, better, a USB drive.

1. In the app, open **Settings → Mailbox → Add a mailbox server**, choose
   **Raspberry Pi or Linux**, and copy the setup command it shows. It holds
   a one-time setup token, so the server can find your app by itself.
2. Open a terminal on the Pi (or connect with `ssh`), paste the command
   and run it. Keep the app open: the server shows up there once it has
   connected.

Without the app's command, run the installer on its own. It shows a pairing
link and its QR code: in the app, open **Settings → Mailbox → Add a mailbox
server**, choose **Pairing link** and paste it.

```sh
curl -fsSL https://github.com/selfchat/mailbox-server-releases/releases/latest/download/install.sh | sh
```

The Docker image takes the same token as `-e SELFCHAT_SETUP=…`.

The mailbox server starts by itself whenever the Pi does.

## NAS

On a NAS that runs containers (Synology Container Manager, QNAP Container
Station, TrueNAS, Unraid, or plain Docker), use the image
`ghcr.io/selfchat/server:latest`, for x86-64 and ARM64.

Give it three folders on the NAS. Keep them separate: the keys mustn't sit
inside the data.

| In the container | What's in it |
| --- | --- |
| `/var/lib/selfchat` | the data |
| `/etc/selfchat` | the storage and backup keys: back these up |
| `/var/lib/selfchat-backups` | daily encrypted backups |

Then pair it from the container's terminal, or with:

```sh
docker exec -it selfchat-mailbox selfchat-server pair
```

## VPS

Any small Linux VPS works (1 CPU, 512 MB of memory is plenty). Either run
the same installer as for a Raspberry Pi, or use Docker:

```sh
curl -fsSLO https://github.com/selfchat/mailbox-server-releases/releases/latest/download/docker-compose.yml
docker compose up -d
docker compose exec selfchat selfchat-server pair
```

It needs no domain name, web server or open ports, the same as at home.

## Afterwards

```sh
selfchat-server status          # devices, mail waiting, disk
selfchat-server mailbox show    # who it holds mail for
selfchat-server backup list     # its backups
```

Keep a copy of `/etc/selfchat` (or the NAS folder you gave it) somewhere
other than the server: its keys are what make the data and backups
readable. To update, run the installer again, or pull the new image.

Downloads for each version, with checksums, are on the
[releases page](https://github.com/selfchat/mailbox-server-releases/releases).
