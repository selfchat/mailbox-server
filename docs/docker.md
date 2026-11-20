# Try a personal node in Docker

A quick way to run a personal node on any machine with Docker, pair it with
the app, and see what it does. For a node you keep, see
[personal-node.md](personal-node.md) and [setup.md](setup.md).

The node is reached by its own key over iroh, like your devices, so it
needs no domain, certificate or open port. It works behind a home router.

## 1. Get the image

Use the published image, for x86-64 and ARM64:

```sh
docker pull ghcr.io/selfchat/server:v0.11.0
```

While the package is private, sign in first with a GitHub token that can
read packages: `docker login ghcr.io -u <your GitHub name>`.

Or build it from a checkout of this repository:

```sh
docker build -f deploy/Dockerfile -t ghcr.io/selfchat/server:v0.11.0 .
```

The build takes a while.

## 2. Run it

```sh
docker run -d --name selfchat-personal-node --restart unless-stopped \
  -v selfchat-data:/var/lib/selfchat \
  -v selfchat-key:/etc/selfchat \
  -v selfchat-backups:/var/lib/selfchat-backups \
  ghcr.io/selfchat/server:v0.11.0
```

- `selfchat-data` holds the mail and files, all encrypted.
- `selfchat-key` holds the storage key that encrypts them. It's made on
  first start and kept apart from the data. Without it the data can't be
  opened.
- `selfchat-backups` gets a daily encrypted backup of the node.

To reach its HTTP API from this machine as well, add `-p 7480:7480`. The
app doesn't need it.

## 3. Pair it with the app

```sh
docker exec -it selfchat-personal-node selfchat-server pair
```

It shows a QR code and a `selfchat://pair/…` link that works once, for 15
minutes. In the app, open **Settings › Mailbox › Add a server that's always
on**, paste the link and choose **Pair**. The node shows under **Mailboxes
in use**.

## 4. See it working

- **What it holds:** `docker exec selfchat-personal-node selfchat-server status` shows
  paired devices, mail waiting, files, backups and disk space.
- **Offline delivery:** quit selfchat on one device, send it a message from
  another, then start it again. The message arrives from the node.
- **A second person:** start another copy of the app with its own account
  (`SELFCHAT_PROFILE=bob pnpm dev` in selfchat/app). Pair Bob with the node
  too, or let Alice hold his mail (below).
- **Holding mail for friends:** in Alice's app, turn on **Settings ›
  Mailbox › Hold messages for my friends**. Bob sees the offer on his
  Friends page. Once he accepts, his messages wait on Alice's node while
  his devices are off. `docker exec selfchat-personal-node selfchat-server mailbox show`
  lists who the node holds mail for, by inbox: the node never learns names.
- **Logs:** `docker logs -f selfchat-personal-node`. They never name people, devices or
  files.

## 5. Clean up

Remove the node in the app (**Settings › Mailbox › Mailboxes in use ›
Remove**), then:

```sh
docker rm -f selfchat-personal-node
docker volume rm selfchat-data selfchat-key selfchat-backups
```

Removing the volumes deletes the test node's mail and keys for good.
