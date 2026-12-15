# selfchat mailbox server

One Linux binary for the selfchat mailbox server, and the push relay. A
mailbox server holds your messages while your devices are off, in padded,
sealed envelopes under anonymous inboxes: it can't read them or tell who
they're for. Anyone can run one, on a Raspberry Pi, a NAS or a rented
server. Like all of selfchat, it's free and open source.

Downloads (binaries, the installer and the Docker image) are in
[selfchat/mailbox-server-releases](https://github.com/selfchat/mailbox-server-releases).

## Status

Mailbox server mode. Phase 1: Encrypted DMs and the server side of Phase 3:
Everyday messaging are done (v0.11.0); calls come next, in Phase 4.

| Area | State |
| --- | --- |
| Pairing with the app by one-time code and QR | Done |
| Mailbox: anyone deposits, paired devices fetch and acknowledge; deleted once every device has it, or after 30 days; per-person quota | Done |
| Media blobs: content-addressed (BLAKE3), checked while uploading, 2 GB default limit, 30-day expiry | Done |
| Latest encrypted backup per owner | Done |
| The mailbox server over iroh (`selfchat-proto::node`): reachable by its key with no domain or open port; pairing links carry its iroh id | Done (v0.3.0) |
| Key package stock per device, so friends can start a chat while you're offline | Done (v0.3.0) |
| Open sign-up: anyone with the link joins, with a limit on room and people ([docs/open-sign-up.md](docs/open-sign-up.md)) | Done (v0.35.0) |
| Built-in iroh-relay | Phase 4: Calls |
| Opaque inboxes, padding, and holding mail for friends (allow-list, limits, keep-for) | Done (v0.11.0) |
| Encrypted storage, nothing identifying in logs, abuse limits, `status` and `forget` | Done (v0.11.0) |
| Copies between a person's mailbox servers, replace a lost one | Done (v0.11.0) |
| Scheduled backups to OpenDAL destinations (S3, SFTP, WebDAV…) | Done (v0.11.0) |
| Waking phones when mail arrives (mailbox server `wake` feature, push relay for Apple and Google) | Done |
| Mirrors | Resilience |

## Layout

```
crates/
  selfchat-mailbox/     Mailbox engine and its HTTP API (also embedded by the app)
  selfchat-server/      The binary: CLI, modes, HTTP
  selfchat-push-relay/  Content-free push relay for Apple and Google
migrations/sqlite
deploy/                 Dockerfile, docker-compose.yml, install.sh, systemd unit
docs/                   Self-hosting guides, pulled into the docs site
```

## Run it

```sh
cargo run -p selfchat-server -- --data-dir ./data run
cargo run -p selfchat-server -- --data-dir ./data pair --public-url http://<this machine>:7480
```

See [docs/mailbox-server.md](docs/mailbox-server.md) for installing a mailbox
server.

## Push relay

`selfchat-push-relay` wakes phones for mailbox servers. A mailbox server posts
`POST /v1/wake` with a device token and a kind (`mail` or `call`); the relay
sends the push to Google (Android) or Apple (iPhone). It never sees messages,
senders or chats. Set what you have; a platform without credentials answers
503.

| Variable | What it is |
| --- | --- |
| `SELFCHAT_PUSH_LISTEN` | Address to listen on. Default `0.0.0.0:7490`. |
| `SELFCHAT_PUSH_FCM_CREDENTIALS` | Path to a Google service-account JSON file (Android). |
| `SELFCHAT_PUSH_APNS_KEY` | Path to the Apple `.p8` key (iPhone). |
| `SELFCHAT_PUSH_APNS_KEY_ID` | The key's id. Needed with the key. |
| `SELFCHAT_PUSH_APNS_TEAM_ID` | Your Apple team id. Needed with the key. |
| `SELFCHAT_PUSH_APNS_TOPIC` | The app's bundle id. Default `app.selfchat`. |

`SELFCHAT_PUSH_FCM_URL`, `SELFCHAT_PUSH_APNS_URL` and
`SELFCHAT_PUSH_APNS_SANDBOX_URL` change where pushes go, for tests. Keep the
key files out of the repository and readable by the relay's user only. A
wake-up is limited to one mail push per device token every 5 seconds, a burst
of 5 call pushes per 30 seconds, and 500 a second overall. When Apple or
Google says a token is no longer valid the relay answers `410`, and the
mailbox server forgets that device's wake target.

## API

| Method | Path | Who |
| --- | --- | --- |
| GET | `/.well-known/selfchat` | anyone: protocol version, modes, features |
| GET | `/v1/health` | anyone |
| POST | `/v1/pair` | a device with a one-time code |
| POST | `/v1/mailbox` | anyone: deposit an envelope for an owner |
| GET | `/v1/mailbox` | owner's devices |
| POST | `/v1/mailbox/ack` | owner's devices |
| PUT | `/v1/blobs/{blake3}` | owner's devices |
| GET | `/v1/blobs/{blake3}` | anyone with the hash (ciphertext) |
| PUT, GET | `/v1/backup` | owner's devices |

Owner requests are signed by the device key and carry the device's
certificate (`x-selfchat-cert`, `x-selfchat-time`, `x-selfchat-sig`, and from
0.25 `x-selfchat-server`: the server's id, which the signature covers, so a
request can't be replayed to another server); see `selfchat_proto::auth`. No
passwords or sessions.

## Develop

```sh
cargo test --workspace
```

`selfchat-proto` comes from [selfchat/proto](https://github.com/selfchat/proto)
by tag; cargo fetches it for you. Protocol changes land there first, then
this repository and the app pin the new tag; see
[CONTRIBUTING.md](CONTRIBUTING.md#protocol-changes).

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md):
how we pick up work, branch, write and release. Found a security problem?
Please don't open an issue: report it privately from the
[Security tab](https://github.com/selfchat/mailbox-server/security).

## selfchat's repositories

| Repository | What's in it |
| --- | --- |
| [client](https://github.com/selfchat/client) | The app, for Windows, macOS and Linux |
| [proto](https://github.com/selfchat/proto) | The protocol, shared by the app and every server |
| [mailbox-server](https://github.com/selfchat/mailbox-server) | The mailbox server, which holds your messages while you're offline, and the push relay (you are here) |
| [community-server](https://github.com/selfchat/community-server) | The community server |
| [gif-relay](https://github.com/selfchat/gif-relay) | The GIF relay |
| [website](https://github.com/selfchat/website) | The landing page and guides |
| [client-releases](https://github.com/selfchat/client-releases), [mailbox-server-releases](https://github.com/selfchat/mailbox-server-releases), [community-server-releases](https://github.com/selfchat/community-server-releases) | Downloads, built from the source by GitHub Actions |

## Licence

selfchat is free software under the [GNU Affero General Public License v3.0
or later](LICENSE). You may use, study, change and share it. If you share a
changed version, or run one for other people to use (a mailbox server, a
community server), you have to publish your changes under the same licence.
