# selfchat server

One Linux binary for the selfchat mailbox server, and the push relay. The
other parts of selfchat each have their own repository:

- [selfchat/client](https://github.com/selfchat/client): the app
- [selfchat/proto](https://github.com/selfchat/proto): the protocol (`selfchat-proto`) and the API types
- [selfchat/community](https://github.com/selfchat/community): the community server
- [selfchat/gif-relay](https://github.com/selfchat/gif-relay): the GIF relay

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
| Built-in iroh-relay | Phase 4: Calls |
| Opaque inboxes, padding, and holding mail for friends (allow-list, limits, keep-for) | Done (v0.11.0) |
| Encrypted storage, nothing identifying in logs, abuse limits, `status` and `forget` | Done (v0.11.0) |
| Copies between a person's mailbox servers, replace a lost one | Done (v0.11.0) |
| Scheduled backups to OpenDAL destinations (S3, SFTP, WebDAV…) | Done (v0.11.0) |
| Push relay | Phase 6: Mobile |
| Mirrors | Resilience |

## Layout

```
crates/
  selfchat-mailbox/     Mailbox engine and its HTTP API (also embedded by the app)
  selfchat-server/      The binary: CLI, modes, HTTP
  selfchat-push-relay/  Content-free push relay for Apple and Google (Phase 6: Mobile)
migrations/sqlite|postgres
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

`selfchat-proto` comes from selfchat/proto by tag. Protocol changes land
there first, then this repository and the app pin the new tag; see
[CONTRIBUTING.md](CONTRIBUTING.md#protocol-changes). While it's private,
cargo needs read access to it: with `CARGO_NET_GIT_FETCH_WITH_CLI=true`,
cargo uses git and your usual GitHub sign-in.

## Licence

selfchat is free software under the [GNU Affero General Public License v3.0
or later](LICENSE). You may use, study, change and share it. If you share a
changed version, or run one for other people to use (a mailbox server, a
community server), you have to publish your changes under the same licence.
