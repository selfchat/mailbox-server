# selfchat server

One Linux binary for selfchat mailbox servers and community servers, plus the
protocol crates the app depends on. The app lives in
[selfchat/client](https://github.com/selfchat/client).

## Status

Mailbox server mode. Phase 1: Encrypted DMs and the server side of Phase 3:
Everyday messaging are done (v0.11.0); calls come next, in Phase 4.

| Area | State |
| --- | --- |
| `selfchat-proto`: identity and device keys, friend links, signed requests, envelopes, pairing links, signed event log, API types | Done |
| `selfchat-proto::dm`: device-to-device messaging over iroh (ALPN `selfchat/dm/1`), MLS ciphersuite, key packages, Welcome, app messages | Done (v0.1.0) |
| `selfchat-proto::call`: voice calls between two devices (ALPN `selfchat/call/1`): ringing over `dm`, Opus audio as datagrams, call records in chats | Done (v0.16.0) |
| `selfchat-proto::record`: identity records on the Mainline DHT (an identity's devices and mailbox servers) | Done (v0.1.0) |
| Pairing with the app by one-time code and QR | Done |
| Mailbox: anyone deposits, paired devices fetch and acknowledge; deleted once every device has it, or after 30 days; per-person quota | Done |
| Media blobs: content-addressed (BLAKE3), checked while uploading, 2 GB default limit, 30-day expiry | Done |
| Latest encrypted backup per owner | Done |
| `@selfchat/server-api` TypeScript types | Done |
| The mailbox server over iroh (`selfchat-proto::node`): reachable by its key with no domain or open port; pairing links carry its iroh id | Done (v0.3.0) |
| Key package stock per device, so friends can start a chat while you're offline | Done (v0.3.0) |
| Built-in iroh-relay | Phase 4: Calls |
| Opaque inboxes, padding, and holding mail for friends (allow-list, limits, keep-for) | Done (v0.11.0) |
| Encrypted storage, nothing identifying in logs, abuse limits, `status` and `forget` | Done (v0.11.0) |
| Copies between a person's mailbox servers, replace a lost one | Done (v0.11.0) |
| Scheduled backups to OpenDAL destinations (S3, SFTP, WebDAV…) | Done (v0.11.0) |
| Community servers | Phase 5: Communities |
| Push relay | Phase 6: Mobile |
| Mirrors | Resilience |

## Layout

```
crates/
  selfchat-proto/       Shared protocol: keys, envelopes, signed log, API types
  selfchat-mailbox/     Mailbox engine and its HTTP API (also embedded by the app)
  selfchat-community/   Communities, rooms, roles, accounts, search, uploads, mirroring (Phase 5: Communities)
  selfchat-server/      The binary: CLI, modes, HTTP
  selfchat-push-relay/  Content-free push relay for Apple and Google (Phase 6: Mobile)
migrations/sqlite|postgres
packages/server-api/    TypeScript API types, published as @selfchat/server-api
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
cargo run -p selfchat-proto --features specta --bin export-api-types   # regenerate TS types
```

Protocol changes land here first. The app pins `selfchat-proto` by Git tag
(`v0.1.0` and up) and follows with a pull request that bumps it.

Releasing a protocol version: bump `version` in `Cargo.toml`, tag `vX.Y.Z`
and push the tag. CI publishes `@selfchat/server-api` to GitHub Packages.

## Licence

selfchat is free software under the [GNU Affero General Public License v3.0
or later](LICENSE). You may use, study, change and share it. If you share a
changed version, or run one for other people to use (a mailbox server, a
community server), you have to publish your changes under the same licence.
