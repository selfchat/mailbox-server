//! The mailbox over iroh ([`selfchat_proto::node`]).
//!
//! The mailbox has its own iroh key (kept in `node.key`), publishes its relay
//! address to the Mainline DHT and answers on [`node::ALPN`]. Owners' apps
//! and friends' apps reach it by that key, so a mailbox behind a home router
//! needs no domain, certificate or port forwarding.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{presets, Connection, RecvStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use iroh_mainline_address_lookup::DhtAddressLookup;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use selfchat_proto::dm::{decode_frame_body, encode_frame, frame_len, MAX_FRAME};
use selfchat_proto::identity::{DeviceCert, IdentityId};
use selfchat_proto::node::{self, MailboxRequest, MailboxResponse};
use selfchat_proto::setup::{self, SetupHello, SetupReply, SetupToken};
use tokio::task::JoinHandle;

use crate::limits::Action;
use crate::setup::SetupState;
use crate::{Node, NodeError};

/// The relay the mailbox uses, kept in node_meta for the `pair` command.
pub const META_RELAY: &str = "relay";
/// The mailbox's iroh id, base64url, kept in node_meta for the `pair` command.
pub const META_NODE_ID: &str = "node_id";

#[derive(Debug, Clone)]
pub struct IrohConfig {
    pub relays: bool,
    /// The relay this server runs itself (see `selfchat-server --relay-hostname`):
    /// used first, with iroh's public relays as the fallback.
    pub own_relay: Option<iroh::RelayUrl>,
    pub dht: bool,
    pub mdns: bool,
    /// Listen only on localhost (tests).
    pub localhost_only: bool,
}

impl Default for IrohConfig {
    fn default() -> Self {
        Self { relays: true, own_relay: None, dht: true, mdns: true, localhost_only: false }
    }
}

/// How often a mailbox server copies from its siblings.
const SYNC_EVERY: Duration = Duration::from_secs(60);

pub struct NodeEndpoint {
    endpoint: Endpoint,
    node: Arc<Node>,
    tasks: Vec<JoinHandle<()>>,
}

/// An iroh endpoint id as the base64url id the protocol uses.
pub fn id_string(id: &EndpointId) -> String {
    IdentityId(*id.as_bytes()).encode()
}

impl NodeEndpoint {
    pub async fn start(node: Node, cfg: IrohConfig) -> Result<Self, NodeError> {
        let secret = SecretKey::from_bytes(&node.node_secret().await?);
        let io = |e: &dyn std::fmt::Display| NodeError::Io(std::io::Error::other(e.to_string()));
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .alpns(vec![node::ALPN.to_vec()])
            .relay_mode(match (&cfg.own_relay, cfg.relays) {
                (Some(own), _) => {
                    let map = iroh::RelayMap::empty();
                    map.insert(own.clone(), std::sync::Arc::new(own.clone().into()));
                    if cfg.relays {
                        if let RelayMode::Custom(defaults) = iroh::endpoint::default_relay_mode() {
                            for url in defaults.urls::<Vec<iroh::RelayUrl>>() {
                                map.insert(url.clone(), std::sync::Arc::new(url.into()));
                            }
                        }
                    }
                    RelayMode::Custom(map)
                }
                (None, true) => iroh::endpoint::default_relay_mode(),
                (None, false) => RelayMode::Disabled,
            });
        if cfg.localhost_only {
            builder = builder.clear_ip_transports().bind_addr("127.0.0.1:0").map_err(|e| io(&e))?;
        }
        // The DHT only where this machine can reach it: many hosts block
        // its traffic, and iroh would then log an error every two seconds.
        if cfg.dht && dht_reachable().await {
            builder = builder.address_lookup(DhtAddressLookup::builder());
        } else if cfg.dht {
            tracing::info!(
                "this machine can't reach the Mainline DHT (its host may block that traffic), so the mailbox isn't published there. That's fine: apps connect through the mailbox's links and the addresses they last reached it at"
            );
        }
        if cfg.mdns {
            builder = builder.address_lookup(MdnsAddressLookup::builder().service_name("selfchat"));
        }
        let endpoint = builder.bind().await.map_err(|e| io(&e))?;
        node.set_meta(META_NODE_ID, &id_string(&endpoint.id())).await?;
        tracing::info!(mailbox_id = %id_string(&endpoint.id()), "mailbox reachable over iroh");

        let node = Arc::new(node);
        let mut tasks = vec![tokio::spawn(accept_loop(endpoint.clone(), node.clone()))];
        // Copy mail and backups from the owner's other mailboxes every minute.
        let (ep, n) = (endpoint.clone(), node.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(SYNC_EVERY).await;
                for sibling in n.siblings().await.unwrap_or_default() {
                    let Some(id) = IdentityId::decode(&sibling).and_then(|i| EndpointId::from_bytes(&i.0).ok()) else { continue };
                    if let Err(e) = sync_with(&ep, &n, EndpointAddr::from(id)).await {
                        tracing::debug!(error = %e, "couldn't copy from a sibling mailbox");
                    }
                }
            }
        }));
        // Keep the current relay in node_meta so `selfchat-server pair` can
        // put it in the pairing link.
        let (ep, meta_node) = (endpoint.clone(), node.clone());
        tasks.push(tokio::spawn(async move {
            let node = meta_node;
            loop {
                let _ = tokio::time::timeout(Duration::from_secs(15), ep.online()).await;
                if let Some(url) = ep.addr().relay_urls().next() {
                    let _ = node.set_meta(META_RELAY, &url.to_string()).await;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }));
        Ok(Self { endpoint, node, tasks })
    }

    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// The mailbox's iroh endpoint, for adding address lookups.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Pulls everything new from one sibling now. Returns how many changes
    /// arrived. The mailbox does this every minute on its own.
    pub async fn sync_with(&self, sibling: EndpointAddr) -> Result<usize, NodeError> {
        sync_with(&self.endpoint, &self.node, sibling).await
    }

    /// Starts pairing with the device that made `token`: keeps its code as
    /// a pairing code, then connects to the device and says hello until it
    /// pairs, refuses, or the token expires. Does nothing once the code
    /// was used.
    pub async fn start_setup(&mut self, token: SetupToken) -> Result<(), NodeError> {
        self.node.add_setup_code(&token).await?;
        if self.node.setup_state(&token).await? != SetupState::Waiting {
            return Ok(());
        }
        let (ep, node) = (self.endpoint.clone(), self.node.clone());
        self.tasks.push(tokio::spawn(run_setup(ep, node, token)));
        Ok(())
    }

    pub async fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
        self.endpoint.close().await;
    }
}

/// Open connections, in all.
const MAX_CONNECTIONS: usize = 512;
/// Open connections from one endpoint.
const MAX_CONNECTIONS_PER_PEER: usize = 8;
/// Requests one connection may have in progress at once.
const MAX_STREAMS_PER_CONNECTION: usize = 16;
/// How long a request may take to arrive.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection with no new request for this long is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Open connections by endpoint, so one sender can't hold them all.
#[derive(Default)]
struct Peers(std::sync::Mutex<std::collections::HashMap<String, usize>>);

impl Peers {
    fn enter(&self, peer: &str) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(peer.to_owned()).or_default();
        if *n >= MAX_CONNECTIONS_PER_PEER {
            return false;
        }
        *n += 1;
        true
    }

    fn leave(&self, peer: &str) {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(peer) {
            *n -= 1;
            if *n == 0 {
                m.remove(peer);
            }
        }
    }
}

async fn accept_loop(endpoint: Endpoint, node: Arc<Node>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let peers = Arc::new(Peers::default());
    while let Some(incoming) = endpoint.accept().await {
        // Full: refuse rather than queue.
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let node = node.clone();
        let peers = peers.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let conn = match tokio::time::timeout(REQUEST_TIMEOUT, incoming).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => return tracing::debug!(error = %e, "incoming connection failed"),
                Err(_) => return,
            };
            let peer = id_string(&conn.remote_id());
            if !peers.enter(&peer) {
                conn.close(0u32.into(), b"too many connections");
                return;
            }
            serve(conn, node).await;
            peers.leave(&peer);
        });
    }
}

/// How long a mailbox server waits between tries to reach the device setting it up.
const SETUP_RETRY: Duration = Duration::from_secs(30);

async fn run_setup(endpoint: Endpoint, node: Arc<Node>, token: SetupToken) {
    let Some(id) = IdentityId::decode(&token.device).and_then(|i| EndpointId::from_bytes(&i.0).ok()) else { return };
    let mut addr = EndpointAddr::from(id);
    if let Some(url) = token.relay.as_deref().and_then(|u| u.parse().ok()) {
        addr = addr.with_relay_url(url);
    }
    tracing::info!("setting up: connecting to the device that made the setup token");
    // When the device said yes; it should pair within seconds. If it
    // doesn't (it quit, say), say hello again after a while.
    let mut said_hello: Option<tokio::time::Instant> = None;
    loop {
        match node.setup_state(&token).await {
            Ok(SetupState::Waiting) => {}
            Ok(SetupState::Used) => {
                tracing::info!("setup finished: paired with the app");
                return;
            }
            Ok(SetupState::Expired) => {
                tracing::warn!("the setup token expired before the app paired. Make a new one in the app, or run `selfchat-server pair`");
                return;
            }
            Err(e) => tracing::warn!(error = %e, "couldn't check the setup token"),
        }
        if said_hello.is_some_and(|at| at.elapsed() > Duration::from_secs(120)) {
            said_hello = None;
        }
        if said_hello.is_none() {
            match say_hello(&endpoint, addr.clone(), &token).await {
                Ok(SetupReply::Ok) => said_hello = Some(tokio::time::Instant::now()),
                Ok(SetupReply::Refused) => {
                    tracing::warn!("the app refused this setup token: it was cancelled or already used. Make a new one in the app");
                    return;
                }
                Err(e) => tracing::info!(error = %e, "couldn't reach the app yet; trying again in 30 seconds. Is it open?"),
            }
        }
        tokio::time::sleep(if said_hello.is_some() { Duration::from_secs(2) } else { SETUP_RETRY }).await;
    }
}

async fn say_hello(endpoint: &Endpoint, to: EndpointAddr, token: &SetupToken) -> Result<SetupReply, NodeError> {
    let io = |e: &dyn std::fmt::Display| NodeError::Io(std::io::Error::other(e.to_string()));
    let node = id_string(&endpoint.id());
    let hello = SetupHello { proof: token.proof(&node), node, relay: endpoint.addr().relay_urls().next().map(|u| u.to_string()) };
    let conn = endpoint.connect(to, setup::ALPN).await.map_err(|e| io(&e))?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| io(&e))?;
    send.write_all(&encode_frame(&hello)?).await.map_err(|e| io(&e))?;
    send.finish().map_err(|e| io(&e))?;
    let body = read_frame(&mut recv).await.ok_or_else(|| io(&"no answer"))?;
    Ok(decode_frame_body(&body)?)
}

async fn read_frame(recv: &mut RecvStream) -> Option<Vec<u8>> {
    let buf = recv.read_to_end(MAX_FRAME + 4).await.ok()?;
    let len = frame_len(buf.get(..4)?.try_into().ok()?).ok()?;
    (buf.len() == 4 + len).then(|| buf[4..].to_vec())
}

async fn serve(conn: Connection, node: Arc<Node>) {
    let remote = id_string(&conn.remote_id());
    let streams = Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS_PER_CONNECTION));
    // Streams held open by `Listen`: while there's one, a quiet connection
    // is the point, not idle.
    let listening = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let (mut send, mut recv) = match tokio::time::timeout(IDLE_TIMEOUT, conn.accept_bi()).await {
            Ok(Ok(s)) => s,
            Err(_) if listening.load(std::sync::atomic::Ordering::SeqCst) > 0 => continue,
            _ => break,
        };
        // A request waits here while the connection has too many going.
        let Ok(permit) = streams.clone().acquire_owned().await else { break };
        let node = node.clone();
        let remote = remote.clone();
        let listening = listening.clone();
        tokio::spawn(async move {
            let request = tokio::time::timeout(REQUEST_TIMEOUT, read_frame(&mut recv)).await.ok().flatten();
            let response = match request.and_then(|b| decode_frame_body::<MailboxRequest>(&b).ok()) {
                Some(MailboxRequest::Listen { cert }) => {
                    // Held for as long as the device listens; it doesn't
                    // count against the connection's requests.
                    drop(permit);
                    match start_listening(&node, &remote, &cert).await {
                        Ok(rx) => {
                            listening.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            send_wakes(send, rx).await;
                            listening.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                            return;
                        }
                        Err(e) => error_response(e),
                    }
                }
                Some(req) => {
                    let _permit = permit;
                    handle(&node, &remote, req).await
                }
                None => MailboxResponse::Error { message: "Couldn't read that request.".into(), retry: false, code: None },
            };
            if let Ok(frame) = encode_frame(&response) {
                let _ = send.write_all(&frame).await;
                let _ = send.finish();
            }
        });
    }
}

async fn start_listening(node: &Node, remote: &str, cert: &DeviceCert) -> Result<crate::wake::Listening, NodeError> {
    check_cert(cert, remote)?;
    let identity = node.authorize(cert).await?;
    Ok(node.listen(&identity))
}

/// Answers `Listen` with `Ok`, then a `Wake` frame per wake-up, until the
/// device stops listening (or goes away).
async fn send_wakes(mut send: iroh::endpoint::SendStream, mut rx: crate::wake::Listening) {
    let Ok(ok) = encode_frame(&MailboxResponse::Ok) else { return };
    if send.write_all(&ok).await.is_err() {
        return;
    }
    loop {
        let kind = tokio::select! {
            k = rx.next() => k,
            _ = send.stopped() => None,
        };
        let Some(kind) = kind else { break };
        let Ok(frame) = encode_frame(&MailboxResponse::Wake { kind }) else { break };
        if send.write_all(&frame).await.is_err() {
            break;
        }
    }
    let _ = send.finish();
}

/// The certificate must verify and name the device that connected.
fn check_cert(cert: &DeviceCert, remote: &str) -> Result<(), NodeError> {
    if cert.verify() && cert.device == remote {
        Ok(())
    } else {
        Err(NodeError::BadCert)
    }
}

pub async fn handle(node: &Node, remote: &str, req: MailboxRequest) -> MailboxResponse {
    let result: Result<MailboxResponse, NodeError> = async {
        Ok(match req {
            MailboxRequest::Info => MailboxResponse::Info {
                protocol: selfchat_proto::PROTOCOL_VERSION,
                version: env!("CARGO_PKG_VERSION").into(),
                paired: node.is_paired().await?,
                features: node.features(),
            },
            MailboxRequest::Pair { code, cert } => {
                node.allow(Action::Pair, remote)?;
                check_cert(&cert, remote)?;
                MailboxResponse::Paired { owner: node.pair(&code, &cert).await? }
            }
            MailboxRequest::KeyChange { change } => {
                node.allow(Action::Pair, remote)?;
                node.key_change(&change).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::Deposit { envelope, ring } => {
                node.allow(Action::Deposit, remote)?;
                if ring {
                    node.ring_from(&envelope, Some(remote)).await?;
                } else {
                    node.deposit_from(&envelope, Some(remote)).await?;
                }
                MailboxResponse::Ok
            }
            MailboxRequest::Fetch { cert, limit } => {
                check_cert(&cert, remote)?;
                node.authorize(&cert).await?;
                MailboxResponse::Mail { items: node.fetch(&cert, limit).await? }
            }
            MailboxRequest::Ack { cert, ids } => {
                check_cert(&cert, remote)?;
                node.authorize(&cert).await?;
                node.ack(&cert, &ids).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::PutKeyPackages { cert, key_packages } => {
                check_cert(&cert, remote)?;
                node.put_key_packages(&cert, &key_packages).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::ClaimKeyPackages { identity } => {
                node.allow(Action::ClaimKeyPackages, remote)?;
                if IdentityId::decode(&identity).is_none() {
                    return Err(NodeError::UnknownRecipient);
                }
                MailboxResponse::KeyPackages { key_packages: node.claim_key_packages(&identity).await? }
            }
            MailboxRequest::PutBlob { cert, id, offset, data, total } => {
                check_cert(&cert, remote)?;
                let owner = node.authorize(&cert).await?;
                let bytes = part_bytes(&data)?;
                node.put_blob_part(&owner, &id, offset, &bytes, total).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::GetBlob { id, offset } => {
                let (data, total) = node.read_blob(&id, offset, node::PART_BYTES).await?;
                if node.blob_part_served(&id, remote, offset, offset + data.len() as u64, total) {
                    node.blob_read_done(&id, remote).await?;
                }
                MailboxResponse::Part { data: selfchat_proto::dm::encode_bytes(&data), total, updated_at: None }
            }
            MailboxRequest::PutBackup { cert, offset, data, total } => {
                check_cert(&cert, remote)?;
                let owner = node.authorize(&cert).await?;
                let bytes = part_bytes(&data)?;
                node.put_backup_part(&owner, &cert.device, offset, &bytes, total).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::GetBackup { cert, offset } => {
                check_cert(&cert, remote)?;
                let owner = node.authorize(&cert).await?;
                let (data, info) = node.read_backup(&owner, offset, node::PART_BYTES).await?;
                MailboxResponse::Part {
                    data: selfchat_proto::dm::encode_bytes(&data),
                    total: info.size,
                    updated_at: Some(info.updated_at),
                }
            }
            MailboxRequest::FetchInbox { key, limit } => MailboxResponse::Mail { items: node.fetch_inbox(&key, remote, limit).await? },
            MailboxRequest::AckInbox { key, ids } => {
                node.ack_inbox(&key, remote, &ids).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::Owner { command } => {
                check_cert(&command.cert, remote)?;
                node.owner_command(&command).await?;
                MailboxResponse::Ok
            }
            MailboxRequest::ListBackups { cert } => {
                check_cert(&cert, remote)?;
                let owner = node.authorize(&cert).await?;
                MailboxResponse::Backups { backups: node.list_backups(&owner).await? }
            }
            MailboxRequest::GetBackupAt { cert, at, offset } => {
                check_cert(&cert, remote)?;
                let owner = node.authorize(&cert).await?;
                let (data, info) = node.read_backup_at(&owner, at, offset, node::PART_BYTES).await?;
                MailboxResponse::Part {
                    data: selfchat_proto::dm::encode_bytes(&data),
                    total: info.size,
                    updated_at: Some(info.updated_at),
                }
            }
            MailboxRequest::Status { cert } => {
                check_cert(&cert, remote)?;
                MailboxResponse::Status { status: node.status(&cert).await? }
            }
            MailboxRequest::MailboxStatus { cert } => {
                check_cert(&cert, remote)?;
                MailboxResponse::MailboxStatus { status: node.mailbox_status(&cert).await? }
            }
            MailboxRequest::SyncPull { after, limit } => {
                let (changes, next, more) = node.sync_changes(remote, after, limit).await?;
                MailboxResponse::Sync { changes, next, more }
            }
            MailboxRequest::GifSearch { cert, query, page } => {
                check_cert(&cert, remote)?;
                let (gifs, next) = node.gif_search(&cert, &query, page).await?;
                MailboxResponse::Gifs { gifs, next }
            }
            MailboxRequest::GifGet { cert, id, preview, offset } => {
                check_cert(&cert, remote)?;
                let (data, total) = node.gif_part(&cert, &id, preview, offset, node::PART_BYTES).await?;
                MailboxResponse::Part { data: selfchat_proto::dm::encode_bytes(&data), total, updated_at: None }
            }
            MailboxRequest::GifSearchFor { key, query, page } => {
                let (gifs, next) = node.gif_search_for(&key, &query, page).await?;
                MailboxResponse::Gifs { gifs, next }
            }
            MailboxRequest::GifGetFor { key, id, preview, offset } => {
                let (data, total) = node.gif_part_for(&key, &id, preview, offset, node::PART_BYTES).await?;
                MailboxResponse::Part { data: selfchat_proto::dm::encode_bytes(&data), total, updated_at: None }
            }
            // No certificate: a new device asks before it has an account, and
            // only the passkey gives the id.
            MailboxRequest::GetLockedWords { id } => {
                node.allow(Action::LockedWords, remote)?;
                MailboxResponse::LockedWords { words: node.locked_words(&id).await? }
            }
            // Only on a stream of its own, which `serve` holds open.
            MailboxRequest::Listen { .. } => return Err(NodeError::Unsupported),
            MailboxRequest::SyncBackup { identity, at, offset } => {
                let (data, info) = node.sync_backup_part(remote, &identity, at, offset, node::PART_BYTES).await?;
                MailboxResponse::Part {
                    data: selfchat_proto::dm::encode_bytes(&data),
                    total: info.size,
                    updated_at: Some(info.updated_at),
                }
            }
        })
    }
    .await;
    result.unwrap_or_else(error_response)
}

fn error_response(e: NodeError) -> MailboxResponse {
    let retry = matches!(e, NodeError::Db(_) | NodeError::Io(_) | NodeError::Full);
    if retry {
        tracing::warn!(error = %e, "mailbox request failed");
    }
    MailboxResponse::Error { message: e.to_string(), retry, code: e.code() }
}

/// A part's bytes, at most [`node::PART_BYTES`].
fn part_bytes(data: &str) -> Result<Vec<u8>, NodeError> {
    let bytes = selfchat_proto::dm::decode_bytes(data)?;
    if bytes.len() > node::PART_BYTES {
        return Err(NodeError::TooLarge);
    }
    Ok(bytes)
}

/// One request to another mailbox, answered with one response.
async fn ask(endpoint: &Endpoint, to: EndpointAddr, req: &MailboxRequest) -> Result<MailboxResponse, NodeError> {
    let io = |e: &dyn std::fmt::Display| NodeError::Io(std::io::Error::other(e.to_string()));
    let conn = endpoint.connect(to, node::ALPN).await.map_err(|e| io(&e))?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| io(&e))?;
    send.write_all(&encode_frame(req)?).await.map_err(|e| io(&e))?;
    send.finish().map_err(|e| io(&e))?;
    let body = read_frame(&mut recv).await.ok_or_else(|| io(&"no answer"))?;
    Ok(decode_frame_body(&body)?)
}

async fn sync_with(endpoint: &Endpoint, node: &Node, sibling: EndpointAddr) -> Result<usize, NodeError> {
    let name = id_string(&sibling.id);
    let mut after = node.sync_cursor(&name).await?;
    let mut count = 0;
    loop {
        let (changes, next, more) = match ask(endpoint, sibling.clone(), &MailboxRequest::SyncPull { after, limit: 200 }).await? {
            MailboxResponse::Sync { changes, next, more } => (changes, next, more),
            MailboxResponse::Error { message, .. } => return Err(NodeError::Io(std::io::Error::other(message))),
            _ => return Err(NodeError::Unsupported),
        };
        count += changes.len();
        for wanted in node.apply_sync(&name, changes).await? {
            // Grows as parts arrive, never past what was announced (which
            // apply_sync already checked against the backup limit).
            node.backup_acceptable(&wanted.info)?;
            let mut bytes = Vec::new();
            while (bytes.len() as u64) < wanted.info.size {
                let req = MailboxRequest::SyncBackup { identity: wanted.identity.clone(), at: wanted.info.updated_at, offset: bytes.len() as u64 };
                match ask(endpoint, sibling.clone(), &req).await? {
                    MailboxResponse::Part { data, .. } if !data.is_empty() => bytes.extend(selfchat_proto::dm::decode_bytes(&data)?),
                    _ => break,
                }
                if bytes.len() as u64 > wanted.info.size {
                    break;
                }
            }
            node.store_synced_backup(&wanted.identity, &wanted.info, &bytes).await?;
        }
        after = next;
        node.set_sync_cursor(&name, after).await?;
        if !more {
            return Ok(count);
        }
    }
}

/// Whether this machine can use the Mainline DHT. Reaching its bootstrap
/// nodes isn't enough: some hosts let those through and block the ordinary
/// nodes behind them. So: ask the bootstrap nodes for some ordinary nodes
/// (`find_node`), then ping those, and count only their answers.
async fn dht_reachable() -> bool {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Duration;
    const BOOTSTRAP: [&str; 3] = ["dht.transmissionbt.com:6881", "dht.libtorrent.org:25401", "router.bittorrent.com:6881"];
    // KRPC queries, bencoded; ids are 20 bytes.
    const FIND_NODE: &[u8] = b"d1:ad2:id20:selfchat-mailbox-000:target20:selfchat-mailbox-001e1:q9:find_node1:t2:sf1:y1:qe";
    const PING: &[u8] = b"d1:ad2:id20:selfchat-mailbox-000e1:q4:ping1:t2:sp1:y1:qe";
    const WAIT: Duration = Duration::from_secs(5);
    let Ok(socket) = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return false;
    };
    for host in BOOTSTRAP {
        let _ = socket.send_to(FIND_NODE, host).await;
    }
    let mut nodes: Vec<SocketAddr> = Vec::new();
    let mut buf = [0u8; 1500];
    let until = tokio::time::Instant::now() + WAIT;
    while nodes.len() < 8 {
        match tokio::time::timeout_at(until, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => nodes.extend(compact_nodes(&buf[..n])),
            Ok(Err(_)) => continue,
            Err(_) => break,
        }
    }
    nodes.truncate(8);
    for node in &nodes {
        let _ = socket.send_to(PING, node).await;
    }
    let until = tokio::time::Instant::now() + WAIT;
    while !nodes.is_empty() {
        match tokio::time::timeout_at(until, socket.recv_from(&mut buf)).await {
            Ok(Ok((_, from))) if nodes.contains(&from) => return true,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    false
}

/// The IPv4 nodes in a KRPC answer's `nodes` (26 bytes each: a 20-byte id,
/// then the address and port).
fn compact_nodes(answer: &[u8]) -> Vec<std::net::SocketAddr> {
    const KEY: &[u8] = b"5:nodes";
    let Some(at) = answer.windows(KEY.len()).position(|w| w == KEY) else { return Vec::new() };
    let rest = &answer[at + KEY.len()..];
    let Some(colon) = rest.iter().position(|&b| b == b':') else { return Vec::new() };
    let Some(len) = std::str::from_utf8(&rest[..colon]).ok().and_then(|l| l.parse::<usize>().ok()) else {
        return Vec::new();
    };
    let Some(nodes) = rest.get(colon + 1..colon + 1 + len) else { return Vec::new() };
    nodes
        .as_chunks::<26>()
        .0
        .iter()
        .map(|n| {
            let ip = std::net::Ipv4Addr::new(n[20], n[21], n[22], n[23]);
            std::net::SocketAddr::from((ip, u16::from_be_bytes([n[24], n[25]])))
        })
        .filter(|a| a.port() != 0 && !a.ip().is_unspecified())
        .collect()
}

#[cfg(test)]
mod dht_tests {
    use super::compact_nodes;

    #[test]
    fn reads_the_nodes_in_a_find_node_answer() {
        let mut node = vec![b'x'; 20];
        node.extend_from_slice(&[203, 0, 113, 7, 0x1a, 0xe1]);
        let mut zero = vec![b'y'; 20];
        zero.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        let mut answer = b"d1:rd2:id20:aaaaaaaaaaaaaaaaaaaa5:nodes52:".to_vec();
        answer.extend_from_slice(&node);
        answer.extend_from_slice(&zero);
        answer.extend_from_slice(b"e1:t2:sf1:y1:re");
        assert_eq!(compact_nodes(&answer), vec!["203.0.113.7:6881".parse().unwrap()]);
        assert!(compact_nodes(b"d1:y1:ee").is_empty());
    }
}
