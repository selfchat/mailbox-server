//! The mailbox over a real iroh connection on localhost.

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use selfchat_mailbox::iroh_api::{IrohConfig, NodeEndpoint};
use selfchat_mailbox::{now_ms, Node, NodeConfig};
use selfchat_proto::dm::{decode_frame_body, encode_frame, MAX_FRAME};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::node::{MailboxRequest, MailboxResponse, ALPN};

struct Client {
    ep: Endpoint,
    key: DeviceKey,
    cert: DeviceCert,
    node: EndpointAddr,
}

impl Client {
    async fn new(words: &RecoveryWords, node: EndpointAddr) -> Self {
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(node.clone());
        let ep = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&key.to_bytes()))
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap();
        Self { ep, key: DeviceKey::from_bytes(&key.to_bytes()), cert, node }
    }

    async fn ask(&self, req: &MailboxRequest) -> MailboxResponse {
        let conn = self.ep.connect(self.node.clone(), ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_frame(req).unwrap()).await.unwrap();
        send.finish().unwrap();
        let buf = recv.read_to_end(MAX_FRAME + 4).await.unwrap();
        decode_frame_body(&buf[4..]).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_deposit_fetch_and_key_packages() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();

    let me = RecoveryWords::generate();
    let laptop = Client::new(&me, addr.clone()).await;
    assert!(matches!(laptop.ask(&MailboxRequest::Info).await, MailboxResponse::Info { paired: false, .. }));

    // Pairing needs the code, and a certificate for the device that connected.
    let code = node.new_pairing_code().await.unwrap();
    let stranger = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    let stolen = MailboxRequest::Pair { code: code.clone(), cert: laptop.cert.clone() };
    assert!(matches!(stranger.ask(&stolen).await, MailboxResponse::Error { .. }), "a cert for another device is refused");
    let pair = MailboxRequest::Pair { code, cert: laptop.cert.clone() };
    assert!(matches!(laptop.ask(&pair).await, MailboxResponse::Paired { .. }));

    // A friend (anyone) deposits; only the owner's device fetches.
    let env = Envelope::new(&me.identity().id(), b"dm request bytes", now_ms()).unwrap();
    assert_eq!(stranger.ask(&MailboxRequest::Deposit { envelope: env.clone(), ring: false }).await, MailboxResponse::Ok);
    let fetch_as_stranger = MailboxRequest::Fetch { cert: stranger.cert.clone(), limit: 10 };
    assert!(matches!(stranger.ask(&fetch_as_stranger).await, MailboxResponse::Error { .. }));
    let MailboxResponse::Mail { items } = laptop.ask(&MailboxRequest::Fetch { cert: laptop.cert.clone(), limit: 10 }).await else {
        panic!("expected mail");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].envelope, env);
    let ack = MailboxRequest::Ack { cert: laptop.cert.clone(), ids: vec![items[0].id.clone()] };
    assert_eq!(laptop.ask(&ack).await, MailboxResponse::Ok);
    let MailboxResponse::Mail { items } = laptop.ask(&MailboxRequest::Fetch { cert: laptop.cert.clone(), limit: 10 }).await else {
        panic!("expected mail");
    };
    assert!(items.is_empty());

    // Key packages: stocked by the owner's device, claimed once each by anyone.
    let put = MailboxRequest::PutKeyPackages { cert: laptop.cert.clone(), key_packages: vec!["kp1".into(), "kp2".into()] };
    assert_eq!(laptop.ask(&put).await, MailboxResponse::Ok);
    let claim = MailboxRequest::ClaimKeyPackages { identity: me.identity().id().encode() };
    assert_eq!(stranger.ask(&claim).await, MailboxResponse::KeyPackages { key_packages: vec!["kp1".into()] });
    assert_eq!(stranger.ask(&claim).await, MailboxResponse::KeyPackages { key_packages: vec!["kp2".into()] });
    // The last one is kept, so the device can always be reached.
    assert_eq!(stranger.ask(&claim).await, MailboxResponse::KeyPackages { key_packages: vec!["kp2".into()] });

    endpoint.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_backups_in_parts() {
    use selfchat_proto::dm::{decode_bytes, encode_bytes};
    use selfchat_proto::node::PART_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();
    let me = RecoveryWords::generate();
    let laptop = Client::new(&me, addr.clone()).await;
    let code = node.new_pairing_code().await.unwrap();
    assert!(matches!(laptop.ask(&MailboxRequest::Pair { code, cert: laptop.cert.clone() }).await, MailboxResponse::Paired { .. }));

    // A file bigger than one part, uploaded in order, fetched by anyone.
    let file: Vec<u8> = (0..(PART_BYTES * 2 + 1234)).map(|i| (i % 253) as u8).collect();
    let id = blake3::hash(&file).to_hex().to_string();
    let stranger = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    let put = |offset: usize, end: usize, cert: &DeviceCert| MailboxRequest::PutBlob {
        cert: cert.clone(),
        id: id.clone(),
        offset: offset as u64,
        data: encode_bytes(&file[offset..end]),
        total: file.len() as u64,
    };
    assert!(matches!(stranger.ask(&put(0, PART_BYTES, &stranger.cert)).await, MailboxResponse::Error { .. }), "only owners store files");
    assert!(matches!(laptop.ask(&put(PART_BYTES, PART_BYTES * 2, &laptop.cert)).await, MailboxResponse::Error { .. }), "parts go in order");
    let mut offset = 0;
    while offset < file.len() {
        let end = (offset + PART_BYTES).min(file.len());
        assert_eq!(laptop.ask(&put(offset, end, &laptop.cert)).await, MailboxResponse::Ok);
        offset = end;
    }
    let mut got = Vec::new();
    while got.len() < file.len() {
        let MailboxResponse::Part { data, total, .. } = stranger.ask(&MailboxRequest::GetBlob { id: id.clone(), offset: got.len() as u64 }).await else {
            panic!("expected a part");
        };
        assert_eq!(total, file.len() as u64);
        got.extend(decode_bytes(&data).unwrap());
    }
    assert_eq!(got, file);

    // A backup: only devices of the owner get it, including a brand-new one.
    let backup = b"sealed backup bytes".to_vec();
    let put = MailboxRequest::PutBackup { cert: laptop.cert.clone(), offset: 0, data: encode_bytes(&backup), total: backup.len() as u64 };
    assert_eq!(laptop.ask(&put).await, MailboxResponse::Ok);
    assert!(matches!(stranger.ask(&MailboxRequest::GetBackup { cert: stranger.cert.clone(), offset: 0 }).await, MailboxResponse::Error { .. }));
    let new_phone = Client::new(&me, addr.clone()).await;
    let MailboxResponse::Part { data, total, updated_at } = new_phone.ask(&MailboxRequest::GetBackup { cert: new_phone.cert.clone(), offset: 0 }).await else {
        panic!("expected the backup");
    };
    assert_eq!((decode_bytes(&data).unwrap(), total), (backup.clone(), backup.len() as u64));
    assert!(updated_at.is_some());
    endpoint.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn holding_mail_for_a_friend() {
    use selfchat_proto::inbox::InboxKey;
    use selfchat_proto::mailbox::{InboxRule, OwnerCommand, SignedCommand};
    use selfchat_proto::node::ErrorCode;

    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();
    let node_id = selfchat_mailbox::iroh_api::id_string(&endpoint.id());
    let alice = RecoveryWords::generate();
    let laptop = Client::new(&alice, addr.clone()).await;
    let code = node.new_pairing_code().await.unwrap();
    assert!(matches!(laptop.ask(&MailboxRequest::Pair { code, cert: laptop.cert.clone() }).await, MailboxResponse::Paired { .. }));
    let MailboxResponse::Info { features, .. } = laptop.ask(&MailboxRequest::Info).await else { panic!() };
    assert!(features.contains(&"inbox".to_string()));

    // Bob accepted Alice's offer; his reply carried his inbox id here.
    let bob = RecoveryWords::generate();
    let bob_inbox = InboxKey::derive(&bob.inbox_root(), &node_id);
    let sender = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    let deposit = MailboxRequest::Deposit { envelope: Envelope::for_inbox(&bob_inbox.id(), b"for bob", now_ms()).unwrap(), ring: false };
    let MailboxResponse::Error { code, .. } = sender.ask(&deposit).await else { panic!("not held yet") };
    assert_eq!(code, Some(ErrorCode::NotHeld));

    let hold = OwnerCommand::Hold { rule: InboxRule { inbox: bob_inbox.id(), limit_bytes: None, keep: None } };
    let command = SignedCommand::sign(&laptop.key, &laptop.cert, &node_id, &hold, now_ms());
    assert_eq!(laptop.ask(&MailboxRequest::Owner { command: command.clone() }).await, MailboxResponse::Ok);
    let MailboxResponse::Error { code, .. } = laptop.ask(&MailboxRequest::Owner { command }).await else { panic!() };
    assert_eq!(code, Some(ErrorCode::Replayed));
    assert_eq!(sender.ask(&deposit).await, MailboxResponse::Ok);

    // Bob's phone collects with his inbox key; it isn't an owner of this mailbox.
    let bob_phone = Client::new(&bob, addr.clone()).await;
    let MailboxResponse::Mail { items } = bob_phone.ask(&MailboxRequest::FetchInbox { key: bob_inbox.encode(), limit: 10 }).await else {
        panic!("expected mail");
    };
    assert_eq!(items[0].envelope.payload().unwrap(), b"for bob");
    let ack = MailboxRequest::AckInbox { key: bob_inbox.encode(), ids: vec![items[0].id.clone()] };
    assert_eq!(bob_phone.ask(&ack).await, MailboxResponse::Ok);

    // Only Alice sees what's held.
    let MailboxResponse::MailboxStatus { status } = laptop.ask(&MailboxRequest::MailboxStatus { cert: laptop.cert.clone() }).await else {
        panic!("expected the status");
    };
    assert_eq!(status.inboxes.len(), 1);
    assert_eq!(status.inboxes[0].messages, 0);
    assert!(matches!(bob_phone.ask(&MailboxRequest::MailboxStatus { cert: bob_phone.cert.clone() }).await, MailboxResponse::Error { .. }));
    endpoint.shutdown().await;
}

/// Reads one length-prefixed frame from a stream that stays open.
async fn next_frame(recv: &mut iroh::endpoint::RecvStream) -> Option<MailboxResponse> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; selfchat_proto::dm::frame_len(len).ok()?];
    recv.read_exact(&mut body).await.ok()?;
    decode_frame_body(&body).ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listening_phone_hears_when_mail_arrives() {
    use selfchat_proto::push::WakeKind;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();
    let me = RecoveryWords::generate();
    let phone = Client::new(&me, addr.clone()).await;
    let code = node.new_pairing_code().await.unwrap();
    assert!(matches!(phone.ask(&MailboxRequest::Pair { code, cert: phone.cert.clone() }).await, MailboxResponse::Paired { .. }));
    let MailboxResponse::Info { features, .. } = phone.ask(&MailboxRequest::Info).await else { panic!("expected info") };
    assert!(features.iter().any(|f| f == "listen") && features.iter().any(|f| f == "ring"));

    // Someone else can't listen for the owner.
    let stranger = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    assert!(matches!(stranger.ask(&MailboxRequest::Listen { cert: stranger.cert.clone() }).await, MailboxResponse::Error { .. }));

    let conn = phone.ep.connect(addr.clone(), ALPN).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&encode_frame(&MailboxRequest::Listen { cert: phone.cert.clone() }).unwrap()).await.unwrap();
    send.finish().unwrap();
    assert_eq!(next_frame(&mut recv).await, Some(MailboxResponse::Ok));

    // Mail for someone else wakes nobody here; mail for the owner does.
    let other = RecoveryWords::generate();
    let quiet = tokio::time::timeout(Duration::from_millis(300), next_frame(&mut recv)).await;
    assert!(quiet.is_err(), "nothing to say yet");
    let _ = stranger.ask(&MailboxRequest::Deposit { envelope: Envelope::new(&other.identity().id(), b"x", now_ms()).unwrap(), ring: false }).await;
    let env = Envelope::new(&me.identity().id(), b"dm request bytes", now_ms()).unwrap();
    assert_eq!(stranger.ask(&MailboxRequest::Deposit { envelope: env, ring: false }).await, MailboxResponse::Ok);
    let woke = tokio::time::timeout(Duration::from_secs(5), next_frame(&mut recv)).await.unwrap();
    assert_eq!(woke, Some(MailboxResponse::Wake { kind: WakeKind::Mail }));

    // A call that couldn't reach the phone wakes it to ring, once in a
    // while: a second ring straight after only wakes it for mail.
    let call = Envelope::new(&me.identity().id(), b"ring", now_ms()).unwrap();
    assert_eq!(stranger.ask(&MailboxRequest::Deposit { envelope: call.clone(), ring: true }).await, MailboxResponse::Ok);
    let woke = tokio::time::timeout(Duration::from_secs(5), next_frame(&mut recv)).await.unwrap();
    assert_eq!(woke, Some(MailboxResponse::Wake { kind: WakeKind::Call }));
    assert_eq!(stranger.ask(&MailboxRequest::Deposit { envelope: call, ring: true }).await, MailboxResponse::Ok);
    let woke = tokio::time::timeout(Duration::from_secs(5), next_frame(&mut recv)).await.unwrap();
    assert_eq!(woke, Some(MailboxResponse::Wake { kind: WakeKind::Mail }));

    // The same connection still answers requests while it listens.
    let (mut send2, mut recv2) = conn.open_bi().await.unwrap();
    send2.write_all(&encode_frame(&MailboxRequest::Fetch { cert: phone.cert.clone(), limit: 10 }).unwrap()).await.unwrap();
    send2.finish().unwrap();
    let buf = recv2.read_to_end(MAX_FRAME + 4).await.unwrap();
    assert!(matches!(decode_frame_body(&buf[4..]).unwrap(), MailboxResponse::Mail { items } if items.len() == 3));

    endpoint.shutdown().await;
}
