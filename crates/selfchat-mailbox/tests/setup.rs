//! Setting up a mailbox server from the app with a setup token, and naming it.

use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use selfchat_mailbox::iroh_api::{id_string, IrohConfig, NodeEndpoint};
use selfchat_mailbox::setup::SetupState;
use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError};
use selfchat_proto::dm::{decode_frame_body, encode_frame, MAX_FRAME};
use selfchat_proto::identity::{DeviceKey, RecoveryWords};
use selfchat_proto::mailbox::OwnerCommand;
use selfchat_proto::node::{self, MailboxRequest, MailboxResponse};
use selfchat_proto::setup::{self, SetupHello, SetupReply, SetupToken};

/// Alice's laptop key.
const KEY: [u8; 32] = [42; 32];

async fn start_node(dir: &std::path::Path) -> (Node, NodeEndpoint) {
    let node = Node::open(NodeConfig::new(dir)).await.unwrap();
    let cfg = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let ep = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    (node, ep)
}

/// Alice's laptop, waiting for the mailbox server it made `token` for. It answers
/// each hello like the app does and, when the proof is right, pairs.
async fn laptop(words: &RecoveryWords, token: SetupToken) -> (Endpoint, MemoryLookup) {
    let key = DeviceKey::from_bytes(&KEY);
    let lookup = MemoryLookup::new();
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&KEY))
        .alpns(vec![setup::ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .address_lookup(lookup.clone())
        .bind()
        .await
        .unwrap();
    let cert = words.identity().certify(&key, now_ms());
    let accept = ep.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept.accept().await {
            let Ok(conn) = incoming.await else { continue };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else { continue };
            let buf = recv.read_to_end(MAX_FRAME + 4).await.unwrap();
            let hello: SetupHello = decode_frame_body(&buf[4..]).unwrap();
            let ok = hello.node == id_string(&conn.remote_id()) && token.verify(&hello, now_ms());
            let reply = if ok { SetupReply::Ok } else { SetupReply::Refused };
            send.write_all(&encode_frame(&reply).unwrap()).await.unwrap();
            send.finish().unwrap();
            let _ = send.stopped().await;
            if ok {
                let conn = accept.connect(EndpointAddr::from(conn.remote_id()), node::ALPN).await.unwrap();
                let (mut send, mut recv) = conn.open_bi().await.unwrap();
                let pair = MailboxRequest::Pair { code: token.code.clone(), cert: cert.clone() };
                send.write_all(&encode_frame(&pair).unwrap()).await.unwrap();
                send.finish().unwrap();
                let buf = recv.read_to_end(MAX_FRAME + 4).await.unwrap();
                assert!(matches!(decode_frame_body(&buf[4..]).unwrap(), MailboxResponse::Paired { .. }));
            }
        }
    });
    (ep, lookup)
}

/// Lets the mailbox server and the laptop find each other on localhost.
fn introduce(node_ep: &NodeEndpoint, laptop: &(Endpoint, MemoryLookup)) {
    laptop.1.add_endpoint_info(node_ep.addr());
    let lookup = MemoryLookup::new();
    lookup.add_endpoint_info(laptop.0.addr());
    node_ep.endpoint().address_lookup().unwrap().add(lookup);
}

async fn wait_for(node: &Node, token: &SetupToken, state: SetupState) {
    for _ in 0..100 {
        if node.setup_state(token).await.unwrap() == state {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the setup didn't reach {state:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_started_with_a_token_pairs_with_that_device() {
    let dir = tempfile::tempdir().unwrap();
    let (node, mut node_ep) = start_node(dir.path()).await;
    let alice = RecoveryWords::generate();
    let token = SetupToken::generate(&DeviceKey::from_bytes(&KEY).public(), None, now_ms() + 60_000);
    let laptop = laptop(&alice, token.clone()).await;
    introduce(&node_ep, &laptop);

    node_ep.start_setup(token.clone()).await.unwrap();
    wait_for(&node, &token, SetupState::Used).await;
    assert!(node.is_paired().await.unwrap());

    // Starting again with the same token does nothing: its code is used.
    node_ep.start_setup(token.clone()).await.unwrap();
    assert_eq!(node.setup_state(&token).await.unwrap(), SetupState::Used);
    node_ep.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_device_refuses_a_node_with_another_token() {
    let dir = tempfile::tempdir().unwrap();
    let (node, mut node_ep) = start_node(dir.path()).await;
    let alice = RecoveryWords::generate();
    let device = DeviceKey::from_bytes(&KEY).public();
    let real = SetupToken::generate(&device, None, now_ms() + 60_000);
    let laptop = laptop(&alice, real).await;
    introduce(&node_ep, &laptop);

    // A token for the same device, but not the one the laptop made.
    let other = SetupToken::generate(&device, None, now_ms() + 60_000);
    node_ep.start_setup(other.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!node.is_paired().await.unwrap());
    assert_eq!(node.setup_state(&other).await.unwrap(), SetupState::Waiting, "refused, so never used");
    node_ep.shutdown().await;
}

#[tokio::test]
async fn an_expired_token_is_not_a_pairing_code() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let token = SetupToken::generate(&DeviceKey::generate().public(), None, now_ms() - 1);
    node.add_setup_code(&token).await.unwrap();
    assert_eq!(node.setup_state(&token).await.unwrap(), SetupState::Expired);
    let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), now_ms());
    assert!(matches!(node.pair(&token.code, &cert).await, Err(NodeError::BadPairingCode)));
}

#[tokio::test]
async fn a_mailbox_keeps_its_name_and_start_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(selfchat_mailbox::StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let alice = RecoveryWords::generate();
    let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
    let code = node.new_pairing_code().await.unwrap();
    node.pair(&code, &cert).await.unwrap();

    let status = node.status(&cert).await.unwrap();
    assert_eq!(status.name, None);
    assert!(status.started_at.is_some_and(|t| t <= now_ms()));

    node.apply_command(&OwnerCommand::SetName { name: Some("  Home server ".into()) }).await.unwrap();
    assert_eq!(node.status(&cert).await.unwrap().name.as_deref(), Some("Home server"));
    let long = "x".repeat(65);
    assert!(matches!(node.apply_command(&OwnerCommand::SetName { name: Some(long) }).await, Err(NodeError::BadName)));
    node.apply_command(&OwnerCommand::SetName { name: Some(" ".into()) }).await.unwrap();
    assert_eq!(node.name().await.unwrap(), None, "blank clears it");

    // The name is sealed on disk, like everything else the owner chooses.
    node.apply_command(&OwnerCommand::SetName { name: Some("Attic server".into()) }).await.unwrap();
    for file in ["node.db", "node.db-wal"] {
        let bytes = std::fs::read(dir.path().join(file)).unwrap_or_default();
        assert!(!bytes.windows(12).any(|w| w == b"Attic server"), "the name is readable in {file}");
    }
}
