//! The mailbox privacy check (#9): after a full session over iroh,
//! nothing that identifies anyone, or what they sent, is on disk, in the
//! logs, or (checked in CI with a packet capture) on the wire.
//!
//! Set PRIVACY_NEEDLES_OUT to a file path to get the strings to look for,
//! one per line, for the CI step that searches the capture.

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use selfchat_mailbox::iroh_api::{id_string, IrohConfig, NodeEndpoint};
use selfchat_mailbox::{now_ms, Node, NodeConfig, StorageKey};
use selfchat_proto::dm::{decode_frame_body, encode_bytes, encode_frame, MAX_FRAME};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, OwnerCommand, SignedCommand};
use selfchat_proto::node::{MailboxRequest, MailboxResponse, ALPN};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Device {
    ep: Endpoint,
    key: DeviceKey,
    cert: DeviceCert,
}

impl Device {
    async fn new(words: &RecoveryWords, nodes: &[EndpointAddr]) -> Self {
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        let lookup = MemoryLookup::new();
        for n in nodes {
            lookup.add_endpoint_info(n.clone());
        }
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
        Self { ep, key, cert }
    }

    async fn ask(&self, to: &EndpointAddr, req: &MailboxRequest) -> MailboxResponse {
        let conn = self.ep.connect(to.clone(), ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_frame(req).unwrap()).await.unwrap();
        send.finish().unwrap();
        decode_frame_body(&recv.read_to_end(MAX_FRAME + 4).await.unwrap()[4..]).unwrap()
    }
}

fn files_under(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push((p.display().to_string(), std::fs::read(&p).unwrap()));
        }
    }
    out
}

fn find(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

async fn start(dir: &Path) -> (Node, NodeEndpoint) {
    let mut cfg = NodeConfig::new(dir);
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let iroh = IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true };
    let ep = NodeEndpoint::start(node.clone(), iroh).await.unwrap();
    (node, ep)
}

#[tokio::test(flavor = "multi_thread")]
async fn only_ciphertext_on_disk_in_logs_and_on_the_wire() {
    // Logs as the server writes them by default.
    let logs = Captured::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(selfchat_mailbox::DEFAULT_LOG_FILTER))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .init();

    let (home_dir, vps_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (home, home_ep) = start(home_dir.path()).await;
    let (vps, vps_ep) = start(vps_dir.path()).await;
    let (home_addr, vps_addr) = (home_ep.addr(), vps_ep.addr());
    let home_id = id_string(&home_ep.id());

    let alice = RecoveryWords::generate();
    let bob = RecoveryWords::generate();
    let laptop = Device::new(&alice, &[home_addr.clone(), vps_addr.clone()]).await;
    let bobs_phone = Device::new(&bob, std::slice::from_ref(&home_addr)).await;

    // Alice pairs both mailbox servers and lists them as siblings.
    for (node, addr) in [(&home, &home_addr), (&vps, &vps_addr)] {
        let code = node.new_pairing_code().await.unwrap();
        let pair = MailboxRequest::Pair { code, cert: laptop.cert.clone() };
        assert!(matches!(laptop.ask(addr, &pair).await, MailboxResponse::Paired { .. }));
    }
    home.apply_command(&OwnerCommand::SetSiblings { nodes: vec![id_string(&vps_ep.id())] }).await.unwrap();
    vps.apply_command(&OwnerCommand::SetSiblings { nodes: vec![home_id.clone()] }).await.unwrap();

    // Alice's home server holds mail for Bob, by inbox.
    let bob_inbox = InboxKey::derive(&bob.inbox_root(), &home_id);
    let hold = OwnerCommand::Hold { rule: InboxRule { inbox: bob_inbox.id(), limit_bytes: None, keep: None } };
    let cmd = SignedCommand::sign(&laptop.key, &laptop.cert, &home_id, &hold, now_ms());
    assert_eq!(laptop.ask(&home_addr, &MailboxRequest::Owner { command: cmd }).await, MailboxResponse::Ok);

    // Mail both ways, key packages, a file and a backup.
    let to_alice = Envelope::new(&alice.identity().id(), b"PRIVACY-MARKER-message-for-Alice", now_ms()).unwrap();
    let to_bob = Envelope::for_inbox(&bob_inbox.id(), b"PRIVACY-MARKER-message-for-Bob", now_ms()).unwrap();
    assert_eq!(bobs_phone.ask(&home_addr, &MailboxRequest::Deposit { envelope: to_alice.clone(), ring: false }).await, MailboxResponse::Ok);
    assert_eq!(laptop.ask(&home_addr, &MailboxRequest::Deposit { envelope: to_bob.clone(), ring: false }).await, MailboxResponse::Ok);
    let put = MailboxRequest::PutKeyPackages { cert: laptop.cert.clone(), key_packages: vec!["PRIVACY-MARKER-key-package".into()] };
    assert_eq!(laptop.ask(&home_addr, &put).await, MailboxResponse::Ok);
    let file = b"PRIVACY-MARKER-file ".repeat(500);
    let hash = blake3::hash(&file).to_hex().to_string();
    let put = MailboxRequest::PutBlob { cert: laptop.cert.clone(), id: hash.clone(), offset: 0, data: encode_bytes(&file), total: file.len() as u64 };
    assert_eq!(laptop.ask(&home_addr, &put).await, MailboxResponse::Ok);
    let backup = b"PRIVACY-MARKER-backup".to_vec();
    let put = MailboxRequest::PutBackup { cert: laptop.cert.clone(), offset: 0, data: encode_bytes(&backup), total: backup.len() as u64 };
    assert_eq!(laptop.ask(&home_addr, &put).await, MailboxResponse::Ok);

    // Collected, claimed, fetched, looked at; and copied to the VPS.
    let fetch = MailboxRequest::FetchInbox { key: bob_inbox.encode(), limit: 10 };
    let MailboxResponse::Mail { items } = bobs_phone.ask(&home_addr, &fetch).await else { panic!("expected mail") };
    assert_eq!(items.len(), 1);
    let claim = MailboxRequest::ClaimKeyPackages { identity: alice.identity().id().encode() };
    assert!(matches!(bobs_phone.ask(&home_addr, &claim).await, MailboxResponse::KeyPackages { .. }));
    let get = MailboxRequest::GetBlob { id: hash.clone(), offset: 0 };
    assert!(matches!(bobs_phone.ask(&home_addr, &get).await, MailboxResponse::Part { .. }));
    let status = MailboxRequest::Status { cert: laptop.cert.clone() };
    assert!(matches!(laptop.ask(&home_addr, &status).await, MailboxResponse::Status { .. }));
    let held = MailboxRequest::MailboxStatus { cert: laptop.cert.clone() };
    assert!(matches!(laptop.ask(&home_addr, &held).await, MailboxResponse::MailboxStatus { .. }));
    vps_ep.sync_with(home_addr.clone()).await.unwrap();
    assert_eq!(vps.fetch(&laptop.cert, 10).await.unwrap().len(), 1, "the copy arrived");

    let needles: Vec<String> = vec![
        alice.identity().id().encode(),
        bob.identity().id().encode(),
        laptop.cert.device.clone(),
        bobs_phone.cert.device.clone(),
        bob_inbox.id(),
        bob_inbox.encode(),
        hash.clone(),
        to_alice.ciphertext.clone(),
        to_bob.ciphertext.clone(),
        "PRIVACY-MARKER".into(),
    ];
    if let Ok(path) = std::env::var("PRIVACY_NEEDLES_OUT") {
        // One per line, each ending in a newline, so shell loops read the last.
        std::fs::write(path, needles.join("\n") + "\n").unwrap();
    }

    // On disk: in neither mailbox's data folder, in file names or contents.
    for dir in [home_dir.path(), vps_dir.path()] {
        for (name, bytes) in files_under(dir) {
            for n in &needles {
                assert!(!name.contains(n.as_str()), "{n} names a file: {name}");
                assert!(!find(&bytes, n), "{n} is readable in {name}");
            }
        }
    }

    // In the logs: no identities, devices, inboxes, hashes or sizes.
    for ep in [home_ep, vps_ep] {
        ep.shutdown().await;
    }
    let logs = String::from_utf8_lossy(&logs.0.lock().unwrap()).to_string();
    assert_eq!(logs.matches("paired a device").count(), 2, "the logs were captured:
{logs}");
    for n in &needles {
        assert!(!logs.contains(n.as_str()), "{n} is in the logs:\n{logs}");
    }
    for field in ["size=", "bytes=", "len=", "total="] {
        assert!(!logs.contains(field), "a size is in the logs:\n{logs}");
    }
}
