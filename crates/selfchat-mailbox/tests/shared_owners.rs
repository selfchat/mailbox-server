//! A mailbox server two people share: each owner's commands act only on
//! their own things, and only the first owner changes the server's own
//! settings.

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, MailboxLimits, OwnerCommand, SignedCommand};

struct Owner {
    words: RecoveryWords,
    key: DeviceKey,
    cert: DeviceCert,
}

impl Owner {
    async fn pair(node: &Node) -> Self {
        let words = RecoveryWords::generate();
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
        Self { words, key, cert }
    }

    /// Another device of the same person, paired with the server.
    async fn second_device(&self, node: &Node) -> DeviceCert {
        let cert = self.words.identity().certify(&DeviceKey::generate(), now_ms());
        node.status(&cert).await.unwrap();
        cert
    }
}

/// Alice and Bob share one server; Alice paired first.
async fn setup() -> (tempfile::TempDir, Node, Owner, Owner, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    // Sharing is something the server's admin turns on.
    cfg.more_owners = true;
    let node = Node::open(cfg).await.unwrap();
    let alice = Owner::pair(&node).await;
    // Owners are ordered by when they paired.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let bob = Owner::pair(&node).await;
    let node_id = node.node_id().await.unwrap();
    (dir, node, alice, bob, node_id)
}

async fn run(node: &Node, node_id: &str, owner: &Owner, cmd: OwnerCommand) -> Result<(), NodeError> {
    // Each command a moment after the last, so none counts as replayed.
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    node.owner_command(&SignedCommand::sign(&owner.key, &owner.cert, node_id, &cmd, now_ms())).await
}

fn hold(inbox: &InboxKey) -> OwnerCommand {
    OwnerCommand::Hold { rule: InboxRule { inbox: inbox.id(), limit_bytes: None, keep: None } }
}

fn friend_inbox(node_id: &str) -> InboxKey {
    InboxKey::derive(&RecoveryWords::generate().inbox_root(), node_id)
}

#[tokio::test]
async fn an_owner_cant_change_another_owners_inboxes() {
    let (_dir, node, alice, bob, node_id) = setup().await;
    let carol = friend_inbox(&node_id);
    run(&node, &node_id, &alice, hold(&carol)).await.unwrap();
    node.deposit(&Envelope::for_inbox(&carol.id(), b"for Carol", now_ms()).unwrap()).await.unwrap();

    for cmd in [
        OwnerCommand::Clear { inbox: carol.id() },
        OwnerCommand::Release { inbox: carol.id() },
        OwnerCommand::Hold { rule: InboxRule { inbox: carol.id(), limit_bytes: Some(1), keep: None } },
    ] {
        assert!(matches!(run(&node, &node_id, &bob, cmd).await, Err(NodeError::NotAllowed)));
    }
    assert_eq!(node.fetch_inbox(&carol.encode(), "carols-phone", 10).await.unwrap().len(), 1, "Carol's mail is still there");

    // Each sees only their own inboxes and use.
    let a = node.mailbox_status(&alice.cert).await.unwrap();
    let b = node.mailbox_status(&bob.cert).await.unwrap();
    assert_eq!(a.inboxes.len(), 1);
    assert!(a.bytes > 0);
    assert!(b.inboxes.is_empty());
    assert_eq!(b.bytes, 0);
    assert_eq!(node.status(&bob.cert).await.unwrap().mail_waiting, 0);

    // Alice can still change her own.
    run(&node, &node_id, &alice, OwnerCommand::Release { inbox: carol.id() }).await.unwrap();
}

#[tokio::test]
async fn an_owner_cant_unpair_another_owners_device() {
    let (_dir, node, alice, bob, node_id) = setup().await;
    let alice_phone = alice.second_device(&node).await;
    let unpair = OwnerCommand::Unpair { device: alice_phone.device.clone() };
    assert!(matches!(run(&node, &node_id, &bob, unpair.clone()).await, Err(NodeError::NotFound)));
    assert!(node.status(&alice_phone).await.is_ok(), "Alice's phone is still paired");
    // Bob doesn't see Alice's devices.
    assert!(node.status(&bob.cert).await.unwrap().devices.iter().all(|d| d.identity == bob.cert.identity));
    run(&node, &node_id, &alice, unpair).await.unwrap();
    assert!(node.status(&alice_phone).await.is_err());
}

#[tokio::test]
async fn an_owner_cant_drop_another_owners_files() {
    let (_dir, node, alice, bob, node_id) = setup().await;
    let file = b"Alice's photo";
    let hash = blake3::hash(file).to_hex().to_string();
    node.put_blob_part(&alice.cert.identity, &hash, 0, file, file.len() as u64).await.unwrap();
    for cmd in [OwnerCommand::DropFile { id: hash.clone() }, OwnerCommand::FileRecipients { id: hash.clone(), devices: 0 }] {
        assert!(matches!(run(&node, &node_id, &bob, cmd).await, Err(NodeError::NotAllowed)));
    }
    assert!(node.blob(&hash).await.is_ok());
    assert_eq!(node.status(&bob.cert).await.unwrap().files, 0);
    assert_eq!(node.status(&alice.cert).await.unwrap().files, 1);
    run(&node, &node_id, &alice, OwnerCommand::DropFile { id: hash.clone() }).await.unwrap();
    assert!(node.blob(&hash).await.is_err());
}

#[tokio::test]
async fn only_the_first_owner_changes_the_servers_settings() {
    let (_dir, node, alice, bob, node_id) = setup().await;
    let limits = MailboxLimits { total_bytes: Some(1), ..Default::default() };
    for cmd in [
        OwnerCommand::SetLimits { limits: limits.clone() },
        OwnerCommand::SetSiblings { nodes: vec!["bobs-other-server".into()] },
        OwnerCommand::SetName { name: Some("Bob's".into()) },
        OwnerCommand::ShareGifs { on: true },
    ] {
        assert!(matches!(run(&node, &node_id, &bob, cmd).await, Err(NodeError::NotAllowed)));
    }
    assert!(node.siblings().await.unwrap().is_empty());
    assert_eq!(node.limits().await.unwrap(), MailboxLimits::default());

    run(&node, &node_id, &alice, OwnerCommand::SetSiblings { nodes: vec!["alices-other-server".into()] }).await.unwrap();
    assert_eq!(node.siblings().await.unwrap(), vec!["alices-other-server".to_owned()]);
    assert_eq!(node.mailbox_status(&alice.cert).await.unwrap().siblings.len(), 1);
    assert!(node.mailbox_status(&bob.cert).await.unwrap().siblings.is_empty());
}

#[tokio::test]
async fn a_sibling_gets_only_the_first_owners_mail() {
    let (_dir, node, alice, bob, node_id) = setup().await;
    run(&node, &node_id, &alice, OwnerCommand::SetSiblings { nodes: vec!["alices-other-server".into()] }).await.unwrap();
    let for_alice = Envelope::new(&alice.words.identity().id(), b"for Alice", now_ms()).unwrap();
    let for_bob = Envelope::new(&bob.words.identity().id(), b"for Bob", now_ms()).unwrap();
    node.deposit(&for_alice).await.unwrap();
    node.deposit(&for_bob).await.unwrap();
    let dave = friend_inbox(&node_id);
    run(&node, &node_id, &bob, hold(&dave)).await.unwrap();
    node.deposit(&Envelope::for_inbox(&dave.id(), b"for Dave", now_ms()).unwrap()).await.unwrap();

    let (changes, _, _) = node.sync_changes("alices-other-server", 0, 100).await.unwrap();
    let mail: Vec<_> = changes
        .iter()
        .filter_map(|c| match c {
            selfchat_proto::node::SyncChange::Mail { envelope, .. } => Some(envelope.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(mail, vec![for_alice]);
    for c in &changes {
        if let selfchat_proto::node::SyncChange::Settings { settings } = c {
            assert!(settings.inboxes.is_empty(), "Bob's inbox for Dave isn't copied");
        }
    }
}

/// Without the admin turning sharing on, a server is one person's: their
/// other devices pair, someone else is told to ask for room instead.
#[tokio::test]
async fn a_second_person_cant_pair_unless_the_server_allows_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let alice = Owner::pair(&node).await;

    // Alice's next device pairs with a code as usual.
    let laptop = alice.words.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &laptop).await.unwrap();

    // Bob can't, even with a good code.
    let bob = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), now_ms());
    let err = node.pair(&node.new_pairing_code().await.unwrap(), &bob).await.unwrap_err();
    assert!(matches!(err, NodeError::OwnedBySomeoneElse), "{err:?}");
    assert!(node.status(&bob).await.is_err());
}
