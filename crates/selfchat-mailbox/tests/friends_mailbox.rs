//! A mailbox holding mail for its owner's friends, by opaque inbox.

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, Keep, MailboxLimits, OwnerCommand, SignedCommand, WhenFull};

const DAY: i64 = 24 * 60 * 60 * 1000;

struct Owner {
    key: DeviceKey,
    cert: DeviceCert,
}

async fn setup() -> (tempfile::TempDir, Node, Owner, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let alice = RecoveryWords::generate();
    let key = DeviceKey::generate();
    let cert = alice.identity().certify(&key, now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
    let node_id = node.node_id().await.unwrap();
    (dir, node, Owner { key, cert }, node_id)
}

/// Alice's device signs a command for her mailbox, a moment after the last.
fn signed(owner: &Owner, node_id: &str, cmd: OwnerCommand, step: i64) -> SignedCommand {
    SignedCommand::sign(&owner.key, &owner.cert, node_id, &cmd, now_ms() + step)
}

fn hold(inbox: &str) -> OwnerCommand {
    OwnerCommand::Hold { rule: InboxRule { inbox: inbox.into(), limit_bytes: None, keep: None } }
}

/// Bob's inbox on this mailbox, as his devices derive it.
fn bob_inbox(node_id: &str) -> InboxKey {
    InboxKey::derive(&RecoveryWords::generate().inbox_root(), node_id)
}

fn mail(inbox: &InboxKey, body: &[u8]) -> Envelope {
    Envelope::for_inbox(&inbox.id(), body, now_ms()).unwrap()
}

#[tokio::test]
async fn holds_mail_only_for_listed_inboxes() {
    let (_dir, node, alice, node_id) = setup().await;
    let bob = bob_inbox(&node_id);
    let carol = bob_inbox(&node_id);

    // Not listed yet: refused, and nothing is stored.
    assert!(matches!(node.deposit(&mail(&bob, b"hi")).await, Err(NodeError::NotHeld)));
    assert!(matches!(node.fetch_inbox(&bob.encode(), "bob-phone", 10).await, Err(NodeError::NotHeld)));
    assert_eq!(node.mailbox_status(&alice.cert).await.unwrap().bytes, 0);

    node.owner_command(&signed(&alice, &node_id, hold(&bob.id()), 0)).await.unwrap();
    node.deposit(&mail(&bob, b"hi bob")).await.unwrap();
    assert!(matches!(node.deposit(&mail(&carol, b"hi carol")).await, Err(NodeError::NotHeld)));

    // Both of Bob's devices collect with his inbox key; it goes once both ack.
    let first = node.fetch_inbox(&bob.encode(), "bob-phone", 10).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].envelope.payload().unwrap(), b"hi bob");
    assert_eq!(node.fetch_inbox(&bob.encode(), "bob-laptop", 10).await.unwrap().len(), 1);
    let ids = vec![first[0].id.clone()];
    node.ack_inbox(&bob.encode(), "bob-phone", &ids).await.unwrap();
    assert!(node.fetch_inbox(&bob.encode(), "bob-phone", 10).await.unwrap().is_empty());
    assert_eq!(node.fetch_inbox(&bob.encode(), "bob-laptop", 10).await.unwrap().len(), 1);
    node.ack_inbox(&bob.encode(), "bob-laptop", &ids).await.unwrap();
    assert_eq!(node.mailbox_status(&alice.cert).await.unwrap().inboxes[0].messages, 0);

    // The inbox id alone can't collect: it takes the key.
    assert!(node.fetch_inbox(&bob.id(), "x", 10).await.is_err());
    // Mail for Alice herself, by identity, still works as before.
    let alice_id = selfchat_proto::identity::IdentityId::decode(&alice.cert.identity).unwrap();
    node.deposit(&Envelope::new(&alice_id, b"for alice", now_ms()).unwrap()).await.unwrap();
    assert_eq!(node.fetch(&alice.cert, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn only_the_owner_changes_settings_and_never_twice() {
    let (_dir, node, alice, node_id) = setup().await;
    let bob = bob_inbox(&node_id);
    let cmd = signed(&alice, &node_id, hold(&bob.id()), 0);
    node.owner_command(&cmd).await.unwrap();
    assert!(matches!(node.owner_command(&cmd).await, Err(NodeError::Replayed)));

    // Signed for another mailbox.
    let elsewhere = signed(&alice, "another-node", hold(&bob.id()), 10);
    assert!(matches!(node.owner_command(&elsewhere).await, Err(NodeError::Auth(_))));
    // Signed by someone who isn't an owner.
    let mallory_key = DeviceKey::generate();
    let mallory = Owner { cert: RecoveryWords::generate().identity().certify(&mallory_key, 1), key: mallory_key };
    let theirs = signed(&mallory, &node_id, OwnerCommand::Release { inbox: bob.id() }, 20);
    assert!(matches!(node.owner_command(&theirs).await, Err(NodeError::NotPaired)));
    assert_eq!(node.inbox_rules().await.unwrap().len(), 1);

    // Release deletes the inbox and its mail.
    node.deposit(&mail(&bob, b"x")).await.unwrap();
    node.owner_command(&signed(&alice, &node_id, OwnerCommand::Release { inbox: bob.id() }, 30)).await.unwrap();
    assert!(node.inbox_rules().await.unwrap().is_empty());
    assert_eq!(node.mailbox_status(&alice.cert).await.unwrap().bytes, 0);
}

#[tokio::test]
async fn limits_keep_for_and_when_full() {
    let (_dir, node, _alice, node_id) = setup().await;
    let bob = bob_inbox(&node_id);
    let carol = bob_inbox(&node_id);
    // Each padded message is about 1.5 KB as stored; room for two.
    node.apply_command(&OwnerCommand::Hold { rule: InboxRule { inbox: bob.id(), limit_bytes: Some(3_000), keep: Some(Keep::Days(1)) } })
        .await
        .unwrap();
    node.apply_command(&OwnerCommand::Hold { rule: InboxRule { inbox: carol.id(), limit_bytes: None, keep: Some(Keep::Forever) } })
        .await
        .unwrap();

    node.deposit(&mail(&bob, b"1")).await.unwrap();
    node.deposit(&mail(&bob, b"2")).await.unwrap();
    assert!(matches!(node.deposit(&mail(&bob, b"3")).await, Err(NodeError::Full)), "refuse by default");

    let limits = MailboxLimits { when_full: WhenFull::DeleteOldest, ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    node.deposit(&mail(&bob, b"3")).await.unwrap();
    let held: Vec<Vec<u8>> = node.fetch_inbox(&bob.encode(), "d", 10).await.unwrap().iter().map(|m| m.envelope.payload().unwrap()).collect();
    assert_eq!(held, vec![b"2".to_vec(), b"3".to_vec()], "the oldest made room");

    // A total for everyone counts every inbox.
    let limits = MailboxLimits { total_bytes: Some(4_500), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    node.deposit(&mail(&carol, b"c1")).await.unwrap();
    assert!(matches!(node.deposit(&mail(&carol, b"c2")).await, Err(NodeError::Full)));

    // Bob's mail goes after a day; Carol's is kept until collected.
    node.sweep(now_ms() + 2 * DAY).await.unwrap();
    let status = node.mailbox_status_local().await.unwrap();
    let count = |id: &str| status.inboxes.iter().find(|i| i.rule.inbox == id).unwrap().messages;
    assert_eq!(count(&bob.id()), 0);
    assert_eq!(count(&carol.id()), 1);

    node.apply_command(&OwnerCommand::Clear { inbox: carol.id() }).await.unwrap();
    assert_eq!(node.mailbox_status_local().await.unwrap().bytes, 0);
    assert_eq!(node.inbox_rules().await.unwrap().len(), 2, "clear keeps holding");
}

#[tokio::test]
async fn friends_search_gifs_only_when_the_owner_shares_and_holds_their_mail() {
    let (_dir, node, alice, node_id) = setup().await;
    let bob = bob_inbox(&node_id);
    node.owner_command(&signed(&alice, &node_id, hold(&bob.id()), 0)).await.unwrap();

    // Not shared: refused.
    assert!(!node.shares_gifs());
    assert!(matches!(node.gif_search_for(&bob.encode(), "cats", 1).await, Err(NodeError::NotAllowed)));

    node.owner_command(&signed(&alice, &node_id, OwnerCommand::ShareGifs { on: true }, 1)).await.unwrap();
    assert!(node.shares_gifs());
    // This mailbox has no GIF service, so it still can't, and doesn't say it can.
    assert!(matches!(node.gif_search_for(&bob.encode(), "cats", 1).await, Err(NodeError::NotAllowed)));
    assert!(!node.features().iter().any(|f| f == "gifsForFriends"));
    let status = node.status(&alice.cert).await.unwrap();
    assert!(!status.gifs && !status.gifs_for_friends);

    // Someone whose mail it doesn't hold is refused even once it's shared.
    let stranger = bob_inbox(&node_id);
    assert!(node.gif_search_for(&stranger.encode(), "cats", 1).await.is_err());

    node.owner_command(&signed(&alice, &node_id, OwnerCommand::ShareGifs { on: false }, 2)).await.unwrap();
    assert!(!node.shares_gifs());
}
