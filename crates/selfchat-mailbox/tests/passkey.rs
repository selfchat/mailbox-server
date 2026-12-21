//! Recovery words locked with a passkey: who may keep, get and delete them.

use selfchat_mailbox::iroh_api::handle;
use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::key_change::KeyChange;
use selfchat_proto::mailbox::{OwnerCommand, SignedCommand};
use selfchat_proto::node::{MailboxRequest, MailboxResponse};
use selfchat_proto::passkey::{LockedWords, PasskeySecret, MAX_LOCKED_WORDS};

struct Person {
    words: RecoveryWords,
    key: DeviceKey,
    cert: DeviceCert,
}

impl Person {
    async fn paired(node: &Node) -> Self {
        let words = RecoveryWords::generate();
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
        Self { words, key, cert }
    }

    async fn run(&self, node: &Node, cmd: OwnerCommand) -> Result<(), NodeError> {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let id = node.node_id().await.unwrap();
        node.owner_command(&SignedCommand::sign(&self.key, &self.cert, &id, &cmd, now_ms())).await
    }

    async fn keep(&self, node: &Node, secret: &PasskeySecret) -> Result<(), NodeError> {
        self.run(node, OwnerCommand::KeepLockedWords { words: secret.lock(&self.words) }).await
    }
}

async fn server() -> (tempfile::TempDir, Node) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    cfg.more_owners = true;
    (dir, Node::open(cfg).await.unwrap())
}

/// What a brand-new device gets, with no account and no certificate.
async fn ask(node: &Node, device: &str, id: &str) -> Option<LockedWords> {
    match handle(node, device, MailboxRequest::GetLockedWords { id: id.into() }).await {
        MailboxResponse::LockedWords { words } => words,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_new_device_gets_back_in_with_the_passkey() {
    let (_dir, node) = server().await;
    assert!(node.features().contains(&"lockedWords".to_string()));
    let alice = Person::paired(&node).await;
    let passkey = PasskeySecret::from_prf(&[1; 32]);
    alice.keep(&node, &passkey).await.unwrap();

    let locked = ask(&node, "new-device", passkey.id()).await.unwrap();
    assert_eq!(*passkey.open(&locked).unwrap().phrase(), *alice.words.phrase());
    assert!(ask(&node, "new-device", PasskeySecret::from_prf(&[2; 32]).id()).await.is_none());
    assert!(ask(&node, "new-device", "nonsense").await.is_none());

    // Forgetting the passkey deletes its copy, and doing it twice is harmless.
    let forget = OwnerCommand::DropLockedWords { id: passkey.id().into() };
    alice.run(&node, forget.clone()).await.unwrap();
    alice.run(&node, forget).await.unwrap();
    assert!(ask(&node, "new-device", passkey.id()).await.is_none());
}

#[tokio::test]
async fn owners_cant_touch_each_others_copies() {
    let (_dir, node) = server().await;
    let (alice, bob) = (Person::paired(&node).await, Person::paired(&node).await);
    let passkey = PasskeySecret::from_prf(&[1; 32]);
    alice.keep(&node, &passkey).await.unwrap();

    assert!(bob.keep(&node, &passkey).await.is_err());
    bob.run(&node, OwnerCommand::DropLockedWords { id: passkey.id().into() }).await.unwrap();
    let locked = ask(&node, "new-device", passkey.id()).await.unwrap();
    assert_eq!(*passkey.open(&locked).unwrap().phrase(), *alice.words.phrase());

    // Someone who isn't an owner can't keep anything.
    let words = RecoveryWords::generate();
    let key = DeviceKey::generate();
    let carol = Person { cert: words.identity().certify(&key, now_ms()), words, key };
    assert!(carol.keep(&node, &PasskeySecret::from_prf(&[3; 32])).await.is_err());
}

#[tokio::test]
async fn only_so_many_and_only_the_right_shape() {
    let (_dir, node) = server().await;
    let alice = Person::paired(&node).await;
    for n in 0..MAX_LOCKED_WORDS {
        alice.keep(&node, &PasskeySecret::from_prf(&[n as u8; 32])).await.unwrap();
    }
    let one_more = PasskeySecret::from_prf(&[200; 32]);
    assert!(matches!(alice.keep(&node, &one_more).await, Err(NodeError::TooManyPasskeys)));
    // Replacing one is fine when it's full.
    alice.keep(&node, &PasskeySecret::from_prf(&[0; 32])).await.unwrap();

    let big = LockedWords { id: one_more.id().into(), data: "A".repeat(10_000) };
    assert!(matches!(alice.run(&node, OwnerCommand::KeepLockedWords { words: big }).await, Err(NodeError::Proto(_))));
}

#[tokio::test]
async fn replacing_the_words_ends_old_passkeys() {
    let (_dir, node) = server().await;
    let alice = Person::paired(&node).await;
    let bob = Person::paired(&node).await;
    let (hers, his) = (PasskeySecret::from_prf(&[1; 32]), PasskeySecret::from_prf(&[2; 32]));
    alice.keep(&node, &hers).await.unwrap();
    bob.keep(&node, &his).await.unwrap();

    let new = RecoveryWords::generate();
    node.key_change(&KeyChange::sign(&alice.words.identity(), &new.identity(), now_ms())).await.unwrap();
    assert!(ask(&node, "new-device", hers.id()).await.is_none());
    assert!(ask(&node, "new-device", his.id()).await.is_some(), "Bob's stays");

    // The same passkey can hold the new words.
    let alice = Person { cert: new.identity().certify(&alice.key, now_ms()), words: new, key: alice.key };
    alice.keep(&node, &hers).await.unwrap();
    let locked = ask(&node, "new-device", hers.id()).await.unwrap();
    assert_eq!(*hers.open(&locked).unwrap().phrase(), *alice.words.phrase());
}

#[tokio::test]
async fn asking_too_often_is_refused() {
    let (_dir, node) = server().await;
    let id = PasskeySecret::from_prf(&[9; 32]).id().to_string();
    let mut refused = false;
    for _ in 0..50 {
        let req = MailboxRequest::GetLockedWords { id: id.clone() };
        refused |= matches!(handle(&node, "stranger", req).await, MailboxResponse::Error { .. });
    }
    assert!(refused);
    assert!(ask(&node, "someone-else", &id).await.is_none(), "others can still ask");
}
