//! A server anyone with its link may join: who gets in, how much each may
//! keep, and what strangers can't do.

use selfchat_mailbox::open::{join_code, OpenSignUp};
use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::first_contact::solve;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, Keep, MailboxLimits, OwnerCommand, SignedCommand};

const BITS: u32 = 8;
const DAY: i64 = 24 * 60 * 60 * 1000;

struct Person {
    words: RecoveryWords,
    key: DeviceKey,
    cert: DeviceCert,
}

impl Person {
    fn new() -> Self {
        let words = RecoveryWords::generate();
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        Self { words, key, cert }
    }

    async fn join(&self, node: &Node) -> Result<String, NodeError> {
        let work = solve(&self.cert.identity, &node.node_id().await.unwrap(), now_ms() / 1000, BITS);
        node.pair(&join_code(&work), &self.cert).await
    }

    async fn run(&self, node: &Node, cmd: OwnerCommand) -> Result<(), NodeError> {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        let id = node.node_id().await.unwrap();
        node.owner_command(&SignedCommand::sign(&self.key, &self.cert, &id, &cmd, now_ms())).await
    }

    async fn keep_file(&self, node: &Node, bytes: &[u8]) -> Result<bool, NodeError> {
        let hash = blake3::hash(bytes).to_hex().to_string();
        node.put_blob_part(&self.cert.identity, &hash, 0, bytes, bytes.len() as u64).await
    }
}

async fn server(change: impl FnOnce(&mut OpenSignUp)) -> (tempfile::TempDir, Node) {
    let dir = tempfile::tempdir().unwrap();
    let mut open = OpenSignUp { work_bits: BITS, ..Default::default() };
    change(&mut open);
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    cfg.backups_kept = 1;
    cfg.open = Some(open);
    (dir, Node::open(cfg).await.unwrap())
}

#[tokio::test]
async fn anyone_with_the_puzzle_solved_joins_until_its_full() {
    let (_dir, node) = server(|o| o.max_people = 2).await;
    let (alice, bob, carol) = (Person::new(), Person::new(), Person::new());
    alice.join(&node).await.unwrap();
    bob.join(&node).await.unwrap();
    assert!(matches!(carol.join(&node).await, Err(NodeError::NoRoomForPeople)));
    alice.join(&node).await.expect("joining again is fine, even when it's full");

    // Alice's puzzle doesn't let Carol in, nor does an unsolved or old one.
    let id = node.node_id().await.unwrap();
    let alices = solve(&alice.cert.identity, &id, now_ms() / 1000, BITS);
    let old = solve(&carol.cert.identity, &id, now_ms() / 1000 - 3600, BITS);
    for code in [join_code(&alices), join_code(&old)] {
        assert!(matches!(node.pair(&code, &carol.cert).await, Err(NodeError::BadJoin)));
    }
    for code in ["JOIN", "JOIN.1", "JOIN.x.y", ""] {
        assert!(node.pair(code, &carol.cert).await.is_err());
    }
}

#[tokio::test]
async fn only_an_open_server_can_be_joined() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    assert!(matches!(Person::new().join(&node).await, Err(NodeError::BadPairingCode)));
}

#[tokio::test]
async fn nobody_who_joins_runs_the_server() {
    let (_dir, node) = server(|_| {}).await;
    let alice = Person::new();
    alice.join(&node).await.unwrap();
    for cmd in [
        OwnerCommand::SetLimits { limits: MailboxLimits::default() },
        OwnerCommand::SetSiblings { nodes: vec!["elsewhere".into()] },
        OwnerCommand::SetName { name: Some("Alice's".into()) },
        OwnerCommand::ShareGifs { on: true },
    ] {
        assert!(matches!(alice.run(&node, cmd).await, Err(NodeError::NotAllowed)));
    }
    // Nor do they see how big it is.
    let s = node.status(&alice.cert).await.unwrap();
    assert_eq!((s.disk_used, s.disk_free), (0, Some(500 * 1024 * 1024)));
}

#[tokio::test]
async fn everything_one_person_keeps_fits_in_their_room() {
    let (_dir, node) = server(|o| o.room_bytes = 10_000).await;
    let (alice, bob) = (Person::new(), Person::new());
    alice.join(&node).await.unwrap();
    bob.join(&node).await.unwrap();
    let id = node.node_id().await.unwrap();

    alice.keep_file(&node, &[1; 6_000]).await.unwrap();
    assert!(matches!(alice.keep_file(&node, &[2; 5_000]).await, Err(NodeError::Full)));
    alice.keep_file(&node, &[1; 6_000]).await.expect("the same file again takes no more room");

    // A new backup replaces the last, so its room counts as free.
    node.put_backup(&alice.cert.identity, &[3; 3_000]).await.unwrap();
    node.put_backup(&alice.cert.identity, &[4; 3_500]).await.unwrap();
    assert!(matches!(node.put_backup(&alice.cert.identity, &[5; 4_500]).await, Err(NodeError::Full)));
    assert_eq!(node.list_backups(&alice.cert.identity).await.unwrap().len(), 1, "the last one is still there");

    // Mail in an inbox she holds counts too, whatever limit she asks for.
    let inbox = InboxKey::derive(&alice.words.inbox_root(), &id);
    let rule = InboxRule { inbox: inbox.id(), limit_bytes: Some(u64::MAX / 4), keep: None };
    alice.run(&node, OwnerCommand::Hold { rule }).await.unwrap();
    let mail = |to: &InboxKey| Envelope::for_inbox(&to.id(), &[0; 200], now_ms()).unwrap();
    let stored = {
        let mut n = 0;
        while node.deposit(&mail(&inbox)).await.is_ok() {
            n += 1;
            assert!(n < 100, "her inbox never filled up");
        }
        n
    };
    assert!(node.status(&alice.cert).await.unwrap().disk_used <= 10_000, "{stored} messages kept");

    // Bob's room is his own.
    bob.keep_file(&node, &[6; 9_000]).await.unwrap();
}

#[tokio::test]
async fn unfinished_uploads_take_up_room() {
    let (_dir, node) = server(|o| o.room_bytes = 10_000).await;
    let alice = Person::new();
    alice.join(&node).await.unwrap();
    let start = |n: u8| {
        let hash = blake3::hash(&[n; 6_000]).to_hex().to_string();
        let (node, alice) = (node.clone(), alice.cert.identity.clone());
        async move { node.put_blob_part(&alice, &hash, 0, &[n; 5_000], 6_000).await }
    };
    start(1).await.unwrap();
    assert!(matches!(start(2).await, Err(NodeError::Full)));
    start(1).await.expect("the same upload again");
}

#[tokio::test]
async fn mail_goes_after_the_servers_time_whatever_was_asked() {
    let (_dir, node) = server(|_| {}).await;
    let alice = Person::new();
    alice.join(&node).await.unwrap();
    let inbox = InboxKey::derive(&alice.words.inbox_root(), &node.node_id().await.unwrap());
    let rule = InboxRule { inbox: inbox.id(), limit_bytes: None, keep: Some(Keep::Forever) };
    alice.run(&node, OwnerCommand::Hold { rule }).await.unwrap();
    node.deposit(&Envelope::for_inbox(&inbox.id(), b"hello", now_ms()).unwrap()).await.unwrap();
    node.sweep(now_ms() + 29 * DAY).await.unwrap();
    assert_eq!(node.status(&alice.cert).await.unwrap().mail_waiting, 1);
    node.sweep(now_ms() + 31 * DAY).await.unwrap();
    assert_eq!(node.status(&alice.cert).await.unwrap().mail_waiting, 0);
}

#[tokio::test]
async fn someone_long_out_of_touch_is_forgotten() {
    let (dir, node) = server(|_| {}).await;
    let (alice, bob) = (Person::new(), Person::new());
    alice.join(&node).await.unwrap();
    alice.keep_file(&node, b"a photo").await.unwrap();
    node.put_backup(&alice.cert.identity, b"a backup").await.unwrap();
    node.sweep(now_ms() + 89 * DAY).await.unwrap();
    assert!(node.status(&alice.cert).await.is_ok());

    node.sweep(now_ms() + 91 * DAY).await.unwrap();
    assert!(matches!(node.status(&alice.cert).await, Err(NodeError::NotPaired)));
    let left = std::fs::read_dir(dir.path().join("backups")).unwrap().count();
    assert_eq!(left, 0, "her backup's file is gone");
    assert_eq!(node.status_local().await.unwrap().files, 0);

    // There's room for others, and she can come back.
    bob.join(&node).await.unwrap();
    alice.join(&node).await.unwrap();
}

#[tokio::test]
async fn one_person_has_so_many_devices() {
    let (_dir, node) = server(|_| {}).await;
    let alice = Person::new();
    alice.join(&node).await.unwrap();
    for _ in 1..32 {
        let another = alice.words.identity().certify(&DeviceKey::generate(), now_ms());
        node.status(&another).await.unwrap();
    }
    let one_more = alice.words.identity().certify(&DeviceKey::generate(), now_ms());
    assert!(matches!(node.status(&one_more).await, Err(NodeError::Full)));
    assert!(node.status(&alice.cert).await.is_ok());
}

#[tokio::test]
async fn apps_arent_offered_what_nobody_who_joins_may_change() {
    let (_dir, node) = server(|_| {}).await;
    let f = node.features();
    assert!(!f.iter().any(|f| f == "name" || f == "sync"), "{f:?}");
    assert!(f.iter().any(|f| f == "backups"));
}
