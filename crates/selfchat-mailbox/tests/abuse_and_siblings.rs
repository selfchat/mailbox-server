//! Limits strangers and siblings can't get around: default sizes for
//! friends' mail, file quotas, unfinished uploads, and what a sibling may
//! change here.

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::api::BackupInfo;
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, MailboxSettings, OwnerCommand};
use selfchat_proto::node::SyncChange;

async fn node_with(cfg: impl FnOnce(&mut NodeConfig)) -> (tempfile::TempDir, Node, RecoveryWords, DeviceCert) {
    let dir = tempfile::tempdir().unwrap();
    let mut c = NodeConfig::new(dir.path());
    c.storage_key = Some(StorageKey::generate());
    cfg(&mut c);
    let node = Node::open(c).await.unwrap();
    let words = RecoveryWords::generate();
    let cert = words.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
    (dir, node, words, cert)
}

fn hold(inbox: &InboxKey) -> OwnerCommand {
    OwnerCommand::Hold { rule: InboxRule { inbox: inbox.id(), limit_bytes: None, keep: None } }
}

#[tokio::test]
async fn friends_mail_has_a_default_limit() {
    let (_dir, node, _, _) = node_with(|c| c.default_inbox_bytes = 3_000).await;
    let bob = InboxKey::derive(&RecoveryWords::generate().inbox_root(), &node.node_id().await.unwrap());
    node.apply_command(&hold(&bob)).await.unwrap();
    let mail = Envelope::for_inbox(&bob.id(), &[0u8; 1_000], now_ms()).unwrap();
    let mut kept = 0;
    while node.deposit(&mail).await.is_ok() {
        kept += 1;
        assert!(kept < 10, "the default limit stops it");
    }
    assert!(matches!(node.deposit(&mail).await, Err(NodeError::Full)));
}

#[tokio::test]
async fn each_owner_has_a_file_quota() {
    let (_dir, node, _, cert) = node_with(|c| c.max_file_bytes_per_owner = 30).await;
    let first = b"twenty bytes of file";
    let hash = blake3::hash(first).to_hex().to_string();
    assert!(node.put_blob_part(&cert.identity, &hash, 0, first, first.len() as u64).await.unwrap());
    let second = b"another twenty bytes";
    let hash = blake3::hash(second).to_hex().to_string();
    assert!(matches!(node.put_blob_part(&cert.identity, &hash, 0, second, second.len() as u64).await, Err(NodeError::Full)));
}

#[tokio::test]
async fn unfinished_uploads_are_cleaned_up() {
    let (dir, node, _, cert) = node_with(|_| {}).await;
    let file = b"half a file";
    let hash = blake3::hash(file).to_hex().to_string();
    assert!(!node.put_blob_part(&cert.identity, &hash, 0, &file[..4], file.len() as u64).await.unwrap());
    let uploads = dir.path().join("uploads");
    assert_eq!(std::fs::read_dir(&uploads).unwrap().count(), 1);
    node.sweep(now_ms()).await.unwrap();
    assert_eq!(std::fs::read_dir(&uploads).unwrap().count(), 1, "a recent upload stays");
    node.sweep(now_ms() + 2 * 24 * 60 * 60 * 1000).await.unwrap();
    assert_eq!(std::fs::read_dir(&uploads).unwrap().count(), 0);
}

#[tokio::test]
async fn backups_upload_in_parts_and_restore() {
    let (_dir, node, _, cert) = node_with(|_| {}).await;
    let backup: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    let total = backup.len() as u64;
    let mut info = None;
    for (i, part) in backup.chunks(1_000_000).enumerate() {
        info = node.put_backup_part(&cert.identity, &cert.device, (i * 1_000_000) as u64, part, total).await.unwrap();
    }
    let info = info.expect("done after the last part");
    assert_eq!(info.size, total);
    let (bytes, _) = node.read_backup(&cert.identity, 0, 4_000_000).await.unwrap();
    assert_eq!(bytes, backup);
}

#[tokio::test]
async fn a_sibling_cant_add_siblings_send_huge_or_future_backups_or_skip_limits() {
    let (_dir, node, words, cert) = node_with(|c| {
        c.max_backup_bytes = 1_000;
        c.max_mail_bytes_per_owner = 2_000;
    })
    .await;
    node.apply_command(&OwnerCommand::SetSiblings { nodes: vec!["my-other-server".into()] }).await.unwrap();

    let settings = MailboxSettings { siblings: vec!["a-stranger".into()], ..Default::default() };
    let huge = BackupInfo { size: 1_000_000, updated_at: now_ms() };
    let future = BackupInfo { size: 10, updated_at: now_ms() + 365 * 24 * 60 * 60 * 1000 };
    let fine = BackupInfo { size: 10, updated_at: now_ms() };
    let mail = |n: u8| SyncChange::Mail {
        id: format!("mail-{n}"),
        envelope: Envelope::new(&words.identity().id(), &[n; 900], now_ms()).unwrap(),
        received_at: now_ms(),
    };
    let wanted = node
        .apply_sync(
            "my-other-server",
            vec![
                SyncChange::Settings { settings },
                SyncChange::Backup { identity: cert.identity.clone(), info: huge.clone() },
                SyncChange::Backup { identity: cert.identity.clone(), info: future.clone() },
                SyncChange::Backup { identity: cert.identity.clone(), info: fine.clone() },
                mail(1),
                mail(2),
                mail(3),
                mail(4),
            ],
        )
        .await
        .unwrap();
    assert_eq!(node.siblings().await.unwrap(), vec!["my-other-server".to_owned()], "no new siblings");
    assert_eq!(wanted.iter().map(|w| w.info.clone()).collect::<Vec<_>>(), vec![fine]);
    assert!(node.store_synced_backup(&cert.identity, &huge, &[0u8; 10]).await.is_err());
    assert!(node.store_synced_backup(&cert.identity, &future, &[0u8; 10]).await.is_err());
    let kept = node.fetch(&cert, 10).await.unwrap().len();
    assert!((1..4).contains(&kept), "copied mail counts against the same limit, kept {kept}");
}

#[tokio::test]
async fn asking_for_the_end_of_a_file_isnt_a_download() {
    let (_dir, node, _, cert) = node_with(|_| {}).await;
    let file = vec![7u8; 1000];
    let hash = blake3::hash(&file).to_hex().to_string();
    node.put_blob_part(&cert.identity, &hash, 0, &file, file.len() as u64).await.unwrap();
    node.apply_command(&OwnerCommand::FileRecipients { id: hash.clone(), devices: 1 }).await.unwrap();
    // Only the last part: not a download, and the file stays.
    assert!(!node.blob_part_served(&hash, "stranger", 999, 1000, 1000));
    // Every part in order from the start: a download.
    assert!(!node.blob_part_served(&hash, "bobs-phone", 0, 600, 1000));
    assert!(node.blob_part_served(&hash, "bobs-phone", 600, 1000, 1000));
}

#[tokio::test]
async fn an_inbox_takes_only_a_few_collecting_devices() {
    let (_dir, node, _, _) = node_with(|_| {}).await;
    let bob = InboxKey::derive(&RecoveryWords::generate().inbox_root(), &node.node_id().await.unwrap());
    node.apply_command(&hold(&bob)).await.unwrap();
    for i in 0..16 {
        node.fetch_inbox(&bob.encode(), &format!("device-{i}"), 10).await.unwrap();
    }
    assert!(matches!(node.fetch_inbox(&bob.encode(), "one-too-many", 10).await, Err(NodeError::Full)));
    assert!(node.fetch_inbox(&bob.encode(), "device-3", 10).await.is_ok(), "known devices still collect");
    assert!(node.fetch_inbox(&bob.encode(), &"x".repeat(200), 10).await.is_err(), "device ids are short");
}

#[tokio::test]
async fn a_server_with_its_own_relay_says_where_it_is() {
    let (_dir, node, _, _) = node_with(|_| {}).await;
    assert!(!node.features().iter().any(|f| f.starts_with("relay")));
    node.set_own_relay(Some("https://relay.example.org/".into()));
    let f = node.features();
    assert!(f.contains(&"relay".to_owned()));
    assert!(f.contains(&"relay=https://relay.example.org/".to_owned()));
}

#[tokio::test]
async fn two_devices_backing_up_at_once_dont_mix_their_parts() {
    let (_dir, node, _, cert) = node_with(|_| {}).await;
    let laptop: Vec<u8> = vec![1; 2_000_000];
    let phone: Vec<u8> = vec![2; 2_000_000];
    let total = 2_000_000u64;
    // Their parts arrive interleaved.
    node.put_backup_part(&cert.identity, "laptop", 0, &laptop[..1_000_000], total).await.unwrap();
    node.put_backup_part(&cert.identity, "phone", 0, &phone[..1_000_000], total).await.unwrap();
    let from_laptop = node.put_backup_part(&cert.identity, "laptop", 1_000_000, &laptop[1_000_000..], total).await.unwrap();
    assert!(from_laptop.is_some(), "the laptop's backup is complete");
    let (bytes, _) = node.read_backup(&cert.identity, 0, 3_000_000).await.unwrap();
    assert_eq!(bytes, laptop);
    let from_phone = node.put_backup_part(&cert.identity, "phone", 1_000_000, &phone[1_000_000..], total).await.unwrap();
    assert!(from_phone.is_some(), "the phone's backup is complete too");
    let (bytes, _) = node.read_backup(&cert.identity, 0, 3_000_000).await.unwrap();
    assert_eq!(bytes, phone);
}
