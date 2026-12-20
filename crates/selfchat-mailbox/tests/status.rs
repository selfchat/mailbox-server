//! The mailbox's numbers, and forgetting a device.

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceKey, RecoveryWords};
use selfchat_proto::mailbox::{OwnerCommand, SignedCommand};

#[tokio::test]
async fn status_counts_and_unpair_blocks_a_lost_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let alice = RecoveryWords::generate();
    let laptop_key = DeviceKey::generate();
    let laptop = alice.identity().certify(&laptop_key, now_ms());
    let phone = alice.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &laptop).await.unwrap();
    node.authorize(&phone).await.unwrap();

    let env = Envelope::new(&alice.identity().id(), b"hello", now_ms()).unwrap();
    let id = node.deposit(&env).await.unwrap();
    let file = vec![1u8; 5000];
    node.put_blob_part(&laptop.identity, &blake3::hash(&file).to_hex(), 0, &file, 5000).await.unwrap();
    node.put_backup(&laptop.identity, b"backup").await.unwrap();

    let s = node.status(&laptop).await.unwrap();
    assert_eq!(s.devices.len(), 2);
    assert!(s.devices.iter().all(|d| d.waiting == 1 && d.identity == laptop.identity));
    assert_eq!((s.mail_waiting, s.files, s.file_bytes, s.backups, s.backup_bytes), (1, 1, 5000, 1, 6));
    assert!(s.disk_used > 0);
    assert_eq!(s.node_id, Some(node.node_id().await.unwrap()));
    // Someone else's device sees nothing.
    let stranger = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), now_ms());
    assert!(matches!(node.status(&stranger).await, Err(NodeError::NotPaired)));

    // The laptop has the mail; the phone is lost. Forgetting it frees the
    // mail that only waited for it, and the phone is refused from now on.
    node.ack(&laptop, &[id]).await.unwrap();
    assert!(matches!(node.unpair("abc").await, Err(NodeError::NotFound)), "too short");
    let gone = node.unpair(&phone.device[..8]).await.unwrap();
    assert_eq!(gone, phone.device);
    assert_eq!(node.status_local().await.unwrap().mail_waiting, 0);
    assert!(matches!(node.authorize(&phone).await, Err(NodeError::NotPaired)));
    assert_eq!(node.status_local().await.unwrap().devices.len(), 1);

    // The owner can do the same from the app; pairing again lifts it.
    let tablet = alice.identity().certify(&DeviceKey::generate(), now_ms());
    node.authorize(&tablet).await.unwrap();
    let cmd = SignedCommand::sign(&laptop_key, &laptop, &node.node_id().await.unwrap(), &OwnerCommand::Unpair { device: tablet.device.clone() }, now_ms());
    node.owner_command(&cmd).await.unwrap();
    assert!(node.authorize(&tablet).await.is_err());
    node.pair(&node.new_pairing_code().await.unwrap(), &tablet).await.unwrap();
    node.authorize(&tablet).await.unwrap();
}

/// A server whose config file sets limits says so, for the app to show.
#[tokio::test]
async fn limits_from_the_config_file_are_announced() {
    let dir = tempfile::tempdir().unwrap();
    let node = selfchat_mailbox::Node::open(selfchat_mailbox::NodeConfig::new(dir.path())).await.unwrap();
    assert!(!node.features().iter().any(|f| f == selfchat_mailbox::FEATURE_LIMITS_FROM_CONFIG));
    node.set_config_limits(std::sync::Arc::new(Clone::clone));
    assert!(node.features().iter().any(|f| f == selfchat_mailbox::FEATURE_LIMITS_FROM_CONFIG));
}
