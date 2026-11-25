//! Replacing recovery words: the mailbox moves its owner to the new key.

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceKey, RecoveryWords};
use selfchat_proto::key_change::KeyChange;

#[tokio::test]
async fn the_owner_moves_to_the_new_key_and_the_old_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    let old = RecoveryWords::generate();
    let new = RecoveryWords::generate();
    let laptop_key = DeviceKey::generate();
    let laptop = old.identity().certify(&laptop_key, now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &laptop).await.unwrap();
    let env = Envelope::new(&old.identity().id(), b"hello", now_ms()).unwrap();
    node.deposit(&env).await.unwrap();
    node.put_backup(&laptop.identity, b"locked with the old words").await.unwrap();

    // Signed by only one key: refused.
    let thief = RecoveryWords::generate();
    let mut forged = KeyChange::sign(&old.identity(), &new.identity(), now_ms());
    forged.new = thief.identity().id().encode();
    assert!(matches!(node.key_change(&forged).await, Err(NodeError::BadCert)));
    // Someone else's account: refused.
    let other = KeyChange::sign(&thief.identity(), &new.identity(), now_ms());
    assert!(matches!(node.key_change(&other).await, Err(NodeError::NotPaired)));

    let change = KeyChange::sign(&old.identity(), &new.identity(), now_ms());
    node.key_change(&change).await.unwrap();
    // Again is harmless.
    node.key_change(&change).await.unwrap();

    // The same device, certified by the new key, carries on with its mail.
    let moved = new.identity().certify(&laptop_key, now_ms());
    node.authorize(&moved).await.unwrap();
    assert_eq!(node.fetch(&moved, 10).await.unwrap().len(), 1);
    // The backup that opens with the old words is gone.
    assert!(node.list_backups(&moved.identity).await.unwrap().is_empty());
    assert!(matches!(node.backup(&laptop.identity).await, Err(NodeError::NotFound)));
    // The old key is refused, even with a brand-new device.
    assert!(matches!(node.authorize(&laptop).await, Err(NodeError::NotPaired)));
    let new_device = old.identity().certify(&DeviceKey::generate(), now_ms());
    assert!(matches!(node.authorize(&new_device).await, Err(NodeError::NotPaired)));
    // Mail for the old key isn't taken any more.
    assert!(node.deposit(&Envelope::new(&old.identity().id(), b"late", now_ms()).unwrap()).await.is_err());
}
