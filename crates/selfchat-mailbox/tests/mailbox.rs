use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceKey, RecoveryWords};

#[tokio::test]
async fn quota_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.max_mail_bytes_per_owner = 2_000;
    let node = Node::open(cfg).await.unwrap();
    let me = RecoveryWords::generate();
    let cert = me.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();

    let env = Envelope::new(&me.identity().id(), &[0u8; 600], now_ms()).unwrap();
    node.deposit(&env).await.unwrap();
    node.deposit(&env).await.unwrap();
    assert!(matches!(node.deposit(&env).await, Err(NodeError::Full)));

    // Uncollected mail goes after 30 days.
    let later = now_ms() + node.config().mail_ttl_ms + 1;
    assert_eq!(node.sweep(later).await.unwrap().mail, 2);
    assert!(node.fetch(&cert, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn expired_pairing_code_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.pairing_ttl_ms = -1;
    let node = Node::open(cfg).await.unwrap();
    let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
    let code = node.new_pairing_code().await.unwrap();
    assert!(matches!(node.pair(&code, &cert).await, Err(NodeError::BadPairingCode)));
}
