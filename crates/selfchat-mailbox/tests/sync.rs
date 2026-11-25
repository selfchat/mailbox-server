//! Copies between one owner's mailbox servers, over real iroh connections.

use selfchat_mailbox::iroh_api::{id_string, IrohConfig, NodeEndpoint};
use selfchat_mailbox::{now_ms, Node, NodeConfig, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, OwnerCommand};

struct Running {
    _dir: tempfile::TempDir,
    node: Node,
    ep: NodeEndpoint,
    id: String,
}

async fn start(owner: &DeviceCert) -> Running {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    // Each mailbox has its own storage key; copies are sealed again on arrival.
    cfg.storage_key = Some(StorageKey::generate());
    let node = Node::open(cfg).await.unwrap();
    node.pair(&node.new_pairing_code().await.unwrap(), owner).await.unwrap();
    let ep = NodeEndpoint::start(node.clone(), IrohConfig { relays: false, own_relay: None, dht: false, mdns: false, localhost_only: true }).await.unwrap();
    let id = id_string(&ep.id());
    Running { _dir: dir, node, ep, id }
}

async fn siblings(a: &Running, b: &Running) {
    a.node.apply_command(&OwnerCommand::SetSiblings { nodes: vec![b.id.clone()] }).await.unwrap();
    b.node.apply_command(&OwnerCommand::SetSiblings { nodes: vec![a.id.clone()] }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_backups_and_settings_reach_every_node() {
    let alice = RecoveryWords::generate();
    let laptop = alice.identity().certify(&DeviceKey::generate(), now_ms());
    let home = start(&laptop).await;
    let vps = start(&laptop).await;
    siblings(&home, &vps).await;

    // Mail arrives at the home server while the VPS is the one Alice reaches.
    let env = Envelope::new(&alice.identity().id(), b"for alice", now_ms()).unwrap();
    let id = home.node.deposit(&env).await.unwrap();
    home.node.put_backup(&laptop.identity, b"alice's backup").await.unwrap();
    let bob = InboxKey::derive(&RecoveryWords::generate().inbox_root(), &vps.id);
    home.node.apply_command(&OwnerCommand::Hold { rule: InboxRule { inbox: bob.id(), limit_bytes: None, keep: None } }).await.unwrap();

    assert!(vps.ep.sync_with(home.ep.addr()).await.unwrap() >= 3);
    let mail = vps.node.fetch(&laptop, 10).await.unwrap();
    assert_eq!(mail.len(), 1);
    assert_eq!((mail[0].id.clone(), mail[0].envelope.clone()), (id.clone(), env));
    assert_eq!(vps.node.read_backup(&laptop.identity, 0, 100).await.unwrap().0, b"alice's backup");
    assert_eq!(vps.node.inbox_rules().await.unwrap().len(), 1, "the allow-list came too");
    // Bob's mail can now land on the VPS.
    vps.node.deposit(&Envelope::for_inbox(&bob.id(), b"for bob", now_ms()).unwrap()).await.unwrap();

    // Alice collects from the VPS; the home server learns she has it.
    vps.node.ack(&laptop, &[id]).await.unwrap();
    home.ep.sync_with(vps.ep.addr()).await.unwrap();
    assert!(home.node.fetch(&laptop, 10).await.unwrap().is_empty());
    // What each mailbox copied comes back once as an echo, changes nothing,
    // and then the mailboxes have nothing more to say to each other.
    vps.ep.sync_with(home.ep.addr()).await.unwrap();
    assert_eq!(home.ep.sync_with(vps.ep.addr()).await.unwrap(), 0);
    assert_eq!(vps.ep.sync_with(home.ep.addr()).await.unwrap(), 0, "the nodes settle");
    assert_eq!(vps.node.status_local().await.unwrap().mail_waiting, 1, "only Bob's mail is left");

    // A mailbox the owner didn't list is refused.
    let stranger = start(&RecoveryWords::generate().identity().certify(&DeviceKey::generate(), now_ms())).await;
    assert!(stranger.ep.sync_with(home.ep.addr()).await.is_err());

    // The home server dies; a new one is paired and listed, and catches up.
    let new_home = start(&laptop).await;
    siblings(&vps, &new_home).await;
    new_home.ep.sync_with(vps.ep.addr()).await.unwrap();
    assert_eq!(new_home.node.read_backup(&laptop.identity, 0, 100).await.unwrap().0, b"alice's backup");
    assert_eq!(new_home.node.inbox_rules().await.unwrap().len(), 1);
    assert_eq!(new_home.node.fetch_inbox(&bob.encode(), "bob-phone", 10).await.unwrap().len(), 1);

    for r in [home, vps, stranger, new_home] {
        r.ep.shutdown().await;
    }
}
