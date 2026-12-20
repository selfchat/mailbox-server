//! Requests that arrive at the same time: each of these starts many at once
//! and checks the limits and the one-use rules still hold.

use std::collections::HashSet;

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::inbox::InboxKey;
use selfchat_proto::mailbox::{InboxRule, MailboxLimits, OwnerCommand};
use tokio::task::JoinSet;

async fn open(tweak: impl FnOnce(&mut NodeConfig)) -> (tempfile::TempDir, Node, RecoveryWords, DeviceCert) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    tweak(&mut cfg);
    let node = Node::open(cfg).await.unwrap();
    let alice = RecoveryWords::generate();
    let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
    (dir, node, alice, cert)
}

fn size_of(env: &Envelope) -> u64 {
    serde_json::to_string(env).unwrap().len() as u64
}

/// How many of `results` are Ok.
fn oks<T>(results: &[Result<T, NodeError>]) -> usize {
    results.iter().filter(|r| r.is_ok()).count()
}

/// Runs every job at once and collects what they return.
async fn all<T: Send + 'static>(jobs: Vec<impl std::future::Future<Output = T> + Send + 'static>) -> Vec<T> {
    let mut set = JoinSet::new();
    for j in jobs {
        set.spawn(j);
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        out.push(r.unwrap());
    }
    out
}

fn deposits(node: &Node, env: &Envelope, n: usize) -> Vec<impl std::future::Future<Output = Result<String, NodeError>> + Send + 'static> {
    (0..n)
        .map(|_| {
            let (node, env) = (node.clone(), env.clone());
            async move { node.deposit(&env).await }
        })
        .collect()
}

async fn hold(node: &Node, inbox: &InboxKey, limit_bytes: Option<u64>) {
    node.apply_command(&OwnerCommand::Hold { rule: InboxRule { inbox: inbox.id(), limit_bytes, keep: None } }).await.unwrap();
}

async fn bobs_inbox(node: &Node) -> InboxKey {
    InboxKey::derive(&RecoveryWords::generate().inbox_root(), &node.node_id().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposits_at_once_stay_under_an_inbox_limit() {
    let (_dir, node, _alice, _cert) = open(|_| {}).await;
    let bob = bobs_inbox(&node).await;
    let env = Envelope::for_inbox(&bob.id(), b"hello", now_ms()).unwrap();
    hold(&node, &bob, Some(size_of(&env) * 5 + 1)).await;
    let results = all(deposits(&node, &env, 40)).await;
    assert_eq!(oks(&results), 5, "room for five, however many arrive together");
    assert_eq!(node.fetch_inbox(&bob.encode(), "bob-phone", 100).await.unwrap().len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposits_at_once_stay_under_an_owners_limit() {
    let probe = Envelope::new(&RecoveryWords::generate().identity().id(), b"hello", now_ms()).unwrap();
    let (_dir, node, alice, _cert) = open(|c| c.max_mail_bytes_per_owner = size_of(&probe) * 4 + 1).await;
    let env = Envelope::new(&alice.identity().id(), b"hello", now_ms()).unwrap();
    let results = all(deposits(&node, &env, 40)).await;
    assert_eq!(oks(&results), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposits_at_once_stay_under_the_total_limit() {
    let (_dir, node, _alice, _cert) = open(|_| {}).await;
    let bob = bobs_inbox(&node).await;
    let env = Envelope::for_inbox(&bob.id(), b"hello", now_ms()).unwrap();
    hold(&node, &bob, None).await;
    let limits = MailboxLimits { total_bytes: Some(size_of(&env) * 3 + 1), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    let results = all(deposits(&node, &env, 40)).await;
    assert_eq!(oks(&results), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbox_devices_at_once_stay_at_the_limit() {
    let (_dir, node, _alice, _cert) = open(|_| {}).await;
    let bob = bobs_inbox(&node).await;
    hold(&node, &bob, None).await;
    let key = bob.encode();
    let results = all(
        (0..40)
            .map(|i| {
                let (node, key) = (node.clone(), key.clone());
                async move { node.fetch_inbox(&key, &format!("device-{i}"), 10).await }
            })
            .collect(),
    )
    .await;
    assert_eq!(oks(&results), 16, "a few devices per inbox, however they arrive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pairing_code_pairs_one_device() {
    let (_dir, node, alice, _cert) = open(|_| {}).await;
    let code = node.new_pairing_code().await.unwrap();
    let results = all(
        (0..20)
            .map(|_| {
                let (node, code) = (node.clone(), code.clone());
                let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
                async move { node.pair(&code, &cert).await }
            })
            .collect(),
    )
    .await;
    assert_eq!(oks(&results), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settings_changed_at_once_both_stick() {
    for round in 0..20u64 {
        let (_dir, node, _alice, _cert) = open(|_| {}).await;
        let limits = MailboxLimits { per_inbox_bytes: Some(1000 + round), ..Default::default() };
        let set_limits = OwnerCommand::SetLimits { limits: limits.clone() };
        let set_siblings = OwnerCommand::SetSiblings { nodes: vec!["another-server".into()] };
        let (a, b) = tokio::join!(node.apply_command(&set_limits), node.apply_command(&set_siblings));
        a.unwrap();
        b.unwrap();
        let s = node.mailbox_settings().await.unwrap();
        assert_eq!(s.limits, limits, "round {round}: limits kept");
        assert_eq!(s.siblings, vec!["another-server".to_owned()], "round {round}: siblings kept");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_at_once_each_keep_their_own_file() {
    let (_dir, node, alice, _cert) = open(|c| c.backups_kept = 20).await;
    let identity = alice.identity().id().encode();
    let results = all(
        (0..12u8)
            .map(|i| {
                let (node, identity) = (node.clone(), identity.clone());
                async move { node.put_backup(&identity, &vec![i; 1000 + i as usize]).await }
            })
            .collect(),
    )
    .await;
    assert_eq!(oks(&results), 12, "{:?}", results.iter().filter_map(|r| r.as_ref().err()).collect::<Vec<_>>());
    let listed = node.list_backups(&identity).await.unwrap();
    let dates: HashSet<i64> = listed.iter().map(|b| b.updated_at).collect();
    assert_eq!((listed.len(), dates.len()), (12, 12));
    for b in listed {
        // Each backup's file is whole, and the size it lists is its own.
        let (bytes, info) = node.read_backup_at(&identity, b.updated_at, 0, 1 << 20).await.unwrap();
        assert_eq!(bytes.len() as u64, info.size);
        assert!(bytes.iter().all(|x| *x == bytes[0]));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_part_sent_twice_is_added_once() {
    let (_dir, node, alice, cert) = open(|_| {}).await;
    let identity = alice.identity().id().encode();
    let (first, second) = (vec![1u8; 500], vec![2u8; 500]);
    node.put_backup_part(&identity, &cert.device, 0, &first, 1000).await.unwrap();
    let results = all(
        (0..6)
            .map(|_| {
                let (node, identity, device, second) = (node.clone(), identity.clone(), cert.device.clone(), second.clone());
                async move { node.put_backup_part(&identity, &device, 500, &second, 1000).await }
            })
            .collect(),
    )
    .await;
    assert_eq!(oks(&results), 1, "only one of the retries finishes it");
    let (bytes, info) = node.read_backup(&identity, 0, 1 << 20).await.unwrap();
    assert_eq!(info.size, 1000);
    assert_eq!(bytes, [first, second].concat());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_at_once_stay_under_the_owners_quota() {
    let (_dir, node, _alice, cert) = open(|c| c.max_file_bytes_per_owner = 4 * 10_000 + 1).await;
    let results = all(
        (0..20u8)
            .map(|i| {
                let (node, identity) = (node.clone(), cert.identity.clone());
                let bytes = vec![i; 10_000];
                async move {
                    let hash = blake3::hash(&bytes).to_hex().to_string();
                    node.put_blob_part(&identity, &hash, 0, &bytes, bytes.len() as u64).await
                }
            })
            .collect(),
    )
    .await;
    assert_eq!(oks(&results), 4, "{:?}", results.iter().filter_map(|r| r.as_ref().err()).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn key_packages_claimed_at_once_are_handed_out_once() {
    let (_dir, node, alice, cert) = open(|_| {}).await;
    let packages: Vec<String> = (0..10).map(|i| format!("package-{i}")).collect();
    node.put_key_packages(&cert, &packages).await.unwrap();
    let identity = alice.identity().id().encode();
    let results = all(
        (0..6)
            .map(|_| {
                let (node, identity) = (node.clone(), identity.clone());
                async move { node.claim_key_packages(&identity).await }
            })
            .collect(),
    )
    .await;
    let got: Vec<String> = results.into_iter().flat_map(|r| r.unwrap()).collect();
    assert_eq!(got.len(), 6);
    assert_eq!(got.iter().collect::<HashSet<_>>().len(), 6, "no package twice: {got:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_stored_while_an_inbox_is_released_is_not_left_behind() {
    for _ in 0..10 {
        let (_dir, node, _alice, _cert) = open(|_| {}).await;
        let bob = bobs_inbox(&node).await;
        let env = Envelope::for_inbox(&bob.id(), b"hello", now_ms()).unwrap();
        hold(&node, &bob, None).await;
        let stored = all(deposits(&node, &env, 10));
        let release_cmd = OwnerCommand::Release { inbox: bob.id() };
        let release = node.apply_command(&release_cmd);
        let (_, released) = tokio::join!(stored, release);
        released.unwrap();
        // Held again with nothing in it: nothing from before the release came back.
        hold(&node, &bob, None).await;
        assert!(node.fetch_inbox(&bob.encode(), "bob-phone", 100).await.unwrap().is_empty());
    }
}

/// The config file's limits stay over what the app sets, with no restart.
#[tokio::test]
async fn the_app_cannot_undo_the_config_files_limits() {
    let (_dir, node, _alice, _cert) = open(|_| {}).await;
    node.set_config_limits(std::sync::Arc::new(|l| MailboxLimits { total_bytes: Some(1_000), ..l.clone() }));
    let limits = MailboxLimits { total_bytes: None, per_inbox_bytes: Some(7), backups_kept: Some(5), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    let kept = node.limits().await.unwrap();
    assert_eq!(kept.total_bytes, Some(1_000), "set in the config file");
    assert_eq!((kept.per_inbox_bytes, kept.backups_kept), (Some(7), Some(5)), "the rest is the app's");
}
