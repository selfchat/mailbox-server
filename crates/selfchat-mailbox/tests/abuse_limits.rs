//! Limits on what anyone may do without being an owner.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use selfchat_mailbox::limits::RateLimits;
use selfchat_mailbox::{http::router, now_ms, Node, NodeConfig, NodeError};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceKey, RecoveryWords};
use selfchat_proto::mailbox::{MailboxLimits, OwnerCommand};
use tower::ServiceExt;

async fn paired_node(rates: RateLimits) -> (tempfile::TempDir, Node, RecoveryWords) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = NodeConfig::new(dir.path());
    cfg.rate_limits = rates;
    let node = Node::open(cfg).await.unwrap();
    let alice = RecoveryWords::generate();
    let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
    (dir, node, alice)
}

#[tokio::test]
async fn deposits_are_rate_limited_per_sender() {
    let (_dir, node, alice) = paired_node(RateLimits { deposits_per_minute: 10, ..Default::default() }).await;
    let app = router(node);
    let env = Envelope::new(&alice.identity().id(), b"x", now_ms()).unwrap();
    let deposit = |from: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/mailbox")
            .header("content-type", "application/json")
            // As served by selfchat-server behind a proxy on the same machine.
            .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))))
            .header("x-forwarded-for", from)
            .body(Body::from(serde_json::to_vec(&env).unwrap()))
            .unwrap()
    };
    let mut statuses = Vec::new();
    for _ in 0..7 {
        statuses.push(app.clone().oneshot(deposit("203.0.113.7")).await.unwrap().status());
    }
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::ACCEPTED).count(), 5, "{statuses:?}");
    assert_eq!(statuses[6], StatusCode::TOO_MANY_REQUESTS);
    // Someone else isn't held up.
    assert_eq!(app.clone().oneshot(deposit("198.51.100.2")).await.unwrap().status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn deposits_can_be_limited_to_chosen_devices() {
    let (_dir, node, alice) = paired_node(RateLimits::default()).await;
    let env = Envelope::new(&alice.identity().id(), b"x", now_ms()).unwrap();
    // Anyone, by default.
    node.deposit_from(&env, Some("any-device")).await.unwrap();
    node.deposit_from(&env, None).await.unwrap();

    let limits = MailboxLimits { only_from: vec!["bobs-phone".into()], ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    node.deposit_from(&env, Some("bobs-phone")).await.unwrap();
    assert!(matches!(node.deposit_from(&env, Some("someone-else")).await, Err(NodeError::NotAllowed)));
    assert!(matches!(node.deposit_from(&env, None).await, Err(NodeError::NotAllowed)), "HTTP names no device");
}
