//! Drives the mailbox's HTTP API the way the app will.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use selfchat_mailbox::{http::router, now_ms, Node, NodeConfig};
use selfchat_proto::api::*;
use selfchat_proto::auth;
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use tower::ServiceExt;

struct Device {
    key: DeviceKey,
    cert: DeviceCert,
}

fn device(words: &RecoveryWords) -> Device {
    let key = DeviceKey::generate();
    let cert = words.identity().certify(&key, now_ms());
    Device { key, cert }
}

async fn setup() -> (tempfile::TempDir, Node, Router) {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let app = router(node.clone());
    (dir, node, app)
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    (status, res.into_body().collect().await.unwrap().to_bytes().to_vec())
}

fn json<T: serde::Serialize>(method: Method, uri: &str, body: &T) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn signed(dev: &Device, method: Method, uri: &str, body: Vec<u8>, digest: Option<&str>) -> Request<Body> {
    let digest = digest.map(str::to_owned).unwrap_or_else(|| auth::body_digest(&body));
    let h = auth::sign(&dev.key, &dev.cert, method.as_str(), uri, now_ms(), &digest);
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header(auth::HEADER_CERT, h.cert)
        .header(auth::HEADER_TIME, h.time)
        .header(auth::HEADER_SIG, h.sig)
        .body(Body::from(body))
        .unwrap()
}

/// [`signed`], for the server `server` (its id), the way apps from 0.25 sign.
fn signed_for(dev: &Device, server: &str, method: Method, uri: &str) -> Request<Body> {
    let h = auth::sign_for(&dev.key, &dev.cert, server, method.as_str(), uri, now_ms(), &auth::body_digest(&[]));
    Request::builder()
        .method(method)
        .uri(uri)
        .header(auth::HEADER_CERT, h.cert)
        .header(auth::HEADER_TIME, h.time)
        .header(auth::HEADER_SIG, h.sig)
        .header(auth::HEADER_SERVER, h.server.unwrap())
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn a_request_signed_for_another_server_is_refused() {
    let (_dir, node, app) = setup().await;
    let me = RecoveryWords::generate();
    let laptop = device(&me);
    let code = node.new_pairing_code().await.unwrap();
    let (s, _) = send(&app, json(Method::POST, "/v1/pair", &PairRequest { code, cert: laptop.cert.clone() })).await;
    assert_eq!(s, StatusCode::OK);
    let here = node.node_id().await.unwrap();
    let (s, _) = send(&app, signed_for(&laptop, &here, Method::GET, "/v1/mailbox")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send(&app, signed_for(&laptop, "another-server", Method::GET, "/v1/mailbox")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Signed the old way, for no server: still taken for now.
    let (s, _) = send(&app, signed(&laptop, Method::GET, "/v1/mailbox", vec![], None)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn pair_deposit_fetch_ack() {
    let (_dir, node, app) = setup().await;
    let me = RecoveryWords::generate();
    let laptop = device(&me);

    // Not paired yet.
    let (s, body) = send(&app, Request::get(WELL_KNOWN_PATH).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let wk: WellKnown = serde_json::from_slice(&body).unwrap();
    assert!(!wk.paired);
    assert_eq!(wk.protocol, selfchat_proto::PROTOCOL_VERSION);

    // A wrong code fails; the right one works once.
    let (s, _) = send(&app, json(Method::POST, "/v1/pair", &PairRequest { code: "NOPE-NOPE-NOPE".into(), cert: laptop.cert.clone() })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let code = node.new_pairing_code().await.unwrap();
    let pair = PairRequest { code: code.to_lowercase(), cert: laptop.cert.clone() };
    let (s, _) = send(&app, json(Method::POST, "/v1/pair", &pair)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = send(&app, json(Method::POST, "/v1/pair", &pair)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "codes are single use");

    // A friend deposits mail; mail for strangers is refused.
    let env = Envelope::new(&me.identity().id(), b"mls ciphertext", now_ms()).unwrap();
    let (s, _) = send(&app, json(Method::POST, "/v1/mailbox", &env)).await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let stranger = Envelope::new(&RecoveryWords::generate().identity().id(), b"x", now_ms()).unwrap();
    let (s, _) = send(&app, json(Method::POST, "/v1/mailbox", &stranger)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Unsigned fetch is refused; a signed one sees the mail.
    let (s, _) = send(&app, Request::get("/v1/mailbox").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, body) = send(&app, signed(&laptop, Method::GET, "/v1/mailbox", vec![], None)).await;
    assert_eq!(s, StatusCode::OK);
    let list: MailboxList = serde_json::from_slice(&body).unwrap();
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].envelope, env);

    // A second device of the same person, never paired, is accepted because
    // its certificate is signed by the owner's identity.
    let phone = device(&me);
    let (_, body) = send(&app, signed(&phone, Method::GET, "/v1/mailbox", vec![], None)).await;
    let phone_list: MailboxList = serde_json::from_slice(&body).unwrap();
    assert_eq!(phone_list.items.len(), 1);

    // Someone else's device is not.
    let other = device(&RecoveryWords::generate());
    let (s, _) = send(&app, signed(&other, Method::GET, "/v1/mailbox", vec![], None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Mail stays until every device has it.
    let ack = serde_json::to_vec(&AckRequest { ids: vec![list.items[0].id.clone()] }).unwrap();
    let (s, _) = send(&app, signed(&laptop, Method::POST, "/v1/mailbox/ack", ack.clone(), None)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, body) = send(&app, signed(&laptop, Method::GET, "/v1/mailbox", vec![], None)).await;
    assert!(serde_json::from_slice::<MailboxList>(&body).unwrap().items.is_empty());
    let (_, body) = send(&app, signed(&phone, Method::GET, "/v1/mailbox", vec![], None)).await;
    assert_eq!(serde_json::from_slice::<MailboxList>(&body).unwrap().items.len(), 1);
    send(&app, signed(&phone, Method::POST, "/v1/mailbox/ack", ack, None)).await;
    assert_eq!(node.sweep(now_ms()).await.unwrap().mail, 0, "already deleted on ack");

    // Tampered body: signature no longer matches.
    let mut req = signed(&laptop, Method::POST, "/v1/mailbox/ack", b"{\"ids\":[]}".to_vec(), None);
    *req.body_mut() = Body::from(b"{\"ids\":[\"x\"]}".to_vec());
    let (s, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn blobs_and_backups() {
    let (_dir, node, app) = setup().await;
    let me = RecoveryWords::generate();
    let laptop = device(&me);
    let code = node.new_pairing_code().await.unwrap();
    node.pair(&code, &laptop.cert).await.unwrap();

    let data = vec![7u8; 300_000];
    let hash = blake3::hash(&data).to_hex().to_string();
    let uri = format!("/v1/blobs/{hash}");

    // Wrong content for the hash is rejected.
    let (s, _) = send(&app, signed(&laptop, Method::PUT, &uri, vec![1, 2, 3], Some(auth::UNSIGNED_BODY))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(&app, signed(&laptop, Method::PUT, &uri, data.clone(), Some(auth::UNSIGNED_BODY))).await;
    assert_eq!(s, StatusCode::CREATED);

    // Anyone with the hash can fetch the ciphertext.
    let (s, body) = send(&app, Request::get(&uri).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, data);

    // Backups belong to their owner.
    let backup = b"age-encrypted backup".to_vec();
    let (s, _) = send(&app, signed(&laptop, Method::PUT, "/v1/backup", backup.clone(), None)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, body) = send(&app, signed(&laptop, Method::GET, "/v1/backup", vec![], None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, backup);

    // After 30 days the blob is swept.
    let swept = node.sweep(now_ms() + node.config().mail_ttl_ms + 1).await.unwrap();
    assert_eq!(swept.blobs, 1);
    let (s, _) = send(&app, Request::get(&uri).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
