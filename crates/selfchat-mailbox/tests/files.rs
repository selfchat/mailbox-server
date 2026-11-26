//! Files and backups: ranges, clean-up once everyone has a file, keep-for,
//! and the last few backups.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use selfchat_mailbox::{http::router, now_ms, Node, NodeConfig, NodeError};
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::mailbox::{Keep, MailboxLimits, OwnerCommand};
use tower::ServiceExt;

async fn setup() -> (tempfile::TempDir, Node, DeviceCert) {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();
    (dir, node, cert)
}

async fn store(node: &Node, cert: &DeviceCert, file: &[u8]) -> String {
    let hash = blake3::hash(file).to_hex().to_string();
    node.put_blob_part(&cert.identity, &hash, 0, file, file.len() as u64).await.unwrap();
    hash
}

#[tokio::test]
async fn http_ranges() {
    let (_dir, node, cert) = setup().await;
    let file: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let hash = store(&node, &cert, &file).await;
    let app = router(node);
    let get = |range: Option<&str>| {
        let mut req = Request::get(format!("/v1/blobs/{hash}"));
        if let Some(r) = range {
            req = req.header(header::RANGE, r);
        }
        let app = app.clone();
        async move {
            let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
            let status = res.status();
            let range = res.headers().get(header::CONTENT_RANGE).map(|v| v.to_str().unwrap().to_owned());
            (status, range, res.into_body().collect().await.unwrap().to_bytes().to_vec())
        }
    };
    let (s, _, body) = get(None).await;
    assert_eq!((s, body.len()), (StatusCode::OK, file.len()));
    let (s, r, body) = get(Some("bytes=1000-1999")).await;
    assert_eq!(s, StatusCode::PARTIAL_CONTENT);
    assert_eq!(r.as_deref(), Some("bytes 1000-1999/100000"));
    assert_eq!(body, &file[1000..2000]);
    let (_, _, body) = get(Some("bytes=99990-")).await;
    assert_eq!(body, &file[99_990..]);
    let (_, _, body) = get(Some("bytes=-10")).await;
    assert_eq!(body, &file[99_990..]);
    let (s, r, _) = get(Some("bytes=200000-")).await;
    assert_eq!((s, r.as_deref()), (StatusCode::RANGE_NOT_SATISFIABLE, Some("bytes */100000")));
}

#[tokio::test]
async fn files_go_once_every_recipient_has_them() {
    let (_dir, node, cert) = setup().await;
    let hash = store(&node, &cert, b"a photo for Bob's two devices").await;
    node.apply_command(&OwnerCommand::FileRecipients { id: hash.clone(), devices: 2 }).await.unwrap();
    node.blob_read_done(&hash, "bobs-phone").await.unwrap();
    node.blob_read_done(&hash, "bobs-phone").await.unwrap();
    assert!(node.blob(&hash).await.is_ok(), "one device twice is still one");
    node.blob_read_done(&hash, "bobs-laptop").await.unwrap();
    assert!(matches!(node.blob(&hash).await, Err(NodeError::NotFound)));

    // A whole download over HTTP counts too.
    let hash = store(&node, &cert, b"a file for one device").await;
    node.apply_command(&OwnerCommand::FileRecipients { id: hash.clone(), devices: 1 }).await.unwrap();
    let app = router(node.clone());
    let res = app.oneshot(Request::get(format!("/v1/blobs/{hash}")).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), b"a file for one device");
    assert!(node.blob(&hash).await.is_err());

    // Or the owner drops it.
    let hash = store(&node, &cert, b"oops").await;
    node.apply_command(&OwnerCommand::DropFile { id: hash.clone() }).await.unwrap();
    assert!(node.blob(&hash).await.is_err());
}

#[tokio::test]
async fn files_kept_forever_when_the_owner_says() {
    let (_dir, node, cert) = setup().await;
    let limits = MailboxLimits { file_keep: Keep::Forever, ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    let hash = store(&node, &cert, b"keep me").await;
    node.sweep(now_ms() + 3650 * 24 * 60 * 60 * 1000).await.unwrap();
    assert!(node.blob(&hash).await.is_ok());

    let limits = MailboxLimits { file_keep: Keep::Days(2), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    let short = store(&node, &cert, b"two days").await;
    node.sweep(now_ms() + 3 * 24 * 60 * 60 * 1000).await.unwrap();
    assert!(node.blob(&short).await.is_err());
    assert!(node.blob(&hash).await.is_ok(), "set when it was stored");
}

#[tokio::test]
async fn keeps_the_last_three_backups() {
    let (_dir, node, cert) = setup().await;
    for i in 0..4u8 {
        node.put_backup(&cert.identity, &[i; 10]).await.unwrap();
    }
    let kept = node.list_backups(&cert.identity).await.unwrap();
    assert_eq!(kept.len(), 3);
    assert!(kept.windows(2).all(|w| w[0].updated_at > w[1].updated_at), "newest first");
    assert_eq!(node.read_backup(&cert.identity, 0, 100).await.unwrap().0, vec![3; 10]);
    let oldest = kept.last().unwrap().updated_at;
    assert_eq!(node.read_backup_at(&cert.identity, oldest, 0, 100).await.unwrap().0, vec![1; 10]);
    assert_eq!(node.status_local().await.unwrap().backups, 3);
}

#[tokio::test]
async fn keeps_as_many_backups_as_the_owner_chooses() {
    let (_dir, node, cert) = setup().await;
    let limits = MailboxLimits { backups_kept: Some(5), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    for i in 0..7u8 {
        node.put_backup(&cert.identity, &[i; 10]).await.unwrap();
    }
    assert_eq!(node.list_backups(&cert.identity).await.unwrap().len(), 5);

    // Fewer takes effect straight away, keeping the newest.
    let limits = MailboxLimits { backups_kept: Some(2), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    assert_eq!(node.list_backups(&cert.identity).await.unwrap().len(), 2);
    assert_eq!(node.read_backup(&cert.identity, 0, 100).await.unwrap().0, vec![6; 10]);

    // Out of range is held to 1..=30; 0 still keeps one.
    let limits = MailboxLimits { backups_kept: Some(0), ..Default::default() };
    node.apply_command(&OwnerCommand::SetLimits { limits }).await.unwrap();
    assert_eq!(node.list_backups(&cert.identity).await.unwrap().len(), 1);
}
