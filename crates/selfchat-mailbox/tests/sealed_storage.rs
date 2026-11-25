//! What a mailbox keeps on disk is sealed with its storage key.

use std::path::Path;

use selfchat_mailbox::{now_ms, Node, NodeConfig, NodeError, StorageKey};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceKey, RecoveryWords};

fn config(dir: &Path, key: &StorageKey) -> NodeConfig {
    let mut cfg = NodeConfig::new(dir);
    cfg.storage_key = Some(key.clone());
    cfg
}

/// Every byte under `dir`, file by file.
fn all_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(all_files(&path));
        } else {
            out.push((path.display().to_string(), std::fs::read(&path).unwrap()));
        }
    }
    out
}

fn assert_absent(dir: &Path, needles: &[&[u8]]) {
    for (name, bytes) in all_files(dir) {
        assert!(!name.contains("Alice"), "{name}");
        for n in needles {
            assert!(!bytes.windows(n.len()).any(|w| w == *n), "{} found in {name}", String::from_utf8_lossy(n));
        }
    }
}

#[tokio::test]
async fn nothing_identifying_on_disk_and_the_key_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let key = StorageKey::generate();
    let node = Node::open(config(dir.path(), &key)).await.unwrap();
    let alice = RecoveryWords::generate();
    let laptop = DeviceKey::generate();
    let cert = alice.identity().certify(&laptop, now_ms());
    node.pair(&node.new_pairing_code().await.unwrap(), &cert).await.unwrap();

    let marker = b"MARKER-message-from-Bob-to-Alice";
    let env = Envelope::new(&alice.identity().id(), marker, now_ms()).unwrap();
    node.deposit(&env).await.unwrap();
    node.put_key_packages(&cert, &["MARKER-key-package".into()]).await.unwrap();
    let file = b"MARKER-file-contents".repeat(100);
    let hash = blake3::hash(&file).to_hex().to_string();
    node.put_blob_part(&cert.identity, &hash, 0, &file, file.len() as u64).await.unwrap();
    node.put_backup(&cert.identity, b"MARKER-backup").await.unwrap();

    let identity = cert.identity.clone();
    let device = cert.device.clone();
    let ciphertext_b64 = env.ciphertext.clone();
    let needles: Vec<&[u8]> = vec![
        identity.as_bytes(),
        device.as_bytes(),
        hash.as_bytes(),
        marker,
        ciphertext_b64.as_bytes(),
        b"MARKER-key-package",
        b"MARKER-file",
        b"MARKER-backup",
    ];
    assert_absent(dir.path(), &needles);
    // The mailbox itself still reads it all back.
    assert_eq!(node.fetch(&cert, 10).await.unwrap()[0].envelope, env);
    assert_eq!(node.read_blob(&hash, 0, 1 << 20).await.unwrap().0, file);
    assert_eq!(node.read_backup(&cert.identity, 0, 100).await.unwrap().0, b"MARKER-backup");
    drop(node);

    // Another key, or none, can't open it; the right key can.
    let wrong = Node::open(config(dir.path(), &StorageKey::generate())).await;
    assert!(matches!(wrong, Err(NodeError::WrongKey)));
    assert!(matches!(Node::open(NodeConfig::new(dir.path())).await, Err(NodeError::WrongKey)));
    let again = Node::open(config(dir.path(), &key)).await.unwrap();
    assert_eq!(again.claim_key_packages(&cert.identity).await.unwrap(), vec!["MARKER-key-package".to_string()]);
}

#[tokio::test]
async fn a_0_9_data_folder_moves_to_sealed_storage() {
    let dir = tempfile::tempdir().unwrap();
    let alice = RecoveryWords::generate();
    let cert = alice.identity().certify(&DeviceKey::generate(), now_ms());
    let env = Envelope::new(&alice.identity().id(), b"MARKER-old-mail", now_ms()).unwrap();
    let file = b"MARKER-old-file".to_vec();
    let hash = blake3::hash(&file).to_hex().to_string();

    // Lay down a 0.9 folder: its two migrations, plain rows and files.
    {
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
        let opts = SqliteConnectOptions::new().filename(dir.path().join("node.db")).create_if_missing(true);
        let db = SqlitePoolOptions::new().connect_with(opts).await.unwrap();
        let mut m = sqlx::migrate!("../../migrations/sqlite");
        m.migrations = m.migrations.iter().filter(|m| m.version <= 2).cloned().collect::<Vec<_>>().into();
        m.run(&db).await.unwrap();
        let now = now_ms();
        let json = serde_json::to_string(&env).unwrap();
        sqlx::query("INSERT INTO owners VALUES (?, ?)").bind(&cert.identity).bind(now).execute(&db).await.unwrap();
        sqlx::query("INSERT INTO devices VALUES (?, ?, ?, ?, ?)")
            .bind(&cert.device)
            .bind(&cert.identity)
            .bind(serde_json::to_string(&cert).unwrap())
            .bind(now)
            .bind(now)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO mail VALUES ('m1', ?, ?, ?, ?)").bind(&cert.identity).bind(&json).bind(json.len() as i64).bind(now).execute(&db).await.unwrap();
        sqlx::query("INSERT INTO blobs VALUES (?, ?, ?, ?, ?)").bind(&hash).bind(&cert.identity).bind(file.len() as i64).bind(now).bind(now + 1_000_000).execute(&db).await.unwrap();
        sqlx::query("INSERT INTO backups VALUES (?, 13, ?)").bind(&cert.identity).bind(now).execute(&db).await.unwrap();
        db.close().await;
        std::fs::create_dir_all(dir.path().join("blobs").join(&hash[..2])).unwrap();
        std::fs::write(dir.path().join("blobs").join(&hash[..2]).join(&hash), &file).unwrap();
        std::fs::create_dir_all(dir.path().join("backups")).unwrap();
        std::fs::write(dir.path().join("backups").join(format!("{}.backup", cert.identity)), b"MARKER-old-ba").unwrap();
    }

    let node = Node::open(config(dir.path(), &StorageKey::generate())).await.unwrap();
    let mail = node.fetch(&cert, 10).await.unwrap();
    assert_eq!(mail.len(), 1);
    assert_eq!(mail[0].envelope, env);
    assert_eq!(node.read_blob(&hash, 0, 100).await.unwrap().0, file);
    assert_eq!(node.read_backup(&cert.identity, 0, 100).await.unwrap().0, b"MARKER-old-ba");
    node.authorize(&cert).await.unwrap();
    let needles: Vec<&[u8]> = vec![cert.identity.as_bytes(), cert.device.as_bytes(), hash.as_bytes(), b"MARKER-old"];
    assert_absent(dir.path(), &needles);
}
