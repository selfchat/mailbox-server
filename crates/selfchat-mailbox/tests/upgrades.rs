//! Mailbox servers already running get every database change by themselves,
//! when they start with a new version.

use std::path::Path;

use selfchat_mailbox::{Node, NodeConfig, StorageKey};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;

async fn db(dir: &Path) -> SqlitePool {
    let opts = SqliteConnectOptions::new().filename(dir.join("node.db")).create_if_missing(true);
    SqlitePoolOptions::new().max_connections(1).connect_with(opts).await.unwrap()
}

async fn schema(dir: &Path) -> Vec<(String, Option<String>)> {
    let db = db(dir).await;
    let found = sqlx::query_as("SELECT name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name")
        .fetch_all(&db)
        .await
        .unwrap();
    db.close().await;
    found
}

async fn start(dir: &Path) {
    let mut cfg = NodeConfig::new(dir);
    cfg.storage_key = Some(StorageKey::generate());
    drop(Node::open(cfg).await.unwrap());
}

#[tokio::test]
async fn every_past_version_upgrades_to_the_whole_schema() {
    let new = tempfile::tempdir().unwrap();
    start(new.path()).await;
    let whole = schema(new.path()).await;
    assert!(whole.iter().any(|(name, _)| name == "locked_words"));

    let newest = sqlx::migrate!("../../migrations/sqlite").migrations.iter().map(|m| m.version).max().unwrap();
    for version in 1..newest {
        let old = tempfile::tempdir().unwrap();
        let pool = db(old.path()).await;
        let mut m = sqlx::migrate!("../../migrations/sqlite");
        m.migrations = m.migrations.iter().filter(|m| m.version <= version).cloned().collect::<Vec<_>>().into();
        m.run(&pool).await.unwrap();
        pool.close().await;
        start(old.path()).await;
        assert_eq!(schema(old.path()).await, whole, "from version {version}");
    }
}
