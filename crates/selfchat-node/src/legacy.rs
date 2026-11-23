//! Moves a 0.9 data folder (plain tables and files) into sealed storage.
//! Runs once, the first time 0.11 opens the folder.

use sqlx::Row;

use crate::files::{remove_if_exists, write_sealed};
use crate::{Node, Result};

pub(crate) async fn migrate(node: &Node) -> Result<()> {
    let has_old = sqlx::query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'old_owners'")
        .fetch_optional(node.db())
        .await?
        .is_some();
    if !has_old {
        return Ok(());
    }
    let v = node.vault();
    let data = &node.config().data_dir;
    let had_data = sqlx::query("SELECT 1 FROM old_owners LIMIT 1").fetch_optional(node.db()).await?.is_some();
    let mut old_files = Vec::new();
    let mut tx = node.db().begin().await?;

    for r in sqlx::query("SELECT identity, added_at FROM old_owners").fetch_all(&mut *tx).await? {
        let identity: String = r.get(0);
        sqlx::query("INSERT INTO owners (tag, identity, added_at) VALUES (?, ?, ?)")
            .bind(node.owner_tag(&identity))
            .bind(v.seal_str(&identity))
            .bind(r.get::<i64, _>(1))
            .execute(&mut *tx)
            .await?;
    }
    for r in sqlx::query("SELECT device, identity, cert, first_seen, last_seen FROM old_devices").fetch_all(&mut *tx).await? {
        sqlx::query("INSERT INTO devices (tag, owner, cert, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)")
            .bind(node.device_tag(&r.get::<String, _>(0)))
            .bind(node.owner_tag(&r.get::<String, _>(1)))
            .bind(v.seal_str(&r.get::<String, _>(2)))
            .bind(r.get::<i64, _>(3))
            .bind(r.get::<i64, _>(4))
            .execute(&mut *tx)
            .await?;
    }
    for r in sqlx::query("SELECT id, recipient, envelope, size, received_at FROM old_mail").fetch_all(&mut *tx).await? {
        sqlx::query("INSERT INTO mail (id, slot, envelope, size, received_at) VALUES (?, ?, ?, ?, ?)")
            .bind(r.get::<String, _>(0))
            .bind(node.owner_tag(&r.get::<String, _>(1)))
            .bind(v.seal_str(&r.get::<String, _>(2)))
            .bind(r.get::<i64, _>(3))
            .bind(r.get::<i64, _>(4))
            .execute(&mut *tx)
            .await?;
    }
    for r in sqlx::query("SELECT mail_id, device FROM old_mail_acks").fetch_all(&mut *tx).await? {
        sqlx::query("INSERT OR IGNORE INTO mail_acks (mail_id, device) VALUES (?, ?)")
            .bind(r.get::<String, _>(0))
            .bind(node.device_tag(&r.get::<String, _>(1)))
            .execute(&mut *tx)
            .await?;
    }
    for r in sqlx::query("SELECT device, identity, key_package, added_at FROM old_key_packages ORDER BY seq").fetch_all(&mut *tx).await? {
        sqlx::query("INSERT INTO key_packages (device, owner, key_package, added_at) VALUES (?, ?, ?, ?)")
            .bind(node.device_tag(&r.get::<String, _>(0)))
            .bind(node.owner_tag(&r.get::<String, _>(1)))
            .bind(v.seal_str(&r.get::<String, _>(2)))
            .bind(r.get::<i64, _>(3))
            .execute(&mut *tx)
            .await?;
    }
    for r in sqlx::query("SELECT hash, owner, size, stored_at, expires_at FROM old_blobs").fetch_all(&mut *tx).await? {
        let hash: String = r.get(0);
        let old = data.join("blobs").join(&hash[..2]).join(&hash);
        let Ok(bytes) = tokio::fs::read(&old).await else { continue };
        let tag = v.tag("blob", &hash);
        let new = node.blob_path(&tag);
        tokio::fs::create_dir_all(new.parent().expect("has parent")).await?;
        write_sealed(v, &new, &bytes).await?;
        sqlx::query("INSERT INTO blobs (tag, owner, size, stored_at, expires_at) VALUES (?, ?, ?, ?, ?)")
            .bind(&tag)
            .bind(node.owner_tag(&r.get::<String, _>(1)))
            .bind(r.get::<i64, _>(2))
            .bind(r.get::<i64, _>(3))
            .bind(r.get::<i64, _>(4))
            .execute(&mut *tx)
            .await?;
        old_files.push(old);
    }
    for r in sqlx::query("SELECT identity, size, updated_at FROM old_backups").fetch_all(&mut *tx).await? {
        let identity: String = r.get(0);
        let old = data.join("backups").join(format!("{identity}.backup"));
        let Ok(bytes) = tokio::fs::read(&old).await else { continue };
        let owner = node.owner_tag(&identity);
        let at: i64 = r.get(2);
        write_sealed(v, &node.backup_path(&owner, at), &bytes).await?;
        sqlx::query("INSERT INTO backups (owner, updated_at, size) VALUES (?, ?, ?)")
            .bind(&owner)
            .bind(at)
            .bind(r.get::<i64, _>(1))
            .execute(&mut *tx)
            .await?;
        old_files.push(old);
    }
    // Whole statements, so every query is fixed text.
    for sql in [
        "DROP TABLE old_mail_acks",
        "DROP TABLE old_mail",
        "DROP TABLE old_key_packages",
        "DROP TABLE old_devices",
        "DROP TABLE old_backups",
        "DROP TABLE old_blobs",
        "DROP TABLE old_owners",
    ] {
        sqlx::query(sql).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    // Only now that the sealed copies are committed.
    for f in old_files {
        remove_if_exists(&f).await?;
    }
    // Uploads in progress were named after identities and hashes.
    let _ = tokio::fs::remove_dir_all(data.join("uploads")).await;
    // Old plain pages would linger in free space and the WAL otherwise.
    sqlx::query("VACUUM").execute(node.db()).await?;
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(node.db()).await?;
    if had_data {
        tracing::info!("moved this data folder to sealed storage");
    }
    Ok(())
}
