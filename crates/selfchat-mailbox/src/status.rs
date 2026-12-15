//! What a mailbox is doing, without reading logs: `selfchat-server status`,
//! `GET /v1/status`, and the app's Mailbox settings. And forgetting a device.

use std::path::Path;

use selfchat_proto::api::{DeviceStatus, NodeStatus};
use selfchat_proto::identity::DeviceCert;
use sqlx::Row;

use crate::{Node, NodeError, Result};

impl Node {
    /// The mailbox's numbers, listing every owner's devices. For the server's
    /// own CLI.
    pub async fn status_local(&self) -> Result<NodeStatus> {
        self.status_for(None).await
    }

    /// The mailbox's numbers, listing only this owner's devices.
    pub async fn status(&self, cert: &DeviceCert) -> Result<NodeStatus> {
        let identity = self.authorize(cert).await?;
        self.status_for(Some(&self.owner_tag(&identity))).await
    }

    async fn status_for(&self, owner: Option<&str>) -> Result<NodeStatus> {
        let rows = sqlx::query(
            "SELECT d.tag, d.owner, d.cert, d.first_seen, d.last_seen,
                    (SELECT COUNT(*) FROM mail m WHERE m.slot = d.owner
                       AND NOT EXISTS (SELECT 1 FROM mail_acks a WHERE a.mail_id = m.id AND a.device = d.tag))
             FROM devices d WHERE ?1 IS NULL OR d.owner = ?1 ORDER BY d.first_seen",
        )
        .bind(owner)
        .fetch_all(self.db())
        .await?;
        let mut devices = Vec::new();
        for r in rows {
            let cert: DeviceCert = self.vault().open_json(&r.get::<Vec<u8>, _>(2))?;
            devices.push(DeviceStatus {
                device: cert.device,
                identity: cert.identity,
                first_seen: r.get(3),
                last_seen: r.get(4),
                waiting: r.get::<i64, _>(5) as u64,
            });
        }
        // An owner sees only their own use: their mail and the inboxes they
        // hold mail for, their files and their backups. The CLI sees it all.
        let count = |sql: &'static str, owner: Option<String>| async move {
            let r = sqlx::query(sql).bind(owner).fetch_one(self.db()).await?;
            Ok::<_, NodeError>((r.get::<i64, _>(0) as u64, r.get::<i64, _>(1) as u64))
        };
        let (mut mail_waiting, mut mail_bytes) =
            count("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM mail WHERE ?1 IS NULL OR slot = ?1", owner.map(str::to_owned)).await?;
        if let Some(owner) = owner {
            for slot in self.inbox_slots_of(owner).await? {
                let (n, b) = count("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM mail WHERE slot = ?1", Some(slot)).await?;
                mail_waiting += n;
                mail_bytes += b;
            }
        }
        let (files, file_bytes) =
            count("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE ?1 IS NULL OR owner = ?1", owner.map(str::to_owned)).await?;
        let (backups, backup_bytes) =
            count("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM backups WHERE ?1 IS NULL OR owner = ?1", owner.map(str::to_owned)).await?;
        // People on an open server see their own room, not the server's disk.
        let room = owner.and(self.open_sign_up()).map(|o| o.room_bytes);
        let (disk_used, disk_free) = match room {
            Some(room) => {
                let used = mail_bytes + file_bytes + backup_bytes;
                (used, Some(room.saturating_sub(used)))
            }
            None => {
                let dir = self.config().data_dir.clone();
                (tokio::task::spawn_blocking(move || folder_size(&dir)).await.unwrap_or(0), disk_free(&self.config().data_dir))
            }
        };
        Ok(NodeStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            node_id: self.node_id().await.ok(),
            devices,
            mail_waiting,
            mail_bytes,
            files,
            file_bytes,
            backups,
            backup_bytes,
            disk_used,
            disk_free,
            name: self.name().await?,
            gifs: self.has_gifs(),
            gifs_for_friends: self.has_gifs() && self.shares_gifs(),
            started_at: Some(self.started_at()),
        })
    }

    /// Forgets one of the owners' devices, by its id or the start of it
    /// (at least 6 characters, matching one device). It's refused from now
    /// on, though the owner's identity certified it, until it pairs again
    /// with a code; its key packages are dropped, and mail no longer waits
    /// for it. Returns the full id.
    pub async fn unpair(&self, device: &str) -> Result<String> {
        self.unpair_for(None, device).await
    }

    /// [`Self::unpair`], among `owner`'s (a tag's) devices only, or every
    /// owner's with None.
    pub(crate) async fn unpair_for(&self, owner: Option<&str>, device: &str) -> Result<String> {
        if device.len() < 6 {
            return Err(NodeError::NotFound);
        }
        let all = self.status_for(owner).await?.devices;
        let mut matches = all.iter().filter(|d| d.device.starts_with(device));
        let (Some(found), None) = (matches.next(), matches.next()) else {
            return Err(NodeError::NotFound);
        };
        let tag = self.device_tag(&found.device);
        let owner = self.owner_tag(&found.identity);
        let mut tx = self.db().begin().await?;
        sqlx::query("DELETE FROM wake_targets WHERE device = ?").bind(&tag).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM devices WHERE tag = ?").bind(&tag).execute(&mut *tx).await?;
        sqlx::query("INSERT OR REPLACE INTO revoked_devices (tag, revoked_at) VALUES (?, ?)")
            .bind(&tag)
            .bind(crate::now_ms())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM mail_acks WHERE device = ?").bind(&tag).execute(&mut *tx).await?;
        // Mail that was only waiting for this device has nobody left to wait for.
        sqlx::query(
            "DELETE FROM mail WHERE slot = ?1 AND
               (SELECT COUNT(*) FROM devices d WHERE d.owner = ?1) > 0 AND
               (SELECT COUNT(*) FROM mail_acks a WHERE a.mail_id = mail.id) >=
               (SELECT COUNT(*) FROM devices d WHERE d.owner = ?1)",
        )
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!("forgot a device");
        Ok(found.device.clone())
    }
}

/// Bytes in a folder and everything under it.
fn folder_size(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else { return 0 };
    entries
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => folder_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

#[cfg(feature = "disk-space")]
fn disk_free(dir: &Path) -> Option<u64> {
    fs4::available_space(dir).ok()
}

#[cfg(not(feature = "disk-space"))]
fn disk_free(_: &Path) -> Option<u64> {
    None
}
