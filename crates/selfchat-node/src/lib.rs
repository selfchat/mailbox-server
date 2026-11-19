//! selfchat-node: the personal node engine.
//!
//! A personal node is an always-on machine that holds one person's
//! encrypted mail, media and backups. It never holds a key that can open
//! them. The same code runs inside the desktop app ("Use this PC as my
//! personal node") and in the `selfchat-server` binary.
//!
//! Built so far (phase 1): pairing by one-time code, the mailbox with
//! per-device delivery and 30-day expiry, content-addressed blobs for
//! media, and the owner's latest encrypted backup. Still to come: iroh
//! transport and the built-in iroh-relay, node-to-node copies between a
//! person's nodes, and scheduled backups to OpenDAL destinations.

#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "iroh")]
pub mod iroh_api;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::Rng;
use selfchat_proto::api::{BackupInfo, MailboxItem};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::DeviceCert;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use tokio::io::AsyncWriteExt;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("Not found.")]
    NotFound,
    #[error("This device isn't paired with this personal node.")]
    NotPaired,
    #[error("This device's certificate isn't valid.")]
    BadCert,
    #[error("This personal node doesn't hold messages for that person.")]
    UnknownRecipient,
    #[error("That pairing code is wrong or has expired. Make a new one with `selfchat-server pair`.")]
    BadPairingCode,
    #[error("This personal node is full for this person. Messages arrive again once space frees up.")]
    Full,
    #[error("This file is larger than this personal node allows.")]
    TooLarge,
    #[error("The file didn't match its hash, so it was rejected.")]
    HashMismatch,
    /// A part arrived out of order; the node has this many bytes.
    #[error("Send the upload from byte {0}.")]
    BadUpload(u64),
    #[error("This personal node can't do that yet. Update it to the latest version.")]
    Unsupported,
    #[error("{0}")]
    Proto(#[from] selfchat_proto::Error),
    #[error("Database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("Database migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("File error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, NodeError>;

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    /// Mail and blobs are deleted after this long even if not collected.
    pub mail_ttl_ms: i64,
    /// Largest single file, set by the owner. 2 GB by default.
    pub max_blob_bytes: u64,
    /// Mail held per person before new mail is refused.
    pub max_mail_bytes_per_owner: u64,
    pub max_backup_bytes: u64,
    /// How long a pairing code stays valid.
    pub pairing_ttl_ms: i64,
}

impl NodeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            mail_ttl_ms: 30 * DAY_MS,
            max_blob_bytes: 2 * 1024 * 1024 * 1024,
            max_mail_bytes_per_owner: 512 * 1024 * 1024,
            max_backup_bytes: 4 * 1024 * 1024 * 1024,
            pairing_ttl_ms: 15 * 60 * 1000,
        }
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// What a sweep removed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub mail: u64,
    pub blobs: u64,
}

#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

struct Inner {
    db: SqlitePool,
    cfg: NodeConfig,
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Node {
    pub async fn open(cfg: NodeConfig) -> Result<Self> {
        tokio::fs::create_dir_all(cfg.data_dir.join("blobs")).await?;
        tokio::fs::create_dir_all(cfg.data_dir.join("backups")).await?;
        let opts = SqliteConnectOptions::new()
            .filename(cfg.data_dir.join("node.db"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let db = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
        sqlx::migrate!("../../migrations/sqlite").run(&db).await?;
        Ok(Self {
            inner: Arc::new(Inner { db, cfg }),
        })
    }

    pub fn config(&self) -> &NodeConfig {
        &self.inner.cfg
    }

    fn db(&self) -> &SqlitePool {
        &self.inner.db
    }

    // Pairing ----------------------------------------------------------------

    /// Makes a one-time code, like `K7QM-4XTP-9HRW`.
    pub async fn new_pairing_code(&self) -> Result<String> {
        const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        // Made before the await: the thread's RNG can't cross it, and the
        // future must be Send so the desktop app can run the node.
        let code = {
            let mut rng = rand::thread_rng();
            (0..3)
                .map(|_| (0..4).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char).collect::<String>())
                .collect::<Vec<_>>()
                .join("-")
        };
        sqlx::query("INSERT INTO pairing_codes (code, expires_at) VALUES (?, ?)")
            .bind(&code)
            .bind(now_ms() + self.inner.cfg.pairing_ttl_ms)
            .execute(self.db())
            .await?;
        Ok(code)
    }

    /// Pairs a device using a one-time code. Its identity becomes an owner.
    pub async fn pair(&self, code: &str, cert: &DeviceCert) -> Result<String> {
        if !cert.verify() {
            return Err(NodeError::BadCert);
        }
        let now = now_ms();
        let code = code.trim().to_ascii_uppercase();
        let mut tx = self.db().begin().await?;
        let used = sqlx::query(
            "UPDATE pairing_codes SET used_at = ? WHERE code = ? AND used_at IS NULL AND expires_at > ?",
        )
        .bind(now)
        .bind(&code)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if used.rows_affected() != 1 {
            return Err(NodeError::BadPairingCode);
        }
        sqlx::query("INSERT OR IGNORE INTO owners (identity, added_at) VALUES (?, ?)")
            .bind(&cert.identity)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        upsert_device(&mut tx, cert, now).await?;
        tx.commit().await?;
        tracing::info!(identity = %cert.identity, "paired a device");
        Ok(cert.identity.clone())
    }

    pub async fn is_paired(&self) -> Result<bool> {
        Ok(sqlx::query("SELECT 1 FROM owners LIMIT 1").fetch_optional(self.db()).await?.is_some())
    }

    /// Accepts a verified device certificate if its identity is an owner,
    /// registering devices the owner adds later. Returns the identity.
    pub async fn authorize(&self, cert: &DeviceCert) -> Result<String> {
        let owner = sqlx::query("SELECT 1 FROM owners WHERE identity = ?")
            .bind(&cert.identity)
            .fetch_optional(self.db())
            .await?;
        if owner.is_none() {
            return Err(NodeError::NotPaired);
        }
        let mut conn = self.db().acquire().await?;
        upsert_device(&mut conn, cert, now_ms()).await?;
        Ok(cert.identity.clone())
    }

    // Key packages -----------------------------------------------------------

    /// Replaces this device's stock of key packages.
    pub async fn put_key_packages(&self, cert: &DeviceCert, key_packages: &[String]) -> Result<()> {
        self.authorize(cert).await?;
        if key_packages.len() > selfchat_proto::node::KEY_PACKAGE_STOCK * 2 || key_packages.iter().any(|k| k.len() > 8 * 1024) {
            return Err(NodeError::TooLarge);
        }
        let mut tx = self.db().begin().await?;
        sqlx::query("DELETE FROM key_packages WHERE device = ?")
            .bind(&cert.device)
            .execute(&mut *tx)
            .await?;
        for kp in key_packages {
            sqlx::query("INSERT INTO key_packages (device, identity, key_package, added_at) VALUES (?, ?, ?, ?)")
                .bind(&cert.device)
                .bind(&cert.identity)
                .bind(kp)
                .bind(now_ms())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Hands out one key package per device of `identity`, each only once.
    pub async fn claim_key_packages(&self, identity: &str) -> Result<Vec<String>> {
        let mut tx = self.db().begin().await?;
        let rows = sqlx::query(
            "SELECT k.seq, k.key_package FROM key_packages k
             WHERE k.identity = ? AND k.seq = (SELECT MIN(seq) FROM key_packages WHERE device = k.device)",
        )
        .bind(identity)
        .fetch_all(&mut *tx)
        .await?;
        let mut out = Vec::new();
        for r in rows {
            sqlx::query("DELETE FROM key_packages WHERE seq = ?")
                .bind(r.get::<i64, _>(0))
                .execute(&mut *tx)
                .await?;
            out.push(r.get(1));
        }
        tx.commit().await?;
        Ok(out)
    }

    /// How many key packages a device has left here.
    pub async fn key_package_count(&self, device: &str) -> Result<u32> {
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM key_packages WHERE device = ?")
            .bind(device)
            .fetch_one(self.db())
            .await?
            .get(0);
        Ok(n as u32)
    }

    // Shared facts -----------------------------------------------------------

    pub async fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query("INSERT INTO node_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value)
            .execute(self.db())
            .await?;
        Ok(())
    }

    pub async fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(sqlx::query("SELECT value FROM node_meta WHERE key = ?")
            .bind(key)
            .fetch_optional(self.db())
            .await?
            .map(|r| r.get(0)))
    }

    /// This node's own iroh key, made on first use and kept in its data folder.
    pub async fn node_secret(&self) -> Result<[u8; 32]> {
        let path = self.inner.cfg.data_dir.join("node.key");
        match tokio::fs::read(&path).await {
            Ok(bytes) if bytes.len() == 32 => Ok(bytes.try_into().expect("32 bytes")),
            Ok(_) => Err(NodeError::Io(std::io::Error::other("node.key is damaged"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key: [u8; 32] = rand::random();
                tokio::fs::write(&path, key).await?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    // Mailbox ------------------------------------------------------------------

    /// Stores mail for one of this node's owners. Anyone may deposit; the
    /// envelope does not say who sent it.
    pub async fn deposit(&self, env: &Envelope) -> Result<String> {
        let to = match env.validate()? {
            selfchat_proto::envelope::Recipient::Identity(id) => id.encode(),
            selfchat_proto::envelope::Recipient::Inbox(_) => return Err(NodeError::Unsupported),
        };
        let owner = sqlx::query("SELECT 1 FROM owners WHERE identity = ?")
            .bind(&to)
            .fetch_optional(self.db())
            .await?;
        if owner.is_none() {
            return Err(NodeError::UnknownRecipient);
        }
        let json = serde_json::to_string(env).expect("envelope serializes");
        let used: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail WHERE recipient = ?")
            .bind(&to)
            .fetch_one(self.db())
            .await?
            .get(0);
        if used as u64 + json.len() as u64 > self.inner.cfg.max_mail_bytes_per_owner {
            return Err(NodeError::Full);
        }
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO mail (id, recipient, envelope, size, received_at) VALUES (?, ?, ?, ?, ?)")
            .bind(&id)
            .bind(&to)
            .bind(&json)
            .bind(json.len() as i64)
            .bind(now_ms())
            .execute(self.db())
            .await?;
        Ok(id)
    }

    /// Mail this device hasn't acknowledged yet, oldest first.
    pub async fn fetch(&self, cert: &DeviceCert, limit: u32) -> Result<Vec<MailboxItem>> {
        let rows = sqlx::query(
            "SELECT m.id, m.envelope, m.received_at FROM mail m
             WHERE m.recipient = ?
               AND NOT EXISTS (SELECT 1 FROM mail_acks a WHERE a.mail_id = m.id AND a.device = ?)
             ORDER BY m.received_at, m.id LIMIT ?",
        )
        .bind(&cert.identity)
        .bind(&cert.device)
        .bind(limit.clamp(1, 1000))
        .fetch_all(self.db())
        .await?;
        rows.into_iter()
            .map(|r| {
                let env: String = r.get(1);
                Ok(MailboxItem {
                    id: r.get(0),
                    envelope: serde_json::from_str(&env).map_err(|_| selfchat_proto::Error::BadEnvelope)?,
                    received_at: r.get(2),
                })
            })
            .collect()
    }

    /// Marks mail as collected by this device. Mail every known device of
    /// the owner has collected is deleted at once.
    pub async fn ack(&self, cert: &DeviceCert, ids: &[String]) -> Result<()> {
        let mut tx = self.db().begin().await?;
        for id in ids {
            sqlx::query(
                "INSERT OR IGNORE INTO mail_acks (mail_id, device)
                 SELECT id, ? FROM mail WHERE id = ? AND recipient = ?",
            )
            .bind(&cert.device)
            .bind(id)
            .bind(&cert.identity)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "DELETE FROM mail WHERE recipient = ?1 AND
               (SELECT COUNT(*) FROM mail_acks a WHERE a.mail_id = mail.id) >=
               (SELECT COUNT(*) FROM devices d WHERE d.identity = ?1)",
        )
        .bind(&cert.identity)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // Blobs --------------------------------------------------------------------

    fn blob_path(&self, hash: &str) -> PathBuf {
        self.inner.cfg.data_dir.join("blobs").join(&hash[..2]).join(hash)
    }

    /// Starts storing a blob that must hash (BLAKE3) to `hash`. Only owners
    /// upload; anyone with the hash may download, since it is ciphertext.
    pub async fn blob_writer(&self, owner: &str, hash: &str) -> Result<BlobWriter> {
        if !valid_hash(hash) {
            return Err(NodeError::NotFound);
        }
        let path = self.blob_path(hash);
        tokio::fs::create_dir_all(path.parent().expect("has parent")).await?;
        let tmp = path.with_extension(format!("part-{}", uuid::Uuid::new_v4()));
        Ok(BlobWriter {
            node: self.clone(),
            owner: owner.to_owned(),
            hash: hash.to_owned(),
            file: tokio::fs::File::create(&tmp).await?,
            tmp,
            final_path: path,
            hasher: blake3::Hasher::new(),
            size: 0,
        })
    }

    /// Path to a stored blob, if present and not expired.
    pub async fn blob(&self, hash: &str) -> Result<(PathBuf, u64)> {
        if !valid_hash(hash) {
            return Err(NodeError::NotFound);
        }
        let row = sqlx::query("SELECT size FROM blobs WHERE hash = ? AND expires_at > ?")
            .bind(hash)
            .bind(now_ms())
            .fetch_optional(self.db())
            .await?
            .ok_or(NodeError::NotFound)?;
        Ok((self.blob_path(hash), row.get::<i64, _>(0) as u64))
    }

    fn upload_path(&self, name: &str) -> PathBuf {
        self.inner.cfg.data_dir.join("uploads").join(format!("{name}.part"))
    }

    /// Appends `data` at `offset` to an upload in progress. Returns the path
    /// once all `total` bytes are there.
    async fn upload_part(&self, name: &str, offset: u64, data: &[u8], total: u64) -> Result<Option<PathBuf>> {
        use tokio::io::AsyncWriteExt as _;
        let path = self.upload_path(name);
        tokio::fs::create_dir_all(path.parent().expect("has parent")).await?;
        let have = match tokio::fs::metadata(&path).await {
            Ok(m) if offset > 0 => m.len(),
            _ => 0,
        };
        if offset != have || offset + data.len() as u64 > total {
            return Err(NodeError::BadUpload(have));
        }
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(offset == 0)
            .append(offset > 0)
            .open(&path)
            .await?;
        f.write_all(data).await?;
        f.flush().await?;
        Ok((offset + data.len() as u64 == total).then_some(path))
    }

    /// Stores part of a file for `owner`. The file is kept once complete and
    /// it hashes to `hash`. True when done.
    pub async fn put_blob_part(&self, owner: &str, hash: &str, offset: u64, data: &[u8], total: u64) -> Result<bool> {
        if !valid_hash(hash) {
            return Err(NodeError::NotFound);
        }
        if total > self.inner.cfg.max_blob_bytes {
            return Err(NodeError::TooLarge);
        }
        let Some(part) = self.upload_part(&format!("blob-{hash}"), offset, data, total).await? else {
            return Ok(false);
        };
        let mut writer = self.blob_writer(owner, hash).await?;
        let bytes = tokio::fs::read(&part).await?;
        let result = async {
            writer.write(&bytes).await?;
            writer.finish().await
        }
        .await;
        remove_if_exists(&part).await?;
        result.map(|_| true)
    }

    /// Up to `max` bytes of a stored file from `offset`, and its size.
    pub async fn read_blob(&self, hash: &str, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        let (path, size) = self.blob(hash).await?;
        Ok((read_at(&path, offset, max).await?, size))
    }

    /// Stores part of the owner's backup; replaces the old one once complete.
    pub async fn put_backup_part(&self, identity: &str, offset: u64, data: &[u8], total: u64) -> Result<Option<BackupInfo>> {
        if total > self.inner.cfg.max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        let Some(part) = self.upload_part(&format!("backup-{identity}"), offset, data, total).await? else {
            return Ok(None);
        };
        let bytes = tokio::fs::read(&part).await?;
        let info = self.put_backup(identity, &bytes).await;
        remove_if_exists(&part).await?;
        info.map(Some)
    }

    /// Up to `max` bytes of the owner's backup from `offset`, with its info.
    pub async fn read_backup(&self, identity: &str, offset: u64, max: usize) -> Result<(Vec<u8>, BackupInfo)> {
        let (path, info) = self.backup(identity).await?;
        Ok((read_at(&path, offset, max).await?, info))
    }

    // Backups ------------------------------------------------------------------

    fn backup_path(&self, identity: &str) -> PathBuf {
        // Identities are base64url, which is safe in file names.
        self.inner.cfg.data_dir.join("backups").join(format!("{identity}.backup"))
    }

    /// Replaces the owner's encrypted backup with `bytes`.
    pub async fn put_backup(&self, identity: &str, bytes: &[u8]) -> Result<BackupInfo> {
        if bytes.len() as u64 > self.inner.cfg.max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        let path = self.backup_path(identity);
        let tmp = path.with_extension("partial");
        tokio::fs::write(&tmp, bytes).await?;
        tokio::fs::rename(&tmp, &path).await?;
        let info = BackupInfo {
            size: bytes.len() as u64,
            updated_at: now_ms(),
        };
        sqlx::query(
            "INSERT INTO backups (identity, size, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(identity) DO UPDATE SET size = excluded.size, updated_at = excluded.updated_at",
        )
        .bind(identity)
        .bind(info.size as i64)
        .bind(info.updated_at)
        .execute(self.db())
        .await?;
        Ok(info)
    }

    pub async fn backup(&self, identity: &str) -> Result<(PathBuf, BackupInfo)> {
        let row = sqlx::query("SELECT size, updated_at FROM backups WHERE identity = ?")
            .bind(identity)
            .fetch_optional(self.db())
            .await?
            .ok_or(NodeError::NotFound)?;
        Ok((
            self.backup_path(identity),
            BackupInfo {
                size: row.get::<i64, _>(0) as u64,
                updated_at: row.get(1),
            },
        ))
    }

    // Housekeeping -----------------------------------------------------------

    /// Deletes expired mail, blobs and pairing codes. Run every few minutes.
    pub async fn sweep(&self, now: i64) -> Result<Swept> {
        let mail = sqlx::query("DELETE FROM mail WHERE received_at < ?")
            .bind(now - self.inner.cfg.mail_ttl_ms)
            .execute(self.db())
            .await?
            .rows_affected();
        let expired: Vec<String> = sqlx::query("SELECT hash FROM blobs WHERE expires_at <= ?")
            .bind(now)
            .fetch_all(self.db())
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        for hash in &expired {
            remove_if_exists(&self.blob_path(hash)).await?;
            sqlx::query("DELETE FROM blobs WHERE hash = ?").bind(hash).execute(self.db()).await?;
        }
        sqlx::query("DELETE FROM pairing_codes WHERE expires_at < ?")
            .bind(now - DAY_MS)
            .execute(self.db())
            .await?;
        Ok(Swept {
            mail,
            blobs: expired.len() as u64,
        })
    }
}

async fn upsert_device(conn: &mut sqlx::SqliteConnection, cert: &DeviceCert, now: i64) -> Result<()> {
    sqlx::query(
        "INSERT INTO devices (device, identity, cert, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(device) DO UPDATE SET last_seen = excluded.last_seen",
    )
    .bind(&cert.device)
    .bind(&cert.identity)
    .bind(serde_json::to_string(cert).expect("cert serializes"))
    .bind(now)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

async fn remove_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Streams an upload to disk, checking size and hash before it is kept.
pub struct BlobWriter {
    node: Node,
    owner: String,
    hash: String,
    file: tokio::fs::File,
    tmp: PathBuf,
    final_path: PathBuf,
    hasher: blake3::Hasher,
    size: u64,
}

impl BlobWriter {
    pub async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        self.size += chunk.len() as u64;
        if self.size > self.node.inner.cfg.max_blob_bytes {
            return Err(NodeError::TooLarge);
        }
        self.hasher.update(chunk);
        self.file.write_all(chunk).await?;
        Ok(())
    }

    pub async fn finish(mut self) -> Result<u64> {
        self.file.flush().await?;
        drop(self.file);
        if self.hasher.finalize().to_hex().as_str() != self.hash {
            remove_if_exists(&self.tmp).await?;
            return Err(NodeError::HashMismatch);
        }
        tokio::fs::rename(&self.tmp, &self.final_path).await?;
        let now = now_ms();
        sqlx::query(
            "INSERT INTO blobs (hash, owner, size, stored_at, expires_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(hash) DO UPDATE SET expires_at = excluded.expires_at",
        )
        .bind(&self.hash)
        .bind(&self.owner)
        .bind(self.size as i64)
        .bind(now)
        .bind(now + self.node.inner.cfg.mail_ttl_ms)
        .execute(self.node.db())
        .await?;
        Ok(self.size)
    }

    /// Throws away a failed upload.
    pub async fn abort(self) {
        drop(self.file);
        let _ = remove_if_exists(&self.tmp).await;
    }
}

/// Up to `max` bytes of a file from `offset`.
async fn read_at(path: &std::path::Path, offset: u64, max: usize) -> Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    let mut f = tokio::fs::File::open(path).await?;
    f.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut buf = Vec::with_capacity(max.min(1 << 20));
    f.take(max as u64).read_to_end(&mut buf).await?;
    Ok(buf)
}
