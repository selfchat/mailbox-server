//! Scheduled backups of the whole server to places you choose.
//!
//! A backup is one file, `selfchat-backup-<time>.tar.age`: a tar of a
//! consistent copy of the database, the stored files, the mailbox's key and
//! its storage key, encrypted with age to the server's backup key (or a
//! recipient you name). Restoring needs only that backup key.
//!
//! Destinations are any OpenDAL service (local disk, SFTP, WebDAV,
//! S3-compatible, Google Drive, OneDrive, Dropbox), configured under
//! `[[backup.to]]` in the config file. The default is daily, to this
//! server's own disk, keeping the last seven.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use anyhow::{anyhow, bail, Context, Result};
use opendal::Operator;
use selfchat_mailbox::{now_ms, Node, NodeConfig, StorageKey};
use serde::Deserialize;

const PREFIX: &str = "selfchat-backup-";
const SUFFIX: &str = ".tar.age";
const META_LAST_BACKUP: &str = "last_backup_at";

/// `[backup]` in the config file. Everything has a default.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConfig {
    /// Hours between backups; 0 turns scheduled backups off. Default 24.
    pub every_hours: Option<u32>,
    /// Backups kept at each destination, newest first. Default 7.
    pub keep: Option<usize>,
    /// Encrypt to this age recipient (`age1…`) instead of the server's own
    /// backup key, so the server alone can't read its backups.
    pub recipient: Option<String>,
    /// Where backups go. Default: this server's own disk.
    #[serde(default)]
    pub to: Vec<Destination>,
}

/// One place backups go: an OpenDAL service and its options, e.g.
/// `kind = "s3"`, `bucket = "…"`, `region = "…"`, `root = "/selfchat"`.
#[derive(Debug, Clone, Deserialize)]
pub struct Destination {
    pub kind: String,
    #[serde(flatten)]
    pub options: BTreeMap<String, toml::Value>,
}

impl Destination {
    pub fn local(root: &Path) -> Self {
        let mut options = BTreeMap::new();
        options.insert("root".into(), toml::Value::String(root.display().to_string()));
        Self { kind: "fs".into(), options }
    }

    fn operator(&self) -> Result<Operator> {
        if self.kind == "fs" {
            if let Some(toml::Value::String(root)) = self.options.get("root") {
                std::fs::create_dir_all(root).with_context(|| format!("couldn't make the backup folder {root}"))?;
            }
        }
        let options = self.options.iter().map(|(k, v)| {
            let v = match v {
                toml::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), v)
        });
        Operator::via_iter(&self.kind, options).map_err(|e| anyhow!("backup destination \"{}\" isn't set up right: {e}", self.kind))
    }

    /// A short name for messages, without any secrets.
    pub fn describe(&self) -> String {
        let place = ["root", "bucket", "endpoint"].iter().find_map(|k| match self.options.get(*k) {
            Some(toml::Value::String(s)) => Some(s.clone()),
            _ => None,
        });
        match place {
            Some(p) => format!("{} ({p})", self.kind),
            None => self.kind.clone(),
        }
    }
}

/// What backups need from the command line.
pub struct Setup {
    pub config: BackupConfig,
    pub key_file: PathBuf,
    pub default_dir: PathBuf,
    /// Needed to make backups, not to list or restore them.
    pub storage_key: Option<StorageKey>,
}

impl Setup {
    pub fn every_hours(&self) -> u32 {
        self.config.every_hours.unwrap_or(24)
    }

    fn keep(&self) -> usize {
        self.config.keep.unwrap_or(7).max(1)
    }

    pub fn destinations(&self) -> Vec<Destination> {
        if self.config.to.is_empty() {
            vec![Destination::local(&self.default_dir)]
        } else {
            self.config.to.clone()
        }
    }

    // Classic X25519 on purpose: existing backups and recipients use it, and they must keep opening.
    #[allow(deprecated)]
    fn recipient(&self) -> Result<Box<dyn age::Recipient + Send>> {
        match &self.config.recipient {
            Some(r) => Ok(Box::new(age::x25519::Recipient::from_str(r).map_err(|e| anyhow!("backup recipient isn't an age key: {e}"))?)),
            None => Ok(Box::new(load_or_create_identity(&self.key_file)?.to_public())),
        }
    }
}

/// The server's backup key: an age identity kept with the storage key,
/// outside the data folder. Made if missing.
// Classic X25519 on purpose: existing backups and recipients use it, and they must keep opening.
#[allow(deprecated)]
pub fn load_or_create_identity(path: &Path) -> Result<age::x25519::Identity> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let line = s.lines().find(|l| l.starts_with("AGE-SECRET-KEY-")).ok_or_else(|| anyhow!("{} isn't an age key", path.display()))?;
            age::x25519::Identity::from_str(line).map_err(|e| anyhow!("{} isn't an age key: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = age::x25519::Identity::generate();
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let text = format!(
                "# selfchat-server backup key. Restoring a backup needs it; keep a copy somewhere safe.\n# public key: {}\n{}\n",
                id.to_public(),
                id.to_string().expose_secret()
            );
            write_private(path, text.as_bytes()).with_context(|| format!("couldn't write {}", path.display()))?;
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

/// Makes a backup and sends it to every destination. Returns the file name.
pub async fn run(node: &Node, setup: &Setup) -> Result<String> {
    let data_dir = node.config().data_dir.clone();
    let tmp = tempfile::Builder::new().prefix(".backup-").tempdir_in(&data_dir)?;
    let db_copy = tmp.path().join("node.db");
    node.snapshot_db(&db_copy).await?;
    let archive = tmp.path().join("backup.tar.age");
    let recipient = setup.recipient()?;
    let storage_key = setup.storage_key.as_ref().ok_or_else(|| anyhow!("no storage key"))?.encode().to_string();
    {
        let (archive, data_dir, db_copy) = (archive.clone(), data_dir.clone(), db_copy.clone());
        tokio::task::spawn_blocking(move || write_archive(&archive, &data_dir, &db_copy, &storage_key, recipient.as_ref()))
            .await
            .map_err(|e| anyhow!("{e}"))??;
    }
    let name = format!("{PREFIX}{:016}{SUFFIX}", now_ms());
    let mut sent = 0;
    for dest in setup.destinations() {
        match upload(&dest, &archive, &name, setup.keep()).await {
            Ok(()) => sent += 1,
            Err(e) => tracing::warn!(destination = %dest.kind, error = %e, "backup didn't reach a destination"),
        }
    }
    if sent == 0 {
        bail!("The backup didn't reach any destination.");
    }
    node.set_meta(META_LAST_BACKUP, &now_ms().to_string()).await?;
    Ok(name)
}

fn write_archive(out: &Path, data_dir: &Path, db_copy: &Path, storage_key: &str, recipient: &(dyn age::Recipient + Send)) -> Result<()> {
    let file = std::fs::File::create(out)?;
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient as &dyn age::Recipient)).map_err(|e| anyhow!("{e}"))?;
    let writer = encryptor.wrap_output(std::io::BufWriter::new(file))?;
    let mut tar = tar::Builder::new(writer);
    tar.append_path_with_name(db_copy, "node.db")?;
    let key = data_dir.join("node.key");
    if key.exists() {
        tar.append_path_with_name(&key, "node.key")?;
    }
    let mut header = tar::Header::new_gnu();
    header.set_size(storage_key.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    tar.append_data(&mut header, "storage.key", storage_key.as_bytes())?;
    for dir in ["blobs", "backups"] {
        let path = data_dir.join(dir);
        if path.is_dir() {
            tar.append_dir_all(dir, &path)?;
        }
    }
    let writer = tar.into_inner()?;
    writer.finish()?.flush()?;
    Ok(())
}

async fn upload(dest: &Destination, archive: &Path, name: &str, keep: usize) -> Result<()> {
    let op = dest.operator()?;
    let mut writer = op.writer(name).await?;
    let mut file = std::fs::File::open(archive)?;
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write(buf[..n].to_vec()).await?;
    }
    writer.close().await?;
    for old in list_at(&op).await?.into_iter().skip(keep) {
        op.delete(&old.0).await?;
    }
    Ok(())
}

/// Backups at one destination, newest first: (name, size).
async fn list_at(op: &Operator) -> Result<Vec<(String, u64)>> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for entry in op.list("/").await? {
        let name = entry.name().to_owned();
        if name.starts_with(PREFIX) && name.ends_with(SUFFIX) {
            let size = match entry.metadata().content_length() {
                0 => op.stat(entry.path()).await.map(|m| m.content_length()).unwrap_or(0),
                n => n,
            };
            out.push((name, size));
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(out)
}

pub async fn list(setup: &Setup) -> Result<()> {
    for dest in setup.destinations() {
        println!("{}:", dest.describe());
        match async { list_at(&dest.operator()?).await }.await {
            Ok(items) if items.is_empty() => println!("  no backups yet"),
            Ok(items) => {
                for (name, size) in items {
                    println!("  {name}  {:.1} MB", size as f64 / 1_048_576.0);
                }
            }
            Err(e) => println!("  couldn't list: {e}"),
        }
    }
    Ok(())
}

/// Restores a backup into `into` (an empty or new folder) and writes its
/// storage key to `key_out`. The newest backup at the first destination,
/// unless `name` says which.
pub async fn restore(setup: &Setup, name: Option<&str>, into: &Path, key_out: &Path) -> Result<()> {
    if into.exists() && std::fs::read_dir(into)?.next().is_some() {
        bail!("{} isn't empty. Restore into a new folder.", into.display());
    }
    let dest = setup.destinations().into_iter().next().ok_or_else(|| anyhow!("no backup destination"))?;
    let op = dest.operator()?;
    let name = match name {
        Some(n) => n.to_owned(),
        None => list_at(&op).await?.into_iter().next().map(|b| b.0).ok_or_else(|| anyhow!("There are no backups at {}.", dest.describe()))?,
    };
    let bytes = op.read(&name).await?.to_vec();
    if !setup.key_file.exists() {
        bail!("There's no backup key at {}. Restoring needs the key the backup was made with.", setup.key_file.display());
    }
    let identity = load_or_create_identity(&setup.key_file)?;
    let into_owned = into.to_path_buf();
    let storage_key = tokio::task::spawn_blocking(move || -> Result<String> {
        let decryptor = age::Decryptor::new(&bytes[..]).map_err(|e| anyhow!("that isn't a selfchat backup: {e}"))?;
        let reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .map_err(|_| anyhow!("The backup key doesn't open this backup. Was it made with another key or recipient?"))?;
        let mut tar = tar::Archive::new(reader);
        std::fs::create_dir_all(&into_owned)?;
        let mut key = String::new();
        for entry in tar.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.into_owned();
            if path == Path::new("storage.key") {
                entry.read_to_string(&mut key)?;
            } else {
                entry.unpack_in(&into_owned)?;
            }
        }
        Ok(key)
    })
    .await
    .map_err(|e| anyhow!("{e}"))??;
    if let Some(dir) = key_out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    write_private(key_out, storage_key.as_bytes()).with_context(|| format!("couldn't write {} (does it exist already?)", key_out.display()))?;
    println!("Restored {name} into {}; its storage key is in {}.", into.display(), key_out.display());
    Ok(())
}

/// Restores the newest backup into a temporary folder, opens it, and says
/// what's in it. Nothing in the running server changes.
pub async fn test_restore(setup: &Setup) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let into = tmp.path().join("data");
    let key_file = tmp.path().join("storage.key");
    restore(setup, None, &into, &key_file).await?;
    let key = StorageKey::load_or_create(&key_file)?;
    let mut cfg = NodeConfig::new(&into);
    cfg.storage_key = Some(key);
    let node = Node::open(cfg).await.context("the restored data didn't open")?;
    let s = node.status_local().await?;
    println!(
        "Test restore worked: {} devices, {} messages, {} files and {} backups. Nothing in the running server changed.",
        s.devices.len(),
        s.mail_waiting,
        s.files,
        s.backups
    );
    Ok(())
}

/// Runs backups on schedule, for as long as the server runs.
pub fn schedule(node: Node, setup: Setup) {
    let hours = setup.every_hours();
    if hours == 0 {
        return;
    }
    let every = hours as i64 * 60 * 60 * 1000;
    tokio::spawn(async move {
        loop {
            let last: i64 = node.meta(META_LAST_BACKUP).await.ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(0);
            let wait = (last + every - now_ms()).max(0);
            tokio::time::sleep(std::time::Duration::from_millis(wait as u64)).await;
            match run(&node, &setup).await {
                Ok(_) => tracing::info!("backup made"),
                Err(e) => {
                    tracing::warn!(error = %e, "backup failed; trying again in an hour");
                    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use selfchat_proto::mailbox::{InboxRule, OwnerCommand};

    #[tokio::test]
    async fn backs_up_keeps_the_newest_and_restores() {
        let tmp = tempfile::tempdir().unwrap();
        let key = StorageKey::generate();
        let mut cfg = NodeConfig::new(tmp.path().join("data"));
        cfg.storage_key = Some(key.clone());
        let node = Node::open(cfg).await.unwrap();
        let inbox = "-9GjnGfAoBst12JpKoG0HQ".to_string();
        node.apply_command(&OwnerCommand::Hold { rule: InboxRule { inbox: inbox.clone(), limit_bytes: None, keep: None } }).await.unwrap();
        let setup = Setup {
            config: BackupConfig { keep: Some(2), ..Default::default() },
            key_file: tmp.path().join("keys/backup.age"),
            default_dir: tmp.path().join("backups"),
            storage_key: Some(key),
        };
        for _ in 0..3 {
            run(&node, &setup).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let op = setup.destinations()[0].operator().unwrap();
        assert_eq!(list_at(&op).await.unwrap().len(), 2, "keeps the newest two");
        // The archive is encrypted: nothing in it reads as plain text.
        let newest = list_at(&op).await.unwrap()[0].0.clone();
        let bytes = op.read(&newest).await.unwrap().to_vec();
        assert!(bytes.starts_with(b"age-encryption.org/v1"));
        assert!(!bytes.windows(7).any(|w| w == b"node.db"));

        let into = tmp.path().join("restored");
        let key_out = tmp.path().join("restored.key");
        restore(&setup, None, &into, &key_out).await.unwrap();
        let mut cfg = NodeConfig::new(&into);
        cfg.storage_key = Some(StorageKey::load_or_create(&key_out).unwrap());
        let restored = Node::open(cfg).await.unwrap();
        assert_eq!(restored.inbox_rules().await.unwrap()[0].inbox, inbox);
        test_restore(&setup).await.unwrap();

        // Another backup key can't open it, and restoring never makes one.
        let wrong = Setup { key_file: tmp.path().join("missing.age"), ..setup };
        assert!(restore(&wrong, None, &tmp.path().join("x"), &tmp.path().join("x.key")).await.is_err());
        assert!(!tmp.path().join("missing.age").exists());
    }

    /// A backup made with age 0.12 and a fixed key (see `tests/fixtures`)
    /// must keep restoring after the age crate moves on.
    #[tokio::test]
    async fn restores_a_backup_made_before_the_age_update() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("backups");
        std::fs::create_dir_all(&dir).unwrap();
        let fixture = include_bytes!("../tests/fixtures/backup-age-0.12.tar.age");
        std::fs::write(dir.join(format!("{PREFIX}2026-12-09T00-00-00{SUFFIX}")), fixture).unwrap();
        let key_file = tmp.path().join("keys/backup.age");
        std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();
        std::fs::write(&key_file, "# fixed key for the pinned backup\nAGE-SECRET-KEY-1NJP2MCNA5GCTLV3WUZ7TFL4F0SNTEGE557WPM6WYQZLAEYYH3ALSA7J3QR\n").unwrap();
        let setup = Setup { config: BackupConfig::default(), key_file, default_dir: dir, storage_key: None };
        let into = tmp.path().join("restored");
        let key_out = tmp.path().join("restored.key");
        restore(&setup, None, &into, &key_out).await.unwrap();
        assert_eq!(std::fs::read(into.join("node.db")).unwrap(), b"database bytes");
        assert_eq!(std::fs::read(into.join("node.key")).unwrap(), b"node key bytes");
        assert_eq!(std::fs::read(into.join("blobs/one")).unwrap(), b"blob contents from before the age update");
        assert_eq!(std::fs::read_to_string(&key_out).unwrap(), "storage-key-text");
    }
}
