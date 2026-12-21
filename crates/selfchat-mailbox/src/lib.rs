//! selfchat-mailbox: the mailbox engine.
//!
//! A mailbox holds a person's encrypted mail, media and backups while their
//! devices are off. It never holds a key that can open them. The same code
//! runs inside the desktop app (the built-in mailbox) and in the
//! `selfchat-server` binary (a mailbox server).
//!
//! What it stores is sealed again with a storage key kept outside the data
//! folder ([`vault`]), so a copied disk shows neither messages nor whose
//! they are.

#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "iroh")]
pub mod iroh_api;

pub mod files;
#[cfg(feature = "gifs")]
pub mod gifs;
#[cfg(feature = "gifs")]
pub use gifs::{GifProvider, GifService};
mod legacy;
pub mod limits;
pub mod setup;
pub mod mailbox;
pub mod open;
mod status;
pub mod sync;
pub mod vault;
pub mod wake;
mod passkey;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::Rng;
use selfchat_proto::api::{BackupInfo, MailboxItem};
use selfchat_proto::envelope::{Envelope, Recipient};
use selfchat_proto::identity::DeviceCert;
use selfchat_proto::mailbox::{MailboxLimits, MAX_BACKUPS_KEPT};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use files::{remove_if_exists, SealedReader, SealedWriter};
pub use vault::StorageKey;
use vault::Vault;

pub(crate) const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const META_VAULT_CHECK: &str = "vault_check";
/// Set when the owner shares GIF search with friends.
const META_SHARE_GIFS: &str = "share_gifs";

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("Not found.")]
    NotFound,
    #[error("This device isn't paired with this mailbox.")]
    NotPaired,
    #[error("This device's certificate isn't valid.")]
    BadCert,
    #[error("This mailbox doesn't hold messages for that person.")]
    UnknownRecipient,
    #[error("That pairing link is wrong or has expired. Make a new one with `selfchat-server pair`.")]
    BadPairingCode,
    #[error("Couldn't join this mailbox server. Check this device's clock and try again.")]
    BadJoin,
    #[error("This mailbox server has no room for new people right now.")]
    NoRoomForPeople,
    /// Someone else already owns this mailbox server.
    #[error("This mailbox server is someone else's. Ask them to hold your messages for you instead, or set up your own.")]
    OwnedBySomeoneElse,
    #[error("This mailbox is full for this person. Messages arrive again once space frees up.")]
    Full,
    #[error("This file is larger than this mailbox allows.")]
    TooLarge,
    #[error("The file didn't match its hash, so it was rejected.")]
    HashMismatch,
    /// A part arrived out of order; the mailbox has this many bytes.
    #[error("Send the upload from byte {0}.")]
    BadUpload(u64),
    #[error("The GIF service didn't answer. Try again in a moment.")]
    GifService,
    #[error("A mailbox name can be at most 64 characters.")]
    BadName,
    #[error("This mailbox can't do that yet. Update it to the latest version.")]
    Unsupported,
    #[error("Too many requests. Wait a minute and try again.")]
    RateLimited,
    #[error("This mailbox only takes mail from devices its owner chose.")]
    NotAllowed,
    #[error("This mailbox doesn't hold mail for that inbox.")]
    NotHeld,
    #[error("That change was signed before the last one. Try again.")]
    Replayed,
    #[error("This mailbox already keeps recovery words for as many passkeys as it can. Forget one first.")]
    TooManyPasskeys,
    #[error("{0}")]
    Auth(selfchat_proto::auth::AuthError),
    #[error("This data folder is encrypted with a different storage key. Use the key it was made with.")]
    WrongKey,
    #[error("Stored data couldn't be decrypted.")]
    Sealed,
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

impl NodeError {
    /// The code apps act on, in [`selfchat_proto::node::MailboxResponse::Error`].
    pub fn code(&self) -> Option<selfchat_proto::node::ErrorCode> {
        use selfchat_proto::node::ErrorCode;
        Some(match self {
            Self::Full => ErrorCode::Full,
            Self::NotHeld | Self::UnknownRecipient => ErrorCode::NotHeld,
            Self::NotPaired | Self::NotAllowed => ErrorCode::NotAllowed,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::Replayed => ErrorCode::Replayed,
            _ => return None,
        })
    }
}

/// The log filter servers use unless told otherwise. iroh and the HTTP
/// layers log only warnings: their info and debug lines name endpoints,
/// which are people's devices.
pub const DEFAULT_LOG_FILTER: &str = "info,iroh=warn,iroh_relay=warn,iroh_quinn=warn,iroh_mainline_address_lookup=off,n0_mainline=off,iroh_mdns_address_lookup=warn,tower_http=warn,sqlx=warn";

/// What this mailbox can do, for `Info` and `/.well-known/selfchat`.
pub const FEATURES: &[&str] = &["mailbox", "blobs", "backup", "inbox", "status", "backups", "sync", "name", "setup", "backups-kept", "lockedWords"];

/// Said in addition to [`FEATURES`] when the mailbox can wake phones.
pub const FEATURE_WAKE: &str = "wake";

/// A phone may hold one quiet connection here and be told over it when to
/// collect ([`selfchat_proto::node::MailboxRequest::Listen`]).
pub const FEATURE_LISTEN: &str = "listen";

/// A deposit marked `ring` wakes the owner's phones for a call.
pub const FEATURE_RING: &str = "ring";

/// Said when the server's config file sets limits: they're applied again
/// on every start, over what the app set, so the app shows them as set on
/// the server.
pub const FEATURE_LIMITS_FROM_CONFIG: &str = "limits-from-config";

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub data_dir: PathBuf,
    /// Encrypts what the mailbox stores. Keep it outside the data folder: in
    /// the OS key store for the built-in mailbox, or a key file or
    /// environment variable for a server. Without one, data is stored
    /// unencrypted (beyond the senders' own encryption). Always open a data
    /// folder with the key it was made with.
    pub storage_key: Option<StorageKey>,
    /// Mail and blobs are deleted after this long even if not collected.
    pub mail_ttl_ms: i64,
    /// Largest single file, set by the owner. 2 GB by default.
    pub max_blob_bytes: u64,
    /// Mail held per person before new mail is refused.
    pub max_mail_bytes_per_owner: u64,
    pub max_backup_bytes: u64,
    /// Files kept for each owner, in total. 10 GB by default.
    pub max_file_bytes_per_owner: u64,
    /// Mail held for one friend's inbox, until the owner sets a limit.
    pub default_inbox_bytes: u64,
    /// All mail on the mailbox together, until the owner sets a limit.
    pub default_total_mail_bytes: u64,
    /// How many of each owner's backups are kept, newest first.
    pub backups_kept: usize,
    /// How long a pairing code stays valid.
    pub pairing_ttl_ms: i64,
    /// What each sender may do without being an owner, per minute.
    pub rate_limits: limits::RateLimits,
    /// The least time between two mail wake-ups of the same device.
    pub wake_gap_ms: i64,
    /// Let wake-ups go to addresses on this machine or its network
    /// (refused by default, so a phone can't aim the server at them).
    pub wake_allow_private: bool,
    /// GIF search for the owners, through the mailbox: one service or
    /// both (KLIPY and GIPHY). Off when empty.
    #[cfg(feature = "gifs")]
    pub gifs: Vec<GifService>,
    /// Let people other than the first owner pair too. Off: a mailbox
    /// server is one person's, and friends get room on it through "Hold
    /// messages for my friends" instead. Owners from before it was off
    /// keep working either way.
    pub more_owners: bool,
    /// Let anyone with the server's link join ([`open`]). Off by default.
    pub open: Option<open::OpenSignUp>,
}

impl NodeConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            storage_key: None,
            more_owners: false,
            open: None,
            mail_ttl_ms: 30 * DAY_MS,
            max_blob_bytes: 2 * 1024 * 1024 * 1024,
            max_mail_bytes_per_owner: 512 * 1024 * 1024,
            max_backup_bytes: 4 * 1024 * 1024 * 1024,
            max_file_bytes_per_owner: 10 * 1024 * 1024 * 1024,
            default_inbox_bytes: 64 * 1024 * 1024,
            default_total_mail_bytes: 2 * 1024 * 1024 * 1024,
            backups_kept: 3,
            pairing_ttl_ms: 15 * 60 * 1000,
            rate_limits: limits::RateLimits::default(),
            wake_gap_ms: selfchat_proto::push::MIN_WAKE_GAP_MS,
            wake_allow_private: false,
            #[cfg(feature = "gifs")]
            gifs: Vec::new(),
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
    vault: Vault,
    limiter: limits::Limiter,
    /// When this mailbox was opened, in milliseconds since the epoch.
    started_at: i64,
    #[cfg(feature = "gifs")]
    gifs: Option<gifs::Gifs>,
    /// The owner lets friends search GIFs through this mailbox.
    share_gifs: std::sync::atomic::AtomicBool,
    /// The relay this server runs itself, if any.
    own_relay: std::sync::Mutex<Option<String>>,
    /// The limits the config file sets, put over what the app sets.
    config_limits: std::sync::RwLock<Option<ConfigLimits>>,
    /// When each device (tag) was last woken for mail, in ms.
    last_wake: std::sync::Mutex<std::collections::HashMap<String, i64>>,
    /// Wake-ups for devices listening here: the owner (a tag) and why.
    listeners: tokio::sync::broadcast::Sender<(String, selfchat_proto::push::WakeKind)>,
    /// When each owner (tag) was last woken for a call, in ms.
    last_ring: std::sync::Mutex<std::collections::HashMap<String, i64>>,
    /// How far each reader has read each file in parts, from the start.
    reads: std::sync::Mutex<std::collections::HashMap<(String, String), u64>>,
    /// Held from checking the limits to storing the mail, so two deposits
    /// can't both fit under a limit that only has room for one.
    mail_lock: tokio::sync::Mutex<()>,
    /// Held while the settings are read, changed and written back, so two
    /// changes at once can't undo each other.
    settings_lock: tokio::sync::Mutex<()>,
    /// Held while a part is checked against the upload and appended, and
    /// while a finished upload is set aside.
    upload_lock: tokio::sync::Mutex<()>,
    /// Held while a backup gets its date, its file and its row, and while
    /// backups are pruned.
    backup_lock: tokio::sync::Mutex<()>,
    /// Held while a file's owner quota is checked and the file is kept, and
    /// while a file is deleted.
    files_lock: tokio::sync::Mutex<()>,
    /// Held while whose an inbox is gets checked and the inbox is then held,
    /// released or cleared.
    inbox_lock: tokio::sync::Mutex<()>,
    /// On an open server, held from checking someone's room to filling it:
    /// mail, files and backups share it. Taken after the locks above.
    room_lock: tokio::sync::Mutex<()>,
}

/// Puts the config file's limits over the ones it's given.
pub type ConfigLimits = Arc<dyn Fn(&MailboxLimits) -> MailboxLimits + Send + Sync>;

/// Waits for any other process that's opening this data folder, and makes
/// others wait until it's dropped. The installer pairs as the service starts
/// for the first time: both would set up the new database, and one would
/// fail. Where files can't be locked, it goes on without.
async fn setup_lock(data_dir: &Path) -> Option<std::fs::File> {
    let path = data_dir.join("setup.lock");
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::options().create(true).truncate(false).write(true).open(path)?;
        file.lock()?;
        Ok::<_, std::io::Error>(file)
    })
    .await
    .ok()?
    .inspect_err(|e| tracing::debug!(error = %e, "couldn't lock the data folder while opening it"))
    .ok()
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Node {
    pub async fn open(cfg: NodeConfig) -> Result<Self> {
        tokio::fs::create_dir_all(cfg.data_dir.join("blobs")).await?;
        tokio::fs::create_dir_all(cfg.data_dir.join("backups")).await?;
        // Until it's open: another process may be opening it too.
        let _setup = setup_lock(&cfg.data_dir).await;
        let opts = SqliteConnectOptions::new()
            .filename(cfg.data_dir.join("node.db"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            // Deleted rows are overwritten, not left in free pages.
            .pragma("secure_delete", "ON");
        let db = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
        sqlx::migrate!("../../migrations/sqlite").run(&db).await?;
        let vault = Vault::new(cfg.storage_key.as_ref());
        if vault.unkeyed {
            tracing::warn!("no storage key set: the mailbox's data folder isn't encrypted at rest");
        }
        let limiter = limits::Limiter::new(cfg.rate_limits);
        #[cfg(feature = "gifs")]
        let gifs = (!cfg.gifs.is_empty()).then(|| gifs::Gifs::with(cfg.gifs.clone()));
        let node = Self {
            inner: Arc::new(Inner {
                db,
                cfg,
                vault,
                limiter,
                started_at: now_ms(),
                #[cfg(feature = "gifs")]
                gifs,
                share_gifs: Default::default(),
                reads: Default::default(),
                mail_lock: Default::default(),
                settings_lock: Default::default(),
                upload_lock: Default::default(),
                backup_lock: Default::default(),
                files_lock: Default::default(),
                inbox_lock: Default::default(),
                room_lock: Default::default(),
                own_relay: Default::default(),
                config_limits: Default::default(),
                last_wake: Default::default(),
                listeners: tokio::sync::broadcast::channel(64).0,
                last_ring: Default::default(),
            }),
        };
        let share = node.meta(META_SHARE_GIFS).await?.is_some();
        node.inner.share_gifs.store(share, std::sync::atomic::Ordering::Relaxed);
        match node.meta(META_VAULT_CHECK).await? {
            Some(check) if check != node.vault().check_value() => return Err(NodeError::WrongKey),
            Some(_) => {}
            None => {
                legacy::migrate(&node).await?;
                node.set_meta(META_VAULT_CHECK, &node.vault().check_value()).await?;
            }
        }
        Ok(node)
    }

    pub fn config(&self) -> &NodeConfig {
        &self.inner.cfg
    }

    /// The config file sets this server's limits
    /// ([`FEATURE_LIMITS_FROM_CONFIG`]): from now on they're put over every
    /// change to the limits, whether from the app or another mailbox server.
    pub fn set_config_limits(&self, limits: ConfigLimits) {
        *self.inner.config_limits.write().unwrap_or_else(|p| p.into_inner()) = Some(limits);
    }

    /// `limits` with the config file's over them.
    pub(crate) fn with_config_limits(&self, limits: &MailboxLimits) -> MailboxLimits {
        match self.inner.config_limits.read().unwrap_or_else(|p| p.into_inner()).as_ref() {
            Some(over) => over(limits),
            None => limits.clone(),
        }
    }

    /// Held from checking someone's room to filling it. None where there's
    /// no shared room to check.
    pub(crate) async fn room_step(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        match self.open_sign_up() {
            Some(_) => Some(self.inner.room_lock.lock().await),
            None => None,
        }
    }

    /// What this mailbox can do: [`FEATURES`], plus `"gifs"` and
    /// `"gifs=klipy"` and/or `"gifs=giphy"` when it's set up with GIF search.
    pub fn features(&self) -> Vec<String> {
        let mut f: Vec<String> = FEATURES.iter().map(|f| f.to_string()).collect();
        if self.open_sign_up().is_some() {
            // Settings of the whole server, which nobody who joins may
            // change: without these, apps don't offer them.
            f.retain(|f| f != "name" && f != "sync");
        }
        if cfg!(feature = "iroh") {
            f.push(FEATURE_LISTEN.into());
        }
        f.push(FEATURE_RING.into());
        if cfg!(feature = "wake") {
            f.push(FEATURE_WAKE.into());
        }
        if self.inner.config_limits.read().unwrap_or_else(|p| p.into_inner()).is_some() {
            f.push(FEATURE_LIMITS_FROM_CONFIG.into());
        }
        if self.has_gifs() {
            f.push("gifs".into());
            // Which service, for the "Powered by" line (older apps ignore it).
            #[cfg(feature = "gifs")]
            if let Some(g) = self.inner.gifs.as_ref() {
                for p in g.providers() {
                    f.push(format!("gifs={}", p.name().to_lowercase()));
                }
            }
            if self.shares_gifs() {
                f.push("gifsForFriends".into());
            }
        }
        // Its owners' apps add this server's relay to theirs: "relay", and
        // "relay=<url>" saying where (older apps ignore both).
        if let Some(url) = self.own_relay() {
            f.push("relay".into());
            f.push(format!("relay={url}"));
        }
        f
    }

    /// The relay this server runs itself, if any.
    pub fn own_relay(&self) -> Option<String> {
        self.inner.own_relay.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_own_relay(&self, url: Option<String>) {
        *self.inner.own_relay.lock().unwrap_or_else(|p| p.into_inner()) = url;
    }

    /// The mailbox is set up with a GIF service.
    pub fn has_gifs(&self) -> bool {
        #[cfg(feature = "gifs")]
        return self.inner.gifs.is_some();
        #[cfg(not(feature = "gifs"))]
        false
    }

    /// The owner lets friends search GIFs through this mailbox.
    pub fn shares_gifs(&self) -> bool {
        self.inner.share_gifs.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Turns sharing GIF search with friends on or off (an owner command).
    pub(crate) async fn set_share_gifs(&self, on: bool) -> Result<()> {
        if on {
            self.set_meta(META_SHARE_GIFS, "1").await?;
        } else {
            sqlx::query("DELETE FROM node_meta WHERE key = ?").bind(META_SHARE_GIFS).execute(self.db()).await?;
        }
        self.inner.share_gifs.store(on, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    /// Checks a friend may search GIFs here: the owner shares it, this mailbox
    /// holds mail for the inbox `key` collects, and they're within the
    /// limit.
    async fn friend_gifs_allowed(&self, key: &str) -> Result<()> {
        let slot = self.friend_gifs_slot(key).await?;
        self.allow(limits::Action::FriendGifs, &slot)
    }

    /// The inbox slot of a friend who may use GIF search here.
    async fn friend_gifs_slot(&self, key: &str) -> Result<String> {
        if !self.shares_gifs() || !self.has_gifs() {
            return Err(NodeError::NotAllowed);
        }
        let slot = self.held_slot(key)?;
        if self.inbox_rule(&slot).await?.is_none() {
            return Err(NodeError::NotHeld);
        }
        Ok(slot)
    }

    /// [`Node::gif_search`] for a friend this mailbox holds mail for.
    pub async fn gif_search_for(&self, key: &str, query: &str, page: u32) -> Result<(Vec<selfchat_proto::node::Gif>, Option<u32>)> {
        self.friend_gifs_allowed(key).await?;
        #[cfg(feature = "gifs")]
        if let Some(g) = &self.inner.gifs {
            return g.search(query, page).await;
        }
        let _ = (query, page);
        Err(NodeError::Unsupported)
    }

    /// [`Node::gif_part`] for a friend this mailbox holds mail for. Every part
    /// checks the friend's inbox key and counts against their limit (later
    /// parts against a larger one), and only the first part may fetch the
    /// GIF from the service: later ones are served from what it fetched.
    pub async fn gif_part_for(&self, key: &str, id: &str, preview: bool, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        if offset == 0 {
            self.friend_gifs_allowed(key).await?;
        } else {
            let slot = self.friend_gifs_slot(key).await?;
            self.allow(limits::Action::FriendGifParts, &slot)?;
        }
        #[cfg(feature = "gifs")]
        if let Some(g) = &self.inner.gifs {
            return if offset == 0 { g.part(id, preview, offset, max).await } else { g.cached_part(id, preview, offset, max) };
        }
        let _ = (id, preview, offset, max);
        Err(NodeError::Unsupported)
    }

    // GIFs -------------------------------------------------------------------

    /// GIFs for the owner's device: matching `query`, or trending when it's
    /// empty, and the next page if there's more.
    pub async fn gif_search(&self, cert: &DeviceCert, query: &str, page: u32) -> Result<(Vec<selfchat_proto::node::Gif>, Option<u32>)> {
        self.authorize(cert).await?;
        #[cfg(feature = "gifs")]
        if let Some(g) = &self.inner.gifs {
            return g.search(query, page).await;
        }
        let _ = (query, page);
        Err(NodeError::Unsupported)
    }

    /// Part of a GIF from the owner's searches, and its whole size.
    pub async fn gif_part(&self, cert: &DeviceCert, id: &str, preview: bool, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        self.authorize(cert).await?;
        #[cfg(feature = "gifs")]
        if let Some(g) = &self.inner.gifs {
            return g.part(id, preview, offset, max).await;
        }
        let _ = (id, preview, offset, max);
        Err(NodeError::Unsupported)
    }

    fn db(&self) -> &SqlitePool {
        &self.inner.db
    }

    pub(crate) fn vault(&self) -> &Vault {
        &self.inner.vault
    }

    pub(crate) fn owner_tag(&self, identity: &str) -> String {
        self.vault().tag("owner", identity)
    }

    pub(crate) fn device_tag(&self, device: &str) -> String {
        self.vault().tag("device", device)
    }

    /// Counts one request from `sender` (an IP address or endpoint id)
    /// against the abuse limits.
    pub fn allow(&self, action: limits::Action, sender: &str) -> Result<()> {
        if self.inner.limiter.allow(action, sender) {
            Ok(())
        } else {
            Err(NodeError::RateLimited)
        }
    }

    // Pairing ----------------------------------------------------------------

    /// Makes a one-time code, like `K7QM-4XTP-9HRW`.
    pub async fn new_pairing_code(&self) -> Result<String> {
        const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        // Made before the await: the thread's RNG can't cross it, and the
        // future must be Send so the desktop app can run the mailbox.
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
        if self.joins(code, &cert.identity, now).await? {
            return self.join(cert, now).await;
        }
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
        // One person's server: another of the owner's devices may pair, a
        // second person may not (unless the server allows more owners).
        if !self.inner.cfg.more_owners && self.open_sign_up().is_none() {
            let tag = self.owner_tag(&cert.identity);
            let other = sqlx::query("SELECT 1 FROM owners WHERE tag != ? LIMIT 1").bind(&tag).fetch_optional(&mut *tx).await?;
            if other.is_some() {
                return Err(NodeError::OwnedBySomeoneElse);
            }
        }
        self.add_owner(tx, cert, now, i64::MAX as u64).await
    }

    /// Adds someone who joined an open server, while there's room for them.
    async fn join(&self, cert: &DeviceCert, now: i64) -> Result<String> {
        let most = self.open_sign_up().map_or(0, |o| o.max_people);
        self.device_fits(&self.owner_tag(&cert.identity), &self.device_tag(&cert.device)).await?;
        self.add_owner(self.db().begin().await?, cert, now, most).await
    }

    /// Makes a certificate's identity an owner, unless that would be more
    /// than `most`, and takes its device.
    async fn add_owner(&self, mut tx: sqlx::Transaction<'_, sqlx::Sqlite>, cert: &DeviceCert, now: i64, most: u64) -> Result<String> {
        let tag = self.owner_tag(&cert.identity);
        // Counted and added in one statement, so people joining together
        // can't all be the last one in.
        sqlx::query(
            "INSERT OR IGNORE INTO owners (tag, identity, added_at)
             SELECT ?1, ?2, ?3 WHERE (SELECT COUNT(*) FROM owners) < ?4",
        )
        .bind(&tag)
        .bind(self.vault().seal_str(&cert.identity))
        .bind(now)
        .bind(most.min(i64::MAX as u64) as i64)
        .execute(&mut *tx)
        .await?;
        if sqlx::query("SELECT 1 FROM owners WHERE tag = ?").bind(&tag).fetch_optional(&mut *tx).await?.is_none() {
            return Err(NodeError::NoRoomForPeople);
        }
        sqlx::query("DELETE FROM revoked_devices WHERE tag = ?")
            .bind(self.device_tag(&cert.device))
            .execute(&mut *tx)
            .await?;
        if !self.upsert_device(&mut tx, cert, now).await? {
            return Err(NodeError::Full);
        }
        tx.commit().await?;
        tracing::info!("paired a device");
        Ok(cert.identity.clone())
    }

    /// When this mailbox was opened, in milliseconds since the epoch.
    pub fn started_at(&self) -> i64 {
        self.inner.started_at
    }

    pub async fn is_paired(&self) -> Result<bool> {
        Ok(sqlx::query("SELECT 1 FROM owners LIMIT 1").fetch_optional(self.db()).await?.is_some())
    }

    pub(crate) async fn is_owner(&self, identity: &str) -> Result<bool> {
        Ok(sqlx::query("SELECT 1 FROM owners WHERE tag = ?")
            .bind(self.owner_tag(identity))
            .fetch_optional(self.db())
            .await?
            .is_some())
    }

    /// Accepts a verified device certificate if its identity is an owner,
    /// registering devices the owner adds later. Returns the identity.
    pub async fn authorize(&self, cert: &DeviceCert) -> Result<String> {
        if !self.is_owner(&cert.identity).await? {
            return Err(NodeError::NotPaired);
        }
        let revoked = sqlx::query("SELECT 1 FROM revoked_devices WHERE tag = ?")
            .bind(self.device_tag(&cert.device))
            .fetch_optional(self.db())
            .await?;
        if revoked.is_some() {
            return Err(NodeError::NotPaired);
        }
        self.device_fits(&self.owner_tag(&cert.identity), &self.device_tag(&cert.device)).await?;
        let mut conn = self.db().acquire().await?;
        // Forgotten, or the owner moved to a new key, since the checks.
        if !self.upsert_device(&mut conn, cert, now_ms()).await? {
            return Err(NodeError::NotPaired);
        }
        Ok(cert.identity.clone())
    }

    /// The owner replaced their recovery words: `change.old`'s place goes
    /// to `change.new`. Their devices and mail move with it. Locked copies of
    /// the old words go, so passkeys saved for them stop working. Backups and
    /// key packages made under the old key are deleted: the backups open
    /// only with the old words, which someone else may have seen, and the
    /// key packages carry the old certificates. The old key is no longer
    /// an owner, so it's refused from then on. Sending it again is harmless.
    pub async fn key_change(&self, change: &selfchat_proto::key_change::KeyChange) -> Result<()> {
        if !change.verify() {
            return Err(NodeError::BadCert);
        }
        let old = self.owner_tag(&change.old);
        let new = self.owner_tag(&change.new);
        if !self.is_owner(&change.old).await? {
            // Already moved, or never ours.
            return if self.is_owner(&change.new).await? { Ok(()) } else { Err(NodeError::NotPaired) };
        }
        let backups = self.backups_of(&old).await?;
        let mut tx = self.db().begin().await?;
        sqlx::query("INSERT OR IGNORE INTO owners (tag, identity, added_at) SELECT ?, ?, added_at FROM owners WHERE tag = ?")
            .bind(&new)
            .bind(self.vault().seal_str(&change.new))
            .bind(&old)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM key_packages WHERE owner = ?").bind(&old).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM backups WHERE owner = ?").bind(&old).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM locked_words WHERE owner = ?").bind(&old).execute(&mut *tx).await?;
        sqlx::query("UPDATE devices SET owner = ? WHERE owner = ?").bind(&new).bind(&old).execute(&mut *tx).await?;
        sqlx::query("UPDATE mail SET slot = ? WHERE slot = ?").bind(&new).bind(&old).execute(&mut *tx).await?;
        sqlx::query("UPDATE blobs SET owner = ? WHERE owner = ?").bind(&new).bind(&old).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM owners WHERE tag = ?").bind(&old).execute(&mut *tx).await?;
        tx.commit().await?;
        for b in backups {
            remove_if_exists(&self.backup_path(&old, b.updated_at)).await?;
        }
        tracing::info!("the owner moved to a new key");
        Ok(())
    }

    /// Adds or refreshes a device, and says whether it did: only while its
    /// identity is an owner, it isn't forgotten and there's room for it, all
    /// in the statement that adds it. Otherwise a device forgotten a moment
    /// ago could come back, and mail would wait for it for good.
    async fn upsert_device(&self, conn: &mut sqlx::SqliteConnection, cert: &DeviceCert, now: i64) -> Result<bool> {
        let most = self.open_sign_up().map_or(i64::MAX, |_| open::MAX_DEVICES);
        let kept = sqlx::query(
            "INSERT INTO devices (tag, owner, cert, first_seen, last_seen)
             SELECT ?1, ?2, ?3, ?4, ?4
             WHERE EXISTS (SELECT 1 FROM owners WHERE tag = ?2)
               AND NOT EXISTS (SELECT 1 FROM revoked_devices WHERE tag = ?1)
               AND (EXISTS (SELECT 1 FROM devices WHERE tag = ?1 AND owner = ?2)
                    OR (SELECT COUNT(*) FROM devices WHERE owner = ?2) < ?5)
             ON CONFLICT(tag) DO UPDATE SET last_seen = excluded.last_seen, owner = excluded.owner, cert = excluded.cert",
        )
        .bind(self.device_tag(&cert.device))
        .bind(self.owner_tag(&cert.identity))
        .bind(self.vault().seal_json(cert))
        .bind(now)
        .bind(most)
        .execute(conn)
        .await?;
        Ok(kept.rows_affected() > 0)
    }

    // Key packages -----------------------------------------------------------

    /// Replaces this device's stock of key packages.
    pub async fn put_key_packages(&self, cert: &DeviceCert, key_packages: &[String]) -> Result<()> {
        self.authorize(cert).await?;
        if key_packages.len() > selfchat_proto::node::KEY_PACKAGE_STOCK * 2 || key_packages.iter().any(|k| k.len() > 8 * 1024) {
            return Err(NodeError::TooLarge);
        }
        let device = self.device_tag(&cert.device);
        let mut tx = self.db().begin().await?;
        sqlx::query("DELETE FROM key_packages WHERE device = ?").bind(&device).execute(&mut *tx).await?;
        for kp in key_packages {
            sqlx::query("INSERT INTO key_packages (device, owner, key_package, added_at) VALUES (?, ?, ?, ?)")
                .bind(&device)
                .bind(self.owner_tag(&cert.identity))
                .bind(self.vault().seal_str(kp))
                .bind(now_ms())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Hands out one key package per device of `identity`, each only once.
    pub async fn claim_key_packages(&self, identity: &str) -> Result<Vec<String>> {
        // Takes the write lock first (this reads, then deletes): two claims
        // at once wait for each other instead of one failing as "locked".
        let mut tx = self.db().begin_with("BEGIN IMMEDIATE").await?;
        let rows = sqlx::query(
            "SELECT k.seq, k.key_package FROM key_packages k
             WHERE k.owner = ? AND k.seq = (SELECT MIN(seq) FROM key_packages WHERE device = k.device)",
        )
        .bind(self.owner_tag(identity))
        .fetch_all(&mut *tx)
        .await?;
        let mut out = Vec::new();
        for r in rows {
            // Each device's last one is handed out but kept, so someone who
            // claims them all can't stop new chats with that device until
            // it restocks.
            sqlx::query(
                "DELETE FROM key_packages WHERE seq = ?1
                   AND (SELECT COUNT(*) FROM key_packages k WHERE k.device = key_packages.device) > 1",
            )
            .bind(r.get::<i64, _>(0))
            .execute(&mut *tx)
            .await?;
            out.push(self.vault().open_string(&r.get::<Vec<u8>, _>(1))?);
        }
        tx.commit().await?;
        Ok(out)
    }

    /// How many key packages a device has left here.
    pub async fn key_package_count(&self, device: &str) -> Result<u32> {
        let n: i64 = sqlx::query("SELECT COUNT(*) FROM key_packages WHERE device = ?")
            .bind(self.device_tag(device))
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

    /// Writes a consistent copy of the database to `path` while the mailbox
    /// keeps running, for backups. Its contents stay sealed.
    pub async fn snapshot_db(&self, path: &std::path::Path) -> Result<()> {
        let path = path.to_str().ok_or_else(|| NodeError::Io(std::io::Error::other("backup path isn't valid text")))?;
        sqlx::query("VACUUM INTO ?").bind(path).execute(self.db()).await?;
        Ok(())
    }

    /// This mailbox's own iroh key, made on first use and kept in its data folder.
    pub async fn node_secret(&self) -> Result<[u8; 32]> {
        let path = self.inner.cfg.data_dir.join("node.key");
        match tokio::fs::read(&path).await {
            Ok(bytes) if bytes.len() == 32 => Ok(bytes.try_into().expect("32 bytes")),
            Ok(_) => Err(NodeError::Io(std::io::Error::other("node.key is damaged"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key: [u8; 32] = rand::random();
                // Readable only by the server's own user.
                let p = path.clone();
                tokio::task::spawn_blocking(move || vault::write_private(&p, &key)).await.map_err(std::io::Error::other)??;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }

    // Mailbox ------------------------------------------------------------------

    /// Stores mail for one of this mailbox's owners (v1, by identity) or for an
    /// inbox on its allow-list (v2). Anyone may deposit; the envelope does
    /// not say who sent it. Refused before anything is stored if the mailbox
    /// doesn't hold mail for the recipient or there's no room.
    pub async fn deposit(&self, env: &Envelope) -> Result<String> {
        self.deposit_waking(env, selfchat_proto::push::WakeKind::Mail).await
    }

    /// [`Node::deposit_from`] for a call that couldn't reach the owner's
    /// devices: stored the same way, and their phones are woken to ring.
    pub async fn ring_from(&self, env: &Envelope, device: Option<&str>) -> Result<String> {
        let only = self.limits().await?.only_from;
        if !only.is_empty() && !device.is_some_and(|d| only.iter().any(|o| o == d)) {
            return Err(NodeError::NotAllowed);
        }
        self.deposit_waking(env, selfchat_proto::push::WakeKind::Call).await
    }

    async fn deposit_waking(&self, env: &Envelope, kind: selfchat_proto::push::WakeKind) -> Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let slot = self.store_mail(env, &id, now_ms(), false).await?;
        self.wake_for_slot(&slot, kind);
        Ok(id)
    }

    /// Checks the limits and stores the mail as one step: nobody else's
    /// mail is stored between the two, so the limits hold however many
    /// deposits arrive at once. The mail is stored only if its owner or
    /// inbox is still here in that same statement, so mail can't land in
    /// an inbox that was released a moment ago. With `ignore_duplicate`, mail
    /// with this id that's already here is left alone.
    pub(crate) async fn store_mail(&self, env: &Envelope, id: &str, received_at: i64, ignore_duplicate: bool) -> Result<String> {
        let json = serde_json::to_string(env).expect("envelope serializes");
        let _step = self.inner.mail_lock.lock().await;
        let _room = self.room_step().await;
        let slot = self.slot_with_room(env, json.len() as u64).await?;
        let stored = sqlx::query(
            "INSERT OR IGNORE INTO mail (id, slot, envelope, size, received_at)
             SELECT ?1, ?2, ?3, ?4, ?5
             WHERE EXISTS (SELECT 1 FROM owners WHERE tag = ?2) OR EXISTS (SELECT 1 FROM inboxes WHERE slot = ?2)",
        )
        .bind(id)
        .bind(&slot)
        .bind(self.vault().seal_str(&json))
        .bind(json.len() as i64)
        .bind(received_at)
        .execute(self.db())
        .await?
        .rows_affected();
        if stored == 0 && !ignore_duplicate {
            // Gone since the check (or a mail id used twice, which a fresh one never is).
            return Err(match env.validate()? {
                Recipient::Identity(_) => NodeError::UnknownRecipient,
                Recipient::Inbox(_) => NodeError::NotHeld,
            });
        }
        Ok(slot)
    }

    /// Where mail `env` goes, once there's room for `size` more bytes under
    /// its limits. Mail copied from a sibling counts against the same ones.
    pub(crate) async fn slot_with_room(&self, env: &Envelope, size: u64) -> Result<String> {
        Ok(match env.validate()? {
            Recipient::Identity(id) => {
                let identity = id.encode();
                if !self.is_owner(&identity).await? {
                    return Err(NodeError::UnknownRecipient);
                }
                let slot = self.owner_tag(&identity);
                self.make_room(&slot, Some(self.inner.cfg.max_mail_bytes_per_owner), size).await?;
                slot
            }
            Recipient::Inbox(id) => self.inbox_deposit_slot(&id, size).await?,
        })
    }

    /// [`Self::deposit`] from a sender on the network: `device` is the
    /// connecting device over iroh, or None over HTTP. If the owner limited
    /// deposits to chosen devices, anything else is refused.
    pub async fn deposit_from(&self, env: &Envelope, device: Option<&str>) -> Result<String> {
        let only = self.limits().await?.only_from;
        if !only.is_empty() && !device.is_some_and(|d| only.iter().any(|o| o == d)) {
            return Err(NodeError::NotAllowed);
        }
        self.deposit(env).await
    }

    /// Mail this device hasn't acknowledged yet, oldest first.
    pub async fn fetch(&self, cert: &DeviceCert, limit: u32) -> Result<Vec<MailboxItem>> {
        self.fetch_slot(&self.owner_tag(&cert.identity), &self.device_tag(&cert.device), limit).await
    }

    pub(crate) async fn fetch_slot(&self, slot: &str, device: &str, limit: u32) -> Result<Vec<MailboxItem>> {
        let rows = sqlx::query(
            "SELECT m.id, m.envelope, m.received_at FROM mail m
             WHERE m.slot = ?
               AND NOT EXISTS (SELECT 1 FROM mail_acks a WHERE a.mail_id = m.id AND a.device = ?)
             ORDER BY m.received_at, m.id LIMIT ?",
        )
        .bind(slot)
        .bind(device)
        .bind(limit.clamp(1, 1000))
        .fetch_all(self.db())
        .await?;
        rows.into_iter()
            .map(|r| {
                let env = self.vault().open_string(&r.get::<Vec<u8>, _>(1))?;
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
        let slot = self.owner_tag(&cert.identity);
        let mut tx = self.db().begin().await?;
        record_acks(&mut tx, &slot, &self.device_tag(&cert.device), ids).await?;
        sqlx::query(
            "DELETE FROM mail WHERE slot = ?1 AND
               (SELECT COUNT(*) FROM mail_acks a WHERE a.mail_id = mail.id) >=
               (SELECT COUNT(*) FROM devices d WHERE d.owner = ?1)",
        )
        .bind(&slot)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // Blobs --------------------------------------------------------------------

    fn blob_path(&self, tag: &str) -> PathBuf {
        // Tags are base64url, safe in file names; split by the first two
        // characters to keep folders small.
        self.inner.cfg.data_dir.join("blobs").join(&tag[..2]).join(tag)
    }

    /// Starts storing a blob that must hash (BLAKE3) to `hash`. Only owners
    /// upload; anyone with the hash may download, since it is ciphertext.
    pub async fn blob_writer(&self, owner: &str, hash: &str) -> Result<BlobWriter> {
        if !valid_hash(hash) {
            return Err(NodeError::NotFound);
        }
        let tag = self.vault().tag("blob", hash);
        let final_path = self.blob_path(&tag);
        let tmp = final_path.with_extension(format!("part-{}", uuid::Uuid::new_v4()));
        Ok(BlobWriter {
            node: self.clone(),
            owner: self.owner_tag(owner),
            hash: hash.to_owned(),
            tag,
            file: SealedWriter::create(self.vault(), tmp).await?,
            final_path,
            hasher: blake3::Hasher::new(),
            size: 0,
            used: 0,
            other: 0,
        })
    }

    /// A stored blob, if present and not expired: its path and size.
    pub async fn blob(&self, hash: &str) -> Result<(PathBuf, u64)> {
        if !valid_hash(hash) {
            return Err(NodeError::NotFound);
        }
        let tag = self.vault().tag("blob", hash);
        let row = sqlx::query("SELECT size FROM blobs WHERE tag = ? AND (expires_at IS NULL OR expires_at > ?)")
            .bind(&tag)
            .bind(now_ms())
            .fetch_optional(self.db())
            .await?
            .ok_or(NodeError::NotFound)?;
        Ok((self.blob_path(&tag), row.get::<i64, _>(0) as u64))
    }

    /// Opens a stored file (from [`Self::blob`] or [`Self::backup`]) for
    /// reading from `offset`.
    pub async fn reader(&self, path: &std::path::Path, offset: u64) -> Result<SealedReader> {
        SealedReader::open(self.vault(), path, offset).await
    }

    fn upload_path(&self, owner: &str, name: &str) -> PathBuf {
        let tag = self.vault().tag("upload", name);
        self.inner.cfg.data_dir.join("uploads").join(format!("{owner}.{tag}.part"))
    }

    /// Bytes of an owner's unfinished uploads, apart from the one at `this`.
    async fn unfinished_bytes(&self, owner: &str, this: &std::path::Path) -> Result<u64> {
        let Some(dir) = this.parent() else { return Ok(0) };
        let mut entries = tokio::fs::read_dir(dir).await?;
        let mut sum = 0;
        while let Some(e) = entries.next_entry().await? {
            if e.path() != this && e.file_name().to_string_lossy().starts_with(&format!("{owner}.")) {
                sum += e.metadata().await.map_or(0, |m| m.len());
            }
        }
        Ok(sum)
    }

    /// Appends `data` at `offset` to an upload in progress. Returns the path
    /// once all `total` bytes are there. `replacing` bytes of what `owner` (a
    /// tag) keeps go once it's finished.
    async fn upload_part(&self, owner: &str, name: &str, offset: u64, data: &[u8], total: u64, replacing: u64) -> Result<Option<PathBuf>> {
        use tokio::io::AsyncWriteExt as _;
        // One part at a time: a part sent twice (a retry while the first is
        // still arriving) can't be appended twice.
        let _part = self.inner.upload_lock.lock().await;
        let path = self.upload_path(owner, name);
        tokio::fs::create_dir_all(path.parent().expect("has parent")).await?;
        let have = match tokio::fs::metadata(&path).await {
            Ok(m) if offset > 0 => m.len(),
            _ => 0,
        };
        if offset != have || offset + data.len() as u64 > total {
            return Err(NodeError::BadUpload(have));
        }
        if self.open_sign_up().is_some() {
            // Unfinished uploads take up room too: otherwise starting many fills the disk.
            let others = self.unfinished_bytes(owner, &path).await?;
            self.fits(owner, others.saturating_add(total), replacing).await?;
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
        if offset + data.len() as u64 != total {
            return Ok(None);
        }
        // Set the finished upload aside under its own name, so a new upload
        // that starts at once (and truncates this name) can't change it while
        // it's being copied.
        let done = path.with_extension(format!("done-{}", uuid::Uuid::new_v4()));
        tokio::fs::rename(&path, &done).await?;
        Ok(Some(done))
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
        let tag = self.owner_tag(owner);
        let again = self.kept_blob_bytes(&tag, &self.vault().tag("blob", hash)).await?;
        let Some(part) = self.upload_part(&tag, &format!("blob-{tag}-{hash}"), offset, data, total, again).await? else {
            return Ok(false);
        };
        let result = async {
            let mut writer = self.blob_writer(owner, hash).await?;
            // In parts, so a big file is never in memory all at once.
            let mut f = tokio::fs::File::open(&part).await?;
            let mut buf = vec![0u8; COPY_CHUNK];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut f, &mut buf).await?;
                if n == 0 {
                    break;
                }
                writer.write(&buf[..n]).await?;
            }
            writer.finish().await
        }
        .await;
        remove_if_exists(&part).await?;
        result.map(|_| true)
    }

    /// Up to `max` bytes of a stored file from `offset`, and its size.
    pub async fn read_blob(&self, hash: &str, offset: u64, max: usize) -> Result<(Vec<u8>, u64)> {
        let (path, size) = self.blob(hash).await?;
        Ok((files::read_sealed_at(self.vault(), &path, offset, max).await?, size))
    }

    /// When a new file expires: after the owner's file keep-for (the mailbox's
    /// configured time until an owner sets one), or never.
    async fn file_expiry(&self, now: i64) -> Result<Option<i64>> {
        Ok(match self.stored_settings().await? {
            Some(s) => self.keep_at_most(s.limits.file_keep.as_ms()).map(|ms| now + ms),
            None => Some(now + self.inner.cfg.mail_ttl_ms),
        })
    }

    /// `reader` was served bytes `start..end` of a file `total` long, in
    /// parts. True once it has had all of it in order from the start, so
    /// asking only for the last byte doesn't count as a download.
    pub fn blob_part_served(&self, hash: &str, reader: &str, start: u64, end: u64, total: u64) -> bool {
        let mut reads = self.inner.reads.lock().unwrap_or_else(|p| p.into_inner());
        let key = (hash.to_owned(), reader.to_owned());
        let had = if start == 0 { 0 } else { reads.get(&key).copied().unwrap_or(0) };
        if start > had {
            return false;
        }
        let now = had.max(end);
        if now >= total {
            reads.remove(&key);
            return true;
        }
        // A handful of downloads at a time per server: forget the oldest.
        if reads.len() > 10_000 {
            reads.clear();
        }
        reads.insert(key, now);
        false
    }

    /// `reader` (a device id, or an address over HTTP) has downloaded all
    /// of a file. Once as many readers as the file has recipients have, it
    /// is deleted.
    pub async fn blob_read_done(&self, hash: &str, reader: &str) -> Result<()> {
        let tag = self.vault().tag("blob", hash);
        sqlx::query("INSERT OR IGNORE INTO blob_reads (blob, reader) SELECT tag, ? FROM blobs WHERE tag = ?")
            .bind(self.vault().tag("reader", reader))
            .bind(&tag)
            .execute(self.db())
            .await?;
        self.drop_blob_if_done(&tag).await
    }

    async fn drop_blob_if_done(&self, tag: &str) -> Result<()> {
        // Checked and deleted in one step, so a file that was dropped and
        // uploaded again in between stays.
        let _step = self.inner.files_lock.lock().await;
        let done = sqlx::query(
            "SELECT 1 FROM blobs b WHERE b.tag = ?1 AND b.recipients IS NOT NULL
               AND (SELECT COUNT(*) FROM blob_reads r WHERE r.blob = b.tag) >= b.recipients",
        )
        .bind(tag)
        .fetch_optional(self.db())
        .await?;
        if done.is_some() {
            self.drop_blob_locked(tag).await?;
        }
        Ok(())
    }

    async fn drop_blob_tag(&self, tag: &str) -> Result<()> {
        let _step = self.inner.files_lock.lock().await;
        self.drop_blob_locked(tag).await
    }

    /// Deletes a file. The caller holds `files_lock`.
    async fn drop_blob_locked(&self, tag: &str) -> Result<()> {
        remove_if_exists(&self.blob_path(tag)).await?;
        sqlx::query("DELETE FROM blobs WHERE tag = ?").bind(tag).execute(self.db()).await?;
        Ok(())
    }

    /// Delete a file once this many devices have downloaded all of it.
    pub(crate) async fn set_file_recipients(&self, hash: &str, devices: u32) -> Result<()> {
        let tag = self.vault().tag("blob", hash);
        let n = sqlx::query("UPDATE blobs SET recipients = ? WHERE tag = ?")
            .bind(devices as i64)
            .bind(&tag)
            .execute(self.db())
            .await?
            .rows_affected();
        if n == 0 {
            return Err(NodeError::NotFound);
        }
        self.drop_blob_if_done(&tag).await
    }

    pub(crate) async fn drop_file(&self, hash: &str) -> Result<()> {
        self.drop_blob_tag(&self.vault().tag("blob", hash)).await
    }

    /// Stores part of the owner's backup; replaces the old one once complete.
    /// One part of a backup from `device`. Each device's unfinished upload is
    /// kept apart, so two devices backing up at once can't mix their parts.
    pub async fn put_backup_part(&self, identity: &str, device: &str, offset: u64, data: &[u8], total: u64) -> Result<Option<BackupInfo>> {
        if total > self.inner.cfg.max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        let name = format!("backup-{}-{identity}", self.device_tag(device));
        let owner = self.owner_tag(identity);
        let going = self.backup_bytes_replaced(&owner).await?;
        let Some(part) = self.upload_part(&owner, &name, offset, data, total, going).await? else {
            return Ok(None);
        };
        let info = self.put_backup_file(identity, &part, total).await;
        remove_if_exists(&part).await?;
        info.map(Some)
    }

    /// Up to `max` bytes of the owner's backup from `offset`, with its info.
    pub async fn read_backup(&self, identity: &str, offset: u64, max: usize) -> Result<(Vec<u8>, BackupInfo)> {
        let (path, info) = self.backup(identity).await?;
        Ok((files::read_sealed_at(self.vault(), &path, offset, max).await?, info))
    }

    // Backups ------------------------------------------------------------------

    pub(crate) fn backup_path(&self, owner_tag: &str, updated_at: i64) -> PathBuf {
        let tag = self.vault().tag("backup", &format!("{owner_tag}/{updated_at}"));
        self.inner.cfg.data_dir.join("backups").join(format!("{tag}.backup"))
    }

    /// Stores a new encrypted backup for the owner, keeping the newest few
    /// ([`NodeConfig::backups_kept`]).
    pub async fn put_backup(&self, identity: &str, bytes: &[u8]) -> Result<BackupInfo> {
        if bytes.len() as u64 > self.inner.cfg.max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        let tmp = self.backup_tmp_path();
        files::write_sealed(self.vault(), &tmp, bytes).await?;
        self.keep_backup(identity, &tmp, bytes.len() as u64).await
    }

    /// Where a backup is written before it gets its date and its place.
    fn backup_tmp_path(&self) -> PathBuf {
        self.inner.cfg.data_dir.join("backups").join(format!("{}.tmp", uuid::Uuid::new_v4()))
    }

    /// [`Self::put_backup`] from a finished upload on disk, copied in parts
    /// so a big backup is never in memory all at once.
    async fn put_backup_file(&self, identity: &str, src: &std::path::Path, size: u64) -> Result<BackupInfo> {
        if size > self.inner.cfg.max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        let tmp = self.backup_tmp_path();
        let copied = async {
            let mut w = SealedWriter::create(self.vault(), tmp.clone()).await?;
            let mut f = tokio::fs::File::open(src).await?;
            let mut buf = vec![0u8; COPY_CHUNK];
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut f, &mut buf).await?;
                if n == 0 {
                    break;
                }
                w.write(&buf[..n]).await?;
            }
            w.finish().await?;
            Ok::<_, NodeError>(())
        }
        .await;
        if let Err(e) = copied {
            remove_if_exists(&tmp).await?;
            return Err(e);
        }
        self.keep_backup(identity, &tmp, size).await
    }

    /// Gives a finished backup file its date, its place and its row, as one
    /// step: two backups of the same owner at once get two dates, never the
    /// same one (which would overwrite the first's file and fail its row).
    async fn keep_backup(&self, identity: &str, tmp: &std::path::Path, size: u64) -> Result<BackupInfo> {
        let kept = async {
            let _step = self.inner.backup_lock.lock().await;
            let _room = self.room_step().await;
            let (owner, info) = self.next_backup(identity, size).await?;
            // The ones this pushes out make room for it.
            let going = self.backup_bytes_replaced(&owner).await?;
            self.fits(&owner, size, going).await?;
            let path = self.backup_path(&owner, info.updated_at);
            tokio::fs::rename(tmp, &path).await?;
            if let Err(e) = self.record_backup(&owner, &info).await {
                remove_if_exists(&path).await?;
                return Err(e);
            }
            Ok(info)
        }
        .await;
        if kept.is_err() {
            remove_if_exists(tmp).await?;
        }
        kept
    }

    /// The owner's tag and the info for their next backup.
    async fn next_backup(&self, identity: &str, size: u64) -> Result<(String, BackupInfo)> {
        let owner = self.owner_tag(identity);
        let mut info = BackupInfo { size, updated_at: now_ms() };
        // Two backups in the same millisecond: keep them apart.
        if let Some(last) = self.backups_of(&owner).await?.first() {
            info.updated_at = info.updated_at.max(last.updated_at + 1);
        }
        Ok((owner, info))
    }

    async fn record_backup(&self, owner: &str, info: &BackupInfo) -> Result<BackupInfo> {
        // Only while the owner is still here: not after they moved to a new key.
        let stored = sqlx::query(
            "INSERT INTO backups (owner, updated_at, size) SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM owners WHERE tag = ?1)",
        )
        .bind(owner)
        .bind(info.updated_at)
        .bind(info.size as i64)
        .execute(self.db())
        .await?
        .rows_affected();
        if stored == 0 {
            return Err(NodeError::NotPaired);
        }
        self.prune_backups(owner, self.backups_kept().await?).await?;
        Ok(info.clone())
    }

    /// Bytes of the backups that go when a new one is kept.
    async fn backup_bytes_replaced(&self, owner: &str) -> Result<u64> {
        let stay = self.backups_kept().await? - 1;
        Ok(self.backups_of(owner).await?.iter().skip(stay).map(|b| b.size).sum())
    }

    /// The owner's backups, newest first.
    pub(crate) async fn backups_of(&self, owner_tag: &str) -> Result<Vec<BackupInfo>> {
        Ok(sqlx::query("SELECT size, updated_at FROM backups WHERE owner = ? ORDER BY updated_at DESC")
            .bind(owner_tag)
            .fetch_all(self.db())
            .await?
            .into_iter()
            .map(|r| BackupInfo { size: r.get::<i64, _>(0) as u64, updated_at: r.get(1) })
            .collect())
    }

    /// How many backups each owner keeps: the owner's choice
    /// ([`selfchat_proto::mailbox::MailboxLimits::backups_kept`]), or else [`NodeConfig::backups_kept`].
    pub(crate) async fn backups_kept(&self) -> Result<usize> {
        let chosen = self.limits().await?.backups_kept;
        Ok(chosen.map_or(self.inner.cfg.backups_kept, |n| n.clamp(1, MAX_BACKUPS_KEPT) as usize).max(1))
    }

    /// Applies [`Self::backups_kept`] to every owner's backups, after it
    /// changed.
    pub(crate) async fn prune_all_backups(&self) -> Result<()> {
        let _step = self.inner.backup_lock.lock().await;
        let keep = self.backups_kept().await?;
        let owners: Vec<String> = sqlx::query_scalar("SELECT DISTINCT owner FROM backups").fetch_all(self.db()).await?;
        for owner in owners {
            self.prune_backups(&owner, keep).await?;
        }
        Ok(())
    }

    /// Keeps the newest `keep` backups of an owner, deleting the rest.
    pub(crate) async fn prune_backups(&self, owner_tag: &str, keep: usize) -> Result<()> {
        for old in self.backups_of(owner_tag).await?.into_iter().skip(keep) {
            remove_if_exists(&self.backup_path(owner_tag, old.updated_at)).await?;
            sqlx::query("DELETE FROM backups WHERE owner = ? AND updated_at = ?")
                .bind(owner_tag)
                .bind(old.updated_at)
                .execute(self.db())
                .await?;
        }
        Ok(())
    }

    /// The owner's kept backups, newest first.
    pub async fn list_backups(&self, identity: &str) -> Result<Vec<BackupInfo>> {
        self.backups_of(&self.owner_tag(identity)).await
    }

    /// One kept backup, by when it was made: its path and info.
    pub async fn backup_at(&self, identity: &str, at: i64) -> Result<(PathBuf, BackupInfo)> {
        let owner = self.owner_tag(identity);
        let info = self.backups_of(&owner).await?.into_iter().find(|b| b.updated_at == at).ok_or(NodeError::NotFound)?;
        Ok((self.backup_path(&owner, at), info))
    }

    /// Up to `max` bytes of one kept backup from `offset`.
    pub async fn read_backup_at(&self, identity: &str, at: i64, offset: u64, max: usize) -> Result<(Vec<u8>, BackupInfo)> {
        let (path, info) = self.backup_at(identity, at).await?;
        Ok((files::read_sealed_at(self.vault(), &path, offset, max).await?, info))
    }

    /// The owner's latest backup: its path and info.
    pub async fn backup(&self, identity: &str) -> Result<(PathBuf, BackupInfo)> {
        let owner = self.owner_tag(identity);
        let info = self.backups_of(&owner).await?.into_iter().next().ok_or(NodeError::NotFound)?;
        Ok((self.backup_path(&owner, info.updated_at), info))
    }

    // Housekeeping -----------------------------------------------------------

    /// Deletes expired mail, blobs and pairing codes. Run every few minutes.
    pub async fn sweep(&self, now: i64) -> Result<Swept> {
        let mut mail = 0;
        if let Some(keep) = self.owner_keep_ms().await? {
            mail += sqlx::query("DELETE FROM mail WHERE slot IN (SELECT tag FROM owners) AND received_at < ?")
                .bind(now - keep)
                .execute(self.db())
                .await?
                .rows_affected();
        }
        mail += self.sweep_inboxes(now).await?;
        let expired: Vec<String> = sqlx::query("SELECT tag FROM blobs WHERE expires_at <= ?")
            .bind(now)
            .fetch_all(self.db())
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        let mut gone = 0;
        for tag in &expired {
            // Not if the file was uploaded again since the list was made.
            let _step = self.inner.files_lock.lock().await;
            let deleted = sqlx::query("DELETE FROM blobs WHERE tag = ? AND expires_at <= ?")
                .bind(tag)
                .bind(now)
                .execute(self.db())
                .await?
                .rows_affected();
            if deleted == 1 {
                remove_if_exists(&self.blob_path(tag)).await?;
                gone += 1;
            }
        }
        self.sweep_people(now).await?;
        self.sweep_changes(now).await?;
        self.sweep_uploads(now).await?;
        sqlx::query("DELETE FROM pairing_codes WHERE expires_at < ?")
            .bind(now - DAY_MS)
            .execute(self.db())
            .await?;
        Ok(Swept {
            mail,
            blobs: gone,
        })
    }
}

/// Uploads are copied to their final place in parts this big.
const COPY_CHUNK: usize = 1024 * 1024;

/// Unfinished uploads untouched this long are deleted.
const UPLOAD_IDLE_MS: i64 = DAY_MS;

impl Node {
    /// Deletes unfinished uploads nobody has added to for a day.
    async fn sweep_uploads(&self, now: i64) -> Result<()> {
        let dir = self.inner.cfg.data_dir.join("uploads");
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else { return Ok(()) };
        while let Some(e) = entries.next_entry().await? {
            let Ok(meta) = e.metadata().await else { continue };
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_millis() as i64);
            if meta.is_file() && now - modified > UPLOAD_IDLE_MS {
                remove_if_exists(&e.path()).await?;
            }
        }
        Ok(())
    }

    /// The size of a file an owner already keeps, or 0.
    async fn kept_blob_bytes(&self, owner: &str, tag: &str) -> Result<u64> {
        let size: Option<i64> =
            sqlx::query_scalar("SELECT size FROM blobs WHERE tag = ? AND owner = ?").bind(tag).bind(owner).fetch_optional(self.db()).await?;
        Ok(size.unwrap_or(0) as u64)
    }

    /// Bytes of files kept for an owner (tag).
    pub(crate) async fn owner_file_bytes(&self, owner: &str) -> Result<u64> {
        let used: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM blobs WHERE owner = ?")
            .bind(owner)
            .fetch_one(self.db())
            .await?
            .get(0);
        Ok(used as u64)
    }
}

/// Records that `device` has these mail ids from `slot`.
pub(crate) async fn record_acks(conn: &mut sqlx::SqliteConnection, slot: &str, device: &str, ids: &[String]) -> Result<()> {
    for id in ids {
        sqlx::query(
            "INSERT OR IGNORE INTO mail_acks (mail_id, device)
             SELECT id, ? FROM mail WHERE id = ? AND slot = ?",
        )
        .bind(device)
        .bind(id)
        .bind(slot)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Streams an upload to disk, checking size and hash before it is kept.
pub struct BlobWriter {
    node: Node,
    owner: String,
    hash: String,
    tag: String,
    file: SealedWriter,
    final_path: PathBuf,
    hasher: blake3::Hasher,
    size: u64,
    /// The owner's other files, in bytes, when writing started.
    used: u64,
    /// All else the owner keeps, in bytes, when writing started.
    other: u64,
}

impl BlobWriter {
    pub async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        if self.size == 0 {
            self.used = self.node.owner_file_bytes(&self.owner).await?;
        }
        self.size += chunk.len() as u64;
        if self.size > self.node.inner.cfg.max_blob_bytes {
            return Err(NodeError::TooLarge);
        }
        // Each owner's files together stay under their quota.
        if self.used + self.size > self.node.inner.cfg.max_file_bytes_per_owner {
            return Err(NodeError::Full);
        }
        if self.size == chunk.len() as u64 {
            let again = self.node.kept_blob_bytes(&self.owner, &self.tag).await?;
            self.other = self.node.owner_bytes(&self.owner).await?.saturating_sub(again);
        }
        if self.node.open_sign_up().is_some_and(|o| self.other + self.size > o.room_bytes) {
            return Err(NodeError::Full);
        }
        self.hasher.update(chunk);
        self.file.write(chunk).await
    }

    pub async fn finish(self) -> Result<u64> {
        let tmp = self.file.finish().await?;
        if self.hasher.finalize().to_hex().as_str() != self.hash {
            remove_if_exists(&tmp).await?;
            return Err(NodeError::HashMismatch);
        }
        // The quota is checked again with the file's place in it, as one
        // step with keeping it: files uploaded at once each saw the same
        // free space when they started.
        let _step = self.node.inner.files_lock.lock().await;
        let _room = self.node.room_step().await;
        let others: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM blobs WHERE owner = ? AND tag != ?")
            .bind(&self.owner)
            .bind(&self.tag)
            .fetch_one(self.node.db())
            .await?
            .get(0);
        if others as u64 + self.size > self.node.inner.cfg.max_file_bytes_per_owner {
            remove_if_exists(&tmp).await?;
            return Err(NodeError::Full);
        }
        let again = self.node.kept_blob_bytes(&self.owner, &self.tag).await?;
        if let Err(e) = self.node.fits(&self.owner, self.size, again).await {
            remove_if_exists(&tmp).await?;
            return Err(e);
        }
        tokio::fs::rename(&tmp, &self.final_path).await?;
        let now = now_ms();
        sqlx::query(
            "INSERT INTO blobs (tag, owner, size, stored_at, expires_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(tag) DO UPDATE SET expires_at = excluded.expires_at",
        )
        .bind(&self.tag)
        .bind(&self.owner)
        .bind(self.size as i64)
        .bind(now)
        .bind(self.node.file_expiry(now).await?)
        .execute(self.node.db())
        .await?;
        Ok(self.size)
    }

    /// Throws away a failed upload.
    pub async fn abort(self) {
        if let Ok(tmp) = self.file.finish().await {
            let _ = remove_if_exists(&tmp).await;
        }
    }
}
