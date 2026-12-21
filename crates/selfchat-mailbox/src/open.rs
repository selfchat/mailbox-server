//! Open sign-up: a mailbox server anyone with its link may use, such as the
//! one selfchat runs. Off unless the server's admin turns it on.
//!
//! The link never runs out. Its code is [`OPEN_CODE`], and the app answers
//! it with a puzzle tied to its identity and this server
//! ([`selfchat_proto::first_contact`]): nothing to a person, a real cost to
//! a bot making thousands of accounts. What the code sent back looks like is
//! in [`join_code`].
//!
//! Strangers share such a server, so:
//! - everything one person keeps (messages, files, backups, unfinished
//!   uploads) fits in one [`OpenSignUp::room_bytes`];
//! - nobody who joins may change the server's settings, the first included;
//! - nothing but the newest backup is kept longer than the server's own
//!   time, whatever the app asked for;
//! - someone none of whose devices has been in touch for
//!   [`OpenSignUp::forget_after_ms`] is forgotten, with all they kept.

use selfchat_proto::first_contact::{self, ProofOfWork};
use sqlx::Row;

use crate::files::remove_if_exists;
use crate::{Node, NodeError, Result, DAY_MS};

/// The code in an open server's pairing link.
pub const OPEN_CODE: &str = "JOIN";
/// The puzzle's difficulty: a few million hashes, a second or so of work.
pub const WORK_BITS: u32 = 22;
/// Devices one person may have here, and inboxes they may hold mail for.
pub(crate) const MAX_DEVICES: i64 = 32;
const MAX_INBOXES: i64 = 200;

/// How an open server treats the people who join it.
#[derive(Debug, Clone)]
pub struct OpenSignUp {
    /// All one person may keep here, in bytes.
    pub room_bytes: u64,
    /// How many people may join.
    pub max_people: u64,
    /// Someone this long out of touch is forgotten.
    pub forget_after_ms: i64,
    /// The puzzle's difficulty ([`WORK_BITS`]).
    pub work_bits: u32,
}

impl Default for OpenSignUp {
    fn default() -> Self {
        Self { room_bytes: 500 * 1024 * 1024, max_people: 1000, forget_after_ms: 90 * DAY_MS, work_bits: WORK_BITS }
    }
}

/// What an app sends as its pairing code to join: `JOIN.<time>.<nonce>`.
pub fn join_code(work: &ProofOfWork) -> String {
    format!("{OPEN_CODE}.{}.{}", work.at, work.nonce)
}

/// The puzzle in a pairing code, if it's one for joining.
fn read_join_code(code: &str) -> Option<ProofOfWork> {
    let (at, nonce) = code.trim().strip_prefix(OPEN_CODE)?.strip_prefix('.')?.split_once('.')?;
    Some(ProofOfWork { at: at.parse().ok()?, nonce: nonce.parse().ok()? })
}

impl Node {
    pub(crate) fn open_sign_up(&self) -> Option<&OpenSignUp> {
        self.config().open.as_ref()
    }

    /// Whether `code` is a solved puzzle for `identity` to join with.
    /// False when it's an ordinary pairing code.
    pub(crate) async fn joins(&self, code: &str, identity: &str, now: i64) -> Result<bool> {
        let Some(open) = self.open_sign_up() else { return Ok(false) };
        let Some(work) = read_join_code(code) else { return Ok(false) };
        if !first_contact::verify(&work, identity, &self.node_id().await?, now / 1000, open.work_bits) {
            return Err(NodeError::BadJoin);
        }
        Ok(true)
    }

    /// Everything kept for an owner (a tag), in bytes: their mail, the
    /// inboxes they hold, files and backups.
    pub(crate) async fn owner_bytes(&self, owner: &str) -> Result<u64> {
        let used: i64 = sqlx::query(
            "SELECT (SELECT COALESCE(SUM(size), 0) FROM mail WHERE slot = ?1 OR slot IN (SELECT slot FROM inboxes WHERE owner = ?1))
                  + (SELECT COALESCE(SUM(size), 0) FROM blobs WHERE owner = ?1)
                  + (SELECT COALESCE(SUM(size), 0) FROM backups WHERE owner = ?1)",
        )
        .bind(owner)
        .fetch_one(self.db())
        .await?
        .get(0);
        Ok(used as u64)
    }

    /// Whether `size` more bytes fit in the owner's room, not counting
    /// `replacing` bytes that go when they're kept. Always, on a server
    /// that isn't open.
    pub(crate) async fn fits(&self, owner: &str, size: u64, replacing: u64) -> Result<()> {
        let Some(open) = self.open_sign_up() else { return Ok(()) };
        let used = self.owner_bytes(owner).await?.saturating_sub(replacing);
        if used.saturating_add(size) > open.room_bytes {
            return Err(NodeError::Full);
        }
        Ok(())
    }

    /// [`Self::fits`] for mail arriving in `slot`.
    pub(crate) async fn mail_fits(&self, slot: &str, size: u64) -> Result<()> {
        if self.open_sign_up().is_none() {
            return Ok(());
        }
        let owner = self.inbox_owner(slot).await?.unwrap_or_else(|| slot.to_owned());
        self.fits(&owner, size, 0).await
    }

    /// Room for one more device of `owner`.
    pub(crate) async fn device_fits(&self, owner: &str, device: &str) -> Result<()> {
        self.fits_count(
            "SELECT COUNT(*), COALESCE(MAX(tag = ?2), 0) FROM devices WHERE owner = ?1",
            owner,
            device,
            MAX_DEVICES,
        )
        .await
    }

    /// Room for one more inbox of `owner`'s.
    pub(crate) async fn inbox_fits(&self, owner: &str, slot: &str) -> Result<()> {
        self.fits_count("SELECT COUNT(*), COALESCE(MAX(slot = ?2), 0) FROM inboxes WHERE owner = ?1", owner, slot, MAX_INBOXES).await
    }

    async fn fits_count(&self, sql: &'static str, owner: &str, one: &str, most: i64) -> Result<()> {
        if self.open_sign_up().is_none() {
            return Ok(());
        }
        let r = sqlx::query(sql).bind(owner).bind(one).fetch_one(self.db()).await?;
        if r.get::<i64, _>(1) == 0 && r.get::<i64, _>(0) >= most {
            return Err(NodeError::Full);
        }
        Ok(())
    }

    /// The longest anything is kept here: what was asked for, or the
    /// server's own time on an open one if that's shorter.
    pub(crate) fn keep_at_most(&self, asked: Option<i64>) -> Option<i64> {
        match self.open_sign_up() {
            Some(_) => Some(asked.map_or(self.config().mail_ttl_ms, |ms| ms.min(self.config().mail_ttl_ms))),
            None => asked,
        }
    }

    /// Forgets people who've been out of touch too long.
    pub(crate) async fn sweep_people(&self, now: i64) -> Result<()> {
        let Some(open) = self.open_sign_up() else { return Ok(()) };
        let gone: Vec<String> = sqlx::query_scalar(
            "SELECT o.tag FROM owners o WHERE COALESCE((SELECT MAX(d.last_seen) FROM devices d WHERE d.owner = o.tag), o.added_at) < ?1",
        )
        .bind(now - open.forget_after_ms)
        .fetch_all(self.db())
        .await?;
        for owner in gone {
            self.forget_owner(&owner).await?;
        }
        Ok(())
    }

    /// Deletes an owner (a tag) and all that's kept for them.
    async fn forget_owner(&self, owner: &str) -> Result<()> {
        // Their files first: without rows, nothing would find them again.
        self.prune_backups(owner, 0).await?;
        let files: Vec<String> = sqlx::query_scalar("SELECT tag FROM blobs WHERE owner = ?").bind(owner).fetch_all(self.db()).await?;
        for tag in files {
            remove_if_exists(&self.blob_path(&tag)).await?;
        }
        let mut tx = self.db().begin().await?;
        for sql in [
            "DELETE FROM blobs WHERE owner = ?1",
            "DELETE FROM mail WHERE slot = ?1 OR slot IN (SELECT slot FROM inboxes WHERE owner = ?1)",
            "DELETE FROM inboxes WHERE owner = ?1",
            "DELETE FROM wake_targets WHERE device IN (SELECT tag FROM devices WHERE owner = ?1)",
            "DELETE FROM locked_words WHERE owner = ?1",
            "DELETE FROM devices WHERE owner = ?1",
            "DELETE FROM owners WHERE tag = ?1",
        ] {
            sqlx::query(sql).bind(owner).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        tracing::info!("forgot someone out of touch");
        Ok(())
    }
}
