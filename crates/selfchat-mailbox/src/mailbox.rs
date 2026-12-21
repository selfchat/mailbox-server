//! Holding mail for friends: the allow-list, limits and keep-for.
//!
//! A mailbox holds mail for its owners (by identity, as before) and for the
//! inboxes on its allow-list ([`selfchat_proto::mailbox`]). Deposits for any
//! other inbox are refused before anything is stored. The owner's devices
//! change the settings with signed [`OwnerCommand`]s; people who run their
//! own server can also use `selfchat-server mailbox` and the config file.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use selfchat_proto::api::MailboxItem;
use selfchat_proto::identity::DeviceCert;
use selfchat_proto::inbox::{self, InboxKey};
use selfchat_proto::mailbox::{
    InboxRule, InboxStatus, Keep, MailboxLimits, MailboxSettings, MailboxStatus, OwnerCommand, SignedCommand, WhenFull,
};
use sqlx::Row;

use crate::{now_ms, record_acks, Node, NodeError, Result, DAY_MS};

const META_SETTINGS: &str = "mailbox_settings";
/// Devices that may collect one inbox, and the longest device id.
const MAX_INBOX_DEVICES: i64 = 16;
const MAX_DEVICE_ID: usize = 64;

impl Node {
    pub(crate) fn inbox_slot(&self, inbox_id: &str) -> String {
        self.vault().tag("inbox", inbox_id)
    }

    /// This mailbox's iroh id, base64url: what owner commands are bound to.
    pub async fn node_id(&self) -> Result<String> {
        let secret = self.node_secret().await?;
        let public = ed25519_dalek::SigningKey::from_bytes(&secret).verifying_key();
        Ok(selfchat_proto::identity::IdentityId(public.to_bytes()).encode())
    }

    // Settings -----------------------------------------------------------------

    /// Limits, keep-for and siblings. The allow-list is in its own table;
    /// see [`Self::mailbox_settings`] for everything together.
    pub(crate) async fn stored_settings(&self) -> Result<Option<MailboxSettings>> {
        let Some(v) = self.meta(META_SETTINGS).await? else { return Ok(None) };
        let sealed = B64.decode(v).map_err(|_| NodeError::Sealed)?;
        Ok(Some(self.vault().open_json(&sealed)?))
    }

    pub(crate) async fn store_settings(&self, s: &MailboxSettings) -> Result<()> {
        let stored = MailboxSettings { inboxes: vec![], ..s.clone() };
        self.set_meta(META_SETTINGS, &B64.encode(self.vault().seal_json(&stored))).await
    }

    pub async fn limits(&self) -> Result<MailboxLimits> {
        Ok(self.stored_settings().await?.map(|s| s.limits).unwrap_or_default())
    }

    /// The allow-list, oldest first.
    pub async fn inbox_rules(&self) -> Result<Vec<InboxRule>> {
        sqlx::query("SELECT rule FROM inboxes ORDER BY added_at, slot")
            .fetch_all(self.db())
            .await?
            .into_iter()
            .map(|r| self.vault().open_json(&r.get::<Vec<u8>, _>(0)))
            .collect()
    }

    pub(crate) async fn inbox_rule(&self, slot: &str) -> Result<Option<InboxRule>> {
        match sqlx::query("SELECT rule FROM inboxes WHERE slot = ?").bind(slot).fetch_optional(self.db()).await? {
            Some(r) => Ok(Some(self.vault().open_json(&r.get::<Vec<u8>, _>(0))?)),
            None => Ok(None),
        }
    }

    pub async fn mailbox_settings(&self) -> Result<MailboxSettings> {
        let mut s = self.stored_settings().await?.unwrap_or_default();
        s.inboxes = self.inbox_rules().await?;
        Ok(s)
    }

    /// How long mail in the owners' own slots is kept, in ms (None: forever).
    /// The mailbox's configured time, unless an owner set one.
    pub(crate) async fn owner_keep_ms(&self) -> Result<Option<i64>> {
        Ok(match self.stored_settings().await? {
            Some(s) => self.keep_at_most(s.limits.keep.as_ms()),
            None => Some(self.config().mail_ttl_ms),
        })
    }

    // Owner commands -----------------------------------------------------------

    /// Checks and applies a command from one of the owner's devices. On a
    /// server several people share, it acts only on that owner's own
    /// inboxes, devices and files; settings for the whole server are the
    /// first owner's.
    pub async fn owner_command(&self, signed: &SignedCommand) -> Result<()> {
        let cmd = signed.verify(&self.node_id().await?, now_ms()).map_err(NodeError::Auth)?;
        let identity = self.authorize(&signed.cert).await?;
        let owner = self.owner_tag(&identity);
        let taken = sqlx::query("UPDATE devices SET last_command_at = ? WHERE tag = ? AND last_command_at < ?")
            .bind(signed.at)
            .bind(self.device_tag(&signed.cert.device))
            .bind(signed.at)
            .execute(self.db())
            .await?
            .rows_affected();
        if taken != 1 {
            return Err(NodeError::Replayed);
        }
        self.apply_command_as(Some(&owner), &cmd).await
    }

    /// Applies a command without a signature: for the server's own CLI,
    /// which already has the data folder and its key, and may change
    /// anything.
    pub async fn apply_command(&self, cmd: &OwnerCommand) -> Result<()> {
        self.apply_command_as(None, cmd).await
    }

    /// Applies a command for `owner` (a tag), or for the server itself
    /// with None.
    async fn apply_command_as(&self, owner: Option<&str>, cmd: &OwnerCommand) -> Result<()> {
        // Settings for the whole server: the first owner's to change.
        if matches!(
            cmd,
            OwnerCommand::SetLimits { .. }
                | OwnerCommand::SetSiblings { .. }
                | OwnerCommand::SetName { .. }
                | OwnerCommand::ShareGifs { .. }
        ) {
            if let Some(owner) = owner {
                if !self.is_first_owner(owner).await? {
                    return Err(NodeError::NotAllowed);
                }
            }
        }
        match cmd {
            OwnerCommand::Hold { rule } => self.hold(owner, rule).await,
            OwnerCommand::Release { inbox } => {
                let slot = self.inbox_slot(inbox);
                let _step = self.inner.inbox_lock.lock().await;
                self.require_own_inbox(owner, &slot).await?;
                // One step: a deposit can't land between the two deletes.
                let mut tx = self.db().begin().await?;
                sqlx::query("DELETE FROM inboxes WHERE slot = ?").bind(&slot).execute(&mut *tx).await?;
                sqlx::query("DELETE FROM mail WHERE slot = ?").bind(&slot).execute(&mut *tx).await?;
                tx.commit().await?;
                Ok(())
            }
            OwnerCommand::Clear { inbox } => {
                let slot = self.inbox_slot(inbox);
                let _step = self.inner.inbox_lock.lock().await;
                self.require_own_inbox(owner, &slot).await?;
                sqlx::query("DELETE FROM mail WHERE slot = ?").bind(&slot).execute(self.db()).await?;
                Ok(())
            }
            OwnerCommand::SetLimits { limits } => {
                {
                    // Read, change and write back with no other change between.
                    let _step = self.inner.settings_lock.lock().await;
                    let mut s = self.stored_settings().await?.unwrap_or_default();
                    s.limits = self.with_config_limits(limits);
                    self.store_settings(&s).await?;
                }
                // Fewer backups kept takes effect straight away.
                self.prune_all_backups().await
            }
            OwnerCommand::Unpair { device } => self.unpair_for(owner, device).await.map(|_| ()),
            OwnerCommand::SetSiblings { nodes } => self.set_siblings(nodes).await,
            OwnerCommand::FileRecipients { id, devices } => {
                self.require_own_file(owner, id).await?;
                self.set_file_recipients(id, *devices).await
            }
            OwnerCommand::DropFile { id } => {
                self.require_own_file(owner, id).await?;
                self.drop_file(id).await
            }
            OwnerCommand::SetName { name } => self.set_name(name.as_deref()).await,
            OwnerCommand::ShareGifs { on } => self.set_share_gifs(*on).await,
            OwnerCommand::SetWake { device, wake } => self.set_wake(owner, device, wake.as_ref()).await,
            OwnerCommand::KeepLockedWords { words } => self.keep_locked_words(owner, words).await,
            OwnerCommand::DropLockedWords { id } => self.drop_locked_words(owner, id).await,
        }
    }

    // Whose is what ---------------------------------------------------------------

    /// The owner (tag) who paired first: the server-wide settings and the
    /// siblings are theirs.
    pub(crate) async fn first_owner(&self) -> Result<Option<String>> {
        // An open server's settings are its admin's, never the first stranger's.
        if self.open_sign_up().is_some() {
            return Ok(None);
        }
        Ok(sqlx::query("SELECT tag FROM owners ORDER BY added_at, tag LIMIT 1")
            .fetch_optional(self.db())
            .await?
            .map(|r| r.get(0)))
    }

    pub(crate) async fn is_first_owner(&self, owner: &str) -> Result<bool> {
        Ok(self.first_owner().await?.as_deref() == Some(owner))
    }

    /// The owner (tag) of a held inbox: inboxes from before owners were
    /// kept, or held from the command line, are the first owner's.
    pub(crate) async fn inbox_owner(&self, slot: &str) -> Result<Option<String>> {
        let Some(r) = sqlx::query("SELECT owner FROM inboxes WHERE slot = ?").bind(slot).fetch_optional(self.db()).await? else {
            return Ok(None);
        };
        match r.get::<Option<String>, _>(0) {
            Some(o) => Ok(Some(o)),
            None => self.first_owner().await,
        }
    }

    /// The held inboxes' slots that are `owner`'s.
    pub(crate) async fn inbox_slots_of(&self, owner: &str) -> Result<Vec<String>> {
        let first = self.is_first_owner(owner).await?;
        Ok(sqlx::query("SELECT slot FROM inboxes WHERE owner = ?1 OR (owner IS NULL AND ?2)")
            .bind(owner)
            .bind(first)
            .fetch_all(self.db())
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect())
    }

    async fn require_own_inbox(&self, owner: Option<&str>, slot: &str) -> Result<()> {
        let Some(owner) = owner else { return Ok(()) };
        match self.inbox_owner(slot).await? {
            Some(o) if o != owner => Err(NodeError::NotAllowed),
            _ => Ok(()),
        }
    }

    async fn require_own_file(&self, owner: Option<&str>, hash: &str) -> Result<()> {
        let Some(owner) = owner else { return Ok(()) };
        let tag = self.vault().tag("blob", hash);
        match sqlx::query("SELECT owner FROM blobs WHERE tag = ?").bind(&tag).fetch_optional(self.db()).await? {
            Some(r) if r.get::<String, _>(0) != owner => Err(NodeError::NotAllowed),
            Some(_) => Ok(()),
            None => Err(NodeError::NotFound),
        }
    }

    async fn hold(&self, owner: Option<&str>, rule: &InboxRule) -> Result<()> {
        if !inbox::valid_id(&rule.inbox) {
            return Err(NodeError::Proto(selfchat_proto::Error::BadEnvelope));
        }
        let slot = self.inbox_slot(&rule.inbox);
        let _step = self.inner.inbox_lock.lock().await;
        // Someone else already holds mail for this inbox here: theirs stays.
        self.require_own_inbox(owner, &slot).await?;
        if let Some(owner) = owner {
            self.inbox_fits(owner, &slot).await?;
        }
        let held = sqlx::query(
            "INSERT INTO inboxes (slot, rule, added_at, owner) VALUES (?, ?, ?, ?)
             ON CONFLICT(slot) DO UPDATE SET rule = excluded.rule
             WHERE excluded.owner IS NULL OR inboxes.owner IS NULL OR inboxes.owner = excluded.owner",
        )
        .bind(&slot)
        .bind(self.vault().seal_json(rule))
        .bind(now_ms())
        .bind(owner)
        .execute(self.db())
        .await?;
        // Two owners holding the same new inbox at once: the first one's stays.
        if held.rows_affected() == 0 {
            return Err(NodeError::NotAllowed);
        }
        Ok(())
    }

    // Deposits -------------------------------------------------------------------

    /// Room for `size` more bytes in `slot`, under its own limit and the
    /// mailbox's total. Makes room by deleting the slot's oldest mail if the
    /// owner chose that.
    pub(crate) async fn make_room(&self, slot: &str, slot_limit: Option<u64>, size: u64) -> Result<()> {
        self.mail_fits(slot, size).await?;
        let limits = self.limits().await?;
        // Until the owner sets one, a total that keeps the disk from filling.
        let total_limit = limits.total_bytes.unwrap_or(self.config().default_total_mail_bytes);
        loop {
            let used = self.slot_bytes(slot).await?;
            let total: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail").fetch_one(self.db()).await?.get(0);
            let over_slot = slot_limit.is_some_and(|l| used + size > l);
            // On an open server each person's own room is the limit.
            let over_total = self.open_sign_up().is_none() && total as u64 + size > total_limit;
            if !over_slot && !over_total {
                return Ok(());
            }
            if limits.when_full == WhenFull::Refuse || used == 0 {
                return Err(NodeError::Full);
            }
            sqlx::query("DELETE FROM mail WHERE id = (SELECT id FROM mail WHERE slot = ? ORDER BY received_at, id LIMIT 1)")
                .bind(slot)
                .execute(self.db())
                .await?;
        }
    }

    async fn slot_bytes(&self, slot: &str) -> Result<u64> {
        let used: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail WHERE slot = ?")
            .bind(slot)
            .fetch_one(self.db())
            .await?
            .get(0);
        Ok(used as u64)
    }

    /// The slot for an inbox deposit, once there's room. Refused before
    /// anything is stored if the inbox isn't on the allow-list.
    pub(crate) async fn inbox_deposit_slot(&self, inbox_id: &str, size: u64) -> Result<String> {
        let slot = self.inbox_slot(inbox_id);
        let rule = self.inbox_rule(&slot).await?.ok_or(NodeError::NotHeld)?;
        // Until the owner sets one, each friend's inbox has a default limit.
        let limit = rule.limit_bytes.or(self.limits().await?.per_inbox_bytes).or(Some(self.config().default_inbox_bytes));
        self.make_room(&slot, limit, size).await?;
        Ok(slot)
    }

    // Collecting -----------------------------------------------------------------

    pub(crate) fn held_slot(&self, key: &str) -> Result<String> {
        let key = InboxKey::decode(key).ok_or(NodeError::NotHeld)?;
        Ok(self.inbox_slot(&key.id()))
    }

    /// Mail for the inbox `key` collects that `device` hasn't acked yet.
    pub async fn fetch_inbox(&self, key: &str, device: &str, limit: u32) -> Result<Vec<MailboxItem>> {
        let slot = self.held_slot(key)?;
        if self.inbox_rule(&slot).await?.is_none() {
            return Err(NodeError::NotHeld);
        }
        if device.is_empty() || device.len() > MAX_DEVICE_ID {
            return Err(NodeError::BadCert);
        }
        let device = self.device_tag(device);
        // A few devices per inbox: someone with the key can't add so many
        // that mail is never collected by all of them and never deleted.
        // Counted and added in one statement, so devices arriving together
        // can't all be the one that fits.
        let added = sqlx::query(
            "INSERT INTO inbox_devices (slot, device, last_seen)
             SELECT ?1, ?2, ?3
             WHERE EXISTS (SELECT 1 FROM inbox_devices WHERE slot = ?1 AND device = ?2)
                OR (SELECT COUNT(*) FROM inbox_devices WHERE slot = ?1) < ?4
             ON CONFLICT(slot, device) DO UPDATE SET last_seen = excluded.last_seen",
        )
        .bind(&slot)
        .bind(&device)
        .bind(now_ms())
        .bind(MAX_INBOX_DEVICES)
        .execute(self.db())
        .await?
        .rows_affected();
        if added == 0 {
            return Err(NodeError::Full);
        }
        self.fetch_slot(&slot, &device, limit).await
    }

    /// `device` has these. Mail every device that collects the inbox has
    /// acked is deleted.
    pub async fn ack_inbox(&self, key: &str, device: &str, ids: &[String]) -> Result<()> {
        let slot = self.held_slot(key)?;
        let mut tx = self.db().begin().await?;
        record_acks(&mut tx, &slot, &self.device_tag(device), ids).await?;
        sqlx::query(
            "DELETE FROM mail WHERE slot = ?1 AND
               (SELECT COUNT(*) FROM mail_acks a WHERE a.mail_id = mail.id) >=
               (SELECT COUNT(*) FROM inbox_devices d WHERE d.slot = ?1) AND
               (SELECT COUNT(*) FROM inbox_devices d WHERE d.slot = ?1) > 0",
        )
        .bind(&slot)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // The owner's view -----------------------------------------------------------

    /// What's held, for which inbox, and how much. Owners only, and each
    /// sees only the inboxes they hold mail for and what that uses.
    pub async fn mailbox_status(&self, cert: &DeviceCert) -> Result<MailboxStatus> {
        let identity = self.authorize(cert).await?;
        self.mailbox_status_for(Some(&self.owner_tag(&identity))).await
    }

    /// [`Self::mailbox_status`] for the server's own CLI: everyone's.
    pub async fn mailbox_status_local(&self) -> Result<MailboxStatus> {
        self.mailbox_status_for(None).await
    }

    /// The allow-list and settings as `owner` (a tag) may see them: their
    /// own inboxes, and the siblings only for the first owner. Everything
    /// with None.
    pub(crate) async fn mailbox_settings_for(&self, owner: Option<&str>) -> Result<MailboxSettings> {
        let mut settings = self.mailbox_settings().await?;
        if let Some(owner) = owner {
            let mine = self.inbox_slots_of(owner).await?;
            settings.inboxes.retain(|r| mine.contains(&self.inbox_slot(&r.inbox)));
            if !self.is_first_owner(owner).await? {
                settings.siblings.clear();
            }
        }
        Ok(settings)
    }

    async fn mailbox_status_for(&self, owner: Option<&str>) -> Result<MailboxStatus> {
        let settings = self.mailbox_settings_for(owner).await?;
        let mut inboxes = Vec::new();
        let mut own_bytes = 0u64;
        for rule in settings.inboxes {
            let r = sqlx::query("SELECT COUNT(*), COALESCE(SUM(size), 0), MIN(received_at) FROM mail WHERE slot = ?")
                .bind(self.inbox_slot(&rule.inbox))
                .fetch_one(self.db())
                .await?;
            own_bytes += r.get::<i64, _>(1) as u64;
            inboxes.push(InboxStatus {
                rule,
                messages: r.get::<i64, _>(0) as u64,
                bytes: r.get::<i64, _>(1) as u64,
                oldest: r.get(2),
            });
        }
        let bytes = match owner {
            // Their inboxes and their own mail.
            Some(owner) => own_bytes + self.slot_bytes(owner).await?,
            None => sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail").fetch_one(self.db()).await?.get::<i64, _>(0) as u64,
        };
        Ok(MailboxStatus { limits: settings.limits, inboxes, siblings: settings.siblings, bytes })
    }

    /// Deletes inbox mail past its keep-for, and forgets collecting devices
    /// that haven't been seen for as long. Returns how much mail went.
    pub(crate) async fn sweep_inboxes(&self, now: i64) -> Result<u64> {
        let default_keep = self.limits().await?.keep;
        let mut removed = 0;
        for rule in self.inbox_rules().await? {
            let Some(ms) = self.keep_at_most(rule.keep.unwrap_or(default_keep).as_ms()) else { continue };
            let slot = self.inbox_slot(&rule.inbox);
            removed += sqlx::query("DELETE FROM mail WHERE slot = ? AND received_at < ?")
                .bind(&slot)
                .bind(now - ms)
                .execute(self.db())
                .await?
                .rows_affected();
            sqlx::query("DELETE FROM inbox_devices WHERE slot = ? AND last_seen < ?")
                .bind(&slot)
                .bind(now - ms.max(DAY_MS))
                .execute(self.db())
                .await?;
        }
        Ok(removed)
    }
}

/// `Keep` from a number of days, where none means forever. For the CLI and
/// config file.
pub fn keep_from_days(days: Option<u32>) -> Keep {
    days.map_or(Keep::Forever, Keep::Days)
}
