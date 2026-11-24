//! Holding mail for friends: the allow-list, limits and keep-for.
//!
//! A node holds mail for its owners (by identity, as before) and for the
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

impl Node {
    pub(crate) fn inbox_slot(&self, inbox_id: &str) -> String {
        self.vault().tag("inbox", inbox_id)
    }

    /// This node's iroh id, base64url: what owner commands are bound to.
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
    /// The node's configured time, unless an owner set one.
    pub(crate) async fn owner_keep_ms(&self) -> Result<Option<i64>> {
        Ok(match self.stored_settings().await? {
            Some(s) => s.limits.keep.as_ms(),
            None => Some(self.config().mail_ttl_ms),
        })
    }

    // Owner commands -----------------------------------------------------------

    /// Checks and applies a command from one of the owner's devices.
    pub async fn owner_command(&self, signed: &SignedCommand) -> Result<()> {
        let cmd = signed.verify(&self.node_id().await?, now_ms()).map_err(NodeError::Auth)?;
        self.authorize(&signed.cert).await?;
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
        self.apply_command(&cmd).await
    }

    /// Applies a command without a signature: for the server's own CLI,
    /// which already has the data folder and its key.
    pub async fn apply_command(&self, cmd: &OwnerCommand) -> Result<()> {
        match cmd {
            OwnerCommand::Hold { rule } => self.hold(rule).await,
            OwnerCommand::Release { inbox } => {
                let slot = self.inbox_slot(inbox);
                sqlx::query("DELETE FROM mail WHERE slot = ?").bind(&slot).execute(self.db()).await?;
                sqlx::query("DELETE FROM inboxes WHERE slot = ?").bind(&slot).execute(self.db()).await?;
                Ok(())
            }
            OwnerCommand::Clear { inbox } => {
                sqlx::query("DELETE FROM mail WHERE slot = ?").bind(self.inbox_slot(inbox)).execute(self.db()).await?;
                Ok(())
            }
            OwnerCommand::SetLimits { limits } => {
                let mut s = self.stored_settings().await?.unwrap_or_default();
                s.limits = limits.clone();
                self.store_settings(&s).await
            }
            OwnerCommand::Unpair { .. } => self.apply_unpair(cmd).await,
            OwnerCommand::SetSiblings { nodes } => self.set_siblings(nodes).await,
            OwnerCommand::FileRecipients { id, devices } => self.set_file_recipients(id, *devices).await,
            OwnerCommand::DropFile { id } => self.drop_file(id).await,
            OwnerCommand::SetName { name } => self.set_name(name.as_deref()).await,
            OwnerCommand::ShareGifs { on } => self.set_share_gifs(*on).await,
        }
    }

    async fn hold(&self, rule: &InboxRule) -> Result<()> {
        if !inbox::valid_id(&rule.inbox) {
            return Err(NodeError::Proto(selfchat_proto::Error::BadEnvelope));
        }
        sqlx::query(
            "INSERT INTO inboxes (slot, rule, added_at) VALUES (?, ?, ?)
             ON CONFLICT(slot) DO UPDATE SET rule = excluded.rule",
        )
        .bind(self.inbox_slot(&rule.inbox))
        .bind(self.vault().seal_json(rule))
        .bind(now_ms())
        .execute(self.db())
        .await?;
        Ok(())
    }

    // Deposits -------------------------------------------------------------------

    /// Room for `size` more bytes in `slot`, under its own limit and the
    /// node's total. Makes room by deleting the slot's oldest mail if the
    /// owner chose that.
    pub(crate) async fn make_room(&self, slot: &str, slot_limit: Option<u64>, size: u64) -> Result<()> {
        let limits = self.limits().await?;
        loop {
            let used = self.slot_bytes(slot).await?;
            let total: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail").fetch_one(self.db()).await?.get(0);
            let over_slot = slot_limit.is_some_and(|l| used + size > l);
            let over_total = limits.total_bytes.is_some_and(|l| total as u64 + size > l);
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
        let limit = rule.limit_bytes.or(self.limits().await?.per_inbox_bytes);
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
        let device = self.device_tag(device);
        sqlx::query(
            "INSERT INTO inbox_devices (slot, device, last_seen) VALUES (?, ?, ?)
             ON CONFLICT(slot, device) DO UPDATE SET last_seen = excluded.last_seen",
        )
        .bind(&slot)
        .bind(&device)
        .bind(now_ms())
        .execute(self.db())
        .await?;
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
               (SELECT COUNT(*) FROM inbox_devices d WHERE d.slot = ?1)",
        )
        .bind(&slot)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // The owner's view -----------------------------------------------------------

    /// What's held, for which inbox, and how much. Owners only.
    pub async fn mailbox_status(&self, cert: &DeviceCert) -> Result<MailboxStatus> {
        self.authorize(cert).await?;
        self.mailbox_status_local().await
    }

    /// [`Self::mailbox_status`] for the server's own CLI.
    pub async fn mailbox_status_local(&self) -> Result<MailboxStatus> {
        let settings = self.mailbox_settings().await?;
        let mut inboxes = Vec::new();
        for rule in settings.inboxes {
            let r = sqlx::query("SELECT COUNT(*), COALESCE(SUM(size), 0), MIN(received_at) FROM mail WHERE slot = ?")
                .bind(self.inbox_slot(&rule.inbox))
                .fetch_one(self.db())
                .await?;
            inboxes.push(InboxStatus {
                rule,
                messages: r.get::<i64, _>(0) as u64,
                bytes: r.get::<i64, _>(1) as u64,
                oldest: r.get(2),
            });
        }
        let bytes: i64 = sqlx::query("SELECT COALESCE(SUM(size), 0) FROM mail").fetch_one(self.db()).await?.get(0);
        Ok(MailboxStatus { limits: settings.limits, inboxes, siblings: settings.siblings, bytes: bytes as u64 })
    }

    /// Deletes inbox mail past its keep-for, and forgets collecting devices
    /// that haven't been seen for as long. Returns how much mail went.
    pub(crate) async fn sweep_inboxes(&self, now: i64) -> Result<u64> {
        let default_keep = self.limits().await?.keep;
        let mut removed = 0;
        for rule in self.inbox_rules().await? {
            let Some(ms) = rule.keep.unwrap_or(default_keep).as_ms() else { continue };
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
