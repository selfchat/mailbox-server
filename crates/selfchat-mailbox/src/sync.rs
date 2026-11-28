//! Copies between one owner's mailbox servers.
//!
//! The owner lists their mailboxes with the SetSiblings owner command. Each
//! one then pulls from the others what changed since it last asked:
//! new mail, which device collected what, mail that's gone, new backups and
//! the owner's settings ([`selfchat_proto::node::SyncChange`]). So mail and
//! backups are on every mailbox, and one being down changes nothing.
//! To replace a lost mailbox server, pair a new one and list it: it pulls everything
//! from the start.
//!
//! A mailbox answers sync requests only from mailboxes its owner listed. The
//! transport (iroh) is in [`crate::iroh_api`].
//!
//! On a server several people share, the siblings are the first owner's
//! (only they can list them), so only the first owner's mail, inboxes and
//! backups are copied, both ways.

use selfchat_proto::api::BackupInfo;
use selfchat_proto::envelope::{Envelope, Recipient};
use selfchat_proto::identity::DeviceCert;
use selfchat_proto::mailbox::{InboxRule, MailboxSettings, OwnerCommand};
use selfchat_proto::node::SyncChange;
use sqlx::Row;

use crate::{files, now_ms, Node, NodeError, Result, DAY_MS};

/// How far ahead of this server's clock a sibling's backup may be dated.
/// Anything later is refused, so a made-up date can't push out real backups.
const CLOCK_SKEW_MS: i64 = 10 * 60 * 1000;

/// A backup a sibling has that this mailbox doesn't, to fetch in parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WantedBackup {
    pub identity: String,
    pub info: BackupInfo,
}

impl Node {
    /// The owner's other mailbox servers (iroh ids).
    pub async fn siblings(&self) -> Result<Vec<String>> {
        Ok(self.stored_settings().await?.map(|s| s.siblings).unwrap_or_default())
    }

    pub(crate) async fn set_siblings(&self, nodes: &[String]) -> Result<()> {
        let me = self.node_id().await?;
        let mut s = self.stored_settings().await?.unwrap_or_default();
        let mut list: Vec<String> = nodes.iter().filter(|n| **n != me).cloned().collect();
        list.dedup();
        if s.siblings != list {
            s.siblings = list;
            self.store_settings(&s).await?;
        }
        Ok(())
    }

    async fn require_sibling(&self, remote: &str) -> Result<()> {
        if self.siblings().await?.iter().any(|s| s == remote) {
            Ok(())
        } else {
            Err(NodeError::NotAllowed)
        }
    }

    /// Changes after `after`, for a sibling. Returns them, where to ask from
    /// next, and whether there's more.
    pub async fn sync_changes(&self, remote: &str, after: u64, limit: u32) -> Result<(Vec<SyncChange>, u64, bool)> {
        self.require_sibling(remote).await?;
        let limit = limit.clamp(1, 500);
        let rows = sqlx::query("SELECT seq, kind, ref FROM changes WHERE seq > ? ORDER BY seq LIMIT ?")
            .bind(after as i64)
            .bind(limit as i64 + 1)
            .fetch_all(self.db())
            .await?;
        let more = rows.len() > limit as usize;
        let mut next = after;
        let mut out = Vec::new();
        // A first copy starts with the settings, so the allow-list is in
        // place before the mail it lets in.
        let first = self.first_owner().await?;
        if after == 0 {
            out.push(SyncChange::Settings { settings: self.mailbox_settings_for(first.as_deref()).await? });
        }
        for r in rows.into_iter().take(limit as usize) {
            next = r.get::<i64, _>(0) as u64;
            let kind: String = r.get(1);
            let reference: String = r.get(2);
            if let Some(change) = self.change(first.as_deref(), &kind, &reference).await? {
                out.push(change);
            }
        }
        Ok((out, next, more))
    }

    /// What a change carries, read from the live rows. None if there's
    /// nothing a sibling could use (gone since, or not about `owner`, the
    /// first owner's tag).
    async fn change(&self, owner: Option<&str>, kind: &str, reference: &str) -> Result<Option<SyncChange>> {
        let Some(owner) = owner else { return Ok(None) };
        Ok(match kind {
            "mail" => {
                let Some(r) = sqlx::query("SELECT envelope, received_at, slot FROM mail WHERE id = ?")
                    .bind(reference)
                    .fetch_optional(self.db())
                    .await?
                else {
                    return Ok(None);
                };
                let slot: String = r.get(2);
                if slot != owner && self.inbox_owner(&slot).await?.as_deref() != Some(owner) {
                    return Ok(None);
                }
                let envelope: Envelope = self.vault().open_json(&r.get::<Vec<u8>, _>(0))?;
                Some(SyncChange::Mail { id: reference.to_owned(), envelope, received_at: r.get(1) })
            }
            "acked" => {
                let Some((id, device_tag)) = reference.split_once(' ') else { return Ok(None) };
                // Only the owners' own devices are known by id; friends'
                // devices collect from the mailbox they use.
                let Some(r) = sqlx::query("SELECT cert FROM devices WHERE tag = ? AND owner = ?")
                    .bind(device_tag)
                    .bind(owner)
                    .fetch_optional(self.db())
                    .await?
                else {
                    return Ok(None);
                };
                let cert: DeviceCert = self.vault().open_json(&r.get::<Vec<u8>, _>(0))?;
                Some(SyncChange::Acked { id: id.to_owned(), device: cert.device })
            }
            "removed" => Some(SyncChange::Removed { id: reference.to_owned() }),
            "backup" => {
                let Some((of, at)) = reference.split_once(' ') else { return Ok(None) };
                if of != owner {
                    return Ok(None);
                }
                let at: i64 = at.parse().map_err(|_| NodeError::Sealed)?;
                let Some(identity) = self.owner_identity(owner).await? else { return Ok(None) };
                let Some(info) = self.backups_of(owner).await?.into_iter().find(|b| b.updated_at == at) else {
                    return Ok(None);
                };
                Some(SyncChange::Backup { identity, info })
            }
            "settings" => Some(SyncChange::Settings { settings: self.mailbox_settings_for(Some(owner)).await? }),
            _ => None,
        })
    }

    async fn owner_identity(&self, owner_tag: &str) -> Result<Option<String>> {
        match sqlx::query("SELECT identity FROM owners WHERE tag = ?").bind(owner_tag).fetch_optional(self.db()).await? {
            Some(r) => Ok(Some(self.vault().open_string(&r.get::<Vec<u8>, _>(0))?)),
            None => Ok(None),
        }
    }

    /// Part of one of an owner's backups, for a sibling.
    pub async fn sync_backup_part(&self, remote: &str, identity: &str, at: i64, offset: u64, max: usize) -> Result<(Vec<u8>, BackupInfo)> {
        self.require_sibling(remote).await?;
        self.read_backup_at(identity, at, offset, max).await
    }

    /// Applies changes pulled from sibling `from`. Returns the backups to
    /// fetch with [`Self::store_synced_backup`].
    pub async fn apply_sync(&self, from: &str, mut changes: Vec<SyncChange>) -> Result<Vec<WantedBackup>> {
        let mut wanted = Vec::new();
        // Only the first owner's things come from their siblings.
        let Some(first) = self.first_owner().await? else { return Ok(wanted) };
        // Settings first: the allow-list decides which mail is kept.
        changes.sort_by_key(|c| !matches!(c, SyncChange::Settings { .. }));
        for change in changes {
            match change {
                SyncChange::Mail { id, envelope, received_at } => self.apply_mail(&first, &id, &envelope, received_at).await?,
                SyncChange::Acked { id, device } => self.apply_ack(&first, &id, &device).await?,
                SyncChange::Removed { id } => {
                    let Some(r) = sqlx::query("SELECT slot FROM mail WHERE id = ?").bind(&id).fetch_optional(self.db()).await? else {
                        continue;
                    };
                    let slot: String = r.get(0);
                    if slot == first || self.inbox_owner(&slot).await?.as_deref() == Some(first.as_str()) {
                        sqlx::query("DELETE FROM mail WHERE id = ?").bind(&id).execute(self.db()).await?;
                    }
                }
                SyncChange::Backup { identity, info } => {
                    if self.backup_acceptable(&info).is_ok() && self.owner_tag(&identity) == first && self.is_owner(&identity).await? {
                        let have = self.backups_of(&self.owner_tag(&identity)).await?.iter().any(|b| b.updated_at == info.updated_at);
                        if !have {
                            wanted.push(WantedBackup { identity, info });
                        }
                    }
                }
                SyncChange::Settings { settings } => self.apply_settings(&first, from, settings).await?,
            }
        }
        Ok(wanted)
    }

    async fn apply_mail(&self, first: &str, id: &str, envelope: &Envelope, received_at: i64) -> Result<()> {
        let ours = match envelope.validate() {
            Ok(Recipient::Identity(identity)) => self.owner_tag(&identity.encode()) == first,
            Ok(Recipient::Inbox(inbox)) => self.inbox_owner(&self.inbox_slot(&inbox)).await?.as_deref() == Some(first),
            Err(_) => false,
        };
        let have = sqlx::query("SELECT 1 FROM mail WHERE id = ?").bind(id).fetch_optional(self.db()).await?.is_some();
        if !ours || have {
            return Ok(());
        }
        let json = serde_json::to_string(envelope).expect("envelope serializes");
        // The same limits as mail left here directly; over them, it's skipped.
        let slot = match self.slot_with_room(envelope, json.len() as u64).await {
            Ok(slot) => slot,
            Err(NodeError::Full | NodeError::NotHeld | NodeError::UnknownRecipient) => return Ok(()),
            Err(e) => return Err(e),
        };
        sqlx::query("INSERT OR IGNORE INTO mail (id, slot, envelope, size, received_at) VALUES (?, ?, ?, ?, ?)")
            .bind(id)
            .bind(&slot)
            .bind(self.vault().seal_str(&json))
            .bind(json.len() as i64)
            .bind(received_at)
            .execute(self.db())
            .await?;
        self.wake_for_slot(&slot, selfchat_proto::push::WakeKind::Mail);
        Ok(())
    }

    async fn apply_ack(&self, first: &str, id: &str, device: &str) -> Result<()> {
        let Some(r) = sqlx::query("SELECT slot FROM mail WHERE id = ? AND slot = ?")
            .bind(id)
            .bind(first)
            .fetch_optional(self.db())
            .await?
        else {
            return Ok(());
        };
        let slot: String = r.get(0);
        let mut tx = self.db().begin().await?;
        crate::record_acks(&mut tx, &slot, &self.device_tag(device), &[id.to_owned()]).await?;
        sqlx::query(
            "DELETE FROM mail WHERE id = ?1 AND
               (SELECT COUNT(*) FROM mail_acks a WHERE a.mail_id = mail.id) >=
               (SELECT COUNT(*) FROM devices d WHERE d.owner = ?2)",
        )
        .bind(id)
        .bind(&slot)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Takes the owner's settings from a sibling, changing only what
    /// differs, so the mailboxes settle instead of copying back and forth.
    /// A sibling never adds siblings here: only the owner lists them, so
    /// trust doesn't spread to servers nobody here added.
    async fn apply_settings(&self, first: &str, _from: &str, theirs: MailboxSettings) -> Result<()> {
        let mut mine = self.stored_settings().await?.unwrap_or_default();
        if mine.limits != theirs.limits {
            mine.limits = theirs.limits.clone();
            self.store_settings(&mine).await?;
        }
        // Only the first owner's inboxes: other owners' stay as they are.
        let mine = self.inbox_slots_of(first).await?;
        let current: Vec<InboxRule> =
            self.inbox_rules().await?.into_iter().filter(|r| mine.contains(&self.inbox_slot(&r.inbox))).collect();
        for rule in &theirs.inboxes {
            if !current.contains(rule) {
                self.apply_command(&OwnerCommand::Hold { rule: rule.clone() }).await?;
            }
        }
        for rule in current {
            if !theirs.inboxes.iter().any(|r| r.inbox == rule.inbox) {
                self.apply_command(&OwnerCommand::Release { inbox: rule.inbox }).await?;
            }
        }
        Ok(())
    }

    /// Whether a sibling's backup may be kept here: no bigger than an
    /// upload may be, and not dated in the future.
    pub fn backup_acceptable(&self, info: &BackupInfo) -> Result<()> {
        if info.size > self.config().max_backup_bytes {
            return Err(NodeError::TooLarge);
        }
        if info.updated_at > now_ms() + CLOCK_SKEW_MS {
            return Err(NodeError::NotAllowed);
        }
        Ok(())
    }

    /// Keeps a backup fetched from a sibling, as it was made there.
    pub async fn store_synced_backup(&self, identity: &str, info: &BackupInfo, bytes: &[u8]) -> Result<()> {
        self.backup_acceptable(info)?;
        if bytes.len() as u64 != info.size || !self.is_owner(identity).await? {
            return Err(NodeError::HashMismatch);
        }
        let owner = self.owner_tag(identity);
        files::write_sealed(self.vault(), &self.backup_path(&owner, info.updated_at), bytes).await?;
        sqlx::query("INSERT OR IGNORE INTO backups (owner, updated_at, size) VALUES (?, ?, ?)")
            .bind(&owner)
            .bind(info.updated_at)
            .bind(info.size as i64)
            .execute(self.db())
            .await?;
        let keep = self.backups_kept().await?;
        self.prune_backups(&owner, keep).await
    }

    /// Where this mailbox got to with a sibling.
    pub async fn sync_cursor(&self, sibling: &str) -> Result<u64> {
        Ok(sqlx::query("SELECT after FROM sync_cursors WHERE sibling = ?")
            .bind(self.vault().tag("sibling", sibling))
            .fetch_optional(self.db())
            .await?
            .map_or(0, |r| r.get::<i64, _>(0) as u64))
    }

    pub async fn set_sync_cursor(&self, sibling: &str, after: u64) -> Result<()> {
        sqlx::query("INSERT INTO sync_cursors (sibling, after) VALUES (?, ?) ON CONFLICT(sibling) DO UPDATE SET after = excluded.after")
            .bind(self.vault().tag("sibling", sibling))
            .bind(after as i64)
            .execute(self.db())
            .await?;
        Ok(())
    }

    /// Drops 'removed' entries old enough that every sibling has seen them.
    pub(crate) async fn sweep_changes(&self, now: i64) -> Result<()> {
        sqlx::query("DELETE FROM changes WHERE kind = 'removed' AND at < ?")
            .bind(now - 30 * DAY_MS)
            .execute(self.db())
            .await?;
        Ok(())
    }
}
