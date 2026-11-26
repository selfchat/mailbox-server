//! Mailboxes: what holds mail while someone's devices are offline.
//!
//! A mailbox is a mailbox server, or the built-in mailbox in the desktop app
//! (the same code). It holds mail for its owner and for the friends
//! the owner chose, each by an opaque inbox ([`crate::inbox`]). Mail for
//! any other inbox is refused before anything is stored.
//!
//! - **Offer and accept.** The owner's app sends a friend a
//!   [`MailboxOffer`] in their direct chat. The friend's app answers with a
//!   [`MailboxReply`]; if accepted, it carries the friend's inbox id on
//!   that mailbox. The owner's device then adds it with
//!   [`OwnerCommand::Hold`], and the friend's app lists the mailbox in their
//!   identity record (after their own). Either side ends it with
//!   [`crate::dm::AppMessage::MailboxStop`].
//! - **Owner commands.** The owner's devices change the allow-list, limits
//!   and keep-for with a [`SignedCommand`]: an [`OwnerCommand`] signed by the
//!   device key and bound to one mailbox, so it works the same over iroh,
//!   HTTP, or inside the app.
//! - **Status.** [`MailboxStatus`] is the owner-only view: what's held, for
//!   which inbox, and how much. The owner's app knows which inbox is whose;
//!   the mailbox doesn't.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::auth::{AuthError, MAX_SKEW_MS};
use crate::identity::{DeviceCert, DeviceKey};

/// How long a mailbox keeps something nobody has collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum Keep {
    /// `{"days": 30}`
    Days(u32),
    /// `"forever"`
    Forever,
}

impl Keep {
    /// How long, in milliseconds; None for forever.
    pub fn as_ms(&self) -> Option<i64> {
        match self {
            Self::Days(d) => Some(*d as i64 * 24 * 60 * 60 * 1000),
            Self::Forever => None,
        }
    }
}

impl Default for Keep {
    fn default() -> Self {
        Self::Days(30)
    }
}

/// What a mailbox does with new mail once an inbox or the whole mailbox is
/// at its limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum WhenFull {
    /// Refuse it, with [`crate::node::ErrorCode::Full`]. The sender's app
    /// then tries the next mailbox in the recipient's record.
    #[default]
    Refuse,
    /// Delete the oldest mail in that inbox to make room.
    DeleteOldest,
}

/// Mailbox-wide limits. Every limit is optional; unset means unlimited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase", default)]
pub struct MailboxLimits {
    /// All mail held, for everyone together, in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    /// Mail held for one inbox, unless its [`InboxRule`] says otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_inbox_bytes: Option<u64>,
    /// How long mail is kept, unless its [`InboxRule`] says otherwise.
    pub keep: Keep,
    pub when_full: WhenFull,
    /// How long files the owner's devices leave for friends are kept, when
    /// not every recipient device has fetched them yet.
    pub file_keep: Keep,
    /// Only these devices (iroh ids) may deposit. Empty: anyone may, which
    /// is the default, since envelopes don't name their sender.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_from: Vec<String>,
    /// From 0.25: how many of each owner's backups are kept, newest first,
    /// from 1 to [`MAX_BACKUPS_KEPT`]. Unset: the mailbox's own setting (3
    /// unless its operator changed it). Older mailboxes ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backups_kept: Option<u32>,
}

/// The most backups [`MailboxLimits::backups_kept`] may ask for.
pub const MAX_BACKUPS_KEPT: u32 = 30;

/// One inbox a mailbox holds mail for: an entry in its allow-list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InboxRule {
    pub inbox: String,
    /// Unset: [`MailboxLimits::per_inbox_bytes`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    /// Unset: [`MailboxLimits::keep`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<Keep>,
}

/// Everything an owner sets on a mailbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase", default)]
pub struct MailboxSettings {
    pub limits: MailboxLimits,
    /// The allow-list.
    pub inboxes: Vec<InboxRule>,
    /// The owner's other mailbox servers (iroh ids), which copy mail and
    /// backups to and from this one.
    pub siblings: Vec<String>,
}

/// A change only the mailbox's owner may make. Sent as a [`SignedCommand`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum OwnerCommand {
    /// Hold mail for this inbox, or change its limits.
    Hold { rule: InboxRule },
    /// Stop holding mail for this inbox, and delete what's held.
    Release { inbox: String },
    /// Delete the mail held for this inbox, but keep holding new mail.
    Clear { inbox: String },
    SetLimits { limits: MailboxLimits },
    /// The owner's other mailbox servers. See [`MailboxSettings::siblings`].
    SetSiblings { nodes: Vec<String> },
    /// Forget one of the owner's devices: it can't collect mail or backups
    /// any more, and mail no longer waits for it.
    Unpair { device: String },
    /// Delete a file once this many devices have downloaded all of it
    /// (instead of after [`MailboxLimits::file_keep`]).
    FileRecipients { id: String, devices: u32 },
    /// Delete a file now.
    DropFile { id: String },
    /// From 0.12: a name for this mailbox, shown on all the owner's
    /// devices, such as "Home server". At most [`MAX_NAME_CHARS`]; `None`
    /// clears it. Kept by this mailbox only, not copied to siblings.
    SetName { name: Option<String> },
    /// From 0.17: let the friends this mailbox holds mail for search GIFs
    /// through it ([`crate::node::MailboxRequest::GifSearchFor`]), with the
    /// owner's GIF service. Off until the owner turns it on.
    ShareGifs { on: bool },
}

/// Longest [`OwnerCommand::SetName`], in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// An [`OwnerCommand`] signed by one of the owner's devices.
///
/// The signature covers, as UTF-8 lines:
///
/// ```text
/// selfchat/owner-command/v1
/// <node: the mailbox's iroh id>
/// <at: milliseconds since the epoch>
/// <command: exactly the JSON string in `command`>
/// ```
///
/// A mailbox accepts it only if `cert` verifies and names one of its
/// owner's devices, `node` is its own id, `at` is within
/// [`MAX_SKEW_MS`] of its clock, and `at` is later than the last command it
/// took from that device (so it can't be replayed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct SignedCommand {
    pub cert: DeviceCert,
    pub node: String,
    pub at: i64,
    /// The [`OwnerCommand`] as JSON, signed as is.
    pub command: String,
    /// Ed25519 by the device key, base64url.
    pub sig: String,
}

fn command_bytes(node: &str, at: i64, command: &str) -> Vec<u8> {
    format!("selfchat/owner-command/v1\n{node}\n{at}\n{command}").into_bytes()
}

impl SignedCommand {
    pub fn sign(device: &DeviceKey, cert: &DeviceCert, node: &str, command: &OwnerCommand, at: i64) -> Self {
        let command = serde_json::to_string(command).expect("command serializes");
        let sig = device.sign(&command_bytes(node, at, &command));
        Self { cert: cert.clone(), node: node.to_owned(), at, command, sig: B64.encode(sig.to_bytes()) }
    }

    /// Checks the certificate, signature, target mailbox and clock, and
    /// returns the command. Whether the device belongs to an owner, and the
    /// replay check on `at`, are the mailbox's job.
    pub fn verify(&self, node: &str, now: i64) -> Result<OwnerCommand, AuthError> {
        if !self.cert.verify() {
            return Err(AuthError::BadCert);
        }
        if self.node != node {
            return Err(AuthError::BadSignature);
        }
        if (now - self.at).abs() > MAX_SKEW_MS {
            return Err(AuthError::ClockSkew);
        }
        let vk = self.cert.device_id().and_then(|d| d.verifying_key()).ok_or(AuthError::BadCert)?;
        let sig = B64.decode(&self.sig).map_err(|_| AuthError::BadSignature)?;
        let sig = Signature::from_slice(&sig).map_err(|_| AuthError::BadSignature)?;
        vk.verify(&command_bytes(&self.node, self.at, &self.command), &sig)
            .map_err(|_| AuthError::BadSignature)?;
        serde_json::from_str(&self.command).map_err(|_| AuthError::BadSignature)
    }
}

/// How much is held for one inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InboxStatus {
    pub rule: InboxRule,
    pub messages: u64,
    pub bytes: u64,
    /// When the oldest held message arrived, milliseconds since the epoch.
    pub oldest: Option<i64>,
}

/// The owner-only view of a mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MailboxStatus {
    pub limits: MailboxLimits,
    pub inboxes: Vec<InboxStatus>,
    pub siblings: Vec<String>,
    /// All mail held, in bytes, including mail for the owner by identity.
    pub bytes: u64,
}

/// "I'll hold your mail." Sent as [`crate::dm::AppMessage::MailboxOffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxOffer {
    /// Chosen by the offering app; the reply echoes it.
    pub id: String,
    /// The mailbox's iroh id, base64url.
    pub mailbox: String,
    /// A relay where the mailbox was reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// How much it would hold for you. Unset: the mailbox's own limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_bytes: Option<u64>,
    /// How long it would keep your mail. Unset: the mailbox's own setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<Keep>,
}

/// The answer to a [`MailboxOffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxReply {
    /// The offer's id.
    pub id: String,
    pub accept: bool,
    /// When accepting: your inbox id on that mailbox, for the offering
    /// device to add with [`OwnerCommand::Hold`]. Never the inbox key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    fn device() -> (DeviceKey, DeviceCert) {
        let key = DeviceKey::generate();
        let cert = RecoveryWords::generate().identity().certify(&key, 1);
        (key, cert)
    }

    #[test]
    fn signed_commands_verify_only_for_their_mailbox() {
        let (key, cert) = device();
        let cmd = OwnerCommand::Hold { rule: InboxRule { inbox: "i".into(), limit_bytes: Some(10), keep: Some(Keep::Forever) } };
        let signed = SignedCommand::sign(&key, &cert, "node-a", &cmd, 1_000_000);
        assert_eq!(signed.verify("node-a", 1_000_100).unwrap(), cmd);
        assert_eq!(signed.verify("node-b", 1_000_100), Err(AuthError::BadSignature));
        assert_eq!(signed.verify("node-a", 1_000_000 + MAX_SKEW_MS + 1), Err(AuthError::ClockSkew));

        let mut changed = signed.clone();
        changed.command = serde_json::to_string(&OwnerCommand::Release { inbox: "i".into() }).unwrap();
        assert_eq!(changed.verify("node-a", 1_000_000), Err(AuthError::BadSignature));
        let mut moved = signed.clone();
        moved.at += 1;
        assert_eq!(moved.verify("node-a", 1_000_000), Err(AuthError::BadSignature));
        // Another key can't sign for this device.
        let forged = SignedCommand::sign(&DeviceKey::generate(), &cert, "node-a", &cmd, 1_000_000);
        assert_eq!(forged.verify("node-a", 1_000_000), Err(AuthError::BadSignature));
    }

    #[test]
    fn shapes_on_the_wire() {
        assert_eq!(serde_json::to_string(&Keep::Days(30)).unwrap(), r#"{"days":30}"#);
        assert_eq!(serde_json::to_string(&Keep::Forever).unwrap(), r#""forever""#);
        assert_eq!(
            serde_json::to_string(&OwnerCommand::Clear { inbox: "i".into() }).unwrap(),
            r#"{"type":"clear","inbox":"i"}"#
        );
        // Unset limits are left out and read back as unlimited.
        let limits = MailboxLimits::default();
        let json = serde_json::to_string(&limits).unwrap();
        assert_eq!(json, r#"{"keep":{"days":30},"whenFull":"refuse","fileKeep":{"days":30}}"#);
        assert_eq!(serde_json::from_str::<MailboxLimits>("{}").unwrap(), limits);
        assert_eq!(Keep::Days(1).as_ms(), Some(86_400_000));
        assert_eq!(Keep::Forever.as_ms(), None);
    }

    #[test]
    fn set_name_is_tagged() {
        let cmd = OwnerCommand::SetName { name: Some("Home server".into()) };
        assert_eq!(serde_json::to_string(&cmd).unwrap(), r#"{"type":"setName","name":"Home server"}"#);
        let clear: OwnerCommand = serde_json::from_str(r#"{"type":"setName","name":null}"#).unwrap();
        assert_eq!(clear, OwnerCommand::SetName { name: None });
    }
}
