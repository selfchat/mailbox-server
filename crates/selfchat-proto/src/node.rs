//! Talking to a personal node over iroh.
//!
//! A personal node is reached by its iroh id under [`ALPN`], like a device,
//! so it needs no domain or open port. Framing is the same as [`crate::dm`]:
//! one length-prefixed JSON [`NodeRequest`] per QUIC bi-stream, answered by
//! one [`NodeResponse`].
//!
//! - Anyone may **deposit** an envelope for one of the node's owners, and
//!   **claim key packages** for them, so a friend can start a chat while all
//!   of the owner's devices are offline.
//! - Anyone may **get a file** by its id: files are ciphertext, named by the
//!   BLAKE3 hash of that ciphertext, so the id is the only way to ask.
//! - Only the owner's devices may **fetch**, **ack**, **put key packages**,
//!   **put files** and **put or get the backup**. iroh authenticates the connecting device; its request
//!   carries the device certificate, which the node checks names that device
//!   and is signed by an owner's identity.
//!
//! An envelope's ciphertext is a serialized [`crate::dm::Request`], exactly
//! what the sender would have sent the device directly. The node can't read
//! the MLS inside it.
//!
//! From 0.10 a node is also a **mailbox** for chosen friends
//! ([`crate::mailbox`]):
//!
//! - Deposits may name an opaque inbox (v2 envelopes); the node refuses
//!   inboxes not on its allow-list before storing anything.
//! - Whoever holds an inbox key **fetches** and **acks** that inbox's mail
//!   ([`NodeRequest::FetchInbox`], [`NodeRequest::AckInbox`]). The device is
//!   the one that connected.
//! - The owner's devices change the allow-list, limits and keep-for with
//!   [`NodeRequest::Owner`], and read [`NodeRequest::MailboxStatus`] and
//!   [`NodeRequest::Status`].
//! - The owner's personal nodes copy mail and backups from each other
//!   ([`NodeRequest::SyncPull`], [`NodeRequest::SyncBackup`]). A node answers
//!   these only for nodes its owner listed with
//!   [`crate::mailbox::OwnerCommand::SetSiblings`].
//!
//! [`NodeResponse::Info`] lists `features`, so apps know what an older node
//! can't do: `"inbox"` (v2 deposits, inbox fetch, owner commands),
//! `"status"`, `"backups"` (several kept), `"sync"`; from 0.12 `"name"`
//! ([`crate::mailbox::OwnerCommand::SetName`], and `name` and `startedAt`
//! in [`crate::api::NodeStatus`]) and `"setup"` (started with a
//! [`crate::setup::SetupToken`]); from 0.16 `"gifs"` (GIF search, when the
//! node is set up with a GIF service); from 0.17 `"gifsForFriends"` (the
//! friends it holds mail for may search GIFs through it too).

use serde::{Deserialize, Serialize};

use crate::api::{BackupInfo, MailboxItem, NodeStatus};
use crate::envelope::Envelope;
use crate::identity::DeviceCert;
use crate::mailbox::{MailboxSettings, MailboxStatus, SignedCommand};

/// ALPN for apps talking to a personal node, version 1.
pub const ALPN: &[u8] = b"selfchat/node/1";

/// Key packages a device keeps on each of its nodes.
pub const KEY_PACKAGE_STOCK: usize = 10;

/// Largest piece of a file or backup in one request or response.
pub const PART_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum NodeRequest {
    /// What the node is and whether it's paired.
    Info,
    /// Pair this device using a one-time code.
    Pair { code: String, cert: DeviceCert },
    /// Leave mail for one of this node's owners.
    Deposit { envelope: Envelope },
    /// Mail this device hasn't acknowledged yet.
    Fetch { cert: DeviceCert, limit: u32 },
    /// "I have these; drop them for me."
    Ack { cert: DeviceCert, ids: Vec<String> },
    /// Replace this device's stock of key packages (base64, MLS-serialized).
    #[serde(rename_all = "camelCase")]
    PutKeyPackages { cert: DeviceCert, key_packages: Vec<String> },
    /// Take one key package for each of an owner's devices. Each is used once.
    ClaimKeyPackages { identity: String },
    /// Store part of an encrypted file (base64 `data`) so friends can fetch
    /// it while the owner's devices are offline. Parts go in order from
    /// `offset` 0; the file is kept once `total` bytes have arrived and they
    /// hash to `id`.
    PutBlob { cert: DeviceCert, id: String, offset: u64, data: String, total: u64 },
    /// Part of a stored file, from `offset`. Answered with [`NodeResponse::Part`].
    GetBlob { id: String, offset: u64 },
    /// Store part of the owner's encrypted backup, in order from 0. Replaces
    /// the previous backup once `total` bytes have arrived.
    PutBackup { cert: DeviceCert, offset: u64, data: String, total: u64 },
    /// Part of the owner's backup. Any device certified by the owner's
    /// identity may ask, so a new device restores with just the recovery
    /// words.
    GetBackup { cert: DeviceCert, offset: u64 },

    // From 0.10 ---------------------------------------------------------------
    /// Mail for the inbox this key collects ([`crate::inbox::InboxKey`]),
    /// not yet acked by the connecting device, oldest first.
    FetchInbox { key: String, limit: u32 },
    /// "This device has these; drop them for it." Mail is deleted once
    /// every device that fetched from the inbox has acked it.
    AckInbox { key: String, ids: Vec<String> },
    /// A change only the owner may make.
    Owner { command: SignedCommand },
    /// The owner-only view of what's held. Answered with
    /// [`NodeResponse::MailboxStatus`].
    MailboxStatus { cert: DeviceCert },
    /// Devices, mail waiting, files, backups and disk use. Answered with
    /// [`NodeResponse::Status`].
    Status { cert: DeviceCert },
    /// The owner's backups the node keeps, newest first. Answered with
    /// [`NodeResponse::Backups`].
    ListBackups { cert: DeviceCert },
    /// Part of one kept backup, by its `updated_at`.
    GetBackupAt { cert: DeviceCert, at: i64, offset: u64 },
    /// From a sibling node: changes after `after` (0 for everything).
    /// Answered with [`NodeResponse::Sync`].
    SyncPull { after: u64, limit: u32 },
    /// From a sibling node: part of one of the owner's backups.
    SyncBackup { identity: String, at: i64, offset: u64 },

    // From 0.16 ---------------------------------------------------------------
    /// GIFs matching `query`, or trending ones when it's empty, from the
    /// GIF service the node is set up with. The node asks for the owner,
    /// so the service sees the node, never the person. Only the owner's
    /// devices may ask. Answered with [`NodeResponse::Gifs`]; `page` comes
    /// from the last answer's `next`.
    GifSearch { cert: DeviceCert, query: String, page: u32 },
    /// Part of one GIF from the last searches, from `offset`: the small
    /// `preview` for the picker, or the whole GIF to send. Answered with
    /// [`NodeResponse::Part`].
    GifGet { cert: DeviceCert, id: String, preview: bool, offset: u64 },

    // From 0.17 ---------------------------------------------------------------
    /// [`NodeRequest::GifSearch`] for a friend this mailbox holds mail for,
    /// when its owner shares GIF search
    /// ([`crate::mailbox::OwnerCommand::ShareGifs`]). The friend proves
    /// it with the inbox key it collects mail with; the mailbox learns
    /// nothing more about them.
    GifSearchFor { key: String, query: String, page: u32 },
    /// [`NodeRequest::GifGet`] for such a friend.
    GifGetFor { key: String, id: String, preview: bool, offset: u64 },

    // From 0.18 ---------------------------------------------------------------
    /// The owner replaced their recovery words: from now on the node's
    /// owner is `change.new` ([`crate::key_change`]). The node checks both
    /// signatures and that `change.old` is its owner, moves the owner's
    /// devices, key packages and backups to the new key, and refuses the
    /// old key from then on. Answered with [`NodeResponse::Ok`]; sending it
    /// again is harmless.
    KeyChange { change: crate::key_change::KeyChange },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum NodeResponse {
    Info {
        protocol: u32,
        version: String,
        paired: bool,
        /// What this node can do; see the module docs. Empty from nodes
        /// before 0.10.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    /// Paired; the node now holds mail for this identity.
    Paired { owner: String },
    Ok,
    Mail { items: Vec<MailboxItem> },
    /// One key package per device that had one left.
    #[serde(rename_all = "camelCase")]
    KeyPackages { key_packages: Vec<String> },
    Error {
        message: String,
        retry: bool,
        /// Why, for apps to act on. Left out by nodes before 0.10.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<ErrorCode>,
    },
    /// Part of a file or backup (base64), the whole size, and for backups
    /// when it was made (milliseconds since the epoch).
    #[serde(rename_all = "camelCase")]
    Part { data: String, total: u64, updated_at: Option<i64> },
    Status { status: NodeStatus },
    MailboxStatus { status: MailboxStatus },
    Backups { backups: Vec<BackupInfo> },
    /// Changes in order. Ask again from `next` while `more` is true.
    Sync { changes: Vec<SyncChange>, next: u64, more: bool },
    /// GIFs found; ask for page `next` for more.
    Gifs { gifs: Vec<Gif>, next: Option<u32> },
}

/// A GIF found by [`NodeRequest::GifSearch`]. Sizes are in pixels; fetch it
/// with [`NodeRequest::GifGet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Gif {
    pub id: String,
    /// What it shows, for screen readers and the file name.
    pub title: String,
    pub width: u32,
    pub height: u32,
}

/// Why a request failed, in [`NodeResponse::Error`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum ErrorCode {
    /// The inbox or the mailbox is at its limit. Try the next mailbox.
    Full,
    /// This mailbox doesn't hold mail for that inbox or person. Try the
    /// next mailbox.
    NotHeld,
    /// Too many requests from you; wait a little.
    RateLimited,
    /// Only the owner's devices, or listed devices, may do that.
    NotAllowed,
    /// The command was signed before the last one this node took from that
    /// device. Sign it again with the current time.
    Replayed,
}

/// One change a sibling node copies, in [`NodeResponse::Sync`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SyncChange {
    /// New mail. `id` is the same on every node, so acks match up.
    #[serde(rename_all = "camelCase")]
    Mail { id: String, envelope: Envelope, received_at: i64 },
    /// A device collected this mail.
    Acked { id: String, device: String },
    /// This mail is gone (collected by everyone, expired or cleared).
    Removed { id: String },
    /// A new backup of an owner's; fetch it with [`NodeRequest::SyncBackup`].
    Backup { identity: String, info: BackupInfo },
    /// The owner changed the mailbox's settings.
    Settings { settings: MailboxSettings },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::{decode_frame_body, encode_frame};

    #[test]
    fn requests_are_tagged_and_frame() {
        let req = NodeRequest::ClaimKeyPackages { identity: "abc".into() };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(json, r#"{"type":"claimKeyPackages","identity":"abc"}"#);
        let frame = encode_frame(&req).unwrap();
        assert_eq!(decode_frame_body::<NodeRequest>(&frame[4..]).unwrap(), req);
    }

    #[test]
    fn info_and_errors_stay_compatible() {
        // What a 0.9 node sends still reads.
        let old: NodeResponse = serde_json::from_str(r#"{"type":"info","protocol":1,"version":"0.9.0","paired":true}"#).unwrap();
        assert_eq!(old, NodeResponse::Info { protocol: 1, version: "0.9.0".into(), paired: true, features: vec![] });
        let old: NodeResponse = serde_json::from_str(r#"{"type":"error","message":"no","retry":false}"#).unwrap();
        assert_eq!(old, NodeResponse::Error { message: "no".into(), retry: false, code: None });
        // A 0.9 app reading a 0.10 error ignores the code.
        #[derive(Deserialize, Debug, PartialEq)]
        #[serde(tag = "type", rename_all = "camelCase")]
        enum OldResponse {
            Error { message: String, retry: bool },
        }
        let new = NodeResponse::Error { message: "full".into(), retry: true, code: Some(ErrorCode::Full) };
        let json = serde_json::to_string(&new).unwrap();
        assert!(json.contains(r#""code":"full""#), "{json}");
        assert_eq!(serde_json::from_str::<OldResponse>(&json).unwrap(), OldResponse::Error { message: "full".into(), retry: true });
    }

    #[test]
    fn new_requests_are_tagged() {
        let req = NodeRequest::FetchInbox { key: "k".into(), limit: 5 };
        assert_eq!(serde_json::to_string(&req).unwrap(), r#"{"type":"fetchInbox","key":"k","limit":5}"#);
        let req = NodeRequest::SyncPull { after: 3, limit: 100 };
        assert_eq!(serde_json::to_string(&req).unwrap(), r#"{"type":"syncPull","after":3,"limit":100}"#);
    }
}
