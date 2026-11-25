//! Server API types: REST bodies and `/.well-known/selfchat`. Exported to
//! TypeScript as `@selfchat/server-api` for the web client.

use serde::{Deserialize, Serialize};

use crate::envelope::Envelope;
use crate::identity::DeviceCert;

pub const WELL_KNOWN_PATH: &str = "/.well-known/selfchat";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    /// A mailbox server. Sent as `personalNode`, its old name.
    PersonalNode,
    CommunityServer,
}

/// What a server is and speaks. The app's sign-in screen shows this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct WellKnown {
    pub protocol: u32,
    pub min_protocol: u32,
    pub server_version: String,
    pub modes: Vec<Mode>,
    /// Feature flags, e.g. "mailbox", "blobs", "backup", "relay".
    pub features: Vec<String>,
    /// Whether an owner has paired yet.
    pub paired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PairRequest {
    pub code: String,
    pub cert: DeviceCert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PairResponse {
    /// The identity this mailbox now holds mail and backups for.
    pub owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DepositResponse {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MailboxItem {
    pub id: String,
    pub envelope: Envelope,
    /// The mailbox's clock when it arrived, milliseconds since the epoch.
    pub received_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MailboxList {
    pub items: Vec<MailboxItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct AckRequest {
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub size: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub ok: bool,
    pub version: String,
}

/// Every error response has this body. `message` is plain words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody {
    pub message: String,
}

// From 0.10 -------------------------------------------------------------------

/// One of the owner's devices, as the mailbox sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatus {
    pub device: String,
    pub identity: String,
    /// Milliseconds since the epoch.
    pub first_seen: i64,
    /// Last time it contacted the mailbox.
    pub last_seen: i64,
    /// Mail waiting for it.
    pub waiting: u64,
}

/// What a mailbox is doing: `selfchat-server status`, `GET /v1/status`, and
/// the app's Mailbox settings. For an owner's device, only that owner's
/// devices are listed; every number covers the whole mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct NodeStatus {
    pub version: String,
    /// The mailbox's iroh id, once it has started.
    pub node_id: Option<String>,
    pub devices: Vec<DeviceStatus>,
    /// Messages held that someone hasn't collected yet, and their size.
    pub mail_waiting: u64,
    pub mail_bytes: u64,
    pub files: u64,
    pub file_bytes: u64,
    pub backups: u64,
    pub backup_bytes: u64,
    /// Everything in the mailbox's data folder, in bytes.
    pub disk_used: u64,
    /// Space left on that disk, when the mailbox can tell.
    pub disk_free: Option<u64>,
    /// From 0.12: the owner's name for this mailbox
    /// ([`crate::mailbox::OwnerCommand::SetName`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// From 0.12: when the mailbox started, in milliseconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    /// From 0.17: the mailbox is set up with a GIF service.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gifs: bool,
    /// From 0.17: friends it holds mail for may search GIFs through it
    /// ([`crate::mailbox::OwnerCommand::ShareGifs`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gifs_for_friends: bool,
}

/// `POST /v1/inbox/fetch`: mail for the inbox this key collects. Over HTTP
/// the device names itself; over iroh it's the connecting device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InboxFetchRequest {
    pub key: String,
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `POST /v1/inbox/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct InboxAckRequest {
    pub key: String,
    pub device: String,
    pub ids: Vec<String>,
}

/// `GET /v1/backups`: the owner's kept backups, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct BackupList {
    pub backups: Vec<BackupInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_from_older_nodes_still_reads() {
        // What a 0.11 mailbox sends: no name or start time.
        let old = r#"{"version":"0.11.0","nodeId":null,"devices":[],"mailWaiting":0,"mailBytes":0,"files":0,"fileBytes":0,"backups":0,"backupBytes":0,"diskUsed":0,"diskFree":null}"#;
        let status: NodeStatus = serde_json::from_str(old).unwrap();
        assert_eq!((status.name, status.started_at), (None, None));
        let named = NodeStatus { name: Some("Home server".into()), started_at: Some(5), ..status };
        let json = serde_json::to_string(&named).unwrap();
        assert!(json.contains(r#""name":"Home server","startedAt":5"#), "{json}");
    }
}
