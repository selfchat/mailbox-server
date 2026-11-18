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
//! - Only the owner's devices may **fetch**, **ack** and **put key
//!   packages**. iroh authenticates the connecting device; its request
//!   carries the device certificate, which the node checks names that device
//!   and is signed by an owner's identity.
//!
//! An envelope's ciphertext is a serialized [`crate::dm::Request`], exactly
//! what the sender would have sent the device directly. The node can't read
//! the MLS inside it.

use serde::{Deserialize, Serialize};

use crate::api::MailboxItem;
use crate::envelope::Envelope;
use crate::identity::DeviceCert;

/// ALPN for apps talking to a personal node, version 1.
pub const ALPN: &[u8] = b"selfchat/node/1";

/// Key packages a device keeps on each of its nodes.
pub const KEY_PACKAGE_STOCK: usize = 10;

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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum NodeResponse {
    Info { protocol: u32, version: String, paired: bool },
    /// Paired; the node now holds mail for this identity.
    Paired { owner: String },
    Ok,
    Mail { items: Vec<MailboxItem> },
    /// One key package per device that had one left.
    #[serde(rename_all = "camelCase")]
    KeyPackages { key_packages: Vec<String> },
    Error { message: String, retry: bool },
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
}
