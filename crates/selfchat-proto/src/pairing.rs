//! Pairing an app with a mailbox server: the server shows a QR code holding a
//! [`PairingLink`]; the app scans it and sends a pairing request with the
//! one-time code and its device certificate.
//!
//! The link names the mailbox by its iroh id, so a server at home works with no
//! domain or port forwarding. A URL for the HTTP API is optional.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::IdentityId;

pub const SCHEME_PREFIX: &str = "selfchat://pair/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PairingLink {
    pub v: u8,
    /// One-time code, valid for a few minutes.
    pub code: String,
    /// The mailbox's iroh id, base64url.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// A relay where the mailbox was reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// Where the mailbox's HTTP API is, e.g. "https://mailbox.example.com".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl PairingLink {
    pub fn encode(&self) -> String {
        format!("{SCHEME_PREFIX}{}", B64.encode(serde_json::to_vec(self).expect("serializes")))
    }

    pub fn decode(input: &str) -> Result<Self> {
        let payload = input.trim().strip_prefix(SCHEME_PREFIX).ok_or(Error::InvalidPairingLink)?;
        let json = B64.decode(payload).map_err(|_| Error::InvalidPairingLink)?;
        let link: Self = serde_json::from_slice(&json).map_err(|_| Error::InvalidPairingLink)?;
        let node_ok = link.node.as_deref().is_none_or(|n| IdentityId::decode(n).is_some());
        if link.v != 1 || link.code.is_empty() || !node_ok || (link.node.is_none() && link.url.is_none()) {
            return Err(Error::InvalidPairingLink);
        }
        Ok(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKey;

    #[test]
    fn round_trip() {
        let link = PairingLink {
            v: 1,
            code: "ABCD-EFGH-JKLM".into(),
            node: Some(DeviceKey::generate().public().encode()),
            relay: Some("https://relay.example./".into()),
            url: None,
        };
        assert_eq!(PairingLink::decode(&link.encode()).unwrap(), link);
        assert!(PairingLink::decode("selfchat://add/xyz").is_err());
        let nowhere = PairingLink { node: None, relay: None, url: None, ..link };
        assert!(PairingLink::decode(&nowhere.encode()).is_err(), "needs a node id or a URL");
    }
}
