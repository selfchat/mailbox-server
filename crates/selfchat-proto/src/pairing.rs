//! Pairing an app with a personal node: the node shows a QR code holding a
//! [`PairingLink`]; the app scans it and sends a [`crate::api::PairRequest`]
//! with the one-time code and its device certificate.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const SCHEME_PREFIX: &str = "selfchat://pair/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PairingLink {
    pub v: u8,
    /// Where the app reaches the node, e.g. "https://node.example.com".
    pub url: String,
    /// One-time code, valid for a few minutes.
    pub code: String,
}

impl PairingLink {
    pub fn encode(&self) -> String {
        format!("{SCHEME_PREFIX}{}", B64.encode(serde_json::to_vec(self).expect("serializes")))
    }

    pub fn decode(input: &str) -> Result<Self> {
        let payload = input.trim().strip_prefix(SCHEME_PREFIX).ok_or(Error::InvalidPairingLink)?;
        let json = B64.decode(payload).map_err(|_| Error::InvalidPairingLink)?;
        let link: Self = serde_json::from_slice(&json).map_err(|_| Error::InvalidPairingLink)?;
        if link.v != 1 || link.code.is_empty() || link.url.is_empty() {
            return Err(Error::InvalidPairingLink);
        }
        Ok(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let link = PairingLink { v: 1, url: "https://n.example".into(), code: "abc-def".into() };
        assert_eq!(PairingLink::decode(&link.encode()).unwrap(), link);
        assert!(PairingLink::decode("selfchat://add/xyz").is_err());
    }
}
