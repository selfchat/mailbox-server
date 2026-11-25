//! Setting up a mailbox server with one command, from the app.
//!
//! Pairing with a [`crate::pairing::PairingLink`] means running `pair` on
//! the server and getting the link back to the app. A setup token goes the
//! other way, so a desktop needs no QR code:
//!
//! 1. The app makes a [`SetupToken`] (its device's iroh id and a random
//!    code) and shows a `docker run` or install command holding it, for the
//!    person to paste on the server.
//! 2. The mailbox server starts with the token (`SELFCHAT_SETUP`), keeps the code as a
//!    one-time pairing code, and connects to that device under [`ALPN`]. It
//!    sends one framed [`SetupHello`], proving it knows the code, and reads
//!    one [`SetupReply`]. It tries again every so often until the device
//!    pairs or the token expires.
//! 3. The device checks the proof, answers, and pairs as usual: a
//!    [`crate::node::MailboxRequest::Pair`] to the server that connected, with
//!    the token's code.
//!
//! The proof stops anyone else from posing as the person's new mailbox
//! server: only the server that was given the token knows the code.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::IdentityId;

/// ALPN the app listens on for mailbox servers it's setting up, version 1.
pub const ALPN: &[u8] = b"selfchat/setup/1";

/// How long a token works by default: a day, to allow for a slow install.
pub const DEFAULT_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// What the app hands the server, as one string (base64url JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct SetupToken {
    pub v: u8,
    /// The device to connect to: its iroh id, base64url.
    pub device: String,
    /// A relay where the device was reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// One-time pairing code: 32 random bytes, base64url.
    pub code: String,
    /// When the token stops working, in milliseconds since the epoch.
    pub expires: i64,
}

impl SetupToken {
    /// A new token for this device, working until `expires`.
    pub fn generate(device: &IdentityId, relay: Option<String>, expires: i64) -> Self {
        let mut code = [0u8; 32];
        OsRng.fill_bytes(&mut code);
        Self { v: 1, device: device.encode(), relay, code: B64.encode(code), expires }
    }

    pub fn encode(&self) -> String {
        B64.encode(serde_json::to_vec(self).expect("serializes"))
    }

    pub fn decode(input: &str) -> Result<Self> {
        let json = B64.decode(input.trim()).map_err(|_| Error::InvalidPairingLink)?;
        let token: Self = serde_json::from_slice(&json).map_err(|_| Error::InvalidPairingLink)?;
        let code_ok = B64.decode(&token.code).is_ok_and(|c| c.len() == 32);
        if token.v != 1 || !code_ok || IdentityId::decode(&token.device).is_none() {
            return Err(Error::InvalidPairingLink);
        }
        Ok(token)
    }

    /// The pairing code the mailbox keeps. Mailboxes compare codes in upper case.
    pub fn pairing_code(&self) -> String {
        self.code.to_ascii_uppercase()
    }

    /// Proof that `node` (its iroh id) was given this token.
    pub fn proof(&self, node: &str) -> String {
        let mut h = blake3::Hasher::new_derive_key("selfchat/setup-proof/v1");
        h.update(self.code.as_bytes());
        h.update(b"\n");
        h.update(node.as_bytes());
        B64.encode(h.finalize().as_bytes())
    }

    /// Whether `hello` came from a mailbox server that was given this token. The app
    /// also checks `hello.node` is the server that connected.
    pub fn verify(&self, hello: &SetupHello, now: i64) -> bool {
        now < self.expires && constant_eq(self.proof(&hello.node).as_bytes(), hello.proof.as_bytes())
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// From the mailbox server to the device that made the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct SetupHello {
    /// The mailbox's iroh id, base64url. Pair with this mailbox.
    pub node: String,
    /// A relay where the mailbox is reachable. Hint only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    /// [`SetupToken::proof`] for `node`.
    pub proof: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SetupReply {
    /// The device will pair now. The mailbox server stops trying.
    Ok,
    /// Not this server: the proof is wrong, the token expired or was
    /// cancelled, or the device already paired a mailbox server with it. It
    /// stops trying.
    Refused,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::{decode_frame_body, encode_frame};
    use crate::identity::DeviceKey;

    #[test]
    fn round_trip_and_reject_bad_tokens() {
        let token = SetupToken::generate(&DeviceKey::generate().public(), None, 2_000);
        assert_eq!(SetupToken::decode(&token.encode()).unwrap(), token);
        assert!(SetupToken::decode("not a token").is_err());
        let short = SetupToken { code: B64.encode([1u8; 8]), ..token.clone() };
        assert!(SetupToken::decode(&short.encode()).is_err(), "the code must be 32 bytes");
        let nobody = SetupToken { device: "x".into(), ..token };
        assert!(SetupToken::decode(&nobody.encode()).is_err());
    }

    #[test]
    fn only_a_node_given_the_token_proves_it() {
        let token = SetupToken::generate(&DeviceKey::generate().public(), None, 2_000);
        let node = DeviceKey::generate().public().encode();
        let hello = SetupHello { node: node.clone(), relay: None, proof: token.proof(&node) };
        assert!(token.verify(&hello, 1_000));
        assert!(!token.verify(&hello, 2_000), "expired");
        let other = SetupToken::generate(&DeviceKey::generate().public(), None, 2_000);
        assert!(!other.verify(&hello, 1_000), "a different token");
        let posing = SetupHello { node: DeviceKey::generate().public().encode(), ..hello };
        assert!(!token.verify(&posing, 1_000), "a proof for another node");
    }

    #[test]
    fn hello_and_reply_are_tagged_and_frame() {
        let hello = SetupHello { node: "n".into(), relay: None, proof: "p".into() };
        assert_eq!(serde_json::to_string(&hello).unwrap(), r#"{"node":"n","proof":"p"}"#);
        let frame = encode_frame(&hello).unwrap();
        assert_eq!(decode_frame_body::<SetupHello>(&frame[4..]).unwrap(), hello);
        assert_eq!(serde_json::to_string(&SetupReply::Refused).unwrap(), r#"{"type":"refused"}"#);
    }
}
