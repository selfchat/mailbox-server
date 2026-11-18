//! Linking a new device to an account.
//!
//! The new device shows a short code (e.g. `7KQ2-M9XD`, 40 bits). It
//! publishes its iroh address to the Mainline DHT under a key derived from
//! the code, so only someone with the code can find it. On an existing
//! device you type the code; it finds the new device, proves it knows the
//! code, and sends the account and its history, encrypted with a key that
//! also comes from the code and both device ids. Codes expire after
//! [`CODE_TTL_SECS`].
//!
//! Conversation over [`ALPN`], one request per bi-stream:
//!
//! 1. existing → new: [`LinkRequest::Hello`] with a proof of the code.
//!    The new device answers [`LinkResponse::Device`] with its name.
//! 2. existing → new: [`LinkRequest::Account`]: the account, sealed.
//!    The new device sets itself up and answers
//!    [`LinkResponse::KeyPackages`], one per chat, so the existing device
//!    can add it to every chat.

use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::identity::DeviceCert;

pub const ALPN: &[u8] = b"selfchat/link/1";
/// Name of the DHT record the new device publishes.
pub const RECORD_NAME: &str = "_selfchat_link";
/// How long a link code works.
pub const CODE_TTL_SECS: u32 = 10 * 60;

/// No 0/O or 1/I, so codes read aloud or typed don't get mixed up.
const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// A fresh code, shown as `XXXX-XXXX`.
pub fn new_code() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let chars: String = bytes.iter().map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

/// Accepts what someone typed: any case, with or without the dash or
/// spaces. Returns the canonical `XXXX-XXXX`, or None if it can't be a code.
pub fn normalize(input: &str) -> Option<String> {
    let chars: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .map(|c| match c {
            '0' => 'O',
            '1' => 'I',
            c => c,
        })
        .collect();
    if chars.len() != 8 || !chars.bytes().all(|b| ALPHABET.contains(&b)) {
        return None;
    }
    Some(format!("{}-{}", &chars[..4], &chars[4..]))
}

/// Secret key for the DHT record, derived from the code.
pub fn rendezvous_secret(code: &str) -> [u8; 32] {
    blake3::derive_key("selfchat/link-rendezvous/v1", code.as_bytes())
}

fn code_key(code: &str) -> [u8; 32] {
    blake3::derive_key("selfchat/link-code/v1", code.as_bytes())
}

/// Proves the existing device knows the code, bound to the new device.
pub fn hello_proof(code: &str, new_device: &str, existing_device: &str) -> String {
    let mut h = blake3::Hasher::new_keyed(&code_key(code));
    h.update(b"hello\n");
    h.update(new_device.as_bytes());
    h.update(b"\n");
    h.update(existing_device.as_bytes());
    h.finalize().to_hex().to_string()
}

/// Key that seals the account for this one transfer.
pub fn transfer_key(code: &str, new_device: &str, existing_device: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_keyed(&code_key(code));
    h.update(b"transfer\n");
    h.update(new_device.as_bytes());
    h.update(b"\n");
    h.update(existing_device.as_bytes());
    *h.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum LinkRequest {
    /// "I have the code." `from` is the existing device's certificate.
    Hello { from: DeviceCert, proof: String },
    /// The account, sealed with [`transfer_key`] (XChaCha20-Poly1305,
    /// base64). The plaintext is a JSON [`LinkAccount`].
    #[serde(rename_all = "camelCase")]
    Account { sealed: String, key_packages_needed: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum LinkResponse {
    /// The new device's name, to show "Added Adam's laptop".
    Device { name: String },
    /// The new device is set up: its certificate and key packages
    /// (base64) for the existing device to add it to every chat.
    #[serde(rename_all = "camelCase")]
    KeyPackages { cert: DeviceCert, key_packages: Vec<String> },
    Error { message: String },
}

/// What a new device receives.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkAccount {
    /// The recovery words, which hold the account key.
    pub words: String,
    /// The account's other devices, base64url ids.
    pub devices: Vec<String>,
    /// The account's data (profile, friends, chats, history), in the app's
    /// own backup format.
    pub data: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_normalize_and_derive() {
        let code = new_code();
        assert_eq!(code.len(), 9);
        assert_eq!(normalize(&code.to_lowercase().replace('-', " ")), Some(code.clone()));
        assert_eq!(normalize("7kq2 m9xd").as_deref(), Some("7KQ2-M9XD"));
        assert_eq!(normalize("7KQ2-M9X"), None);
        assert_eq!(normalize("7KQ2-M9X!"), None);
        // Typed 0 and 1 read as O and I.
        assert_eq!(normalize("0K12-M9XD").as_deref(), Some("OKI2-M9XD"));
        assert_ne!(rendezvous_secret(&code), rendezvous_secret("7KQ2-M9XD"));
        assert_ne!(hello_proof(&code, "a", "b"), hello_proof(&code, "b", "a"));
        assert_ne!(transfer_key(&code, "a", "b"), transfer_key("7KQ2-M9XD", "a", "b"));
    }
}
