//! Replacing your recovery words: moving an account to a new identity key.
//!
//! If someone else may have seen your recovery words, you make new ones.
//! The new words give a new identity key, and a [`KeyChange`] says "the
//! account that was `old` is now `new`", signed by both keys. Friends'
//! apps accept it only when both signatures check out, so it can't be
//! forged with only one of them; they then treat `new` as the same person,
//! show that the key changed with the new safety code, and refuse anything
//! that still comes from `old`.
//!
//! How it travels:
//!
//! - in each chat, as `AppMessage::KeyChange`, before the moving devices
//!   update their certificates in the chat's group;
//! - in the old identity's record on the DHT, as an `x=` entry
//!   ([`crate::record::IdentityRecord::moved`]), so friends who were away
//!   find it when they look the old key up;
//! - to the person's own mailbox servers, as `MailboxRequest::KeyChange`,
//!   which move what they keep for `old` to `new`.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{Identity, IdentityId};

/// "The account `old` is now `new`", signed by both keys.
///
/// Each signature covers, as UTF-8 lines:
///
/// ```text
/// selfchat/key-change/v1
/// <old, base64url>
/// <new, base64url>
/// <at: milliseconds since the epoch>
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct KeyChange {
    pub old: String,
    pub new: String,
    pub at: i64,
    /// By the old identity key, base64url.
    pub old_sig: String,
    /// By the new identity key, base64url.
    pub new_sig: String,
}

impl KeyChange {
    pub fn sign(old: &Identity, new: &Identity, at: i64) -> Self {
        let mut change = Self { old: old.id().encode(), new: new.id().encode(), at, old_sig: String::new(), new_sig: String::new() };
        let bytes = change.signed_bytes();
        change.old_sig = B64.encode(old.sign(&bytes).to_bytes());
        change.new_sig = B64.encode(new.sign(&bytes).to_bytes());
        change
    }

    fn signed_bytes(&self) -> Vec<u8> {
        format!("selfchat/key-change/v1\n{}\n{}\n{}", self.old, self.new, self.at).into_bytes()
    }

    /// True when both keys signed it and they differ.
    pub fn verify(&self) -> bool {
        self.old != self.new && check(&self.old, &self.old_sig, &self.signed_bytes()) && check(&self.new, &self.new_sig, &self.signed_bytes())
    }

    pub fn old_id(&self) -> Option<IdentityId> {
        IdentityId::decode(&self.old)
    }

    pub fn new_id(&self) -> Option<IdentityId> {
        IdentityId::decode(&self.new)
    }

    /// The compact form in a record's `x=` entry: `<new> <at> <old sig>
    /// <new sig>`. The old key is the record's own.
    pub fn to_record(&self) -> String {
        format!("{} {} {} {}", self.new, self.at, self.old_sig, self.new_sig)
    }

    /// Reads an `x=` entry from `old`'s record. Fails unless it verifies.
    pub fn from_record(old: &IdentityId, entry: &str) -> Result<Self> {
        let mut parts = entry.split(' ');
        let (Some(new), Some(at), Some(old_sig), Some(new_sig), None) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Error::BadEnvelope);
        };
        let change = Self {
            old: old.encode(),
            new: new.into(),
            at: at.parse().map_err(|_| Error::BadEnvelope)?,
            old_sig: old_sig.into(),
            new_sig: new_sig.into(),
        };
        if !change.verify() {
            return Err(Error::BadSignature);
        }
        Ok(change)
    }
}

fn check(key: &str, sig: &str, msg: &[u8]) -> bool {
    let Some(vk) = IdentityId::decode(key).and_then(|k| k.verifying_key()) else { return false };
    let Some(sig) = B64.decode(sig).ok().and_then(|s| Signature::from_slice(&s).ok()) else { return false };
    vk.verify(msg, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    #[test]
    fn needs_both_signatures() {
        let old = RecoveryWords::generate().identity();
        let new = RecoveryWords::generate().identity();
        let change = KeyChange::sign(&old, &new, 1_700_000_000_000);
        assert!(change.verify());

        // Someone with only the old key can't point it at their own key.
        let thief = RecoveryWords::generate().identity();
        let mut forged = change.clone();
        forged.new = thief.id().encode();
        forged.new_sig = B64.encode(thief.sign(&forged.signed_bytes()).to_bytes());
        assert!(!forged.verify());

        // Someone with only a new key can't claim an account.
        let mut claimed = KeyChange::sign(&thief, &new, 1);
        claimed.old = old.id().encode();
        assert!(!claimed.verify());

        let mut late = change.clone();
        late.at += 1;
        assert!(!late.verify());

        let same = KeyChange::sign(&old, &old, 1);
        assert!(!same.verify());
    }

    #[test]
    fn fits_in_a_record_and_reads_back() {
        let old = RecoveryWords::generate().identity();
        let new = RecoveryWords::generate().identity();
        let change = KeyChange::sign(&old, &new, 1_700_000_000_000);
        let entry = change.to_record();
        assert!(entry.len() + 2 <= 255);
        assert_eq!(KeyChange::from_record(&old.id(), &entry).unwrap(), change);
        // Under someone else's record it doesn't verify.
        assert!(KeyChange::from_record(&new.id(), &entry).is_err());
    }
}
