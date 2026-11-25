//! Envelopes carry ciphertext to a mailbox.
//!
//! The payload is an MLS message the mailbox cannot read. The envelope never
//! names the sender, so a mailbox doesn't learn who is talking to whom.
//!
//! - **v2** (from 0.10) names an opaque inbox ([`crate::inbox`]), not an
//!   identity, and pads the payload to a fixed size ([`crate::padding`]).
//!   Use it for every mailbox listed with an inbox in the recipient's
//!   identity record.
//! - **v1** names the recipient's identity. Kept for mailbox servers listed
//!   only under `n=` in the record, which may be older than 0.10.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::IdentityId;
use crate::{inbox, padding};

/// Largest envelope a mailbox must accept. Media goes through blobs instead.
pub const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    /// Wire version: 1 (by identity) or 2 (by inbox, padded).
    pub v: u8,
    /// v1: recipient identity, base64url.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// v2: the recipient's inbox id on this mailbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox: Option<String>,
    /// Opaque ciphertext, standard base64. For v2, padded.
    pub ciphertext: String,
    /// Sender's clock, milliseconds since the epoch.
    pub created_at: i64,
}

/// Who an envelope is for, once checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipient {
    /// v1: a person, by identity.
    Identity(IdentityId),
    /// v2: an inbox id.
    Inbox(String),
}

impl Envelope {
    /// A v1 envelope for `to`, for mailboxes that only know identities.
    pub fn new(to: &IdentityId, ciphertext: &[u8], created_at: i64) -> Result<Self> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            v: 1,
            to: Some(to.encode()),
            inbox: None,
            ciphertext: B64.encode(ciphertext),
            created_at,
        })
    }

    /// A v2 envelope for an inbox id, with `payload` padded to a fixed size.
    pub fn for_inbox(inbox_id: &str, payload: &[u8], created_at: i64) -> Result<Self> {
        if !inbox::valid_id(inbox_id) {
            return Err(Error::BadEnvelope);
        }
        Ok(Self {
            v: 2,
            to: None,
            inbox: Some(inbox_id.to_owned()),
            ciphertext: B64.encode(padding::pad_message(payload)?),
            created_at,
        })
    }

    /// The recipient identity of a v1 envelope.
    pub fn recipient(&self) -> Option<IdentityId> {
        self.to.as_deref().and_then(IdentityId::decode)
    }

    /// The ciphertext as sent, padding included.
    pub fn ciphertext_bytes(&self) -> Option<Vec<u8>> {
        B64.decode(&self.ciphertext).ok()
    }

    /// What the sender put in: the ciphertext, without padding for v2.
    /// Use this, not [`Self::ciphertext_bytes`], to read mail.
    pub fn payload(&self) -> Option<Vec<u8>> {
        let ct = self.ciphertext_bytes()?;
        match self.v {
            2 => padding::unpad_message(&ct).ok().map(<[u8]>::to_vec),
            _ => Some(ct),
        }
    }

    /// Checks the shape and size of an envelope from the network.
    pub fn validate(&self) -> Result<Recipient> {
        let ct = self.ciphertext_bytes().ok_or(Error::BadEnvelope)?;
        if ct.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        match (self.v, &self.to, &self.inbox) {
            (1, Some(_), None) if !ct.is_empty() => Ok(Recipient::Identity(self.recipient().ok_or(Error::BadEnvelope)?)),
            (2, None, Some(id)) if inbox::valid_id(id) && padding::is_message_size(ct.len()) => {
                padding::unpad_message(&ct)?;
                Ok(Recipient::Inbox(id.clone()))
            }
            _ => Err(Error::BadEnvelope),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DeviceKey;
    use crate::inbox::InboxKey;

    #[test]
    fn v1_is_unchanged_on_the_wire() {
        let to = DeviceKey::generate().public();
        let env = Envelope::new(&to, b"mls", 5).unwrap();
        let json = serde_json::to_string(&env).unwrap();
        assert_eq!(json, format!(r#"{{"v":1,"to":"{}","ciphertext":"bWxz","createdAt":5}}"#, to.encode()));
        // What a 0.9 app sends still reads.
        let back: Envelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back.validate().unwrap(), Recipient::Identity(to));
        assert_eq!(back.payload().unwrap(), b"mls");
    }

    #[test]
    fn v2_names_an_inbox_and_pads() {
        let id = InboxKey::derive(&[1; 32], "node").id();
        let env = Envelope::for_inbox(&id, b"hello", 5).unwrap();
        let json = serde_json::to_string(&env).unwrap();
        assert!(!json.contains("\"to\""), "{json}");
        assert_eq!(env.validate().unwrap(), Recipient::Inbox(id.clone()));
        assert_eq!(env.ciphertext_bytes().unwrap().len(), 1024);
        assert_eq!(env.payload().unwrap(), b"hello");
        assert!(Envelope::for_inbox("not-an-inbox", b"x", 5).is_err());
    }

    #[test]
    fn rejects_mixed_and_unpadded_envelopes() {
        let id = InboxKey::derive(&[1; 32], "node").id();
        let mut env = Envelope::for_inbox(&id, b"hello", 5).unwrap();
        env.ciphertext = B64.encode(b"not padded");
        assert_eq!(env.validate(), Err(Error::BadEnvelope));
        let mut both = Envelope::for_inbox(&id, b"hello", 5).unwrap();
        both.to = Some(DeviceKey::generate().public().encode());
        assert_eq!(both.validate(), Err(Error::BadEnvelope));
        let mut v1_inbox = Envelope::new(&DeviceKey::generate().public(), b"x", 5).unwrap();
        v1_inbox.inbox = Some(id);
        assert_eq!(v1_inbox.validate(), Err(Error::BadEnvelope));
    }
}
