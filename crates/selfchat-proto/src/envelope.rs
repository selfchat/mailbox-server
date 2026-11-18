//! Envelopes carry ciphertext to a recipient's personal nodes.
//!
//! The payload is an MLS message the node cannot read. The envelope names
//! only the recipient, never the sender, so a node doesn't learn who is
//! talking to its owner.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::IdentityId;

/// Largest envelope a node must accept. Media goes through blobs instead.
pub const MAX_CIPHERTEXT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    /// Wire version, currently 1.
    pub v: u8,
    /// Recipient identity, base64url.
    pub to: String,
    /// Opaque ciphertext, standard base64.
    pub ciphertext: String,
    /// Sender's clock, milliseconds since the epoch.
    pub created_at: i64,
}

impl Envelope {
    pub fn new(to: &IdentityId, ciphertext: &[u8], created_at: i64) -> Result<Self> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            v: 1,
            to: to.encode(),
            ciphertext: B64.encode(ciphertext),
            created_at,
        })
    }

    pub fn recipient(&self) -> Option<IdentityId> {
        IdentityId::decode(&self.to)
    }

    pub fn ciphertext_bytes(&self) -> Option<Vec<u8>> {
        B64.decode(&self.ciphertext).ok()
    }

    /// Checks the shape and size of an envelope from the network.
    pub fn validate(&self) -> Result<IdentityId> {
        let to = self.recipient().ok_or(Error::BadEnvelope)?;
        let ct = self.ciphertext_bytes().ok_or(Error::BadEnvelope)?;
        if self.v != 1 || ct.is_empty() {
            return Err(Error::BadEnvelope);
        }
        if ct.len() > MAX_CIPHERTEXT_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(to)
    }
}
