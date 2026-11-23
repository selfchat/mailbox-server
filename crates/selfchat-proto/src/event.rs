//! The signed event log. Every message, edit and moderation action in a
//! community is an event signed by its author's identity key, chained to the
//! one before it. Any server can store and serve a copy, but none can forge
//! or change an event without it showing.
//!
//! Communities (Phase 5) use this from the first community, so mirrors
//! (Resilience) need no migration. The community key is `space` on the wire,
//! an old name kept so signed events stay the same.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{Identity, IdentityId};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// The community key, base64url. A community is its key, not a server.
    #[serde(rename = "space")]
    pub community: String,
    /// Position in the log, from 0.
    pub seq: u64,
    /// Hash of the previous event, hex. None only for seq 0.
    pub prev: Option<String>,
    /// Author's identity key, base64url.
    pub author: String,
    /// What happened, e.g. "message.post", "message.edit", "member.ban".
    pub kind: String,
    /// Kind-specific content.
    pub body: serde_json::Value,
    /// Author's clock, milliseconds since the epoch.
    pub ts: i64,
    /// Author's signature over everything above, base64url.
    pub sig: String,
}

fn signing_bytes(community: &str, seq: u64, prev: Option<&str>, author: &str, kind: &str, body: &serde_json::Value, ts: i64) -> Vec<u8> {
    // serde_json's map is sorted, so the body encodes the same everywhere.
    let body = serde_json::to_string(body).expect("json value serializes");
    format!(
        "selfchat/event/v1\n{community}\n{seq}\n{}\n{author}\n{kind}\n{ts}\n{body}",
        prev.unwrap_or("-")
    )
    .into_bytes()
}

impl Event {
    /// Signs a new event that follows `prev` (or starts the log).
    pub fn sign(
        author: &Identity,
        community: &IdentityId,
        prev: Option<&Event>,
        kind: &str,
        body: serde_json::Value,
        ts: i64,
    ) -> Self {
        let community = community.encode();
        let seq = prev.map_or(0, |p| p.seq + 1);
        let prev_hash = prev.map(|p| p.hash());
        let author_id = author.id().encode();
        let sig = author.sign(&signing_bytes(&community, seq, prev_hash.as_deref(), &author_id, kind, &body, ts));
        Self {
            community,
            seq,
            prev: prev_hash,
            author: author_id,
            kind: kind.to_owned(),
            body,
            ts,
            sig: B64.encode(sig.to_bytes()),
        }
    }

    /// BLAKE3 of the signed bytes and signature, hex.
    pub fn hash(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("selfchat/event-hash/v1");
        h.update(&signing_bytes(&self.community, self.seq, self.prev.as_deref(), &self.author, &self.kind, &self.body, self.ts));
        h.update(self.sig.as_bytes());
        h.finalize().to_hex().to_string()
    }

    /// Checks the author's signature. Whether the author may do this
    /// (roles, bans) is the community server's job.
    pub fn verify_signature(&self) -> Result<()> {
        let vk = IdentityId::decode(&self.author)
            .and_then(|a| a.verifying_key())
            .ok_or(Error::BadSignature)?;
        let sig = B64.decode(&self.sig).map_err(|_| Error::BadSignature)?;
        let sig = Signature::from_slice(&sig).map_err(|_| Error::BadSignature)?;
        vk.verify(
            &signing_bytes(&self.community, self.seq, self.prev.as_deref(), &self.author, &self.kind, &self.body, self.ts),
            &sig,
        )
        .map_err(|_| Error::BadSignature)
    }
}

/// Checks that `events` is an unbroken, correctly signed run of one log,
/// following `after` if given.
pub fn verify_chain(after: Option<&Event>, events: &[Event]) -> Result<()> {
    let mut prev = after;
    for e in events {
        e.verify_signature()?;
        let expected_seq = prev.map_or(0, |p| p.seq + 1);
        let expected_prev = prev.map(|p| p.hash());
        if e.seq != expected_seq || e.prev != expected_prev || prev.is_some_and(|p| p.community != e.community) {
            return Err(Error::BrokenHistory);
        }
        prev = Some(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{DeviceKey, RecoveryWords};
    use serde_json::json;

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let alice = RecoveryWords::generate().identity();
        let bob = RecoveryWords::generate().identity();
        let community = DeviceKey::generate().public();
        let e0 = Event::sign(&alice, &community, None, "space.create", json!({"name": "Braai club"}), 1);
        let e1 = Event::sign(&bob, &community, Some(&e0), "message.post", json!({"room": "general", "text": "hi"}), 2);
        let e2 = Event::sign(&alice, &community, Some(&e1), "message.post", json!({"text": "hey", "room": "general"}), 3);
        verify_chain(None, &[e0.clone(), e1.clone(), e2.clone()]).unwrap();
        verify_chain(Some(&e0), &[e1.clone(), e2.clone()]).unwrap();

        let mut edited = e1.clone();
        edited.body = json!({"room": "general", "text": "bye"});
        assert_eq!(verify_chain(None, &[e0.clone(), edited, e2.clone()]), Err(Error::BadSignature));

        // Dropping an event breaks the chain.
        assert_eq!(verify_chain(None, &[e0.clone(), e2.clone()]), Err(Error::BrokenHistory));
        // Reordering too.
        assert!(verify_chain(None, &[e1, e0]).is_err());
    }
}
