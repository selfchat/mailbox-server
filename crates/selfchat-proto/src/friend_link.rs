//! Friend links: `selfchat://add/<payload>`, also shown as a QR code.
//!
//! The payload names the person, their identity key and the device that made
//! the link, signed by the identity so nobody can swap in another key.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{DeviceKey, Identity, IdentityId};

pub const SCHEME_PREFIX: &str = "selfchat://add/";
const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendLink {
    pub identity: IdentityId,
    pub device: IdentityId,
    pub name: String,
    pub created_at: i64,
    /// Where the device could be reached when the link was made: a relay
    /// URL. Only a hint for connecting faster, so it isn't signed; the
    /// connection itself is authenticated by the device key.
    pub relay: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    v: u8,
    id: String,
    dev: String,
    name: String,
    ts: i64,
    sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<String>,
}

fn signed_bytes(id: &str, dev: &str, name: &str, ts: i64) -> Vec<u8> {
    format!("selfchat/friend-link/v1\n{id}\n{dev}\n{ts}\n{name}").into_bytes()
}

pub fn encode(identity: &Identity, device: &DeviceKey, name: &str, created_at: i64) -> String {
    encode_with_relay(identity, device, name, created_at, None)
}

/// Like [`encode`], with a relay hint for a faster first connection.
pub fn encode_with_relay(identity: &Identity, device: &DeviceKey, name: &str, created_at: i64, relay: Option<&str>) -> String {
    let id = identity.id().encode();
    let dev = device.public().encode();
    let name: String = name.chars().take(MAX_NAME_LEN).collect();
    let sig = identity.sign(&signed_bytes(&id, &dev, &name, created_at));
    let wire = Wire {
        v: 1,
        id,
        dev,
        name,
        ts: created_at,
        sig: B64.encode(sig.to_bytes()),
        relay: relay.filter(|r| r.len() <= 200 && r.starts_with("https://")).map(str::to_owned),
    };
    let json = serde_json::to_vec(&wire).expect("wire struct serializes");
    format!("{SCHEME_PREFIX}{}", B64.encode(json))
}

/// Accepts the full link, or just the payload if someone pasted only that.
pub fn decode(input: &str) -> Result<FriendLink> {
    let input = input.trim();
    let payload = input.strip_prefix(SCHEME_PREFIX).unwrap_or(input);
    let json = B64.decode(payload).map_err(|_| Error::InvalidFriendLink)?;
    let wire: Wire = serde_json::from_slice(&json).map_err(|_| Error::InvalidFriendLink)?;
    if wire.v != 1 || wire.name.chars().count() > MAX_NAME_LEN {
        return Err(Error::InvalidFriendLink);
    }
    let identity = IdentityId::decode(&wire.id).ok_or(Error::InvalidFriendLink)?;
    let device = IdentityId::decode(&wire.dev).ok_or(Error::InvalidFriendLink)?;
    let vk = identity.verifying_key().ok_or(Error::InvalidFriendLink)?;
    let sig = B64.decode(&wire.sig).map_err(|_| Error::InvalidFriendLink)?;
    let sig = Signature::from_slice(&sig).map_err(|_| Error::InvalidFriendLink)?;
    vk.verify(&signed_bytes(&wire.id, &wire.dev, &wire.name, wire.ts), &sig)
        .map_err(|_| Error::InvalidFriendLink)?;
    Ok(FriendLink {
        identity,
        device,
        name: wire.name,
        created_at: wire.ts,
        relay: wire.relay.filter(|r| r.len() <= 200 && r.starts_with("https://")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    #[test]
    fn round_trip() {
        let id = RecoveryWords::generate().identity();
        let dev = DeviceKey::generate();
        let link = encode(&id, &dev, "Thando", 42);
        assert!(link.starts_with(SCHEME_PREFIX));
        let parsed = decode(&link).unwrap();
        assert_eq!(parsed.identity, id.id());
        assert_eq!(parsed.device, dev.public());
        assert_eq!(parsed.name, "Thando");
        assert_eq!(parsed.relay, None);
        let hinted = encode_with_relay(&id, &dev, "Thando", 42, Some("https://relay.example/"));
        assert_eq!(decode(&hinted).unwrap().relay.as_deref(), Some("https://relay.example/"));
        // Payload alone works too.
        assert_eq!(decode(&link[SCHEME_PREFIX.len()..]).unwrap(), parsed);
    }

    #[test]
    fn rejects_swapped_name() {
        let id = RecoveryWords::generate().identity();
        let link = encode(&id, &DeviceKey::generate(), "Thando", 42);
        let json = B64.decode(&link[SCHEME_PREFIX.len()..]).unwrap();
        let mut wire: Wire = serde_json::from_slice(&json).unwrap();
        wire.name = "Mallory".into();
        let forged = format!("{SCHEME_PREFIX}{}", B64.encode(serde_json::to_vec(&wire).unwrap()));
        assert!(decode(&forged).is_err());
        assert!(decode("https://example.com").is_err());
    }
}
