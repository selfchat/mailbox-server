//! Friend links, also shown as a QR code.
//!
//! The short form is just the identity key:
//!
//! ```text
//! selfchat://add/<identity key, base64url>
//! ```
//!
//! That is all a friend needs: the app finds the person's devices in their
//! identity record on the DHT ([`crate::record`]), every device is certified
//! by the identity key, and their name arrives, authenticated, once the chat
//! is set up. No signature is needed because nothing in the link can be
//! swapped without changing whose link it is.
//!
//! A link may add hints for a faster first connection, so the first message
//! doesn't wait for a DHT lookup:
//!
//! ```text
//! selfchat://add/<identity>?d=<device key>&r=<relay host>
//! ```
//!
//! Hints aren't signed and don't need to be: the device must present a
//! certificate from the identity key before anything is sent to it.
//!
//! A link may also carry an invite token (`t=`), which the first request
//! sends back ([`crate::first_contact`]). Resetting the link changes the
//! token, so older links stop working for new requests.
//!
//! The older long form (signed JSON with a name, protocol v0.1) still parses.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{DeviceKey, Identity, IdentityId};

pub const SCHEME_PREFIX: &str = "selfchat://add/";
const MAX_NAME_LEN: usize = 64;
const MAX_RELAY_HOST_LEN: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendLink {
    pub identity: IdentityId,
    /// A device to try first. Hint only.
    pub device: Option<IdentityId>,
    /// The person's name, from long links only. Short links leave it to the
    /// chat setup, where it is authenticated.
    pub name: Option<String>,
    /// A relay URL where `device` was reachable. Hint only.
    pub relay: Option<String>,
    /// The invite token to send back with the first request.
    pub invite: Option<String>,
}

/// The short link: identity key only.
pub fn encode_short(identity: &IdentityId) -> String {
    format!("{SCHEME_PREFIX}{}", identity.encode())
}

/// The short link plus connection hints for a fast first connection.
pub fn encode_hinted(identity: &IdentityId, device: &IdentityId, relay: Option<&str>) -> String {
    let mut link = format!("{}?d={}", encode_short(identity), device.encode());
    if let Some(host) = relay.and_then(relay_host) {
        link.push_str("&r=");
        link.push_str(&host);
    }
    link
}

/// Adds an invite token to a short or hinted link.
pub fn with_invite(link: &str, token: &str) -> String {
    let sep = if link.contains('?') { '&' } else { '?' };
    format!("{link}{sep}t={token}")
}

fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 64 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// `https://euc1-1.relay.n0.iroh.link./` → `euc1-1.relay.n0.iroh.link`
fn relay_host(url: &str) -> Option<String> {
    let host = url.strip_prefix("https://")?.split('/').next()?.trim_end_matches('.');
    valid_host(host).then(|| host.to_owned())
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_RELAY_HOST_LEN
        && host.contains('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

/// Accepts a short or long link, or just the part after `selfchat://add/`.
pub fn decode(input: &str) -> Result<FriendLink> {
    let input = input.trim();
    let rest = input.strip_prefix(SCHEME_PREFIX).unwrap_or(input);
    let (payload, query) = rest.split_once('?').unwrap_or((rest, ""));
    let payload = payload.trim_end_matches('/');

    if let Some(identity) = IdentityId::decode(payload) {
        let mut link = FriendLink { identity, device: None, name: None, relay: None, invite: None };
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            match pair.split_once('=') {
                Some(("d", d)) => link.device = IdentityId::decode(d),
                Some(("r", r)) if valid_host(r) => link.relay = Some(format!("https://{r}./")),
                Some(("t", t)) if valid_token(t) => link.invite = Some(t.to_owned()),
                _ => {}
            }
        }
        if identity.verifying_key().is_none() {
            return Err(Error::InvalidFriendLink);
        }
        return Ok(link);
    }
    decode_long(payload)
}

// The v0.1 long form ------------------------------------------------------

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

/// The v0.1 long link: signed, with a name. Kept for older apps.
pub fn encode_long(identity: &Identity, device: &DeviceKey, name: &str, created_at: i64, relay: Option<&str>) -> String {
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

fn decode_long(payload: &str) -> Result<FriendLink> {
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
        device: Some(device),
        name: Some(wire.name),
        relay: wire.relay.filter(|r| r.len() <= 200 && r.starts_with("https://")),
        invite: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    #[test]
    fn short_link_is_short_and_round_trips() {
        let id = RecoveryWords::generate().identity().id();
        let link = encode_short(&id);
        assert_eq!(link.len(), SCHEME_PREFIX.len() + 43);
        let parsed = decode(&link).unwrap();
        assert_eq!(parsed, FriendLink { identity: id, device: None, name: None, relay: None, invite: None });
        // Just the key works too, as does a trailing slash or whitespace.
        assert_eq!(decode(&id.encode()).unwrap().identity, id);
        assert_eq!(decode(&format!(" {link}/ ")).unwrap().identity, id);
    }

    #[test]
    fn hints_round_trip() {
        let id = RecoveryWords::generate().identity().id();
        let dev = DeviceKey::generate().public();
        let link = encode_hinted(&id, &dev, Some("https://euc1-1.relay.n0.iroh.link./"));
        assert!(link.len() < 140, "{} chars", link.len());
        let parsed = decode(&link).unwrap();
        assert_eq!(parsed.identity, id);
        assert_eq!(parsed.device, Some(dev));
        assert_eq!(parsed.relay.as_deref(), Some("https://euc1-1.relay.n0.iroh.link./"));
        // Bad hints are dropped, not fatal.
        let odd = format!("{}?d=nope&r=evil/path&x=1", encode_short(&id));
        assert_eq!(decode(&odd).unwrap(), FriendLink { identity: id, device: None, name: None, relay: None, invite: None });
    }

    #[test]
    fn invite_tokens_ride_along() {
        let id = RecoveryWords::generate().identity().id();
        let dev = DeviceKey::generate().public();
        let token = crate::first_contact::invite_token(&[1u8; 32], 0);
        for base in [encode_short(&id), encode_hinted(&id, &dev, None)] {
            let parsed = decode(&with_invite(&base, &token)).unwrap();
            assert_eq!(parsed.invite.as_deref(), Some(token.as_str()));
        }
        // A link without one, or with a bad one, still works.
        assert_eq!(decode(&encode_short(&id)).unwrap().invite, None);
        assert_eq!(decode(&format!("{}?t=no%20way", encode_short(&id))).unwrap().invite, None);
    }

    #[test]
    fn long_links_still_work() {
        let id = RecoveryWords::generate().identity();
        let dev = DeviceKey::generate();
        let link = encode_long(&id, &dev, "Bob", 42, Some("https://relay.example/"));
        let parsed = decode(&link).unwrap();
        assert_eq!(parsed.identity, id.id());
        assert_eq!(parsed.device, Some(dev.public()));
        assert_eq!(parsed.name.as_deref(), Some("Bob"));
        assert_eq!(parsed.relay.as_deref(), Some("https://relay.example/"));
    }

    #[test]
    fn rejects_forged_long_links_and_junk() {
        let id = RecoveryWords::generate().identity();
        let link = encode_long(&id, &DeviceKey::generate(), "Bob", 42, None);
        let json = B64.decode(&link[SCHEME_PREFIX.len()..]).unwrap();
        let mut wire: Wire = serde_json::from_slice(&json).unwrap();
        wire.name = "Mallory".into();
        let forged = format!("{SCHEME_PREFIX}{}", B64.encode(serde_json::to_vec(&wire).unwrap()));
        assert!(decode(&forged).is_err());
        assert!(decode("https://example.com").is_err());
        assert!(decode("selfchat://add/").is_err());
    }
}
