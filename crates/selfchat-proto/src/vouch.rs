//! Friends of friends: a friend request can show who you both know.
//!
//! When two people become friends, each app gives the other a [`Vouch`]:
//! "`friend` is my friend", signed by the one vouching (sent as
//! `AppMessage::Vouch` in their direct chat). People keep the vouches they
//! were given.
//!
//! A first contact (`FirstContact::vouches`) carries them as [`Hinted`]
//! vouches: without the voucher's key, only a hint made from the voucher and
//! the person the request is for. The recipient makes the same hint for
//! each of their own friends, so they find, and can check, exactly the
//! vouches from people they know, and learn nothing about the sender's
//! other friends. A vouch from someone who isn't their friend tells them
//! nothing they can use.
//!
//! The signature covers, as UTF-8 lines:
//!
//! ```text
//! selfchat/vouch/v1
//! <by: the one vouching, base64url>
//! <friend: the one vouched for, base64url>
//! <at: milliseconds since the epoch>
//! ```

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::identity::{Identity, IdentityId};

/// How long a vouch counts. Friends renew theirs long before.
pub const VOUCH_VALID_MS: i64 = 180 * 24 * 60 * 60 * 1000;
/// Most vouches a first contact carries (the newest).
pub const MAX_VOUCHES: usize = 50;

/// "`friend` is my friend", signed by `by`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vouch {
    pub by: String,
    pub friend: String,
    pub at: i64,
    pub sig: String,
}

/// A vouch as a first contact carries it: the voucher only as a hint for
/// the recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Hinted {
    pub hint: String,
    pub at: i64,
    pub sig: String,
}

fn signed_bytes(by: &str, friend: &str, at: i64) -> Vec<u8> {
    format!("selfchat/vouch/v1\n{by}\n{friend}\n{at}").into_bytes()
}

/// The hint for a vouch by `by`, in a request to `target`.
pub fn hint(target: &str, by: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("selfchat/vouch-hint/v1");
    h.update(target.as_bytes());
    h.update(b"\n");
    h.update(by.as_bytes());
    B64.encode(&h.finalize().as_bytes()[..16])
}

impl Vouch {
    pub fn sign(by: &Identity, friend: &IdentityId, at: i64) -> Self {
        let by_id = by.id().encode();
        let friend = friend.encode();
        let sig = B64.encode(by.sign(&signed_bytes(&by_id, &friend, at)).to_bytes());
        Self { by: by_id, friend, at, sig }
    }

    /// Signed by `by`, and not older than [`VOUCH_VALID_MS`] at `now`.
    pub fn verify(&self, now: i64) -> bool {
        let Some(vk) = IdentityId::decode(&self.by).and_then(|i| i.verifying_key()) else { return false };
        let Some(sig) = B64.decode(&self.sig).ok().and_then(|s| Signature::from_slice(&s).ok()) else { return false };
        self.by != self.friend
            && now - self.at < VOUCH_VALID_MS
            && self.at <= now + 5 * 60 * 1000
            && vk.verify(&signed_bytes(&self.by, &self.friend, self.at), &sig).is_ok()
    }

    /// This vouch as a request to `target` carries it.
    pub fn hinted(&self, target: &str) -> Hinted {
        Hinted { hint: hint(target, &self.by), at: self.at, sig: self.sig.clone() }
    }
}

impl Hinted {
    /// For a request from `sender` to `target`: which of `friends` (the
    /// target's friends) vouched for the sender, checked.
    pub fn open<'a>(&self, target: &str, sender: &str, friends: impl IntoIterator<Item = &'a str>, now: i64) -> Option<&'a str> {
        friends.into_iter().find(|f| {
            hint(target, f) == self.hint
                && Vouch { by: (*f).to_owned(), friend: sender.to_owned(), at: self.at, sig: self.sig.clone() }.verify(now)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    #[test]
    fn a_vouch_shows_only_to_someone_who_knows_the_voucher() {
        let alice = RecoveryWords::generate().identity();
        let bob = RecoveryWords::generate().identity();
        let carol = RecoveryWords::generate().identity();
        let dave = RecoveryWords::generate().identity();
        let now = 1_700_000_000_000;
        // Bob is Alice's friend, and vouches for her. Alice asks Carol, who
        // is Bob's friend too, and Dave, who isn't.
        let v = Vouch::sign(&bob, &alice.id(), now);
        assert!(v.verify(now));
        let (a, b, c, d) = (alice.id().encode(), bob.id().encode(), carol.id().encode(), dave.id().encode());
        let to_carol = v.hinted(&c);
        assert_eq!(to_carol.open(&c, &a, [d.as_str(), b.as_str()], now), Some(b.as_str()));
        assert_eq!(to_carol.open(&c, &a, [d.as_str()], now), None, "Carol only finds friends of hers");
        // The same vouch for Dave has another hint: Carol's can't be replayed.
        let to_dave = v.hinted(&d);
        assert_ne!(to_dave.hint, to_carol.hint);
        assert_eq!(to_carol.open(&d, &a, [b.as_str()], now), None);
        // Someone else can't use Alice's vouch, and it expires.
        assert_eq!(to_carol.open(&c, &d, [b.as_str()], now), None);
        assert_eq!(to_carol.open(&c, &a, [b.as_str()], now + VOUCH_VALID_MS), None);
    }

    #[test]
    fn nobody_vouches_for_themselves() {
        let alice = RecoveryWords::generate().identity();
        assert!(!Vouch::sign(&alice, &alice.id(), 1).verify(1));
    }
}
