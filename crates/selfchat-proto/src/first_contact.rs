//! First contact from someone who isn't a friend yet: what a request to
//! start a direct chat may carry so the person it's for can tell it apart
//! from spam.
//!
//! - An **invite token** from the friend link they used. Every device of an
//!   account derives the current token from the account's secret and a
//!   counter, so "Reset my link" (raising the counter) makes every older
//!   link stop working for new requests. Existing friends never need one.
//! - A small **proof of work** tied to sender, recipient and time: about a
//!   second of CPU for a person adding a friend, and a real cost for a bot
//!   sending thousands of requests.
//!
//! Both ride along with the first [`crate::dm::Request::KeyPackage`] and
//! [`crate::dm::Request::Welcome`] as [`FirstContact`]. Apps decide whether
//! they're required; until they do, requests without them still work.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde::{Deserialize, Serialize};

/// Proof of work difficulty, in leading zero bits of the hash. About a
/// million hashes on average: well under a second on a normal computer.
/// A parameter so it can be raised if spam gets through.
pub const DEFAULT_WORK_BITS: u32 = 20;
/// How old a proof of work may be (seconds).
pub const MAX_WORK_AGE_SECS: i64 = 10 * 60;
/// How far in the future a proof of work's time may be (clock drift).
pub const MAX_WORK_SKEW_SECS: i64 = 60;

const TOKEN_CONTEXT: &str = "selfchat 2026-11 invite token v1";
const WORK_CONTEXT: &[u8] = b"selfchat/first-contact-work/v1";

/// What a first contact carries. Both parts are optional on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct FirstContact {
    /// The invite token from the friend link that was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work: Option<ProofOfWork>,
    /// From 0.19: vouches from the sender's friends, as hints only the
    /// recipient can match to friends of theirs ([`crate::vouch`]). At most
    /// [`crate::vouch::MAX_VOUCHES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vouches: Vec<crate::vouch::Hinted>,
}

/// A solved puzzle: `nonce` makes the hash of (sender, recipient, `at`,
/// `nonce`) start with enough zero bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ProofOfWork {
    /// When it was made (unix seconds).
    pub at: i64,
    pub nonce: u64,
}

/// The invite token for `counter` (0 for a new account; "Reset my link"
/// adds one). `secret` is a key every device of the account has, such as
/// one derived from the recovery words.
pub fn invite_token(secret: &[u8; 32], counter: u32) -> String {
    let mut h = blake3::Hasher::new_derive_key(TOKEN_CONTEXT);
    h.update(secret);
    h.update(&counter.to_le_bytes());
    B64.encode(&h.finalize().as_bytes()[..16])
}

/// Whether `token` is the current one. Compared in constant time.
pub fn invite_matches(secret: &[u8; 32], counter: u32, token: &str) -> bool {
    let want = invite_token(secret, counter);
    want.len() == token.len() && want.bytes().zip(token.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

fn work_hash(sender: &str, recipient: &str, at: i64, nonce: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(WORK_CONTEXT);
    h.update(&(sender.len() as u32).to_le_bytes());
    h.update(sender.as_bytes());
    h.update(&(recipient.len() as u32).to_le_bytes());
    h.update(recipient.as_bytes());
    h.update(&at.to_le_bytes());
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Finds a proof of work from `sender` to `recipient` (identity keys) made
/// at `at` (unix seconds). Takes about 2^`bits` hashes.
pub fn solve(sender: &str, recipient: &str, at: i64, bits: u32) -> ProofOfWork {
    let mut nonce = 0u64;
    loop {
        if leading_zero_bits(&work_hash(sender, recipient, at, nonce)) >= bits {
            return ProofOfWork { at, nonce };
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Whether `work` is a valid, recent proof of work from `sender` to
/// `recipient` at difficulty `bits`, as of `now` (unix seconds).
pub fn verify(work: &ProofOfWork, sender: &str, recipient: &str, now: i64, bits: u32) -> bool {
    work.at <= now + MAX_WORK_SKEW_SECS
        && work.at >= now - MAX_WORK_AGE_SECS
        && leading_zero_bits(&work_hash(sender, recipient, work.at, work.nonce)) >= bits
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_change_when_the_link_is_reset() {
        let secret = [7u8; 32];
        let t0 = invite_token(&secret, 0);
        assert_eq!(t0, invite_token(&secret, 0), "every device derives the same token");
        assert_eq!(t0.len(), 22);
        assert!(invite_matches(&secret, 0, &t0));
        assert!(!invite_matches(&secret, 1, &t0), "an older link stops working after a reset");
        assert!(!invite_matches(&[8u8; 32], 0, &t0), "another account's token doesn't match");
        assert!(!invite_matches(&secret, 0, "nope"));
    }

    #[test]
    fn proof_of_work_is_tied_to_both_people_and_the_time() {
        let (alice, bob, now) = ("alice-key", "bob-key", 1_800_000_000);
        let work = solve(alice, bob, now, 12);
        assert!(verify(&work, alice, bob, now, 12));
        assert!(verify(&work, alice, bob, now + 60, 12), "still fresh a minute later");
        assert!(!verify(&work, alice, "carol-key", now, 12), "can't be reused for someone else");
        assert!(!verify(&work, "dave-key", bob, now, 12), "or by someone else");
        assert!(!verify(&work, alice, bob, now + MAX_WORK_AGE_SECS + 1, 12), "too old");
        assert!(!verify(&work, alice, bob, now - MAX_WORK_SKEW_SECS - 1, 12), "from the future");
        assert!(!verify(&ProofOfWork { at: now, nonce: work.nonce.wrapping_add(1) }, alice, bob, now, 30));
    }

    #[test]
    fn first_contact_is_optional_on_the_wire() {
        let empty: FirstContact = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, FirstContact::default());
        assert_eq!(serde_json::to_string(&FirstContact::default()).unwrap(), "{}");
    }
}
