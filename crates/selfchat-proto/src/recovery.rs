//! Friend recovery: friends you trust help you get back into your account.
//!
//! The 32 bytes behind your recovery words ([`RecoveryWords::entropy`]) are
//! split with Shamir's secret sharing over GF(2^8): any `threshold` of the
//! `count` shares rebuild them, and fewer reveal nothing at all about them.
//! Each friend's devices keep one [`Share`], sent inside your direct chat
//! with them (`AppMessage::RecoveryShare`), so it is encrypted to them and
//! no mailbox can read it. Splitting again makes a new `set`; friends keep
//! only the newest set from each person, and `AppMessage::RecoveryDrop`
//! asks a friend who is no longer in it to delete theirs.
//!
//! Getting back in, on a new device that has nothing yet:
//!
//! 1. The new device makes a one-time [`HelpKey`] and shows a help link
//!    ([`HelpRequest`]) to send to your friends, with a short
//!    [`HelpRequest::code`].
//! 2. A friend opens the link, picks whose account it is from the shares
//!    they hold, and compares the code with you, in person or on a call.
//!    Only if it matches do they approve.
//! 3. Their device connects to the new device under [`ALPN`] and sends one
//!    [`HelpAnswer`]: their share, sealed to the help key ([`seal_to`]).
//! 4. With `threshold` shares the new device rebuilds the words
//!    ([`combine`]), checks they belong to the account the shares name,
//!    and carries on as if the words had been typed in.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::identity::{DeviceCert, IdentityId, RecoveryWords};

/// ALPN a new device listens on while it waits for its friends' help.
pub const ALPN: &[u8] = b"selfchat/recovery/1";

/// Fewest friends a split may need, so no single friend can open it.
pub const MIN_THRESHOLD: u8 = 2;
/// Most friends one split may have.
pub const MAX_FRIENDS: u8 = 10;

/// One friend's piece of your recovery words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Share {
    /// Which split this belongs to. A new split has a new set.
    pub set: String,
    /// Whose account it helps open (their identity key, base64url), so the
    /// friend holding it knows whose it is, and the new device can check
    /// what it rebuilds.
    pub account: String,
    /// How many shares rebuild the words.
    pub threshold: u8,
    /// How many shares there are.
    pub count: u8,
    /// This share's x coordinate, 1 to `count`.
    pub index: u8,
    /// The share's 32 bytes, base64url.
    pub data: String,
}

impl Share {
    fn bytes(&self) -> Result<[u8; 32]> {
        B64.decode(&self.data).ok().and_then(|b| b.try_into().ok()).ok_or(Error::BadEnvelope)
    }
}

/// Splits `words` into `count` shares, any `threshold` of which rebuild them.
pub fn split(words: &RecoveryWords, threshold: u8, count: u8) -> Result<Vec<Share>> {
    if threshold < MIN_THRESHOLD || threshold > count || count > MAX_FRIENDS {
        return Err(Error::BadEnvelope);
    }
    let secret = words.entropy();
    let mut set = [0u8; 16];
    rand::fill(&mut set[..]);
    let set = B64.encode(set);
    let account = words.identity().id().encode();
    // coefficients[b] = the random polynomial for byte b, constant term first.
    let mut coefficients = Zeroizing::new(vec![0u8; 32 * threshold as usize]);
    rand::fill(&mut coefficients[..]);
    for b in 0..32 {
        coefficients[b * threshold as usize] = secret[b];
    }
    let shares = (1..=count)
        .map(|x| {
            let mut y = Zeroizing::new([0u8; 32]);
            for (b, out) in y.iter_mut().enumerate() {
                let poly = &coefficients[b * threshold as usize..(b + 1) * threshold as usize];
                // Horner's rule, highest coefficient first.
                *out = poly.iter().rev().fold(0u8, |acc, &c| gf_mul(acc, x) ^ c);
            }
            Share { set: set.clone(), account: account.clone(), threshold, count, index: x, data: B64.encode(*y) }
        })
        .collect();
    Ok(shares)
}

/// Rebuilds the words from at least `threshold` shares of one set, and
/// checks they open the account the shares name.
pub fn combine(shares: &[Share]) -> Result<RecoveryWords> {
    let first = shares.first().ok_or(Error::BadEnvelope)?;
    let mut picked: Vec<&Share> = Vec::new();
    for s in shares {
        if s.set != first.set || s.account != first.account || s.threshold != first.threshold || s.index == 0 {
            return Err(Error::BadEnvelope);
        }
        if !picked.iter().any(|p| p.index == s.index) {
            picked.push(s);
        }
    }
    if picked.len() < first.threshold as usize {
        return Err(Error::BadEnvelope);
    }
    picked.truncate(first.threshold as usize);
    let points: Vec<(u8, [u8; 32])> = picked.iter().map(|s| Ok((s.index, s.bytes()?))).collect::<Result<_>>()?;
    let mut secret = Zeroizing::new([0u8; 32]);
    for (j, (xj, yj)) in points.iter().enumerate() {
        // Lagrange basis at 0: prod over m != j of x_m / (x_m - x_j).
        let mut basis = 1u8;
        for (m, (xm, _)) in points.iter().enumerate() {
            if m != j {
                basis = gf_mul(basis, gf_div(*xm, xm ^ xj));
            }
        }
        for b in 0..32 {
            secret[b] ^= gf_mul(yj[b], basis);
        }
    }
    let words = RecoveryWords::from_entropy(&secret);
    if words.identity().id().encode() != first.account {
        return Err(Error::InvalidRecoveryWords);
    }
    Ok(words)
}

/// Multiplication in GF(2^8) with the AES polynomial, in constant time.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        out ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & carry);
        b >>= 1;
    }
    out
}

/// a / b in GF(2^8), b != 0: a * b^254.
fn gf_div(a: u8, b: u8) -> u8 {
    let mut inv = 1u8;
    let mut base = b;
    let mut e = 254u8;
    while e > 0 {
        if e & 1 == 1 {
            inv = gf_mul(inv, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    gf_mul(a, inv)
}

/// A new device's one-time key for receiving shares. Never stored.
pub struct HelpKey(StaticSecret);

impl HelpKey {
    pub fn generate() -> Self {
        Self(StaticSecret::from(rand::random::<[u8; 32]>()))
    }

    pub fn public(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Opens something [`seal_to`] sealed to this key.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 32 + 24 {
            return Err(Error::BadEnvelope);
        }
        let (sender, rest) = sealed.split_at(32);
        let (nonce, ct) = rest.split_at(24);
        let sender: [u8; 32] = sender.try_into().map_err(|_| Error::BadEnvelope)?;
        let shared = self.0.diffie_hellman(&PublicKey::from(sender));
        let key = seal_key(shared.as_bytes(), &sender, &self.public());
        XChaCha20Poly1305::new((&*key).into())
            .decrypt(&XNonce::try_from(nonce).map_err(|_| Error::BadEnvelope)?, Payload { msg: ct, aad: SEAL_AAD })
            .map_err(|_| Error::BadSignature)
    }
}

const SEAL_LABEL: &str = "selfchat/recovery-help/v1";
const SEAL_AAD: &[u8] = b"selfchat/recovery-help/v1";

fn seal_key(shared: &[u8; 32], sender: &[u8; 32], recipient: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key(SEAL_LABEL);
    h.update(shared);
    h.update(sender);
    h.update(recipient);
    Zeroizing::new(*h.finalize().as_bytes())
}

/// Seals `plaintext` to a [`HelpKey`]'s public half: a one-time X25519 key,
/// then XChaCha20-Poly1305. Output: `sender public (32) || nonce (24) ||
/// ciphertext`.
pub fn seal_to(recipient: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mine = StaticSecret::from(rand::random::<[u8; 32]>());
    let sender = PublicKey::from(&mine).to_bytes();
    let shared = mine.diffie_hellman(&PublicKey::from(*recipient));
    let key = seal_key(shared.as_bytes(), &sender, recipient);
    let mut nonce = [0u8; 24];
    rand::fill(&mut nonce[..]);
    let ct = XChaCha20Poly1305::new((&*key).into())
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: SEAL_AAD })
        .map_err(|_| Error::BadEnvelope)?;
    let mut out = Vec::with_capacity(32 + 24 + ct.len());
    out.extend_from_slice(&sender);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub const HELP_PREFIX: &str = "selfchat://help/";

/// What a new device asks friends to open: where to send a share, and the
/// key to seal it to.
///
/// ```text
/// selfchat://help/<device id>?k=<help key>&r=<relay host>
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelpRequest {
    /// The new device's iroh endpoint id.
    pub device: IdentityId,
    /// [`HelpKey::public`].
    pub key: [u8; 32],
    /// A relay where the device can be reached. Hint only.
    pub relay: Option<String>,
}

impl HelpRequest {
    pub fn encode(&self) -> String {
        let mut link = format!("{HELP_PREFIX}{}?k={}", self.device.encode(), B64.encode(self.key));
        if let Some(r) = self.relay.as_deref().map(|r| r.trim_start_matches("https://").trim_end_matches('/')) {
            if !r.is_empty() && r.len() <= 100 && r.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) {
                link.push_str("&r=");
                link.push_str(r);
            }
        }
        link
    }

    pub fn parse(link: &str) -> Result<Self> {
        let rest = link.trim().strip_prefix(HELP_PREFIX).ok_or(Error::BadEnvelope)?;
        let (device, query) = rest.split_once('?').ok_or(Error::BadEnvelope)?;
        let device = IdentityId::decode(device).ok_or(Error::BadEnvelope)?;
        let mut key = None;
        let mut relay = None;
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("k", k)) => key = B64.decode(k).ok().and_then(|b| b.try_into().ok()),
                Some(("r", r)) if !r.is_empty() && r.len() <= 100 && r.chars().all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c)) => {
                    relay = Some(format!("https://{r}/"))
                }
                _ => {}
            }
        }
        Ok(Self { device, key: key.ok_or(Error::BadEnvelope)?, relay })
    }

    /// A short code both screens show, so a friend can check, in person or
    /// on a call, that the request came from you: 12 digits in 3 groups.
    pub fn code(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("selfchat/help-code/v1");
        h.update(&self.device.0);
        h.update(&self.key);
        let d = h.finalize();
        d.as_bytes()[..6]
            .chunks(2)
            .map(|c| format!("{:04}", u16::from_be_bytes([c[0], c[1]]) as u32 % 10_000))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What a friend's device sends a new device under [`ALPN`]: one share,
/// sealed with [`seal_to`] to the request's key. Answered with
/// [`crate::dm::Response::Ok`] or an error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelpAnswer {
    /// The helping friend's device, so the new device can say who helped.
    pub from: DeviceCert,
    /// A [`Share`] as JSON, sealed to the help key, base64url.
    pub sealed: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_three_of_five_rebuild_the_words() {
        let words = RecoveryWords::generate();
        let shares = split(&words, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        for pick in [[0, 1, 2], [0, 2, 4], [4, 3, 1], [1, 2, 3]] {
            let some: Vec<Share> = pick.iter().map(|&i| shares[i].clone()).collect();
            assert_eq!(*combine(&some).unwrap().phrase(), *words.phrase());
        }
        // More than enough works too.
        assert_eq!(*combine(&shares).unwrap().phrase(), *words.phrase());
    }

    #[test]
    fn fewer_friends_than_needed_learn_nothing() {
        let words = RecoveryWords::generate();
        let shares = split(&words, 3, 5).unwrap();
        // Two shares can't be combined.
        assert!(combine(&shares[..2]).is_err());
        // Two real shares and a third guessed one rebuild some other words:
        // for every guess there's a set of words that fits, so two shares
        // alone narrow nothing down.
        let mut guess = shares[2].clone();
        guess.data = B64.encode([7u8; 32]);
        assert!(combine(&[shares[0].clone(), shares[1].clone(), guess]).is_err());
        // And a single share looks nothing like the secret.
        assert_ne!(shares[0].bytes().unwrap(), *words.entropy());
    }

    #[test]
    fn shares_from_different_sets_dont_mix() {
        let words = RecoveryWords::generate();
        let a = split(&words, 2, 3).unwrap();
        let b = split(&words, 2, 3).unwrap();
        assert_ne!(a[0].set, b[0].set);
        assert!(combine(&[a[0].clone(), b[1].clone()]).is_err());
        // The same share twice counts once.
        assert!(combine(&[a[0].clone(), a[0].clone()]).is_err());
    }

    #[test]
    fn splits_need_at_least_two_friends() {
        let words = RecoveryWords::generate();
        assert!(split(&words, 1, 3).is_err());
        assert!(split(&words, 4, 3).is_err());
        assert!(split(&words, 2, 11).is_err());
        assert!(split(&words, 2, 2).is_ok());
    }

    #[test]
    fn gf_arithmetic() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_div(1, a)), 1);
            assert_eq!(gf_div(gf_mul(a, 0x53), 0x53), a);
        }
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
    }

    #[test]
    fn a_share_sealed_to_the_help_key_opens_only_with_it() {
        let key = HelpKey::generate();
        let sealed = seal_to(&key.public(), b"share").unwrap();
        assert_eq!(key.open(&sealed).unwrap(), b"share");
        assert!(HelpKey::generate().open(&sealed).is_err());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(key.open(&bad).is_err());
    }

    #[test]
    fn help_links_round_trip_with_the_same_code() {
        let req = HelpRequest {
            device: crate::identity::DeviceKey::generate().public(),
            key: HelpKey::generate().public(),
            relay: Some("https://relay.example.com/".into()),
        };
        let link = req.encode();
        assert!(link.starts_with(HELP_PREFIX));
        let back = HelpRequest::parse(&link).unwrap();
        assert_eq!(back, req);
        assert_eq!(back.code(), req.code());
        assert_eq!(req.code().len(), 14);
        assert!(HelpRequest::parse("selfchat://add/abc").is_err());
    }
}

/// Values made by the crypto crates before their major updates (ed25519 2,
/// x25519 2, chacha20poly1305 0.10, sha2 0.10, hkdf 0.12, bip39 2, rand
/// 0.8). Keys, signatures and sealed data from those versions must still
/// come out and open the same, or existing accounts would break.
#[cfg(test)]
mod made_before_the_update {
    use super::*;
    use crate::identity::{safety_code, DeviceCert, DeviceKey, Identity};

    fn words() -> RecoveryWords {
        RecoveryWords::from_entropy(&[7u8; 32])
    }

    #[test]
    fn recovery_words_give_the_same_keys() {
        let w = words();
        assert_eq!(
            w.phrase().as_str(),
            "alpha deal scrub asthma idea logic bright thought alpha deal scrub asthma idea logic bright thought alpha deal scrub asthma idea logic bright truly"
        );
        assert_eq!(w.identity().id().encode(), "eYhI89AxVt6FaHIoucRndV2Lf4m5Wba3wtclHRevAEY");
        assert_eq!(hex::encode(*w.backup_key()), "31df0493d261177bae1e24970c667775d42d622b34b3ebccd41bc45529e3dc0d");
        assert_eq!(hex::encode(*w.inbox_root()), "0d9f5e47c158a958be42dda66449e473af68ebfbc7c627e85988a24eb024f1e9");
        assert_eq!(hex::encode(*w.derive("selfchat/own-notes/v1")), "a3c60c275cb0e1d8ffc4d6776515715e01a839970a57201a2988e11e4cbb9c94");
        let other = RecoveryWords::from_entropy(&[8u8; 32]).identity().id();
        assert_eq!(safety_code(&w.identity().id(), &other), "17532 60939 09231 24796 50053 07721 36944 48469 03657 05652 31131 14004");
    }

    #[test]
    fn signatures_and_certificates_are_the_same() {
        let id: Identity = words().identity();
        let device = DeviceKey::from_bytes(&[9u8; 32]);
        assert_eq!(device.public().encode(), "_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg");
        assert_eq!(
            hex::encode(device.sign(b"selfchat golden").to_bytes()),
            "0e7c11fd2ff598a47e6302c06b7870941b741254061b38451bbdaeb87e9636d29f3a681684fe34a48660ec725f22cf5b1ce931728e51f83b2deba3f3fe5ae80c"
        );
        assert_eq!(
            hex::encode(id.sign(b"selfchat golden").to_bytes()),
            "2bca9b2e982b680202bbb5fb2715bf70c671425aff5c0be0354f61e175228d881858132fa72039be1934620113a83752d56f514906cc0ca94ffcbb3c0842bc07"
        );
        let old: DeviceCert = serde_json::from_str(r#"{"identity":"eYhI89AxVt6FaHIoucRndV2Lf4m5Wba3wtclHRevAEY","device":"_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg","created_at":1,"signature":"mWCkWBKMKqLoLTD8ncCvVie78EdKHVmeEWK5SGsaF6MmkQhU-UcsqaqUXVUg_NPi3QAHxOnro6ks-zW6OAtXCg"}"#).unwrap();
        assert!(old.verify(), "a certificate made before still verifies");
        assert_eq!(id.certify(&device, 1), old, "and comes out the same");
    }

    #[test]
    fn sealed_shares_and_recovery_still_open() {
        let help = HelpKey(StaticSecret::from([5u8; 32]));
        assert_eq!(hex::encode(help.public()), "50a61409b1ddd0325e9b16b700e719e9772c07000b1bd7786e907c653d20495d");
        let sealed = hex::decode("fe0da1aabc55e515a75278d017c98ed0d4feec09fc9a01ffccb8e9bd55ca722f0d69d44292d81dde7f9ac5c982f828eeaa0e6f54c3cf9af72f804c5b09ca422595eb185c1bfe578131489c5433548224fe6879d2").unwrap();
        assert_eq!(help.open(&sealed).unwrap(), b"golden share");
        let shares: Vec<Share> = serde_json::from_str(r#"[{"set":"Rkfj35pMyVHnJlgSjg5p_A","account":"eYhI89AxVt6FaHIoucRndV2Lf4m5Wba3wtclHRevAEY","threshold":2,"count":3,"index":1,"data":"CbUWzZ06jRAkyij4iYZtamruvYcJkp1tAy7MINypiwo"},{"set":"Rkfj35pMyVHnJlgSjg5p_A","account":"eYhI89AxVt6FaHIoucRndV2Lf4m5Wba3wtclHRevAEY","threshold":2,"count":3,"index":2,"data":"G3gliCh9CClBhlniAB7T3d3OaBwbNijTD1WKSapABB0"}]"#).unwrap();
        assert_eq!(combine(&shares).unwrap().phrase().as_str(), words().phrase().as_str());
    }
}

