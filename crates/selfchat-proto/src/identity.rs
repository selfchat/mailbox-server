//! Identity and device keys.
//!
//! A person is one Ed25519 identity key, derived from 24 recovery words.
//! Each device has its own random key, certified by the identity key.
//! The derivation labels are part of the protocol and must never change.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const RECOVERY_WORD_COUNT: usize = 24;

const HKDF_SALT: &[u8] = b"selfchat";
pub const LABEL_IDENTITY: &str = "selfchat/identity/v1";
pub const LABEL_BACKUP: &str = "selfchat/backup/v1";
/// Root of a person's inbox keys ([`crate::inbox`]).
pub const LABEL_INBOX: &str = "selfchat/inbox/v1";

/// The 24 recovery words. The only way back into an account.
#[derive(Clone)]
pub struct RecoveryWords(Mnemonic);

impl RecoveryWords {
    pub fn generate() -> Self {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(entropy.as_mut());
        let m = Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
            .expect("32 bytes of entropy is a valid 24-word mnemonic");
        Self(m)
    }

    /// Accepts words separated by any whitespace, in any case.
    pub fn parse(input: &str) -> Result<Self> {
        let normalized = input
            .split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>();
        if normalized.len() != RECOVERY_WORD_COUNT {
            return Err(Error::InvalidRecoveryWords);
        }
        Mnemonic::parse_in_normalized(Language::English, &normalized.join(" "))
            .map(Self)
            .map_err(|_| Error::InvalidRecoveryWords)
    }

    /// The 32 bytes of entropy the words encode. Friend recovery splits
    /// these ([`crate::recovery`]).
    pub fn entropy(&self) -> Zeroizing<[u8; 32]> {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&Zeroizing::new(self.0.to_entropy()));
        out
    }

    /// The words for 32 bytes of entropy: the reverse of [`Self::entropy`].
    pub fn from_entropy(entropy: &[u8; 32]) -> Self {
        Self(Mnemonic::from_entropy_in(Language::English, entropy).expect("32 bytes of entropy is a valid 24-word mnemonic"))
    }

    pub fn words(&self) -> Vec<String> {
        self.phrase().split(' ').map(String::from).collect()
    }

    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.to_string())
    }

    /// Derives a 32-byte key for one purpose, separated by `label`.
    pub fn derive(&self, label: &str) -> Zeroizing<[u8; 32]> {
        let seed = Zeroizing::new(self.0.to_seed(""));
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), seed.as_ref());
        let mut out = Zeroizing::new([0u8; 32]);
        hk.expand(label.as_bytes(), out.as_mut())
            .expect("32 bytes is a valid HKDF output length");
        out
    }

    pub fn identity(&self) -> Identity {
        Identity {
            key: SigningKey::from_bytes(&self.derive(LABEL_IDENTITY)),
        }
    }

    pub fn backup_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(LABEL_BACKUP)
    }

    /// The root every inbox key is derived from. See [`crate::inbox`].
    pub fn inbox_root(&self) -> Zeroizing<[u8; 32]> {
        self.derive(LABEL_INBOX)
    }
}

/// Public half of an identity, shown as base64url in links and the database.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct IdentityId(pub [u8; 32]);

impl IdentityId {
    pub fn encode(&self) -> String {
        B64.encode(self.0)
    }

    pub fn decode(s: &str) -> Option<Self> {
        let bytes = B64.decode(s).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn verifying_key(&self) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(&self.0).ok()
    }
}

impl std::fmt::Display for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.encode())
    }
}

pub struct Identity {
    key: SigningKey,
}

impl Identity {
    pub fn id(&self) -> IdentityId {
        IdentityId(self.key.verifying_key().to_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.key.sign(msg)
    }

    /// Certifies a device key as belonging to this identity.
    pub fn certify(&self, device: &DeviceKey, created_at: i64) -> DeviceCert {
        let mut cert = DeviceCert {
            identity: self.id().encode(),
            device: device.public().encode(),
            created_at,
            signature: String::new(),
        };
        cert.signature = B64.encode(self.sign(&cert.signed_bytes()).to_bytes());
        cert
    }
}

/// A device's own key. Never leaves the device.
pub struct DeviceKey {
    key: SigningKey,
}

impl DeviceKey {
    pub fn generate() -> Self {
        Self {
            key: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn public(&self) -> IdentityId {
        IdentityId(self.key.verifying_key().to_bytes())
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.key.sign(msg)
    }
}

/// "This device key belongs to this identity", signed by the identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
pub struct DeviceCert {
    pub identity: String,
    pub device: String,
    pub created_at: i64,
    pub signature: String,
}

impl DeviceCert {
    fn signed_bytes(&self) -> Vec<u8> {
        format!(
            "selfchat/device-cert/v1\n{}\n{}\n{}",
            self.identity, self.device, self.created_at
        )
        .into_bytes()
    }

    pub fn identity_id(&self) -> Option<IdentityId> {
        IdentityId::decode(&self.identity)
    }

    pub fn device_id(&self) -> Option<IdentityId> {
        IdentityId::decode(&self.device)
    }

    pub fn verify(&self) -> bool {
        let Some(vk) = IdentityId::decode(&self.identity).and_then(|i| i.verifying_key()) else {
            return false;
        };
        let Ok(sig) = B64.decode(&self.signature) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&sig) else {
            return false;
        };
        vk.verify(&self.signed_bytes(), &sig).is_ok()
    }
}

/// A short code two people can compare to check they have each other's real
/// keys. Same result whichever side computes it.
pub fn safety_code(a: &IdentityId, b: &IdentityId) -> String {
    let (lo, hi) = if a.0 <= b.0 { (a, b) } else { (b, a) };
    let mut h = blake3::Hasher::new_derive_key("selfchat/safety-code/v1");
    h.update(&lo.0);
    h.update(&hi.0);
    let digest = h.finalize();
    // 12 groups of 5 digits, like a phone-friendly fingerprint.
    digest.as_bytes()[..24]
        .chunks(2)
        .map(|c| format!("{:05}", u16::from_be_bytes([c[0], c[1]]) as u32 % 100_000))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_round_trip_to_the_same_identity() {
        let words = RecoveryWords::generate();
        assert_eq!(words.words().len(), RECOVERY_WORD_COUNT);
        let typed = words.words().join("  ").to_uppercase();
        let again = RecoveryWords::parse(&typed).unwrap();
        assert_eq!(words.identity().id(), again.identity().id());
    }

    #[test]
    fn entropy_round_trips_to_the_same_words() {
        let words = RecoveryWords::generate();
        let again = RecoveryWords::from_entropy(&words.entropy());
        assert_eq!(*words.phrase(), *again.phrase());
    }

    #[test]
    fn rejects_bad_words() {
        assert!(RecoveryWords::parse("abandon abandon").is_err());
        let mut w = RecoveryWords::generate().words();
        w[3] = "notaword".into();
        assert!(RecoveryWords::parse(&w.join(" ")).is_err());
    }

    #[test]
    fn keys_are_separated_by_purpose() {
        let w = RecoveryWords::generate();
        assert_ne!(*w.backup_key(), *w.derive(LABEL_IDENTITY));
    }

    #[test]
    fn device_cert_verifies_and_detects_tampering() {
        let id = RecoveryWords::generate().identity();
        let dev = DeviceKey::generate();
        let cert = id.certify(&dev, 1_700_000_000);
        assert!(cert.verify());
        let mut bad = cert.clone();
        bad.created_at += 1;
        assert!(!bad.verify());
        let mut other = cert;
        other.device = DeviceKey::generate().public().encode();
        assert!(!other.verify());
    }

    #[test]
    fn safety_code_is_symmetric() {
        let a = RecoveryWords::generate().identity().id();
        let b = RecoveryWords::generate().identity().id();
        assert_eq!(safety_code(&a, &b), safety_code(&b, &a));
        assert_eq!(safety_code(&a, &b).split(' ').count(), 12);
    }
}
