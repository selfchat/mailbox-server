//! Encryption at rest: a copied data folder reveals nothing about whose
//! mail the mailbox holds.
//!
//! Everything a mailbox stores is already end-to-end encrypted by the sender.
//! The vault adds a second layer with a [`StorageKey`] kept outside the
//! data folder (the OS key store for the built-in mailbox; a key file or
//! environment variable for a server):
//!
//! - Anything that names a person (identities, device certificates,
//!   envelopes, inbox ids, key packages, settings) is **sealed** with
//!   XChaCha20-Poly1305 before it goes in the database.
//! - Rows that must be looked up by such a value are keyed by a **tag**: a
//!   keyed BLAKE3 hash, the same for the same value, useless without the key.
//! - Files (blobs, backups) are stored under a tag and encrypted with
//!   XChaCha20, which can start at any offset, so ranges still work. Each
//!   file starts with its own random 24-byte nonce.
//!
//! What stays visible: how many rows there are, their sizes and times.

use std::path::Path;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::XChaCha20;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{NodeError, Result};

/// Bytes at the start of every vault file: its nonce.
pub const FILE_HEADER: u64 = 24;

/// The key a mailbox's data is encrypted with. Keep it outside the data folder.
#[derive(Clone)]
pub struct StorageKey(Zeroizing<[u8; 32]>);

impl StorageKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(rand::random()))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.clone()
    }

    /// base64url, as kept in a key file or `SELFCHAT_STORAGE_KEY`.
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.0.as_ref()))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let bytes: [u8; 32] = B64.decode(s.trim()).ok()?.try_into().ok()?;
        Some(Self::from_bytes(bytes))
    }

    /// Reads the key file, or makes one (readable by this user only) if
    /// there is none yet.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => Self::decode(&s).ok_or_else(|| NodeError::Io(std::io::Error::other(format!("{} isn't a storage key", path.display())))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::generate();
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                write_private(path, key.encode().as_bytes())?;
                Ok(key)
            }
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(unix)]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

impl std::fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StorageKey(..)")
    }
}

pub struct Vault {
    aead: XChaCha20Poly1305,
    tag_key: Zeroizing<[u8; 32]>,
    file_key: Zeroizing<[u8; 32]>,
    /// Opened without a key: sealed with an all-zero key, so the code is the
    /// same but nothing is secret.
    pub unkeyed: bool,
}

impl Vault {
    pub fn new(key: Option<&StorageKey>) -> Self {
        let root = key.map(|k| k.to_bytes()).unwrap_or_else(|| Zeroizing::new([0; 32]));
        let sub = |label: &str| Zeroizing::new(blake3::derive_key(label, root.as_ref()));
        Self {
            aead: XChaCha20Poly1305::new(sub("selfchat/node-vault/seal/v1").as_ref().into()),
            tag_key: sub("selfchat/node-vault/tag/v1"),
            file_key: sub("selfchat/node-vault/file/v1"),
            unkeyed: key.is_none(),
        }
    }

    /// A stable stand-in for `value`, of one `kind`, for use as a key.
    pub fn tag(&self, kind: &str, value: &str) -> String {
        let mut h = blake3::Hasher::new_keyed(&self.tag_key);
        h.update(kind.as_bytes());
        h.update(b"\n");
        h.update(value.as_bytes());
        B64.encode(&h.finalize().as_bytes()[..24])
    }

    /// Proves which key a database was sealed with, without revealing it.
    pub fn check_value(&self) -> String {
        self.tag("check", "selfchat node vault")
    }

    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = rand::random();
        let mut out = nonce.to_vec();
        out.extend(self.aead.encrypt(XNonce::from_slice(&nonce), plain).expect("encryption can't fail"));
        out
    }

    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 24 {
            return Err(NodeError::Sealed);
        }
        let (nonce, ct) = sealed.split_at(24);
        self.aead.decrypt(XNonce::from_slice(nonce), ct).map_err(|_| NodeError::Sealed)
    }

    pub fn seal_str(&self, s: &str) -> Vec<u8> {
        self.seal(s.as_bytes())
    }

    pub fn open_string(&self, sealed: &[u8]) -> Result<String> {
        String::from_utf8(self.open(sealed)?).map_err(|_| NodeError::Sealed)
    }

    pub fn seal_json<T: serde::Serialize>(&self, value: &T) -> Vec<u8> {
        self.seal(&serde_json::to_vec(value).expect("serializes"))
    }

    pub fn open_json<T: serde::de::DeserializeOwned>(&self, sealed: &[u8]) -> Result<T> {
        serde_json::from_slice(&self.open(sealed)?).map_err(|_| NodeError::Sealed)
    }

    /// The keystream for a file with this nonce, positioned at `offset` of
    /// the file's contents.
    pub fn file_cipher(&self, nonce: &[u8; 24], offset: u64) -> FileCipher {
        let mut c = XChaCha20::new(self.file_key.as_ref().into(), nonce.into());
        c.seek(offset);
        FileCipher(c)
    }
}

/// Encrypts or decrypts file contents in place, in order.
pub struct FileCipher(XChaCha20);

impl FileCipher {
    pub fn apply(&mut self, buf: &mut [u8]) {
        self.0.apply_keystream(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_tags_and_files() {
        let key = StorageKey::generate();
        let v = Vault::new(Some(&key));
        let sealed = v.seal_str("alice");
        assert!(!sealed.windows(5).any(|w| w == b"alice"));
        assert_eq!(v.open_string(&sealed).unwrap(), "alice");
        assert!(Vault::new(Some(&StorageKey::generate())).open(&sealed).is_err(), "wrong key");
        assert!(Vault::new(None).open(&sealed).is_err());

        assert_eq!(v.tag("owner", "a"), v.tag("owner", "a"));
        assert_ne!(v.tag("owner", "a"), v.tag("inbox", "a"));
        assert_ne!(v.tag("owner", "a"), Vault::new(None).tag("owner", "a"));
        assert_eq!(StorageKey::decode(&key.encode()).unwrap().to_bytes(), key.to_bytes());

        // A file read from the middle decrypts the same as from the start.
        let nonce = [3u8; 24];
        let plain: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut enc = plain.clone();
        v.file_cipher(&nonce, 0).apply(&mut enc);
        assert_ne!(enc, plain);
        let mut middle = enc[333..700].to_vec();
        v.file_cipher(&nonce, 333).apply(&mut middle);
        assert_eq!(middle, &plain[333..700]);
    }
}

/// Made with the crypto crates before their major updates: a mailbox
/// server's data must still open after updating, and the same input must
/// still make the same bytes.
#[cfg(test)]
mod made_before_the_update {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn old_sealed_data_still_opens() {
        let v = Vault::new(Some(&StorageKey::from_bytes([3u8; 32])));
        let sealed = hex::decode("fb4dfc7f4e5807fa1b6dc828a7a6acdcc37bce7ab44755183c859b24a1a490a54ac703d678333e84bed5f3ab5003cec9d1e2d3c5").unwrap();
        assert_eq!(v.open(&sealed).unwrap(), b"golden vault");
        assert_eq!(v.tag("kind", "value"), "cLEeocyCGSqRy5L9DUZPl94yHFs5PX7o");
        let mut c = v.file_cipher(&[4u8; 24], 0);
        let mut buf = *b"golden file stream";
        c.apply(&mut buf);
        assert_eq!(hex::encode(buf), "4b087650f5246cc8c52f9b04c33a21872dc8");
    }

    #[test]
    fn a_file_stream_at_an_offset_is_the_same_bytes() {
        let v = Vault::new(Some(&StorageKey::from_bytes([3u8; 32])));
        let mut c = v.file_cipher(&[4u8; 24], 7);
        let mut buf = *b"file stream";
        c.apply(&mut buf);
        assert_eq!(hex::encode(buf), "c8c52f9b04c33a21872dc8");
    }

    #[test]
    fn the_unkeyed_vault_makes_the_same_tags() {
        assert_eq!(Vault::new(None).tag("owner", "alice"), "iY0-6uKZEzutYp1MPXerb1c-BuF6UACK");
    }

    #[test]
    fn a_key_file_text_is_the_same_text() {
        assert_eq!(&**StorageKey::from_bytes([9u8; 32]).encode(), "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk");
    }

    #[test]
    fn the_mailbox_id_and_signatures_come_out_the_same() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        assert_eq!(hex::encode(key.verifying_key().to_bytes()), "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c");
        assert_eq!(hex::encode(key.sign(b"golden message").to_bytes()), "b1e1a1dfab5885d7270b322fdaf79ba92ac6797988f22f0928bb72c56d599b056aa201b14b9e38ea39ccf1bc8a19e00c656871364e89f03fba5ae980c07ad909");
    }
}
