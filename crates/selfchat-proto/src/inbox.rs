//! Opaque inboxes: what a deposit names instead of an identity.
//!
//! A person has one inbox on each mailbox that holds their mail (their own
//! mailbox servers, their built-in mailbox, friends' mailboxes they accepted). Every
//! one of their devices derives the same inbox from the recovery words and
//! the mailbox's id, without asking the others, and no two mailboxes see
//! the same inbox, so mailboxes can't match up whose mail they hold:
//!
//! ```text
//! root = HKDF-SHA256(recovery words, "selfchat/inbox/v1")       RecoveryWords::inbox_root
//! key  = BLAKE3-keyed(root, "selfchat/inbox-key/v1\n" + mailbox)  InboxKey::derive
//! id   = BLAKE3-derive-key("selfchat/inbox-id/v1", key)[..16]     InboxKey::id
//! ```
//!
//! `mailbox` is the mailbox's iroh id, base64url, exactly as it appears in
//! the identity record ([`crate::record`]).
//!
//! - The **inbox id** (22 characters, base64url) is public. It goes in
//!   envelopes ([`crate::envelope::Envelope::for_inbox`]), in the person's
//!   identity record next to the mailbox, and in the mailbox's allow-list.
//! - The **inbox key** (43 characters, base64url) collects the mail: a
//!   device shows it to fetch and ack, and the mailbox checks that it hashes
//!   to the inbox id. Only the person's devices can derive it, and a mailbox
//!   only ever sees the key for its own inbox. Send it over iroh or HTTPS
//!   only, never in a record or a chat.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use zeroize::Zeroizing;

/// Bytes in an inbox id.
pub const ID_BYTES: usize = 16;
/// Length of an inbox id as base64url.
pub const ID_LEN: usize = 22;

/// The secret that collects one inbox's mail. See the module docs.
#[derive(Clone)]
pub struct InboxKey(Zeroizing<[u8; 32]>);

impl InboxKey {
    /// The key for the inbox on `mailbox`, from [`crate::identity::RecoveryWords::inbox_root`].
    pub fn derive(root: &[u8; 32], mailbox: &str) -> Self {
        let mut h = blake3::Hasher::new_keyed(root);
        h.update(b"selfchat/inbox-key/v1\n");
        h.update(mailbox.as_bytes());
        Self(Zeroizing::new(*h.finalize().as_bytes()))
    }

    pub fn encode(&self) -> String {
        B64.encode(self.0.as_ref())
    }

    pub fn decode(s: &str) -> Option<Self> {
        let bytes: [u8; 32] = B64.decode(s).ok()?.try_into().ok()?;
        Some(Self(Zeroizing::new(bytes)))
    }

    /// The inbox id this key collects.
    pub fn id(&self) -> String {
        let digest = blake3::derive_key("selfchat/inbox-id/v1", self.0.as_ref());
        B64.encode(&digest[..ID_BYTES])
    }
}

impl std::fmt::Debug for InboxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InboxKey(..)")
    }
}

/// Whether `s` has the shape of an inbox id.
pub fn valid_id(s: &str) -> bool {
    s.len() == ID_LEN && B64.decode(s).is_ok_and(|b| b.len() == ID_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryWords;

    #[test]
    fn same_words_same_inbox_and_each_mailbox_differs() {
        let words = RecoveryWords::generate();
        let again = RecoveryWords::parse(&words.phrase()).unwrap();
        let a = InboxKey::derive(&words.inbox_root(), "node-a");
        assert_eq!(a.id(), InboxKey::derive(&again.inbox_root(), "node-a").id());
        assert_ne!(a.id(), InboxKey::derive(&words.inbox_root(), "node-b").id());
        let other = RecoveryWords::generate();
        assert_ne!(a.id(), InboxKey::derive(&other.inbox_root(), "node-a").id());
        assert!(valid_id(&a.id()));
        assert_eq!(InboxKey::decode(&a.encode()).unwrap().id(), a.id());
    }

    #[test]
    fn derivation_is_fixed() {
        // These labels and this output are part of the protocol. If this
        // test fails, inboxes moved and every mailbox loses track of mail.
        let key = InboxKey::derive(&[7u8; 32], "mailbox");
        assert_eq!(key.encode(), "DKDklCjetQ5yTNC9huHxhSxanrq-ukhkz0GoxiPcjcM");
        assert_eq!(key.id(), "-9GjnGfAoBst12JpKoG0HQ");
    }

    #[test]
    fn rejects_bad_ids_and_keys() {
        assert!(!valid_id(""));
        assert!(!valid_id("not an inbox id at all!"));
        assert!(!valid_id(&B64.encode([0u8; 32])));
        assert!(InboxKey::decode("short").is_none());
    }
}
