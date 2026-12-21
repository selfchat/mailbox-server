//! Recovery words locked with a passkey ([`selfchat_proto::passkey`]), kept
//! so the passkey gets its owner back in when every device is lost.
//!
//! The mailbox can't open a copy. An owner's devices keep and drop their
//! own; anyone who knows a copy's id may ask for it, since only the passkey
//! gives that id and a new device has no account to prove yet.

use selfchat_proto::passkey::{valid_id, LockedWords, MAX_LOCKED_WORDS};
use sqlx::Row;

use crate::{now_ms, Node, NodeError, Result};

impl Node {
    fn locked_words_tag(&self, id: &str) -> String {
        self.vault().tag("locked-words", id)
    }

    /// Keeps `words` for `owner` (a tag), replacing the copy under the same
    /// id. Only an owner's device can: the server's own CLI has no words.
    pub(crate) async fn keep_locked_words(&self, owner: Option<&str>, words: &LockedWords) -> Result<()> {
        let Some(owner) = owner else { return Err(NodeError::NotAllowed) };
        if !words.valid() {
            return Err(NodeError::Proto(selfchat_proto::Error::BadEnvelope));
        }
        // One statement, so two devices can't pass the limit together, nor
        // one keep a copy for an owner who has just moved to a new key.
        let kept = sqlx::query(
            "INSERT INTO locked_words (id, owner, words, updated_at)
             SELECT ?1, ?2, ?3, ?4
             WHERE EXISTS (SELECT 1 FROM owners WHERE tag = ?2)
               AND (EXISTS (SELECT 1 FROM locked_words WHERE id = ?1)
                    OR (SELECT COUNT(*) FROM locked_words WHERE owner = ?2) < ?5)
             ON CONFLICT(id) DO UPDATE SET words = excluded.words, updated_at = excluded.updated_at
             WHERE locked_words.owner = excluded.owner",
        )
        .bind(self.locked_words_tag(&words.id))
        .bind(owner)
        .bind(self.vault().seal_json(words))
        .bind(now_ms())
        .bind(MAX_LOCKED_WORDS as i64)
        .execute(self.db())
        .await?
        .rows_affected();
        if kept == 0 {
            return Err(NodeError::TooManyPasskeys);
        }
        Ok(())
    }

    /// Deletes `owner`'s copy under `id`. Harmless if there's none.
    pub(crate) async fn drop_locked_words(&self, owner: Option<&str>, id: &str) -> Result<()> {
        let Some(owner) = owner else { return Err(NodeError::NotAllowed) };
        sqlx::query("DELETE FROM locked_words WHERE id = ? AND owner = ?")
            .bind(self.locked_words_tag(id))
            .bind(owner)
            .execute(self.db())
            .await?;
        Ok(())
    }

    /// The locked copy under `id`, for whoever knows it.
    pub async fn locked_words(&self, id: &str) -> Result<Option<LockedWords>> {
        if !valid_id(id) {
            return Ok(None);
        }
        let row = sqlx::query("SELECT words FROM locked_words WHERE id = ?")
            .bind(self.locked_words_tag(id))
            .fetch_optional(self.db())
            .await?;
        row.map(|r| self.vault().open_json(&r.get::<Vec<u8>, _>(0))).transpose()
    }
}
