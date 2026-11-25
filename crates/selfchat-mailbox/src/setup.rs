//! Mailbox names and setup tokens on the mailbox's side.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use selfchat_proto::mailbox::MAX_NAME_CHARS;
use selfchat_proto::setup::SetupToken;
use sqlx::Row;

use crate::{now_ms, Node, NodeError, Result};

const META_NAME: &str = "name";

/// Where a setup token's pairing code stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupState {
    /// Not used yet, and not expired.
    Waiting,
    /// A device paired with it.
    Used,
    Expired,
}

impl Node {
    /// The owner's name for this mailbox, if they gave it one.
    pub async fn name(&self) -> Result<Option<String>> {
        let Some(v) = self.meta(META_NAME).await? else { return Ok(None) };
        let sealed = B64.decode(v).map_err(|_| NodeError::Sealed)?;
        Ok(Some(self.vault().open_string(&sealed)?))
    }

    /// Names this mailbox, or clears the name with `None` or blank text.
    pub async fn set_name(&self, name: Option<&str>) -> Result<()> {
        match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) if n.chars().count() > MAX_NAME_CHARS => Err(NodeError::BadName),
            Some(n) => self.set_meta(META_NAME, &B64.encode(self.vault().seal_str(n))).await,
            None => {
                sqlx::query("DELETE FROM node_meta WHERE key = ?").bind(META_NAME).execute(self.db()).await?;
                Ok(())
            }
        }
    }

    /// Keeps a setup token's code as a one-time pairing code, valid until
    /// the token expires. Starting again with the same token changes
    /// nothing, so a used code stays used.
    pub async fn add_setup_code(&self, token: &SetupToken) -> Result<()> {
        sqlx::query("INSERT OR IGNORE INTO pairing_codes (code, expires_at) VALUES (?, ?)")
            .bind(token.pairing_code())
            .bind(token.expires)
            .execute(self.db())
            .await?;
        Ok(())
    }

    pub async fn setup_state(&self, token: &SetupToken) -> Result<SetupState> {
        let row = sqlx::query("SELECT used_at FROM pairing_codes WHERE code = ?")
            .bind(token.pairing_code())
            .fetch_optional(self.db())
            .await?;
        Ok(match row {
            Some(r) if r.get::<Option<i64>, _>(0).is_some() => SetupState::Used,
            _ if now_ms() >= token.expires => SetupState::Expired,
            Some(_) => SetupState::Waiting,
            // Expired codes are cleaned up.
            None => SetupState::Expired,
        })
    }
}
