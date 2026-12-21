-- 0.36: recovery words locked with a passkey, so the passkey gets its owner
-- back in when every device is lost.
--
-- locked_words.id: the tag of the id the passkey's secret gives.
-- locked_words.owner: the owner's tag. Replacing the recovery words, or
-- forgetting the owner, deletes their copies.
-- locked_words.words: the LockedWords, sealed with the storage key. Only the
-- passkey opens what's inside.
CREATE TABLE locked_words (
    id          TEXT PRIMARY KEY,
    owner       TEXT NOT NULL REFERENCES owners(tag) ON DELETE CASCADE,
    words       BLOB NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX locked_words_owner ON locked_words(owner);
