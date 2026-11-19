-- 0.11: sealed storage. Nothing here names a person in the clear.
--
-- Values that identify someone (identities, certificates, envelopes, key
-- packages) are sealed with the node's storage key. Rows looked up by such
-- a value are keyed by a tag: a keyed hash, useless without the key. Mail
-- sits in a slot: the owner's tag for mail by identity, or an inbox's tag.
--
-- The 0.9 tables are renamed to old_*; the node moves their rows over,
-- sealing them, the first time it opens, then drops them.

ALTER TABLE mail_acks RENAME TO old_mail_acks;
ALTER TABLE mail RENAME TO old_mail;
ALTER TABLE key_packages RENAME TO old_key_packages;
ALTER TABLE devices RENAME TO old_devices;
ALTER TABLE backups RENAME TO old_backups;
ALTER TABLE blobs RENAME TO old_blobs;
ALTER TABLE owners RENAME TO old_owners;
DROP INDEX mail_by_recipient;
DROP INDEX key_packages_by_identity;

CREATE TABLE owners (
    tag         TEXT PRIMARY KEY,
    identity    BLOB NOT NULL,
    added_at    INTEGER NOT NULL
);

CREATE TABLE devices (
    tag         TEXT PRIMARY KEY,
    owner       TEXT NOT NULL REFERENCES owners(tag) ON DELETE CASCADE,
    cert        BLOB NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);

CREATE TABLE mail (
    id           TEXT PRIMARY KEY,
    slot         TEXT NOT NULL,
    envelope     BLOB NOT NULL,
    size         INTEGER NOT NULL,
    received_at  INTEGER NOT NULL
);
CREATE INDEX mail_by_slot ON mail (slot, received_at);

CREATE TABLE mail_acks (
    mail_id  TEXT NOT NULL REFERENCES mail(id) ON DELETE CASCADE,
    device   TEXT NOT NULL,
    PRIMARY KEY (mail_id, device)
);

CREATE TABLE blobs (
    tag         TEXT PRIMARY KEY,
    owner       TEXT NOT NULL,
    size        INTEGER NOT NULL,
    stored_at   INTEGER NOT NULL,
    expires_at  INTEGER
);

CREATE TABLE backups (
    owner       TEXT NOT NULL REFERENCES owners(tag) ON DELETE CASCADE,
    updated_at  INTEGER NOT NULL,
    size        INTEGER NOT NULL,
    PRIMARY KEY (owner, updated_at)
);

CREATE TABLE key_packages (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    device       TEXT NOT NULL REFERENCES devices(tag) ON DELETE CASCADE,
    owner        TEXT NOT NULL,
    key_package  BLOB NOT NULL,
    added_at     INTEGER NOT NULL
);
CREATE INDEX key_packages_by_owner ON key_packages (owner, device, seq);
