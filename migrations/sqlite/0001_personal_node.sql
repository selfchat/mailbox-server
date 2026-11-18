-- Personal node: the identities it serves, their devices, mail, blobs and
-- backups. Every payload stored here is ciphertext the node cannot open.

CREATE TABLE owners (
    identity    TEXT PRIMARY KEY,
    added_at    INTEGER NOT NULL
);

CREATE TABLE devices (
    device      TEXT PRIMARY KEY,
    identity    TEXT NOT NULL REFERENCES owners(identity) ON DELETE CASCADE,
    cert        TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
);

CREATE TABLE pairing_codes (
    code        TEXT PRIMARY KEY,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
);

CREATE TABLE mail (
    id           TEXT PRIMARY KEY,
    recipient    TEXT NOT NULL REFERENCES owners(identity) ON DELETE CASCADE,
    envelope     TEXT NOT NULL,
    size         INTEGER NOT NULL,
    received_at  INTEGER NOT NULL
);
CREATE INDEX mail_by_recipient ON mail (recipient, received_at);

CREATE TABLE mail_acks (
    mail_id  TEXT NOT NULL REFERENCES mail(id) ON DELETE CASCADE,
    device   TEXT NOT NULL,
    PRIMARY KEY (mail_id, device)
);

CREATE TABLE blobs (
    hash        TEXT PRIMARY KEY,
    owner       TEXT NOT NULL,
    size        INTEGER NOT NULL,
    stored_at   INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE backups (
    identity    TEXT PRIMARY KEY REFERENCES owners(identity) ON DELETE CASCADE,
    size        INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
