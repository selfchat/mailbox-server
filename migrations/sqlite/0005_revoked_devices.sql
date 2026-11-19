-- Devices an owner unpaired (tags). They're refused until they pair again
-- with a code, even though the owner's identity certified them.
CREATE TABLE revoked_devices (
    tag         TEXT PRIMARY KEY,
    revoked_at  INTEGER NOT NULL
);
