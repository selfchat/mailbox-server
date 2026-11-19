-- 0.11: holding mail for friends.
--
-- The allow-list: inboxes this node holds mail for, by tag, each with its
-- sealed rule (limit, keep-for). Mail for an inbox sits in mail.slot =
-- inboxes.slot.
CREATE TABLE inboxes (
    slot      TEXT PRIMARY KEY,
    rule      BLOB NOT NULL,
    added_at  INTEGER NOT NULL
);

-- Devices that collect an inbox's mail (tags), so mail is deleted once all
-- of them have it. Learned when they fetch.
CREATE TABLE inbox_devices (
    slot       TEXT NOT NULL REFERENCES inboxes(slot) ON DELETE CASCADE,
    device     TEXT NOT NULL,
    last_seen  INTEGER NOT NULL,
    PRIMARY KEY (slot, device)
);

-- The newest owner command each device has sent, so none is replayed.
ALTER TABLE devices ADD COLUMN last_command_at INTEGER NOT NULL DEFAULT 0;
