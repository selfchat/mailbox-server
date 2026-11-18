-- Key packages devices leave on their node, so friends can start a chat
-- while every device is offline. Each is handed out once.
CREATE TABLE key_packages (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    device       TEXT NOT NULL REFERENCES devices(device) ON DELETE CASCADE,
    identity     TEXT NOT NULL,
    key_package  TEXT NOT NULL,
    added_at     INTEGER NOT NULL
);
CREATE INDEX key_packages_by_identity ON key_packages (identity, device, seq);

-- Small facts the running server shares with CLI commands, like its relay.
CREATE TABLE node_meta (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
