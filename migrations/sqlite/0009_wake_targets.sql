-- 0.29: where to wake each of an owner's phones when mail arrives for it.
--
-- wake_targets.device: the device's tag (as in devices.tag).
-- wake_targets.target: the WakeTarget, sealed with the storage key (it holds
-- a push token or endpoint, which anyone holding it could use to ping the
-- phone). Removed with the device, so unpairing forgets it.
CREATE TABLE wake_targets (
    device      TEXT PRIMARY KEY REFERENCES devices(tag) ON DELETE CASCADE,
    target      BLOB NOT NULL,
    updated_at  INTEGER NOT NULL
);
