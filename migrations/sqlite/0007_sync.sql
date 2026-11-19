-- 0.11: copies between one owner's personal nodes.
--
-- A log of changes a sibling node copies, in order. Triggers write it, so
-- no way of changing mail can forget to. `ref` is a mail id (random, not
-- identifying), or a backup's owner tag and time; what a change carries is
-- read from the live rows when a sibling asks, so nothing is stored twice.
--
-- The log is compacted as it goes: once mail is gone, only a 'removed'
-- entry is left (swept after a while), and only the newest 'settings'
-- entry is kept. A new node pulling from the start gets the current state.
CREATE TABLE changes (
    seq   INTEGER PRIMARY KEY AUTOINCREMENT,
    kind  TEXT NOT NULL,
    ref   TEXT NOT NULL,
    at    INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER) * 1000)
);
CREATE INDEX changes_by_ref ON changes (ref, kind);

CREATE TRIGGER mail_added AFTER INSERT ON mail BEGIN
    INSERT INTO changes (kind, ref) VALUES ('mail', NEW.id);
END;

CREATE TRIGGER mail_acked AFTER INSERT ON mail_acks BEGIN
    INSERT INTO changes (kind, ref) VALUES ('acked', NEW.mail_id || ' ' || NEW.device);
END;

CREATE TRIGGER mail_removed AFTER DELETE ON mail BEGIN
    DELETE FROM changes WHERE ref = OLD.id OR ref LIKE OLD.id || ' %';
    INSERT INTO changes (kind, ref) VALUES ('removed', OLD.id);
END;

CREATE TRIGGER backup_added AFTER INSERT ON backups BEGIN
    INSERT INTO changes (kind, ref) VALUES ('backup', NEW.owner || ' ' || NEW.updated_at);
END;

CREATE TRIGGER backup_removed AFTER DELETE ON backups BEGIN
    DELETE FROM changes WHERE kind = 'backup' AND ref = OLD.owner || ' ' || OLD.updated_at;
END;

CREATE TRIGGER inbox_added AFTER INSERT ON inboxes BEGIN
    INSERT INTO changes (kind, ref) VALUES ('settings', '');
END;
CREATE TRIGGER inbox_changed AFTER UPDATE ON inboxes BEGIN
    INSERT INTO changes (kind, ref) VALUES ('settings', '');
END;
CREATE TRIGGER inbox_removed AFTER DELETE ON inboxes BEGIN
    INSERT INTO changes (kind, ref) VALUES ('settings', '');
END;
CREATE TRIGGER settings_changed AFTER INSERT ON node_meta WHEN NEW.key = 'mailbox_settings' BEGIN
    INSERT INTO changes (kind, ref) VALUES ('settings', '');
END;
CREATE TRIGGER settings_updated AFTER UPDATE ON node_meta WHEN NEW.key = 'mailbox_settings' BEGIN
    INSERT INTO changes (kind, ref) VALUES ('settings', '');
END;

CREATE TRIGGER settings_compact AFTER INSERT ON changes WHEN NEW.kind = 'settings' BEGIN
    DELETE FROM changes WHERE kind = 'settings' AND seq < NEW.seq;
END;

-- What this node has copied from each sibling (tag), so it asks only for
-- what's new.
CREATE TABLE sync_cursors (
    sibling  TEXT PRIMARY KEY,
    after    INTEGER NOT NULL
);
