-- 0.11: files go once every recipient device has them.
--
-- blobs.recipients: how many devices must download a file before it's
-- deleted (set by the owner's device; NULL keeps it for the keep-for time).
-- blob_reads: devices (tags) that downloaded all of it.
ALTER TABLE blobs ADD COLUMN recipients INTEGER;

CREATE TABLE blob_reads (
    blob    TEXT NOT NULL REFERENCES blobs(tag) ON DELETE CASCADE,
    reader  TEXT NOT NULL,
    PRIMARY KEY (blob, reader)
);
