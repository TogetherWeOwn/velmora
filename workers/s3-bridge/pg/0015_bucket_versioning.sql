-- A bucket without a row has never had versioning configured. A row is never
-- removed while the bucket exists: S3 cannot return a bucket to unversioned.
-- Bucket deletion removes the row in the same guarded write batch.
CREATE TABLE IF NOT EXISTS bucket_versioning (
    bucket_id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    status TEXT COLLATE "C" NOT NULL CHECK (status = 'Enabled' OR status = 'Suspended'),
    updated_at_ms BIGINT NOT NULL
);
-- versioned = 1: written while versioning was Enabled; its version id is its
-- generation id. 0 is the "null" version, as every earlier generation is.
-- delete_marker = 1: an active delete marker (a 'deleted' row without extents).
ALTER TABLE generations ADD COLUMN versioned BIGINT NOT NULL DEFAULT 0;
ALTER TABLE generations ADD COLUMN delete_marker BIGINT NOT NULL DEFAULT 0;
