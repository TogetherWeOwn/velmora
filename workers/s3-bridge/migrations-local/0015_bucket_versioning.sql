-- SQLite twin for local development and tests. Do not apply to frozen D1.
CREATE TABLE IF NOT EXISTS bucket_versioning (
    bucket_id TEXT NOT NULL PRIMARY KEY,
    status TEXT NOT NULL CHECK (status = 'Enabled' OR status = 'Suspended'),
    updated_at_ms INTEGER NOT NULL
);
ALTER TABLE generations ADD COLUMN versioned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE generations ADD COLUMN delete_marker INTEGER NOT NULL DEFAULT 0;
