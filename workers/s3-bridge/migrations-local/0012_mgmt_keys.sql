-- SQLite test twin of PostgreSQL stage 0012.
CREATE TABLE IF NOT EXISTS mgmt_keys (
    access_key_id TEXT NOT NULL PRIMARY KEY,
    tenant TEXT NOT NULL,
    name TEXT,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    created_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);
