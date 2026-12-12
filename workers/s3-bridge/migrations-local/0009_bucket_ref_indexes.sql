-- SQLite test twin of PostgreSQL stage 0009.
CREATE INDEX IF NOT EXISTS extents_by_bucket ON extents (bucket_id);
CREATE INDEX IF NOT EXISTS uploads_by_bucket ON uploads (bucket_id);
CREATE INDEX IF NOT EXISTS grants_by_bucket ON grants (bucket_id);
