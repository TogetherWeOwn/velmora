-- velmora: no-transaction
CREATE INDEX CONCURRENTLY IF NOT EXISTS extents_by_bucket ON extents (bucket_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS uploads_by_bucket ON uploads (bucket_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS grants_by_bucket ON grants (bucket_id);
