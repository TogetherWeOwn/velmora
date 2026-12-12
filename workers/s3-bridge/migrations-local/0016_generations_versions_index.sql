-- SQLite twin of pg/0016_generations_versions_index.sql. Do not apply to frozen D1.
CREATE INDEX IF NOT EXISTS generations_versions ON generations(bucket_id, key, id DESC)
    WHERE state = 'live' OR delete_marker = 1;
CREATE INDEX IF NOT EXISTS generations_null_versions ON generations(bucket_id, key, id DESC)
    WHERE (state = 'live' OR delete_marker = 1) AND versioned <> 1;
