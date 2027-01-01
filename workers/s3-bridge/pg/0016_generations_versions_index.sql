-- velmora: no-transaction
-- ListObjectVersions and version lookups read the rows of a key that are
-- still listed (live versions and active delete markers), newest id first,
-- without walking the superseded history of an often-overwritten key.
CREATE INDEX CONCURRENTLY IF NOT EXISTS generations_versions ON generations(bucket_id, key, id DESC)
    WHERE state = 'live' OR delete_marker = 1;
-- The listed null entries alone (one per key, two at most): `versionId=null`
-- and the null version a Suspended write replaces are found without walking
-- the numbered versions above them.
CREATE INDEX CONCURRENTLY IF NOT EXISTS generations_null_versions ON generations(bucket_id, key, id DESC)
    WHERE (state = 'live' OR delete_marker = 1) AND versioned <> 1;
