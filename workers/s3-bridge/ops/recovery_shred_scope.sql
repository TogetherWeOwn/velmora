-- Input: extent_ids, a JSON array of extent IDs (psql variable).
-- One row authorizes exactly the requested extents. No output is a refusal.
\set ON_ERROR_STOP on
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;

WITH
    requested AS (
        SELECT DISTINCT jsonb_array_elements_text(:'extent_ids'::jsonb) AS id
    ),
    clock_cutoff AS (
        SELECT floor(extract(epoch FROM statement_timestamp()) * 1000)::bigint - 2678400000 AS ms
    ),
    eligible AS (
        SELECT e.id, e.bucket_id
        FROM requested req
        JOIN extents e ON e.id = req.id
        WHERE e.wrapped_file_key IS NULL
          AND NOT EXISTS (SELECT 1 FROM bucket_versioning WHERE bucket_id = e.bucket_id)
          AND NOT EXISTS (
              SELECT 1
              FROM upload_parts p JOIN uploads u ON u.id = p.upload_id
              WHERE p.extent_id = e.id AND u.state = 'open'
          )
          AND NOT EXISTS (
              SELECT 1
              FROM upload_part_extents p JOIN uploads u ON u.id = p.upload_id
              WHERE p.extent_id = e.id AND u.state = 'open'
          )
    ),
    refs AS (
        SELECT e.id AS extent_id, e.bucket_id, ge.generation_id
        FROM eligible e
        JOIN generation_extents ge ON ge.extent_id = e.id
        LIMIT 1001
    ),
    retired AS (
        SELECT DISTINCT g.id, g.retired_at, f.floor_id
        FROM refs r
        JOIN generations g ON g.id = r.generation_id AND g.bucket_id = r.bucket_id
        JOIN key_floors f ON f.bucket_id = g.bucket_id AND f.key = g.key
        CROSS JOIN clock_cutoff cutoff
        WHERE g.state IN ('superseded', 'deleted') AND g.retired_at <= cutoff.ms
          AND g.versioned = 0 AND g.delete_marker = 0
          AND f.unpublished = 0 AND f.floor_id > g.id
          AND NOT EXISTS (
              SELECT 1 FROM objects o WHERE o.bucket_id = g.bucket_id AND o.key = g.key
          )
    )
SELECT jsonb_build_object(
    'bucket_id', (SELECT min(bucket_id) FROM eligible),
    'extent_ids', (SELECT jsonb_agg(id ORDER BY id) FROM eligible),
    'retirements', (
        SELECT jsonb_agg(jsonb_build_object(
            'generation_id', id, 'tombstone_id', floor_id, 'retired_at_ms', retired_at
        ) ORDER BY id) FROM retired
    )
)
FROM clock_cutoff cutoff
WHERE (SELECT count(DISTINCT bucket_id) FROM eligible) = 1
  AND (SELECT count(*) FROM eligible) = (SELECT count(*) FROM requested)
  AND (SELECT count(*) FROM refs) <= 1000
  AND (SELECT count(DISTINCT extent_id) FROM refs) = (SELECT count(*) FROM requested)
  AND NOT EXISTS (
      SELECT 1 FROM refs r WHERE NOT EXISTS (SELECT 1 FROM retired g WHERE g.id = r.generation_id)
  )
  AND NOT EXISTS (
      SELECT 1 FROM restore_state s
      WHERE s.id = 1 AND (s.state <> 'complete' OR coalesce(s.finished_at, s.started_at) > cutoff.ms)
  )
  AND NOT EXISTS (
      SELECT 1 FROM rollback_stamp s WHERE s.id = 1 AND s.rolled_back_at > cutoff.ms
  );

COMMIT;
