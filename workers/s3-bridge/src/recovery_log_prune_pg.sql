-- ctid identifies a physical row within this statement. The log has no
-- primary key and can contain duplicate telemetry. The ordered subquery
-- uses the (kind, at) index and retains the SQLite batch cap.
DELETE FROM recovery_copy_log
WHERE ctid = ANY(ARRAY(
    SELECT ctid FROM recovery_copy_log
    WHERE kind IN ('job', 'walk', 'audit') AND at < ?1
    ORDER BY kind, at LIMIT 1000
))
