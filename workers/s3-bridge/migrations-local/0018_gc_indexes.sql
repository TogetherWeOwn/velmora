-- SQLite twin of pg/0018_gc_indexes.sql. Do not apply to frozen D1.
CREATE INDEX IF NOT EXISTS key_floors_unpublished ON key_floors(unpublished)
    WHERE unpublished <> 0;
CREATE INDEX IF NOT EXISTS gc_full_due ON gc(due_at, id)
    WHERE done_at IS NULL AND (action = 'delete_cache' OR action = 'delete_safety');
