-- velmora: no-transaction
-- A recovery record left by an interrupted copy can reference extents
-- of any key. Full GC checks for unsettled floors without scanning all
-- keys, both while planning and in the transaction before deleting.
CREATE INDEX CONCURRENTLY IF NOT EXISTS key_floors_unpublished ON key_floors(unpublished)
    WHERE unpublished <> 0;
-- Walk the full collector's R2 work without re-reading catalogue-only
-- actions that this collector does not perform.
CREATE INDEX CONCURRENTLY IF NOT EXISTS gc_full_due ON gc(due_at, id)
    WHERE done_at IS NULL AND (action = 'delete_cache' OR action = 'delete_safety');
