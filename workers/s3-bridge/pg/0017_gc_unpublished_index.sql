-- velmora: no-transaction
-- A recovery record left by an interrupted copy can reference extents
-- of any key. Full GC checks for unsettled floors without scanning all
-- keys, both while planning and in the transaction before deleting.
CREATE INDEX CONCURRENTLY IF NOT EXISTS key_floors_unpublished ON key_floors(unpublished)
    WHERE unpublished <> 0;
