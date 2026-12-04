-- SQLite twin of pg/0017_gc_unpublished_index.sql. Do not apply to frozen D1.
CREATE INDEX IF NOT EXISTS key_floors_unpublished ON key_floors(unpublished)
    WHERE unpublished <> 0;
