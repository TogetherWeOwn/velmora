-- SQLite twin of pg/0017_gc_tombstone_proof.sql. Do not apply to frozen D1.
ALTER TABLE generations ADD COLUMN deleted_by TEXT;
