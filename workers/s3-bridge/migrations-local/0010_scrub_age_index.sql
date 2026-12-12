-- SQLite twin of pg/0010_scrub_age_index.sql, for local development and tests.
-- Never applied to the frozen D1 catalogue. The age index's predicate is
-- written so that SQLite seeks on the cursor, not on the literal.
ALTER TABLE scrub_copies ADD COLUMN posted_at INTEGER;
CREATE UNIQUE INDEX scrub_copies_unkeyed ON scrub_copies(backbone)
  WHERE posted_at IS NULL;
CREATE INDEX scrub_copies_age ON scrub_copies(backbone, posted_at, extent_id)
  WHERE (posted_at > 0) IS TRUE;
