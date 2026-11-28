-- SQLite twin of pg/0010_scrub_age_index.sql, for local development and tests.
-- Never applied to the frozen D1 catalogue.
ALTER TABLE scrub_copies ADD COLUMN posted_at INTEGER;
CREATE INDEX scrub_copies_age ON scrub_copies(backbone, posted_at, extent_id)
  WHERE posted_at > 0;
