-- The scrub's weekly age sample reads each backbone's copies oldest first,
-- by the first post of their extent. That time is set once, when the copy
-- is enrolled, for article-row and packed plans alike, and never changes
-- (a repack or a repost does not move it). NULL or 0: no post time on
-- record, never sampled. scrub_copies is empty until the scrub's first
-- enable, so its index is built here, in this transaction.
ALTER TABLE scrub_copies ADD COLUMN posted_at BIGINT;
CREATE INDEX scrub_copies_age ON scrub_copies(backbone, posted_at, extent_id)
    WHERE posted_at > 0;
