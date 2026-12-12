-- The scrub's weekly age sample reads each backbone's copies oldest first,
-- by the newest post of their extent's articles. That time is set once,
-- when the copy is enrolled, for article-row and packed plans alike, and a
-- repack or a repost does not move it; 0 is a time nobody knows (never
-- sampled).
--
-- This stage needs an empty scrub_copies: a catalogue on which SCRUB was
-- never enabled. Copies enrolled before it would have no key, and none is
-- backfilled. The unique index below fails the stage on a populated table
-- (every copy of a backbone has a NULL key then); a single leftover copy
-- is caught at run time instead, where the sample refuses that backbone.
-- scrub_copies is empty, so both indexes are built in this transaction.
ALTER TABLE scrub_copies ADD COLUMN posted_at BIGINT;
CREATE UNIQUE INDEX scrub_copies_unkeyed ON scrub_copies(backbone)
    WHERE posted_at IS NULL;
CREATE INDEX scrub_copies_age ON scrub_copies(backbone, posted_at, extent_id)
    WHERE posted_at > 0;
