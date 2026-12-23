-- SQLite twin of pg/0020_scrub_loss_due_index.sql. Do not apply to frozen D1.
CREATE INDEX IF NOT EXISTS scrub_copies_loss_due
    ON scrub_copies(backbone, MIN(stat_at, full_at), extent_id)
    WHERE stat_loss_at IS NOT NULL OR full_loss_at IS NOT NULL;
