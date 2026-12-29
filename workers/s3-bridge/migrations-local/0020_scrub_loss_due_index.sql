-- SQLite twin of pg/0020_scrub_loss_due_index.sql. Do not apply to frozen D1.
CREATE INDEX IF NOT EXISTS scrub_copies_stat_loss_due
    ON scrub_copies(backbone, stat_at, extent_id) WHERE stat_loss_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS scrub_copies_full_loss_due
    ON scrub_copies(backbone, full_at, extent_id) WHERE full_loss_at IS NOT NULL;
