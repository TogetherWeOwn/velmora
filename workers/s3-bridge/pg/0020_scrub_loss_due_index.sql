-- velmora: no-transaction
-- Each scrub run looks for due loss confirmations before its other work.
-- They are few among all enrolled copies. Each kind of check has its own
-- index, so that a loss is found by the deadline of its own check.
CREATE INDEX CONCURRENTLY IF NOT EXISTS scrub_copies_stat_loss_due
    ON scrub_copies(backbone, stat_at, extent_id) WHERE stat_loss_at IS NOT NULL;
CREATE INDEX CONCURRENTLY IF NOT EXISTS scrub_copies_full_loss_due
    ON scrub_copies(backbone, full_at, extent_id) WHERE full_loss_at IS NOT NULL;
