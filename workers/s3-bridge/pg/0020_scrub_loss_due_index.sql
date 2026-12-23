-- velmora: no-transaction
-- Each scrub run looks for due loss confirmations before its other work.
-- They are few among all enrolled copies. Without this index the lookup
-- walks every overdue copy in due order until it has met enough of them.
CREATE INDEX CONCURRENTLY IF NOT EXISTS scrub_copies_loss_due
    ON scrub_copies(backbone, LEAST(stat_at, full_at), extent_id)
    WHERE stat_loss_at IS NOT NULL OR full_loss_at IS NOT NULL;
