-- An insert here can only abort its surrounding write batch. The constraint
-- name distinguishes quota refusals from lost guards and unknown outcomes.
CREATE TABLE tx_customer_quota (
    reason INTEGER NOT NULL,
    CONSTRAINT customer_bucket_limit CHECK (reason <> 1),
    CONSTRAINT customer_storage_limit CHECK (reason <> 2),
    CONSTRAINT customer_quota_usage_ready CHECK (reason <> 3),
    CONSTRAINT tx_customer_quota_empty CHECK (reason >= 1 AND reason <= 3)
);
