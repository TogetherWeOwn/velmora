-- Idempotency rows of capped opening management calls. A row is written in
-- the same transaction as the call's effect, so it exists only once that
-- call applied. It holds hashes and a stored answer, never a secret.
CREATE TABLE IF NOT EXISTS mgmt_idempotency (
    scope_sha256 TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    fingerprint TEXT COLLATE "C" NOT NULL,
    rid TEXT COLLATE "C" NOT NULL,
    answer_status INTEGER NOT NULL CHECK (answer_status >= 200 AND answer_status <= 299),
    answer_body TEXT COLLATE "C" NOT NULL,
    applied_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL
);

-- This table is empty when created, so its index is built here.
CREATE INDEX mgmt_idempotency_expires ON mgmt_idempotency (expires_at_ms);

-- The refusal of a create while a replay of the recovery records is under
-- way. It is its own constraint, so the batch's failure says why it failed.
CREATE TABLE IF NOT EXISTS tx_closed (
    ok BIGINT NOT NULL CONSTRAINT tx_closed_ok CHECK (ok = 1)
);
