-- SQLite test twin of PostgreSQL stage 0011.
CREATE TABLE IF NOT EXISTS mgmt_idempotency (
    scope_sha256 TEXT NOT NULL PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    rid TEXT NOT NULL,
    answer_status INTEGER NOT NULL CHECK (answer_status >= 200 AND answer_status <= 299),
    answer_body TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
);

CREATE INDEX mgmt_idempotency_expires ON mgmt_idempotency (expires_at_ms);

CREATE TABLE IF NOT EXISTS tx_closed (
    ok INTEGER NOT NULL CONSTRAINT tx_closed_ok CHECK (ok = 1)
);
