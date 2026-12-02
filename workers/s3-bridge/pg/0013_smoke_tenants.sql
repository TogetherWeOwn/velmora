-- Release fixtures can read through the management plane. They never own
-- storage or have recovery records. Erase operates on this table alone.
CREATE TABLE IF NOT EXISTS smoke_tenants (
    id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    external_ref TEXT COLLATE "C" NOT NULL UNIQUE,
    created_at_ms BIGINT NOT NULL,
    CHECK (length(external_ref) = 35 AND length(id) = 34)
);
