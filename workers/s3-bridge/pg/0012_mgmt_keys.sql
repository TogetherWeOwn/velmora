-- What the management plane keeps of a key beside its access_keys row: the
-- tenant it was last written under, its name, the revision a grant change
-- names as if_seq, and its creation time. A revoke deletes the access_keys
-- row and the grants and sets revoked_at_ms here, so a read of the revoked
-- key and a repeated revoke answer for that tenant only. Never a secret.
-- Every statement reads or writes one row by its primary key.
CREATE TABLE IF NOT EXISTS mgmt_keys (
    access_key_id TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    tenant TEXT COLLATE "C" NOT NULL,
    name TEXT,
    seq BIGINT NOT NULL CHECK (seq >= 1),
    created_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT
);
