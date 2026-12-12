-- SQLite twin for local development and tests. Do not apply to frozen D1.
ALTER TABLE uploads ADD COLUMN sha256_composite INTEGER NOT NULL DEFAULT 0;
ALTER TABLE uploads ADD COLUMN result_checksum_json TEXT;
ALTER TABLE upload_parts ADD COLUMN sha256_evidence TEXT;
