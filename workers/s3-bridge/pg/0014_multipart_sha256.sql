-- NULL preserves parts and completion receipts written before this migration.
ALTER TABLE uploads ADD COLUMN sha256_composite INTEGER NOT NULL DEFAULT 0;
ALTER TABLE uploads ADD COLUMN result_checksum_json TEXT COLLATE "C";
ALTER TABLE upload_parts ADD COLUMN sha256_evidence TEXT COLLATE "C";
