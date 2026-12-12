-- Owner delete authority for an explicit retirement. Retirements that
-- were already present retain NULL and are checked against recovery
-- records by the read-only collector.
ALTER TABLE generations ADD COLUMN deleted_by TEXT COLLATE "C";
