-- Keeps a late renewal from putting a pool over its limit, whatever the
-- Worker version: see "The permit pool guard" in README.md. Installed and
-- removed by ops/pg-migrate.sh --permit-guard, outside the numbered files.
CREATE OR REPLACE FUNCTION permit_pool_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    -- lease_until minus the lifetime of its class is the time of a slot's last
    -- acquire or renewal. A later time in the pool means OLD's lease has ended.
    IF EXISTS (SELECT FROM provider_permits AS other
        WHERE other.pool = OLD.pool AND other.lease_until < 4102444800000
          AND other.lease_until - CASE other.background WHEN 1 THEN 120000 ELSE 35000 END
            > OLD.lease_until)
    THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER permit_pool_guard BEFORE UPDATE OF lease_until ON provider_permits
    FOR EACH ROW WHEN (NEW.token = OLD.token AND NEW.lease_until > OLD.lease_until AND OLD.pool IS NOT NULL)
    EXECUTE FUNCTION permit_pool_guard();
ALTER TABLE provider_permits ENABLE ALWAYS TRIGGER permit_pool_guard;
