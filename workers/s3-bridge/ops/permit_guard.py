"""The permit pool guard of a PostgreSQL catalogue: its one accepted definition,
what a database holds of it, and the SQL that installs or removes it.

pg-migrate.sh runs this SQL. No other file or text can take its place: the
guard's SQL is pinned here, and a changed guard needs a new pin."""

from hashlib import sha256
import json
from pathlib import Path
import re

from pg_catalog import require

NAME = "permit_pool_guard"
FILE = Path(__file__).resolve().parent.parent / "pg" / f"{NAME}.sql"
SHA256 = "8c0eb7f7cb41a7065e222fd71e75e29dd282405b6660df16b756729a0394b974"

# Read with search_path = pg_catalog, so that PostgreSQL writes out every schema.
FACTS = """(SELECT pg_catalog.jsonb_build_object(
    'standby', pg_catalog.pg_is_in_recovery(),
    'table', (SELECT pg_catalog.jsonb_build_object('kind', c.relkind, 'owner', pg_catalog.pg_get_userbyid(c.relowner),
            'row security', c.relrowsecurity OR c.relforcerowsecurity, 'rules', c.relhasrules,
            'inheritance', EXISTS (SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid, i.inhparent)))
        FROM pg_catalog.pg_class c WHERE c.oid = t.oid),
    'columns', (SELECT pg_catalog.jsonb_object_agg(a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod))
        FROM pg_catalog.pg_attribute a WHERE a.attrelid = t.oid AND NOT a.attisdropped
            AND a.attname IN ('token', 'lease_until', 'pool', 'background')),
    'app rights', (SELECT pg_catalog.jsonb_build_object(
            'read', pg_catalog.has_table_privilege(r.oid, t.oid, 'SELECT'),
            'trigger', pg_catalog.has_table_privilege(r.oid, t.oid, 'TRIGGER'),
            'owner', pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER'))
        FROM pg_catalog.pg_roles r, pg_catalog.pg_class c WHERE r.rolname = 'kofra_app' AND c.oid = t.oid),
    'triggers', (SELECT coalesce(pg_catalog.jsonb_object_agg(g.tgname, pg_catalog.jsonb_build_object(
            'enabled', g.tgenabled, 'definition', pg_catalog.pg_get_triggerdef(g.oid))), '{{}}')
        FROM pg_catalog.pg_trigger g WHERE g.tgrelid = t.oid AND NOT g.tgisinternal),
    'functions', (SELECT coalesce(pg_catalog.jsonb_object_agg(p.oid::pg_catalog.regprocedure::text,
            pg_catalog.jsonb_build_object('returns', p.prorettype::pg_catalog.regtype::text, 'language', l.lanname,
            'body', p.prosrc, 'settings', p.proconfig, 'security definer', p.prosecdef, 'volatility', p.provolatile,
            'owner', pg_catalog.pg_get_userbyid(p.proowner), 'PUBLIC may run it', EXISTS (
                SELECT FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
                WHERE a.grantee = 0))), '{{}}')
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang
        WHERE p.proname = '{name}' AND p.pronamespace = pg_catalog.to_regnamespace('"{schema}"'))
) FROM (SELECT pg_catalog.to_regclass('"{schema}".provider_permits') AS oid) t)"""


def facts_sql(schema):
    return FACTS.format(schema=schema, name=NAME)


def source():
    """The guard's SQL. Only the pinned bytes are ever returned."""
    sql = FILE.read_bytes()
    require(sha256(sql).hexdigest() == SHA256, f"pg/{FILE.name} is not the pinned permit pool guard")
    return sql.decode("ascii")


def lease_times():
    """The numbers in the guard, in milliseconds: the lifetime of a background permit and of
    any other, and the lease_until of a seized slot. They must be the Worker's own."""
    seized, background, other = re.search(
        r"lease_until < (\d+)\s.*WHEN 1 THEN (\d+) ELSE (\d+) END", source(), re.S).groups()
    return int(background), int(other), int(seized)


def expected(schema):
    return {
        "standby": False,
        "table": {"kind": "r", "owner": "kofra_migrate", "row security": False, "rules": False, "inheritance": False},
        "columns": {"token": "bigint", "lease_until": "bigint", "pool": "text", "background": "bigint"},
        "app rights": {"read": True, "trigger": False, "owner": False},
        "triggers": {NAME: {"enabled": "A", "definition": (
            f"CREATE TRIGGER {NAME} BEFORE UPDATE OF lease_until ON {schema}.provider_permits FOR EACH ROW "
            "WHEN (((new.token = old.token) AND (new.lease_until > old.lease_until) AND (old.pool IS NOT NULL))) "
            f"EXECUTE FUNCTION {schema}.{NAME}()")}},
        "functions": {f"{schema}.{NAME}()": {
            "returns": "trigger", "language": "plpgsql", "body": source().split("$$")[1],
            "settings": [f"search_path={schema}, pg_temp"], "security definer": False, "volatility": "v",
            "owner": "kofra_migrate", "PUBLIC may run it": False}},
    }


def state(found, schema):
    """'live', 'absent' or 'incomplete' (only a part is there, and that part is exact), with
    every difference from the shipped guard. With any difference, nothing may be changed."""
    want, differences = expected(schema), []
    for part in ("standby", "table", "columns", "app rights"):
        if found[part] != want[part]:
            differences.append(f"{part} of provider_permits" if part != "standby" else "this is a standby server")
    for kind in ("triggers", "functions"):
        for name, facts in found[kind].items():
            exact = want[kind].get(name)
            if exact is None:
                differences.append(f"unexpected {kind[:-1]} {name}")
            elif facts != exact:
                differences.append(f"{kind[:-1]} {name}: " + ", ".join(k for k in exact if facts.get(k) != exact[k]))
    held = sum(bool(found[kind]) for kind in ("triggers", "functions"))
    return ("absent", "incomplete", "live")[held], differences


def _refuse_unless(condition, code):
    return f"IF ({condition}) IS NOT TRUE THEN RAISE EXCEPTION USING ERRCODE = '{code}'; END IF; "


def change_sql(schema, install):
    """Statements for one transaction of the owner. The catalogue is judged again under the
    table lock, so a change made after an earlier look is refused and not overwritten."""
    want = json.dumps(expected(schema))
    literal = "'" + want.replace("'", "''") + "'::pg_catalog.jsonb"
    empty = "'{}'::pg_catalog.jsonb"
    table = f'"{schema}".provider_permits'
    action = source() if install else f"DROP TRIGGER IF EXISTS {NAME} ON {table}; DROP FUNCTION IF EXISTS \"{schema}\".{NAME}();"
    after = "found = want" if install else f"found = want || pg_catalog.jsonb_build_object('triggers', {empty}, 'functions', {empty})"
    catalog = "PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true); "
    # CREATE TRIGGER takes this lock too. DROP TRIGGER needs the stronger one.
    mode = "SHARE ROW EXCLUSIVE" if install else "ACCESS EXCLUSIVE"
    return (
        f"DO $velmora_permits$ DECLARE want pg_catalog.jsonb := {literal}; found pg_catalog.jsonb; BEGIN "
        + _refuse_unless(f"pg_catalog.to_regclass('{table}') IS NOT NULL", "VL030")
        + f"LOCK TABLE ONLY {table} IN {mode} MODE; "
        + catalog + f"found := {facts_sql(schema)}; "
        + _refuse_unless("found - '{triggers,functions}'::pg_catalog.text[] = want - '{triggers,functions}'::pg_catalog.text[]", "VL030")
        + _refuse_unless(f"found->'triggers' IN ({empty}, want->'triggers') AND found->'functions' IN ({empty}, want->'functions')", "VL031")
        + f"PERFORM pg_catalog.set_config('search_path', '{schema}, pg_temp', true); "
        + f"EXECUTE $velmora_action${action}$velmora_action$; "
        + catalog + f"found := {facts_sql(schema)}; "
        + _refuse_unless(after, "VL032")
        + "END $velmora_permits$;\n")
