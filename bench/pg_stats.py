"""pg_stats.py: the server's own counters for a PostgreSQL bench run.

    python3 -I bench/pg_stats.py backend <wrangler.toml>   # prints pg or d1
    python3 -I bench/pg_stats.py before > pg-before.json
    python3 -I bench/pg_stats.py after pg-before.json > pg-stats.json

`backend` reads CATALOG_BACKEND of the top-level [vars] (production):
pg and pg-frozen are PostgreSQL, anything else (or none) D1.

`before` and `after` read pg_stat_database of the bench's dedicated
database, named by VELMORA_TEST_PG_URL in the environment (never on a
command line: it holds the password, which is never printed). `before`
refuses a database another session is using. `after` waits (at most 30 s)
for the run's sessions to end, since a backend reports its last counts
when it exits, then records the counts and whether any other session
appeared. report.py --pg-stats compares them with the native meter.
"""
import json
import os
import subprocess
import sys
import time
import tomllib
from urllib.parse import unquote, urlsplit, parse_qs

Q = ("SELECT json_build_object('xact_commit', xact_commit, 'xact_rollback', xact_rollback, "
     "'sessions', sessions, 'stats_reset', stats_reset, "
     "'tup_inserted', tup_inserted, 'tup_updated', tup_updated, 'tup_deleted', tup_deleted, "
     "'autovac', (SELECT COALESCE(sum(autovacuum_count + autoanalyze_count), 0) FROM pg_stat_all_tables), "
     "'others', (SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
     "AND pid <> pg_backend_pid())) FROM pg_stat_database WHERE datname = current_database()")
OTHERS = ("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
          "AND pid <> pg_backend_pid()")


def env():
    url = os.environ.get("VELMORA_TEST_PG_URL")
    if not url:
        sys.exit("pg_stats: VELMORA_TEST_PG_URL is not set")
    u = urlsplit(url)
    e = dict(os.environ)
    e.update(PGHOST=u.hostname or "", PGPORT=str(u.port or 5432), PGUSER=unquote(u.username or ""),
             PGDATABASE=unquote(u.path.lstrip("/")), PGPASSWORD=unquote(u.password or ""))
    mode = parse_qs(u.query).get("sslmode", ["require"])[0]
    e["PGSSLMODE"] = "require" if mode == "prefer" else mode
    return e


def psql(sql):
    r = subprocess.run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", sql], env=env(),
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit("pg_stats: psql failed (" + r.stderr.strip().splitlines()[-1][:200] + ")" if r.stderr.strip() else "pg_stats: psql failed")
    return r.stdout.strip()


def backend(path):
    with open(path, "rb") as f:
        v = str(tomllib.load(f).get("vars", {}).get("CATALOG_BACKEND", "d1")).strip()
    return "pg" if v in ("pg", "pg-frozen") else "d1"


def main(argv):
    if argv[0] == "backend":
        print(backend(argv[1]))
    elif argv[0] == "before":
        s = json.loads(psql(Q))
        if s["others"]:
            sys.exit(f"pg_stats: {s['others']} other session(s) use the bench database; its counts would not be this run's")
        print(json.dumps(s))
    elif argv[0] == "after":
        before = json.load(open(argv[1]))
        deadline = time.monotonic() + 30
        probes = 0
        while True:
            probes += 1
            if not int(psql(OTHERS)) or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        # Our own psql sessions are transactions too, counted here and
        # taken off by report.py: `before`'s query (its login came before
        # the read), each wait probe's login and query, and the final
        # read's login (its query reads before it commits). Measured: every
        # login is one transaction.
        after = json.loads(psql(Q))
        print(json.dumps({"before": before, "after": after, "probe_xacts": 2 * probes + 2,
                          "probe_sessions": probes + 1,
                          "other_sessions": after["others"]}))
    else:
        sys.exit(f"pg_stats: unknown command {argv[0]}")


if __name__ == "__main__":
    main(sys.argv[1:])
