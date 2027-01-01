#!/usr/bin/env python3
"""Check the exact branch or staged migration tree against its fork point."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

PG = "workers/s3-bridge/pg"
IMAGE = "postgres:18@sha256:eece53c7c4410fb9c6556a19b8e0f2d61708a5893e2aa0a1e3c716661374ab18"
SERVER = """
set -eu
initdb -D /tmp/data -A trust --no-sync >/dev/null
pg_ctl -D /tmp/data -o "-F -k /tmp -c listen_addresses=''" -l /tmp/server.log -w start >/dev/null
exec psql -Xq -h /tmp -v ON_ERROR_STOP=1 postgres
"""


def git(*args):
    return subprocess.check_output(["git", *args]).decode().strip()


def migrations(tree):
    files = {}
    for entry in git("ls-tree", "-z", tree, "--", PG + "/").rstrip("\0").split("\0"):
        if not entry:
            continue
        meta, name = entry.split("\t", 1)
        file = Path(name).name
        if file.endswith(".sql") and file not in {"roles.sql", "check_schema.sql", "test_triggers.sql", "permit_pool_guard.sql"}:
            if not re.fullmatch(r"[0-9]{4}_[a-z0-9_]+\.sql", file):
                sys.exit(f"Invalid migration filename: {name}")
            if not meta.startswith("100644 blob "):
                sys.exit(f"Expected regular migration file: {name}")
            files[name] = meta.split()[2]
    return files


def replay(root, files, added, base):
    config = tomllib.loads((root / ".migration-check.toml").read_text())
    original = tomllib.loads(git("show", f"{base}:.migration-check.toml"))
    large = sorted(set(config["large-tables"]) | set(original["large-tables"]))
    if config["no-transaction"] != "-- velmora: no-transaction":
        sys.exit("Invalid concurrent migration directive")
    if not large or not all(re.fullmatch("[a-z_]+", name) for name in large):
        sys.exit("Invalid large table list")
    tables = ", ".join(f"'{name}'" for name in large)
    sql = []
    for name in sorted(files):
        body = (root / name).read_text()
        concurrent = body.splitlines()[:1] == [config["no-transaction"]]
        if name in added:
            sql.append("""
CREATE TEMP TABLE before_change AS
SELECT oid, relname, relfilenode FROM pg_class
WHERE relnamespace = 'public'::regnamespace AND relkind = 'r';
CREATE TEMP TABLE old_indexes AS SELECT indexrelid FROM pg_index;
""")
        sql.extend([body] if concurrent else ["BEGIN;", body, "COMMIT;"])
        if name in added:
            sql.append(f"""
DO $$ BEGIN
  IF EXISTS (SELECT FROM before_change b LEFT JOIN pg_class c USING (oid)
             WHERE c.relfilenode IS DISTINCT FROM b.relfilenode) THEN
    RAISE EXCEPTION 'table removed or rewritten by {name}';
  END IF;
  IF NOT {concurrent} AND EXISTS (
      SELECT FROM pg_index i JOIN before_change b ON b.oid = i.indrelid
      WHERE b.relname IN ({tables}) AND NOT EXISTS
        (SELECT FROM old_indexes o WHERE o.indexrelid = i.indexrelid)) THEN
    RAISE EXCEPTION 'use a concurrent index on a large table in {name}';
  END IF;
END $$;
DROP TABLE before_change, old_indexes;
""")
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", "--user", "postgres",
         "--entrypoint", "bash", IMAGE, "-c", SERVER],
        input="\n".join(sql), text=True, check=False,
    )
    if result.returncode:
        sys.exit(1 if result.returncode == 3 else 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged", action="store_true")
    args = parser.parse_args()
    target = os.environ.get("BASE_SHA")
    if target is None:
        origin = "refs/remotes/origin/main"
        target = origin if git("for-each-ref", "--format=%(refname)", origin) == origin else "refs/heads/main"
    base = git("merge-base", "HEAD", target)
    tree = git("write-tree") if args.staged else "HEAD"
    old, new = migrations(base), migrations(tree)
    if not old:
        sys.exit("Missing PostgreSQL baseline")
    if old == new:
        print("No PostgreSQL migration changes")
        return
    added = new.keys() - old.keys()
    if not old.items() <= new.items() or any(name <= max(old) for name in added):
        sys.exit("PostgreSQL migrations must be appended without changing existing files")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        paths = [".migration-check.toml", "workers/s3-bridge/ops", PG,
                 "workers/s3-bridge/migrations", "workers/s3-bridge/migrations-local"]
        archive = subprocess.check_output(["git", "archive", tree, "--", *paths])
        subprocess.run(["tar", "-x", "-C", tmp], input=archive, check=True)
        if subprocess.run([root / "workers/s3-bridge/ops/pg-migrate.sh", "--check-migrations"], check=False).returncode:
            sys.exit(1)
        replay(root, new, added, base)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"PostgreSQL check failed: {error}", file=sys.stderr)
        sys.exit(2)
