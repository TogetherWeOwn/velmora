"""Rehearse the catalogue migration on synthetic files: kill it at each step, roll back, compare."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
from threading import Lock
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_pg_copy
from test_pg_copy import BEFORE, D1_ID, LIMIT, cutover_ops, migrations, run
from pg_catalog import sqlite_boundaries

START = 1_000_000
COPY_ROW = "a row of the COPY"
# Stands in for `wrangler d1 execute --local`: one SQL file against one SQLite file.
WRANGLER = """#!/usr/bin/env python3
import json, sqlite3, sys
arg = lambda name: sys.argv[sys.argv.index(name) + 1]
db = sqlite3.connect(arg("--persist-to"), isolation_level=None)
db.row_factory = sqlite3.Row
rows = [dict(row) for row in db.execute(open(arg("--file")).read())]
print(json.dumps([dict(success=True, results=rows)]))
"""
# Runs one of the tools and kills its whole process group in front of step
# KILL_AT. Without KILL_AT it writes the name of every step to STEPS.
KILLER = rf"""
import builtins, os, re, runpy, signal, subprocess, sys
import psycopg

names, stop = [], int(os.environ.get("KILL_AT", -1))

def die():
    os.killpg(0, signal.SIGKILL)

def step(name):
    if len(names) == stop:
        die()
    names.append(name)

def before(owner, attribute, name):
    call = getattr(owner, attribute)
    def wrapped(*args, **kwargs):
        step(name(*args))
        return call(*args, **kwargs)
    setattr(owner, attribute, wrapped)

def migrate(command, *args, **kwargs):
    stages = " ".join(command[3:])
    step("run pg-migrate " + stages)
    if "--to 0003" in stages:
        if len(names) == stop:
            half = [part.replace("0003", "0002") for part in command]
            launch(half, *args, **kwargs).check_returncode()
        step("between stages 0002 and 0003")
    return launch(command, *args, **kwargs)

launch, subprocess.run = subprocess.run, migrate
statement = lambda text: re.sub(r'"[a-z_0-9]+"', "_", " ".join(str(text).split()))[:60]
before(psycopg.Connection, "execute", lambda db, sql, *_: statement(sql))
before(psycopg.Cursor, "copy", lambda cursor, sql, *_: "COPY")
before(psycopg.Cursor, "stream", lambda cursor, sql, *_: "read back")
before(psycopg.Copy, "write_row", lambda copy, row: "{COPY_ROW}")
before(os, "link", lambda *_: "publish the loaded export")
before(builtins, "print", lambda *_: "report")
sys.argv = sys.argv[1:]
sys.path.insert(0, os.path.dirname(sys.argv[0]))
import pg_catalog
before(pg_catalog, "write_seal", lambda *_: "seal the loaded export")
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as done:
    if done.code:
        raise
with open(os.environ["STEPS"], "w") as out:
    out.write("\n".join(names))
"""


def setUpModule():
    # test_pg_copy removes the checkout it shares, but keeps its path.
    test_pg_copy._CHECKOUT.clear()


def tearDownModule():
    test_pg_copy.tearDownModule()
    test_pg_copy._CHECKOUT.clear()


def dataset(db, store):
    """Fills an empty catalogue and the file store. Returns the manifest of what
    was written: the SHA-256 and size of every file, and every key with its grants."""
    migrations(db)
    db.executemany("INSERT INTO buckets VALUES (?,?,?,?,1,0,?)",
                   [("b1", "photos", "owner", b"\1" * 73, 1), ("b2", "backups", "other", b"\2" * 73, LIMIT)])
    db.executemany("INSERT INTO access_keys VALUES (?,?,?,1,?,?)",
                   [("AKOWNER", "owner", b"s1", "active", 1), ("AKREAD", "owner", b"s2", "active", 2),
                    ("AKREVOKED", "owner", b"s3", "disabled", 3), ("AKUNUSED", "other", b"s4", "active", 4)])
    db.executemany("INSERT INTO grants VALUES (?,?,?)",
                   [("AKOWNER", "b1", "rw"), ("AKOWNER", "b2", "rw"), ("AKREAD", "b1", "ro"), ("AKREVOKED", "b1", "rw")])
    files = {}
    # Bucket, key, the parts of each version (None = deleted), state of the protected copy.
    for number, (bucket, key, versions, safety) in enumerate((
            ("b1", "empty", [[]], "held"),
            ("b1", "é🌊/one part.jpg", [[b"small"]], "held"),
            ("b1", "Upper", [[b"case"]], "released"),
            ("b1", "upper", [[b"other case"]], "released"),
            ("b1", "replaced", [[b"old"], [b"new ", b"content"]], "releasing"),
            ("b1", "deleted", [[b"gone"], None], "held"),
            ("b2", "é🌊/one part.jpg", [[b"same key, other bucket"]], "released"),
            ("b2", "many parts", [[bytes([part]) * 700 for part in range(12)]], "held"))):
        for version, parts in enumerate(versions):
            live = version == len(versions) - 1
            if parts is None:
                continue
            generation, content, now = f"g{number}_{version}", b"".join(parts), START + number * 10 + version
            state = "live" if live else "superseded" if versions[-1] is not None else "deleted"
            etag = f'"{sha256(content).hexdigest()[:32]}"'
            db.execute("""INSERT INTO generations (id,bucket_id,key,state,size,etag,content_json,user_meta_json,
                          extent_count,created_at) VALUES (?,?,?,?,?,?,'{"content-type":"a/b"}','{"n":"ü"}',?,?)""",
                       (generation, bucket, key, state, len(content), etag, len(parts), now))
            for seq, part in enumerate(parts):
                extent, offset = f"x{99 - seq}_{generation}", sum(map(len, parts[:seq]))
                (store / extent).write_bytes(part)
                digest = sha256(part).digest()
                db.execute("""INSERT INTO extents (id,bucket_id,generation_id,state,seq,plain_offset,plain_size,
                              cipher_size,media_header,wrapped_file_key,plain_md5,plain_sha256,cipher_sha256,
                              safety_state,created_at) VALUES (?,?,?,'committed',?,?,?,?,x'00',x'01',x'02',?,?,?,?)""",
                           (extent, bucket, generation, seq, offset, len(part), len(part), digest, digest, safety, now))
                db.execute("""INSERT INTO articles (extent_id,idx,message_id,newsgroup,headers,cipher_offset,
                              cipher_len,payload_sha256,state) VALUES (?,0,?,'n',x'00ff',0,?,?,?)""",
                           (extent, f"m-{extent}", len(part), digest, "planned" if safety == "held" else "posted"))
                if safety == "held":
                    db.execute("""INSERT INTO outbox (extent_id,generation_id,stage,next_at,updated_at)
                                  VALUES (?,?,'post',500,100)""", (extent, generation))
            if live:
                db.execute("INSERT INTO objects VALUES (?,?,?)", (bucket, key, generation))
                files[f"{bucket}/{key}"] = [len(content), etag, sha256(content).hexdigest()]
    db.execute("INSERT INTO restore_state VALUES (?,?,?,?,?,?,?,?)", tuple(BEFORE.values()))
    db.commit()
    return dict(files=files, keys={
        "AKOWNER": ["owner", "active", b"s1", ["b1 rw", "b2 rw"]], "AKREAD": ["owner", "active", b"s2", ["b1 ro"]],
        "AKREVOKED": ["owner", "disabled", b"s3", ["b1 rw"]], "AKUNUSED": ["other", "active", b"s4", []]})


def read_back(db, store):
    """The same manifest, from a catalogue (SQLite or PostgreSQL) and the file store."""
    files, keys = {}, {}
    for bucket, key, generation, size, etag, count in db.execute(
            """SELECT o.bucket_id, o.key, g.id, g.size, g.etag, g.extent_count FROM objects o
               JOIN generations g ON g.id = o.generation_id AND g.state = 'live'""").fetchall():
        parts = db.execute(f"SELECT id, plain_sha256 FROM extents WHERE generation_id = '{generation}' ORDER BY seq").fetchall()
        content = [(store / extent).read_bytes() for extent, _ in parts]
        assert [sha256(part).digest() for part in content] == [digest for _, digest in parts], key
        content = b"".join(content)
        assert (len(parts), len(content)) == (count, size), key
        files[f"{bucket}/{key}"] = [size, etag, sha256(content).hexdigest()]
    for key, owner, status, secret in db.execute(
            "SELECT access_key_id, principal, status, secret_wrapped FROM access_keys").fetchall():
        grants = db.execute(f"SELECT bucket_id, perm FROM grants WHERE access_key_id = '{key}'").fetchall()
        keys[key] = [owner, status, secret, sorted(" ".join(grant) for grant in grants)]
    return dict(files=files, keys=keys)


def contents(folder):
    return {file.name: file.read_bytes() for file in folder.iterdir()}


def cut_numbers(steps, every_step=False):
    if every_step:
        return range(len(steps))
    cuts = {}
    for number, name in enumerate(steps):
        # The hook runs before write_row. Wait for a prior write in this COPY.
        if name == COPY_ROW and (not number or steps[number - 1] != COPY_ROW):
            continue
        cuts.setdefault(name, number)
    return cuts.values()


class CutTests(unittest.TestCase):
    def test_default_cut_between_writes_in_the_same_copy(self):
        steps = ["COPY", COPY_ROW, "COPY", COPY_ROW, COPY_ROW]
        self.assertEqual(list(cut_numbers(steps)), [0, 4])
        self.assertEqual(list(cut_numbers(steps, every_step=True)), [0, 1, 2, 3, 4])


class Rehearsal(unittest.TestCase):
    def setUp(self):
        if not os.environ.get("WP5_TEST_PG_SOCKET"):
            self.skipTest("set WP5_TEST_PG_SOCKET to an isolated local PG socket directory")
        scratch = tempfile.TemporaryDirectory(prefix="velmora-pg-rollback-")
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name)
        self.targets, self.setup = 0, Lock()
        self.wrangler = self.path / "wrangler"
        self.wrangler.write_text(WRANGLER)
        self.wrangler.chmod(0o700)
        self.killer = self.path / "killer.py"
        self.killer.write_text(KILLER)
        self.store = self.path / "store"
        self.store.mkdir()
        db = sqlite3.connect(self.path / "original.sqlite")
        self.manifest = dataset(db, self.store)
        self.original = "\n".join(db.iterdump())
        db.close()
        self.stored = contents(self.store)

    @contextmanager
    def target(self):
        """An empty schema of its own, with a lock key of its own."""
        undo = []
        try:
            with self.setup:  # PostgreSQL refuses two changes of one role at a time.
                self.targets += 1
                path = self.path / f"target{self.targets}"
                path.mkdir()
                conn, env = test_pg_copy.CopyTests.pg(SimpleNamespace(
                    path=path, addCleanup=lambda *call: undo.append(call), skipTest=self.skipTest,
                    assertTrue=self.assertTrue, assertEqual=self.assertEqual))
                env.write_text(env.read_text().replace("7413000555", str(7413100000 + self.targets)))
            yield conn, env
        finally:
            for call, *args in reversed(undo):
                call(*args)

    def source(self, name):
        """A live D1 of its own with the whole dataset."""
        path = self.path / name
        path.mkdir()
        (path / "d1.sqlite").write_bytes((self.path / "original.sqlite").read_bytes())
        return path

    def fence(self, path, *operation):
        return run("pg-cutover-disarm.py", "--f1", path / "f1.json", "--local", "--wrangler", self.wrangler,
                   "--config", path / "none.toml", "--database", "local", "--persist-to", path / "d1.sqlite", *operation)

    def freeze(self, path):
        """Runbook steps 1 and 2: arm D1, export it, and take the source witness."""
        for old in path.glob("*.json"):
            old.unlink()
        (path / "pre.json").write_text(json.dumps(dict(
            f1_started_at_ms=START, d1_uuid=D1_ID, worker_name="local", restore_state_before=BEFORE)))
        self.ok(run("pg-cutover-disarm.py", "--f1", path / "pre.json", "--prepare-f1", path / "f1.json"))
        self.ok(self.fence(path, "--operation", "arm-f1"))
        db = sqlite3.connect(path / "d1.sqlite")
        dump = "\n".join(db.iterdump()).encode()
        boundaries = sqlite_boundaries(db, json.loads((path / "f1.json").read_text()))
        db.close()
        (path / "export.sql").write_bytes(dump)
        (path / "manifest.json").write_text(json.dumps(dict(
            format=2, restore_point_ms=START, sql_bytes=len(dump), sql_sha256=sha256(dump).hexdigest())))
        (path / "boundaries.json").write_text(json.dumps(boundaries))

    def stages(self, path, env):
        """Runbook step 3: load the export, copy it, then verify and activate."""
        receipts = ["--sqlite", path / "frozen.sqlite", "--f1", path / "f1.json",
                    "--manifest", path / "manifest.json", "--source-boundaries", path / "boundaries.json"]
        return [("pg-copy.py", "--export", path / "export.sql", *receipts),
                ("pg-copy.py", *receipts, "--pg-env", env, "--apply"),
                ("pg-verify.py", *receipts, "--pg-env", env, "--activate")]

    def step_through(self, path, command, kill_at=None):
        env = dict(os.environ, STEPS=str(path / "steps"))
        if kill_at is not None:
            env["KILL_AT"] = str(kill_at)
        return subprocess.run([sys.executable, str(self.killer), str(cutover_ops() / command[0]), *map(str, command[1:])],
                              env=env, capture_output=True, text=True, start_new_session=True)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def check_source(self, path, whole):
        db = sqlite3.connect(path / "d1.sqlite")
        self.assertEqual(read_back(db, self.store), self.manifest)
        if whole:
            self.assertEqual("\n".join(db.iterdump()), self.original)
        db.close()
        self.assertEqual(contents(self.store), self.stored)

    def check_target(self, conn, path, env):
        """The Worker can open a target only when it is complete."""
        usage, marker, tables = conn.execute(
            """SELECT has_schema_privilege('kofra_app', current_schema(), 'USAGE'),
                      to_regclass('_velmora_import_incomplete') IS NOT NULL, to_regclass('objects') IS NOT NULL""").fetchone()
        if usage:
            self.assertFalse(marker)
            self.assertEqual(read_back(conn, self.store), self.manifest)
        elif marker:
            again = run(*self.stages(path, env)[1])
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("claimed", again.stderr)
        elif tables:
            self.assertEqual(conn.execute("SELECT count(*) FROM generations").fetchone(), (0,))
        return "active" if usage else "claimed" if marker else "unclaimed"

    def cut(self, name, stage, number):
        path = self.source(f"cut-{stage}-{number}")
        self.freeze(path)
        with self.target() as (conn, env):
            commands = self.stages(path, env)
            for command in commands[:stage]:
                self.ok(run(*command))
            killed = self.step_through(path, commands[stage], number)
            self.assertEqual(killed.returncode, -signal.SIGKILL, f"{name}: {killed.stderr}")
            self.check_source(path, whole=False)
            state = self.check_target(conn, path, env)
        self.ok(self.fence(path))
        self.check_source(path, whole=True)
        return state

    def test_a_migration_killed_at_any_step_rolls_back_to_every_file_and_key(self):
        path = self.source("whole")
        self.freeze(path)
        cuts = []
        every_step = bool(os.environ.get("WP5_TEST_EVERY_STEP"))
        with self.target() as (conn, env):
            for stage, command in enumerate(self.stages(path, env)):
                self.ok(self.step_through(path, command))
                steps = (path / "steps").read_text().split("\n")
                cuts.extend((steps[i], stage, i) for i in cut_numbers(steps, every_step))
            self.assertEqual(self.check_target(conn, path, env), "active")
        self.ok(self.fence(path))
        self.check_source(path, whole=True)

        with ThreadPoolExecutor(4) as pool:
            states = list(pool.map(lambda cut: self.cut(*cut), cuts))
        self.assertEqual(set(states), {"unclaimed", "claimed", "active"})

        # A new attempt after a rollback starts from the same source and a fresh target.
        path = self.path / "cut-{1}-{2}".format(*cuts[states.index("claimed")])
        (path / "frozen.sqlite").unlink()
        self.freeze(path)
        with self.target() as (conn, env):
            for command in self.stages(path, env):
                self.ok(run(*command))
            self.assertEqual(self.check_target(conn, path, env), "active")
        self.check_source(path, whole=False)


if __name__ == "__main__":
    unittest.main()
