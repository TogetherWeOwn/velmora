"""Exercise the catalogue scripts against local Wrangler and rclone stubs."""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import json
import os
from pathlib import Path
import random
import runpy
import select
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "fixture-catalog"
BUCKET = "fixture-exports"
PART_BYTES = 4096
ARGS = ["--config", "fixture.toml", "--env", "dev"]
MS = "1760000000123"
DATABASE_ID = "11111111-2222-4333-8444-555555555555"
OTHER_DATABASE_ID = "22222222-3333-4444-8555-666666666666"
ACCOUNT_ID = "0" * 32
OTHER_ACCOUNT_ID = "1" * 32
MISSING = "✘ [ERROR] The specified key does not exist."
COLOURED_MISSING = "\x1b[31m✘ \x1b[1;41m[ERROR]\x1b[0m\x1b[31m The specified key does not exist.\x1b[0m"


def is_batch_load(call):
    return (call[2:4] == ["d1", "execute"] and "--file" in call and
            Path(call[call.index("--file") + 1]).name.startswith("batch-"))


def is_d1_write(call):
    return (call[2:4] == ["d1", "execute"] and
            ("--file" in call or not call[call.index("--command") + 1].startswith(("SELECT ", "WITH "))))


STUB = """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import sys

args = sys.argv[1:]
tool = Path(sys.argv[0]).name
if tool == "wrangler" and args == ["--version"]:
    print(os.environ.get("FAKE_WRANGLER_VERSION", "4.161.0"))
    sys.exit(0)
if tool == "wrangler":
    args.insert(0, "wrangler")
    tool = "local"
bucket = Path(os.environ["FAKE_BUCKET"])
with open(os.environ["FAKE_LOG"], "a") as log:
    print(json.dumps([tool, *args]), file=log)
if os.fstat(0).st_rdev != os.stat("/dev/null").st_rdev or os.read(0, 1) != b"":
    Path(os.environ["FAKE_LOG"] + ".stdin").touch()
    sys.exit("stub stdin was not /dev/null")
if args[:2] == ["wrangler", "d1"] and "--config" in args:
    config = Path(args[args.index("--config") + 1])
    if config.name == "execution.json":
        assert json.loads(config.read_text()) == {"account_id": os.environ["CLOUDFLARE_ACCOUNT_ID"]}
        assert config.stat().st_mode & 0o777 == 0o600
        assert config.parent.stat().st_mode & 0o777 == 0o700

def rendezvous(name, mode):
    # FIFO handshakes order the concurrent PUT and GET without timing assumptions.
    signal.alarm(15)
    with (Path(os.environ.get("FAKE_RACE_DIR", os.environ["TMPDIR"])) / name).open(mode) as gate:
        if mode == "w":
            gate.write("go")
        else:
            assert gate.read() == "go"
    signal.alarm(0)

def download(source, dest):
    if source.name.endswith(".manifest.json") and Path(dest).name == "readback.json":
        if os.environ.get("FAKE_RACE") == "loser":
            rendezvous("loser-published", "w")
            rendezvous("winner-readback", "r")
        elif os.environ.get("FAKE_RACE") == "winner":
            shutil.copyfile(source, dest)
            rendezvous("winner-readback", "w")
            return
    check_download_failure(source)
    if not source.exists():
        sys.exit(os.environ.get("FAKE_MISSING", "✘ [ERROR] The specified key does not exist."))
    if source.name.endswith(".manifest.json") and os.environ.get("FAKE_BAD_READBACK"):
        Path(dest).write_bytes(b"other bytes")
    else:
        shutil.copyfile(source, dest)

def check_download_failure(source):
    fail_get = os.environ.get("FAKE_FAIL_GET")
    if source.name.endswith(".manifest.json") and (
            fail_get == "yes" or (fail_get == "readback" and source.exists())):
        for line in range(25):
            print(f"stub manifest error line {line:02d}", file=sys.stderr)
        sys.exit(1)

def stream(source, limit=-1):
    check_download_failure(source)
    if not source.exists():
        sys.exit(os.environ.get("FAKE_MISSING", "✘ [ERROR] The specified key does not exist."))
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    with source.open("rb") as incoming:
        if limit < 0:
            shutil.copyfileobj(incoming, sys.stdout.buffer)
        else:
            sys.stdout.buffer.write(incoming.read(limit))

if Path(sys.argv[0]).name == "rclone":
    if args[0] == "cat":
        stream(bucket / args[1].removeprefix("r2x:"), int(args[args.index("--head") + 1]))
        sys.exit(0)
    if args[0] == "lsf":
        if os.environ.get("FAKE_FAIL_LISTING"):
            sys.exit(os.environ["FAKE_FAIL_LISTING"])
        obj = bucket / args[1].removeprefix("r2x:")
        if obj.exists():
            print(obj.name)
        sys.exit(0)
    assert args[0] == "copyto"
    source, dest = args[1:3]
    if source.startswith("r2x:"):
        src = bucket / source.removeprefix("r2x:")
        # Like rclone: without --ignore-times, a destination of the same
        # size (and here, any time) counts as up to date and is skipped.
        if ("--ignore-times" not in args and Path(dest).exists() and src.exists()
                and Path(dest).stat().st_size == src.stat().st_size):
            sys.exit(0)
        download(src, dest)
    else:
        assert dest.startswith("r2x:")
        dest = bucket / dest.removeprefix("r2x:")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
elif args[:3] == ["wrangler", "d1", "export"]:
    if os.environ.get("FAKE_RACE") == "winner":
        rendezvous("winner-checked", "w")
        rendezvous("loser-published", "r")
    shutil.copyfile(os.environ["FAKE_FIXTURE"], args[args.index("--output") + 1])
    if os.environ.get("FAKE_EXPORT_SIGNED_URL"):
        signed_url = "https://example.invalid/catalog.sql?foo=bar&X-Amz-Signature=fixture-signature"
        print(f"Download URL: {signed_url}")
        print(f"Download URL: {signed_url}", file=sys.stderr)
        if os.environ.get("WRANGLER_WRITE_LOGS") != "false":
            (Path(os.environ["TMPDIR"]) / "wrangler-debug.log").write_text(signed_url)
elif args[:3] == ["wrangler", "d1", "info"]:
    assert "--json" in args
    assert "--remote" not in args
    if os.environ.get("FAKE_FAIL_INFO"):
        sys.exit("stub D1 info unavailable")
    info = {"uuid": os.environ["FAKE_DATABASE_ID"], "name": os.environ.get("FAKE_DATABASE_NAME", "scratch-db")}
    if not os.environ.get("FAKE_OMIT_SIZE"):
        info["database_size"] = int(os.environ.get("FAKE_DATABASE_SIZE", 32768))
    print(json.dumps(info))
elif args[:3] == ["wrangler", "r2", "object"]:
    obj = bucket / args[4]
    if args[3] == "get" and "--pipe" in args:
        stream(obj)
        sys.exit(0)
    path = Path(args[args.index("--file") + 1])
    if args[3] == "put":
        if os.environ.get("FAKE_MISSING_BUCKET"):
            sys.exit("HTTP 404: NoSuchBucket")
        if args[4].endswith(os.environ.get("FAKE_FAIL_PUT", "\\0")):
            sys.exit("stub upload failure")
        obj.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, obj)
    else:
        assert args[3] == "get"
        download(obj, path)
elif args[:3] == ["wrangler", "d1", "execute"]:
    db = Path(os.environ["FAKE_DB"])
    remapped = db / "binding-remapped"
    if args[3] == os.environ["FAKE_DATABASE_ID"]:
        database = "scratch-db"
    elif remapped.exists():
        database = os.environ["FAKE_REMAP_TARGET"]
    else:
        database = args[3]
    target_file = db / database
    batches = db / "batches"
    sqlite_file = db / "sqlite" / (database + ".sqlite")
    if "--command" in args:
        assert "--json" in args
        query = args[args.index("--command") + 1]
        if query.startswith("SELECT EXISTS(SELECT 1 FROM sqlite_master"):
            with sqlite3.connect(sqlite_file if sqlite_file.exists() else ":memory:") as conn:
                incomplete, nonempty = conn.execute(query).fetchone()
            if os.environ.get("FAKE_STALE_EMPTY_PREFLIGHT"):
                # Simulate an earlier 'empty' observation without deleting
                # the committed catalogue that another host left behind.
                incomplete, nonempty = 0, 0
            rows = [{"incomplete": incomplete, "nonempty": nonempty}]
            if os.environ.get("FAKE_REMAP_TARGET"):
                remapped.touch()
        elif query.startswith(("CREATE TABLE _velmora_import_incomplete", "DROP TABLE _velmora_import_incomplete",
                               "UPDATE _velmora_import_incomplete")):
            sqlite_file.parent.mkdir(exist_ok=True)
            with sqlite3.connect(sqlite_file) as conn:
                conn.executescript(query)
            rows = []
        else:
            if query.startswith("WITH ") and os.environ.get("FAKE_FAIL_VERIFY"):
                sys.exit("stub verification unavailable")
            if query.startswith("WITH ") and os.environ.get("FAKE_STALLED_CURSOR"):
                pages = db / "stalled-cursor-pages"
                n = int(pages.read_text()) if pages.exists() else 0
                if n == 2:
                    sys.exit("stub received a third query for the stalled cursor")
                pages.write_text(str(n + 1))
                rows = [{"n": 5000, "cursor": json.dumps([["integer", "5000"]])}]
            else:
                with sqlite3.connect(sqlite_file) as conn:
                    conn.row_factory = sqlite3.Row
                    rows = [dict(row) for row in conn.execute(query)]
            if 'FROM "' + os.environ.get("FAKE_MISMATCH_TABLE", '\\0') + '"' in query:
                rows[0]["n"] += 1
        print(json.dumps([{"results": rows}]))
    else:
        assert "--yes" in args
        source = Path(args[args.index("--file") + 1])
        if source.name == "claim.sql":
            sqlite_file.parent.mkdir(exist_ok=True)
            with sqlite3.connect(sqlite_file) as conn:
                conn.executescript("BEGIN IMMEDIATE;\\n" + source.read_text() + "\\nCOMMIT;")
            sys.exit(0)
        assert source.name.startswith("batch-")
        assert not list(source.parent.glob("spool-*"))
        assert not any((source.parent / name).exists() for name in ("catalog.sql", "catalog.sql.zst", "part"))
        fail_batch = os.environ.get("FAKE_FAIL_BATCH")
        if ((fail_batch == "footer" and b"CREATE INDEX child_idx" in source.read_bytes())
                or (fail_batch and fail_batch.isdigit() and int(source.stem.split("-")[-1]) == int(fail_batch))):
            sys.exit("stub batch failure")
        sqlite_file.parent.mkdir(exist_ok=True)
        with sqlite3.connect(sqlite_file) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            # Simulate one D1 file import and commit boundary per batch.
            conn.executescript("BEGIN;\\n" + source.read_text() + "\\nCOMMIT;")
        batches.mkdir(exist_ok=True)
        shutil.copyfile(source, batches / source.name)
        with target_file.open("ab") as loaded:
            loaded.write(source.read_bytes())
        if os.environ.get("FAKE_MUTATE_NEXT_BATCH") and source.name == "batch-00000000.sql":
            with source.with_name("batch-00000001.sql").open("ab") as next_batch:
                next_batch.write(b"-- changed after splitting\\n")
else:
    sys.exit("unexpected stub command")
"""


class CatalogueLoopback(BaseHTTPRequestHandler):
    """Only the D1, R2 and analytics endpoints used by the pinned Wrangler."""

    def log_message(self, *_):
        pass

    def reply(self, data, status=200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_d1(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        path = self.path.split("?", 1)[0]
        if self.headers.get("Authorization") != "Bearer loopback-test-token":
            return self.reply({"success": False, "errors": [{"code": 10000, "message": "authentication required"}]}, 401)
        r2_prefix = f"/client/v4/accounts/{ACCOUNT_ID}/r2/buckets/{BUCKET}/objects/"
        if path.startswith(r2_prefix):
            self.server.r2_requests.append(path)
            data = self.server.r2_objects.get(path.removeprefix(r2_prefix))
            if data is None:
                return self.reply({"success": False, "errors": [{"code": 10007, "message": "object not found"}]}, 404)
            assert self.command == "GET"
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/client/v4/graphql":
            return self.reply({"data": {"viewer": {"accounts": []}}})
        self.server.requests.append((self.command, path, body))
        _, api, version, accounts, account, d1, database, uuid, *rest = path.split("/")
        assert (api, version, accounts, d1, database) == ("client", "v4", "accounts", "d1", "database")
        if uuid not in (DATABASE_ID, OTHER_DATABASE_ID) or account not in self.server.catalogue_accounts:
            return self.reply({"success": False, "errors": [{"code": 7404, "message": "database not found"}]}, 404)
        if self.command == "GET" and not rest:
            result = {"uuid": uuid, "name": "scratch-db" if uuid == DATABASE_ID else DATABASE_ID}
        elif self.command == "POST" and rest == ["query"]:
            sql = body["sql"]
            if sql.startswith("SELECT EXISTS("):
                rows = [{"incomplete": 0, "nonempty": 0}]
            elif sql.startswith("WITH "):
                rows = [{"n": 1}]
            else:
                assert sql.startswith(("UPDATE _velmora_import_incomplete", "DROP TABLE _velmora_import_incomplete")), sql
                rows = []
            result = [{"success": True, "results": rows, "meta": {}}]
        else:
            assert self.command == "POST" and rest == ["import"] and body["action"] == "init"
            # D1 can skip uploading a file it already has for this hash.
            result = {"success": True, "status": "complete", "messages": [], "result": {
                "num_queries": 1, "final_bookmark": "loopback", "meta": {"duration": 0, "rows_read": 0, "rows_written": 1}}}
        self.reply({"success": True, "result": result, "errors": [], "messages": []})

    do_GET = do_POST = handle_d1


class CatalogueScripts(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bucket = work / "bucket"
        self.db = work / "db"
        self.db.mkdir()
        self.log = work / "calls.jsonl"
        self.fixture = work / "fixture.sql"
        rng = random.Random(12)
        with self.fixture.open("w", encoding="ascii") as sql:
            sql.write("CREATE TABLE fixture (value TEXT);\n")
            for _ in range(800):
                sql.write(f"INSERT INTO fixture VALUES ('{rng.getrandbits(256):064x}');\n")
        self.root = work / "bridge"
        self.root.mkdir()
        shutil.copytree(ROOT / "ops", self.root / "ops")
        shutil.copyfile(ROOT / "package-lock.json", self.root / "package-lock.json")
        self.wrangler = self.root / "node_modules" / ".bin" / "wrangler"
        self.wrangler.parent.mkdir(parents=True)
        for stub in (self.wrangler, work / "rclone", work / "npx"):
            stub.write_text(STUB)
            stub.chmod(0o755)
        date = work / "date"
        date.write_text('#!/bin/sh\ncase "$1" in\n'
                        '+%s%3N) printf "%s\\n" "${FAKE_DATE:-1760000000123}" ;;\n'
                        '+%s) printf "%s\\n" 1760000000 ;;\nesac\n')
        date.chmod(0o755)
        self.env = {
            "PATH": f"{work}{os.pathsep}{os.defpath}",
            "TMPDIR": str(work),
            "VELMORA_D1": SOURCE,
            "VELMORA_EXPORT_BUCKET": BUCKET,
            "VELMORA_EXPORT_PART_BYTES": str(PART_BYTES),
            "FAKE_BUCKET": str(self.bucket),
            "FAKE_DB": str(self.db),
            "FAKE_LOG": str(self.log),
            "FAKE_FIXTURE": str(self.fixture),
            "FAKE_DATABASE_ID": DATABASE_ID,
            "VELMORA_IMPORT_DATABASE_ID": DATABASE_ID,
            "CLOUDFLARE_ACCOUNT_ID": ACCOUNT_ID,
        }

    def call_script(self, action, *args, wrangler_args=ARGS, **overrides):
        return subprocess.run(
            [str(self.root / "ops" / f"catalog-{action}.sh"), *args, *wrangler_args],
            cwd=self.root, env={**self.env, **overrides}, text=True, input="unexpected stdin\n",
            capture_output=True, timeout=40,
        )

    def run_script(self, action, *args, wrangler_args=ARGS):
        work = Path(self.env["TMPDIR"])
        preexisting_logs = set(work.glob("velmora-catalog-*-logs.*"))
        result = self.call_script(action, *args, wrangler_args=wrangler_args)
        if result.returncode == 0:
            self.assertEqual(set(work.glob("velmora-catalog-*-logs.*")), preexisting_logs)
        for pattern in ("velmora-export.*", "velmora-import.*"):
            self.assertEqual(list(Path(self.env["TMPDIR"]).glob(pattern)), [])
        self.assertFalse(self.log.with_suffix(".jsonl.stdin").exists())
        for call in self.calls():
            if call[:2] == ["local", "wrangler"] and call[2] in ("d1", "r2") and call[3] != "info":
                self.assertIn("--remote", call)
        return result

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def object_path(self, key):
        return self.bucket / BUCKET / key

    def export(self):
        result = self.run_script("export")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary, restore_line = result.stdout.splitlines()
        self.assertRegex(restore_line, r"^restore point: [0-9]+$")
        ms = restore_line.split()[-1]
        prefix = f"d1/{SOURCE}/{ms}"
        manifest = json.loads(self.object_path(f"{prefix}.manifest.json").read_text())
        return ms, prefix, manifest, summary

    def check_export(self):
        ms, prefix, manifest, summary = self.export()
        self.assertEqual(manifest["format"], 2)
        self.assertRegex(manifest["attempt"], r"\A[0-9a-f]{16}\Z")
        self.assertEqual(manifest["database"], SOURCE)
        self.assertEqual(manifest["restore_point_ms"], int(ms))
        self.assertGreater(len(manifest["parts"]), 1)
        compressed = bytearray()
        for index, part in enumerate(manifest["parts"]):
            self.assertEqual(part["key"], f"{prefix}.{manifest['attempt']}.part-{index:03d}")
            data = self.object_path(part["key"]).read_bytes()
            self.assertGreater(len(data), 0)
            self.assertLessEqual(len(data), PART_BYTES)
            self.assertEqual(part["bytes"], len(data))
            self.assertEqual(part["sha256"], hashlib.sha256(data).hexdigest())
            compressed.extend(data)
        self.assertEqual(manifest["zst_bytes"], len(compressed))
        self.assertEqual(manifest["zst_sha256"], hashlib.sha256(compressed).hexdigest())
        sql = subprocess.run(["zstd", "-q", "-d", "-c"], input=compressed,
                             capture_output=True, check=True).stdout
        self.assertEqual(sql, self.fixture.read_bytes())
        self.assertEqual(manifest["sql_bytes"], len(sql))
        self.assertEqual(manifest["sql_sha256"], hashlib.sha256(sql).hexdigest())
        self.assertEqual(
            summary,
            f"catalog-export: sql {len(sql)} bytes, sha256 {manifest['sql_sha256']}, "
            f"zst {len(compressed)} bytes in {len(manifest['parts'])} part(s), "
            f"manifest {BUCKET}/{prefix}.manifest.json, "
            "longest statement 97 bytes, database 32768 bytes",
        )
        return ms, prefix, manifest

    def test_import_refuses_host_sqlite_before_337_before_remote_calls(self):
        self.env["FAKE_PYTHON_EXE"] = sys.executable
        python = Path(self.env["TMPDIR"]) / "python3"
        python.write_text('#!/bin/sh\n'
                          'case "${3-}" in *sqlite3.sqlite_version*) printf "%s\\n" 3.36.0; exit 0;; esac\n'
                          'exec "$FAKE_PYTHON_EXE" "$@"\n')
        python.chmod(0o755)
        self.assert_refused(self.run_script("import", "scratch-db", MS), "SQLite 3.37 or later is required (found 3.36.0)")
        self.assertEqual(self.calls(), [])

    def test_missing_or_wrong_wrangler_pin_makes_no_remote_calls(self):
        for version in ("4.166.0", None):
            with self.subTest(version=version):
                if version is None:
                    self.wrangler.unlink()
                else:
                    self.env["FAKE_WRANGLER_VERSION"] = version
                for action, args in (("export", ()), ("import", ("scratch-db", MS))):
                    result = self.run_script(action, *args)
                    self.assert_refused(result, "Wrangler 4.161.0")
                    self.assertEqual(self.calls(), [])

    def test_export_contention_refuses_before_api_calls(self):
        lock_dir = Path(self.env["TMPDIR"]) / f"velmora-catalog-locks-{os.getuid()}"
        lock_dir.mkdir(mode=0o700)
        lock = lock_dir / f"export-{hashlib.sha256(SOURCE.encode()).hexdigest()}.lock"
        with lock.open("w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_refused(self.run_script("export"), f"another export of {SOURCE} is running")
        self.assertEqual(self.calls(), [])

    def test_import_contention_only_resolves_target(self):
        lock_dir = Path(self.env["TMPDIR"]) / f"velmora-catalog-locks-{os.getuid()}"
        lock_dir.mkdir(mode=0o700)
        self.env["FAKE_DATABASE_NAME"] = "scratch-db"
        with (lock_dir / f"import-{DATABASE_ID}.lock").open("w") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_refused(self.run_script("import", "another-binding", MS),
                                f"another import of {DATABASE_ID} is running")
        self.assertEqual(self.calls(), [["local", "wrangler", "d1", "info", "another-binding", "--json", *ARGS]])

    def test_export(self):
        ms, prefix, manifest = self.check_export()
        self.assertEqual(ms, MS)
        calls = self.calls()
        self.assertTrue(all(call[-len(ARGS):] == ARGS for call in calls))
        puts = [call for call in calls if call[:5] == ["local", "wrangler", "r2", "object", "put"]]
        keys = [part["key"] for part in manifest["parts"]] + [f"{prefix}.manifest.json"]
        self.assertEqual([call[5] for call in puts], [f"{BUCKET}/{key}" for key in keys])
        self.assertEqual([call[call.index("--content-type") + 1] for call in puts],
                         ["application/zstd"] * (len(keys) - 1) + ["application/json"])

    def test_rclone_export_and_import(self):
        self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
        ms, prefix, _ = self.check_export()
        self.assertEqual(self.calls()[-1][2], f"r2x:{BUCKET}/{prefix}.manifest.json")
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.db / "scratch-db").read_bytes(), self.fixture.read_bytes())
        self.assertFalse(any(call[:3] == ["local", "wrangler", "r2"] for call in self.calls()))

    def test_invalid_export_settings(self):
        for name, value in [
            ("VELMORA_EXPORT_RCLONE_REMOTE", "bad:name"),
            ("VELMORA_EXPORT_PART_BYTES", "0"),
            ("VELMORA_EXPORT_PART_BYTES", "abc"),
            ("VELMORA_EXPORT_PART_BYTES", "300000001"),
        ]:
            with self.subTest(name=name, value=value):
                original = self.env.copy()
                self.env[name] = value
                result = self.run_script("export")
                self.env = original
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(name, result.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual(list(self.bucket.rglob("*.manifest.json")), [])

    def test_more_than_1000_parts_is_refused_before_any_upload(self):
        self.env["VELMORA_EXPORT_PART_BYTES"] = "1"
        result = self.run_script("export")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("more than 1000 parts", result.stderr)
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_failed_put(self):
        self.env["FAKE_FAIL_PUT"] = ".part-001"
        result = self.run_script("export")
        self.assertRegex(result.stderr, r"catalog-export: put of .+\.[0-9a-f]{16}\.part-001 failed, see ")
        prefix = result.stderr.splitlines()[0].split(", see ")[0] + ", see "
        log = self.assert_kept_log(result, prefix)
        self.assertEqual(log.read_text().strip(), "stub upload failure")
        self.assertTrue((log.parent / "catalog.sql.zst.part-000.put.log").is_file())
        self.assertEqual(list(self.bucket.rglob("*.manifest.json")), [])

    def test_failed_export_never_saves_signed_url_query_strings(self):
        self.env.update(FAKE_EXPORT_SIGNED_URL="yes", FAKE_FAIL_PUT=".part-001")
        result = self.run_script("export")
        self.assert_refused(result, "put of ")
        logs = list(Path(self.env["TMPDIR"]).rglob("*.log"))
        self.assertTrue(logs)
        self.assertFalse(any(path.name == "wrangler-debug.log" for path in logs),
                         "Wrangler debug logging was not disabled")
        for output in [result.stdout, result.stderr, *(path.read_text() for path in logs)]:
            self.assertNotIn("X-Amz-Signature", output)
            self.assertNotIn("?", output)
        export_log = next(path for path in logs if path.name == "d1-export.log")
        self.assertIn("https://example.invalid/catalog.sql", export_log.read_text())

    def test_failed_manifest_put(self):
        self.env["FAKE_FAIL_PUT"] = ".manifest.json"
        result = self.run_script("export")
        self.assert_refused(result, f"put of d1/{SOURCE}/{MS}.manifest.json failed")
        self.assertEqual(result.stdout, "")
        self.assertEqual(list(self.bucket.rglob("*.manifest.json")), [])

    def test_manifest_readback_mismatch(self):
        self.env["FAKE_BAD_READBACK"] = "yes"
        result = self.run_script("export")
        key = f"d1/{SOURCE}/{MS}.manifest.json"
        self.assert_refused(result, f"the manifest read back from {BUCKET}/{key} differs")
        self.assertEqual(result.stdout, "")
        self.assertTrue(self.object_path(key).is_file())
        self.assertTrue(list(self.bucket.rglob("*.part-*")))

    def test_manifest_readback_failure(self):
        self.env["FAKE_FAIL_GET"] = "readback"
        result = self.run_script("export")
        key = f"d1/{SOURCE}/{MS}.manifest.json"
        log = self.assert_kept_log(result, f"catalog-export: could not read {key}, see ")
        self.assertEqual(log.read_text().splitlines(),
                         [f"stub manifest error line {line:02d}" for line in range(25)])
        self.assertEqual(result.stdout, "")
        self.assertTrue(self.object_path(key).is_file())

    def assert_kept_log(self, result, message):
        self.assert_refused(result, message)
        log = Path(next(line.removeprefix(message) for line in result.stderr.splitlines()
                        if line.startswith(message)))
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        self.assertEqual(log.parent.stat().st_mode & 0o777, 0o700)
        return log

    def test_manifest_lookup_failure_stops_export_before_upload(self):
        for offset, (error, remote) in enumerate([
            ("Authentication error [code: 10000]", False),
            ("HTTP 403: account not found", False),
            ("npm warn config not found\nError: network request failed", False),
            (f"npm warn {MISSING}", False),
            (f"{MISSING} HTTP 500", False),
            ("NoSuchKey", False),
            ("Connection timed out", False),
            ("HTTP 503: Service Unavailable", False),
            ("rclone: connection timed out", True),
        ]):
            with self.subTest(error=error):
                ms = str(int(MS) + offset)
                key = f"d1/{SOURCE}/{ms}.manifest.json"
                self.env["FAKE_DATE"] = ms
                if remote:
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                    self.env["FAKE_FAIL_LISTING"] = error
                else:
                    self.env["FAKE_MISSING"] = error
                before = len(self.calls())
                result = self.run_script("export")
                message = f"catalog-export: could not check {BUCKET}/{key}, see "
                log = self.assert_kept_log(result, message)
                self.assertEqual(len(self.calls()) - before, 1)
                self.assertFalse(self.object_path(key).exists())
                self.assertEqual(log.read_text().strip(), error)

    def test_wrangler_404_with_colour_allows_export(self):
        self.env["FAKE_MISSING"] = COLOURED_MISSING
        self.check_export()

    def test_missing_bucket_404_stops_on_first_put(self):
        self.env["FAKE_MISSING_BUCKET"] = "yes"
        result = self.run_script("export")
        puts = [call[5] for call in self.calls() if call[:5] ==
                ["local", "wrangler", "r2", "object", "put"]]
        self.assertEqual(len(puts), 1)
        self.assertRegex(puts[0], rf"^{BUCKET}/d1/{SOURCE}/{MS}\.[0-9a-f]{{16}}\.part-000$")
        key = puts[0].removeprefix(f"{BUCKET}/")
        log = self.assert_kept_log(result, f"catalog-export: put of {key} failed, see ")
        self.assertEqual(log.read_text().strip(), "HTTP 404: NoSuchBucket")
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_export_has_no_single_file_size_limit(self):
        self.env["VELMORA_TEST_SQL_FILE_BYTES"] = "100"
        _, _, manifest, _ = self.export()
        self.assertEqual(manifest["sql_bytes"], self.fixture.stat().st_size)

    def oversized_multiline_dump(self):
        self.fixture.write_text("CREATE TABLE fixture (value TEXT);\n"
                                "INSERT INTO fixture VALUES ('" + "a" * 55_000 + ";\n" +
                                "b" * 55_989 + "');\n", encoding="utf-8")

    def test_export_rejects_111024_byte_statement_before_any_upload(self):
        self.oversized_multiline_dump()
        result = self.run_script("export")
        self.assert_refused(result, "statement starting at line 2 is 111024 bytes, "
                                    "over the D1 statement limit of 100000 bytes; "
                                    "this export could not be restored by catalog-import.sh")
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_export_and_import_allow_multiline_statement_at_byte_limit(self):
        self.fixture.write_bytes("CREATE TABLE t (x);\r\nINSERT INTO t VALUES ('é;\r\n雪');\r\n"
                                 .encode("utf-8"))
        self.env["VELMORA_TEST_SQL_FILE_BYTES"] = str(self.fixture.stat().st_size)
        self.env["VELMORA_TEST_SQL_STATEMENT_BYTES"] = "36"
        ms, _, _, _ = self.export()
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)

        self.env["VELMORA_TEST_SQL_STATEMENT_BYTES"] = "35"
        self.env["FAKE_DATE"] = str(int(MS) + 1)
        (self.db / "scratch-db").unlink()
        result = self.run_script("export")
        self.assert_refused(result, "statement starting at line 2 is 36 bytes")
        self.assertEqual(list(self.bucket.rglob(f"{self.env['FAKE_DATE']}*")), [])

    def test_export_bounds_reading_of_oversized_sql_line(self):
        self.fixture.write_text("CREATE TABLE fixture (value TEXT);\n"
                                "INSERT INTO fixture VALUES ('" + "a" * 200_000 + "');\n",
                                encoding="utf-8")
        result = self.run_script("export")
        self.assert_refused(result, "statement starting at line 2 is at least 100001 bytes, "
                                    "over the D1 statement limit of 100000 bytes")
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_scripts_require_python_with_sqlite_before_remote_calls(self):
        self.env["FAKE_PYTHON_EXE"] = sys.executable
        python = Path(self.env["TMPDIR"]) / "python3"
        python.write_text('#!/bin/sh\n'
                          'if [ "$1" = -I ]; then\n'
                          '    echo "ModuleNotFoundError: No module named _sqlite3" >&2\n'
                          '    exit 1\n'
                          'fi\n'
                          'exec "$FAKE_PYTHON_EXE" "$@"\n')
        python.chmod(0o755)
        for action, args in (("export", ()), ("import", ("scratch-db", MS))):
            with self.subTest(action=action):
                result = self.run_script(action, *args)
                self.assert_refused(result, f"catalog-{action}: python3 requires sqlite3 support")
                self.assertEqual(self.calls(), [])

    def test_export_rejects_dump_without_schema_before_any_upload(self):
        self.fixture.write_text("SELECT 1;\n")
        self.assert_refused(self.run_script("export"), "the export has no schema")
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_export_rejects_create_table_inside_data_before_any_upload(self):
        self.fixture.write_text("INSERT INTO fixture VALUES ('CREATE TABLE fake (id INTEGER);');\n")
        result = self.run_script("export")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("the export has no schema", result.stderr)
        self.assertFalse(self.bucket.exists())

    def test_export_does_not_extend_block_comment_into_insert_value(self):
        self.fixture.write_text("/* dump header */ INSERT INTO fixture VALUES ('*/ CREATE TABLE hidden (id);');\n")
        result = self.run_script("export")
        self.assertEqual(result.returncode, 1, f"export exited {result.returncode}; {result.stdout}{result.stderr}")
        self.assertIn("the export has no schema", result.stderr)
        self.assertFalse(any(call[2:5] == ["r2", "object", "put"] for call in self.calls()))

    def test_export_refuses_options_that_omit_schema_or_data(self):
        for i, flags in enumerate((["--no-schema"], ["--no-data"], ["--schema=false"], ["--data=false"],
                                   ["--schema", "false"], ["--data", "false"],
                                   ["--table", "fixture"], ["--table=fixture"])):
            with self.subTest(flags=flags):
                self.env["FAKE_DATE"] = str(int(MS) + i)
                result = self.run_script("export", *flags)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("catalogue backups must include schema and data", result.stderr)
                self.assertEqual(self.calls(), [])

    def test_export_forwards_each_env_file_in_order(self):
        result = self.run_script("export", wrangler_args=["--env-file", "base.env", "override.env"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.calls())
        self.assertTrue(all(call[-2:] == ["--env-file=base.env", "--env-file=override.env"]
                            for call in self.calls()), self.calls())

    def test_export_forwards_attached_absolute_config_path(self):
        result = self.run_script("export", wrangler_args=["-c/fixture/wrangler.toml"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.calls())
        self.assertTrue(all(call[-1] == "--config=/fixture/wrangler.toml" for call in self.calls()), self.calls())

    def test_rclone_export_refuses_wrangler_mode_and_dump_overrides(self):
        self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
        for i, flags in enumerate((["--data=0"], ["--schema=0"], ["--remote=false"], ["--local"],
                                   ["--compatibility", "sqlite3_cli_only"],
                                   ["--env-file", "base.env", "override.env", "--remote=false"])):
            with self.subTest(flags=flags):
                self.env["FAKE_DATE"] = str(int(MS) + i)
                result = self.run_script("export", *flags)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("only Wrangler configuration options are allowed", result.stderr)
                self.assertEqual(self.calls(), [])

    def test_export_rejects_incomplete_sql_before_any_upload(self):
        self.fixture.write_text("CREATE TABLE fixture (value TEXT);\n"
                                "INSERT INTO fixture VALUES ('unclosed;\n", encoding="utf-8")
        result = self.run_script("export")
        self.assert_refused(result, "the dump ends inside a statement")
        self.assertEqual(list(self.bucket.rglob("*")), [])

    def test_export_refuses_existing_manifest(self):
        key = f"d1/{SOURCE}/{MS}.manifest.json"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"existing manifest")
        for remote in (False, True):
            with self.subTest(rclone=remote):
                if remote:
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                result = self.run_script("export")
                self.assert_refused(result, f"an export at restore point {MS} exists already")
                self.assertEqual(result.stdout, "")
        self.assertEqual(path.read_bytes(), b"existing manifest")
        self.assertEqual([call[1:3] for call in self.calls()], [["wrangler", "r2"],
                                                               ["lsf", f"r2x:{BUCKET}/{key}"]])

    def test_concurrent_exports_publish_only_the_winners_parts(self):
        work = Path(self.env["TMPDIR"])
        loser_sql = work / "loser.sql"
        loser_sql.write_text("CREATE TABLE other (value INTEGER);\n")
        for name in ("winner-checked", "loser-published", "winner-readback"):
            os.mkfifo(work / name)
        with ThreadPoolExecutor(max_workers=1) as pool:
            winner = pool.submit(self.call_script, "export", FAKE_RACE="winner")
            with os.fdopen(os.open(work / "winner-checked", os.O_RDWR), "rb") as gate:
                self.assertTrue(select.select([gate], [], [], 10)[0], "winner did not check manifest")
                self.assertEqual(gate.read(2), b"go")
            other_host = work / "other-host"
            other_host.mkdir()
            loser = self.call_script("export", FAKE_RACE="loser", FAKE_FIXTURE=str(loser_sql),
                                     TMPDIR=str(other_host), FAKE_RACE_DIR=str(work))
            won = winner.result()
        self.assertEqual(won.returncode, 0, won.stderr)
        puts = [call[5].removeprefix(f"{BUCKET}/") for call in self.calls()
                if call[:5] == ["local", "wrangler", "r2", "object", "put"]]
        manifest_key = f"d1/{SOURCE}/{MS}.manifest.json"
        loser_parts = puts[:puts.index(manifest_key)]
        manifest = json.loads(self.object_path(manifest_key).read_text())
        winner_parts = [part["key"] for part in manifest["parts"]]
        self.assertTrue(set(loser_parts).isdisjoint(winner_parts), "export attempts reused part keys")
        self.assert_refused(loser, f"another export published restore point {MS}")
        self.assert_loaded(self.run_script("import", "scratch-db", MS), MS)
        for part in manifest["parts"]:
            self.assertEqual(hashlib.sha256(self.object_path(part["key"]).read_bytes()).hexdigest(),
                             part["sha256"])
        data = b"".join(self.object_path(key).read_bytes() for key in loser_parts)
        sql = subprocess.run(["zstd", "-q", "-dc"], input=data, capture_output=True, check=True)
        self.assertEqual(sql.stdout, loser_sql.read_bytes())

    def test_export_falls_back_to_seconds(self):
        self.env["FAKE_DATE"] = "1760000000%3N"
        self.assertEqual(self.export()[0], "1760000000000")

    def test_export_part_boundaries(self):
        compressed = subprocess.run(["zstd", "-q", "-T0", "-10", "-c", self.fixture],
                                    capture_output=True, check=True).stdout
        for size in (len(compressed), 1):
            with self.subTest(part_bytes=size):
                if size == 1:
                    self.fixture.write_text("CREATE TABLE fixture (value TEXT);\n")
                    self.env["FAKE_DATE"] = "1760000000124"
                self.env["VELMORA_EXPORT_PART_BYTES"] = str(size)
                ms, _, manifest, _ = self.export()
                self.assertEqual(manifest["zst_bytes"] % size, 0)
                self.assertEqual(len(manifest["parts"]), manifest["zst_bytes"] // size)
                self.assertTrue(all(part["bytes"] == size for part in manifest["parts"]))
                self.reset_scratch_target()
                self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)

    def reset_scratch_target(self):
        (self.db / "scratch-db").unlink(missing_ok=True)
        (self.db / "sqlite" / "scratch-db.sqlite").unlink(missing_ok=True)
        batches = self.db / "batches"
        if batches.exists():
            shutil.rmtree(batches)

    def assert_loaded(self, result, ms, leading_lines=()):
        self.assertEqual(result.returncode, 0, result.stderr)
        loaded = (self.db / "scratch-db").read_bytes()
        self.assertEqual(loaded, self.fixture.read_bytes())
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute("SELECT 1 FROM sqlite_master WHERE name='_velmora_import_incomplete'").fetchall(), [])
        lines = result.stdout.splitlines()
        self.assertEqual(lines[:len(leading_lines)], list(leading_lines))
        self.assertRegex(lines[len(leading_lines)], r"^split verified: \d+ statements, \d+ bytes in \d+ batches$")
        for line in lines[len(leading_lines) + 1:-2]:
            self.assertRegex(line, r"^catalog-import: row count for .+: expected (\d+), found \1$")
        self.assertEqual(lines[-2:], [
            f"catalog-import: loaded {len(loaded)} bytes into scratch-db from restore point {ms}",
            "catalog-import: next: migrations apply, then ops/restore-arm.sql (README, Restore step 2)",
        ])

    def assert_refused(self, result, message):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(message, result.stderr)
        self.assertEqual([path for path in self.db.iterdir() if path.is_file()], [])

    def test_import_uses_confirmed_uuid_even_if_binding_is_remapped_after_preflight(self):
        ms, _, _, _ = self.export()
        before = len(self.calls())
        self.env["FAKE_REMAP_TARGET"] = OTHER_DATABASE_ID
        result = self.run_script("import", "scratch-db", ms)
        self.assertTrue((self.db / "binding-remapped").exists())
        self.assertFalse((self.db / "sqlite" / f"{OTHER_DATABASE_ID}.sqlite").exists(),
                         "a later D1 call wrote to the remapped database")
        self.assert_loaded(result, ms)
        calls = [call for call in self.calls()[before:] if call[2:3] == ["d1"]]
        self.assertEqual(calls[0][3:5], ["info", "scratch-db"])
        self.assertEqual(calls[1][3:5], ["info", DATABASE_ID])
        self.assertGreater(len(calls), 2)
        self.assertTrue(all(call[3:5] == ["execute", DATABASE_ID] for call in calls[2:]), calls)

    def loopback_import(self, operator_account, *, token_from_env_file=False):
        wrangler = ROOT / "node_modules" / ".bin" / "wrangler"
        self.assertTrue(wrangler.is_file(), "install pinned Wrangler with npm ci before running this suite")
        self.wrangler.unlink()
        self.wrangler.symlink_to(wrangler)
        work = Path(self.env["TMPDIR"])
        config = work / "operator.json"
        config.write_text(json.dumps({"account_id": operator_account, "d1_databases": [
            {"binding": "TARGET", "database_name": "scratch-db", "database_id": DATABASE_ID},
            {"binding": "OTHER", "database_name": DATABASE_ID, "database_id": OTHER_DATABASE_ID},
        ]}))
        args = ["--config", str(config)]
        credentials = {}
        if token_from_env_file:
            auth_dir = work / "auth"
            auth_dir.mkdir()
            (auth_dir / "default.env").write_text("CLOUDFLARE_API_TOKEN=not-the-token\n")
            (auth_dir / "selected.env").write_text("CLOUDFLARE_API_TOKEN=loopback-test-token\n")
            args += [f"--env-file={auth_dir / 'default.env'}", "--env-file", str(auth_dir / "selected.env")]
        else:
            credentials["CLOUDFLARE_API_TOKEN"] = "loopback-test-token"
        with ThreadingHTTPServer(("127.0.0.1", 0), CatalogueLoopback) as api:
            api.requests = []
            api.catalogue_accounts = {operator_account}
            api.r2_requests = []
            api.r2_objects = {f"d1/{SOURCE}/{MS}.sql": b"CREATE TABLE fixture (value TEXT);\n"
                              b"INSERT INTO fixture VALUES ('one');\n"}
            thread = threading.Thread(target=api.serve_forever, daemon=True)
            thread.start()
            try:
                result = self.call_script("import", "TARGET", MS, wrangler_args=args,
                                          PATH=f"{work}{os.pathsep}{os.environ['PATH']}", HOME=str(work),
                                          CI="true", WRANGLER_SEND_METRICS="false", NO_PROXY="127.0.0.1",
                                          CLOUDFLARE_API_BASE_URL=f"http://127.0.0.1:{api.server_port}/client/v4",
                                          **credentials)
            finally:
                api.shutdown()
                thread.join()
            if result.returncode:
                for log in sorted(work.glob("velmora-catalog-import-logs.*/*.log")):
                    if log.stat().st_size:
                        result.stderr += f"{log.name}: {log.read_text()}"
            return result, api.requests, api.r2_requests

    def test_real_wrangler_uuid_name_collision_cannot_redirect_import(self):
        result, requests, r2_requests = self.loopback_import(ACCOUNT_ID)
        self.assertEqual(result.returncode, 0, result.stderr)
        prefix = f"/client/v4/accounts/{ACCOUNT_ID}/r2/buckets/{BUCKET}/objects/d1/{SOURCE}/{MS}"
        self.assertEqual(r2_requests, [f"{prefix}.manifest.json", f"{prefix}.sql"])
        self.assertIn("legacy export without a manifest", result.stdout)
        path = f"/client/v4/accounts/{ACCOUNT_ID}/d1/database/{DATABASE_ID}"
        self.assertEqual(requests[0][:2], ("GET", path))
        self.assertTrue(all(url in (path, f"{path}/query", f"{path}/import") for _, url, _ in requests[1:]),
                        [url for _, url, _ in requests])
        self.assertEqual(sum(url == f"{path}/import" for _, url, _ in requests), 3)
        queries = [body["sql"] for _, url, body in requests if url == f"{path}/query"]
        self.assertTrue(any(sql.startswith("WITH ") for sql in queries), queries)
        self.assertEqual(queries[-1], "DROP TABLE _velmora_import_incomplete")

    def test_real_wrangler_preserves_explicit_env_file_credentials(self):
        result, requests, _ = self.loopback_import(ACCOUNT_ID, token_from_env_file=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(requests[-1][2]["sql"], "DROP TABLE _velmora_import_incomplete")

    def test_real_wrangler_refuses_when_uuid_is_not_in_confirmed_account(self):
        result, requests, r2_requests = self.loopback_import(OTHER_ACCOUNT_ID)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(f"the confirmed database is not in account {ACCOUNT_ID}", result.stderr)
        self.assertEqual([(method, url) for method, url, _ in requests], [
            ("GET", f"/client/v4/accounts/{OTHER_ACCOUNT_ID}/d1/database/{DATABASE_ID}"),
            ("GET", f"/client/v4/accounts/{ACCOUNT_ID}/d1/database/{DATABASE_ID}"),
        ])
        self.assertEqual(r2_requests, [])

    def test_import_requires_explicit_cloudflare_account_before_api_calls(self):
        del self.env["CLOUDFLARE_ACCOUNT_ID"]
        self.assert_refused(self.run_script("import", "scratch-db", MS), "set CLOUDFLARE_ACCOUNT_ID")
        self.assertEqual(self.calls(), [])

    def test_import_round_trip(self):
        ms, _, _, _ = self.export()
        before = len(self.calls())
        args = [*ARGS, "--profile", "ops"]
        self.assert_loaded(self.run_script("import", "scratch-db", ms, wrangler_args=args), ms)
        for call in self.calls()[before:]:
            if call[2:4] == ["d1", "execute"] or call[2:5] == ["d1", "info", DATABASE_ID]:
                self.assertNotIn("--env", call)
                self.assertIn("--profile=ops", call)
                self.assertEqual(Path(call[call.index("--config") + 1]).name, "execution.json")
            else:
                self.assertEqual(call[-len(args):], args)

    def test_import_rejects_manifest_file_size_before_fetching_parts(self):
        ms, _, manifest, _ = self.export()
        self.env["VELMORA_TEST_SQL_FILE_BYTES"] = "100"
        before = len(self.calls())
        result = self.run_script("import", "scratch-db", ms)
        self.assert_refused(result, f"the SQL export is {manifest['sql_bytes']} bytes, "
                                    "over the 100 bytes allowed for this test; "
                                    "this export could not be restored by catalog-import.sh")
        self.assertEqual(len(self.calls()) - before, 4)

    def test_import_stops_decompression_one_byte_past_the_bound(self):
        ms, prefix, manifest, _ = self.export()
        work = Path(self.env["TMPDIR"])
        fake_rm = work / "rm"
        fake_rm.write_text('#!/bin/sh\n'
                           'case "${3-}" in\n'
                           '  */velmora-import.*)\n'
                           '    [ ! -f "$3/catalog.sql" ] || wc -c <"$3/catalog.sql" >"$TMPDIR/size";;\n'
                           'esac\nexec /bin/rm "$@"\n')
        fake_rm.chmod(0o755)
        self.env["VELMORA_TEST_SQL_FILE_BYTES"] = "100"
        for declared in (100, 60):
            with self.subTest(declared=declared):
                manifest["sql_bytes"] = declared
                self.object_path(f"{prefix}.manifest.json").write_text(json.dumps(manifest))
                result = self.run_script("import", "scratch-db", ms)
                self.assertEqual(int((work / "size").read_text()), declared + 1)
                self.assert_refused(result, f"decompressed SQL exceeds {declared} bytes")
                self.assertFalse(any(map(is_d1_write, self.calls())))

    def test_import_bounds_oversized_part_downloads_for_both_transports(self):
        ms, _, manifest, _ = self.export()
        part = manifest["parts"][0]
        self.assertEqual(part["bytes"], 4096)
        self.object_path(part["key"]).write_bytes(b"x" * 1_000_000)
        work = Path(self.env["TMPDIR"])
        fake_rm = work / "rm"
        fake_rm.write_text('#!/bin/sh\n'
                           'case "${3-}" in\n'
                           '  */velmora-import.*)\n'
                           '    [ ! -f "$3/part" ] || wc -c <"$3/part" >"$TMPDIR/part-size";;\n'
                           'esac\nexec /bin/rm "$@"\n')
        fake_rm.chmod(0o755)
        for transport in ("wrangler", "rclone"):
            with self.subTest(transport=transport):
                if transport == "rclone":
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                size = work / "part-size"
                size.unlink(missing_ok=True)
                result = self.run_script("import", "scratch-db", ms)
                self.assert_refused(result, f"size mismatch for {part['key']}")
                self.assertFalse(any(map(is_d1_write, self.calls())))
                self.assertEqual(int(size.read_text()), 4097)

    def test_import_rejects_whole_file_checksum_mismatches(self):
        ms, prefix, manifest, _ = self.export()
        manifest_path = self.object_path(f"{prefix}.manifest.json")
        for field, suffix in (("zst_sha256", ".sql.zst"), ("sql_sha256", ".sql")):
            with self.subTest(field=field):
                manifest_path.write_text(json.dumps({**manifest, field: "0" * 64}))
                self.assert_refused(self.run_script("import", "scratch-db", ms),
                                    f"sha256 mismatch for {prefix}{suffix} (from {prefix}.manifest.json)")

    def test_import_rejects_truncated_zstd_after_part_and_stream_checksums_pass(self):
        self.fixture.write_text("CREATE TABLE fixture (value INTEGER);\n")
        ms, prefix, manifest, _ = self.export()
        part, = manifest["parts"]
        path = self.object_path(part["key"])
        truncated = path.read_bytes()[:-1]
        path.write_bytes(truncated)
        manifest["zst_bytes"] = part["bytes"] = len(truncated)
        manifest["zst_sha256"] = part["sha256"] = hashlib.sha256(truncated).hexdigest()
        self.object_path(f"{prefix}.manifest.json").write_text(json.dumps(manifest))
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            f"decompression failed for {prefix}.sql.zst")

    def test_import_rejects_oversized_reassembled_statement_before_loading(self):
        self.oversized_multiline_dump()
        sql = self.fixture.read_bytes()
        compressed = subprocess.run(["zstd", "-q", "-c"], input=sql,
                                    capture_output=True, check=True).stdout
        prefix = f"d1/{SOURCE}/{MS}"
        key = f"{prefix}.sql.zst.part-000"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        path.write_bytes(compressed)
        compressed_sha = hashlib.sha256(compressed).hexdigest()
        self.object_path(f"{prefix}.manifest.json").write_text(json.dumps({
            "format": 1, "database": SOURCE, "restore_point_ms": int(MS),
            "sql_bytes": len(sql), "sql_sha256": hashlib.sha256(sql).hexdigest(),
            "zst_bytes": len(compressed), "zst_sha256": compressed_sha,
            "parts": [{"key": key, "bytes": len(compressed), "sha256": compressed_sha}],
        }))
        result = self.run_script("import", "scratch-db", MS)
        self.assert_refused(result, "statement starting at line 2 is 111024 bytes, "
                                    "over the D1 statement limit of 100000 bytes; "
                                    "this export could not be restored by catalog-import.sh")
        self.assertTrue(any(call[:5] == ["local", "wrangler", "r2", "object", "get"]
                            and call[5] == f"{BUCKET}/{key}" for call in self.calls()))
        self.assertFalse(any(map(is_d1_write, self.calls())))

    def test_import_refuses_non_digit_restore_point(self):
        self.assert_refused(self.run_script("import", "scratch-db", "12x"), "only digits")
        self.assertEqual(self.calls(), [])

    def test_import_requires_production_opt_in_for_resolved_name(self):
        ms, _, _, _ = self.export()
        self.env["FAKE_DATABASE_NAME"] = "velmora-catalog"
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            "velmora-catalog without VELMORA_IMPORT_PRODUCTION=yes")
        self.assertEqual(self.calls()[-2],
                         ["local", "wrangler", "d1", "info", "scratch-db", "--json", *ARGS])
        self.assertEqual(self.calls()[-1][2:5], ["d1", "info", DATABASE_ID])
        self.env["VELMORA_IMPORT_PRODUCTION"] = "yes"
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)

    def test_import_checks_resolved_database_id_before_emptiness_check(self):
        ms, _, _, _ = self.export()
        for expected in (None, "22222222-3333-4444-8555-666666666666"):
            with self.subTest(expected=expected):
                if expected is None:
                    del self.env["VELMORA_IMPORT_DATABASE_ID"]
                else:
                    self.env["VELMORA_IMPORT_DATABASE_ID"] = expected
                before = len(self.calls())
                self.assert_refused(self.run_script("import", "scratch-db", ms),
                                    f"resolved UUID {DATABASE_ID}, VELMORA_IMPORT_DATABASE_ID={expected or '<unset>'}")
                self.assertFalse(any(call[:4] == ["local", "wrangler", "d1", "execute"]
                                     for call in self.calls()[before:]))

    def test_import_rejects_inconsistent_manifest_sizes_before_part_downloads(self):
        ms, prefix, manifest, _ = self.export()
        key = f"{prefix}.manifest.json"
        first = manifest["parts"][0]
        for changes in ({"parts": [first] * 1001, "zst_bytes": first["bytes"] * 1001},
                        {"zst_bytes": manifest["zst_bytes"] + 1},
                        {"parts": [{**manifest["parts"][0], "bytes": 300000001}],
                         "zst_bytes": 300000001}):
            with self.subTest(fields=list(changes)):
                self.object_path(key).write_text(json.dumps({**manifest, **changes}))
                before = len(self.calls())
                self.assert_refused(self.run_script("import", "scratch-db", ms), f"invalid manifest {key}")
                self.assertEqual([call[5] for call in self.calls()[before:]
                                  if call[2:5] == ["r2", "object", "get"]], [f"{BUCKET}/{key}"])

    def use_nearly_full_disk(self):
        df = Path(self.env["TMPDIR"]) / "df"
        df.write_text('#!/bin/sh\n[ "$1" = -Pk ] || { echo "df: illegal option -- B" >&2; exit 1; }\n'
                      'printf "Filesystem 1024-blocks Used Available Capacity Mounted on\\n"\n'
                      'printf "fixture 10000 9999 1 99%% /tmp\\n"\n')
        df.chmod(0o755)

    def test_import_checks_disk_before_fetching_any_parts(self):
        ms, prefix, _, _ = self.export()
        self.use_nearly_full_disk()
        before = len(self.calls())
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            "insufficient local disk space")
        self.assertEqual([call[5] for call in self.calls()[before:]
                          if call[2:5] == ["r2", "object", "get"]], [f"{BUCKET}/{prefix}.manifest.json"])

    def test_import_checks_legacy_disk_before_splitting_or_writing(self):
        key = f"d1/{SOURCE}/{MS}.sql"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        shutil.copyfile(self.fixture, path)
        self.use_nearly_full_disk()
        self.assert_refused(self.run_script("import", "scratch-db", MS), "insufficient local disk space")
        self.assertFalse(any(map(is_d1_write, self.calls())))
        self.assertEqual([call[5] for call in self.calls() if call[2:5] == ["r2", "object", "get"]],
                         [f"{BUCKET}/d1/{SOURCE}/{MS}.manifest.json", f"{BUCKET}/{key}"])

    def test_export_records_sizes_and_warns_at_sixty_percent(self):
        sizes = Path(self.env["TMPDIR"]) / "sizes.log"
        sizes.write_text('{}\n')
        self.fixture.write_bytes(b"CREATE TABLE t (x);\nINSERT INTO t VALUES ('" +
                                 b"x" * (60_000 - len("INSERT INTO t VALUES ('');\n")) + b"');\n")
        self.env.update(VELMORA_EXPORT_SIZES_LOG=str(sizes), FAKE_DATABASE_SIZE="6000000000")
        result = self.run_script("export")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = sizes.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        entry = json.loads(lines[1])
        self.assertEqual(entry["restore_point_ms"], int(MS))
        self.assertEqual(entry["sql_bytes"], self.fixture.stat().st_size)
        self.assertEqual(entry["longest_statement_bytes"], 60_000)
        self.assertEqual(entry["database_size_bytes"], 6_000_000_000)
        self.assertRegex(result.stderr, r"WARNING .*60000 is 60% of 100000")
        self.assertRegex(result.stderr, r"WARNING .*6000000000 is 60% of 10000000000")

    def test_export_publishes_when_database_size_is_unavailable(self):
        sizes = Path(self.env["TMPDIR"]) / "sizes.jsonl"
        self.env["VELMORA_EXPORT_SIZES_LOG"] = str(sizes)
        for i, (setting, reason) in enumerate((
                ("FAKE_FAIL_INFO", "wrangler d1 info failed"),
                ("FAKE_OMIT_SIZE", "missing or invalid size in d1 info"))):
            with self.subTest(reason=reason):
                self.env["FAKE_DATE"] = str(int(MS) + i)
                self.env[setting] = "yes"
                try:
                    result = self.run_script("export")
                finally:
                    del self.env[setting]
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"catalog-export: WARNING database size unavailable ({reason}", result.stderr)
                self.assertNotIn("WARNING database_size_bytes", result.stderr)
                self.assertTrue(self.object_path(f"d1/{SOURCE}/{self.env['FAKE_DATE']}.manifest.json").is_file())
                self.assertIsNone(json.loads(sizes.read_text().splitlines()[-1])["database_size_bytes"])

    def batched_fixture(self):
        header = b"PRAGMA defer_foreign_keys=TRUE;\n"
        schema = [b"CREATE TABLE parent (id INTEGER PRIMARY KEY, label TEXT);\n",
                  b"CREATE TABLE child (pid INTEGER REFERENCES parent(id), label TEXT);\n",
                  b"CREATE TABLE other (label TEXT);\n"]
        children = [f"INSERT INTO child VALUES (1, '{i};\n{'x' * 45}');\n".encode()
                    for i in range(3)]
        parents = [b"INSERT INTO parent VALUES (1, 'parent');\n"]
        others = [b"INSERT INTO other VALUES ('" + b"z" * 65 + b"');\n"] * 3
        final = [b"CREATE INDEX child_idx ON child (pid);\n"]
        self.fixture.write_bytes(header + b"".join(schema + children + parents + others + final))
        self.env["VELMORA_IMPORT_BATCH_BYTES"] = "215"
        return header, schema, children, parents, others, final

    def test_batched_import_orders_foreign_keys_and_preserves_statements(self):
        header, schema, children, parents, others, final = self.batched_fixture()
        ms, _, _, _ = self.export()
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        batches = sorted((self.db / "batches").glob("*.sql"))
        self.assertGreaterEqual(len(batches), 4)
        statements = []
        for batch in batches:
            body = batch.read_bytes()
            self.assertTrue(body.startswith(header))
            self.assertLessEqual(len(body), 215)
            statements.append(body.removeprefix(header))
        self.assertEqual(statements[0], b"".join(schema))
        self.assertEqual(statements[-1], b"".join(final))
        data = b"".join(statements[1:-1])
        expected = parents + children + others
        for statement in set(expected):
            self.assertEqual(data.count(statement), expected.count(statement))
        self.assertEqual(len(data), sum(map(len, expected)))
        original_order = schema + children + parents + others + final
        self.assertEqual(header + b"".join(original_order), self.fixture.read_bytes())
        self.assertEqual(len(b"".join(statements)), sum(map(len, original_order)))
        self.assertLess(data.index(parents[0]), data.index(children[0]))
        self.assertIn("split verified", result.stdout)
        self.assertIn("row count for child: expected 3, found 3", result.stdout)

    def test_schema_and_footer_each_rotate_at_statement_boundaries(self):
        header = b"PRAGMA defer_foreign_keys=TRUE;\n"
        schema = [b"CREATE TABLE one (id INTEGER PRIMARY KEY, v TEXT, w TEXT);\n",
                  b"CREATE TABLE two (id INTEGER PRIMARY KEY, v TEXT, w TEXT);\n"]
        footer = [b"CREATE INDEX one_v_w ON one (v, w);\n", b"CREATE INDEX two_v_w ON two (v, w);\n"]
        cap = 95
        for offset, statements in enumerate((schema, [schema[0], footer[0], footer[0].replace(b"one_v_w", b"one_w_v")])):
            with self.subTest(statements=statements):
                self.env.update(FAKE_DATE=str(int(MS) + offset), VELMORA_IMPORT_BATCH_BYTES=str(cap))
                self.fixture.write_bytes(header + b"".join(statements))
                ms, _, _, _ = self.export()
                self.reset_scratch_target()
                result = self.run_script("import", "scratch-db", ms)
                self.assertEqual(result.returncode, 0, result.stderr)
                batches = sorted((self.db / "batches").glob("*.sql"))
                self.assertEqual([file.read_bytes() for file in batches], [header + stmt for stmt in statements])
                self.assertTrue(all(file.stat().st_size <= cap for file in batches))

    def test_batch_failure_stops_before_later_batches_and_requires_recreation(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_FAIL_BATCH"] = "3"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("batch 3 failed", result.stderr)
        self.assertIn("partial load", result.stderr)
        self.assertIn("deleted and recreated", result.stderr)
        self.assertEqual(sum(map(is_batch_load, self.calls())), 4)
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute("SELECT restore_point FROM _velmora_import_incomplete").fetchall(),
                             [(int(ms),)])
            target.execute("CREATE TABLE restore_state (id PRIMARY KEY, state, since_ms, started_at, "
                           "finished_at, reached_phase, reached_after, reached_extent)")
            arm = (ROOT / "ops" / "restore-arm.sql").read_text()
            with self.assertRaisesRegex(sqlite3.OperationalError, "malformed JSON"):
                target.executescript(arm)
            self.assertEqual(target.execute("SELECT count(*) FROM restore_state").fetchone(), (0,))
            target.execute("DROP TABLE _velmora_import_incomplete")
            target.executescript(arm)
            self.assertEqual(target.execute("SELECT state FROM restore_state").fetchall(), [("replaying",)])

    def test_failure_in_last_batch_cannot_resume_verification(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_FAIL_BATCH"] = "footer"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("partial load", result.stderr)
        del self.env["FAKE_FAIL_BATCH"]
        before = len(self.calls())
        retry = self.run_script("import", "scratch-db", ms)
        self.assertEqual(retry.returncode, 1, retry.stderr)
        self.assertIn("did not finish loading", retry.stderr)
        self.assertFalse(any("--file" in call for call in self.calls()[before:]))
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute("SELECT phase FROM _velmora_import_incomplete").fetchall(), [("loading",)])
            self.assertEqual(target.execute("SELECT COUNT(1) FROM child").fetchone(), (3,))
            self.assertEqual(target.execute("SELECT 1 FROM sqlite_master WHERE name='child_idx'").fetchall(), [])

    def test_import_rechecks_each_batch_immediately_before_loading(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_MUTATE_NEXT_BATCH"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("batch 1 failed its pre-load checksum", result.stderr)
        self.assertEqual(sum(map(is_batch_load, self.calls())), 1)

    def test_batched_import_reports_incorrect_row_count(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_MISMATCH_TABLE"] = "child"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("row count for child: expected 3, found 4", result.stderr)
        marker = "SELECT phase FROM _velmora_import_incomplete"
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute(marker).fetchall(), [("mismatch",)])
        before = len(self.calls())
        self.env["VELMORA_IMPORT_SKIP_ROW_COUNTS"] = "yes"
        skip = self.run_script("import", "scratch-db", ms)
        self.assertEqual(skip.returncode, 1, skip.stderr)
        self.assertIn("verification cannot be skipped on a retry", skip.stderr)
        del self.env["VELMORA_IMPORT_SKIP_ROW_COUNTS"]
        retry = self.run_script("import", "scratch-db", ms)
        self.assertEqual(retry.returncode, 1, retry.stderr)
        self.assertIn("previous verification found a row-count mismatch", retry.stderr)
        self.assertFalse(any(map(is_d1_write, self.calls()[before:])))
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute(marker).fetchall(), [("mismatch",)])

    def test_verified_retry_uses_dump_counts_without_downloading_or_loading_batches(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_FAIL_VERIFY"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("retry to resume verification", result.stderr)
        target_path = self.db / "sqlite" / "scratch-db.sqlite"
        marker = "SELECT phase FROM _velmora_import_incomplete"
        with sqlite3.connect(target_path) as target:
            self.assertEqual(target.execute(marker).fetchall(), [("verify",)])
            verification, = target.execute("SELECT verification FROM _velmora_import_incomplete").fetchone()
            self.assertIn({"name": "child", "expected": 3, "keys": ["rowid"]}, json.loads(verification)["tables"])
        del self.env["FAKE_FAIL_VERIFY"]

        self.env["VELMORA_IMPORT_DATABASE_ID"] = "22222222-3333-4444-8555-666666666666"
        wrong_id = self.run_script("import", "scratch-db", ms)
        self.assertIn("resolved UUID", wrong_id.stderr)
        self.assertEqual(wrong_id.returncode, 1)
        self.env["VELMORA_IMPORT_DATABASE_ID"] = DATABASE_ID
        wrong_point = self.run_script("import", "scratch-db", str(int(ms) + 1))
        self.assertIn("marker belongs to a different restore point or source", wrong_point.stderr)
        self.assertEqual(wrong_point.returncode, 1)

        before = len(self.calls())
        resumed = self.run_script("import", "scratch-db", ms)
        self.assertEqual(resumed.returncode, 0, resumed.stderr)
        self.assertIn("resuming verification", resumed.stdout)
        self.assertTrue(all(call[2] == "d1" and "--file" not in call for call in self.calls()[before:]))
        with sqlite3.connect(target_path) as target:
            self.assertEqual(target.execute("SELECT 1 FROM sqlite_master WHERE name='_velmora_import_incomplete'").fetchall(), [])

    def test_retry_rejects_invalid_saved_verification_plan_without_clearing_marker(self):
        self.batched_fixture()
        ms, _, _, _ = self.export()
        self.env["FAKE_FAIL_VERIFY"] = "yes"
        self.assertEqual(self.run_script("import", "scratch-db", ms).returncode, 1)
        del self.env["FAKE_FAIL_VERIFY"]
        target_path = self.db / "sqlite" / "scratch-db.sqlite"
        with sqlite3.connect(target_path) as target:
            target.execute("UPDATE _velmora_import_incomplete SET verification=?",
                           (json.dumps({"format": 1, "tables": [{"name": "child", "expected": 3, "keys": []}]}),))
        before = len(self.calls())
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("invalid saved verification plan", result.stderr)
        self.assertFalse(any(map(is_d1_write, self.calls()[before:])))
        with sqlite3.connect(target_path) as target:
            self.assertEqual(target.execute("SELECT phase FROM _velmora_import_incomplete").fetchall(), [("verify",)])

    def test_explicit_verification_skip_allows_nocase_primary_key(self):
        self.fixture.write_text("CREATE TABLE t (k TEXT PRIMARY KEY COLLATE NOCASE) WITHOUT ROWID;\n"
                                "INSERT INTO t VALUES ('a');\n")
        ms, _, _, _ = self.export()
        self.assert_refused(self.run_script("import", "scratch-db", ms), "cannot verify t with an indexed")
        self.assertFalse(any(map(is_d1_write, self.calls())))
        self.env["VELMORA_IMPORT_SKIP_ROW_COUNTS"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assert_loaded(result, ms)
        self.assertIn("WARNING verification skipped", result.stderr)

    def test_integer_cursor_is_text_even_on_older_sqlite_json(self):
        make_query = runpy.run_path(str(ROOT / "ops" / "sql_longest_statement.py"))["verification_query"]
        with sqlite3.connect(":memory:") as target:
            target.create_function("quote", 1, lambda value: value)
            target.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
            target.execute("INSERT INTO t VALUES (9007199254740993)")
            n, raw = target.execute(make_query({"name": "t", "keys": ["rowid"]}, None)).fetchone()
            self.assertEqual((n, json.loads(raw)), (1, [["integer", "9007199254740993"]]))
            self.assertEqual(target.execute(make_query({"name": "t", "keys": ["rowid"]}, json.loads(raw))).fetchone(),
                             (0, None))

    def test_composite_text_cursor_seeks_on_every_primary_key_column(self):
        make_query = runpy.run_path(str(ROOT / "ops" / "sql_longest_statement.py"))["verification_query"]
        plan_row = {"name": "objects", "keys": ["bucket_id", "key"]}
        with sqlite3.connect(":memory:") as target:
            target.execute("CREATE TABLE objects(bucket_id TEXT, key TEXT, PRIMARY KEY(bucket_id,key)) WITHOUT ROWID")
            target.executemany("INSERT INTO objects VALUES ('B',?)", ((f"{n:05}",) for n in range(50_000)))
            work = []
            for suffix in (b"00010", b"44000"):
                query = make_query(plan_row, [["text", "42"], ["text", suffix.hex().upper()]])
                plan = [row[3] for row in target.execute("EXPLAIN QUERY PLAN " + query)]
                self.assertTrue(any("SEARCH objects USING PRIMARY KEY (bucket_id=? AND key>?)" in step
                                    for step in plan), plan)
                self.assertTrue(any("SEARCH objects USING PRIMARY KEY (bucket_id>?)" in step for step in plan), plan)
                steps = []
                target.set_progress_handler(lambda: steps.append(None) or 0, 1000)
                self.assertEqual(target.execute(query).fetchone()[0], 5000)
                target.set_progress_handler(None, 0)
                work.append(len(steps))
            self.assertLessEqual(abs(work[1] - work[0]), 2, work)

    def test_verification_refuses_stalled_cursor_and_leaves_marker(self):
        self.fixture.write_text("CREATE TABLE fixture (id INTEGER PRIMARY KEY);\n"
                                "INSERT INTO fixture VALUES (1);\n")
        ms, _, _, _ = self.export()
        self.env["FAKE_STALLED_CURSOR"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("verification cursor did not advance for fixture", result.stderr)
        self.assertEqual((self.db / "stalled-cursor-pages").read_text(), "2")
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
            self.assertEqual(target.execute("SELECT phase FROM _velmora_import_incomplete").fetchall(), [("verify",)])

    def test_verification_uses_bounded_keyset_pages_for_rowid_and_composite_pk(self):
        with self.fixture.open("w") as dump:
            dump.write("CREATE TABLE r (id INTEGER PRIMARY KEY);\n"
                       "CREATE TABLE p (a BLOB, b TEXT, PRIMARY KEY (a,b)) WITHOUT ROWID;\n")
            for i in range(10_001):
                dump.write(f"INSERT INTO r VALUES ({i * 2});\n"
                           f"INSERT INTO p VALUES (X'{i // 3:08x}', 'v''{i % 3}');\n")
        ms, _, _, _ = self.export()
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        for table in ("r", "p"):
            pages = [call[call.index("--command") + 1] for call in self.calls() if "--command" in call
                     and f'FROM "{table}"' in call[call.index("--command") + 1]]
            self.assertGreaterEqual(len(pages), 2)
            self.assertTrue(all("LIMIT 5000" in sql for sql in pages))
            self.assertTrue(any("WHERE" in sql and ">" in sql for sql in pages[1:]))
            with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as target:
                for sql in pages[1:]:
                    plan = [row[3] for row in target.execute("EXPLAIN QUERY PLAN " + sql)]
                    self.assertTrue(any(f"SEARCH {table} USING " in step for step in plan), plan)
            self.assertIn(f"row count for {table}: expected 10001, found 10001", result.stdout)

    def test_batched_import_accepts_current_migration_schema(self):
        with sqlite3.connect(":memory:") as db:
            for migration in sorted((ROOT / "migrations").glob("*.sql")):
                db.executescript(migration.read_text())
            dump = [stmt for stmt in db.iterdump() if stmt not in ("BEGIN TRANSACTION;", "COMMIT;")]
        self.fixture.write_text("PRAGMA defer_foreign_keys=TRUE;\n" + "\n".join(dump) + "\n")
        ms, _, _, _ = self.export()
        self.env["VELMORA_IMPORT_SKIP_ROW_COUNTS"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARNING verification skipped", result.stderr)
        self.assertFalse(any("--command" in call and call[call.index("--command") + 1].startswith("WITH page ")
                             for call in self.calls()))

    def test_restore_preserves_wrangler_migration_autoincrement_footer(self):
        with sqlite3.connect(":memory:") as source:
            source.executescript("CREATE TABLE d1_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                                 "name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL);"
                                 "INSERT INTO d1_migrations (id, name) VALUES (1, 'first'), (20, 'removed');"
                                 "DELETE FROM d1_migrations WHERE id = 20;")
            dump = [stmt for stmt in source.iterdump() if stmt not in ("BEGIN TRANSACTION;", "COMMIT;")]
        self.fixture.write_text("PRAGMA defer_foreign_keys=TRUE;\n" + "\n".join(dump) + "\n")
        ms, _, _, _ = self.export()
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("row count for d1_migrations: expected 1, found 1", result.stdout)
        self.assertNotIn("row count for sqlite_sequence:", result.stdout)
        with sqlite3.connect(self.db / "sqlite" / "scratch-db.sqlite") as restored:
            self.assertEqual(restored.execute("SELECT seq FROM sqlite_sequence WHERE name='d1_migrations'").fetchone(), (20,))
            next_id = restored.execute("INSERT INTO d1_migrations (name) VALUES ('next')").lastrowid
            self.assertEqual(next_id, 21)

    def test_split_works_without_python311_authorizer_clearing(self):
        connect = sqlite3.connect

        class Python310Connection:
            def __init__(self, *args, **kwargs):
                self.inner = connect(*args, **kwargs)

            def set_authorizer(self, callback):
                self.inner.set_authorizer(callback if callback is not None else lambda *_: sqlite3.SQLITE_DENY)

            def __getattr__(self, key):
                return getattr(self.inner, key)

        tool = self.root / "ops" / "sql_longest_statement.py"
        self.fixture.write_text("CREATE TABLE t (x);\nINSERT INTO t VALUES (1);\n")
        output = StringIO()
        with patch.object(sqlite3, "connect", Python310Connection), redirect_stdout(output):
            runpy.run_path(str(tool))["split_dump"](self.fixture, self.env["TMPDIR"], 1000, 100000)
        self.assertIn("split verified: 2 statements", output.getvalue())

    def test_split_authorizer_denies_ddl_that_can_execute_non_schema_sql(self):
        for statement in ("CREATE TABLE t AS SELECT 1;", "CREATE TABLE t (x CHECK(abs(x)>0));"):
            with self.subTest(statement=statement):
                self.fixture.write_text(statement + "\n")
                self.env["FAKE_DATE"] = str(int(self.env.get("FAKE_DATE", MS)) + 1)
                ms, _, _, _ = self.export()
                self.assert_refused(self.run_script("import", "scratch-db", ms), "could not split catalogue dump")
                self.assertFalse(any(map(is_d1_write, self.calls())))

    def test_batched_import_refuses_cycles_before_loading(self):
        self.fixture.write_text("CREATE TABLE a (id INTEGER PRIMARY KEY, bid REFERENCES b(id));\n"
                                "CREATE TABLE b (id INTEGER PRIMARY KEY, aid REFERENCES a(id));\n")
        ms, _, _, _ = self.export()
        result = self.run_script("import", "scratch-db", ms)
        self.assert_refused(result, "foreign key cycle")
        self.assertFalse(any(map(is_d1_write, self.calls())))

    def test_self_referencing_rows_are_loaded_together_when_parent_used_batch_space(self):
        parent = "INSERT INTO a VALUES (1, '" + "x" * 30 + "');\n"
        self.assertEqual(len(parent.encode()), 60)
        first = "INSERT INTO t VALUES (1,2,1,'123456789');\n"
        second = "INSERT INTO t VALUES (2,1,1,'123456789');\n"
        self.fixture.write_text(
            "PRAGMA defer_foreign_keys=TRUE;\n"
            "CREATE TABLE a(id INTEGER PRIMARY KEY,v TEXT);\n"
            "CREATE TABLE t(id INTEGER PRIMARY KEY,p REFERENCES t(id),a REFERENCES a(id),v TEXT);\n"
            + parent + first + second
        )
        ms, _, _, _ = self.export()
        self.env["VELMORA_IMPORT_BATCH_BYTES"] = "160"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("row count for t: expected 2, found 2", result.stdout)
        batches = [path.read_text() for path in (self.db / "batches").glob("batch-*.sql")]
        self.assertEqual(sum(first in batch or second in batch for batch in batches), 1)
        self.assertTrue(any(first in batch and second in batch for batch in batches))

    def test_self_referencing_table_must_fit_in_one_data_batch(self):
        self.fixture.write_text("PRAGMA defer_foreign_keys=TRUE;\n"
                                "CREATE TABLE t (id INTEGER PRIMARY KEY, pid REFERENCES t(id), label TEXT);\n"
                                "INSERT INTO t VALUES (1, 2, '" + "a" * 50 + "');\n"
                                "INSERT INTO t VALUES (2, 1, '" + "b" * 50 + "');\n")
        ms, _, _, _ = self.export()
        self.env["VELMORA_IMPORT_BATCH_BYTES"] = "140"
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            "rows for self-referencing table t do not fit in one batch")
        self.assertFalse(any(map(is_d1_write, self.calls())))
        self.env["VELMORA_IMPORT_BATCH_BYTES"] = "220"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("row count for t: expected 2, found 2", result.stdout)
        self.assertEqual(len(list((self.db / "batches").glob("*.sql"))), 2)

    def test_corrupted_part(self):
        ms, _, manifest, _ = self.export()
        key = manifest["parts"][0]["key"]
        path = self.object_path(key)
        data = bytearray(path.read_bytes())
        data[0] ^= 1
        path.write_bytes(data)
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            f"sha256 mismatch for {key}")

    def test_missing_part(self):
        ms, _, manifest, _ = self.export()
        key = manifest["parts"][0]["key"]
        self.object_path(key).unlink()
        log = self.assert_kept_log(self.run_script("import", "scratch-db", ms),
                                   f"catalog-import: could not read {key}, see ")
        self.assertEqual(log.read_text().strip(), MISSING)

    def test_wrong_restore_point_in_manifest(self):
        ms, prefix, manifest, _ = self.export()
        manifest["restore_point_ms"] += 1
        key = f"{prefix}.manifest.json"
        self.object_path(key).write_text(json.dumps(manifest))
        self.assert_refused(self.run_script("import", "scratch-db", ms), f"invalid manifest {key}")

    def test_manifest_without_format_is_format_1(self):
        ms, prefix, manifest, _ = self.export()
        key = f"{prefix}.manifest.json"
        del manifest["format"]
        del manifest["attempt"]
        for index, part in enumerate(manifest["parts"]):
            legacy_key = f"{prefix}.sql.zst.part-{index:03d}"
            self.object_path(part["key"]).rename(self.object_path(legacy_key))
            part["key"] = legacy_key
        self.object_path(key).write_text(json.dumps(manifest))
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)
        manifest["format"] = 1
        self.object_path(key).write_text(json.dumps(manifest))
        self.reset_scratch_target()
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)
        manifest["format"] = 3
        self.object_path(key).write_text(json.dumps(manifest))
        self.reset_scratch_target()
        self.assert_refused(self.run_script("import", "scratch-db", ms), f"invalid manifest {key}")

    def test_import_refuses_manifest_naming_another_database(self):
        ms, prefix, manifest, _ = self.export()
        key = f"{prefix}.manifest.json"
        manifest["database"] = "other-catalog"
        self.object_path(key).write_text(json.dumps(manifest))
        before = len(self.calls())
        self.assert_refused(self.run_script("import", "scratch-db", ms), f"invalid manifest {key}")
        self.assertEqual(sum(call[2:5] == ["r2", "object", "get"]
                             for call in self.calls()[before:]), 1)

    def test_import_refuses_parts_from_another_attempt(self):
        ms, prefix, manifest, _ = self.export()
        key = f"{prefix}.manifest.json"
        part = manifest["parts"][0]
        another_attempt = "f" * 16 if manifest["attempt"] != "f" * 16 else "e" * 16
        foreign_key = f"{prefix}.{another_attempt}.part-000"
        self.object_path(foreign_key).write_bytes(self.object_path(part["key"]).read_bytes())
        part["key"] = foreign_key
        self.object_path(key).write_text(json.dumps(manifest))
        before = len(self.calls())
        self.assert_refused(self.run_script("import", "scratch-db", ms), f"invalid manifest {key}")
        self.assertEqual(len(self.calls()) - before, 4)

    def test_nonempty_target(self):
        ms, _, _, _ = self.export()
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)
        before = len(self.calls())
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("catalog-import: scratch-db is not empty", result.stderr)
        resolve, confirm, probe = self.calls()[before:]
        self.assertEqual(resolve[2:5], ["d1", "info", "scratch-db"])
        self.assertEqual(confirm[2:5], ["d1", "info", DATABASE_ID])
        self.assertEqual(probe[2:5], ["d1", "execute", DATABASE_ID])
        self.assertFalse(is_d1_write(probe))
        sql = probe[probe.index("--command") + 1]
        self.assertNotIn("COUNT(", sql.upper())
        self.assertEqual(sql.upper().count("LIMIT 1"), 2)

    def test_stale_preflight_cannot_mark_a_completed_restore(self):
        ms, _, _, _ = self.export()
        self.assert_loaded(self.run_script("import", "scratch-db", ms), ms)
        target_path = self.db / "sqlite" / "scratch-db.sqlite"
        before_db = target_path.read_bytes()
        before = len(self.calls())
        self.env["FAKE_STALE_EMPTY_PREFLIGHT"] = "yes"
        result = self.run_script("import", "scratch-db", ms)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("could not claim an empty target", result.stderr)
        self.assertFalse(any(map(is_batch_load, self.calls()[before:])))
        self.assertEqual(target_path.read_bytes(), before_db)
        with sqlite3.connect(target_path) as target:
            self.assertEqual(target.execute("SELECT 1 FROM sqlite_master WHERE name='_velmora_import_incomplete'").fetchall(), [])

    def test_legacy_export(self):
        ms = "123"
        path = self.object_path(f"d1/{SOURCE}/{ms}.sql")
        path.parent.mkdir(parents=True)
        path.write_bytes(self.fixture.read_bytes())
        for missing in (MISSING, COLOURED_MISSING, ""):
            with self.subTest(missing=missing):
                self.env["FAKE_MISSING"] = missing
                if not missing:
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                self.reset_scratch_target()
                self.assert_loaded(self.run_script("import", "scratch-db", ms), ms, [
                    "catalog-import: legacy export without a manifest; no checksum to check",
                ])

    def test_import_reports_missing_export(self):
        prefix = f"d1/{SOURCE}/{MS}"
        self.assert_refused(self.run_script("import", "scratch-db", MS),
                            f"no export at restore point {MS} (neither {prefix}.manifest.json nor {prefix}.sql)")

    def test_manifest_403_does_not_fall_back_to_legacy(self):
        prefix = f"d1/{SOURCE}/{MS}"
        path = self.object_path(f"{prefix}.sql")
        path.parent.mkdir(parents=True)
        path.write_bytes(self.fixture.read_bytes())
        self.env["FAKE_MISSING"] = "HTTP 403: account not found"
        result = self.run_script("import", "scratch-db", MS)
        log = self.assert_kept_log(result, f"catalog-import: could not read {prefix}.manifest.json, see ")
        self.assertEqual(log.read_text().strip(), self.env["FAKE_MISSING"])
        self.assertEqual(len(self.calls()), 4)

    def test_manifest_get_failure_does_not_load_legacy(self):
        prefix = f"d1/{SOURCE}/{MS}"
        path = self.object_path(f"{prefix}.sql")
        path.parent.mkdir(parents=True)
        path.write_bytes(self.fixture.read_bytes())
        self.env["FAKE_FAIL_GET"] = "yes"
        for remote in (False, True):
            with self.subTest(rclone=remote):
                if remote:
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                    self.object_path(f"{prefix}.manifest.json").write_text("{}")
                before = len(self.calls())
                result = self.run_script("import", "scratch-db", MS)
                log = self.assert_kept_log(result, f"catalog-import: could not read {prefix}.manifest.json, see ")
                self.assertEqual(log.read_text().splitlines(),
                                 [f"stub manifest error line {line:02d}" for line in range(25)])
                self.assertNotIn("stub manifest error", result.stderr)
                self.assertEqual(len(self.calls()) - before, 5 if remote else 4)

    def test_empty_downloads(self):
        ms, prefix, manifest, _ = self.export()
        part = manifest["parts"][0]["key"]
        for key in (part, f"{prefix}.manifest.json"):
            with self.subTest(key=key):
                self.object_path(key).write_bytes(b"")
                self.assert_refused(self.run_script("import", "scratch-db", ms),
                                    f"empty download for {key}")
        self.object_path(f"{prefix}.manifest.json").unlink()
        self.object_path(f"{prefix}.sql").write_bytes(b"")
        self.assert_refused(self.run_script("import", "scratch-db", ms),
                            f"empty download for {prefix}.sql")

    def assert_bounded_restore_get(self, staged_name, cap, failure):
        work = Path(self.env["TMPDIR"])
        fake_rm = work / "rm"
        size = work / "restore-size"
        fake_rm.write_text('#!/bin/sh\n'
                           'case "${3-}" in\n'
                           f'  */velmora-import.*) [ ! -f "$3/{staged_name}" ] || '
                           f'wc -c <"$3/{staged_name}" >"$TMPDIR/{size.name}";;\n'
                           'esac\nexec /bin/rm "$@"\n')
        fake_rm.chmod(0o755)
        for transport in ("wrangler", "rclone"):
            with self.subTest(transport=transport):
                if transport == "rclone":
                    self.env["VELMORA_EXPORT_RCLONE_REMOTE"] = "r2x"
                size.unlink(missing_ok=True)
                result = self.run_script("import", "scratch-db", MS)
                self.assertEqual(int(size.read_text()), cap + 1)
                self.assert_refused(result, failure)
                self.assertFalse(any(map(is_d1_write, self.calls())))

    def test_import_bounds_oversized_manifest_download_for_both_transports(self):
        cap = 1024 * 1024
        key = f"d1/{SOURCE}/{MS}.manifest.json"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        path.write_bytes(b"{}" + b" " * (cap + 4096))
        self.assert_bounded_restore_get("manifest.json", cap, f"manifest {key} exceeds {cap} bytes")
        self.assertFalse(any(f"{key.removesuffix('.manifest.json')}.sql" in arg for call in self.calls() for arg in call))

    def test_import_bounds_oversized_legacy_sql_download_for_both_transports(self):
        key = f"d1/{SOURCE}/{MS}.sql"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        path.write_bytes(self.fixture.read_bytes())
        self.env["VELMORA_TEST_SQL_FILE_BYTES"] = "100"
        self.assert_bounded_restore_get("catalog.sql", 100, f"legacy SQL {key} exceeds 100 bytes")

    def test_legacy_export_without_schema(self):
        key = f"d1/{SOURCE}/{MS}.sql"
        path = self.object_path(key)
        path.parent.mkdir(parents=True)
        path.write_text("SELECT 1;\n")
        self.assert_refused(self.run_script("import", "scratch-db", MS), f"no schema in {key}")

    def test_bash_syntax(self):
        for action in ("export", "import"):
            with self.subTest(action=action):
                subprocess.run(["bash", "-n", ROOT / "ops" / f"catalog-{action}.sh"], check=True)


class CatalogueCurlConfig(unittest.TestCase):
    """Observe the two commands at the origin and at the CONNECT proxy."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        home = cls.home = Path(directory.name)
        (home / "token").write_text("fixture-bearer")
        (home / "token").chmod(0o600)
        (home / "sleep").write_text("#!/bin/sh\nexit 0\n")
        (home / "sleep").chmod(0o700)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=home, capture_output=True, check=True)

        openssl("req", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-x509",
                "-subj", "/CN=root", "-keyout", "ca.key", "-out", "root ca.pem")
        (home / "extensions").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n")
        for name in ("origin", "proxy", "client"):
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-new",
                    "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".csr")
            openssl("x509", "-req", "-in", name + ".csr", "-days", "1", "-CA", "root ca.pem",
                    "-CAkey", "ca.key", "-CAcreateserial", "-extfile", "extensions", "-out", name + ".pem")
            openssl("pkey", "-in", name + ".key", "-pubout", "-out", name + ".pub")
        (home / "pair.pem").write_bytes((home / "client.pem").read_bytes() + (home / "client.key").read_bytes())
        openssl("pkey", "-in", "client.key", "-aes256", "-passout", "pass:fixture", "-out", "locked.key")
        (home / "store").mkdir()
        shutil.copy(home / "root ca.pem", home / "store/root.pem")
        openssl("rehash", "store")
        (home / "index").touch()
        (home / "issuer").write_text("[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\n"
                                     "certificate=root ca.pem\nprivate_key=ca.key\n"
                                     "default_md=sha256\ndefault_crl_days=1\n")
        openssl("ca", "-config", "issuer", "-gencrl", "-out", "clean.crl")
        for name in ("origin", "proxy"):
            openssl("ca", "-config", "issuer", "-revoke", name + ".pem")
        openssl("ca", "-config", "issuer", "-gencrl", "-out", "revoked.crl")

        cls.posts, cls.tunnels = [], []

        class Listener(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def log_request(self, *_args):
                if self.command not in ("POST", "CONNECT"):
                    cls.posts.append((self.server.server_port, self.requestline))

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                cls.posts.append((self.server.server_port, self.path, self.headers.get("Authorization"),
                                  json.loads(body)))
                if self.server.server_port == cls.redirect:
                    self.send_response(307)
                    self.send_header("Location", f"https://127.0.0.1:{cls.other}/extra")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                data = b'{"unchecked_total":0,"whole":0,"lost":[],"unresolved":[],"next":null}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_CONNECT(self):
                auth = self.headers.get("Proxy-Authorization")
                cls.tunnels.append((self.server.server_port, self.path, self.request_version, auth,
                                    b"fixture-bearer" in self.headers.as_bytes()))
                if self.path != f"127.0.0.1:{cls.origin}":
                    self.send_error(403)
                    return
                if self.server.server_port == cls.auth_proxy and auth != cls.basic:
                    self.send_error(407)
                    return
                with socket.create_connection(("127.0.0.1", cls.origin)) as upstream:
                    self.send_response(200)
                    self.end_headers()
                    client = self.connection
                    while True:
                        ready, _, _ = select.select([client, upstream], [], [], 5)
                        if not ready:
                            return
                        for source in ready:
                            data = source.recv(65536)
                            if not data:
                                return
                            (upstream if source is client else client).sendall(data)

        def listen(name="origin", *, mtls=False, tls13=False):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Listener)
            cls.addClassCleanup(server.server_close)
            if name:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(home / (name + ".pem"), home / (name + ".key"))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if tls13 else ssl.TLSVersion.TLSv1_2
                ctx.maximum_version = ctx.minimum_version
                ctx.set_ciphers(cls.cipher)
                ctx.set_ecdh_curve("prime256v1")
                if mtls:
                    ctx.load_verify_locations(home / "root ca.pem")
                    ctx.verify_mode = ssl.CERT_REQUIRED
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
            worker = threading.Thread(target=server.serve_forever, args=(0.05,))
            worker.start()
            cls.addClassCleanup(worker.join)
            cls.addClassCleanup(server.shutdown)
            return server.server_port

        cls.origin, cls.other, cls.redirect = listen(), listen(), listen()
        cls.mtls, cls.tls13 = listen(mtls=True), listen(tls13=True)
        cls.proxy, cls.auth_proxy = listen(None), listen(None)
        cls.secure = listen("proxy")
        cls.mtls_proxy, cls.proxy13 = listen("proxy", mtls=True), listen("proxy", tls13=True)

    cipher = "ECDHE-RSA-AES128-GCM-SHA256"
    basic = "Basic " + base64.b64encode(b"fixture:synthetic").decode()

    def exercise(self, config, *, target=None, proxy=None, code=0, post=True, version="HTTP/1.1",
                 ca=True, env=None, location=".curlrc", symlink=False):
        target = target or self.origin
        home = self.home
        settings = dict(PATH=f"{home}:{os.environ['PATH']}", HOME=str(home), VELMORA_REPLAY_RETRIES="0",
                        VELMORA_ADMIN_TOKEN_FILE=str(home / "token"), **(env or {}))
        if ca:
            settings["CURL_CA_BUNDLE"] = "root ca.pem"
        path = home / location
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(config + "\n")
        try:
            for command in ("replay", "check"):
                with self.subTest(command=command, config=config, location=location):
                    self.posts.clear()
                    self.tunnels.clear()
                    script = ROOT / "ops" / f"catalog-{command}.sh"
                    if symlink:
                        link = home / script.name
                        link.unlink(missing_ok=True)
                        link.symlink_to(script)
                        script = script.name
                    args = [script, f"https://127.0.0.1:{target}/mount/"]
                    route, body = "/mount/_admin/restore", {}
                    if command == "replay":
                        args.append("1729")
                        body = {"since_ms": 1729}
                    else:
                        route += "/check"
                    result = subprocess.run(args, cwd=home, env=settings, text=True, timeout=15,
                                            stdin=subprocess.DEVNULL, capture_output=True)
                    expected = [(target, route, "Bearer fixture-bearer", body)] if post else []
                    auth = self.basic if proxy == self.auth_proxy else None
                    tunnels = [(proxy, f"127.0.0.1:{target}", version, auth, False)] if proxy else []
                    self.assertEqual((result.returncode, self.posts, self.tunnels),
                                     (code, expected, tunnels), result.stderr)
                    for marker in ("fixture-bearer", "synthetic"):
                        self.assertNotIn(marker, result.stdout + result.stderr)
        finally:
            path.unlink()

    def test_clients(self):
        for config in ("-E pair.pem", "-Epair.pem", "cert = pair.pem", "-E client.pem\nkey = client.key",
                       "cert = client.pem\nkey = locked.key\npass = fixture"):
            self.exercise(config, target=self.mtls)
        self.exercise("", target=self.mtls, post=False, code=1)

    def test_proxies(self):
        url = f"http://127.0.0.1:{self.proxy}"
        for option in ("-x", "proxy", "proxy1.0"):
            self.exercise(f"{option} {url}", proxy=self.proxy,
                          version="HTTP/1.0" if option == "proxy1.0" else "HTTP/1.1")
        self.exercise("", env={"https_proxy": url}, proxy=self.proxy)
        self.exercise(f"proxy = {url}\nnoproxy = 127.0.0.1")
        for option in ("-U", "proxy-user"):
            self.exercise(f"{option} fixture:synthetic", proxy=self.auth_proxy,
                          env={"https_proxy": f"http://127.0.0.1:{self.auth_proxy}"})
        for cert in ("proxy-cert = pair.pem", "proxy-cert = client.pem\nproxy-key = client.key",
                     "proxy-cert = client.pem\nproxy-key = locked.key\nproxy-pass = fixture"):
            self.exercise(self.proxy_config(self.mtls_proxy) + cert, proxy=self.mtls_proxy)
        self.exercise(self.proxy_config(self.mtls_proxy), code=1, post=False)
        for option in ("proxy-cert-type", "proxy-key-type"):
            pair = "proxy-cert = client.pem\nproxy-key = client.key\n"
            self.exercise(self.proxy_config(self.mtls_proxy) + pair + option + " = PEM", proxy=self.mtls_proxy)
            self.exercise(self.proxy_config(self.mtls_proxy) + pair + option + " = DER", code=1, post=False)
        self.exercise(f"proxy = https://127.0.0.1:{self.secure}\nproxy-capath = store", proxy=self.secure)

    @staticmethod
    def proxy_config(port):
        return f'proxy = https://127.0.0.1:{port}\nproxy-cacert = "root ca.pem"\n'

    def test_restrictions(self):
        good13 = "tls13-ciphers = TLS_AES_128_GCM_SHA256"
        bad13 = "tls13-ciphers = TLS_AES_128_CCM_SHA256"
        for good, bad in (("crlfile = clean.crl", "crlfile = revoked.crl"),
                          ("ciphers = " + self.cipher, "ciphers = ECDHE-ECDSA-AES128-GCM-SHA256"),
                          (good13, bad13)):
            tls13 = good == good13
            proxy = self.proxy13 if tls13 else self.secure
            for option, valid in ((good, True), (bad, False)):
                self.exercise(option, target=self.tls13 if tls13 else self.origin,
                              code=0 if valid else 1, post=valid)
                self.exercise(self.proxy_config(proxy) + "proxy-" + option, proxy=proxy if valid else None,
                              code=0 if valid else 1, post=valid)
        for port in (self.origin, self.tls13):
            self.exercise("curves = prime256v1", target=port)
            self.exercise("curves = X25519", target=port, code=1, post=False)
        self.exercise("pinnedpubkey = origin.pub")
        self.exercise("tlsv1.2\ntls-max = 1.2")
        self.exercise("tlsv1.3", target=self.tls13)
        for config in ("pinnedpubkey = client.pub", "cert-status", "tls-max = 1.1", "tlsv1.3",
                       "tls13-ciphers = unknown", "cert = pair.pem\ncert-type = DER",
                       "cert = client.pem\nkey = client.key\nkey-type = DER"):
            self.exercise(config, code=1, post=False)
        self.exercise(self.proxy_config(self.secure) + "proxy-tls13-ciphers = unknown", code=1, post=False)
        # curl 8.5 accepted both pins even when the proxy key differed.
        for key in ("proxy.pub", "client.pub"):
            self.exercise(self.proxy_config(self.secure) + "proxy-pinnedpubkey = " + key, code=1, post=False)

    def test_ambiguous_settings(self):
        for option in ("pinnedpubke", "cert-statu", "crlfil", "cipher", "tls13-cipher", "tls-ma",
                       "cert-typ", "key-typ", "cacer", "capat", "noprox", "proxy-cacer", "proxy-capat",
                       "proxy-use", "pas", "proxy-crlfil", "proxy-cipher", "proxy-tls13-cipher"):
            self.exercise(f"-x http://127.0.0.1:{self.proxy}\n{option} = invalid", code=1, post=False)

        for bad in ("cert-statu", "--pinnedpubke origin.pub", "proxy-unsupported", "tls-max = bogus",
                    "crlfile", "proxy-insecure", "insecure", "pinnedpubkey = \"\"", "proxy = \"unterminated",
                    "cert-status = yes", "--cacert=missing", "-K other", "conf = other", "-kx"):
            self.exercise(bad, env={"https_proxy": f"http://127.0.0.1:{self.proxy}"}, code=1, post=False)

    def test_destination(self):
        extra = f"https://127.0.0.1:{self.other}/extra"
        for config in (f'url = "{extra}"', f'--url "{extra}"\nnext', f'connect-to = "::127.0.0.1:{self.other}"'):
            self.exercise(config)
        proxy = f"-x http://127.0.0.1:{self.proxy}"
        self.exercise(f'url = "{extra}"\n{proxy}\nnext')
        self.exercise(f'pinnedpubkey = client.pub\nurl = "{extra}"\nnext\n{proxy}', proxy=self.proxy)
        self.exercise(f'{proxy}\nnext', proxy=self.proxy)
        self.exercise(f'url = "{extra}"\nnext\n{proxy}\nnext', proxy=self.proxy)
        self.exercise(f'url = "{extra}"\n-x http://127.0.0.1:{self.proxy}', proxy=self.proxy)
        self.exercise(f'resolve = "127.0.0.1:{self.origin}:127.0.0.2"')
        self.exercise(f'url = "{extra}"\nnext\npinnedpubkey = client.pub', code=1, post=False)
        (self.home / "other").write_text(f'url = "{extra}"\n')
        self.exercise("config = other", code=1, post=False)
        self.exercise("location-trusted", target=self.redirect, code=1)
        self.exercise("", target=self.redirect, code=1)

    def test_private_trust(self):
        self.exercise("", ca=False, code=1, post=False)
        self.exercise('  cacert: "root ca.pem"\r', ca=False, symlink=True)
        self.exercise('--cacert "root ca.pem"', ca=False, location=".config/curlrc")
        self.exercise("capath = store", ca=False)
        self.exercise("", ca=False, env={"SSL_CERT_FILE": "root ca.pem"})
        self.exercise("", ca=False, env={"SSL_CERT_DIR": "store"})
        self.exercise('cacert = "root ca.pem"', ca=False, env={"CURL_CA_BUNDLE": "missing"})
        for key in ("CURL_HOME", "XDG_CONFIG_HOME"):
            directory = str(self.home / key)
            self.exercise('cacert = "root ca.pem"', ca=False, env={key: directory},
                          location=key + "/.curlrc")
            self.exercise(f'url = "https://127.0.0.1:{self.other}/extra"', env={key: directory},
                          location=key + "/.curlrc")


class CatalogueReplayScript(unittest.TestCase):
    def test_lost_damage_response_does_not_exit_clean(self):
        requests = []
        lost = dict(manifests=2, published=1, present=0,
                    damaged_unpublished=["generation-a"])
        retry = dict(lost, published=0, present=1, damaged_unpublished=[])
        for report in (lost, retry):
            report.update(damaged_total=0, damaged=[], unchecked_total=0, held_missing_total=0,
                          unpublishable=[], unreadable=[], twins=[], held_missing=[],
                          other_bucket_total=0, other_bucket=[], next=None)

        class RestoreHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                requests.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                if len(requests) == 1:
                    self.close_connection = True
                    return
                data = json.dumps(retry).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            token = tmp / "admin"
            token.write_text("local-fixture-not-a-secret\n")
            token.chmod(0o600)
            sleep = tmp / "sleep"
            sleep.write_text("#!/bin/sh\nexit 0\n")
            sleep.chmod(0o700)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}",
                       VELMORA_ADMIN_TOKEN_FILE=str(token), VELMORA_REPLAY_RETRIES="1",
                       NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            with ThreadingHTTPServer(("127.0.0.1", 0), RestoreHandler) as server:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                try:
                    result = subprocess.run(
                        ["bash", ROOT / "ops" / "catalog-replay.sh",
                         f"http://127.0.0.1:{server.server_port}", "0"],
                        capture_output=True, text=True, env=env, timeout=10,
                    )
                finally:
                    server.shutdown()
                    worker.join()
        self.assertEqual(requests, [("/_admin/restore", {"since_ms": 0})] * 2)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn("damage diagnostics may be incomplete", result.stderr)
        self.assertEqual(json.loads(result.stdout.split("\n", 1)[1])["damaged_unpublished"], [])

    def run_replay(self, handler, retries="1", script=("catalog-replay.sh", "0"), *,
                   base=None, relative=False, symlink=False, tls=None, curlrc="", proxy=None):
        """Runs the real script against `handler` on loopback; `sleep` is a
        stub that records each call."""
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            token = tmp / "admin"
            token.write_text("local-fixture-not-a-secret\n")
            token.chmod(0o600)
            slept = tmp / "slept"
            sleep = tmp / "sleep"
            sleep.write_text(f"#!/bin/sh\necho \"$1\" >>{slept}\nexit 0\n")
            sleep.chmod(0o700)
            env = dict(os.environ, PATH=f"{tmp}:{os.environ['PATH']}", HOME=directory, CURL_HOME=directory,
                       VELMORA_ADMIN_TOKEN_FILE=str(token), VELMORA_REPLAY_RETRIES=retries,
                       NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")
            if proxy:
                env.update(http_proxy=proxy, NO_PROXY="", no_proxy="")
            script_dir = Path("ops") if relative else ROOT / "ops"
            command = ["bash", script_dir / script[0]]
            if symlink:
                (tmp / script[0]).symlink_to(ROOT / "ops" / script[0])
                command = [script[0]]
            with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                loopback = f"http://127.0.0.1:{server.server_port}"
                if tls is not None:
                    context, cert = tls
                    server.socket = context.wrap_socket(server.socket, server_side=True)
                    loopback = f"https://127.0.0.1:{server.server_port}"
                    env.pop("CURL_CA_BUNDLE", None)
                    curlrc = f'cacert = "{cert}"\n' + curlrc
                (tmp / ".curlrc").write_text(curlrc)
                # Catch requests for synthetic hostnames here without resolving them.
                if base is not None:
                    env["http_proxy"] = loopback
                worker = threading.Thread(target=server.serve_forever, args=(0.05,))
                worker.start()
                try:
                    result = subprocess.run(
                        [*command, base or loopback, *script[1:]],
                        cwd=ROOT, capture_output=True, text=True, env=env, timeout=120,
                    )
                finally:
                    server.shutdown()
                    worker.join()
            return result, (slept.read_text().split() if slept.exists() else [])

    def assert_restore_commands(self, **options):
        for script, expected in ((("catalog-replay.sh", "0"), {"since_ms": 0}),
                                 (("catalog-check.sh",), {})):
            with self.subTest(script=script[0]):
                bodies = []
                worker = self.answering([dict(unchecked_total=0, whole=0, lost=[], unresolved=[])],
                                        bodies=bodies)
                result, _ = self.run_replay(worker, script=script, **options)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(bodies, [expected])

    @patch.dict(os.environ, CDPATH=".")
    def test_relative_restore_commands_with_cdpath(self):
        self.assert_restore_commands(relative=True)

    def test_restore_commands_symlinked_on_path(self):
        self.assert_restore_commands(symlink=True)

    @contextmanager
    def restore_tls(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            yield context, cert

    def test_https_restore_uses_curlrc_cacert(self):
        with self.restore_tls() as tls:
            self.assert_restore_commands(tls=tls)

    @contextmanager
    def unused_listener(self):
        requests = []

        class Listener(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def log_request(self, *_args):
                requests.append(self.requestline)

        with ThreadingHTTPServer(("127.0.0.1", 0), Listener) as server:
            worker = threading.Thread(target=server.serve_forever, args=(0.05,))
            worker.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}"
            finally:
                server.shutdown()
                worker.join()
                self.assertEqual(requests, [])

    def test_https_restore_blocks_configured_http_url(self):
        with self.restore_tls() as tls:
            for script in (("catalog-replay.sh", "0"), ("catalog-check.sh",)):
                with self.subTest(script=script[0]), self.unused_listener() as plain:
                    bodies = []
                    worker = self.answering([dict(unchecked_total=0, whole=0, lost=[], unresolved=[])],
                                            bodies=bodies)
                    result, _ = self.run_replay(worker, script=script, tls=tls, retries="0",
                                                curlrc=f'url = "{plain}/extra"\n')
                    self.assertTrue(bodies, result.stderr)
                    self.assertEqual(result.returncode, 1, result.stderr)

    def test_loopback_restore_ignores_proxy_and_curlrc(self):
        with self.unused_listener() as proxy:
            self.assert_restore_commands(proxy=proxy)
        with self.unused_listener() as other:
            self.assert_restore_commands(curlrc=f'url = "{other}/extra"\n')

    def test_insecure_base_sends_no_request(self):
        for script in (("catalog-replay.sh", "0"), ("catalog-check.sh",)):
            for base in ("http://catalog.invalid", "catalog.invalid",
                         "http://localhost.catalog.invalid", "http://127.0.0.1@catalog.invalid",
                         "http://127.0.0.1.example.com", "http://localhost@example.com"):
                with self.subTest(script=script[0], base=base):
                    bodies = []
                    worker = self.answering([{}], bodies=bodies)
                    result, _ = self.run_replay(worker, script=script, base=base)
                    self.assertEqual(bodies, [])
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("https://", result.stderr.lower())

    @staticmethod
    def report(**fields):
        base = dict(disables=0, tenants=0, tenant_conflicts=[], manifests=0, published=0,
                    present=0, superseded=0, extents=0, article_plans=0, safety_missing=0,
                    tombstones=0, deleted=0, duplicate=0, unpublishable=[],
                    damaged_unpublished=[], other_bucket_total=0, other_bucket=[],
                    held_checked=0, held_missing_total=0, held_missing=[],
                    damaged_total=0, damaged=[], twins=[], unreadable=[], next=None)
        base.update(fields)
        return base

    @classmethod
    def answering(cls, answers, whole=None, bodies=None):
        """Answers each call with the next report; `None` is a 500, bytes are a 200 as they are."""
        whole = whole or cls.report
        left = iter(answers)

        class Worker(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if bodies is not None:
                    bodies.append(json.loads(body))
                fields = next(left)
                if isinstance(fields, bytes):
                    data = fields
                else:
                    data = json.dumps({} if fields is None else whole(**fields)).encode()
                self.send_response(500 if fields is None else 200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Worker

    @staticmethod
    def tenant_state_worker(missing_disables, missing_tenants, page=50, conflict=None):
        """The restore route's answers for a replay that begins with the
        tenant state: one page of names per call, `next` to go on from,
        then one step of objects that ends the replay."""
        report, bodies = CatalogueReplayScript.report, []

        class Worker(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                bodies.append(body)
                cursor = body.get("cursor") or {"phase": "disables", "after": 0}
                status = 200
                if cursor["phase"] == "disables":
                    at = cursor["after"]
                    done = max(0, min(page, missing_disables - at))
                    nxt = ({"phase": "disables", "after": at + page}
                           if at + page < missing_disables else {"phase": "tenants", "after": 0})
                    out = report(disables=done, next=nxt)
                elif cursor["phase"] == "tenants":
                    at = cursor["after"]
                    if conflict is not None and conflict < at + page:
                        status, out = 409, {"error": "OperationAborted", "message": "conflict",
                                            "tenant_conflicts": ["t_00000000000000aa"]}
                    else:
                        done = max(0, min(page, missing_tenants - at))
                        nxt = ({"phase": "tenants", "after": at + page}
                               if at + page < missing_tenants else {"phase": "manifests", "after": 0})
                        out = report(tenants=done, next=nxt)
                else:
                    out = report(manifests=1, published=1, unchecked_total=0)
                data = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Worker, bodies

    def test_tenant_state_pages_are_progress_not_retries(self):
        for missing in (0, 1, 6, 12_050):
            with self.subTest(missing=missing):
                worker, bodies = self.tenant_state_worker(missing, missing // 2)
                result, slept = self.run_replay(worker)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(slept, [])
                self.assertNotIn("sent again", result.stderr)
                total = json.loads(result.stdout.split("\n", 1)[1])
                self.assertEqual(total["disables"], missing)
                self.assertEqual(total["tenants"], missing // 2)
                pages = (missing // 50 + 1) + (max(missing // 2 - 1, 0) // 50 + 1) + 1
                self.assertGreaterEqual(len(bodies), 2)
                self.assertLessEqual(len(bodies), pages)
                self.assertEqual(bodies[0], {"since_ms": 0})
                self.assertTrue(all("cursor" in b for b in bodies[1:]))

    def test_a_tenant_conflict_stops_the_replay_and_names_the_ids(self):
        worker, _bodies = self.tenant_state_worker(3, 120, conflict=60)
        result, slept = self.run_replay(worker)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(slept, [])
        self.assertIn("tenant records conflict with the catalogue: t_00000000000000aa",
                      result.stderr)
        self.assertIn("keep maintenance on", result.stderr)

    def test_exit_status_says_whether_extents_were_left_unchecked(self):
        held = {"phase": "held"}
        for last, first, code, said in (
            (dict(unchecked_total=0), {}, 0, ""),
            (dict(unchecked_total=3), {}, 4, "3 extents in service have no pinned copy"),
            (dict(unchecked_total=3, damaged_total=1), {}, 2, "finished with damage"),
            (dict(unchecked_total=3), dict(held_missing_total=3), 2,
             "3 extents in service have no pinned copy"),
            ({}, {}, 1, "does not say how many"),
            # Never taken from a call before the last one, and never summed.
            ({}, dict(unchecked_total=0), 1, "does not say how many"),
            (dict(unchecked_total=0), dict(unchecked_total=3), 0, ""),
        ):
            with self.subTest(last=last, first=first):
                worker = self.answering([dict(first, next=held), last])
                result, slept = self.run_replay(worker)
                self.assertEqual((result.returncode, slept), (code, []), result.stderr)
                self.assertIn(said, result.stderr)

        # Earlier damage is still reported when the last answer omits the count.
        worker = self.answering([
            dict(unreadable=["r1"], held_missing_total=1, next=held),
            {},
        ])
        result, slept = self.run_replay(worker)
        self.assertEqual((result.returncode, slept), (1, []), result.stderr)
        self.assertIn("does not say how many", result.stderr)
        self.assertIn("older than the release", result.stderr)
        self.assertIn("finished with damage", result.stderr)

        worker = self.answering([None, dict(unchecked_total=3)])
        self.assertEqual(self.run_replay(worker)[0].returncode, 3)

    def test_only_a_check_that_read_everything_whole_exits_clean(self):
        def step(**fields):
            return dict(dict(whole=0, lost=[], unresolved=[], next=None), **fields)

        def extent(name, total=1):
            return {"extent": f"x-{name}", "files_total": total,
                    "files": [{"id": f"g-{name}", "bucket": "b", "key": name}]}

        more = {"run_ms": 1, "after": "x"}
        first = dict(unchecked_total=3, whole=2, next=more)
        for answers, code, said in (
            ([dict(unchecked_total=0)], 0, "read back whole"),
            ([first, dict(unchecked_total=3, whole=1)], 0, "read back whole"),
            ([first, None, dict(unchecked_total=3, whole=1)], 0, "read back whole"),
            ([first, dict(unchecked_total=3, lost=[extent("a")])], 2, "files are lost"),
            ([first, dict(unchecked_total=3, unresolved=[extent("a")])], 4, "may be lost"),
            ([dict(unchecked_total=2, lost=[extent("a")], unresolved=[extent("b")])], 2, "files are lost"),
            ([first, dict(unchecked_total=3)], 1, "does not match"),
            ([first, dict(unchecked_total=4, whole=1)], 1, "does not match"),
            ([dict(whole=1)], 1, "no whole answer"),
            ([dict(first, unchecked_total=None), dict(unchecked_total=3, whole=1)], 1, "no whole answer"),
            ([first, dict(whole=1)], 1, "no whole answer"),
            ([first, dict(whole=1, next=more), dict(unchecked_total=3)], 0, "read back whole"),
            ([first, b""], 1, "no whole answer"),
            ([dict(unchecked_total=0, lost=None)], 1, "no whole answer"),
            ([None] * 6, 1, "answered 500"),
        ):
            with self.subTest(answers=answers):
                result, _ = self.run_replay(self.answering(answers, step), script=("catalog-check.sh",))
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(said, result.stderr)

        twice = [dict(unchecked_total=2, lost=[extent("a"), extent("a", 5)])]
        result, _ = self.run_replay(self.answering(twice, step), script=("catalog-check.sh",))
        found = json.loads(result.stdout)
        self.assertEqual(found["lost_files"], extent("a")["files"])
        self.assertEqual(found["lost_files_unlisted"], 4)

    def test_a_check_asks_again_only_for_what_a_provider_failed_to_answer(self):
        def step(**fields):
            return dict(dict(whole=0, lost=[], unresolved=[], next=None, again=None), **fields)

        def extents(*names):
            return [{"extent": n, "files_total": 1,
                     "files": [{"id": f"g-{n}", "bucket": "b", "key": n}]} for n in names]

        def only(names):
            return {"run_ms": 7, "only": list(names)}

        def run(*answers):
            bodies = []
            worker = self.answering(answers, step, bodies)
            result, slept = self.run_replay(worker, script=("catalog-check.sh",))
            return result, slept, [b.get("cursor") for b in bodies]

        names = [f"x{n:02}" for n in range(20)]
        more = {"run_ms": 7, "after": "x15"}
        pages = [
            dict(unchecked_total=30, whole=0, unresolved=extents(*names[:16]), again=only(names[:16]), next=more),
            dict(unchecked_total=30, whole=10, unresolved=extents(*names[16:]), again=only(names[16:])),
        ]
        # The first call of a round runs out of time after 6 extents, and one fails again.
        result, slept, asked = run(
            *pages,
            dict(whole=5, unresolved=extents("x03"), again=only(["x03"]), next=only(names[6:16])),
            dict(unchecked_total=30, whole=10),
            dict(unchecked_total=30, whole=4),
            dict(unchecked_total=30, whole=1))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(asked, [None, more, only(names[:16]), only(names[6:16]), only(names[16:]), only(["x03"])])
        self.assertEqual(slept, ["35", "35"])
        found = json.loads(result.stdout)
        self.assertEqual((found["whole"], found["unresolved"]), (30, []))
        self.assertNotIn("again", found)

        # Before the first wait the names are out, for a script that is stopped in it.
        known = dict(unchecked_total=2, lost=extents("b"), unresolved=extents("a"), again=only("a"))
        result, _, _ = run(known, dict(unchecked_total=2, whole=1))
        self.assertEqual(result.returncode, 2, result.stderr)
        before = result.stderr.split("asked for again")[0]
        early = json.JSONDecoder().raw_decode(before, before.index("{"))[0]
        self.assertEqual([f["key"] for f in early["lost_files"]], ["b"])
        self.assertEqual([e["extent"] for e in early["unresolved"]], ["a"])
        self.assertEqual(json.loads(result.stdout)["unresolved"], [])

        one = dict(unchecked_total=2, whole=1, unresolved=extents("a"), again=only("a"))
        still = dict(one, whole=0)
        for answers, code, said in (
            ([one, dict(unchecked_total=2, lost=extents("a"))], 2, "files are lost"),
            ([one, *[still] * 6], 4, "may be lost"),
            ([one, dict(unchecked_total=2)], 1, "does not match"),
            ([one, dict(unchecked_total=3, whole=1)], 1, "does not match"),
            ([one, *[None] * 6], 4, "stays unresolved"),
            ([dict(one, again=None)], 4, "may be lost"),
        ):
            with self.subTest(answers=answers):
                result, _, asked = run(*answers)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(said, result.stderr)
                self.assertEqual(len(asked), len(answers))
                self.assertTrue(all(c == only("a") for c in asked[1:]))
                left = [e["extent"] for e in json.loads(result.stdout)["unresolved"]]
                self.assertEqual(left, ["a"] if code == 4 else [])

    def test_a_real_5xx_is_still_sent_again_after_a_wait(self):
        flaky = self.answering([None, dict(unchecked_total=0)])
        result, slept = self.run_replay(flaky)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(slept, ["35"])


if __name__ == "__main__":
    unittest.main()
