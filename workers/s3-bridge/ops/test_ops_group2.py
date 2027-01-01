#!/usr/bin/env python3
"""Stand-in tests for Group 2 ops commands (ops_storage, ops_permits, ops_scrub, ops_observe)."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import errno
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import cast
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

OPS_DIR = Path(__file__).resolve().parent
PYTHON = sys.executable
sys.path.insert(0, str(OPS_DIR))
import ops_observe  # noqa: E402
import ops_scrub  # noqa: E402


def _write_0600(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _run_cli(script: str, args: list[str]) -> tuple[int, dict]:
    proc = subprocess.run(
        [PYTHON, "-I", str(OPS_DIR / script), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, payload


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _build_named_wasm(func_names: dict[int, str]) -> bytes:
    entries = bytearray(_uleb(len(func_names)))
    for idx, name in sorted(func_names.items()):
        nb = name.encode("utf-8")
        entries.extend(_uleb(idx))
        entries.extend(_uleb(len(nb)))
        entries.extend(nb)
    subsec = bytes([1]) + _uleb(len(entries)) + bytes(entries)
    sec_name = b"name"
    payload = _uleb(len(sec_name)) + sec_name + subsec
    return b"\x00asm\x01\x00\x00\x00" + bytes([0]) + _uleb(len(payload)) + payload


class Group2StandIn:
    def __init__(self) -> None:
        self.status = {
            "maintenance": "off",
            "replay_unfinished": False,
            "gc_mode": "off",
            "write_intents": {"waiting_writes": 2, "kept_writes": 0, "oldest_kept_at": None},
            "providers": [{"id": "p1"}],
            "dead": 0,
            "outbox": {},
            "last_dispatch_at": 1700000100000,
        }
        self.seeded = True
        self.gc_blocked = False
        self.pack_calls = 0
        self.pack_fail_second = False
        self.recount_calls = 0
        self.keys: dict[str, dict] = {}
        self.next_key = 1
        self.fail_ro_mint = False
        self.sigv4_seed = secrets.token_hex(20)  # Random for each test, never a real credential.
        self.minted_secret = secrets.token_hex(20)
        self.objects: dict[str, bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.object_calls: list[str] = []
        self.head_status: int | None = None
        self.replan_outcome = "ready"
        self.replan_step = "live"
        self.drill_mode = "proven"
        self.drill_calls = 0
        self.analytics_rows: list[dict] = [{"operation": "HeadObject", "requests": 10, "r2_ops": 0}]


def _parse_sigv4_signed_headers(auth: str) -> list[str] | None:
    """Linear-time SigV4 Authorization header parser (avoids polynomial regex backtracking)."""
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return None
    marker = "SignedHeaders="
    sh_pos = auth.find(marker, len("AWS4-HMAC-SHA256 "))
    if sh_pos == -1:
        return None
    val_start = sh_pos + len(marker)
    comma_pos = auth.find(", Signature=", val_start)
    if comma_pos == -1:
        return None
    signed = auth[val_start:comma_pos]
    sig = auth[comma_pos + len(", Signature=") :]
    if not signed or "," in signed or not sig or not sig.isalnum():
        return None
    return signed.split(";")


def _start_server(st: Group2StandIn) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def parse_request(self) -> bool:
            if not super().parse_request():
                return False
            st.requests.append((self.command, self.path))
            return True

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, body: bytes | str | dict, headers: dict[str, str] | None = None) -> None:
            if isinstance(body, dict):
                raw = json.dumps(body).encode("utf-8")
                ctype = "application/json"
            elif isinstance(body, str):
                raw = body.encode("utf-8")
                ctype = "text/plain"
            else:
                raw = body
                ctype = "application/octet-stream"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/_admin/status":
                self._send(200, st.status)
            elif parsed.path == "/_admin/ops-snapshot":
                self._send(200, {"seeded": st.seeded})
            elif parsed.path == "/_admin/usage/buckets":
                self._send(200, {"seeded": st.seeded, "buckets": []})
            elif parsed.path == "/_admin/keys":
                self._send(200, {"keys": list(st.keys.values()), "next": None})
            elif parsed.path == "/_admin/gc-dry-run":
                if st.gc_blocked:
                    self._send(409, {"blocked": "versioning_configured", "scanned": 1, "next": None})
                    return
                if "after" not in qs:
                    self._send(200, {"scanned": 5, "candidates": [{"row_id": 1}], "held": [], "next": "100.1"})
                else:
                    self._send(200, {"scanned": 3, "candidates": [], "held": [{"row_id": 2}], "next": None})
            elif parsed.path == "/v1/tenants/t_1111111111111111/usage/buckets":
                if not set(qs.keys()).issubset({"after", "limit"}):
                    self._send(400, {"error": "BadRequest", "detail": f"unknown query params: {sorted(qs.keys())}"})
                    return
                if qs.get("after") == ["p2"]:
                    self._send(200, {"items": [{"bucket_id": "id2", "bucket": "b2", "object_count": 1, "stored_bytes": 1024, "as_of_ms": 1700000000000}], "next": None})
                else:
                    self._send(200, {"items": [{"bucket_id": "id1", "bucket": "b1", "object_count": 2, "stored_bytes": 4096, "as_of_ms": 1700000000000}], "next": "p2"})
            else:
                self._send(404, {"error": "not_found"})

        def do_HEAD(self) -> None:
            st.object_calls.append("HEAD")
            if not self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256 "):
                self._send(403, b"")
            else:
                self._send(st.head_status or (200 if self.path in st.objects else 404), b"")

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            payload = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            auth = self.headers.get("Authorization", "")
            # S3 object paths require SigV4 (never Bearer); bucket creation takes Bearer.
            if parsed.path.count("/") >= 2:
                # The Worker also refuses a Content-Type or If-None-Match that is not signed.
                signed_headers = _parse_sigv4_signed_headers(auth)
                if (
                    signed_headers is None
                    or ("Content-Type" in self.headers and "content-type" not in signed_headers)
                    or ("If-None-Match" in self.headers and "if-none-match" not in signed_headers)
                ):
                    self._send(403, "<Error><Code>AccessDenied</Code></Error>")
                    return
                if parsed.path.startswith("/over-quota/"):
                    self._send(403, "<Error><Code>StorageQuotaExceeded</Code></Error>")
                    return
                if self.headers.get("If-None-Match") == "*" and parsed.path in st.objects:
                    self._send(412, "<Error><Code>PreconditionFailed</Code></Error>")
                    return
                st.object_calls.append("PUT")
                st.objects[parsed.path] = payload
                etag = '"etag-' + secrets.token_hex(4) + '"'
                if self.headers.get("x-kofra-timing") == "1":
                    self._send(200, b"", {"ETag": etag, "Server-Timing": "auth;dur=1.2, blob;dur=8.4, commit;dur=3.1, total;dur=12.7", "server-timing": "entry;dur=13"})
                else:
                    self._send(200, b"", {"ETag": etag})
            else:
                if not auth.startswith("Bearer "):
                    self._send(403, "<Error><Code>AccessDenied</Code></Error>")
                    return
                self._send(200, b"")

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            auth = self.headers.get("Authorization", "")
            if parsed.path.startswith("/_admin/keys/"):
                akid = parsed.path.split("/")[3]
                st.keys.pop(akid, None)
                self._send(204, b"")
            elif parsed.path.count("/") >= 2:
                if not auth.startswith("AWS4-HMAC-SHA256 "):
                    self._send(403, "<Error><Code>AccessDenied</Code></Error>")
                    return
                st.object_calls.append("DELETE")
                st.objects.pop(parsed.path, None)
                self._send(204, b"")
            else:
                if not auth.startswith("Bearer "):
                    self._send(403, "<Error><Code>AccessDenied</Code></Error>")
                    return
                self._send(204, b"")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path.endswith("/analytics_engine/sql"):
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                self._send(200, {"data": st.analytics_rows})
                return
            body = self._read_json()
            if parsed.path == "/_admin/pack-plans":
                st.pack_calls += 1
                if st.pack_fail_second and st.pack_calls == 2:
                    self._send(500, {"error": "transient_pack_failure"})
                    return
                self._send(200, {"looked": 10, "packed": 10, "end": st.pack_calls >= 2})
            elif parsed.path == "/_admin/usage/recount":
                st.recount_calls += 1
                if st.recount_calls >= 2:
                    st.seeded = True
                self._send(200, {"started": True, "rows": 100, "finished": st.recount_calls >= 2})
            elif parsed.path == "/_admin/usage/off":
                st.seeded = False
                self._send(200, {"counters": "off"})
            elif parsed.path == "/_admin/keys":
                if st.fail_ro_mint and body.get("perm") == "ro":
                    self._send(500, {"error": "ro_mint_failed"})
                    return
                akid = f"AKVLprobe{st.next_key:03d}"
                st.next_key += 1
                st.keys[akid] = {"access_key_id": akid, "kind": "s3", "grants": [{"bucket": b, "perm": body["perm"]} for b in body["buckets"]]}
                self._send(201, {"access_key_id": akid, "secret": st.minted_secret, "perm": body["perm"]})
            elif parsed.path == "/_admin/replan":
                act = body["action"]
                rows = []
                for e in body["extents"]:
                    if act == "inspect":
                        rows.append({"extent": e["extent"], "outcome": st.replan_outcome, "stage": "release", "plan_rev": e["plan_rev"] + 1, "step": st.replan_step, "live_at": 1700000123456})
                    elif act == "arm":
                        rows.append({"extent": e["extent"], "outcome": "armed"})
                    elif act == "undo":
                        rows.append({"extent": e["extent"], "outcome": "undone"})
                self._send(200, {"action": act, "rows": rows})
            elif parsed.path.startswith("/_admin/drill/"):
                st.drill_calls += 1
                r_param = qs.get("range", ["0-99"])[0]
                first, last = (int(x) for x in r_param.split("-"))
                base = {
                    "source": "nntp",
                    "extents": 1,
                    "generation": "g_1",
                    "size": 100,
                    "range": {"first": first, "last": last},
                    "plaintext_sha256": "a" * 64,
                    "running": {"bytes": last + 1},
                    "state": "tok-1",
                    "match": True,
                    "rebuilt": 0,
                }
                if st.drill_mode == "rebuilt":
                    base["rebuilt"] = 2
                elif st.drill_mode == "mismatch":
                    base["match"] = False
                elif st.drill_mode == "mismatch_then_match":
                    if st.drill_calls == 1:
                        base["match"] = False
                elif st.drill_mode == "overwritten":
                    base["generation"] = "g_other"
                    base["match"] = False
                self._send(200, base)
            else:
                self._send(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class Group2OpsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.tok = _write_0600(self.tmp / "admin.tok", "b" * 40)
        self.pg_env = _write_0600(self.tmp / "pg.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
        self.state = Group2StandIn()
        self.srv, self.url = _start_server(self.state)
        self.db_file = self.tmp / "fake_db.json"
        self.db_file.write_text(
            json.dumps(
                {
                    "open_uploads": ["up_1"],
                    "gate_holders": [["p1", "do-gate:permits:account.p1:0", "4"]],
                    "invalid_indexes": ["extents_scrub_watch"],
                    "marked_intents": ["x_def_1"],
                    "stat_overdue": 10,
                }
            ),
            encoding="utf-8",
        )
        self.fake_psql = self._make_fake_psql()

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.td.cleanup()

    def _make_fake_psql(self) -> Path:
        p = self.tmp / "fake_psql.py"
        p.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            f"dbf = pathlib.Path({str(self.db_file)!r})\n"
            "db = json.loads(dbf.read_text())\n"
            "sql = sys.argv[-1]\n"
            "if 'json_agg' in sql and 'FROM scrub_state' in sql:\n"
            "    print(json.dumps([{'runs': 288, 'checked': 1000, 'ok': 999, 'suspect': 0, 'repaired': 0, 'unrecoverable': 0, 'stalled': 0, 'incidents': 0}]))\n"
            "elif 'json_agg' in sql and 'stat_overdue' in sql:\n"
            "    print(json.dumps([{'stat_overdue': db['stat_overdue'], 'full_overdue': 0, 'oldest_due_at': 1700000000000, 'stat_next_day': 5, 'full_next_day': 0}]))\n"
            "elif 'json_agg' in sql and 'losses_due' in sql:\n"
            "    print(json.dumps([{'losses_due': 0, 'oldest_due_at': None, 'oldest_loss_at': None}]))\n"
            "elif 'json_agg' in sql and 'FROM generation_extents' in sql:\n"
            "    print(json.dumps([{'extent': 'x_1', 'bucket': 'b1', 'key': 'k1', 'generation': 'g_1', 'size': 100, 'seq': 0, 'is_current': True, 'first': 0, 'last': 99, 'plain_sha256': 'a'*64}]))\n"
            "elif 'json_agg' in sql and 'FROM outbox o JOIN extents e' in sql:\n"
            "    print(json.dumps([{'extent': 'x_1', 'generation': 'g_1', 'stage': 'release', 'next_at': 1700999000000, 'safety_state': 'held', 'scrub_result': 'repairing', 'released_at': None, 'plan_rev': 2, 'plan_sha256': 'p'*64, 'parity_sha256': None, 'cipher_sha256': 'c'*64}]))\n"
            "elif 'json_agg' in sql and 'FROM outbox WHERE extent_id' in sql:\n"
            "    print(json.dumps([{'extent_id': 'x_1', 'generation_id': 'g_1', 'stage': 'post', 'next_at': 1700000000000, 'sent_at': None, 'lease_until': None}]))\n"
            "elif 'json_agg' in sql and 'FROM key_floors' in sql:\n"
            "    print(json.dumps(db.get('marked_keys', [])))\n"
            "elif 'FROM bucket_versioning' in sql:\n"
            "    print('0')\n"
            "elif 'FROM restore_state' in sql:\n"
            "    print('complete\\t1600000000000')\n"
            "elif 'FROM scan_cursors' in sql:\n"
            "    print('scrub-sample:alpha\\t{\"week\":1}')\n"
            "elif \"FROM uploads WHERE state = 'open'\" in sql:\n"
            "    for u in db['open_uploads']: print(u)\n"
            "elif \"UPDATE uploads SET state = 'aborted'\" in sql:\n"
            "    if db.get('fail_upload') and db['fail_upload'] in sql: sys.exit(1)\n"
            "    db['open_uploads'] = [u for u in db['open_uploads'] if f\"'{u}'\" not in sql]\n"
            "    dbf.write_text(json.dumps(db))\n"
            "elif 'FROM articles' in sql:\n"
            "    print('0')\n"
            "elif 'FROM write_intents WHERE generation_id IS NULL' in sql:\n"
            "    for eid in db['marked_intents']: print(f'{eid}\\tw_1')\n"
            "elif \"UPDATE write_intents SET state = 'kept'\" in sql:\n"
            "    if db.get('fail_intent') and db['fail_intent'] in sql: sys.exit(1)\n"
            "    db['marked_intents'] = [e for e in db['marked_intents'] if f\"'{e}'\" not in sql]\n"
            "    dbf.write_text(json.dumps(db))\n"
            "elif \"AND state <> 'kept'\" in sql:\n"
            "    print(str(sum(1 for e in db['marked_intents'] if f\"'{e}'\" in sql)))\n"
            "elif 'FROM tenants t' in sql:\n"
            "    if 'ub.kind = 1' not in sql: sys.exit(1)\n"
            "    print('t_1\\tref1\\t1700000000000\\t5\\t1024')\n"
            "elif 'FROM provider_permits' in sql:\n"
            "    for row in db['gate_holders']: print('\\t'.join(row))\n"
            "elif 'UPDATE provider_permits SET holder = NULL' in sql:\n"
            "    db['gate_holders'] = []\n"
            "    dbf.write_text(json.dumps(db))\n"
            "elif 'FROM pg_index WHERE NOT indisvalid' in sql:\n"
            "    for idx in db['invalid_indexes']: print(idx)\n"
            "elif 'DROP INDEX CONCURRENTLY IF EXISTS' in sql:\n"
            "    if db.get('fail_index') and db['fail_index'] in sql: sys.exit(1)\n"
            "    db['invalid_indexes'] = [i for i in db['invalid_indexes'] if i not in sql]\n"
            "    dbf.write_text(json.dumps(db))\n"
            "elif 'min(next_at)' in sql:\n"
            "    print('1700500000000')\n"
            "elif \"o.stage = 'post' AND e.plan_rev > 1\" in sql:\n"
            "    print('0')\n",
            encoding="utf-8",
        )
        os.chmod(p, 0o755)
        return p

    def test_storage_commands(self) -> None:
        # gc-preflight happy path + 409 blocked refusal.
        rc, rep = _run_cli(
            "ops_storage.py",
            ["gc-preflight", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--bucket-versioning", "off", "--now-ms", "1700000000000"],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["pages"], 2)
        self.state.gc_blocked = True
        rc, _ = _run_cli("ops_storage.py", ["gc-preflight", "--base-url", self.url, "--token-file", str(self.tok), "--bucket-versioning", "off"])
        self.assertEqual(rc, 2)

        # orphan-check + abort-stale-uploads (refused outside maintenance, works in maintenance).
        rc, _ = _run_cli("ops_storage.py", ["orphan-check", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--now-ms", "1700000000000"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--gc-orphans", "off"])
        self.assertEqual(rc, 2)
        self.state.status["maintenance"] = "restore"
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--gc-orphans", "off", "--dry-run"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--gc-orphans", "off"])
        self.assertEqual(rc, 0)
        self.state.status["maintenance"] = "off"

        # pack-plans + intent-sweep-check + quota-preflight + client & feature checks.
        rc, rep = _run_cli("ops_storage.py", ["pack-plans", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["calls"], 2)

        recs = self.tmp / "recs.json"
        recs.write_text(json.dumps(["x_def_1"]), encoding="utf-8")
        rc, _ = _run_cli("ops_storage.py", ["intent-sweep-check", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
        self.assertEqual(rc, 0)

        rc, rep = _run_cli("ops_storage.py", ["quota-preflight", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["recommended_TENANT_QUOTAS"], "on")
        rc, rep = _run_cli("ops_storage.py", ["quota-preflight", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--storage-limit-bytes", "512", "--allow-cutoff"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["recommended_TENANT_QUOTAS"], "from:1700000000001")

        aws_cfg = self.tmp / "aws_config"
        aws_cfg.write_text("[default]\ns3 =\n  multipart_threshold = 16MB\n  multipart_chunksize = 16MB\n  max_concurrent_requests = 16\n  preferred_transfer_client = classic\n", encoding="utf-8")
        rc, _ = _run_cli("ops_storage.py", ["check-client-config", "--aws-config", str(aws_cfg), "--inflight-budget-bytes", "50331648", "--get-fanout-bytes", "1073741824"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_storage.py", ["check-client-config", "--inflight-budget-bytes", "1000"])
        self.assertEqual(rc, 2)

        rc, _ = _run_cli("ops_storage.py", ["feature-switch-check", "--feature", "BUCKET_VERSIONING", "--catalog-backend", "pg", "--gc-mode", "full", "--applied-stage", "0014", "--applied-stage", "0015", "--applied-stage", "0016"])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_storage.py", ["feature-switch-check", "--feature", "BUCKET_VERSIONING", "--catalog-backend", "pg", "--gc-mode", "off", "--applied-stage", "0014", "--applied-stage", "0015", "--applied-stage", "0016"])
        self.assertEqual(rc, 0)

    def test_permit_gate_commands(self) -> None:
        rc, rep = _run_cli("ops_permits.py", ["status", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--base-url", self.url, "--token-file", str(self.tok)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(rep["actions"][0]["data"]["gate_holders"]), 1)

        # Sharding change refused while do-gate rows remain.
        rc, _ = _run_cli("ops_permits.py", ["switch-mode", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--target-mode", "d1", "--traffic-split-percent", "100", "--has-permit-gate-binding", "--changing-sharding"])
        self.assertEqual(rc, 2)

        # clear-stranded refuses under 125 s, succeeds at >=125 s with confirmation.
        rc, _ = _run_cli("ops_permits.py", ["clear-stranded", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--confirm-zero-do-workers", "--elapsed-secs", "120"])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_permits.py", ["clear-stranded", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--confirm-zero-do-workers", "--elapsed-secs", "125"])
        self.assertEqual(rc, 0)

    def test_scrub_hold_fence_vl015_and_replan_proof_rules(self) -> None:
        # Watch + flow diff.
        snap1 = self.tmp / "snap1.json"
        rc, _ = _run_cli("ops_scrub.py", ["watch", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--backbone", "alpha", "--now-ms", "1700000000000", "--out-snapshot", str(snap1)])
        self.assertEqual(rc, 0)
        db = json.loads(self.db_file.read_text(encoding="utf-8"))
        db["stat_overdue"] = 4
        self.db_file.write_text(json.dumps(db), encoding="utf-8")
        logf = self.tmp / "scrub.log"
        # Real Rust Debug format emitted by scrub.rs: {"backbone": [stat, full]}.
        logf.write_text('scrub: checked=10 ended=done due_answered_by_backbone={"alpha": [12, 0]}\n', encoding="utf-8")
        rc, rep = _run_cli("ops_scrub.py", ["watch", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--backbone", "alpha", "--now-ms", "1700003600000", "--prev-snapshot", str(snap1), "--log-file", str(logf)])
        self.assertEqual(rc, 0)
        self.assertTrue(rep["actions"][0]["data"]["flows"]["alpha:stat"]["shrinking"])
        self.assertEqual(rep["actions"][0]["data"]["flows"]["alpha:stat"]["came_due"], 6)

        prev = json.loads(snap1.read_text(encoding="utf-8"))
        for state in ("bad", {**prev["state"], "incidents": "bad"}):
            with self.subTest(state=state):
                snap1.write_text(json.dumps({**prev, "state": state}), encoding="utf-8")
                rc, rep = _run_cli("ops_scrub.py", ["watch", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--backbone", "alpha", "--prev-snapshot", str(snap1)])
                self.assertEqual(rc, 2, rep)
                self.assertIn("previous snapshot", rep["error"])

        # hold-status verifies hold AND refuses ending hold due to #570!
        ver_f = self.tmp / "ver.json"
        ver_f.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused", "SCRUB_REPAIRS_PER_RUN": "0"}}), encoding="utf-8")
        rc, _ = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(ver_f), "--elapsed-since-deploy-secs", "1000", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--now-ms", "1700000000000"])
        self.assertEqual(rc, 0)
        rc, rep = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(ver_f), "--elapsed-since-deploy-secs", "1000", "--check-end-hold"])
        self.assertEqual(rc, 2)
        self.assertIn("#570", rep["error"])
        no_versions = self.tmp / "no_versions.json"
        no_versions.write_text("[]", encoding="utf-8")
        rc, rep = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(no_versions), "--elapsed-since-deploy-secs", "1000"])
        self.assertEqual(rc, 2)
        self.assertEqual(rep["error"], "versions_loaded: versions=0")

        # Durability fence + VL015 invalid index drop.
        rc, _ = _run_cli("ops_scrub.py", ["fence-check", "--step", "2", "--serving-version-json", str(ver_f), "--elapsed-secs", "960"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_scrub.py", ["invalid-indexes", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)

        # Replan batch: inspect, arm, prove-uses (proven / rebuilt=STOP no undo / overwritten=STOP no undo / mismatch=2 attempts -> confirmed_mismatch without auto-undo), prove-full, undo, rollback-precheck.
        targets_f = self.tmp / "targets.json"
        targets_f.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]), encoding="utf-8")
        base_args = ["--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--targets-json", str(targets_f), "--serving-version-json", str(ver_f), "--retry-delay-s", "0"]
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "arm", *base_args])
        self.assertEqual(rc, 0)

        self.state.replan_outcome = "replaced"
        self.state.drill_mode = "proven"
        rc, rep = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-uses", *base_args])
        self.assertEqual(rc, 0)
        self.assertTrue(rep["actions"][0]["data"]["all_proven"])

        self.state.drill_mode = "rebuilt"
        rc, rep = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-uses", *base_args])
        self.assertEqual(rc, 1)
        self.assertFalse(rep["actions"][0]["data"]["uses"][0]["undo_authorized"])

        self.state.drill_mode = "overwritten"
        rc, rep = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-uses", *base_args])
        self.assertEqual(rc, 1)
        self.assertFalse(rep["actions"][0]["data"]["uses"][0]["undo_authorized"])

        self.state.drill_mode = "mismatch"
        rc, rep = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-uses", *base_args])
        self.assertEqual(rc, 1)
        u_mm = cast(dict[str, object], cast(list[dict[str, object]], cast(dict[str, object], cast(list[dict[str, object]], cast(dict[str, object], rep)["actions"])[0]["data"])["uses"])[0])
        self.assertEqual((u_mm["verdict"], u_mm["attempts"], u_mm["mismatches"], u_mm["undo_authorized"]), ("confirmed_mismatch", 2, 2, False))
        self.assertEqual(rep["actions"][0]["data"]["undo_targets"], [])
        self.assertNotIn("--action undo", json.dumps(rep))

        self.state.drill_mode = "proven"
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-full", *base_args])
        self.assertEqual(rc, 0)
        # Undo MUST refuse if targets_json omits explicit live_at.
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "undo", *base_args])
        self.assertEqual(rc, 2)
        undo_targets = self.tmp / "undo_targets.json"
        undo_targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64, "live_at": 1700000123456}]), encoding="utf-8")
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "undo", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--targets-json", str(undo_targets), "--retry-delay-s", "0"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "rollback-precheck", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--scrub-replan", "off", "--scrub-replan-recovery", "0", "--elapsed-secs", "900"])
        self.assertEqual(rc, 0)

    def test_observe_usage_analytics_wasm_cx_and_recovery_site(self) -> None:
        s3_creds = _write_0600(self.tmp / "s3.env", f"ACCESS_KEY_ID=AKVLtest01\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
        rc, _ = _run_cli("ops_observe.py", ["usage-off", "--base-url", self.url, "--token-file", str(self.tok)])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_observe.py", ["usage-recount", "--base-url", self.url, "--token-file", str(self.tok)])
        self.assertEqual(rc, 0)

        rc, rep = _run_cli("ops_observe.py", ["analytics", "--query", "r2-per-req", "--cf-api-base", self.url, "--cf-account-id", "acct1", "--cf-token-file", str(self.tok)])
        self.assertEqual(rc, 0)
        rc, rep = _run_cli("ops_observe.py", ["analytics", "--query", "r2-per-tb", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("CASE WHEN index1 = 'get.r2.v1'", rep["actions"][0]["data"]["sql"])
        rc, _ = _run_cli("ops_observe.py", ["analytics", "--query", "5xx", "--dry-run"])
        self.assertEqual(rc, 0)

        rc, rep = _run_cli("ops_observe.py", ["request-lookup", "--request-id", "8f1234abcd-IAD", "--bucket", "my-bucket"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["requestId"], "8f1234abcd")
        self.assertFalse(rep["actions"][0]["data"]["wrangler_observability_logs_enabled"])

        rc, rep = _run_cli("ops_observe.py", ["put-timing", "--base-url", self.url, "--object-path", "/probe/t1", "--s3-creds-file", str(s3_creds)])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["hops"], {"auth": 1.2, "blob": 8.4, "commit": 3.1, "total": 12.7, "entry": 13.0})
        self.assertNotIn(self.state.sigv4_seed, json.dumps(rep))

        wasm_path = self.tmp / "unstripped.wasm"
        wasm_path.write_bytes(_build_named_wasm({42: "velmora_bridge::service::get::serve_cold"}))
        rc, rep = _run_cli("ops_observe.py", ["symbolicate-wasm", "--wasm", str(wasm_path), "--frame", "wasm-function[42]:0x123"])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["symbol"], "velmora_bridge::service::get::serve_cold")

        ro_out = self.tmp / "cx_ro.env"
        rc, rep = _run_cli("ops_observe.py", ["cx-probe-setup", "--base-url", self.url, "--token-file", str(self.tok), "--out-file", str(ro_out)])
        self.assertEqual(rc, 0)
        self.assertIn(f"VELMORA_CX_PROBE_SECRET={self.state.minted_secret}\n", ro_out.read_text(encoding="utf-8"))
        self.assertNotIn(self.state.minted_secret, json.dumps(rep))
        ro_id = rep["actions"][-1]["data"]["ro_key_id"]
        rc, _ = _run_cli("ops_observe.py", ["cx-probe-teardown", "--base-url", self.url, "--token-file", str(self.tok), "--ro-key-id", ro_id])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_observe.py", ["cx-probe-teardown", "--base-url", self.url, "--token-file", str(self.tok), "--ro-key-id", ro_id, "--workflow-disabled"])
        self.assertEqual(rc, 0)

        ledger_f = self.tmp / "ledger.json"
        ledger_f.write_text(
            json.dumps({"b1": {"object_count": 2, "stored_bytes": 4096}, "b2": {"object_count": 1, "stored_bytes": 1024}}),
            encoding="utf-8",
        )
        rc, _ = _run_cli("ops_observe.py", ["recovery-site-storage", "--mgmt-base-url", self.url, "--mgmt-token-file", str(self.tok), "--admin-base-url", self.url, "--admin-token-file", str(self.tok), "--tenant", "t_1111111111111111", "--ledger-json", str(ledger_f), "--over-quota-put-url", f"{self.url}/over-quota/key", "--s3-creds-file", str(s3_creds)])
        self.assertEqual(rc, 0)

        over_quota = ["--over-quota-put-url", f"{self.url}/customer/kept", "--s3-creds-file", str(s3_creds)]
        self.state.objects["/customer/kept"] = b"customer bytes"
        rc, rep = _run_cli("ops_observe.py", ["recovery-site-storage", "--mgmt-base-url", self.url, "--mgmt-token-file", str(self.tok), "--admin-base-url", self.url, "--admin-token-file", str(self.tok), "--tenant", "t_1111111111111111", "--ledger-json", str(ledger_f), *over_quota])
        self.assertEqual(rc, 2)
        self.assertIn("an object is already there", rep["error"])
        self.assertEqual(self.state.objects["/customer/kept"], b"customer bytes")

        rc, _ = _run_cli("ops_observe.py", ["recovery-site-refused-post", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--extent-id", "x_1"])
        self.assertEqual(rc, 0)

        rc, _ = _run_cli("ops_observe.py", ["local-ci-omitted", "--psql-bin", str(self.fake_psql), "--cargo-bin", str(self.fake_psql), "--dry-run"])
        self.assertEqual(rc, 0)

    def test_release_review(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]
        with self.subTest("arm needs proof of the hold"):
            targets = self.tmp / "t.json"
            targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]), encoding="utf-8")
            rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(targets)])
            self.assertEqual(rc, 2)
        with self.subTest("a logged incident is not healthy"):
            log = self.tmp / "l.log"
            log.write_text('scrub-incident ["alpha"]\nscrub: checked=10 ended=stopped\n', encoding="utf-8")
            rc, _ = _run_cli("ops_scrub.py", ["watch", *pg, "--backbone", "alpha", "--log-file", str(log)])
            self.assertEqual(rc, 2)
        with self.subTest("prove-uses reports mismatch-then-match"):
            targets = self.tmp / "t_mm.json"
            targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]), encoding="utf-8")
            self.state.replan_outcome = "replaced"
            self.state.drill_calls = 0
            self.state.drill_mode = "mismatch_then_match"
            rc, rep = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-uses", *base, *pg, "--targets-json", str(targets), "--retry-delay-s", "0"])
            self.assertEqual(rc, 0)
            verdict = rep["actions"][0]["data"]
            self.assertTrue(verdict["all_proven"])
            self.assertEqual(verdict["transient_mismatches"], ["x_1"])
            self.assertTrue(verdict["uses"][0]["transient_mismatch"])
            self.assertEqual(verdict["uses"][0]["mismatches"], 1)
            self.assertIn("warning", verdict["uses"][0])
        with self.subTest("recovery-site-refused-post enforces next_at boundary on both sides"):
            rc_future, rep_future = _run_cli("ops_observe.py", ["recovery-site-refused-post", *base, *pg, "--extent-id", "x_1", "--now-ms", "1699999999999"])
            self.assertEqual(rc_future, 2)
            self.assertIn("stalled_post_row_matched", rep_future["error"])
            rc_due, _ = _run_cli("ops_observe.py", ["recovery-site-refused-post", *base, *pg, "--extent-id", "x_1", "--now-ms", "1700000000000"])
            self.assertEqual(rc_due, 0)
        with self.subTest("--verify-after passes once the extent is done"):
            p = self.fake_psql
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "'stage': 'post', 'next_at': 1700000000000, 'sent_at': None",
                    "'stage': 'done', 'next_at': 1700000000000, 'sent_at': None",
                ),
                encoding="utf-8",
            )
            rc, rep = _run_cli("ops_observe.py", ["recovery-site-refused-post", *base, *pg, "--extent-id", "x_1", "--verify-after"])
            self.assertEqual(rc, 0, rep.get("error"))
        with self.subTest("orphan-check detects marked keys with U+0085 and U+2028 and fails on malformed rows"):
            db = json.loads(self.db_file.read_text(encoding="utf-8"))
            db["marked_keys"] = [{"bucket": "b1", "key": "a\u0085b", "floor_id": "f1"}, {"bucket": "b1", "key": "c\u2028d", "floor_id": "f2"}]
            self.db_file.write_text(json.dumps(db), encoding="utf-8")
            rc, rep = _run_cli("ops_storage.py", ["orphan-check", *pg, "--now-ms", "1700000000000"])
            self.assertEqual(rc, 2)
            self.assertIn("marked_keys=2", rep["error"])
            db["marked_keys"] = [{"bucket": "b1"}]
            self.db_file.write_text(json.dumps(db), encoding="utf-8")
            rc_bad, rep_bad = _run_cli("ops_storage.py", ["orphan-check", *pg, "--now-ms", "1700000000000"])
            self.assertEqual(rc_bad, 1)
            self.assertIn("malformed key_floors row", rep_bad["error"])
        with self.subTest("intent-sweep-check refuses unchecked deferred intents without --mark-kept-from-records"):
            rc, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off"])
            self.assertEqual(rc, 2)
        with self.subTest("partial failures preserve already-committed actions"):
            # abort-stale-uploads partial failure
            db = json.loads(self.db_file.read_text(encoding="utf-8"))
            db["open_uploads"] = ["up_1", "up_2"]
            db["fail_upload"] = "up_2"
            db["marked_intents"] = ["x_def_1", "x_def_2"]
            db["fail_intent"] = "x_def_2"
            db["invalid_indexes"] = ["extents_scrub_watch", "extents_scrub_pending"]
            db["fail_index"] = "extents_scrub_pending"
            self.db_file.write_text(json.dumps(db), encoding="utf-8")
            self.state.status["maintenance"] = "restore"
            rc_u, rep_u = _run_cli("ops_storage.py", ["abort-stale-uploads", *base, *pg, "--gc-orphans", "off"])
            self.assertEqual(rc_u, 1)
            self.assertEqual(len(rep_u["actions"]), 1)
            self.assertIn("up_1", rep_u["actions"][0]["action"])
            self.state.status["maintenance"] = "off"
            # intent-sweep-check partial failure
            recs = self.tmp / "recs2.json"
            recs.write_text(json.dumps(["x_def_1", "x_def_2"]), encoding="utf-8")
            rc_i, rep_i = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
            self.assertEqual(rc_i, 1)
            self.assertEqual(len(rep_i["actions"]), 1)
            self.assertIn("x_def_1", rep_i["actions"][0]["action"])
            # pack-plans partial failure
            self.state.pack_calls = 0
            self.state.pack_fail_second = True
            rc_p, rep_p = _run_cli("ops_storage.py", ["pack-plans", *base, *pg])
            self.state.pack_fail_second = False
            self.assertEqual(rc_p, 1)
            self.assertEqual(len(rep_p["actions"]), 1)
            # invalid-indexes partial failure
            rc_x, rep_x = _run_cli("ops_scrub.py", ["invalid-indexes", *pg])
            self.assertEqual(rc_x, 1)
            self.assertEqual(len(rep_x["actions"]), 1)
            self.assertIn("extents_scrub_watch", rep_x["actions"][0]["action"])
        with self.subTest("intent-sweep-check rejects unrecognized or malformed records file shapes"):
            recs = self.tmp / "bad_recs.json"
            for bad_body in ({"records": ["x_def_1"]}, {"error": "not found"}, {}, [{"extent_id": "x_def_1"}]):
                recs.write_text(json.dumps(bad_body), encoding="utf-8")
                rc_r, rep_r = _run_cli(
                    "ops_storage.py",
                    ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)],
                )
                self.assertEqual(rc_r, 2, f"expected refusal for {bad_body!r}")
                self.assertFalse(rep_r["ok"])
            recs.write_text("{not valid json", encoding="utf-8")
            rc_inv, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
            self.assertEqual(rc_inv, 2)
            # Valid {"extents": [...]} shape is still accepted.
            db = json.loads(self.db_file.read_text(encoding="utf-8"))
            db["marked_intents"] = ["x_def_ok"]
            db.pop("fail_intent", None)
            self.db_file.write_text(json.dumps(db), encoding="utf-8")
            recs.write_text(json.dumps({"extents": ["x_def_ok"]}), encoding="utf-8")
            rc_ok, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
            self.assertEqual(rc_ok, 0)
        with self.subTest("rollback-precheck refuses when --pg-env is omitted"):
            rc_rb, rep_rb = _run_cli("ops_scrub.py", ["replan-batch", "--action", "rollback-precheck", "--scrub-replan", "off", "--scrub-replan-recovery", "0", "--elapsed-secs", "900"])
            self.assertEqual(rc_rb, 2)
            self.assertIn("pg_env_provided", rep_rb["error"])
        with self.subTest("pack-plans preserves call records when connection drops on call 3"):
            hits: dict[str, int] = {}

            class LossyPack(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def _go(self):
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                    path = self.path.split("?")[0]
                    hits[path] = hits.get(path, 0) + 1
                    if self.command == "POST" and path.endswith("/pack-plans") and hits[path] >= 3:
                        self.close_connection = True
                        return
                    out = {"maintenance": "off", "replay_unfinished": False, "looked": 1, "packed": 1, "end": False}
                    raw = json.dumps(out).encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                do_GET = do_POST = _go

            lsrv = ThreadingHTTPServer(("127.0.0.1", 0), LossyPack)
            threading.Thread(target=lsrv.serve_forever, daemon=True).start()
            self.addCleanup(lsrv.server_close)
            self.addCleanup(lsrv.shutdown)
            lurl = f"http://127.0.0.1:{lsrv.server_address[1]}"
            p_pack = subprocess.run(
                [PYTHON, "-I", str(OPS_DIR / "ops_storage.py"), "pack-plans", "--base-url", lurl, "--token-file", str(self.tok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_pack.returncode, 1)
            self.assertEqual(p_pack.stderr, "")
            self.assertIn("(call 2)", p_pack.stdout)
        with self.subTest("cx-probe-setup preflights out-file dir, records partial steps, and handles post-mint write failure"):
            before_keys = set(self.state.keys)
            p_miss = subprocess.run(
                [PYTHON, "-I", str(OPS_DIR / "ops_observe.py"), "cx-probe-setup", *base, "--out-file", str(self.tmp / "missing" / "x")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_miss.returncode, 2)
            self.assertEqual(p_miss.stderr, "")
            self.assertEqual(set(self.state.keys), before_keys)
            # Existing --out-file is refused before creating keys unless --overwrite is supplied.
            existing_cx = _write_0600(self.tmp / "existing_cx.env", "VELMORA_CX_PROBE_KEY_ID=old\n")
            rc_ex, rep_ex = _run_cli("ops_observe.py", ["cx-probe-setup", *base, "--out-file", str(existing_cx)])
            self.assertEqual(rc_ex, 2)
            self.assertIn("--overwrite", rep_ex["error"])
            self.assertEqual(existing_cx.read_text(encoding="utf-8"), "VELMORA_CX_PROBE_KEY_ID=old\n")
            self.assertEqual(set(self.state.keys), before_keys)
            rc_ow, rep_ow = _run_cli("ops_observe.py", ["cx-probe-setup", *base, "--out-file", str(existing_cx), "--overwrite"])
            self.assertEqual(rc_ow, 0)
            self.assertIn("VELMORA_CX_PROBE_SECRET=", existing_cx.read_text(encoding="utf-8"))
            self.state.keys.pop(rep_ow["actions"][-1]["data"]["ro_key_id"], None)
            # Second mint failure preserves earlier bucket, temp rw mint, fixture put, and temp rw delete actions.
            self.state.fail_ro_mint = True
            try:
                rc_m2, rep_m2 = _run_cli("ops_observe.py", ["cx-probe-setup", *base, "--out-file", str(self.tmp / "cx_fail2.env")])
            finally:
                self.state.fail_ro_mint = False
            self.assertEqual(rc_m2, 1)
            act_names = [a["action"] for a in rep_m2["actions"]]
            self.assertIn("PUT /velmora-cx-probe", act_names)
            self.assertIn("PUT /velmora-cx-probe/fixture.txt", act_names)
            self.assertTrue(any(n.startswith("DELETE /_admin/keys/") for n in act_names))
            # Post-mint write_private_file failure auto-revokes ro key with zero secret leak.
            buf_cx = io.StringIO()
            with mock.patch.object(ops_observe, "write_private_file", side_effect=OSError(errno.ENOSPC, "No space left on device")):
                with mock.patch.object(sys, "stdout", buf_cx):
                    rc_cx = ops_observe.main(["cx-probe-setup", *base, "--out-file", str(self.tmp / "cx_enospc.env")])
            json.loads(buf_cx.getvalue())
            self.assertEqual(rc_cx, 1)
            self.assertNotIn(self.state.minted_secret, buf_cx.getvalue())
            self.assertEqual(set(self.state.keys), before_keys)
        with self.subTest("cx-probe-setup never recommends revoking concurrent keys on lost or failed mint"):
            def _start_concurrent_cx(fail_nth: int, fail_status: int | None, concurrent_key: dict):
                cx_keys: list[dict] = []
                post_n = {"n": 0}
                mint_sec = secrets.token_hex(20)

                class ConcurrentH(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:
                        pass

                    def _send(self, code: int, body: dict | bytes):
                        raw = json.dumps(body).encode() if isinstance(body, dict) else body
                        self.send_response(code)
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

                    def do_GET(self):
                        path = self.path.split("?")[0]
                        if path == "/_admin/keys":
                            self._send(200, {"keys": cx_keys, "next": None})
                        else:
                            self._send(200, {"maintenance": "off", "replay_unfinished": False})

                    def do_PUT(self):
                        n = int(self.headers.get("Content-Length") or 0)
                        if n:
                            self.rfile.read(n)
                        self._send(200, b"")

                    def do_DELETE(self):
                        path = self.path.split("?")[0]
                        if path.startswith("/_admin/keys/"):
                            kid = path.split("/")[3]
                            cx_keys[:] = [k for k in cx_keys if k["access_key_id"] != kid]
                        self._send(204, b"")

                    def do_POST(self):
                        n = int(self.headers.get("Content-Length") or 0)
                        raw_body = self.rfile.read(n) if n else b""
                        path = self.path.split("?")[0]
                        if path == "/_admin/keys":
                            post_n["n"] += 1
                            if post_n["n"] == fail_nth:
                                cx_keys.append(dict(concurrent_key))
                                if fail_status is not None:
                                    self._send(fail_status, {"error": "InternalError"})
                                    return
                                self.close_connection = True
                                return
                            body = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                            akid = f"AKVLtmp{post_n['n']:03d}"
                            cx_keys.append(
                                {
                                    "access_key_id": akid,
                                    "kind": "s3",
                                    "status": "active",
                                    "created_at": 1,
                                    "grants": [{"bucket": b, "perm": body["perm"]} for b in body["buckets"]],
                                }
                            )
                            self._send(201, {"access_key_id": akid, "secret": mint_sec, "perm": body["perm"]})
                            return
                        self._send(404, {"error": "not_found"})

                s = ThreadingHTTPServer(("127.0.0.1", 0), ConcurrentH)
                threading.Thread(target=s.serve_forever, daemon=True).start()
                return s, f"http://127.0.0.1:{s.server_address[1]}"

            for case_name, nth, f_status, ckey, exp_match in (
                (
                    "ro_drop_different_grants",
                    2,
                    None,
                    {"access_key_id": "AKVLother01", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "other-bucket", "perm": "rw"}]},
                    False,
                ),
                (
                    "ro_drop_identical_grants",
                    2,
                    None,
                    {"access_key_id": "AKVLidentro", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "velmora-cx-probe", "perm": "ro"}]},
                    True,
                ),
                (
                    "rw_drop_identical_grants",
                    1,
                    None,
                    {"access_key_id": "AKVLidentrw", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "velmora-cx-probe", "perm": "rw"}]},
                    True,
                ),
                (
                    "ro_500_identical_grants",
                    2,
                    500,
                    {"access_key_id": "AKVL500ro", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "velmora-cx-probe", "perm": "ro"}]},
                    True,
                ),
            ):
                csrv, curl = _start_concurrent_cx(nth, f_status, ckey)
                self.addCleanup(csrv.server_close)
                self.addCleanup(csrv.shutdown)
                p_cx = subprocess.run(
                    [PYTHON, "-I", str(OPS_DIR / "ops_observe.py"), "cx-probe-setup", "--base-url", curl, "--token-file", str(self.tok), "--out-file", str(self.tmp / f"{case_name}.env")],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_cx.returncode, 1, case_name)
                self.assertEqual(p_cx.stderr, "", case_name)
                rep_c = json.loads(p_cx.stdout)
                cid = ckey["access_key_id"]
                self.assertFalse(rep_c["rollback"]["automated"], case_name)
                self.assertNotIn("cx-probe-teardown", rep_c["rollback"]["command"], case_name)
                self.assertNotIn("revoke-key", rep_c["rollback"]["command"], case_name)
                self.assertNotIn(cid, rep_c["rollback"]["command"], case_name)
                self.assertNotIn("revoke using rollback", rep_c["error"].lower(), case_name)
                self.assertNotIn("revoke manually", rep_c["error"].lower(), case_name)
                self.assertIn(cid, rep_c["error"], case_name)
                last_act = rep_c["actions"][-1]["data"]
                self.assertFalse(last_act["provenance_confirmed"], case_name)
                self.assertEqual(last_act["unconfirmed_candidate_keys"][0]["access_key_id"], cid, case_name)
                self.assertEqual(last_act["unconfirmed_candidate_keys"][0]["grants_match_request"], exp_match, case_name)
                if nth == 2:
                    names = [a["action"] for a in rep_c["actions"]]
                    self.assertIn("PUT /velmora-cx-probe", names, case_name)
                    self.assertIn("PUT /velmora-cx-probe/fixture.txt", names, case_name)

    def test_malformed_and_non_object_replies_return_structured_reports(self) -> None:
        def _start_custom(handler_fn):
            class CustomH(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def _dispatch(self) -> None:
                    n = int(self.headers.get("Content-Length") or 0)
                    raw_in = self.rfile.read(n) if n else b""
                    parsed = urllib.parse.urlsplit(self.path)
                    status, payload = handler_fn(self.command, parsed.path, parsed.query, raw_in)
                    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                do_GET = do_POST = _dispatch

            srv = ThreadingHTTPServer(("127.0.0.1", 0), CustomH)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            return f"http://127.0.0.1:{srv.server_port}"

        def _run_raw(script: str, args: list[str]) -> tuple[subprocess.CompletedProcess[str], dict]:
            proc = subprocess.run(
                [PYTHON, "-I", str(OPS_DIR / script), *args],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.stderr, "", f"{script} {args}")
            return proc, json.loads(proc.stdout)

        # 1. pack-plans: after 2 good calls, 3rd malformed/bool/non-object response fails cleanly and preserves calls 1..2.
        for label, bad_third in (
            ("looked_null", {"looked": None, "packed": 0, "end": False}),
            ("looked_bool", {"looked": True, "packed": 0, "end": False}),
            ("packed_bool", {"looked": 1, "packed": False, "end": False}),
            ("end_str", {"looked": 1, "packed": 1, "end": "true"}),
            ("missing_end", {"looked": 1, "packed": 1}),
            ("non_object", [1]),
        ):
            pack_n = {"n": 0}

            def _pack_h(method: str, path: str, _qs: str, _body: bytes, *, bad=bad_third, counter=pack_n):
                if path == "/_admin/status":
                    return 200, {"maintenance": "off", "replay_unfinished": False}
                if method == "POST" and path == "/_admin/pack-plans":
                    counter["n"] += 1
                    if counter["n"] <= 2:
                        return 200, {"looked": 10, "packed": 4, "end": False}
                    return 200, bad
                return 404, {"error": "not_found"}

            u = _start_custom(_pack_h)
            proc, rep = _run_raw("ops_storage.py", ["pack-plans", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(proc.returncode, 1, label)
            self.assertFalse(rep["ok"], label)
            self.assertEqual(len(rep["actions"]), 2, label)
            self.assertIn("(call 1)", rep["actions"][0]["action"], label)
            self.assertIn("(call 2)", rep["actions"][1]["action"], label)

        # 2. gc-preflight: non-object, bool counts, null arrays, and non-string cursor fail cleanly.
        for label, bad_gc in (
            ("gc_non_object", [1]),
            ("gc_scanned_bool", {"scanned": True, "candidates": [], "held": [], "next": None}),
            ("gc_scanned_null", {"scanned": None, "candidates": [], "held": [], "next": None}),
            ("gc_candidates_null", {"scanned": 1, "candidates": None, "held": [], "next": None}),
            ("gc_held_dict", {"scanned": 1, "candidates": [], "held": {}, "next": None}),
            ("gc_next_int", {"scanned": 1, "candidates": [], "held": [], "next": 99}),
        ):
            def _gc_h(_m: str, path: str, _qs: str, _body: bytes, *, bad=bad_gc):
                if path == "/_admin/status":
                    return 200, {"maintenance": "off", "replay_unfinished": False, "gc_mode": "off"}
                if path == "/_admin/gc-dry-run":
                    return 200, bad
                return 404, {"error": "not_found"}

            u = _start_custom(_gc_h)
            proc, rep = _run_raw("ops_storage.py", ["gc-preflight", "--base-url", u, "--token-file", str(self.tok), "--bucket-versioning", "off"])
            self.assertEqual(proc.returncode, 1, label)
            self.assertFalse(rep["ok"], label)

        # 3. usage-recount: accepts real Rust finished object; rejects non-object, invalid finished, and bool rows while keeping call 1.
        rust_recount_n = {"n": 0}

        def _recount_ok(method: str, path: str, _qs: str, _body: bytes):
            if path == "/_admin/status":
                return 200, {"maintenance": "off", "replay_unfinished": False}
            if path == "/_admin/ops-snapshot":
                return 200, {"seeded": True}
            if method == "POST" and path == "/_admin/usage/recount":
                rust_recount_n["n"] += 1
                if rust_recount_n["n"] == 1:
                    return 200, {"started": True, "rows": 50, "finished": None}
                return 200, {"started": False, "rows": 25, "finished": {"completed_at": 1700000123456}}
            return 404, {"error": "not_found"}

        u_rc_ok = _start_custom(_recount_ok)
        proc_ok, rep_ok = _run_raw("ops_observe.py", ["usage-recount", "--base-url", u_rc_ok, "--token-file", str(self.tok)])
        self.assertEqual(proc_ok.returncode, 0)
        self.assertTrue(rep_ok["ok"])

        for label, bad_rc in (
            ("recount_non_object", [1]),
            ("recount_missing_finished", {"started": True, "rows": 1}),
            ("recount_str_finished", {"started": True, "rows": 1, "finished": "false"}),
            ("recount_bool_rows", {"started": True, "rows": True, "finished": None}),
        ):
            rc_n = {"n": 0}

            def _recount_bad(method: str, path: str, _qs: str, _body: bytes, *, bad=bad_rc, counter=rc_n):
                if path == "/_admin/status":
                    return 200, {"maintenance": "off", "replay_unfinished": False}
                if path == "/_admin/ops-snapshot":
                    return 200, {"seeded": True}
                if method == "POST" and path == "/_admin/usage/recount":
                    counter["n"] += 1
                    if counter["n"] == 1:
                        return 200, {"started": True, "rows": 10, "finished": None}
                    return 200, bad
                return 404, {"error": "not_found"}

            u = _start_custom(_recount_bad)
            proc, rep = _run_raw("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(proc.returncode, 1, label)
            self.assertFalse(rep["ok"], label)
            self.assertEqual(len(rep["actions"]), 2, label)
            self.assertIn("(call 1)", rep["actions"][0]["action"], label)
            self.assertEqual(rep["actions"][1]["action"], "GET /_admin/ops-snapshot (after error)", label)

        # usage-off rejects non-object /_admin/usage/buckets rather than reporting counters_disabled=True.
        def _uoff_bad(method: str, path: str, _qs: str, _body: bytes):
            if path == "/_admin/status":
                return 200, {"maintenance": "off", "replay_unfinished": False}
            if path == "/_admin/ops-snapshot":
                return 200, {"seeded": True}
            if method == "POST" and path == "/_admin/usage/off":
                return 200, {"counters": "off"}
            if path == "/_admin/usage/buckets":
                return 200, [1]
            return 404, {"error": "not_found"}

        u_off = _start_custom(_uoff_bad)
        proc_off, rep_off = _run_raw("ops_observe.py", ["usage-off", "--base-url", u_off, "--token-file", str(self.tok)])
        self.assertEqual(proc_off.returncode, 1)
        self.assertFalse(rep_off["ok"])

        # 4. recovery-site-storage: rejects non-object ops-snapshot, non-object usage/buckets page, and bool counts.
        ledger_f = self.tmp / "ledger_bad_test.json"
        ledger_f.write_text(json.dumps({"b1": {"object_count": 1, "stored_bytes": 10}}), encoding="utf-8")
        for label, snap_body, page_body in (
            ("snap_non_object", [1], {"items": [], "next": None}),
            ("snap_seeded_str", {"seeded": "true"}, {"items": [], "next": None}),
            ("page_non_object", {"seeded": True}, [1]),
            ("page_items_null", {"seeded": True}, {"items": None, "next": None}),
            ("page_item_non_object", {"seeded": True}, {"items": [1], "next": None}),
            ("page_item_bool_count", {"seeded": True}, {"items": [{"bucket": "b1", "object_count": True, "stored_bytes": 10}], "next": None}),
            ("page_next_int", {"seeded": True}, {"items": [], "next": 7}),
        ):
            def _rec_h(_m: str, path: str, _qs: str, _body: bytes, *, sb=snap_body, pb=page_body):
                if path == "/_admin/ops-snapshot":
                    return 200, sb
                if path == "/v1/tenants/t_1111111111111111/usage/buckets":
                    return 200, pb
                return 404, {"error": "not_found"}

            u = _start_custom(_rec_h)
            proc, rep = _run_raw(
                "ops_observe.py",
                [
                    "recovery-site-storage",
                    "--mgmt-base-url",
                    u,
                    "--mgmt-token-file",
                    str(self.tok),
                    "--admin-base-url",
                    u,
                    "--admin-token-file",
                    str(self.tok),
                    "--tenant",
                    "t_1111111111111111",
                    "--ledger-json",
                    str(ledger_f),
                ],
            )
            self.assertEqual(proc.returncode, 1, label)
            self.assertFalse(rep["ok"], label)

        # 5. ops_scrub replan-batch: inspect non-object, arm/undo HTTP 200 malformed partial report without claiming effects, prove-uses/prove-full non-object drill.
        ver_f = self.tmp / "ver_scrub_bad.json"
        ver_f.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "86400", "EVICTION": "paused"}}), encoding="utf-8")
        arm_targets = self.tmp / "arm_targets.json"
        arm_targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]), encoding="utf-8")
        undo_targets = self.tmp / "undo_targets_bad.json"
        undo_targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64, "live_at": 1700000123456}]), encoding="utf-8")

        for label, bad_inspect in (("inspect_non_object", [1]), ("inspect_rows_null", {"action": "inspect", "rows": None})):
            def _insp_h(_m: str, path: str, _qs: str, _body: bytes, *, bi=bad_inspect):
                if path == "/_admin/replan":
                    return 200, bi
                return 404, {"error": "not_found"}

            u = _start_custom(_insp_h)
            proc, rep = _run_raw(
                "ops_scrub.py",
                ["replan-batch", "--action", "inspect", "--base-url", u, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--targets-json", str(arm_targets)],
            )
            self.assertEqual(proc.returncode, 1, label)
            self.assertFalse(rep["ok"], label)

        for act, tfile in (("arm", arm_targets), ("undo", undo_targets)):
            for label, bad_body in (
                ("non_object", [1]),
                ("empty_obj", {}),
                ("empty_rows", {"action": act, "rows": []}),
                ("rows_null", {"action": act, "rows": None}),
                ("row_int", {"action": act, "rows": [1]}),
                ("invalid_json", b"not-json"),
            ):
                def _mut_h(_m: str, path: str, _qs: str, raw_in: bytes, *, bb=bad_body, expected_act=act):
                    if path == "/_admin/replan":
                        req = json.loads(raw_in.decode("utf-8"))
                        if req.get("action") == "inspect":
                            return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "ready", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 1700000123456}]}
                        if req.get("action") == expected_act:
                            return 200, bb
                    return 404, {"error": "not_found"}

                u = _start_custom(_mut_h)
                cmd_args = [
                    "replan-batch",
                    "--action",
                    act,
                    "--base-url",
                    u,
                    "--token-file",
                    str(self.tok),
                    "--pg-env",
                    str(self.pg_env),
                    "--psql-bin",
                    str(self.fake_psql),
                    "--targets-json",
                    str(tfile),
                    "--retry-delay-s",
                    "0",
                ]
                if act == "arm":
                    cmd_args.extend(["--serving-version-json", str(ver_f)])
                proc, rep = _run_raw("ops_scrub.py", cmd_args)
                case = f"{act}_{label}"
                self.assertEqual(proc.returncode, 1, case)
                self.assertFalse(rep["ok"], case)
                self.assertEqual(len(rep["actions"]), 1, case)
                partial_act = rep["actions"][0]
                self.assertEqual(partial_act["action"], f"POST /_admin/replan ({act})", case)
                self.assertFalse(partial_act["applied"], case)
                self.assertEqual(partial_act["data"]["http_status"], 200, case)
                self.assertFalse(partial_act["data"]["outcome_verified"], case)
                self.assertEqual(partial_act["data"]["extents"], ["x_1"], case)
                self.assertNotIn("armed 1", partial_act["detail"], case)
                self.assertNotIn("undo sent", partial_act["detail"], case)

        # prove-uses and prove-full reject non-object drill replies cleanly.
        for prove_act in ("prove-uses", "prove-full"):
            def _drill_bad(_m: str, path: str, _qs: str, raw_in: bytes):
                if path == "/_admin/replan":
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 1700000123456}]}
                if path.startswith("/_admin/drill/"):
                    return 200, [1]
                return 404, {"error": "not_found"}

            u = _start_custom(_drill_bad)
            proc, rep = _run_raw(
                "ops_scrub.py",
                [
                    "replan-batch",
                    "--action",
                    prove_act,
                    "--base-url",
                    u,
                    "--token-file",
                    str(self.tok),
                    "--pg-env",
                    str(self.pg_env),
                    "--psql-bin",
                    str(self.fake_psql),
                    "--targets-json",
                    str(arm_targets),
                    "--retry-delay-s",
                    "0",
                ],
            )
            self.assertEqual(proc.returncode, 1, prove_act)
            self.assertFalse(rep["ok"], prove_act)

        # 6. quota-preflight and analytics reject non-object replies cleanly.
        u_q = _start_custom(lambda _m, _p, _qs, _b: (200, [1]))
        proc_q, rep_q = _run_raw(
            "ops_storage.py",
            ["quota-preflight", "--base-url", u_q, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)],
        )
        self.assertEqual(proc_q.returncode, 1)
        self.assertFalse(rep_q["ok"])

        proc_a, rep_a = _run_raw(
            "ops_observe.py",
            ["analytics", "--query", "r2-per-req", "--cf-api-base", u_q, "--cf-account-id", "acct1", "--cf-token-file", str(self.tok)],
        )
        self.assertEqual(proc_a.returncode, 1)
        self.assertFalse(rep_a["ok"])

    def test_put_timing_refuses_a_key_that_holds_an_object(self) -> None:
        creds = _write_0600(self.tmp / "s3.env", f"ACCESS_KEY_ID=AKVLtest01\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
        args = ["put-timing", "--base-url", self.url, "--s3-creds-file", str(creds), "--object-path"]
        self.state.objects["/customer/report.pdf"] = b"customer bytes"
        rc, rep = _run_cli("ops_observe.py", [*args, "/customer/report.pdf"])
        self.assertEqual(rc, 2)
        self.assertIn("an object is already there", rep["error"])
        self.assertNotIn("DELETE", rep["rollback"]["command"])
        self.assertEqual(self.state.object_calls, ["HEAD"])
        self.assertEqual(self.state.objects, {"/customer/report.pdf": b"customer bytes"})

        # A key that could not be checked is refused as well.
        self.state.head_status = 503
        rc, rep = _run_cli("ops_observe.py", [*args, "/probe/t1"])
        self.assertEqual(rc, 2)
        self.assertIn("HTTP 503: could not check", rep["error"])
        self.assertNotIn("PUT", self.state.object_calls)
        self.state.head_status = None

        rc, rep = _run_cli("ops_observe.py", [*args, "/probe/t1", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertIn("refuse if an object is already there", rep["actions"][0]["detail"])
        self.state.object_calls.clear()
        rc, rep = _run_cli("ops_observe.py", [*args, "/probe/t1"])
        self.assertEqual(rc, 0, rep)
        self.assertEqual(self.state.object_calls, ["HEAD", "PUT", "DELETE"])
        self.assertEqual(self.state.objects, {"/customer/report.pdf": b"customer bytes"})

    def _start_replan(self, reply: Callable[[str, str, dict], tuple[int, object] | None]) -> str:
        """Serve POSTs with reply(path, query, body). None drops the connection without an answer."""

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                parsed = urllib.parse.urlsplit(self.path)
                answer = reply(parsed.path, parsed.query, json.loads(raw) if raw else {})
                if answer is None:
                    self.close_connection = True
                    return
                out = json.dumps(answer[1]).encode("utf-8")
                self.send_response(answer[0])
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}"

    def _replan_args(self, action: str, url: str, extents: list[str], uses: list[dict], **target: object) -> list[str]:
        """Arguments for replan-batch, with a psql that knows these uses of one replaced extent."""
        state = {"extent": "x_1", "generation": "g_1", "stage": "release", "plan_rev": 2, "safety_state": "held", "scrub_result": "repairing", "cipher_sha256": "c" * 64}
        psql = self.tmp / "replan_psql.py"
        psql.write_text(
            "#!/usr/bin/env python3\nimport sys\n"
            f"print({json.dumps(uses)!r} if 'FROM generation_extents' in sys.argv[-1] else {json.dumps([state])!r})\n",
            encoding="utf-8",
        )
        psql.chmod(0o755)
        targets = self.tmp / "replan_targets.json"
        targets.write_text(json.dumps([{"extent": e, "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64, **target} for e in extents]), encoding="utf-8")
        held = self.tmp / "replan_version.json"
        held.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
        files = ["--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(psql), "--targets-json", str(targets), "--serving-version-json", str(held)]
        return ["replan-batch", "--action", action, "--base-url", url, *files, "--retry-delay-s", "0"]

    @staticmethod
    def _uses(count: int, size: int = 100) -> list[dict]:
        base = {"extent": "x_1", "bucket": "b1", "size": size, "seq": 0, "is_current": True, "first": 0, "last": size - 1, "plain_sha256": "a" * 64}
        return [{**base, "key": f"k{n}", "generation": f"g_{n}"} for n in range(1, count + 1)]

    def _start_drill(self, plan: Callable[[int, str], str], size: int = 100) -> tuple[str, list[str]]:
        """plan(nth drill, key) says: ok, lost, 503, mismatch or malformed."""
        calls: list[str] = []

        def reply(path: str, query: str, _body: dict) -> tuple[int, object] | None:
            if path == "/_admin/replan":
                return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 5}]}
            key = path.rsplit("/", 1)[1]
            calls.append(f"{key}?{query}")
            what = plan(len(calls), key)
            if what == "lost":
                return None
            if what in ("503", "malformed"):
                return (503, {}) if what == "503" else (200, [1])
            first, last = (int(n) for n in urllib.parse.parse_qs(query)["range"][0].split("-"))
            ok = {"source": "nntp", "extents": 1, "generation": f"g_{key[1:]}", "size": size, "range": {"first": first, "last": last}, "rebuilt": 0}
            return 200, {**ok, "plaintext_sha256": "a" * 64, "running": {"bytes": last + 1}, "state": f"s{last}", "match": what != "mismatch"}

        return self._start_replan(reply), calls

    def test_prove_uses_counts_a_lost_answer_and_keeps_its_record(self) -> None:
        def on_third(what: str) -> Callable[[int, str], str]:
            return lambda _n, key: what if key == "k3" else "ok"

        for label, plan, want_rc, want in (
            # want: (verdict, attempts, mismatches) of every use in the report.
            ("one lost answer", lambda n, _key: "lost" if n == 3 else "ok", 0, [("proven", 1, 0), ("proven", 1, 0), ("proven", 2, 0)]),
            ("never an answer", on_third("lost"), 1, [("proven", 1, 0), ("proven", 1, 0), ("no_answer_exhausted", 5, 0)]),
            ("lost and 503 mixed", lambda n, _key: {1: "lost", 2: "503", 3: "lost", 4: "503"}.get(n, "ok"), 0, [("proven", 5, 0), ("proven", 1, 0), ("proven", 1, 0)]),
            ("malformed answer", on_third("malformed"), 1, [("proven", 1, 0), ("proven", 1, 0), ("stopped_without_verdict", 1, 0)]),
            ("mismatch, then no answer", lambda n, _key: "mismatch" if n == 1 else "lost", 1, [("no_answer_exhausted", 5, 1)]),
            ("mismatch on the last attempt only", lambda n, _key: "mismatch" if n == 5 else "lost", 1, [("unconfirmed_mismatch", 5, 1)]),
        ):
            with self.subTest(label):
                url, _calls = self._start_drill(plan)
                rc, rep = _run_cli("ops_scrub.py", self._replan_args("prove-uses", url, ["x_1"], self._uses(3)))
                self.assertEqual(rc, want_rc, rep["error"])
                uses = rep["actions"][0]["data"]["uses"]
                self.assertEqual([(u["verdict"], u["attempts"], u["mismatches"]) for u in uses], want)
                self.assertFalse(any(u["undo_authorized"] for u in uses))
                self.assertEqual(rep["actions"][0]["data"]["all_proven"], want_rc == 0)

    def test_prove_uses_reports_finished_uses_after_ctrl_c(self) -> None:
        url, _calls = self._start_drill(lambda _n, key: "503" if key == "k3" else "ok")
        args = [*self._replan_args("prove-uses", url, ["x_1"], self._uses(3)), "--retry-delay-s", "600"]
        out = io.StringIO()
        # Ctrl-C reaches the command in its wait for the next attempt.
        with mock.patch.object(ops_scrub.time, "sleep", side_effect=KeyboardInterrupt), contextlib.redirect_stdout(out):
            try:
                rc = ops_scrub.main(args)
            except KeyboardInterrupt:
                self.fail("Ctrl-C ended the command without a report")
        rep = json.loads(out.getvalue())
        self.assertEqual(rc, 1)
        self.assertEqual(rep["error"], "interrupted before the end")
        self.assertEqual([u["verdict"] for u in rep["actions"][0]["data"]["uses"]], ["proven", "proven", "stopped_without_verdict"])

    def test_prove_full_repeats_a_range_without_an_answer(self) -> None:
        chunk = 16 * 1024 * 1024
        size = 5 * chunk
        for label, lost, want_rc, want_verdict, want_bytes in (
            ("one lost answer", (4,), 0, "proven", size),
            ("never an answer", range(4, 99), 1, "no_answer_exhausted", 3 * chunk),
        ):
            with self.subTest(label):
                url, calls = self._start_drill(lambda n, _key, lost=lost: "lost" if n in lost else "ok", size)
                rc, rep = _run_cli("ops_scrub.py", self._replan_args("prove-full", url, ["x_1"], self._uses(1, size)))
                self.assertEqual(rc, want_rc, rep["error"])
                version = rep["actions"][0]["data"]["versions"][0]
                self.assertEqual((version["verdict"], version["bytes_matched"]), (want_verdict, want_bytes))
                self.assertEqual(calls[3], f"k1?range={3 * chunk}-{4 * chunk - 1}&state=s{3 * chunk - 1}")
                self.assertEqual(calls[3], calls[4])

    def test_a_drill_outwaits_the_server(self) -> None:
        src = OPS_DIR.parents[2] / "crates/velmora-bridge/src"
        cold_wait = re.search(r"const COLD_WAIT_MS: u32 = ([\d_]+);", (src / "fetch.rs").read_text(encoding="utf-8"))
        min_part = re.search(r"const MIN_PART_BYTES: u64 = 5 \* 1024 \* 1024;", (src / "service/multipart.rs").read_text(encoding="utf-8"))
        assert cold_wait and min_part, "the limits moved; check DRILL_SECS_PER_EXTENT and MIN_PART_BYTES in ops_scrub.py"
        wait_s = int(cold_wait.group(1)) / 1000
        client = mock.Mock()
        for span, extents in ((100, 1), (16 * 1024 * 1024, 5)):
            ops_scrub._drill(client, "/_admin/drill/b1/k1", span)
            self.assertGreater(client.request.call_args.kwargs["timeout"], wait_s * extents)

    def test_an_interrupted_arm_or_undo_is_recorded_and_can_be_repeated(self) -> None:
        extents = ["x_1", "x_2", "x_3"]
        uses = [{**self._uses(1)[0], "extent": e, "key": e} for e in extents]
        armed: set[str] = set()
        broken = True

        def reply(_path: str, _query: str, body: dict) -> tuple[int, object] | None:
            # As arm_row in replan.rs: rows go one after another, and an armed one answers "running".
            rows = []
            for ext in (t["extent"] for t in body["extents"]):
                if body["action"] == "arm" and broken and ext == "x_3":
                    return 500, {"error": "InternalError"}
                rows.append({"extent": ext, "outcome": "running" if ext in armed else "ready" if body["action"] == "inspect" else "armed"})
                if body["action"] == "arm":
                    armed.add(ext)
            return 200, {"action": body["action"], "rows": rows}

        args = self._replan_args("arm", self._start_replan(reply), extents, uses)
        rc, rep = _run_cli("ops_scrub.py", args)
        self.assertEqual((rc, armed), (1, {"x_1", "x_2"}))
        self.assertFalse(rep["actions"][0]["applied"])
        self.assertEqual(rep["actions"][0]["data"], {"action": "arm", "http_status": 500, "outcome_verified": False, "extents": extents})
        broken = False
        rc, rep = _run_cli("ops_scrub.py", args)
        self.assertEqual(rc, 0, rep["error"])
        self.assertEqual(rep["actions"][0]["detail"], "armed 1 row(s), 2 already running")
        self.assertEqual(armed, set(extents))

        # The undo reaches the server and its answer is lost.
        rc, rep = _run_cli("ops_scrub.py", self._replan_args("undo", self._start_replan(lambda *_: None), ["x_1"], uses[:1], live_at=5))
        self.assertEqual(rc, 1)
        self.assertEqual(rep["actions"][0]["data"], {"action": "undo", "http_status": None, "outcome_verified": False, "extents": ["x_1"]})
        self.assertIn("can be sent again", rep["actions"][0]["detail"])

    def test_omitted_safety_flags_never_default_to_safe(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]
        recs = self.tmp / "recs_safe.json"
        recs.write_text(json.dumps(["x_def_1"]), encoding="utf-8")

        cases = [
            ("gc-preflight omits --bucket-versioning", "ops_storage.py", ["gc-preflight", *base, *pg, "--now-ms", "1700000000000"], "bucket_versioning"),
            ("abort-stale-uploads omits --gc-orphans", "ops_storage.py", ["abort-stale-uploads", *base, *pg], "gc_orphans"),
            ("intent-sweep-check omits --defer-part-stamps", "ops_storage.py", ["intent-sweep-check", *base, *pg, "--mark-kept-from-records", str(recs)], "defer_part_stamps"),
            ("feature-switch-check LARGE_OBJECTS omits --record-layout", "ops_storage.py", ["feature-switch-check", "--feature", "LARGE_OBJECTS"], "record_layout"),
            (
                "feature-switch-check BUCKET_VERSIONING omits --catalog-backend and --gc-mode",
                "ops_storage.py",
                ["feature-switch-check", "--feature", "BUCKET_VERSIONING", "--applied-stage", "0014", "--applied-stage", "0015", "--applied-stage", "0016"],
                "gc_mode",
            ),
            ("feature-switch-check BUCKET_CORS omits --catalog-backend", "ops_storage.py", ["feature-switch-check", "--feature", "BUCKET_CORS", "--applied-stage", "0004"], "requires_pg"),
            ("feature-switch-check DEFER_PART_STAMPS omits --gc-mode and --intent-sweep", "ops_storage.py", ["feature-switch-check", "--feature", "DEFER_PART_STAMPS"], "gc_mode"),
            ("replan-batch rollback-precheck omits --scrub-replan and --scrub-replan-recovery", "ops_scrub.py", ["replan-batch", "--action", "rollback-precheck", *pg, "--elapsed-secs", "900"], "replan_off"),
            ("switch-mode omits --traffic-split-percent and permit-gate binding", "ops_permits.py", ["switch-mode", *pg, "--target-mode", "d1"], "no_traffic_split"),
            ("switch-mode with --traffic-split-percent 100 omits permit-gate binding", "ops_permits.py", ["switch-mode", *pg, "--target-mode", "d1", "--traffic-split-percent", "100"], "permit_gate_binding"),
            ("switch-mode with --has-permit-gate-binding omits --traffic-split-percent", "ops_permits.py", ["switch-mode", *pg, "--target-mode", "d1", "--has-permit-gate-binding"], "no_traffic_split"),
        ]
        for label, script, args, expected_text in cases:
            with self.subTest(label):
                if script == "ops_storage.py" and args[0] == "abort-stale-uploads":
                    self.state.status["maintenance"] = "restore"
                try:
                    rc, rep = _run_cli(script, args)
                finally:
                    self.state.status["maintenance"] = "off"
                self.assertEqual(rc, 2, f"{label}: got rc={rc} rep={rep}")
                self.assertIn(expected_text, (rep.get("error") or "").lower(), label)

    def test_usage_recount_adopt_verifies_finished_adopted(self) -> None:
        def _start_recount(reply_body: dict) -> str:
            class RecountH(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    return

                def _send(self, code: int, body: dict) -> None:
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    if self.path == "/_admin/status":
                        self._send(200, {"maintenance": "off", "replay_unfinished": False})
                    elif self.path == "/_admin/ops-snapshot":
                        self._send(200, {"seeded": True})
                    else:
                        self._send(404, {"error": "not_found"})

                def do_POST(self) -> None:
                    if self.path.startswith("/_admin/usage/recount"):
                        self._send(200, reply_body)
                    else:
                        self._send(404, {"error": "not_found"})

            srv = ThreadingHTTPServer(("127.0.0.1", 0), RecountH)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            return f"http://127.0.0.1:{srv.server_port}"

        with self.subTest("--adopt fails when finished.adopted is false"):
            u = _start_recount({"started": False, "rows": 18, "finished": {"adopted": False, "drift": 500, "rows": 18}})
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertFalse(rep["ok"], rep)
            chk = next((c for c in rep["post_checks"] if c["name"] == "counters_adopted"), None)
            self.assertIsNotNone(chk, rep)
            self.assertFalse(chk["ok"], rep)
            self.assertIn("not changed", (rep.get("error") or "").lower(), rep)
            self.assertIn("--restart --adopt", (rep.get("error") or "").lower(), rep)
            self.assertIn("--restart --adopt", rep["rollback"]["command"], rep)
            self.assertNotIn("usage-off", rep["rollback"]["command"], rep)

        with self.subTest("--adopt succeeds when finished.adopted is true"):
            u = _start_recount({"started": True, "rows": 18, "finished": {"adopted": True, "drift": 0, "rows": 18}})
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 0, rep)
            self.assertTrue(rep["ok"], rep)
            chk = next((c for c in rep["post_checks"] if c["name"] == "counters_adopted"), None)
            self.assertIsNotNone(chk, rep)
            self.assertTrue(chk["ok"], rep)
            self.assertTrue(rep["actions"][0]["data"]["adopted"], rep)

        for label, bad_fin in (
            ("missing_adopted", {}),
            ("bool_finished", True),
            ("non_bool_adopted", {"adopted": "true"}),
        ):
            with self.subTest(f"--adopt fails on {label}"):
                u = _start_recount({"started": False, "rows": 18, "finished": bad_fin})
                rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
                self.assertEqual(rc, 1, rep)
                self.assertFalse(rep["ok"], rep)

        with self.subTest("without --adopt succeeds when finished.adopted is false"):
            u = _start_recount({"started": True, "rows": 18, "finished": {"adopted": False, "drift": 0, "rows": 18}})
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            self.assertTrue(rep["ok"], rep)

    def _start_usage_server(
        self,
        *,
        seeded: bool,
        total: int,
        true_total: int = 400,
        total_rows: int = 16000,
        drop_on_finish: bool = False,
        snapshot_fail_after_drop: bool = False,
        open_comparison: bool = False,
        open_adopt: bool = False,
        error_on_call: dict[int, int | None] | None = None,
        usage_off_status: int = 200,
    ) -> tuple[str, dict]:
        # Mirrors crates/velmora-bridge/src/sql/usage.rs recount_start / recount_step / ops_snapshot.
        initial_recount = {"running": False, "started_at": 0, "rows_seen": 0, "table": "", "adopt": False}
        if open_comparison:
            initial_recount = {"running": True, "started_at": 1699999999000, "rows_seen": 1000, "table": "extents", "adopt": False}
        elif open_adopt:
            initial_recount = {"running": True, "started_at": 1699999999000, "rows_seen": 8000, "table": "extents", "adopt": True}
        state: dict = {
            "seeded": seeded,
            "total": total,
            "true_total": true_total,
            "total_rows": total_rows,
            "call_count": 0,
            "restarts": 0,
            "dropped": False,
            "now": 1700000000000,
            "recount": initial_recount,
            "last_recount": None,
        }

        class UsageH(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/_admin/status":
                    self._send(200, {"maintenance": "off", "replay_unfinished": False})
                elif parsed.path == "/_admin/ops-snapshot":
                    if snapshot_fail_after_drop and state["dropped"]:
                        self._send(503, {"error": "snapshot_unavailable"})
                        return
                    self._send(
                        200,
                        {
                            "seeded": state["seeded"],
                            "live_objects": state["total"],
                            "live_bytes": state["total"],
                            "buckets_counted": 1 if state["seeded"] else 0,
                            "recount": dict(state["recount"]),
                            "last_recount": dict(state["last_recount"]) if state["last_recount"] else None,
                        },
                    )
                elif parsed.path == "/_admin/usage/buckets":
                    self._send(200, {"seeded": state["seeded"], "buckets": []})
                else:
                    self._send(404, {"error": "not_found"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/_admin/usage/off":
                    if usage_off_status != 200:
                        self._send(usage_off_status, {"error": "usage_off_failed"})
                        return
                    state["seeded"] = False
                    state["total"] = 0
                    self._send(200, {"counters": "off"})
                    return
                if parsed.path != "/_admin/usage/recount":
                    self._send(404, {"error": "not_found"})
                    return
                steps = int(qs.get("steps", ["4"])[0])
                chunk = int(qs.get("chunk", ["2000"])[0])
                adopt_q = qs.get("adopt", ["0"])[0] == "1"
                restart_q = qs.get("restart", ["0"])[0] == "1"
                state["call_count"] += 1
                state["now"] += 10
                if error_on_call and state["call_count"] in error_on_call:
                    err_status = error_on_call[state["call_count"]]
                    if err_status is None:
                        self.close_connection = True
                        return
                    self._send(err_status, {"error": "injected_error"})
                    return
                started = False
                if restart_q or not state["recount"]["running"]:
                    if restart_q and state["recount"]["running"]:
                        state["restarts"] += 1
                    started = True
                    state["recount"] = {
                        "running": True,
                        "started_at": state["now"],
                        "rows_seen": 0,
                        "table": "extents",
                        "adopt": adopt_q,
                    }
                # Else an open pass already exists: sql/usage.rs ignores adopt=1 and keeps the pass.
                rows_this_call = 0
                finished = None
                for _ in range(steps):
                    remaining = max(0, state["total_rows"] - state["recount"]["rows_seen"])
                    step_rows = min(chunk, remaining)
                    state["recount"]["rows_seen"] += step_rows
                    rows_this_call += step_rows
                    if state["recount"]["rows_seen"] >= state["total_rows"]:
                        adopted = bool(state["recount"]["adopt"]) or (not state["seeded"])
                        prev_total = state["total"]
                        if adopted:
                            state["seeded"] = True
                            state["total"] = state["true_total"]
                        finished = {
                            "started_at": state["recount"]["started_at"],
                            "finished_at": state["now"] + 1,
                            "rows": state["total_rows"],
                            "adopted": adopted,
                            "drift": abs(prev_total - state["true_total"]),
                            "detail": None,
                        }
                        state["last_recount"] = finished
                        state["recount"] = {
                            "running": False,
                            "started_at": 0,
                            "rows_seen": 0,
                            "table": "",
                            "adopt": False,
                        }
                        break
                if finished is not None and drop_on_finish and not state["dropped"]:
                    state["dropped"] = True
                    self.close_connection = True
                    return
                self._send(
                    200,
                    {
                        "started": started,
                        "rows": rows_this_call,
                        "finished": finished,
                        "recount": dict(state["recount"]),
                        "last_recount": dict(state["last_recount"]) if state["last_recount"] else None,
                    },
                )

        srv = ThreadingHTTPServer(("127.0.0.1", 0), UsageH)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}", state

    def test_usage_recount_verdict_583_cases(self) -> None:
        with self.subTest("1a plain usage-recount with counters already on does not suggest usage-off"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            rb_cmd = rep["rollback"]["command"]
            self.assertNotIn("usage-off", rb_cmd, rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 900, st)

        with self.subTest("1b usage-recount --adopt with counters already on does not suggest usage-off"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 0, rep)
            rb_cmd = rep["rollback"]["command"]
            self.assertNotIn("usage-off", rb_cmd, rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)

        with self.subTest("1c control plain usage-recount from seeded=false prints runnable usage-off"):
            u, st = self._start_usage_server(seeded=False, total=0, true_total=400)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertTrue(rep["rollback"]["automated"], rep)
            rb_cmd = rep["rollback"]["command"]
            self.assertIn("usage-off", rb_cmd, rep)
            rc2, rep2 = _run_cli("ops_observe.py", shlex.split(rb_cmd)[2:])
            self.assertEqual(rc2, 0, rep2)
            self.assertFalse(st["seeded"], st)

        with self.subTest("2a --adopt connection drop on finishing call reports replacement via ops-snapshot"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400, total_rows=16000, drop_on_finish=True)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertNotIn("not changed", (rep.get("error") or "").lower(), rep)
            self.assertNotIn("not changed", rep["rollback"]["command"].lower(), rep)
            self.assertNotIn("usage-off", rep["rollback"]["command"], rep)
            combined = ((rep.get("error") or "") + " " + rep["rollback"]["command"]).lower()
            self.assertIn("ops-snapshot", combined, rep)
            self.assertIn("adopted=true", combined, rep)
            self.assertIn("replaced", combined, rep)

        with self.subTest("2b --adopt connection drop with unreadable ops-snapshot reports unknown outcome"):
            u, st = self._start_usage_server(
                seeded=True,
                total=900,
                true_total=400,
                total_rows=16000,
                drop_on_finish=True,
                snapshot_fail_after_drop=True,
            )
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertNotIn("not changed", (rep.get("error") or "").lower(), rep)
            self.assertNotIn("not changed", rep["rollback"]["command"].lower(), rep)
            self.assertIn("unknown", (rep.get("error") or "").lower(), rep)
            self.assertIn("unknown", rep["rollback"]["command"].lower(), rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertNotIn("--adopt", rep["rollback"]["command"], rep)
            self.assertNotIn("still running", rep["rollback"]["notes"].lower(), rep)

        with self.subTest("3 --adopt exceeding default 200 calls prints continuation without --restart"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400, total_rows=2_000_000)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["recount"]["running"], st)
            self.assertTrue(st["recount"]["adopt"], st)
            self.assertEqual(st["recount"]["rows_seen"], 1_600_000, st)
            rb_cmd = rep["rollback"]["command"]
            self.assertIn("--adopt", rb_cmd, rep)
            self.assertNotIn("--restart", rb_cmd, rep)
            rc2, rep2 = _run_cli("ops_observe.py", shlex.split(rb_cmd)[2:])
            self.assertEqual(rc2, 0, rep2)
            self.assertFalse(st["recount"]["running"], st)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertEqual(st["restarts"], 0, st)

        with self.subTest("3 control open comparison pass prints --restart --adopt and runs cleanly"):
            u, st = self._start_usage_server(
                seeded=True,
                total=900,
                true_total=400,
                total_rows=2_000_000,
                open_comparison=True,
            )
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["recount"]["running"], st)
            self.assertFalse(st["recount"]["adopt"], st)
            rb_cmd = rep["rollback"]["command"]
            self.assertIn("--restart --adopt", rb_cmd, rep)
            st["total_rows"] = 16000
            rc2, rep2 = _run_cli("ops_observe.py", shlex.split(rb_cmd)[2:])
            self.assertEqual(rc2, 0, rep2)
            self.assertFalse(st["recount"]["running"], st)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertTrue(st["last_recount"]["adopted"], st)

    def test_gc_preflight_skipped_checks_and_other_group2_truthfulness(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]

        with self.subTest("gc-preflight without --pg-env names skipped checks and does not claim ready"):
            rc, rep = _run_cli("ops_storage.py", ["gc-preflight", *base, "--bucket-versioning", "off"])
            self.assertEqual(rc, 0, rep)
            pre_text = " ".join(f"{c['name']}:{c['detail']}" for c in rep["pre_checks"])
            self.assertIn("no_bucket_versioning_rows", pre_text, rep)
            self.assertIn("restore_31d_elapsed", pre_text, rep)
            self.assertTrue(rep["actions"][0]["data"].get("skipped_checks"), rep)
            post_and_actions = json.dumps({"post_checks": rep["post_checks"], "actions": rep["actions"]}).lower()
            self.assertNotIn("ready", post_and_actions, rep)

        with self.subTest("gc-preflight with --pg-env and --last-undone-restore-ms reports ready"):
            rc, rep = _run_cli(
                "ops_storage.py",
                [
                    "gc-preflight",
                    *base,
                    *pg,
                    "--bucket-versioning",
                    "off",
                    "--last-undone-restore-ms",
                    "1600000000000",
                    "--now-ms",
                    "1700000000000",
                ],
            )
            self.assertEqual(rc, 0, rep)
            self.assertIn("ready for GC_MODE=full deploy", " ".join(c["detail"] for c in rep["post_checks"]), rep)

        with self.subTest("usage-off when seeded=false does not suggest usage-recount"):
            u, st = self._start_usage_server(seeded=False, total=0)
            rc, rep = _run_cli("ops_observe.py", ["usage-off", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            self.assertNotIn("usage-recount", rep["rollback"]["command"], rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertFalse(st["seeded"], st)

        with self.subTest("usage-off when seeded=true prints runnable usage-recount"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400)
            rc, rep = _run_cli("ops_observe.py", ["usage-off", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            self.assertFalse(st["seeded"], st)
            rb_cmd = rep["rollback"]["command"]
            self.assertIn("usage-recount", rb_cmd, rep)
            rc2, rep2 = _run_cli("ops_observe.py", shlex.split(rb_cmd)[2:])
            self.assertEqual(rc2, 0, rep2)
            self.assertTrue(st["seeded"], st)

        with self.subTest("put-timing after auto-DELETE does not print DELETE rollback"):
            s3_creds = _write_0600(self.tmp / "s3_pt.env", f"ACCESS_KEY_ID=AKVLtest01\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
            rc, rep = _run_cli("ops_observe.py", ["put-timing", "--base-url", self.url, "--object-path", "/probe/pt2", "--s3-creds-file", str(s3_creds)])
            self.assertEqual(rc, 0, rep)
            self.assertNotIn("DELETE http://", rep["rollback"]["command"], rep)

        with self.subTest("cx-probe-setup refused in pre_check does not print cx-probe-teardown"):
            rc, rep = _run_cli("ops_observe.py", ["cx-probe-setup", *base])
            self.assertEqual(rc, 2, rep)
            self.assertNotIn("cx-probe-teardown", rep["rollback"]["command"], rep)
            self.assertFalse(rep["rollback"]["automated"], rep)

        with self.subTest("cx-probe-teardown refused in pre_check does not print cx-probe-setup"):
            rc, rep = _run_cli("ops_observe.py", ["cx-probe-teardown", *base, "--ro-key-id", "AKVLfake01"])
            self.assertEqual(rc, 2, rep)
            self.assertNotIn("cx-probe-setup", rep["rollback"]["command"], rep)
            self.assertFalse(rep["rollback"]["automated"], rep)

        with self.subTest("replan-batch arm receiving 409 ReplanRecoveryOff says no rows were changed"):
            targets = self.tmp / "arm_409.json"
            targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]), encoding="utf-8")
            ver_f = self.tmp / "ver_409.json"
            ver_f.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")

            def _reply_409(_path: str, _query: str, body: dict) -> tuple[int, object]:
                if body.get("action") == "inspect":
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "ready", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 1}]}
                return 409, {"error": "ReplanRecoveryOff"}

            u409 = self._start_replan(_reply_409)
            rc, rep = _run_cli(
                "ops_scrub.py",
                ["replan-batch", "--action", "arm", "--base-url", u409, "--token-file", str(self.tok), *pg, "--targets-json", str(targets), "--serving-version-json", str(ver_f), "--retry-delay-s", "0"],
            )
            self.assertEqual(rc, 1, rep)
            detail = rep["actions"][0]["detail"].lower()
            self.assertIn("no rows were changed", detail, rep)
            self.assertNotIn("some rows may be done", detail, rep)

    def test_usage_recount_verdict_8133460690_cases(self) -> None:
        with self.subTest("bug 1 plain comparison drop does not suggest --restart --adopt"):
            u, st = self._start_usage_server(seeded=True, total=900, true_total=400, total_rows=16000, drop_on_finish=True)
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 900, st)
            err = rep.get("error") or ""
            self.assertNotIn("--restart", err, rep)
            self.assertNotIn("--adopt", err, rep)
            self.assertIn("not changed", err.lower(), rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertNotIn("--adopt", rep["rollback"]["command"], rep)
            self.assertNotIn("usage-off", rep["rollback"]["command"], rep)

        with self.subTest("bug 2 --adopt drop plus snapshot 503 does not emit automated --adopt"):
            u, st = self._start_usage_server(
                seeded=True,
                total=900,
                true_total=400,
                total_rows=16000,
                drop_on_finish=True,
                snapshot_fail_after_drop=True,
            )
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok), "--adopt"])
            self.assertEqual(rc, 1, rep)
            self.assertEqual(st["total"], 400, st)
            self.assertEqual(st["call_count"], 2, st)
            self.assertIn("unknown", (rep.get("error") or "").lower(), rep)
            self.assertIn("unknown", rep["rollback"]["command"].lower(), rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertNotIn("--adopt", rep["rollback"]["command"], rep)
            self.assertNotIn("rows_seen=8000", rep["rollback"]["notes"], rep)

        for label, seeded_init, err_kind in (
            ("bug 3 plain mid-run drop seeded=true", True, None),
            ("bug 3 plain mid-run 503 seeded=true", True, 503),
            ("bug 3 plain mid-run drop seeded=false", False, None),
        ):
            with self.subTest(label):
                u, st = self._start_usage_server(
                    seeded=seeded_init,
                    total=900 if seeded_init else 0,
                    true_total=400,
                    total_rows=24000,
                    error_on_call={2: err_kind},
                )
                rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
                self.assertEqual(rc, 1, rep)
                self.assertTrue(st["recount"]["running"], st)
                self.assertEqual(st["recount"]["rows_seen"], 8000, st)
                err = rep.get("error") or ""
                self.assertNotIn("unknown", err.lower(), rep)
                self.assertIn("usage-recount", err, rep)
                self.assertTrue(rep["rollback"]["automated"], rep)
                rb_cmd = rep["rollback"]["command"]
                self.assertIn("usage-recount", rb_cmd, rep)
                self.assertNotIn("--restart", rb_cmd, rep)
                self.assertNotIn("--adopt", rb_cmd, rep)
                rc2, rep2 = _run_cli("ops_observe.py", shlex.split(rb_cmd)[2:])
                self.assertEqual(rc2, 0, rep2)
                self.assertFalse(st["recount"]["running"], st)
                self.assertTrue(st["seeded"], st)
                self.assertEqual(st["total"], 900 if seeded_init else 400, st)
                self.assertEqual(st["restarts"], 0, st)

        with self.subTest("bug 4 plain usage-recount finishing open adopting pass reports replacement"):
            u, st = self._start_usage_server(
                seeded=True,
                total=900,
                true_total=400,
                total_rows=16000,
                open_adopt=True,
            )
            rc, rep = _run_cli("ops_observe.py", ["usage-recount", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 0, rep)
            self.assertTrue(st["seeded"], st)
            self.assertEqual(st["total"], 400, st)
            self.assertTrue(rep["actions"][0]["data"]["adopted"], rep)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertNotIn("did not replace", rep["rollback"]["command"].lower(), rep)
            self.assertNotIn("usage-off", rep["rollback"]["command"], rep)
            self.assertIn("replaced", rep["rollback"]["command"].lower(), rep)

        with self.subTest("note 1 usage-off HTTP 503 leaving seeded=true does not emit automated usage-recount"):
            u, st = self._start_usage_server(seeded=True, total=900, usage_off_status=503)
            rc, rep = _run_cli("ops_observe.py", ["usage-off", "--base-url", u, "--token-file", str(self.tok)])
            self.assertEqual(rc, 1, rep)
            self.assertTrue(st["seeded"], st)
            self.assertFalse(rep["rollback"]["automated"], rep)
            self.assertNotIn("usage-recount", rep["rollback"]["command"], rep)
            self.assertIn("still on", (rep.get("error") or "").lower(), rep)
            self.assertIn("still on", rep["rollback"]["command"].lower(), rep)

        with self.subTest("note 2 non-0600 secret files exit 2 JSON with empty stderr"):
            bad_tok = self.tmp / "bad.tok"
            bad_tok.write_text("b" * 40, encoding="utf-8")
            os.chmod(bad_tok, 0o644)
            bad_pg = self.tmp / "bad_pg.env"
            bad_pg.write_text("PGHOST=127.0.0.1\nPGDATABASE=test\n", encoding="utf-8")
            os.chmod(bad_pg, 0o644)
            ver_f = self.tmp / "ver_mode.json"
            ver_f.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
            cases = [
                ("gc-preflight", "ops_storage.py", ["gc-preflight", "--base-url", self.url, "--token-file", str(bad_tok), "--bucket-versioning", "off"]),
                ("abort-stale-uploads", "ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(bad_tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--gc-orphans", "off"]),
                ("quota-preflight", "ops_storage.py", ["quota-preflight", "--base-url", self.url, "--token-file", str(bad_tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]),
                ("orphan-check", "ops_storage.py", ["orphan-check", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql)]),
                ("recovery-site-refused-post", "ops_observe.py", ["recovery-site-refused-post", "--base-url", self.url, "--token-file", str(bad_tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--extent-id", "x_1"]),
                ("permits status", "ops_permits.py", ["status", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql)]),
                ("permits switch-mode", "ops_permits.py", ["switch-mode", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql), "--target-mode", "d1", "--traffic-split-percent", "100", "--has-permit-gate-binding"]),
                ("permits clear-stranded", "ops_permits.py", ["clear-stranded", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql), "--confirm-zero-do-workers", "--elapsed-secs", "125"]),
                ("scrub watch", "ops_scrub.py", ["watch", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql), "--backbone", "alpha"]),
                ("scrub hold-status", "ops_scrub.py", ["hold-status", "--serving-versions-json", str(ver_f), "--elapsed-since-deploy-secs", "1000", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql)]),
                ("scrub invalid-indexes", "ops_scrub.py", ["invalid-indexes", "--pg-env", str(bad_pg), "--psql-bin", str(self.fake_psql)]),
            ]
            for label, script, cli_args in cases:
                with self.subTest(label):
                    proc = subprocess.run(
                        [PYTHON, "-I", str(OPS_DIR / script), *cli_args],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 2, f"{label}: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}")
                    self.assertEqual(proc.stderr, "", label)
                    rep = json.loads(proc.stdout)
                    self.assertFalse(rep["ok"], label)
                    self.assertIn("0600", rep.get("error") or "", label)

    def test_group2_object_paths_require_bucket_and_key(self) -> None:
        creds = _write_0600(self.tmp / "obj_s3.env", f"ACCESS_KEY_ID=AKVLtest01\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
        ledger_f = self.tmp / "obj_ledger.json"
        ledger_f.write_text(
            json.dumps({"b1": {"object_count": 2, "stored_bytes": 4096}, "b2": {"object_count": 1, "stored_bytes": 1024}}),
            encoding="utf-8",
        )
        timing = ["put-timing", "--base-url", self.url, "--s3-creds-file", str(creds), "--object-path"]
        probe = [
            "recovery-site-storage", "--mgmt-base-url", self.url, "--mgmt-token-file", str(self.tok),
            "--admin-base-url", self.url, "--admin-token-file", str(self.tok), "--tenant", "t_1111111111111111",
            "--ledger-json", str(ledger_f), "--s3-creds-file", str(creds), "--over-quota-put-url",
        ]
        encoded = "%C3%A9%01%20%2F%5C"
        usage = "/v1/tenants/t_1111111111111111/usage/buckets"
        reads = [("GET", "/_admin/ops-snapshot"), ("GET", usage), ("GET", usage + "?after=p2")]
        for args, prefix, path, expected_reads in (
            (timing, "", f"/bucket/{encoded}", []),
            (probe, self.url, f"/over-quota/{encoded}", reads),
        ):
            with self.subTest(command=args[0], path=path):
                target = prefix + path
                self.state.requests.clear()
                rc, rep = _run_cli("ops_observe.py", [*args, target, "--dry-run"])
                self.assertEqual(rc, 0, rep)
                self.assertEqual(self.state.requests, expected_reads)
                rc, rep = _run_cli("ops_observe.py", [*args, target])
                self.assertEqual(rc, 0, rep)
                self.assertIn(("PUT", path), self.state.requests)

        with self.subTest("mixed-case scheme"):
            rc, rep = _run_cli("ops_observe.py", [*probe, self.url.replace("http:", "HtTp:") + "/over-quota/key"])
            self.assertEqual(rc, 0, rep)

        bad_paths = (
            "/probe", "/probe/", "/probe/k?x=1", "/probe/k#frag",
            "/bucket/é", "/bucket/k\x01", "/bucket/k\t", "/bucket/a b", "/bucket/a\\b",
        )
        for bad_path, mode in itertools.product(bad_paths, ([], ["--dry-run"])):
            with self.subTest(path=bad_path, mode=mode):
                self.state.requests.clear()
                rc, rep = _run_cli("ops_observe.py", [*timing, bad_path, *mode])
                self.assertEqual(rc, 2, rep)
                self.assertIn("target_path_valid", rep["error"])
                self.assertEqual(self.state.requests, [])
        bad_urls = (
            *(self.url + path for path in bad_paths),
            "", "/bucket/key", "//127.0.0.1/bucket/key",
            "https:///bucket/key", "https://:443/bucket/key", "https://[bad/bucket/key",
            f"{self.url}/bucket/key?", f"{self.url}/bucket/key#", "https://localhost:bad/bucket/key",
            "http://127.0.0.1:0/bucket/key", "https://127.0.0.1:/bucket/key", "https://:pw@127.0.0.1/bucket/key",
        )
        for bad_url, mode in itertools.product(bad_urls, ([], ["--dry-run"])):
            with self.subTest(url=bad_url, mode=mode):
                self.state.requests.clear()
                rc, rep = _run_cli("ops_observe.py", [*probe, bad_url, *mode])
                self.assertEqual(rc, 2, rep)
                self.assertIn("over_quota_put_url_valid", rep["error"])
                self.assertEqual(self.state.requests, [])

    def test_recovery_probe_authorities(self) -> None:
        for authority in ("%", "bad^host", "bad..host", "[::1]junk", "-bad.test", "a" * 64 + ".test"):
            with self.subTest(authority=authority):
                self.assertFalse(ops_observe._valid_probe_url(f"https://{authority}/bucket/key"))
        for authority in ("S3.example.test:443", "[::1]:8080", "127.0.0.1"):
            with self.subTest(authority=authority):
                self.assertTrue(ops_observe._valid_probe_url(f"HTTPS://{authority}/bucket/key"))

    def test_group2_shared_fail_closed_guards(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]
        orig_status = dict(self.state.status)
        bad_bin = self.tmp / "g2_bad.bin"
        bad_bin.write_bytes(b"\xff\xfe\n")
        os.chmod(bad_bin, 0o600)
        missing = self.tmp / "g2_does_not_exist"
        recs = self.tmp / "g2_recs.json"
        recs.write_text(json.dumps(["x_def_1"]), encoding="utf-8")
        ann_only = self.tmp / "g2_ann_only.json"
        ann_only.write_text(json.dumps({"annotations": {"workers/message": "ci 1.1 abc12345"}}), encoding="utf-8")
        bad_age = self.tmp / "g2_bad_age.json"
        bad_age.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "not-an-int", "EVICTION": "paused"}}), encoding="utf-8")
        good_ver = self.tmp / "g2_good_ver.json"
        good_ver.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
        good_targets = self.tmp / "g2_good_targets.json"
        good_targets.write_text(json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "a" * 64}]), encoding="utf-8")
        dummy_log = self.tmp / "g2_dummy.log"
        dummy_log.write_text("evict-sweep-done rule=r1\n", encoding="utf-8")
        ledger_ok = self.tmp / "g2_ledger_ok.json"
        ledger_ok.write_text(json.dumps({"b1": {"object_count": 2, "stored_bytes": 4096}, "b2": {"object_count": 1, "stored_bytes": 1024}}), encoding="utf-8")

        try:
            with self.subTest("strict /_admin/status checks across Group 2"):
                self.state.status = {"maintenance": "off"}
                for label, script, cli_args in (
                    ("pack-plans omitted replay_unfinished", "ops_storage.py", ["pack-plans", *base]),
                    ("usage-recount omitted replay_unfinished", "ops_observe.py", ["usage-recount", *base, "--dry-run"]),
                    ("usage-off omitted replay_unfinished", "ops_observe.py", ["usage-off", *base, "--dry-run"]),
                    ("cx-probe-setup omitted replay_unfinished", "ops_observe.py", ["cx-probe-setup", *base, "--dry-run"]),
                    ("recovery-site-refused-post omitted replay_unfinished", "ops_observe.py", ["recovery-site-refused-post", *base, *pg, "--extent-id", "x_1", "--now-ms", "1700000000000"]),
                ):
                    rc, rep = _run_cli(script, cli_args)
                    self.assertEqual(rc, 2, f"{label}: {rep}")
                self.state.status = {"maintenance": "restore"}
                rc_ab, rep_ab = _run_cli("ops_storage.py", ["abort-stale-uploads", *base, *pg, "--gc-orphans", "off", "--dry-run"])
                self.assertEqual(rc_ab, 2, f"abort-stale-uploads omitted gc_mode: {rep_ab}")

                self.state.status = {"maintenance": "off", "replay_unfinished": False}
                rc_wi, rep_wi = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
                self.assertEqual(rc_wi, 1, f"intent-sweep-check omitted write_intents: {rep_wi}")

                self.state.status = {"maintenance": "off", "replay_unfinished": False, "write_intents": {}}
                rc_kw, rep_kw = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(recs)])
                self.assertEqual(rc_kw, 1, f"intent-sweep-check omitted kept_writes: {rep_kw}")

                # recovery-site-refused-post --verify-after missing dead / outbox.
                done_psql = self.tmp / "g2_done_psql.py"
                done_psql.write_text("#!/usr/bin/env python3\nimport json\nprint(json.dumps([{'extent_id':'x_1','generation_id':'g_1','stage':'done','next_at':0,'sent_at':1,'lease_until':None}]))\n", encoding="utf-8")
                os.chmod(done_psql, 0o755)
                for lbl, st_val in (
                    ("missing_dead", {"maintenance": "off", "replay_unfinished": False, "outbox": {}}),
                    ("missing_outbox", {"maintenance": "off", "replay_unfinished": False, "dead": 0}),
                ):
                    self.state.status = st_val
                    rc_rp, rep_rp = _run_cli("ops_observe.py", ["recovery-site-refused-post", *base, "--pg-env", str(self.pg_env), "--psql-bin", str(done_psql), "--extent-id", "x_1", "--verify-after"])
                    self.assertEqual(rc_rp, 1, f"{lbl}: {rep_rp}")

                # ops_permits.py status non-list providers.
                self.state.status = {"providers": "oops"}
                rc_pm, rep_pm = _run_cli("ops_permits.py", ["status", *pg, *base])
                self.assertEqual(rc_pm, 1, f"permits non-list providers: {rep_pm}")
        finally:
            self.state.status = orig_status

        with self.subTest("shared extract_version_vars and safe ints in ops_scrub.py"):
            for label, cli_args in (
                ("hold-status ann_only", ["hold-status", "--serving-versions-json", str(ann_only), "--elapsed-since-deploy-secs", "1000"]),
                ("hold-status bad_age", ["hold-status", "--serving-versions-json", str(bad_age), "--elapsed-since-deploy-secs", "1000"]),
                ("fence-check ann_only", ["fence-check", "--step", "2", "--serving-version-json", str(ann_only), "--elapsed-secs", "960"]),
                ("replan-batch arm ann_only", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(good_targets), "--serving-version-json", str(ann_only), "--dry-run"]),
                ("replan-batch arm bad_age", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(good_targets), "--serving-version-json", str(bad_age), "--dry-run"]),
            ):
                p = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_scrub.py"), *cli_args], capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 2, f"{label}: rc={p.returncode} stdout={p.stdout!r} stderr={p.stderr!r}")
                self.assertEqual(p.stderr, "", label)
                self.assertFalse(json.loads(p.stdout)["ok"], label)

        with self.subTest("evidence and skip checks across Group 2"):
            ev_ver = self.tmp / "g2_ev_on.json"
            ev_ver.write_text(json.dumps({"vars": {"EVICTION": "on"}}), encoding="utf-8")
            for lbl, extra in (("fp_only", ["--expected-rule-fingerprint", "r1"]), ("log_only", ["--log-file", str(dummy_log)])):
                rc_fc, rep_fc = _run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_ver), *extra])
                self.assertEqual(rc_fc, 2, f"fence-check {lbl}: {rep_fc}")

            for lbl, t_raw in (("empty_extent", json.dumps([{"extent": ""}])), ("string_entry", json.dumps(["x_1"]))):
                tf = self.tmp / f"g2_t_{lbl}.json"
                tf.write_text(t_raw, encoding="utf-8")
                rc_tg, rep_tg = _run_cli("ops_scrub.py", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(tf), "--serving-version-json", str(good_ver), "--dry-run"])
                self.assertEqual(rc_tg, 2, f"targets {lbl}: {rep_tg}")

            short_q_psql = self.tmp / "g2_short_q_psql.py"
            short_q_psql.write_text("#!/usr/bin/env python3\nprint('t1\\tref1')\n", encoding="utf-8")
            os.chmod(short_q_psql, 0o755)
            rc_sq, rep_sq = _run_cli("ops_storage.py", ["quota-preflight", *base, "--pg-env", str(self.pg_env), "--psql-bin", str(short_q_psql)])
            self.assertEqual(rc_sq, 1, f"quota-preflight short PG row: {rep_sq}")

            short_p_psql = self.tmp / "g2_short_p_psql.py"
            short_p_psql.write_text("#!/usr/bin/env python3\nprint('p1\\tdo-gate:x')\n", encoding="utf-8")
            os.chmod(short_p_psql, 0o755)
            rc_sp, rep_sp = _run_cli("ops_permits.py", ["status", "--pg-env", str(self.pg_env), "--psql-bin", str(short_p_psql)])
            self.assertEqual(rc_sp, 1, f"permits short PG row: {rep_sp}")

            empty_psql = self.tmp / "g2_empty_psql.py"
            empty_psql.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            os.chmod(empty_psql, 0o755)
            rc_gc, rep_gc = _run_cli("ops_storage.py", ["gc-preflight", *base, "--pg-env", str(self.pg_env), "--psql-bin", str(empty_psql), "--bucket-versioning", "off"])
            self.assertEqual(rc_gc, 1, f"gc-preflight empty PG count: {rep_gc}")

        with self.subTest("shared file readers exit 2 JSON with empty stderr on missing or bad files"):
            bad_ini = self.tmp / "g2_bad.ini"
            bad_ini.write_text("not-an-ini-header\n", encoding="utf-8")
            bad_ledger = self.tmp / "g2_bad_ledger.json"
            bad_ledger.write_text(json.dumps({"b1": {"object_count": "nope", "stored_bytes": 1}}), encoding="utf-8")
            trunc_wasm = self.tmp / "g2_trunc.wasm"
            trunc_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00\x00")
            cases = [
                ("check-client-config missing", "ops_storage.py", ["check-client-config", "--aws-config", str(missing)]),
                ("check-client-config bad_utf8", "ops_storage.py", ["check-client-config", "--aws-config", str(bad_bin)]),
                ("check-client-config bad_ini", "ops_storage.py", ["check-client-config", "--aws-config", str(bad_ini)]),
                ("watch log bad_utf8", "ops_scrub.py", ["watch", *pg, "--backbone", "alpha", "--log-file", str(bad_bin)]),
                ("watch prev_snapshot bad_utf8", "ops_scrub.py", ["watch", *pg, "--backbone", "alpha", "--prev-snapshot", str(bad_bin)]),
                ("hold-status versions bad_utf8", "ops_scrub.py", ["hold-status", "--serving-versions-json", str(bad_bin), "--elapsed-since-deploy-secs", "1000"]),
                ("fence-check version bad_utf8", "ops_scrub.py", ["fence-check", "--step", "2", "--serving-version-json", str(bad_bin), "--elapsed-secs", "960"]),
                ("fence-check log bad_utf8", "ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(good_ver), "--log-file", str(bad_bin), "--expected-rule-fingerprint", "r1"]),
                ("replan-batch targets bad_utf8", "ops_scrub.py", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(bad_bin), "--serving-version-json", str(good_ver), "--dry-run"]),
                ("replan-batch version bad_utf8", "ops_scrub.py", ["replan-batch", "--action", "arm", *base, *pg, "--targets-json", str(good_targets), "--serving-version-json", str(bad_bin), "--dry-run"]),
                ("recovery-site-storage ledger bad_utf8", "ops_observe.py", ["recovery-site-storage", "--mgmt-base-url", self.url, "--mgmt-token-file", str(self.tok), "--admin-base-url", self.url, "--admin-token-file", str(self.tok), "--tenant", "t_1111111111111111", "--ledger-json", str(bad_bin)]),
                ("recovery-site-storage ledger malformed", "ops_observe.py", ["recovery-site-storage", "--mgmt-base-url", self.url, "--mgmt-token-file", str(self.tok), "--admin-base-url", self.url, "--admin-token-file", str(self.tok), "--tenant", "t_1111111111111111", "--ledger-json", str(bad_ledger)]),
                ("symbolicate-wasm truncated", "ops_observe.py", ["symbolicate-wasm", "--wasm", str(trunc_wasm), "--frame", "wasm-function[0]"]),
            ]
            for label, script, cli_args in cases:
                p = subprocess.run([PYTHON, "-I", str(OPS_DIR / script), *cli_args], capture_output=True, text=True, check=False)
                self.assertEqual(p.returncode, 2, f"{label}: rc={p.returncode} stdout={p.stdout!r} stderr={p.stderr!r}")
                self.assertEqual(p.stderr, "", label)
                self.assertFalse(json.loads(p.stdout)["ok"], label)

    def test_coderabbit_d65a7818_and_step3_fixes(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]
        verify_script = OPS_DIR.parents[2] / ".agents/skills/verify-velmora-ops/verify_ops.py"

        with self.subTest("CodeQL 228: no polynomial regex on Authorization header"):
            src = Path(__file__).read_text(encoding="utf-8")
            self.assertNotIn("AWS4-HMAC-SHA256 " + ".*SignedHeaders=", src)
            adversarial = "AWS4-HMAC-SHA256 " * 2000 + "SignedHeaders=+" * 2000
            req = urllib.request.Request(
                f"{self.url}/bkt/obj",
                data=b"x",
                method="PUT",
                headers={"Authorization": adversarial},
            )
            t0 = time.monotonic()
            with self.assertRaises(urllib.error.HTTPError) as ctx_err:
                urllib.request.urlopen(req, timeout=5.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(ctx_err.exception.code, 403)
            self.assertLess(elapsed, 0.5, f"Authorization parse took {elapsed:.3f}s")

        with self.subTest("Thread 1: verify_ops uses atomic state.json replacement"):
            spec = importlib.util.spec_from_file_location("verify_ops_mod", verify_script)
            assert spec and spec.loader
            verify_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verify_mod)
            self.assertTrue(hasattr(verify_mod, "_atomic_write_json"))
            vsrc = verify_script.read_text(encoding="utf-8")
            self.assertNotIn("state_file.write_text(", vsrc)

        with self.subTest("Thread 2: verify_ops env.sh quotes run-dir paths with spaces"):
            spaced = self.tmp / "ops run space"
            p_launch = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(spaced)], capture_output=True, text=True, check=False)
            self.assertEqual(p_launch.returncode, 0, p_launch.stderr)
            try:
                p_src = subprocess.run(
                    ["bash", "-c", 'set -e; source "$1/env.sh"; test -f "$TOKEN_FILE" && test -f "$PG_ENV" && test -x "$PSQL_BIN"', "_", str(spaced)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_src.returncode, 0, p_src.stderr)
            finally:
                subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(spaced)], capture_output=True, check=False)

        with self.subTest("Thread 3: verify_ops doctor enforces 0600 token and server checks Bearer"):
            rd3 = self.tmp / "verify_tok_check"
            p_launch = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(rd3)], capture_output=True, text=True, check=False)
            self.assertEqual(p_launch.returncode, 0, p_launch.stderr)
            try:
                st3 = json.loads((rd3 / "state.json").read_text(encoding="utf-8"))
                req_unauth = urllib.request.Request(st3["base_url"] + "/_admin/status")
                with self.assertRaises(urllib.error.HTTPError) as unauth_err:
                    urllib.request.urlopen(req_unauth, timeout=2.0)
                self.assertEqual(unauth_err.exception.code, 401)
                tok3 = rd3 / "admin.tok"
                os.chmod(tok3, 0o644)
                p_bad = subprocess.run([PYTHON, "-I", str(verify_script), "doctor", "--run-dir", str(rd3)], capture_output=True, text=True, check=False)
                self.assertEqual(p_bad.returncode, 1, p_bad.stdout + p_bad.stderr)
                os.chmod(tok3, 0o600)
                p_ok = subprocess.run([PYTHON, "-I", str(verify_script), "doctor", "--run-dir", str(rd3)], capture_output=True, text=True, check=False)
                self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)
            finally:
                subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(rd3)], capture_output=True, check=False)

        with self.subTest("Thread 4: verify_ops doctor and cleanup verify PID ownership before signaling"):
            rd4 = self.tmp / "verify_pid_own"
            p_launch = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(rd4)], capture_output=True, text=True, check=False)
            self.assertEqual(p_launch.returncode, 0, p_launch.stderr)
            st4 = json.loads((rd4 / "state.json").read_text(encoding="utf-8"))
            real_pid = int(st4["pid"])
            import signal
            try:
                os.kill(real_pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            for _ in range(40):
                try:
                    os.kill(real_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    break
            sleeper = subprocess.Popen([PYTHON, "-c", "import time; time.sleep(60)"])
            try:
                st4["pid"] = sleeper.pid
                (rd4 / "state.json").write_text(json.dumps(st4, indent=2, sort_keys=True), encoding="utf-8")
                p_doc = subprocess.run([PYTHON, "-I", str(verify_script), "doctor", "--run-dir", str(rd4)], capture_output=True, text=True, check=False)
                self.assertEqual(p_doc.returncode, 1, p_doc.stdout + p_doc.stderr)
                p_cl = subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(rd4)], capture_output=True, text=True, check=False)
                self.assertEqual(p_cl.returncode, 0, p_cl.stdout + p_cl.stderr)
                self.assertIsNone(sleeper.poll(), "cleanup killed an unrelated process")
            finally:
                if sleeper.poll() is None:
                    sleeper.terminate()
                sleeper.wait(timeout=5)

        with self.subTest("Thread 5: verify_ops cleanup refuses unowned or mismatched directories"):
            unowned = self.tmp / "keep_dir"
            unowned.mkdir()
            keep_f = unowned / "keep.txt"
            keep_f.write_text("do not delete", encoding="utf-8")
            p_un = subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(unowned)], capture_output=True, text=True, check=False)
            self.assertEqual(p_un.returncode, 1, p_un.stdout + p_un.stderr)
            self.assertTrue(keep_f.exists(), "cleanup deleted unowned directory")

            mismatch = self.tmp / "mismatch_dir"
            mismatch.mkdir()
            (mismatch / ".velmora-verify-ops-run").write_text(json.dumps({"marker": "velmora-verify-ops-v1", "run_dir": str(unowned)}), encoding="utf-8")
            (mismatch / "state.json").write_text(json.dumps({"marker": "velmora-verify-ops-v1", "run_dir": str(unowned), "pid": 0}), encoding="utf-8")
            p_mm = subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(mismatch)], capture_output=True, text=True, check=False)
            self.assertEqual(p_mm.returncode, 1, p_mm.stdout + p_mm.stderr)
            self.assertTrue((mismatch / "state.json").exists(), "cleanup deleted mismatched run_dir")

        with self.subTest("Threads 6 & 7: put-timing and recovery-site-storage use conditional PUT and ETag DELETE"):
            creds = _write_0600(self.tmp / "cond_s3.env", f"ACCESS_KEY_ID=AKVLtest01\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
            ledger_f = self.tmp / "cond_ledger.json"
            ledger_f.write_text(json.dumps({"b1": {"object_count": 2, "stored_bytes": 4096}, "b2": {"object_count": 1, "stored_bytes": 1024}}), encoding="utf-8")

            def _start_cond(mode: str):
                objs: dict[str, tuple[bytes, str]] = {}
                seen_headers: list[tuple[str, dict[str, str]]] = []

                class CondH(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:
                        pass

                    def _send(self, code: int, body: bytes | str | dict, headers: dict[str, str] | None = None) -> None:
                        raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else (body.encode("utf-8") if isinstance(body, str) else body)
                        self.send_response(code)
                        self.send_header("Content-Length", str(len(raw)))
                        for k, v in (headers or {}).items():
                            self.send_header(k, v)
                        self.end_headers()
                        self.wfile.write(raw)

                    def do_GET(self) -> None:
                        if self.path == "/_admin/ops-snapshot":
                            self._send(200, {"seeded": True})
                        elif self.path.startswith("/v1/tenants/t_1111111111111111/usage/buckets"):
                            self._send(200, {"items": [{"bucket_id": "id1", "bucket": "b1", "object_count": 2, "stored_bytes": 4096, "as_of_ms": 1}, {"bucket_id": "id2", "bucket": "b2", "object_count": 1, "stored_bytes": 1024, "as_of_ms": 1}], "next": None})
                        else:
                            self._send(404, {})

                    def do_HEAD(self) -> None:
                        hdrs = {k.lower(): v for k, v in self.headers.items()}
                        seen_headers.append(("HEAD", hdrs))
                        if self.path in objs:
                            self._send(200, b"", {"ETag": objs[self.path][1]})
                        else:
                            if mode in ("race_put", "race_over_quota"):
                                objs[self.path] = (b"concurrent-writer", '"etag-concurrent"')
                            self._send(404, b"")

                    def do_PUT(self) -> None:
                        n = int(self.headers.get("Content-Length") or 0)
                        body = self.rfile.read(n) if n else b""
                        hdrs = {k.lower(): v for k, v in self.headers.items()}
                        seen_headers.append(("PUT", hdrs))
                        if hdrs.get("if-none-match") == "*" and self.path in objs:
                            self._send(412, "<Error><Code>PreconditionFailed</Code></Error>")
                            return
                        if mode == "race_over_quota":
                            objs[self.path] = (body, '"overwritten"')
                            self._send(403, "<Error><Code>StorageQuotaExceeded</Code></Error>")
                            return
                        etag = '"etag-probe"'
                        objs[self.path] = (body, etag)
                        resp_hdrs = {"Server-Timing": "total;dur=1.5"}
                        if mode != "no_etag":
                            resp_hdrs["ETag"] = etag
                        self._send(200, b"", resp_hdrs)
                        if mode == "race_delete":
                            objs[self.path] = (b"replacement", '"etag-new"')

                    def do_DELETE(self) -> None:
                        hdrs = {k.lower(): v for k, v in self.headers.items()}
                        seen_headers.append(("DELETE", hdrs))
                        if self.path in objs and "if-match" in hdrs and hdrs["if-match"] != objs[self.path][1]:
                            self._send(412, "<Error><Code>PreconditionFailed</Code></Error>")
                            return
                        objs.pop(self.path, None)
                        self._send(204, b"")

                srv = ThreadingHTTPServer(("127.0.0.1", 0), CondH)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.addCleanup(srv.server_close)
                self.addCleanup(srv.shutdown)
                return f"http://127.0.0.1:{srv.server_port}", objs, seen_headers

            # 6a: put-timing race before PUT.
            u_rp, objs_rp, hdrs_rp = _start_cond("race_put")
            rc_rp, rep_rp = _run_cli("ops_observe.py", ["put-timing", "--base-url", u_rp, "--object-path", "/b1/k", "--s3-creds-file", str(creds)])
            self.assertEqual(rc_rp, 1, rep_rp)
            self.assertEqual(objs_rp["/b1/k"][0], b"concurrent-writer")
            self.assertEqual([m for m, _ in hdrs_rp], ["HEAD", "PUT"])
            self.assertEqual(hdrs_rp[1][1].get("if-none-match"), "*")

            # 6b: recovery-site-storage over-quota race before PUT.
            u_oq, objs_oq, hdrs_oq = _start_cond("race_over_quota")
            rc_oq, rep_oq = _run_cli(
                "ops_observe.py",
                [
                    "recovery-site-storage",
                    "--mgmt-base-url", u_oq, "--mgmt-token-file", str(self.tok),
                    "--admin-base-url", u_oq, "--admin-token-file", str(self.tok),
                    "--tenant", "t_1111111111111111", "--ledger-json", str(ledger_f),
                    "--over-quota-put-url", f"{u_oq}/b1/k", "--s3-creds-file", str(creds),
                ],
            )
            self.assertEqual(rc_oq, 2, rep_oq)
            self.assertEqual(objs_oq["/b1/k"][0], b"concurrent-writer")
            self.assertEqual(hdrs_oq[1][1].get("if-none-match"), "*")

            # 7a: put-timing race before DELETE.
            u_rd, objs_rd, hdrs_rd = _start_cond("race_delete")
            rc_rd, rep_rd = _run_cli("ops_observe.py", ["put-timing", "--base-url", u_rd, "--object-path", "/b1/k", "--s3-creds-file", str(creds)])
            self.assertEqual(rc_rd, 1, rep_rd)
            self.assertEqual(objs_rd["/b1/k"][0], b"replacement")
            self.assertEqual(hdrs_rd[2][1].get("if-match"), '"etag-probe"')
            self.assertIn("If-Match", rep_rd["rollback"]["command"])

            # 7b: missing ETag skips automatic DELETE and warns against unconditional DELETE.
            u_ne, objs_ne, hdrs_ne = _start_cond("no_etag")
            rc_ne, rep_ne = _run_cli("ops_observe.py", ["put-timing", "--base-url", u_ne, "--object-path", "/b1/k", "--s3-creds-file", str(creds)])
            self.assertEqual(rc_ne, 1, rep_ne)
            self.assertNotIn("DELETE", [m for m, _ in hdrs_ne])
            self.assertIn("/b1/k", objs_ne)
            self.assertNotEqual(rep_ne["rollback"]["command"], f"DELETE {u_ne}/b1/k")

            # Control: clean put-timing succeeds with conditional PUT + conditional DELETE.
            u_ok, objs_ok, hdrs_ok = _start_cond("normal")
            rc_ok, rep_ok = _run_cli("ops_observe.py", ["put-timing", "--base-url", u_ok, "--object-path", "/b1/k", "--s3-creds-file", str(creds)])
            self.assertEqual(rc_ok, 0, rep_ok)
            self.assertEqual(objs_ok, {})
            self.assertEqual(hdrs_ok[1][1].get("if-none-match"), "*")
            self.assertEqual(hdrs_ok[2][1].get("if-match"), '"etag-probe"')

        with self.subTest("Thread 8: local-ci-omitted propagates custom psql-bin and cargo-bin"):
            real_run = subprocess.run
            custom_dir = self.tmp / "custom_bins"
            custom_dir.mkdir()
            c_psql = custom_dir / "custom_psql.sh"
            c_cargo = custom_dir / "custom_cargo.sh"
            c_noexec = custom_dir / "noexec_psql.sh"
            c_psql.write_text("#!/bin/sh\necho CUSTOM_PSQL\n", encoding="utf-8")
            c_cargo.write_text("#!/bin/sh\necho CUSTOM_CARGO\n", encoding="utf-8")
            os.chmod(c_psql, 0o755)
            os.chmod(c_cargo, 0o755)
            c_noexec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(c_noexec, 0o644)
            rc_nx, _ = _run_cli("ops_observe.py", ["local-ci-omitted", "--psql-bin", str(c_noexec), "--cargo-bin", str(c_cargo), "--dry-run"])
            self.assertEqual(rc_nx, 2)
            seen_bins: list[tuple[str, str]] = []

            def _fake_run(_cmd, **kwargs):
                env_path = kwargs["env"]["PATH"]
                p_out = real_run(["psql"], env={"PATH": env_path}, capture_output=True, text=True, check=True).stdout.strip()
                c_out = real_run(["cargo"], env={"PATH": env_path}, capture_output=True, text=True, check=True).stdout.strip()
                seen_bins.append((p_out, c_out))
                return subprocess.CompletedProcess(_cmd, 0, stdout="", stderr="")

            buf = io.StringIO()
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(buf):
                rc_lc = ops_observe.main(["local-ci-omitted", "--psql-bin", str(c_psql), "--cargo-bin", str(c_cargo), "--pg-host", "127.0.0.1"])
            self.assertEqual(rc_lc, 0, buf.getvalue())
            self.assertEqual(len(seen_bins), 3)
            self.assertEqual(seen_bins[0], ("CUSTOM_PSQL", "CUSTOM_CARGO"))

        with self.subTest("Thread 9: ops_permits switch-mode separates preflight from --verify-after"):
            p_job = self.tmp / "psql_perm_job.py"
            p_job.write_text("#!/usr/bin/env python3\nprint('p1\\tjob:123\\t1')\n", encoding="utf-8")
            p_gate = self.tmp / "psql_perm_gate.py"
            p_gate.write_text("#!/usr/bin/env python3\nprint('p1\\tdo-gate:g1\\t1')\n", encoding="utf-8")
            os.chmod(p_job, 0o755)
            os.chmod(p_gate, 0o755)
            common_pm = ["--pg-env", str(self.pg_env), "--traffic-split-percent", "100", "--has-permit-gate-binding"]
            rc_pre, rep_pre = _run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(p_job), "--target-mode", "do"])
            self.assertEqual(rc_pre, 0, rep_pre)
            self.assertEqual(rep_pre["post_checks"][0]["name"], "post_deploy_pending")
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(p_job), "--target-mode", "do", "--verify-after"])[0], 1)
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(p_gate), "--target-mode", "do", "--verify-after"])[0], 0)
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(p_gate), "--target-mode", "d1", "--verify-after"])[0], 1)
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(p_job), "--target-mode", "d1", "--verify-after"])[0], 0)

        with self.subTest("Threads 10, 11, 12: replan-batch checks live_at after drill, keeps mismatches per activation, and rechecks all uses"):
            # Thread 10: prove-uses detects live_at change after matching drill.
            c10 = {"drill": 0}

            def _r10(path: str, query: str, _body: dict):
                if path == "/_admin/replan":
                    live = 200 if c10["drill"] > 0 else 100
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": live}]}
                c10["drill"] += 1
                first, last = (int(n) for n in urllib.parse.parse_qs(query)["range"][0].split("-"))
                return 200, {"source": "nntp", "extents": 1, "generation": "g_1", "size": 100, "range": {"first": first, "last": last}, "rebuilt": 0, "plaintext_sha256": "a" * 64, "running": {"bytes": last + 1}, "match": True}

            u10 = self._start_replan(_r10)
            rc10, rep10 = _run_cli("ops_scrub.py", self._replan_args("prove-uses", u10, ["x_1"], self._uses(1)))
            self.assertEqual(rc10, 1, rep10)
            self.assertEqual(rep10["actions"][0]["data"]["uses"][0]["verdict"], "state_changed_after")
            self.assertFalse(rep10["actions"][0]["data"]["all_proven"])

            # Thread 10b: prove-full detects live_at change after version read.
            c10b = {"drill": 0}

            def _r10b(path: str, query: str, _body: dict):
                if path == "/_admin/replan":
                    live = 200 if c10b["drill"] > 0 else 100
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": live}]}
                c10b["drill"] += 1
                first, last = (int(n) for n in urllib.parse.parse_qs(query)["range"][0].split("-"))
                return 200, {"source": "nntp", "extents": 1, "generation": "g_1", "size": 100, "range": {"first": first, "last": last}, "rebuilt": 0, "plaintext_sha256": "a" * 64, "running": {"bytes": last + 1}, "match": True}

            u10b = self._start_replan(_r10b)
            rc10b, rep10b = _run_cli("ops_scrub.py", self._replan_args("prove-full", u10b, ["x_1"], self._uses(1)))
            self.assertEqual(rc10b, 1, rep10b)
            self.assertEqual(rep10b["actions"][0]["data"]["versions"][0]["verdict"], "state_changed_after")

            # Thread 11: mismatch counter does not cross live_at=1 -> live_at=2.
            c11 = {"drill": 0, "after1": False}

            def _r11(path: str, query: str, _body: dict):
                if path == "/_admin/replan":
                    if c11["drill"] == 0:
                        live = 1
                    elif not c11["after1"]:
                        c11["after1"] = True
                        live = 1
                    else:
                        live = 2
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": live}]}
                c11["drill"] += 1
                first, last = (int(n) for n in urllib.parse.parse_qs(query)["range"][0].split("-"))
                return 200, {"source": "nntp", "extents": 1, "generation": "g_1", "size": 100, "range": {"first": first, "last": last}, "rebuilt": 0, "plaintext_sha256": "b" * 64, "match": False}

            u11 = self._start_replan(_r11)
            rc11, rep11 = _run_cli("ops_scrub.py", self._replan_args("prove-uses", u11, ["x_1"], self._uses(1)))
            self.assertEqual(rc11, 1, rep11)
            u11_res = rep11["actions"][0]["data"]["uses"][0]
            self.assertEqual(u11_res["verdict"], "activation_changed")
            self.assertFalse(u11_res["undo_authorized"])

            # Thread 12: two-version prove-full rechecks all recorded uses at the end.
            flag12 = self.tmp / "t12_flag.txt"
            uses12 = [
                {"extent": "x_1", "bucket": "b1", "key": "k1", "generation": "g_1", "size": 100, "seq": 0, "is_current": True, "first": 0, "last": 99, "plain_sha256": "a" * 64},
                {"extent": "x_2", "bucket": "b1", "key": "k2", "generation": "g_2", "size": 100, "seq": 0, "is_current": True, "first": 0, "last": 99, "plain_sha256": "a" * 64},
            ]
            states12 = {
                "x_1": {"extent": "x_1", "generation": "g_1", "stage": "release", "plan_rev": 2, "safety_state": "held", "scrub_result": "repairing", "cipher_sha256": "c" * 64},
                "x_2": {"extent": "x_2", "generation": "g_2", "stage": "release", "plan_rev": 2, "safety_state": "held", "scrub_result": "repairing", "cipher_sha256": "c" * 64},
            }
            psql12 = self.tmp / "t12_psql.py"
            psql12.write_text(
                "#!/usr/bin/env python3\nimport json, pathlib, sys\n"
                f"uses = {uses12!r}\nstates = {states12!r}\nflag = pathlib.Path({str(flag12)!r})\n"
                "sql = sys.argv[-1]\n"
                "if 'FROM generation_extents' in sql:\n"
                "    out = [u for u in uses if f\"'{u['extent']}'\" in sql]\n"
                "    if flag.exists() and \"'x_1'\" in sql:\n"
                "        out.append({'extent': 'x_1', 'bucket': 'b1', 'key': 'k3', 'generation': 'g_3', 'size': 100, 'seq': 0, 'is_current': True, 'first': 0, 'last': 99, 'plain_sha256': 'a' * 64})\n"
                "    print(json.dumps(out))\n"
                "else:\n"
                "    print(json.dumps([v for k, v in states.items() if f\"'{k}'\" in sql]))\n",
                encoding="utf-8",
            )
            os.chmod(psql12, 0o755)
            targets12 = self.tmp / "t12_targets.json"
            targets12.write_text(
                json.dumps([
                    {"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64},
                    {"extent": "x_2", "generation": "g_2", "plan_rev": 1, "cipher_sha256": "c" * 64},
                ]),
                encoding="utf-8",
            )
            held12 = self.tmp / "t12_ver.json"
            held12.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")

            def _make_r12(mutate: bool):
                def _r(path: str, query: str, body: dict):
                    if path == "/_admin/replan":
                        return 200, {"action": "inspect", "rows": [{"extent": e["extent"], "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 5} for e in body["extents"]]}
                    if mutate and path.endswith("/k2"):
                        flag12.write_text("1", encoding="utf-8")
                    gen = "g_1" if path.endswith("/k1") else "g_2"
                    first, last = (int(n) for n in urllib.parse.parse_qs(query)["range"][0].split("-"))
                    return 200, {"source": "nntp", "extents": 1, "generation": gen, "size": 100, "range": {"first": first, "last": last}, "rebuilt": 0, "plaintext_sha256": "a" * 64, "running": {"bytes": last + 1}, "match": True}
                return _r

            u12_bad = self._start_replan(_make_r12(True))
            rc12_bad, rep12_bad = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-full", "--base-url", u12_bad, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(psql12), "--targets-json", str(targets12), "--serving-version-json", str(held12), "--retry-delay-s", "0"])
            self.assertEqual(rc12_bad, 1, rep12_bad)
            self.assertFalse(rep12_bad["actions"][0]["data"]["all_proven"])
            self.assertTrue(rep12_bad["actions"][0]["data"].get("final_uses_changed"))

            flag12.unlink(missing_ok=True)
            u12_ok = self._start_replan(_make_r12(False))
            rc12_ok, rep12_ok = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-full", "--base-url", u12_ok, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(psql12), "--targets-json", str(targets12), "--serving-version-json", str(held12), "--retry-delay-s", "0"])
            self.assertEqual(rc12_ok, 0, rep12_ok)
            self.assertTrue(rep12_ok["actions"][0]["data"]["all_proven"])

        with self.subTest("Thread 13: intent-sweep-check refuses incomplete records coverage unless asserted complete"):
            db_i = json.loads(self.db_file.read_text(encoding="utf-8"))
            orig_intents = list(db_i.get("marked_intents", []))
            try:
                for label, rec_list in (("empty", []), ("unrelated", ["x_other"]), ("partial", ["x_def_1"])):
                    db_i["marked_intents"] = ["x_def_1", "x_def_2"]
                    self.db_file.write_text(json.dumps(db_i), encoding="utf-8")
                    rf = self.tmp / f"t13_{label}.json"
                    rf.write_text(json.dumps(rec_list), encoding="utf-8")
                    rc_i, rep_i = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(rf)])
                    self.assertEqual(rc_i, 2, f"{label}: {rep_i}")
                    self.assertNotIn("ready for INTENT_SWEEP=on", json.dumps(rep_i))
                    self.assertIn("x_def_2", json.dumps(rep_i))

                # Full match passes.
                db_i["marked_intents"] = ["x_def_1", "x_def_2"]
                self.db_file.write_text(json.dumps(db_i), encoding="utf-8")
                rf_full = self.tmp / "t13_full.json"
                rf_full.write_text(json.dumps(["x_def_1", "x_def_2"]), encoding="utf-8")
                self.assertEqual(_run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(rf_full)])[0], 0)

                # Partial with explicit --complete-records-inventory passes and reports unmatched.
                db_i["marked_intents"] = ["x_def_1", "x_def_2"]
                self.db_file.write_text(json.dumps(db_i), encoding="utf-8")
                rf_part = self.tmp / "t13_part.json"
                rf_part.write_text(json.dumps(["x_def_1"]), encoding="utf-8")
                rc_comp, rep_comp = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--defer-part-stamps", "off", "--mark-kept-from-records", str(rf_part), "--complete-records-inventory"])
                self.assertEqual(rc_comp, 0, rep_comp)
                self.assertIn("x_def_2", json.dumps(rep_comp))
            finally:
                db_i["marked_intents"] = orig_intents
                self.db_file.write_text(json.dumps(db_i), encoding="utf-8")

        with self.subTest("Thread 14 & Step 3: exact config/rclone/fence/watch/hold/analytics checks"):
            # Thread 14: AWS s3 nested exact values.
            for label, body in (
                ("16MB0", "[default]\ns3 =\n  multipart_threshold = 16MB0\n  multipart_chunksize = 16MB\n  max_concurrent_requests = 16\n  preferred_transfer_client = classic\n"),
                ("160", "[default]\ns3 =\n  multipart_threshold = 16MB\n  multipart_chunksize = 16MB\n  max_concurrent_requests = 160\n  preferred_transfer_client = classic\n"),
                ("classic_broken", "[default]\ns3 =\n  multipart_threshold = 16MB\n  multipart_chunksize = 16MB\n  max_concurrent_requests = 16\n  preferred_transfer_client = classic-broken\n"),
                ("commented", "[default]\ns3 =\n  # multipart_threshold = 16MB\n  multipart_chunksize = 16MB\n  max_concurrent_requests = 16\n  preferred_transfer_client = classic\n"),
            ):
                cf = self.tmp / f"aws_{label}.ini"
                cf.write_text(body, encoding="utf-8")
                self.assertEqual(_run_cli("ops_storage.py", ["check-client-config", "--aws-config", str(cf)])[0], 2, label)

            # Step 3a: rclone exact tokens (pass via --rclone-flags=... so argparse does not swallow leading dashes).
            for label, flags, exp_check in (
                ("cutoff_suffix", ["--s3-upload-cutoff", "16M0", "--s3-chunk-size", "16M", "--s3-disable-http2"], "rclone_--s3-upload-cutoff"),
                ("http2_suffix", ["--s3-upload-cutoff", "16M", "--s3-chunk-size", "16M", "--s3-disable-http2-fake"], "rclone_--s3-disable-http2"),
            ):
                rc_rc, rep_rc = _run_cli("ops_storage.py", ["check-client-config", f"--rclone-flags={' '.join(flags)}"])
                self.assertEqual(rc_rc, 2, f"{label}: {rep_rc}")
                self.assertIn(exp_check, rep_rc.get("error") or "", f"{label}: {rep_rc}")
            rc_rc_ok, rep_rc_ok = _run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2"])
            self.assertEqual(rc_rc_ok, 0, rep_rc_ok)

            # Step 3b: fence-check exact rule fingerprint boundary.
            ev_on = self.tmp / "s3_ev_on.json"
            ev_on.write_text(json.dumps({"vars": {"EVICTION": "on"}}), encoding="utf-8")
            log_bad_fp = self.tmp / "s3_fp_bad.log"
            log_bad_fp.write_text("evict-sweep-done rule=r100\n", encoding="utf-8")
            log_ok_fp = self.tmp / "s3_fp_ok.log"
            log_ok_fp.write_text("evict-sweep-done rule=r1\n", encoding="utf-8")
            self.assertEqual(_run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_on), "--log-file", str(log_bad_fp), "--expected-rule-fingerprint", "r1"])[0], 2)
            self.assertEqual(_run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_on), "--log-file", str(log_ok_fp), "--expected-rule-fingerprint", "r1"])[0], 0)

            # Step 3c: watch --prev-snapshot {} refuses missing counts.
            empty_prev = self.tmp / "s3_empty_prev.json"
            empty_prev.write_text("{}", encoding="utf-8")
            self.assertEqual(_run_cli("ops_scrub.py", ["watch", *pg, "--backbone", "alpha", "--prev-snapshot", str(empty_prev)])[0], 2)

            # Step 3d: hold-status without --pg-env reports incomplete.
            held_ok = self.tmp / "s3_held.json"
            held_ok.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
            rc_hs, rep_hs = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(held_ok), "--elapsed-since-deploy-secs", "1000"])
            self.assertEqual(rc_hs, 0, rep_hs)
            self.assertIn("incomplete", rep_hs["post_checks"][0]["detail"])

            # Step 3e: analytics r2-per-req refuses missing/non-numeric r2_ops cleanly.
            orig_rows = list(self.state.analytics_rows)
            try:
                for bad_rows in ([{"operation": "HeadObject"}], [{"operation": "HeadObject", "r2_ops": "bad"}]):
                    self.state.analytics_rows = bad_rows
                    p_an = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_observe.py"), "analytics", "--query", "r2-per-req", "--cf-api-base", self.url, "--cf-account-id", "acct1", "--cf-token-file", str(self.tok)], capture_output=True, text=True, check=False)
                    self.assertEqual(p_an.returncode, 1, f"{bad_rows}: {p_an.stdout!r} {p_an.stderr!r}")
                    self.assertEqual(p_an.stderr, "")
                    self.assertFalse(json.loads(p_an.stdout)["ok"])
            finally:
                self.state.analytics_rows = orig_rows

    def test_verdict_8157700702_six_fixes(self) -> None:
        pg = ["--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)]
        verify_script = OPS_DIR.parents[2] / ".agents/skills/verify-velmora-ops/verify_ops.py"

        with self.subTest("1: prove-uses counts mismatches per use"):
            url, calls = self._start_drill(lambda n, _key: "mismatch" if n in (1, 3) else "ok")
            rc, rep = _run_cli("ops_scrub.py", self._replan_args("prove-uses", url, ["x_1"], self._uses(2)))
            self.assertEqual(rc, 0, rep)
            self.assertEqual(len(calls), 4)
            data = rep["actions"][0]["data"]
            self.assertTrue(data["all_proven"])
            uses = data["uses"]
            self.assertEqual(
                [(u["verdict"], u["attempts"], u["mismatches"], u["transient_mismatch"]) for u in uses],
                [("proven", 2, 1, True), ("proven", 2, 1, True)],
            )

            # Control: a single use reading wrong twice is still diagnosed as confirmed_mismatch, with undo_authorized kept false without complete history.
            url_c, _calls_c = self._start_drill(lambda _n, _key: "mismatch")
            rc_c, rep_c = _run_cli("ops_scrub.py", self._replan_args("prove-uses", url_c, ["x_1"], self._uses(1)))
            self.assertEqual(rc_c, 1, rep_c)
            d_c = cast(dict[str, object], cast(list[dict[str, object]], cast(dict[str, object], rep_c)["actions"])[0]["data"])
            u_c = cast(dict[str, object], cast(list[dict[str, object]], d_c["uses"])[0])
            self.assertEqual((u_c["verdict"], u_c["attempts"], u_c["mismatches"], u_c["undo_authorized"]), ("confirmed_mismatch", 2, 2, False))
            self.assertEqual(d_c["undo_targets"], [])
            self.assertIn("complete drill history", str(u_c["undo_refusal_reason"]))
            self.assertNotIn("--action undo", json.dumps(rep_c))

        with self.subTest("2: local-ci-omitted preserves wrapper sibling paths and multicall argv[0]"):
            real_run = subprocess.run
            wrap_dir = self.tmp / "wrap_cargo"
            wrap_dir.mkdir()
            (wrap_dir / "cargo").write_text(
                f"#!{PYTHON}\nimport os, pathlib, sys\n"
                "old = pathlib.Path(__file__).with_name('cargo-slot-original')\n"
                "os.execv(old, [str(old), *sys.argv[1:]])\n",
                encoding="utf-8",
            )
            os.chmod(wrap_dir / "cargo", 0o755)
            (wrap_dir / "cargo-slot-original").write_text("#!/bin/sh\necho NEIGHBOUR_OK\n", encoding="utf-8")
            os.chmod(wrap_dir / "cargo-slot-original", 0o755)
            (wrap_dir / "psql").write_text("#!/bin/sh\necho PSQL_OK\n", encoding="utf-8")
            os.chmod(wrap_dir / "psql", 0o755)

            mc_dir = self.tmp / "multicall_cargo"
            mc_dir.mkdir()
            mc_target = mc_dir / "multicall_tool"
            mc_target.write_text(
                f"#!{PYTHON}\nimport os, sys\n"
                "name = os.path.basename(sys.argv[0])\n"
                "if name != 'cargo':\n"
                "    print(f'WRONG_ARGV0:{name}', file=sys.stderr)\n"
                "    sys.exit(42)\n"
                "print(f'MULTICALL_OK:{name}')\n",
                encoding="utf-8",
            )
            os.chmod(mc_target, 0o755)
            mc_link = mc_dir / "cargo"
            os.symlink(mc_target, mc_link)

            def _exec_cargo_check(argv: list[str], extra_path: str | None, expect: str) -> None:
                outputs: list[tuple[int, str, str]] = []

                def _fake_run(_cmd, **kwargs):
                    proc = real_run(["cargo", "--version"], env=kwargs["env"], capture_output=True, text=True, check=False)
                    outputs.append((proc.returncode, proc.stdout.strip(), proc.stderr.strip()))
                    return subprocess.CompletedProcess(_cmd, 0, stdout="", stderr="")

                env_patch = {"PATH": extra_path} if extra_path is not None else {}
                buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, env_patch),
                    mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run),
                    contextlib.redirect_stdout(buf),
                ):
                    rc_lc = ops_observe.main(["local-ci-omitted", "--pg-host", "127.0.0.1", *argv])
                self.assertEqual(rc_lc, 0, buf.getvalue())
                self.assertEqual(len(outputs), 3)
                for p_rc, p_out, p_err in outputs:
                    self.assertEqual(p_rc, 0, f"cargo failed: out={p_out!r} err={p_err!r}")
                    self.assertIn(expect, p_out)

            # 2a: default options, wrapper on PATH.
            _exec_cargo_check([], f"{wrap_dir}{os.pathsep}{os.environ.get('PATH', '')}", "NEIGHBOUR_OK")
            # 2b: same wrapper named with --cargo-bin.
            _exec_cargo_check(["--psql-bin", str(wrap_dir / "psql"), "--cargo-bin", str(wrap_dir / "cargo")], None, "NEIGHBOUR_OK")
            # 2c: --cargo-bin pointing at a symlink named cargo to a multicall binary.
            resolved_mc = ops_observe._resolve_executable(str(mc_link))
            self.assertEqual(os.path.basename(resolved_mc or ""), "cargo", f"resolved={resolved_mc!r}")
            _exec_cargo_check(["--psql-bin", str(wrap_dir / "psql"), "--cargo-bin", str(mc_link)], None, "MULTICALL_OK:cargo")

        with self.subTest("3: fence-check step 4 matches evict-sweep-done in JSON logs"):
            ev_on = self.tmp / "v8157_ev_on.json"
            ev_on.write_text(json.dumps({"vars": {"EVICTION": "on"}}), encoding="utf-8")
            log_json_ok = self.tmp / "v8157_fp_json_ok.log"
            log_json_ok.write_text('{"level":"warn","msg":"evict-sweep-done rule=r1"}\n', encoding="utf-8")
            log_json_bad = self.tmp / "v8157_fp_json_bad.log"
            log_json_bad.write_text('{"msg":"evict-sweep-done rule=r100"}\n', encoding="utf-8")
            log_plain_ok = self.tmp / "v8157_fp_plain_ok.log"
            log_plain_ok.write_text("evict-sweep-done rule=r1\n", encoding="utf-8")
            rc_j, rep_j = _run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_on), "--log-file", str(log_json_ok), "--expected-rule-fingerprint", "r1"])
            self.assertEqual(rc_j, 0, rep_j)
            self.assertEqual(_run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_on), "--log-file", str(log_json_bad), "--expected-rule-fingerprint", "r1"])[0], 2)
            self.assertEqual(_run_cli("ops_scrub.py", ["fence-check", "--step", "4", "--serving-version-json", str(ev_on), "--log-file", str(log_plain_ok), "--expected-rule-fingerprint", "r1"])[0], 0)

        with self.subTest("4: check-client-config accepts --s3-disable-http2=true and rejects =false"):
            rc_true, rep_true = _run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2=true"])
            self.assertEqual(rc_true, 0, rep_true)
            self.assertEqual(_run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2=false"])[0], 2)
            self.assertEqual(_run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2 --s3-disable-http2=false"])[0], 2)
            self.assertEqual(_run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2-fake"])[0], 2)
            self.assertEqual(_run_cli("ops_storage.py", ["check-client-config", "--rclone-flags=--s3-upload-cutoff 16M --s3-chunk-size 16M --s3-disable-http2"])[0], 0)

        with self.subTest("5: switch-mode --target-mode do --verify-after fails on zero permit holders"):
            psql_empty = self.tmp / "v8157_psql_empty.py"
            psql_empty.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            psql_gate = self.tmp / "v8157_psql_gate.py"
            psql_gate.write_text("#!/usr/bin/env python3\nprint('p1\\tdo-gate:g1\\t1')\n", encoding="utf-8")
            os.chmod(psql_empty, 0o755)
            os.chmod(psql_gate, 0o755)
            common_pm = ["--pg-env", str(self.pg_env), "--traffic-split-percent", "100", "--has-permit-gate-binding"]
            rc_zero, rep_zero = _run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(psql_empty), "--target-mode", "do", "--verify-after"])
            self.assertEqual(rc_zero, 1, rep_zero)
            self.assertIn("nothing proven", rep_zero["post_checks"][0]["detail"])
            # Controls: d1 with zero rows and do with active gate holder still pass.
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(psql_empty), "--target-mode", "d1", "--verify-after"])[0], 0)
            self.assertEqual(_run_cli("ops_permits.py", ["switch-mode", *common_pm, "--psql-bin", str(psql_gate), "--target-mode", "do", "--verify-after"])[0], 0)

        with self.subTest("6: verify_ops launch refuses second launch while first stand-in is alive"):
            import signal

            rd6 = self.tmp / "v8157_double_launch"
            p1 = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(rd6)], capture_output=True, text=True, check=False)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            pid1 = int(json.loads((rd6 / "state.json").read_text(encoding="utf-8"))["pid"])
            pids_to_kill = {pid1}
            try:
                p2 = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(rd6)], capture_output=True, text=True, check=False)
                st_after = json.loads((rd6 / "state.json").read_text(encoding="utf-8"))
                pids_to_kill.add(int(st_after.get("pid", 0)))
                self.assertEqual(p2.returncode, 1, f"second launch succeeded: out={p2.stdout!r} err={p2.stderr!r}")
                self.assertIn("already running", p2.stderr)
                self.assertEqual(int(st_after["pid"]), pid1)
                p_doc = subprocess.run([PYTHON, "-I", str(verify_script), "doctor", "--run-dir", str(rd6)], capture_output=True, text=True, check=False)
                self.assertEqual(p_doc.returncode, 0, p_doc.stdout + p_doc.stderr)
            finally:
                subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(rd6)], capture_output=True, check=False)
                for pid in pids_to_kill:
                    if pid > 0:
                        try:
                            os.kill(pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                for pid in pids_to_kill:
                    if pid <= 0:
                        continue
                    for _ in range(40):
                        try:
                            os.kill(pid, 0)
                            time.sleep(0.05)
                        except ProcessLookupError:
                            break
        _ = pg

    def test_cargo_wrapper_no_recursion_and_launch_cleanup_on_env_write_failure(self) -> None:
        # Part 1: a cargo wrapper calling the next `cargo` on PATH must not recurse when passed via --cargo-bin.
        bin_real = self.tmp / "real_bin"
        bin_wrap = self.tmp / "wrap_bin"
        bin_real.mkdir()
        bin_wrap.mkdir()
        real_cargo = bin_real / "cargo"
        real_cargo.write_text("#!/bin/sh\necho REAL_CARGO:$*\n", encoding="utf-8")
        os.chmod(real_cargo, 0o755)
        wrap_cargo = bin_wrap / "cargo"
        wrap_cargo.write_text(
            "#!/bin/sh\n"
            'self_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)\n'
            'next_path=""\n'
            'OLD_IFS=$IFS; IFS=:\n'
            'for d in $PATH; do [ "$d" = "$self_dir" ] || next_path="${next_path:+$next_path:}$d"; done\n'
            'IFS=$OLD_IFS\n'
            'echo WRAP_CARGO:$*\n'
            'PATH="$next_path" exec cargo "$@"\n',
            encoding="utf-8",
        )
        os.chmod(wrap_cargo, 0o755)
        captured: list[str] = []
        real_run = subprocess.run

        from typing import cast
        def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[0] == "bash":
                env_obj = kwargs.get("env")
                assert isinstance(env_obj, dict)
                p = real_run(["cargo", "--version"], env=cast(dict[str, str], env_obj), capture_output=True, text=True, timeout=5, check=False)
                captured.append(p.stdout)
                return subprocess.CompletedProcess(cmd, p.returncode, stdout=p.stdout, stderr=p.stderr)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.dict(os.environ, {"PATH": f"{bin_wrap}:{bin_real}:{os.environ.get('PATH', '')}"}):
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc_first = ops_observe.main(["local-ci-omitted", "--pg-host", "127.0.0.1", "--cargo-bin", str(wrap_cargo)])
        self.assertEqual(rc_first, 0)
        self.assertEqual(captured, ["WRAP_CARGO:--version\nREAL_CARGO:--version\n"])

        captured.clear()
        with mock.patch.dict(os.environ, {"PATH": f"{bin_real}:{bin_wrap}:{os.environ.get('PATH', '')}"}):
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc_second = ops_observe.main(["local-ci-omitted", "--pg-host", "127.0.0.1", "--cargo-bin", str(wrap_cargo)])
        self.assertEqual(rc_second, 0)
        self.assertEqual(captured, ["WRAP_CARGO:--version\nREAL_CARGO:--version\n"])

        # Outside PATH, with an explicit --psql-bin override that must remain visible to the cargo wrapper.
        bin_psql = self.tmp / "custom_psql_bin"
        bin_psql.mkdir()
        custom_psql = bin_psql / "psql"
        custom_psql.write_text("#!/bin/sh\necho CUSTOM_PSQL:$*\n", encoding="utf-8")
        os.chmod(custom_psql, 0o755)
        psql_wrap = self.tmp / "outside_wrap"
        psql_wrap.mkdir()
        wrap_with_psql = psql_wrap / "cargo"
        wrap_with_psql.write_text(
            "#!/bin/sh\n"
            'psql --version\n'
            'echo OUTSIDE_WRAP:$*\n',
            encoding="utf-8",
        )
        os.chmod(wrap_with_psql, 0o755)
        captured.clear()
        with mock.patch.dict(os.environ, {"PATH": f":{bin_real}::"}):
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc_empty = ops_observe.main(
                    ["local-ci-omitted", "--pg-host", "127.0.0.1", "--psql-bin", str(custom_psql), "--cargo-bin", str(wrap_with_psql)]
                )
        self.assertEqual(rc_empty, 0)
        self.assertEqual(captured, ["CUSTOM_PSQL:--version\nOUTSIDE_WRAP:--version\n"])

        # Verify empty PATH entries (leading/middle/trailing colons) are preserved verbatim when stripping the shim dir.
        path_printer = psql_wrap / "cargo_path"
        path_printer.write_text("#!/bin/sh\nprintf '%s' \"$PATH\"\n", encoding="utf-8")
        os.chmod(path_printer, 0o755)
        captured.clear()
        orig_path_val = f":{bin_real}:{os.environ.get('PATH', '')}:"
        with mock.patch.dict(os.environ, {"PATH": orig_path_val}):
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(io.StringIO()):
                rc_path = ops_observe.main(["local-ci-omitted", "--pg-host", "127.0.0.1", "--cargo-bin", str(path_printer)])
        self.assertEqual(rc_path, 0)
        self.assertEqual(captured, [orig_path_val])

        # Part 2: if writing env.sh fails after stand-in is ready, launch must terminate the spawned stand-in.
        verify_script = OPS_DIR.parents[2] / ".agents/skills/verify-velmora-ops/verify_ops.py"
        rd = self.tmp / "env_write_fail"
        p_fail = subprocess.run(
            [
                PYTHON,
                "-I",
                "-B",
                "-c",
                (
                    "import importlib.util, pathlib, sys\n"
                    f"s = importlib.util.spec_from_file_location('vo', {str(verify_script)!r})\n"
                    "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                    "orig = pathlib.Path.write_text\n"
                    "def fail_env(self, *a, **k):\n"
                    "    if self.name == 'env.sh': raise OSError('disk full')\n"
                    "    return orig(self, *a, **k)\n"
                    "pathlib.Path.write_text = fail_env\n"
                    f"sys.exit(m.main(['launch', '--run-dir', {str(rd)!r}]))\n"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(p_fail.returncode, 0, p_fail.stdout + p_fail.stderr)
        self.assertIn("disk full", p_fail.stderr)
        st_raw = cast(object, json.loads((rd / "state.json").read_text(encoding="utf-8")))
        assert isinstance(st_raw, dict)
        pid_raw = cast(dict[object, object], st_raw).get("pid")
        assert isinstance(pid_raw, int)
        pid = pid_raw
        alive = True
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            alive = False
        self.assertFalse(alive, f"stand-in pid {pid} still alive after launch env.sh failure")

    def test_coderabbit_6d825cdbe_six_threads(self) -> None:
        verify_script = OPS_DIR.parents[2] / ".agents/skills/verify-velmora-ops/verify_ops.py"

        with self.subTest("Thread 1: verify_ops launch rolls back partial files when setup fails"):
            rd1 = self.tmp / "cr6_partial_launch"
            p_fail = subprocess.run(
                [
                    PYTHON,
                    "-I",
                    "-B",
                    "-c",
                    (
                        "import importlib.util, resource, sys; "
                        "resource.setrlimit(resource.RLIMIT_FSIZE, (100, 100)); "
                        f"s = importlib.util.spec_from_file_location('vo', {str(verify_script)!r}); "
                        "m = importlib.util.module_from_spec(s); s.loader.exec_module(m); "
                        f"sys.exit(m.main(['launch', '--run-dir', {str(rd1)!r}]))"
                    ),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_fail.returncode, 0, p_fail.stdout + p_fail.stderr)
            self.assertTrue(not rd1.exists() or not any(rd1.iterdir()), f"partial files left: {list(rd1.iterdir()) if rd1.exists() else []}")
            p_ok = subprocess.run([PYTHON, "-I", str(verify_script), "launch", "--run-dir", str(rd1)], capture_output=True, text=True, check=False)
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            try:
                p_cl = subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(rd1)], capture_output=True, text=True, check=False)
                self.assertEqual(p_cl.returncode, 0, p_cl.stdout + p_cl.stderr)
            finally:
                subprocess.run([PYTHON, "-I", str(verify_script), "cleanup", "--run-dir", str(rd1)], capture_output=True, check=False)

        with self.subTest("Thread 2: local-ci-omitted preserves completed checks on later failure"):
            codes = iter([0, 7])

            def _fake_run(_cmd, **_kwargs):
                return subprocess.CompletedProcess(_cmd, next(codes), stdout="", stderr="boom")

            buf = io.StringIO()
            with mock.patch.object(ops_observe.subprocess, "run", side_effect=_fake_run), contextlib.redirect_stdout(buf):
                rc = ops_observe.main(["local-ci-omitted", "--pg-host", "127.0.0.1"])
            self.assertEqual(rc, 1, buf.getvalue())
            rep = json.loads(buf.getvalue())
            self.assertEqual(len(rep["actions"]), 1, rep)
            self.assertEqual((rep["actions"][0]["action"], rep["actions"][0]["applied"], rep["actions"][0]["detail"]), ("test_pg_inventory", True, "passed"))

        with self.subTest("Threads 3 & 4: prove-uses records live_at, refuses undo without complete history, and scopes rebuilt>0 note"):
            url_m, _calls_m = self._start_drill(lambda _n, _key: "mismatch")
            rc_m, rep_m = _run_cli("ops_scrub.py", self._replan_args("prove-uses", url_m, ["x_1"], self._uses(1)))
            self.assertEqual(rc_m, 1, rep_m)
            data_m = rep_m["actions"][0]["data"]
            self.assertEqual(data_m["uses"][0]["live_at"], 5)
            self.assertFalse(data_m["uses"][0]["undo_authorized"])
            self.assertEqual(data_m["undo_targets"], [])
            self.assertFalse(data_m["history_complete"])
            self.assertNotIn("--action undo", json.dumps(rep_m))
            self.assertIn("No undo authorized", str(cast(dict[str, object], cast(dict[str, object], rep_m)["rollback"])["command"]))
            self.assertIn("cannot be established from the CLI", str(cast(dict[str, object], cast(dict[str, object], rep_m)["rollback"])["notes"]))
            self.assertIn("digest-matching answer with rebuilt>0", rep_m["rollback"]["notes"])
            # Positive control: operator-constructed manual undo target with live_at still works via --action undo.
            undo_file = self.tmp / "cr6_undo_targets.json"
            undo_file.write_text(
                json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64, "live_at": data_m["uses"][0]["live_at"]}]),
                encoding="utf-8",
            )
            rc_u, rep_u = _run_cli(
                "ops_scrub.py",
                [
                    "replan-batch",
                    "--action",
                    "undo",
                    "--base-url",
                    url_m,
                    "--token-file",
                    str(self.tok),
                    "--pg-env",
                    str(self.pg_env),
                    "--psql-bin",
                    str(self.tmp / "replan_psql.py"),
                    "--targets-json",
                    str(undo_file),
                    "--dry-run",
                ],
            )
            self.assertEqual(rc_u, 0, rep_u)

        with self.subTest("Thread 5: prove-full stops after the first failed version"):
            uses5 = [
                {"extent": "x_1", "bucket": "b1", "key": "k1", "generation": "g_1", "size": 100, "seq": 0, "is_current": True, "first": 0, "last": 99, "plain_sha256": "a" * 64},
                {"extent": "x_2", "bucket": "b1", "key": "k2", "generation": "g_2", "size": 100, "seq": 0, "is_current": True, "first": 0, "last": 99, "plain_sha256": "a" * 64},
            ]
            states5 = {
                "x_1": {"extent": "x_1", "generation": "g_1", "stage": "release", "plan_rev": 2, "safety_state": "held", "scrub_result": "repairing", "cipher_sha256": "c" * 64},
                "x_2": {"extent": "x_2", "generation": "g_2", "stage": "release", "plan_rev": 2, "safety_state": "held", "scrub_result": "repairing", "cipher_sha256": "c" * 64},
            }
            psql5 = self.tmp / "cr6_t5_psql.py"
            psql5.write_text(
                "#!/usr/bin/env python3\nimport json, sys\n"
                f"uses = {uses5!r}\nstates = {states5!r}\nsql = sys.argv[-1]\n"
                "if 'FROM generation_extents' in sql:\n"
                "    print(json.dumps([u for u in uses if f\"'{u['extent']}'\" in sql]))\n"
                "else:\n"
                "    print(json.dumps([v for k, v in states.items() if f\"'{k}'\" in sql]))\n",
                encoding="utf-8",
            )
            os.chmod(psql5, 0o755)
            targets5 = self.tmp / "cr6_t5_targets.json"
            targets5.write_text(
                json.dumps([
                    {"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64},
                    {"extent": "x_2", "generation": "g_2", "plan_rev": 1, "cipher_sha256": "c" * 64},
                ]),
                encoding="utf-8",
            )
            held5 = self.tmp / "cr6_t5_ver.json"
            held5.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
            drill_paths: list[str] = []

            def _r5(path: str, _query: str, body: dict):
                if path == "/_admin/replan":
                    return 200, {"action": "inspect", "rows": [{"extent": e["extent"], "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 5} for e in body["extents"]]}
                drill_paths.append(path)
                if path.endswith("/k1"):
                    return 500, {}
                return 200, {"source": "nntp", "extents": 1, "generation": "g_2", "size": 100, "range": {"first": 0, "last": 99}, "rebuilt": 0, "plaintext_sha256": "a" * 64, "running": {"bytes": 100}, "match": True}

            u5 = self._start_replan(_r5)
            rc5, rep5 = _run_cli("ops_scrub.py", ["replan-batch", "--action", "prove-full", "--base-url", u5, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(psql5), "--targets-json", str(targets5), "--serving-version-json", str(held5), "--retry-delay-s", "0"])
            self.assertEqual(rc5, 1, rep5)
            self.assertFalse(rep5["actions"][0]["data"]["all_proven"])
            self.assertEqual(len(rep5["actions"][0]["data"]["versions"]), 1, rep5)
            self.assertFalse(any("/k2" in p for p in drill_paths), drill_paths)

        with self.subTest("Thread 6: check-client-config handles percent signs in AWS INI without traceback"):
            cfg = self.tmp / "cr6_aws_pct.ini"
            cfg.write_text(
                "[default]\n"
                "s3 =\n"
                "  addressing_style = 50%\n"
                "  multipart_threshold = 16MB\n"
                "  multipart_chunksize = 16MB\n"
                "  max_concurrent_requests = 16\n"
                "  preferred_transfer_client = classic\n",
                encoding="utf-8",
            )
            p_pct = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_storage.py"), "check-client-config", "--aws-config", str(cfg)], capture_output=True, text=True, check=False)
            self.assertEqual(p_pct.returncode, 0, p_pct.stdout + p_pct.stderr)
            self.assertEqual(p_pct.stderr, "")
            self.assertTrue(json.loads(p_pct.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
