#!/usr/bin/env python3
"""Stand-in tests for Group 2 ops commands (ops_storage, ops_permits, ops_scrub, ops_observe)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import errno
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse

OPS_DIR = Path(__file__).resolve().parent
PYTHON = sys.executable
sys.path.insert(0, str(OPS_DIR))
import ops_observe  # noqa: E402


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
        self.replan_outcome = "ready"
        self.replan_step = "live"
        self.drill_mode = "proven"
        self.drill_calls = 0
        self.analytics_rows: list[dict] = [{"operation": "HeadObject", "requests": 10, "r2_ops": 0}]


def _start_server(st: Group2StandIn) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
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

        def do_PUT(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            n = int(self.headers.get("Content-Length", "0"))
            if n:
                self.rfile.read(n)
            auth = self.headers.get("Authorization", "")
            # S3 object paths require SigV4 (never Bearer); bucket creation takes Bearer.
            if parsed.path.count("/") >= 2:
                if not auth.startswith("AWS4-HMAC-SHA256 "):
                    self._send(403, "<Error><Code>AccessDenied</Code></Error>")
                    return
                if parsed.path == "/over-quota/key":
                    self._send(403, "<Error><Code>StorageQuotaExceeded</Code></Error>")
                elif self.headers.get("x-kofra-timing") == "1":
                    self._send(200, b"", {"Server-Timing": "auth;dur=1.2, blob;dur=8.4, commit;dur=3.1, total;dur=12.7"})
                else:
                    self._send(200, b"")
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
            "    print(str(len(db['marked_intents'])))\n"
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
            ["gc-preflight", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--now-ms", "1700000000000"],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["pages"], 2)
        self.state.gc_blocked = True
        rc, _ = _run_cli("ops_storage.py", ["gc-preflight", "--base-url", self.url, "--token-file", str(self.tok)])
        self.assertEqual(rc, 2)

        # orphan-check + abort-stale-uploads (refused outside maintenance, works in maintenance).
        rc, _ = _run_cli("ops_storage.py", ["orphan-check", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--now-ms", "1700000000000"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 2)
        self.state.status["maintenance"] = "restore"
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--dry-run"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_storage.py", ["abort-stale-uploads", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)
        self.state.status["maintenance"] = "off"

        # pack-plans + intent-sweep-check + quota-preflight + client & feature checks.
        rc, rep = _run_cli("ops_storage.py", ["pack-plans", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["calls"], 2)

        recs = self.tmp / "recs.json"
        recs.write_text(json.dumps(["x_def_1"]), encoding="utf-8")
        rc, _ = _run_cli("ops_storage.py", ["intent-sweep-check", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--mark-kept-from-records", str(recs)])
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

        rc, _ = _run_cli("ops_storage.py", ["feature-switch-check", "--feature", "BUCKET_VERSIONING", "--gc-mode", "full", "--applied-stage", "0014", "--applied-stage", "0015", "--applied-stage", "0016"])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_storage.py", ["feature-switch-check", "--feature", "BUCKET_VERSIONING", "--gc-mode", "off", "--applied-stage", "0014", "--applied-stage", "0015", "--applied-stage", "0016"])
        self.assertEqual(rc, 0)

    def test_permit_gate_commands(self) -> None:
        rc, rep = _run_cli("ops_permits.py", ["status", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--base-url", self.url, "--token-file", str(self.tok)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(rep["actions"][0]["data"]["gate_holders"]), 1)

        # Sharding change refused while do-gate rows remain.
        rc, _ = _run_cli("ops_permits.py", ["switch-mode", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--target-mode", "d1", "--changing-sharding"])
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

        # hold-status verifies hold AND refuses ending hold due to #570!
        ver_f = self.tmp / "ver.json"
        ver_f.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused", "SCRUB_REPAIRS_PER_RUN": "0"}}), encoding="utf-8")
        rc, _ = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(ver_f), "--elapsed-since-deploy-secs", "1000", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--now-ms", "1700000000000"])
        self.assertEqual(rc, 0)
        rc, rep = _run_cli("ops_scrub.py", ["hold-status", "--serving-versions-json", str(ver_f), "--elapsed-since-deploy-secs", "1000", "--check-end-hold"])
        self.assertEqual(rc, 2)
        self.assertIn("#570", rep["error"])

        # Durability fence + VL015 invalid index drop.
        rc, _ = _run_cli("ops_scrub.py", ["fence-check", "--step", "2", "--serving-version-json", str(ver_f), "--elapsed-secs", "960"])
        self.assertEqual(rc, 0)
        rc, _ = _run_cli("ops_scrub.py", ["invalid-indexes", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql)])
        self.assertEqual(rc, 0)

        # Replan batch: inspect, arm, prove-uses (proven / rebuilt=STOP no undo / overwritten=STOP no undo / mismatch=2 attempts -> undo authorized), prove-full, undo, rollback-precheck.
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
        self.assertTrue(rep["actions"][0]["data"]["uses"][0]["undo_authorized"])
        self.assertEqual(rep["actions"][0]["data"]["uses"][0]["attempts"], 2)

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
        rc, _ = _run_cli("ops_scrub.py", ["replan-batch", "--action", "rollback-precheck", "--pg-env", str(self.pg_env), "--psql-bin", str(self.fake_psql), "--elapsed-secs", "900"])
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
        self.assertEqual(rep["actions"][0]["data"]["hops"]["commit"], 3.1)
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
            rc, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg])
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
            rc_u, rep_u = _run_cli("ops_storage.py", ["abort-stale-uploads", *base, *pg])
            self.assertEqual(rc_u, 1)
            self.assertEqual(len(rep_u["actions"]), 1)
            self.assertIn("up_1", rep_u["actions"][0]["action"])
            self.state.status["maintenance"] = "off"
            # intent-sweep-check partial failure
            recs = self.tmp / "recs2.json"
            recs.write_text(json.dumps(["x_def_1", "x_def_2"]), encoding="utf-8")
            rc_i, rep_i = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--mark-kept-from-records", str(recs)])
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
                    ["intent-sweep-check", *base, *pg, "--mark-kept-from-records", str(recs)],
                )
                self.assertEqual(rc_r, 2, f"expected refusal for {bad_body!r}")
                self.assertFalse(rep_r["ok"])
            recs.write_text("{not valid json", encoding="utf-8")
            rc_inv, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--mark-kept-from-records", str(recs)])
            self.assertEqual(rc_inv, 2)
            # Valid {"extents": [...]} shape is still accepted.
            db = json.loads(self.db_file.read_text(encoding="utf-8"))
            db["marked_intents"] = ["x_def_ok"]
            db.pop("fail_intent", None)
            self.db_file.write_text(json.dumps(db), encoding="utf-8")
            recs.write_text(json.dumps({"extents": ["x_def_ok"]}), encoding="utf-8")
            rc_ok, _ = _run_cli("ops_storage.py", ["intent-sweep-check", *base, *pg, "--mark-kept-from-records", str(recs)])
            self.assertEqual(rc_ok, 0)
        with self.subTest("rollback-precheck refuses when --pg-env is omitted"):
            rc_rb, rep_rb = _run_cli("ops_scrub.py", ["replan-batch", "--action", "rollback-precheck", "--elapsed-secs", "900"])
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
            proc, rep = _run_raw("ops_storage.py", ["gc-preflight", "--base-url", u, "--token-file", str(self.tok)])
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
            self.assertEqual(len(rep["actions"]), 1, label)
            self.assertIn("(call 1)", rep["actions"][0]["action"], label)

        # usage-off rejects non-object /_admin/usage/buckets rather than reporting counters_disabled=True.
        def _uoff_bad(method: str, path: str, _qs: str, _body: bytes):
            if path == "/_admin/status":
                return 200, {"maintenance": "off", "replay_unfinished": False}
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


if __name__ == "__main__":
    unittest.main()
