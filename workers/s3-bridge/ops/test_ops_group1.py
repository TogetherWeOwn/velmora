#!/usr/bin/env python3
"""Stand-in tests for Group 1 ops commands (ops_access, ops_restore, ops_deploy)."""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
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
import ops_access  # noqa: E402
import ops_deploy  # noqa: E402
import ops_lib  # noqa: E402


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


class StandInState:
    def __init__(self) -> None:
        self.status = {
            "maintenance": "off",
            "replay_unfinished": False,
            "catalogue_rolled_back": False,
            "catalogue_id_mismatch": False,
            "write_fence": None,
        }
        self.keys: dict[str, dict] = {
            "AKVLexisting": {
                "access_key_id": "AKVLexisting",
                "kind": "s3",
                "status": "active",
                "created_at": 1700000000000,
                "grants": [{"bucket": "bkt-a", "perm": "rw"}],
            },
            "APVLwebdav": {
                "access_key_id": "APVLwebdav",
                "kind": "app_password",
                "status": "active",
                "created_at": 1700000000000,
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            },
            "AIVLinternal01": {
                "access_key_id": "AIVLinternal01",
                "kind": "internal",
                "status": "active",
                "created_at": 1700000000000,
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            },
        }
        self.key_owners: dict[str, str] = {"AKVLexisting": "admin", "APVLwebdav": "admin", "AIVLinternal01": "admin"}
        self.minted_secret = secrets.token_hex(20)
        self.sigv4_seed = secrets.token_hex(20)  # Random for each test, never a real credential.
        self.buckets: dict[str, dict] = {
            "bkt-a": {"empty": False, "owner": "admin"},
            "bkt-stale": {"empty": True, "owner": "admin"},
        }
        self.revoke_fail_once = False
        self.revoke_always_fail = False
        self.assign_fail_once = False
        self.assign_committed = threading.Event()
        self.assign_hold: threading.Event | None = None
        self.fail_next_list_keys = False
        self.cf_versions: list[dict] = []
        self.requests: list[tuple[str, str]] = []


def _start_server(state: StandInState) -> tuple[ThreadingHTTPServer, str]:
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

        def _signed_by_existing_key(self) -> bool:
            """Check SigV4 over the path as sent, as the Worker does."""
            m = re.fullmatch(
                r"AWS4-HMAC-SHA256 Credential=AKVLexisting/(\d{8}/auto/s3/aws4_request), SignedHeaders=([^,]+), Signature=(\w+)",
                self.headers.get("Authorization", ""),
            )
            if not m:
                return False
            scope, signed, signature = m.groups()
            fields = "".join(f"{n}:{self.headers[n]}\n" for n in signed.split(";"))
            canonical = "\n".join(["GET", self.path, "", fields, signed, self.headers["x-amz-content-sha256"]])
            digest = hashlib.sha256(canonical.encode()).hexdigest()
            to_sign = "\n".join(["AWS4-HMAC-SHA256", self.headers["x-amz-date"], scope, digest])
            mac = ("AWS4" + state.sigv4_seed).encode()
            for part in (*scope.split("/"), to_sign):
                mac = hmac.digest(mac, part.encode(), "sha256")
            return hmac.compare_digest(mac.hex(), signature)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.requests.append(("GET", parsed.path))
            if parsed.path in ("/presign/test.txt", "/sandbox/test.html") and "Authorization" in self.headers:
                self._send(400, "<Error><Code>InvalidRequest</Code></Error>")
            elif (parsed.path in ("/recent", "/recent/") or parsed.path.startswith("/recent/")) and not self._signed_by_existing_key():
                self._send(403, "<Error><Code>AccessDenied</Code></Error>")
            elif parsed.path in ("/recent", "/recent/"):
                self._send(200, b"<ListBucketResult/>")
            elif parsed.path == "/_admin/status":
                self._send(200, state.status)
            elif parsed.path == "/_admin/keys":
                if state.fail_next_list_keys:
                    state.fail_next_list_keys = False
                    self._send(500, {"error": "InternalError"})
                    return
                # Match admin.rs list_keys shape strictly (never includes principal/tenant).
                wire_keys = [
                    {
                        "access_key_id": k["access_key_id"],
                        "kind": k["kind"],
                        "status": k.get("status", "active"),
                        "created_at": k.get("created_at", 1),
                        "grants": k.get("grants", []),
                    }
                    for k in state.keys.values()
                ]
                self._send(200, {"keys": wire_keys, "next": None})
            elif parsed.path == "/v1/readiness":
                auth = self.headers.get("Authorization", "")
                if not auth:
                    self._send(401, {"error": "unauthenticated"})
                else:
                    self._send(200, {"status": "ready"})
            elif parsed.path == "/presign/test.txt":
                self._send(200, b"hello")
            elif parsed.path == "/sandbox/test.html":
                self._send(
                    200,
                    b"<h1>hi</h1>",
                    {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"},
                )
            elif parsed.path in ("/recent/object.txt", "/recent/r%C3%A9sum%C3%A9%201%2B1.txt"):
                self._send(200, b"ok")
            elif parsed.path.startswith("/recent/"):
                self._send(404, "<Error><Code>NoSuchKey</Code></Error>")
            elif parsed.path == "/no-grant/object.txt":
                self._send(404, "<Error><Code>NoSuchBucket</Code></Error>")
            elif parsed.path.startswith("/accounts/") and parsed.path.endswith("/versions"):
                self._send(200, {"result": {"items": state.cf_versions}})
            elif parsed.path == "/redirect-trap":
                self._send(302, b"", {"Location": "http://127.0.0.1:9/leak"})
            elif parsed.path == "/":
                self._send(403, "<Error><Code>AccessDenied</Code></Error>")
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.requests.append(("POST", parsed.path))
            body = self._read_json()
            if parsed.path == "/_admin/keys":
                if len(body["buckets"]) > 32:
                    self._send(400, {"error": "InvalidArgument", "message": "too many buckets"})
                    return
                for b in body["buckets"]:
                    binfo = state.buckets.get(b)
                    if binfo is None:
                        self._send(404, {"error": "NoSuchBucket", "bucket": b})
                        return
                    if binfo.setdefault("owner", "admin") != "admin":
                        self._send(409, {"error": "CrossOwnerGrantRefused", "bucket": b})
                        return
                akid = "AKVLminted001"
                grants = [{"bucket": b, "perm": body["perm"]} for b in body["buckets"]]
                state.keys[akid] = {
                    "access_key_id": akid,
                    "kind": body.get("kind", "s3"),
                    "status": "active",
                    "grants": grants,
                }
                state.key_owners[akid] = "admin"
                self._send(201, {"access_key_id": akid, "secret": state.minted_secret, "perm": body["perm"], "kind": body.get("kind", "s3")})
            elif parsed.path.startswith("/_admin/keys/") and parsed.path.endswith("/grants"):
                akid = parsed.path.split("/")[3]
                k = state.keys.get(akid)
                if not k:
                    self._send(404, {"error": "NoSuchAccessKey"})
                    return
                binfo = state.buckets.get(body["bucket"])
                if binfo is None:
                    self._send(404, {"error": "NoSuchBucket", "bucket": body["bucket"]})
                    return
                if binfo.setdefault("owner", "admin") != state.key_owners.setdefault(akid, "admin"):
                    self._send(409, {"error": "CrossOwnerGrantRefused", "bucket": body["bucket"]})
                    return
                for g in k["grants"]:
                    if g["bucket"] == body["bucket"]:
                        g["perm"] = body["perm"]
                        self._send(200, {"access_key_id": akid, "bucket": body["bucket"], "perm": body["perm"]})
                        return
                k["grants"].append({"bucket": body["bucket"], "perm": body["perm"]})
                self._send(200, {"access_key_id": akid, "bucket": body["bucket"], "perm": body["perm"]})
            elif parsed.path.startswith("/_admin/tenants/") and parsed.path.endswith("/assign"):
                if state.assign_fail_once:
                    state.assign_fail_once = False
                    self._send(503, {"error": "SlowDown"})
                    return
                tenant = parsed.path.split("/")[3]
                move_buckets = list(dict.fromkeys(body.get("buckets", [])))
                move_keys = list(dict.fromkeys(body.get("keys", [])))
                missing_b = [b for b in move_buckets if b not in state.buckets]
                if missing_b:
                    self._send(404, {"error": "NoSuchBucket", "bucket": missing_b[0]})
                    return
                missing_k = [k for k in move_keys if k not in state.keys]
                if missing_k:
                    self._send(404, {"error": "NoSuchAccessKey", "key": missing_k[0]})
                    return
                move_bset = set(move_buckets)
                move_kset = set(move_keys)
                post_bkt_owner = {
                    b: (tenant if b in move_bset else info.setdefault("owner", "admin"))
                    for b, info in state.buckets.items()
                }
                cross_grants = []
                for k in move_keys:
                    for g in state.keys[k].get("grants", []):
                        if post_bkt_owner.get(g["bucket"], "admin") != tenant:
                            cross_grants.append({"key": k, "bucket": g["bucket"]})
                if cross_grants and not body.get("drop_other_grants", False):
                    self._send(409, {"error": "CrossOwnerGrantRefused", "grants": cross_grants})
                    return
                # Match DROP_CROSS_GRANTS and DROP_OLD_OWNER_GRANTS in sql/reassign.rs.
                if cross_grants:
                    for k in move_keys:
                        state.keys[k]["grants"] = [
                            g for g in state.keys[k].get("grants", []) if post_bkt_owner.get(g["bucket"], "admin") == tenant
                        ]
                for kid, k in state.keys.items():
                    if kid in move_kset:
                        continue
                    k_owner = state.key_owners.setdefault(kid, "admin")
                    if k_owner == tenant:
                        continue
                    k["grants"] = [
                        g
                        for g in k.get("grants", [])
                        if not (g["bucket"] in move_bset and state.buckets[g["bucket"]].setdefault("owner", "admin") == k_owner)
                    ]
                for b in move_buckets:
                    state.buckets[b]["owner"] = tenant
                for k in move_keys:
                    state.key_owners[k] = tenant
                state.assign_committed.set()
                if state.assign_hold is not None:
                    state.assign_hold.wait(60)
                    self.close_connection = True
                    return
                self._send(200, {"tenant": tenant, "buckets": body.get("buckets", []), "keys": body.get("keys", []), "drop_other_grants": body.get("drop_other_grants", False)})
            else:
                self._send(404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.requests.append(("DELETE", parsed.path))
            if parsed.path.startswith("/_admin/keys/"):
                if state.revoke_always_fail:
                    self._send(500, {"error": "InternalError"})
                    return
                if state.revoke_fail_once:
                    state.revoke_fail_once = False
                    self._send(500, {"error": "InternalError"})
                    return
                akid = parsed.path.split("/")[3]
                if akid in state.keys:
                    del state.keys[akid]
                    self._send(204, b"")
                else:
                    self._send(404, {"error": "NoSuchAccessKey"})
            elif parsed.path.startswith("/"):
                bkt = parsed.path.lstrip("/")
                info = state.buckets.get(bkt)
                if not info:
                    self._send(404, "NoSuchBucket")
                elif not info["empty"]:
                    self._send(409, "BucketNotEmpty")
                else:
                    del state.buckets[bkt]
                    self._send(204, b"")
            else:
                self._send(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


class Group1OpsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.tok = _write_0600(self.tmp / "admin.tok", "a" * 40)
        self.state = StandInState()
        self.srv, self.url = _start_server(self.state)

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.td.cleanup()

    def test_access_mint_grant_assign_revoke_lifecycle(self) -> None:
        out_creds = self.tmp / "minted.env"
        # Dry run makes no POST.
        rc, rep = _run_cli(
            "ops_access.py",
            ["mint-key", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-a", "--perm", "ro", "--dry-run"],
        )
        self.assertEqual(rc, 0)
        self.assertFalse(rep["actions"][0]["applied"])
        self.assertNotIn("AKVLminted001", self.state.keys)

        # Apply mints and writes secret only to 0600 file.
        rc, rep = _run_cli(
            "ops_access.py",
            ["mint-key", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(out_creds)],
        )
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertEqual(stat.S_IMODE(out_creds.stat().st_mode), 0o600)
        self.assertIn(f"SECRET_ACCESS_KEY={self.state.minted_secret}", out_creds.read_text(encoding="utf-8"))
        self.assertNotIn(self.state.minted_secret, json.dumps(rep))

        # Narrowing rw -> ro is refused in pre-check (exit 2).
        rc, rep = _run_cli(
            "ops_access.py",
            ["grant-key", "--base-url", self.url, "--token-file", str(self.tok), "--key-id", "AKVLexisting", "--bucket", "bkt-a", "--perm", "ro"],
        )
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])

        # Widening ro -> rw succeeds and verifies via post-check.
        rc, rep = _run_cli(
            "ops_access.py",
            ["grant-key", "--base-url", self.url, "--token-file", str(self.tok), "--key-id", "AKVLminted001", "--bucket", "bkt-a", "--perm", "rw"],
        )
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])

        # Assign retries transient 503 and emits inverse rollback command when prior owner is given.
        self.state.assign_fail_once = True
        rc, rep = _run_cli(
            "ops_access.py",
            [
                "assign-tenant",
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
                "--tenant",
                "t_0123456789abcdef",
                "--previous-owner",
                "admin",
                "--bucket",
                "bkt-a",
                "--key",
                "AKVLminted001",
                "--retry-delay-s",
                "0",
            ],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(self.state.buckets["bkt-a"].get("owner"), "t_0123456789abcdef")
        self.assertEqual(self.state.key_owners.get("AKVLminted001"), "t_0123456789abcdef")
        self.assertIn(
            "--tenant admin --previous-owner t_0123456789abcdef --bucket bkt-a --key AKVLminted001",
            rep["rollback"]["command"],
        )
        self.assertNotIn("grant-key --base-url", "\n".join(l for l in rep["rollback"]["command"].splitlines() if "AIVLinternal01" in l))
        self.assertIn("AIVLinternal01", rep["rollback"]["notes"])

        # App password revoke refuses without --confirm-permanent.
        rc, _ = _run_cli(
            "ops_access.py",
            ["revoke-key", "--base-url", self.url, "--token-file", str(self.tok), "--key-id", "APVLwebdav"],
        )
        self.assertEqual(rc, 2)
        self.assertIn("APVLwebdav", self.state.keys)

        # Standard revoke retries 500 and post-checks absence.
        self.state.revoke_fail_once = True
        rc, rep = _run_cli(
            "ops_access.py",
            ["revoke-key", "--base-url", self.url, "--token-file", str(self.tok), "--key-id", "AKVLminted001", "--retry-delay-s", "0"],
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("AKVLminted001", self.state.keys)

    def test_assign_tenant_killed_before_the_answer_leaves_the_way_back(self) -> None:
        # Nothing in the process runs after SIGKILL, so what is read here was written before the answer.
        pg_env = _write_0600(self.tmp / "pg_kill.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
        fake_psql = self.tmp / "fake_kill_psql.py"
        fake_psql.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "sql = sys.argv[-1]\n"
            "if 'FROM buckets' in sql:\n"
            "    print(json.dumps([{'id': 'b_a', 'name': 'bkt-a', 'owner': 'admin'}]))\n"
            "elif 'FROM access_keys' in sql:\n"
            "    print(json.dumps([\n"
            "        {'access_key_id': 'AKVLexisting', 'principal': 'admin', 'wrap_version': 1, 'prefix_map_json': None},\n"
            "        {'access_key_id': 'APVLwebdav', 'principal': 'admin', 'wrap_version': 1, 'prefix_map_json': None},\n"
            "    ]))\n",
            encoding="utf-8",
        )
        os.chmod(fake_psql, 0o755)
        self.state.assign_hold = threading.Event()
        self.addCleanup(self.state.assign_hold.set)
        args = [
            "--base-url",
            self.url,
            "--token-file",
            str(self.tok),
            "--tenant",
            "t_0123456789abcdef",
            "--pg-env",
            str(pg_env),
            "--psql-bin",
            str(fake_psql),
        ]
        with subprocess.Popen(
            [PYTHON, "-I", str(OPS_DIR / "ops_access.py"), "assign-tenant", *args, "--bucket", "bkt-a", "--key", "AKVLexisting"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as proc:
            committed = self.state.assign_committed.wait(30)
            proc.kill()
            out, err = proc.communicate(timeout=30)
        self.assertTrue(committed, err)
        self.assertEqual(out, "")
        self.assertIn(f"--tenant admin --previous-owner t_0123456789abcdef --pg-env {pg_env} --psql-bin {fake_psql} --bucket bkt-a --key AKVLexisting\n", err)
        self.assertIn("--key-id APVLwebdav --bucket bkt-a --perm ro\n", err)
        self.assertIn("AKVLexisting:bkt-a=rw", err)
        self.assertIn("AIVLinternal01:bkt-a=ro", err)

    def test_verify_restore_post_reads_the_object_as_an_s3_client(self) -> None:
        good = _write_0600(self.tmp / "good.env", f"ACCESS_KEY_ID=AKVLexisting\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
        wrong = _write_0600(self.tmp / "wrong.env", f"ACCESS_KEY_ID=AKVLexisting\nSECRET_ACCESS_KEY={secrets.token_hex(20)}\n")
        base = ["verify-restore-post", "--base-url", self.url, "--token-file", str(self.tok)]
        obj = "/recent/object.txt"
        for label, extra, want_rc, want_text in (
            ("plain key", ["--probe-object-path", obj, "--s3-creds-file", str(good)], 0, "HTTP 200"),
            ("raw key", ["--probe-object-path", "/recent/résumé 1+1.txt", "--s3-creds-file", str(good)], 0, "HTTP 200"),
            ("encoded key", ["--probe-object-path", "/recent/r%C3%A9sum%C3%A9%201%2B1.txt", "--s3-creds-file", str(good)], 0, "HTTP 200"),
            ("missing object", ["--probe-object-path", "/recent/gone.txt", "--s3-creds-file", str(good)], 2, 'HTTP 404 NoSuchKey"'),
            ("no grant", ["--probe-object-path", "/no-grant/object.txt", "--s3-creds-file", str(good)], 2, "HTTP 404 NoSuchBucket; before another replay"),
            ("wrong secret", ["--probe-object-path", obj, "--s3-creds-file", str(wrong)], 2, "HTTP 403 AccessDenied; before another replay"),
            ("no credentials", ["--probe-object-path", obj], 2, "required together"),
            ("no object", ["--s3-creds-file", str(good)], 2, "required together"),
            ("presigned path", ["--probe-object-path", f"{obj}?X-Amz-Expires=60", "--s3-creds-file", str(good)], 2, "pass no presigned URL"),
            ("no inputs", [], 2, "--probe-object-path with --s3-creds-file"),
        ):
            with self.subTest(label):
                self.state.requests.clear()
                rc, rep = _run_cli("ops_restore.py", [*base, *extra])
                self.assertEqual(rc, want_rc, rep)
                self.assertIn(want_text, json.dumps(rep["pre_checks"]))
                sent = any(path.endswith(".txt") for _, path in self.state.requests)
                self.assertEqual(sent, "HTTP" in want_text)

    def test_printed_way_back_restores_what_was_there(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        self.state.buckets["billing"] = {"empty": False, "owner": "admin"}
        self.state.buckets["app"] = {"empty": False, "owner": "admin"}
        self.state.keys["AKVLmix"] = {
            "access_key_id": "AKVLmix",
            "kind": "s3",
            "grants": [{"bucket": "app", "perm": "rw"}, {"bucket": "billing", "perm": "ro"}],
        }
        self.state.key_owners["AKVLmix"] = "admin"
        pg_admin_env = _write_0600(self.tmp / "pg_admin.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
        fake_admin_psql = self.tmp / "fake_admin_psql.py"
        fake_admin_psql.write_text(
            "#!/usr/bin/env python3\n"
            "import json, re, sys\n"
            "sql = sys.argv[-1]\n"
            "if 'FROM buckets' in sql:\n"
            "    print(json.dumps([\n"
            "        {'id': 'b_a', 'name': 'bkt-a', 'owner': 'admin'},\n"
            "        {'id': 'b_app', 'name': 'app', 'owner': 'admin'},\n"
            "        {'id': 'b_bill', 'name': 'billing', 'owner': 'admin'},\n"
            "    ]))\n"
            "elif 'FROM access_keys' in sql:\n"
            "    m = re.search(r'WHERE\\s+\\S+\\s+IN\\s*\\(([^)]*)\\)', sql)\n"
            "    ids = re.findall(r\"'([^']*)'\", m.group(1)) if m else []\n"
            "    print(json.dumps([{'access_key_id': i, 'principal': 'admin', 'wrap_version': 1, 'prefix_map_json': None} for i in ids]))\n",
            encoding="utf-8",
        )
        os.chmod(fake_admin_psql, 0o755)
        with self.subTest("assign-tenant fails on unknown bucket and names saved grants on valid bucket"):
            rc_404, rep_404 = _run_cli("ops_access.py", ["assign-tenant", *base, "--tenant", "t_0123456789abcdef", "--previous-owner", "admin", "--bucket", "no-such-bucket"])
            self.assertEqual(rc_404, 1)
            self.assertIn("404", rep_404["error"])
            rc, rep = _run_cli("ops_access.py", ["assign-tenant", *base, "--tenant", "t_0123456789abcdef", "--previous-owner", "admin", "--bucket", "billing"])
            self.assertEqual(rc, 0)
            self.assertIn("1 dropped grant", rep["rollback"]["notes"])
            self.assertIn("AKVLmix", json.dumps(rep))
            self.assertEqual(
                rep["actions"][0]["data"]["saved_grants"],
                [
                    {
                        "key_id": "AKVLmix",
                        "bucket": "billing",
                        "perm": "ro",
                        "dropped_by_move": True,
                        "path_limit_status": "unknown",
                        "prefix": None,
                    }
                ],
            )
        with self.subTest("revoke-key does not widen billing"):
            self.state.buckets["billing"]["owner"] = "admin"
            self.state.keys["AKVLmix"]["grants"] = [{"bucket": "app", "perm": "rw"}, {"bucket": "billing", "perm": "ro"}]
            rc, rep = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "AKVLmix", "--pg-env", str(pg_admin_env), "--psql-bin", str(fake_admin_psql)],
            )
            self.assertEqual(rc, 0)
            cmd = rep["rollback"]["command"]
            self.assertNotRegex(cmd, r"--bucket billing.*--perm rw")
            lines = cmd.splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("--perm ro", lines[0])
            self.assertIn("--bucket app --perm rw", lines[1])
            # Execute the exact printed replacement commands and verify exact grants without widening.
            repl_creds = self.tmp / "repl.env"
            mint_argv = shlex.split(lines[0].replace("<0600-creds-file>", str(repl_creds)))[2:]
            rc_m, rep_m = _run_cli("ops_access.py", mint_argv)
            self.assertEqual(rc_m, 0)
            new_id = rep_m["actions"][0]["data"]["access_key_id"]
            grant_argv = shlex.split(lines[1].replace("<new-key-id>", new_id))[2:]
            rc_g, _ = _run_cli("ops_access.py", grant_argv)
            self.assertEqual(rc_g, 0)
            grants = {g["bucket"]: g["perm"] for g in self.state.keys[new_id]["grants"]}
            self.assertEqual(grants, {"app": "rw", "billing": "ro"})
        with self.subTest("mint-key checks out-file before minting and app_password rollback works"):
            before_keys = set(self.state.keys)
            rc, _ = _run_cli("ops_access.py", ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro"])
            self.assertEqual(rc, 2)
            self.assertEqual(set(self.state.keys), before_keys)
            missing_dir_file = self.tmp / "no_such_dir" / "creds.env"
            rc, _ = _run_cli("ops_access.py", ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(missing_dir_file)])
            self.assertEqual(rc, 2)
            self.assertEqual(set(self.state.keys), before_keys)
            ap_creds = self.tmp / "ap.env"
            rc, rep = _run_cli(
                "ops_access.py",
                ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--kind", "app_password", "--out-file", str(ap_creds)],
            )
            self.assertEqual(rc, 0)
            self.assertIn("--confirm-permanent", rep["rollback"]["command"])
            ap_id = rep["actions"][0]["data"]["access_key_id"]
            # Existing credential file is refused unless --overwrite is explicitly set.
            prior_text = ap_creds.read_text(encoding="utf-8")
            rc_exist, rep_exist = _run_cli(
                "ops_access.py",
                ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(ap_creds)],
            )
            self.assertEqual(rc_exist, 2)
            self.assertIn("--overwrite", rep_exist["error"])
            self.assertEqual(ap_creds.read_text(encoding="utf-8"), prior_text)
            rc_ow, _ = _run_cli(
                "ops_access.py",
                ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(ap_creds), "--overwrite"],
            )
            self.assertEqual(rc_ow, 0)
            self.assertEqual(stat.S_IMODE(ap_creds.stat().st_mode), 0o600)
            rc_rev, _ = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", ap_id, "--confirm-permanent"])
            self.assertEqual(rc_rev, 0)
        with self.subTest("post-mint file write failure auto-revokes or names live key without leaking secret"):
            fail_out = self.tmp / "post_mint_fail.env"
            buf = io.StringIO()
            with mock.patch.object(ops_access, "write_private_file", side_effect=OSError(errno.ENOSPC, "No space left on device")):
                with mock.patch.object(sys, "stdout", buf):
                    rc_auto = ops_access.main(["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(fail_out)])
            rep_auto = json.loads(buf.getvalue())
            self.assertEqual(rc_auto, 1)
            self.assertFalse(rep_auto["ok"])
            self.assertNotIn(self.state.minted_secret, buf.getvalue())
            auto_id = rep_auto["actions"][0]["data"]["access_key_id"]
            self.assertNotIn(auto_id, self.state.keys)
            self.assertIn(auto_id, rep_auto["error"])

            self.state.revoke_always_fail = True
            buf2 = io.StringIO()
            try:
                with mock.patch.object(ops_access, "write_private_file", side_effect=OSError(errno.ENOSPC, "No space left on device")):
                    with mock.patch.object(sys, "stdout", buf2):
                        rc_live = ops_access.main(["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(fail_out), "--retry-delay-s", "0"])
            finally:
                self.state.revoke_always_fail = False
            rep_live = json.loads(buf2.getvalue())
            self.assertEqual(rc_live, 1)
            self.assertNotIn(self.state.minted_secret, buf2.getvalue())
            live_id = rep_live["actions"][0]["data"]["access_key_id"]
            self.assertIn(live_id, self.state.keys)
            self.assertIn(live_id, rep_live["rollback"]["command"])
            self.assertIn("revoke-key", rep_live["rollback"]["command"])
        with self.subTest("grant-key rollback preserves pre-change grants and app_password confirm, real key shape names tenant route"):
            rc_gw, rep_gw = _run_cli(
                "ops_access.py",
                [
                    "grant-key",
                    *base,
                    "--key-id",
                    "APVLwebdav",
                    "--bucket",
                    "bkt-a",
                    "--perm",
                    "rw",
                    "--pg-env",
                    str(pg_admin_env),
                    "--psql-bin",
                    str(fake_admin_psql),
                ],
            )
            self.assertEqual(rc_gw, 0)
            self.assertIn("--confirm-permanent", rep_gw["rollback"]["command"])
            self.assertIn("--perm ro", rep_gw["rollback"]["command"])
            self.assertEqual(rep_gw["actions"][0]["data"]["pre_change_grants"], [{"bucket": "bkt-a", "perm": "ro"}])
            self.assertEqual(rep_gw["actions"][0]["data"]["path_limit_status"], "verified_none")
            # Real GET /_admin/keys response shape (5 fields only, no principal/tenant).
            self.state.keys["AKVLten"] = {
                "access_key_id": "AKVLten",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "tenant-bucket", "perm": "rw"}],
            }
            rc_tr, rep_tr = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", "AKVLten"])
            self.assertEqual(rc_tr, 0)
            self.assertIn("path limit", rep_tr["rollback"]["command"].lower())
            self.assertNotIn("ops_access.py mint-key", rep_tr["rollback"]["command"])
            self.assertIn("path limit", rep_tr["rollback"]["notes"].lower())
            # With authoritative --pg-env lookup, tenant S3, APVL, and scoped ASVL keys get exact kind/scope guidance.
            pg_owner_env = _write_0600(self.tmp / "pg_owner.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
            fake_owner_psql = self.tmp / "fake_owner_psql.py"
            fake_owner_psql.write_text(
                "#!/usr/bin/env python3\n"
                "import json, re, sys\n"
                "sql = sys.argv[-1]\n"
                "m = re.search(r'WHERE\\s+\\S+\\s+IN\\s*\\(([^)]*)\\)', sql)\n"
                "ids = re.findall(r\"'([^']*)'\", m.group(1)) if m else []\n"
                "if 'FROM access_keys' in sql:\n"
                "    print(json.dumps([{'access_key_id': i, 'principal': 't_0123456789abcdef', 'wrap_version': 1, 'prefix_map_json': None} for i in ids]))\n"
                "else:\n"
                "    print('[]')\n",
                encoding="utf-8",
            )
            os.chmod(fake_owner_psql, 0o755)
            # Unknown-owner APVL key without --pg-env still mentions assign-tenant fallback and refuses mint-key.
            self.state.keys["APVLunk"] = {
                "access_key_id": "APVLunk",
                "kind": "app_password",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            }
            rc_apu, rep_apu = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", "APVLunk", "--confirm-permanent"])
            self.assertEqual(rc_apu, 0)
            self.assertNotIn("ops_access.py mint-key", rep_apu["rollback"]["command"])
            self.assertIn("path limit", rep_apu["rollback"]["notes"].lower())
            self.state.keys["AKVLten2"] = {
                "access_key_id": "AKVLten2",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "tenant-bucket", "perm": "ro"}],
            }
            rc_tr2, rep_tr2 = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "AKVLten2", "--pg-env", str(pg_owner_env), "--psql-bin", str(fake_owner_psql)],
            )
            self.assertEqual(rc_tr2, 0)
            self.assertIn("/v1/tenants/t_0123456789abcdef/keys", rep_tr2["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep_tr2["rollback"]["command"])
            # When PG verifies wrap_version=1 and key owner is unknown (not in PG), unknown_owner note mentions /v1/tenants/.
            fake_miss_psql = self.tmp / "fake_miss_psql.py"
            fake_miss_psql.write_text(
                "#!/usr/bin/env python3\n"
                "import json, re, sys\n"
                "sql = sys.argv[-1]\n"
                "m = re.search(r'WHERE\\s+\\S+\\s+IN\\s*\\(([^)]*)\\)', sql)\n"
                "ids = re.findall(r\"'([^']*)'\", m.group(1)) if m else []\n"
                "if 'FROM access_keys' in sql:\n"
                "    print(json.dumps([{'access_key_id': i, 'principal': None, 'wrap_version': 1, 'prefix_map_json': None} for i in ids]))\n"
                "else:\n"
                "    print('[]')\n",
                encoding="utf-8",
            )
            os.chmod(fake_miss_psql, 0o755)
            self.state.keys["AKVLten3"] = {
                "access_key_id": "AKVLten3",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "tenant-bucket", "perm": "ro"}],
            }
            rc_tr3, rep_tr3 = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "AKVLten3", "--pg-env", str(pg_owner_env), "--psql-bin", str(fake_miss_psql)],
            )
            self.assertEqual(rc_tr3, 0)
            self.assertIn("/v1/tenants/", json.dumps(rep_tr3["rollback"]))
            self.assertIn("unknown", rep_tr3["rollback"]["notes"].lower())
            self.assertNotIn("ops_access.py mint-key", rep_tr3["rollback"]["command"])
            self.state.keys["APVLten01"] = {
                "access_key_id": "APVLten01",
                "kind": "app_password",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "tenant-bucket", "perm": "rw"}],
            }
            rc_ap, rep_ap = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "APVLten01", "--confirm-permanent", "--pg-env", str(pg_owner_env), "--psql-bin", str(fake_owner_psql)],
            )
            self.assertEqual(rc_ap, 0)
            self.assertNotIn("POST /v1/tenants/", rep_ap["rollback"]["command"])
            self.assertIn("--kind app_password", rep_ap["rollback"]["command"])
            self.assertIn("--previous-owner admin", rep_ap["rollback"]["command"])
            self.assertIn("--drop-other-grants", rep_ap["rollback"]["command"])
            self.state.keys["ASVLscoped01"] = {
                "access_key_id": "ASVLscoped01",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "tenant-bucket", "perm": "ro"}],
            }
            rc_as, rep_as = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "ASVLscoped01", "--pg-env", str(pg_owner_env), "--psql-bin", str(fake_owner_psql)],
            )
            self.assertEqual(rc_as, 0)
            self.assertIn("original scope", rep_as["rollback"]["command"].lower())
            self.assertIn("prefixes", rep_as["rollback"]["command"].lower())
            self.assertIn("expires_at_ms", rep_as["rollback"]["command"].lower())
            self.assertIn("operations", rep_as["rollback"]["command"].lower())
            self.assertNotIn("prefix and", rep_as["rollback"]["command"].lower())
            # Admin-owned ASVL key gets explicit manual recovery guidance (never /v1/tenants/admin or <tenant_id> as direct route, never unscoped mint-key).
            self.state.keys["ASVLadmin01"] = {
                "access_key_id": "ASVLadmin01",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            }
            rc_asa, rep_asa = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "ASVLadmin01", "--owner", "admin"],
            )
            self.assertEqual(rc_asa, 0)
            self.assertIn("manual recovery", rep_asa["rollback"]["command"].lower())
            self.assertIn("prefixes", rep_asa["rollback"]["command"].lower())
            self.assertIn("expires_at_ms", rep_asa["rollback"]["command"].lower())
            self.assertIn("operations", rep_asa["rollback"]["command"].lower())
            self.assertNotIn("/v1/tenants/admin/keys", rep_asa["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep_asa["rollback"]["command"])
            # Unknown-owner ASVL key requires owner verification and names full KeyScope fields.
            self.state.keys["ASVLunk01"] = {
                "access_key_id": "ASVLunk01",
                "kind": "s3",
                "status": "active",
                "created_at": 1,
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            }
            rc_asu, rep_asu = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "ASVLunk01"],
            )
            self.assertEqual(rc_asu, 0)
            self.assertIn("owner verification", rep_asu["rollback"]["command"].lower())
            self.assertIn("prefixes", rep_asu["rollback"]["command"].lower())
            self.assertIn("operations", rep_asu["rollback"]["command"].lower())
            self.assertNotIn("ops_access.py mint-key", rep_asu["rollback"]["command"])
        with self.subTest("post-check 500 after mint lists mint action once"):
            out_once = self.tmp / "once.env"
            orig_list = ops_lib.AdminClient.list_all_keys
            list_calls = {"n": 0}

            def _fail_second_list(client_self):
                list_calls["n"] += 1
                if list_calls["n"] == 2:
                    raise ops_lib.OpsFailure("GET /_admin/keys returned HTTP 500")
                return orig_list(client_self)

            buf_once = io.StringIO()
            with mock.patch.object(ops_lib.AdminClient, "list_all_keys", _fail_second_list):
                with mock.patch.object(sys, "stdout", buf_once):
                    rc_once = ops_access.main(
                        ["mint-key", *base, "--bucket", "bkt-a", "--perm", "ro", "--out-file", str(out_once)]
                    )
            rep_once = json.loads(buf_once.getvalue())
            self.assertEqual(rc_once, 1)
            self.assertEqual(len(rep_once["actions"]), 1)
        with self.subTest("connection drop on assign-tenant and concurrent key creation on mint-key"):
            def _start_lossy(
                keys_list: list[dict],
                drop: tuple[str, int],
                *,
                concurrent_key: dict | None = None,
                fail_status: int | None = None,
            ):
                hits: dict[str, int] = {}

                class LossyH(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:
                        pass

                    def _go(self):
                        n = int(self.headers.get("Content-Length") or 0)
                        if n:
                            self.rfile.read(n)
                        path = self.path.split("?")[0]
                        hits[path] = hits.get(path, 0) + 1
                        if self.command == "POST" and path.endswith(drop[0]) and hits[path] >= drop[1]:
                            if drop[0] == "/assign":
                                for k in keys_list:
                                    k["grants"] = []
                            elif drop[0] == "/keys" and concurrent_key is not None:
                                keys_list.append(dict(concurrent_key))
                            if fail_status is not None:
                                raw_err = json.dumps({"error": "InternalError"}).encode()
                                self.send_response(fail_status)
                                self.send_header("Content-Length", str(len(raw_err)))
                                self.end_headers()
                                self.wfile.write(raw_err)
                                return
                            self.close_connection = True
                            return
                        out = (
                            {"keys": keys_list, "next": None}
                            if path == "/_admin/keys"
                            else {
                                "maintenance": "off",
                                "replay_unfinished": False,
                                "catalogue_rolled_back": False,
                                "catalogue_id_mismatch": False,
                                "write_fence": None,
                            }
                        )
                        raw = json.dumps(out).encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

                    do_GET = do_POST = _go

                s = ThreadingHTTPServer(("127.0.0.1", 0), LossyH)
                threading.Thread(target=s.serve_forever, daemon=True).start()
                return s, f"http://127.0.0.1:{s.server_address[1]}"

            lsrv, lurl = _start_lossy(
                [{"access_key_id": "AKVLstay", "kind": "s3", "status": "active", "created_at": 1, "grants": [{"bucket": "billing", "perm": "ro"}]}],
                ("/assign", 1),
            )
            self.addCleanup(lsrv.server_close)
            self.addCleanup(lsrv.shutdown)
            p_assign = subprocess.run(
                [PYTHON, "-I", str(OPS_DIR / "ops_access.py"), "assign-tenant", "--base-url", lurl, "--token-file", str(self.tok), "--tenant", "t_0123456789abcdef", "--bucket", "billing", "--retry-delay-s", "0"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_assign.returncode, 1)
            self.assertNotIn("Traceback", p_assign.stderr)
            self.assertIn("AKVLstay", p_assign.stdout)

            # Non-dict JSON or malformed JSON on HTTP 200 assign MUST fail cleanly (exit 1, no AttributeError) while preserving saved_grants and rollback.
            for bad_label, bad_raw in (
                ("json_array", b'["unexpected"]'),
                ("json_string", b'"unexpected"'),
                ("malformed_json", b'not-json'),
            ):
                class BadAssignH(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:
                        pass

                    def _go(self):
                        n = int(self.headers.get("Content-Length") or 0)
                        if n:
                            self.rfile.read(n)
                        path = self.path.split("?")[0]
                        if self.command == "POST" and path.endswith("/assign"):
                            self.send_response(200)
                            self.send_header("Content-Length", str(len(bad_raw)))
                            self.end_headers()
                            self.wfile.write(bad_raw)
                            return
                        out = (
                            {
                                "keys": [
                                    {
                                        "access_key_id": "AKVLstay2",
                                        "kind": "s3",
                                        "status": "active",
                                        "created_at": 1,
                                        "grants": [{"bucket": "billing", "perm": "ro"}],
                                    }
                                ],
                                "next": None,
                            }
                            if path == "/_admin/keys"
                            else {
                                "maintenance": "off",
                                "replay_unfinished": False,
                                "catalogue_rolled_back": False,
                                "catalogue_id_mismatch": False,
                                "write_fence": None,
                            }
                        )
                        raw = json.dumps(out).encode()
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

                    do_GET = do_POST = _go

                bsrv = ThreadingHTTPServer(("127.0.0.1", 0), BadAssignH)
                threading.Thread(target=bsrv.serve_forever, daemon=True).start()
                self.addCleanup(bsrv.server_close)
                self.addCleanup(bsrv.shutdown)
                burl = f"http://127.0.0.1:{bsrv.server_address[1]}"
                p_bad = subprocess.run(
                    [
                        PYTHON,
                        "-I",
                        str(OPS_DIR / "ops_access.py"),
                        "assign-tenant",
                        "--base-url",
                        burl,
                        "--token-file",
                        str(self.tok),
                        "--tenant",
                        "t_0123456789abcdef",
                        "--bucket",
                        "billing",
                        "--retry-delay-s",
                        "0",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_bad.returncode, 1, bad_label)
                self.assertNotIn("Traceback", p_bad.stderr, bad_label)
                rep_bad = json.loads(p_bad.stdout)
                self.assertFalse(rep_bad["ok"], bad_label)
                self.assertIn("AKVLstay2", json.dumps(rep_bad["actions"]), bad_label)
                self.assertIn("AKVLstay2", rep_bad["rollback"]["notes"], bad_label)
                self.assertNotIn("grant-key", rep_bad["rollback"]["command"], bad_label)

            # Ambiguous mint (lost connection or HTTP 500) + concurrent key creation (different or identical grants):
            # report unconfirmed candidate(s) without recommending revocation.
            for case_name, f_status, ckey, exp_match in (
                (
                    "lost_request_different_grants",
                    None,
                    {"access_key_id": "AKVLcustomer", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "their-bucket", "perm": "rw"}]},
                    False,
                ),
                (
                    "lost_request_identical_grants",
                    None,
                    {"access_key_id": "AKVLdropped01", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "billing", "perm": "ro"}]},
                    True,
                ),
                (
                    "http_500_identical_grants",
                    500,
                    {"access_key_id": "AKVL500row", "kind": "s3", "status": "active", "created_at": 2, "grants": [{"bucket": "billing", "perm": "ro"}]},
                    True,
                ),
            ):
                msrv, murl = _start_lossy([], ("/keys", 1), concurrent_key=ckey, fail_status=f_status)
                self.addCleanup(msrv.server_close)
                self.addCleanup(msrv.shutdown)
                p_mint = subprocess.run(
                    [PYTHON, "-I", str(OPS_DIR / "ops_access.py"), "mint-key", "--base-url", murl, "--token-file", str(self.tok), "--bucket", "billing", "--perm", "ro", "--out-file", str(self.tmp / f"{case_name}.env"), "--retry-delay-s", "0"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_mint.returncode, 1, case_name)
                self.assertEqual(p_mint.stderr, "", case_name)
                rep_mint = json.loads(p_mint.stdout)
                cid = ckey["access_key_id"]
                self.assertFalse(rep_mint["rollback"]["automated"], case_name)
                self.assertNotIn("revoke-key", rep_mint["rollback"]["command"], case_name)
                self.assertNotIn(cid, rep_mint["rollback"]["command"], case_name)
                self.assertNotIn("revoke using rollback", rep_mint["error"].lower(), case_name)
                self.assertIn(cid, rep_mint["error"], case_name)
                act_data = rep_mint["actions"][0]["data"]
                self.assertFalse(act_data["provenance_confirmed"], case_name)
                self.assertEqual(act_data["unconfirmed_candidate_keys"][0]["access_key_id"], cid, case_name)
                self.assertEqual(act_data["unconfirmed_candidate_keys"][0]["grants_match_request"], exp_match, case_name)
        with self.subTest("AdminClient blocks non-loopback HTTP auth and does not follow redirects"):
            remote_client = ops_lib.AdminClient("http://example.invalid", "tok123")
            with self.assertRaises(ops_lib.OpsRefusal):
                remote_client.request("GET", "/_admin/status")
            local_client = ops_lib.AdminClient(self.url, "tok123")
            r302 = local_client.request("GET", "/redirect-trap")
            self.assertEqual(r302.status, 302)

    def test_restore_commands_with_fake_psql_and_wrangler(self) -> None:
        pg_env = _write_0600(self.tmp / "pg.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
        fake_psql = self.tmp / "fake_psql.py"
        fake_psql.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "sql = sys.argv[-1]\n"
            "if 'restore_state' in sql:\n"
            "    print('replaying\\t-1')\n"
            "elif 'rollback_stamp' in sql:\n"
            "    print('42\\tother')\n"
            "elif 'FROM tenants' in sql:\n"
            "    print('t_1111111111111111' if 'ext-ok' in sql else '')\n"
            "elif 'mgmt_tokens_disabled' in sql:\n"
            "    print('1')\n"
            "elif 'FROM buckets WHERE name' in sql:\n"
            "    print('bkt_stale_cat_id')\n",
            encoding="utf-8",
        )
        os.chmod(fake_psql, 0o755)

        # Rollback stamp uses row's catalogue_id and returns JSON reports on bad files/psql.
        rc, rep = _run_cli(
            "ops_restore.py",
            [
                "check-rollback-stamp",
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
                "--pg-env",
                str(pg_env),
                "--psql-bin",
                str(fake_psql),
                "--stamp-body-ms",
                "1700000500000",
            ],
        )
        self.assertEqual(rc, 0)
        data = rep["actions"][0]["data"]
        self.assertTrue(data["double_restore_detected"])
        self.assertEqual(data["stamp_key"], "rs/other/00000000000000000042")
        self.assertEqual(data["recommended_since_ms"], 1700000200000)

        rc_missing_pg, rep_missing_pg = _run_cli(
            "ops_restore.py",
            ["check-rollback-stamp", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(self.tmp / "absent.env")],
        )
        self.assertEqual(rc_missing_pg, 2)
        self.assertFalse(rep_missing_pg["ok"])
        bad_mode_pg = self.tmp / "bad_mode.env"
        bad_mode_pg.write_text("PGHOST=127.0.0.1\n", encoding="utf-8")
        os.chmod(bad_mode_pg, 0o644)
        rc_bad_mode, rep_bad_mode = _run_cli(
            "ops_restore.py",
            ["check-rollback-stamp", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(bad_mode_pg)],
        )
        self.assertEqual(rc_bad_mode, 2)
        self.assertFalse(rep_bad_mode["ok"])
        rc_no_psql, rep_no_psql = _run_cli(
            "ops_restore.py",
            ["check-rollback-stamp", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(pg_env), "--psql-bin", str(self.tmp / "no-psql")],
        )
        self.assertEqual(rc_no_psql, 1)
        self.assertFalse(rep_no_psql["ok"])

        # PsqlRunner.query_tsv preserves CR and Unicode line separators (U+0085, U+2028) inside fields.
        uni_psql = self.tmp / "uni_psql.py"
        uni_psql.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "sys.stdout.buffer.write('bkt\\ta\\u0085b\\tf1\\nbkt\\tc\\u2028d\\tf2\\nbkt\\te\\rf\\tf3\\n'.encode('utf-8'))\n",
            encoding="utf-8",
        )
        os.chmod(uni_psql, 0o755)
        rows = ops_lib.PsqlRunner(pg_env, psql_bin=str(uni_psql)).query_tsv("SELECT 1;")
        self.assertEqual(rows, [["bkt", "a\u0085b", "f1"], ["bkt", "c\u2028d", "f2"], ["bkt", "e\rf", "f3"]])

        # resolve-other-bucket with real replay write record IDs, catalog-replay.sh stdout, and ambiguity checks.
        rec1 = "g_" + secrets.token_hex(12)
        rec2 = "g_" + secrets.token_hex(12)
        real_stdout = self.tmp / "replay_stdout.txt"
        real_stdout.write_text(
            "catalog-replay: complete after 3 calls\n"
            + json.dumps({"other_bucket": [rec1, rec2], "other_bucket_total": 2})
            + "\n",
            encoding="utf-8",
        )
        ev_good = self.tmp / "ev_good.json"
        ev_good.write_text(
            json.dumps(
                [
                    {"id": rec1, "bucket": "bkt-stale", "bucket_id": "bkt_real_owner"},
                    {"id": rec2, "bucket": "bkt-stale", "bucket_id": "bkt_real_owner"},
                ]
            ),
            encoding="utf-8",
        )
        # Refused outside maintenance.
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(real_stdout), "--record-evidence", str(ev_good)],
        )
        self.assertEqual(rc, 2)

        self.state.status["maintenance"] = "restore"
        # Refused without --record-evidence.
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(real_stdout)],
        )
        self.assertEqual(rc, 2)
        self.assertIn("bkt-stale", self.state.buckets)
        # Refused when passing a raw write record ID as --bucket.
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", rec1, "--replay-report", str(real_stdout), "--record-evidence", str(ev_good)],
        )
        self.assertEqual(rc, 2)
        # Refused when a listed record ID is unlinked (incomplete evidence).
        ev_partial = self.tmp / "ev_partial.json"
        ev_partial.write_text(json.dumps([{"id": rec1, "bucket": "bkt-stale", "bucket_id": "bkt_real_owner"}]), encoding="utf-8")
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(real_stdout), "--record-evidence", str(ev_partial)],
        )
        self.assertEqual(rc, 2)
        # Refused when evidence links records to multiple buckets (ambiguous target).
        ev_multi_bkt = self.tmp / "ev_multi_bkt.json"
        ev_multi_bkt.write_text(
            json.dumps(
                [
                    {"id": rec1, "bucket": "bkt-stale", "bucket_id": "b_one"},
                    {"id": rec2, "bucket": "bkt-other", "bucket_id": "b_two"},
                ]
            ),
            encoding="utf-8",
        )
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(real_stdout), "--record-evidence", str(ev_multi_bkt)],
        )
        self.assertEqual(rc, 2)
        # Refused when two distinct bucket_ids share the target name (ambiguous owner).
        ev_multi_id = self.tmp / "ev_multi_id.json"
        ev_multi_id.write_text(
            json.dumps(
                [
                    {"id": rec1, "bucket": "bkt-stale", "bucket_id": "b_one"},
                    {"id": rec2, "bucket": "bkt-stale", "bucket_id": "b_two"},
                ]
            ),
            encoding="utf-8",
        )
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(real_stdout), "--record-evidence", str(ev_multi_id)],
        )
        self.assertEqual(rc, 2)
        self.assertIn("bkt-stale", self.state.buckets)
        # Succeeds when all listed record IDs link unambiguously to bkt-stale.
        rc, rep = _run_cli(
            "ops_restore.py",
            [
                "resolve-other-bucket",
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
                "--bucket",
                "bkt-stale",
                "--replay-report",
                str(real_stdout),
                "--record-evidence",
                str(ev_good),
                "--pg-env",
                str(pg_env),
                "--psql-bin",
                str(fake_psql),
            ],
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("bkt-stale", self.state.buckets)

        # Follow-up replay fails closed on exit-0 malformed, empty, missing-total, or non-zero outputs while preserving DELETE.
        for f_name, f_out, exp_rc in (
            ("malformed", "not valid json", 1),
            ("empty", "", 1),
            ("missing_total", json.dumps({"other_bucket": []}), 1),
            ("nonzero_total", json.dumps({"other_bucket_total": 1, "other_bucket": ["g_left"]}), 1),
            ("valid_control", "catalog-replay: complete after 1 calls\n" + json.dumps({"other_bucket_total": 0, "other_bucket": []}), 0),
        ):
            self.state.buckets["bkt-stale"] = {"empty": True}
            f_cmd = self.tmp / f"followup_{f_name}.py"
            f_cmd.write_text(f"#!/usr/bin/env python3\nimport sys\nsys.stdout.write({f_out!r})\n", encoding="utf-8")
            os.chmod(f_cmd, 0o755)
            rc_f, rep_f = _run_cli(
                "ops_restore.py",
                [
                    "resolve-other-bucket",
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(self.tok),
                    "--bucket",
                    "bkt-stale",
                    "--replay-report",
                    str(real_stdout),
                    "--record-evidence",
                    str(ev_good),
                    "--replay-after-cmd",
                    str(f_cmd),
                ],
            )
            self.assertEqual(rc_f, exp_rc, f"follow-up case {f_name}")
            self.assertTrue(
                any(a["action"] == "DELETE /bkt-stale" and a["applied"] for a in rep_f["actions"]),
                f"DELETE action missing for {f_name}",
            )
            if exp_rc == 0:
                self.assertTrue(any(c["name"] == "other_bucket_cleared" and c["ok"] for c in rep_f["post_checks"]))
            else:
                self.assertFalse(rep_f["ok"], f_name)

        # diff-damaged-unpublished enforces step 6 (required --replay-exit, complete shape, no other lists, and resolution).
        clean_replay = {
            "held_missing_total": 0,
            "damaged_total": 0,
            "other_bucket_total": 0,
            "unchecked_total": 0,
            "held_missing": [],
            "damaged": [],
            "other_bucket": [],
            "unreadable": [],
            "unpublishable": [],
            "twins": [],
            "damaged_unpublished": [],
        }
        cur = self.tmp / "cur.json"
        cur.write_text(
            "catalog-replay: complete after 2 calls\n"
            + json.dumps({**clean_replay, "damaged_unpublished": [{"id": "g1", "bucket": "b", "key": "k1"}]})
            + "\n",
            encoding="utf-8",
        )
        ack = self.tmp / "ack.jsonl"
        ack.write_text(json.dumps({"bucket": "b", "key": "k1"}) + "\n", encoding="utf-8")
        # Omitting --replay-exit, exit 3, empty object, or /_admin/status JSON must be refused.
        clean_f = self.tmp / "clean_replay.json"
        clean_f.write_text(json.dumps(clean_replay), encoding="utf-8")
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(clean_f)])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(clean_f), "--replay-exit", "3"])
        self.assertEqual(rc, 2)
        for bad_name, bad_payload in (
            ("empty", {}),
            ("status", {"maintenance": "restore", "replay_unfinished": False}),
        ):
            bf = self.tmp / f"{bad_name}.json"
            bf.write_text(json.dumps(bad_payload), encoding="utf-8")
            rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(bf), "--replay-exit", "0"])
            self.assertEqual(rc, 2, f"expected refusal for {bad_name}")
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(clean_f), "--replay-exit", "0"])
        self.assertEqual(rc, 0)
        # Acknowledged loss stops.
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--replay-exit", "2", "--ack-log", str(ack)])
        self.assertEqual(rc, 2)
        # Unresolved new entry without resolutions or prior report stops.
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--replay-exit", "2"])
        self.assertEqual(rc, 2)
        # Non-empty other_bucket_total, unreadable, unpublishable, or twins stops.
        for bad_field, bad_val in (
            ("other_bucket_total", 1),
            ("unreadable", ["m/art/x"]),
            ("unpublishable", ["g2"]),
            ("twins", ["m/x"]),
        ):
            bad_rep = self.tmp / f"bad_{bad_field}.json"
            bad_rep.write_text(
                json.dumps({**clean_replay, bad_field: bad_val}),
                encoding="utf-8",
            )
            rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(bad_rep), "--replay-exit", "2"])
            self.assertEqual(rc, 2, f"expected refusal for {bad_field}")
        # Resolved new entry passes when acknowledged is false and resolution note is recorded.
        res_f = self.tmp / "resolutions.jsonl"
        res_f.write_text(json.dumps({"id": "g1", "acknowledged": False, "resolution": "aborted upload verified in client logs"}) + "\n", encoding="utf-8")
        # Passing raw replay report as --prior-report without resolution evidence MUST fail closed.
        rc_raw_prior, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--prior-report", str(cur), "--replay-exit", "2"])
        self.assertEqual(rc_raw_prior, 2)
        rc, rep = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--replay-exit", "2", "--resolutions-file", str(res_f)])
        self.assertEqual(rc, 0)
        self.assertEqual(len(rep["actions"][0]["data"]["resolved_unacknowledged"]), 1)
        # Saved validated classification report carries recorded resolution forward via --prior-report.
        prior_cls = self.tmp / "prior_classified.json"
        prior_cls.write_text(json.dumps(rep), encoding="utf-8")
        rc_cls, rep_cls = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--prior-report", str(prior_cls), "--replay-exit", "2"])
        self.assertEqual(rc_cls, 0)
        self.assertEqual(len(rep_cls["actions"][0]["data"]["known_unacknowledged"]), 1)
        # Unescaped U+0085 and U+2028 in replay JSON and JSONL resolution files stay intact (LF-only split).
        uni_cur = self.tmp / "uni_cur.json"
        uni_cur.write_text(
            "catalog-replay: complete after 1 calls\n"
            + json.dumps({**clean_replay, "damaged_unpublished": [{"id": "g_uni", "bucket": "b", "key": "a\u0085b\u2028c"}]}, ensure_ascii=False)
            + "\n",
            encoding="utf-8",
        )
        uni_res = self.tmp / "uni_res.jsonl"
        uni_res.write_text(
            json.dumps({"id": "g_uni", "acknowledged": False, "resolution": "checked\u0085and\u2028verified"}, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        rc_uni, rep_uni = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(uni_cur), "--replay-exit", "2", "--resolutions-file", str(uni_res)])
        self.assertEqual(rc_uni, 0)
        self.assertEqual(rep_uni["actions"][0]["data"]["resolved_unacknowledged"][0]["key"], "a\u0085b\u2028c")

        # verify-restore-post requires --pg-env with lists and requires lists (or explicit --no-*) with --pg-env.
        tenants_f = self.tmp / "tenants.txt"
        tenants_f.write_text("ext-ok\n", encoding="utf-8")
        tokens_f = self.tmp / "tokens.txt"
        tokens_f.write_text(secrets.token_hex(32) + "\n", encoding="utf-8")
        revoked_f = self.tmp / "revoked.txt"
        revoked_f.write_text("AKVLgone\n", encoding="utf-8")
        rc_no_pg, _ = _run_cli(
            "ops_restore.py",
            ["verify-restore-post", "--base-url", self.url, "--token-file", str(self.tok), "--tenants-file", str(tenants_f), "--disabled-tokens-file", str(tokens_f)],
        )
        self.assertEqual(rc_no_pg, 2)
        rc_no_lists, _ = _run_cli(
            "ops_restore.py",
            ["verify-restore-post", "--base-url", self.url, "--token-file", str(self.tok), "--pg-env", str(pg_env), "--psql-bin", str(fake_psql)],
        )
        self.assertEqual(rc_no_lists, 2)
        rc, rep = _run_cli(
            "ops_restore.py",
            [
                "verify-restore-post",
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
                "--pg-env",
                str(pg_env),
                "--psql-bin",
                str(fake_psql),
                "--tenants-file",
                str(tenants_f),
                "--disabled-tokens-file",
                str(tokens_f),
                "--revoked-keys-file",
                str(revoked_f),
                "--probe-object-path",
                "/recent/object.txt",
                "--s3-creds-file",
                str(_write_0600(self.tmp / "s3.env", f"ACCESS_KEY_ID=AKVLexisting\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")),
            ],
        )
        self.assertEqual(rc, 0)
        self.assertNotIn(self.state.sigv4_seed, json.dumps(rep))

        # restore-kek dry-run, worker-dir anchoring, rollback arg preservation, partial failure reporting, and clean apply.
        kek_val1 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        kek_val2 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        escrow = _write_0600(self.tmp / "kek.escrow", f"VELMORA_KEK_1={kek_val1}\nVELMORA_KEK_2={kek_val2}\n")
        store_file = self.tmp / "secrets.json"
        cwd_file = self.tmp / "wrangler_cwds.txt"
        fake_wrangler = self.tmp / "fake_wrangler.py"
        fake_wrangler.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            f"store = pathlib.Path({str(store_file)!r})\n"
            f"cwd_log = pathlib.Path({str(cwd_file)!r})\n"
            "with cwd_log.open('a', encoding='utf-8') as f:\n"
            "    f.write(os.getcwd() + '\\n')\n"
            "data = json.loads(store.read_text()) if store.exists() else []\n"
            "if sys.argv[1:3] == ['secret', 'put']:\n"
            "    name = sys.argv[3]\n"
            "    val = sys.stdin.read()\n"
            "    assert len(val) == 44\n"
            "    if '--fail-second' in sys.argv and name == 'VELMORA_KEK_2':\n"
            "        sys.exit(1)\n"
            "    data.append({'name': name})\n"
            "    store.write_text(json.dumps(data))\n"
            "elif sys.argv[1:3] == ['secret', 'list']:\n"
            "    print(json.dumps(data))\n",
            encoding="utf-8",
        )
        os.chmod(fake_wrangler, 0o755)
        rc, rep = _run_cli("ops_restore.py", ["restore-kek", "--escrow-file", str(escrow), "--active-version", "2", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertNotIn(kek_val1, json.dumps(rep))
        rc_part, rep_part = _run_cli(
            "ops_restore.py",
            [
                "restore-kek",
                "--escrow-file",
                str(escrow),
                "--active-version",
                "2",
                "--wrangler-bin",
                str(fake_wrangler),
                "--wrangler-arg=--env",
                "--wrangler-arg=prod",
                "--wrangler-arg=--fail-second",
            ],
        )
        self.assertEqual(rc_part, 1)
        self.assertEqual(len(rep_part["actions"]), 1)
        self.assertIn("VELMORA_KEK_1", rep_part["actions"][0]["action"])
        self.assertNotIn(kek_val1, json.dumps(rep_part))
        self.assertNotIn(kek_val2, json.dumps(rep_part))
        self.assertIn(str(fake_wrangler), rep_part["rollback"]["command"])
        self.assertIn("--wrangler-arg=--env", rep_part["rollback"]["command"])
        self.assertIn("--wrangler-arg=prod", rep_part["rollback"]["command"])
        self.assertIn("--active-version 2", rep_part["rollback"]["command"])
        store_file.unlink()
        cwd_file.unlink()
        # Running from an unrelated cwd still anchors wrangler subprocesses in workers/s3-bridge.
        p_kek = subprocess.run(
            [
                PYTHON,
                "-I",
                str(OPS_DIR / "ops_restore.py"),
                "restore-kek",
                "--escrow-file",
                str(escrow),
                "--active-version",
                "2",
                "--wrangler-bin",
                str(fake_wrangler),
            ],
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_kek.returncode, 0)
        rep = json.loads(p_kek.stdout)
        self.assertTrue(rep["ok"])
        logged_cwds = [line.strip() for line in cwd_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(logged_cwds, [str(OPS_DIR.parent)] * 3)

    def test_switch_check_ignores_release_sha_drift_and_verifies_main_sha(self) -> None:
        main_sha = "abc12345deadbeef"
        serving = self.tmp / "serving_rel.json"
        serving.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": f"ci 100.1 {main_sha}"},
                    "vars": {
                        "RECORD_LAYOUT": "flat",
                        "EVICTION": "paused",
                        "CATALOG_BACKEND": "pg",
                        "RELEASE_SHA": main_sha,
                    },
                }
            ),
            encoding="utf-8",
        )
        desired = self.tmp / "desired_rel.json"
        desired.write_text(
            json.dumps({"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"}),
            encoding="utf-8",
        )
        secrets = self.tmp / "secrets_rel.json"
        secrets.write_text(json.dumps([{"name": "ADMIN_TOKEN"}]), encoding="utf-8")
        after = self.tmp / "after_rel.json"
        after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                    "vars": {
                        "RECORD_LAYOUT": "tenant",
                        "EVICTION": "paused",
                        "CATALOG_BACKEND": "pg",
                        "RELEASE_SHA": main_sha,
                    },
                }
            ),
            encoding="utf-8",
        )
        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var", "RECORD_LAYOUT",
                "--target-value", "tenant",
                "--desired-vars-json", str(desired),
                "--serving-version-json", str(serving),
                "--secrets-json", str(secrets),
                "--main-sha", main_sha,
                "--push-run-created-at", "2027-01-01T00:00:00Z",
                "--after-version-json", str(after),
            ],
        )
        self.assertEqual(rc, 0, rep)
        # Mismatched RELEASE_SHA on serving or after version MUST still be refused.
        bad_after = self.tmp / "bad_after_rel.json"
        bad_after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                    "vars": {
                        "RECORD_LAYOUT": "tenant",
                        "EVICTION": "paused",
                        "CATALOG_BACKEND": "pg",
                        "RELEASE_SHA": "deadbeef00000000",
                    },
                }
            ),
            encoding="utf-8",
        )
        rc_bad, rep_bad = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var", "RECORD_LAYOUT",
                "--target-value", "tenant",
                "--desired-vars-json", str(desired),
                "--serving-version-json", str(serving),
                "--secrets-json", str(secrets),
                "--main-sha", main_sha,
                "--push-run-created-at", "2027-01-01T00:00:00Z",
                "--after-version-json", str(bad_after),
            ],
        )
        self.assertEqual(rc_bad, 1, rep_bad)
        self.assertIn("after_release_sha_matches_main", rep_bad.get("error", ""))

        # Mismatched RELEASE_SHA on serving version MUST fail pre-check (rc=2).
        bad_serving = self.tmp / "bad_serving_rel.json"
        bad_serving.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": f"ci 100.1 {main_sha}"},
                    "vars": {
                        "RECORD_LAYOUT": "flat",
                        "EVICTION": "paused",
                        "CATALOG_BACKEND": "pg",
                        "RELEASE_SHA": "deadbeef00000000",
                    },
                }
            ),
            encoding="utf-8",
        )
        rc_sbad, rep_sbad = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var", "RECORD_LAYOUT",
                "--target-value", "tenant",
                "--desired-vars-json", str(desired),
                "--serving-version-json", str(bad_serving),
                "--secrets-json", str(secrets),
                "--main-sha", main_sha,
                "--push-run-created-at", "2027-01-01T00:00:00Z",
            ],
        )
        self.assertEqual(rc_sbad, 2, rep_sbad)
        self.assertIn("release_sha_matches_main", rep_sbad.get("error", ""))

        # Dropping RELEASE_SHA in post-deploy version when serving version had it MUST fail post-check (rc=1).
        dropped_after = self.tmp / "dropped_after_rel.json"
        dropped_after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": f"ci 100.2 {main_sha}"},
                    "vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"},
                }
            ),
            encoding="utf-8",
        )
        rc_drop, rep_drop = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var", "RECORD_LAYOUT",
                "--target-value", "tenant",
                "--desired-vars-json", str(desired),
                "--serving-version-json", str(serving),
                "--secrets-json", str(secrets),
                "--main-sha", main_sha,
                "--push-run-created-at", "2027-01-01T00:00:00Z",
                "--after-version-json", str(dropped_after),
            ],
        )
        self.assertEqual(rc_drop, 1, rep_drop)
        self.assertIn("after_release_sha_matches_main", rep_drop.get("error", ""))

    def test_deploy_switch_guard_rollback_floor_and_probes(self) -> None:
        serving = self.tmp / "serving.json"
        serving.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": "ci 100.1 abc12345"},
                    "vars": {"RECORD_LAYOUT": "flat", "EVICTION": "paused", "CATALOG_BACKEND": "pg"},
                }
            ),
            encoding="utf-8",
        )
        secrets = self.tmp / "secrets.json"
        secrets.write_text(json.dumps([{"name": "ADMIN_TOKEN"}]), encoding="utf-8")

        # Unrelated drift (dropping EVICTION=paused during active repair!) MUST be refused.
        drifted = self.tmp / "drifted.json"
        drifted.write_text(json.dumps({"RECORD_LAYOUT": "tenant", "CATALOG_BACKEND": "pg"}), encoding="utf-8")
        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "RECORD_LAYOUT",
                "--target-value",
                "tenant",
                "--desired-vars-json",
                str(drifted),
                "--serving-version-json",
                str(serving),
                "--secrets-json",
                str(secrets),
                "--main-sha",
                "abc12345deadbeef",
            ],
        )
        self.assertEqual(rc, 2)
        self.assertIn("EVICTION", rep["error"])

        # Missing --main-sha or --push-run-created-at MUST be refused.
        clean = self.tmp / "clean.json"
        clean.write_text(
            json.dumps({"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"}),
            encoding="utf-8",
        )
        rc_omit, rep_omit = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "RECORD_LAYOUT",
                "--target-value",
                "tenant",
                "--desired-vars-json",
                str(clean),
                "--serving-version-json",
                str(serving),
                "--secrets-json",
                str(secrets),
            ],
        )
        self.assertEqual(rc_omit, 2)
        self.assertIn("main_sha_provided", rep_omit["error"])
        self.assertIn("push_run_created_at_provided", rep_omit["error"])

        # Clean switch with matching post-deploy version (including CI message matching main SHA) passes.
        after = self.tmp / "after.json"
        after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": "ci 100.2 abc12345"},
                    "vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"},
                }
            ),
            encoding="utf-8",
        )
        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "RECORD_LAYOUT",
                "--target-value",
                "tenant",
                "--desired-vars-json",
                str(clean),
                "--serving-version-json",
                str(serving),
                "--after-version-json",
                str(after),
                "--secrets-json",
                str(secrets),
                "--main-sha",
                "abc12345deadbeef",
                "--push-run-created-at",
                "2026-12-23T00:00:00Z",
                "--now-iso",
                "2026-12-24T00:00:00Z",
            ],
        )
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])

        # Post-deploy version with wrong commit SHA or missing CI message MUST fail post-check.
        wrong_sha_after = self.tmp / "wrong_sha_after.json"
        wrong_sha_after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": "ci 100.2 99999999"},
                    "vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"},
                }
            ),
            encoding="utf-8",
        )
        rc_wsha, rep_wsha = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "RECORD_LAYOUT",
                "--target-value",
                "tenant",
                "--desired-vars-json",
                str(clean),
                "--serving-version-json",
                str(serving),
                "--after-version-json",
                str(wrong_sha_after),
                "--secrets-json",
                str(secrets),
                "--main-sha",
                "abc12345deadbeef",
                "--push-run-created-at",
                "2026-12-23T00:00:00Z",
                "--now-iso",
                "2026-12-24T00:00:00Z",
            ],
        )
        self.assertEqual(rc_wsha, 1)
        self.assertIn("after_ci_message_matches_main", rep_wsha["error"])

        # Post-deploy drift on an unrelated variable MUST fail post-check.
        bad_after = self.tmp / "bad_after.json"
        bad_after.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": "ci 100.2 abc12345"},
                    "vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "on", "CATALOG_BACKEND": "pg"},
                }
            ),
            encoding="utf-8",
        )
        rc_drift, rep_drift = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "RECORD_LAYOUT",
                "--target-value",
                "tenant",
                "--desired-vars-json",
                str(clean),
                "--serving-version-json",
                str(serving),
                "--after-version-json",
                str(bad_after),
                "--secrets-json",
                str(secrets),
                "--main-sha",
                "abc12345deadbeef",
                "--push-run-created-at",
                "2026-12-23T00:00:00Z",
                "--now-iso",
                "2026-12-24T00:00:00Z",
            ],
        )
        self.assertEqual(rc_drift, 1)
        self.assertIn("EVICTION", rep_drift["error"])

        # Presign rule rejects first customer host == workers.dev (even if second host is custom).
        presign_serving = self.tmp / "presign_serving.json"
        presign_serving.write_text(
            json.dumps(
                {
                    "annotations": {"workers/message": "ci 100.1 abc12345"},
                    "vars": {"MGMT_OBJECTS_PRESIGN": "false", "MGMT_ENTRY": "on", "S3_HOSTS": "workers.dev=customer,dl.example.test=customer"},
                }
            ),
            encoding="utf-8",
        )
        presign_desired = self.tmp / "presign_desired.json"
        presign_desired.write_text(
            json.dumps({"MGMT_OBJECTS_PRESIGN": "true", "MGMT_ENTRY": "on", "S3_HOSTS": "workers.dev=customer,dl.example.test=customer"}),
            encoding="utf-8",
        )
        rc_wdev, _ = _run_cli(
            "ops_deploy.py",
            [
                "switch-check",
                "--switch-var",
                "MGMT_OBJECTS_PRESIGN",
                "--target-value",
                "true",
                "--desired-vars-json",
                str(presign_desired),
                "--serving-version-json",
                str(presign_serving),
                "--secrets-json",
                str(secrets),
                "--main-sha",
                "abc12345deadbeef",
                "--push-run-created-at",
                "2026-12-23T00:00:00Z",
                "--now-iso",
                "2026-12-24T00:00:00Z",
            ],
        )
        self.assertEqual(rc_wdev, 2)

        # Rollback floor against real local git repo.
        repo = self.tmp / "gitrepo"
        repo.mkdir()
        git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, env=git_env)
        (repo / "a").write_text("1", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "a"], check=True, env=git_env)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "c1"], check=True, env=git_env)
        c1 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        (repo / "a").write_text("2", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-am", "c2"], check=True, env=git_env)
        c2 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        versions_f = self.tmp / "versions.json"
        versions_f.write_text(
            json.dumps(
                [
                    {"id": "v-secret-after-manual", "annotations": {"workers/triggered_by": "secret"}},
                    {"id": "v-manual-unknown", "annotations": {"workers/message": "manual upload"}},
                    {"id": "v-secret", "annotations": {"workers/triggered_by": "secret"}},
                    {"id": "v-floor", "annotations": {"workers/message": f"ci 2.1 {c2}"}},
                    {"id": "v-old", "annotations": {"workers/message": f"ci 1.1 {c1}"}},
                ]
            ),
            encoding="utf-8",
        )
        # Rollback floor refuses when --base-url/--token-file omitted or replay unfinished.
        self.state.status["replay_unfinished"] = True
        rc_no_url, rep_no_url = _run_cli(
            "ops_deploy.py",
            ["rollback-floor", "--repo", str(repo), "--floor-commit", c2, "--versions-json", str(versions_f)],
        )
        self.assertEqual(rc_no_url, 2)
        self.assertNotIn("wrangler rollback", rep_no_url["rollback"]["command"])
        rc_unfin, rep_unfin = _run_cli(
            "ops_deploy.py",
            [
                "rollback-floor",
                "--repo",
                str(repo),
                "--floor-commit",
                c2,
                "--versions-json",
                str(versions_f),
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc_unfin, 2)
        self.assertNotIn("wrangler rollback", rep_unfin["rollback"]["command"])
        self.state.status["replay_unfinished"] = False
        # A Worker from before the write fence cannot lift one that stands.
        self.state.status["write_fence"] = 7
        rc_fence, rep_fence = _run_cli(
            "ops_deploy.py",
            [
                "rollback-floor",
                "--repo",
                str(repo),
                "--floor-commit",
                c2,
                "--versions-json",
                str(versions_f),
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc_fence, 2)
        self.assertNotIn("wrangler rollback", rep_fence["rollback"]["command"])
        self.state.status["write_fence"] = None
        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "rollback-floor",
                "--repo",
                str(repo),
                "--floor-commit",
                c2,
                "--versions-json",
                str(versions_f),
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(rep["actions"][0]["data"]["id"], "v-floor")
        floor_check = next(c for c in rep["pre_checks"] if c["name"] == "floor_version_found")
        self.assertEqual(floor_check["data"]["safe_count"], 2)

        # File input accepts valid envelope objects and rejects malformed envelopes, items, ids, and annotations.
        env_versions_f = self.tmp / "versions_env.json"
        env_versions_f.write_text(
            json.dumps({"success": True, "result": {"items": [{"id": "v-env", "annotations": {"workers/message": f"ci 2.1 {c2}"}}]}}),
            encoding="utf-8",
        )
        rc_env, rep_env = _run_cli(
            "ops_deploy.py",
            [
                "rollback-floor",
                "--repo",
                str(repo),
                "--floor-commit",
                c2,
                "--versions-json",
                str(env_versions_f),
                "--base-url",
                self.url,
                "--token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc_env, 0)
        self.assertEqual(rep_env["actions"][0]["data"]["id"], "v-env")
        for f_label, bad_file_payload in (
            ("file_string", "not-an-array-or-object"),
            ("file_empty_obj", {}),
            ("file_result_null", {"result": None}),
            ("file_items_null", {"result": {"items": None}}),
            ("file_item_non_dict", [1]),
            ("file_missing_id", [{"annotations": {"workers/message": f"ci 2.1 {c2}"}}]),
            ("file_empty_id", [{"id": "   ", "annotations": {"workers/message": f"ci 2.1 {c2}"}}]),
            ("file_bad_annotations", [{"id": "v1", "annotations": ["bad"]}]),
            ("file_bad_message_type", [{"id": "v1", "annotations": {"workers/message": 42}}]),
        ):
            bf = self.tmp / f"{f_label}.json"
            bf.write_text(json.dumps(bad_file_payload), encoding="utf-8")
            p_bf = subprocess.run(
                [
                    PYTHON,
                    "-I",
                    str(OPS_DIR / "ops_deploy.py"),
                    "rollback-floor",
                    "--repo",
                    str(repo),
                    "--floor-commit",
                    c2,
                    "--versions-json",
                    str(bf),
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(self.tok),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bf.returncode, 2, f_label)
            self.assertEqual(p_bf.stderr, "", f_label)
            rep_bf = json.loads(p_bf.stdout)
            self.assertFalse(rep_bf["ok"], f_label)
            self.assertNotIn("wrangler rollback", rep_bf["rollback"]["command"], f_label)

        # Loopback Cloudflare versions API pagination: valid 2nd page, valid empty 2nd page, and malformed 2nd pages.
        page1_items = [
            {"id": f"n{i}", "annotations": {"workers/message": f"ci {200 - i}.1 {c2}"}}
            for i in range(50)
        ]

        def _run_api_floor(page2_payload: object) -> subprocess.CompletedProcess[str]:
            class CfApiH(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def do_GET(self) -> None:
                    parsed = urllib.parse.urlsplit(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    page_num = qs.get("page", ["1"])[0]
                    body = {"success": True, "result": {"items": page1_items}} if page_num == "1" else page2_payload
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

            cf_srv = ThreadingHTTPServer(("127.0.0.1", 0), CfApiH)
            threading.Thread(target=cf_srv.serve_forever, daemon=True).start()
            self.addCleanup(cf_srv.server_close)
            self.addCleanup(cf_srv.shutdown)
            return subprocess.run(
                [
                    PYTHON,
                    "-I",
                    str(OPS_DIR / "ops_deploy.py"),
                    "rollback-floor",
                    "--repo",
                    str(repo),
                    "--floor-commit",
                    c2,
                    "--cf-api-base",
                    f"http://127.0.0.1:{cf_srv.server_port}",
                    "--cf-token-file",
                    str(self.tok),
                    "--account-id",
                    "acct-test",
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(self.tok),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        # Valid 2nd page with older safe v1 beats n49 from page 1.
        p_v2 = _run_api_floor({"success": True, "result": {"items": [{"id": "v1", "annotations": {"workers/message": f"ci 10.1 {c2}"}}]}})
        self.assertEqual(p_v2.returncode, 0)
        self.assertEqual(p_v2.stderr, "")
        rep_v2 = json.loads(p_v2.stdout)
        self.assertTrue(rep_v2["ok"])
        self.assertEqual(rep_v2["actions"][0]["data"]["id"], "v1")
        self.assertIn("wrangler rollback v1", rep_v2["rollback"]["command"])

        # Valid empty 2nd page stops cleanly and picks n49.
        for empty_lbl, empty_p2 in (
            ("empty_envelope", {"result": {"items": []}}),
            ("empty_envelope_success", {"success": True, "result": {"items": []}}),
        ):
            p_emp = _run_api_floor(empty_p2)
            self.assertEqual(p_emp.returncode, 0, empty_lbl)
            self.assertEqual(p_emp.stderr, "", empty_lbl)
            rep_emp = json.loads(p_emp.stdout)
            self.assertTrue(rep_emp["ok"], empty_lbl)
            self.assertEqual(rep_emp["actions"][0]["data"]["id"], "n49", empty_lbl)

        # Malformed 2nd pages MUST fail nonzero with structured JSON and NO rollback recommendation (never silently return n49).
        for bad_lbl, bad_p2 in (
            ("p2_array", [1]),
            ("p2_empty_obj", {}),
            ("p2_missing_items", {"result": {}}),
            ("p2_items_null", {"result": {"items": None}}),
            ("p2_result_null", {"result": None}),
            ("p2_result_list", {"result": []}),
            ("p2_result_num", {"result": 123}),
            ("p2_success_false", {"success": False, "result": {"items": []}}),
            ("p2_item_int", {"result": {"items": [1]}}),
            ("p2_item_missing_id", {"result": {"items": [{"annotations": {"workers/message": f"ci 10.1 {c2}"}}]}}),
            ("p2_item_bad_annotations", {"result": {"items": [{"id": "v1", "annotations": [1]}]}}),
            ("p2_item_bad_message", {"result": {"items": [{"id": "v1", "annotations": {"workers/message": 123}}]}}),
        ):
            p_bad2 = _run_api_floor(bad_p2)
            self.assertEqual(p_bad2.returncode, 1, bad_lbl)
            self.assertEqual(p_bad2.stderr, "", bad_lbl)
            rep_bad2 = json.loads(p_bad2.stdout)
            self.assertFalse(rep_bad2["ok"], bad_lbl)
            self.assertNotIn("wrangler rollback", rep_bad2["rollback"]["command"], bad_lbl)

        # probe-s3-hosts customer sandbox header checks (pass and fail) via patched AdminClient.request.
        def _fake_probe_req(_self, _method, url, **_kw):
            if url.endswith("/sandbox.html"):
                return ops_lib.HttpResponse(
                    200,
                    {"x-content-type-options": "nosniff", "content-security-policy": "sandbox"},
                    b"<h1>ok</h1>",
                )
            return ops_lib.HttpResponse(403, {}, b"<Error><Code>AccessDenied</Code></Error>")

        buf_ok = io.StringIO()
        with mock.patch.object(ops_lib.AdminClient, "request", _fake_probe_req):
            with mock.patch.object(sys, "stdout", buf_ok):
                rc_sb = ops_deploy.main(
                    [
                        "probe-s3-hosts",
                        "--primary-host",
                        "s3.example.test",
                        "--s3-hosts",
                        "dl.example.test=customer",
                        "--sandbox-probe-path",
                        "/sandbox.html",
                    ]
                )
        rep_sb = json.loads(buf_ok.getvalue())
        self.assertEqual(rc_sb, 0)
        self.assertTrue(any(c["name"] == "customer_sandbox_headers_2" and c["ok"] for c in rep_sb["pre_checks"]))

        def _fake_probe_bad(_self, _method, url, **_kw):
            if url.endswith("/sandbox.html"):
                return ops_lib.HttpResponse(200, {}, b"<h1>missing headers</h1>")
            return ops_lib.HttpResponse(403, {}, b"<Error><Code>AccessDenied</Code></Error>")

        buf_bad = io.StringIO()
        with mock.patch.object(ops_lib.AdminClient, "request", _fake_probe_bad):
            with mock.patch.object(sys, "stdout", buf_bad):
                rc_sb_bad = ops_deploy.main(
                    [
                        "probe-s3-hosts",
                        "--primary-host",
                        "s3.example.test",
                        "--s3-hosts",
                        "dl.example.test=customer",
                        "--sandbox-probe-path",
                        "/sandbox.html",
                    ]
                )
        self.assertEqual(rc_sb_bad, 2)

        # probe-s3-hosts & probe-mgmt against stand-in HTTP server.
        host_port = self.url.removeprefix("http://")
        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "probe-s3-hosts",
                "--primary-host",
                host_port,
                "--scheme",
                "http",
            ],
        )
        self.assertEqual(rc, 0)

        rc, rep = _run_cli(
            "ops_deploy.py",
            [
                "probe-mgmt",
                "--mgmt-base-url",
                self.url,
                "--standard-token-file",
                str(self.tok),
                "--presign-url",
                f"{self.url}/presign/test.txt",
                "--retire-presign-key",
                "AIVLinternal01",
                "--admin-base-url",
                self.url,
                "--admin-token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("AIVLinternal01", self.state.keys)

        # Standalone emergency presign AIVL retirement works without --mgmt-base-url (even when MGMT_ENTRY is off / 503).
        self.state.keys["AIVLinternal02"] = {
            "access_key_id": "AIVLinternal02",
            "kind": "s3",
            "status": "active",
            "created_at": 1,
            "grants": [{"bucket": "bkt-a", "perm": "ro"}],
        }
        rc_cut, _ = _run_cli(
            "ops_deploy.py",
            [
                "probe-mgmt",
                "--retire-presign-key",
                "AIVLinternal02",
                "--admin-base-url",
                self.url,
                "--admin-token-file",
                str(self.tok),
            ],
        )
        self.assertEqual(rc_cut, 0)
        self.assertNotIn("AIVLinternal02", self.state.keys)

        # probe-mgmt rejects non-object JSON 200 on authenticated /v1/readiness without crashing.
        class BadReadyH(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                if self.headers.get("Authorization"):
                    raw = b"[1]"
                    self.send_response(200)
                else:
                    raw = b'{"error":"unauthenticated"}'
                    self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        br_srv = ThreadingHTTPServer(("127.0.0.1", 0), BadReadyH)
        threading.Thread(target=br_srv.serve_forever, daemon=True).start()
        self.addCleanup(br_srv.server_close)
        self.addCleanup(br_srv.shutdown)
        p_br = subprocess.run(
            [
                PYTHON,
                "-I",
                str(OPS_DIR / "ops_deploy.py"),
                "probe-mgmt",
                "--mgmt-base-url",
                f"http://127.0.0.1:{br_srv.server_port}",
                "--standard-token-file",
                str(self.tok),
                "--confirmed-token-file",
                str(self.tok),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_br.returncode, 2)
        self.assertEqual(p_br.stderr, "")
        rep_br = json.loads(p_br.stdout)
        self.assertFalse(rep_br["ok"])
        self.assertIn("readiness_standard_200", rep_br["error"])
        self.assertIn("readiness_confirmed_200", rep_br["error"])

    def _run_printed_commands(self, cmd_text: str) -> list[tuple[int, dict]]:
        results: list[tuple[int, dict]] = []
        for raw in cmd_text.splitlines():
            line = raw.strip()
            if not line:
                continue
            argv = shlex.split(line)
            self.assertEqual(argv[:2], ["python3", "ops/ops_access.py"], f"unexpected command line: {line}")
            results.append(_run_cli("ops_access.py", argv[2:]))
        return results

    def test_assign_tenant_and_grant_path_limits_never_guess_inverse(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        t1 = "t_0123456789abcdef"
        t2 = "t_fedcba9876543210"
        pg_env = _write_0600(self.tmp / "pg_inv.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
        pg_db_file = self.tmp / "pg_inv_db.json"
        fake_psql = self.tmp / "fake_inv_psql.py"
        fake_psql.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, re, sys\n"
            f"db = json.loads(pathlib.Path({str(pg_db_file)!r}).read_text(encoding='utf-8'))\n"
            "sql = sys.argv[-1]\n"
            "m_in = re.search(r'WHERE\\s+\\S+\\s+IN\\s*\\(([^)]*)\\)', sql)\n"
            "vals = re.findall(r\"'((?:[^']|'')*)'\", m_in.group(1)) if m_in else []\n"
            "vals = [v.replace(\"''\", \"'\") for v in vals]\n"
            "if 'json_agg' in sql:\n"
            "    if 'FROM access_keys' in sql:\n"
            "        rows = [r for r in db['keys'] if not vals or r['access_key_id'] in vals]\n"
            "    elif 'FROM buckets' in sql:\n"
            "        col = 'id' if re.search(r'WHERE\\s+id\\s+IN', sql) else 'name'\n"
            "        rows = [r for r in db['buckets'] if not vals or r[col] in vals]\n"
            "    else:\n"
            "        rows = []\n"
            "    print(json.dumps(rows))\n"
            "elif 'SELECT principal FROM access_keys' in sql:\n"
            "    m_eq = re.search(r\"access_key_id\\s*=\\s*'([^']*)'\", sql)\n"
            "    kid = m_eq.group(1) if m_eq else ''\n"
            "    for r in db['keys']:\n"
            "        if r['access_key_id'] == kid:\n"
            "            print(r['principal'])\n"
            "            break\n",
            encoding="utf-8",
        )
        os.chmod(fake_psql, 0o755)
        pg_flags = ["--pg-env", str(pg_env), "--psql-bin", str(fake_psql)]

        def _seed_pg(buckets: list[dict], keys: list[dict]) -> None:
            pg_db_file.write_text(json.dumps({"buckets": buckets, "keys": keys}), encoding="utf-8")

        def _sync_pg_owners() -> None:
            db = json.loads(pg_db_file.read_text(encoding="utf-8"))
            for row in db["buckets"]:
                if row["name"] in self.state.buckets:
                    row["owner"] = self.state.buckets[row["name"]]["owner"]
            for row in db["keys"]:
                if row["access_key_id"] in self.state.key_owners:
                    row["principal"] = self.state.key_owners[row["access_key_id"]]
            pg_db_file.write_text(json.dumps(db), encoding="utf-8")

        def _reset_world() -> None:
            self.state.buckets = {
                "bkt-a": {"empty": False, "owner": "admin"},
                "bkt-ten": {"empty": False, "owner": t1},
                "bkt-ten-only": {"empty": False, "owner": t1},
                "bkt-adm": {"empty": False, "owner": "admin"},
                "bkt-adm-only": {"empty": False, "owner": "admin"},
            }
            self.state.keys = {
                "AKVLexisting": {
                    "access_key_id": "AKVLexisting",
                    "kind": "s3",
                    "status": "active",
                    "created_at": 1,
                    "grants": [{"bucket": "bkt-a", "perm": "rw"}],
                },
                "AKVLtenstay": {
                    "access_key_id": "AKVLtenstay",
                    "kind": "s3",
                    "status": "active",
                    "created_at": 2,
                    "grants": [{"bucket": "bkt-ten", "perm": "ro"}],
                },
                "AKVLadmstay": {
                    "access_key_id": "AKVLadmstay",
                    "kind": "s3",
                    "status": "active",
                    "created_at": 3,
                    "grants": [{"bucket": "bkt-adm", "perm": "rw"}],
                },
                "AKVLempty": {
                    "access_key_id": "AKVLempty",
                    "kind": "s3",
                    "status": "active",
                    "created_at": 4,
                    "grants": [],
                },
            }
            self.state.key_owners = {
                "AKVLexisting": "admin",
                "AKVLtenstay": t1,
                "AKVLadmstay": "admin",
                "AKVLempty": "admin",
            }
            _seed_pg(
                [
                    {"id": "b_id_a", "name": "bkt-a", "owner": "admin"},
                    {"id": "b_id_ten", "name": "bkt-ten", "owner": t1},
                    {"id": "b_id_ten_only", "name": "bkt-ten-only", "owner": t1},
                    {"id": "b_id_adm", "name": "bkt-adm", "owner": "admin"},
                    {"id": "b_id_adm_only", "name": "bkt-adm-only", "owner": "admin"},
                ],
                [
                    {"access_key_id": "AKVLexisting", "principal": "admin", "wrap_version": 1, "prefix_map_json": None},
                    {"access_key_id": "AKVLtenstay", "principal": t1, "wrap_version": 1, "prefix_map_json": None},
                    {"access_key_id": "AKVLadmstay", "principal": "admin", "wrap_version": 1, "prefix_map_json": None},
                    {"access_key_id": "AKVLempty", "principal": "admin", "wrap_version": 1, "prefix_map_json": None},
                ],
            )

        with self.subTest("A: tenant to admin without previous-owner or pg-env refuses exact inverse"):
            _reset_world()
            rc, rep = _run_cli("ops_access.py", ["assign-tenant", *base, "--tenant", "admin", "--bucket", "bkt-ten"])
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-ten"]["owner"], "admin")
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [])
            cmd = rep["rollback"]["command"]
            self.assertNotIn("assign-tenant", cmd)
            self.assertNotIn("--tenant admin", cmd)
            self.assertNotIn("grant-key", cmd)
            self.assertIn("unknown", cmd.lower())
            self.assertEqual(rep["actions"][0]["data"]["saved_grants"][0]["key_id"], "AKVLtenstay")
            self.assertIn("AKVLtenstay", rep["rollback"]["notes"])

        with self.subTest("B1: control tenant to admin with explicit previous-owner restores owner"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, "--tenant", "admin", "--previous-owner", t1, "--bucket", "bkt-ten-only"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-ten-only"]["owner"], "admin")
            inv = self._run_printed_commands(rep["rollback"]["command"])
            self.assertTrue(inv and all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-ten-only"]["owner"], t1)

        with self.subTest("B2: tenant to admin with pg-env restores owner and verified grants"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, *pg_flags, "--tenant", "admin", "--bucket", "bkt-ten"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-ten"]["owner"], "admin")
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [])
            _sync_pg_owners()
            inv = self._run_printed_commands(rep["rollback"]["command"])
            self.assertEqual(len(inv), 2, rep["rollback"]["command"])
            self.assertTrue(all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-ten"]["owner"], t1)
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [{"bucket": "bkt-ten", "perm": "ro"}])

        with self.subTest("C1: control admin to tenant with explicit previous-owner restores owner"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, "--tenant", t1, "--previous-owner", "admin", "--bucket", "bkt-adm-only"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-adm-only"]["owner"], t1)
            inv = self._run_printed_commands(rep["rollback"]["command"])
            self.assertTrue(inv and all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-adm-only"]["owner"], "admin")

        with self.subTest("C2: admin to tenant with pg-env restores owner and verified grants"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, *pg_flags, "--tenant", t1, "--bucket", "bkt-adm"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-adm"]["owner"], t1)
            self.assertEqual(self.state.keys["AKVLadmstay"]["grants"], [])
            _sync_pg_owners()
            inv = self._run_printed_commands(rep["rollback"]["command"])
            self.assertEqual(len(inv), 2, rep["rollback"]["command"])
            self.assertTrue(all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-adm"]["owner"], "admin")
            self.assertEqual(self.state.keys["AKVLadmstay"]["grants"], [{"bucket": "bkt-adm", "perm": "rw"}])

        with self.subTest("C3: multi-owner move with pg-env restores each target to its own owner"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, *pg_flags, "--tenant", t2, "--bucket", "bkt-adm-only", "--bucket", "bkt-ten-only"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-adm-only"]["owner"], t2)
            self.assertEqual(self.state.buckets["bkt-ten-only"]["owner"], t2)
            _sync_pg_owners()
            inv = self._run_printed_commands(rep["rollback"]["command"])
            self.assertEqual(len(inv), 2, rep["rollback"]["command"])
            self.assertTrue(all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-adm-only"]["owner"], "admin")
            self.assertEqual(self.state.buckets["bkt-ten-only"]["owner"], t1)

        with self.subTest("D1: assign-tenant with previous-owner but unknown path limits skips grant-key"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, "--tenant", "admin", "--previous-owner", t1, "--bucket", "bkt-ten"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertEqual(self.state.buckets["bkt-ten"]["owner"], "admin")
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [])
            cmd = rep["rollback"]["command"]
            self.assertIn(f"assign-tenant --base-url {self.url}", cmd)
            self.assertIn(f"--tenant {t1}", cmd)
            self.assertNotIn("grant-key", cmd)
            self.assertIn("path limit", rep["rollback"]["notes"].lower())
            self.assertIn("AKVLtenstay:bkt-ten=ro", rep["rollback"]["notes"])
            inv = self._run_printed_commands(cmd)
            self.assertTrue(inv and all(r[0] == 0 for r in inv), inv)
            self.assertEqual(self.state.buckets["bkt-ten"]["owner"], t1)
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [])

        with self.subTest("D2: grant-key without pg-env qualifies permission-only and omits mint-key/revoke-key"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["grant-key", *base, "--key-id", "AKVLempty", "--bucket", "bkt-a", "--perm", "ro"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertIn("path limit", rep["actions"][0]["detail"].lower())
            gv = next(c for c in rep["post_checks"] if c["name"] == "grant_verified")
            self.assertIn("path limit", gv["detail"].lower())
            self.assertNotIn("ops_access.py revoke-key", rep["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep["rollback"]["command"])

        with self.subTest("D3: grant-key with restricted 0x02 wrap names retained prefix and refuses mint-key"):
            _reset_world()
            _seed_pg(
                [{"id": "b_id_a", "name": "bkt-a", "owner": "admin"}],
                [
                    {
                        "access_key_id": "AKVLempty",
                        "principal": "admin",
                        "wrap_version": 2,
                        "prefix_map_json": json.dumps({"b_id_a": "team/reports/"}),
                    }
                ],
            )
            rc, rep = _run_cli(
                "ops_access.py",
                ["grant-key", *base, *pg_flags, "--key-id", "AKVLempty", "--bucket", "bkt-a", "--perm", "ro"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertIn("team/reports/", rep["actions"][0]["detail"])
            gv = next(c for c in rep["post_checks"] if c["name"] == "grant_verified")
            self.assertIn("team/reports/", gv["detail"])
            self.assertIn("team/reports/", rep["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep["rollback"]["command"])

        with self.subTest("D4: revoke-key without pg-env refuses mint-key even when --owner admin"):
            _reset_world()
            rc, rep = _run_cli(
                "ops_access.py",
                ["revoke-key", *base, "--key-id", "AKVLexisting", "--owner", "admin"],
            )
            self.assertEqual(rc, 0, rep)
            self.assertNotIn("ops_access.py mint-key", rep["rollback"]["command"])
            self.assertIn("path limit", rep["rollback"]["command"].lower())

        with self.subTest("D5: revoke-key on 0-grant key never prints <bucket>:ro or mint-key"):
            _reset_world()
            rc, rep = _run_cli("ops_access.py", ["revoke-key", *base, *pg_flags, "--key-id", "AKVLempty"])
            self.assertEqual(rc, 0, rep)
            self.assertNotIn("<bucket>:ro", json.dumps(rep["rollback"]))
            self.assertNotIn("ops_access.py mint-key", rep["rollback"]["command"])

        with self.subTest("D6: revoke-key with restricted 0x02 wrap names prefix and refuses mint-key for admin and tenant"):
            _reset_world()
            self.state.keys["AKVLtenpref"] = {
                "access_key_id": "AKVLtenpref",
                "kind": "s3",
                "status": "active",
                "created_at": 5,
                "grants": [{"bucket": "bkt-ten", "perm": "rw"}],
            }
            self.state.key_owners["AKVLtenpref"] = t1
            _seed_pg(
                [
                    {"id": "b_id_a", "name": "bkt-a", "owner": "admin"},
                    {"id": "b_id_ten", "name": "bkt-ten", "owner": t1},
                ],
                [
                    {
                        "access_key_id": "AKVLexisting",
                        "principal": "admin",
                        "wrap_version": 2,
                        "prefix_map_json": json.dumps({"b_id_a": "team/reports/"}),
                    },
                    {
                        "access_key_id": "AKVLtenpref",
                        "principal": t1,
                        "wrap_version": 2,
                        "prefix_map_json": json.dumps({"b_id_ten": "tenant/data/"}),
                    },
                ],
            )
            rc_adm, rep_adm = _run_cli("ops_access.py", ["revoke-key", *base, *pg_flags, "--key-id", "AKVLexisting"])
            self.assertEqual(rc_adm, 0, rep_adm)
            self.assertIn("team/reports/", rep_adm["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep_adm["rollback"]["command"])
            rc_ten, rep_ten = _run_cli("ops_access.py", ["revoke-key", *base, *pg_flags, "--key-id", "AKVLtenpref"])
            self.assertEqual(rc_ten, 0, rep_ten)
            self.assertIn("tenant/data/", rep_ten["rollback"]["command"])
            self.assertNotIn("ops_access.py mint-key", rep_ten["rollback"]["command"])

        with self.subTest("D7: assign-tenant rejects same previous-owner or mismatch with pg"):
            _reset_world()
            rc_same, _ = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, "--tenant", "admin", "--previous-owner", "admin", "--bucket", "bkt-ten"],
            )
            self.assertEqual(rc_same, 2)
            rc_mis, _ = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, *pg_flags, "--tenant", "admin", "--previous-owner", "admin", "--bucket", "bkt-ten"],
            )
            self.assertEqual(rc_mis, 2)

        with self.subTest("E: switch-check rollback does not emit =<unset> when serving version is unreadable"):
            desired = self.tmp / "desired_vars.json"
            desired.write_text(json.dumps({"MAINTENANCE": "off"}), encoding="utf-8")
            rc_sw, rep_sw = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "MAINTENANCE",
                    "--target-value",
                    "restore",
                    "--desired-vars-json",
                    str(desired),
                    "--serving-version-json",
                    str(self.tmp / "missing_serving.json"),
                ],
            )
            self.assertEqual(rc_sw, 2)
            self.assertNotIn("=<unset>", rep_sw["rollback"]["command"])

        with self.subTest("D8: revoke-key retains another bucket's prefix even when prefix string matches"):
            _reset_world()
            _seed_pg(
                [
                    {"id": "b_id_a", "name": "bkt-a", "owner": "admin"},
                    {"id": "b_id_other", "name": "bkt-other", "owner": "admin"},
                ],
                [
                    {
                        "access_key_id": "AKVLexisting",
                        "principal": "admin",
                        "wrap_version": 2,
                        "prefix_map_json": json.dumps({"b_id_a": "shared/", "b_id_other": "shared/"}),
                    }
                ],
            )
            rc_d8, rep_d8 = _run_cli("ops_access.py", ["revoke-key", *base, *pg_flags, "--key-id", "AKVLexisting"])
            self.assertEqual(rc_d8, 0, rep_d8)
            self.assertIn("bkt-a:rw (prefix=shared/)", rep_d8["rollback"]["command"])
            self.assertIn("b_id_other=shared/", rep_d8["rollback"]["command"])

        with self.subTest("D9: assign-tenant with pg-env distinguishes already-owned grants from dropped grants"):
            _reset_world()
            rc_d9, rep_d9 = _run_cli(
                "ops_access.py",
                ["assign-tenant", *base, *pg_flags, "--tenant", t1, "--bucket", "bkt-ten", "--bucket", "bkt-adm"],
            )
            self.assertEqual(rc_d9, 0, rep_d9)
            self.assertEqual(self.state.keys["AKVLtenstay"]["grants"], [{"bucket": "bkt-ten", "perm": "ro"}])
            self.assertEqual(self.state.keys["AKVLadmstay"]["grants"], [])
            saved_by_key = {g["key_id"]: g for g in rep_d9["actions"][0]["data"]["saved_grants"]}
            self.assertFalse(saved_by_key["AKVLtenstay"]["dropped_by_move"])
            self.assertTrue(saved_by_key["AKVLadmstay"]["dropped_by_move"])
            cmd_d9 = rep_d9["rollback"]["command"]
            self.assertNotIn("--key-id AKVLtenstay", cmd_d9)
            self.assertIn("--key-id AKVLadmstay --bucket bkt-adm --perm rw", cmd_d9)
            self.assertIn("ownership only; per-grant path limits verified via PostgreSQL", rep_d9["actions"][0]["detail"])

    def test_coderabbit_582_fixes(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]

        with self.subTest("rollback-floor refuses when write_fence is absent from /_admin/status"):
            repo = self.tmp / "cr_repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            (repo / "f.txt").write_text("1", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "c1"], cwd=repo, check=True)
            c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            ver_f = self.tmp / "cr_versions.json"
            ver_f.write_text(json.dumps([{"id": "v1", "annotations": {"workers/message": f"ci 1.1 {c1}"}}]), encoding="utf-8")
            self.state.status.pop("write_fence", None)
            try:
                rc, rep = _run_cli(
                    "ops_deploy.py",
                    ["rollback-floor", "--repo", str(repo), "--floor-commit", c1, "--versions-json", str(ver_f), *base],
                )
            finally:
                self.state.status["write_fence"] = None
            self.assertEqual(rc, 2, rep)
            self.assertIn("write_fence_down", rep["error"])
            self.assertIn("reported=False", rep["error"])
            self.assertNotIn("wrangler rollback", rep["rollback"]["command"])

        with self.subTest("diff-damaged-unpublished refuses missing or nonzero unchecked_total"):
            rep_base = {
                "held_missing_total": 0,
                "damaged_total": 0,
                "other_bucket_total": 0,
                "held_missing": [],
                "damaged": [],
                "other_bucket": [],
                "unreadable": [],
                "unpublishable": [],
                "twins": [],
                "damaged_unpublished": [],
            }
            for label, payload in (
                ("missing_unchecked", rep_base),
                ("nonzero_unchecked", {**rep_base, "unchecked_total": 1}),
            ):
                rf = self.tmp / f"{label}.json"
                rf.write_text(json.dumps(payload), encoding="utf-8")
                rc, rep = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(rf), "--replay-exit", "2"])
                self.assertEqual(rc, 2, f"{label}: {rep}")
                self.assertIn("unchecked", rep["error"], label)

        with self.subTest("switch-check refuses short main-sha and naive timestamps"):
            serving = self.tmp / "cr_serving.json"
            serving.write_text(
                json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": {"RECORD_LAYOUT": "flat"}}),
                encoding="utf-8",
            )
            desired = self.tmp / "cr_desired.json"
            desired.write_text(json.dumps({"RECORD_LAYOUT": "tenant"}), encoding="utf-8")
            secrets_f = self.tmp / "cr_secrets.json"
            secrets_f.write_text("[]", encoding="utf-8")
            rc_sha, rep_sha = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "tenant",
                    "--desired-vars-json",
                    str(desired),
                    "--serving-version-json",
                    str(serving),
                    "--secrets-json",
                    str(secrets_f),
                    "--main-sha",
                    "a",
                    "--push-run-created-at",
                    "2026-12-23T00:00:00Z",
                    "--now-iso",
                    "2026-12-24T00:00:00Z",
                ],
            )
            self.assertEqual(rc_sha, 2, rep_sha)
            self.assertIn("main_sha_format", rep_sha["error"])
            p_tz = subprocess.run(
                [
                    PYTHON,
                    "-I",
                    str(OPS_DIR / "ops_deploy.py"),
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "tenant",
                    "--desired-vars-json",
                    str(desired),
                    "--serving-version-json",
                    str(serving),
                    "--secrets-json",
                    str(secrets_f),
                    "--main-sha",
                    "abc12345",
                    "--push-run-created-at",
                    "2026-12-23T00:00:00",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_tz.returncode, 2, p_tz.stdout + p_tz.stderr)
            self.assertEqual(p_tz.stderr, "")
            self.assertIn("timezone", json.loads(p_tz.stdout)["error"].lower())

        with self.subTest("probe-s3-hosts requires HTTP 200 and a real sandbox CSP directive"):
            for label, code, csp in (
                ("non_200", 500, "sandbox"),
                ("report_uri_only", 200, "default-src 'none'; report-uri /sandbox-reports"),
            ):
                fake_resp = ops_lib.HttpResponse(status=403, headers={}, body=b"AccessDenied")
                fake_sbx = ops_lib.HttpResponse(
                    status=code,
                    headers={"x-content-type-options": "nosniff", "content-security-policy": csp},
                    body=b"x",
                )
                buf = io.StringIO()
                with (
                    mock.patch.object(ops_lib.AdminClient, "request", side_effect=[fake_resp, fake_resp, fake_sbx]),
                    mock.patch.object(sys, "stdout", buf),
                ):
                    rc_sb = ops_deploy.main(
                        [
                            "probe-s3-hosts",
                            "--scheme",
                            "https",
                            "--primary-host",
                            "s3.example.test",
                            "--s3-hosts",
                            "cust.example.test=customer",
                            "--sandbox-probe-path",
                            "/sbx",
                        ]
                    )
                rep_sb = json.loads(buf.getvalue())
                self.assertEqual(rc_sb, 2, f"{label}: {rep_sb}")
                self.assertIn("customer_sandbox_headers_2", rep_sb["error"], label)

        with self.subTest("AdminClient transport error redacts signed query credentials"):
            with mock.patch.object(ops_lib._NO_REDIRECT_OPENER, "open", side_effect=OSError("boom http://127.0.0.1:1/obj?X-Amz-Signature=secret123")):
                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    rc_pre = ops_deploy.main(
                        [
                            "probe-mgmt",
                            "--presign-url",
                            "http://127.0.0.1:1/obj?X-Amz-Signature=secret123&X-Amz-Credential=cred456",
                        ]
                    )
            rep_pre = json.loads(buf.getvalue())
            self.assertEqual(rc_pre, 1, rep_pre)
            self.assertNotIn("secret123", buf.getvalue())
            self.assertNotIn("cred456", buf.getvalue())
            self.assertIn("?<redacted>", rep_pre["error"])

        with self.subTest("restore-kek resolves relative --wrangler-bin from caller cwd"):
            kek_val = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            esc = _write_0600(self.tmp / "rel_kek.escrow", f"VELMORA_KEK_1={kek_val}\n")
            rel_store = self.tmp / "rel_secrets.json"
            rel_w = self.tmp / "rel_wrangler.py"
            rel_w.write_text(
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                f"store = pathlib.Path({str(rel_store)!r})\n"
                "data = json.loads(store.read_text()) if store.exists() else []\n"
                "if sys.argv[1:3] == ['secret', 'put']:\n"
                "    data.append({'name': sys.argv[3]})\n"
                "    store.write_text(json.dumps(data))\n"
                "elif sys.argv[1:3] == ['secret', 'list']:\n"
                "    print(json.dumps(data))\n",
                encoding="utf-8",
            )
            os.chmod(rel_w, 0o755)
            p_rel = subprocess.run(
                [PYTHON, "-I", str(OPS_DIR / "ops_restore.py"), "restore-kek", "--escrow-file", str(esc), "--active-version", "1", "--wrangler-bin", "./rel_wrangler.py"],
                cwd=str(self.tmp),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_rel.returncode, 0, p_rel.stdout + p_rel.stderr)
            self.assertIn(str(rel_w.resolve()), json.loads(p_rel.stdout)["rollback"]["command"])

        with self.subTest("grant-key records applied grant on non-JSON HTTP 200"):
            class BadGrantH(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def _send(self, code: int, raw: bytes) -> None:
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    if self.path == "/_admin/status":
                        self._send(
                            200,
                            json.dumps(
                                {
                                    "maintenance": "off",
                                    "replay_unfinished": False,
                                    "catalogue_rolled_back": False,
                                    "catalogue_id_mismatch": False,
                                    "write_fence": None,
                                }
                            ).encode(),
                        )
                    elif self.path.startswith("/_admin/keys"):
                        self._send(200, json.dumps({"keys": [{"access_key_id": "AKVLg1", "kind": "s3", "grants": [{"bucket": "bkt-a", "perm": "ro"}]}], "next": None}).encode())
                    else:
                        self._send(404, b"{}")

                def do_POST(self) -> None:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                    self._send(200, b"not-json")

            gsrv = ThreadingHTTPServer(("127.0.0.1", 0), BadGrantH)
            threading.Thread(target=gsrv.serve_forever, daemon=True).start()
            self.addCleanup(gsrv.server_close)
            self.addCleanup(gsrv.shutdown)
            rc_bg, rep_bg = _run_cli(
                "ops_access.py",
                ["grant-key", "--base-url", f"http://127.0.0.1:{gsrv.server_port}", "--token-file", str(self.tok), "--key-id", "AKVLg1", "--bucket", "bkt-a", "--perm", "rw"],
            )
            self.assertEqual(rc_bg, 1, rep_bg)
            self.assertEqual(len(rep_bg["actions"]), 1, rep_bg)
            self.assertTrue(rep_bg["actions"][0]["applied"])
            self.assertEqual(rep_bg["actions"][0]["data"]["pre_change_grants"], [{"bucket": "bkt-a", "perm": "ro"}])

        with self.subTest("assign-tenant preserves saved_grants on HTTP 503 after retries"):
            class FailAssignH(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def _send(self, code: int, body: dict) -> None:
                    raw = json.dumps(body).encode()
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_GET(self) -> None:
                    if self.path == "/_admin/status":
                        self._send(
                            200,
                            {
                                "maintenance": "off",
                                "replay_unfinished": False,
                                "catalogue_rolled_back": False,
                                "catalogue_id_mismatch": False,
                                "write_fence": None,
                            },
                        )
                    elif self.path.startswith("/_admin/keys"):
                        self._send(200, {"keys": [{"access_key_id": "AKVLt1", "kind": "s3", "grants": [{"bucket": "bkt-a", "perm": "ro"}]}], "next": None})
                    else:
                        self._send(404, {})

                def do_POST(self) -> None:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n:
                        self.rfile.read(n)
                    self._send(503, {"error": "stamp_failed"})

            asrv = ThreadingHTTPServer(("127.0.0.1", 0), FailAssignH)
            threading.Thread(target=asrv.serve_forever, daemon=True).start()
            self.addCleanup(asrv.server_close)
            self.addCleanup(asrv.shutdown)
            rc_fa, rep_fa = _run_cli(
                "ops_access.py",
                [
                    "assign-tenant",
                    "--base-url",
                    f"http://127.0.0.1:{asrv.server_port}",
                    "--token-file",
                    str(self.tok),
                    "--tenant",
                    "t_0123456789abcdef",
                    "--previous-owner",
                    "admin",
                    "--bucket",
                    "bkt-a",
                    "--retry-delay-s",
                    "0",
                ],
            )
            self.assertEqual(rc_fa, 1, rep_fa)
            self.assertEqual(len(rep_fa["actions"]), 1, rep_fa)
            self.assertFalse(rep_fa["actions"][0]["applied"])
            self.assertEqual(rep_fa["actions"][0]["data"]["http_status"], 503)
            self.assertEqual(rep_fa["actions"][0]["data"]["saved_grants"][0]["key_id"], "AKVLt1")

        with self.subTest("mint-key and assign-tenant rollback quote token paths with spaces"):
            spaced_dir = self.tmp / "ops creds"
            spaced_dir.mkdir()
            spaced_tok = _write_0600(spaced_dir / "admin.tok", "a" * 40)
            rc_m, rep_m = _run_cli(
                "ops_access.py",
                ["mint-key", "--base-url", self.url, "--token-file", str(spaced_tok), "--bucket", "bkt-a", "--perm", "ro", "--dry-run"],
            )
            self.assertEqual(rc_m, 0, rep_m)
            self.assertIn(shlex.quote(str(spaced_tok)), rep_m["rollback"]["command"])
            self.assertEqual(shlex.split(rep_m["rollback"]["command"])[6], str(spaced_tok))
            rc_a, rep_a = _run_cli(
                "ops_access.py",
                [
                    "assign-tenant",
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(spaced_tok),
                    "--tenant",
                    "t_0123456789abcdef",
                    "--previous-owner",
                    "admin",
                    "--bucket",
                    "bkt-a",
                    "--dry-run",
                ],
            )
            self.assertEqual(rc_a, 0, rep_a)
            self.assertIn(shlex.quote(str(spaced_tok)), rep_a["rollback"]["command"])
            self.assertEqual(shlex.split(rep_a["rollback"]["command"])[6], str(spaced_tok))

    @unittest.skipUnless(
        os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1",
        "set VELMORA_TEST_PG_MIGRATE=1 and PG* for real PostgreSQL round-trip test",
    )
    def test_query_tsv_round_trips_unicode_line_separators_on_postgres(self) -> None:
        pg_lines = [f"{k}={v}" for k, v in os.environ.items() if k.startswith("PG")]
        pg_env = _write_0600(self.tmp / "real_pg.env", "\n".join(pg_lines) + "\n")
        runner = ops_lib.PsqlRunner(pg_env)
        rows = runner.query_tsv(
            "SELECT 'bkt', U&'a\\0085b', 'f1' UNION ALL SELECT 'bkt', U&'c\\2028d', 'f2' UNION ALL SELECT 'bkt', U&'e\\000df', 'f3';"
        )
        self.assertEqual(rows, [["bkt", "a\u0085b", "f1"], ["bkt", "c\u2028d", "f2"], ["bkt", "e\rf", "f3"]])

    @unittest.skipUnless(
        os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1",
        "set VELMORA_TEST_PG_MIGRATE=1 and PG* for real PostgreSQL wrap inspection test",
    )
    def test_inspect_keys_and_buckets_pg_reads_0x01_and_0x02_wraps(self) -> None:
        host = os.environ.get("PGHOST", "")
        self.assertTrue(host in ("localhost", "127.0.0.1", "::1") or host.startswith("/"), "use a local database")
        base_pg_lines = [f"{k}={v}" for k, v in os.environ.items() if k.startswith("PG") and k != "PGOPTIONS"]
        base_pg_env = _write_0600(self.tmp / "real_pg_base.env", "\n".join(base_pg_lines) + "\n")
        admin_psql = ops_lib.PsqlRunner(base_pg_env)
        schema = "wrap_" + secrets.token_hex(6)
        admin_psql.execute(f"CREATE SCHEMA {schema};")
        self.addCleanup(admin_psql.execute, f"DROP SCHEMA IF EXISTS {schema} CASCADE;")
        ddl = (OPS_DIR.parent / "pg" / "0001_baseline_pre.sql").read_text(encoding="utf-8")
        admin_psql.execute(f"SET search_path TO {schema};\n{ddl}")
        scoped_pg_env = _write_0600(
            self.tmp / "real_pg_wrap.env",
            "\n".join([*base_pg_lines, f"PGOPTIONS=-c search_path={schema}"]) + "\n",
        )
        psql = ops_lib.PsqlRunner(scoped_pg_env)
        b_id = "b_" + secrets.token_hex(6)
        b_name = "bkt-wrap-" + secrets.token_hex(4)
        k1 = "AKVLwrap1" + secrets.token_hex(4)
        k2 = "AKVLwrap2" + secrets.token_hex(4)
        k3 = "AKVLwrap0" + secrets.token_hex(4)
        prefix_json = json.dumps({b_id: "team/reports/"}, separators=(",", ":"))
        wrap2_hex = (b"\x02" + prefix_json.encode("utf-8") + b"\x00" + b"\x01" + b"\xaa" * 64).hex()
        wrap1_hex = (b"\x01" + b"\xbb" * 64).hex()
        t_owner = "t_0123456789abcdef"
        psql.execute(
            "BEGIN; "
            f"INSERT INTO buckets(id, name, owner, bdk_wrapped, kek_version, disposable, created_at) "
            f"VALUES ({ops_lib.sql_literal(b_id)}, {ops_lib.sql_literal(b_name)}, {ops_lib.sql_literal(t_owner)}, decode('01','hex'), 1, 0, 1); "
            f"INSERT INTO access_keys(access_key_id, principal, secret_wrapped, kek_version, status, created_at) "
            f"VALUES ({ops_lib.sql_literal(k1)}, 'admin', decode('{wrap1_hex}','hex'), 1, 'active', 1), "
            f"({ops_lib.sql_literal(k2)}, {ops_lib.sql_literal(t_owner)}, decode('{wrap2_hex}','hex'), 1, 'active', 1), "
            f"({ops_lib.sql_literal(k3)}, 'admin', decode('','hex'), 1, 'active', 1); "
            "COMMIT;"
        )
        by_name, by_id = ops_access._inspect_buckets_pg(psql, bucket_names=[b_name])
        self.assertEqual(by_name[b_name]["owner"], t_owner)
        self.assertEqual(by_id[b_id]["name"], b_name)
        keys = ops_access._inspect_keys_pg(psql, [k1, k2, k3])
        self.assertEqual(keys[k1]["prefix_state"], "none")
        self.assertEqual(keys[k1]["principal"], "admin")
        self.assertEqual(keys[k1]["bucket_names_by_id"], {})
        self.assertEqual(keys[k2]["prefix_state"], "restricted")
        self.assertEqual(keys[k2]["principal"], t_owner)
        self.assertEqual(keys[k2]["prefixes_by_bucket_id"], {b_id: "team/reports/"})
        self.assertEqual(keys[k2]["prefixes_by_bucket_name"], {b_name: "team/reports/"})
        self.assertEqual(keys[k2]["bucket_names_by_id"], {b_id: b_name})
        self.assertEqual(keys[k3]["prefix_state"], "unknown")
        self.assertEqual(keys[k3]["principal"], "admin")
        self.assertIsNone(keys[k3]["wrap_version"])

    def test_verdict_8133850264_eight_findings(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]

        with self.subTest("finding 1 resolve-other-bucket refuses truncated list and handles read-ahead-off controls"):
            ids_101 = [f"g_{i:04d}" for i in range(101)]
            ev_100 = self.tmp / "f1_ev_100.json"
            ev_100.write_text(json.dumps([{"id": rid, "bucket": "bkt-stale", "bucket_id": "bkt_id_1"} for rid in ids_101[:100]]), encoding="utf-8")
            ev_101_amb = self.tmp / "f1_ev_101_amb.json"
            ev_101_amb.write_text(
                json.dumps(
                    [{"id": rid, "bucket": "bkt-stale", "bucket_id": "bkt_id_1"} for rid in ids_101[:100]]
                    + [{"id": ids_101[100], "bucket": "bkt-stale", "bucket_id": "bkt_id_2"}]
                ),
                encoding="utf-8",
            )
            ev_101_ok = self.tmp / "f1_ev_101_ok.json"
            ev_101_ok.write_text(json.dumps([{"id": rid, "bucket": "bkt-stale", "bucket_id": "bkt_id_1"} for rid in ids_101]), encoding="utf-8")
            rep_trunc = self.tmp / "f1_trunc.json"
            rep_trunc.write_text(json.dumps({"other_bucket_total": 101, "other_bucket": ids_101[:100]}), encoding="utf-8")
            rep_full = self.tmp / "f1_full.json"
            rep_full.write_text(json.dumps({"other_bucket_total": 101, "other_bucket": ids_101}), encoding="utf-8")

            self.state.status["maintenance"] = "restore"
            self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}
            try:
                rc_t, r_t = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep_trunc), "--record-evidence", str(ev_100)])
                self.assertEqual(rc_t, 2, r_t)
                self.assertIn("bkt-stale", self.state.buckets)
                self.assertIn("101", r_t.get("error") or "", r_t)

                # Read-ahead-off control: full 101 list with 2 distinct bucket_ids is refused.
                rc_a, r_a = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep_full), "--record-evidence", str(ev_101_amb)])
                self.assertEqual(rc_a, 2, r_a)
                self.assertIn("bkt-stale", self.state.buckets)

                # Read-ahead-off control: full 101 list with 1 unambiguous bucket_id deletes the empty stale bucket.
                rc_ok, r_ok = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep_full), "--record-evidence", str(ev_101_ok)])
                self.assertEqual(rc_ok, 0, r_ok)
                self.assertNotIn("bkt-stale", self.state.buckets)
            finally:
                self.state.status["maintenance"] = "off"
                self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}

        with self.subTest("finding 2 diff-damaged-unpublished refuses contradictory entries in any order or format"):
            cur_f = self.tmp / "f2_cur.json"
            cur_f.write_text(
                json.dumps(
                    {
                        "held_missing_total": 0,
                        "damaged_total": 0,
                        "other_bucket_total": 0,
                        "unchecked_total": 0,
                        "held_missing": [],
                        "damaged": [],
                        "other_bucket": [],
                        "unreadable": [],
                        "unpublishable": [],
                        "twins": [],
                        "damaged_unpublished": [{"id": "rec-1", "bucket": "bkt-a", "key": "k1"}],
                    }
                ),
                encoding="utf-8",
            )
            e_true = {"id": "rec-1", "acknowledged": True, "resolution": "confirmed lost"}
            e_false = {"id": "rec-1", "acknowledged": False, "resolution": "unacked"}
            for label, content in (
                ("jsonl_true_then_false", f"{json.dumps(e_true)}\n{json.dumps(e_false)}\n"),
                ("jsonl_false_then_true", f"{json.dumps(e_false)}\n{json.dumps(e_true)}\n"),
                ("array_true_then_false", json.dumps([e_true, e_false])),
                ("array_false_then_true", json.dumps([e_false, e_true])),
            ):
                rf = self.tmp / f"f2_{label}.json"
                rf.write_text(content, encoding="utf-8")
                rc, rep = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur_f), "--replay-exit", "2", "--resolutions-file", str(rf)])
                self.assertEqual(rc, 2, f"{label}: {rep}")
                self.assertIn("conflicting", (rep.get("error") or "").lower(), label)

            # Single-entry controls.
            rf_ok = self.tmp / "f2_single_false.json"
            rf_ok.write_text(json.dumps([e_false]), encoding="utf-8")
            rc_ok, r_ok = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur_f), "--replay-exit", "2", "--resolutions-file", str(rf_ok)])
            self.assertEqual(rc_ok, 0, r_ok)
            self.assertIn("acknowledged_loss=0", json.dumps(r_ok["pre_checks"]))

            rf_loss = self.tmp / "f2_single_true.json"
            rf_loss.write_text(json.dumps([e_true]), encoding="utf-8")
            rc_loss, r_loss = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur_f), "--replay-exit", "2", "--resolutions-file", str(rf_loss)])
            self.assertEqual(rc_loss, 2, r_loss)
            self.assertIn("acknowledged_loss=1", r_loss.get("error") or "", r_loss)

        with self.subTest("finding 3 verify-restore-post requires explicit healthy status fields"):
            revoked_f = self.tmp / "f3_revoked.txt"
            revoked_f.write_text("AKVLgone\n", encoding="utf-8")
            orig_status = dict(self.state.status)
            try:
                bad_cases = (
                    ("standing_write_fence", {**orig_status, "write_fence": 1700000000}, ["write_fence_down"]),
                    ("wrong_catalogue_id", {**orig_status, "catalogue_rolled_back": None, "catalogue_id_mismatch": True}, ["stamp_level", "catalogue_id_matches"]),
                    ("missing_write_fence", {k: v for k, v in orig_status.items() if k != "write_fence"}, ["write_fence_down"]),
                    ("missing_rolled_back", {k: v for k, v in orig_status.items() if k != "catalogue_rolled_back"}, ["stamp_level"]),
                    ("missing_id_mismatch", {k: v for k, v in orig_status.items() if k != "catalogue_id_mismatch"}, ["catalogue_id_matches"]),
                    ("missing_replay_unfinished", {k: v for k, v in orig_status.items() if k != "replay_unfinished"}, ["replay_finished"]),
                )
                for label, st_val, expected_checks in bad_cases:
                    self.state.status = st_val
                    rc, rep = _run_cli("ops_restore.py", ["verify-restore-post", *base, "--revoked-keys-file", str(revoked_f)])
                    self.assertEqual(rc, 2, f"{label}: {rep}")
                    for chk_name in expected_checks:
                        self.assertIn(chk_name, rep.get("error") or "", label)

                # Healthy status control.
                self.state.status = dict(orig_status)
                rc_ok, r_ok = _run_cli("ops_restore.py", ["verify-restore-post", *base, "--revoked-keys-file", str(revoked_f)])
                self.assertEqual(rc_ok, 0, r_ok)
            finally:
                self.state.status = orig_status

        with self.subTest("finding 4 revoke-key splits 33 grants into mint-key(32) plus grant-key and keeps 32-grant control"):
            bnames = [f"b{i:02d}" for i in range(1, 34)]
            for b in bnames:
                self.state.buckets[b] = {"empty": False, "owner": "admin"}
            grants_33 = [{"bucket": b, "perm": "ro"} for b in bnames[:32]] + [{"bucket": bnames[32], "perm": "rw"}]
            grants_33_mix = [{"bucket": b, "perm": "rw" if i in (0, 31, 32) else "ro"} for i, b in enumerate(bnames)]
            grants_32 = [{"bucket": b, "perm": "ro"} for b in bnames[:32]]
            pg_env = _write_0600(self.tmp / "f4_pg.env", "PGHOST=127.0.0.1\nPGDATABASE=test\n")
            fake_pg = self.tmp / "f4_psql.py"
            fake_pg.write_text(
                "#!/usr/bin/env python3\n"
                "import json, re, sys\n"
                "sql = sys.argv[-1]\n"
                "if 'FROM access_keys' in sql:\n"
                "    m = re.search(r'WHERE\\s+\\S+\\s+IN\\s*\\(([^)]*)\\)', sql)\n"
                "    ids = re.findall(r\"'([^']+)'\", m.group(1)) if m else []\n"
                "    print(json.dumps([{'access_key_id': k, 'principal': 'admin', 'wrap_version': 1, 'prefix_map_json': None} for k in ids]))\n"
                "else:\n"
                "    print('[]')\n",
                encoding="utf-8",
            )
            os.chmod(fake_pg, 0o755)
            for label, kid, g_list, want_lines in (
                ("33_grants", "AKVL33", grants_33, 2),
                ("33_grants_mixed", "AKVL33mix", grants_33_mix, 4),
                ("32_grants_control", "AKVL32", grants_32, 1),
            ):
                self.state.keys[kid] = {"access_key_id": kid, "kind": "s3", "status": "active", "grants": list(g_list)}
                self.state.key_owners[kid] = "admin"
                rc, rep = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", kid, "--pg-env", str(pg_env), "--psql-bin", str(fake_pg)])
                self.assertEqual(rc, 0, f"{label}: {rep}")
                lines = [ln.strip() for ln in rep["rollback"]["command"].splitlines() if ln.strip()]
                self.assertEqual(len(lines), want_lines, f"{label}: {lines}")
                out_creds = self.tmp / f"f4_{label}.env"
                minted_id: str | None = None
                for idx, line in enumerate(lines):
                    argv = shlex.split(line)
                    self.assertEqual(argv[:2], ["python3", "ops/ops_access.py"], f"{label}: {line}")
                    if idx == 0:
                        self.assertEqual(argv[2], "mint-key", label)
                        b_count = sum(1 for tok in argv if tok == "--bucket")
                        self.assertEqual(b_count, 32, f"{label}: {line}")
                        argv = [str(out_creds) if tok == "<0600-creds-file>" else tok for tok in argv]
                        rc_m, rep_m = _run_cli("ops_access.py", argv[2:])
                        self.assertEqual(rc_m, 0, f"{label} mint: {rep_m}")
                        minted_id = rep_m["actions"][0]["data"]["access_key_id"]
                    else:
                        self.assertEqual(argv[2], "grant-key", label)
                        assert minted_id is not None
                        argv = [minted_id if tok == "<new-key-id>" else tok for tok in argv]
                        rc_g, rep_g = _run_cli("ops_access.py", argv[2:])
                        self.assertEqual(rc_g, 0, f"{label} grant: {rep_g}")
                assert minted_id is not None
                got_grants = {(g["bucket"], g["perm"]) for g in self.state.keys[minted_id]["grants"]}
                want_grants = {(g["bucket"], g["perm"]) for g in g_list}
                self.assertEqual(got_grants, want_grants, label)

        with self.subTest("finding 5 switch-check requires MGMT token secrets and pg catalog for MGMT_ENTRY=on"):
            common_ts = ["--main-sha", "abc12345deadbeef", "--push-run-created-at", "2026-12-23T00:00:00Z", "--now-iso", "2026-12-24T00:00:00Z"]
            serving = self.tmp / "f5_serving.json"
            serving.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": {"CATALOG_BACKEND": "pg"}}), encoding="utf-8")
            desired = self.tmp / "f5_desired.json"
            desired.write_text(json.dumps({"CATALOG_BACKEND": "pg", "MGMT_ENTRY": "on"}), encoding="utf-8")
            sec_none = self.tmp / "f5_sec_none.json"
            sec_none.write_text("[]", encoding="utf-8")
            sec_one = self.tmp / "f5_sec_one.json"
            sec_one.write_text(json.dumps([{"name": "MGMT_TOKEN_SHA256_STANDARD"}]), encoding="utf-8")
            sec_both = self.tmp / "f5_sec_both.json"
            sec_both.write_text(json.dumps([{"name": "MGMT_TOKEN_SHA256_STANDARD"}, {"name": "MGMT_TOKEN_SHA256_CONFIRMED"}]), encoding="utf-8")

            rc_n, rep_n = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", "MGMT_ENTRY", "--target-value", "on", "--desired-vars-json", str(desired), "--serving-version-json", str(serving), "--secrets-json", str(sec_none), *common_ts])
            self.assertEqual(rc_n, 2, rep_n)
            self.assertIn("MGMT_TOKEN_SHA256_STANDARD", rep_n.get("error") or "", rep_n)
            self.assertIn("MGMT_TOKEN_SHA256_CONFIRMED", rep_n.get("error") or "", rep_n)

            rc_1, rep_1 = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", "MGMT_ENTRY", "--target-value", "on", "--desired-vars-json", str(desired), "--serving-version-json", str(serving), "--secrets-json", str(sec_one), *common_ts])
            self.assertEqual(rc_1, 2, rep_1)
            self.assertIn("MGMT_TOKEN_SHA256_CONFIRMED", rep_1.get("error") or "", rep_1)

            for cat_lbl, cat_vars in (("d1", {"CATALOG_BACKEND": "d1"}), ("pg_frozen", {"CATALOG_BACKEND": "pg-frozen"}), ("unset", {})):
                sv = self.tmp / f"f5_sv_{cat_lbl}.json"
                sv.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": cat_vars}), encoding="utf-8")
                dv = self.tmp / f"f5_dv_{cat_lbl}.json"
                dv.write_text(json.dumps({**cat_vars, "MGMT_ENTRY": "on"}), encoding="utf-8")
                rc_c, rep_c = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", "MGMT_ENTRY", "--target-value", "on", "--desired-vars-json", str(dv), "--serving-version-json", str(sv), "--secrets-json", str(sec_both), *common_ts])
                self.assertEqual(rc_c, 2, f"{cat_lbl}: {rep_c}")
                self.assertIn("mgmt_entry_requires_pg_catalog", rep_c.get("error") or "", cat_lbl)

            rc_ok, rep_ok = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", "MGMT_ENTRY", "--target-value", "on", "--desired-vars-json", str(desired), "--serving-version-json", str(serving), "--secrets-json", str(sec_both), *common_ts])
            self.assertEqual(rc_ok, 0, rep_ok)

        with self.subTest("finding 6 switch-check compares effective values when returning to omitted defaults"):
            common_ts = ["--main-sha", "abc12345deadbeef", "--push-run-created-at", "2026-12-23T00:00:00Z", "--now-iso", "2026-12-24T00:00:00Z"]
            sec = self.tmp / "f6_sec.json"
            sec.write_text("[]", encoding="utf-8")
            for label, var, start_val, target_val, after_vars, want_rc in (
                ("layout_flat_omitted", "RECORD_LAYOUT", "tenant", "flat", {"CATALOG_BACKEND": "pg"}, 0),
                ("eviction_on_omitted", "EVICTION", "paused", "on", {"CATALOG_BACKEND": "pg"}, 0),
                ("layout_still_tenant", "RECORD_LAYOUT", "tenant", "flat", {"CATALOG_BACKEND": "pg", "RECORD_LAYOUT": "tenant"}, 1),
            ):
                sv = self.tmp / f"f6_sv_{label}.json"
                sv.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": {"CATALOG_BACKEND": "pg", var: start_val}}), encoding="utf-8")
                dv = self.tmp / f"f6_dv_{label}.json"
                dv.write_text(json.dumps({"CATALOG_BACKEND": "pg", var: target_val}), encoding="utf-8")
                av = self.tmp / f"f6_av_{label}.json"
                av.write_text(json.dumps({"annotations": {"workers/message": "ci 100.2 abc12345"}, "vars": after_vars}), encoding="utf-8")
                rc, rep = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", var, "--target-value", target_val, "--desired-vars-json", str(dv), "--serving-version-json", str(sv), "--after-version-json", str(av), "--secrets-json", str(sec), *common_ts])
                self.assertEqual(rc, want_rc, f"{label}: {rep}")

        with self.subTest("finding 7 verify-restore-post rejects bucket-only probe paths before sending GET"):
            good = _write_0600(self.tmp / "f7_good.env", f"ACCESS_KEY_ID=AKVLexisting\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
            for bad_path in ("/recent", "/recent/", "/", "//object.txt"):
                self.state.requests.clear()
                rc, rep = _run_cli("ops_restore.py", ["verify-restore-post", *base, "--probe-object-path", bad_path, "--s3-creds-file", str(good)])
                self.assertEqual(rc, 2, f"{bad_path}: {rep}")
                self.assertFalse(any(p.startswith("/recent") or p == "/" for _, p in self.state.requests), f"{bad_path}: sent {self.state.requests}")

            # Object controls.
            rc_obj, rep_obj = _run_cli("ops_restore.py", ["verify-restore-post", *base, "--probe-object-path", "/recent/object.txt", "--s3-creds-file", str(good)])
            self.assertEqual(rc_obj, 0, rep_obj)
            rc_gone, rep_gone = _run_cli("ops_restore.py", ["verify-restore-post", *base, "--probe-object-path", "/recent/gone.txt", "--s3-creds-file", str(good)])
            self.assertEqual(rc_gone, 2, rep_gone)
            self.assertIn("NoSuchKey", rep_gone.get("error") or "", rep_gone)

        with self.subTest("finding 8 probe-s3-hosts validates --sandbox-probe-url against configured customer host"):
            seen_urls: list[str] = []

            def _fake_req(_self, _method, url, **_kw):
                seen_urls.append(url)
                if url.endswith("/sandbox.html"):
                    return ops_lib.HttpResponse(200, {"x-content-type-options": "nosniff", "content-security-policy": "sandbox"}, b"<h1>ok</h1>")
                return ops_lib.HttpResponse(403, {}, b"<Error><Code>AccessDenied</Code></Error>")

            for label, s3_hosts, extra, want_rc, forbidden_substr in (
                ("wrong_host", "cust.example.test=customer", ["--sandbox-probe-url", "https://other.example.test/sandbox.html"], 2, "other.example.test"),
                ("no_customer_host", "", ["--sandbox-probe-url", "https://cust.example.test/sandbox.html"], 2, "cust.example.test"),
                ("matching_customer_host", "cust.example.test=customer", ["--sandbox-probe-url", "https://cust.example.test/sandbox.html"], 0, ""),
                ("sandbox_probe_path_control", "cust.example.test=customer", ["--sandbox-probe-path", "/sandbox.html"], 0, ""),
            ):
                seen_urls.clear()
                buf = io.StringIO()
                with mock.patch.object(ops_lib.AdminClient, "request", _fake_req), mock.patch.object(sys, "stdout", buf):
                    rc = ops_deploy.main(["probe-s3-hosts", "--scheme", "https", "--primary-host", "s3.example.test", "--s3-hosts", s3_hosts, *extra])
                rep = json.loads(buf.getvalue())
                self.assertEqual(rc, want_rc, f"{label}: {rep}")
                if forbidden_substr:
                    self.assertFalse(any(forbidden_substr in u for u in seen_urls), f"{label}: requested {seen_urls}")

    def test_coderabbit_159d653_fixes(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        common_ts = [
            "--main-sha",
            "abc12345deadbeef",
            "--push-run-created-at",
            "2026-12-23T00:00:00Z",
            "--now-iso",
            "2026-12-24T00:00:00Z",
        ]
        clean_replay = {
            "held_missing_total": 0,
            "damaged_total": 0,
            "other_bucket_total": 0,
            "unchecked_total": 0,
            "held_missing": [],
            "damaged": [],
            "other_bucket": [],
            "unreadable": [],
            "unpublishable": [],
            "twins": [],
            "damaged_unpublished": [],
        }

        with self.subTest("diff-damaged-unpublished classifies raw prior entries omitted by later replay"):
            prior_raw = self.tmp / "cr2_prior_raw.json"
            prior_raw.write_text(
                json.dumps({**clean_replay, "damaged_unpublished": [{"id": "rec-p1", "bucket": "bkt-a", "key": "k1"}]}),
                encoding="utf-8",
            )
            cur_empty = self.tmp / "cr2_cur_empty.json"
            cur_empty.write_text(json.dumps(clean_replay), encoding="utf-8")
            ack_f = self.tmp / "cr2_ack.jsonl"
            ack_f.write_text(json.dumps({"id": "rec-p1"}) + "\n", encoding="utf-8")
            res_f = self.tmp / "cr2_res.jsonl"
            res_f.write_text(
                json.dumps({"id": "rec-p1", "acknowledged": False, "resolution": "aborted upload verified"}) + "\n",
                encoding="utf-8",
            )

            rc_un, rep_un = _run_cli(
                "ops_restore.py",
                ["diff-damaged-unpublished", "--report", str(cur_empty), "--prior-report", str(prior_raw), "--replay-exit", "0"],
            )
            self.assertEqual(rc_un, 2, rep_un)
            un_summary = next(c["data"] for c in rep_un["pre_checks"] if c["name"] == "no_acknowledged_loss")
            unresolved = un_summary["unresolved"]
            self.assertEqual(len(unresolved), 1, rep_un)
            self.assertTrue(unresolved[0]["in_prior_report"])
            self.assertFalse(unresolved[0]["in_current_report"])

            rc_ack, rep_ack = _run_cli(
                "ops_restore.py",
                [
                    "diff-damaged-unpublished",
                    "--report",
                    str(cur_empty),
                    "--prior-report",
                    str(prior_raw),
                    "--ack-log",
                    str(ack_f),
                    "--replay-exit",
                    "0",
                ],
            )
            self.assertEqual(rc_ack, 2, rep_ack)
            ack_summary = next(c["data"] for c in rep_ack["pre_checks"] if c["name"] == "no_acknowledged_loss")
            self.assertEqual(len(ack_summary["acknowledged_data_loss"]), 1, rep_ack)

            rc_res, rep_res = _run_cli(
                "ops_restore.py",
                [
                    "diff-damaged-unpublished",
                    "--report",
                    str(cur_empty),
                    "--prior-report",
                    str(prior_raw),
                    "--resolutions-file",
                    str(res_f),
                    "--replay-exit",
                    "0",
                ],
            )
            self.assertEqual(rc_res, 0, rep_res)
            self.assertEqual(len(rep_res["actions"][0]["data"]["resolved_unacknowledged"]), 1, rep_res)

            # Prior classification report resolving rec-p1 allows empty follow-up unless newly acknowledged.
            prior_cls = self.tmp / "cr2_prior_cls.json"
            prior_cls.write_text(json.dumps(rep_res), encoding="utf-8")
            rc_cls_ok, rep_cls_ok = _run_cli(
                "ops_restore.py",
                ["diff-damaged-unpublished", "--report", str(cur_empty), "--prior-report", str(prior_cls), "--replay-exit", "0"],
            )
            self.assertEqual(rc_cls_ok, 0, rep_cls_ok)
            rc_cls_ack, rep_cls_ack = _run_cli(
                "ops_restore.py",
                [
                    "diff-damaged-unpublished",
                    "--report",
                    str(cur_empty),
                    "--prior-report",
                    str(prior_cls),
                    "--ack-log",
                    str(ack_f),
                    "--replay-exit",
                    "0",
                ],
            )
            self.assertEqual(rc_cls_ack, 2, rep_cls_ack)
            cls_ack_summary = next(c["data"] for c in rep_cls_ack["pre_checks"] if c["name"] == "no_acknowledged_loss")
            self.assertEqual(len(cls_ack_summary["acknowledged_data_loss"]), 1, rep_cls_ack)

        sec_ok = self.tmp / "cr2_sec_ok.json"
        sec_ok.write_text("[]", encoding="utf-8")
        sv_ok = self.tmp / "cr2_sv_ok.json"
        sv_ok.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": {}}), encoding="utf-8")
        dv_ok = self.tmp / "cr2_dv_ok.json"
        dv_ok.write_text(json.dumps({"RECORD_LAYOUT": "flat"}), encoding="utf-8")

        with self.subTest("switch-check refuses version payloads without vars or bindings"):
            ann_only = self.tmp / "cr2_ann_only.json"
            ann_only.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}}), encoding="utf-8")
            rc_s, rep_s = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "flat",
                    "--desired-vars-json",
                    str(dv_ok),
                    "--serving-version-json",
                    str(ann_only),
                    "--secrets-json",
                    str(sec_ok),
                    *common_ts,
                ],
            )
            self.assertEqual(rc_s, 2, rep_s)
            self.assertIn("vars", rep_s.get("error") or "")

            rc_a, rep_a = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "flat",
                    "--desired-vars-json",
                    str(dv_ok),
                    "--serving-version-json",
                    str(sv_ok),
                    "--after-version-json",
                    str(ann_only),
                    "--secrets-json",
                    str(sec_ok),
                    *common_ts,
                ],
            )
            self.assertEqual(rc_a, 2, rep_a)
            self.assertIn("vars", rep_a.get("error") or "")

            empty_bindings = self.tmp / "cr2_empty_bindings.json"
            empty_bindings.write_text(
                json.dumps({"annotations": {"workers/message": "ci 100.2 abc12345"}, "resources": {"bindings": []}}),
                encoding="utf-8",
            )
            for label, payload_f in (("vars_empty", sv_ok), ("bindings_empty", empty_bindings)):
                rc_c, rep_c = _run_cli(
                    "ops_deploy.py",
                    [
                        "switch-check",
                        "--switch-var",
                        "RECORD_LAYOUT",
                        "--target-value",
                        "flat",
                        "--desired-vars-json",
                        str(dv_ok),
                        "--serving-version-json",
                        str(payload_f),
                        "--secrets-json",
                        str(sec_ok),
                        *common_ts,
                    ],
                )
                self.assertEqual(rc_c, 0, f"{label}: {rep_c}")

        with self.subTest("switch-check refuses missing serving version source without calling wrangler"):
            wrangler_spy = self.tmp / "cr2_wrangler_called"
            fake_wr = self.tmp / "cr2_fake_wrangler.py"
            fake_wr.write_text(
                f"#!/usr/bin/env python3\nfrom pathlib import Path\nPath({str(wrangler_spy)!r}).write_text('called')\n",
                encoding="utf-8",
            )
            os.chmod(fake_wr, 0o755)
            rc_ms, rep_ms = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "flat",
                    "--desired-vars-json",
                    str(dv_ok),
                    "--secrets-json",
                    str(sec_ok),
                    "--wrangler-bin",
                    str(fake_wr),
                    *common_ts,
                ],
            )
            self.assertEqual(rc_ms, 2, rep_ms)
            self.assertFalse(wrangler_spy.exists())

        with self.subTest("switch-check rejects malformed secrets JSON and keeps empty array valid"):
            for label, raw, want_rc in (
                ("object", "{}", 2),
                ("missing_name", json.dumps([{"bad": 1}]), 2),
                ("empty_array", "[]", 0),
            ):
                sf = self.tmp / f"cr2_sec_{label}.json"
                sf.write_text(raw, encoding="utf-8")
                rc_sc, rep_sc = _run_cli(
                    "ops_deploy.py",
                    [
                        "switch-check",
                        "--switch-var",
                        "RECORD_LAYOUT",
                        "--target-value",
                        "flat",
                        "--desired-vars-json",
                        str(dv_ok),
                        "--serving-version-json",
                        str(sv_ok),
                        "--secrets-json",
                        str(sf),
                        *common_ts,
                    ],
                )
                self.assertEqual(rc_sc, want_rc, f"{label}: {rep_sc}")

        with self.subTest("switch-check rejects invalid MAX_OBJECT_EXTENTS as exit 2 JSON"):
            for label, val in (("non_int", "not-an-integer"), ("zero", "0")):
                dv_e = self.tmp / f"cr2_dv_ext_{label}.json"
                dv_e.write_text(json.dumps({"MAX_OBJECT_EXTENTS": val}), encoding="utf-8")
                p_ext = subprocess.run(
                    [
                        PYTHON,
                        "-I",
                        str(OPS_DIR / "ops_deploy.py"),
                        "switch-check",
                        "--switch-var",
                        "MAX_OBJECT_EXTENTS",
                        "--target-value",
                        val,
                        "--desired-vars-json",
                        str(dv_e),
                        "--serving-version-json",
                        str(sv_ok),
                        "--secrets-json",
                        str(sec_ok),
                        *common_ts,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(p_ext.returncode, 2, f"{label}: {p_ext.stdout} {p_ext.stderr}")
                self.assertEqual(p_ext.stderr, "", label)
                self.assertIn("MAX_OBJECT_EXTENTS", json.loads(p_ext.stdout).get("error") or "")

        with self.subTest("switch-check rejects unsupported RECORD_LAYOUT values"):
            dv_l = self.tmp / "cr2_dv_layout_bad.json"
            dv_l.write_text(json.dumps({"RECORD_LAYOUT": "invalid"}), encoding="utf-8")
            rc_l, rep_l = _run_cli(
                "ops_deploy.py",
                [
                    "switch-check",
                    "--switch-var",
                    "RECORD_LAYOUT",
                    "--target-value",
                    "invalid",
                    "--desired-vars-json",
                    str(dv_l),
                    "--serving-version-json",
                    str(sv_ok),
                    "--secrets-json",
                    str(sec_ok),
                    *common_ts,
                ],
            )
            self.assertEqual(rc_l, 2, rep_l)
            self.assertIn("record_layout_valid", rep_l.get("error") or "")

        with self.subTest("switch-check enforces PARITY requires PACKED_PLANS=on"):
            for label, sv_vars, dv_vars, target_v, want_rc in (
                ("parity_absent_packed", {}, {"PARITY": "on"}, "on", 2),
                ("parity_off_packed", {"PACKED_PLANS": "off"}, {"PARITY": "on", "PACKED_PLANS": "off"}, "on", 2),
                ("parity_on_packed", {"PACKED_PLANS": "on"}, {"PARITY": "on", "PACKED_PLANS": "on"}, "on", 0),
                ("parity_trimmed_packed", {"PACKED_PLANS": " on "}, {"PARITY": " on ", "PACKED_PLANS": " on "}, " on ", 0),
            ):
                sv_p = self.tmp / f"cr2_sv_p_{label}.json"
                sv_p.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": sv_vars}), encoding="utf-8")
                dv_p = self.tmp / f"cr2_dv_p_{label}.json"
                dv_p.write_text(json.dumps(dv_vars), encoding="utf-8")
                rc_p, rep_p = _run_cli(
                    "ops_deploy.py",
                    [
                        "switch-check",
                        "--switch-var",
                        "PARITY",
                        "--target-value",
                        target_v,
                        "--desired-vars-json",
                        str(dv_p),
                        "--serving-version-json",
                        str(sv_p),
                        "--secrets-json",
                        str(sec_ok),
                        *common_ts,
                    ],
                )
                self.assertEqual(rc_p, want_rc, f"{label}: {rep_p}")

        with self.subTest("probe-s3-hosts redacts signed queries in match and mismatch details"):
            def _fake_sbx_req(_self, _method, url, **_kw):
                if "/sandbox.html" in url:
                    return ops_lib.HttpResponse(200, {"x-content-type-options": "nosniff", "content-security-policy": "sandbox"}, b"ok")
                return ops_lib.HttpResponse(403, {}, b"<Error><Code>AccessDenied</Code></Error>")

            for label, sb_url, want_rc in (
                ("match", "https://cust.example.test/sandbox.html?X-Amz-Signature=secret999&X-Amz-Credential=cred999", 0),
                ("mismatch", "https://other.example.test/sandbox.html?X-Amz-Signature=secret999&X-Amz-Credential=cred999", 2),
            ):
                buf = io.StringIO()
                with mock.patch.object(ops_lib.AdminClient, "request", _fake_sbx_req), mock.patch.object(sys, "stdout", buf):
                    rc_sb = ops_deploy.main(
                        [
                            "probe-s3-hosts",
                            "--scheme",
                            "https",
                            "--primary-host",
                            "s3.example.test",
                            "--s3-hosts",
                            "cust.example.test=customer",
                            "--sandbox-probe-url",
                            sb_url,
                        ]
                    )
                raw_out = buf.getvalue()
                self.assertEqual(rc_sb, want_rc, f"{label}: {raw_out}")
                self.assertNotIn("secret999", raw_out, label)
                self.assertNotIn("cred999", raw_out, label)
                self.assertIn("?<redacted>", raw_out, label)

        with self.subTest("probe-mgmt and AdminClient refuse non-HTTPS presigned URLs off loopback"):
            bad_pre = "http://dl.example.test/obj?X-Amz-Signature=sig123"
            with self.assertRaises(ops_lib.OpsRefusal):
                ops_lib.AdminClient("http://dl.example.test").request("GET", bad_pre)
            buf = io.StringIO()
            with mock.patch.object(ops_lib._NO_REDIRECT_OPENER, "open", side_effect=AssertionError("must not connect")), mock.patch.object(sys, "stdout", buf):
                rc_np = ops_deploy.main(["probe-mgmt", "--presign-url", bad_pre])
            rep_np = json.loads(buf.getvalue())
            self.assertEqual(rc_np, 2, rep_np)
            self.assertIn("presign_url_https", rep_np.get("error") or "")
            self.assertNotIn("sig123", buf.getvalue())
            rc_lp, rep_lp = _run_cli(
                "ops_deploy.py",
                ["probe-mgmt", "--mgmt-base-url", self.url, "--presign-url", f"{self.url}/presign/test.txt?X-Amz-Signature=loopok"],
            )
            self.assertEqual(rc_lp, 0, rep_lp)

        with self.subTest("AdminClient discard_body streams large response and _probe_object parses 404 XML"):
            big_payload = b"x" * (140 * 1024)

            class BigHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: object) -> None:
                    pass

                def do_GET(self) -> None:
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(big_payload)))
                    self.end_headers()
                    self.wfile.write(big_payload)

            big_srv = ThreadingHTTPServer(("127.0.0.1", 0), BigHandler)
            threading.Thread(target=big_srv.serve_forever, daemon=True).start()
            self.addCleanup(big_srv.server_close)
            self.addCleanup(big_srv.shutdown)
            resp_big = ops_lib.AdminClient(f"http://127.0.0.1:{big_srv.server_port}").request("GET", "/big", discard_body=True)
            self.assertEqual(resp_big.status, 200)
            self.assertEqual(resp_big.body, b"")
            self.assertEqual(resp_big.bytes_read, len(big_payload))

            good_creds = _write_0600(self.tmp / "cr2_good.env", f"ACCESS_KEY_ID=AKVLexisting\nSECRET_ACCESS_KEY={self.state.sigv4_seed}\n")
            rc_gone, rep_gone = _run_cli(
                "ops_restore.py",
                ["verify-restore-post", *base, "--probe-object-path", "/recent/gone.txt", "--s3-creds-file", str(good_creds)],
            )
            self.assertEqual(rc_gone, 2, rep_gone)
            self.assertIn("NoSuchKey", rep_gone.get("error") or "")

        with self.subTest("check-rollback-stamp includes quoted VELMORA_ADMIN_TOKEN_FILE"):
            pg_env = _write_0600(self.tmp / "cr2_pg.env", "PGHOST=127.0.0.1\nPGPORT=5432\nPGDATABASE=v\nPGUSER=u\n")
            tok_sp = self.tmp / "token with space.tok"
            tok_sp.write_text(self.tok.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(tok_sp, 0o600)
            fake_psql = self.tmp / "cr2_fake_psql.py"
            fake_psql.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "sql = sys.argv[-1]\n"
                "if 'restore_state' in sql:\n"
                "    print('replaying\\t-1')\n"
                "elif 'rollback_stamp' in sql:\n"
                "    print('42\\tother')\n",
                encoding="utf-8",
            )
            os.chmod(fake_psql, 0o755)
            rc_rs, rep_rs = _run_cli(
                "ops_restore.py",
                [
                    "check-rollback-stamp",
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(tok_sp),
                    "--pg-env",
                    str(pg_env),
                    "--psql-bin",
                    str(fake_psql),
                    "--stamp-body-ms",
                    "1700000500000",
                ],
            )
            self.assertEqual(rc_rs, 0, rep_rs)
            rb_cmd = rep_rs["rollback"]["command"]
            self.assertIn(f"VELMORA_ADMIN_TOKEN_FILE={shlex.quote(str(tok_sp))} ops/catalog-replay.sh", rb_cmd)

        with self.subTest("read_secret_file converts invalid UTF-8 to exit 2 JSON refusal"):
            bad_utf8 = self.tmp / "cr2_bad_utf8.tok"
            bad_utf8.write_bytes(b"\xff\xfe")
            os.chmod(bad_utf8, 0o600)
            p_utf = subprocess.run(
                [
                    PYTHON,
                    "-I",
                    str(OPS_DIR / "ops_access.py"),
                    "revoke-key",
                    "--base-url",
                    self.url,
                    "--token-file",
                    str(bad_utf8),
                    "--key-id",
                    "AKVLbadutf8",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_utf.returncode, 2, p_utf.stdout + p_utf.stderr)
            self.assertEqual(p_utf.stderr, "")
            self.assertIn("UnicodeDecodeError", json.loads(p_utf.stdout).get("error") or "")

    def test_verdict_8147347430_and_premise_shared_guards(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        common_ts = [
            "--main-sha",
            "abc12345deadbeef",
            "--push-run-created-at",
            "2026-12-23T00:00:00Z",
            "--now-iso",
            "2026-12-24T00:00:00Z",
        ]
        pg_env = _write_0600(self.tmp / "v3_pg.env", "PGHOST=127.0.0.1\nPGPORT=5432\nPGDATABASE=v\nPGUSER=u\n")
        fail_psql = self.tmp / "v3_fail_psql.py"
        fail_psql.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(99)\n", encoding="utf-8")
        os.chmod(fail_psql, 0o755)
        ok_psql = self.tmp / "v3_ok_psql.py"
        ok_psql.write_text(
            "#!/usr/bin/env python3\nimport sys\nsql = sys.argv[-1]\nprint('bkt_stale_cat_id' if 'FROM buckets' in sql else '')\n",
            encoding="utf-8",
        )
        os.chmod(ok_psql, 0o755)

        with self.subTest("resolve-other-bucket --help asks for bucket_id"):
            p_help = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_restore.py"), "resolve-other-bucket", "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(p_help.returncode, 0)
            self.assertIn("bucket_id", p_help.stdout)
            self.assertIn("Without --pg-env", " ".join(p_help.stdout.split()))
            self.assertIn("trusts", p_help.stdout)

        with self.subTest("resolve-other-bucket refuses names-only and single missing bucket_id with and without pg-env"):
            rep3 = self.tmp / "v3_rep3.json"
            rep3.write_text(json.dumps({"other_bucket_total": 3, "other_bucket": ["r1", "r2", "r3"]}), encoding="utf-8")
            ev_names = self.tmp / "v3_ev_names.json"
            ev_names.write_text(json.dumps({"r1": "bkt-stale", "r2": "bkt-stale", "r3": "bkt-stale"}), encoding="utf-8")
            ev_one_missing = self.tmp / "v3_ev_one_missing.json"
            ev_one_missing.write_text(
                json.dumps(
                    [
                        {"id": "r1", "bucket": "bkt-stale", "bucket_id": "b1"},
                        {"id": "r2", "bucket": "bkt-stale", "bucket_id": "b1"},
                        {"id": "r3", "bucket": "bkt-stale"},
                    ]
                ),
                encoding="utf-8",
            )
            ev_two_owners = self.tmp / "v3_ev_two_owners.json"
            ev_two_owners.write_text(
                json.dumps(
                    [
                        {"id": "r1", "bucket": "bkt-stale", "bucket_id": "b1"},
                        {"id": "r2", "bucket": "bkt-stale", "bucket_id": "b1"},
                        {"id": "r3", "bucket": "bkt-stale", "bucket_id": "b2"},
                    ]
                ),
                encoding="utf-8",
            )
            ev_full_one = self.tmp / "v3_ev_full_one.json"
            ev_full_one.write_text(
                json.dumps([{"id": r, "bucket": "bkt-stale", "bucket_id": "b1"} for r in ("r1", "r2", "r3")]),
                encoding="utf-8",
            )
            self.state.status["maintenance"] = "restore"
            try:
                for label, ev_f, extra in (
                    ("names_only_no_pg", ev_names, []),
                    ("names_only_with_pg", ev_names, ["--pg-env", str(pg_env), "--psql-bin", str(fail_psql)]),
                    ("one_missing_no_pg", ev_one_missing, []),
                    ("one_missing_with_pg", ev_one_missing, ["--pg-env", str(pg_env), "--psql-bin", str(fail_psql)]),
                    ("two_owners", ev_two_owners, []),
                ):
                    self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}
                    rc, rep = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep3), "--record-evidence", str(ev_f), *extra])
                    self.assertEqual(rc, 2, f"{label}: {rep}")
                    self.assertIn("bkt-stale", self.state.buckets, label)

                # Follow-up replay omitting other_bucket array must fail closed.
                f_omit = self.tmp / "v3_followup_omit.py"
                f_omit.write_text("#!/usr/bin/env python3\nprint('{\"other_bucket_total\": 0}')\n", encoding="utf-8")
                os.chmod(f_omit, 0o755)
                self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}
                rc_fo, rep_fo = _run_cli(
                    "ops_restore.py",
                    ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep3), "--record-evidence", str(ev_full_one), "--replay-after-cmd", str(f_omit)],
                )
                self.assertEqual(rc_fo, 1, rep_fo)
                self.assertFalse(rep_fo["ok"], rep_fo)

                # Full bucket_ids of one owner succeed (with and without pg-env).
                for label, extra in (("full_one_no_pg", []), ("full_one_with_pg", ["--pg-env", str(pg_env), "--psql-bin", str(ok_psql)])):
                    self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}
                    rc_ok, rep_ok = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep3), "--record-evidence", str(ev_full_one), *extra])
                    self.assertEqual(rc_ok, 0, f"{label}: {rep_ok}")
                    self.assertNotIn("bkt-stale", self.state.buckets, label)
                    details = " ".join(check["detail"] for check in rep_ok["pre_checks"])
                    if extra:
                        self.assertIn("catalogue_bucket_id=", details)
                        self.assertNotIn("Without --pg-env", details)
                    else:
                        self.assertIn("Without --pg-env", details)
                        self.assertIn("trusts", details)
            finally:
                self.state.status["maintenance"] = "off"
                self.state.buckets["bkt-stale"] = {"empty": True, "owner": "admin"}

        with self.subTest("strict /_admin/status refuses omitted or null fields across all Group 1 commands"):
            orig_status = dict(self.state.status)
            repo = self.tmp / "v3_repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            (repo / "f.txt").write_text("1", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "c1"], cwd=repo, check=True)
            c1 = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
            ver_f = self.tmp / "v3_vers.json"
            ver_f.write_text(json.dumps([{"id": "v1", "annotations": {"workers/message": f"ci 1.1 {c1}"}}]), encoding="utf-8")
            rep1 = self.tmp / "v3_rep1.json"
            rep1.write_text(json.dumps({"other_bucket_total": 1, "other_bucket": ["r1"]}), encoding="utf-8")
            ev1 = self.tmp / "v3_ev1.json"
            ev1.write_text(json.dumps([{"id": "r1", "bucket": "bkt-stale", "bucket_id": "b1"}]), encoding="utf-8")
            try:
                self.state.status = {"maintenance": "off", "catalogue_rolled_back": False}
                rc_mk, rep_mk = _run_cli("ops_access.py", ["mint-key", *base, "--bucket", "b1", "--perm", "ro", "--dry-run"])
                self.assertEqual(rc_mk, 2, f"mint-key: {rep_mk}")
                rc_gk, rep_gk = _run_cli("ops_access.py", ["grant-key", *base, "--key-id", "AKVLexisting", "--bucket", "b2", "--perm", "ro", "--dry-run"])
                self.assertEqual(rc_gk, 2, f"grant-key: {rep_gk}")

                self.state.status = {}
                rc_rs, rep_rs = _run_cli("ops_restore.py", ["check-rollback-stamp", *base, "--dry-run"])
                self.assertEqual(rc_rs, 2, f"check-rollback-stamp: {rep_rs}")

                self.state.status = {"maintenance": "restore"}
                rc_ob, rep_ob = _run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep1), "--record-evidence", str(ev1), "--dry-run"])
                self.assertEqual(rc_ob, 2, f"resolve-other-bucket: {rep_ob}")

                self.state.status = {"write_fence": None}
                rc_rf, rep_rf = _run_cli("ops_deploy.py", ["rollback-floor", "--repo", str(repo), "--floor-commit", c1, "--versions-json", str(ver_f), *base])
                self.assertEqual(rc_rf, 2, f"rollback-floor: {rep_rf}")
                self.assertNotIn("wrangler rollback", rep_rf["rollback"]["command"])

                # assign-tenant post_check receiving catalogue_rolled_back=None, catalogue_id_mismatch=True.
                seq = [
                    {"maintenance": "off", "replay_unfinished": False, "catalogue_rolled_back": False, "catalogue_id_mismatch": False, "write_fence": None},
                    {"maintenance": "off", "replay_unfinished": False, "catalogue_rolled_back": None, "catalogue_id_mismatch": True, "write_fence": None},
                ]

                class SeqH(BaseHTTPRequestHandler):
                    def log_message(self, format: str, *args: object) -> None:
                        pass

                    def _send(self, code: int, body: dict) -> None:
                        raw = json.dumps(body).encode("utf-8")
                        self.send_response(code)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)

                    def do_GET(self) -> None:
                        if self.path == "/_admin/status":
                            self._send(200, seq.pop(0) if seq else {})
                        elif self.path.startswith("/_admin/keys"):
                            self._send(200, {"keys": [], "next": None})
                        else:
                            self._send(404, {})

                    def do_POST(self) -> None:
                        ln = int(self.headers.get("Content-Length") or 0)
                        if ln:
                            self.rfile.read(ln)
                        self._send(200, {"ok": True, "tenant": "t_1111111111111111", "buckets": ["bkt-a"], "keys": []})

                seq_srv = ThreadingHTTPServer(("127.0.0.1", 0), SeqH)
                threading.Thread(target=seq_srv.serve_forever, daemon=True).start()
                self.addCleanup(seq_srv.server_close)
                self.addCleanup(seq_srv.shutdown)
                rc_at, rep_at = _run_cli(
                    "ops_access.py",
                    ["assign-tenant", "--base-url", f"http://127.0.0.1:{seq_srv.server_port}", "--token-file", str(self.tok), "--tenant", "t_1111111111111111", "--previous-owner", "admin", "--bucket", "bkt-a"],
                )
                self.assertEqual(rc_at, 1, f"assign-tenant post_check: {rep_at}")
                self.assertFalse(rep_at["ok"], rep_at)

                # Healthy status controls.
                self.state.status = dict(orig_status)
                self.assertEqual(_run_cli("ops_access.py", ["mint-key", *base, "--bucket", "b1", "--perm", "ro", "--dry-run"])[0], 0)
                self.assertEqual(_run_cli("ops_access.py", ["grant-key", *base, "--key-id", "AKVLexisting", "--bucket", "b2", "--perm", "ro", "--dry-run"])[0], 0)
                self.assertEqual(_run_cli("ops_restore.py", ["check-rollback-stamp", *base, "--dry-run"])[0], 0)
                self.state.status["maintenance"] = "restore"
                self.assertEqual(_run_cli("ops_restore.py", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep1), "--record-evidence", str(ev1), "--dry-run"])[0], 0)
                self.state.status["maintenance"] = "off"
                rc_rf_ok, rep_rf_ok = _run_cli("ops_deploy.py", ["rollback-floor", "--repo", str(repo), "--floor-commit", c1, "--versions-json", str(ver_f), *base])
                self.assertEqual(rc_rf_ok, 0, rep_rf_ok)
                self.assertIn("GC_MODE", rep_rf_ok["rollback"]["notes"])
                self.assertIn("The permit pool guard", rep_rf_ok["rollback"]["notes"])
                self.assertIn("held", rep_rf_ok["rollback"]["notes"].lower())
                p_rf_help = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_deploy.py"), "rollback-floor", "--help"], capture_output=True, text=True, check=False)
                self.assertIn("GC_MODE", p_rf_help.stdout)
            finally:
                self.state.status = orig_status

        with self.subTest("switch-check enforces all 11 BridgeConfig/env rules and valid controls"):
            sec_f = self.tmp / "v3_sec.json"
            sec_f.write_text("[]", encoding="utf-8")
            bad_configs = [
                ("MAINTENANCE=on", "MAINTENANCE", "on", {"MAINTENANCE": "off"}, {"MAINTENANCE": "on"}),
                ("SAFETY_READ_ONLY=on_without_restore", "SAFETY_READ_ONLY", "on", {"MAINTENANCE": "off"}, {"MAINTENANCE": "off", "SAFETY_READ_ONLY": "on"}),
                ("EVICTION=off", "EVICTION", "off", {"EVICTION": "on"}, {"EVICTION": "off"}),
                ("DEFER_PART_STAMPS_with_GC_MODE=disposable", "DEFER_PART_STAMPS", "on", {"GC_MODE": "disposable"}, {"GC_MODE": "disposable", "DEFER_PART_STAMPS": "on"}),
                ("DEFER_PART_STAMPS_with_INTENT_SWEEP=on", "DEFER_PART_STAMPS", "on", {"GC_MODE": "off", "INTENT_SWEEP": "on"}, {"GC_MODE": "off", "INTENT_SWEEP": "on", "DEFER_PART_STAMPS": "on"}),
                ("GC_MODE=full_with_BUCKET_VERSIONING=on", "GC_MODE", "full", {"GC_MODE": "off", "BUCKET_VERSIONING": "on"}, {"GC_MODE": "full", "BUCKET_VERSIONING": "on"}),
                ("GC_MODE=bogus", "GC_MODE", "bogus", {"GC_MODE": "off"}, {"GC_MODE": "bogus"}),
                ("COLD_FILL=bogus", "COLD_FILL", "bogus", {}, {"COLD_FILL": "bogus"}),
                ("DEV_TRUST_HTTP=1_in_prod", "DEV_TRUST_HTTP", "1", {"ENVIRONMENT": "prod"}, {"ENVIRONMENT": "prod", "DEV_TRUST_HTTP": "1"}),
                ("MAX_OBJECT_EXTENTS=999999999", "MAX_OBJECT_EXTENTS", "999999999", {"RECORD_LAYOUT": "tenant"}, {"RECORD_LAYOUT": "tenant", "MAX_OBJECT_EXTENTS": "999999999"}),
                ("REPLAY_READ_AHEAD=bogus", "REPLAY_READ_AHEAD", "bogus", {}, {"REPLAY_READ_AHEAD": "bogus"}),
            ]
            for label, var, val, sv_vars, dv_vars in bad_configs:
                sv = self.tmp / f"v3_sv_{label}.json"
                dv = self.tmp / f"v3_dv_{label}.json"
                sv.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": sv_vars}), encoding="utf-8")
                dv.write_text(json.dumps(dv_vars), encoding="utf-8")
                rc, rep = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", var, "--target-value", val, "--desired-vars-json", str(dv), "--serving-version-json", str(sv), "--secrets-json", str(sec_f), *common_ts])
                self.assertEqual(rc, 2, f"{label}: {rep}")

            # GC_MODE=full when REAL_DATA_READY=False.
            sv_gc = self.tmp / "v3_sv_gc_rdr.json"
            dv_gc = self.tmp / "v3_dv_gc_rdr.json"
            sv_gc.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": {"GC_MODE": "off"}}), encoding="utf-8")
            dv_gc.write_text(json.dumps({"GC_MODE": "full"}), encoding="utf-8")
            buf = io.StringIO()
            with (
                mock.patch.object(ops_lib, "read_real_data_ready", return_value=False) if hasattr(ops_lib, "read_real_data_ready") else mock.patch.dict(os.environ, {}),
                mock.patch.object(sys, "stdout", buf),
            ):
                rc_rdr = ops_deploy.main(["switch-check", "--switch-var", "GC_MODE", "--target-value", "full", "--desired-vars-json", str(dv_gc), "--serving-version-json", str(sv_gc), "--secrets-json", str(sec_f), *common_ts])
            self.assertEqual(rc_rdr, 2, f"GC_MODE=full with REAL_DATA_READY=False: {buf.getvalue()}")

            # Valid controls.
            good_configs = [
                ("SAFETY_READ_ONLY=on_with_restore", "SAFETY_READ_ONLY", "on", {"MAINTENANCE": "restore"}, {"MAINTENANCE": "restore", "SAFETY_READ_ONLY": "on"}),
                ("GC_MODE=full_with_versioning_off", "GC_MODE", "full", {"GC_MODE": "off", "BUCKET_VERSIONING": "off"}, {"GC_MODE": "full", "BUCKET_VERSIONING": "off"}),
                ("DEV_TRUST_HTTP=1_in_dev", "DEV_TRUST_HTTP", "1", {"ENVIRONMENT": "dev"}, {"ENVIRONMENT": "dev", "DEV_TRUST_HTTP": "1"}),
                ("MAX_OBJECT_EXTENTS=786432_tenant", "MAX_OBJECT_EXTENTS", "786432", {"RECORD_LAYOUT": "tenant"}, {"RECORD_LAYOUT": "tenant", "MAX_OBJECT_EXTENTS": "786432"}),
            ]
            for label, var, val, sv_vars, dv_vars in good_configs:
                sv = self.tmp / f"v3_sv_ok_{label}.json"
                dv = self.tmp / f"v3_dv_ok_{label}.json"
                sv.write_text(json.dumps({"annotations": {"workers/message": "ci 100.1 abc12345"}, "vars": sv_vars}), encoding="utf-8")
                dv.write_text(json.dumps(dv_vars), encoding="utf-8")
                rc, rep = _run_cli("ops_deploy.py", ["switch-check", "--switch-var", var, "--target-value", val, "--desired-vars-json", str(dv), "--serving-version-json", str(sv), "--secrets-json", str(sec_f), *common_ts])
                self.assertEqual(rc, 0, f"{label}: {rep}")

        with self.subTest("diff-damaged-unpublished refuses unmatched acknowledged=true and verify-restore-post refuses empty lists"):
            clean_rep = self.tmp / "v3_clean_rep.json"
            clean_rep.write_text(
                json.dumps(
                    {
                        "held_missing_total": 0,
                        "damaged_total": 0,
                        "other_bucket_total": 0,
                        "unchecked_total": 0,
                        "held_missing": [],
                        "damaged": [],
                        "other_bucket": [],
                        "unreadable": [],
                        "unpublishable": [],
                        "twins": [],
                        "damaged_unpublished": [],
                    }
                ),
                encoding="utf-8",
            )
            res_unseen = self.tmp / "v3_res_unseen.jsonl"
            res_unseen.write_text(json.dumps({"id": "rec-unseen", "acknowledged": True, "resolution": "confirmed lost"}) + "\n", encoding="utf-8")
            rc_ua, rep_ua = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(clean_rep), "--resolutions-file", str(res_unseen), "--replay-exit", "0"])
            self.assertEqual(rc_ua, 2, rep_ua)
            self.assertIn("acknowledged_loss=1", rep_ua.get("error") or "", rep_ua)

            empty_list = self.tmp / "v3_empty.txt"
            empty_list.write_text("\n", encoding="utf-8")
            for label, extra in (
                ("empty_revoked", ["--revoked-keys-file", str(empty_list)]),
                ("empty_tenants", ["--pg-env", str(pg_env), "--psql-bin", str(ok_psql), "--tenants-file", str(empty_list), "--no-post-restore-disabled-tokens"]),
                ("empty_disabled_tokens", ["--pg-env", str(pg_env), "--psql-bin", str(ok_psql), "--no-post-restore-tenants", "--disabled-tokens-file", str(empty_list)]),
            ):
                rc_el, rep_el = _run_cli("ops_restore.py", ["verify-restore-post", *base, *extra])
                self.assertEqual(rc_el, 2, f"{label}: {rep_el}")
                self.assertIn("empty", (rep_el.get("error") or "").lower(), label)

        with self.subTest("ops_restore.py converts non-UTF-8 files to exit 2 JSON without traceback"):
            bad_bin = self.tmp / "v3_bad.bin"
            bad_bin.write_bytes(b"\xff\xfe\n")
            os.chmod(bad_bin, 0o600)
            clean_rep2 = self.tmp / "v3_clean_rep2.json"
            clean_rep2.write_text(
                json.dumps(
                    {
                        "held_missing_total": 0,
                        "damaged_total": 0,
                        "other_bucket_total": 0,
                        "unchecked_total": 0,
                        "held_missing": [],
                        "damaged": [],
                        "other_bucket": [],
                        "unreadable": [],
                        "unpublishable": [],
                        "twins": [],
                        "damaged_unpublished": [],
                    }
                ),
                encoding="utf-8",
            )
            rep2 = self.tmp / "v3_rep2.json"
            rep2.write_text(json.dumps({"other_bucket_total": 2, "other_bucket": ["r1", "r2"]}), encoding="utf-8")
            self.state.status["maintenance"] = "restore"
            try:
                for label, cli_args in (
                    ("report", ["diff-damaged-unpublished", "--report", str(bad_bin), "--replay-exit", "0"]),
                    ("resolutions", ["diff-damaged-unpublished", "--report", str(clean_rep2), "--resolutions-file", str(bad_bin), "--replay-exit", "0"]),
                    ("record_evidence", ["resolve-other-bucket", *base, "--bucket", "bkt-stale", "--replay-report", str(rep2), "--record-evidence", str(bad_bin)]),
                    ("revoked_keys", ["verify-restore-post", *base, "--revoked-keys-file", str(bad_bin)]),
                ):
                    proc = subprocess.run([PYTHON, "-I", str(OPS_DIR / "ops_restore.py"), *cli_args], capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 2, f"{label}: rc={proc.returncode} stdout={proc.stdout!r} stderr={proc.stderr!r}")
                    self.assertEqual(proc.stderr, "", label)
                    rep = json.loads(proc.stdout)
                    self.assertFalse(rep["ok"], label)
                    self.assertIn("UnicodeDecodeError", rep.get("error") or "", label)
            finally:
                self.state.status["maintenance"] = "off"


if __name__ == "__main__":
    unittest.main()
