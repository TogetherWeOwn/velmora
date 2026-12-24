#!/usr/bin/env python3
"""Stand-in tests for Group 1 ops commands (ops_access, ops_restore, ops_deploy)."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

OPS_DIR = Path(__file__).resolve().parent
PYTHON = sys.executable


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
        }
        self.keys: dict[str, dict] = {
            "AKVLexisting": {
                "access_key_id": "AKVLexisting",
                "kind": "s3",
                "status": "active",
                "grants": [{"bucket": "bkt-a", "perm": "rw"}],
            },
            "APVLwebdav": {
                "access_key_id": "APVLwebdav",
                "kind": "app_password",
                "status": "active",
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            },
            "AIVLinternal01": {
                "access_key_id": "AIVLinternal01",
                "kind": "internal",
                "status": "active",
                "grants": [{"bucket": "bkt-a", "perm": "ro"}],
            },
        }
        self.minted_secret = secrets.token_hex(20)
        self.buckets: dict[str, dict] = {"bkt-a": {"empty": False}, "bkt-stale": {"empty": True}}
        self.revoke_fail_once = False
        self.assign_fail_once = False
        self.cf_versions: list[dict] = []
        self.requests: list[tuple[str, str]] = []


def _start_server(state: StandInState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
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
            state.requests.append(("GET", parsed.path))
            if parsed.path == "/_admin/status":
                self._send(200, state.status)
            elif parsed.path == "/_admin/keys":
                self._send(200, {"keys": list(state.keys.values()), "next": None})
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
            elif parsed.path == "/recent/object.txt":
                self._send(200, b"ok")
            elif parsed.path.startswith("/accounts/") and parsed.path.endswith("/versions"):
                self._send(200, {"result": {"items": state.cf_versions}})
            elif parsed.path == "/":
                self._send(403, "<Error><Code>AccessDenied</Code></Error>")
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.requests.append(("POST", parsed.path))
            body = self._read_json()
            if parsed.path == "/_admin/keys":
                akid = "AKVLminted001"
                grants = [{"bucket": b, "perm": body["perm"]} for b in body["buckets"]]
                state.keys[akid] = {
                    "access_key_id": akid,
                    "kind": body.get("kind", "s3"),
                    "status": "active",
                    "grants": grants,
                }
                self._send(201, {"access_key_id": akid, "secret": state.minted_secret, "perm": body["perm"], "kind": body.get("kind", "s3")})
            elif parsed.path.startswith("/_admin/keys/") and parsed.path.endswith("/grants"):
                akid = parsed.path.split("/")[3]
                k = state.keys.get(akid)
                if not k:
                    self._send(404, {"error": "NoSuchAccessKey"})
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
                self._send(200, {"tenant": tenant, "buckets": body.get("buckets", []), "keys": body.get("keys", []), "drop_other_grants": body.get("drop_other_grants", False)})
            else:
                self._send(404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            state.requests.append(("DELETE", parsed.path))
            if parsed.path.startswith("/_admin/keys/"):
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
    host, port = srv.server_address
    return srv, f"http://{host}:{port}"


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

        # Assign retries transient 503 and emits inverse rollback command.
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
                "--bucket",
                "bkt-a",
                "--key",
                "AKVLminted001",
                "--retry-delay-s",
                "0",
            ],
        )
        self.assertEqual(rc, 0)
        self.assertIn("--tenant admin", rep["rollback"]["command"])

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

    def test_printed_way_back_restores_what_was_there(self) -> None:
        base = ["--base-url", self.url, "--token-file", str(self.tok)]
        self.state.keys["AKVLmix"] = {
            "access_key_id": "AKVLmix",
            "kind": "s3",
            "grants": [{"bucket": "app", "perm": "rw"}, {"bucket": "billing", "perm": "ro"}],
        }
        with self.subTest("assign-tenant names the grants to restore"):
            rc, rep = _run_cli("ops_access.py", ["assign-tenant", *base, "--tenant", "t_0123456789abcdef", "--bucket", "billing"])
            self.assertEqual(rc, 0)
            self.assertIn("restore 1 recorded grant", rep["rollback"]["notes"])
            self.assertIn("AKVLmix", json.dumps(rep))
            self.assertEqual(
                rep["actions"][0]["data"]["saved_grants"],
                [{"key_id": "AKVLmix", "bucket": "billing", "perm": "ro"}],
            )
        with self.subTest("revoke-key does not widen billing"):
            rc, rep = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", "AKVLmix"])
            self.assertEqual(rc, 0)
            cmd = rep["rollback"]["command"]
            self.assertNotRegex(cmd, r"--bucket billing.*--perm rw")
            lines = cmd.splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("--perm ro", lines[0])
            self.assertIn("--bucket app --perm rw", lines[1])
            # Execute printed replacement flow and verify exact grants without widening.
            repl_creds = self.tmp / "repl.env"
            rc_m, rep_m = _run_cli(
                "ops_access.py",
                ["mint-key", *base, "--bucket", "app", "--bucket", "billing", "--perm", "ro", "--kind", "s3", "--out-file", str(repl_creds)],
            )
            self.assertEqual(rc_m, 0)
            new_id = rep_m["actions"][0]["data"]["access_key_id"]
            rc_g, _ = _run_cli("ops_access.py", ["grant-key", *base, "--key-id", new_id, "--bucket", "app", "--perm", "rw"])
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
            rc_rev, _ = _run_cli("ops_access.py", ["revoke-key", *base, "--key-id", ap_id, "--confirm-permanent"])
            self.assertEqual(rc_rev, 0)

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
            "    print('42')\n"
            "elif 'FROM tenants' in sql:\n"
            "    print('t_1111111111111111' if 'ext-ok' in sql else '')\n"
            "elif 'mgmt_tokens_disabled' in sql:\n"
            "    print('1')\n",
            encoding="utf-8",
        )
        os.chmod(fake_psql, 0o755)

        # Rollback stamp detects double-restore trap and computes rs/ key & since_ms.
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
        self.assertEqual(data["stamp_key"], "rs/main/00000000000000000042")
        self.assertEqual(data["recommended_since_ms"], 1700000200000)

        # resolve-other-bucket refuses outside maintenance, succeeds in maintenance.
        replay_json = self.tmp / "replay.json"
        replay_json.write_text(json.dumps({"other_bucket": ["bkt-stale"], "other_bucket_total": 1}), encoding="utf-8")
        rc, _ = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(replay_json)],
        )
        self.assertEqual(rc, 2)

        self.state.status["maintenance"] = "restore"
        rc, rep = _run_cli(
            "ops_restore.py",
            ["resolve-other-bucket", "--base-url", self.url, "--token-file", str(self.tok), "--bucket", "bkt-stale", "--replay-report", str(replay_json)],
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("bkt-stale", self.state.buckets)

        # diff-damaged-unpublished refuses exit 3 and flags acknowledged loss.
        cur = self.tmp / "cur.json"
        cur.write_text(
            json.dumps({"replay_exit": 2, "damaged_unpublished": [{"id": "g1", "bucket": "b", "key": "k1"}]}),
            encoding="utf-8",
        )
        ack = self.tmp / "ack.jsonl"
        ack.write_text(json.dumps({"bucket": "b", "key": "k1"}) + "\n", encoding="utf-8")
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur), "--ack-log", str(ack)])
        self.assertEqual(rc, 2)
        rc, _ = _run_cli("ops_restore.py", ["diff-damaged-unpublished", "--report", str(cur)])
        self.assertEqual(rc, 0)

        # verify-restore-post checks point reads + revoked keys + object read.
        tenants_f = self.tmp / "tenants.txt"
        tenants_f.write_text("ext-ok\n", encoding="utf-8")
        revoked_f = self.tmp / "revoked.txt"
        revoked_f.write_text("AKVLgone\n", encoding="utf-8")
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
                "--revoked-keys-file",
                str(revoked_f),
                "--probe-object-path",
                "/recent/object.txt",
            ],
        )
        self.assertEqual(rc, 0)

        # restore-kek dry-run and apply with fake wrangler.
        kek_val = base64.b64encode(bytes(range(32))).decode("ascii")
        escrow = _write_0600(self.tmp / "kek.escrow", f"VELMORA_KEK_1={kek_val}\n")
        store_file = self.tmp / "secrets.json"
        fake_wrangler = self.tmp / "fake_wrangler.py"
        fake_wrangler.write_text(
            "#!/usr/bin/env python3\n"
            "import json, pathlib, sys\n"
            f"store = pathlib.Path({str(store_file)!r})\n"
            "data = json.loads(store.read_text()) if store.exists() else []\n"
            "if sys.argv[1:3] == ['secret', 'put']:\n"
            "    name = sys.argv[3]\n"
            "    val = sys.stdin.read()\n"
            "    assert len(val) == 44\n"
            "    data.append({'name': name})\n"
            "    store.write_text(json.dumps(data))\n"
            "elif sys.argv[1:3] == ['secret', 'list']:\n"
            "    print(json.dumps(data))\n",
            encoding="utf-8",
        )
        os.chmod(fake_wrangler, 0o755)
        rc, rep = _run_cli("ops_restore.py", ["restore-kek", "--escrow-file", str(escrow), "--active-version", "1", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertNotIn(kek_val, json.dumps(rep))
        rc, rep = _run_cli(
            "ops_restore.py",
            ["restore-kek", "--escrow-file", str(escrow), "--active-version", "1", "--wrangler-bin", str(fake_wrangler)],
        )
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])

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

        # Clean switch with matching post-deploy version passes.
        clean = self.tmp / "clean.json"
        clean.write_text(
            json.dumps({"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"}),
            encoding="utf-8",
        )
        after = self.tmp / "after.json"
        after.write_text(
            json.dumps({"vars": {"RECORD_LAYOUT": "tenant", "EVICTION": "paused", "CATALOG_BACKEND": "pg"}}),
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
                    {"id": "v-secret", "annotations": {"workers/triggered_by": "secret"}},
                    {"id": "v-floor", "annotations": {"workers/message": f"ci 2.1 {c2}"}},
                    {"id": "v-old", "annotations": {"workers/message": f"ci 1.1 {c1}"}},
                ]
            ),
            encoding="utf-8",
        )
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
                "--sandbox-probe-url",
                f"{self.url}/sandbox/test.html",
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


if __name__ == "__main__":
    unittest.main()
