#!/usr/bin/env python3
"""Isolated local stand-in launcher, doctor, and cleanup helper for verify-velmora-ops."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from typing import TypedDict
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[3]
OPS_DIR = REPO_ROOT / "workers/s3-bridge/ops"


class StandInDb(TypedDict):
    status: dict[str, object]
    keys: dict[str, dict]
    seeded: bool
    next_key: int


def _write_0600(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def _serve(run_dir: Path) -> int:
    state_file = run_dir / "state.json"
    db_file = run_dir / "db.json"
    db: StandInDb = {
        "status": {
            "maintenance": "off",
            "replay_unfinished": False,
            "write_fence": None,
            "catalogue_rolled_back": False,
            "catalogue_id_mismatch": False,
            "gc_mode": "off",
            "write_intents": {"waiting_writes": 0, "kept_writes": 0, "oldest_kept_at": None},
            "providers": [{"id": "p1"}],
            "dead": 0,
            "outbox": {},
        },
        "keys": {
            "AKVLseed0001": {
                "access_key_id": "AKVLseed0001",
                "kind": "s3",
                "status": "active",
                "grants": [{"bucket": "bkt-seed", "perm": "rw"}],
            }
        },
        "seeded": True,
        "next_key": 2,
    }
    db_file.write_text(json.dumps(db), encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, body: dict | str | bytes) -> None:
            raw = json.dumps(body).encode("utf-8") if isinstance(body, dict) else (body.encode("utf-8") if isinstance(body, str) else body)
            ctype = "application/json" if isinstance(body, dict) else "text/plain"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(n).decode("utf-8")) if n else {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == "/_admin/status":
                self._send(200, db["status"])
            elif parsed.path == "/_admin/keys":
                self._send(200, {"keys": list(db["keys"].values()), "next": None})
            elif parsed.path == "/_admin/ops-snapshot":
                self._send(200, {"seeded": db["seeded"]})
            elif parsed.path == "/_admin/usage/buckets":
                self._send(200, {"seeded": db["seeded"], "buckets": []})
            elif parsed.path == "/_admin/gc-dry-run":
                self._send(200, {"scanned": 1, "candidates": [], "held": [], "next": None})
            elif parsed.path == "/v1/readiness":
                if self.headers.get("Authorization"):
                    self._send(200, {"status": "ready"})
                else:
                    self._send(401, {"error": "unauthenticated"})
            elif parsed.path == "/":
                self._send(403, "<Error><Code>AccessDenied</Code></Error>")
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            body = self._read_json()
            if parsed.path == "/_admin/keys":
                akid = f"AKVLverify{db['next_key']:04d}"
                db["next_key"] += 1
                db["keys"][akid] = {
                    "access_key_id": akid,
                    "kind": body.get("kind", "s3"),
                    "status": "active",
                    "grants": [{"bucket": b, "perm": body["perm"]} for b in body["buckets"]],
                }
                self._send(201, {"access_key_id": akid, "secret": "verify-secret-0001", "perm": body["perm"], "kind": body.get("kind", "s3")})
            elif parsed.path.startswith("/_admin/keys/") and parsed.path.endswith("/grants"):
                akid = parsed.path.split("/")[3]
                key = db["keys"].get(akid)
                if not key:
                    self._send(404, {"error": "NoSuchAccessKey"})
                    return
                for g in key["grants"]:
                    if g["bucket"] == body["bucket"]:
                        g["perm"] = body["perm"]
                        self._send(200, {"access_key_id": akid, "bucket": body["bucket"], "perm": body["perm"]})
                        return
                key["grants"].append({"bucket": body["bucket"], "perm": body["perm"]})
                self._send(200, {"access_key_id": akid, "bucket": body["bucket"], "perm": body["perm"]})
            elif parsed.path == "/_admin/usage/off":
                db["seeded"] = False
                self._send(200, {"counters": "off"})
            elif parsed.path == "/_admin/usage/recount":
                db["seeded"] = True
                self._send(200, {"started": True, "rows": 1, "finished": True})
            elif parsed.path == "/_admin/pack-plans":
                self._send(200, {"looked": 0, "packed": 0, "end": True})
            else:
                self._send(404, {"error": "not_found"})

        def do_DELETE(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.startswith("/_admin/keys/"):
                akid = parsed.path.split("/")[3]
                if akid in db["keys"]:
                    del db["keys"][akid]
                    self._send(204, b"")
                else:
                    self._send(404, {"error": "NoSuchAccessKey"})
            else:
                self._send(404, {"error": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state = json.loads(state_file.read_text(encoding="utf-8"))
    state.update({"pid": os.getpid(), "base_url": f"http://127.0.0.1:{srv.server_port}", "ready": True})
    state_file.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def _stop(_sig, _frame) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def cmd_launch(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    tok = run_dir / "admin.tok"
    pg_env = run_dir / "pg.env"
    _write_0600(tok, "v" * 40)
    _write_0600(pg_env, "PGHOST=127.0.0.1\nPGDATABASE=velmora_verify\n")
    fake_psql = run_dir / "fake_psql.py"
    fake_psql.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sql = sys.argv[-1]\n"
        "if 'FROM provider_permits' in sql:\n"
        "    print('p1\\tdo-gate:permits:account.p1:0\\t2')\n"
        "elif 'FROM pg_index' in sql:\n"
        "    pass\n"
        "elif 'FROM bucket_versioning' in sql or 'FROM articles' in sql:\n"
        "    print('0')\n"
        "elif 'FROM restore_state' in sql:\n"
        "    print('complete\\t1600000000000')\n",
        encoding="utf-8",
    )
    os.chmod(fake_psql, 0o755)
    state_file = run_dir / "state.json"
    state_file.write_text(
        json.dumps(
            {
                "run_dir": str(run_dir),
                "token_file": str(tok),
                "pg_env": str(pg_env),
                "psql_bin": str(fake_psql),
                "ready": False,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [sys.executable, "-I", str(Path(__file__).resolve()), "serve", "--run-dir", str(run_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        st = json.loads(state_file.read_text(encoding="utf-8"))
        if st.get("ready") and st.get("pid") == proc.pid:
            req = urllib.request.Request(st["base_url"] + "/_admin/status", headers={"Authorization": "Bearer " + "v" * 40})
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    (run_dir / "env.sh").write_text(
                        f"export BASE_URL={st['base_url']}\n"
                        f"export TOKEN_FILE={st['token_file']}\n"
                        f"export PG_ENV={st['pg_env']}\n"
                        f"export PSQL_BIN={st['psql_bin']}\n",
                        encoding="utf-8",
                    )
                    print(json.dumps(st, indent=2, sort_keys=True))
                    return 0
        time.sleep(0.05)
    proc.terminate()
    print("launch timed out waiting for stand-in readiness", file=sys.stderr)
    return 1


def cmd_doctor(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    state_file = run_dir / "state.json"
    if not state_file.is_file():
        print("doctor failed: state.json missing", file=sys.stderr)
        return 1
    st = json.loads(state_file.read_text(encoding="utf-8"))
    pid = int(st.get("pid", 0))
    os.kill(pid, 0)
    req = urllib.request.Request(st["base_url"] + "/_admin/status", headers={"Authorization": "Bearer " + Path(st["token_file"]).read_text().strip()})
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        status_ok = resp.status == 200
    facts_proc = subprocess.run(
        [sys.executable, "-I", str(OPS_DIR / "generate_facts.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    out = {
        "pid": pid,
        "base_url": st["base_url"],
        "status_200": status_ok,
        "facts_fresh": facts_proc.returncode == 0,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if (status_ok and facts_proc.returncode == 0) else 1


def cmd_cleanup(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir).resolve()
    state_file = run_dir / "state.json"
    if state_file.is_file():
        st = json.loads(state_file.read_text(encoding="utf-8"))
        pid = int(st.get("pid", 0))
        if pid > 0:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
    shutil.rmtree(run_dir, ignore_errors=True)
    print(json.dumps({"cleaned": str(run_dir)}))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Verify Velmora ops commands against an isolated stand-in.")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("launch", cmd_launch), ("doctor", cmd_doctor), ("cleanup", cmd_cleanup), ("serve", lambda a: _serve(Path(a.run_dir).resolve()))):
        sp = sub.add_parser(name)
        sp.add_argument("--run-dir", required=True)
        sp.set_defaults(func=fn)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
