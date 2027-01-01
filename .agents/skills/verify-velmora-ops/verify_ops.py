#!/usr/bin/env python3
"""Isolated local stand-in launcher, doctor, and cleanup helper for verify-velmora-ops."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import TypedDict
import urllib.parse
import http.client
from typing import cast
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[3]
OPS_DIR = REPO_ROOT / "workers/s3-bridge/ops"
sys.path.insert(0, str(OPS_DIR))
from ops_lib import OpsRefusal, read_secret_file  # noqa: E402

RUN_MARKER_NAME = ".velmora-verify-ops-run"
RUN_MARKER_VALUE = "velmora-verify-ops-v1"


class StandInDb(TypedDict):
    status: dict[str, object]
    keys: dict[str, dict]
    seeded: bool
    next_key: int


def _write_0600(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def _atomic_write_json(path: Path, data: dict) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _proc_starttime(pid: int) -> str | None:
    if pid <= 0:
        return None
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw = stat_path.read_text(encoding="utf-8")
        except OSError:
            return None
        rp = raw.rfind(")")
        if rp == -1:
            return None
        fields = raw[rp + 2 :].split()
        return fields[19] if len(fields) > 19 else None
    proc = subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True, check=False)
    out = proc.stdout.strip()
    return out if proc.returncode == 0 and out else None


def _is_owned_standin(pid: int, run_dir: Path, expected_starttime: str | None) -> bool:
    if pid <= 0 or not expected_starttime:
        return False
    if _proc_starttime(pid) != expected_starttime:
        return False
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if cmdline_path.is_file():
        try:
            parts = [p.decode("utf-8", errors="replace") for p in cmdline_path.read_bytes().split(b"\x00") if p]
        except OSError:
            return False
        script_path = str(Path(__file__).resolve())
        has_script = script_path in parts or any(Path(p).name == "verify_ops.py" for p in parts)
        return has_script and "serve" in parts and str(run_dir) in parts
    proc = subprocess.run(["ps", "-p", str(pid), "-o", "args="], capture_output=True, text=True, check=False)
    args_text = proc.stdout.strip()
    return proc.returncode == 0 and "verify_ops.py" in args_text and "serve" in args_text and str(run_dir) in args_text


def _validate_owned_run_dir(raw_run_dir: str) -> tuple[Path, dict]:
    raw_path = Path(raw_run_dir)
    if raw_path.is_symlink():
        raise ValueError(f"refusing symlink run-dir: {raw_path}")
    run_dir = raw_path.resolve()
    if run_dir == Path("/") or run_dir == Path.home().resolve():
        raise ValueError(f"refusing protected run-dir: {run_dir}")
    marker_file = run_dir / RUN_MARKER_NAME
    state_file = run_dir / "state.json"
    for f in (marker_file, state_file):
        if f.is_symlink() or not f.is_file():
            raise ValueError(f"unowned run-dir {run_dir}: missing regular {f.name}")
    try:
        marker = json.loads(marker_file.read_text(encoding="utf-8"))
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"unowned run-dir {run_dir}: unreadable marker or state.json") from exc
    if not isinstance(marker, dict) or not isinstance(state, dict):
        raise ValueError(f"unowned run-dir {run_dir}: marker and state.json must be JSON objects")
    for label, obj in ((RUN_MARKER_NAME, marker), ("state.json", state)):
        if obj.get("marker") != RUN_MARKER_VALUE:
            raise ValueError(f"unowned run-dir {run_dir}: invalid marker in {label}")
        recorded = obj.get("run_dir")
        if not isinstance(recorded, str) or Path(recorded).resolve() != run_dir:
            raise ValueError(f"unowned run-dir {run_dir}: {label} run_dir mismatch")
    return run_dir, state


def _serve(run_dir: Path) -> int:
    state_file = run_dir / "state.json"
    db_file = run_dir / "db.json"
    init_state = json.loads(state_file.read_text(encoding="utf-8"))
    expected_token = read_secret_file(init_state["token_file"], label="admin token file")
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

        def _admin_authorized(self) -> bool:
            return self.headers.get("Authorization") == f"Bearer {expected_token}"

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path.startswith("/_admin/") and not self._admin_authorized():
                self._send(401, {"error": "unauthenticated"})
                return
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
            if parsed.path.startswith("/_admin/") and not self._admin_authorized():
                self._send(401, {"error": "unauthenticated"})
                return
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
            if parsed.path.startswith("/_admin/") and not self._admin_authorized():
                self._send(401, {"error": "unauthenticated"})
                return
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
    state.update(
        {
            "marker": RUN_MARKER_VALUE,
            "pid": os.getpid(),
            "pid_starttime": _proc_starttime(os.getpid()),
            "base_url": f"http://127.0.0.1:{srv.server_port}",
            "ready": True,
        }
    )
    _atomic_write_json(state_file, state)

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
    raw_path = Path(args.run_dir)
    if raw_path.is_symlink():
        print(f"launch refused: symlink run-dir {raw_path}", file=sys.stderr)
        return 1
    run_dir = raw_path.resolve()
    if run_dir == Path("/") or run_dir == Path.home().resolve():
        print(f"launch refused: protected run-dir {run_dir}", file=sys.stderr)
        return 1
    if run_dir.exists() and any(run_dir.iterdir()):
        try:
            _, existing = _validate_owned_run_dir(str(run_dir))
        except ValueError as exc:
            print(f"launch refused: {exc}", file=sys.stderr)
            return 1
        raw_pid = existing.get("pid")
        if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and _is_owned_standin(raw_pid, run_dir, existing.get("pid_starttime")):
            print(
                f"launch refused: stand-in pid {raw_pid} is already running for {run_dir}; run cleanup first",
                file=sys.stderr,
            )
            return 1
    was_empty = not run_dir.exists() or not any(run_dir.iterdir())
    run_dir.mkdir(parents=True, exist_ok=True)
    tok = run_dir / "admin.tok"
    pg_env = run_dir / "pg.env"
    fake_psql = run_dir / "fake_psql.py"
    marker_file = run_dir / RUN_MARKER_NAME
    state_file = run_dir / "state.json"
    try:
        _atomic_write_json(marker_file, {"marker": RUN_MARKER_VALUE, "run_dir": str(run_dir)})
        _atomic_write_json(
            state_file,
            {
                "marker": RUN_MARKER_VALUE,
                "run_dir": str(run_dir),
                "token_file": str(tok),
                "pg_env": str(pg_env),
                "psql_bin": str(fake_psql),
                "ready": False,
            },
        )
        _write_0600(tok, "v" * 40)
        _write_0600(pg_env, "PGHOST=127.0.0.1\nPGDATABASE=velmora_verify\n")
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
    except BaseException:
        if was_empty:
            for path in (tok, pg_env, fake_psql, marker_file, state_file, run_dir / "env.sh"):
                path.unlink(missing_ok=True)
            try:
                run_dir.rmdir()
            except OSError:
                pass
        raise
    proc = subprocess.Popen(
        [sys.executable, "-I", str(Path(__file__).resolve()), "serve", "--run-dir", str(run_dir)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + 10.0
    try:
        while time.monotonic() < deadline:
            try:
                st_raw = cast(object, json.loads(state_file.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                time.sleep(0.05)
                continue
            if not isinstance(st_raw, dict):
                time.sleep(0.05)
                continue
            st = cast(dict[str, object], st_raw)
            if st.get("ready") and st.get("pid") == proc.pid:
                base_url = str(st.get("base_url", ""))
                req = urllib.request.Request(base_url + "/_admin/status", headers={"Authorization": "Bearer " + "v" * 40})
                with cast(http.client.HTTPResponse, urllib.request.urlopen(req, timeout=2.0)) as resp:
                    if resp.status == 200:
                        (run_dir / "env.sh").write_text(
                            f"export BASE_URL={shlex.quote(base_url)}\n"
                            f"export TOKEN_FILE={shlex.quote(str(st.get('token_file', '')))}\n"
                            f"export PG_ENV={shlex.quote(str(st.get('pg_env', '')))}\n"
                            f"export PSQL_BIN={shlex.quote(str(st.get('psql_bin', '')))}\n",
                            encoding="utf-8",
                        )
                        print(json.dumps(st, indent=2, sort_keys=True))
                        return 0
            time.sleep(0.05)
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)
        raise
    proc.terminate()
    print("launch timed out waiting for stand-in readiness", file=sys.stderr)
    return 1


def cmd_doctor(args: argparse.Namespace) -> int:
    try:
        run_dir, st = _validate_owned_run_dir(args.run_dir)
    except ValueError as exc:
        print(f"doctor failed: {exc}", file=sys.stderr)
        return 1
    pid = int(st.get("pid", 0))
    if not _is_owned_standin(pid, run_dir, st.get("pid_starttime")):
        print(f"doctor failed: pid {pid} is not the running stand-in owned by {run_dir}", file=sys.stderr)
        return 1
    try:
        token = read_secret_file(st["token_file"], label="admin token file")
        read_secret_file(st["pg_env"], label="pg env file")
    except (KeyError, OpsRefusal) as exc:
        print(f"doctor failed: {exc}", file=sys.stderr)
        return 1
    base_url = str(st.get("base_url", ""))
    if not base_url.startswith("http://127.0.0.1:"):
        print(f"doctor failed: unexpected base_url {base_url!r}", file=sys.stderr)
        return 1
    req = urllib.request.Request(base_url + "/_admin/status", headers={"Authorization": f"Bearer {token}"})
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
        "base_url": base_url,
        "status_200": status_ok,
        "facts_fresh": facts_proc.returncode == 0,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if (status_ok and facts_proc.returncode == 0) else 1


def cmd_cleanup(args: argparse.Namespace) -> int:
    try:
        run_dir, st = _validate_owned_run_dir(args.run_dir)
    except ValueError as exc:
        print(f"cleanup refused: {exc}", file=sys.stderr)
        return 1
    pid = int(st.get("pid", 0))
    if pid > 0 and _is_owned_standin(pid, run_dir, st.get("pid_starttime")):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    shutil.rmtree(run_dir)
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
