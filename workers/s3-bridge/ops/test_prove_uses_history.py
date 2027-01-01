#!/usr/bin/env python3
"""Two-run regression tests for prove-uses history and undo refusal (#737)."""

from __future__ import annotations

import http.server
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from typing import Callable, cast

OPS_DIR = Path(__file__).resolve().parent


def _run_ops_scrub(args: list[str]) -> tuple[int, dict[str, object]]:
    proc = subprocess.run(
        [sys.executable, "-I", str(OPS_DIR / "ops_scrub.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    raw = cast(object, json.loads(proc.stdout))
    assert isinstance(raw, dict)
    return proc.returncode, cast(dict[str, object], raw)


class ProveUsesHistoryTest(unittest.TestCase):
    def _start_server(
        self,
        handler_fn: Callable[[str, str], tuple[int, dict[str, object]]],
    ) -> str:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                status, payload = handler_fn(parsed.path, parsed.query)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                if length:
                    _ = self.rfile.read(length)
                self.do_GET()

            def log_message(self, format: str, *args: object) -> None:
                _ = (format, args)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        host, port = server.server_address[:2]
        return f"http://{host!s}:{int(port)}"

    def _make_args(
        self,
        root: Path,
        url: str,
        uses: list[dict[str, object]],
        *,
        plan_rev: int = 2,
    ) -> list[str]:
        tok = root / "token"
        tok.write_text("t" * 40, encoding="utf-8")
        os.chmod(tok, 0o600)
        pg_env = root / "pg.env"
        pg_env.write_text("PGHOST=127.0.0.1\nPGPORT=5432\nPGUSER=u\nPGDATABASE=d\n", encoding="utf-8")
        os.chmod(pg_env, 0o600)
        ver = root / "ver.json"
        ver.write_text(json.dumps({"vars": {"SAFETY_MIN_AGE_SECS": "2592000", "EVICTION": "paused"}}), encoding="utf-8")
        targets = root / "targets.json"
        targets.write_text(
            json.dumps([{"extent": "x_1", "generation": "g_1", "plan_rev": 1, "cipher_sha256": "c" * 64}]),
            encoding="utf-8",
        )
        state: dict[str, object] = {
            "extent": "x_1",
            "generation": "g_1",
            "stage": "release",
            "plan_rev": plan_rev,
            "safety_state": "held",
            "scrub_result": "repairing",
            "cipher_sha256": "c" * 64,
        }
        psql = root / "fake_psql"
        psql.write_text(
            f"#!{sys.executable}\nimport sys\n"
            f"print({json.dumps(uses)!r} if 'FROM generation_extents' in sys.argv[-1] else {json.dumps([state])!r})\n",
            encoding="utf-8",
        )
        os.chmod(psql, stat.S_IRWXU)
        return [
            "replan-batch",
            "--action", "prove-uses",
            "--base-url", url,
            "--token-file", str(tok),
            "--pg-env", str(pg_env),
            "--psql-bin", str(psql),
            "--targets-json", str(targets),
            "--serving-version-json", str(ver),
            "--retry-delay-s", "0",
        ]

    def test_two_run_match_then_mismatch_never_authorizes_undo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_str:
            root = Path(tmp_str)
            base: dict[str, object] = {
                "extent": "x_1",
                "bucket": "b1",
                "size": 100,
                "seq": 0,
                "is_current": True,
                "first": 0,
                "last": 99,
                "plain_sha256": "a" * 64,
            }
            uses: list[dict[str, object]] = [
                {**base, "key": "k1", "generation": "g_1"},
                {**base, "key": "k2", "generation": "g_2"},
            ]

            def run1_handler(path: str, _query: str) -> tuple[int, dict[str, object]]:
                if path == "/_admin/replan":
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 5}]}
                key = path.rsplit("/", 1)[1]
                if key == "k1":
                    return 200, {"source": "nntp", "extents": 1, "generation": "g_1", "size": 100, "range": {"first": 0, "last": 99}, "rebuilt": 0, "plaintext_sha256": "a" * 64, "match": True}
                return 503, {"error": "unavailable"}

            url1 = self._start_server(run1_handler)
            r1_dir = root / "r1"
            r1_dir.mkdir()
            rc1, rep1 = _run_ops_scrub(self._make_args(r1_dir, url1, uses))
            self.assertEqual(rc1, 1, rep1)
            actions1 = cast(list[dict[str, object]], rep1["actions"])
            data1 = cast(dict[str, object], actions1[0]["data"])
            u1 = cast(list[dict[str, object]], data1["uses"])
            self.assertEqual([(u["verdict"], u["attempts"]) for u in u1], [("proven", 1), ("no_answer_exhausted", 5)])

            def run2_handler(path: str, _query: str) -> tuple[int, dict[str, object]]:
                if path == "/_admin/replan":
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "replaced", "stage": "release", "plan_rev": 2, "step": "live", "live_at": 5}]}
                return 200, {"source": "nntp", "extents": 1, "generation": "g_2", "size": 100, "range": {"first": 0, "last": 99}, "rebuilt": 0, "plaintext_sha256": "0" * 64, "match": False}

            url2 = self._start_server(run2_handler)
            r2_dir = root / "r2"
            r2_dir.mkdir()
            rc2, rep2 = _run_ops_scrub(self._make_args(r2_dir, url2, uses[1:]))
            self.assertEqual(rc2, 1, rep2)
            actions2 = cast(list[dict[str, object]], rep2["actions"])
            data2 = cast(dict[str, object], actions2[0]["data"])
            u2 = cast(list[dict[str, object]], data2["uses"])[0]
            self.assertEqual(
                (u2["verdict"], u2["attempts"], u2["mismatches"], u2["live_at"], u2["undo_authorized"]),
                ("confirmed_mismatch", 2, 2, 5, False),
            )
            self.assertFalse(data2["history_complete"])
            self.assertEqual(data2["undo_targets"], [])
            self.assertIn("complete drill history", str(u2["undo_refusal_reason"]))
            rollback2 = cast(dict[str, object], rep2["rollback"])
            self.assertIn("No undo authorized", str(rollback2["command"]))
            self.assertNotIn("--action undo", json.dumps(rep2))
            self.assertNotIn("--targets-json", json.dumps(rep2))

            # Dry-run also emits no ready undo command.
            rc_dry, rep_dry = _run_ops_scrub([*self._make_args(r2_dir, url2, uses[:1]), "--dry-run"])
            self.assertEqual(rc_dry, 0, rep_dry)
            self.assertNotIn("--action undo", json.dumps(rep_dry))

            # Healed row reports not a new plan.
            def healed_handler(path: str, _query: str) -> tuple[int, dict[str, object]]:
                if path == "/_admin/replan":
                    return 200, {"action": "inspect", "rows": [{"extent": "x_1", "outcome": "running", "stage": "release", "plan_rev": 1, "step": "posted", "live_at": None}]}
                return 200, {"source": "nntp", "extents": 1, "generation": "g_1", "size": 100, "range": {"first": 0, "last": 99}, "rebuilt": 0, "plaintext_sha256": "0" * 64, "match": False}

            url_h = self._start_server(healed_handler)
            rh_dir = root / "rh"
            rh_dir.mkdir()
            rc_h, rep_h = _run_ops_scrub(self._make_args(rh_dir, url_h, uses[:1], plan_rev=1))
            self.assertEqual(rc_h, 1, rep_h)
            u_h = cast(list[dict[str, object]], cast(dict[str, object], cast(list[dict[str, object]], rep_h["actions"])[0]["data"])["uses"])[0]
            self.assertEqual((u_h["verdict"], u_h["undo_authorized"], u_h["undo_refusal_reason"]), ("confirmed_mismatch", False, "not a new plan"))


if __name__ == "__main__":
    unittest.main()
