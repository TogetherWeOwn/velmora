#!/usr/bin/env python3
"""Offline checks of ops/dr_drill.py: its guards and the drill Worker config.
No credential, no network."""

import base64
from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import hmac
from io import StringIO
import itertools
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import secrets
import subprocess
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import unittest.mock

WORKER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKER / "ops"))
import dr_drill  # noqa: E402
import recovery_stage  # noqa: E402
import link_ledger  # noqa: E402
import test_pg_inventory as inventory  # noqa: E402

PROD = "prodbranch01"
DRILL = "drillbranch1"


class GuardTest(unittest.TestCase):
    def test_branch_routing_never_targets_production(self):
        pg = {"PGUSER": f"kofra_app.{PROD}", "PGPASSWORD": "x", "PGHOST": "h"}
        routed = dr_drill.branch_pg(pg, DRILL, PROD)
        self.assertEqual(routed["PGUSER"], f"kofra_app.{DRILL}")
        self.assertEqual(routed["PGBRANCHID"], DRILL)
        self.assertEqual(routed["PGHOST"], "h")
        self.assertEqual(dr_drill.branch_pg(pg, DRILL, PROD, "b.psdb.cloud")["PGHOST"], "b.psdb.cloud")
        with self.assertRaises(SystemExit):
            dr_drill.branch_pg(pg, PROD, PROD)
        with self.assertRaises(SystemExit):
            dr_drill.branch_pg(pg, "Bad.Id", PROD)
        with self.assertRaises(SystemExit):
            dr_drill.branch_pg({"PGUSER": "kofra_app"}, DRILL, PROD)
        self.assertEqual(dr_drill.branch_pg({"PGUSER": f"kofra_app.{DRILL}"}, "otherbranch1",
                                            PROD)["PGUSER"], "kofra_app.otherbranch1")

    def test_only_allowlisted_libpq_settings_pass(self):
        pg = {"PGUSER": f"kofra_app.{PROD}", "PGHOST": "h", "PGSERVICE": "prod",
              "PGPASSFILE": "/x", "PGOPTIONS": "-c x", "PGSSLMODE": "disable"}
        routed = dr_drill.branch_pg(pg, DRILL, PROD, "b.psdb.cloud")
        self.assertEqual(set(routed) - set(dr_drill.PG_FIELDS), set())
        self.assertEqual(routed["PGSSLMODE"], "verify-full")
        old = dict(os.environ)
        try:
            os.environ.update({"PGSERVICE": "prod", "WRANGLER_CI_OVERRIDE_NAME": "velmora-s3",
                               "CLOUDFLARE_API_BASE_URL": "https://x", "CLOUDFLARE_API_TOKEN": "t"})
            env = dr_drill.child_env()
            for key in ("PGSERVICE", "WRANGLER_CI_OVERRIDE_NAME", "CLOUDFLARE_API_BASE_URL"):
                self.assertNotIn(key, env)
            self.assertEqual(env["CLOUDFLARE_API_TOKEN"], "t")
        finally:
            os.environ.clear()
            os.environ.update(old)

    def test_secret_files_are_created_private(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "f.pgenv"
            path.write_text("old\n")
            os.chmod(path, 0o644)
            dr_drill.write_secret_file(path, {"PGUSER": "a"})
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_rotation_refuses_production(self):
        pg = {"PGUSER": f"kofra_app.{PROD}"}
        for branch in ({"id": PROD, "name": "drill-x"}, {"id": DRILL, "name": "main"}):
            with self.assertRaises(SystemExit):
                dr_drill.rotate_role(None, pg, branch, PROD, "/nonexistent")

    def test_branch_delete_refuses_production_and_foreign_names(self):
        ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        ps.protected = {"main", PROD}
        calls = []
        ps.branch = lambda name: {"id": PROD if name == "drill-alias" else DRILL, "name": name}
        ps.call = lambda *a, **k: calls.append(a)
        for name in ("main", "drill-alias"):
            with self.assertRaises(SystemExit):
                ps.branch_delete(name)
        with self.assertRaises(SystemExit):
            ps.branch_delete("drill-x", expected_id="otherbranch1")
        ps.protected = set()
        with self.assertRaises(SystemExit):
            ps.branch_delete("drill-x", expected_id=DRILL)
        self.assertEqual(calls, [])

    def test_secret_files_must_be_private(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "f.env"
            path.write_text("PGUSER=a\nexport PGPASSWORD='p'\n")
            os.chmod(path, 0o644)
            with self.assertRaises(SystemExit):
                dr_drill.read_secret_file(path)
            os.chmod(path, 0o600)
            self.assertEqual(dr_drill.read_secret_file(path), {"PGUSER": "a", "PGPASSWORD": "p"})


class FormatTest(unittest.TestCase):
    def test_scram_verifier_matches_rfc7677(self):
        verifier = dr_drill.scram_verifier("pencil")
        m = re.fullmatch(r"SCRAM-SHA-256\$4096:([^$]+)\$([^:]+):(.+)", verifier)
        self.assertIsNotNone(m)
        salt, stored, server = (base64.b64decode(g) for g in m.groups())
        salted = hashlib.pbkdf2_hmac("sha256", b"pencil", salt, 4096)
        client = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
        self.assertEqual(stored, hashlib.sha256(client).digest())
        self.assertEqual(server, hmac.new(salted, b"Server Key", hashlib.sha256).digest())

    def test_every_catalogue_table_is_classified(self):
        tables = set()
        for sql in sorted((WORKER / "pg").glob("0*.sql")):
            tables |= set(re.findall(r"CREATE (?:UNLOGGED )?TABLE (?:IF NOT EXISTS )?([a-z_]+)",
                                     sql.read_text()))
        classified = set(dr_drill.DATA_TABLES) | set(dr_drill.KEPT_TABLES)
        self.assertEqual(sorted(tables - classified), [],
                         "a new catalogue table: add it to DATA_TABLES or KEPT_TABLES")
        self.assertFalse(set(dr_drill.DATA_TABLES) & set(dr_drill.KEPT_TABLES))


class TeardownTest(unittest.TestCase):
    def test_a_create_whose_answer_was_lost_is_found_by_name(self):
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            state.add("hyperdrive", name="velmora-drill-1-src-w")
            deleted = []
            cf = type("CF", (), {
                "ids_named": lambda self, kind, name: ["hd1"] if kind == "hyperdrive" else [],
                "hyperdrive_delete": lambda self, i: deleted.append(i)})()
            dr_drill.teardown(state, None, cf)
            self.assertEqual(deleted, ["hd1"])
            self.assertTrue(state.data["resources"][0]["deleted"])

    def test_a_create_answered_with_a_server_error_is_looked_up_first(self):
        cf = dr_drill.Cloudflare.__new__(dr_drill.Cloudflare)
        sleep, dr_drill.time.sleep = dr_drill.time.sleep, lambda s: None
        try:
            def busy():
                raise dr_drill.CloudflareBusy("busy")
            cf.ids_named = lambda kind, name: ["q1"]
            self.assertEqual(cf.create("queue", "velmora-drill-x-post", busy), "q1")
            answers = iter([dr_drill.CloudflareBusy("busy"), "q2"])

            def flaky():
                answer = next(answers)
                if isinstance(answer, BaseException):
                    raise answer
                return answer
            cf.ids_named = lambda kind, name: []
            self.assertEqual(cf.create("queue", "velmora-drill-x-post", flaky), "q2")
            with self.assertRaises(dr_drill.CloudflareBusy):
                cf.create("queue", "velmora-drill-x-post", busy)
        finally:
            dr_drill.time.sleep = sleep

    def test_a_branch_name_in_use_or_refused_is_never_deleted_by_name(self):
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
            ps.branch = lambda name: {"id": "otherbranch1", "name": name}
            with self.assertRaises(SystemExit):
                ps.branch_create_recorded(state, "drill-x-rst", "PS_10")
            self.assertEqual(state.data["resources"], [])
            ps.branch = lambda name: None

            def refused(*a, **k):
                raise dr_drill.PlanetScaleRefused("HTTP 422 name taken")
            ps.branch_create = refused
            with self.assertRaises(dr_drill.PlanetScaleRefused):
                ps.branch_create_recorded(state, "drill-x-rst", "PS_10")
            self.assertTrue(state.data["resources"][0]["deleted"])

    def test_local_files_go_even_when_teardown_is_interrupted(self):
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            state.add("worker", name="velmora-drill-x")
            (Path(work) / "tmp").mkdir()
            (Path(work) / "replay.json").write_text("{}")

            def interrupted(name):
                raise KeyboardInterrupt
            cf = type("CF", (), {"worker_delete": lambda self, name: interrupted(name)})()
            with self.assertRaises(KeyboardInterrupt):
                dr_drill.teardown(state, None, cf)
            self.assertFalse((Path(work) / "tmp").exists())
            self.assertFalse((Path(work) / "replay.json").exists())

    def test_teardown_refuses_a_directory_without_a_run(self):
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "tmp").mkdir()
            args = type("A", (), {"work": work})()
            with self.assertRaises(SystemExit):
                dr_drill.cmd_teardown(args)
            self.assertTrue((Path(work) / "tmp").exists())

    def test_isolated_catalogue_ids_are_drill_ids(self):
        for bad in ("main", "drill-1", "drill-1203'1936"):
            with self.assertRaises(SystemExit):
                dr_drill.isolate_catalogue({}, bad)


def report(**fields):
    """A whole ReplayReport as the Worker writes it (the fields it leaves
    out when zero are left out here too)."""
    whole = {k: 0 for k in dr_drill.REPLAY_SUMS if k not in dr_drill.REPLAY_OPTIONAL}
    whole.update({k: [] for k in dr_drill.REPLAY_LISTS}, damaged_total=0, damaged=[])
    whole.update(fields)
    return whole


def cursor(**fields):
    """A ReplayCursor as the Worker writes it."""
    return {"since_ms": 5, "phase": "manifests", "after": "", "extent": 0, "run_ms": 1, **fields}


def serve_once(reply):
    """A one-connection local HTTP server: reads the request, then runs
    `reply(conn)`. Returns its port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        with conn:
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(4096)
            head, _, rest = data.partition(b"\r\n\r\n")
            length = int(re.search(rb"(?i)content-length: (\d+)", head).group(1))
            while len(rest) < length:
                rest += conn.recv(4096)
            try:
                reply(conn)
            except OSError:
                pass
        srv.close()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def post_local(reply, seconds=5):
    port = serve_once(reply)
    return dr_drill.post_with_deadline("127.0.0.1", "/_admin/restore", {}, b"{}", seconds,
                                       port=port, tls=False)


class ReplayTest(unittest.TestCase):
    def run_replay(self, answers):
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            (Path(work) / "admin.token").write_text("t\n")
            before = set(os.listdir(work))
            calls = iter(answers)
            result = dr_drill.replay(state, "h", Path(work) / "admin.token", 5,
                                     step=lambda token, host, body, deadline: next(calls))
            self.assertEqual(set(os.listdir(work)) - before, {"state.json", "replay-evidence.jsonl"})
            self.assertNotIn("secret-key", (Path(work) / "state.json").read_text())
            return result

    def test_sums_and_exit_status_follow_the_script(self):
        item = "secret-key"
        page = report(extents=2, held_checked=1, unreadable=[item], next=cursor())
        last = report(extents=3, unreadable=[item], next=None)
        code, counts, lists = self.run_replay([(200, page, 0), (200, last, 0)])
        self.assertEqual((counts["extents"], counts["held_checked"]), (5, 1))
        self.assertEqual(lists["unreadable"], 1)
        self.assertEqual(code, 2)
        clean = report(extents=1, next=None)
        self.assertEqual(self.run_replay([(200, clean, 0)])[0], 0)
        self.assertEqual(self.run_replay([(200, clean, 1)])[0], 3)
        self.assertEqual(self.run_replay([(409, {"unfinished_since_ms": 1}, 0)])[0], 1)
        held = report(held_missing_total=2, held_missing=[item, item], next=None)
        code, counts, lists = self.run_replay([(200, held, 0)])
        self.assertEqual((code, lists["held_missing"]), (2, 2))

    def test_zero_requires_a_complete_pass_for_this_catalogue(self):
        unnumbered = {"since_ms": 0, "catalogue": "drill-current"}
        start = {**unnumbered, "pass": 1}
        null_start = {**unnumbered, "pass": None}
        end = {"pass": 1, "exit": 0}
        cases = {
            "empty": ([start, end], True),
            "exit alone": ([{"exit": 0}], False),
            "another catalogue": ([{**start, "catalogue": "drill-other"}, end], False),
            "interrupted": ([start, end, {**start, "pass": 2}], False),
            "wrong finish": ([start, {**end, "pass": 2}], False),
            "exit after a completed pass": ([start, end, {**end, "pass": 2}], False),
            "invalid start": ([{**start, "since_ms": None}, end], False),
            "boolean start": ([{**start, "pass": True}, end], False),
            "pass zero": ([{**start, "pass": 0}, {**end, "pass": 0}], False),
            "boolean finish": ([start, {**end, "pass": True}], False),
            "missing start number": ([unnumbered, end], False),
            "null start number": ([null_start, end], False),
            "missing start number after success": ([start, end, unnumbered, {**end, "pass": 2}], False),
            "null start number after success": ([start, end, null_start, {**end, "pass": 2}], False),
            "missing finish number": ([start, {"exit": 0}], False),
            "null finish number": ([start, {**end, "pass": None}], False),
            "unnumbered pass": ([null_start, {"exit": 0}], False),
            "resumed": ([start, {**start, "pass": 2}, {**end, "pass": 2}], True),
        }
        for case, (rows, complete) in cases.items():
            with self.subTest(case), tempfile.TemporaryDirectory() as work:
                dr_drill.State(work).fact(stamp="current", replay_exit=0, replay_links={"linked": 0, "unresolved": {}})
                evidence = dr_drill.Evidence(work)
                for row in rows:
                    evidence.write(row)
                ledger = dict(version=[], piece=[], placement=[])
                verdict = link_ledger.compare(work, ledger, dict(generation={}, lacks=[]))
                count = 0 if complete else None
                self.assertEqual(verdict, {"result": "confirmed" if complete else "unknown",
                                           "findings": {} if complete else {"replay_unfinished": 1},
                                           "pieces": count, "linked_versions": count,
                                           "affected": {"versions": count, "bytes": count}})

    def test_findings_outlive_a_stopped_pass_once_and_never_look_clean(self):
        old, new = "e-older", "e-newer"
        one = report(held_checked=3, held_missing_total=1, held_missing=[old], next=cursor(phase="held"))
        stopped = report(held_missing_total=150, held_missing=[new] * 100,
                         damaged_unpublished=[{"id": "g-1", "bucket": "b", "key": "secret-key"}],
                         next=None)
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "admin.token").write_text("t\n")
            dr_drill.replay(dr_drill.State(work), "h", Path(work) / "admin.token", 5,
                            step=lambda *a: (200, report(next=None), 0))
            answers = iter([(200, one, 0), (200, stopped, 0)])

            def stop_at_log(event, **fields):
                if event == "replay_call" and fields["call"] == 2:
                    raise KeyboardInterrupt
            real = dr_drill.log
            dr_drill.log = stop_at_log
            try:
                with self.assertRaises(KeyboardInterrupt):
                    dr_drill.replay(dr_drill.State(work), "h", Path(work) / "admin.token", 5,
                                    step=lambda *a: next(answers))
            finally:
                dr_drill.log = real
            self.assertIsNone(dr_drill.State(work).data["facts"]["replay_exit"])
            answers = iter([(200, one, 0), (200, stopped, 0)])
            code = dr_drill.replay(dr_drill.State(work), "h", Path(work) / "admin.token", 5,
                                   step=lambda *a: next(answers))[0]
            self.assertEqual(code, 2)
            path = Path(work) / "replay-evidence.jsonl"
            self.assertEqual(dr_drill.stat.S_IMODE(path.stat().st_mode), 0o600)
            text = path.read_text()
            self.assertNotIn("secret-key", text)
            lines = [json.loads(x) for x in text.split("\n") if x]
            self.assertEqual([x.get("exit", "-") for x in lines if "call" not in x],
                             ["-", 0, "-", "-", 2])
            found = [(k, i) for x in lines for k, ids in x.get("found", {}).items() for i in ids]
            self.assertEqual(sorted(found), [("damaged_unpublished", "g-1"),
                                             ("held_missing", new), ("held_missing", old)])
            self.assertEqual([x["unlisted"] for x in lines if x.get("call") == 2], [{"held_missing": 50}] * 2)

    def test_a_refused_pass_never_keeps_the_last_result(self):
        with tempfile.TemporaryDirectory() as work:
            token = Path(work) / "admin.token"
            token.write_text("t\n")
            dr_drill.replay(dr_drill.State(work), "h", token, 5, step=lambda *a: (200, report(next=None), 0))
            (Path(work) / "replay-evidence.jsonl").chmod(0o640)
            with self.assertRaises(SystemExit):
                dr_drill.replay(dr_drill.State(work), "h", token, 5,
                                step=lambda *a: (200, report(next=None), 0))
            self.assertIsNone(dr_drill.State(work).data["facts"]["replay_exit"])

    def test_pieces_link_only_on_this_runs_ended_catalogue(self):
        piece, version = "x_" + "1" * 26, "g_" + "2" * 29
        branch = {"catalogue": "drill-1", "restore": "complete"}

        def psql(pg, sql, check=True):
            rows = [f"catalogue|{branch['catalogue']}", f"restore|{branch['restore']}",
                    f"extent|{piece}", f"link|{piece}|{version}|live|t_owner"]
            return dr_drill.subprocess.CompletedProcess([], 0, "\n".join(rows), "")
        held = report(held_missing_total=1, held_missing=[piece], next=None)
        real = dr_drill.psql
        dr_drill.psql = psql
        try:
            with tempfile.TemporaryDirectory() as work:
                state = dr_drill.State(work)
                state.fact(stamp="1")
                (Path(work) / "admin.token").write_text("t\n")
                for catalogue, restore, linked in (("drill-2", "complete", 0), ("drill-1", "replaying", 0),
                                                   ("drill-1", "complete", 1)):
                    branch.update(catalogue=catalogue, restore=restore)
                    dr_drill.replay(state, "h", Path(work) / "admin.token", 5, step=lambda *a: (200, held, 0))
                    dr_drill.link_pieces(state, {})
                    self.assertEqual(state.data["facts"]["replay_links"]["linked"], linked)
                links = dr_drill.Evidence(work).links
                self.assertEqual(links, {("drill-1", piece): [(version, "live", "t_owner")]})
        finally:
            dr_drill.psql = real

    def test_failed_linking_never_decides_the_replay(self):
        held = report(held_checked=1, held_missing_total=1, held_missing=["x_" + "1" * 26], next=None)
        failed = report(unreadable=["r/1"], next=None)
        for answers, raised in (([held, report(next=None)], None), ([failed], "replay exit status 2")):
            with tempfile.TemporaryDirectory() as work:
                state = dr_drill.State(work)
                (Path(work) / "admin.token").write_text("t\n")
                calls = iter(answers)
                real_replay, real_link = dr_drill.replay, dr_drill.link_pieces

                def unsafe(state, pg):
                    (Path(work) / "replay-evidence.jsonl").chmod(0o640)
                    return real_link(state, pg)
                dr_drill.replay = lambda *a, **k: real_replay(*a, step=lambda *x: (200, next(calls), 0), **k)
                dr_drill.link_pieces = unsafe
                try:
                    if raised:
                        with self.assertRaisesRegex(SystemExit, raised):
                            dr_drill.replay_to_end(state, "h", 5, pg={})
                    else:
                        dr_drill.replay_to_end(state, "h", 5, pg={})
                finally:
                    dr_drill.replay, dr_drill.link_pieces = real_replay, real_link
                self.assertEqual(state.data["facts"]["replay_links"], {"stopped": "evidence_unsafe"})

    def test_an_answer_counts_only_once_saved(self):
        page = report(extents=1, next=cursor())
        lost = report(extents=3, held_checked=1, held_missing_total=1, held_missing=["e"], next=None)
        real = dr_drill.Evidence.write

        def write(self, entry):
            if entry.get("call") == 2:
                raise OSError("disk full")
            return real(self, entry)
        dr_drill.Evidence.write = write
        try:
            code, counts, lists = self.run_replay([(200, page, 0), (200, lost, 0)])
        finally:
            dr_drill.Evidence.write = real
        self.assertEqual((code, counts["extents"], counts["held_missing_total"], lists["held_missing"]),
                         (1, 1, 0, 0))

    def test_a_call_with_no_answer_or_a_5xx_is_sent_again(self):
        real = dr_drill.post_with_deadline
        try:
            answers = iter([(503, b"{}"), (200, b'{"next":null}')])
            dr_drill.post_with_deadline = lambda *a, **k: next(answers)
            status, answer, resent = dr_drill.replay_step("t", "h", {}, pause=lambda s: None)
            self.assertEqual((status, answer, resent), (200, {"next": None}, 1))
            answers = iter([(404, b"<html>"), (200, b'{"next":null}')])
            status, answer, resent = dr_drill.replay_step("t", "h", {}, pause=lambda s: None)
            self.assertEqual((status, resent), (404, 0))
        finally:
            dr_drill.post_with_deadline = real

    def test_a_foreign_answer_is_refused_without_its_content(self):
        for bad in (report(next=None, extents="secret-key"), report(next=None, unreadable="secret-key"),
                    report(next="secret-key"), report(next=None, extents=True),
                    report(next=None, extents=-1), {"next": None}):
            self.assertFalse(dr_drill.well_formed(bad))
            self.assertEqual(self.run_replay([(200, bad, 0)])[0], 1)
        for bad in (cursor(phase="secret"), cursor(phase="secret-key/with.dots"), cursor(key="k"),
                    {k: v for k, v in cursor().items() if k != "after"}, cursor(extent="1"),
                    cursor(extent=True)):
            self.assertFalse(dr_drill.well_formed(report(next=bad)))
            self.assertEqual(self.run_replay([(200, report(next=bad), 0)])[0], 1)
        for bad in (report(next=None, damaged=["a"]), report(next=None, held_missing=["a"]),
                    report(next=None, other_bucket_total=1, other_bucket=["a", "b"]),
                    report(next=None, extents=1 << 63), report(next=None, unreadable=[{"key": "k"}]),
                    report(next=None, damaged_unpublished=["g"])):
            self.assertFalse(dr_drill.well_formed(bad))
        page = report(extents=1, next=cursor(phase="held", name="n", run_ms=1))
        last = report(extents=1, next=None)
        self.assertEqual(self.run_replay([(200, page, 0), (200, last, 0)])[0], 0)

    def test_tls_keeps_checks_and_writes_no_key_log(self):
        old = os.environ.get("SSLKEYLOGFILE")
        with tempfile.TemporaryDirectory() as work:
            os.environ["SSLKEYLOGFILE"] = str(Path(work) / "keys")
            try:
                context = dr_drill.tls_context()
            finally:
                os.environ.pop("SSLKEYLOGFILE")
                if old is not None:
                    os.environ["SSLKEYLOGFILE"] = old
            self.assertIsNone(context.keylog_filename)
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode, dr_drill.ssl.CERT_REQUIRED)
            self.assertFalse((Path(work) / "keys").exists())

    def test_a_cut_off_answer_or_a_stuck_cursor_is_never_clean(self):
        self.assertEqual(self.run_replay([(200, {}, 0)])[0], 1)
        page = report(extents=1, next=cursor(after="a"))
        self.assertEqual(self.run_replay([(200, page, 0), (200, page, 0)])[0], 1)


    def test_only_the_optional_fields_may_be_left_out(self):
        whole = report(next=None)
        self.assertTrue(dr_drill.well_formed(whole))
        for k in dr_drill.REPLAY_OPTIONAL:
            self.assertTrue(dr_drill.well_formed({f: v for f, v in whole.items() if f != k}))
        for k in set(whole) - dr_drill.REPLAY_OPTIONAL - {"next"}:
            self.assertFalse(dr_drill.well_formed({f: v for f, v in whole.items() if f != k}), k)

    def test_a_bad_document_is_no_answer(self):
        real = dr_drill.post_with_deadline
        try:
            for data in (b"{\xff\xfe", b"{" * 100000, b'{"next":'):
                dr_drill.post_with_deadline = lambda *a, d=data, **k: (200, d)
                self.assertEqual(dr_drill.replay_step("t", "h", {})[1], {})
        finally:
            dr_drill.post_with_deadline = real

    def test_an_answer_after_the_replay_deadline_is_not_clean(self):
        def slow(token, host, body, deadline):
            time.sleep(0.2)
            return 200, report(next=None), 0
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            (Path(work) / "admin.token").write_text("t\n")
            code = dr_drill.replay(state, "h", Path(work) / "admin.token", 5, step=slow, limit_s=0.1)[0]
        self.assertEqual(code, 1)

    def test_no_resend_or_pause_past_the_replay_deadline(self):
        real = dr_drill.post_with_deadline
        sent = []
        try:
            dr_drill.post_with_deadline = lambda *a, **k: sent.append(a[4]) or (503, b"")
            status, _, resent = dr_drill.replay_step("t", "h", {}, deadline=time.monotonic() + 20,
                                                     pause=lambda s: None)
        finally:
            dr_drill.post_with_deadline = real
        self.assertEqual((status, resent, len(sent)), (503, 0, 1))
        self.assertLessEqual(sent[0], 20)

    def test_a_refusal_is_not_sent_again(self):
        real = dr_drill.post_with_deadline
        sent = []
        try:
            dr_drill.post_with_deadline = lambda *a, **k: sent.append(1) or (404, b"")
            status, _, resent = dr_drill.replay_step("t", "h", {}, pause=lambda s: None)
        finally:
            dr_drill.post_with_deadline = real
        self.assertEqual((status, resent, len(sent)), (404, 0, 1))


    def test_a_repeated_field_or_a_refusal_field_is_never_clean(self):
        real = dr_drill.post_with_deadline
        try:
            doc = b'{"unreadable":["k"],' + json.dumps(report(next=None))[1:].encode()
            dr_drill.post_with_deadline = lambda *a, **k: (200, doc)
            self.assertEqual(dr_drill.replay_step("t", "h", {})[1], {})
        finally:
            dr_drill.post_with_deadline = real
        self.assertFalse(dr_drill.well_formed(report(next=None, tenant_conflicts=["t"])))
        self.assertFalse(dr_drill.well_formed({k: v for k, v in report(next=None).items() if k != "twins"}))

    def test_a_cursor_out_of_the_worker_range_is_refused(self):
        for bad in (cursor(extent=-1), cursor(extent=1 << 32), cursor(since_ms=1 << 63),
                    cursor(run_ms=-(1 << 63) - 1), {k: v for k, v in cursor().items() if k != "run_ms"}):
            self.assertFalse(dr_drill.well_formed(report(next=bad)))
        self.assertTrue(dr_drill.well_formed(report(next=cursor(extent=(1 << 32) - 1, since_ms=-1))))

    def test_both_passes_share_one_deadline(self):
        seen = []

        def step(token, host, body, deadline):
            seen.append(deadline)
            held = report(held_missing_total=1, held_missing=["e"], next=None)
            return 200, (held if len(seen) == 1 else report(next=None)), 0
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            (Path(work) / "admin.token").write_text("t\n")
            real = dr_drill.replay
            try:
                dr_drill.replay = lambda *a, **k: real(*a, step=step, **k)
                dr_drill.replay_to_end(state, "h", 5)
            finally:
                dr_drill.replay = real
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0], seen[1])

class TransportTest(unittest.TestCase):
    def test_a_complete_answer_with_connection_close_is_read(self):
        body = b'{"next":null}'
        reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
        self.assertEqual(post_local(lambda c: c.sendall(reply)), (200, body))

    def test_a_chunked_answer_with_trailers_is_read(self):
        reply = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=1\r\n{}\r\n0\r\nT: v\r\n\r\n'
        self.assertEqual(post_local(lambda c: c.sendall(reply)), (200, b"{}"))

    def test_a_chunked_answer_is_read(self):
        reply = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{"a"\r\n3\r\n:1}\r\n0\r\n\r\n'
        self.assertEqual(post_local(lambda c: c.sendall(reply)), (200, b'{"a":1}'))

    def test_a_cut_off_or_unframed_answer_is_no_answer(self):
        for reply in (b'HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{"next":null}',
                      b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"next":null}',
                      b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n{"next":null}',
                      b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n{"next":null}\r\n0\r\n',
                      b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n{"next":null}XX0\r\n\r\n',
                      b'HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Length: 14\r\n\r\n{"next":null}',
                      (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 13\r\n\r\n'
                       b'd\r\n{"next":null}\r\n0\r\n\r\n'),
                      b'HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n'):
            with self.assertRaises(dr_drill.NoAnswer):
                post_local(lambda c, r=reply: c.sendall(r))

    def test_trickling_headers_hit_the_deadline(self):
        def trickle(conn):
            for b in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 100:
                conn.sendall(bytes([b]))
                time.sleep(0.05)
        start = time.monotonic()
        with self.assertRaises(dr_drill.NoAnswer):
            post_local(trickle, seconds=0.5)
        self.assertLess(time.monotonic() - start, 2)

    def test_a_slow_resolver_counts_against_the_deadline(self):
        real = dr_drill.socket.getaddrinfo
        try:
            dr_drill.socket.getaddrinfo = lambda *a, **k: time.sleep(3) or real(*a, **k)
            start = time.monotonic()
            with self.assertRaises(dr_drill.NoAnswer):
                dr_drill.post_with_deadline("127.0.0.1", "/", {}, b"", 0.3, port=9, tls=False)
            self.assertLess(time.monotonic() - start, 1.5)
        finally:
            dr_drill.socket.getaddrinfo = real

    def test_a_refusal_with_a_broken_body_keeps_its_status(self):
        reply = b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n<html>"
        self.assertEqual(post_local(lambda c: c.sendall(reply)), (404, b""))


class ListingTest(unittest.TestCase):
    """A drill makes a resource again, or records it as deleted, only when a whole listing lacks it."""

    NAME = "velmora-drill-x"
    ROLE = "drill-host-x"
    # What each kind of resource is called in the answers of its API.
    KINDS = {"hyperdrive": ("hyperdrive/configs", "id", "name"), "queue": ("queues", "queue_id", "queue_name")}

    def setUp(self):
        for target, name, value in ((dr_drill, "https", self.https), (dr_drill.time, "sleep", lambda seconds: None)):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.cf = dr_drill.Cloudflare.__new__(dr_drill.Cloudflare)
        self.cf.account, self.cf.token = "0" * 32, "token"
        self.ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        self.ps.org, self.ps.db, self.ps.auth = "org", "db", "id:token"
        self.others("a", "b", "c", "d")

    def others(self, *names):
        """The account holds these resources, two on a page."""
        self.names, self.creates, self.deletes = list(names), 0, []
        self.change = lambda page, answer: answer

    def https(self, host, method, url, headers, body=None):
        path, _, query = url.partition("?")
        if method == "DELETE":
            self.deletes.append(path.rsplit("/", 1)[1])
            self.names = [name for name in self.names if f"id-{name}" not in self.deletes]
            return 200, b"{}", {}
        if method == "POST":  # the resource is made, but the answer is lost
            self.creates += 1
            self.names.append(self.NAME)
            return 503, b"", {}
        if path.rsplit("/", 1)[1] not in ("configs", "queues", "roles"):
            return (404 if "/id-" in path else 200), b"{}", {}
        page = int(dict(re.findall(r"(\w+)=(\d+)", query)).get("page", 1))
        shown = self.names[2 * page - 2:2 * page]
        rows = [{"id": f"id-{name}", "queue_id": f"id-{name}", "name": name, "queue_name": name} for name in shown]
        total, pages = len(self.names), (len(self.names) + 1) // 2
        if host == dr_drill.CF_API:
            answer = {"result": rows, "result_info": {"page": page, "total_count": total, "total_pages": pages}}
        else:
            answer = {"data": rows, "current_page": page, "next_page": page + 1 if page < pages else None}
        return 200, json.dumps(self.change(page, answer)).encode(), {}

    def lost_create(self, kind):
        path, key, label = self.KINDS[kind]
        return self.cf.create(kind, self.NAME, lambda: self.cf.call("POST", path, {label: self.NAME})[key])

    def torn_down(self, kind, **resource):
        """Whether the teardown recorded the resource as deleted."""
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            entry = state.add(kind, **resource)
            failures = dr_drill.remote_teardown(state, self.ps, self.cf)
            self.assertEqual(bool(failures), "deleted" not in entry)
            return "deleted" in entry

    @staticmethod
    def no_totals(page, answer):
        return {"result": answer["result"]}

    def test_what_a_drill_made_is_found_on_a_later_page(self):
        for kind in self.KINDS:
            for change in (lambda page, answer: answer, self.no_totals):
                with self.subTest(kind=kind, totals=change is not self.no_totals):
                    self.others("a", "b", "c", "d")
                    self.change = change
                    self.assertEqual(self.lost_create(kind), f"id-{self.NAME}")
                    self.assertEqual(self.creates, 1)
                    self.assertTrue(self.torn_down(kind, name=self.NAME))
                    self.assertEqual((self.deletes, self.names), ([f"id-{self.NAME}"], ["a", "b", "c", "d"]))

    def test_a_whole_listing_without_the_resource_says_it_is_gone(self):
        for names in ((), ("a", "b", "c", "d")):
            for change in (lambda page, answer: answer, self.no_totals):
                self.others(*names)
                self.change = change
                self.assertEqual(self.cf.ids_named("queue", self.NAME), [])
                self.assertTrue(self.torn_down("hyperdrive", name=self.NAME))

    def test_a_listing_that_may_hide_a_row_causes_no_second_create_and_no_deletion_record(self):
        first = [{"id": "id-a", "queue_id": "id-a", "name": "a", "queue_name": "a"},
                 {"id": "id-b", "queue_id": "id-b", "name": "b", "queue_name": "b"}]

        def info(**says):
            return lambda page, answer: {**answer, "result_info": {**answer["result_info"], **says}}
        for case, change in {
            "every page is the first one, no totals": lambda page, answer: {"result": first},
            "every page is the first one": lambda page, answer: {**answer, "result": first},
            "an answer for another page": info(page=1),
            "a total below the rows shown": info(total_count=1),
            "a total never reached": info(total_count=9),
            "a total that changes": lambda page, answer: info(total_count=9 - page)(page, answer),
            "a total reached before the last page": lambda page, answer: info(
                total_count=2, total_pages=3)(page, answer),
            "rows after the last page": info(total_pages=1),
            "an empty page before the last one, no total": lambda page, answer: {
                "result": first if page == 1 else [], "result_info": {"total_pages": 3}},
            "no rows and no totals": lambda page, answer: {"success": True, "result": None},
            "rows without an id": lambda page, answer: {"result": [{"name": "a", "queue_name": "a"}]},
            "an id that is no text": lambda page, answer: {"result": [{"id": [], "queue_id": []}]},
            "a row that is no object": lambda page, answer: {"result": ["a"]},
            "a page that is no number": info(page=[1]),
            "a total that is no number": info(total_count="5"),
            "a last page that is no number": info(total_pages="3"),
        }.items():
            for kind in self.KINDS:
                with self.subTest(case, kind=kind):
                    self.others("a", "b", "c", "d")
                    self.change = change
                    with self.assertRaises(dr_drill.DrillError):
                        self.lost_create(kind)
                    self.assertFalse(self.torn_down(kind, name=self.NAME))
                    self.assertEqual((self.creates, self.deletes), (1, []))

    def test_a_role_is_dropped_from_a_later_page_and_never_on_a_guess(self):
        self.others("a", "b", "c", "d", self.ROLE)
        self.assertTrue(self.torn_down("role", branch="drill-1", name=self.ROLE))
        self.assertEqual(self.names, ["a", "b", "c", "d"])
        for case, change in {
            "no word on a next page": lambda page, answer: {"data": answer["data"]},
            "a next page that is this one": lambda page, answer: {**answer, "next_page": page},
            "every page is the first one": lambda page, answer: {
                "data": [{"id": "id-a", "name": "a"}], "next_page": None if page == 3 else page + 1},
            "a last page before the total": lambda page, answer: {**answer, "next_page": None, "total_count": 5},
            "an answer that is not an object": lambda page, answer: None,
        }.items():
            with self.subTest(case):
                self.others("a", "b", "c", "d", self.ROLE)
                self.change = change
                self.assertFalse(self.torn_down("role", branch="drill-1", name=self.ROLE))
                self.assertEqual(self.deletes, [])

    def test_one_answer_is_not_taken_for_a_listing(self):
        for read in (lambda: self.cf.call("GET", "queues?page=1"),
                     lambda: self.ps.call("GET", "branches/main/roles?page=1")):
            with self.assertRaisesRegex(dr_drill.DrillError, "read it with"):
                read()


class BackupTest(unittest.TestCase):
    def test_only_automatic_backups_are_restore_points(self):
        policy = {"id": "pol", "name": "Production daily"}
        ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        ps.answer = lambda method, path: {"data": [
            {"id": "manual", "state": "success", "completed_at": "2026-12-03T15:30:00Z",
             "started_at": "2026-12-03T15:29:00Z", "backup_policy": None},
            {"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
             "started_at": "2026-12-03T12:59:00Z", "backup_policy": policy},
            {"id": "older", "state": "success", "completed_at": "2026-12-03T01:00:00Z",
             "started_at": "2026-12-03T00:59:00Z", "backup_policy": policy}], "next_page": None}
        self.assertEqual(ps.latest_backup("main")["id"], "auto")
        ps.answer = lambda method, path: {"data": [{"id": "manual", "state": "success",
                                                    "backup_policy": None}], "next_page": None}
        with self.assertRaises(SystemExit):
            ps.latest_backup("main")
        pages = {"1": {"data": [{"id": "manual", "state": "success", "backup_policy": None}],
                       "next_page": 2},
                 "2": {"data": [{"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
                                 "started_at": "2026-12-03T12:59:00Z", "backup_policy": policy}],
                       "next_page": None}}
        ps.answer = lambda method, path: pages[path.rsplit("page=", 1)[1]]
        self.assertEqual(ps.latest_backup("main")["id"], "auto")

    def test_a_backup_without_an_id_policy_id_or_start_is_never_a_restore_point(self):
        good = {"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
                "started_at": "2026-12-03T12:59:00.123+00:00",
                "backup_policy": {"id": "pol"}}
        self.assertTrue(dr_drill.usable_backup(good))
        for bad in ({**good, "id": None}, {**good, "id": ""}, {**good, "backup_policy": {"name": "p"}},
                    {**good, "backup_policy": True}, {**good, "started_at": None},
                    {**good, "deleted_at": "x"}, {**good, "state": "running"},
                    {**good, "started_at": "x"}, {**good, "completed_at": None},
                    {**good, "started_at": "2026-12-03T12:59:00"},
                    {**good, "started_at": "2026-12-03T13:00:01Z"},
                    {**good, "started_at": "2999-01-01T00:00:00Z", "completed_at": "2999-01-01T00:01:00Z"}):
            self.assertFalse(dr_drill.usable_backup(bad))
        ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        ps.answer = lambda method, path: {"data": [{**good, "id": ""}], "next_page": None}
        with self.assertRaises(SystemExit):
            ps.latest_backup("main")
        for none in (None, ""):
            with self.assertRaises(SystemExit):
                dr_drill.restore_branch(None, None, None, None, "drill-x", none, "main")


class LatestBackupTest(unittest.TestCase):
    """A drill restores the automatic backup that completed last, on whichever page it is, or none."""

    def setUp(self):
        patcher = patch.object(dr_drill, "https", self.https)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        self.ps.org, self.ps.db, self.ps.auth = "org", "db", "id:token"

    @staticmethod
    def backup(name, done, start="00:00:00Z", **fields):
        return {"id": name, "state": "success", "started_at": f"2026-12-03T{start}",
                "completed_at": f"2026-12-03T{done}", "backup_policy": {"id": "pol"}, **fields}

    def https(self, host, method, url, headers, body=None):
        path, _, query = url.partition("?")
        self.assertEqual((host, method, path.rpartition("/branches/")[2]), (dr_drill.PS_API, "GET", "main/backups"))
        asked = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", query)}
        page, size = asked["page"], min(asked["per_page"], self.most)
        self.reads.append(page)
        total, pages = len(self.rows), max(1, -(-len(self.rows) // size))
        answer = self.change(page, {
            "data": self.rows[size * (page - 1):size * page], "current_page": page, "total_count": total,
            "total_pages": pages, "next_page": page + 1 if page < pages else None})
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, tuple) else (200, json.dumps(answer).encode(), {})

    def latest(self, *rows, most=2, change=lambda page, answer: answer):
        """The id chosen when the API lists these backups in this order, `most` on a page."""
        self.rows, self.most, self.change, self.reads = rows, most, change, []
        return self.ps.latest_backup("main")["id"]

    def test_the_last_completion_wins_in_every_order_of_the_listing(self):
        rows = [self.backup("old", "01:00:00Z"), self.backup("mid", "07:00:00Z"), self.backup("new", "13:00:00Z"),
                self.backup("manual", "15:00:00Z", backup_policy=None),
                self.backup("running", "15:00:00Z", state="running", completed_at=None)]
        for order in itertools.permutations(rows):
            with self.subTest([row["id"] for row in order]):
                self.assertEqual(self.latest(*order), "new")
        full = [self.backup(f"old{i:02}", f"01:{i:02}:00Z") for i in range(25)]
        self.assertEqual(self.latest(*full, self.backup("new", "13:00:00Z"), most=100), "new")
        self.assertEqual(self.reads, [1, 2])

    def test_a_later_backup_that_is_no_restore_point_never_wins(self):
        for case, fields in {
            "manual": {"backup_policy": None},
            "pending": {"state": "pending", "started_at": None, "completed_at": None},
            "running": {"state": "running", "completed_at": None},
            "failed": {"state": "failed"},
            "canceled": {"state": "canceled"},
            "ignored": {"state": "ignored"},
            "deleted": {"deleted_at": "2026-12-03T16:00:00Z"},
        }.items():
            other = self.backup("other", "15:00:00Z", **fields)
            old, new = self.backup("old", "01:00:00Z"), self.backup("new", "13:00:00Z")
            with self.subTest(case):
                self.assertEqual(self.latest(other, old, new), "new")
                self.assertEqual(self.latest(old, new, other), "new")
                with self.assertRaisesRegex(dr_drill.DrillError, "^no successful automatic backup of main$"):
                    self.latest(other)

    def test_completions_are_compared_as_times_and_a_tie_never_follows_the_listing(self):
        # The first of each pair wins; its id is the lower one, except where the id decides.
        for case, first, second, ids in (
            ("a fraction", {"done": "13:00:00.500Z"}, {"done": "13:00:00Z"}, "ab"),
            ("an offset", {"done": "13:00:00Z"}, {"done": "14:30:00+02:00"}, "ab"),
            ("a longer run", {"done": "13:00:00Z", "start": "11:00:00Z"},
             {"done": "12:30:00Z", "start": "12:00:00Z"}, "ab"),
            ("a tie, later start", {"done": "13:00:00Z", "start": "12:59:00Z"}, {"done": "13:00:00Z"}, "ab"),
            ("a tie, two notations", {"done": "14:00:00+01:00", "start": "12:59:00Z"},
             {"done": "13:00:00.000Z"}, "ab"),
            ("a tie in all but the id", {"done": "13:00:00Z"}, {"done": "13:00:00Z"}, "ba"),
        ):
            for most in (1, 2):
                rows = [self.backup(ids[0], **first), self.backup(ids[1], **second)]
                with self.subTest(case, on_a_page=most):
                    self.assertEqual([self.latest(*rows, most=most), self.latest(*rows[::-1], most=most)],
                                     [ids[0]] * 2)

    def incomplete(self):
        """What can go wrong on page 2 of 3, when page 1 already showed a usable backup."""
        first = [self.backup("a", "01:00:00Z"), self.backup("b", "02:00:00Z")]
        return {case: lambda page, answer, bad=bad: bad(answer) if page == 2 else answer for case, bad in {
            "a server error": lambda answer: (500, b"{}", {}),
            "a refusal": lambda answer: (429, b"{}", {}),
            "no answer in time": lambda answer: TimeoutError("timed out"),
            "a closed connection": lambda answer: dr_drill.http.client.IncompleteRead(b"{"),
            "a cut answer": lambda answer: (200, json.dumps(answer).encode()[:-9], {}),
            "an empty answer": lambda answer: (200, b"", {}),
            "an answer of null": lambda answer: None,
            "no word on a next page": lambda answer: {k: v for k, v in answer.items() if k != "next_page"},
            "a next page that is this one": lambda answer: {**answer, "next_page": 2},
            "a next page that skips one": lambda answer: {**answer, "next_page": 4},
            "an end before the last page": lambda answer: {**answer, "next_page": None},
            "an end before the total": lambda answer: {**answer, "next_page": None, "total_pages": 2},
            "a total that changes": lambda answer: {**answer, "total_count": 5},
            "the first page again": lambda answer: {**answer, "data": first},
            "another page": lambda answer: {**answer, "current_page": 1},
            "no rows": lambda answer: {**answer, "data": None},
            "a row without an id": lambda answer: {**answer, "data": [{}, {}]},
        }.items()}

    def test_a_listing_not_read_to_its_end_names_no_backup(self):
        rows = [self.backup(name, f"0{i}:00:00Z") for i, name in enumerate("abcdef", 1)]
        self.assertEqual(self.latest(*rows), "f")
        for case, change in self.incomplete().items():
            with self.subTest(case):
                with self.assertRaisesRegex(dr_drill.DrillError, "newest automatic backup of main is not known"):
                    self.latest(*rows, change=change)
                self.assertEqual(self.reads, [1, 2])

    def test_an_answer_that_is_not_an_object_names_no_backup_on_any_page(self):
        old, new = self.backup("old", "01:00:00Z"), self.backup("new", "02:00:00Z")
        self.assertEqual(self.latest(old, new, most=1), "new")
        for at in (1, 2):
            for body in (None, [], [{"data": []}], "bad", "", 1, 0, True, False):
                with self.subTest(page=at, body=body):
                    with self.assertRaisesRegex(dr_drill.DrillError,
                                                f"main is not known.*page {at}: the answer is not an object$"):
                        self.latest(old, new, most=1, change=lambda page, answer: body if page == at else answer)
                    self.assertEqual(self.reads, list(range(1, at + 1)))

    def test_the_search_reads_up_to_the_page_limit_and_says_when_more_follow(self):
        rows = [self.backup(f"id{i:02}", f"01:{i:02}:00Z") for i in range(dr_drill.MAX_PAGES + 1)]
        within = list(range(1, dr_drill.MAX_PAGES + 1))
        self.assertEqual(self.latest(*rows[:-1], most=1), rows[-2]["id"])
        self.assertEqual(self.reads, within)
        with self.assertRaisesRegex(dr_drill.DrillError, "is not known.*more than 40 pages"):
            self.latest(*rows, most=1)
        self.assertEqual(self.reads, within)

    def test_no_branch_is_restored_when_the_newest_backup_is_not_known(self):
        self.rows, self.most, self.reads = [self.backup(name, "01:00:00Z") for name in "abcdef"], 2, []
        args = SimpleNamespace(production_branch="main", safety_bucket="s", cache_bucket="c", keep=False)
        for command, case in itertools.product((dr_drill.cmd_rehearse, dr_drill.cmd_drill),
                                               ("a server error", "an answer of null")):
            self.change = self.incomplete()[case]
            with self.subTest(command.__name__, case=case), tempfile.TemporaryDirectory() as work, \
                 patch.dict(os.environ, {"VELMORA_DRILL_PRODUCTION": "yes"}), \
                 patch.multiple(dr_drill, preflight=unittest.mock.DEFAULT, prepare=unittest.mock.DEFAULT,
                                start=unittest.mock.DEFAULT, restore_branch=unittest.mock.DEFAULT,
                                read_secret_file=unittest.mock.DEFAULT, teardown=unittest.mock.DEFAULT,
                                log=unittest.mock.DEFAULT) as fakes:
                state = dr_drill.State(work)
                state.fact(stamp="x")
                fakes["start"].return_value = (state, self.ps, None)
                with self.assertRaisesRegex(dr_drill.DrillError, "newest automatic backup of main is not known"):
                    command(args)
                fakes["restore_branch"].assert_not_called()
                fakes["teardown"].assert_called_once()
                self.assertNotIn("backup_point", json.dumps(state.data))


class ArgsTest(unittest.TestCase):
    def test_rehearsal_object_count_is_bounded(self):
        base = ["rehearse", "--work", "/nonexistent", "--planetscale-env", "x", "--release", "r",
                "--pg-app", "a", "--pg-migrate", "m", "--safety-bucket", "s", "--cache-bucket", "c"]
        for bad in ("1", "201"):
            with self.assertRaises(SystemExit), open(os.devnull, "w") as null:
                old, sys.stderr = sys.stderr, null
                try:
                    dr_drill.main(base + ["--objects", bad])
                finally:
                    sys.stderr = old

    def test_production_drill_requires_expected_digest(self):
        args = ["drill", "--work", "/nonexistent", "--planetscale-env", "p", "--release", "r",
                "--pg-app", "a", "--pg-migrate", "m", "--pg-ro", "ro", "--kek-file", "k",
                "--safety-bucket", "s", "--cache-bucket", "c"]
        stderr = StringIO()
        with patch.object(dr_drill, "cmd_drill") as command, redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as failure:
                dr_drill.main(args)
            command.assert_not_called()
        self.assertEqual(failure.exception.code, 2)
        self.assertIn("--expect-digest", stderr.getvalue())


class PreflightTest(unittest.TestCase):
    def test_missing_wrangler_stops_both_drill_modes_before_start(self):
        args = SimpleNamespace(safety_bucket="drill-safety", cache_bucket="drill-cache")
        with patch.dict(os.environ, {"VELMORA_DRILL_PRODUCTION": "yes"}), \
             patch.object(dr_drill.shutil, "which", return_value="/usr/bin/psql"), \
             patch.object(dr_drill, "WRANGLER", "/nonexistent/drill-wrangler"), \
             patch.object(dr_drill, "start") as start:
            for command in (dr_drill.cmd_rehearse, dr_drill.cmd_drill):
                with self.subTest(command=command.__name__), \
                     self.assertRaisesRegex(dr_drill.DrillError, "repo-local Wrangler"):
                    command(args)
            start.assert_not_called()

    def test_preflight_validates_archive_and_expected_digest_without_starting_run(self):
        with tempfile.TemporaryDirectory() as work, \
             patch.object(dr_drill.shutil, "which", return_value="/usr/bin/psql"), \
             patch.object(dr_drill, "start") as start, \
             patch.object(dr_drill, "log") as log:
            archive = Path(work)
            (archive / "entry.js").write_bytes(b"entry")
            wasm_name = "a" * 40 + "-index_bg.wasm"
            (archive / wasm_name).write_bytes(b"wasm")
            manifest = (f"{hashlib.sha256(b'wasm').hexdigest()}  {wasm_name}\n"
                        f"{hashlib.sha256(b'entry').hexdigest()}  entry.js\n")
            expected = hashlib.sha256(manifest.encode("ascii")).hexdigest()
            pinned = json.loads((WORKER / "package.json").read_text())["devDependencies"]["wrangler"]
            run = dr_drill.subprocess.run

            def local_run(argv, **kwargs):
                if argv[0] == str(dr_drill.WRANGLER):
                    return dr_drill.subprocess.CompletedProcess(argv, 0, stdout=pinned + "\n")
                return run(argv, **kwargs)

            args = ["preflight", "--release", work, "--expect-digest", expected]
            with patch.object(dr_drill.subprocess, "run", side_effect=local_run):
                dr_drill.main(args)
                log.assert_called_once_with("preflight_ok", wrangler=pinned, release_digest=expected)
                (archive / wasm_name).write_bytes(b"changed")
                with self.assertRaisesRegex(dr_drill.DrillError, "digest does not match"):
                    dr_drill.main(args)
                (archive / wasm_name).unlink()
                with self.assertRaisesRegex(dr_drill.DrillError, "two archived Worker modules"):
                    dr_drill.main(args)
            start.assert_not_called()


class ConfigTest(unittest.TestCase):
    def test_recovery_site_keeps_the_fence_and_switches_both_pools_together(self):
        site = recovery_stage.plan("20261215abcdef123456")
        site.update(account_id="a" * 32, subdomain="fixture", tenant_storage_limit_bytes=1024)
        src_w, src_r, rst_w, rst_r = (c * 32 for c in "1234")
        keys = list(site["pools"])
        site["pools"] = dict(zip(keys, (src_w, src_r, None, None)))
        with tempfile.TemporaryDirectory() as work:
            release = Path(work)
            wasm = "a" * 40 + "-index_bg.wasm"
            for name in (wasm, "entry.js"):
                (release / name).write_bytes(b"")
            empty = hashlib.sha256(b"").hexdigest()
            digest = hashlib.sha256(f"{empty}  {wasm}\n{empty}  entry.js\n".encode()).hexdigest()

            def render(**opts):
                return recovery_stage.render(site, release, digest, **opts)

            fenced = render()
            self.assertEqual(fenced["vars"]["MAINTENANCE"], "restore")
            self.assertEqual(fenced["vars"]["MGMT_ENTRY"], "off")
            self.assertEqual(fenced["queues"]["consumers"], [])
            for k in ("triggers", "routes", "services", "d1_databases", "analytics_engine_datasets"):
                self.assertNotIn(k, fenced)
            self.assertNotIn("NNTP_PROVIDERS", fenced["vars"])
            with self.assertRaises((ValueError, TypeError)):
                render(restored=True)
            site["pools"].update({keys[2]: rst_w, keys[3]: src_r})
            with self.assertRaises(ValueError):
                render(restored=True)
            site["pools"][keys[3]] = rst_r
            site["pools"] = dict(reversed(site["pools"].items()))
            restored = render(restored=True)
            self.assertEqual([p["id"] for p in restored.pop("hyperdrive")], [rst_w, rst_r])
            self.assertEqual([p["id"] for p in fenced.pop("hyperdrive")], [src_w, src_r])
            self.assertEqual(restored, fenced)
            for restore in (False, True):
                serving = render(phase="serve", restored=restore)
                self.assertNotIn("triggers", serving)
                self.assertNotIn("durable_objects", serving)
                self.assertEqual(serving["vars"]["MGMT_ENTRY"], "on")
                self.assertEqual(serving["vars"]["TENANT_QUOTAS"], "on")
                self.assertEqual(serving["vars"]["TENANT_STORAGE_LIMIT_BYTES"], "1024")
            (release / wasm).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest"):
                render(phase="serve")

    def test_shutdown_only_retries_owned_attachments_and_waits_for_drain(self):
        site = recovery_stage.plan("20261215abcdef123456")
        identity = dict(account_id="a" * 32, worker=site["worker"])
        site.update(identity)
        saved, live = {}, {}
        for i, name in enumerate(site["queues"]):
            queue, consumer = str(i) * 32, str(i + 4) * 32 if i < 3 else None
            saved[name] = dict(queue_id=queue, consumer_id=consumer)
            attached = [dict(type="worker", script=site["worker"], consumer_id=consumer)]
            live[name] = dict(queue_id=queue, consumers=attached if consumer else [], backlog=i, in_flight=0)
        observed = dict(identity, queues=live, clients_stopped=True, active_writes=0)

        def check():
            return recovery_stage.shutdown(site, dict(identity, queues=saved), observed)

        post, verify, aux, dlq = site["queues"]
        self.assertEqual(check()["detach"], list(saved.values())[:3])
        live[post]["consumers"] = []
        self.assertEqual(check()["detach"], [saved[verify], saved[aux]])
        for name, field, value in (
            (aux, "consumers", live[verify]["consumers"]),
            (dlq, "consumers", live[aux]["consumers"]),
            (post, "queue_id", "f" * 32),
            (verify, "backlog", None),
        ):
            previous = live[name][field]
            live[name][field] = value
            with self.assertRaises(ValueError):
                check()
            live[name][field] = previous
        live[verify]["consumers"] = live[aux]["consumers"] = []
        live[post]["in_flight"] = 1
        self.assertFalse(check()["drained"])
        live[post]["in_flight"] = 0
        observed["active_writes"] = 1
        self.assertFalse(check()["drained"])
        observed["active_writes"] = 0
        self.assertTrue(check()["drained"])
        self.assertEqual(check()["backlog"][dlq], 3)
        observed["clients_stopped"] = False
        with self.assertRaises(ValueError):
            check()

    def test_drill_worker_sends_nothing_out(self):
        config = dr_drill.drill_config("velmora-drill-x", "h.example", "/r", "hw", "hr",
                                       "safety", "cache", ["q1", "q2"], "restore", "3",
                                       "drill-12031936ab12cd34ef56")
        v = config["vars"]
        self.assertEqual(v["CATALOGUE_ID"], "drill-12031936ab12cd34ef56")
        self.assertEqual(v["MAINTENANCE"], "restore")
        self.assertEqual(v["CATALOG_BACKEND"], "pg")
        self.assertEqual(v["VELMORA_KEK_ACTIVE"], "3")
        self.assertNotIn("PERMITS", v)
        for flag in ("GC_MODE", "GC_ORPHANS", "INTENT_SWEEP"):
            self.assertEqual(v[flag], "off")
        self.assertIn("nntp.invalid", v["NNTP_PROVIDERS"])
        self.assertEqual({h["binding"]: h["id"] for h in config["hyperdrive"]},
                         {"CATALOG_PG_W": "hw", "CATALOG_PG_R": "hr"})
        for absent in ("triggers", "services", "durable_objects", "analytics_engine_datasets",
                       "d1_databases"):
            self.assertNotIn(absent, config)
        self.assertNotIn("consumers", config["queues"])


class Restored(inventory.World):
    """pg_inventory's synthetic writer, with extent ids in the replay's shape."""

    def name(self, prefix=""):
        return "x_" + secrets.token_hex(13) if prefix == "x_" else super().name(prefix)


STAMP = "k5r1"


@unittest.skipUnless(os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1",
                     "set VELMORA_TEST_PG_MIGRATE=1 and PG* for a disposable local cluster that serves nothing else")
class LedgerLinkTest(unittest.TestCase):
    """The replay evidence of #484, linked on a migrated catalogue holding
    pg_inventory's synthetic writes, against that writer's own ledger."""

    @classmethod
    def setUpClass(cls):
        host = os.environ.get("PGHOST", "")
        assert host in ("localhost", "127.0.0.1", "::1") or host.startswith("/"), "use a local database"
        for role in ("kofra_migrate", "kofra_app", "kofra_ro"):
            inventory.psql(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
                           f"THEN CREATE ROLE {role} LOGIN; END IF; END $$;")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        tmp = Path(tmp.name)
        cls.base = "k5r_" + secrets.token_hex(6)
        inventory.psql(f"CREATE DATABASE {cls.base}")
        cls.addClassCleanup(inventory.psql, f"DROP DATABASE IF EXISTS {cls.base} WITH (FORCE)")
        roles = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-v", "schema=public",
                                "-f", str(WORKER / "pg" / "roles.sql")], capture_output=True, text=True,
                               env=inventory.libpq_env(PGDATABASE=cls.base))
        assert roles.returncode == 0, roles.stderr
        env = tmp / "kofra_migrate.env"
        env.write_text(f"PGHOST={host}\nPGPORT={os.environ.get('PGPORT', '5432')}\nPGDATABASE={cls.base}\n"
                       "PGSCHEMA=public\nPGUSER=kofra_migrate\n")
        env.chmod(0o600)
        for args in (["--to", "0001"], []):
            run = subprocess.run(["bash", str(WORKER / "ops" / "pg-migrate.sh"), str(env), *args],
                                 capture_output=True, text=True)
            assert run.returncode == 0, run.stderr
        with unittest.mock.patch.object(inventory, "World", Restored):
            w, inflight = inventory.scenario(), inventory.World()
        # Format 2 beside format 1: a bridge-written object in a third account, and a
        # format-1 copy of it that shares its pieces.
        committed, uncommitted = inventory.segmented()
        w.segmented(committed)
        cls.segmented = committed["record"]["generation"]["id"]
        w.keys["segmented"] = committed["record"]["generation"]["key"]
        w.copy(committed["record"]["bucket"]["name"], "segmented", "segmented-copy")
        cls.pieces = list(w.extents)
        # A format-2 write of a fourth account in flight at the cutoff: its records are
        # stored, its catalogue rows (pending_segmented_sql) were never committed.
        inflight.segmented(uncommitted)
        w.records.update(inflight.records)
        w.segments.update(inflight.segments)
        w.names |= inflight.names
        w.now = max(w.now, inflight.now)
        cls.pending_segmented, cls.pending_segmented_pieces = uncommitted["record"]["generation"]["id"], [
            *inflight.extents]
        cls.pending_segmented_sql = "\n".join(inflight.sql)
        cls.pending_owner = uncommitted["record"]["bucket"]["owner"]
        # A write in flight at the cutoff: its record is stored, its commit never ran.
        alpha = w.handles["alpha"]
        at = w.tick()
        cls.pending = w.generation_id(at)
        cls.pending_piece = "x_" + secrets.token_hex(13)
        w.record(alpha, w.key("inflight"), cls.pending, 9, at,
                 [{**next(iter(w.extents.values())), "id": cls.pending_piece, "seq": 0, "plain_offset": 0,
                   "plain_size": 9, "created_at": at}])
        cls.pending_sql = "\n".join([
            w.generation_row(alpha, w.key("inflight"), cls.pending, 9, 1, at),
            inventory.insert("extents", id=cls.pending_piece, bucket_id=w.buckets[alpha][0],
                             generation_id=cls.pending, state="committed", seq=0, plain_offset=0, plain_size=9,
                             cipher_size=73, media_header=bytes(48), wrapped_file_key=bytes(73),
                             plain_md5=bytes(16), plain_sha256=bytes(32), cipher_sha256=bytes(32),
                             safety_state="held", hot_safety_bytes=73, created_at=at)])
        cls.owner_sql(cls.base, "\n".join(w.sql) + f"""
            INSERT INTO rollback_stamp (id, counter, catalogue_id) VALUES (1, 0, 'drill-{STAMP}')
              ON CONFLICT (id) DO UPDATE SET catalogue_id = EXCLUDED.catalogue_id;
            INSERT INTO restore_state (id, state, since_ms, started_at) VALUES (1, 'complete', 0, 0)
              ON CONFLICT (id) DO UPDATE SET state = 'complete';""")
        cls.world = w
        cls.ledger, cls.records = tmp / "ledger.jsonl", tmp / "records.jsonl"
        cls.ledger.write_text("\n".join(w.ledger_lines()) + "\n")
        cls.records.write_text("\n".join(w.record_lines()) + "\n")
        # The writer's own truth, not its ledger as link_ledger reads it: per piece,
        # every version it confirmed using it, with that version's state and owner.
        versions = {i[3]: (a["state"], i[0]) for (k, i), a in w.facts.items() if k == "version"}
        cls.want = {}
        for (k, i), a in w.facts.items():
            if k == "placement":
                cls.want.setdefault(a["piece"], set()).add((i[0], *versions[i[0]]))
        cls.sizes = {i[3]: a["size"] for (k, i), a in w.facts.items() if k == "version"}

    @staticmethod
    def owner_sql(db, sql):
        return inventory.psql(sql, PGDATABASE=db, PGUSER="kofra_migrate")

    def setUp(self):
        self.db = "k5r_" + secrets.token_hex(6)
        inventory.psql(f"CREATE DATABASE {self.db} TEMPLATE {self.base}")
        self.addCleanup(inventory.psql, f"DROP DATABASE IF EXISTS {self.db} WITH (FORCE)")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        (self.work / "admin.token").write_text("t\n")
        dr_drill.State(self.work).fact(stamp=STAMP)
        self.pg = {"PGHOST": os.environ["PGHOST"], "PGPORT": os.environ.get("PGPORT", "5432"),
                   "PGUSER": "kofra_migrate", "PGDATABASE": self.db}
        self.logs = []
        for name, value in (("log", lambda event, **f: self.logs.append(json.dumps({"event": event, **f}))),
                            ("LINK_BATCH", 3)):
            patcher = unittest.mock.patch.object(dr_drill, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def sql(self, text):
        return self.owner_sql(self.db, text)

    def replay_to_end(self, held=None, total_extra=0, stop_at_call=None, link=True):
        """Pass one, from the restore point, lists `held` four ids a call
        (as JSON over the wire); pass two, from 0, finds nothing."""
        held = self.pieces if held is None else held
        calls = [held[i:i + 4] for i in range(0, len(held), 4)]
        first = [report(held_checked=len(ids), held_missing_total=len(ids) + (total_extra if n == 0 else 0),
                        held_missing=ids, next=cursor(phase="held", after=str(n)) if n < len(calls) - 1 else None)
                 for n, ids in enumerate(calls)]
        answers = iter(json.loads(json.dumps(a)) for a in [*first, report(next=None)])
        real = dr_drill.replay
        log = dr_drill.log

        def stop(event, **fields):
            log(event, **fields)
            if event == "replay_call" and fields["call"] == stop_at_call:
                raise KeyboardInterrupt

        def replay(*args, **kwargs):
            return real(*args, step=lambda *a: (200, next(answers), 0), **kwargs)
        with unittest.mock.patch.object(dr_drill, "replay", replay), \
                unittest.mock.patch.object(dr_drill, "log", stop):
            dr_drill.replay_to_end(dr_drill.State(self.work), "h", 5, pg=self.pg if link else None)

    def link(self, fail_at=None, how=KeyboardInterrupt):
        """Links, recording the ids each lookup sent; lookup `fail_at` raises."""
        sent, real = [], dr_drill.psql

        def psql(pg, sql, check=True):
            if len(sent) + 1 == fail_at:
                raise how
            sent.append(re.findall(r"x_[0-9a-f]{26}", sql.split("FROM extents")[1].split(";")[0]))
            return real(pg, sql, check=check)
        with unittest.mock.patch.object(dr_drill, "psql", psql):
            dr_drill.link_pieces(dr_drill.State(self.work), self.pg)
        return sent

    def verdict(self):
        return link_ledger.run(self.work, self.ledger, self.records)

    def summary(self):
        return dr_drill.State(self.work).data["facts"]["replay_links"]

    def assert_private(self, verdict):
        """Evidence names no bucket, object key or access key; the log, the
        state and the verdict name nothing at all."""
        names = (self.world.names - {self.pending, self.pending_segmented} - set(self.sizes) - set(self.want)
                 - set(self.pending_segmented_pieces))
        owners = {i[0] for (k, i) in self.world.facts if k == "bucket"} | {self.pending_owner}
        evidence = (self.work / "replay-evidence.jsonl").read_text()
        self.assertFalse({n for n in names - owners if n in evidence})
        public = "\n".join([*self.logs, (self.work / "state.json").read_text(), json.dumps(verdict)])
        self.assertFalse({n for n in [*self.world.names, *self.pieces, self.pending_piece,
                                      *self.pending_segmented_pieces] if n in public})

    def affected(self, pieces):
        """The confirmed versions that use any of `pieces`, and their bytes, from the writer's truth."""
        versions = {v[0] for p in pieces for v in self.want[p]}
        return {"versions": len(versions), "bytes": sum(self.sizes[v] for v in versions)}

    def assert_links_once(self, pieces=None):
        catalogue = f"drill-{STAMP}"
        links = dr_drill.Evidence(self.work).links
        for piece in pieces or self.pieces:
            got = links[(catalogue, piece)]
            self.assertEqual({tuple(v) for v in got}, self.want[piece])
            self.assertEqual(len(got), len(self.want[piece]))
            # Every link names a version of the piece's own account.
            owner = {i[0] for (k, i) in self.world.facts if k == "piece" and i[2] == piece}
            self.assertEqual({v[2] for v in got}, owner)
        _, answers = link_ledger.latest_pass(self.work / "replay-evidence.jsonl", catalogue)
        self.assertEqual(set(answers.values()), {1})

    def test_interrupted_replay_and_linking_resume_to_each_version_once(self):
        with self.assertRaises(KeyboardInterrupt):
            self.replay_to_end(stop_at_call=2)
        self.assertEqual(self.verdict()["result"], "unknown")
        with self.assertRaises(KeyboardInterrupt):
            self.replay_to_end(link=False)
            self.link(fail_at=3)
        verdict = self.verdict()
        self.assertEqual((verdict["result"], set(verdict["findings"])), ("unknown", {"unlinked"}))
        self.assertIsNone(verdict["linked_versions"])
        self.assertEqual(verdict["affected"], {"versions": None, "bytes": None})
        sent = self.link()
        self.assertEqual(sorted(p for batch in sent for p in batch), sorted(self.pieces[6:]))
        verdict = self.verdict()
        self.assertEqual(verdict, {"result": "confirmed", "pieces": len(self.pieces),
                                   "linked_versions": sum(map(len, self.want.values())), "findings": {},
                                   "affected": self.affected(self.pieces)})
        self.assertGreater(max(map(len, self.want.values())), 1)  # a shared piece links every version
        self.assertEqual(self.summary(), {"linked": len(self.pieces), "unresolved": {}})
        self.assert_links_once()
        self.assert_private(verdict)
        # A second link run sends nothing and changes nothing.
        self.assertEqual(self.link(), [])
        self.assertEqual(self.verdict(), verdict)

    def test_a_clean_last_pass_cannot_hide_missing_piece_evidence(self):
        self.replay_to_end(held=[])
        self.assertEqual(self.verdict(), {"result": "confirmed", "findings": {}, "pieces": 0,
                                         "linked_versions": 0, "affected": {"versions": 0, "bytes": 0}})
        self.replay_to_end()
        full = self.verdict()
        self.assertEqual((full["result"], full["pieces"]), ("confirmed", len(self.pieces)))
        self.assertGreater(full["pieces"], 0)

        path = self.work / "replay-evidence.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines() if line]
        # Only the last pass survives. Its clean exit says nothing about earlier findings.
        last = max(row["pass"] for row in rows if "since_ms" in row)
        path.write_text("\n".join(json.dumps(row) for row in rows if row.get("pass") == last))
        self.assertEqual(self.verdict(), {"result": "unknown", "findings": {"incomplete_evidence": 1},
                                         "pieces": None, "linked_versions": None,
                                         "affected": {"versions": None, "bytes": None}})

    def test_a_pending_record_is_neither_a_missing_version_nor_a_pass(self):
        self.replay_to_end(held=[*self.pieces, self.pending_piece])
        verdict = self.verdict()
        self.assertEqual((verdict["result"], verdict["findings"]), ("unknown", {"pending": 1}))
        # Replay published it: the link names a version no ledger confirmed.
        self.sql(self.pending_sql)
        self.replay_to_end(held=[*self.pieces, self.pending_piece])
        verdict = self.verdict()
        self.assertEqual((verdict["result"], verdict["findings"]), ("unknown", {"pending": 1}))
        self.assert_private(verdict)
        # Its record holds another write's id: nothing stored says this version was ever written.
        records = copy.deepcopy(self.world.records)
        name = next(n for n, r in records.items() if r.get("generation", {}).get("id") == self.pending)
        records[name]["generation"]["id"] = self.world.generation_id(self.world.now + 1)
        path = self.work / "renamed-records.jsonl"
        path.write_text("\n".join(self.world.record_lines(records)) + "\n")
        verdict = link_ledger.run(self.work, self.ledger, path)
        self.assertEqual((verdict["result"], verdict["findings"]), ("wrong", {
            "unknown_piece": 1, "unexpected_version": 1, "record_mismatch": 1}))
        self.assert_private(verdict)

    def test_no_false_pass(self):
        alpha_doc = next(i for (k, i), a in self.world.facts.items()
                         if k == "version" and a["state"] == "live" and not a["current"])
        shared = next(p for p, v in self.want.items() if len(v) > 1)
        other = next(i for (k, i) in self.world.facts if k == "piece" and i[0] != alpha_doc[0])[2]
        alpha_bucket = self.world.buckets[alpha_doc[1]][0]
        cases = {
            "truncated replay list": (dict(total_extra=1), None, "truncated"),
            "restored catalogue lost a version": (
                {}, f"DELETE FROM generation_extents WHERE extent_id = '{shared}' AND generation_id = "
                    f"(SELECT max(generation_id) FROM generation_extents WHERE extent_id = '{shared}');",
                "missing_version"),
            "restored catalogue holds a stale state": (
                {}, f"UPDATE generations SET state = 'superseded' WHERE id = '{alpha_doc[3]}';", "stale_state"),
            "a version of another account": (
                {}, f"""INSERT INTO generations (id, bucket_id, key, state, size, etag, content_json, user_meta_json,
                        extent_count, created_at, versioned) VALUES ('g_{'0' * 29}', '{alpha_bucket}', 'k', 'live',
                        0, 'e', '{{}}', '{{}}', 1, 1, 0);
                    INSERT INTO generation_extents (generation_id, seq, extent_id, plain_offset)
                        VALUES ('g_{'0' * 29}', 0, '{other}', 0);""", "foreign_account"),
        }
        for case, (replay, change, finding) in cases.items():
            with self.subTest(case):
                self.setUp()
                if change:
                    self.sql(change)
                self.replay_to_end(**replay)
                verdict = self.verdict()
                self.assertNotEqual(verdict["result"], "confirmed")
                self.assertIn(finding, verdict["findings"])
                self.assert_private(verdict)
                if finding in ("missing_version", "stale_state"):
                    # The draft's own summary looks clean: only the ledger catches it.
                    self.assertEqual(self.summary()["unresolved"], {})

    def test_stale_mappings_never_pass(self):
        self.replay_to_end()
        self.assertEqual(self.verdict()["result"], "confirmed")
        with self.subTest("a newer pass without its links"):
            dr_drill.replay(dr_drill.State(self.work), "h", self.work / "admin.token", 0,
                            step=lambda *a: (200, report(next=None), 0))
            self.assertIn("unlinked", self.verdict()["findings"])
        with self.subTest("evidence of another catalogue"):
            dr_drill.State(self.work).fact(stamp="k5r2")
            verdict = self.verdict()
            self.assertEqual(verdict["findings"].get("stale_mapping"), len(self.pieces))
            self.assertNotEqual(verdict["result"], "confirmed")

    def test_failed_or_cut_off_writes_never_pass_and_resume_once(self):
        self.replay_to_end(link=False)
        real = dr_drill.Evidence.write

        def refuse(evidence, entry):
            if "linked" in entry and entry["linked"].keys() & set(self.pieces[3:6]):
                raise OSError("disk full")
            return real(evidence, entry)
        with unittest.mock.patch.object(dr_drill.Evidence, "write", refuse):
            self.link()
        self.assertEqual(self.summary()["unresolved"].get("unwritten"), len(self.pieces) - 3)
        self.assertEqual(set(self.verdict()["findings"]), {"unlinked"})

        def cut(evidence, entry):
            # A stop mid-write: half the line reaches the disk.
            data = b"\n" + json.dumps(entry, sort_keys=True).encode()
            with open(evidence.path, "ab") as out:
                out.write(data[:len(data) // 2])
            raise KeyboardInterrupt
        with unittest.mock.patch.object(dr_drill.Evidence, "write", cut), self.assertRaises(KeyboardInterrupt):
            self.link()
        self.assertEqual(set(self.verdict()["findings"]), {"unlinked"})
        with self.subTest("a failed replay write"):
            def no_end(evidence, entry):
                if "exit" in entry:
                    raise OSError("disk full")
                return real(evidence, entry)
            with unittest.mock.patch.object(dr_drill.Evidence, "write", no_end):
                self.assertEqual(dr_drill.replay(dr_drill.State(self.work), "h", self.work / "admin.token", 0,
                                                 step=lambda *a: (200, report(next=None), 0))[0], 1)
            self.assertIn("replay_unfinished", self.verdict()["findings"])
        self.replay_to_end(held=[], link=False)
        sent = self.link()
        self.assertEqual(sorted(p for b in sent for p in b), sorted(self.pieces))
        self.assertEqual(self.verdict()["result"], "confirmed")
        self.assert_links_once()

    def test_only_a_replay_the_drill_and_its_evidence_both_finished_passes(self):
        self.replay_to_end()
        evidence = self.work / "replay-evidence.jsonl"
        text = evidence.read_text()
        lines = text.split("\n")
        end = max(i for i, line in enumerate(lines) if '"exit"' in line)

        def ending(value):
            return "\n".join([*lines[:end], json.dumps({**json.loads(lines[end]), "exit": value}), *lines[end + 1:]])
        cut = "\n".join([*lines[:end], *lines[end + 1:]])
        unset = object()
        cases = {
            "control: the drill and its evidence both record exit 0": (0, text, {}),
            **{f"the drill records exit {v!r}": (v, text, {"drill_unfinished": 1})
               for v in (1, 2, 3, None, True, False, 0.0, "0")},
            "the drill records no exit": (unset, text, {"drill_unfinished": 1}),
            **{f"the evidence records exit {v!r}": (0, ending(v), {"replay_unfinished": 1})
               for v in (1, None, False, 0.0)},
            "the evidence pass has no end line": (0, cut, {"replay_unfinished": 1}),
            "neither finished": (1, cut, {"drill_unfinished": 1, "replay_unfinished": 1}),
        }
        for case, (code, written, findings) in cases.items():
            with self.subTest(case):
                state = dr_drill.State(self.work)
                if code is unset:
                    del state.data["facts"]["replay_exit"]
                    state.save()
                else:
                    state.fact(replay_exit=code)
                evidence.write_text(written)
                verdict = self.verdict()
                self.assertEqual((verdict["result"], verdict["findings"]),
                                 ("unknown" if findings else "confirmed", findings))

    def test_losses_and_pending_links_count_each_version(self):
        shared = next(p for p, v in self.want.items() if len(v) > 1)
        alpha = self.world.buckets[self.world.handles["alpha"]][1]
        stray = next(p for p in self.pieces if p != shared and {v[2] for v in self.want[p]} == {alpha})
        lose = f"DELETE FROM generation_extents WHERE extent_id = '{shared}';"
        cases = {
            "a shared piece's placements lost": (lose, [], "wrong", {"missing_version": len(self.want[shared])}),
            "a shared piece lost with its extent row": (
                f"{lose} DELETE FROM articles WHERE extent_id = '{shared}'; DELETE FROM extents WHERE id = '{shared}';",
                [], "wrong", {"missing_version": len(self.want[shared])}),
            "control: a pending version linked from the piece its record names": (
                self.pending_sql, [self.pending_piece], "unknown", {"pending": 1}),
            # The same account's piece: only the record's own pieces tell the link is wrong.
            "a piece linked to a pending version whose record names another piece": (
                f"{self.pending_sql} INSERT INTO generation_extents (generation_id, seq, extent_id, plain_offset) "
                f"VALUES ('{self.pending}', 99, '{stray}', 0);",
                [self.pending_piece], "wrong", {"pending": 1, "unexpected_version": 1}),
        }
        for case, (sql, held, result, findings) in cases.items():
            with self.subTest(case):
                self.setUp()
                self.sql(sql)
                self.replay_to_end(held=[*self.pieces, *held])
                verdict = self.verdict()
                self.assertEqual((verdict["result"], verdict["findings"]), (result, findings))
                self.assert_private(verdict)

    def test_unreadable_input_is_refused_without_naming_it(self):
        self.replay_to_end()
        bad = self.work / "bad.jsonl"
        bad.write_bytes(b"\xff\xfe not UTF-8\n")
        evidence = self.work / "replay-evidence.jsonl"
        state = (self.work / "state.json").read_text()
        cases = {
            "control: readable inputs": (self.ledger, self.records, None, 0),
            "the ledger is missing": (self.work / "absent.jsonl", self.records, None, 1),
            "the records listing is missing": (self.ledger, self.work / "absent.jsonl", None, 1),
            "the ledger is a directory": (self.work, self.records, None, 1),
            "the records listing is not UTF-8": (self.ledger, bad, None, 1),
            "the drill state is not JSON": (self.ledger, self.records, lambda: (self.work / "state.json").write_text("{"),
                                            1),
            "the evidence is open to others": (self.ledger, self.records, lambda: evidence.chmod(0o644), 1),
            # Valid JSON of the wrong shape, holding a value the refusal must not repeat.
            "the drill state is a list": (self.ledger, self.records,
                                          lambda: (self.work / "state.json").write_text('["synthetic-private-value"]'), 1),
            "an evidence line is null": (self.ledger, self.records, lambda: add_line("null"), 1),
            "a pass starts without its number": (self.ledger, self.records, lambda: add_line(
                '{"since_ms": 0, "catalogue": "synthetic-private-value"}'), 2),
        }
        lines = evidence.read_bytes()

        def add_line(text):
            with open(evidence, "a") as out:
                out.write("\n" + text)
        for case, (ledger, records, damage, code) in cases.items():
            with self.subTest(case):
                (self.work / "state.json").write_text(state)
                evidence.write_bytes(lines)
                evidence.chmod(0o600)
                if damage:
                    damage()
                out = StringIO()
                argv = ["link_ledger.py", "--work", str(self.work), "--ledger", str(ledger), "--records", str(records)]
                with unittest.mock.patch.object(sys, "argv", argv), redirect_stdout(out):
                    try:
                        got = link_ledger.main()
                    except (Exception, SystemExit) as e:  # noqa: BLE001 (DrillError is a SystemExit)
                        self.fail(f"{type(e).__name__} escaped instead of a refusal")
                self.assertEqual(got, code)
                report = json.loads(out.getvalue())
                if code == 2:
                    self.assertEqual(report, {"result": "unknown", "pieces": None, "linked_versions": None,
                                              "findings": {"replay_unfinished": 1, "unlinked": len(self.pieces)},
                                              "affected": {"versions": None, "bytes": None}})
                else:
                    self.assertEqual(report["result"], "refused" if code else "confirmed")
                self.assertNotIn(str(self.work), out.getvalue())
                self.assertNotIn("synthetic-private-value", out.getvalue())

    def test_a_link_written_twice_is_caught(self):
        self.replay_to_end()
        lines = (self.work / "replay-evidence.jsonl").read_text().split("\n")
        with open(self.work / "replay-evidence.jsonl", "a") as out:
            out.write("\n" + next(x for x in lines if '"linked"' in x))
        verdict = self.verdict()
        self.assertEqual((verdict["result"], set(verdict["findings"])), ("wrong", {"linked_twice"}))

    def test_incomplete_ledger_or_listing_is_refused(self):
        self.replay_to_end()
        for path in (self.ledger, self.records):
            with self.subTest(path.name):
                text = path.read_text()
                self.addCleanup(path.write_text, text)
                path.write_text("\n".join(text.split("\n")[:-2]) + "\n")
                with self.assertRaises(link_ledger.Failure) as raised:
                    self.verdict()
                self.assertFalse({n for n in self.world.names if n in str(raised.exception)})
                path.write_text(text)
        # A ledger that confirms one generation id twice, the counts adding up. Repeated as it is, the
        # row would confirm a link; with another state or key it would read as a wrong link.
        text = self.ledger.read_text()
        rows = text.split("\n")[:-1]
        version = next(r for r in map(json.loads, rows[1:-1]) if r["kind"] == "version")
        end = json.loads(rows[-1])["end"]
        for case, twin in {"the same row": version,
                           "another state": {**version, "attrs": {**version["attrs"], "state": "superseded"}},
                           "another key": {**version, "id": [*version["id"][:2], "zq-other", version["id"][3]]}}.items():
            with self.subTest(f"one generation id twice: {case}"):
                self.ledger.write_text("\n".join([*rows[:-1], json.dumps(twin),
                                                  json.dumps({"end": {**end, "version": end["version"] + 1}})]) + "\n")
                with self.assertRaises(link_ledger.Failure) as raised:
                    self.verdict()
                self.assertFalse({n for n in self.world.names if n in str(raised.exception)})
        self.ledger.write_text(text)
        lines = self.records.read_text().split("\n")
        segment = next(n for n, line in enumerate(lines) if '"sealed"' in line)
        header = json.loads(lines[0])
        header["cutoff_ms"] -= 1
        for case, cut in {"a segment cut, its count row kept": lines[:segment] + lines[segment + 1:],
                          "a listing older than the ledger": [json.dumps(header), *lines[1:]]}.items():
            with self.subTest(case):
                self.records.write_text("\n".join(cut))
                with self.assertRaises(link_ledger.Failure) as raised:
                    self.verdict()
                self.assertFalse({n for n in self.world.names if n in str(raised.exception)})
        with self.subTest("an old listing, without plans or revocations"):
            self.records.write_text("\n".join(inventory.old_listing([x for x in lines if x])))
            verdict = self.verdict()
            self.assertEqual((verdict["result"], verdict["findings"]),
                             ("unknown", {"listing_lacks.plan": 1, "listing_lacks.revocation": 1}))
            self.assertEqual(verdict["collect_again"]["missing"], {
                k: inventory.pg_inventory.COLLECT_AGAIN[k] for k in ("plan", "revocation")})
        self.records.write_text("\n".join(lines))

    def test_each_linked_version_has_its_own_record(self):
        """The listing beside the evidence, one change per case. A missing piece's
        version restores from its record: one absent, or of another bucket, never passes."""
        w = self.world
        alpha, beta = w.handles["alpha"], w.handles["beta"]
        a, b = w.buckets[alpha][1], w.buckets[beta][1]
        gid = next(i[3] for (k, i), f in w.facts.items()
                   if k == "version" and i[1:3] == (beta, w.keys["doc"]) and f["current"])
        name = w.roots[b] + gid
        self.replay_to_end()

        def pending(bucket, root):
            # An uncommitted copy whose record names the piece of beta's doc.
            def change(records):
                g = w.generation_id(w.now)
                records[root + g] = {**records[name], "bucket": w.bucket_records[bucket],
                                     "generation": {**records[name]["generation"], "id": g}}
            return change

        def moved(bucket):
            def change(records):
                records[w.roots[a] + gid] = {**records.pop(name), "bucket": bucket}
            return change

        def lost(records):
            del records[name]

        cases = {
            "control: the listing as written": (None, "confirmed", {}),
            "control: a pending record of the first account claims the second's piece": (
                pending(alpha, w.roots[a]), "unknown", {"ambiguous_owner": 1}),
            # The bridge stores every account's records under one layout: a flat name proves no owner.
            "L1 a pending record of the second account under a flat name": (pending(beta, "m/"), "confirmed", {}),
            "L1 a pending record of the second account in the first's directory": (
                pending(beta, f"m/x/{a}/"), "wrong", {"record_mismatch": 1}),
            "a mismatched directory cannot supply a second owner": (
                pending(alpha, f"m/x/{b}/"), "wrong", {"record_mismatch": 1}),
            "the right version names another piece": (
                lambda r: r[name]["extents"][0].update(id="x_" + "0" * 26), "wrong", {"record_mismatch": 1}),
            "L2 the linked version's record names another bucket": (
                moved(w.bucket_records[alpha]), "wrong", {"record_mismatch": 1}),
            # Written while the bucket was the first account's; it may have moved since.
            "L2 the linked version's record names another owner of its bucket": (
                moved({**w.bucket_records[beta], "owner": a}), "unknown", {"owner_unconfirmed": 1}),
            "L3 the linked version's record is absent": (lost, "wrong", {"record_missing": 1}),
        }
        for case, (change, result, findings) in cases.items():
            with self.subTest(case):
                records = copy.deepcopy(w.records)
                if change:
                    change(records)
                path = self.work / "records.jsonl"
                path.write_text("\n".join(w.record_lines(records)) + "\n")
                verdict = link_ledger.run(self.work, self.ledger, path)
                self.assertEqual((verdict["result"], verdict["findings"]), (result, findings))
                self.assert_private(verdict)

    def test_affected_versions_and_bytes_across_formats(self):
        """Three missing pieces: one of a retained version, one a format-1 copy
        shares, and one a format-1 copy shares with a format-2 version."""
        w = self.world
        alpha, doc = w.handles["alpha"], w.keys["doc"]
        retained, current = sorted(i[3] for (k, i) in w.facts if k == "version" and i[1:3] == (alpha, doc))
        piece = {i[0]: a["piece"] for (k, i), a in w.facts.items() if k == "placement" and i[1] == 0}
        held = [piece[retained], piece[current], piece[self.segmented]]
        self.replay_to_end(held=held)
        verdict = self.verdict()
        size = inventory.segmented()[0]["record"]["generation"]["size"]
        self.assertEqual(verdict, {"result": "confirmed", "pieces": 3, "linked_versions": 5, "findings": {},
                                   "affected": {"versions": 5, "bytes": 10 + 10 + 10 + 2 * size}})
        self.assertEqual(verdict["affected"], self.affected(held))
        self.assert_links_once(held)
        self.assert_private(verdict)

    def test_a_pending_segmented_record_stays_pending_in_its_own_account(self):
        held = [*self.pieces, *self.pending_segmented_pieces]
        self.replay_to_end(held=held)
        verdict = self.verdict()
        self.assertEqual((verdict["result"], verdict["findings"]), ("unknown", {"pending": 5}))
        # Replay published it: each piece links to a version no ledger confirmed.
        self.sql(self.pending_segmented_sql)
        self.replay_to_end(held=held)
        verdict = self.verdict()
        self.assertEqual((verdict["result"], verdict["findings"]), ("unknown", {"pending": 5}))
        self.assertEqual(verdict["affected"], self.affected(self.pieces))
        self.assert_private(verdict)
        with self.subTest("a piece of another account linked to it"):
            self.sql(f"INSERT INTO generation_extents (generation_id, seq, extent_id, plain_offset) "
                     f"VALUES ('{self.pending_segmented}', 99, '{self.pieces[0]}', 0);")
            self.replay_to_end(held=held)
            verdict = self.verdict()
            self.assertEqual(verdict["result"], "wrong")
            self.assertEqual(verdict["findings"].get("foreign_account"), 1)

    def test_damaged_records_are_neither_a_pass_nor_a_wrong_link(self):
        """A format-2 record whose segment fails its head is damaged evidence,
        committed or not: what it would show about a piece is not known."""
        def corrupt(s, name, other):
            sealed = bytearray(base64.b64decode(s[name]["sealed"]))
            sealed[-1] ^= 1
            s[name]["sealed"] = base64.b64encode(bytes(sealed)).decode()

        faults = {
            "missing": lambda s, name, other: s.pop(name),
            "truncated": lambda s, name, other: s[name]["record"]["extents"].pop(),
            "mismatched": lambda s, name, other: s.update({name: json.loads(json.dumps(s[other]))}),
            "bad digest": corrupt,
        }

        def verdict(record, other, fault):
            segments = json.loads(json.dumps(self.world.segments))
            faults[fault](segments, record["segments"][1]["name"], other["segments"][1]["name"])
            path = self.work / "damaged-records.jsonl"
            path.write_text("\n".join(self.world.record_lines(segments=segments)) + "\n")
            return link_ledger.run(self.work, self.ledger, path)

        committed, uncommitted = inventory.segmented()
        self.replay_to_end()
        # A readable segment still has to name each linked piece.
        segments = copy.deepcopy(self.world.segments)
        extents = segments[committed["segments"][0]["name"]]["record"]["extents"]
        extents[-1]["id"] = "x_" + "0" * 26
        path = self.work / "other-piece.jsonl"
        path.write_text("\n".join(self.world.record_lines(segments=segments)) + "\n")
        changed = link_ledger.run(self.work, self.ledger, path)
        self.assertEqual((changed["result"], changed["findings"]), ("wrong", {"record_mismatch": 1}))
        for fault in faults:
            with self.subTest("committed", fault=fault):
                found = verdict(committed, uncommitted, fault)
                self.assertEqual((found["result"], found["findings"]), ("damaged", {"damaged_record": 1}))
                self.assert_private(found)
        self.replay_to_end(held=[*self.pieces, *self.pending_segmented_pieces])
        for fault in faults:
            with self.subTest("uncommitted", fault=fault):
                found = verdict(uncommitted, committed, fault)
                self.assertEqual((found["result"], found["findings"]),
                                 ("damaged", {"damaged_record": 1, "unattributed_piece": 5}))
                self.assert_private(found)
        with self.subTest("links intact evidence shows wrong, beside the damaged record"):
            self.sql(self.pending_segmented_sql)
            self.sql(f"""INSERT INTO generation_extents (generation_id, seq, extent_id, plain_offset) VALUES
                ('{self.pending_segmented}', 99, '{self.pieces[0]}', 0),
                ('{self.segmented}', 99, '{self.pending_segmented_pieces[0]}', 0);""")
            self.replay_to_end(held=[*self.pieces, *self.pending_segmented_pieces])
            found = verdict(uncommitted, committed, "missing")
            self.assertEqual(found["result"], "wrong")
            self.assertEqual({k: found["findings"].get(k) for k in ("foreign_account", "unexpected_version",
                                                                    "damaged_record", "unattributed_piece")},
                             {"foreign_account": 1, "unexpected_version": 1, "damaged_record": 1,
                              "unattributed_piece": 5})
            self.assert_private(found)

    def test_a_piece_with_two_candidate_owners_stays_unknown(self):
        """The in-flight write's piece, also named by a pending record of another account:
        whether or not the restore holds the piece, and whichever record the listing
        holds first, nothing settles whose it is. The owners are synthetic."""
        w = self.world
        mine = next(n for n in w.records if n.endswith(self.pending))

        def claimed(at):
            gid = w.generation_id(at)
            claim = copy.deepcopy(w.records[mine])
            claim["bucket"], claim["generation"] = w.bucket_records[w.handles["beta"]], {**claim["generation"], "id": gid}
            # A flat name, as the bridge writes it: it names no account, and ids sort by time.
            return gid, {**w.records, "m/" + gid: claim}
        minted = inventory.pg_inventory.minted_ms(self.pending)
        orders = {"the other account's record first": (claimed(minted - 1), 0),
                  "its own account's record first": (claimed(w.now + 1000), 1)}
        for restored in (False, True):
            if restored:
                self.sql(self.pending_sql)
            self.replay_to_end(held=[*self.pieces, self.pending_piece])
            for order, ((gid, records), first) in orders.items():
                with self.subTest(order, restored=restored):
                    path = self.work / "claimed.jsonl"
                    path.write_text("\n".join(w.record_lines(records)) + "\n")
                    listed = [g for g in inventory.pg_inventory.read_records(path)[0]["generation"]
                              if g in (gid, self.pending)]
                    self.assertEqual(listed, [[gid, self.pending], [self.pending, gid]][first])
                    found = link_ledger.run(self.work, self.ledger, path)
                    self.assertEqual((found["result"], found["findings"]),
                                     ("unknown", {"ambiguous_owner": 1, "pending": 1}))
                    self.assert_private(found)

    def test_a_ledger_that_maps_no_owner_for_a_piece_is_refused(self):
        self.replay_to_end()
        lines = self.ledger.read_text().split("\n")
        n = next(i for i, line in enumerate(lines) if line.startswith('{"kind": "piece"'))
        end = json.loads(lines[-2])
        end["end"]["piece"] -= 1
        path = self.work / "unmapped.jsonl"
        path.write_text("\n".join([*lines[:n], *lines[n + 1:-2], json.dumps(end)]) + "\n")
        with self.assertRaises(link_ledger.Failure) as raised:
            link_ledger.run(self.work, path, self.records)
        self.assertIn("owner", str(raised.exception))
        self.assertFalse({n for n in self.world.names if n in str(raised.exception)})


if __name__ == "__main__":
    unittest.main()
