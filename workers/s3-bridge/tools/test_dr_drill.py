#!/usr/bin/env python3
"""Offline checks of ops/dr_drill.py: its guards and the drill Worker config.
No credential, no network."""

import base64
from contextlib import redirect_stderr
import hashlib
import hmac
from io import StringIO
import json
import os
from pathlib import Path
import re
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

WORKER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKER / "ops"))
import dr_drill  # noqa: E402
import recovery_stage  # noqa: E402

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


class BackupTest(unittest.TestCase):
    def test_only_automatic_backups_are_restore_points(self):
        policy = {"id": "pol", "name": "Production daily"}
        ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        ps.call = lambda method, path: {"data": [
            {"id": "manual", "state": "success", "completed_at": "2026-12-03T15:30:00Z",
             "started_at": "2026-12-03T15:29:00Z", "backup_policy": None},
            {"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
             "started_at": "2026-12-03T12:59:00Z", "backup_policy": policy},
            {"id": "older", "state": "success", "completed_at": "2026-12-03T01:00:00Z",
             "started_at": "2026-12-03T00:59:00Z", "backup_policy": policy}]}
        self.assertEqual(ps.latest_backup("main")["id"], "auto")
        ps.call = lambda method, path: {"data": [{"id": "manual", "state": "success",
                                                  "backup_policy": None}]}
        with self.assertRaises(SystemExit):
            ps.latest_backup("main")
        pages = {"1": {"data": [{"id": "manual", "state": "success", "backup_policy": None}],
                       "next_page": 2},
                 "2": {"data": [{"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
                                 "started_at": "2026-12-03T12:59:00Z", "backup_policy": policy}],
                       "next_page": None}}
        ps.call = lambda method, path: pages[path.rsplit("page=", 1)[1]]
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
        ps.call = lambda method, path: {"data": [{**good, "id": ""}]}
        with self.assertRaises(SystemExit):
            ps.latest_backup("main")
        for none in (None, ""):
            with self.assertRaises(SystemExit):
                dr_drill.restore_branch(None, None, None, None, "drill-x", none, "main")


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


if __name__ == "__main__":
    unittest.main()
