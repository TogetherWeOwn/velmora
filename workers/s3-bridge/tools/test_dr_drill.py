#!/usr/bin/env python3
"""Offline checks of ops/dr_drill.py: its guards and the drill Worker config.
No credential, no network."""

import base64
import hashlib
import hmac
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

WORKER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKER / "ops"))
import dr_drill  # noqa: E402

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
        with self.assertRaises(SystemExit):  # no routing suffix
            dr_drill.branch_pg({"PGUSER": "kofra_app"}, DRILL, PROD)
        # A drill branch's own file can log in on a branch restored from it.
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
        with self.assertRaises(SystemExit):  # same name, another branch
            ps.branch_delete("drill-x", expected_id="otherbranch1")
        ps.protected = set()
        with self.assertRaises(SystemExit):  # production not looked up yet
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
            state.add("hyperdrive", name="velmora-drill-1-src-w")  # no id recorded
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
            cf.ids_named = lambda kind, name: ["q1"]  # it was created after all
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


class ReplayTest(unittest.TestCase):
    def run_replay(self, answers):
        with tempfile.TemporaryDirectory() as work:
            state = dr_drill.State(work)
            (Path(work) / "admin.token").write_text("t\n")
            before = set(os.listdir(work))
            calls = iter(answers)
            result = dr_drill.replay(state, "h", Path(work) / "admin.token", 5,
                                     step=lambda token, host, body: next(calls))
            # Nothing but the state (counts only) is written.
            self.assertEqual(set(os.listdir(work)) - before, {"state.json"} - before)
            self.assertNotIn("secret-key", (Path(work) / "state.json").read_text())
            return result

    def test_sums_and_exit_status_follow_the_script(self):
        item = {"bucket": "b", "key": "secret-key"}
        page = {"extents": 2, "held_checked": 1, "unreadable": [item], "next": {"phase": "x"}}
        last = {"extents": 3, "unreadable": [item], "held_missing_total": 0, "next": None}
        code, counts, lists = self.run_replay([(200, page, 0), (200, last, 0)])
        self.assertEqual((counts["extents"], counts["held_checked"]), (5, 1))
        self.assertEqual(lists["unreadable"], 1)  # unique, as in the script
        self.assertEqual(code, 2)
        clean = {"extents": 1, "next": None}
        self.assertEqual(self.run_replay([(200, clean, 0)])[0], 0)
        self.assertEqual(self.run_replay([(200, clean, 1)])[0], 3)  # a call was sent again
        self.assertEqual(self.run_replay([(409, {"unfinished_since_ms": 1}, 0)])[0], 1)
        held = {"held_missing_total": 2, "held_missing": [item, item], "next": None}
        code, counts, lists = self.run_replay([(200, held, 0)])
        self.assertEqual((code, lists["held_missing"]), (2, 2))

    def test_a_call_with_no_answer_or_a_5xx_is_sent_again(self):
        real = dr_drill.post_with_deadline
        try:
            answers = iter([(503, b"{}"), (200, b'{"next":null}')])
            dr_drill.post_with_deadline = lambda *a, **k: next(answers)
            status, answer, resent = dr_drill.replay_step("t", "h", {}, pause=lambda s: None)
            self.assertEqual((status, answer, resent), (200, {"next": None}, 1))
            # An edge 404 is an answer: not sent again, as in the script.
            answers = iter([(404, b"<html>"), (200, b'{"next":null}')])
            status, answer, resent = dr_drill.replay_step("t", "h", {}, pause=lambda s: None)
            self.assertEqual((status, resent), (404, 0))
        finally:
            dr_drill.post_with_deadline = real

    def test_a_foreign_answer_is_refused_without_its_content(self):
        for bad in ({"next": None, "extents": "secret-key"}, {"next": None, "unreadable": "secret-key"},
                    {"next": "secret-key"}, {"next": None, "extents": True}, {"next": None, "extents": -1}):
            self.assertFalse(dr_drill.well_formed(bad))
            self.assertEqual(self.run_replay([(200, bad, 0)])[0], 1)  # and no content in state
        page = {"extents": 1, "next": {"phase": "secret-key/with.dots"}}
        last = {"extents": 1, "next": None}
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

    def test_a_cut_off_answer_or_a_stuck_cursor_is_never_clean(self):
        self.assertEqual(self.run_replay([(200, {}, 0)])[0], 1)  # no `next`: not a whole report
        page = {"extents": 1, "next": {"phase": "x", "after": 1}}
        self.assertEqual(self.run_replay([(200, page, 0), (200, page, 0)])[0], 1)


class BackupTest(unittest.TestCase):
    def test_only_automatic_backups_are_restore_points(self):
        ps = dr_drill.PlanetScale.__new__(dr_drill.PlanetScale)
        ps.call = lambda method, path: {"data": [
            {"id": "manual", "state": "success", "completed_at": "2026-12-03T15:30:00Z",
             "backup_policy": None},
            {"id": "auto", "state": "success", "completed_at": "2026-12-03T13:00:00Z",
             "backup_policy": {"name": "Production daily"}},
            {"id": "older", "state": "success", "completed_at": "2026-12-03T01:00:00Z",
             "backup_policy": {"name": "Production daily"}}]}
        self.assertEqual(ps.latest_backup("main")["id"], "auto")
        ps.call = lambda method, path: {"data": [{"id": "manual", "state": "success",
                                                  "backup_policy": None}]}
        with self.assertRaises(SystemExit):
            ps.latest_backup("main")
        # A first page of manual backups only: the next page is read.
        pages = {"1": {"data": [{"id": "manual", "state": "success", "backup_policy": None}],
                       "next_page": 2},
                 "2": {"data": [{"id": "auto", "state": "success", "completed_at": "x",
                                 "backup_policy": {"name": "Production daily"}}], "next_page": None}}
        ps.call = lambda method, path: pages[path.rsplit("page=", 1)[1]]
        self.assertEqual(ps.latest_backup("main")["id"], "auto")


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


class ConfigTest(unittest.TestCase):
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
        # No cron, no consumer, no self binding, no metrics, no Durable Object.
        for absent in ("triggers", "services", "durable_objects", "analytics_engine_datasets",
                       "d1_databases"):
            self.assertNotIn(absent, config)
        self.assertNotIn("consumers", config["queues"])


if __name__ == "__main__":
    unittest.main()
