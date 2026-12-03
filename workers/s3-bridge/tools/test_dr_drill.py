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

    def test_generation_floor_orders_with_minted_ids(self):
        ms = 1_764_787_200_123
        floor = dr_drill.generation_floor(ms)
        self.assertTrue(f"g_{ms - 1:013x}ffffffffffffffff" < floor <= f"g_{ms:013x}0000000000000000")

    def test_every_catalogue_table_is_classified(self):
        tables = set()
        for sql in sorted((WORKER / "pg").glob("0*.sql")):
            tables |= set(re.findall(r"CREATE (?:UNLOGGED )?TABLE (?:IF NOT EXISTS )?([a-z_]+)",
                                     sql.read_text()))
        classified = set(dr_drill.DATA_TABLES) | set(dr_drill.KEPT_TABLES)
        self.assertEqual(sorted(tables - classified), [],
                         "a new catalogue table: add it to DATA_TABLES or KEPT_TABLES")
        self.assertFalse(set(dr_drill.DATA_TABLES) & set(dr_drill.KEPT_TABLES))


class ConfigTest(unittest.TestCase):
    def test_drill_worker_sends_nothing_out(self):
        config = dr_drill.drill_config("velmora-drill-x", "h.example", "/r", "hw", "hr",
                                       "safety", "cache", ["q1", "q2"], "restore", "3")
        v = config["vars"]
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
