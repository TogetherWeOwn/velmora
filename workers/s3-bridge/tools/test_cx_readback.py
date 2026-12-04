#!/usr/bin/env python3
"""Offline checks of ops/cx_readback.py. No credential, no network."""

from datetime import date
from pathlib import Path
import sys
import unittest

WORKER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKER / "ops"))
import cx_readback as cx  # noqa: E402


def point(method, colo, ms, w=10):
    return {"method": method, "colo": colo, "ms": ms, "w": w}


class FakeAe:
    """Answers each query by which kind of point it reads."""

    def __init__(self, lat, status, body, cold):
        self.lat, self.status, self.body, self.cold = lat, status, body, cold
        self.sql = []

    def __call__(self, tok, acct, sql):
        self.sql.append(sql)
        if "index1 = 'cold'" in sql:
            return [{"runs": self.cold}]
        if "get.body.v1" in sql:
            return self.body
        if "GROUP BY status" in sql:
            return self.status
        return self.lat


def runtime(_tok, _q, _v):
    return {"viewer": {"accounts": [{"workersInvocationsAdaptive": [
        {"dimensions": {"status": "success"}, "sum": {"requests": 90, "errors": 0}},
        {"dimensions": {"status": "scriptThrewException"}, "sum": {"requests": 2, "errors": 2}}]}]}}


class QuantileTest(unittest.TestCase):
    def test_weighted(self):
        pts = [(10, 1), (20, 1), (30, 1), (40, 1)]
        self.assertEqual(cx.quantile(pts, 0.5), 20)
        self.assertEqual(cx.quantile(pts, 0.95), 40)
        self.assertEqual(cx.quantile([(5, 10), (500, 1)], 0.95), 500)
        self.assertEqual(cx.quantile([(5, 100), (500, 1)], 0.95), 5)
        self.assertIsNone(cx.quantile([], 0.5))

    def test_trim_drops_the_slow_end(self):
        pts = [(10, 10), (900, 10)]
        self.assertEqual(cx.quantile(pts, 0.95), 900)
        self.assertEqual(cx.quantile(pts, 0.95, trim=10), 10)
        # A partial trim keeps the rest of a point's weight.
        self.assertEqual(cx.quantile(pts, 0.95, trim=5), 900)
        self.assertIsNone(cx.quantile(pts, 0.5, trim=50))


class ReportTest(unittest.TestCase):
    def report(self, lat, status, cold=0, body=(), mgmt=None):
        ae = FakeAe(lat, status, list(body), cold)
        rep = cx.collect("t", "a", date(2026, 12, 3), date(2026, 12, 3), sql=ae, graphql=runtime, mgmt=mgmt)
        return rep, ae

    def test_targets_and_window(self):
        lat = [point("GET", "IAD", 20)] * 18 + [point("GET", "IAD", 50)] * 2 + [point("GET", "AMS", 900, 30),
                                                  point("HEAD", "IAD", 9)]
        status = [{"status": 200, "requests": 99990}, {"status": 500, "requests": 5}, {"status": 503, "requests": 5}]
        rep, ae = self.report(lat, status, body=[{"hour": "h", "bytes": 3600 * cx.MIB}])
        self.assertIn("timestamp >= toDateTime('2026-12-03 00:00:00')", ae.sql[0])
        self.assertIn("timestamp < toDateTime('2026-12-04 00:00:00')", ae.sql[0])
        enam = rep["latency"]["GET"]["enam"]
        self.assertEqual((enam["points"], enam["requests"], enam["p95_ms"]), (20, 200, 50))
        self.assertEqual(rep["latency"]["GET"]["all"]["p95_ms"], 900)
        self.assertNotIn("AMS", [c for c in rep["latency"]["GET"]["by_colo"] if c in cx.ENAM])
        self.assertEqual(rep["latency"]["HEAD"]["all"]["p50_ms"], 9)
        self.assertEqual(rep["errors"]["non503_5xx"], 5)
        self.assertEqual(rep["errors"]["5xx_by_status"], {"500": 5, "503": 5})
        self.assertAlmostEqual(rep["errors"]["non503_5xx_rate"], 5e-5)
        self.assertEqual(rep["verdict"], {"warm_get_p95_ms_enam": "PASS", "non503_5xx_rate": "PASS",
                                          "rate_503": "PASS"})
        self.assertAlmostEqual(rep["throughput"]["peak_hour_mib_s"], 1.0)
        self.assertAlmostEqual(rep["throughput"]["avg_mib_s"], 1 / 24)
        self.assertEqual(rep["runtime"]["not_success"], {"scriptThrewException": 2})
        self.assertIsNone(rep["tenants"])
        text = cx.markdown(rep)
        self.assertIn("not measured", text)
        self.assertIn("IAD 20 20 50 (ENAM)", text)

    def test_cold_runs_make_the_warm_range(self):
        lat = [point("GET", "EWR", 30)] * 9 + [point("GET", "EWR", 800)]
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=10)
        enam = rep["latency"]["GET"]["enam"]
        self.assertEqual((enam["warm_p95_lower_ms"], enam["p95_ms"]), (30, 800))
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=0)
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "FAIL")

    def test_no_traffic_is_no_data(self):
        rep, _ = self.report([], [])
        self.assertEqual(rep["verdict"], {"warm_get_p95_ms_enam": "NO DATA", "non503_5xx_rate": "NO DATA",
                                          "rate_503": "NO DATA"})
        cx.markdown(rep)

    def test_503_rate(self):
        rep, _ = self.report([], [{"status": 200, "requests": 998}, {"status": 503, "requests": 2}])
        self.assertEqual(rep["verdict"]["rate_503"], "FAIL")
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "PASS")

    def test_tenants_read_only_and_masked(self):
        calls = []

        def fake_get(base, tok, path):
            calls.append(path)
            return {"items": [{"day": "2026-12-02", "status": "final", "downloaded_bytes": 1},
                              {"day": "2026-12-03", "status": "open", "downloaded_bytes": 86400 * cx.MIB,
                               "requests_approx": 7}]}

        real, cx.mgmt_get = cx.mgmt_get, fake_get
        try:
            rep, _ = self.report([], [], mgmt=("https://m.invalid", "tok", ["t_0123456789abcdef"]))
        finally:
            cx.mgmt_get = real
        self.assertEqual(calls, ["/v1/tenants/t_0123456789abcdef/usage/days?after_day=2026-12-02&limit=1"])
        t = rep["tenants"]["…cdef"]
        self.assertEqual((t["days"], t["final"], t["requests_approx"]), (1, False, 7))
        self.assertAlmostEqual(t["avg_mib_s"], 1.0)
        self.assertNotIn("t_0123456789abcdef", cx.markdown(rep))

    def test_queries_are_reads(self):
        _, ae = self.report([], [])
        for q in ae.sql:
            self.assertTrue(q.startswith("SELECT "), q)
            self.assertIn(f"FROM {cx.DATASET} ", q)

    def test_refuses_an_open_day(self):
        with self.assertRaises(SystemExit):
            cx.main(["--day", "2999-01-01"])


if __name__ == "__main__":
    unittest.main()
