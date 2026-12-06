#!/usr/bin/env python3
"""Offline checks of ops/cx_readback.py. No credential, no network."""

from datetime import date
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

WORKER = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKER / "ops"))
import cx_readback as cx  # noqa: E402


def point(method, colo, ms, w=10, tier="", out=1000):
    return {"method": method, "colo": colo, "ms": ms, "w": w, "tier": tier, "bytes_out": out}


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


def runtime(_tok, _q, _v, groups=None):
    if groups is None:
        groups = [("success", 200, 99990), ("success", 0, 50), ("scriptThrewException", 206, 2)]
    return {"viewer": {"accounts": [{"workersInvocationsAdaptive": [
        {"dimensions": {"status": st, "httpResponseStatus": code}, "sum": {"requests": n}}
        for st, code, n in groups]}]}}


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

    def test_trim_from_the_fast_end(self):
        pts = [(40, 95), (150, 5)]
        self.assertEqual(cx.quantile(pts, 0.95), 40)
        # Five fast GETs were cold: the warm p95 can be 150.
        self.assertEqual(cx.quantile(pts, 0.95, trim=5, low=True), 150)
        self.assertEqual(cx.quantile(pts, 0.95, trim=5), 40)


class TenantReportTest(unittest.TestCase):
    def test_tenant_rate_counts_covered_idle_days_and_late_bytes(self):
        counts = {"first_full_day": 9, "days": [
            {"day": 10, "downloaded_bytes": str(86400 * cx.MIB), "late_downloaded_bytes": "1"},
        ]}
        report = cx.summarize_tenant(counts, 8, 10)
        self.assertEqual(report["bytes"], 86400 * cx.MIB + 1)
        self.assertEqual(report["covered_days"], 2)
        self.assertAlmostEqual(report["avg_mib_s"], 0.5)
        idle = cx.summarize_tenant({"first_full_day": 9, "days": []}, 9, 10)
        self.assertEqual(idle["avg_mib_s"], 0)
        unknown = cx.summarize_tenant({"first_full_day": None, "days": []}, 9, 10)
        self.assertIsNone(unknown["avg_mib_s"])

    def test_tenant_readback_rejects_rows_outside_coverage_and_duplicates(self):
        row = {"day": 9, "downloaded_bytes": "1", "late_downloaded_bytes": "0"}
        with self.assertRaises(ValueError):
            cx.summarize_tenant({"first_full_day": 10, "days": [row]}, 9, 10)
        with self.assertRaises(ValueError):
            cx.summarize_tenant({"first_full_day": 9, "days": [row, row]}, 9, 10)

    def test_tenant_https_request_refuses_to_follow_a_redirect(self):
        with mock.patch.object(cx.http.client, "HTTPSConnection") as https:
            conn = https.return_value
            conn.getresponse.return_value.status = 302
            with self.assertRaises(RuntimeError):
                cx.tenant_downloads("https://example.test", "a" * 32, "t_0000000000000001", 1, 2)
            self.assertEqual(conn.request.call_count, 1)
            self.assertEqual(conn.request.call_args.args,
                             ("GET", "/_admin/usage/tenant-downloads?tenant=t_0000000000000001&first=1&last=2"))
            conn.close.assert_called_once()


class ReportTest(unittest.TestCase):
    def report(self, lat, status, cold=0, body=(), groups=None):
        ae = FakeAe(lat, status, list(body), cold)
        rep = cx.collect("t", "a", date(2026, 12, 3), date(2026, 12, 3), sql=ae,
                         graphql=lambda t, q, v: runtime(t, q, v, groups))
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
        self.assertEqual(rep["verdict"], {"warm_get_p95_ms_enam": "PASS", "small_get_p95_ms_noncold": "NO TIER DATA",
                                          "non503_5xx_rate": "PASS", "rate_503": "PASS"})
        self.assertAlmostEqual(rep["throughput"]["peak_hour_mib_s"], 1.0)
        self.assertAlmostEqual(rep["throughput"]["avg_mib_s"], 1 / 24)
        self.assertEqual(rep["runtime"]["not_success"], {"scriptThrewException": 2})
        self.assertEqual(rep["runtime"]["http_requests"], 99992)
        self.assertAlmostEqual(rep["runtime"]["non503_5xx_rate"], 0.0)
        cold_q = next(q for q in ae.sql if "'cold'" in q)
        self.assertIn("timestamp < toDateTime('2026-12-04 06:00:00')", cold_q)
        self.assertIn("timestamp >= toDateTime('2026-12-02 18:00:00')", cold_q)
        status_q = next(q for q in ae.sql if "GROUP BY status" in q)
        self.assertIn("blob6 NOT LIKE 'grant:%'", status_q)
        self.assertIsNone(rep["tenants"])
        text = cx.markdown(rep)
        self.assertIn("not measured", text)
        self.assertIn("IAD 20 20 50 (ENAM)", text)

    def test_cold_runs_make_the_warm_range(self):
        lat = [point("GET", "EWR", 30)] * 9 + [point("GET", "EWR", 800)]
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=1)
        enam = rep["latency"]["GET"]["enam"]
        self.assertEqual((enam["warm_p95_low_ms"], enam["warm_p95_high_ms"], enam["p95_ms"]), (30, 800, 800))
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=0)
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "FAIL")

    def test_a_sampled_cold_get_cannot_fail(self):
        # One cold run behind a point of weight 10: every warm GET took 40 ms.
        lat = [point("GET", "IAD", 40)] * 9 + [point("GET", "IAD", 800)]
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=1)
        self.assertEqual(rep["latency"]["GET"]["enam"]["warm_p95_low_ms"], 40)
        self.assertNotEqual(rep["verdict"]["warm_get_p95_ms_enam"], "FAIL")

    def test_fast_cold_gets_cannot_pass(self):
        lat = [point("GET", "IAD", 40, 1)] * 95 + [point("GET", "IAD", 150, 1)] * 5
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=5)
        self.assertEqual(rep["latency"]["GET"]["enam"]["p95_ms"], 40)
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")

    def test_everything_cold_is_inconclusive(self):
        lat = [point("GET", "IAD", 900)] * 3
        rep, _ = self.report(lat, [{"status": 200, "requests": 30}], cold=100)
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")
        cx.markdown(rep)

    def test_tiered_points_give_a_warm_p95_without_cold_runs_in_it(self):
        # A cold GET is its own tier: the 4 slow ones do not count, whatever the cold runs say.
        lat = ([point("GET", "EWR", 30, tier="cache")] * 30 + [point("GET", "EWR", 50, tier="safety")] * 10
               + [point("GET", "EWR", 900, tier="cold")] * 4 + [point("GET", "AMS", 600, tier="list")] * 2)
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=40)
        t = rep["tiers"]
        self.assertGreaterEqual(t["coverage"], 0.99)
        self.assertEqual((t["warm_enam"]["points"], t["warm_enam"]["p95_ms"]), (40, 50))
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "PASS")
        self.assertEqual(t["small_noncold"]["points"], 42)
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "PASS")
        slow = t["by_tier"]
        self.assertEqual(slow["cold"]["small"]["slow_share"], 1.0)
        self.assertAlmostEqual(slow["cold"]["small"]["share_of_slow"] + slow["list"]["small"]["share_of_slow"], 1.0)
        self.assertGreater(slow["cold"]["small"]["share_of_slow"], slow["list"]["small"]["share_of_slow"])
        text = cx.markdown(rep)
        self.assertIn("cache+safety tiers only", text)
        self.assertIn("  cold 4 900 900 100.0%", text)

    def test_a_slow_warm_tier_fails_and_a_slow_list_fails_the_small_get_target(self):
        lat = [point("GET", "EWR", 100, tier="cache")] * 25
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}])
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "FAIL")
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "PASS")
        lat = [point("GET", "EWR", 40, tier="cache")] * 20 + [point("GET", "AMS", 700, tier="list")] * 20
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}])
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "PASS")
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "FAIL")

    def test_large_responses_do_not_count_as_small(self):
        lat = [point("GET", "EWR", 40, tier="cache")] * 25 + [point("GET", "AMS", 3000, tier="safety", out=8 * cx.MIB)] * 25
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}])
        self.assertEqual(rep["tiers"]["small_noncold"]["points"], 25)
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "PASS")

    def test_few_tiered_points_are_inconclusive(self):
        rep, _ = self.report([point("GET", "EWR", 30, tier="cache")] * 3, [{"status": 200, "requests": 100}])
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "INCONCLUSIVE")

    def test_mostly_untiered_points_keep_the_cold_run_range(self):
        # A window that spans the release: 20% of the weight has a tier, so the range is used.
        lat = [point("GET", "EWR", 30)] * 9 + [point("GET", "EWR", 800)] + [point("GET", "EWR", 30, tier="cache")] * 2
        rep, _ = self.report(lat, [{"status": 200, "requests": 100}], cold=1)
        self.assertLess(rep["tiers"]["coverage"], cx.MIN_TIER_COVERAGE)
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "INCONCLUSIVE")
        self.assertEqual(rep["verdict"]["small_get_p95_ms_noncold"], "NO TIER DATA")
        self.assertIn("serving tier recorded on", cx.markdown(rep))

    def test_the_query_reads_the_tier_and_response_size(self):
        _, ae = self.report([], [])
        q = next(q for q in ae.sql if "AS tier" in q)
        self.assertIn("blob8 AS tier", q)
        self.assertIn("double4 AS bytes_out", q)

    def test_truncated_latency_has_no_verdict(self):
        real, cx.MAX_ROWS = cx.MAX_ROWS, 3
        try:
            rep, _ = self.report([point("GET", "IAD", 5)] * 3, [{"status": 200, "requests": 30}])
        finally:
            cx.MAX_ROWS = real
        self.assertTrue(rep["latency_truncated"])
        self.assertEqual(rep["verdict"]["warm_get_p95_ms_enam"], "TRUNCATED")

    def test_internal_traffic_cannot_dilute_wrapper_500s(self):
        rep, _ = self.report([], [{"status": 200, "requests": 10000}],
                             groups=[("success", 200, 39998), ("success", 500, 2)])
        self.assertAlmostEqual(rep["runtime"]["non503_5xx_rate"], 2e-4)
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "FAIL")

    def test_without_workers_analytics_no_rate_passes(self):
        def down(*_a):
            raise TimeoutError

        ae = FakeAe([], [{"status": 200, "requests": 10000}], [], 0)
        rep = cx.collect("t", "a", date(2026, 12, 3), date(2026, 12, 3), sql=ae, graphql=down)
        self.assertEqual(rep["runtime"], {"error": "TimeoutError"})
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "INCONCLUSIVE")
        self.assertEqual(rep["verdict"]["rate_503"], "INCONCLUSIVE")
        ae = FakeAe([], [{"status": 200, "requests": 100}, {"status": 503, "requests": 1}], [], 0)
        rep = cx.collect("t", "a", date(2026, 12, 3), date(2026, 12, 3), sql=ae, graphql=down)
        self.assertEqual(rep["verdict"]["rate_503"], "FAIL")
        cx.markdown(rep)

    def test_sampled_denominator_is_a_lower_bound(self):
        # 10,000 estimated from points of weight 10; one wrapper 500 is
        # exactly 0.01% of the estimate but may be above it in truth.
        rep, _ = self.report([], [{"status": 200, "requests": 10000, "w": 10}],
                             groups=[("success", 200, 9800), ("success", 500, 1)])
        self.assertLess(rep["errors"]["requests_low"], 9801)
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "FAIL")

    def test_total_wrapper_outage_fails(self):
        rep, _ = self.report([], [], groups=[("success", 500, 300)])
        self.assertEqual(rep["runtime"]["non503_5xx_rate"], 1.0)
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "FAIL")

    def test_wrapper_500_without_a_point_fails(self):
        # Two 500s answered by the JavaScript wrapper: in Workers Analytics only.
        rep, _ = self.report([], [{"status": 200, "requests": 10000}],
                             groups=[("success", 200, 9998), ("success", 500, 2)])
        self.assertEqual(rep["errors"]["non503_5xx"], 0)
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "FAIL")
        self.assertEqual(rep["verdict"]["rate_503"], "PASS")

    def test_no_traffic_is_no_data(self):
        rep, _ = self.report([], [], groups=[])
        self.assertEqual(rep["verdict"], {"warm_get_p95_ms_enam": "NO DATA", "small_get_p95_ms_noncold": "NO DATA",
                                          "non503_5xx_rate": "NO DATA", "rate_503": "NO DATA"})
        cx.markdown(rep)

    def test_503_rate(self):
        rep, _ = self.report([], [{"status": 200, "requests": 998}, {"status": 503, "requests": 2}])
        self.assertEqual(rep["verdict"]["rate_503"], "FAIL")
        self.assertEqual(rep["verdict"]["non503_5xx_rate"], "PASS")

    def test_credentials_never_reach_output(self):
        real, cx.collect = cx.collect, None  # a call would raise TypeError, not exit with the message
        self.addCleanup(setattr, cx, "collect", real)
        for tok, acct in (("secret-token\nvalue-0123456789", "0" * 32), ("x" * 40, "0" * 32 + " junk")):
            env = {"CF_API_TOKEN": tok, "CF_ACCOUNT_ID": acct}
            old = {k: os.environ.get(k) for k in env}
            os.environ.update(env)
            try:
                with self.assertRaises(SystemExit) as e:
                    cx.main(["--day", "2026-11-01"])
            finally:
                for k, v in old.items():
                    os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)
            self.assertNotIn("secret", str(e.exception.code))
            self.assertIn("set CF_API_TOKEN", str(e.exception.code))

    def test_errors_print_no_detail(self):
        def boom(*_a):
            raise ValueError("Bearer secret-token")

        real, cx.collect = cx.collect, boom
        env = mock.patch.dict(os.environ, {"CF_API_TOKEN": "x" * 40, "CF_ACCOUNT_ID": "0" * 32})
        env.start()
        self.addCleanup(env.stop)
        try:
            with self.assertRaises(SystemExit) as e:
                cx.main(["--day", "2026-11-01"])
        finally:
            cx.collect = real
        self.assertEqual(e.exception.code, "cx_readback: ValueError")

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
