import argparse
import json
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

from get_cost import estimate, stage_attempts
from headroom import evaluate
from run import HOLD, RAMP, utc_timestamp


class CapacityTest(unittest.TestCase):
    def test_thresholds_and_missing_shards(self):
        end = "2026-11-30T04:15:00Z"
        scopes = ["first", "second", "third", "late"]
        readings = {
            "queue-throughput:first": {"peak": 50, "capacity": 100, "window_end": end},
            "queue-throughput:second": {"peak": 70, "capacity": 100, "window_end": end},
            "queue-throughput:late": {
                "peak": 0,
                "capacity": 100,
                "window_end": "2026-11-30T04:10:00Z",
            },
        }
        result = evaluate(
            {
                "as_of": end,
                "inventory": {"queue-throughput": scopes},
                "readings": readings,
            }
        )
        states = {row["key"]: row["state"] for row in result["resources"]}
        self.assertEqual(states["queue-throughput:first"], "warning")
        self.assertEqual(states["queue-throughput:second"], "critical")
        self.assertEqual(states["queue-throughput:third"], "missing")
        self.assertEqual(states["queue-throughput:late"], "missing")
        self.assertEqual(states["pg-writes:unconfigured"], "missing")

    def test_forecast_requires_seven_consecutive_peaks_at_current_capacity(self):
        end = "2026-11-30T04:15:00Z"
        day = date(2026, 11, 30)
        trend = {
            (day - timedelta(days=7 - i)).isoformat(): {
                "peak": 35 + 2 * i,
                "capacity": 100,
            }
            for i in range(7)
        }
        obs = {
            "peak": 40,
            "sustained": 30,
            "capacity": 100,
            "window_end": end,
            "history": trend,
        }
        doc = {
            "as_of": end,
            "inventory": {"pg-writes": ["db"]},
            "readings": {"pg-writes:db": obs},
        }

        def row():
            return next(
                r for r in evaluate(doc)["resources"] if r["key"] == "pg-writes:db"
            )

        self.assertEqual(row()["state"], "forecast")
        self.assertAlmostEqual(row()["projected_utilization"], 0.89)
        trend["2026-11-24"]["capacity"] = 90
        self.assertEqual(row()["state"], "healthy")
        self.assertIsNone(row()["projected_utilization"])
        del trend["2026-11-24"]
        self.assertIsNone(row()["projected_utilization"])
        obs["history"] = {
            (day - timedelta(days=7 - i)).isoformat(): {
                "peak": 85 - 2 * i,
                "capacity": 100,
            }
            for i in range(7)
        }
        self.assertEqual(row()["state"], "healthy")

    def test_sustained_headroom_warns_before_peak_threshold(self):
        end = "2026-11-30T04:15:00Z"
        obs = {"peak": 45, "sustained": 40, "capacity": 100, "window_end": end}
        doc = {
            "as_of": end,
            "inventory": {"pg-writes": ["db"]},
            "readings": {"pg-writes:db": obs},
        }

        def row():
            return next(
                r for r in evaluate(doc)["resources"] if r["key"] == "pg-writes:db"
            )

        self.assertEqual(row()["state"], "warning")
        self.assertFalse(row()["headroom_met"])
        self.assertEqual(row()["sustained_utilization"], 0.4)
        obs["sustained"] = 33
        self.assertEqual(row()["state"], "healthy")
        self.assertTrue(row()["headroom_met"])
        del obs["sustained"]
        self.assertEqual(row()["state"], "missing")
        self.assertIsNone(row()["headroom_met"])
        obs["peak"] = 70
        self.assertEqual(row()["state"], "critical")
        self.assertFalse(row()["headroom_met"])

    def test_mixed_get_cost_counts_failed_request_cost_and_requires_complete_coverage(
        self,
    ):
        prices = {"workers_requests_per_m": 0.3, "workers_cpu_ms_per_m": 0.02}
        attempts = [
            {
                "cf_ray": f"{i:016x}",
                "start": RAMP + 60 * (i % 10),
                "download_bytes": 1000,
                "download_verified": i % 3 != 0,
            }
            for i in range(30)
        ]
        traces = [
            {"cf_ray": point["cf_ray"], "cpu_ms": 5, "billed_requests": 1}
            for point in attempts
        ]
        report = estimate(attempts, traces, prices)
        self.assertEqual(report["billed_worker_requests"], 30)
        self.assertEqual(report["paired_samples"], 30)
        self.assertEqual(report["verified_body_bytes"], 20_000)
        self.assertAlmostEqual(report["workers_usd_per_gb"], 0.6)
        for endpoint in report["workers_approx_95_percent_range"]:
            self.assertAlmostEqual(endpoint, 0.6)
        incomplete = estimate(attempts, traces[:-1], prices)
        self.assertEqual(incomplete["paired_samples"], 29)
        self.assertIsNone(incomplete["workers_usd_per_gb"])
        with self.assertRaises(ValueError):
            estimate(attempts, [*traces, traces[0]], prices)

    def test_shared_ramp_start_requires_an_explicit_utc_offset(self):
        self.assertEqual(utc_timestamp("2026-11-30T05:00:00Z").hour, 5)
        for value in ("2026-11-30T05:00:00", "2026-11-30T05:00:00+01:00"):
            with self.assertRaises(argparse.ArgumentTypeError):
                utc_timestamp(value)

    def test_cost_uses_only_completed_hold_runs_and_skips_setup_gets(self):
        points = [
            {"op": "GetSeed", "start": None},
            {"op": "marker", "name": "ramp_started", "utc": "2026-11-30T05:00:00Z"},
            {"op": "GetConcurrent", "start": RAMP},
            {
                "op": "marker",
                "name": "finished",
                "seconds": RAMP + HOLD,
                "stopped": False,
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            receipt = Path(directory) / "receipt.jsonl"
            receipt.write_text("\n".join(map(json.dumps, points)))
            self.assertEqual(stage_attempts([receipt]), [points[2]])
            points[-1]["stopped"] = True
            receipt.write_text("\n".join(map(json.dumps, points)))
            with self.assertRaisesRegex(ValueError, "did not finish"):
                stage_attempts([receipt])
