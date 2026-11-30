import hashlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path

from botocore.response import StreamingBody
from run import (
    HOLD,
    RAMP,
    Account,
    BudgetExhausted,
    Run,
    manifest,
    payload,
    summarize,
    verified_both_upload_classes,
)


class OpeningDayTest(unittest.TestCase):
    def test_manifest_allows_only_the_confirmed_staging_origin(self):
        accounts = [
            {
                "plan": "founding" if i < 50 else "payg",
                "bucket": f"fixture-{i}",
                "key_id": f"test-key-{i}",
                "secret": "test-secret",
            }
            for i in range(350)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "accounts.json"
            fixture.touch(mode=0o600)
            staging = "https://s3-staging.example.invalid"
            fixture.write_text(json.dumps({"origin": staging, "accounts": accounts}))
            roster = manifest(fixture, staging)
            self.assertEqual(sum(a.plan == "founding" for a in roster), 50)
            self.assertEqual(sum(a.plan == "payg" for a in roster), 300)
            with self.assertRaises(ValueError):
                manifest(fixture, "https://other.example.invalid")
            production = "https://s3.example.invalid"
            fixture.write_text(json.dumps({"origin": production, "accounts": accounts}))
            with self.assertRaises(ValueError):
                manifest(fixture, production)
            fixture.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "permissions to 0600"):
                manifest(fixture, staging)
            fixture.chmod(0o600)
            accounts[-1]["plan"] = "free"
            fixture.write_text(json.dumps({"origin": staging, "accounts": accounts}))
            with self.assertRaisesRegex(ValueError, "300 paid PAYG"):
                manifest(fixture, staging)

    def test_both_upload_classes_must_have_verified_objects(self):
        integrity = {"GetSeed": {"verified": 350}, "GetSmallObject": {"verified": 1}}
        self.assertFalse(verified_both_upload_classes({"integrity": integrity}))
        integrity["GetMultipartObject"] = {"verified": 1}
        self.assertTrue(verified_both_upload_classes({"integrity": integrity}))

    def test_reads_check_the_entire_body_and_stop_on_mismatch(self):
        class Store:
            def __init__(self, raw):
                self.raw = raw

            def get_object(self, **_):
                return {
                    "Body": StreamingBody(io.BytesIO(self.raw), len(self.raw)),
                    "ResponseMetadata": {"HTTPStatusCode": 200},
                }

        run = Run(io.StringIO(), 2048)
        account = Account(0, "payg", "fixture-0", "test-key", "test-secret")
        data = payload("fixture", 1000)
        digest = hashlib.sha256(data).digest()
        self.assertTrue(
            run.verify(Store(data), account, "fixture", len(data), digest, "Get")
        )
        self.assertFalse(run.stop.is_set())
        self.assertFalse(
            run.verify(Store(bytes(1000)), account, "fixture", len(data), digest, "Get")
        )
        self.assertTrue(run.stop.is_set())

    def test_failed_download_counts_only_received_bytes(self):
        class BrokenBody:
            def read(self, _size):
                return b"a"

            def iter_chunks(self, **_):
                yield b"bc"
                raise OSError("stream interrupted")

            def close(self):
                pass

        class Store:
            def get_object(self, **_):
                return {
                    "Body": BrokenBody(),
                    "ResponseMetadata": {"HTTPStatusCode": 200},
                }

        receipt = io.StringIO()
        run = Run(receipt, 2048)
        account = Account(0, "payg", "fixture-0", "test-key", "test-secret")
        digest = hashlib.sha256(b"abcd").digest()
        self.assertFalse(
            run.verify(Store(), account, "fixture", 4, digest, "Get", required=False)
        )
        point = json.loads(receipt.getvalue())
        self.assertEqual(point["status"], 0)
        self.assertEqual(point["download_bytes"], 3)

    def test_completion_only_phase_reports_throughput(self):
        point = {
            "op": "GetMultipartObject",
            "actor": 0,
            "start": RAMP - 1,
            "end": RAMP + 1,
            "seconds": 2,
            "status": 200,
            "code": "",
            "bytes": 0,
            "download_bytes": 1_000_000,
        }
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "receipt.jsonl"
            receipt.write_text(json.dumps(point))
            results = summarize(receipt)

        ramp = results["operations"]["ramp"]["GetMultipartObject"]
        hold = results["operations"]["hold"]["GetMultipartObject"]
        self.assertEqual(ramp["p99_seconds"], 2)
        self.assertEqual(ramp["req_per_second"], 0)
        self.assertEqual(hold["total"], 0)
        self.assertIsNone(hold["non503_5xx_rate"])
        self.assertIsNone(hold["p99_seconds"])
        self.assertEqual(hold["req_per_second"], 1 / HOLD)
        self.assertEqual(hold["download_MB_per_second"], 1 / HOLD)

    def test_metrics_keep_overload_and_ambiguous_failures_visible(self):
        def event(actor, status, code, retry_after, size):
            return {
                "op": "PutObject",
                "actor": actor,
                "start": RAMP + 1,
                "end": RAMP + 2,
                "seconds": 0.125 if status == 200 else 2.0,
                "status": status,
                "code": code,
                "retry_after": retry_after,
                "bytes": size,
                "download_bytes": 0,
            }

        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "receipt.jsonl"
            points = [
                event(0, 200, "", False, 100),
                event(1, 200, "", False, 300),
                event(0, 503, "SlowDown", True, 0),
                event(1, 503, "SlowDown", False, 0),
                event(2, 500, "InternalError", False, 0),
            ]
            receipt.write_text("\n".join(map(json.dumps, points)))
            results = summarize(receipt)
        row = results["operations"]["hold"]["PutObject"]
        self.assertEqual(row["non503_5xx"], 1)
        self.assertEqual(row["bad_503"], 1)
        self.assertEqual(row["non503_5xx_rate"], 0.2)
        self.assertEqual(row["p99_seconds"], 2.0)
        self.assertEqual(row["successful_p99_seconds"], 0.125)
        self.assertEqual(row["req_per_second"], 5 / HOLD)
        self.assertEqual(results["max_upload_byte_share_by_hold_minute"], {0: 0.75})

    def test_budget_refuses_a_write_before_it_is_sent(self):
        run = Run(io.StringIO(), 50)
        run.started = time.monotonic()
        with self.assertRaises(BudgetExhausted):
            run.call("PutObject", 0, lambda: self.fail("request sent"), size=51)
        self.assertTrue(run.stop.is_set())
        self.assertEqual(run.offered_bytes, 0)
