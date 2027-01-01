import hashlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from botocore.response import StreamingBody
from run import (
    HOLD,
    RAMP,
    Account,
    BudgetExhausted,
    Run,
    execute_fairness,
    fairness_manifest,
    fairness_summary,
    fairness_teardown,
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

    def test_fairness_manifest_requires_distinct_keys_grouped_into_tenants(self):
        origin = "http://127.0.0.1:8787"
        keys = [{"key_id": f"key-{i}", "secret": "fixture"} for i in range(4)]
        tenants = [
            {"bucket": "fixture-a", "keys": keys[:2]},
            {"bucket": "fixture-b", "keys": keys[2:3]},
            {"bucket": "fixture-c", "keys": keys[3:]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.touch(mode=0o600)
            path.write_text(json.dumps({"origin": origin, "tenants": tenants}))
            groups = fairness_manifest(path, origin)
            self.assertEqual(
                [[a.index for a in row] for row in groups], [[0, 1], [2], [3]]
            )
            with self.assertRaises(ValueError):
                fairness_manifest(path, "http://127.0.0.1:8788")
            origin = "https://ts-velmora-fixture1-s3.example.workers.dev"
            path.write_text(json.dumps({"origin": origin, "tenants": tenants}))
            self.assertEqual(fairness_manifest(path, origin), groups)
            origin = "https://velmora-s3.example.workers.dev"
            path.write_text(json.dumps({"origin": origin, "tenants": tenants}))
            with self.assertRaises(ValueError):
                fairness_manifest(path, origin)
            tenants[2]["keys"] = tenants[1]["keys"]
            origin = "http://127.0.0.1:8787"
            path.write_text(json.dumps({"origin": origin, "tenants": tenants}))
            with self.assertRaisesRegex(ValueError, "distinct access key"):
                fairness_manifest(path, origin)

    def test_fairness_summary_counts_only_overlapping_bursts_with_backpressure(self):
        accounts = [Account(i, None, "fixture", "key", "secret") for i in range(4)]
        groups = [accounts[:2], accounts[2:3], accounts[3:]]

        def point(burst, actor, status=200, *, start=1.0, end=2.0, retry=True):
            return {
                "burst": burst,
                "actor": actor,
                "start": start,
                "end": end,
                "status": status,
                "bytes": 1000 if status == 200 else 0,
                "code": "SlowDown" if status == 503 else "",
                "retry_after": retry,
            }

        points = [
            point(0, 0),
            point(0, 1, 503),
            point(0, 2),
            point(0, 3, 503),
            point(1, 0, 503),
            point(1, 1),
            point(1, 2, 503),
            point(1, 3),
            *[point(2, i) for i in range(4)],
            point(3, 0),
            point(3, 1, 503),
            point(3, 2),
            point(3, 3, start=3.0, end=4.0),
            point(4, 0),
            point(4, 1, 503, retry=False),
            point(4, 2),
            point(4, 3),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.jsonl"
            path.write_text("\n".join(map(json.dumps, points)))
            results = fairness_summary(path, groups)
        self.assertEqual(results["contended_bursts"], [0, 1])
        self.assertEqual(results["unexpected_put_results"], 1)
        self.assertEqual(results["accepted_puts"], 14)
        self.assertEqual(
            [
                (t["offered"], t["admitted"], t["accepted_bytes"], t["admission_share"])
                for t in results["tenants"]
            ],
            [(4, 2, 2000, 0.5), (2, 1, 1000, 0.25), (2, 1, 1000, 0.25)],
        )

    def test_fairness_teardown_attempts_other_tenants_after_a_failure(self):
        accounts = [Account(i, None, "fixture", "key", "secret") for i in range(4)]
        groups = [accounts[:2], accounts[2:3], accounts[3:]]
        clients = [Mock() for _ in accounts]
        for client in clients:
            client.get_bucket_versioning.return_value = {}
        clients[2].get_bucket_versioning.return_value = {"Status": "Suspended"}
        with patch("run.cleanup", side_effect=[OSError(), None]) as clean:
            results = fairness_teardown(clients, groups, "fairness-prefix/")
        self.assertEqual([call.args[1].index for call in clean.call_args_list], [0, 3])
        self.assertEqual(
            results,
            [
                {"tenant": 0, "error": "OSError"},
                {"tenant": 1, "error": "ValueError"},
                {"tenant": 2, "objects": 0, "multipart_uploads": 0},
            ],
        )

    def test_fairness_preflight_leaves_no_receipt_or_writes_on_failure(self):
        account = Account(0, None, "fixture", "key", "secret")
        client = Mock()
        client.get_bucket_versioning.return_value = {"Status": "Suspended"}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.jsonl"
            args = SimpleNamespace(action="fairness", receipt=path, put_mib=1)
            with self.assertRaisesRegex(ValueError, "never been versioned"):
                execute_fairness(args, [client], [account], [[account]], "fairness/")
            self.assertFalse(path.exists())
        client.put_object.assert_not_called()
        client.delete_object.assert_not_called()
