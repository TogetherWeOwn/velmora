import json
import random
import sys
import tempfile
import types
import unittest
from collections import Counter
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mix
import readback
import replay

MIB = 1 << 20


class Missing(Exception):
    pass


def client_error(code):
    from botocore.exceptions import ClientError

    return ClientError(
        {
            "Error": {"Code": str(code)},
            "ResponseMetadata": {"HTTPStatusCode": code, "HTTPHeaders": {}},
        },
        "op",
    )


class Body:
    def __init__(self, data, corrupt=False):
        self.data = bytearray(data)
        if corrupt and self.data:
            self.data[0] ^= 1

    def iter_chunks(self, n):
        for i in range(0, len(self.data), n):
            yield bytes(self.data[i : i + n])


class FakeS3:

    def __init__(self):
        self.objects, self.uploads, self.calls = {}, {}, Counter()
        self.open_uploads = {}
        self.corrupt = set()
        self.slowdowns = 0
        self.meta = types.SimpleNamespace(
            events=types.SimpleNamespace(register=lambda *a, **k: None)
        )

    def _count(self, name):
        self.calls[name] += 1
        if self.slowdowns:
            self.slowdowns -= 1
            raise client_error(503)

    def put_object(self, Bucket, Key, Body):
        self._count("put")
        self.objects[Key] = bytes(Body)

    def get_object(self, Bucket, Key):
        self._count("get")
        if Key not in self.objects:
            raise client_error(404)
        return {"Body": Body(self.objects[Key], Key in self.corrupt)}

    def head_object(self, Bucket, Key):
        self._count("head")
        if Key not in self.objects:
            raise client_error(404)
        return {}

    versioning = None

    def delete_object(self, Bucket, Key, VersionId=None):
        self._count("delete")
        self.objects.pop(Key, None)

    uploads_per_page = 1000

    def list_multipart_uploads(self, Bucket, Prefix):
        uploads = [
            {"Key": v["key"], "UploadId": u} for u, v in self.open_uploads.items()
        ]
        uploads = [x for x in uploads if x["Key"].startswith(Prefix)]
        n = self.uploads_per_page
        return {"Uploads": uploads[:n], "IsTruncated": len(uploads) > n}

    def get_bucket_versioning(self, Bucket):
        return {"Status": self.versioning} if self.versioning else {}

    def list_object_versions(self, Bucket, Prefix):
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        return {"Versions": [{"Key": k, "VersionId": "v1"} for k in keys]}

    def list_objects_v2(self, Bucket, Prefix, MaxKeys=1000, ContinuationToken=None):
        self._count("list")
        keys = sorted(k for k in self.objects if k.startswith(Prefix))
        return {"Contents": [{"Key": k} for k in keys[:MaxKeys]], "KeyCount": len(keys)}

    def create_multipart_upload(self, Bucket, Key):
        self._count("create")
        uid = f"u{len(self.uploads)}"
        self.uploads[uid] = {}
        return {"UploadId": uid}

    def upload_part(self, Bucket, Key, UploadId, PartNumber, Body):
        self._count("part")
        self.uploads[UploadId][PartNumber] = Body
        return {"ETag": f'"{PartNumber}"'}

    def complete_multipart_upload(self, Bucket, Key, UploadId, MultipartUpload):
        self._count("complete")
        parts = self.uploads.pop(UploadId)
        self.objects[Key] = b"".join(
            parts[p["PartNumber"]] for p in MultipartUpload["Parts"]
        )

    def abort_multipart_upload(self, Bucket, Key, UploadId):
        self._count("abort")
        self.uploads.pop(UploadId, None)


MIX = {
    "per_hour": {
        "put": 20,
        "get": 30,
        "list": 10,
        "head": 10,
        "head_missing": 5,
        "get_missing": 5,
        "delete": 2,
        "delete_missing": 1,
        "part": 8,
        "mpu_create": 2,
        "post_body": 3,
    },
    "put_bands": {"4096": 5, "1048576": 5},
    "get_bands": {"65536": 3, "1048576": 3},
    "multipart": {
        "uploads_per_hour": 2,
        "parts_per_upload": 1.5,
        "part_bytes": 16 * MIB,
    },
    "cold_reads_per_get": 0.1,
}


def args(state, **kw):
    a = dict(
        state=state,
        endpoint="https://velmora-fp-s3.example.workers.dev",
        bucket="fp-real",
        hours=1,
        scale=1,
        seed=7,
        concurrency=2,
        max_upload_gb=1,
        mix=None,
        action="run",
    )
    a.update(kw)
    return types.SimpleNamespace(**a)


class MixTest(unittest.TestCase):
    def test_build_classifies_requests(self):
        rows = [
            {"m": "GET", "c": "2xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "GET", "c": "2xx", "bi": 0, "bo": 5000, "w": 10},
            {"m": "GET", "c": "4xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "HEAD", "c": "2xx", "bi": 0, "bo": 9, "w": 10},
            {"m": "HEAD", "c": "4xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "PUT", "c": "2xx", "bi": 16 * MIB, "bo": 0, "w": 40},
            {"m": "PUT", "c": "2xx", "bi": 2000, "bo": 0, "w": 10},
            {"m": "POST", "c": "2xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "POST", "c": "2xx", "bi": 300, "bo": 0, "w": 10},
            {"m": "DELETE", "c": "2xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "DELETE", "c": "4xx", "bi": 0, "bo": 0, "w": 10},
            {"m": "OPTIONS", "c": "4xx", "bi": 0, "bo": 0, "w": 10},
        ]
        m = mix.build(rows, [{"w": 5}], 1, "ds")
        ph = m["per_hour"]
        self.assertAlmostEqual(ph["list"], 10 / 24)
        self.assertAlmostEqual(ph["get"], 10 / 24)
        self.assertAlmostEqual(ph["part"], 40 / 24)
        self.assertAlmostEqual(m["multipart"]["parts_per_upload"], 4)
        self.assertEqual(m["get_bands"], {"65536": 10.0})
        self.assertEqual(m["put_bands"], {"4096": 10.0})
        self.assertAlmostEqual(m["cold_reads_per_get"], 0.5)
        self.assertIn("other_options_4xx", ph)

    def test_parts_without_create_are_single_puts(self):
        m = mix.build(
            [{"m": "PUT", "c": "2xx", "bi": 12 * MIB, "bo": 0, "w": 3}], [], 1, "ds"
        )
        self.assertNotIn("part", m["per_hour"])
        self.assertAlmostEqual(m["per_hour"]["put"], 3 / 24)
        self.assertEqual(m["put_bands"], {str(16 * MIB): 3.0})

    def test_band_and_dataset_name(self):
        self.assertEqual(mix.band(0), 4096)
        self.assertEqual(mix.band(4097), 65536)
        self.assertEqual(mix.band(10 << 30), 5 << 30)
        with self.assertRaises(ValueError):
            mix.ident("x; DROP")


class ReplayUnitTest(unittest.TestCase):
    def test_endpoint_must_be_staging(self):
        replay.check_endpoint("https://velmora-fp-s3.example.workers.dev")
        replay.check_endpoint("https://s3-staging.example.invalid")
        for bad in (
            "https://s3.kofra.example",
            "http://velmora-fp-s3.x.dev",
            "https://fpx.example",
            "https://velmora-fp-s3.example.workers.dev/path",
        ):
            with self.assertRaises(ValueError, msg=bad):
                replay.check_endpoint(bad)

    def test_payload_is_deterministic(self):
        a = b"".join(replay.payload(1, "k", 20 * MIB))
        self.assertEqual(len(a), 20 * MIB)
        self.assertEqual(a, b"".join(replay.payload(1, "k", 20 * MIB)))
        self.assertNotEqual(a[:64], b"".join(replay.payload(1, "k2", 64)))
        self.assertEqual(b"".join(replay.payload(1, "k", 0)), b"")

    def test_schedule_is_deterministic_and_scaled(self):
        e1 = replay.schedule(MIX, 10, 2, 3)
        self.assertEqual(e1, replay.schedule(MIX, 10, 2, 3))
        kinds = Counter(k for _, k, _ in e1)
        self.assertNotIn("part", kinds)
        self.assertNotIn("post_body", kinds)
        self.assertTrue(400 * 0.7 < kinds["put"] < 400 * 1.3)
        self.assertTrue(40 * 0.5 < kinds["mpu"] < 40 * 1.5)
        self.assertEqual([t for t, _, _ in e1], sorted(t for t, _, _ in e1))
        self.assertEqual(replay.not_replayed(MIX), {"post_body": 3})

    def test_pick_size_stays_in_band(self):
        rng = random.Random(1)
        for _ in range(500):
            s = replay.pick_size(rng, {"100": 1, "1000": 1})
            self.assertTrue(1 <= s <= 1000)
        self.assertEqual(replay.band_lower(1 << 20), 65536)
        self.assertEqual(replay.band_lower(4096), 0)
        for _ in range(200):
            self.assertGreater(
                replay.pick_size(rng, {"4096": 1, str(1 << 20): 1e9}), 4096
            )


class ReplayRunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(replay, "SUMMARY_EVERY", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, s3, **kw):
        r = replay.Replay(args(self.tmp.name, **kw), client=s3)
        self.addCleanup(r.close)
        return r

    def test_run_writes_verifies_and_resumes(self):
        s3 = FakeS3()
        r = self.make(s3, hours=0.0005)
        s = r.run(MIX)
        self.assertEqual(s["errors"], 0)
        self.assertGreater(s["live_objects"], 0)
        self.assertTrue(all(k.startswith(r.prefix) for k in s3.objects))
        v = self.make(s3, action="verify").verify()
        self.assertEqual(v["sha_mismatches"], 0)
        self.assertEqual(v["verified_ok"], v["verified_objects"])
        self.assertGreater(v["verified_ok"], 0)
        self.assertEqual(v["counts"].get("verify:ok"), v["live_objects"])
        before = s3.calls["put"] + s3.calls["create"]
        again = self.make(s3, hours=0.0005)
        self.assertEqual(again.c["seed:ok"], s["counts"]["seed:ok"])
        again.run(MIX)
        self.assertEqual(s3.calls["put"] + s3.calls["create"], before)

    def test_mismatch_and_errors_are_counted(self):
        s3 = FakeS3()
        r = self.make(s3)
        r.put("replay-x/o/a", 5000)
        key = next(iter(s3.objects))
        s3.corrupt.add(key)
        obj = r.ledger.pick(random.Random(0))
        r.get(*obj)
        s3.objects.clear()
        r.get(*obj)
        s = r.summary()
        self.assertEqual(s["sha_mismatches"], 1)
        self.assertEqual(s["errors"], 1)

    def test_multipart_and_slowdown_retry(self):
        s3 = FakeS3()
        r = self.make(s3)
        s3.slowdowns = 1
        with mock.patch.object(replay.time, "sleep"):
            r.mpu("replay-x/o/m", 2 * replay.PART + 5)
        self.assertEqual(s3.calls["part"], 3)
        self.assertEqual(r.c["retry_503"], 1)
        key, size, sha = r.ledger.pick(random.Random(0))
        self.assertEqual(len(s3.objects[key]), size)
        r.get(key, size, sha)
        self.assertEqual(r.c["get:ok"], 1)

    def test_state_is_bound_to_endpoint(self):
        self.make(FakeS3())
        with self.assertRaises(ValueError):
            self.make(FakeS3(), bucket="other-bucket")

    def test_cleanup_deletes_only_the_run_prefix(self):
        s3 = FakeS3()
        s3.objects["unrelated"] = b"x"
        r = self.make(s3)
        r.put(f"{r.prefix}o/a", 10)
        self.assertEqual(r.cleanup(), 0)
        self.assertEqual(list(s3.objects), ["unrelated"])

    def test_verify_refuses_a_state_without_a_run(self):
        with self.assertRaises(ValueError):
            replay.Replay(args(self.tmp.name, action="verify"), client=FakeS3())

    def test_seed_zero_is_kept_and_prefix_is_per_run(self):
        a = self.make(FakeS3(), seed=0)
        self.assertEqual(a.seed, 0)
        with tempfile.TemporaryDirectory() as other:
            b = replay.Replay(args(other, seed=0), client=FakeS3())
            self.addCleanup(b.close)
            self.assertNotEqual(a.prefix, b.prefix)

    def test_upload_ceiling_counts_reserved_uploads(self):
        s3 = FakeS3()
        big = dict(
            MIX,
            put_bands={"60000000": 1},
            get_bands={"4096": 1},
            per_hour={"put": 3600 * 50},
            multipart={"uploads_per_hour": 0, "parts_per_upload": 0, "part_bytes": 0},
        )
        r = self.make(s3, hours=0.01, max_upload_gb=0.2)
        with self.assertRaises(SystemExit):
            r.run(big)
        self.assertLessEqual(r.c["bytes_up"], 0.2e9)

    def test_schedule_size_is_bounded(self):
        with self.assertRaises(ValueError):
            replay.schedule(dict(MIX, per_hour={"get": 1e12}), 72, 1, 1)
        huge = dict(
            MIX,
            multipart={"uploads_per_hour": 1, "parts_per_upload": 1e9, "part_bytes": 0},
        )
        self.assertLessEqual(
            replay.upload_size(1, "mpu", 0, huge), replay.MAX_PARTS * replay.PART
        )

    def test_delete_never_takes_a_key_being_read(self):
        s3 = FakeS3()
        r = self.make(s3)
        r.put(f"{r.prefix}o/a", 10)
        held = r.hold(random.Random(0))
        r.event("delete", 0, MIX)
        self.assertEqual(r.c["delete:skip:empty"], 1)
        r.get(*held)
        r.release(held[0])
        self.assertEqual(r.c["get:ok"], 1)
        r.event("delete", 1, MIX)
        self.assertEqual(r.c["delete:ok"], 1)

    def test_resume_counts_only_lost_events(self):
        s3 = FakeS3()
        r = self.make(s3, hours=0.0005)
        r.run(MIX)
        (Path(self.tmp.name) / "ops.jsonl").write_text("")
        again = self.make(s3, hours=0.0005)
        s = again.run(MIX)
        self.assertEqual(
            s["skipped_on_resume"], len(replay.schedule(MIX, 0.0005, 1, 7))
        )
        third = self.make(s3, hours=0.0005)
        self.assertEqual(third.run(MIX)["skipped_on_resume"], s["skipped_on_resume"])

    def test_fresh_run_sends_the_first_due_event(self):
        r = self.make(FakeS3())
        with mock.patch.object(replay, "schedule", return_value=[(0, "list", 0)]):
            summary = r.run(MIX)
        self.assertEqual(summary["skipped_on_resume"], 0)
        self.assertEqual(summary["counts"]["list:ok"], 1)

    def test_verify_refuses_an_unfinished_run(self):
        r = self.make(FakeS3())
        with self.assertRaises(SystemExit):
            r.verify()

    def test_cleanup_aborts_uploads_and_refuses_foreign_keys(self):
        s3 = FakeS3()
        r = self.make(s3)
        s3.open_uploads["u9"] = {"key": f"{r.prefix}o/x"}
        s3.abort_multipart_upload = mock.Mock(
            side_effect=lambda **kw: s3.open_uploads.pop(kw["UploadId"])
        )
        r.put(f"{r.prefix}o/a", 10)
        self.assertEqual(r.cleanup(), 0)
        self.assertEqual(s3.open_uploads, {})
        r.put(f"{r.prefix}o/b", 10)
        s3.list_objects_v2 = lambda **kw: {
            "Contents": [{"Key": "someone-else/k"}],
            "KeyCount": 1,
        }
        with self.assertRaises(SystemExit):
            r.cleanup()

    def test_cleanup_stops_when_an_abort_fails_on_a_later_page(self):
        s3 = FakeS3()
        s3.uploads_per_page = 2
        r = self.make(s3)
        r.put(f"{r.prefix}o/a", 10)
        s3.open_uploads = {f"u{i}": {"key": f"{r.prefix}o/{i}"} for i in range(5)}
        failures = {"u3": client_error(500)}

        def abort(Bucket, Key, UploadId):
            if UploadId in failures:
                raise failures.pop(UploadId)
            del s3.open_uploads[UploadId]

        s3.abort_multipart_upload = abort
        with self.assertRaises(SystemExit):
            r.cleanup()
        self.assertEqual(list(s3.open_uploads), ["u3", "u4"])
        self.assertEqual(list(s3.objects), [f"{r.prefix}o/a"])
        self.assertEqual(r.cleanup(), 0)
        self.assertEqual((s3.open_uploads, s3.objects), ({}, {}))

    def test_torn_receipt_line_does_not_swallow_the_next_row(self):
        r = self.make(FakeS3())
        r.record("head", "ok", 0)
        r.out.write('{"kind": "put", "sta')
        r.out.flush()
        again = self.make(FakeS3())
        again.record("get", "err:500", 0)
        again.out.flush()
        self.assertEqual(again.recount(), Counter({"head:ok": 1, "get:err:500": 1}))

    def test_cleanup_stops_when_versioning_is_unknown(self):
        s3 = FakeS3()
        r = self.make(s3)
        r.put(f"{r.prefix}o/a", 10)
        s3.get_bucket_versioning = mock.Mock(side_effect=client_error(403))
        with self.assertRaises(SystemExit):
            r.cleanup()
        self.assertIn(f"{r.prefix}o/a", s3.objects)

    def test_resume_with_another_schedule_is_refused(self):
        s3 = FakeS3()
        self.make(s3, hours=0.0005).run(MIX)
        with self.assertRaises(ValueError):
            self.make(s3, hours=0.0005, scale=2).run(MIX)

    def test_versioned_cleanup_deletes_versions(self):
        s3 = FakeS3()
        s3.versioning = "Enabled"
        s3.objects["unrelated"] = b"x"
        r = self.make(s3)
        r.put(f"{r.prefix}o/a", 10)
        self.assertEqual(r.cleanup(), 0)
        self.assertEqual(list(s3.objects), ["unrelated"])

    def test_versioned_cleanup_stops_when_a_deleted_version_is_listed_again(self):
        s3 = FakeS3()
        s3.versioning = "Enabled"
        r = self.make(s3)
        key = f"{r.prefix}o/a"
        page = {"Versions": [{"Key": key, "VersionId": v} for v in ("v2", "v1")]}
        s3.list_object_versions = mock.Mock(side_effect=[page] * 3)
        s3.delete_object = mock.Mock(return_value={})
        with self.assertRaises(SystemExit):
            r.cleanup()
        self.assertEqual(
            [c.kwargs["VersionId"] for c in s3.delete_object.call_args_list],
            ["v2", "v1"],
        )

    def test_guard_refuses_other_hosts(self):
        try:
            import boto3  # noqa: F401
        except ImportError:
            self.skipTest("boto3 not installed")
        env = {
            "AWS_ACCESS_KEY_ID": "x",
            "AWS_SECRET_ACCESS_KEY": "y",
            "AWS_CONFIG_FILE": "/dev/null",
            "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        }
        with mock.patch.dict("os.environ", env):
            r = self.make(None)
            r.host = "other-staging.example"  # every real request now targets a host the guard refuses
            with self.assertRaises(RuntimeError):
                r.s3.head_object(Bucket="fp-real", Key="k")


class ReadbackTest(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(readback.r2_class("PutObject"), "a")
        self.assertEqual(readback.r2_class("GetObject"), "b")
        self.assertEqual(readback.r2_class("DeleteObject"), "free")
        self.assertEqual(readback.r2_class("SomethingNew"), "a")

    def test_usd_and_judge(self):
        prices = json.loads(
            (Path(__file__).resolve().parent.parent / "prices.json").read_text()
        )
        m = {
            "r2_ops": Counter(
                {
                    ("b", "PutObject"): 1_000_000,
                    ("b", "GetObject"): 1_000_000,
                    ("b", "DeleteObject"): 9,
                }
            ),
            "queues": Counter({("q", "WriteMessage"): 1_000_000}),
        }
        c = readback.usd(m, prices, 10800 + 1500)
        self.assertAlmostEqual(c["r2_class_a"], 4.5)
        self.assertAlmostEqual(c["r2_class_b"], 0.36)
        self.assertAlmostEqual(c["queues"], 0.4)
        self.assertAlmostEqual(c["pg"], 28.0 / 43800)
        self.assertEqual(
            readback.judge(0.1, readback.TARGETS["ingest_usd_per_tb"]), "PASS"
        )
        self.assertEqual(
            readback.judge(0.11, readback.TARGETS["ingest_usd_per_tb"]), "FAIL"
        )
        self.assertEqual(readback.judge(1, readback.TARGETS["errors"]), "FAIL")
        self.assertEqual(readback.judge(None, readback.TARGETS["errors"]), "n/a")

    def test_replay_totals_window(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "ops.jsonl"
            rows = [
                {"t": 1000, "kind": "put", "status": "ok", "size": 10},
                {"t": 1001, "kind": "get", "status": "ok", "size": 7},
                {"t": 1002, "kind": "get", "status": "sha_mismatch", "size": 7},
                {"t": 5000, "kind": "put", "status": "ok", "size": 99},
            ]
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n{cut")
            c = readback.replay_totals(
                p, "1970-01-01T00:00:00Z", "1970-01-01T01:00:00Z"
            )
        self.assertEqual(
            (c["bytes_up"], c["bytes_down"], c["customer_gets"], c["errors"]),
            (10, 7, 1, 1),
        )

    START, END = "2026-01-01T00:00:00Z", "2026-01-04T00:00:00Z"  # 72 h
    T0 = 1767225600.0  # START as a timestamp

    def report(
        self,
        d,
        summary,
        meters,
        interim=False,
        end=None,
        ledger=True,
        dlq=0,
        idle=None,
        start=None,
        receipt_run_id="r1",
        ledger_run_id="r1",
        scheduled_by_kind=None,
        finished="2026-01-03T23:59:00+00:00",
        legacy_receipt=False,
        legacy_schedule=False,
        min_hours=72,
    ):
        ops = Path(d) / "ops.jsonl"
        identity = {} if legacy_receipt else {"run_id": receipt_run_id}
        ops.write_text(
            json.dumps(
                {
                    "ev": "put:0",
                    **identity,
                    "t": self.T0 + 10,
                    "kind": "put",
                    "status": "ok",
                    "size": 10**9,
                }
            )
            + "\n"
            + json.dumps(
                {
                    "ev": "get:0",
                    **identity,
                    "t": self.T0 + 11,
                    "kind": "get",
                    "status": "ok",
                    "size": 10**9,
                }
            )
            + "\n"
        )
        db = Path(d) / "ledger.sqlite"
        if db.exists():
            db.unlink()
        if ledger:
            led = replay.Ledger(db)
            led.db.execute(
                "INSERT INTO objects VALUES (?, ?, 'x', ?, NULL, 0)",
                (f"replay-{ledger_run_id}/k", 10**9, self.T0),
            )
            led.db.close()
        sp = Path(d) / "summary.json"
        sp.write_text(json.dumps(summary))
        (Path(d) / "started").write_text(f"{self.T0}\n")
        (Path(d) / "finished").write_text(f"{finished}\n")
        if scheduled_by_kind is None:
            scheduled_by_kind = {"put": 1, "get": 1}
        meta = {"run_id": "r1"}
        if not legacy_schedule:
            meta["scheduled_by_kind"] = scheduled_by_kind
        (Path(d) / "meta.json").write_text(json.dumps(meta))
        for name, x in (("pg0.json", 100), ("pg1.json", 112)):
            (Path(d) / name).write_text(json.dumps({"xact": x, "stats_reset": None}))
        a = types.SimpleNamespace(
            start=start or self.START,
            end=end or self.END,
            ops=str(ops),
            summary=str(sp),
            worker="w",
            safety="s",
            cache="c",
            queue_prefix="q-",
            pg_before=str(Path(d) / "pg0.json"),
            pg_after=str(Path(d) / "pg1.json"),
            idle_start=None,
            idle_end=None,
            idle_pg_before=None,
            idle_pg_after=None,
            out=str(Path(d) / "report.json"),
            planning_tb_per_day=3.5,
            interim=interim,
            min_hours=min_hours,
            prices=str(Path(__file__).resolve().parent.parent / "prices.json"),
        )
        if idle:
            a.idle_start, a.idle_end = idle
            a.idle_pg_before, a.idle_pg_after = a.pg_before, a.pg_after
        with (
            mock.patch.object(readback, "meters", return_value=meters),
            mock.patch.object(readback, "dlq_writes", return_value=dlq),
        ):
            return readback.report(a)

    GOOD = {
        "r2_ops": Counter({("s", "PutObject"): 2, ("c", "GetObject"): 1}),
        "storage": {
            "s": {"2026-01-01T00:00:00Z": 10**6},
            "c": {"2026-01-01T00:00:00Z": 10**6},
        },
        "queues": Counter(
            {("q-post", "WriteMessage"): 3, ("q-dlq", "WriteMessage"): 0}
        ),
        "workers": {"fetch": {"requests": 5, "cpu_ms": 1.0}},
    }
    DONE = {
        "run_id": "r1",
        "errors": 0,
        "sha_mismatches": 0,
        "live_bytes": 10**9,
        "live_objects": 1,
        "finished": True,
        "skipped_on_resume": 0,
        "start": "2026-01-01T00:00:00+00:00",
        "hours": 72,
        "scheduled": 2,
        "verify_started_at": "2026-01-04T01:00:00+00:00",
        "verified_objects": 1,
        "verified_ok": 1,
    }

    def test_final_pass_needs_a_complete_verified_run(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.report(d, self.DONE, self.GOOD)
            self.assertTrue(out["pass"], out["incomplete"])
            self.assertAlmostEqual(out["stored_tb"], 0.001)
            out = self.report(d, dict(self.DONE, sha_mismatches=1), self.GOOD)
            self.assertEqual(out["targets"]["errors"]["result"], "FAIL")
            for broken in (
                {"finished": False},
                {"skipped_on_resume": 3},
                {"verified_ok": 0},
                {"verify_started_at": "2026-01-03T23:00:00+00:00"},
                {"scheduled": 3},
                {"hours": 1},
            ):
                out = self.report(d, dict(self.DONE, **broken), self.GOOD)
                self.assertFalse(out["pass"], broken)
                self.assertTrue(out["incomplete"], broken)
            self.assertFalse(
                self.report(d, self.DONE, self.GOOD, end="2026-01-01T01:00:00Z")["pass"]
            )
            self.assertFalse(self.report(d, self.DONE, self.GOOD, ledger=False)["pass"])
            self.assertFalse(self.report(d, self.DONE, self.GOOD, interim=True)["pass"])
            self.assertFalse(self.report(d, self.DONE, self.GOOD, min_hours=73)["pass"])
            saved = json.loads((Path(d) / "report.json").read_text())
            self.assertEqual(saved["min_hours"], 73)

    def test_final_window_binds_to_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                self.report(d, dict(self.DONE, run_id="other"), self.GOOD)
            out = self.report(
                d,
                self.DONE,
                self.GOOD,
                start="2026-01-01T00:00:30Z",
                end="2026-01-04T00:01:00Z",
            )
            self.assertFalse(out["pass"])  # starts after the run's first request

    def test_final_report_requires_the_pinned_mix_and_run(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.report(d, self.DONE, self.GOOD, scheduled_by_kind={"put": 2})
            self.assertFalse(out["pass"])
            self.assertIn(
                "the receipt's request counts by type do not match the pinned schedule",
                out["incomplete"],
            )
            with self.assertRaisesRegex(SystemExit, "receipt.*another run"):
                self.report(d, self.DONE, self.GOOD, receipt_run_id="other")
            with self.assertRaisesRegex(SystemExit, "ledger.*another run"):
                self.report(d, self.DONE, self.GOOD, ledger_run_id="other")

    def test_foreign_legacy_receipt_cannot_pass_even_with_matching_event_ids(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.report(d, self.DONE, self.GOOD, legacy_receipt=True)
            self.assertFalse(out["pass"])
            self.assertIn(
                "the receipt contains outcomes without a run ID", out["incomplete"]
            )
            out = self.report(d, self.DONE, self.GOOD, legacy_schedule=True)
            self.assertFalse(out["pass"])
            self.assertIn("the run has no pinned request counts", out["incomplete"])
            out = self.report(
                d, self.DONE, self.GOOD, legacy_receipt=True, interim=True
            )
            self.assertEqual(out["replay"]["events"], 2)
            self.assertFalse(out["pass"])

    def test_dead_letters_after_the_window_fail_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.report(d, self.DONE, self.GOOD, dlq=1)
            self.assertEqual(out["targets"]["errors"]["result"], "FAIL")
            self.assertFalse(out["pass"])

    def test_dead_letter_grace_uses_the_actual_finish(self):
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(readback, "datetime", wraps=datetime) as clock,
        ):
            clock.now.return_value = datetime.fromisoformat("2026-01-04T01:15:00+00:00")
            out = self.report(
                d,
                self.DONE,
                self.GOOD,
                end="2026-01-04T01:00:00Z",
                finished="2026-01-04T00:50:00Z",
            )
            self.assertEqual(len(out["incomplete"]), 1)
            self.assertIn("dead letters are not final", out["incomplete"][0])

    def test_idle_window_must_be_idle(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                self.report(
                    d,
                    self.DONE,
                    self.GOOD,
                    idle=("2026-01-01T00:00:00Z", "2026-01-01T01:00:00Z"),
                )

    def test_missing_meters_are_refused_or_not_judged(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                self.report(d, self.DONE, dict(self.GOOD, r2_ops=Counter()))
            with self.assertRaises(SystemExit):
                self.report(d, self.DONE, dict(self.GOOD, queues=Counter()))
            out = self.report(
                d,
                self.DONE,
                dict(self.GOOD, storage={"s": {"2026-01-01T00:00:00Z": 1}}),
            )
            self.assertEqual(
                out["targets"]["storage_usd_per_stored_tb_month"]["result"], "n/a"
            )
            self.assertFalse(out["pass"])

    def test_logical_bytes_weighs_lifetimes(self):
        with tempfile.TemporaryDirectory() as d:
            led = replay.Ledger(Path(d) / "l.sqlite")
            led.db.execute("INSERT INTO objects VALUES ('a', 100, 'x', 0, 3600, 0)")
            led.db.execute("INSERT INTO objects VALUES ('b', 50, 'x', 1000, 2800, 0)")
            led.db.close()
            self.assertAlmostEqual(
                readback.logical_bytes(
                    Path(d) / "l.sqlite", "1970-01-01T00:00:00Z", "1970-01-01T02:00:00Z"
                ),
                (100 * 3600 + 50 * 1800) / 7200,
            )

    def test_storage_is_the_average_of_daily_peaks(self):
        st = {
            "b": {
                "2026-01-01T01:00:00Z": 10,
                "2026-01-01T02:00:00Z": 30,
                "2026-01-02T00:00:00Z": 50,
            }
        }
        self.assertEqual(readback.avg_storage(st, "b"), 40)
        self.assertIsNone(readback.avg_storage(st, "other"))


if __name__ == "__main__":
    unittest.main()
