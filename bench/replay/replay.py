#!/usr/bin/env python3
"""Replay a measured S3 request mix against an isolated staging deployment.

    replay.py run     --mix mix.json --endpoint URL --bucket B --state DIR --hours 72
                      [--scale 4] [--seed S] [--concurrency 4] [--max-upload-gb 60]
    replay.py verify  --endpoint URL --bucket B --state DIR
    replay.py summary --state DIR
    replay.py cleanup --endpoint URL --bucket B --state DIR

`--max-upload-gb` bounds the bytes of successful uploads (a failed attempt's
bytes are not counted). `run` draws a seeded Poisson schedule from the mix's hourly rates times
`--scale`, then issues each request when it is due: uploads (single and
multipart) of seeded pseudo-random bytes, object GETs checked byte for byte by
length and SHA-256, HEADs, listings, deletes and requests for missing keys. A
restarted run continues the same schedule from the elapsed time. `verify`
reads back every live object and checks its digest: the data-loss check after
the run. Credentials come from the usual AWS environment or shared files;
nothing secret is written to the state directory.

The endpoint must be an HTTPS staging origin whose first host label has
`staging`, `drill` or `fp` as a hyphen-separated word, and every request is
checked against it before it is sent. The guard keeps the replay off a
production origin by mistake; the real control is a staging-only key.
"""

import argparse
import hashlib
import json
import math
import os
import random
import re
import sqlite3
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

MIB = 1 << 20
PART = 16 * MIB
CHUNK = 8 * MIB
SINGLE_MAX = 64 * MIB  # larger seeded objects are uploaded in parts
SEED_PER_BAND = 2
SUMMARY_EVERY = 600
ATTEMPTS = 4
MAX_EVENTS = 20_000_000
MAX_PARTS = 10_000
MAX_UPLOAD_GB = 10_000
STAGING_LABEL = re.compile(r"(?:^|-)(?:staging|drill|fp)(?:-|$)")
BUCKET = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
KINDS = (
    "put",
    "mpu",
    "get",
    "list",
    "head",
    "head_missing",
    "get_missing",
    "delete",
    "delete_missing",
)


def check_endpoint(endpoint):
    u = urlsplit(endpoint)
    host = u.hostname or ""
    if (
        u.scheme != "https"
        or endpoint.rstrip("/") != f"https://{host}"
        or not STAGING_LABEL.search(host.split(".")[0])
    ):
        raise ValueError(
            "the endpoint must be an https staging origin (first host label naming staging, drill or fp)"
        )
    return host


def payload(seed, key, size):
    """The bytes of an object, in chunks: a pure function of seed, key and size."""
    rng = random.Random(f"{seed}:{key}")
    left = size
    while left:
        n = min(CHUNK, left)
        yield rng.randbytes(n)
        left -= n


def digest(seed, key, size):
    h = hashlib.sha256()
    for chunk in payload(seed, key, size):
        h.update(chunk)
    return h.hexdigest()


# The fixed size bands of mix.py: a band is (previous bound, bound].
BANDS = (
    4096,
    65536,
    MIB,
    8 * MIB,
    16 * MIB,
    32 * MIB,
    64 * MIB,
    256 * MIB,
    1 << 30,
    5 << 30,
)


def band_lower(bound):
    """The exclusive lower edge of the fixed band ending at `bound`."""
    lower = 0
    for b in BANDS:
        if b >= bound:
            return lower
        lower = b
    return lower


def pick_size(rng, bands):
    """A size from the weighted bands: uniform within the chosen fixed band."""
    bounds = sorted((int(b), w) for b, w in bands.items() if w > 0)
    if not bounds:
        return 0
    total = sum(w for _, w in bounds)
    x = rng.random() * total
    for bound, w in bounds:
        if x < w:
            return rng.randint(band_lower(bound) + 1, bound)
        x -= w
    bound = bounds[-1][0]
    return rng.randint(band_lower(bound) + 1, bound)


def schedule(mix, hours, scale, seed):
    """Every due request as (seconds from start, kind, n), sorted. Deterministic."""
    rng = random.Random(f"{seed}:schedule")
    rates = dict(mix["per_hour"])
    rates["mpu"] = mix["multipart"]["uploads_per_hour"]
    rates.pop("part", None)
    rates.pop("mpu_create", None)
    expected = sum(rates.get(k, 0.0) for k in KINDS) * scale * hours
    if (
        not math.isfinite(expected)
        or expected > MAX_EVENTS
        or any(rates.get(k, 0.0) < 0 for k in KINDS)
    ):
        raise ValueError(
            f"the mix would schedule {expected:.0f} requests; at most {MAX_EVENTS}"
        )
    events = []
    horizon = hours * 3600
    for kind in KINDS:
        rate = rates.get(kind, 0.0) * scale / 3600
        if rate <= 0:
            continue
        t = rng.expovariate(rate)
        n = 0
        while t < horizon:
            events.append((t, kind, n))
            n += 1
            t += rng.expovariate(rate)
    events.sort()
    return events


def upload_size(seed, kind, n, mix):
    """The size of a scheduled upload: a pure function, so the main thread can reserve it."""
    rng = random.Random(f"{seed}:{kind}:{n}")
    if kind == "put":
        return pick_size(rng, mix["put_bands"])
    if kind == "mpu":
        per = mix["multipart"]["parts_per_upload"]
        parts = min(MAX_PARTS, max(1, int(per) + (rng.random() < per - int(per))))
        return (parts - 1) * PART + rng.randint(1, PART)
    return 0


def not_replayed(mix):
    rates = dict(mix["per_hour"])
    skip = {
        k: v
        for k, v in rates.items()
        if k not in KINDS and k not in ("part", "mpu_create")
    }
    return skip


class Ledger:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        self.db.execute("""CREATE TABLE IF NOT EXISTS objects (key TEXT PRIMARY KEY, size INTEGER NOT NULL,
            sha256 TEXT NOT NULL, created REAL NOT NULL, deleted REAL, seed INTEGER NOT NULL DEFAULT 0)""")
        self.db.execute(
            "CREATE INDEX IF NOT EXISTS live_size ON objects (size) WHERE deleted IS NULL"
        )

    def add(self, key, size, sha, seed=False):
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO objects VALUES (?,?,?,?,NULL,?)",
                (key, size, sha, time.time(), int(seed)),
            )

    def delete(self, key):
        with self.lock:
            self.db.execute(
                # The first deletion time stands: a later purge must not lengthen a lifetime.
                "UPDATE objects SET deleted=? WHERE key=? AND deleted IS NULL",
                (time.time(), key),
            )

    def pick(self, rng, lo=0, hi=None, deletable=False, exclude=()):
        """A live object, uniform, with size in (lo, hi] when one exists, else the nearest.
        Keys in `exclude` (being read or deleted) are never picked."""
        with self.lock:
            q = "SELECT key, size, sha256 FROM objects WHERE deleted IS NULL" + (
                " AND seed=0" if deletable else ""
            )
            rows = self.db.execute(
                q + " AND size>? AND size<=? ORDER BY key",
                (lo, hi if hi is not None else 1 << 62),
            ).fetchall()
            rows = [r for r in rows if r[0] not in exclude]
            if not rows:
                rows = self.db.execute(
                    q + " ORDER BY abs(size-?) , key LIMIT 64",
                    ((lo + (hi or lo)) // 2,),
                ).fetchall()
                rows = [r for r in rows if r[0] not in exclude][:8]
        return rng.choice(rows) if rows else None

    def live(self):
        with self.lock:
            return self.db.execute(
                "SELECT key, size, sha256 FROM objects WHERE deleted IS NULL ORDER BY key"
            ).fetchall()

    def stats(self):
        with self.lock:
            n, b = self.db.execute(
                "SELECT count(*), coalesce(sum(size),0) FROM objects WHERE deleted IS NULL"
            ).fetchone()
        return {"live_objects": n, "live_bytes": b}


class Replay:
    def __init__(self, a, client=None):
        self.a = a
        self.state = Path(a.state)
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.host = check_endpoint(a.endpoint)
        if not BUCKET.fullmatch(a.bucket):
            raise ValueError("invalid bucket name")
        self.meta = self.load_meta()
        self.seed = self.meta["seed"]
        self.prefix = f"replay-{self.meta['run_id']}/"
        self.ledger = Ledger(self.state / "ledger.sqlite")
        self.s3 = client or self.client()
        ops = self.state / "ops.jsonl"
        torn = (
            ops.exists() and ops.stat().st_size and not ops.read_bytes().endswith(b"\n")
        )
        self.out = open(ops, "a", buffering=1)
        if torn:
            self.out.write(
                "\n"
            )  # a line cut off by a crash must not swallow the next row
        self.lock = threading.Lock()
        self.local = threading.local()
        self.reading, self.deleting = Counter(), set()
        self.done = set()
        self.c = self.recount()
        self.reserved = 0

    def load_meta(self):
        p = self.state / "meta.json"
        if p.exists():
            if not (self.state / "ledger.sqlite").exists():
                raise ValueError("this state directory has a run but no ledger")
            meta = json.loads(p.read_text())
            if meta["endpoint"] != self.a.endpoint or meta["bucket"] != self.a.bucket:
                raise ValueError(
                    "this state directory belongs to another endpoint or bucket"
                )
            return meta
        if getattr(self.a, "action", "run") != "run":
            raise ValueError("no run in this state directory")
        seed = getattr(self.a, "seed", None)
        if seed is None:
            seed = random.SystemRandom().getrandbits(48)
        # The prefix is the run's own, whatever the seed: two runs never share keys.
        meta = {
            "endpoint": self.a.endpoint,
            "bucket": self.a.bucket,
            "seed": seed,
            "run_id": f"{random.SystemRandom().getrandbits(48):012x}",
        }
        p.write_text(json.dumps(meta) + "\n")
        return meta

    def close(self):
        self.out.close()
        self.ledger.db.close()

    def recount(self):
        """The counters of earlier sessions of this run, so a restart keeps its totals."""
        c = Counter()
        p = self.state / "ops.jsonl"
        if p.exists():
            for line in p.read_text().splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue  # a line cut off by a crash
                c[f"{row['kind']}:{row['status']}"] += 1
                if "ev" in row:
                    self.done.add(row["ev"])
                if row["status"] == "ok" and row["kind"] in ("put", "mpu", "seed"):
                    c["bytes_up"] += row.get("size", 0)
                if row["status"] == "ok" and row["kind"] in ("get", "verify"):
                    c["bytes_down"] += row.get("size", 0)
        return c

    def client(self):
        import boto3
        from botocore.config import Config

        s3 = boto3.client(
            "s3",
            endpoint_url=self.a.endpoint,
            region_name="auto",
            config=Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 1},
                connect_timeout=20,
                read_timeout=300,
            ),
        )

        def guard(request, **_):
            if urlsplit(request.url).hostname != self.host:
                raise RuntimeError("refused: request outside the staging endpoint")

        s3.meta.events.register("before-send.s3.*", guard)
        return s3

    def record(self, kind, status, t0, **extra):
        ev = getattr(self.local, "ev", None)
        row = {
            **({"ev": ev} if ev else {}),
            "run_id": self.meta["run_id"],
            "t": round(time.time(), 3),
            "kind": kind,
            "status": status,
            "ms": round((time.time() - t0) * 1000, 1),
            **extra,
        }
        with self.lock:
            self.c[f"{kind}:{status}"] += 1
            if ev:
                self.done.add(ev)
            if kind in ("put", "mpu", "seed") and status == "ok":
                self.c["bytes_up"] += extra.get("size", 0)
            if kind in ("get", "verify") and status == "ok":
                self.c["bytes_down"] += extra.get("size", 0)
            self.out.write(json.dumps(row) + "\n")

    def call(self, fn, **kw):
        """One S3 call, retrying 503 SlowDown and connection failures with back-off."""
        from botocore.exceptions import BotoCoreError, ClientError

        for attempt in range(ATTEMPTS):
            try:
                return fn(**kw), None
            except ClientError as e:
                code = e.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
                if code == 503 and attempt + 1 < ATTEMPTS:
                    with self.lock:
                        self.c["retry_503"] += 1
                    after = (
                        e.response.get("ResponseMetadata", {})
                        .get("HTTPHeaders", {})
                        .get("retry-after", "")
                    )
                    time.sleep(min(int(after), 60) if after.isdigit() else 2**attempt)
                    continue
                return None, code or e.response.get("Error", {}).get("Code", "error")
            except BotoCoreError as e:
                if attempt + 1 < ATTEMPTS:
                    with self.lock:
                        self.c["retry_conn"] += 1
                    time.sleep(2**attempt)
                    continue
                return None, type(e).__name__

    # Operations.
    def put(self, key, size, kind="put", seed_obj=False):
        t0 = time.time()
        if size > SINGLE_MAX:
            return self.mpu(key, size, kind, seed_obj)
        body = b"".join(payload(self.seed, key, size))
        sha = hashlib.sha256(body).hexdigest()
        _, err = self.call(self.s3.put_object, Bucket=self.a.bucket, Key=key, Body=body)
        if err is None:
            self.ledger.add(key, size, sha, seed_obj)
        self.record(kind, "ok" if err is None else f"err:{err}", t0, size=size)

    def mpu(self, key, size, kind="mpu", seed_obj=False):
        t0 = time.time()
        r, err = self.call(
            self.s3.create_multipart_upload, Bucket=self.a.bucket, Key=key
        )
        if err is not None:
            return self.record(kind, f"err:create:{err}", t0, size=size)
        uid = r["UploadId"]
        h = hashlib.sha256()
        parts, buf, n = [], bytearray(), 0
        stream = payload(self.seed, key, size)

        def send(data):
            nonlocal n
            n += 1
            res, e = self.call(
                self.s3.upload_part,
                Bucket=self.a.bucket,
                Key=key,
                UploadId=uid,
                PartNumber=n,
                Body=bytes(data),
            )
            if e is not None:
                raise RuntimeError(f"part:{e}")
            parts.append({"PartNumber": n, "ETag": res["ETag"]})

        try:
            for chunk in stream:
                h.update(chunk)
                buf += chunk
                while len(buf) >= PART:
                    send(buf[:PART])
                    del buf[:PART]
            if buf or not parts:
                send(buf)
            _, err = self.call(
                self.s3.complete_multipart_upload,
                Bucket=self.a.bucket,
                Key=key,
                UploadId=uid,
                MultipartUpload={"Parts": parts},
            )
            if err is not None:
                raise RuntimeError(f"complete:{err}")
        except RuntimeError as e:
            self.call(
                self.s3.abort_multipart_upload,
                Bucket=self.a.bucket,
                Key=key,
                UploadId=uid,
            )
            return self.record(kind, f"err:{e}", t0, size=size, parts=n)
        self.ledger.add(key, size, h.hexdigest(), seed_obj)
        self.record(kind, "ok", t0, size=size, parts=n)

    def get(self, key, size, sha, kind="get"):
        t0 = time.time()
        r, err = self.call(self.s3.get_object, Bucket=self.a.bucket, Key=key)
        if err is not None:
            return self.record(kind, f"err:{err}", t0, size=size)
        h, got = hashlib.sha256(), 0
        try:
            for chunk in r["Body"].iter_chunks(CHUNK):
                h.update(chunk)
                got += len(chunk)
        except Exception as e:  # a body cut off mid-stream
            return self.record(
                kind, f"err:body:{type(e).__name__}", t0, size=size, got=got
            )
        if got != size or h.hexdigest() != sha:
            return self.record(kind, "sha_mismatch", t0, size=size, got=got, key=key)
        self.record(kind, "ok", t0, size=size)

    def reserved_event(self, kind, n, mix, size):
        try:
            return self.run_event(kind, n, mix)
        finally:
            with self.lock:
                self.reserved -= size

    def run_event(self, kind, n, mix):
        self.local.ev = f"{kind}:{n}"
        try:
            return self.event(kind, n, mix)
        except Exception as e:  # recorded, never lost in a worker thread
            self.record(kind, f"err:exception:{type(e).__name__}", time.time())
        finally:
            self.local.ev = None

    def event(self, kind, n, mix):
        rng = random.Random(f"{self.seed}:{kind}:{n}")
        t0 = time.time()
        if kind == "put":
            return self.put(
                f"{self.prefix}o/p{n:08d}", upload_size(self.seed, kind, n, mix)
            )
        if kind == "mpu":
            return self.mpu(
                f"{self.prefix}o/m{n:08d}", upload_size(self.seed, kind, n, mix)
            )
        if kind == "get":
            bound = pick_size(
                random.Random(f"{self.seed}:getband:{n}"),
                {k: v for k, v in mix["get_bands"].items()},
            )
            bands = mix["get_bands"]
            up = min((int(b) for b in bands if int(b) >= bound), default=bound)
            obj = self.hold(rng, band_lower(up), up)
            if obj is None:
                return self.record(kind, "skip:empty", t0)
            try:
                return self.get(*obj)
            finally:
                self.release(obj[0])
        if kind == "head":
            obj = self.hold(rng)
            if obj is None:
                return self.record(kind, "skip:empty", t0)
            try:
                _, err = self.call(
                    self.s3.head_object, Bucket=self.a.bucket, Key=obj[0]
                )
            finally:
                self.release(obj[0])
            return self.record(kind, "ok" if err is None else f"err:{err}", t0)
        if kind in ("head_missing", "get_missing", "delete_missing"):
            key = f"{self.prefix}missing/{kind}/{n:08d}"
            fn = {
                "head_missing": self.s3.head_object,
                "get_missing": self.s3.get_object,
                "delete_missing": self.s3.delete_object,
            }[kind]
            _, err = self.call(fn, Bucket=self.a.bucket, Key=key)
            ok = err == 404 or (kind == "delete_missing" and err is None)
            return self.record(kind, "ok" if ok else f"err:{err}", t0)
        if kind == "list":
            _, err = self.call(
                self.s3.list_objects_v2,
                Bucket=self.a.bucket,
                Prefix=f"{self.prefix}o/",
                MaxKeys=1000,
            )
            return self.record(kind, "ok" if err is None else f"err:{err}", t0)
        if kind == "delete":
            with self.lock:
                obj = self.ledger.pick(
                    rng, deletable=True, exclude=set(self.reading) | self.deleting
                )
                if obj is not None:
                    self.deleting.add(obj[0])
            if obj is None:
                return self.record(kind, "skip:empty", t0)
            try:
                _, err = self.call(
                    self.s3.delete_object, Bucket=self.a.bucket, Key=obj[0]
                )
                if err is None:
                    self.ledger.delete(obj[0])
            finally:
                with self.lock:
                    self.deleting.discard(obj[0])
            return self.record(kind, "ok" if err is None else f"err:{err}", t0)
        raise ValueError(kind)

    def hold(self, rng, lo=0, hi=None):
        """Pick a live object for a read and keep deletes off it until release()."""
        with self.lock:
            obj = self.ledger.pick(rng, lo, hi, exclude=self.deleting)
            if obj is not None:
                self.reading[obj[0]] += 1
        return obj

    def release(self, key):
        with self.lock:
            self.reading[key] -= 1
            if self.reading[key] <= 0:
                del self.reading[key]

    def seed_corpus(self, mix):
        """Objects for each GET size band the uploads do not produce, so reads keep the measured sizes."""
        if (self.state / "seeded").exists():
            return
        bands = sorted(int(b) for b in mix["get_bands"])
        rng = random.Random(f"{self.seed}:corpus")
        for bound in bands:
            lo = band_lower(bound)
            for i in range(SEED_PER_BAND):
                size = rng.randint(lo + 1, bound)
                if self.c["bytes_up"] + size > self.a.max_upload_gb * 1e9:
                    self.summary({"stopped": "upload ceiling reached while seeding"})
                    sys.exit("upload byte ceiling reached while seeding")
                self.put(
                    f"{self.prefix}seed/{bound}-{i}", size, kind="seed", seed_obj=True
                )
        (self.state / "seeded").write_text(datetime.now(UTC).isoformat() + "\n")

    def summary(self, extra=None):
        with self.lock:
            c = dict(self.c)
        errors = sum(v for k, v in c.items() if ":err" in k)
        mismatches = sum(v for k, v in c.items() if k.endswith(":sha_mismatch"))
        p = self.state / "summary.json"
        old = json.loads(p.read_text()) if p.exists() else {}
        s = {
            **old,  # keeps what earlier sessions recorded (finished, skipped, verified)
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "run_id": self.meta["run_id"],
            "counts": c,
            "errors": errors,
            "sha_mismatches": mismatches,
            **self.ledger.stats(),
            **(extra or {}),
        }
        tmp = self.state / "summary.json.tmp"
        tmp.write_text(json.dumps(s, indent=1, sort_keys=True) + "\n")
        os.replace(
            tmp, self.state / "summary.json"
        )  # a crash never leaves half a summary
        return s

    def pin(self, mix, events):
        """The schedule's inputs, fixed at the first session: a resume must replay the same schedule."""
        pinned = {
            "mix_sha256": hashlib.sha256(
                json.dumps(mix, sort_keys=True).encode()
            ).hexdigest(),
            "hours": self.a.hours,
            "scale": self.a.scale,
        }
        p = self.state / "meta.json"
        meta = json.loads(p.read_text())
        if meta.get("pinned", pinned) != pinned:
            raise ValueError(
                "this run was scheduled with another mix, scale or duration"
            )
        scheduled = dict(Counter(kind for _, kind, _ in events))
        if meta.get("scheduled_by_kind", scheduled) != scheduled:
            raise ValueError("this run's scheduled request counts changed")
        if "scheduled_by_kind" not in meta:
            meta.update(pinned=pinned, scheduled_by_kind=scheduled)
            p.write_text(json.dumps(meta) + "\n")

    def run(self, mix):
        events = schedule(mix, self.a.hours, self.a.scale, self.seed)
        self.pin(mix, events)
        if (self.state / "started").exists():
            start = float((self.state / "started").read_text())
            elapsed = time.time() - start
        else:
            self.seed_corpus(mix)
            start = time.time()
            (self.state / "started").write_text(f"{start}\n")
            elapsed = 0
        # Due before this session started and never recorded: lost to an interruption.
        skipped = sum(
            1 for t, k, n in events if t < elapsed and f"{k}:{n}" not in self.done
        )
        meta = {
            "start": datetime.fromtimestamp(start, UTC).isoformat(timespec="seconds"),
            "scheduled": len(events),
            "skipped_on_resume": skipped,
            "finished": False,
            "scale": self.a.scale,
            "hours": self.a.hours,
            "not_replayed_per_hour": not_replayed(mix),
        }
        cap = self.a.max_upload_gb * 1e9
        last = time.time()
        with ThreadPoolExecutor(self.a.concurrency) as pool:
            pending = []
            for t, kind, n in events:
                if t < elapsed:
                    continue
                delay = start + t - time.time()
                if delay > 0:
                    time.sleep(delay)
                size = upload_size(self.seed, kind, n, mix)
                with self.lock:
                    over = self.c["bytes_up"] + self.reserved + size > cap
                    if not over:
                        self.reserved += size
                if over:
                    pool.shutdown(wait=True, cancel_futures=True)
                    self.summary(meta | {"stopped": "upload ceiling reached"})
                    sys.exit("upload byte ceiling reached before the workload ended")
                pending = [f for f in pending if not f.done()]
                while len(pending) >= self.a.concurrency * 4:
                    time.sleep(0.05)
                    pending = [f for f in pending if not f.done()]
                pending.append(pool.submit(self.reserved_event, kind, n, mix, size))
                if time.time() - last > SUMMARY_EVERY:
                    self.summary(meta)
                    last = time.time()
        (self.state / "finished").write_text(datetime.now(UTC).isoformat() + "\n")
        return self.summary(meta | {"finished": True})

    def verify(self):
        if not (self.state / "finished").exists():
            sys.exit(
                "verify: the replay has not finished; never verify beside a running replay"
            )
        live = self.ledger.live()
        before = self.c["verify:ok"]
        started = datetime.now(UTC).isoformat(timespec="seconds")
        with ThreadPoolExecutor(self.a.concurrency) as pool:
            list(pool.map(lambda o: self.get(*o, kind="verify"), live))
        s = self.summary(
            {
                "verify_started_at": started,
                "verified_objects": len(live),
                "verified_ok": self.c["verify:ok"] - before,
                "verified_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
        )
        return s

    def cleanup(self):
        r, err = self.call(self.s3.get_bucket_versioning, Bucket=self.a.bucket)
        if err is not None and err != 501:
            # Plain deletes in a versioned bucket only add delete markers: never guess.
            sys.exit(f"cleanup: bucket versioning status unknown ({err})")
        self.abort_uploads()
        if err is None and r.get("Status") in ("Enabled", "Suspended"):
            return self.cleanup_versions()
        token, n = None, 0
        while True:
            kw = {"Bucket": self.a.bucket, "Prefix": self.prefix}
            if token:
                kw["ContinuationToken"] = token
            r, err = self.call(self.s3.list_objects_v2, **kw)
            if err is not None:
                sys.exit(f"cleanup listing failed: {err}")
            for o in r.get("Contents", []):
                if not o["Key"].startswith(self.prefix):
                    sys.exit(
                        "cleanup: the listing returned a key outside the run prefix"
                    )
                _, err = self.call(
                    self.s3.delete_object, Bucket=self.a.bucket, Key=o["Key"]
                )
                if err is None:
                    self.ledger.delete(o["Key"])
                    n += 1
            token = r.get("NextContinuationToken")
            if not token:
                break
        r, _ = self.call(
            self.s3.list_objects_v2, Bucket=self.a.bucket, Prefix=self.prefix
        )
        left = r.get("KeyCount", 0) if r else -1
        print(json.dumps({"deleted": n, "left_under_prefix": left}))
        return left

    def abort_uploads(self):
        """Abort the run's unfinished multipart uploads, so no orphaned parts stay billed."""
        for _ in range(10_000):
            r, err = self.call(
                self.s3.list_multipart_uploads, Bucket=self.a.bucket, Prefix=self.prefix
            )
            if err is not None:
                sys.exit(f"cleanup: listing unfinished uploads failed ({err})")
            uploads = r.get("Uploads", [])
            if not uploads:
                return
            for u in uploads:
                if not u["Key"].startswith(self.prefix):
                    sys.exit(
                        "cleanup: the upload listing returned a key outside the run prefix"
                    )
                _, err = self.call(
                    self.s3.abort_multipart_upload,
                    Bucket=self.a.bucket,
                    Key=u["Key"],
                    UploadId=u["UploadId"],
                )
                if err is not None and err != 404:
                    sys.exit(f"cleanup: aborting an unfinished upload failed ({err})")
        sys.exit("cleanup: unfinished uploads keep reappearing")

    def cleanup_versions(self):
        """A versioned bucket: delete every version and delete marker under the prefix."""
        n = 0
        seen = set()
        while True:
            r, err = self.call(
                self.s3.list_object_versions, Bucket=self.a.bucket, Prefix=self.prefix
            )
            if err is not None:
                sys.exit(f"cleanup version listing failed: {err}")
            items = r.get("Versions", []) + r.get("DeleteMarkers", [])
            if not items:
                break
            for o in items:
                if not o["Key"].startswith(self.prefix):
                    sys.exit(
                        "cleanup: the version listing returned a key outside the run prefix"
                    )
                if (o["Key"], o["VersionId"]) in seen:
                    sys.exit("cleanup: a deleted version is still listed")
                seen.add((o["Key"], o["VersionId"]))
                _, err = self.call(
                    self.s3.delete_object,
                    Bucket=self.a.bucket,
                    Key=o["Key"],
                    VersionId=o["VersionId"],
                )
                if err is None:
                    self.ledger.delete(o["Key"])
                    n += 1
                else:
                    sys.exit(f"cleanup version delete failed: {err}")
        r, err = self.call(
            self.s3.list_object_versions, Bucket=self.a.bucket, Prefix=self.prefix
        )
        left = (
            -1
            if err is not None
            else len(r.get("Versions", []) + r.get("DeleteMarkers", []))
        )
        print(json.dumps({"deleted_versions": n, "left_under_prefix": left}))
        return left


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=("run", "verify", "summary", "cleanup"))
    ap.add_argument("--state", required=True)
    ap.add_argument("--endpoint")
    ap.add_argument("--bucket")
    ap.add_argument("--mix")
    ap.add_argument("--hours", type=float, default=72)
    ap.add_argument("--scale", type=float, default=1.0)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--max-upload-gb", type=float, default=60)
    a = ap.parse_args(argv)
    if a.action == "summary":
        print((Path(a.state) / "summary.json").read_text())
        return
    if not a.endpoint or not a.bucket:
        ap.error("--endpoint and --bucket are required")
    if (
        not 0 < a.scale <= 100
        or not 0 < a.hours <= 24 * 14
        or not 1 <= a.concurrency <= 32
        or not 0 < a.max_upload_gb <= MAX_UPLOAD_GB
    ):
        ap.error(
            f"scale 0-100, hours up to 14 days, concurrency 1-32, max-upload-gb 0-{MAX_UPLOAD_GB}"
        )
    r = Replay(a)
    if a.action == "run":
        if not a.mix:
            ap.error("--mix is required")
        s = r.run(json.loads(Path(a.mix).read_text()))
    elif a.action == "verify":
        s = r.verify()
    else:
        sys.exit(0 if r.cleanup() == 0 else 1)
    print(
        json.dumps(
            {
                k: s[k]
                for k in ("errors", "sha_mismatches", "live_objects", "live_bytes")
            }
        )
    )
    sys.exit(1 if s["errors"] or s["sha_mismatches"] else 0)


if __name__ == "__main__":
    main()
