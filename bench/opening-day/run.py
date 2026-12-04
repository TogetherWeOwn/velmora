#!/usr/bin/env python3
"""Run the opening-day S3 workload against a separately verified staging deployment."""

import argparse
import hashlib
import json
import math
import re
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

RAMP = 600
HOLD = 1200
PART_BYTES = 16 * 1024 * 1024
PARALLEL_PARTS = 4
LARGE_ACCOUNTS = 10
COUNTS = {"founding": 50, "payg": 300}
SMALL_BYTES = (1_000, 4_000, 64_000, 256_000, 1_000_000)
RETRY_AFTER = re.compile(r"[1-9][0-9]{0,8}")
RUN_NAME = re.compile(r"[a-z0-9][a-z0-9-]{7,39}")
BUCKET = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
FAIRNESS_BURSTS = 12
MIB = 1024 * 1024


@dataclass(frozen=True)
class Account:
    index: int
    plan: str | None
    bucket: str
    key_id: str
    secret: str


def validate_staging(origin, expected):
    parsed = urlsplit(origin)
    host = parsed.hostname or ""
    if (
        origin != expected
        or origin != f"https://{host}"
        or not re.fullmatch(
            r"(?:s3-staging|staging-s3)(?:-[a-z0-9-]+)?\.[a-z0-9.-]+", host
        )
    ):
        raise ValueError(
            "the manifest must match the explicitly selected HTTPS staging S3 origin"
        )


def fixture_data(path):
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("set fixture credentials file permissions to 0600")
    return json.loads(path.read_text())


def manifest(path, expected):
    data = fixture_data(path)
    validate_staging(data["origin"], expected)
    rows = [
        Account(i, row["plan"], row["bucket"], row["key_id"], row["secret"])
        for i, row in enumerate(data["accounts"])
    ]
    if Counter(row.plan for row in rows) != COUNTS:
        raise ValueError(
            "expected exactly 50 Founding and 300 paid PAYG fixture accounts"
        )
    if len({row.key_id for row in rows}) != len(rows) or len(
        {row.bucket for row in rows}
    ) != len(rows):
        raise ValueError("each fixture account requires a distinct key and bucket")
    if any(
        not row.key_id or not row.secret or not BUCKET.fullmatch(row.bucket)
        for row in rows
    ):
        raise ValueError(
            "fixture accounts require nonempty credentials and path-style bucket names"
        )
    return rows


def fairness_manifest(path, expected):
    data = fixture_data(path)
    origin = data["origin"]
    local = re.fullmatch(r"https?://127\.0\.0\.1:[1-9][0-9]{0,4}", origin)
    site = re.fullmatch(
        r"https://ts-velmora-[a-z0-9]+-s3\.[a-z0-9-]+\.workers\.dev", origin
    )
    if site or (local and urlsplit(origin).port):
        if origin != expected:
            raise ValueError("the fairness manifest must match the selected origin")
    else:
        validate_staging(origin, expected)

    tenants = data["tenants"]
    key_counts = sorted(len(t["keys"]) for t in tenants)
    if (
        not 3 <= len(tenants) <= 5
        or key_counts.count(1) != len(tenants) - 1
        or not 2 <= key_counts[-1] <= 4
    ):
        raise ValueError("use one tenant with 2–4 keys and 2–4 single-key tenants")
    buckets = set()
    key_ids = set()
    groups = []
    for row in tenants:
        bucket = row["bucket"]
        if not BUCKET.fullmatch(bucket) or bucket in buckets:
            raise ValueError("each tenant requires a distinct path-style bucket")
        buckets.add(bucket)
        group = []
        for key in row["keys"]:
            key_id, secret = key["key_id"], key["secret"]
            if not isinstance(key_id, str) or not key_id or key_id in key_ids:
                raise ValueError("each key requires a distinct access key ID")
            if not isinstance(secret, str) or not secret:
                raise ValueError("each key requires a secret")
            group.append(Account(len(key_ids), None, bucket, key_id, secret))
            key_ids.add(key_id)
        groups.append(group)
    return groups


def payload(key, size, part=0):
    return hashlib.shake_256(f"{key}:{part}".encode()).digest(size)


def send_error(error):
    if isinstance(error, ClientError):
        response = error.response
        code = response.get("Error", {}).get("Code", "")
        # Report known error classes without emitting any server-controlled strings.
        known = {
            "SlowDown",
            "ServiceUnavailable",
            "InternalError",
            "AccessDenied",
            "InvalidAccessKeyId",
            "NoSuchKey",
            "NoSuchUpload",
            "QuotaExceeded",
        }
        meta = response.get("ResponseMetadata", {})
        retry_after = str(meta.get("HTTPHeaders", {}).get("retry-after", ""))
        return (
            meta.get("HTTPStatusCode", 0),
            code if code in known else "Other",
            bool(RETRY_AFTER.fullmatch(retry_after)),
        )
    return 0, type(error).__name__, False


class BudgetExhausted(Exception):
    pass


@dataclass
class DownloadProgress:
    bytes_read: int = 0
    ray: str | None = None


def cf_ray(value):
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"([0-9a-f]{16,32})(?:-[a-z]{3})?", value, re.IGNORECASE)
    return match[1].lower() if match else None


def s3_request_id(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{19}-local", value):
        return value
    return cf_ray(value)


class Run:
    def __init__(self, receipt, upload_limit):
        self.receipt = receipt
        self.upload_limit = upload_limit
        self.offered_bytes = 0
        self.started = None
        self.stop = threading.Event()
        self.lock = threading.Lock()

    def elapsed(self):
        return time.monotonic() - self.started if self.started is not None else None

    def remaining(self):
        return max(0, RAMP + HOLD - self.elapsed())

    def reserve(self, size):
        with self.lock:
            if self.offered_bytes + size > self.upload_limit:
                self.stop.set()
                raise BudgetExhausted
            self.offered_bytes += size

    def record(self, **point):
        with self.lock:
            self.receipt.write(json.dumps(point, separators=(",", ":")) + "\n")

    def call(self, operation, actor, fn, size=0, *, download=None, burst=None):
        if size:
            self.reserve(size)
        offset = self.elapsed()
        started = time.monotonic()
        headers = {}
        try:
            response = fn()
            headers = response["ResponseMetadata"].get("HTTPHeaders", {})
            status, code, retry = (
                response["ResponseMetadata"]["HTTPStatusCode"],
                "",
                False,
            )
        except (BotoCoreError, ClientError, OSError) as error:
            status, code, retry = send_error(error)
            response = None
            if isinstance(error, ClientError):
                headers = error.response.get("ResponseMetadata", {}).get(
                    "HTTPHeaders", {}
                )
                if download is not None:
                    download.ray = cf_ray(headers.get("cf-ray", ""))
        detail = {}
        if burst is not None:
            detail = {
                "burst": burst,
                "request_id": s3_request_id(headers.get("x-amz-request-id")),
                "retry_after_seconds": int(headers["retry-after"]) if retry else None,
            }
        self.record(
            op=operation,
            actor=actor,
            start=offset,
            end=self.elapsed(),
            seconds=time.monotonic() - started,
            status=status,
            code=code,
            retry_after=retry,
            bytes=size if response is not None else 0,
            offered_upload_bytes=size,
            download_bytes=download.bytes_read if download is not None else 0,
            cf_ray=download.ray
            if download is not None
            else cf_ray(headers.get("cf-ray")),
            download_verified=response is not None and response.get("matches", False)
            if download is not None
            else None,
            first_byte=response.get("first_byte") if response is not None else None,
            **detail,
        )
        return response

    def verify(
        self, client, account, key, expected_size, expected_hash, op, required=True
    ):
        def read(progress):
            started = time.monotonic()
            response = client.get_object(Bucket=account.bucket, Key=key)
            headers = response["ResponseMetadata"].get("HTTPHeaders", {})
            progress.ray = cf_ray(headers.get("cf-ray", ""))
            digest = hashlib.sha256()
            with closing(response["Body"]) as body:
                first = body.read(1)
                response["first_byte"] = time.monotonic() - started
                progress.bytes_read = len(first)
                digest.update(first)
                for piece in body.iter_chunks(chunk_size=1024 * 1024):
                    progress.bytes_read += len(piece)
                    digest.update(piece)
            response["matches"] = (
                progress.bytes_read == expected_size
                and digest.digest() == expected_hash
            )
            return response

        def attempt():
            progress = DownloadProgress()
            return self.call(
                op, account.index, partial(read, progress), download=progress
            )

        response = attempt()
        if response is None and required:
            # An acknowledged write must be readable even if the first check
            # encountered transient backpressure.
            for delay in (1, 3):
                if self.stop.wait(delay):
                    break
                response = attempt()
                if response is not None:
                    break
        if response is None and not required:
            return False
        success = response is not None and response["matches"]
        self.record(
            op="integrity",
            actor=account.index,
            start=self.elapsed(),
            result="verified" if success else "mismatch" if response else "unreadable",
            verification_op=op,
        )
        if not success:
            self.stop.set()
        return success


def small_put(run, client, account, key, size, op="PutObject"):
    data = payload(key, size)
    put = partial(client.put_object, Bucket=account.bucket, Key=key, Body=data)
    if run.call(op, account.index, put, size):
        get_op = "GetSeed" if op == "PutSeed" else "GetSmallObject"
        return run.verify(
            client, account, key, size, hashlib.sha256(data).digest(), get_op
        )
    return False


def multipart(run, client, account, key, total, pool):
    target = {"Bucket": account.bucket, "Key": key}
    initiated = run.call(
        "CreateMultipartUpload",
        account.index,
        partial(client.create_multipart_upload, **target),
    )
    if initiated is None:
        return
    upload = {**target, "UploadId": initiated["UploadId"]}
    parts = []
    digest = hashlib.sha256()
    completed = False
    try:

        def send(part, data):
            return run.call(
                "UploadPart",
                account.index,
                partial(client.upload_part, **upload, PartNumber=part, Body=data),
                len(data),
            )

        size_left = total
        while size_left and run.remaining() and not run.stop.is_set():
            group = []
            for index in range(1, PARALLEL_PARTS + 1):
                if not size_left:
                    break
                part = len(parts) + index
                size = min(PART_BYTES, size_left)
                data = payload(key, size, part)
                digest.update(data)
                size_left -= size
                group.append((part, pool.submit(send, part, data)))
            wait([future for _, future in group])
            for part, future in group:
                result = future.result()
                if result is None:
                    return
                parts.append({"PartNumber": part, "ETag": result["ETag"]})
        if size_left:
            return
        result = run.call(
            "CompleteMultipartUpload",
            account.index,
            partial(
                client.complete_multipart_upload,
                **upload,
                MultipartUpload={"Parts": parts},
            ),
        )
        completed = result is not None
        if completed:
            run.verify(
                client, account, key, total, digest.digest(), "GetMultipartObject"
            )
    finally:
        if not completed:
            run.call(
                "AbortMultipartUpload",
                account.index,
                partial(client.abort_multipart_upload, **upload),
            )


def account_work(run, client, account, prefix, launch_at, large_rank):
    if run.stop.wait(max(0, launch_at - run.elapsed())):
        return
    seed = f"{prefix}seed"
    seed_hash = hashlib.sha256(payload(seed, SMALL_BYTES[0])).digest()

    def downloads():
        while run.remaining() and not run.stop.is_set():
            run.verify(
                client,
                account,
                seed,
                SMALL_BYTES[0],
                seed_hash,
                "GetConcurrent",
                required=False,
            )
            run.stop.wait(min(2, run.remaining()))

    with ThreadPoolExecutor(max_workers=PARALLEL_PARTS + 1) as pool:
        background = pool.submit(downloads)
        n = 0
        while run.remaining() and not run.stop.is_set():
            n += 1
            key = f"{prefix}object-{n}"
            if large_rank is None:
                small_put(
                    run,
                    client,
                    account,
                    key,
                    SMALL_BYTES[(account.index + n) % len(SMALL_BYTES)],
                )
            else:
                total = (1 + (large_rank + n - 1) % 5) * 10**9
                multipart(run, client, account, key, total, pool)
            run.stop.wait(min(1, run.remaining()))
        background.result()


def summarize(path):
    groups = defaultdict(
        lambda: {
            "total": 0,
            "status": Counter(),
            "code": Counter(),
            "seconds": [],
            "successful_seconds": [],
            "first_byte": [],
            "non503_5xx": 0,
            "bad_503": 0,
            "offered_upload_bytes": 0,
        }
    )
    integrity = defaultdict(Counter)
    markers = {}
    finished = defaultdict(Counter)
    windows = defaultdict(Counter)
    with path.open() as receipt:
        for line in receipt:
            point = json.loads(line)
            op = point["op"]
            if op == "marker":
                markers[point["name"]] = point["utc"]
                continue
            if op == "integrity":
                integrity[point.get("verification_op", "unknown")][point["result"]] += 1
                continue
            began, ended = point["start"], point["end"]
            phase = (
                "setup"
                if began is None
                else "ramp"
                if began < RAMP
                else "hold"
                if began < RAMP + HOLD
                else "drain"
            )
            row = groups[phase, op]
            status = point["status"]
            row["total"] += 1
            row["offered_upload_bytes"] += point.get(
                "offered_upload_bytes", point["bytes"]
            )
            row["status"][status] += 1
            if point["code"]:
                row["code"][point["code"]] += 1
            row["non503_5xx"] += 500 <= status < 600 and status != 503
            row["bad_503"] += status == 503 and (
                point["code"] != "SlowDown" or not point["retry_after"]
            )
            row["seconds"].append(point["seconds"])
            if 200 <= status < 300:
                row["successful_seconds"].append(point["seconds"])
            if point.get("first_byte") is not None:
                row["first_byte"].append(point["first_byte"])
            end_phase = (
                "setup"
                if ended is None
                else "ramp"
                if ended < RAMP
                else "hold"
                if ended < RAMP + HOLD
                else "drain"
            )
            finish = finished[end_phase, op]
            finish.update(
                requests=1, upload=point["bytes"], download=point["download_bytes"]
            )
            if ended is not None and RAMP <= ended < RAMP + HOLD:
                windows[int((ended - RAMP) // 60)][point["actor"]] += point["bytes"]

    by_phase = {}
    for phase, op in sorted(groups.keys() | finished.keys()):
        row = groups[phase, op]
        row["non503_5xx_rate"] = (
            row["non503_5xx"] / row["total"] if row["total"] else None
        )
        for field, prefix in (
            ("seconds", ""),
            ("successful_seconds", "successful_"),
            ("first_byte", ""),
        ):
            samples = sorted(row.pop(field))
            for p in (0.95, 0.99):
                metric = "first_byte_seconds" if field == "first_byte" else "seconds"
                row[f"{prefix}p{int(p * 100)}_{metric}"] = (
                    samples[math.ceil(p * len(samples)) - 1] if samples else None
                )
        duration = {"ramp": RAMP, "hold": HOLD}.get(phase)
        if duration:
            completed = finished[phase, op]
            row.update(
                req_per_second=completed["requests"] / duration,
                upload_MB_per_second=completed["upload"] / duration / 10**6,
                offered_upload_MB_per_second=row["offered_upload_bytes"]
                / duration
                / 10**6,
                download_MB_per_second=completed["download"] / duration / 10**6,
            )
        by_phase.setdefault(phase, {})[op] = row
    shares = {
        minute: max(v.values()) / sum(v.values())
        for minute, v in windows.items()
        if sum(v.values())
    }
    return {
        "markers": markers,
        "operations": by_phase,
        "integrity": integrity,
        "max_upload_byte_share_by_hold_minute": shares,
    }


def verified_both_upload_classes(summary):
    integrity = summary["integrity"]
    return all(
        integrity.get(op, {}).get("verified", 0) > 0
        for op in ("GetSmallObject", "GetMultipartObject")
    )


def cleanup(client, account, prefix):
    target = {"Bucket": account.bucket, "Prefix": prefix}
    for listing in client.get_paginator("list_multipart_uploads").paginate(**target):
        for item in listing.get("Uploads", []):
            if not item["Key"].startswith(prefix):
                raise ValueError("fixture listing escaped the run prefix")
            client.abort_multipart_upload(
                Bucket=account.bucket, Key=item["Key"], UploadId=item["UploadId"]
            )
    for listing in client.get_paginator("list_objects_v2").paginate(**target):
        for item in listing.get("Contents", []):
            if not item["Key"].startswith(prefix):
                raise ValueError("fixture listing escaped the run prefix")
            client.delete_object(Bucket=account.bucket, Key=item["Key"])
    require_empty_prefix(client, account, prefix)


def require_empty_prefix(client, account, prefix):
    target = {"Bucket": account.bucket, "Prefix": prefix}
    uploads = client.list_multipart_uploads(**target)
    objects = client.list_objects_v2(**target)
    if (
        uploads.get("Uploads")
        or uploads.get("IsTruncated")
        or objects.get("Contents")
        or objects.get("KeyCount", 0)
        or objects.get("IsTruncated")
    ):
        raise ValueError("fixture prefix listing is nonempty")


def require_unversioned(client, account):
    if client.get_bucket_versioning(Bucket=account.bucket).get("Status"):
        raise ValueError("fairness requires buckets that have never been versioned")


def fairness_teardown(clients, groups, prefix):
    results = []
    for tenant, (account, *_) in enumerate(groups):
        try:
            require_unversioned(clients[account.index], account)
            cleanup(clients[account.index], account, prefix)
        except (BotoCoreError, ClientError, OSError, ValueError) as error:
            results.append({"tenant": tenant, "error": send_error(error)[1]})
        else:
            results.append({"tenant": tenant, "objects": 0, "multipart_uploads": 0})
    return results


def fairness_bursts(run, clients, accounts, prefix, size):
    admitted = []
    run.started = time.monotonic()
    run.record(op="marker", name="fairness_started", utc=datetime.now(UTC).isoformat())

    def put(account, *, burst, gate):
        client = clients[account.index]
        key = f"{prefix}burst-{burst}-{account.index}"
        data = payload(key, size)
        gate.wait()
        response = run.call(
            "PutObject",
            account.index,
            partial(client.put_object, Bucket=account.bucket, Key=key, Body=data),
            size,
            burst=burst,
        )
        if response and 200 <= response["ResponseMetadata"]["HTTPStatusCode"] < 300:
            return account, key, hashlib.sha256(data).digest()
        return None

    with ThreadPoolExecutor(max_workers=len(accounts)) as pool:
        for burst in range(FAIRNESS_BURSTS):
            gate = threading.Barrier(len(accounts), timeout=5)
            admitted.extend(
                item
                for item in pool.map(partial(put, burst=burst, gate=gate), accounts)
                if item is not None
            )
    run.record(op="marker", name="fairness_finished", utc=datetime.now(UTC).isoformat())
    return sum(
        run.verify(clients[a.index], a, key, size, digest, "GetFairnessObject")
        for a, key, digest in admitted
    )


def fairness_summary(path, groups):
    bursts = defaultdict(list)
    with path.open() as receipt:
        for line in receipt:
            point = json.loads(line)
            if "burst" in point:
                bursts[point["burst"]].append(point)

    def admitted(point):
        return 200 <= point["status"] < 300

    def throttled(point):
        return (
            point["status"] == 503
            and point["code"] == "SlowDown"
            and point["retry_after"]
        )

    rows = [
        {
            "tenant": tenant,
            "keys": len(group),
            "offered": 0,
            "admitted": 0,
            "accepted_bytes": 0,
            "slow_downs": 0,
        }
        for tenant, group in enumerate(groups)
    ]
    by_actor = {a.index: row for row, group in zip(rows, groups) for a in group}
    contended = []
    unexpected = 0
    total_admitted = 0
    for burst, points in bursts.items():
        unexpected += sum(not (admitted(p) or throttled(p)) for p in points)
        total_admitted += sum(admitted(p) for p in points)
        if (
            {p["actor"] for p in points} != by_actor.keys()
            or max(p["start"] for p in points) >= min(p["end"] for p in points)
            or not any(throttled(p) for p in points)
        ):
            continue
        contended.append(burst)
        for point in points:
            row = by_actor[point["actor"]]
            row["offered"] += 1
            row["admitted"] += admitted(point)
            row["accepted_bytes"] += point["bytes"] if admitted(point) else 0
            row["slow_downs"] += throttled(point)
    admitted_under_contention = sum(row["admitted"] for row in rows)
    for row in rows:
        row["admission_rate"] = (
            row["admitted"] / row["offered"] if row["offered"] else None
        )
        row["admission_share"] = (
            row["admitted"] / admitted_under_contention
            if admitted_under_contention
            else None
        )
    return {
        "contended_bursts": sorted(contended),
        "unexpected_put_results": unexpected,
        "accepted_puts": total_admitted,
        "tenants": rows,
    }


def execute_fairness(args, clients, accounts, groups, prefix):
    if args.action == "fairness-cleanup":
        teardown = fairness_teardown(clients, groups, prefix)
        print(json.dumps(teardown, indent=2))
        return int(any("error" in row for row in teardown))

    size = args.put_mib * MIB
    with args.receipt.open("x", buffering=1) as receipt:
        run = Run(receipt, len(accounts) * (FAIRNESS_BURSTS * size + SMALL_BYTES[0]))
        run.record(
            op="fairness_roster", tenants=[[a.index for a in group] for group in groups]
        )
        for account, *_ in groups:
            client = clients[account.index]
            require_unversioned(client, account)
            require_empty_prefix(client, account, prefix)
        try:
            for a in accounts:
                if not small_put(
                    run,
                    clients[a.index],
                    a,
                    f"{prefix}seed-{a.index}",
                    SMALL_BYTES[0],
                    op="PutSeed",
                ):
                    raise ValueError("could not seed and verify every fixture key")
            verified = fairness_bursts(run, clients, accounts, prefix, size)
        finally:
            teardown = fairness_teardown(clients, groups, prefix)
            run.record(
                op="fairness_teardown",
                utc=datetime.now(UTC).isoformat(),
                tenants=teardown,
            )

        summary = fairness_summary(args.receipt, groups)
        passed = (
            bool(summary["contended_bursts"])
            and not summary["unexpected_put_results"]
            and all(row["admitted"] > 0 for row in summary["tenants"])
            and verified == summary["accepted_puts"]
            and not any("error" in row for row in teardown)
        )
        summary.update(verified_puts=verified, teardown=teardown, passed=passed)
        run.record(op="fairness_summary", **summary)
    print(json.dumps(summary, indent=2))
    return int(not passed)


def execute(args, accounts, prefix, *, fairness_groups=None):
    session = boto3.Session()
    config = Config(
        signature_version="s3v4",
        retries={"total_max_attempts": 1},
        s3={"addressing_style": "path"},
        connect_timeout=5,
        read_timeout=30,
        max_pool_connections=PARALLEL_PARTS + 1,
        proxies={}
        if args.staging_origin.startswith(("http://127.0.0.1:", "https://127.0.0.1:"))
        else None,
    )
    clients = [
        session.client(
            "s3",
            region_name="us-east-1",
            endpoint_url=args.staging_origin,
            aws_access_key_id=a.key_id,
            aws_secret_access_key=a.secret,
            config=config,
        )
        for a in accounts
    ]

    def check_destination(request, **_):
        target = urlsplit(request.url)
        if f"{target.scheme}://{target.netloc}" != args.staging_origin:
            raise ValueError("request left the staging S3 origin")

    for client in clients:
        client.meta.events.register("before-send.s3", check_destination)
    if fairness_groups is not None:
        return execute_fairness(args, clients, accounts, fairness_groups, prefix)
    if args.action == "cleanup":
        for client, account in zip(clients, accounts):
            cleanup(client, account, prefix)
        print(f"Verified empty run prefix in {len(accounts)} fixture buckets")
        return 0

    # Interleave plans throughout the ramp. Seed traffic and the drain are
    # recorded separately from the two measurement periods.
    founding_accounts = [a for a in accounts if a.plan == "founding"]
    payg_accounts = [a for a in accounts if a.plan == "payg"]
    ranks = {a.index: rank for rank, a in enumerate(founding_accounts[::5])}
    order = [
        account
        for i, founding in enumerate(founding_accounts)
        for account in [*payg_accounts[6 * i : 6 * i + 6], founding]
    ]
    assert len(ranks) == LARGE_ACCOUNTS

    with args.receipt.open("x", buffering=1) as receipt:
        run = Run(receipt, args.max_upload_gb * 10**9)
        for client, account in zip(clients, accounts):
            if not small_put(
                run, client, account, f"{prefix}seed", SMALL_BYTES[0], op="PutSeed"
            ):
                raise ValueError(
                    "could not seed and verify all staging fixture buckets"
                )
        with ThreadPoolExecutor(max_workers=len(accounts)) as uploaders:
            if args.ramp_start:
                delay = (args.ramp_start - datetime.now(UTC)).total_seconds()
                if delay <= 0:
                    raise ValueError("the shard missed the scheduled ramp start")
                run.stop.wait(delay)
            run.started = time.monotonic()
            run.record(
                op="marker", name="ramp_started", utc=datetime.now(UTC).isoformat()
            )
            try:
                futures = [
                    uploaders.submit(
                        account_work,
                        run,
                        clients[a.index],
                        a,
                        prefix,
                        (i + 1) * RAMP / len(order),
                        ranks.get(a.index),
                    )
                    for i, a in enumerate(order)
                ]
                for future in futures:
                    future.result()
            except BaseException:
                run.stop.set()
                raise
        run.record(
            op="marker",
            name="finished",
            utc=datetime.now(UTC).isoformat(),
            seconds=run.elapsed(),
            stopped=run.stop.is_set(),
        )
    summary = summarize(args.receipt)
    print(json.dumps(summary, indent=2))
    return int(run.stop.is_set() or not verified_both_upload_classes(summary))


def utc_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("use an ISO 8601 UTC timestamp") from error
    if timestamp.tzinfo is None or timestamp.utcoffset().total_seconds() != 0:
        raise argparse.ArgumentTypeError("use an ISO 8601 UTC timestamp")
    return timestamp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    fairness_actions = ("fairness", "fairness-cleanup")
    parser.add_argument(
        "action", choices=("validate", "run", "cleanup", "summarize", *fairness_actions)
    )
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--staging-origin")
    parser.add_argument("--run-id")
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--max-upload-gb", type=int)
    parser.add_argument(
        "--put-mib",
        type=int,
        choices=range(1, 5),
        help="fairness PUT size (default 1 MiB)",
    )
    parser.add_argument(
        "--ramp-start",
        type=utc_timestamp,
        help="shared UTC ramp start for disjoint generator shards",
    )
    args = parser.parse_args()
    if args.action in ("run", "summarize", "fairness") and args.receipt is None:
        parser.error("--receipt is required")
    if args.action == "summarize":
        print(json.dumps(summarize(args.receipt), indent=2))
        return 0
    if args.fixtures is None or args.staging_origin is None:
        parser.error("--fixtures and --staging-origin are required")
    if args.action in ("run", "cleanup", *fairness_actions) and not RUN_NAME.fullmatch(
        args.run_id or ""
    ):
        parser.error("--run-id requires 8–40 lowercase letters, digits or hyphens")
    if args.action == "run" and (args.max_upload_gb is None or args.max_upload_gb < 1):
        parser.error("--max-upload-gb must be positive")
    if args.put_mib is not None and args.action != "fairness":
        parser.error("--put-mib requires the fairness action")
    if args.ramp_start and (
        args.action != "run" or args.ramp_start <= datetime.now(UTC)
    ):
        parser.error("--ramp-start requires a future UTC timestamp and the run action")
    try:
        if args.action in fairness_actions:
            groups = fairness_manifest(args.fixtures, args.staging_origin)
            args.put_mib = args.put_mib or 1
            return execute(
                args,
                [a for group in groups for a in group],
                f"opening-day-fairness-{args.run_id}/",
                fairness_groups=groups,
            )
        accounts = manifest(args.fixtures, args.staging_origin)
        if args.action == "validate":
            print("Validated 350 staging fixture accounts (no requests sent)")
            return 0
        return execute(args, accounts, f"opening-day-{args.run_id}/")
    except KeyboardInterrupt:
        parser.exit(
            130, "Interrupted. Use the same run ID to check and clean up fixtures.\n"
        )
    except BudgetExhausted:
        parser.exit(1, "Upload byte budget exhausted. The workload did not complete.\n")
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        threading.BrokenBarrierError,
        BotoCoreError,
        ClientError,
    ) as error:
        parser.exit(1, f"Opening-day {args.action} stopped ({type(error).__name__}).\n")


if __name__ == "__main__":
    raise SystemExit(main())
