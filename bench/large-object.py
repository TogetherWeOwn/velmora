#!/usr/bin/env python3
"""Measure large-object transfers on an isolated S3 staging deployment."""

import argparse
import hashlib
import io
import json
import math
import re
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    IncompleteReadError,
    ReadTimeoutError,
    ResponseStreamingError,
)

MIB = 1024**2
STAGING = re.compile(
    r"https://(?:velmora-(?:drill|largeup)-[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev"
    r"|(?:s3-staging|staging-s3)(?:-[a-z0-9-]+)?\.[a-z0-9.-]+)"
)


class FixtureStream(io.RawIOBase):
    """Seekable fixture segment, so SDK retries regenerate the same bytes."""

    def __init__(self, seed, start, length):
        super().__init__()
        self.seed = seed
        self.start = start
        self.length = length
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        origin = {io.SEEK_SET: 0, io.SEEK_CUR: self.position, io.SEEK_END: self.length}
        position = origin[whence] + offset
        if not 0 <= position <= self.length:
            raise ValueError("seek outside fixture segment")
        self.position = position
        return position

    def readinto(self, buffer):
        if self.position == self.length or not buffer:
            return 0
        block, offset = divmod(self.start + self.position, MIB)
        size = min(len(buffer), self.length - self.position, MIB - offset)
        data = hashlib.shake_256(self.seed + block.to_bytes(8, "big")).digest(
            offset + size
        )
        buffer[:size] = data[offset:]
        self.position += size
        return size


def report(stage, size, started, **details):
    seconds = time.monotonic() - started
    print(
        json.dumps(
            dict(
                stage=stage,
                bytes=size,
                seconds=seconds,
                mb_s=size / seconds / 1e6,
                **details,
            )
        ),
        flush=True,
    )


def measure_generator(seed, size, part_size, concurrency):
    """Measure fixture production through the same stream used by the SDK."""
    shifts = range(min(concurrency, math.ceil(size / part_size)))

    def consume(part):
        offset = part * part_size
        length = min(part_size, size - offset, 64 * MIB)
        with io.BufferedReader(FixtureStream(seed, offset, length), MIB) as fixture:
            return sum(map(len, blocks(fixture)))

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        generated = sum(executor.map(consume, shifts))
    report("fixture-source", generated, started, concurrency=concurrency)


def upload(client, target, seed, size, part_size, concurrency):
    part_count = math.ceil(size / part_size)
    if part_count > 10_000:
        raise ValueError("object requires more than 10,000 parts")
    started = time.monotonic()
    upload_id = client.create_multipart_upload(**target)["UploadId"]

    def send(number):
        offset = (number - 1) * part_size
        length = min(part_size, size - offset)
        with io.BufferedReader(FixtureStream(seed, offset, length), MIB) as body:
            response = client.upload_part(
                **target,
                UploadId=upload_id,
                PartNumber=number,
                ContentLength=length,
                Body=body,
            )
        return (
            {"PartNumber": number, "ETag": response["ETag"]},
            response["ResponseMetadata"]["RetryAttempts"],
        )

    try:
        parts_started = time.monotonic()
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            parts, retries = zip(*executor.map(send, range(1, part_count + 1)))
        report(
            "upload-parts",
            size,
            parts_started,
            parts=part_count,
            concurrency=concurrency,
            retries=sum(retries),
        )
        complete_started = time.monotonic()
        response = client.complete_multipart_upload(
            **target,
            UploadId=upload_id,
            MultipartUpload={"Parts": list(parts)},
        )
    except (Exception, KeyboardInterrupt):
        try:
            client.abort_multipart_upload(**target, UploadId=upload_id)
        except ClientError as error:
            if error.response["Error"]["Code"] != "NoSuchUpload":
                print(
                    "Multipart abort failed; check staging teardown.", file=sys.stderr
                )
        except BotoCoreError:
            print("Multipart abort failed; check staging teardown.", file=sys.stderr)
        raise
    report("complete", size, complete_started, parts=part_count)
    head = client.head_object(**target, IfMatch=response["ETag"])
    if head["ContentLength"] != size:
        raise ValueError("HEAD length differs from uploaded length")
    report("upload", size, started, concurrency=concurrency)


def blocks(body):
    while block := body.read(MIB):
        yield block


def ranged_blocks(client, target, size, range_size, concurrency):
    ranges = iter(range(0, size, range_size))

    def fetch_once(start):
        stop = min(start + range_size, size)
        response = client.get_object(**target, Range=f"bytes={start}-{stop - 1}")
        with closing(response["Body"]) as body:
            if (
                response["ResponseMetadata"]["HTTPStatusCode"] != 206
                or response.get("ContentRange") != f"bytes {start}-{stop - 1}/{size}"
            ):
                raise ValueError("unexpected GET range response")
            data = body.read()
        if len(data) != stop - start:
            raise IncompleteReadError(
                actual_bytes=len(data), expected_bytes=stop - start
            )
        return data

    def fetch(start):
        for delay in (0.25, 1):
            try:
                return fetch_once(start)
            except (IncompleteReadError, ReadTimeoutError, ResponseStreamingError):
                time.sleep(delay)
        return fetch_once(start)

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        pending = deque(
            executor.submit(fetch, start)
            for _, start in zip(range(concurrency), ranges)
        )
        while pending:
            yield pending.popleft().result()
            start = next(ranges, None)
            if start is not None:
                pending.append(executor.submit(fetch, start))


def digest_stream(stream):
    digest = hashlib.sha256()
    count = 0
    for data in stream:
        count += len(data)
        digest.update(data)
    return count, digest.hexdigest()


def read(client, target, seed, size, range_size, concurrencies):
    head = client.head_object(**target)
    if head["ContentLength"] != size:
        raise ValueError("HEAD length differs from expected fixture length")
    target = target | {"IfMatch": head["ETag"]}
    started = time.monotonic()
    with io.BufferedReader(FixtureStream(seed, 0, size), MIB) as fixture:
        expected = digest_stream(blocks(fixture))
    report("fixture-sha256", size, started, sha256=expected[1])
    for concurrency in concurrencies:
        started = time.monotonic()
        if concurrency == 1:
            response = client.get_object(**target)
            with closing(response["Body"]) as body:
                actual = digest_stream(blocks(body))
        else:
            with closing(
                ranged_blocks(client, target, size, range_size, concurrency)
            ) as stream:
                actual = digest_stream(stream)
        if actual != expected:
            raise ValueError("GET length or SHA-256 differs from the seeded fixture")
        report(
            "get",
            size,
            started,
            concurrency=concurrency,
            sha256=actual[1],
            range_bytes=range_size if concurrency > 1 else None,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--endpoint", required=True, help="isolated HTTPS staging S3 origin"
    )
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--key", required=True, help="a unique staging fixture key")
    parser.add_argument("--size-mib", type=int, default=8192)
    parser.add_argument("--seed", default="large-object-throughput-v1")
    commands = parser.add_subparsers(dest="command", required=True)
    put = commands.add_parser("upload")
    put.add_argument(
        "--part-mib", type=int, default=96, choices=range(5, 100), metavar="5–99"
    )
    put.add_argument(
        "--concurrency", type=int, default=2, choices=range(1, 65), metavar="1–64"
    )
    get = commands.add_parser("read")
    get.add_argument(
        "--range-mib", type=int, default=16, choices=range(1, 65), metavar="1–64"
    )
    get.add_argument(
        "--concurrency",
        type=int,
        nargs="+",
        default=[1, 16],
        choices=range(1, 65),
        metavar="1–64",
    )
    args = parser.parse_args()
    if not STAGING.fullmatch(args.endpoint):
        parser.error("--endpoint must be an isolated HTTPS staging origin")
    if args.size_mib < 1:
        parser.error("--size-mib must be positive")

    concurrency = (
        args.concurrency if args.command == "upload" else max(args.concurrency)
    )
    client = boto3.client(
        "s3",
        endpoint_url=args.endpoint,
        region_name="auto",
        config=Config(
            signature_version="s3v4",
            max_pool_connections=concurrency,
            connect_timeout=15,
            read_timeout=180,
            retries={"mode": "standard", "total_max_attempts": 6},
            s3={"addressing_style": "path"},
        ),
    )
    target = {"Bucket": args.bucket, "Key": args.key}
    seed = hashlib.sha256(args.seed.encode()).digest()
    size = args.size_mib * MIB
    try:
        if args.command == "upload":
            part_size = args.part_mib * MIB
            measure_generator(seed, size, part_size, concurrency)
            upload(client, target, seed, size, part_size, concurrency)
        else:
            read(client, target, seed, size, args.range_mib * MIB, args.concurrency)
    except ClientError as error:
        parser.exit(
            1, f"{error.operation_name} failed ({error.response['Error']['Code']})\n"
        )
    except (BotoCoreError, ValueError) as error:
        parser.exit(1, f"Transfer failed ({type(error).__name__})\n")


if __name__ == "__main__":
    main()
