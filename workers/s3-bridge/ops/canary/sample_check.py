#!/usr/bin/env python3
"""Compare released synthetic objects with their Usenet and S3 reads."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote

from botocore.exceptions import BotoCoreError, ClientError, ConnectionError, HTTPClientError

# The host runner uses python -I. Import the sibling from the installed bundle.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from canary_client import bucket_name, https_origin, load_config, private_file, s3_client


FIXTURE_COUNT = 3
MAX_FIXTURE_BYTES = 4 * 1024 * 1024
MAX_REPLY = 64 * 1024
DRILL_BACKOFF = (15, 30)
OPERATOR_UNAVAILABLE = (0, 429, 502, 503, 504)


def fixtures(config):
    entries = config["samples"]
    if not isinstance(entries, list) or len(entries) != FIXTURE_COUNT:
        raise ValueError("Expected three synthetic fixtures")
    keys = set()
    for entry in entries:
        key, size, digest = entry["key"], entry["bytes"], entry["sha256"]
        if (not re.fullmatch(r"samples/[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}", key)
                or key in keys or type(size) is not int or not 1 <= size <= MAX_FIXTURE_BYTES
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Invalid synthetic fixture")
        keys.add(key)
    return entries


def operator_call(config):
    endpoint = https_origin(config["operator_endpoint"])
    with private_file(config["operator_header_file"]) as source:
        header = source.read(MAX_REPLY + 1).strip()
    name, _, value = header.partition(":")
    if name.lower() != "authorization" or not re.fullmatch(r"Bearer [!-~]+", value.strip()):
        raise ValueError("Expected one operator authorization header")

    def request(method, path):
        try:
            with closing(HTTPSConnection(endpoint.hostname, endpoint.port, timeout=60)) as conn:
                conn.request(method, path, headers={"Authorization": value.strip()})
                response = conn.getresponse()
                if response.status != 200:
                    return response.status, {}
                body = response.read(MAX_REPLY + 1)
        except (HTTPException, OSError):
            return 0, {}
        if len(body) > MAX_REPLY:
            return 200, {}
        try:
            decoded = json.loads(body)
        except ValueError:
            return 200, {}
        return 200, decoded if isinstance(decoded, dict) else {}

    return request


def check_fixture(s3, bucket, entry, request, sleep=time.sleep):
    key, size, digest = entry["key"], entry["bytes"], entry["sha256"]
    address = f"{bucket}/{quote(key, safe='')}"
    status, state = request("GET", f"/_admin/objects/{address}")
    if status != 200:
        return "unavailable" if status in OPERATOR_UNAVAILABLE else "mismatch"
    generation = state.get("generation")
    if state.get("size") != size or not generation:
        return "mismatch"
    extents = state.get("extents")
    if not isinstance(extents, list) or not extents:
        return "mismatch"
    if any(not isinstance(extent, dict) or extent.get("safety_state") is None for extent in extents):
        return "mismatch"
    if any(extent["safety_state"] != "released" for extent in extents):
        return "unavailable"

    drill_path = f"/_admin/drill/{address}?range=0-{size - 1}"
    status, drill = request("POST", drill_path)
    for delay in DRILL_BACKOFF:
        if status not in OPERATOR_UNAVAILABLE:
            break
        sleep(delay)
        status, drill = request("POST", drill_path)

    # Check the object through the scoped reader even during a drill outage.
    try:
        response = s3.get_object(Bucket=bucket, Key=key)
        with closing(response["Body"]) as body:
            data = body.read(size + 1)
    except ClientError as error:
        http_status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        return "unavailable" if http_status == 429 or 500 <= http_status < 600 else "mismatch"
    except (ConnectionError, HTTPClientError, TimeoutError):
        return "unavailable"
    except BotoCoreError:
        return "mismatch"
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        return "mismatch"
    if status in OPERATOR_UNAVAILABLE:
        return "unavailable"
    if (status != 200 or drill.get("match") is not True or drill.get("plaintext_sha256") != digest
            or drill.get("source") != "nntp" or drill.get("generation") != generation or drill.get("size") != size):
        return "mismatch"
    return "ok"


def run(config):
    bucket = bucket_name(config)
    entries = fixtures(config)
    s3 = s3_client(config)
    request = operator_call(config)
    states = [check_fixture(s3, bucket, entry, request) for entry in entries]
    return sample_record(states)


def sample_record(states):
    passed = states.count("ok")
    return {
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "kind": "sample",
        "source": "ops-canary",
        "ok": passed == FIXTURE_COUNT,
        # A caller that only checks for a positive sample count must hold on
        # a partial outage as well as a total outage.
        "sampled": passed if passed == FIXTURE_COUNT else 0,
        "mismatch": states.count("mismatch"),
        "unavailable": states.count("unavailable"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("checks_file", type=Path)
    args = parser.parse_args()
    try:
        result = run(load_config(args.config))
    except (BotoCoreError, ClientError, KeyError, OSError, TypeError, ValueError):
        print("Could not run the synthetic sample. Check its private configuration.", file=sys.stderr)
        result = sample_record(["unavailable"] * FIXTURE_COUNT)
    try:
        with args.checks_file.open("a", encoding="utf-8") as output:
            output.write(json.dumps(result) + "\n")
    except OSError:
        print("Could not append the synthetic sample result.", file=sys.stderr)
        result = sample_record(["unavailable"] * FIXTURE_COUNT)
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
