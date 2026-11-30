#!/usr/bin/env python3
"""Pair staging GET receipts with normalized Cloudflare invocation evidence."""

import argparse
import json
import math
import random
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from statistics import quantiles

from run import HOLD, RAMP, cf_ray


def read_jsonl(path):
    with path.open() as stream:
        for line in stream:
            yield json.loads(line)


def stage_attempts(receipts):
    attempts = []
    starts = []
    for receipt in receipts:
        markers = {}
        for point in read_jsonl(receipt):
            if point["op"] == "marker":
                markers[point["name"]] = point
            if (
                point["op"].startswith("Get")
                and point["start"] is not None
                and RAMP <= point["start"] < RAMP + HOLD
            ):
                attempts.append(point)
        finish = markers["finished"]
        if finish["stopped"] or finish["seconds"] < RAMP + HOLD:
            raise ValueError("the shard did not finish the hold period")
        starts.append(datetime.fromisoformat(markers["ramp_started"]["utc"]))
    if (max(starts) - min(starts)).total_seconds() > 1:
        raise ValueError("shard ramp starts differ by more than one second")
    return attempts


def estimate(attempts, traces, prices):
    # An edge ray can appear in child-service bindings too. The trace exporter
    # must aggregate attributable GET CPU before emitting one row per edge ray.
    trace_by_ray = {}
    for trace in traces:
        raw_ray = trace["cf_ray"]
        ray = cf_ray(raw_ray)
        cpu_ms = trace["cpu_ms"]
        requests = trace["billed_requests"]
        if (
            ray is None
            or ray in trace_by_ray
            or type(cpu_ms) not in (int, float)
            or not math.isfinite(cpu_ms)
            or cpu_ms < 0
            or type(requests) is not int
            or requests < 1
        ):
            raise ValueError("invalid or duplicate invocation evidence")
        trace_by_ray[ray] = (cpu_ms, requests)

    counts = Counter(point.get("cf_ray") for point in attempts)
    # Never reuse evidence for two client attempts. Counting a joined subset
    # alone could hide failed or expensive requests that never returned a ray.
    pairs = []
    for point in attempts:
        ray = point.get("cf_ray")
        if not ray or counts[ray] != 1 or ray not in trace_by_ray:
            continue
        cpu_ms, requests = trace_by_ray[ray]
        body_bytes = point["download_bytes"]
        if type(body_bytes) is not int or body_bytes < 0:
            raise ValueError("invalid delivered body byte count")
        delivered = body_bytes if point.get("download_verified") is True else 0
        minute = int((point["start"] - RAMP) // 60)
        cost = (
            requests * prices["workers_requests_per_m"]
            + cpu_ms * prices["workers_cpu_ms_per_m"]
        ) / 1_000_000
        pairs.append((minute, delivered, cost, cpu_ms, requests))

    blocks = defaultdict(lambda: [0, 0.0])
    for minute, delivered, cost, _, _ in pairs:
        blocks[minute][0] += delivered
        blocks[minute][1] += cost
    delivered = sum(block[0] for block in blocks.values())
    result = {
        "get_attempts": len(attempts),
        "paired_samples": len(pairs),
        "paired_minutes": len(blocks),
        "verified_body_bytes": delivered,
        "worker_cpu_ms": sum(pair[3] for pair in pairs),
        "billed_worker_requests": sum(pair[4] for pair in pairs),
        "workers_usd_per_gb": None,
        "workers_approx_95_percent_range": None,
    }
    if (
        len(pairs) != len(attempts)
        or len(pairs) < 30
        or len(blocks) < 10
        or not delivered
    ):
        return result

    result["workers_usd_per_gb"] = (
        sum(block[1] for block in blocks.values()) / delivered * 1e9
    )
    # Resample complete minutes across all generator shards. This preserves
    # within-minute correlation and the mix of small and multipart GETs.
    rng = random.Random(0)
    minutes = [blocks[minute] for minute in sorted(blocks)]
    rates = []
    for _ in range(2000):
        sample = rng.choices(minutes, k=len(minutes))
        sample_bytes = sum(block[0] for block in sample)
        if not sample_bytes:
            # A workload with too few minutes delivering bytes has no finite
            # supported upper endpoint under this resampling scheme.
            return result
        rates.append(sum(block[1] for block in sample) / sample_bytes * 1e9)
    endpoints = quantiles(rates, n=40, method="inclusive")
    result["workers_approx_95_percent_range"] = [endpoints[0], endpoints[-1]]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipts", type=Path, nargs="+", required=True)
    parser.add_argument("--traces", type=Path, required=True)
    args = parser.parse_args()
    prices = json.loads(
        (Path(__file__).resolve().parents[1] / "prices.json").read_text()
    )["usd"]
    try:
        result = estimate(
            stage_attempts(args.receipts), read_jsonl(args.traces), prices
        )
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
        parser.exit(1, f"Could not pair GET evidence ({type(error).__name__}).\n")
    return int(result["workers_approx_95_percent_range"] is None)


if __name__ == "__main__":
    raise SystemExit(main())
