#!/usr/bin/env python3
"""Evaluate normalized capacity observations supplied by an operator or scheduler."""

import argparse
import json
import math
import re
from datetime import datetime, timedelta
from pathlib import Path
from statistics import linear_regression

WARN = 0.50
CRITICAL = 0.70
SUSTAINED_LIMIT = 1 / 3
TREND_DAYS = 7
HORIZON_DAYS = 21
SCOPE = re.compile(r"[a-z][a-z0-9-]{0,39}")

# Numerators and denominators use the same unit. Multiple independent limits on
# one resource are separate metrics so spare capacity cannot hide a hot shard.
METRICS = {
    "usenet-connections": "connections",
    "usenet-post-throughput": "payload_bytes_per_second",
    "pg-connections": "connections",
    "pg-compute": "cpu_percent",
    "pg-writes": "transactions_per_second",
    "pg-storage": "bytes",
    "hyperdrive-connections": "connections",
    "queue-throughput": "messages_per_second",
    "queue-backlog": "bytes",
    "queue-age": "seconds",
    "queue-consumers": "invocations",
    "worker-cpu": "cpu_ms_per_invocation",
    "worker-subrequests": "subrequests_per_invocation",
    "worker-memory-budget": "bytes_per_isolate",
    "permit-gate-requests": "requests_per_second_per_object",
    "permit-gate-storage": "bytes_per_object",
    "r2-staging": "bytes",
    "r2-safety": "bytes",
    "r2-hot-working-set": "bytes",
    "posting-throughput": "payload_bytes_per_second",
    "verification-throughput": "payload_bytes_per_second",
    "provider-retention": "days",
    "api-d1-storage": "bytes",
    "api-d1-throughput": "queries_per_second",
    "api-d1-queries": "queries_per_invocation",
}


def utilization(peak, capacity):
    if (
        type(peak) not in (int, float)
        or type(capacity) not in (int, float)
        or not math.isfinite(peak)
        or not math.isfinite(capacity)
        or peak < 0
        or capacity <= 0
    ):
        return None
    ratio = peak / capacity
    return ratio if math.isfinite(ratio) else None


def forecast(history, day, peak, capacity):
    if not isinstance(history, dict):
        return None
    days = [(day - timedelta(days=i)).isoformat() for i in range(TREND_DAYS, 0, -1)]
    ratios = []
    for key in days:
        point = history.get(key)
        if not isinstance(point, dict) or point.get("capacity") != capacity:
            return None
        ratio = utilization(point.get("peak"), point["capacity"])
        if ratio is None:
            return None
        ratios.append(ratio)
    slope = linear_regression(range(TREND_DAYS), ratios).slope
    if slope <= 0:
        return peak
    # A partial day can be lower than yesterday even as the peak trend rises.
    return min(1.0, max(peak, ratios[-1]) + slope * HORIZON_DAYS)


def evaluate(document):
    as_of = document["as_of"]
    end = datetime.fromisoformat(as_of)
    if (
        end.tzinfo is None
        or end.utcoffset() != timedelta(0)
        or end.second
        or end.microsecond
    ):
        raise ValueError("as_of requires a UTC minute boundary")
    inventory = document["inventory"]
    readings = document["readings"]
    if not isinstance(inventory, dict) or not isinstance(readings, dict):
        raise TypeError("inventory and readings must be objects")
    if set(inventory) - METRICS.keys():
        raise ValueError("unknown metric in inventory")

    results = []
    for metric, unit in METRICS.items():
        scopes = inventory.get(metric, [])
        if (
            not isinstance(scopes, list)
            or any(
                not isinstance(scope, str) or not SCOPE.fullmatch(scope)
                for scope in scopes
            )
            or len(set(scopes)) != len(scopes)
        ):
            raise ValueError(f"invalid scope inventory for {metric}")
        for scope in scopes or ["unconfigured"]:
            key = f"{metric}:{scope}"
            obs = readings.get(key)
            ratio = sustained = projected = None
            if scopes and isinstance(obs, dict) and obs.get("window_end") == as_of:
                ratio = utilization(obs.get("peak"), obs.get("capacity"))
                sustained = utilization(obs.get("sustained"), obs.get("capacity"))
                if ratio is not None:
                    projected = forecast(
                        obs.get("history"), end.date(), ratio, obs["capacity"]
                    )
            peak_exceeded = ratio is not None and ratio > WARN
            sustained_exceeded = sustained is not None and sustained > SUSTAINED_LIMIT
            complete = ratio is not None and sustained is not None
            if ratio is not None and ratio >= CRITICAL:
                state = "critical"
            elif projected is not None and projected >= CRITICAL:
                state = "forecast"
            elif sustained_exceeded or (ratio is not None and ratio >= WARN):
                state = "warning"
            else:
                state = "healthy" if complete else "missing"
            if peak_exceeded or sustained_exceeded:
                headroom_met = False
            else:
                headroom_met = True if complete else None
            results.append(
                {
                    "key": key,
                    "unit": unit,
                    "state": state,
                    "utilization": ratio,
                    "sustained_utilization": sustained,
                    "headroom_met": headroom_met,
                    "projected_utilization": projected,
                }
            )
    return {"as_of": as_of, "resources": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(evaluate(json.loads(args.input.read_text())), allow_nan=False))
    except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
        parser.exit(
            1, f"Could not evaluate capacity observations ({type(error).__name__}).\n"
        )


if __name__ == "__main__":
    main()
