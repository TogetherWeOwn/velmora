#!/usr/bin/env python3
"""Read back what a replay window cost, from the providers' own meters, and judge the floor targets.

    readback.py pg-snapshot > pg.json            # libpq environment names the staging catalogue
    readback.py report --start ISO --end ISO --ops STATE/ops.jsonl --summary STATE/summary.json \\
        --worker NAME --safety BUCKET --cache BUCKET --queue-prefix PREFIX \\
        [--pg-before pg0.json --pg-after pg1.json] [--idle-start ISO --idle-end ISO] \\
        [--planning-tb-per-day 3.5] [--prices bench/prices.json] [--out readback.json]

Cloudflare GraphQL analytics give R2 operations by bucket and action, R2
storage by bucket, queue billable operations, Worker requests and CPU time,
and Durable Object requests. The replay's own receipt gives the bytes moved
and the customer requests. PostgreSQL is priced as its share of the plan's
measured capacity (bench/prices.json `pg`), from pg_stat_database
transaction counts taken before and after the window.

Attribution follows the production readbacks: every R2 write-class (A)
operation, queue operation and catalogue transaction is charged to ingest,
every read-class (B) operation to downloads, bucket-wide. That over-charges
both (cold-fill writes count as ingest, posting reads as downloads).

With an idle window (the same stack, no requests), the fixed background rate
is measured and the floors are also projected to a planning load: the
variable cost per TB plus the background spread over `--planning-tb-per-day`.
Targets are judged on the projection when there is one, else as measured.

Needs CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN (Account Analytics read)
in the environment.
"""

import argparse
import json
import math
import os
import subprocess
import sys
import urllib.request
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

R2_CLASS_A = {
    "ListBuckets",
    "PutBucket",
    "ListObjects",
    "ListObjectsV2",
    "PutObject",
    "CopyObject",
    "CompleteMultipartUpload",
    "CreateMultipartUpload",
    "LifecycleStorageTierTransition",
    "ListMultipartUploads",
    "UploadPart",
    "UploadPartCopy",
    "ListParts",
    "PutBucketEncryption",
    "PutBucketCors",
    "PutBucketLifecycleConfiguration",
}
R2_CLASS_B = {
    "HeadBucket",
    "HeadObject",
    "GetObject",
    "UsageSummary",
    "GetBucketEncryption",
    "GetBucketLocation",
    "GetBucketCors",
    "GetBucketLifecycleConfiguration",
}
R2_FREE = {"DeleteObject", "DeleteObjects", "DeleteBucket", "AbortMultipartUpload"}
TARGETS = {
    "ingest_usd_per_tb": (
        "<=",
        0.10,
        "ingest floor: R2 Class A + queues + PG load share per TB uploaded",
    ),
    "download_r2_usd_per_tb": ("<=", 0.02, "download floor: R2 Class B per TB served"),
    "r2_gets_per_customer_get": (
        "<=",
        1.05,
        "download floor gate: R2 GetObject per customer object GET (bucket-wide)",
    ),
    "storage_usd_per_stored_tb_month": (
        "<=",
        0.30,
        "storage floor: SAFETY + CACHE storage per stored TB-month",
    ),
    "errors": (
        "==",
        0,
        "replay errors (after retries), SHA-256 mismatches (run and verify) and dead-lettered messages",
    ),
}
PG_Q = (
    "SELECT json_build_object('xact', xact_commit + xact_rollback, 'stats_reset', stats_reset) "
    "FROM pg_stat_database WHERE datname = current_database()"
)


def r2_class(action):
    if action in R2_CLASS_A:
        return "a"
    if action in R2_CLASS_B:
        return "b"
    if action in R2_FREE:
        return "free"
    return "a"  # unknown: priced as Class A, conservatively


def gql(query, variables):
    body = json.dumps(
        {
            "query": query,
            "variables": {"a": os.environ["CLOUDFLARE_ACCOUNT_ID"], **variables},
        }
    ).encode()
    req = urllib.request.Request(
        "https://api.cloudflare.com/client/v4/graphql",
        data=body,
        headers={
            "Authorization": f"Bearer {os.environ['CLOUDFLARE_API_TOKEN']}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=120) as res:
        out = json.load(res)
    if out.get("errors"):
        raise RuntimeError(json.dumps(out["errors"])[:500])
    return out["data"]["viewer"]["accounts"][0]


def queue_ids(prefix):
    acct = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    ids, page = {}, 1
    while True:
        req = urllib.request.Request(
            f"https://api.cloudflare.com/client/v4/accounts/{acct}/queues?per_page=100&page={page}",
            headers={"Authorization": f"Bearer {os.environ['CLOUDFLARE_API_TOKEN']}"},
        )
        with urllib.request.urlopen(req, timeout=60) as res:
            rows = json.load(res)["result"] or []
        ids.update(
            {
                q["queue_id"]: q["queue_name"]
                for q in rows
                if q["queue_name"].startswith(prefix)
            }
        )
        if len(rows) < 100:
            return ids
        page += 1


Q = """query($a:String!,$s:Time!,$e:Time!,$b:[String!],$w:String!){viewer{accounts(filter:{accountTag:$a}){
 r2o: r2OperationsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e, bucketName_in:$b}){
   sum{requests} dimensions{bucketName actionType}}
 r2s: r2StorageAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e, bucketName_in:$b}){
   max{payloadSize metadataSize objectCount} dimensions{bucketName datetimeHour}}
 q: queueMessageOperationsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e}){
   sum{billableOperations} dimensions{queueId actionType}}
 w: workersInvocationsAdaptive(limit:1000, filter:{datetime_geq:$s, datetime_lt:$e, scriptName:$w}){
   sum{requests errors cpuTimeUs} quantiles{cpuTimeP50 cpuTimeP99} dimensions{eventType}}
}}}"""


def meters(start, end, worker, buckets, queue_prefix):
    acct = gql(Q, {"s": start, "e": end, "b": buckets, "w": worker})
    ops = Counter()
    for g in acct["r2o"]:
        ops[(g["dimensions"]["bucketName"], g["dimensions"]["actionType"])] += g["sum"][
            "requests"
        ]
    storage = defaultdict(dict)
    for g in acct["r2s"]:
        d = g["dimensions"]
        storage[d["bucketName"]][d["datetimeHour"]] = (
            g["max"]["payloadSize"] + g["max"]["metadataSize"]
        )
    names = queue_ids(queue_prefix)
    if not names or not any(n.endswith("-dlq") for n in names.values()):
        raise SystemExit(
            f"no queues (or no dead-letter queue) named {queue_prefix}*: check --queue-prefix"
        )
    queues = Counter()
    for g in acct["q"]:
        name = names.get(g["dimensions"]["queueId"])
        if name:
            queues[(name, g["dimensions"]["actionType"])] += g["sum"][
                "billableOperations"
            ]
    workers = {
        g["dimensions"]["eventType"]: {
            "requests": g["sum"]["requests"],
            "errors": g["sum"]["errors"],
            "cpu_ms": g["sum"]["cpuTimeUs"] / 1000,
            "cpu_p50_ms": g["quantiles"]["cpuTimeP50"] / 1000,
            "cpu_p99_ms": g["quantiles"]["cpuTimeP99"] / 1000,
        }
        for g in acct["w"]
    }
    return {"r2_ops": ops, "storage": storage, "queues": queues, "workers": workers}


DLQ_Q = """query($a:String!,$s:Time!,$e:Time!){viewer{accounts(filter:{accountTag:$a}){
 q: queueMessageOperationsAdaptiveGroups(limit:10000, filter:{datetime_geq:$s, datetime_lt:$e, actionType:"WriteMessage"}){
   sum{billableOperations} dimensions{queueId}}
}}}"""
DRAIN_SECS = 2700  # a post or verify message's last retry: 20 retries, up to 120 s apart, and slack


def dlq_writes(start, end, prefix):
    """Messages dead-lettered from `start` until `end`: past the window, as the last retries drain."""
    names = queue_ids(prefix)
    acct = gql(DLQ_Q, {"s": start, "e": end})
    return sum(
        g["sum"]["billableOperations"]
        for g in acct["q"]
        if names.get(g["dimensions"]["queueId"], "").endswith("-dlq")
    )


def hours(start, end):
    return (
        datetime.fromisoformat(end.replace("Z", "+00:00"))
        - datetime.fromisoformat(start.replace("Z", "+00:00"))
    ).total_seconds() / 3600


def in_window(t, start, end):
    s = datetime.fromisoformat(start.replace("Z", "+00:00")).timestamp()
    e = datetime.fromisoformat(end.replace("Z", "+00:00")).timestamp()
    return s <= t < e


def replay_totals(ops_path, start, end, run_id=None):
    """Bytes moved and customer requests in the window, from the replay receipt."""
    c = Counter()
    events = set()
    with open(ops_path) as f:
        for line in f:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("run_id") is None:
                c["untagged_rows"] += 1
            elif run_id is not None and row["run_id"] != run_id:
                sys.exit("the request receipt contains an outcome from another run")
            # Whole-run accounting: every scheduled request needs an outcome, sent or skipped.
            if "ev" in row:
                if row["ev"] in events or row["ev"].partition(":")[0] != row["kind"]:
                    c["invalid_outcomes"] += 1
                events.add(row["ev"])
                c["last_outcome"] = max(c["last_outcome"], row["t"])
                if not in_window(row["t"], start, end):
                    c["outcomes_outside"] += 1
            if row["status"].startswith("skip"):
                c["skipped"] += 1
            if not in_window(row["t"], start, end):
                continue
            kind, status = row["kind"], row["status"]
            c[f"{kind}:{status}"] += 1
            if status == "ok" and kind in ("put", "mpu", "seed"):
                c["bytes_up"] += row.get("size", 0)
            if status == "ok" and kind == "get":
                c["bytes_down"] += row.get("size", 0)
                c["customer_gets"] += 1
            if status.startswith("err") or status == "sha_mismatch":
                c["errors"] += 1
    c["events"] = len(events)
    per_kind = defaultdict(set)
    for ev in events:
        kind, _, n = ev.partition(":")
        per_kind[kind].add(int(n))
    # Each kind's ids are 0..k-1 when every scheduled request of the run left an outcome.
    c["ids_contiguous"] = all(ns == set(range(len(ns))) for ns in per_kind.values())
    c["events_by_kind"] = {kind: len(ns) for kind, ns in per_kind.items()}
    return c


def usd(m, prices, pg_txns):
    u = prices["usd"]
    a = sum(n for (_, act), n in m["r2_ops"].items() if r2_class(act) == "a")
    b = sum(n for (_, act), n in m["r2_ops"].items() if r2_class(act) == "b")
    q = sum(m["queues"].values())
    pg = prices["pg"]
    pg_unit = pg["usd_per_month"] / (
        (pg["capacity_write_txns_per_min"] + pg["capacity_reads_per_min"])
        * pg["minutes_per_month"]
    )
    return {
        "r2_class_a_ops": a,
        "r2_class_b_ops": b,
        "queue_ops": q,
        "pg_txns": pg_txns,
        "r2_class_a": a * u["r2_class_a_per_m"] / 1e6,
        "r2_class_b": b * u["r2_class_b_per_m"] / 1e6,
        "queues": q * u["queues_ops_per_m"] / 1e6,
        "pg": (pg_txns or 0) * pg_unit,
    }


def avg_storage(storage, bucket):
    """R2 bills the average of daily peaks: the peak of each UTC day, averaged. None without samples."""
    days = defaultdict(float)
    for hour, size in storage.get(bucket, {}).items():
        days[hour[:10]] = max(days[hour[:10]], size)
    return sum(days.values()) / len(days) if days else None


def ts(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def logical_bytes(ledger, start, end, run_id=None):
    """Live replay bytes averaged over the window: each object's size times its lifetime inside it."""
    import sqlite3

    s, e = ts(start), ts(end)
    db = sqlite3.connect(f"file:{ledger}?mode=ro", uri=True)
    try:
        if run_id is not None:
            prefix = f"replay-{run_id}/"
            if db.execute(
                "SELECT 1 FROM objects WHERE substr(key, 1, ?) <> ? LIMIT 1",
                (len(prefix), prefix),
            ).fetchone():
                sys.exit("the ledger contains an object from another run")
        total = db.execute(
            "SELECT coalesce(sum(size * (min(coalesce(deleted, :e), :e) - max(created, :s))), 0) FROM objects "
            "WHERE created < :e AND coalesce(deleted, :e) > :s",
            {"s": s, "e": e},
        ).fetchone()[0]
    finally:
        db.close()
    return total / (e - s)


def pg_delta(before, after):
    b0, b1 = json.loads(Path(before).read_text()), json.loads(Path(after).read_text())
    if b0["stats_reset"] != b1["stats_reset"] or b1["xact"] < b0["xact"]:
        sys.exit("pg_stat_database was reset inside the window")
    return b1["xact"] - b0["xact"]


def run_files(state):
    """The run's own records in its state directory: start, finish and run id."""
    out = {}
    try:
        out["started"] = float((state / "started").read_text())
    except (OSError, ValueError):
        pass
    try:
        out["finished"] = ts((state / "finished").read_text().strip())
    except (OSError, ValueError):
        pass
    try:
        meta = json.loads((state / "meta.json").read_text())
        out["run_id"] = meta["run_id"]
        out["scheduled_by_kind"] = meta.get("scheduled_by_kind")
    except (OSError, ValueError, KeyError):
        pass
    return out


def completeness(summary, r, start, end, min_hours, ledger_ok, run=None):
    """Why this window cannot carry a final verdict, if it cannot."""
    run = run or {}
    why = []
    if not ledger_ok:
        why.append("no ledger: stored bytes cannot be averaged over the window")
    if not run.get("run_id"):
        why.append("the run has no recorded identity")
    elif not summary.get("run_id"):
        why.append("the summary has no run ID")
    if r["untagged_rows"]:
        why.append("the receipt contains outcomes without a run ID")
    if not summary.get("finished") or "finished" not in run:
        why.append("the replay has not finished")
    if summary.get("stopped"):
        why.append(summary["stopped"])
    if summary.get("skipped_on_resume"):
        why.append(
            f"{summary['skipped_on_resume']} scheduled requests were lost to an interruption"
        )
    if "started" not in run or "hours" not in summary:
        why.append("the run has no recorded start or duration")
    else:
        if summary["hours"] < min_hours:
            why.append(f"the run lasted {summary['hours']} h, under {min_hours} h")
        last = max(run.get("finished", 0), r["last_outcome"])
        if (
            ts(start) > run["started"]
            or ts(end) < last
            or ts(end) - ts(start) < min_hours * 3600
        ):
            why.append(
                "the window does not cover the whole replay, from its start to its last outcome"
            )
    if r["outcomes_outside"]:
        why.append(
            f"{r['outcomes_outside']} scheduled outcomes fall outside the window"
        )
    scheduled = summary.get("scheduled", 0)
    if r["events"] != scheduled or not r["ids_contiguous"]:
        why.append(
            f"the receipt records {r['events']} scheduled requests, not the run's {scheduled}"
        )
    if r["invalid_outcomes"]:
        why.append("the receipt contains duplicate or inconsistent scheduled outcomes")
    if run.get("scheduled_by_kind") is None:
        why.append("the run has no pinned request counts")
    elif r["events_by_kind"] != run["scheduled_by_kind"]:
        why.append(
            "the receipt's request counts by type do not match the pinned schedule"
        )
    if r["skipped"] > scheduled // 1000:
        why.append(f"{r['skipped']} scheduled requests were skipped without being sent")
    if not summary.get("verify_started_at") or ts(summary["verify_started_at"]) < ts(
        end
    ):
        why.append("no full read-back verification started after the window")
    elif summary.get("verified_ok") != summary.get("verified_objects") or summary.get(
        "verified_objects"
    ) != summary.get("live_objects"):
        why.append(
            "the read-back verification did not read every live object correctly"
        )
    return why


def judge(value, target):
    op, limit, _ = target
    if value is None:
        return "n/a"
    return "PASS" if (value <= limit if op == "<=" else value == limit) else "FAIL"


def report(a):
    state = Path(a.ops).resolve().parent
    if Path(a.summary).resolve().parent != state:
        sys.exit("--ops and --summary must come from one run's state directory")
    run = run_files(state)
    run_id = run.get("run_id")
    summary = json.loads(Path(a.summary).read_text())
    if summary.get("run_id", run_id) != run_id:
        sys.exit("the summary belongs to another run")
    r = replay_totals(a.ops, a.start, a.end, run_id)
    prices = json.loads(Path(a.prices).read_text())
    buckets = [a.safety, a.cache]
    m = meters(a.start, a.end, a.worker, buckets, a.queue_prefix)
    h = hours(a.start, a.end)
    pg_txns = pg_delta(a.pg_before, a.pg_after)
    cost = usd(m, prices, pg_txns)
    up_tb, down_tb = r["bytes_up"] / 1e12, r["bytes_down"] / 1e12
    # A bucket the build never touched (no CACHE fill, say) is legitimate; no operations at all is a gap.
    used = {bk for bk, _ in m["r2_ops"]}
    missing = [] if used & set(buckets) else buckets
    fetches = m["workers"].get("fetch", {}).get("requests", 0)
    customer = sum(
        v
        for k, v in r.items()
        if ":" in k and ":skip" not in k and not k.startswith(("seed:", "verify:"))
    )
    queue_ops = sum(
        n for (name, _), n in m["queues"].items() if not name.endswith("-dlq")
    )
    if r["bytes_up"] and not queue_ops:
        sys.exit(
            "no queue operations metered for a window with uploads: check names, or wait for the analytics"
        )
    if missing or fetches < customer:
        sys.exit(
            f"meters incomplete (buckets without operations: {missing}; Worker fetches {fetches} "
            f"< replay requests {customer}): check names, or wait for the analytics to catch up"
        )
    ledger = state / "ledger.sqlite"
    stored_tb = (
        logical_bytes(ledger, a.start, a.end, run_id)
        if ledger.exists()
        else summary["live_bytes"]
    ) / 1e12
    gets = sum(n for (_, act), n in m["r2_ops"].items() if act == "GetObject")
    # Dead letters are counted from the window start until now, not only inside the window.
    dlq_end = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    dlq = dlq_writes(a.start, dlq_end, a.queue_prefix)
    storage = {
        "safety_bytes_avg": avg_storage(m["storage"], a.safety),
        "cache_bytes_avg": avg_storage(m["storage"], a.cache),
    }
    # A bucket with no operations in the window and no storage rows holds nothing: count it as 0.
    for key, bucket in (("safety_bytes_avg", a.safety), ("cache_bytes_avg", a.cache)):
        if storage[key] is None and bucket not in used:
            storage[key] = 0.0
    have_storage = None not in storage.values()
    storage_month = (
        (storage["safety_bytes_avg"] + storage["cache_bytes_avg"])
        / 1e9
        * prices["usd"]["r2_storage_gb_month"]
        if have_storage
        else None
    )
    measured = {
        "ingest_usd_per_tb": (cost["r2_class_a"] + cost["queues"] + cost["pg"]) / up_tb
        if up_tb
        else None,
        "download_r2_usd_per_tb": cost["r2_class_b"] / down_tb if down_tb else None,
        "r2_gets_per_customer_get": gets / r["customer_gets"]
        if r["customer_gets"]
        else None,
        # No storage rows for either bucket is a missing meter, never a free month.
        "storage_usd_per_stored_tb_month": storage_month / stored_tb
        if stored_tb and have_storage
        else None,
        # Errors and mismatches of the whole run, verify included, not only this window.
        "errors": summary["errors"] + summary["sha_mismatches"] + dlq,
    }
    out = {
        "window": {"start": a.start, "end": a.end, "hours": round(h, 3)},
        "replay": dict(r),
        "stored_tb": stored_tb,
        "cost_usd": cost,
        "storage": storage,
        "storage_usd_month": storage_month,
        "dlq_writes": dlq,
        "r2_ops": {f"{b}:{act}": n for (b, act), n in sorted(m["r2_ops"].items())},
        "queue_ops": {f"{q}:{act}": n for (q, act), n in sorted(m["queues"].items())},
        "workers": m["workers"],
        "measured": measured,
    }
    cpu_ms = sum(w["cpu_ms"] for w in m["workers"].values())
    mib = (r["bytes_up"] + r["bytes_down"]) / (1 << 20)
    out["worker_cpu_ms_per_mib_moved"] = cpu_ms / mib if mib else None
    judged = measured
    if a.idle_start and a.idle_end:
        im = meters(a.idle_start, a.idle_end, a.worker, buckets, a.queue_prefix)
        ih = hours(a.idle_start, a.idle_end)
        # The idle window must be idle: no replay, seed or verify rows, and only stray Worker fetches.
        busy = replay_totals(a.ops, a.idle_start, a.idle_end)
        idle_fetches = im["workers"].get("fetch", {}).get("requests", 0)
        if any(v for k, v in busy.items() if ":" in k):
            sys.exit("the idle window holds replay, seed or verify requests")
        if idle_fetches / ih > max(1.0, 0.01 * fetches / h):
            sys.exit(
                f"the idle window is not idle: {idle_fetches} Worker fetches in {ih:.1f} h"
            )
        idle = usd(im, prices, pg_delta(a.idle_pg_before, a.idle_pg_after))
        per_h = {k: idle[k] / ih for k in ("r2_class_a", "r2_class_b", "queues", "pg")}
        day_tb = a.planning_tb_per_day
        var_a = max(
            0.0,
            cost["r2_class_a"]
            + cost["queues"]
            + cost["pg"]
            - (per_h["r2_class_a"] + per_h["queues"] + per_h["pg"]) * h,
        )
        var_b = max(0.0, cost["r2_class_b"] - per_h["r2_class_b"] * h)
        projected = dict(measured)
        if up_tb:
            projected["ingest_usd_per_tb"] = (
                var_a / up_tb
                + (per_h["r2_class_a"] + per_h["queues"] + per_h["pg"]) * 24 / day_tb
            )
        if down_tb:
            projected["download_r2_usd_per_tb"] = (
                var_b / down_tb + per_h["r2_class_b"] * 24 / day_tb
            )
        out["idle"] = {
            "window": {"start": a.idle_start, "end": a.idle_end, "hours": round(ih, 3)},
            "usd_per_hour": per_h,
            "cost_usd": idle,
            "worker_fetches": idle_fetches,
        }
        out["projected"] = projected
        out["planning_tb_per_day"] = day_tb
        judged = projected
    out["targets"] = {
        k: {
            "value": judged[k],
            "target": f"{t[0]} {t[1]}",
            "what": t[2],
            "result": judge(judged[k], t),
        }
        for k, t in TARGETS.items()
    }
    out["run_id"] = run_id
    out["incomplete"] = completeness(
        summary, r, a.start, a.end, a.min_hours, ledger.exists(), run
    )
    if "start" in summary and "hours" in summary:
        nominal_end = ts(summary["start"]) + summary["hours"] * 3600
        drained = (
            max(nominal_end, run.get("finished", 0), r["last_outcome"]) + DRAIN_SECS
        )
        if ts(dlq_end) < drained:
            out["incomplete"].append(
                "dead letters are not final yet: report again 45 min after the run ends"
            )
    out["dlq_counted_until"] = dlq_end
    out["min_hours"] = a.min_hours
    out["final"] = not a.interim
    met = all(v["result"] == "PASS" for v in out["targets"].values())
    # An interim readback never carries a proof verdict; a final one needs the whole run verified.
    out["pass"] = met and not a.interim and not out["incomplete"]
    text = json.dumps(out, indent=1, sort_keys=True, default=str)
    if a.out:
        Path(a.out).write_text(text + "\n")
    print(
        json.dumps(
            {k: [v["value"], v["result"]] for k, v in out["targets"].items()}
            | {
                "pass": out["pass"],
                "final": out["final"],
                "incomplete": out["incomplete"],
            }
        )
    )
    return out


def pg_snapshot():
    env = {
        k: v
        for k, v in os.environ.items()
        if k.startswith("PG") or k in ("PATH", "HOME")
    }
    env.setdefault("PGSSLMODE", "verify-full")
    env.setdefault("PGCONNECT_TIMEOUT", "15")
    out = subprocess.run(
        ["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c", PG_Q],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    print(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("pg-snapshot")
    r = sub.add_parser("report")
    for name in (
        "start",
        "end",
        "ops",
        "summary",
        "worker",
        "safety",
        "cache",
        "queue-prefix",
    ):
        r.add_argument(f"--{name}", required=True)
    for name in ("pg-before", "pg-after"):
        r.add_argument(f"--{name}", required=True)
    for name in ("idle-start", "idle-end", "idle-pg-before", "idle-pg-after", "out"):
        r.add_argument(f"--{name}")
    r.add_argument(
        "--interim",
        action="store_true",
        help="a progress readback: targets judged, no proof verdict",
    )
    r.add_argument("--planning-tb-per-day", type=float, default=3.5)
    r.add_argument(
        "--min-hours",
        type=float,
        default=72,
        help="the shortest replay a final verdict accepts",
    )
    r.add_argument(
        "--prices", default=str(Path(__file__).resolve().parent.parent / "prices.json")
    )
    a = ap.parse_args(argv)
    if a.action == "report" and bool(a.idle_start) != bool(a.idle_end):
        ap.error("--idle-start and --idle-end go together")
    if (
        a.action == "report"
        and a.idle_start
        and not (a.idle_pg_before and a.idle_pg_after)
    ):
        ap.error("an idle window needs --idle-pg-before and --idle-pg-after")
    if a.action == "report":
        if not (math.isfinite(a.planning_tb_per_day) and a.planning_tb_per_day > 0):
            ap.error("--planning-tb-per-day must be a positive number")
        if not (a.min_hours > 0):
            ap.error("--min-hours must be positive")
        if ts(a.end) <= ts(a.start):
            ap.error("the window must end after it starts")
        if a.idle_start:
            if ts(a.idle_end) <= ts(a.idle_start):
                ap.error("the idle window must end after it starts")
            if ts(a.idle_start) < ts(a.end) and ts(a.idle_end) > ts(a.start):
                ap.error("the idle window must not overlap the measured window")
    if a.action == "pg-snapshot":
        return pg_snapshot()
    out = report(a)
    sys.exit(0 if out["pass"] else 1)


if __name__ == "__main__":
    main()
