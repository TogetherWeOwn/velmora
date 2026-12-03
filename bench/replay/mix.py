#!/usr/bin/env python3
"""Derive a replayable S3 request mix from the request metrics in Analytics Engine.

The S3 Worker writes one point per request to its Analytics Engine dataset
(blobs: kind, method, status class, route; doubles: status, latency, request
bytes, response bytes, weight) and one `cold` point per read from Usenet. This
reads those points for a window and writes aggregate counts only: no key, bucket,
account, address or colo leaves the query.

    mix.py --days 3 --out mix.json [--dataset velmora_requests]

Needs CLOUDFLARE_ACCOUNT_ID and a CLOUDFLARE_API_TOKEN with Account Analytics
read in the environment.
"""

import argparse
import json
import os
import re
import sys
import urllib.request
from collections import Counter
from datetime import UTC, datetime

MIB = 1 << 20
# Upper bounds of the size bands, in bytes. A size lands in the first band
# whose bound is at least that size.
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
# Upload parts: the clients seen in production send 8 to 16 MiB parts.
PART_BAND = (8 * MIB, 16 * MIB)
DATASET = "velmora_requests"
ROW_LIMIT = 100_000


def band(size):
    for bound in BANDS:
        if size <= bound:
            return bound
    return BANDS[-1]


def query(account, token, sql):
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/analytics_engine/sql",
        data=sql.encode(),
        headers={"Authorization": f"Bearer {token}"},
    )
    with urllib.request.urlopen(req, timeout=120) as res:
        return json.load(res)["data"]


def ident(name):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        raise ValueError("dataset names are letters, digits and underscores")
    return name


def build(rows, cold_rows, days, dataset):
    """Aggregate sampled request rows into the replay mix.

    rows: dicts with m (method), c (status class), bi, bo (request and
    response bytes) and w (the point's weight times its sample interval).
    A GET answered 2xx without a Content-Length is a listing: object bodies
    always carry one. An upload is multipart when its client sent a
    CreateMultipartUpload (a POST with no body); its parts are the PUTs in
    the part band.
    """
    counts = Counter()
    put_sizes = Counter()
    get_sizes = Counter()
    for r in rows:
        method, cls, w = r["m"], r["c"], float(r["w"])
        if w <= 0:
            continue
        bi, bo = float(r["bi"]), float(r["bo"])
        if method == "GET" and cls == "2xx":
            if bo <= 0:
                counts["list"] += w
            else:
                counts["get"] += w
                get_sizes[band(bo)] += w
        elif method == "GET" and cls == "4xx":
            counts["get_missing"] += w
        elif method == "HEAD":
            counts[
                "head"
                if cls == "2xx"
                else "head_missing"
                if cls == "4xx"
                else "head_other"
            ] += w
        elif method == "PUT" and cls == "2xx":
            if PART_BAND[0] < bi <= PART_BAND[1]:
                counts["part"] += w
            else:
                counts["put"] += w
                put_sizes[band(max(bi, 1))] += w
        elif method == "POST" and cls == "2xx":
            counts["mpu_create" if bi <= 0 else "post_body"] += w
        elif method == "DELETE":
            counts["delete" if cls == "2xx" else "delete_missing"] += w
        else:
            counts[f"other_{method.lower()}_{cls}"] += w
    mpu = counts["mpu_create"]
    parts_per = counts["part"] / mpu if mpu else 0.0
    if not mpu and counts["part"]:
        # Part-sized PUTs with no multipart create are single objects.
        put_sizes[band(PART_BAND[1])] += counts["part"]
        counts["put"] += counts["part"]
        counts["part"] = 0
    cold = sum(float(r["w"]) for r in cold_rows)
    hours = days * 24
    per_hour = {k: v / hours for k, v in sorted(counts.items()) if v}
    return {
        "version": 1,
        "source": {
            "dataset": dataset,
            "days": days,
            "read_at": datetime.now(UTC).isoformat(timespec="seconds"),
        },
        "per_hour": per_hour,
        "put_bands": {str(k): v for k, v in sorted(put_sizes.items())},
        "get_bands": {str(k): v for k, v in sorted(get_sizes.items())},
        "multipart": {
            "uploads_per_hour": mpu / hours,
            "parts_per_upload": parts_per,
            "part_bytes": PART_BAND[1],
        },
        "cold_reads_per_get": cold / counts["get"] if counts["get"] else 0.0,
        "notes": [
            "Weighted by each point's sample interval and weight; counts are estimates.",
            "list = GET 2xx without Content-Length (listings); multipart parts are PUTs of 8-16 MiB.",
            "cold_reads_per_get counts reads from Usenet per object GET (one GET may need several).",
        ],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--days", type=int, default=3)
    ap.add_argument("--dataset", default=DATASET)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if not 1 <= a.days <= 90:
        sys.exit("--days must be 1 to 90 (Analytics Engine keeps 90 days)")
    account, token = (
        os.environ["CLOUDFLARE_ACCOUNT_ID"],
        os.environ["CLOUDFLARE_API_TOKEN"],
    )
    ds = ident(a.dataset)
    window = f"timestamp > NOW() - INTERVAL '{a.days}' DAY"
    rows = query(
        account,
        token,
        f"""SELECT blob2 AS m, blob3 AS c, double3 AS bi, double4 AS bo,
        _sample_interval * double5 AS w FROM {ds}
        WHERE index1 = 'req' AND blob4 = 's3' AND {window} LIMIT {ROW_LIMIT} FORMAT JSON""",
    )
    if len(rows) >= ROW_LIMIT:
        sys.exit(
            "the window holds more sampled rows than one query returns; use fewer days"
        )
    cold = query(
        account,
        token,
        f"""SELECT _sample_interval * double1 AS w FROM {ds}
        WHERE index1 = 'cold' AND {window} LIMIT {ROW_LIMIT} FORMAT JSON""",
    )
    if len(cold) >= ROW_LIMIT:
        sys.exit(
            "the window holds more cold-read rows than one query returns; use fewer days"
        )
    mix = build(rows, cold, a.days, ds)
    with open(a.out, "w") as f:
        json.dump(mix, f, indent=1)
        f.write("\n")
    print(
        json.dumps(
            {
                "per_hour": mix["per_hour"],
                "multipart": mix["multipart"],
                "cold_reads_per_get": round(mix["cold_reads_per_get"], 4),
            }
        )
    )


if __name__ == "__main__":
    main()
