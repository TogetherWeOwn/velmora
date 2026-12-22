#!/usr/bin/env python3
"""Read-only customer-experience readback of the S3 Worker over closed UTC days.

It reads the `METRICS` Analytics Engine dataset (see "S3 failure stages" in
ops/README.md) through the SQL API and reports, against the CX targets:

- GET and HEAD latency p50/p95 by colo, for all colos and for eastern North
  America (ENAM). `latency_ms` is taken when the Worker hands the response
  head to the runtime, before the body streams: the Worker's time to first
  byte, without the client's own round trip to the colo. Only 200/206 answers
  of the public S3 route count. Points carry no S3 operation, so GET
  includes bucket listings as well as object reads.
- Warm GET p95. A `req` point of a GET carries the serving tier of its
  first byte in blob8: `cache`, `safety`, `cold` (Usenet) or `list` (a
  catalogue listing). Where at least MIN_TIER_COVERAGE of the GET weight
  is tiered, warm p95 is the p95 of the `cache` and `safety` GETs alone
  and needs MIN_TIERED_POINTS points; PASS or FAIL, no range. Earlier
  points have no tier. Without that coverage, the range below is used.
  Reads from Usenet (`cold` points, never sampled, no colo) are counted over the window
  widened by COLD_MARGIN (6 h) on both sides, since a run is recorded when its
  read ends. A cold run can sit behind a sampled point, so each run trims
  the heaviest point weight: the low end from the slow end, the high end
  from the fast end, so
  the warm p95 lies within the range whichever GETs were cold. It passes
  only when the high end meets the target and fails only when the low end
  misses it; anything between is INCONCLUSIVE.
- The internal probe. A scheduled signed GET and HEAD of one small object
  from a runner in eastern North America (`tools/cx_probe.py`) gives the
  ENAM points that tenant traffic does not. The Worker marks those points
  with route `probe` (`blob4`), so every tenant figure here leaves them out
  and they have their own section. The object is read again and again, so
  the probe's ENAM GET p95 is the warm p95: it passes at the target and
  fails above it, but only with at least PROBE_MIN_POINTS_PER_DAY ENAM GET
  points per day of the window (otherwise INCONCLUSIVE). With no probe point
  at all, the warm verdict comes from tenant traffic as described above.
- Small GETs (<= 1 MiB of response): p50, p95 and the share slower than
  500 ms by tier, the share of all slow small GETs each tier owns, and
  the p95 of the non-cold tiers (`cache`, `safety`, `list`) against 500 ms.
- 5xx and 503 rates. Analytics Engine has a point for every 5xx the Rust
  Worker answers on the public S3 route; refused fan-out children are left
  out of the denominator. A 500 the JavaScript wrapper answers after a
  Rust throw has no point, so the 5xx of all HTTP invocations in Workers
  Analytics are also divided by the public requests, and each verdict
  takes the worse rate; without Workers Analytics no rate passes.
- Downloaded MiB/s, fleet-wide, from `get.body.v1` streamed plaintext bytes.
  With --tenant-labels, also read the recorded tenant download totals
  for covered UTC days, including late bytes.

Nothing is written anywhere but stdout and `--json`. Every call is a
read-only query.

Env: CF_API_TOKEN, CF_ACCOUNT_ID (Account Analytics: Read).
With --tenant-labels: VELMORA_CX_ADMIN_ORIGIN and VELMORA_CX_ADMIN_TOKEN.

Usage: cx_readback.py [--day YYYY-MM-DD] [--days N] [--json PATH] [--tenant-labels PATH]
"""

import argparse
import http.client
import json
import math
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlencode, urlsplit

DATASET = "velmora_requests"
SCRIPT = "velmora-s3"
API = "https://api.cloudflare.com/client/v4"
TARGETS = {"warm_get_p95_ms_enam": 60.0, "small_get_p95_ms_noncold": 500.0,
           "non503_5xx_rate": 0.0001, "rate_503": 0.001}
# The serving tiers of a GET point (blob8). A point without one is "".
TIERS = ("cache", "safety", "list", "cold")
WARM_TIERS = frozenset(("cache", "safety"))
NONCOLD_TIERS = frozenset(("cache", "safety", "list"))
MIN_TIER_COVERAGE = 0.95
MIN_TIERED_POINTS = 20
SMALL_BYTES = 1 << 20
TINY_BYTES = 64 << 10
SLOW_MS = 500.0
# Colos in eastern North America, the same region as the ENAM buckets.
# A fixed list: Analytics Engine stores only the colo code.
ENAM = frozenset("""
ATL BNA BOS BUF CHS CLE CLT CMH CVG DTW EWR IAD IND JAX MCI MCO MEM MIA MSP
OMA ORD ORF PHL PIT RDU RIC SDF STL TLH TPA YHZ YOW YUL YWG YYZ
""".split())
MAX_ROWS = 10000
PROBE_MIN_POINTS_PER_DAY = 100
COLD_MARGIN = timedelta(hours=6)
MIB = 1 << 20
EPOCH = date(1970, 1, 1)
DAY_SECONDS = 86400


def tenant_downloads(origin, token, tenant, first, last):
    endpoint = urlsplit(origin)
    if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
            or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment):
        raise ValueError("invalid admin origin")
    if not re.fullmatch(r"[!-~]{32,512}", token):
        raise ValueError("invalid admin token")
    query = urlencode({"tenant": tenant, "first": first, "last": last})
    connection = http.client.HTTPSConnection(endpoint.hostname, endpoint.port, timeout=15)
    try:
        connection.request("GET", f"/_admin/usage/tenant-downloads?{query}",
                           headers={"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"tenant endpoint HTTP {response.status}")
        body = response.read(64 * 1024 + 1)
        if len(body) > 64 * 1024:
            raise ValueError("oversized tenant report")
        return json.loads(body)
    finally:
        connection.close()


def summarize_tenant(result, first, last):
    first_full = result["first_full_day"]
    if first_full is not None and (type(first_full) is not int or first_full < 0):
        raise ValueError("invalid coverage day")
    start = max(first, first_full) if first_full is not None else last + 1
    counts = result["days"]
    if not isinstance(counts, list):
        raise ValueError("invalid tenant totals")
    total, previous = 0, start - 1
    for row in counts:
        day = row["day"]
        if type(day) is not int or not previous < day <= last:
            raise ValueError("invalid result day")
        previous = day
        for field in ("downloaded_bytes", "late_downloaded_bytes"):
            value = row[field]
            if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,19}", value):
                raise ValueError("invalid byte count")
            total += int(value)
    covered = max(0, last + 1 - start)
    return {
        "bytes": total if covered else None,
        "covered_days": covered,
        "covered_from": (EPOCH + timedelta(days=start)).isoformat() if covered else None,
        "avg_mib_s": total / (covered * DAY_SECONDS * MIB) if covered else None,
    }


def read_tenant_reports(labels, origin, token, first, last):
    if (not isinstance(labels, dict) or not 1 <= len(labels) <= 100
            or any(not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", label)
                   or not isinstance(tenant, str) or not re.fullmatch(r"t_[0-9a-f]{16}", tenant)
                   or tenant == "t_0000000000000000" for label, tenant in labels.items())
            or len(set(labels.values())) != len(labels)):
        raise ValueError("invalid tenant labels")
    start, end = (first - EPOCH).days, (last - EPOCH).days
    return {
        label: summarize_tenant(tenant_downloads(origin, token, tenant, start, end), start, end)
        for label, tenant in sorted(labels.items())
    }


def ae_sql(tok, acct, sql):
    req = urllib.request.Request(f"{API}/accounts/{acct}/analytics_engine/sql", data=sql.encode(),
                                 headers={"authorization": f"Bearer {tok}", "user-agent": "velmora-cx-readback/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())["data"]


def gql(tok, query, variables):
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(f"{API}/graphql", data=body,
                                 headers={"authorization": f"Bearer {tok}", "content-type": "application/json",
                                          "user-agent": "velmora-cx-readback/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        out = json.loads(r.read())
    if out.get("errors"):
        raise RuntimeError(f"graphql: {out['errors'][0].get('message')}")
    return out["data"]


def ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def window_sql(start, end):
    return f"timestamp >= toDateTime('{ts(start)}') AND timestamp < toDateTime('{ts(end)}')"


def latency_sql(start, end):
    return (f"SELECT blob2 AS method, blob5 AS colo, blob8 AS tier, double2 AS ms, double4 AS bytes_out, "
            f"_sample_interval * double5 AS w "
            f"FROM {DATASET} WHERE {window_sql(start, end)} AND index1 = 'req' AND blob4 = 's3' "
            f"AND ((blob2 = 'GET' AND (double1 = 200 OR double1 = 206)) OR (blob2 = 'HEAD' AND double1 = 200)) "
            f"LIMIT {MAX_ROWS}")


def probe_sql(start, end):
    return (f"SELECT blob2 AS method, blob5 AS colo, double1 AS status, double2 AS ms, _sample_interval * double5 AS w "
            f"FROM {DATASET} WHERE {window_sql(start, end)} AND index1 = 'req' AND blob4 = 'probe' "
            f"LIMIT {MAX_ROWS}")


def status_sql(start, end):
    return (f"SELECT double1 AS status, SUM(_sample_interval * double5) AS requests, "
            f"MAX(_sample_interval * double5) AS w FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'req' AND blob4 = 's3' "
            f"AND blob6 NOT LIKE 'grant:%' GROUP BY status")


def body_sql(start, end):
    return (f"SELECT toStartOfHour(timestamp) AS hour, SUM(_sample_interval * double1) AS bytes FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'get.body.v1' GROUP BY hour")


def cold_sql(start, end):
    return (f"SELECT SUM(_sample_interval) AS runs FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'cold'")


RUNTIME_GQL = """query($a:String!,$s:Time!,$e:Time!,$n:String!){viewer{accounts(filter:{accountTag:$a}){
workersInvocationsAdaptive(limit:100,filter:{datetime_geq:$s,datetime_lt:$e,scriptName:$n}){
dimensions{status httpResponseStatus} sum{requests}}}}}"""


def quantile(points, q, trim=0.0, low=False):
    """Weighted quantile of (value, weight) pairs, after dropping `trim`
    weight from the high end (from the low end with `low`). None when
    nothing is left."""
    pts = sorted(((float(v), float(w)) for v, w in points if float(w) > 0), reverse=low)
    cut = trim
    while pts and cut > 0:
        v, w = pts[-1]
        if w <= cut:
            pts.pop()
            cut -= w
        else:
            pts[-1] = (v, w - cut)
            cut = 0
    if low:
        pts.reverse()
    total = sum(w for _, w in pts)
    if total <= 0:
        return None
    goal, seen = q * total, 0.0
    for v, w in pts:
        seen += w
        if seen >= goal:
            return v
    return pts[-1][0]


def latency_summary(rows, cold_runs):
    """p50/p95 by method for all colos, ENAM and each colo."""
    out = {}
    for method in ("GET", "HEAD"):
        mine = [r for r in rows if r["method"] == method]

        def stats(sel, trim=0.0):
            pts = [(r["ms"], r["w"]) for r in sel]
            return {"requests": round(sum(float(w) for _, w in pts)), "points": len(pts),
                    "p50_ms": quantile(pts, 0.5, trim), "p95_ms": quantile(pts, 0.95, trim)}

        enam = [r for r in mine if r["colo"] in ENAM]
        entry = {"all": stats(mine), "enam": stats(enam),
                 "by_colo": {c: stats([r for r in mine if r["colo"] == c])
                             for c in sorted({r["colo"] for r in mine})}}
        if method == "GET":
            for key, sel in (("all", mine), ("enam", enam)):
                pts = [(r["ms"], r["w"]) for r in sel]
                trim = cold_runs * max((float(w) for _, w in pts), default=1.0)
                entry[key]["warm_p95_low_ms"] = quantile(pts, 0.95, trim)
                entry[key]["warm_p95_high_ms"] = quantile(pts, 0.95, trim, low=True)
        out[method] = entry
    return out


def probe_summary(rows, days):
    """The probe's own points: latency of what it was served (as the
    tenant latency, with no cold trim: its object is read again and again),
    and the weight of every other answer by status."""
    served, failed = [], {}
    for r in rows:
        status = int(float(r["status"]))
        if (r["method"] == "GET" and status in (200, 206)) or (r["method"] == "HEAD" and status == 200):
            served.append(r)
        else:
            key = f"{r['method']} {status}"
            failed[key] = failed.get(key, 0) + float(r["w"])
    return {"days": days, "points": len(rows), "truncated": len(rows) >= MAX_ROWS,
            "latency": latency_summary(served, 0.0),
            "failed": {k: round(v) for k, v in sorted(failed.items())}}


def tier_of(row):
    tier = row.get("tier") or ""
    return tier if tier in TIERS else ""


def tier_stats(sel):
    pts = [(r["ms"], r["w"]) for r in sel]
    requests = sum(float(w) for _, w in pts)
    slow = sum(float(w) for v, w in pts if float(v) > SLOW_MS)
    return {"requests": round(requests), "points": len(pts), "p50_ms": quantile(pts, 0.5),
            "p95_ms": quantile(pts, 0.95), "slow_requests": round(slow, 1),
            "slow_share": slow / requests if requests else None}


def tier_summary(rows):
    """GET latency by serving tier. `coverage` is the share of GET weight
    that has a tier; the other rows are points from before it was recorded."""
    gets = [r for r in rows if r["method"] == "GET"]

    def band(sel, limit):
        return [r for r in sel if float(r.get("bytes_out") or 0) <= limit]

    tiered = [r for r in gets if tier_of(r)]
    # A zero-byte object is answered from its metadata alone, with no body
    # to serve, so it never has a tier; it does not count against coverage.
    counted = [r for r in gets if float(r.get("bytes_out") or 0) > 0 or tier_of(r)]
    total = sum(float(r["w"]) for r in counted)
    by = {}
    for t in (*TIERS, ""):
        mine = [r for r in gets if tier_of(r) == t]
        by[t or "untiered"] = {"all": tier_stats(mine), "small": tier_stats(band(mine, SMALL_BYTES)),
                               "tiny": tier_stats(band(mine, TINY_BYTES))}
    small_slow = sum(v["small"]["slow_requests"] for v in by.values())
    tiny_slow = sum(v["tiny"]["slow_requests"] for v in by.values())
    for v in by.values():
        v["small"]["share_of_slow"] = v["small"]["slow_requests"] / small_slow if small_slow else None
        v["tiny"]["share_of_slow"] = v["tiny"]["slow_requests"] / tiny_slow if tiny_slow else None
    warm = [r for r in tiered if tier_of(r) in WARM_TIERS]
    return {
        "coverage": sum(float(r["w"]) for r in tiered) / total if total else None,
        "by_tier": by,
        "warm": tier_stats(warm),
        "warm_enam": tier_stats([r for r in warm if r["colo"] in ENAM]),
        "small_noncold": tier_stats(band([r for r in tiered if tier_of(r) in NONCOLD_TIERS], SMALL_BYTES)),
    }


def error_summary(rows):
    by = {int(float(r["status"])): float(r["requests"]) for r in rows}
    total = sum(by.values())
    s5xx = sum(n for s, n in by.items() if 500 <= s < 600)
    s503 = by.get(503, 0.0)
    wmax = max((float(r.get("w") or 1) for r in rows), default=1.0)
    low = max(total - 3 * math.sqrt(total * max(wmax - 1, 0)), s5xx)
    rate = (lambda n: n / low) if low else (lambda n: None)
    return {"requests": round(total), "requests_low": low, "5xx": round(s5xx), "503": round(s503),
            "non503_5xx": round(s5xx - s503),
            "non503_5xx_rate": rate(s5xx - s503), "rate_503": rate(s503),
            "5xx_by_status": {str(s): round(n) for s, n in sorted(by.items()) if 500 <= s < 600}}


def throughput_summary(rows, seconds):
    hours = [float(r["bytes"]) for r in rows]
    total = sum(hours)
    return {"bytes": round(total), "avg_mib_s": total / seconds / MIB,
            "peak_hour_mib_s": max(hours) / 3600 / MIB if hours else 0.0}


def runtime_summary(data, public_low):
    """Workers Analytics for every invocation: runtime outcomes, and the
    5xx of HTTP ones (admin and sub-requests included). The rates divide
    those by the public S3 requests, so internal traffic cannot dilute a
    5xx the Rust Worker never recorded; the result can only overstate.
    `public_low` is the lower bound of the public requests; a 5xx with no
    request point (a total wrapper outage) still counts as a request."""
    groups = data["viewer"]["accounts"][0]["workersInvocationsAdaptive"] if data["viewer"]["accounts"] else []
    by, http = {}, {}
    for g in groups:
        st, code, n = g["dimensions"]["status"], int(g["dimensions"].get("httpResponseStatus") or 0), g["sum"]["requests"]
        by[st] = by.get(st, 0) + n
        if code:
            http[code] = http.get(code, 0) + n
    total = sum(http.values())
    s5xx = sum(n for c, n in http.items() if 500 <= c < 600)
    s503 = http.get(503, 0)
    return {"invocations": sum(by.values()), "not_success": {k: v for k, v in sorted(by.items()) if k != "success"},
            "http_requests": total, "http_5xx_by_status": {str(c): n for c, n in sorted(http.items()) if 500 <= c < 600},
            "non503_5xx_rate": (s5xx - s503) / max(public_low, s5xx) if max(public_low, s5xx) else None,
            "rate_503": s503 / max(public_low, s5xx) if max(public_low, s5xx) else None}


def rate_verdict(rates, target, complete=True):
    known = [r for r in rates if r is not None]
    if not known:
        return "NO DATA"
    if max(known) > target:
        return "FAIL"
    # Without Workers Analytics, wrapper 500s are unseen: no PASS.
    return "PASS" if complete else "INCONCLUSIVE"


def warm_verdict(stats, truncated, target):
    if truncated:
        return "TRUNCATED"
    if not stats["points"]:
        return "NO DATA"
    high, low = stats.get("warm_p95_high_ms"), stats.get("warm_p95_low_ms")
    if high is not None and high <= target:
        return "PASS"
    if low is not None and low > target:
        return "FAIL"
    return "INCONCLUSIVE"


def has_tiers(rep):
    coverage = rep["tiers"]["coverage"]
    return coverage is not None and coverage >= MIN_TIER_COVERAGE


def p95_verdict(stats, truncated, target, minimum=MIN_TIERED_POINTS):
    if truncated:
        return "TRUNCATED"
    if not stats["points"]:
        return "NO DATA"
    if stats["points"] < minimum:
        return "INCONCLUSIVE"
    return "PASS" if stats["p95_ms"] <= target else "FAIL"


def enam_verdict(rep):
    target = TARGETS["warm_get_p95_ms_enam"]
    probe = rep["probe"]
    stats = probe["latency"]["GET"]["enam"]
    if stats["points"]:
        return p95_verdict(stats, probe["truncated"], target, PROBE_MIN_POINTS_PER_DAY * probe["days"])
    if has_tiers(rep):
        return p95_verdict(rep["tiers"]["warm_enam"], rep["latency_truncated"], target)
    return warm_verdict(rep["latency"]["GET"]["enam"], rep["latency_truncated"], target)


def judge(rep):
    err, rt = rep["errors"], rep.get("runtime") or {}
    complete = "error" not in rt
    tiers, truncated = rep["tiers"], rep["latency_truncated"]
    tiered = has_tiers(rep)
    return {
        "warm_get_p95_ms_enam": enam_verdict(rep),
        "small_get_p95_ms_noncold": p95_verdict(tiers["small_noncold"], truncated,
                                                 TARGETS["small_get_p95_ms_noncold"])
        if tiered else ("NO DATA" if tiers["coverage"] is None else "NO TIER DATA"),
        "non503_5xx_rate": rate_verdict([err["non503_5xx_rate"], rt.get("non503_5xx_rate")],
                                        TARGETS["non503_5xx_rate"], complete),
        "rate_503": rate_verdict([err["rate_503"], rt.get("rate_503")], TARGETS["rate_503"], complete),
    }


def collect(tok, acct, first, last, sql=ae_sql, graphql=gql):
    start = datetime.combine(first, datetime.min.time(), timezone.utc)
    end = datetime.combine(last + timedelta(days=1), datetime.min.time(), timezone.utc)
    lat = sql(tok, acct, latency_sql(start, end))
    cold = sql(tok, acct, cold_sql(start - COLD_MARGIN, end + COLD_MARGIN))
    cold_runs = float((cold[0] if cold else {}).get("runs") or 0)
    rep = {
        "window": {"from": start.isoformat(), "to": end.isoformat()},
        "cold_runs": round(cold_runs),
        "latency_truncated": len(lat) >= MAX_ROWS,
        "latency": latency_summary(lat, cold_runs),
        "tiers": tier_summary(lat),
        "errors": error_summary(sql(tok, acct, status_sql(start, end))),
        "throughput": throughput_summary(sql(tok, acct, body_sql(start, end)), (end - start).total_seconds()),
        "probe": probe_summary(sql(tok, acct, probe_sql(start, end)), (end - start).days),
    }
    try:
        rep["runtime"] = runtime_summary(graphql(tok, RUNTIME_GQL, {"a": acct, "s": start.isoformat(),
                                                                    "e": end.isoformat(), "n": SCRIPT}),
                                         rep["errors"]["requests_low"])
    except Exception as e:
        rep["runtime"] = {"error": type(e).__name__}
    rep["tenants"] = None
    rep["targets"] = TARGETS
    rep["verdict"] = judge(rep)
    return rep


def fmt_ms(v):
    return "-" if v is None else f"{v:.0f}"


def fmt_pct(v):
    return "-" if v is None else f"{v * 100:.4f}%"


def markdown(rep, top=8):
    w, v, err, lat = rep["window"], rep["verdict"], rep["errors"], rep["latency"]
    g = lat["GET"]
    lines = [f"Velmora CX readback {w['from'][:10]}..{w['to'][:10]} (UTC, end exclusive)", ""]
    pe = rep["probe"]["latency"]["GET"]["enam"]
    if pe["points"]:
        lines.append(f"- warm GET p95 ENAM (probe): {fmt_ms(pe['p95_ms'])} ms (p50 {fmt_ms(pe['p50_ms'])}, "
                     f"n={pe['points']} points, ~{pe['requests']} GETs, needs "
                     f"{PROBE_MIN_POINTS_PER_DAY * rep['probe']['days']}) vs <= 60 ms: {v['warm_get_p95_ms_enam']}")
    if rep["probe"]["points"]:
        lines.append(f"- probe answers other than served: {rep['probe']['failed'] or 'none'}")
    tenant_target = "" if pe["points"] else f" vs <= 60 ms: {v['warm_get_p95_ms_enam']}"
    tr = rep["tiers"]
    if has_tiers(rep):
        lines.append(f"- tenant warm GET p95 ENAM (cache+safety tiers only): {fmt_ms(tr['warm_enam']['p95_ms'])} ms "
                     f"(n={tr['warm_enam']['points']} points, ~{tr['warm_enam']['requests']} GETs; "
                     f"all GETs {fmt_ms(g['enam']['p95_ms'])} ms){tenant_target}")
        lines.append(f"- warm GET p95 all colos (cache+safety tiers only): {fmt_ms(tr['warm']['p95_ms'])} ms "
                     f"(p50 {fmt_ms(tr['warm']['p50_ms'])}, n={tr['warm']['points']}; all GETs p50 "
                     f"{fmt_ms(g['all']['p50_ms'])} / p95 {fmt_ms(g['all']['p95_ms'])} ms; GET includes listings)")
        sn = tr["small_noncold"]
        lines.append(f"- small GET (<= 1 MiB) p95 all colos, cache+safety+list tiers: {fmt_ms(sn['p95_ms'])} ms "
                     f"(n={sn['points']}) vs <= 500 ms: {v['small_get_p95_ms_noncold']}")
    else:
        cov = tr["coverage"]
        lines.append(f"- tenant warm GET p95 ENAM: {fmt_ms(g['enam']['warm_p95_low_ms'])}..{fmt_ms(g['enam']['warm_p95_high_ms'])} ms "
                     f"(all GETs {fmt_ms(g['enam']['p95_ms'])} ms, n={g['enam']['points']} points, "
                     f"~{g['enam']['requests']} GETs){tenant_target}")
        lines.append(f"- warm GET p95 all colos: {fmt_ms(g['all']['warm_p95_low_ms'])}..{fmt_ms(g['all']['warm_p95_high_ms'])} ms "
                     f"(all GETs p50 {fmt_ms(g['all']['p50_ms'])} / p95 {fmt_ms(g['all']['p95_ms'])} ms, "
                     f"n={g['all']['points']}, cold runs {rep['cold_runs']}; GET includes listings)")
        lines.append(f"- serving tier recorded on {'-' if cov is None else f'{cov * 100:.1f}%'} of GETs "
                     f"(needs {MIN_TIER_COVERAGE * 100:.0f}%): tier verdicts: small GET p95 "
                     f"{v['small_get_p95_ms_noncold']}")
    h = lat["HEAD"]["all"]
    lines.append(f"- HEAD p50/p95 all colos: {fmt_ms(h['p50_ms'])}/{fmt_ms(h['p95_ms'])} ms (n={h['points']})")
    lines.append(f"- non-503 5xx: {err['non503_5xx']}/{err['requests_low']:.0f} = {fmt_pct(err['non503_5xx_rate'])} "
                 f"vs <= 0.01%: {v['non503_5xx_rate']} (5xx by status {err['5xx_by_status'] or 'none'})")
    lines.append(f"- 503: {err['503']}/{err['requests_low']:.0f} = {fmt_pct(err['rate_503'])} vs <= 0.1%: {v['rate_503']}")
    rt = rep.get("runtime") or {}
    if "error" in rt:
        lines.append(f"- Workers Analytics: unavailable ({rt['error']}); rates above are Analytics Engine only")
    else:
        lines.append(f"- Workers Analytics 5xx of all HTTP invocations per public request: non-503 "
                     f"{fmt_pct(rt['non503_5xx_rate'])}, 503 {fmt_pct(rt['rate_503'])} "
                     f"(5xx by status {rt['http_5xx_by_status'] or 'none'}); verdicts take the worse rate")
        lines.append(f"- runtime outcomes other than success (all handlers): {rt.get('not_success') or 'none'} "
                     f"of {rt.get('invocations', 0)}")
    t = rep["throughput"]
    lines.append(f"- downloaded (fleet): {t['bytes'] / MIB:.1f} MiB, avg {t['avg_mib_s']:.3f} MiB/s, "
                 f"peak hour {t['peak_hour_mib_s']:.3f} MiB/s")
    if rep["tenants"] is None:
        lines.append("- per tenant MiB/s: not measured (no tenant ledger requested)")
    else:
        lines.append("- per tenant download average over covered UTC days, including late recorded bytes:")
        for label, tenant in rep["tenants"].items():
            rate = tenant["avg_mib_s"]
            if rate is None:
                lines.append(f"  - {label}: no covered days")
            else:
                lines.append(f"  - {label}: {rate:.6g} MiB/s ({tenant['bytes']} bytes over "
                             f"{tenant['covered_days']} day(s) from {tenant['covered_from']})")
    if rep["latency_truncated"]:
        lines.append(f"- WARNING: latency points capped at {MAX_ROWS}; percentiles cover a subset, no latency verdict")
    lines += ["", "GET by serving tier (<= 1 MiB; <64 KiB share of slow in brackets): "
              "tier n p50 p95 >500ms share-of-slow"]
    for t, e in tr["by_tier"].items():
        sm, tiny = e["small"], e["tiny"]
        if not sm["points"]:
            continue
        share = "-" if sm["share_of_slow"] is None else f"{sm['share_of_slow'] * 100:.0f}%"
        slow = "-" if sm["slow_share"] is None else f"{sm['slow_share'] * 100:.1f}%"
        tshare = "-" if tiny["share_of_slow"] is None else f"{tiny['share_of_slow'] * 100:.0f}%"
        lines.append(f"  {t} {sm['points']} {fmt_ms(sm['p50_ms'])} {fmt_ms(sm['p95_ms'])} {slow} {share} [{tshare}]")
    lines += ["", "GET by colo (top by requests): colo n p50 p95"]
    colos = sorted(g["by_colo"].items(), key=lambda kv: -kv[1]["requests"])[:top]
    for c, s in colos:
        lines.append(f"  {c} {s['points']} {fmt_ms(s['p50_ms'])} {fmt_ms(s['p95_ms'])}"
                     f"{' (ENAM)' if c in ENAM else ''}")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--day", help="last UTC day to include (default: yesterday)")
    ap.add_argument("--days", type=int, default=1, help="number of UTC days ending at --day")
    ap.add_argument("--json", help="also write the report as JSON here")
    ap.add_argument("--tenant-labels", help="JSON mapping of report labels to tenant IDs")
    a = ap.parse_args(argv)
    last = date.fromisoformat(a.day) if a.day else datetime.now(timezone.utc).date() - timedelta(days=1)
    if a.days < 1 or a.days > 90:
        sys.exit("--days must be 1..90")
    if datetime.combine(last + timedelta(days=1), datetime.min.time(), timezone.utc) + COLD_MARGIN \
            > datetime.now(timezone.utc):
        sys.exit("--day must be a closed UTC day, at least COLD_MARGIN ago")
    first = last - timedelta(days=a.days - 1)
    tok, acct = os.environ.get("CF_API_TOKEN", "").strip(), os.environ.get("CF_ACCOUNT_ID", "").strip()
    # Checked here so that no credential can reach a traceback below.
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,200}", tok) or not re.fullmatch(r"[0-9a-f]{32}", acct):
        sys.exit("set CF_API_TOKEN and CF_ACCOUNT_ID (32 hex digits)")
    try:
        rep = collect(tok, acct, first, last)
    except urllib.error.HTTPError as e:
        sys.exit(f"cx_readback: HTTP {e.code} from the analytics API")
    except Exception as e:  # noqa: BLE001 - no message: it could quote a request
        sys.exit(f"cx_readback: {type(e).__name__}")
    if a.tenant_labels:
        try:
            with open(a.tenant_labels, encoding="utf-8") as fh:
                labels = json.load(fh)
            rep["tenants"] = read_tenant_reports(
                labels, os.environ.get("VELMORA_CX_ADMIN_ORIGIN", ""),
                os.environ.get("VELMORA_CX_ADMIN_TOKEN", ""), first, last,
            )
        except Exception as e:  # The exception text may quote a request.
            sys.exit(f"cx_readback: tenant ledger read failed ({type(e).__name__})")
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(rep, fh, indent=1, sort_keys=True)
    print(markdown(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
