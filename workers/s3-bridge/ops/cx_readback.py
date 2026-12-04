#!/usr/bin/env python3
"""Read-only customer-experience readback of the S3 Worker over closed UTC days.

It reads the `METRICS` Analytics Engine dataset (see "S3 failure stages" in
ops/README.md) through the SQL API and reports, against the CX targets:

- GET and HEAD latency p50/p95 by colo, for all colos and for eastern North
  America (ENAM). `latency_ms` is taken when the Worker hands the response
  head to the runtime, before the body streams: the Worker's time to first
  byte, without the client's own round trip to the colo. Only 200/206 answers
  of the public S3 route count.
- Warm GET p95 as a range. Points carry no cache tier, so the upper bound
  counts every GET; the lower bound drops, from the slow end, as many
  requests as there were reads from Usenet (`cold` points, never sampled,
  carrying no colo). The target is met only when the upper bound meets it.
- 5xx and 503 rates of the public S3 route. Every 5xx has its own point;
  a request the runtime ended has none, so the Worker's runtime error count
  from Workers Analytics is reported beside them.
- Downloaded MiB/s: fleet-wide from `get.body.v1` streamed plaintext bytes,
  and per tenant from the management API's daily usage when a `usage:read`
  token and tenant IDs are given. Analytics Engine carries no tenant.

Nothing is written anywhere but stdout and `--json`. Every call is a GET or
a read-only query.

Env: CF_API_TOKEN, CF_ACCOUNT_ID (Account Analytics: Read).
Optional per tenant: VELMORA_MGMT_URL, VELMORA_USAGE_TOKEN (scope `usage:read`),
VELMORA_USAGE_TENANTS (comma-separated tenant IDs).

Usage: cx_readback.py [--day YYYY-MM-DD] [--days N] [--json PATH]
"""

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone

DATASET = "velmora_requests"
SCRIPT = "velmora-s3"
API = "https://api.cloudflare.com/client/v4"
TARGETS = {"warm_get_p95_ms_enam": 60.0, "non503_5xx_rate": 0.0001, "rate_503": 0.001}
# Colos in eastern North America, the same region as the ENAM buckets.
# A fixed list: Analytics Engine stores only the colo code.
ENAM = frozenset("""
ATL BNA BOS BUF CHS CLE CLT CMH CVG DTW EWR IAD IND JAX MCI MCO MEM MIA MSP
OMA ORD ORF PHL PIT RDU RIC SDF STL TLH TPA YHZ YOW YUL YWG YYZ
""".split())
MAX_ROWS = 10000
MIB = 1 << 20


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


def mgmt_get(base, tok, path):
    req = urllib.request.Request(base.rstrip("/") + path,
                                 headers={"authorization": f"Bearer {tok}", "user-agent": "velmora-cx-readback/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def window_sql(start, end):
    return f"timestamp >= toDateTime('{ts(start)}') AND timestamp < toDateTime('{ts(end)}')"


def latency_sql(start, end):
    return (f"SELECT blob2 AS method, blob5 AS colo, double2 AS ms, _sample_interval * double5 AS w "
            f"FROM {DATASET} WHERE {window_sql(start, end)} AND index1 = 'req' AND blob4 = 's3' "
            f"AND ((blob2 = 'GET' AND (double1 = 200 OR double1 = 206)) OR (blob2 = 'HEAD' AND double1 = 200)) "
            f"LIMIT {MAX_ROWS}")


def status_sql(start, end):
    return (f"SELECT double1 AS status, SUM(_sample_interval * double5) AS requests FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'req' AND blob4 = 's3' GROUP BY status")


def body_sql(start, end):
    return (f"SELECT toStartOfHour(timestamp) AS hour, SUM(_sample_interval * double1) AS bytes FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'get.body.v1' GROUP BY hour")


def cold_sql(start, end):
    return (f"SELECT SUM(_sample_interval) AS runs FROM {DATASET} "
            f"WHERE {window_sql(start, end)} AND index1 = 'cold'")


RUNTIME_GQL = """query($a:String!,$s:Time!,$e:Time!,$n:String!){viewer{accounts(filter:{accountTag:$a}){
workersInvocationsAdaptive(limit:100,filter:{datetime_geq:$s,datetime_lt:$e,scriptName:$n}){
dimensions{status} sum{requests errors}}}}}"""


def quantile(points, q, trim=0.0):
    """Weighted quantile of (value, weight) pairs, after dropping `trim`
    weight from the high end. None when nothing is left."""
    pts = sorted((float(v), float(w)) for v, w in points if float(w) > 0)
    cut = trim
    while pts and cut > 0:
        v, w = pts[-1]
        if w <= cut:
            pts.pop()
            cut -= w
        else:
            pts[-1] = (v, w - cut)
            cut = 0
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
            entry["all"]["warm_p95_lower_ms"] = quantile([(r["ms"], r["w"]) for r in mine], 0.95, cold_runs)
            entry["enam"]["warm_p95_lower_ms"] = quantile([(r["ms"], r["w"]) for r in enam], 0.95, cold_runs)
        out[method] = entry
    return out


def error_summary(rows):
    by = {int(float(r["status"])): float(r["requests"]) for r in rows}
    total = sum(by.values())
    s5xx = sum(n for s, n in by.items() if 500 <= s < 600)
    s503 = by.get(503, 0.0)
    rate = (lambda n: n / total) if total else (lambda n: None)
    return {"requests": round(total), "5xx": round(s5xx), "503": round(s503), "non503_5xx": round(s5xx - s503),
            "non503_5xx_rate": rate(s5xx - s503), "rate_503": rate(s503),
            "5xx_by_status": {str(s): round(n) for s, n in sorted(by.items()) if 500 <= s < 600}}


def throughput_summary(rows, seconds):
    hours = [float(r["bytes"]) for r in rows]
    total = sum(hours)
    return {"bytes": round(total), "avg_mib_s": total / seconds / MIB,
            "peak_hour_mib_s": max(hours) / 3600 / MIB if hours else 0.0}


def runtime_summary(data):
    groups = data["viewer"]["accounts"][0]["workersInvocationsAdaptive"] if data["viewer"]["accounts"] else []
    by = {}
    for g in groups:
        st = g["dimensions"]["status"]
        by[st] = by.get(st, 0) + g["sum"]["requests"]
    return {"invocations": sum(by.values()), "not_success": {k: v for k, v in sorted(by.items()) if k != "success"}}


def tenant_summary(base, tok, tenants, first, last):
    """Daily downloaded bytes per tenant from `/usage/days`, as MiB/s over
    each day. Tenants are shown by their last four characters only."""
    out = {}
    days = (last - first).days + 1
    for t in tenants:
        q = urllib.parse.urlencode({"after_day": (first - timedelta(days=1)).isoformat(), "limit": days})
        got = mgmt_get(base, tok, f"/v1/tenants/{urllib.parse.quote(t)}/usage/days?{q}")
        rows = [d for d in got.get("items", []) if first.isoformat() <= d["day"] <= last.isoformat()]
        dl = sum(int(d.get("downloaded_bytes") or 0) for d in rows)
        out[f"…{t[-4:]}"] = {"days": len(rows), "final": all(d.get("status") == "final" for d in rows),
                             "downloaded_bytes": dl, "avg_mib_s": dl / (days * 86400) / MIB,
                             "peak_day_mib_s": max((int(d.get("downloaded_bytes") or 0) for d in rows), default=0)
                             / 86400 / MIB,
                             "requests_approx": sum(int(d.get("requests_approx") or 0) for d in rows)}
    return out


def verdict(value, target, lower=None):
    if value is None:
        return "NO DATA"
    if value <= target:
        return "PASS"
    if lower is not None and lower <= target:
        return "INCONCLUSIVE"
    return "FAIL"


def judge(rep):
    get_enam = rep["latency"]["GET"]["enam"]
    err = rep["errors"]
    return {
        "warm_get_p95_ms_enam": verdict(get_enam["p95_ms"], TARGETS["warm_get_p95_ms_enam"],
                                        get_enam.get("warm_p95_lower_ms")),
        "non503_5xx_rate": verdict(err["non503_5xx_rate"], TARGETS["non503_5xx_rate"]),
        "rate_503": verdict(err["rate_503"], TARGETS["rate_503"]),
    }


def collect(tok, acct, first, last, sql=ae_sql, graphql=gql, mgmt=None):
    start = datetime.combine(first, datetime.min.time(), timezone.utc)
    end = datetime.combine(last + timedelta(days=1), datetime.min.time(), timezone.utc)
    lat = sql(tok, acct, latency_sql(start, end))
    cold = sql(tok, acct, cold_sql(start, end))
    cold_runs = float((cold[0] if cold else {}).get("runs") or 0)
    rep = {
        "window": {"from": start.isoformat(), "to": end.isoformat()},
        "cold_runs": round(cold_runs),
        "latency_truncated": len(lat) >= MAX_ROWS,
        "latency": latency_summary(lat, cold_runs),
        "errors": error_summary(sql(tok, acct, status_sql(start, end))),
        "throughput": throughput_summary(sql(tok, acct, body_sql(start, end)), (end - start).total_seconds()),
    }
    try:
        rep["runtime"] = runtime_summary(graphql(tok, RUNTIME_GQL, {"a": acct, "s": start.isoformat(),
                                                                    "e": end.isoformat(), "n": SCRIPT}))
    except Exception as e:  # noqa: BLE001 - reported, not fatal
        rep["runtime"] = {"error": type(e).__name__}
    if mgmt:
        try:
            rep["tenants"] = tenant_summary(*mgmt, first, last)
        except Exception as e:  # noqa: BLE001
            rep["tenants"] = {"error": type(e).__name__}
    else:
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
    lines.append(f"- warm GET p95 ENAM: {fmt_ms(g['enam'].get('warm_p95_lower_ms'))}..{fmt_ms(g['enam']['p95_ms'])} ms "
                 f"(n={g['enam']['points']} points, ~{g['enam']['requests']} GETs) vs <= 60 ms: {v['warm_get_p95_ms_enam']}")
    lines.append(f"- warm GET p95 all colos: {fmt_ms(g['all'].get('warm_p95_lower_ms'))}..{fmt_ms(g['all']['p95_ms'])} ms, "
                 f"p50 {fmt_ms(g['all']['p50_ms'])} ms (n={g['all']['points']}, cold runs {rep['cold_runs']})")
    h = lat["HEAD"]["all"]
    lines.append(f"- HEAD p50/p95 all colos: {fmt_ms(h['p50_ms'])}/{fmt_ms(h['p95_ms'])} ms (n={h['points']})")
    lines.append(f"- non-503 5xx: {err['non503_5xx']}/{err['requests']} = {fmt_pct(err['non503_5xx_rate'])} "
                 f"vs <= 0.01%: {v['non503_5xx_rate']} (5xx by status {err['5xx_by_status'] or 'none'})")
    lines.append(f"- 503: {err['503']}/{err['requests']} = {fmt_pct(err['rate_503'])} vs <= 0.1%: {v['rate_503']}")
    rt = rep.get("runtime") or {}
    if "error" in rt:
        lines.append(f"- runtime-ended invocations: unavailable ({rt['error']})")
    else:
        lines.append(f"- runtime-ended invocations (all handlers, no AE point): {rt.get('not_success') or 'none'} "
                     f"of {rt.get('invocations', 0)}")
    t = rep["throughput"]
    lines.append(f"- downloaded (fleet): {t['bytes'] / MIB:.1f} MiB, avg {t['avg_mib_s']:.3f} MiB/s, "
                 f"peak hour {t['peak_hour_mib_s']:.3f} MiB/s")
    tn = rep.get("tenants")
    if tn is None:
        lines.append("- per tenant MiB/s: not measured (no usage:read token configured)")
    elif "error" in tn:
        lines.append(f"- per tenant MiB/s: unavailable ({tn['error']})")
    else:
        for k, d in tn.items():
            lines.append(f"- tenant {k}: avg {d['avg_mib_s']:.4f} MiB/s, peak day {d['peak_day_mib_s']:.4f} MiB/s, "
                         f"{d['requests_approx']} requests{'' if d['final'] else ' (not final)'}")
    if rep["latency_truncated"]:
        lines.append(f"- WARNING: latency points capped at {MAX_ROWS}; percentiles cover a subset")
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
    a = ap.parse_args(argv)
    last = date.fromisoformat(a.day) if a.day else datetime.now(timezone.utc).date() - timedelta(days=1)
    if a.days < 1 or a.days > 90:
        sys.exit("--days must be 1..90")
    if last >= datetime.now(timezone.utc).date():
        sys.exit("--day must be a closed UTC day")
    first = last - timedelta(days=a.days - 1)
    tok, acct = os.environ.get("CF_API_TOKEN"), os.environ.get("CF_ACCOUNT_ID")
    if not tok or not acct:
        sys.exit("set CF_API_TOKEN and CF_ACCOUNT_ID")
    mgmt = None
    tenants = [t.strip() for t in os.environ.get("VELMORA_USAGE_TENANTS", "").split(",") if t.strip()]
    if os.environ.get("VELMORA_MGMT_URL") and os.environ.get("VELMORA_USAGE_TOKEN") and tenants:
        mgmt = (os.environ["VELMORA_MGMT_URL"], os.environ["VELMORA_USAGE_TOKEN"], tenants)
    rep = collect(tok, acct, first, last, mgmt=mgmt)
    if a.json:
        with open(a.json, "w") as fh:
            json.dump(rep, fh, indent=1, sort_keys=True)
    print(markdown(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
