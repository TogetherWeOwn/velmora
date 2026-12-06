#!/usr/bin/env python3
"""Delete finished parallel test sites on Cloudflare. No AI, stdlib only.

Test sites live on *.workers.dev only and are cleaned up automatically.

Owner tag = name prefix. Every test-site resource is named
    ts-<project>-<key>[-<role>]
where <key> is `pr<N>` for a pull request or a row slug of lower-case
letters and digits only (no hyphens: the first hyphen after the key starts
the role). The Worker
and its D1 databases, R2 buckets, queues, KV namespaces and Hyperdrive configs
share the `ts-<project>-<key>` prefix, so deleting a key deletes all of it
(Worker secrets go with the Worker).

A key is deleted when ANY of:
  * its PR is merged or closed;
  * nothing under it changed for --idle-hours (default 24);
  * it is older than --max-hours (default 72), counted from first creation;
    a longer-lived site is deleted and recreated, never kept.
A ts- Worker with a custom domain breaks the workers.dev-only rule: the domain
is detached, the site deleted, and the run exits 2 so it shows red.

Env: CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, GITHUB_TOKEN (PR lookups),
GITHUB_REPOSITORY. Dry run unless --apply (a dry run still writes the
first-seen marker key `__ts_sweep_seen` into ts- KV namespaces).
"""
import argparse, datetime as dt, json, os, re, sys, urllib.error, urllib.parse, urllib.request

CF = "https://api.cloudflare.com/client/v4"

def http(method, url, token, body=None, ctype="application/json"):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            try:
                return r.status, (json.loads(raw) if raw else {})
            except ValueError:
                return r.status, {"raw": raw[:300].decode(errors="replace")}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:300].decode(errors="replace")}

def ts(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    s = re.sub(r"\.(\d{6})\d+", r".\1", s)
    d = dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)

class Cloudflare:
    def __init__(self, token, account, http=http):
        self.t, self.a, self.http = token, account, http
    def get_all(self, path, key=None):
        out, page, cursor, seen = [], 1, None, set()
        while True:
            sep = "&" if "?" in path else "?"
            q = f"cursor={urllib.parse.quote(cursor)}" if cursor else f"page={page}"
            code, body = self.http("GET", f"{CF}/accounts/{self.a}/{path}{sep}{q}&per_page=100", self.t)
            if code != 200:
                raise RuntimeError(f"GET {path}: {code}")
            res = body.get("result") or []
            if isinstance(res, dict):  # R2 buckets
                res = res.get(key or "buckets", [])
            first = json.dumps(res[0], sort_keys=True) if res else None
            if not res or first in seen:  # empty, or an endpoint that ignores paging
                return out
            seen.add(first)
            out += res
            info = body.get("result_info") or {}
            cursor = info.get("cursor")
            if cursor:
                continue
            if len(res) < 100 or (info.get("total_count") is not None and len(out) >= info["total_count"]):
                return out
            page += 1
    def kv_seen(self, ns_id, now):
        """KV namespaces carry no timestamps: keep a first-seen marker inside the
        namespace itself, so age and idle rules apply to it with no outside state."""
        url = f"{CF}/accounts/{self.a}/storage/kv/namespaces/{ns_id}/values/__ts_sweep_seen"
        code, body = self.http("GET", url, self.t)
        if code == 200:
            try:
                return ts(body["seen"])
            except Exception:
                pass  # unreadable marker: rewrite it below
        elif code != 404:
            return None  # cannot read: age unknown, keep it this run
        c, _ = self.http("PUT", url, self.t, json.dumps({"seen": now.strftime("%Y-%m-%dT%H:%M:%SZ")}).encode(), "text/plain")
        return now if c == 200 else None
    def delete(self, path):
        code, body = self.http("DELETE", f"{CF}/accounts/{self.a}/{path}", self.t)
        return code in (200, 204, 404), code, body

def inventory(cf, prefix, now=None, *, workers_only=False):
    """All ts- resources: list of dicts kind/name/id/time."""
    items = []
    for w in cf.get_all("workers/scripts"):
        if w["id"].startswith(prefix):
            items.append({"kind": "worker", "name": w["id"], "id": w["id"],
                          "created": ts(w.get("created_on")), "modified": ts(w.get("modified_on"))})
    if workers_only:
        return items
    for d in cf.get_all("d1/database"):
        if d["name"].startswith(prefix):
            items.append({"kind": "d1", "name": d["name"], "id": d["uuid"], "created": ts(d.get("created_at")), "modified": None})
    for b in cf.get_all("r2/buckets"):
        if b["name"].startswith(prefix):
            items.append({"kind": "r2", "name": b["name"], "id": b["name"], "created": ts(b.get("creation_date")), "modified": None})
    for q in cf.get_all("queues"):
        if q["queue_name"].startswith(prefix):
            items.append({"kind": "queue", "name": q["queue_name"], "id": q["queue_id"],
                          "created": ts(q.get("created_on")), "modified": ts(q.get("modified_on"))})
    for k in cf.get_all("storage/kv/namespaces"):
        if k["title"].startswith(prefix):
            seen = cf.kv_seen(k["id"], now or dt.datetime.now(dt.timezone.utc))
            items.append({"kind": "kv", "name": k["title"], "id": k["id"], "created": seen, "modified": None})
    for h in cf.get_all("hyperdrive/configs"):
        if h["name"].startswith(prefix):
            items.append({"kind": "hyperdrive", "name": h["name"], "id": h["id"],
                          "created": ts(h.get("created_on")), "modified": ts(h.get("modified_on"))})
    return items

def site_key(name, prefix):
    return prefix + name[len(prefix):].split("-")[0]

def pr_state(repo, number, token, http=http):
    code, body = http("GET", f"https://api.github.com/repos/{repo}/pulls/{number}", token)
    if code != 200:
        return None
    return "merged" if body.get("merged_at") else body.get("state")

def decide(groups, now, idle_h, max_h, pr_lookup, only=None):
    """groups: key -> items. Returns key -> reason for keys to delete."""
    out = {}
    for key, items in groups.items():
        if only and key != only and not any(i["name"] == only for i in items):
            continue
        times_c = [i["created"] for i in items if i["created"]]
        times_m = [i["modified"] or i["created"] for i in items if (i["modified"] or i["created"])]
        m = re.search(r"-pr(\d+)$", key)  # key has no hyphen after the prefix
        state = pr_lookup(int(m.group(1))) if m else None
        if state in ("merged", "closed"):
            out[key] = f"PR {state}"
        elif times_c and now - min(times_c) > dt.timedelta(hours=max_h):
            out[key] = f"older than {max_h} h"
        elif times_m and now - max(times_m) > dt.timedelta(hours=idle_h):
            out[key] = f"idle over {idle_h} h"
    return out

ORDER = {"worker": 0, "queue": 1, "hyperdrive": 2, "kv": 3, "d1": 4, "r2": 5}

def remove(cf, item):
    k = item["kind"]
    if k == "worker":
        return cf.delete(f"workers/scripts/{item['id']}?force=true")
    if k == "d1":
        return cf.delete(f"d1/database/{item['id']}")
    if k == "queue":
        return cf.delete(f"queues/{item['id']}")
    if k == "kv":
        return cf.delete(f"storage/kv/namespaces/{item['id']}")
    if k == "hyperdrive":
        return cf.delete(f"hyperdrive/configs/{item['id']}")
    if k == "r2":
        ok, code, body = cf.delete(f"r2/buckets/{item['id']}")
        if not ok:  # not empty: expire everything so the next sweep can delete it
            cf.http("PUT", f"{CF}/accounts/{cf.a}/r2/buckets/{item['id']}/lifecycle", cf.t,
                    {"rules": [{"id": "ts-sweep-expire", "enabled": True, "conditions": {"prefix": ""},
                                "deleteObjectsTransition": {"condition": {"type": "Age", "maxAge": 86400}},
                                "abortMultipartUploadsTransition": {"condition": {"type": "Age", "maxAge": 86400}}}]})
        return ok, code, body
    raise ValueError(k)

def custom_domain_breaches(cf, prefix):
    doms = cf.get_all("workers/domains")
    return [d for d in doms if str(d.get("service", "")).startswith(prefix)]

def main(argv=None, cf=None, now=None, pr_lookup=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--workers-only", action="store_true", help="inventory Workers for sites with no other resources")
    ap.add_argument("--idle-hours", type=float, default=24)
    ap.add_argument("--max-hours", type=float, default=72)
    ap.add_argument("--only", help="limit to one site key or resource name")
    a = ap.parse_args(argv)
    if not re.fullmatch(r"[a-z0-9]{2,20}", a.project):
        raise SystemExit("project must be 2-20 lower-case letters/digits")
    prefix = f"ts-{a.project}-"
    cf = cf or Cloudflare(os.environ["CLOUDFLARE_API_TOKEN"], os.environ["CLOUDFLARE_ACCOUNT_ID"])
    now = now or dt.datetime.now(dt.timezone.utc)
    if pr_lookup is None:
        repo, gh = os.environ.get("GITHUB_REPOSITORY", ""), os.environ.get("GITHUB_TOKEN", "")
        pr_lookup = (lambda n: pr_state(repo, n, gh)) if repo and gh else (lambda n: None)
    rc = 0
    breached = set()
    for d in custom_domain_breaches(cf, prefix):
        key = site_key(d["service"], prefix)
        if a.only and key != site_key(a.only, prefix):
            continue
        print(f"BREACH workers.dev-only: {d['service']} has a custom domain")
        breached.add(key)
        if a.apply:
            ok, code, _ = cf.delete(f"workers/domains/{d['id']}")
            if not ok:
                print(f"FAILED to detach custom domain (HTTP {code})")
        rc = 2
    items = inventory(cf, prefix, now, workers_only=a.workers_only)
    groups = {}
    for i in items:
        groups.setdefault(site_key(i["name"], prefix), []).append(i)
    doomed = decide(groups, now, a.idle_hours, a.max_hours, pr_lookup, a.only)
    doomed.update({key: "custom domain breach" for key in groups.keys() & breached})
    for key in sorted(groups):
        print(f"{key}: {len(groups[key])} resources, " + (f"DELETE ({doomed[key]})" if key in doomed else "keep"))
    deleted = failed = 0
    for key, reason in doomed.items():
        for it in sorted(groups[key], key=lambda i: ORDER[i["kind"]]):
            if not a.apply:
                print(f"  would delete {it['kind']} {it['name']}")
                continue
            ok, code, body = remove(cf, it)
            if not ok and it["kind"] == "r2" and code == 409:
                print(f"  pending r2 {it['name']}: not empty, set to expire in 1 day; next sweep deletes it")
                continue
            print(f"  {'deleted' if ok else 'FAILED'} {it['kind']} {it['name']} ({code})")
            deleted += ok; failed += (not ok)
    print(f"summary: {len(groups)} test sites, {len(doomed)} due, {deleted} resources deleted, {failed} failed")
    if failed:
        rc = rc or 1
    return rc

if __name__ == "__main__":
    sys.exit(main())
