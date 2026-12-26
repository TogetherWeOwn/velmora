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
import argparse
from dataclasses import dataclass
import datetime as dt
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from json_boundary import (
    JsonObject,
    JsonValue,
    canonical_json,
    decode_json,
    expect_list,
    expect_object,
    optional_bool,
    optional_int,
    optional_object,
    optional_str,
    require_field,
    require_str,
)

CF = "https://api.cloudflare.com/client/v4"


@dataclass(frozen=True)
class ResourceItem:
    kind: str
    name: str
    resource_id: str
    created: dt.datetime | None
    modified: dt.datetime | None


@dataclass(frozen=True)
class DomainRecord:
    domain_id: str
    service: str


@dataclass(frozen=True)
class PrStatus:
    merged_at: str | None
    state: str | None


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
                return r.status, (decode_json(raw) if raw else {})
            except ValueError:
                return r.status, {"raw": raw[:300].decode(errors="replace")}
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, decode_json(raw)
        except Exception:
            return e.code, {"raw": raw[:300].decode(errors="replace")}


def ts(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    s = re.sub(r"\.(\d{6})\d+", r".\1", s)
    d = dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)


class Cloudflare:
    def __init__(self, token, account, http=http):
        self.t, self.a, self.http = token, account, http

    def get_all(self, path: str, key: str | None = None) -> list[JsonObject]:
        out: list[JsonObject] = []
        page, cursor, seen = 1, None, set()
        while True:
            sep = "&" if "?" in path else "?"
            q = f"cursor={urllib.parse.quote(cursor)}" if cursor else f"page={page}"
            code, raw_body = self.http("GET", f"{CF}/accounts/{self.a}/{path}{sep}{q}&per_page=100", self.t)
            if code != 200:
                raise RuntimeError(f"GET {path}: {code}")
            body = expect_object(raw_body, label=f"GET {path} response")
            if optional_bool(body, "success", label=f"GET {path} response", default=True) is False:
                raise RuntimeError(f"GET {path}: Cloudflare returned success=false")
            raw_res = require_field(body, "result", label=f"GET {path} response")
            if raw_res is None:
                res: list[JsonValue] = []
            elif isinstance(raw_res, JsonObject):
                nested_key = key or "buckets"
                nested = require_field(raw_res, nested_key, label=f"GET {path} result")
                res = [] if nested is None else expect_list(nested, label=f"GET {path} result.{nested_key}")
            else:
                res = expect_list(raw_res, label=f"GET {path} result")
            rows = [expect_object(item, label=f"GET {path}[{idx}]") for idx, item in enumerate(res)]
            first = canonical_json(rows[0]) if rows else None
            if not rows or first in seen:  # empty, or an endpoint that ignores paging
                return out
            seen.add(first)
            out += rows
            info = optional_object(body, "result_info", label=f"GET {path} response")
            cursor = optional_str(info, "cursor", label=f"GET {path} result_info")
            if cursor:
                continue
            total_count = optional_int(info, "total_count", label=f"GET {path} result_info", low=0)
            if len(rows) < 100 or (total_count is not None and len(out) >= total_count):
                return out
            page += 1

    def kv_seen(self, ns_id: str, now: dt.datetime) -> dt.datetime | None:
        """KV namespaces carry no timestamps: keep a first-seen marker inside the
        namespace itself, so age and idle rules apply to it with no outside state."""
        url = f"{CF}/accounts/{self.a}/storage/kv/namespaces/{ns_id}/values/__ts_sweep_seen"
        code, body = self.http("GET", url, self.t)
        if code == 200:
            try:
                marker = expect_object(body, label="KV seen marker")
                return ts(require_str(marker, "seen", label="KV seen marker", non_empty=True))
            except Exception:
                pass
        elif code != 404:
            return None  # cannot read: age unknown, keep it this run
        c, _ = self.http("PUT", url, self.t, json.dumps({"seen": now.strftime("%Y-%m-%dT%H:%M:%SZ")}).encode(), "text/plain")
        return now if c == 200 else None

    def delete(self, path: str):
        code, body = self.http("DELETE", f"{CF}/accounts/{self.a}/{path}", self.t)
        return code in (200, 204, 404), code, body


def inventory(cf, prefix: str, now: dt.datetime | None = None, *, workers_only: bool = False) -> list[ResourceItem]:
    items: list[ResourceItem] = []
    for index, raw in enumerate(cf.get_all("workers/scripts")):
        w = expect_object(raw, label=f"workers/scripts[{index}]")
        script_id = require_str(w, "id", label=f"workers/scripts[{index}]", non_empty=True)
        if script_id.startswith(prefix):
            items.append(ResourceItem(
                kind="worker",
                name=script_id,
                resource_id=script_id,
                created=ts(optional_str(w, "created_on", label=f"workers/scripts[{index}]")),
                modified=ts(optional_str(w, "modified_on", label=f"workers/scripts[{index}]")),
            ))
    if workers_only:
        return items
    for index, raw in enumerate(cf.get_all("d1/database")):
        d = expect_object(raw, label=f"d1/database[{index}]")
        name = require_str(d, "name", label=f"d1/database[{index}]", non_empty=True)
        if name.startswith(prefix):
            items.append(ResourceItem(
                kind="d1",
                name=name,
                resource_id=require_str(d, "uuid", label=f"d1/database[{index}]", non_empty=True),
                created=ts(optional_str(d, "created_at", label=f"d1/database[{index}]")),
                modified=None,
            ))
    for index, raw in enumerate(cf.get_all("r2/buckets")):
        b = expect_object(raw, label=f"r2/buckets[{index}]")
        name = require_str(b, "name", label=f"r2/buckets[{index}]", non_empty=True)
        if name.startswith(prefix):
            items.append(ResourceItem(
                kind="r2",
                name=name,
                resource_id=name,
                created=ts(optional_str(b, "creation_date", label=f"r2/buckets[{index}]")),
                modified=None,
            ))
    for index, raw in enumerate(cf.get_all("queues")):
        q = expect_object(raw, label=f"queues[{index}]")
        queue_name = require_str(q, "queue_name", label=f"queues[{index}]", non_empty=True)
        if queue_name.startswith(prefix):
            items.append(ResourceItem(
                kind="queue",
                name=queue_name,
                resource_id=require_str(q, "queue_id", label=f"queues[{index}]", non_empty=True),
                created=ts(optional_str(q, "created_on", label=f"queues[{index}]")),
                modified=ts(optional_str(q, "modified_on", label=f"queues[{index}]")),
            ))
    for index, raw in enumerate(cf.get_all("storage/kv/namespaces")):
        k = expect_object(raw, label=f"storage/kv/namespaces[{index}]")
        title = require_str(k, "title", label=f"storage/kv/namespaces[{index}]", non_empty=True)
        if title.startswith(prefix):
            ns_id = require_str(k, "id", label=f"storage/kv/namespaces[{index}]", non_empty=True)
            seen = cf.kv_seen(ns_id, now or dt.datetime.now(dt.timezone.utc))
            items.append(ResourceItem(kind="kv", name=title, resource_id=ns_id, created=seen, modified=None))
    for index, raw in enumerate(cf.get_all("hyperdrive/configs")):
        h = expect_object(raw, label=f"hyperdrive/configs[{index}]")
        name = require_str(h, "name", label=f"hyperdrive/configs[{index}]", non_empty=True)
        if name.startswith(prefix):
            items.append(ResourceItem(
                kind="hyperdrive",
                name=name,
                resource_id=require_str(h, "id", label=f"hyperdrive/configs[{index}]", non_empty=True),
                created=ts(optional_str(h, "created_on", label=f"hyperdrive/configs[{index}]")),
                modified=ts(optional_str(h, "modified_on", label=f"hyperdrive/configs[{index}]")),
            ))
    return items


def site_key(name: str, prefix: str) -> str:
    return prefix + name[len(prefix):].split("-")[0]


def pr_state(repo: str, number: int, token: str, http=http) -> str | None:
    code, raw_body = http("GET", f"https://api.github.com/repos/{repo}/pulls/{number}", token)
    if code != 200:
        return None
    body = expect_object(raw_body, label=f"GitHub PR #{number}")
    status = PrStatus(
        merged_at=optional_str(body, "merged_at", label=f"GitHub PR #{number}"),
        state=optional_str(body, "state", label=f"GitHub PR #{number}"),
    )
    return "merged" if status.merged_at else status.state


def decide(
    groups: dict[str, list[ResourceItem]],
    now: dt.datetime,
    idle_h: float,
    max_h: float,
    pr_lookup,
    only: str | None = None,
) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, items in groups.items():
        if only and key != only and not any(i.name == only for i in items):
            continue
        times_c = [i.created for i in items if i.created is not None]
        times_m = [t for i in items if (t := (i.modified or i.created)) is not None]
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


def remove(cf, item: ResourceItem):
    k = item.kind
    if k == "worker":
        return cf.delete(f"workers/scripts/{item.resource_id}?force=true")
    if k == "d1":
        return cf.delete(f"d1/database/{item.resource_id}")
    if k == "queue":
        return cf.delete(f"queues/{item.resource_id}")
    if k == "kv":
        return cf.delete(f"storage/kv/namespaces/{item.resource_id}")
    if k == "hyperdrive":
        return cf.delete(f"hyperdrive/configs/{item.resource_id}")
    if k == "r2":
        ok, code, body = cf.delete(f"r2/buckets/{item.resource_id}")
        if not ok:  # not empty: expire everything so the next sweep can delete it
            cf.http("PUT", f"{CF}/accounts/{cf.a}/r2/buckets/{item.resource_id}/lifecycle", cf.t,
                    {"rules": [{"id": "ts-sweep-expire", "enabled": True, "conditions": {"prefix": ""},
                                "deleteObjectsTransition": {"condition": {"type": "Age", "maxAge": 86400}},
                                "abortMultipartUploadsTransition": {"condition": {"type": "Age", "maxAge": 86400}}}]})
        return ok, code, body
    raise ValueError(k)


def custom_domain_breaches(cf, prefix: str) -> list[DomainRecord]:
    breaches: list[DomainRecord] = []
    for index, raw in enumerate(cf.get_all("workers/domains")):
        label = f"workers/domains[{index}]"
        d = expect_object(raw, label=label)
        service = optional_str(d, "service", label=label) or ""
        if service.startswith(prefix):
            breaches.append(
                DomainRecord(
                    domain_id=require_str(d, "id", label=label, non_empty=True),
                    service=service,
                )
            )
    return breaches


def main(argv=None, cf=None, now=None, pr_lookup=None) -> int:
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
    breached: set[str] = set()
    for d in custom_domain_breaches(cf, prefix):
        key = site_key(d.service, prefix)
        if a.only and key != site_key(a.only, prefix):
            continue
        print(f"BREACH workers.dev-only: {d.service} has a custom domain")
        breached.add(key)
        if a.apply:
            ok, code, _ = cf.delete(f"workers/domains/{d.domain_id}")
            if not ok:
                print(f"FAILED to detach custom domain (HTTP {code})")
        rc = 2
    items = inventory(cf, prefix, now, workers_only=a.workers_only)
    groups: dict[str, list[ResourceItem]] = {}
    for i in items:
        groups.setdefault(site_key(i.name, prefix), []).append(i)
    doomed = decide(groups, now, a.idle_hours, a.max_hours, pr_lookup, a.only)
    doomed.update({key: "custom domain breach" for key in groups.keys() & breached})
    for key in sorted(groups):
        print(f"{key}: {len(groups[key])} resources, " + (f"DELETE ({doomed[key]})" if key in doomed else "keep"))
    deleted = failed = 0
    for key in doomed:
        for it in sorted(groups[key], key=lambda i: ORDER[i.kind]):
            if not a.apply:
                print(f"  would delete {it.kind} {it.name}")
                continue
            ok, code, _body = remove(cf, it)
            if not ok and it.kind == "r2" and code == 409:
                print(f"  pending r2 {it.name}: not empty, set to expire in 1 day; next sweep deletes it")
                continue
            print(f"  {'deleted' if ok else 'FAILED'} {it.kind} {it.name} ({code})")
            deleted += ok
            failed += (not ok)
    print(f"summary: {len(groups)} test sites, {len(doomed)} due, {deleted} resources deleted, {failed} failed")
    if failed:
        rc = rc or 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
