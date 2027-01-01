#!/usr/bin/env python3
"""Recovery drill for the PostgreSQL catalogue (see "Recovery drill" in
ops/README.md).

A drill restores a PlanetScale backup into a new branch, points both
Hyperdrive pools of an isolated drill Worker (built from the pre-merge
release modules) at that branch, fences writes, replays the recovery
records and times every step. The production Worker and its pools are
never changed.

`rehearse` runs the restore itself, on staging buckets: it settles held
records and opens the catalogue again. `drill` reads production's SAFETY
bucket, so its Worker may not write there (SAFETY_READ_ONLY): it counts the
deletes that are not decided and never opens its branch for writes. A
release without that mode is refused before anything is created.

  dr_drill.py rehearse  --work DIR ...   staging: synthetic data, own buckets
  dr_drill.py drill     --work DIR ...   production backup, SAFETY read-only
  dr_drill.py preflight --release DIR   check local tools and archived modules
  dr_drill.py probe     --work DIR ...   PITR branch login probe
  dr_drill.py teardown  --work DIR       delete what a run created

Every resource is written to DIR/state.json the moment it exists, so
`teardown` can finish an interrupted run, or name what it cannot show to
be the run's. Credentials are read
from 0600 files and reach psql and wrangler only through their
environment or 0600 files, never through argv or output.
"""

import argparse
import base64
import datetime
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import shutil
import stat
import subprocess
import sys
import time
import threading
import tomllib
import urllib.parse

WORKER = Path(__file__).resolve().parent.parent
OPS = WORKER / "ops"
WRANGLER = WORKER / "node_modules" / ".bin" / "wrangler"
PS_API = "api.planetscale.com"
CF_API = "api.cloudflare.com"
DRILL_PREFIX = "velmora-drill-"
BRANCH_PREFIX = "drill-"
MAX_PAGES = 40
READ_ONLY_VAR = "SAFETY_READ_ONLY"
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,50}[a-z0-9])?")
BRANCH_ID = re.compile(r"[a-z0-9]{8,32}")
# Catalogue tables that carry data. A staging source copy is emptied of
# them before any drill row is written; every other table is structural
# (singletons, the restore and rollback state) and keeps its rows.
DATA_TABLES = (
    "access_keys", "articles", "bucket_cors", "bucket_versioning", "buckets",
    "extents", "gc", "generation_extents", "generations", "grants", "key_floors",
    "mgmt_idempotency", "mgmt_keys", "mgmt_tokens_disabled", "objects", "outbox",
    "provider_health", "provider_permits", "recovery_copy_log", "scan_cursors",
    "scrub_copies", "smoke_tenants", "tenants", "upload_part_extents",
    "upload_parts", "uploads", "usage_buckets", "usage_hours", "usage_recounts",
    "verifications", "verify_escalations", "verify_raises", "write_intents",
)
KEPT_TABLES = ("meta", "restore_state", "rollback_stamp", "schema_migrations", "scrub_state",
               "tx_closed", "tx_customer_quota", "tx_guard", "usage_global")

# Taken to mean that nothing was made, if a listing does not show the name.
REFUSALS = (400, 401, 403, 422)


class DrillError(SystemExit):
    pass


def now_ms():
    return int(time.time() * 1000)


def iso(ms):
    return datetime.datetime.fromtimestamp(ms / 1000, datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_time_ms(text):
    text = text.replace("Z", "+00:00")
    return int(datetime.datetime.fromisoformat(text).timestamp() * 1000)


def log(event, **fields):
    print(json.dumps({"t": iso(now_ms()), "event": event, **fields}, sort_keys=True), flush=True)


def read_secret_file(path):
    """KEY=VALUE lines of a 0600 file, parsed and never sourced."""
    path = Path(path)
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise DrillError(f"{path.name} must not be readable by group or others")
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.removeprefix("export ").partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise DrillError(f"{path.name}: not a KEY=VALUE line")
        values[key] = value.strip().strip('"').strip("'")
    return values


def private_file(path):
    """A new file only its owner can read: an existing one is replaced, never
    reused, so its old mode cannot carry over."""
    path = Path(path)
    if path.exists():
        path.unlink()
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


def write_secret_file(path, values):
    fd = private_file(path)
    with os.fdopen(fd, "w") as out:
        for key, value in values.items():
            if "\n" in value:
                raise DrillError("a secret value holds a newline")
            out.write(f"{key}={value}\n")


class State:
    """What a run created, saved after every change."""

    def __init__(self, work):
        self.work = Path(work)
        self.path = self.work / "state.json"
        self.data = json.loads(self.path.read_text()) if self.path.exists() else {
            "resources": [], "times": {}, "facts": {}}

    def save(self):
        tmp = self.path.with_suffix(".tmp")
        fd = private_file(tmp)
        with os.fdopen(fd, "w") as out:
            json.dump(self.data, out, indent=1, sort_keys=True)
        tmp.replace(self.path)

    def add(self, kind, **ids):
        """Records a resource; call it before the create call, with the
        name, so teardown knows of a create whose answer is lost."""
        entry = {"kind": kind, **ids}
        self.data["resources"].append(entry)
        self.save()
        return entry

    def mark(self, name, ms=None):
        self.data["times"][name] = now_ms() if ms is None else ms
        self.save()
        log("mark", name=name, at=iso(self.data["times"][name]))

    def fact(self, **facts):
        self.data["facts"].update(facts)
        self.save()


def tls_context():
    """Certificate and host checks on, and no TLS key log: built directly,
    as create_default_context() opens $SSLKEYLOGFILE and writes session
    keys there, which would open a capture of the bearer and the answers."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # hostname check and CERT_REQUIRED on
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_default_certs()
    return context


def https(host, method, path, headers, body=None, timeout=60):
    conn = http.client.HTTPSConnection(host, timeout=timeout, context=tls_context())
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read(), dict(resp.getheaders())
    finally:
        conn.close()


def every_page(name, key, read):
    """The rows of a listing, page by page. `read(page)` gives the rows and what the API says about them:
    the page it answered, the total of rows, the total of pages, and whether more follow (None: not said).

    A drill acts on what a listing lacks. So a page that repeats a row, or contradicts the request or an
    earlier page, is an error and never the end."""
    seen, total = set(), None
    for page in range(1, MAX_PAGES + 1):
        rows, answered, count, pages, more = read(page)
        if (not isinstance(rows, list)
                or not all(isinstance(row, dict) and isinstance(row.get(key), str) for row in rows)
                or any(said is not None and type(said) is not int for said in (answered, count, pages))):
            raise DrillError(f"{name}, page {page}: a row or a number is unreadable")
        total = count if total is None else total
        new = {row[key] for row in rows} - seen
        seen |= new
        last = not more if more is not None else not rows or len(seen) == total
        for wrong, why in (
            (len(new) != len(rows), "rows are repeated"),
            (answered not in (None, page), f"the answer is page {answered}"),
            (count not in (None, total), f"the total went from {total} to {count}"),
            (total is not None and (len(seen) > total or last and len(seen) < total), f"{len(seen)} of {total} rows"),
            (pages is not None and (last and page < pages or rows and page > pages), f"the last page is {pages}"),
        ):
            if wrong:
                raise DrillError(f"{name}, page {page}: {why}; cannot tell which rows are missing")
        yield rows
        if last:
            return
    raise DrillError(f"{name}: more than {MAX_PAGES} pages")


def api_https(call, host, method, path, headers, body):
    """`https` for the management APIs. A failure is named by its type alone:
    its text can quote a header, and so the token."""
    try:
        return https(host, method, path, headers, None if body is None else json.dumps(body).encode())
    except Exception as error:
        failure = type(error).__name__
    raise DrillError(f"{call}: {failure}")


def reason(error):
    """A failure for the log: the drill's own text, or only the type."""
    return str(error) if isinstance(error, DrillError) else type(error).__name__


class PlanetScaleRefused(DrillError):
    """A 4xx from the PlanetScale API: the call changed nothing."""


def usable_backup(b: object) -> bool:
    """A finished automatic backup: an id to restore from, the policy (with
    its id) that took it, and sound times (its start is the restore point)."""
    if not isinstance(b, dict):
        return False
    policy = b.get("backup_policy")
    return bool(b.get("state") == "success" and not b.get("deleted_at")
                and isinstance(b.get("id"), str) and b["id"]
                and isinstance(policy, dict) and isinstance(policy.get("id"), str) and policy["id"]
                and backup_times_ok(b))


def backup_times_ok(b):
    """Start and completion are zoned times, the start not after the
    completion and neither after now: a start in the future would move the
    replay window past real tombstones."""
    try:
        started, done = (datetime.datetime.fromisoformat(b[k]) for k in ("started_at", "completed_at"))
    except (KeyError, TypeError, AttributeError, ValueError):
        return False
    if started.tzinfo is None or done.tzinfo is None:
        return False
    return started <= done <= datetime.datetime.now(datetime.UTC)


class PlanetScale:
    def __init__(self, env_file, database):
        env = read_secret_file(env_file)
        self.org = env["PLANETSCALE_ORG"]
        self.auth = f"{env['PLANETSCALE_SERVICE_TOKEN_ID']}:{env['PLANETSCALE_SERVICE_TOKEN']}"
        self.db = database
        # The branch production runs on, by name and id. A restored branch
        # can carry PlanetScale's `production` flag too, so the flag alone
        # does not tell them apart.
        self.protected = set()

    def call(self, method, path, body=None, ok=(200, 201, 202, 204)):
        answer = self.answer(method, path, body, ok)
        if answer and "next_page" in answer:
            raise DrillError(f"PlanetScale {path.split('?')[0]}: a listing can have more pages; read it with pages()")
        return answer

    def pages(self, path, size):
        """The rows of a listing, one page at a time."""
        def read(page):
            answer = self.answer("GET", f"{path}?per_page={size}&page={page}")
            if not isinstance(answer, dict):
                raise DrillError(f"PlanetScale {path}, page {page}: the answer is not an object")
            following = answer.get("next_page", 0)  # null on the last page
            if following not in (None, page + 1):
                raise DrillError(f"PlanetScale {path}, page {page}: the next page is not said")
            return (answer.get("data"), answer.get("current_page"), answer.get("total_count"),
                    answer.get("total_pages"), following is not None)
        return every_page(f"PlanetScale {path}", "id", read)

    def answer(self, method, path, body=None, ok=(200, 201, 202, 204)):
        url = f"/v1/organizations/{self.org}/databases/{self.db}/{path}"
        status, data, _ = api_https(f"PlanetScale {method} {path.split('?')[0]}", PS_API, method, url, {
            "Authorization": self.auth, "Accept": "application/json",
            "Content-Type": "application/json"}, body)
        if status == 404 and 404 in ok:
            return None
        if status not in ok:
            # PlanetScale error bodies carry a code and a message, no secret.
            raise (PlanetScaleRefused if 400 <= status < 500 else DrillError)(
                f"PlanetScale {method} {path.split('?')[0]}: HTTP {status} "
                             f"{data[:300].decode(errors='replace')}")
        return json.loads(data) if data else {}

    def branch(self, name):
        return self.call("GET", f"branches/{name}", ok=(200, 404))

    def production_branch(self, name):
        branch = self.branch(name)
        if not branch or not branch.get("production") or name.startswith(BRANCH_PREFIX):
            raise DrillError(f"{name} is not a production branch")
        self.protected |= {name, branch["id"]}
        return branch

    def latest_backup(self, branch):
        """The automatic backup of `branch` that completed last. The API states no order for the
        listing, so every page is read, and a listing not read to its end names no backup."""
        # Automatic backups only (they carry the backup policy that made
        # them): a manual one, taken for a release, say, is not what a real
        # recovery would start from and would shorten the window measured.
        try:
            done = [b for backups in self.pages(f"branches/{branch}/backups", 25)
                    for b in backups if usable_backup(b)]
        except (DrillError, OSError, http.client.HTTPException, ValueError) as why:
            raise DrillError(f"the newest automatic backup of {branch} is not known, "
                             f"as its backups were not all read: {why}") from why
        if not done:
            raise DrillError(f"no successful automatic backup of {branch}")
        # Compared as times: as text, "00.5Z" sorts before "00Z". On a tie the later start (the
        # restore point) wins, then the id, so the order of the listing never decides.
        return max(done, key=lambda b: (*(datetime.datetime.fromisoformat(b[k])
                                          for k in ("completed_at", "started_at")), b["id"]))

    def backup_create(self, branch):
        return self.call("POST", f"branches/{branch}/backups", {})

    def backup_wait(self, branch, backup_id, timeout_s=3600):
        deadline = time.time() + timeout_s
        while True:
            backup = self.call("GET", f"branches/{branch}/backups/{backup_id}")
            if backup.get("state") == "success":
                return backup
            if backup.get("state") in ("failed", "canceled", "cancelled"):
                raise DrillError(f"backup {backup_id} ended {backup.get('state')}")
            if time.time() > deadline:
                raise DrillError(f"backup {backup_id} not done after {timeout_s} s")
            time.sleep(20)

    def backup_delete(self, branch, backup_id):
        if not branch.startswith(BRANCH_PREFIX):
            raise DrillError(f"refusing to delete a backup of {branch}")
        if self.branch(branch) is None:
            return  # its branch, and with it the backup, is gone
        self.call("DELETE", f"branches/{branch}/backups/{backup_id}", ok=(200, 202, 204, 404))
        for _ in range(30):
            if self.call("GET", f"branches/{branch}/backups/{backup_id}", ok=(200, 404)) is None:
                return
            time.sleep(5)
        raise DrillError(f"backup {backup_id} still listed after delete")

    def branch_create(self, name, cluster_size, *, backup_id=None, parent=None, restore_point=None):
        if not NAME.fullmatch(name) or not name.startswith(BRANCH_PREFIX):
            raise DrillError(f"drill branches are named {BRANCH_PREFIX}*")
        body = {"name": name, "cluster_size": cluster_size}
        if backup_id:
            body["backup_id"] = backup_id
        if parent:
            body["parent_branch"] = parent
        if restore_point:
            body["restore_point"] = restore_point
        return self.call("POST", "branches", body)

    def branch_create_recorded(self, state, name, cluster_size, **how):
        """Creates a run's branch, recorded before the call so a lost answer
        is still torn down. A name that already exists is never recorded,
        and a refused create is struck off, so teardown deletes by name only
        a branch this run may have made."""
        if self.branch(name) is not None:
            raise DrillError(f"branch {name} already exists")
        entry = state.add("branch", name=name)
        try:
            entry["id"] = self.branch_create(name, cluster_size, **how).get("id")
        except PlanetScaleRefused:
            entry["deleted"] = "never created"
            state.save()
            raise
        state.save()
        return entry

    def branch_host(self, state, name):
        """The host that routes to this branch. It can differ from the
        production branch's host: with that host the router answers
        `branch ... does not exist`. Only the API's role answer names it,
        so a short-lived role is made and dropped again (recorded first,
        so teardown drops it if this answer is lost)."""
        role_name = f"drill-host-{state.data['facts']['stamp']}-{secrets.token_hex(3)}"
        entry = state.add("role", branch=name, name=role_name)
        role = self.call("POST", f"branches/{name}/roles", {"name": role_name})
        try:
            host = role["access_host_url"]
        finally:
            self.role_delete(name, role_name)
            entry["deleted"] = iso(now_ms())
            state.save()
        if not re.fullmatch(r"[a-z0-9.-]+\.psdb\.cloud", host or ""):
            raise DrillError("PlanetScale returned no usable branch host")
        return host

    def roles_named(self, branch, name):
        return [role for roles in self.pages(f"branches/{branch}/roles", 100)
                for role in roles if role.get("name") == name]

    def role_delete(self, branch, role_name):
        """Drops a drill's API role on a branch by name and reads it back."""
        if not role_name.startswith("drill-host-"):
            raise DrillError(f"refusing to drop role {role_name}")
        if self.branch(branch) is None:
            return  # the role went with its branch
        for role in self.roles_named(branch, role_name):
            self.call("DELETE", f"branches/{branch}/roles/{role['id']}", ok=(200, 202, 204, 404))
        if self.roles_named(branch, role_name):
            raise DrillError(f"role {role_name} still on {branch}")

    def branch_wait(self, name, timeout_s=1800):
        deadline = time.time() + timeout_s
        while True:
            branch = self.branch(name)
            if branch and branch.get("ready"):
                return branch
            if time.time() > deadline:
                raise DrillError(f"branch {name} not ready after {timeout_s} s")
            time.sleep(10)

    def branch_delete(self, name, expected_id=None):
        if not name.startswith(BRANCH_PREFIX):
            raise DrillError(f"refusing to delete {name}: not a drill branch")
        if not self.protected:
            raise DrillError("the production branch is not known; refusing to delete")
        branch = self.branch(name)
        if branch and expected_id and branch["id"] != expected_id:
            raise DrillError(f"{name} is not the branch this run created")
        if branch and (branch["id"] in self.protected or name in self.protected):
            raise DrillError(f"refusing to delete production branch {name}")
        if branch:
            self.call("DELETE", f"branches/{name}", ok=(200, 202, 204, 404))
        for _ in range(60):
            if self.branch(name) is None:
                return
            time.sleep(5)
        raise DrillError(f"branch {name} still listed after delete")


class CloudflareRefused(DrillError):
    """The Cloudflare API itself reported a failure. That does not show that it
    did not carry out the call."""


def api_answer(data):
    """The Cloudflare API's answer as an object. None for a page, a broken
    body or a repeated field (at any depth), which could be read two ways."""
    try:
        answer = json.loads(data, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        return None
    return answer if isinstance(answer, dict) else None


def refusal(status, data):
    """Whether an answer is the API's own report of a failure. After any other
    the call may have been carried out."""
    answer = api_answer(data) or {}
    errors = answer.get("errors")
    return (status in REFUSALS and answer.get("success") is False and answer.get("result") is None
            and isinstance(errors, list) and bool(errors)
            and all(isinstance(e, dict) and type(e.get("code")) is int for e in errors))


class Cloudflare:
    def __init__(self):
        self.account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
        self.token = os.environ["CLOUDFLARE_API_TOKEN"]
        if not re.fullmatch(r"[0-9a-f]{32}", self.account):
            raise DrillError("invalid CLOUDFLARE_ACCOUNT_ID")

    def call(self, method, path, body=None, ok=(200,)):
        answer = self.answer(method, path, body, ok)
        result = answer and answer.get("result")
        if isinstance(result, list):
            raise DrillError(f"Cloudflare {path.split('?')[0]}: a listing can have more pages; read it with rows()")
        return result

    def pages(self, path, key, on_rows=None):
        """The rows of a listing, one page at a time. `key` names the id of a row."""
        def read(page):
            answer = self.answer("GET", f"{path}?per_page=100&page={page}")
            rows = answer.get("result")
            if on_rows is not None and isinstance(rows, list):
                on_rows(rows)
            info = answer.get("result_info") or {}
            return rows, info.get("page"), info.get("total_count"), info.get("total_pages"), None
        return every_page(f"Cloudflare {path}", key, read)

    def rows(self, path, key):
        """Every row of a listing, from all its pages. `key` names the id of a row."""
        return [row for rows in self.pages(path, key) for row in rows]

    def answer(self, method, path, body=None, ok=(200,)):
        name = f"Cloudflare {method} {re.split('[/?]', path)[0]}"
        status, data, _ = api_https(name, CF_API, method, f"/client/v4/accounts/{self.account}/{path}",
                                    {"Authorization": f"Bearer {self.token}",
                                     "Content-Type": "application/json"}, body)
        if status == 404 and 404 in ok:
            return None
        if status not in ok:
            codes = re.findall(rb'"code":\s*(\d+)', data)[:3]
            raise (CloudflareRefused if refusal(status, data) else DrillError)(
                f"{name}: HTTP {status} codes {[c.decode() for c in codes]}")
        answer = api_answer(data) or {}
        # Local rule: only a 404 counts as gone.
        if (answer.get("success") is not True or answer.get("errors")
                or (method == "GET" and answer.get("result") is None)):
            raise DrillError(f"{name}: HTTP {status} without a clear success")
        return answer

    def subdomain(self):
        return self.call("GET", "workers/subdomain")["subdomain"]

    def create(self, state, kind, path, body, name_key, id_key):
        """Creates a run's resource with one call. Only a clear success with an
        id makes it the run's (`answered`). After any other end it may exist,
        and a second call could make a duplicate. A refusal is recorded
        (`refused`), and teardown looks whether the name is listed."""
        name = body[name_key]
        entry = state.add(kind, name=name, answered=False)
        try:
            answer = self.call("POST", path, body)
            made = answer.get(id_key) if isinstance(answer, dict) and answer.get(name_key, name) == name else None
            if not (made and isinstance(made, str)):
                raise DrillError(f"Cloudflare returned no clear id for {kind} {name}")
        except CloudflareRefused:
            entry["refused"] = True
            state.save()
            raise
        except BaseException as error:
            log("create_unanswered", kind=kind, name=name, error=reason(error))
            raise
        entry.update(id=made, answered=True)
        state.save()
        return made

    def delete_answered(self, entry, state=None):
        """Deletes a resource by the id its own create returned. Without that
        nothing shows whose a resource of the name is, not even the id in an
        older version's record. Then it only collects the ids for a person:
        `kept` has all seen so far (saved as each page arrives, even before
        inconsistent pagination fails the lookup), `listed` those of this
        lookup (None until a whole listing is read). A refused create counts
        as never carried out once a whole listing lacks its name and no
        earlier one showed it."""
        kind, own = entry["kind"], entry.get("id")
        if entry.get("answered") is True:
            (self.hyperdrive_delete if kind == "hyperdrive" else self.queue_delete)(own)
            return
        kept = list(dict.fromkeys([*([own] if own else []), *entry.get("kept", [])]))
        entry.update(kept=kept, listed=None)

        def remember(ids):
            if not ids:
                return
            merged = list(dict.fromkeys([*entry["kept"], *ids]))
            if merged != entry["kept"]:
                entry["kept"] = merged
                if state is not None:
                    state.save()

        listed = [rid for ids in self.named_pages(kind, entry["name"], on_rows=remember) for rid in ids]
        entry["listed"] = listed
        refused = entry.get("refused") is True
        if refused and not entry["kept"]:
            entry["deleted"] = "never created"
            return
        why = "its create was refused, but its name was listed" if refused else "no clear answer to its create is recorded"
        raise DrillError(f"{why}, so a person has to find out what is the run's")

    def hyperdrive_create(self, state, name, pg, limit):
        return self.create(state, "hyperdrive", "hyperdrive/configs", {
            "name": name,
            "origin": {"host": pg["PGHOST"], "port": int(pg.get("PGPORT", "5432")),
                       "database": pg["PGDATABASE"], "user": pg["PGUSER"],
                       "password": pg["PGPASSWORD"], "scheme": "postgres"},
            "caching": {"disabled": True},
            "origin_connection_limit": limit,
        }, "name", "id")

    def hyperdrive_delete(self, config_id):
        self.call("DELETE", f"hyperdrive/configs/{config_id}", ok=(200, 404))
        if self.call("GET", f"hyperdrive/configs/{config_id}", ok=(200, 404)) is not None:
            raise DrillError(f"Hyperdrive config {config_id} still exists")

    def named_pages(self, kind, name, on_rows=None):
        """Matching ids under a drill resource's name, one listing page at a time."""
        if not name.startswith(DRILL_PREFIX):
            raise DrillError(f"refusing to look up {name}: not a drill resource")
        path, key, named = (("hyperdrive/configs", "id", "name") if kind == "hyperdrive"
                            else ("queues", "queue_id", "queue_name"))
        seen_rows = (lambda rows: on_rows([
            row[key] for row in rows
            if isinstance(row, dict) and isinstance(row.get(key), str) and row.get(named) == name
        ])) if on_rows is not None else None
        for rows in self.pages(path, key, on_rows=seen_rows):
            yield [row[key] for row in rows if row[named] == name]

    def ids_named(self, kind, name):
        """Ids listed under a drill resource's name, whoever made them."""
        return [rid for ids in self.named_pages(kind, name) for rid in ids]

    def queue_create(self, state, name):
        return self.create(state, "queue", "queues", {"queue_name": name}, "queue_name", "queue_id")

    def queue_delete(self, queue_id):
        self.call("DELETE", f"queues/{queue_id}", ok=(200, 404))
        if self.call("GET", f"queues/{queue_id}", ok=(200, 404)) is not None:
            raise DrillError(f"queue {queue_id} still exists")

    def worker_delete(self, name):
        if not name.startswith(DRILL_PREFIX):
            raise DrillError(f"refusing to delete Worker {name}: not a drill Worker")
        self.call("DELETE", f"workers/scripts/{name}?force=true", ok=(200, 404))
        if self.call("GET", f"workers/scripts/{name}/settings", ok=(200, 404)) is not None:
            raise DrillError(f"Worker {name} still exists")


# The only connection settings a drill passes to libpq. Anything else
# (PGSERVICE, PGPASSFILE, PGOPTIONS, ...) could point a connection
# somewhere other than the branch it was routed to.
PG_FIELDS = ("PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE", "PGSSLMODE",
             "PGSSLROOTCERT", "PGCONNECT_TIMEOUT", "PGBRANCHID")


def child_env(**extra):
    """The environment of a child process: the operator's, without any
    libpq, Wrangler or Cloudflare setting but the account and token."""
    keep = {k: v for k, v in os.environ.items()
            if not k.startswith(("PG", "WRANGLER_", "CLOUDFLARE_", "CF_"))}
    for key in ("CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN"):
        if key in os.environ:
            keep[key] = os.environ[key]
    return {**keep, **extra}


def branch_pg(pg, branch_id, production_id, host=None):
    """The connection of `pg` (a production role file) routed to a branch
    through `host` (see PlanetScale.branch_host)."""
    if not BRANCH_ID.fullmatch(branch_id) or branch_id == production_id:
        raise DrillError("refusing to route a drill connection to production")
    role, dot, _ = pg["PGUSER"].rpartition(".")
    if not dot or not role:
        raise DrillError("the role file has no branch routing suffix")
    out = {k: v for k, v in pg.items() if k in PG_FIELDS}
    out["PGSSLMODE"] = "verify-full"  # the host is the routed one or nothing
    out["PGUSER"] = f"{role}.{branch_id}"
    out["PGBRANCHID"] = branch_id
    if host:
        out["PGHOST"] = host
    out.setdefault("PGCONNECT_TIMEOUT", "15")
    return out


def psql(pg, sql, *, check=True, timeout=120):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent",
           "PGSERVICEFILE": "/nonexistent", "PGSYSCONFDIR": "/nonexistent",
           "PGPASSFILE": "/nonexistent", "PGAPPNAME": "velmora-dr-drill",
           **{k: v for k, v in pg.items() if k in PG_FIELDS}}
    proc = subprocess.run(["psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-f", "-"],
                          input=sql, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        raise DrillError(f"psql failed: {redact(proc.stderr.strip(), pg)}")
    return proc


def redact(text, pg):
    for key in ("PGPASSWORD", "PGHOST"):
        if pg.get(key):
            text = text.replace(pg[key], f"<{key}>")
    text = re.sub(r"\b[a-z0-9]{12}\b", "<id>", text)
    return text[:400]


def scram_verifier(password, iterations=4096):
    """A SCRAM-SHA-256 verifier, so the password itself never reaches the server log."""
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored = hashlib.sha256(client_key).digest()
    server = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode()
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored)}:{b64(server)}"


def rotate_role(ps, pg_prod, branch, production_id, out_file):
    """Log in once on the branch with the inherited password, then give the
    branch's copy of the role a fresh password. Production keeps its own."""
    if branch["id"] == production_id or not branch["name"].startswith(BRANCH_PREFIX):
        raise DrillError("refusing to rotate a password on the production branch")
    pg = branch_pg(pg_prod, branch["id"], production_id, branch["host"])
    deadline = time.time() + 300
    while True:
        proc = psql(pg, "SELECT current_user;", check=False)
        if proc.returncode == 0:
            break
        if time.time() > deadline:
            raise DrillError(f"role cannot log in on the branch: {redact(proc.stderr, pg)}")
        time.sleep(15)
    fresh = secrets.token_urlsafe(32)
    psql(pg, "BEGIN READ WRITE;\n"
         f"ALTER ROLE CURRENT_USER PASSWORD '{scram_verifier(fresh)}';\nCOMMIT;\n")
    pg = {**pg, "PGPASSWORD": fresh}
    psql(pg, "SELECT 1;")
    write_secret_file(out_file, pg)
    return pg


def isolate_catalogue(pg_migrate, catalogue_id):
    """Keys the branch's rollback stamp row to the drill's own catalogue id,
    so the drill neither reads production's stamp objects nor, in a
    rehearsal, leaves objects under production's id."""
    if not re.fullmatch(r"drill-[0-9]{8}[0-9a-f]{12}", catalogue_id):
        raise DrillError("drill catalogue ids are drill-<stamp>")
    out = psql(pg_migrate, "BEGIN READ WRITE;\n"
               f"UPDATE rollback_stamp SET catalogue_id = '{catalogue_id}' WHERE id = 1;\n"
               "SELECT count(*) FROM rollback_stamp WHERE id = 1 "
               f"AND catalogue_id = '{catalogue_id}';\nCOMMIT;\n").stdout.split()
    if out[-1:] != ["1"]:
        raise DrillError("the branch has no rollback stamp row to isolate")


def drop_access_keys(pg_migrate):
    """A production drill copy serves reads under maintenance with the
    escrowed KEKs: with its access keys gone, no production key opens it.
    The replay never needs a key row (a revocation record only deletes one)."""
    out = psql(pg_migrate, "BEGIN READ WRITE;\nTRUNCATE grants, access_keys;\n"
               "SELECT count(*) FROM access_keys;\nCOMMIT;\n").stdout.split()
    if out[-1:] != ["0"]:
        raise DrillError("access keys are still on the drill copy")


def empty_copy(pg_migrate):
    """Empty a staging copy of its data rows (run as the migration role)."""
    tables = psql(pg_migrate, "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                  "ORDER BY 1;").stdout.split()
    unknown = sorted(set(tables) - set(DATA_TABLES) - set(KEPT_TABLES))
    if unknown:
        raise DrillError(f"unknown catalogue tables, update DATA_TABLES: {unknown}")
    present = [t for t in DATA_TABLES if t in tables]
    psql(pg_migrate, "BEGIN READ WRITE;\n"
         f"TRUNCATE {', '.join(present)};\n"
         "TRUNCATE usage_global;\nINSERT INTO usage_global(id) VALUES (1), (2);\n"
         "COMMIT;\n")
    return len(present)


def drill_config(name, host, release, hd_w, hd_r, safety, cache, queues, maintenance, kek_active,
                 catalogue_id, read_only=False):
    if safety in production_buckets() and not read_only:
        raise DrillError("a drill Worker binds a production SAFETY bucket read-only or not at all")
    if read_only and maintenance != "restore":
        raise DrillError("a read-only drill Worker stays under maintenance")
    with open(WORKER / "wrangler.toml", "rb") as file:
        production = tomllib.load(file)
    vars_ = dict(production["vars"])
    # Nothing leaves the drill Worker: no provider, no collection, no sweep.
    vars_.update({
        "S3_HOST": host,
        "CATALOG_BACKEND": "pg",
        "MAINTENANCE": maintenance,
        "GC_MODE": "off",
        "GC_ORPHANS": "off",
        "INTENT_SWEEP": "off",
        "VELMORA_KEK_ACTIVE": kek_active,
        # Its own rollback stamps (`rs/<id>/`): production's cron raises
        # stamps under `main` all the time, and a replay that sees one raised
        # after its start refuses to end (see isolate_catalogue).
        "CATALOGUE_ID": catalogue_id,
        "NNTP_PROVIDERS": json.dumps([{
            "id": "drill", "host": "nntp.invalid", "port": 563, "tls": True,
            "user": "drill", "pass": "drill", "backbone": "drill",
            "post": True, "read": True, "max_conns": 1}]),
    })
    vars_.pop("PERMITS", None)
    vars_.pop(READ_ONLY_VAR, None)
    if read_only:
        vars_[READ_ONLY_VAR] = "on"
    return {
        "name": name,
        "main": str(Path(release, "entry.js").resolve()),
        "compatibility_date": production["compatibility_date"],
        "compatibility_flags": production.get("compatibility_flags", []),
        "workers_dev": True,
        "preview_urls": False,
        "no_bundle": True,
        "limits": production.get("limits", {}),
        "placement": production.get("placement", {}),
        "vars": vars_,
        "hyperdrive": [{"binding": "CATALOG_PG_W", "id": hd_w},
                       {"binding": "CATALOG_PG_R", "id": hd_r}],
        "r2_buckets": [{"binding": "SAFETY", "bucket_name": safety},
                       {"binding": "CACHE", "bucket_name": cache}],
        "queues": {"producers": [{"binding": "POST_Q", "queue": queues[0]},
                                 {"binding": "VERIFY_Q", "queue": queues[1]}]},
    }


def deploy(state, config, secrets_file):
    work = state.work
    cfg = work / "wrangler.json"
    cfg.write_text(json.dumps(config))
    out = work / "wrangler.ndjson"
    if out.exists():
        out.unlink()
    # An explicit, empty env file: Wrangler otherwise loads `.env` and
    # `.env.local` from the Worker directory, which could name another
    # Worker or another API endpoint.
    no_env = work / "empty.env"
    no_env.write_text("")
    with (work / "wrangler.log").open("ab") as stream:
        proc = subprocess.run([str(WRANGLER), "deploy", "-c", str(cfg), "--secrets-file", str(secrets_file),
                               "--env-file", str(no_env)],
                              cwd=WORKER, env={
                                  "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                  "HOME": os.environ.get("HOME", "/"),
                                  "CLOUDFLARE_ACCOUNT_ID": os.environ["CLOUDFLARE_ACCOUNT_ID"],
                                  "CLOUDFLARE_API_TOKEN": os.environ["CLOUDFLARE_API_TOKEN"],
                                  "WRANGLER_SEND_METRICS": "false",
                                  "WRANGLER_OUTPUT_FILE_PATH": str(out)},
                              stdout=stream, stderr=subprocess.STDOUT, timeout=300, check=False)
    if proc.returncode != 0:
        codes = re.findall(r"\[code: (\d+)\]", (work / "wrangler.log").read_text(errors="replace"))
        raise DrillError(f"drill Worker deploy failed (Cloudflare codes: {codes[-3:] or 'none'})")
    rows = [row for row in map(json.loads, out.read_text().splitlines()) if row.get("type") == "deploy"]
    if not rows or any(row.get("worker_name") != config["name"] or row.get("worker_name_overridden")
                       for row in rows):
        raise DrillError("Wrangler did not report a deploy of the drill Worker")
    versions = [row["version_id"] for row in rows]
    log("deployed", maintenance=config["vars"]["MAINTENANCE"], version=versions[-1] if versions else None)


def key_error(body):
    """The error code of an admin answer (never a message or a secret)."""
    return body.get("error", "") if isinstance(body, dict) else ""


def worker_https(host, method, path, headers, body=None, timeout=120):
    """One call to the drill Worker. A new workers.dev name routes colo by
    colo: an edge that does not know it yet answers an HTML 404, which is
    not the Worker's answer, so that call is sent again."""
    for _ in range(36):
        status, data, hdrs = https(host, method, path, headers, body, timeout=timeout)
        if status != 404 or data.lstrip()[:1] in (b"{", b"<") and b"<html" not in data[:200].lower():
            return status, data, hdrs
        time.sleep(5)
    return status, data, hdrs


class Admin:
    def __init__(self, host, token):
        self.host, self.token = host, token

    def call(self, method, path, body=None):
        status, data, _ = worker_https(self.host, method, path, {
            "authorization": f"Bearer {self.token}", "content-type": "application/json"},
            None if body is None else json.dumps(body).encode())
        return status, (json.loads(data) if data.startswith(b"{") else {})


def sigv4(method, host, path, access, secret_key, body=b"", region="auto"):
    """Headers for one S3 request, signed with AWS Signature Version 4."""
    t = datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = t.strftime("%Y%m%dT%H%M%SZ"), t.strftime("%Y%m%d")
    payload = hashlib.sha256(body).hexdigest()
    headers = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": amz_date}
    signed = ";".join(sorted(headers))
    canonical = "\n".join([method, urllib.parse.quote(path, safe="/~-._"), "",
                           "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = f"AWS4{secret_key}".encode()
    for part in (day, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
                                f"SignedHeaders={signed}, Signature={signature}")
    return headers


def s3(host, cred, method, bucket, key, body=b""):
    path = f"/{bucket}/{key}"
    headers = sigv4(method, host, path, cred["id"], cred["secret"], body)
    status, data, _ = worker_https(host, method, urllib.parse.quote(path, safe="/~-._"),
                                   headers, body if method == "PUT" else None)
    return status, data


def s3_code(answer):
    """The S3 error code and class of an answer, nothing else."""
    found = re.findall(rb"<(Code|Class)>([A-Za-z0-9_.-]{1,64})</", answer or b"")
    return " ".join(v.decode() for _, v in found)


def wait_http(host, deadline_s=300):
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            # A new workers.dev name answers from the edge (an HTML 404)
            # until it routes; the Worker refuses an unsigned GET with an S3
            # error document (the staging smoke's check).
            _, body, _ = https(host, "GET", "/", {}, timeout=15)
            if b"<Code>" in body:
                return
        except OSError:
            pass
        time.sleep(3)
    raise DrillError("the drill Worker does not answer")


REPLAY_SUMS = ("disables", "tenants", "manifests", "published", "present", "superseded", "extents",
               "article_plans", "safety_missing", "tombstones", "deleted", "undecided_deletes", "duplicate",
               "other_bucket_total", "held_checked", "held_missing_total", "held_dropped_total",
               "owner_changes")
REPLAY_LISTS = ("unpublishable", "damaged_unpublished", "unreadable", "other_bucket", "twins",
                "held_missing")
# Left out of a ReplayReport when zero (skip_serializing_if).
REPLAY_OPTIONAL = frozenset({"owner_changes", "held_dropped_total", "disables", "tenants",
                             "undecided_deletes"})


class NoAnswer(Exception):
    """No whole answer: the call is sent again (or the replay ends)."""


LINE_MAX = 1024
CHUNK_LINE = re.compile(rb"([0-9A-Fa-f]{1,8})(;[^\r\n]*)?\r\n")


def resolve(host, port, deadline):
    """getaddrinfo in a helper thread, so a slow resolver counts against
    the deadline instead of running before it."""
    out = {}

    def run():
        try:
            out["addrs"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            pass
    helper = threading.Thread(target=run, daemon=True)
    helper.start()
    helper.join(max(deadline - time.monotonic(), 0))
    if not out.get("addrs"):
        raise NoAnswer("no address in time")
    return out["addrs"]


def connect(host, port, deadline):
    """A TCP connection to the first address that answers, every attempt
    within what is left of `deadline`."""
    for family, kind, proto, _, addr in resolve(host, port, deadline):
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(left)
            sock.connect(addr)
            return sock
        except OSError:
            sock.close()
    raise NoAnswer("no connection in time")


def read_exact(fp, n):
    data = fp.read(n)
    if len(data) != n:
        raise NoAnswer("answer cut off")
    return data


def read_body(resp, limit):
    """The body of `resp`, read straight from the connection with strict
    framing: one Content-Length (every copy equal) or `chunked` alone, every
    chunk ended by CRLF and the trailer by an empty line. Anything else, an
    early end of the connection included, is NoAnswer."""
    te = resp.headers.get_all("transfer-encoding") or []
    cl = resp.headers.get_all("content-length") or []
    fp = resp.fp
    if te:
        if cl or len(te) != 1 or te[0].strip().lower() != "chunked":
            raise NoAnswer("answer framing")
        chunks, size = [], 0
        while True:
            line = CHUNK_LINE.fullmatch(fp.readline(LINE_MAX + 1))
            if not line:
                raise NoAnswer("answer framing")
            n = int(line.group(1), 16)
            if n == 0:
                break
            size += n
            if size > limit:
                raise NoAnswer("answer too large")
            chunks.append(read_exact(fp, n))
            if read_exact(fp, 2) != b"\r\n":
                raise NoAnswer("answer framing")
        for _ in range(64):
            line = fp.readline(LINE_MAX + 1)
            if line == b"\r\n":
                return b"".join(chunks)
            if not line.endswith(b"\r\n") or len(line) > LINE_MAX:
                break
        raise NoAnswer("answer framing")
    if not cl or len({v.strip() for v in cl}) != 1 or not re.fullmatch(r"\d{1,12}", cl[0].strip()):
        raise NoAnswer("answer framing")
    n = int(cl[0])
    if n > limit:
        raise NoAnswer("answer too large")
    return read_exact(fp, n)


def post_with_deadline(host, path, headers, body, seconds, limit=32 << 20, port=443, tls=True):
    """A POST whose whole exchange (DNS, connect, TLS, headers and body)
    must end within `seconds`, as curl --max-time. DNS and connect are
    bounded by the deadline; from the connection on, a watchdog shuts it
    down at the deadline, so neither trickling headers nor a trickling body
    run on. The body must be strictly framed, complete and under `limit`.
    Returns (status, body); a status other than 200 or 5xx is returned once
    its headers are in, with an empty body. Raises NoAnswer when no whole
    answer arrived in time."""
    deadline = time.monotonic() + seconds
    timed_out = threading.Event()
    status = 0
    guard = timer = conn = resp = raw = None
    try:
        raw = connect(host, port, deadline)
        guard = raw.dup()  # shutdown() acts on the connection, so this ends any read on it

        def expire():
            timed_out.set()
            try:
                guard.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(max(deadline - time.monotonic(), 0), expire)
        timer.daemon = True
        timer.start()
        context = tls_context()
        conn = http.client.HTTPSConnection(host, port, timeout=seconds, context=context)
        conn.sock = context.wrap_socket(raw, server_hostname=host) if tls else raw
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        if status != 200 and not 500 <= status < 600:
            return status, b""
        data = read_body(resp, limit)
        if timed_out.is_set() or time.monotonic() > deadline:
            raise NoAnswer("answer not complete in time")
        return status, data
    except (OSError, http.client.HTTPException, NoAnswer):
        raise NoAnswer("no whole answer") from None
    finally:
        if timer is not None:
            timer.cancel()
            timer.join()
        for closable in (resp, conn, guard, raw):
            if closable is not None:
                closable.close()


def unique_fields(pairs):
    """A JSON object with each field once: a repeated field (whose last
    copy json would keep) could hide a damage list."""
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("repeated field")
    return fields


def replay_step(token, host, body, deadline=None, retries=5, pause=time.sleep):
    """One POST /_admin/restore, sent again on no answer or a 5xx as
    ops/catalog-replay.sh does, never past `deadline` (time.monotonic()).
    Returns (status, answer, times sent again); status 0 = no answer."""
    resent = 0
    data = b""
    while True:
        # One send per attempt (no edge-404 retry: the fence check already
        # reached this Worker, and a 404 ends the replay as in the script),
        # and at most 300 s per call, as curl --max-time 300.
        left = 300 if deadline is None else min(300, deadline - time.monotonic())
        if left <= 0:
            status, data = 0, b""
            break
        try:
            status, data = post_with_deadline(host, "/_admin/restore", {
                "authorization": f"Bearer {token}", "content-type": "application/json"},
                json.dumps(body).encode(), left)
        except (OSError, http.client.HTTPException, NoAnswer):
            status, data = 0, b""
        if not (status == 0 or 500 <= status < 600) or resent >= retries:
            break
        wait = 30 + (resent + 1) * 5
        if deadline is not None and time.monotonic() + wait >= deadline:
            break
        resent += 1
        pause(wait)
    try:
        answer = json.loads(data, object_pairs_hook=unique_fields) if data.startswith(b"{") else {}
    except (ValueError, RecursionError):  # a bad document or bad UTF-8: never echoed
        answer = {}
    return status, answer, resent


# ReplayPhase of the Worker (crates/velmora-bridge/src/replay.rs): the only
# phase names a log line may carry.
REPLAY_PHASES = frozenset({"disables", "tenants", "manifests", "tombstones", "held"})
# ReplayCursor fields (deny_unknown_fields there) and their JSON types.
CURSOR_FIELDS = {"since_ms": int, "phase": str, "after": str, "extent": int, "name": str,
                 "run_ms": int, "held_unchecked": int, "records": str}
CURSOR_REQUIRED = frozenset({"since_ms", "phase", "after", "extent", "run_ms"})
CURSOR_RANGE = {"since_ms": (-(1 << 63), 1 << 63), "run_ms": (-(1 << 63), 1 << 63),
                "extent": (0, 1 << 32), "held_unchecked": (0, 1 << 63)}
REPLAY_FIRST_IDS = {"other_bucket": "other_bucket_total", "held_missing": "held_missing_total",
                    "damaged": "damaged_total"}
COUNT_MAX = 1 << 63
SEEN_CAP = 1 << 20


def well_formed_cursor(cursor):
    if not isinstance(cursor, dict) or not CURSOR_REQUIRED <= cursor.keys() <= CURSOR_FIELDS.keys():
        return False
    for k, v in cursor.items():
        if type(v) is not CURSOR_FIELDS[k]:
            return False
        if k in CURSOR_RANGE and not CURSOR_RANGE[k][0] <= v < CURSOR_RANGE[k][1]:
            return False
    return (cursor["phase"] in REPLAY_PHASES
            and cursor.get("records", "empty") in {"empty", "all_unreadable", "opened"})


def finding_id(k, item):
    """The id a list entry names. `damaged_unpublished` entries also carry
    a bucket and an object key, which are never kept."""
    if k != "damaged_unpublished":
        return item
    return item.get("id") if isinstance(item, dict) else None


class Evidence:
    """The replay's findings, private to the run: `replay-evidence.jsonl`
    (0600) in the work directory, which teardown keeps. One line when a
    pass starts, one per accepted answer, synced before the call counts
    as progress, and one when the pass ends: a pass without its end line
    was cut off. Each id the Worker listed is kept once across passes and
    restarts. `unlisted` counts what a total had beyond its listed ids;
    those stay unresolved. `held_missing` names extents, not versions:
    `link_pieces` adds the versions from the restored catalogue.

    `pieces` maps each held-missing id to the catalogue of the pass that
    found it. `links` holds the link answers of this catalogue given since
    the newest pass started (an older one may predate rows that pass
    published): a version list, an unresolved reason, or `ambiguous` when
    two answers differ."""

    def __init__(self, work):
        self.path = Path(work) / "replay-evidence.jsonl"
        self.passes = 0
        self.known = set()
        self.pieces = {}
        self.links = {}
        self.unlisted = 0
        catalogue = None
        if not self.path.exists():
            os.close(private_file(self.path))
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        if stat.S_IMODE(self.path.stat().st_mode) & 0o077:
            raise DrillError(f"{self.path.name} must not be readable by group or others")
        for line in self.path.read_bytes().split(b"\n"):
            try:
                entry = json.loads(line)
            except ValueError:  # empty, or cut off by a stop mid-write
                continue
            if "since_ms" in entry:
                self.passes += 1
                catalogue = entry.get("catalogue")
                self.links = {}
            for k, ids in entry.get("found", {}).items():
                self.known.update((k, i) for i in ids)
            for i in entry.get("found", {}).get("held_missing", []):
                self.pieces.setdefault(i, catalogue)
            self.unlisted += entry.get("unlisted", {}).get("held_missing", 0)
            answers = {**entry.get("unresolved", {}),
                       **{p: sorted(map(tuple, v)) for p, v in entry.get("linked", {}).items()}}
            for p, answer in answers.items():
                key = (entry["catalogue"], p)
                self.links[key] = answer if self.links.get(key, answer) == answer else "ambiguous"

    def write(self, entry):
        """Appends one line and syncs it. Each line starts a new line, so
        one cut off by a stop never runs into the next."""
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            data = b"\n" + json.dumps(entry, sort_keys=True).encode()
            if os.write(fd, data) != len(data):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            os.close(fd)

    def call(self, n, call, answer):
        found = {}
        for k in (*REPLAY_LISTS, "damaged"):
            new = [i for i in dict.fromkeys(finding_id(k, x) for x in answer.get(k, []))
                   if (k, i) not in self.known]
            if new:
                found[k] = new
        unlisted = {k: answer.get(total, 0) - len(answer.get(k, []))
                    for k, total in REPLAY_FIRST_IDS.items()}
        self.write({"pass": n, "call": call, "found": found,
                    "unlisted": {k: v for k, v in unlisted.items() if v}})
        self.known.update((k, i) for k, ids in found.items() for i in ids)


def well_formed(answer):
    """A whole replay report: `next` present (null or a cursor object), every
    field the Worker always writes present (it leaves out only
    REPLAY_OPTIONAL when zero or empty, and `unchecked_total` before the
    last answer), every count a non-negative 63-bit
    integer, every list a list and no longer than the total it lists the
    first ids of, and `next` a ReplayCursor. Anything else (a cut-off or
    foreign body) is refused with a fixed message, so no field
    of it reaches a log line or an exception."""
    if not isinstance(answer, dict) or "next" not in answer:
        return False
    if "tenant_conflicts" in answer:
        return False
    if answer["next"] is not None and not well_formed_cursor(answer["next"]):
        return False
    ending = ("unchecked_total",) if answer["next"] is None else ()
    for k in (*REPLAY_SUMS, "damaged_total", *ending):
        if k not in answer and k not in REPLAY_OPTIONAL:
            return False
        v = answer.get(k, 0)
        if type(v) is not int or not 0 <= v < COUNT_MAX:
            return False
    for k in (*REPLAY_LISTS, "damaged"):
        if k not in answer and k not in REPLAY_OPTIONAL:
            return False
        items = answer.get(k, [])
        if not isinstance(items, list) or not all(type(finding_id(k, i)) is str for i in items):
            return False
    return all(len(answer.get(k, [])) <= answer.get(total, 0) for k, total in REPLAY_FIRST_IDS.items())


def replay(state, host, token_file, since_ms, margin_ms=None, step=replay_step, limit_s=6 * 3600,
           deadline=None, read_only=False):
    """The Restore runbook's replay (the calls of ops/catalog-replay.sh, the
    same sums and exit status) driven from here. The one difference: where
    the script ends with 4, this ends with 0 and `replay_unchecked` above 0.
    A drill reaches no Usenet provider, so it proves the catalogue only and
    says nothing about those extents. The answers can name
    buckets and objects, so only counts and list lengths leave, and the
    ids they list go to the private `Evidence` alone, never the bucket or
    object names. A pass that has not ended shows no exit status.
    `read_only`: every call asks for it, which a Worker that writes records
    refuses before it reads any, and every answer has to confirm it."""
    state.fact(replay_exit=None, replay_unchecked=None, replay_counts=None, replay_list_lengths=None,
               replay_links=None)
    token = Path(token_file).read_text().strip()
    evidence = Evidence(state.work)
    run = evidence.passes + 1
    mode = {"read_only": True} if read_only else {}
    body = {"since_ms": since_ms, **({} if margin_ms is None else {"margin_ms": margin_ms}), **mode}
    counts = {k: 0 for k in REPLAY_SUMS}
    # The script keeps these unique; digests only, and at most SEEN_CAP of
    # each (a replay with that much damage ends with exit 2 either way).
    seen = {k: set() for k in ("unreadable", "twins")}
    capped = set()
    lengths = {k: 0 for k in REPLAY_LISTS}
    calls = resent = 0
    code = unchecked = None
    try:
        evidence.write({"pass": run, "since_ms": since_ms, "catalogue": catalogue_of(state)})
    except OSError:
        log("replay_evidence_unwritten", call=0)
        code = 1
    if deadline is None:
        deadline = time.monotonic() + limit_s
    while code is None:
        if time.monotonic() > deadline:
            log("replay_timeout", calls=calls)
            code = 1
            break
        calls += 1
        status, answer, again = step(token, host, body, deadline)
        resent += again
        if time.monotonic() > deadline:
            log("replay_timeout", calls=calls)
            code = 1
            break
        if status == 200 and not well_formed(answer):
            # Not a whole report (a cut-off or foreign body): its damage
            # lists are unknown, so the replay cannot count as clean.
            log("replay_unreadable_answer", call=calls)
            code = 1
            break
        if status != 200:
            conflicts = answer.get("tenant_conflicts")
            log("replay_refused", call=calls, status=status,
                unfinished=type(answer.get("unfinished_since_ms")) is int,
                tenant_conflicts=len(conflicts) if isinstance(conflicts, list) else 0)
            code = 1
            break
        if answer.get("read_only", False) is not read_only:
            log("replay_mode_unconfirmed", call=calls, read_only=read_only)
            code = 1
            break
        # Saved before it counts: an answer whose ids are not on disk adds nothing.
        try:
            evidence.call(run, calls, answer)
        except OSError:
            log("replay_evidence_unwritten", call=calls)
            code = 1
            break
        for k in REPLAY_SUMS:
            counts[k] += answer.get(k, 0)
        for k in REPLAY_LISTS:
            items = answer.get(k, [])
            if k in seen:
                for i in items:
                    if len(seen[k]) >= SEEN_CAP:
                        capped.add(k)
                        break
                    seen[k].add(hashlib.sha256(json.dumps(i, sort_keys=True).encode()).digest())
                lengths[k] = len(seen[k])
            else:
                lengths[k] += len(items)
        counts["damaged_total"] = answer.get("damaged_total", 0)
        lengths["damaged"] = len(answer.get("damaged", []))
        log("replay_call", call=calls, extents=counts["extents"],
            phase=answer["next"]["phase"] if answer["next"] is not None else None)
        if answer.get("next") is None:
            unchecked = answer["unchecked_total"]
            code = 0
        elif body.get("cursor") == answer["next"]:
            log("replay_cursor_stuck", call=calls)
            code = 1
        else:
            body = {"cursor": answer["next"], **mode}
        del answer
    if code == 0:
        damage = sum(lengths[k] for k in ("unpublishable", "damaged_unpublished", "unreadable", "twins"))
        if counts["held_missing_total"] or damage or counts["damaged_total"] or counts["other_bucket_total"]:
            code = 2
        if resent:
            code = 3
    try:
        evidence.write({"pass": run, "exit": code})
    except OSError:
        log("replay_evidence_unwritten", call=calls)
        code = 1
    runs = state.data["facts"].get("replays", []) + [
        {"since_ms": since_ms, "exit": code, "unchecked": unchecked, "calls": calls, "resent": resent,
         "counts": counts,
         "lists": lengths, **({"lists_capped": sorted(capped)} if capped else {})}]
    state.fact(replays=runs, replay_exit=code, replay_unchecked=unchecked, replay_counts=counts,
               replay_list_lengths=lengths)
    log("replay", exit=code, unchecked=unchecked, counts=counts, lists=lengths)
    return code, counts, lengths


def replay_to_end(state, host, since_ms, margin_ms=None, pg=None, read_only=False):
    """The Restore runbook's step 4: replay from the restore point; when
    its only finding is pinned copies released since (`held_missing`),
    replay again from 0. Any other damage, or a retried call (exit 3,
    whose diagnostics may be incomplete), fails the drill. Then the
    missing pieces are linked to their versions on the branch `pg`."""
    token = state.work / "admin.token"
    deadline = time.monotonic() + 6 * 3600
    code, counts, lists = replay(state, host, token, since_ms, margin_ms, deadline=deadline,
                                 read_only=read_only)
    others = sum(n for k, n in lists.items() if k != "held_missing")
    if (code == 2 and counts.get("held_missing_total", 0) > 0 and not others
            and not counts.get("damaged_total") and not counts.get("other_bucket_total")):
        log("replay_again_from_0", held_missing=counts["held_missing_total"])
        code, counts, lists = replay(state, host, token, 0, deadline=deadline, read_only=read_only)
    if pg is not None:
        # Optional: a failure leaves every unlinked piece unresolved and
        # never decides the replay's result. An interrupt still stops it.
        try:
            if read_only:
                link_pieces(state, pg, ended=code != 1, closed="replaying")
            else:
                link_pieces(state, pg)
        except DrillError:  # the evidence file is open to others: not read
            stopped = "evidence_unsafe"
        except OSError:
            stopped = "evidence_unreadable"
        except Exception:
            stopped = "link_failed"
        else:
            stopped = None
        if stopped:
            state.fact(replay_links={"stopped": stopped})
            log("replay_links", stopped=stopped)
    if code != 0:
        raise DrillError(f"replay exit status {code}")


def catalogue_of(state):
    stamp = state.data["facts"].get("stamp")
    return f"drill-{stamp}" if stamp else None


PIECE_ID = re.compile(r"x_[0-9a-f]{26}")
GENERATION_ID = re.compile(r"g_[0-9a-f]{29}")
LINK_BATCH = 500


def link_pieces(state, pg, ended=True, closed="complete"):
    """Links each missing piece in the evidence to every version that
    uses it (`generation_extents`) on the restored branch `pg`, with the
    version's state and the owner of its bucket, in one read-only
    snapshot per batch, each batch synced before the next. It links only
    on the branch keyed to this run's catalogue once its replay has
    ended. A piece the catalogue lacks is `absent`, one no version uses
    is `no_version`, a malformed id is never sent; anything else that
    cannot be read so leaves the rest unlinked. Already answered pieces
    are skipped, so a restart resumes. Only counts reach the log.
    A read-only replay leaves the branch `replaying` at its end as well, so
    its caller says whether it `ended`."""
    catalogue = catalogue_of(state)
    evidence = Evidence(state.work)
    todo = [p for p, c in evidence.pieces.items()
            if c == catalogue and (catalogue, p) not in evidence.links]
    stopped = None
    for at in range(0, len(todo), LINK_BATCH):
        batch = todo[at:at + LINK_BATCH]
        ids = ",".join(f"'{p}'" for p in batch if PIECE_ID.fullmatch(p)) or "NULL"
        try:
            proc = psql(pg, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
                        "SELECT 'catalogue|' || catalogue_id FROM rollback_stamp WHERE id = 1;\n"
                        "SELECT 'restore|' || state FROM restore_state WHERE id = 1;\n"
                        f"SELECT 'extent|' || id FROM extents WHERE id IN ({ids});\n"
                        "SELECT 'link|' || ge.extent_id || '|' || g.id || '|' || g.state || '|' || b.owner "
                        "FROM generation_extents ge JOIN generations g ON g.id = ge.generation_id "
                        f"JOIN buckets b ON b.id = g.bucket_id WHERE ge.extent_id IN ({ids});\n"
                        "COMMIT;\n", check=False)
        except (OSError, subprocess.TimeoutExpired):
            stopped = "lookup_failed"
            break
        rows = [line.split("|", 4) for line in proc.stdout.splitlines()] if proc.returncode == 0 else []
        seen = {r[0]: r[1] for r in rows if len(r) == 2}
        if proc.returncode or any(r[0] not in ("catalogue", "restore", "extent", "link") for r in rows):
            stopped = "lookup_failed"
        elif seen.get("catalogue") != catalogue:
            stopped = "other_catalogue"
        elif not ended or seen.get("restore") != closed:
            stopped = "replay_unfinished"
        if stopped:
            break
        present = {r[1] for r in rows if r[0] == "extent"}
        versions = {}
        for r in rows:
            if r[0] != "link":
                continue
            if len(r) != 5 or not GENERATION_ID.fullmatch(r[2]) or r[3] not in ("live", "superseded", "deleted"):
                stopped = "lookup_failed"
                break
            versions.setdefault(r[1], []).append(r[2:])
        if stopped:
            break
        linked = {p: sorted(versions[p]) for p in batch if p in versions}
        unresolved = {p: "malformed" if not PIECE_ID.fullmatch(p) else
                      "no_version" if p in present else "absent" for p in batch if p not in versions}
        try:
            evidence.write({"catalogue": catalogue, "linked": linked, "unresolved": unresolved})
        except OSError:
            log("replay_links_unwritten", batch=at // LINK_BATCH + 1)
            stopped = "unwritten"
            break
        evidence.links.update({(catalogue, p): v for p, v in {**unresolved, **linked}.items()})
    reasons = {}
    for p, c in evidence.pieces.items():
        answer = evidence.links.get((catalogue, p)) if c == catalogue else "other_catalogue"
        if answer is None:
            answer = stopped or "unlinked"
        if not isinstance(answer, list):
            reasons[answer] = reasons.get(answer, 0) + 1
    if evidence.unlisted:
        reasons["unlisted"] = evidence.unlisted
    summary = {"linked": sum(isinstance(v, list) for (c, _), v in evidence.links.items() if c == catalogue),
               "unresolved": reasons}
    state.fact(replay_links=summary)
    log("replay_links", **summary)


def preflight(args):
    """Check the local deployment inputs before the drill can provision resources."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", "/"), "WRANGLER_SEND_METRICS": "false"}
    if not shutil.which("psql", path=env["PATH"]):
        raise DrillError("psql is required for the drill")
    pinned = json.loads((WORKER / "package.json").read_text())["devDependencies"]["wrangler"]
    try:
        version = subprocess.run([str(WRANGLER), "--version", "--env-file", os.devnull],
                                 cwd=WORKER, env=env, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise DrillError(f"repo-local Wrangler {pinned} is required; run npm ci in the Worker directory") from None
    if version.returncode or version.stdout.strip() != pinned:
        raise DrillError(f"repo-local Wrangler {pinned} did not run at the pinned version; run npm ci")

    args.release = str(Path(args.release).resolve())
    release_digest = verify_release(args.release, args.expect_digest)
    log("preflight_ok", wrangler=pinned, release_digest=release_digest)


def require_read_only_release(release):
    """A Worker reads the variable by name, so a module without the name has
    no read-only mode and would ignore it. The replay asks again (`read_only`)."""
    modules = sorted(Path(release).glob("*.wasm"))
    if not modules or not all(READ_ONLY_VAR.encode() in m.read_bytes() for m in modules):
        raise DrillError(f"--release does not know {READ_ONLY_VAR}: on production's SAFETY bucket its "
                         "replay could write. Drill a release that has it; nothing was created")


def verify_release(release, expected):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    digest = subprocess.run([sys.executable, "-I", str(WORKER / "tools" / "release_digest.py"), release],
                            env=env, capture_output=True, text=True, check=False)
    if digest.returncode or not re.fullmatch(r"[0-9a-f]{64}\n", digest.stdout):
        raise DrillError("--release must hold the two archived Worker modules")
    release_digest = digest.stdout.strip()
    if expected is not None and release_digest != expected:
        raise DrillError("archived Worker module digest does not match --expect-digest")
    return release_digest


def prepare(args, state, ps):
    """Inputs every mode needs; refuses anything that would touch production."""
    prod = ps.production_branch(args.production_branch)
    for f in (args.pg_app, args.pg_migrate):
        pg = read_secret_file(f)
        if pg["PGUSER"].rpartition(".")[2] != prod["id"]:
            raise DrillError(f"{Path(f).name} is not a production role file")
    state.fact(production_branch_id=prod["id"], production_branch=args.production_branch,
               database=args.database)
    return prod


def restore_branch(args, state, ps, prod, name, backup_id, source):
    if not (isinstance(backup_id, str) and backup_id):
        raise DrillError("a drill branch is restored from a backup, and none was given")
    state.mark(f"{name}_requested")
    ps.branch_create_recorded(state, name, args.cluster_size, backup_id=backup_id, parent=source)
    branch = ps.branch_wait(name)
    branch["host"] = ps.branch_host(state, name)
    state.mark(f"{name}_ready")
    return branch


def wire_branch(args, state, ps, cf, prod, branch, tag, login_from=None):
    """Fresh app and migration credentials on the branch, and two pools to it.
    A branch has the passwords of the branch it was restored from: the
    production files, or those of `login_from` (a drill branch's own)."""
    sources = ((state.work / f"{login_from}-app.pgenv", state.work / f"{login_from}-migrate.pgenv")
               if login_from else (args.pg_app, args.pg_migrate))
    state.add("credentials", files=[f"{tag}-app.pgenv", f"{tag}-migrate.pgenv"])
    app = rotate_role(ps, read_secret_file(sources[0]), branch, prod["id"],
                      state.work / f"{tag}-app.pgenv")
    migrate = rotate_role(ps, read_secret_file(sources[1]), branch, prod["id"],
                          state.work / f"{tag}-migrate.pgenv")
    pools = {}
    for side, limit in (("w", 5), ("r", 8)):
        name = f"{DRILL_PREFIX}{state.data['facts']['stamp']}-{tag}-{side}"
        pools[side] = cf.hyperdrive_create(state, name, app, limit)
    state.mark(f"{tag}_wired")
    return app, migrate, pools


def migrate_and_arm(state, migrate, tag):
    bring_up_to_date(state, tag)
    psql(migrate, (OPS / "pg-restore-arm.sql").read_text())
    armed = psql(migrate, "SELECT state FROM restore_state WHERE id = 1;").stdout.strip()
    if armed != "replaying":
        raise DrillError(f"the branch is not armed (restore_state {armed!r})")
    state.mark(f"{tag}_armed")


def bring_up_to_date(state, tag):
    """A backup can predate the newest migrations (the newest automatic
    backup is often hours old): apply what the branch lacks."""
    pending = subprocess.run([str(OPS / "pg-migrate.sh"), str(state.work / f"{tag}-migrate.pgenv"),
                              "--pending"], capture_output=True, text=True, timeout=600,
                             env=child_env(), check=False)
    state.fact(**{f"{tag}_pending_exit": pending.returncode,
                  f"{tag}_pending": pending.stdout.split()[:20]})
    if pending.returncode == 3:
        for extra in ([], ["--verify"]):
            done = subprocess.run([str(OPS / "pg-migrate.sh"), str(state.work / f"{tag}-migrate.pgenv"),
                                   *extra], timeout=3600, capture_output=True, text=True, env=child_env(), check=False)
            if done.returncode != 0:
                # pg-migrate prints migration names and VL codes, never credentials.
                raise DrillError(f"pg-migrate {' '.join(extra) or 'apply'} failed: "
                                 f"{(done.stderr or done.stdout)[-400:]}")
    elif pending.returncode != 0:
        raise DrillError(f"pg-migrate --pending failed on the branch: {pending.stderr[-300:]}")
    state.mark(f"{tag}_migrated")


def worker_secrets(state, kek_file):
    """The admin token (fresh) and the KEK versions, in a 0600 file."""
    token = secrets.token_hex(32)
    fd = private_file(state.work / "admin.token")
    with os.fdopen(fd, "w") as out:
        out.write(token + "\n")
    values = {"ADMIN_TOKEN": token}
    if kek_file:
        keks = {k: v for k, v in read_secret_file(kek_file).items() if re.fullmatch(r"VELMORA_KEK_\d+", k)}
        if not keks:
            raise DrillError("the KEK file holds no VELMORA_KEK_<n> line")
    else:
        keks = {"VELMORA_KEK_1": base64.b64encode(secrets.token_bytes(32)).decode()}
    values.update(keks)
    path = state.work / "secrets.json"
    fd = private_file(path)
    with os.fdopen(fd, "w") as out:
        json.dump(values, out)
    state.add("credentials", files=["admin.token", "secrets.json"])
    return token, str(max(int(k.rsplit("_", 1)[1]) for k in keks))


def drill_resources(state, cf):
    """Queues of the drill's own (no consumer) and the drill Worker's name.
    The R2 buckets are existing staging buckets: the deploy token can bind
    a bucket but not create or list one."""
    stamp = state.data["facts"]["stamp"]
    queues = []
    for side in ("post", "verify"):
        name = f"{DRILL_PREFIX}{stamp}-{side}"
        cf.queue_create(state, name)
        queues.append(name)
    worker = f"{DRILL_PREFIX}{stamp}"
    state.add("worker", name=worker)
    host = f"{worker}.{cf.subdomain()}.workers.dev"
    state.fact(worker=worker, host=host)
    return queues, worker, host


def check_fenced(host, admin, cred, bucket, wait_s=120):
    """A write under the fence answers 503. A new version reaches the edge
    colo by colo, so right after a deploy the one before can still answer:
    the probe is sent again until the fence holds. In a rehearsal such an
    early probe lands in the synthetic bucket; the production drill's first
    version is already fenced."""
    deadline = time.time() + wait_s
    while True:
        if cred:
            status, _ = s3(host, cred, "PUT", bucket, "fence-probe", b"fenced")
        else:
            status, _ = admin.call("POST", "/_admin/buckets",
                                   {"name": "drill-fence-probe", "disposable": True})
        if status == 503:
            return status
        if time.time() > deadline:
            raise DrillError(f"a write under the fence answered {status}, not 503")
        log("fence_not_yet", status=status)
        time.sleep(5)


def production_buckets():
    with open(WORKER / "wrangler.toml", "rb") as file:
        return {b["bucket_name"] for b in tomllib.load(file)["r2_buckets"]}


def cmd_rehearse(args):
    if {args.safety_bucket, args.cache_bucket} & production_buckets():
        raise DrillError("a rehearsal never binds a production bucket")
    preflight(args)
    state, ps, cf = start(args)
    prod = prepare(args, state, ps)
    stamp = state.data["facts"]["stamp"]
    try:
        # 1. A source catalogue with no production rows: restore the newest
        #    production backup and empty it before anything reads it.
        source_backup = ps.latest_backup(args.production_branch)
        src = restore_branch(args, state, ps, prod, f"{BRANCH_PREFIX}{stamp}-src",
                             source_backup["id"], args.production_branch)
        _, src_migrate, src_pools = wire_branch(args, state, ps, cf, prod, src, "src")
        bring_up_to_date(state, "src")
        state.fact(emptied_tables=empty_copy(src_migrate))
        isolate_catalogue(src_migrate, f"drill-{stamp}")
        queues, worker, host = drill_resources(state, cf)
        token, kek_active = worker_secrets(state, None)
        admin = Admin(host, token)

        def ship(pools, maintenance):
            deploy(state, drill_config(worker, host, args.release, pools["w"], pools["r"],
                                       args.safety_bucket, args.cache_bucket, queues,
                                       maintenance, kek_active, f"drill-{stamp}"),
                   state.work / "secrets.json")
            wait_http(host)

        ship(src_pools, "off")
        bucket = f"drill-{stamp}"
        status, _ = admin.call("POST", "/_admin/buckets", {"name": bucket, "disposable": True})
        if status != 200:
            raise DrillError(f"bucket create answered {status} {key_error(_)}")
        # Right after a new Worker's first catalogue write, a call can still
        # answer 404 or 500 for a moment (seen in rehearsal); a spare key is
        # harmless, it goes with the branch.
        for attempt in range(6):
            status, key = admin.call("POST", "/_admin/keys", {"buckets": [bucket], "perm": "rw"})
            if status == 200:
                break
            log("retry", call="key create", status=status, error=key_error(key))
            time.sleep(5 * (attempt + 1))
        if status != 200:
            raise DrillError(f"key create answered {status} {key_error(key)}")
        cred = {"id": key["access_key_id"], "secret": key["secret"]}
        expect = {}

        def put(name, size):
            body = secrets.token_bytes(size)
            for attempt in range(4):
                status, answer = s3(host, cred, "PUT", bucket, name, body)
                if status == 200 or status not in (404, 500, 503):
                    break
                log("retry", call="PUT", status=status, code=s3_code(answer))
                time.sleep(5 * (attempt + 1))
            if status != 200:
                raise DrillError(f"PUT {name} answered {status}")
            expect[name] = hashlib.sha256(body).hexdigest()

        for i in range(args.objects):
            put(f"a/{i:04d}", 1024 + i)
        state.mark("before_backup_written")
        backup = ps.backup_create(src["name"])
        state.add("backup", branch=src["name"], id=backup["id"])
        backup = ps.backup_wait(src["name"], backup["id"])
        restore_point = parse_time_ms(backup["started_at"])
        state.mark("backup_point", restore_point)
        state.mark("backup_done")
        for i in range(args.objects):
            put(f"b/{i:04d}", 2048 + i)
        put("a/0000", 4096)
        status, _ = s3(host, cred, "DELETE", bucket, "a/0001")
        if status != 204:
            raise DrillError(f"DELETE answered {status}")
        expect["a/0001"] = None
        state.mark("last_acknowledged_write")
        state.fact(expected_objects=len([v for v in expect.values() if v]),
                   expected_deleted=len([v for v in expect.values() if not v]))

        state.mark("t0_fence")
        ship(src_pools, "restore")
        check_fenced(host, admin, cred, bucket)
        restored = restore_branch(args, state, ps, prod, f"{BRANCH_PREFIX}{stamp}-rst",
                                  backup["id"], src["name"])
        _, rst_migrate, rst_pools = wire_branch(args, state, ps, cf, prod, restored, "rst",
                                                login_from="src")
        migrate_and_arm(state, rst_migrate, "rst")
        # A Worker of its own for the restored branch: while a new version
        # spreads, the old name can still answer from the source branch, so
        # no request of the replay or of the checks below goes there.
        host = host.replace(f"{worker}.", f"{worker}-r.", 1)
        worker = f"{worker}-r"
        state.add("worker", name=worker)
        state.fact(restored_host=host)
        admin = Admin(host, token)
        ship(rst_pools, "restore")
        check_fenced(host, admin, cred, bucket)
        state.mark("replay_start")
        margin = restore_point - state.data["times"][f"{BRANCH_PREFIX}{stamp}-src_requested"]
        replay_to_end(state, host, restore_point, max(margin, 0), pg=rst_migrate)
        state.mark("replay_end")

        # 4. Every acknowledged write is back, then writes reopen.
        lost = []
        for name, digest in sorted(expect.items()):
            status, data = s3(host, cred, "GET", bucket, name)
            if digest is None:  # deleted: only the Worker's NoSuchKey counts
                ok = status == 404 and s3_code(data).startswith("NoSuchKey")
            else:
                ok = status == 200 and hashlib.sha256(data).hexdigest() == digest
            if not ok:
                lost.append({"key": name, "status": status})
        state.fact(lost_writes=lost)
        if lost:  # never reopen writes on a catalogue that lost any
            report(state)
            raise DrillError(f"{len(lost)} acknowledged writes lost")
        done = psql(rst_migrate, "SELECT state FROM restore_state WHERE id = 1;").stdout.strip()
        if done != "complete":
            raise DrillError(f"restore_state is {done!r} after the replay")
        ship(rst_pools, "off")
        put("c/after", 512)
        status, data = s3(host, cred, "GET", bucket, "c/after")
        if status != 200 or hashlib.sha256(data).hexdigest() != expect["c/after"]:
            raise DrillError("a write after the drill did not read back")
        state.mark("t1_writes_open")
        report(state)
    finally:
        if not args.keep:
            teardown(state, ps, cf)


def cmd_drill(args):
    if os.environ.get("VELMORA_DRILL_PRODUCTION") != "yes":
        raise DrillError("the production drill needs VELMORA_DRILL_PRODUCTION=yes")
    if args.cache_bucket in production_buckets():
        raise DrillError("the drill's CACHE is never a production bucket")
    preflight(args)
    require_read_only_release(args.release)
    state, ps, cf = start(args)
    prod = prepare(args, state, ps)
    stamp = state.data["facts"]["stamp"]
    try:
        state.mark("t0_declared")
        backup = ps.latest_backup(args.production_branch)
        restore_point = parse_time_ms(backup["started_at"])
        state.mark("backup_point", restore_point)
        # The newest generations committed in production when the incident
        # is declared: each must be on the branch after the replay.
        ro = {k: v for k, v in read_secret_file(args.pg_ro).items() if k in PG_FIELDS}
        ro["PGSSLMODE"] = "verify-full"
        if ro["PGUSER"].rpartition(".")[2] != prod["id"]:
            raise DrillError("--pg-ro is not a production role file")
        newest = [i for i in psql(ro, "BEGIN READ ONLY;\nSELECT id FROM generations ORDER BY id DESC "
                                  f"LIMIT {int(args.check_generations)};\nCOMMIT;\n").stdout.split()
                  if re.fullmatch(r"g_[0-9a-f]{13,64}", i)]
        restored = restore_branch(args, state, ps, prod, f"{BRANCH_PREFIX}{stamp}-rst",
                                  backup["id"], args.production_branch)
        _, migrate, pools = wire_branch(args, state, ps, cf, prod, restored, "rst")

        def sampled():
            if not newest:
                return 0
            ids = ",".join(f"'{i}'" for i in newest)
            return int(psql(migrate, f"SELECT count(*) FROM generations WHERE id IN ({ids});")
                       .stdout.strip())

        in_backup = sampled()
        isolate_catalogue(migrate, f"drill-{stamp}")
        drop_access_keys(migrate)
        migrate_and_arm(state, migrate, "rst")
        queues, worker, host = drill_resources(state, cf)
        # A restore can take minutes. Verify the archive again before using
        # it with the production escrow and the restored catalogue.
        verify_release(args.release, args.expect_digest)
        token, kek_active = worker_secrets(state, args.kek_file)
        admin = Admin(host, token)
        # Production's SAFETY bucket. The fence alone does not keep a replay
        # from ending held records, so this Worker's store refuses writes;
        # with no key rows nothing but the admin token opens it.
        deploy(state, drill_config(worker, host, args.release, pools["w"], pools["r"],
                                   args.safety_bucket, args.cache_bucket, queues,
                                   "restore", kek_active, f"drill-{stamp}", read_only=True),
               state.work / "secrets.json")
        wait_http(host)
        check_fenced(host, admin, None, None)
        state.mark("replay_start")
        replay_to_end(state, host, restore_point, pg=migrate, read_only=True)
        state.mark("replay_end")
        after = sampled()
        done = psql(migrate, "SELECT state FROM restore_state WHERE id = 1;").stdout.strip()
        state.fact(rpo_checked_generations=len(newest), rpo_in_backup=in_backup,
                   rpo_replayed=after - in_backup, rpo_missing=len(newest) - after,
                   undecided_deletes=state.data["facts"]["replay_counts"]["undecided_deletes"],
                   restore_state=done)
        check_fenced(host, admin, None, None)
        # Open for writes, it could be put in service with deletes undecided.
        if done != "replaying":
            raise DrillError(f"restore_state is {done!r} after a read-only replay")
        if after != len(newest):
            report(state)
            raise DrillError(f"{len(newest) - after} sampled generations missing after the replay")
        state.mark("t1_recovered")
        report(state)
    finally:
        if not args.keep:
            teardown(state, ps, cf)


def cmd_probe(args):
    """Point-in-time restore of the production branch, then try each role's
    login once a minute until it routes or the window ends."""
    state, ps, _cf = start(args, need_cloudflare=False)
    prod = ps.production_branch(args.production_branch)
    stamp = state.data["facts"]["stamp"]
    try:
        if args.branch:
            branch = ps.branch(args.branch)
            if not branch or not args.branch.startswith(BRANCH_PREFIX) or branch["id"] in ps.protected:
                raise DrillError("--branch must be an existing drill branch")
            # Borrowed: never on this run's deletion list.
        else:
            point = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
            name = f"{BRANCH_PREFIX}{stamp}-pitr"
            ps.branch_create_recorded(state, name, args.cluster_size, parent=args.production_branch,
                                      restore_point=point.strftime("%Y-%m-%dT%H:%M:%SZ"))
            branch = {"name": name}
        branch = ps.branch_wait(branch["name"])
        ready = parse_time_ms(branch.get("updated_at") or branch["created_at"])
        state.mark("pitr_ready")
        hosts = {"production-host": None, "branch-host": ps.branch_host(state, branch["name"])}
        roles = {f"{Path(f).name}@{h}": (read_secret_file(f), host)
                 for f in args.role_file for h, host in hosts.items()}
        end = time.time() + args.minutes * 60
        routed = {}
        while time.time() < end and len(routed) < len(roles):
            for label, (pg, host) in roles.items():
                if label in routed:
                    continue
                proc = psql(branch_pg(pg, branch["id"], prod["id"], host), "SELECT 1;",
                            check=False, timeout=60)
                ok = proc.returncode == 0
                log("probe", role=label, ok=ok, minutes_since_ready=round((now_ms() - ready) / 60000, 1),
                    error=None if ok else redact(proc.stderr.strip(), pg))
                if ok:
                    routed[label] = now_ms()
            time.sleep(60)
        state.fact(probe_routed={k: iso(v) for k, v in routed.items()},
                   probe_refused=[k for k in roles if k not in routed])
    finally:
        if not args.keep:
            teardown(state, ps, None)


def lock_work(work):
    """One process per run directory: a run and a teardown, or two runs,
    would delete each other's resources."""
    lock = (Path(work) / "lock").open("w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise DrillError("another process holds this --work directory") from None
    return lock


def start(args, need_cloudflare=True):
    work = Path(args.work)
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(work.stat().st_mode) & 0o077:
        raise DrillError("--work must be private (mode 0700)")
    args._lock = lock_work(work)
    if (work / "state.json").exists():
        raise DrillError("--work holds an earlier run: tear it down, then use a new directory")
    state = State(work)
    # Unique per run, so two runs never share a resource name: the minute
    # it started and 48 random bits.
    state.fact(stamp=time.strftime("%m%d%H%M", time.gmtime()) + secrets.token_hex(6),
               mode=args.cmd, database=args.database, production_branch=args.production_branch)
    ps = PlanetScale(args.planetscale_env, args.database)
    cf = Cloudflare() if need_cloudflare else None
    return state, ps, cf


def report(state):
    t, f = state.data["times"], state.data["facts"]
    out = {}
    if "t0_fence" in t and "t1_writes_open" in t:
        out["rto_s"] = round((t["t1_writes_open"] - t["t0_fence"]) / 1000, 1)
    if "t0_declared" in t and "t1_recovered" in t:
        out["rto_s"] = round((t["t1_recovered"] - t["t0_declared"]) / 1000, 1)
    if "replay_start" in t and "replay_end" in t:
        out["replay_s"] = round((t["replay_end"] - t["replay_start"]) / 1000, 1)
    if "backup_point" in t:
        last = t.get("last_acknowledged_write", t.get("t0_declared"))
        out["backup_age_at_incident_s"] = round((last - t["backup_point"]) / 1000, 1)
    if "lost_writes" in f:
        out["rpo_lost_writes"] = len(f["lost_writes"])
    if "rpo_missing" in f:
        out["rpo_missing_generations"] = f["rpo_missing"]
    if "undecided_deletes" in f:
        out["undecided_deletes"] = f["undecided_deletes"]
    state.fact(summary=out)
    log("summary", **out)


def wipe_local(state):
    """The run's local secrets and raw replay output (it can name objects)."""
    for name in ("wrangler.json", "secrets.json", "admin.token", "replay.json"):
        path = state.work / name
        if path.exists():
            path.unlink()
    if (state.work / "tmp").exists():
        shutil.rmtree(state.work / "tmp")


def teardown(state, ps, cf):
    """Delete what the run created, newest first, and read back that it is
    gone. The local files go first and again at the end, also when it is
    interrupted."""
    wipe_local(state)
    try:
        failures = remote_teardown(state, ps, cf)
    finally:
        wipe_local(state)
    if failures:
        log("teardown_incomplete", failures=failures)
        raise DrillError("teardown incomplete; run `teardown` again, and check by hand what it kept")
    log("teardown_done")


def id_text(ids):
    return "unknown" if ids is None else ", ".join(map(str, ids)) or "none"


def remote_teardown(state, ps, cf):
    failures = []
    for res in reversed(state.data["resources"]):
        if res.get("deleted"):
            continue
        kind = res["kind"]
        try:
            if kind == "branch":
                ps.branch_delete(res["name"], res.get("id"))
            elif kind == "backup":
                ps.backup_delete(res["branch"], res["id"])
            elif kind in ("hyperdrive", "queue"):
                cf.delete_answered(res, state)
            elif kind == "worker":
                cf.worker_delete(res["name"])
            elif kind == "role":
                ps.role_delete(res["branch"], res["name"])
            elif kind == "credentials":
                for name in res["files"]:
                    path = state.work / name
                    if path.exists():
                        path.unlink()
            if not res.get("deleted"):  # else it was never created
                res["deleted"] = iso(now_ms())
                log("deleted", kind=kind, name=res.get("name") or res.get("id"))
        except (DrillError, OSError, KeyError, AttributeError, TypeError, ValueError,
                http.client.HTTPException) as error:
            ids = f"; seen so far: {id_text(res['kept'])}; listed now: {id_text(res.get('listed'))}" if "kept" in res else ""
            failures.append(f"{kind} {res.get('name') or res.get('id') or ''}: {reason(error)}{ids}")
        state.save()
    return failures


def cmd_teardown(args):
    if not (Path(args.work) / "state.json").is_file():
        raise DrillError("--work holds no drill run (no state.json)")
    args._lock = lock_work(args.work)
    state = State(args.work)
    wipe_local(state)
    ps = PlanetScale(args.planetscale_env, state.data["facts"].get("database", args.database))
    ps.production_branch(state.data["facts"].get("production_branch", args.production_branch))
    needs_cf = any(r["kind"] in ("hyperdrive", "queue", "worker") and not r.get("deleted")
                   for r in state.data["resources"])
    teardown(state, ps, Cloudflare() if needs_cf else None)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--work", required=True, help="private run directory (state, credentials)")
    common.add_argument("--planetscale-env", required=True, help="0600 file: PLANETSCALE_ORG, service token")
    common.add_argument("--database", default="kofra-catalogue")
    common.add_argument("--production-branch", default="main")
    common.add_argument("--cluster-size", default="PS_10_AWS_ARM")
    common.add_argument("--keep", action="store_true", help="skip the teardown (debugging only)")
    archive = argparse.ArgumentParser(add_help=False)
    archive.add_argument("--release", required=True, help="directory of pre-merge Worker modules")
    local = sub.add_parser("preflight", parents=[archive], help="check local tools and Worker modules offline")
    worker = argparse.ArgumentParser(add_help=False, parents=[archive])
    worker.add_argument("--pg-app", required=True, help="0600 production kofra_app connection file")
    worker.add_argument("--pg-migrate", required=True, help="0600 production kofra_migrate connection file")
    worker.add_argument("--cache-bucket", required=True, help="an existing staging R2 bucket for CACHE")
    rehearse = sub.add_parser("rehearse", parents=[common, worker])
    drill = sub.add_parser("drill", parents=[common, worker])
    for parser_mode in (local, rehearse, drill):
        parser_mode.add_argument("--expect-digest", required=parser_mode is drill,
                                 help="expected S3 release modules SHA-256 from the production build summary")
    rehearse.add_argument("--safety-bucket", required=True, help="an existing staging R2 bucket for SAFETY")
    rehearse.add_argument("--objects", type=int, default=20, choices=range(2, 201),
                          metavar="2..200")
    drill.add_argument("--pg-ro", required=True, help="0600 production kofra_ro connection file")
    drill.add_argument("--kek-file", required=True, help="0600 KEK escrow file")
    drill.add_argument("--safety-bucket", required=True, help="production SAFETY bucket (bound read-only; the replay writes no record)")
    drill.add_argument("--check-generations", type=int, default=50, choices=range(1, 201),
                       metavar="1..200")
    probe = sub.add_parser("probe", parents=[common])
    probe.add_argument("--role-file", action="append", required=True,
                       help="0600 production connection file of a role to try (repeat)")
    probe.add_argument("--branch", help="an existing drill PITR branch instead of a new one")
    probe.add_argument("--minutes", type=int, default=15)
    teardown_cmd = sub.add_parser("teardown")
    teardown_cmd.add_argument("--work", required=True)
    teardown_cmd.add_argument("--planetscale-env", required=True)
    teardown_cmd.add_argument("--database", default="kofra-catalogue")
    teardown_cmd.add_argument("--production-branch", default="main")
    args = parser.parse_args(argv)
    if args.cmd == "preflight":
        preflight(args)
        return
    # Absolute: Wrangler runs in the Worker directory and must read the
    # run's own config, never a file a relative path finds there.
    args.work = str(Path(args.work).resolve())

    def terminated(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminated)
    {"rehearse": cmd_rehearse, "drill": cmd_drill, "probe": cmd_probe,
     "teardown": cmd_teardown}[args.cmd](args)


if __name__ == "__main__":
    main()
