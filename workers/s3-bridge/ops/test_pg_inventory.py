"""pg_inventory.py against synthetic writes on a migrated catalogue.

The writer below performs each write three times, independently: as the
recovery record the bridge stores first (recovery.rs shapes, opened), as
the SQL it then runs (so the real triggers set placements and key floors)
and as the fact its acknowledgement confirms. The PostgreSQL cases need
VELMORA_TEST_PG_MIGRATE=1 and PG* for a disposable local cluster, as in
tools/test_pg_migrate.py.
"""

import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import functools
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

OPS = Path(__file__).resolve().parent
sys.path.insert(0, str(OPS))
import native_inventory
import pg_inventory
from pg_catalog import Failure

T0 = 1_765_000_000_000
DAY = 86_400_000
TOOL = OPS / "pg_inventory.py"
# Integers the snapshot only hashes, sorts by or tests: Python never sees them. The engine refuses
# one past the range of safe_int as in any column, and Python then does the comparison.
PYTHON_TAKES_ANY = {("articles", "idx"), ("articles", "cipher_offset"), ("articles", "cipher_len")}
# crypto.rs bind_prefixes: what a key with path limits holds before its wrap.
PATH_LIMITS = b'\x02{"b_1":"reports/"}\0'


def fixture_env(path):
    """The writer runs on the testkit's SQLite catalogue: its PostgreSQL selector needs testkit-pg.
    The catalogue cases below use their own PG* settings."""
    env = {k: v for k, v in os.environ.items() if k != "VELMORA_TEST_PG_URL"}
    return {**env, "VELMORA_SEGMENTED_FIXTURE": str(path)}


def wrap(n):
    """crypto.rs wrap_secret of an n-byte secret: 0x01, a 24-byte nonce, the ciphertext, a 16-byte tag."""
    return b"\x01" + secrets.token_bytes(24 + n + 16)


@functools.cache
def segmented():
    """Format-2 records of two accounts, written by the bridge and accepted by its reader.

    recovery_segmented.rs `inventory_fixture` writes them on each run. Set
    VELMORA_SEGMENTED_FIXTURE to read a file it already wrote. They are never committed,
    because their wrapped file keys look like secrets to a history scan."""
    if given := os.environ.get("VELMORA_SEGMENTED_FIXTURE"):
        return json.loads(Path(given).read_text())["objects"]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "segmented_records.json"
        run = subprocess.run(["cargo", "test", "-q", "--locked", "-p", "velmora-bridge", "--features", "testkit",
                              "--test", "recovery_segmented", "--", "--ignored", "--exact", "inventory_fixture"],
                             cwd=OPS.parents[2], env=fixture_env(path),
                             capture_output=True, text=True, check=False)
        if run.returncode:
            raise RuntimeError(f"inventory_fixture did not write the records:\n{run.stderr[-2000:]}")
        return json.loads(path.read_text())["objects"]


def lit(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytes):
        return f"'\\x{value.hex()}'::bytea"
    return "'" + value.replace("'", "''") + "'"


def insert(table, **row):
    return f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join(map(lit, row.values()))});"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def b64(data):
    return base64.b64encode(data).decode()


def token():
    # Every synthetic identifier carries a marker that the output check finds.
    return "zq" + secrets.token_hex(6)


class World:
    """Synthetic accounts and writes: catalogue SQL plus a confirmation ledger."""

    def __init__(self):
        self.sql, self.facts, self.names = [], {}, set()
        self.now = T0
        self.buckets, self.current, self.keys = {}, {}, {}
        self.records, self.roots, self.extents, self.bucket_records = {}, {}, {}, {}
        self.segments = {}
        # Retired generations: when, and by which tombstone (None for a replaced version).
        self.retired = {}
        # Snapshot-only evidence: write intents, article plans.
        self.plans, self.messages, self.last = {}, {}, {}
        self.cutoff = self.at_cut = None

    def cut(self):
        """T: the ledger is cut and the snapshot taken. Later writes reach only the listings."""
        self.cutoff, self.at_cut = self.now, (list(self.sql), copy.deepcopy(self.facts))

    def tick(self):
        self.now += 1000
        return self.now

    def name(self, prefix=""):
        value = prefix + token()
        self.names.add(value)
        return value

    def key(self, logical):
        """The object key standing for a readable name: a marked token as well."""
        if logical not in self.keys:
            self.keys[logical] = self.name(logical + "-")
        return self.keys[logical]

    def confirm(self, kind, ident, **attrs):
        self.facts[(kind, tuple(ident))] = attrs

    def account(self):
        tenant = self.name("t_")
        self.sql.append(insert("tenants", id=tenant, external_ref=self.name(), created_at_ms=self.tick(),
                               updated_at_ms=self.now))
        # The first account's records use the flat layout, later ones the tenant layout.
        self.roots[tenant] = "m/" if not self.roots else f"m/x/{tenant}/"
        return tenant

    def bucket(self, owner, versioning=None):
        bucket_id, name, at = self.name("b_"), self.name(), self.tick()
        # Each bucket its own synthetic wrapped key, so a record holding another bucket's shows.
        wrapped = secrets.token_bytes(73)
        self.buckets[name] = (bucket_id, owner, versioning)
        self.bucket_records[name] = dict(id=bucket_id, name=name, owner=owner, bdk_wrapped=b64(wrapped),
                                         kek_version=1, disposable=False, created_at=at)
        self.sql.append(insert("buckets", id=bucket_id, name=name, owner=owner, bdk_wrapped=wrapped,
                               kek_version=1, created_at=at))
        if versioning:
            self.sql.append(insert("bucket_versioning", bucket_id=bucket_id, status=versioning,
                                   updated_at_ms=self.now))
        self.confirm("bucket", (owner, name), versioning=versioning, wrapped_key=True, kek_version=1, disposable=False,
                     at=self.now)
        return name

    def access_key(self, tenant, managed=True, prefix="AKVL", wrapped=None):
        """A key as admin.rs mint_key stores it, or with the stored bytes `wrapped`; one made before
        the management plane has no mgmt_keys row."""
        key = self.name(prefix)
        self.sql.append(insert("access_keys", access_key_id=key, principal=tenant,
                               secret_wrapped=wrap(40) if wrapped is None else wrapped, kek_version=1,
                               status="active", created_at=self.tick()))
        self.confirm("key", (key, tenant), status="active", wrapped_secret=True, kek_version=1, at=self.now)
        if managed:
            self.sql.append(insert("mgmt_keys", access_key_id=key, tenant=tenant, seq=1, created_at_ms=self.now))
        return key

    def grant(self, key, bucket, perm):
        bucket_id, owner, _ = self.buckets[bucket]
        self.sql.append(insert("grants", access_key_id=key, bucket_id=bucket_id, perm=perm))
        self.confirm("grant", (key, owner, bucket), perm=perm, key_status="active")

    def revocation_record(self, key, at):
        """m/rk/<key>: stored before any catalogue row of the revocation changes."""
        self.records[f"m/rk/{key}"] = dict(v=1, access_key_id=key, revoked_at=at)

    def revoke(self, key, offset=0, managed=True):
        at = self.tick() + offset
        self.revocation_record(key, at)
        self.sql += [f"DELETE FROM grants WHERE access_key_id = {lit(key)};",
                     f"DELETE FROM access_keys WHERE access_key_id = {lit(key)};"]
        if managed:
            self.sql.append(f"UPDATE mgmt_keys SET revoked_at_ms = {at} WHERE access_key_id = {lit(key)};")
            self.confirm("revocation", (key,), at=at)
        for fact in [f for f in self.facts if f[0] in ("grant", "key") and f[1][0] == key]:
            del self.facts[fact]

    def generation_id(self, at):
        value = f"g_{at:013x}{secrets.token_hex(8)}"
        self.names.add(value)
        return value

    def mint(self, bucket, key, clock):
        """An id as id_after mints one: the later of the clock and the key's newest id plus 1 ms."""
        ms = max(clock, self.last.get((bucket, key), -1) + 1)
        self.last[(bucket, key)] = ms
        return self.generation_id(ms)

    def raise_floor(self, bucket, key, floor, unpublished):
        """objects.rs RAISE_FLOOR_PG: the statement before a record is stored."""
        self.sql.append(f"INSERT INTO key_floors (bucket_id, key, floor_id, unpublished) VALUES "
                        f"({lit(self.buckets[bucket][0])}, {lit(key)}, {lit(floor)}, {int(unpublished)}) "
                        "ON CONFLICT (bucket_id, key) DO UPDATE SET floor_id = GREATEST(key_floors.floor_id, "
                        "EXCLUDED.floor_id), unpublished = GREATEST(key_floors.unpublished, EXCLUDED.unpublished);")

    def extent(self, seq, offset, size, at):
        cipher = 48 + size + 16 * max(1, -(-size // 65536))
        # Random digests: each extent's content tells it apart from every other.
        r = secrets.token_bytes
        return dict(id=self.name("x_"), seq=seq, plain_offset=offset, plain_size=size, cipher_size=cipher,
                    media_header=b64(r(48)), key_mode=1, wrapped_file_key=b64(r(73)),
                    plain_md5=b64(r(16)), plain_sha256=b64(r(32)), cipher_sha256=b64(r(32)), created_at=at)

    def commit(self, bucket, key, gid):
        """The publication batch of an attempt."""
        g = self.records[self.roots[self.buckets[bucket][1]] + gid]["generation"]
        extents = self.records[self.roots[self.buckets[bucket][1]] + gid]["extents"]
        self.sql.append(self.generation_row(bucket, key, gid, g["size"], len(extents), g["created_at"]))
        for e in extents:
            self.place(bucket, gid, e)
        self.publish(bucket, key, gid, g["size"], len(extents), g["created_at"])

    def intent(self, bucket, slices, gid=None, offset=0):
        """The write_intents rows of a write in flight; its generation id is null until its record is due."""
        write, at = "w_" + secrets.token_hex(16), self.tick() + offset
        self.sql += [insert("write_intents", extent_id=self.name("x_"), write_id=write, tenant_id=self.buckets[bucket][1],
                            generation_id=gid, state="open", created_at=at) for _ in range(slices)]

    def attempt(self, bucket, key, size, offset=0):
        """A PutObject whose record is stored and whose commit has not run."""
        key, at = self.key(key), self.tick() + offset
        gid = self.mint(bucket, key, at)
        self.raise_floor(bucket, key, gid, True)
        self.record(bucket, key, gid, size, at, [self.extent(0, 0, size, at)])
        return gid

    def delete_attempt(self, bucket, key, offset=0):
        """A DeleteObject whose tombstone is stored and whose batch has not run."""
        key, at = self.key(key), self.tick() + offset
        tid = self.mint(bucket, key, at)
        self.raise_floor(bucket, key, tid, False)
        self.tombstone(bucket, key, tid, at)
        return tid

    def publish(self, bucket, key, gid, size, pieces, at, marker=False, etag=None):
        """The current version of the key moves to gid (or away, for a marker)."""
        bucket_id, owner, versioning = self.buckets[bucket]
        previous = self.current.get((bucket, key))
        if previous:
            if versioning == "Enabled":
                self.facts[("version", (owner, bucket, key, previous))]["current"] = False
            else:
                self.sql.append(f"UPDATE generations SET state = 'superseded', retired_at = {at} "
                                f"WHERE id = {lit(previous)};")
                self.retired[previous] = (at, None)
                self.facts[("version", (owner, bucket, key, previous))].update(state="superseded", current=False)
        if marker:
            self.sql.append(f"DELETE FROM objects WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)};")
            self.current.pop((bucket, key), None)
            return
        self.sql.append(f"INSERT INTO objects (bucket_id, key, generation_id) VALUES ({lit(bucket_id)}, {lit(key)}, "
                        f"{lit(gid)}) ON CONFLICT (bucket_id, key) DO UPDATE SET generation_id = EXCLUDED.generation_id;")
        # objects.rs CLEAR_FLOOR: the live generation holds the line from here.
        self.sql.append(f"DELETE FROM key_floors WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)} "
                        f"AND floor_id <= {lit(gid)};")
        self.current[(bucket, key)] = gid
        self.confirm("version", (owner, bucket, key, gid), state="live", versioned=int(versioning == "Enabled"),
                     delete_marker=False, current=True, size=size, etag=etag or f"e{gid[-8:]}", pieces=pieces,
                     at=at)

    def record(self, bucket, key, gid, size, at, extents):
        """The generation record (GenerationManifest v1), stored before the catalogue commit."""
        owner = self.buckets[bucket][1]
        self.records[self.roots[owner] + gid] = dict(
            v=1, bucket=self.bucket_records[bucket],
            generation=dict(id=gid, key=key, size=size, etag=f"e{gid[-8:]}", checksum_json=None, content_json="{}",
                            user_meta_json="{}", created_at=at),
            extents=extents)

    def plan_record(self, owner, extent, rev, messages):
        """m/art/<extent>: the article plan, stored before any of it is posted; each
        article as place() posts it, the whole extent."""
        cipher = self.extents[extent]["cipher_size"]
        self.records[f"{self.roots[owner]}art/{extent}"] = record = dict(v=1, extent_id=extent, plan_rev=rev, articles=[
            dict(idx=i, message_id=m, newsgroup="alt.binaries.synthetic", headers="", cipher_offset=0,
                 cipher_len=cipher, payload_sha256=b64(bytes(32))) for i, m in enumerate(messages)])
        return record

    def tombstone(self, bucket, key, tid, at, held=None):
        """`held`: recovery.rs HeldTombstone, of a delete that was refused or is not settled, void or not."""
        bucket_id, owner, _ = self.buckets[bucket]
        record = dict(v=1, id=tid, bucket_id=bucket_id, key=key, deleted_at=at)
        if held is not None:
            record.update(v=2, generation=self.generation_id(at), void=held)
        self.records[f"{self.roots[owner]}del/{tid}"] = record

    def generation_row(self, bucket, key, gid, size, pieces, at, **extra):
        bucket_id, _, versioning = self.buckets[bucket]
        row = dict(id=gid, bucket_id=bucket_id, key=key, state="live", size=size, etag=f"e{gid[-8:]}",
                   content_json="{}", user_meta_json="{}", extent_count=pieces, created_at=at,
                   versioned=int(versioning == "Enabled"))
        row.update(extra)
        return insert("generations", **row)

    def put(self, bucket, key, sizes, released=False):
        key = self.key(key)
        at = self.tick()
        gid = self.mint(bucket, key, at)
        self.sql.append(self.generation_row(bucket, key, gid, sum(sizes), len(sizes), at))
        offset, extents = 0, []
        for seq, size in enumerate(sizes):
            extents.append(self.extent(seq, offset, size, at))
            self.place(bucket, gid, extents[-1], released)
            offset += size
        self.record(bucket, key, gid, sum(sizes), at, extents)
        self.publish(bucket, key, gid, sum(sizes), len(sizes), at)
        return gid

    def place(self, bucket, gid, e, released=False):
        """One extent of gid as its row, placement and piece."""
        bucket_id, owner, _ = self.buckets[bucket]
        extent, seq, offset, size, cipher = (e[f] for f in ("id", "seq", "plain_offset", "plain_size", "cipher_size"))
        self.extents[extent] = e
        raw = {f: base64.b64decode(e[f]) for f in ("media_header", "wrapped_file_key", "plain_md5", "plain_sha256",
                                                  "cipher_sha256")}
        # The extent insert trigger writes the generation_extents row.
        self.sql.append(insert(
            "extents", id=extent, bucket_id=bucket_id, generation_id=gid, state="committed", seq=seq,
            plain_offset=offset, plain_size=size, cipher_size=cipher, **raw,
            safety_state="released" if released else "held", hot_safety_bytes=0 if released else cipher,
            created_at=e["created_at"]))
        if released:
            message = self.name() + "@synthetic.invalid"
            self.sql.append(insert("articles", extent_id=extent, idx=0, message_id=message,
                                   newsgroup="alt.binaries.synthetic", headers=b"", cipher_offset=0,
                                   cipher_len=cipher, payload_sha256=bytes(32), state="posted"))
            record = self.plan_record(owner, extent, 0, [message])
            self.messages[extent] = [message]
            self.plans[extent] = dict(rev=0, check=pg_inventory.parse_plan(record, None, extent)["check"],
                                      packed=None, parity=None, posted=True)
        self.confirm("placement", (gid, seq), piece=extent, offset=offset, size=size)
        self.confirm("piece", (owner, bucket, extent), state="committed",
                     protection="released" if released else "held", plain_size=size, cipher_size=cipher,
                     articles=1 if released else 0, wrapped_key=True, at=e["created_at"])

    def segmented(self, obj):
        """A format-2 record the bridge wrote (see `segmented`), with the account, bucket and rows it records."""
        head = obj["record"]
        b, g = head["bucket"], head["generation"]
        owner, name, key, gid = b["owner"], b["name"], g["key"], g["id"]
        extents = [e for s in obj["segments"] for e in s["record"]["extents"]]
        self.names |= {owner, b["id"], name, key, gid, head["set"]} | {e["id"] for e in extents}
        self.now = max(self.now, g["created_at"])
        self.sql.append(insert("tenants", id=owner, external_ref=self.name(), created_at_ms=self.now,
                               updated_at_ms=self.now))
        self.roots[owner] = f"m/x/{owner}/"
        self.buckets[name], self.bucket_records[name] = (b["id"], owner, None), b
        self.sql.append(insert("buckets", id=b["id"], name=name, owner=owner,
                               bdk_wrapped=base64.b64decode(b["bdk_wrapped"]), kek_version=b["kek_version"],
                               created_at=b["created_at"]))
        self.confirm("bucket", (owner, name), versioning=None, wrapped_key=True, kek_version=b["kek_version"],
                     disposable=b["disposable"], at=b["created_at"])
        self.sql.append(self.generation_row(name, key, gid, g["size"], len(extents), g["created_at"], etag=g["etag"],
                                            **{f: g[f] for f in ("checksum_json", "content_json", "user_meta_json")}))
        for e in extents:
            self.place(name, gid, e)
        self.records[obj["name"]] = head
        self.segments.update({s["name"]: {"sealed": s["sealed"], "record": s["record"]} for s in obj["segments"]})
        self.publish(name, key, gid, g["size"], len(extents), g["created_at"], etag=g["etag"])

    def copy(self, bucket, source_key, key):
        """CopyObject: a new generation that references the source's pieces."""
        key, source_key = self.key(key), self.key(source_key)
        at = self.tick()
        source = self.current[(bucket, source_key)]
        gid = self.generation_id(at)
        placements = sorted((ident[1], attrs) for (kind, ident), attrs in self.facts.items()
                            if kind == "placement" and ident[0] == source)
        size = sum(a["size"] for _, a in placements)
        # A copy names every extent of its source in one record.
        self.record(bucket, key, gid, size, at, [self.extents[a["piece"]] for _, a in placements])
        self.sql.append(self.generation_row(bucket, key, gid, size, len(placements), at))
        for seq, attrs in placements:
            self.sql.append(insert("generation_extents", generation_id=gid, seq=seq, extent_id=attrs["piece"],
                                   plain_offset=attrs["offset"]))
            self.confirm("placement", (gid, seq), **attrs)
        self.publish(bucket, key, gid, size, len(placements), at)

    def delete(self, bucket, key):
        bucket_id, owner, versioning = self.buckets[bucket]
        key = self.key(key)
        at = self.tick()
        if versioning == "Enabled":
            marker = self.mint(bucket, key, at)
            self.tombstone(bucket, key, marker, at)
            self.sql.append(self.generation_row(bucket, key, marker, 0, 0, at, state="deleted", delete_marker=1))
            self.sql.append(insert("key_floors", bucket_id=bucket_id, key=key, floor_id=marker))
            self.publish(bucket, key, None, 0, 0, at, marker=True)
            self.confirm("version", (owner, bucket, key, marker), state="deleted", versioned=1, delete_marker=True,
                         current=False, size=0, etag=f"e{marker[-8:]}", pieces=0, at=at)
            self.confirm("floor", (owner, bucket, key), floor=marker, unpublished=False)
            return
        tid = self.mint(bucket, key, at)
        self.tombstone(bucket, key, tid, at)
        self.apply_delete(bucket, key, at, tid)

    def apply_delete(self, bucket, key, at, tombstone):
        """The batch of an unversioned DeleteObject, after its tombstone (objects.rs RETIRE_GENERATION_DELETED_PG)."""
        bucket_id, owner, _ = self.buckets[bucket]
        gid = self.current.pop((bucket, key))
        self.retired[gid] = (at, tombstone)
        # The key_floors_on_delete trigger raises the floor; this is what it must reach.
        self.sql += [f"UPDATE generations SET state = 'deleted', retired_at = {at}, deleted_by = {lit(tombstone)} "
                     f"WHERE id = {lit(gid)};",
                     f"DELETE FROM objects WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)};"]
        self.facts[("version", (owner, bucket, key, gid))].update(state="deleted", current=False)
        self.confirm("floor", (owner, bucket, key), floor=f"g_{at:013x}{'f' * 16}", unpublished=False)

    def catalogue_sql(self):
        return self.at_cut[0] if self.at_cut else self.sql

    def ledger_lines(self):
        counts = defaultdict(int)
        facts = self.at_cut[1] if self.at_cut else self.facts
        lines = [json.dumps({"format": pg_inventory.FORMAT, "cutoff_ms": self.cutoff or self.now})]
        for (kind, ident), attrs in facts.items():
            counts[kind] += 1
            lines.append(json.dumps({"kind": kind, "id": list(ident), "attrs": attrs}))
        lines.append(json.dumps({"end": {kind: counts[kind] for kind in pg_inventory.KINDS}}))
        return lines

    def record_lines(self, records=None, cutoff=None, segments=None):
        records = self.records if records is None else records
        segments = self.segments if segments is None else segments
        lines = [json.dumps({"format": pg_inventory.RECORDS_FORMAT, "cutoff_ms": cutoff or self.now})]
        # In name order, as the bucket lists them.
        rows = [{"name": name, "record": record} for name, record in records.items()]
        rows += [{"name": name, **segment} for name, segment in segments.items()]
        lines += [json.dumps(row) for row in sorted(rows, key=lambda row: row["name"])]
        counts = Counter(record_kind(name) for name in records)
        lines.append(json.dumps({"end": {**{k: counts[k] for k in pg_inventory.RECORD_KINDS},
                                         "segment": len(segments)}}))
        return lines

    def offsite_lines(self, names):
        return [json.dumps({"format": pg_inventory.OFFSITE_FORMAT, "cutoff_ms": self.now}),
                *(json.dumps({"name": n}) for n in sorted(names)), json.dumps({"end": {"name": len(names)}})]

    def bucket_refs(self):
        return [((b["id"],), dict(account=b["owner"], bucket=b["name"], key=sha(base64.b64decode(b["bdk_wrapped"])),
                                  kek_version=b["kek_version"], disposable=b["disposable"], at=b["created_at"]))
                for b in self.bucket_records.values()]

    def generation_meta(self):
        """Per version: what its record must hold beside its pieces, and when and by what it was retired."""
        held = {r["generation"]["id"]: r["generation"] for r in self.records.values() if "generation" in r}
        out = []
        for kind, ident in self.facts:
            if kind == "version":
                g = held.get(ident[3], dict(content_json="{}", user_meta_json="{}", checksum_json=None))
                at, by = self.retired.get(ident[3], (None, None))
                out.append(((ident[3],), {**{f: None if g[f] is None else sha(g[f].encode())
                                             for f in pg_inventory.META_FIELDS},
                                          "retired_at": at, "deleted_by": by}))
        return out

    def snapshot(self):
        """The snapshot-only facts a catalogue holding these writes returns."""
        content = [((x,), {**{f: hashlib.sha256(base64.b64decode(e[f])).hexdigest() for f in (
            "media_header", "wrapped_file_key", "plain_md5", "plain_sha256", "cipher_sha256")},
            "cipher_size": e["cipher_size"], "key_mode": e["key_mode"]}) for x, e in self.extents.items()]
        return dict(bucket_ref=self.bucket_refs(), generation_meta=self.generation_meta(), write_intent=[],
                    plan=[((x,), dict(a)) for x, a in self.plans.items()], content=content, open_upload=[], cleanup=[])


def record_kind(name):
    if name.startswith("m/rk/"):
        return "revocation"
    match = pg_inventory.RECORD_NAME.fullmatch(name)
    return "plan" if match.group(7) else "tombstone" if match.group(3) else "generation"


def scenario():
    """Two accounts: versions, deletions, empty, split and shared files, grants and a revocation."""
    w = World()
    a, b = w.account(), w.account()
    alpha, idle, beta = w.bucket(a, "Enabled"), w.bucket(a), w.bucket(b)
    ka, kb, kr = w.access_key(a), w.access_key(b), w.access_key(a)
    w.grant(ka, alpha, "rw")
    w.grant(ka, idle, "ro")
    w.grant(kb, beta, "rw")
    w.grant(kr, alpha, "rw")
    w.revoke(kr)
    w.put(alpha, "doc", [10], released=True)  # retained version, same size as the next
    w.put(alpha, "doc", [10])
    w.put(alpha, "empty", [0])
    w.put(alpha, "split", [5, 7, 3], released=True)
    w.copy(alpha, "doc", "doc-copy")  # shares the current doc's piece
    w.put(alpha, "gone", [4])
    w.delete(alpha, "gone")  # delete marker over a retained version
    w.put(beta, "doc", [10])  # the same file in another account
    w.put(beta, "tmp", [6])
    w.put(beta, "tmp", [8])
    w.delete(beta, "tmp")
    w.put(beta, "old", [3], released=True)
    w.put(beta, "old", [2])
    w.handles = dict(alpha=alpha, beta=beta, revoked=kr)
    return w


def segmented_scenario():
    """The scenario, and a format-2 object in each of two more accounts."""
    w = scenario()
    for obj in segmented():
        w.segmented(obj)
    return w


def read_listing(lines):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "records.jsonl"
        path.write_text("\n".join(lines) + "\n")
        return pg_inventory.read_records(path)


def old_listing(lines):
    """The same listing in the first format, which has no plan or revocation records."""
    rows = [json.loads(line) for line in lines]
    kept = [r for r in rows[1:-1] if "sealed" in r or record_kind(r["name"]) not in ("plan", "revocation")]
    end = {k: n for k, n in rows[-1]["end"].items() if k not in ("plan", "revocation")}
    return [json.dumps({**rows[0], "format": "velmora-recovery-listing/1"}), *map(json.dumps, kept),
            json.dumps({"end": end})]


def facts_of(lines):
    return pg_inventory.read_facts(lines, header=True)[0]


# A program that speaks the engine's protocol. `source` and `edit` make it a stale or a broken one.
FAKE_ENGINE = """#!{python}
import hashlib, os, sys
sys.path.insert(0, {ops!r})
import native_inventory as n
rules, source = n.tree_digest(n.RULES), {source!r} or n.tree_digest(n.SOURCES)
if sys.argv[1] == "--identify":
    os.write(1, n.line(rules, source, "identify", sys.argv[2]))
    sys.exit(0)
nonce, code, report = sys.argv[-1], 0, b'{{\\n "result": "confirmed"\\n}}\\n'
end = n.line(rules, source, "report", nonce, str(code), hashlib.sha256(report).hexdigest())
{edit}
os.write(1, report + end)
sys.exit(code)
"""


class Engine(unittest.TestCase):
    """The launcher against programs that are not the native engine, or not a sound run of it.

    The ledger is empty, which Python refuses with exit 1: exit 0 can only be the program's own."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.args = []
        for flag in ("--pg-env", "--ledger", "--records"):
            path = self.tmp / flag[2:]
            path.touch(0o600)
            self.args += [flag, str(path)]

    def run_with(self, engine, args=None):
        env = dict(os.environ, VELMORA_INVENTORY_ENGINE="", VELMORA_INVENTORY_BIN=str(engine))
        run = subprocess.run([sys.executable, str(TOOL), *(args or self.args)], env=env, capture_output=True, text=True,
                             timeout=60)
        return run.returncode, run.stdout, run.stderr

    def program(self, text, mode=0o700):
        path = self.tmp / "engine"
        path.write_text(text)
        path.chmod(mode)
        return path

    def fake(self, source="", edit=""):
        return self.program(FAKE_ENGINE.format(python=sys.executable, ops=str(OPS), source=source, edit=edit))

    def test_the_engine_of_this_checkout_is_used(self):
        self.assertEqual(self.run_with(self.fake()), (0, '{\n "result": "confirmed"\n}\n', ""))

    def test_identification_with_many_open_files(self):
        # Put the pipe beyond select()'s FD_SETSIZE on hosts that allow it.
        import resource

        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        limit = 1024 if soft == resource.RLIM_INFINITY else min(1024, soft - 16)
        with contextlib.ExitStack() as stack:
            while stack.enter_context(open(os.devnull, "rb")).fileno() < limit:
                pass
            env = {"VELMORA_INVENTORY_ENGINE": "", "VELMORA_INVENTORY_BIN": str(self.fake())}
            with unittest.mock.patch.dict(os.environ, env):
                self.assertEqual(native_inventory.verdict(self.args), (0, '{\n "result": "confirmed"\n}\n'))
                os.environ["VELMORA_INVENTORY_BIN"] = str(self.program("#!/bin/sh\nexit 0\n"))
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertIsNone(native_inventory.verdict(self.args))

    def test_any_other_program_leaves_the_comparison_to_python(self):
        report = "printf '{\\n \"result\": \"confirmed\"\\n}\\n'"
        cases = {
            "exits 0": lambda: self.program("#!/bin/sh\nexit 0\n"),
            "repeats its arguments": lambda: self.program('#!/bin/sh\necho "$@"\n'),
            "prints a report": lambda: self.program(f"#!/bin/sh\n{report}\n"),
            "never stops printing": lambda: self.program("#!/bin/sh\nexec yes\n"),
            "never answers": lambda: self.program("#!/bin/sh\nexec sleep 60\n"),
            "missing": lambda: self.tmp / "none",
            "a directory": lambda: self.tmp,
            "not executable": lambda: self.program("#!/bin/sh\nexit 0\n", 0o600),
            "no format the system runs": lambda: self.program("\x7fELF nothing"),
            "no interpreter": lambda: self.program("#!/none/sh\n"),
            "another build": lambda: self.fake(source="0" * 64),
            "killed": lambda: self.fake(edit="os.kill(os.getpid(), 9)"),
            "cut report": lambda: self.fake(edit="report = report[:-2]"),
            "no last line": lambda: self.fake(edit="end = b''"),
            "another exit code": lambda: self.fake(edit="code = 3"),
            "an old nonce": lambda: self.fake(
                edit="end = n.line(rules, source, 'report', '0' * 32, '0', hashlib.sha256(report).hexdigest())"),
        }
        for name, make in cases.items():
            with self.subTest(name):
                code, out, err = self.run_with(make())
                self.assertEqual((code, out), (1, ""), err)
                note, own = err.splitlines()
                self.assertTrue(note.startswith("pg_inventory: native engine not used, comparing in Python ("), note)
                self.assertEqual(own, "pg_inventory: ledger is empty")

    def test_a_program_that_is_not_the_engine_is_given_no_input(self):
        seen = self.tmp / "seen"
        self.run_with(self.program(f'#!/bin/sh\necho "$@" >> {seen}\nenv >> {seen}\n'))
        self.assertRegex(seen.read_text(), r"\A--identify [0-9a-f]{32}\n")
        self.assertNotIn(str(self.tmp / "pg-env"), seen.read_text())
        self.assertNotIn("VELMORA_", seen.read_text())

    def test_a_refusal_and_unusual_arguments_are_python_s(self):
        refusal = (1, "", "pg_inventory: ledger is empty\n")
        self.assertEqual(self.run_with(self.fake(edit="sys.exit(1)")), refusal)
        fake = self.fake()
        self.assertEqual(self.run_with(fake, [f"{f}={p}" for f, p in zip(self.args[::2], self.args[1::2])]), refusal)
        os.mkfifo(self.tmp / "pipe")
        writer = subprocess.Popen(["sh", "-c", f": > {self.tmp / 'pipe'}"])
        self.addCleanup(writer.wait)
        self.assertEqual(self.run_with(fake, [*self.args[:2], "--ledger", str(self.tmp / "pipe"), *self.args[4:]]),
                         refusal)
        self.assertEqual(self.run_with(fake, self.args[:4])[0], 2)

    def test_the_native_rules_are_the_ones_ported_from_these_files(self):
        """A change to pg_inventory.py or pg_catalog.py turns the native engine off until someone
        checks the port in crates/velmora-inventory and sets PORTED_RULES to the new digest."""
        attest = (OPS.parents[2] / "crates/velmora-inventory/src/attest.rs").read_text()
        self.assertIn(f'PORTED_RULES: &str = "{native_inventory.tree_digest(native_inventory.RULES)}"', attest)


class Compare(unittest.TestCase):
    """Fact-level detection and input refusal; no database."""

    def setUp(self):
        self.world = scenario()
        self.lines = self.world.ledger_lines()
        self.expected = facts_of(self.lines)

    def findings(self, actual):
        actual.update(self.world.snapshot())
        records, _ = read_listing(self.world.record_lines())
        return pg_inventory.compare(self.expected, actual, records)["findings"]

    def test_ledger_side_omission_and_duplicate(self):
        actual = copy.deepcopy(self.expected)
        dropped = self.expected["grant"][0]
        self.expected["grant"].remove(dropped)
        self.expected["version"].append(self.expected["version"][0])
        found = self.findings(actual)
        self.assertEqual(found["unknown"], {"missing_from_ledger.grant": {"count": 1, "bytes": 0}})
        self.assertEqual(found["wrong"], {"duplicate_in_ledger.version": {"count": 1, "bytes": 10}})

    def test_refuses_incomplete_or_malformed_ledgers(self):
        fact = json.loads(self.lines[1])
        broken = {
            "truncated": self.lines[:-1],
            "cut mid-line": self.lines[:-1] + [self.lines[-1][:10]],
            "count mismatch": self.lines[:2] + self.lines[3:],
            "no header": self.lines[1:],
            "unknown attr": [self.lines[0], json.dumps({**fact, "attrs": {**fact["attrs"], "x": 1}}),
                             *self.lines[2:]],
            "missing attr": [self.lines[0], json.dumps({**fact, "attrs": {}}), *self.lines[2:]],
            "bool as int": [self.lines[0], json.dumps({**fact, "attrs": {**fact["attrs"], "at": True}}),
                            *self.lines[2:]],
            "after end": self.lines + [self.lines[1]],
            "null closing row before the facts": [self.lines[0], '{"end": null}', *self.lines[1:]],
            "null closing row, then the real one": [*self.lines[:-1], '{"end": null}', self.lines[-1]],
            "closing row twice": self.lines + self.lines[-1:],
            **{f"kind {name}": [self.lines[0], json.dumps({**fact, "kind": kind}), *self.lines[2:]]
               for name, kind in (("unknown", "bad"), ("a list", []), ("an object", {}), ("a list of a kind", [fact["kind"]]))},
        }
        for case, lines in broken.items():
            with self.subTest(case):
                with self.assertRaises(Failure) as raised:
                    pg_inventory.read_facts(lines, header=True)
                self.assertFalse(self.world.names & set(str(raised.exception).split()))
        # One generation id confirmed twice, with totals that add up: the ledger contradicts itself.
        version = next(f for f in map(json.loads, self.lines[1:-1]) if f["kind"] == "version")
        end = json.loads(self.lines[-1])["end"]
        for case, twin in {"another state": {**version, "attrs": {**version["attrs"], "state": "superseded"}},
                           "another key": {**version, "id": [*version["id"][:2], "zq-other", version["id"][3]]},
                           "the same row": version}.items():
            with self.subTest(f"one generation id twice: {case}"), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "ledger.jsonl"
                path.write_text("\n".join([*self.lines[:-1], json.dumps(twin),
                                           json.dumps({"end": {**end, "version": end["version"] + 1}})]) + "\n")
                with self.assertRaises(Failure) as raised:
                    pg_inventory.read_ledger(path)
                self.assertFalse(self.world.names & set(str(raised.exception).split()))
        # A write recorded 30 days after the ledger's own cutoff is read: no clock excludes it.
        late = json.loads(self.lines[0])
        late["cutoff_ms"] = T0 - 30 * DAY
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ledger.jsonl"
            path.write_text("\n".join([json.dumps(late), *self.lines[1:]]) + "\n")
            self.assertEqual(pg_inventory.read_ledger(path)[0], self.expected)

    def test_refuses_held_tombstone_with_invalid_generation_id(self):
        """recovery.rs TombstoneRecord::parse checks GenerationId::parse on v2 records, void or not."""
        name, first = next((n, r) for n, r in self.world.records.items() if "/del/" in n)
        prefix = name.rsplit("del/", 1)[0]
        tid = self.world.generation_id(first["deleted_at"])
        held_name = f"{prefix}del/{tid}"
        actual = copy.deepcopy(self.expected)
        actual.update(self.world.snapshot())

        def listing_for(generation, void):
            records = copy.deepcopy(self.world.records)
            records[held_name] = {**first, "v": 2, "id": tid, "generation": generation, "void": void}
            return self.world.record_lines(records)

        for void in (False, True):
            for valid in (self.world.generation_id(1), "g_" + "0" * 29):
                with self.subTest(valid=valid, void=void):
                    report = pg_inventory.compare(self.expected, actual, read_listing(listing_for(valid, void))[0])
                    self.assertEqual((report["result"], report["findings"]), ("confirmed", {}))
            for case, bad in {
                "wrong prefix and length": "bad-gen",
                "empty": "",
                "uppercase hex": "g_" + "A" * 29,
                "too short": "g_" + "0" * 28,
                "too long": "g_" + "0" * 30,
                "trailing newline": "g_" + "0" * 29 + "\n",
            }.items():
                with self.subTest(case=case, void=void):
                    with self.assertRaises(Failure) as raised:
                        read_listing(listing_for(bad, void))
                    self.assertFalse(self.world.names & set(str(raised.exception).split()))


class Segments(unittest.TestCase):
    """Format-2 records against the facts they record; no database."""

    def setUp(self):
        self.world = segmented_scenario()
        self.facts = facts_of(self.world.ledger_lines())
        # A's three segments hold 3, 3 and 1 extents, B's 2, 2 and 1.
        (self.a, a), (self.b, b) = [(obj["record"]["generation"]["size"], obj["segments"]) for obj in segmented()]
        self.a_names, self.b_names = [s["name"] for s in a], [s["name"] for s in b]

    def report(self, segments):
        actual = copy.deepcopy(self.facts)
        actual.update(self.world.snapshot())
        records, _ = read_listing(self.world.record_lines(segments=segments))
        report = pg_inventory.compare(self.facts, actual, records)
        output = json.dumps(report)
        self.assertFalse({n for n in self.world.names if n in output} or "zq" in output)
        return report

    def edited(self, change):
        segments = copy.deepcopy(self.world.segments)
        change(segments)
        return segments

    def test_listed_segments_restore_exact_counts_and_bytes(self):
        report = self.report(self.world.segments)
        self.assertEqual((report["result"], report["findings"]), ("confirmed", {}))
        both = {"count": 13, "bytes": 78 + self.a + self.b}
        for name in ("generation_records", "records_with_wrapped_keys"):
            self.assertEqual(report["inventory"][name], {"expected": both, "actual": both})

    def test_detects_each_segment_fault(self):
        """The catalogue matches the ledger; one segment of A's record is wrong, so all of it is unreadable."""
        a, b = self.a_names, self.b_names

        def swap(s):
            s[a[0]], s[a[1]] = s[a[1]], s[a[0]]

        def corrupt(s):
            sealed = bytearray(base64.b64decode(s[a[2]]["sealed"]))
            sealed[-1] ^= 1
            s[a[2]]["sealed"] = b64(bytes(sealed))

        def duplicate(s):
            s[a[1]] = copy.deepcopy(s[a[0]])

        def foreign(s):
            # The last segment of the other account's record, under A's name.
            s[a[2]] = copy.deepcopy(s[b[2]])

        cases = {
            "missing": (lambda s: s.pop(a[1]), {"missing": 1}),
            "swapped": (swap, {"digest": 2, "index": 2, "run": 2}),
            "corrupted": (corrupt, {"digest": 1}),
            "duplicated": (duplicate, {"digest": 1, "index": 1, "run": 1}),
            "foreign": (foreign, {"digest": 1, "set": 1, "run": 1}),
        }
        for case, (change, checks) in cases.items():
            with self.subTest(case):
                report = self.report(self.edited(change))
                self.assertEqual((report["result"], report["findings"]), ("damaged", {"damaged": {
                    "recovery_unreadable": {"count": 1, "bytes": self.a, "checks": checks}}}))
                self.assertEqual(report["inventory"]["records_with_wrapped_keys"]["actual"],
                                 {"count": 12, "bytes": 78 + self.b})

    def test_refuses_what_it_cannot_check(self):
        """A segment that was not opened, or a head that does not add up: unknown, never a match."""
        head = self.world.records[segmented()[0]["name"]]

        def unopened(s):
            s[self.a_names[0]]["record"] = None

        def gap(records):
            records[segmented()[0]["name"]] = bad = copy.deepcopy(head)
            bad["segments"][1]["seq"] += 1

        for case, lines in {
            "sealed, not opened": self.world.record_lines(segments=self.edited(unopened)),
            "head does not follow on": self.world.record_lines(records=self.edited_records(gap)),
            "segment count cut": self.world.record_lines()[:-2] + [self.world.record_lines()[-1]],
        }.items():
            with self.subTest(case), self.assertRaises(Failure) as raised:
                read_listing(lines)
            self.assertFalse(self.world.names & set(str(raised.exception).split()))

    def test_recovery_numbers_fit_the_writer_fields(self):
        def read(edit):
            records, segments = copy.deepcopy(self.world.records), copy.deepcopy(self.world.segments)
            head = records[segmented()[0]["name"]]
            last = segments[self.a_names[-1]]["record"]
            edit(head, last, last["extents"][0])
            read_listing(self.world.record_lines(records, segments=segments))

        def negative(head, segment, extent):
            # Even consistent sizes cannot describe a negative final extent.
            last = head["segments"][-1]
            last["plain_size"] = extent["plain_size"] = -1
            head["generation"]["size"] = last["plain_offset"] - 1

        def overflow(head, segment, extent):
            seq = 0
            for entry, count in zip(head["segments"], [2**32 - 2, 1, 1]):
                entry.update(seq=seq, count=count)
                seq += count

        read(lambda h, s, e: e.update(created_at=-1, key_mode=255, seq=2**32 - 1))
        for case, edit in {
            "negative sizes": negative,
            "count sum": overflow,
            "segment index": lambda h, s, e: s.update(index=2**32),
            "extent sequence": lambda h, s, e: e.update(seq=2**32),
            "extent offset": lambda h, s, e: e.update(plain_offset=-1),
            "cipher size": lambda h, s, e: e.update(cipher_size=-1),
            "key mode": lambda h, s, e: e.update(key_mode=256),
            "key version": lambda h, s, e: h["bucket"].update(kek_version=-1),
        }.items():
            with self.subTest(case), self.assertRaises(Failure):
                read(edit)

    def test_reads_old_and_current_listings_exactly(self):
        """A complete current listing confirms exact counts. An old one never passes: it names what to
        collect again. A listing of either format that is cut, repeated, reordered or ambiguous is refused."""
        actual = copy.deepcopy(self.facts)
        actual.update(self.world.snapshot())
        current = self.world.record_lines()
        lacks = {"plan": {"count": 5, "bytes": 28, "collect": pg_inventory.COLLECT_AGAIN["plan"]},
                 "revocation": {"count": 1, "bytes": 0, "collect": pg_inventory.COLLECT_AGAIN["revocation"]}}
        for fmt, lines in (("/2", current), ("/1", old_listing(current))):
            with self.subTest(fmt, case="complete"):
                report = pg_inventory.compare(self.facts, actual, read_listing(lines)[0])
                exact = {k: v for k, v in report["inventory"].items() if v["expected"] == v["actual"]}
                if fmt == "/2":
                    self.assertEqual((report["result"], report["findings"]), ("confirmed", {}))
                    self.assertEqual(exact, report["inventory"])
                    self.assertEqual(exact["plan_records"]["actual"], {"count": 5, "bytes": 28})
                else:
                    self.assertEqual((report["result"], report["findings"]), ("unknown", {"unknown": {
                        f"listing_lacks.{k}": v for k, v in lacks.items()}}))
                    self.assertEqual(report["collect_again"], {"listing": pg_inventory.RECORDS_FORMAT, "missing": {
                        k: v["collect"] for k, v in lacks.items()}})
                    self.assertEqual(report["inventory"].keys() - exact.keys(), {"plan_records", "revocation_records"})
                    self.assertIsNone(report["inventory"]["plan_records"]["actual"])
            head, body, end = lines[0], lines[1:-1], json.loads(lines[-1])["end"]
            rows = [json.loads(line) for line in body]
            g = next(i for i, r in enumerate(rows) if "sealed" not in r and record_kind(r["name"]) == "generation")
            s = next(i for i, r in enumerate(rows) if "sealed" in r)
            tenant = next(r for r in rows if "sealed" not in r and r["name"].startswith("m/x/")
                          and record_kind(r["name"]) == "generation")
            twin = sorted([*rows, {**tenant, "name": "m/" + tenant["name"].rsplit("/", 1)[1]}], key=lambda r: r["name"])
            f1 = next(i for i, r in enumerate(rows) if "extents" in (r["record"] or {}))

            def legacy(v, row=rows[f1]):
                return json.dumps({**row, "record": {**row["record"], "v": v}})

            def closing(end=end, **counts):
                return json.dumps({"end": {**end, **counts}})

            cases = {
                "missing record": [head, *body[:g], *body[g + 1:], lines[-1]],
                "duplicate": [head, *body[:g + 1], *body[g:], closing(generation=end["generation"] + 1)],
                "reordered": [head, *body[:g], body[g + 1], body[g], *body[g + 2:], lines[-1]],
                "one field twice": [head, *body[:s], body[s][:-1] + ', "sealed": "eA=="}', *body[s + 1:], lines[-1]],
                "one id under two names": [head, *map(json.dumps, twin), lines[-1]],
                "truncated": [head, *body],
                "wrong closing count": [head, *body, closing(generation=end["generation"] - 1)],
                "null closing row before the data": [head, '{"end": null}', *body, lines[-1]],
                "null closing row, then the real one": [head, *body, '{"end": null}', lines[-1]],
                "closing row twice": [*lines, lines[-1]],
                "format tag not a string": [json.dumps({**json.loads(head), "format": [fmt]}), *body, lines[-1]],
                "legacy version true": [head, *body[:f1], legacy(True), *body[f1 + 1:], lines[-1]],
                "legacy version 1.0": [head, *body[:f1], legacy(1.0), *body[f1 + 1:], lines[-1]],
            }
            if fmt == "/1":
                plan = next(line for line in current if '"m/art/' in line)
                cases["a plan record"] = [head, *sorted([*body, plan], key=lambda x: json.loads(x)["name"]), lines[-1]]
                cases["plans counted"] = [head, *body, closing(plan=0, revocation=0)]
            else:
                cases["plans not counted"] = [head, *body, json.dumps({"end": {k: n for k, n in end.items()
                                                                                 if k != "plan"}})]
            for case, bad in cases.items():
                with self.subTest(fmt, case=case):
                    with self.assertRaises(Failure) as raised:
                        read_listing(bad)
                    self.assertFalse(self.world.names & set(str(raised.exception).split()))

    def edited_records(self, change):
        records = copy.deepcopy(self.world.records)
        change(records)
        return records


def libpq_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.update({k: os.environ[k] for k in ("PGHOST", "PGPORT", "PGUSER", "PGDATABASE") if k in os.environ})
    env.update(extra)
    return env


def psql(sql, **extra):
    result = subprocess.run(["psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1"], input=sql, capture_output=True,
                            text=True, env=libpq_env(**extra))
    if result.returncode:
        raise AssertionError(f"psql failed: {result.stderr.strip()}")
    return result.stdout


@unittest.skipUnless(os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1",
                     "set VELMORA_TEST_PG_MIGRATE=1 and PG* for a disposable local cluster that serves nothing else")
class Catalogue(unittest.TestCase):
    def setUp(self):
        host = os.environ.get("PGHOST", "")
        self.assertTrue(host in ("localhost", "127.0.0.1", "::1") or host.startswith("/"), "use a local database")
        for role in ("kofra_migrate", "kofra_app", "kofra_ro"):
            psql(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
                 f"THEN CREATE ROLE {role} LOGIN; END IF; END $$;")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.load()

    def load(self, make=scenario):
        """A fresh migrated schema holding the scenario's writes."""
        self.schema = "inv_" + secrets.token_hex(6)
        psql(f"CREATE SCHEMA {self.schema}")
        self.addCleanup(psql, f"DROP SCHEMA {self.schema} CASCADE")
        roles = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-v", f"schema={self.schema}",
                                "-f", str(OPS.parent / "pg" / "roles.sql")], capture_output=True, text=True,
                               env=libpq_env())
        self.assertEqual(roles.returncode, 0, roles.stderr)
        lines = [f"PGHOST={os.environ['PGHOST']}", f"PGDATABASE={os.environ['PGDATABASE']}",
                 f"PGSCHEMA={self.schema}", f"PGLOCKKEY={7_413_200_000 + secrets.randbelow(1_000_000)}"]
        if os.environ.get("PGPORT"):
            lines.append(f"PGPORT={os.environ['PGPORT']}")
        for role in ("kofra_migrate", "kofra_ro"):
            path = self.tmp / f"{role}.env"
            path.write_text("\n".join([*lines, f"PGUSER={role}"]) + "\n")
            path.chmod(0o600)
        for args in (["--to", "0001"], []):
            run = subprocess.run(["bash", str(OPS / "pg-migrate.sh"), str(self.tmp / "kofra_migrate.env"), *args],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
        self.world = make()
        self.owner_sql("\n".join(self.world.catalogue_sql()))

    def owner_sql(self, sql):
        return psql(f'SET search_path TO "{self.schema}", pg_temp;\n{sql}', PGUSER="kofra_migrate")

    def run_tool(self, lines=None, env=None, records=None, with_records=True, refused=False):
        ledger, listing = self.tmp / "ledger.jsonl", self.tmp / "records.jsonl"
        ledger.write_text("\n".join(lines or self.world.ledger_lines()) + "\n")
        listing.write_text("\n".join(records or self.world.record_lines()) + "\n")
        args = ["--records", str(listing)] if with_records else []
        result = subprocess.run([sys.executable, str(TOOL), "--pg-env", str(env or self.tmp / "kofra_ro.env"),
                                 "--ledger", str(ledger), *args], capture_output=True, text=True)
        output = result.stdout + result.stderr
        leaked = {name for name in self.world.names if name in output}
        self.assertFalse(leaked or "zq" in output, "output names a synthetic identifier")
        if not refused:
            self.assertTrue(result.stdout, f"pg_inventory gave no report: {result.stderr}")
            return result.returncode, json.loads(result.stdout)
        # Only the reader's own refusal counts, named by the program run or its parser: a stop
        # before it judged nothing.
        self.assertEqual(result.stdout, "")
        own = rf"(?m)^({re.escape(Path(TOOL).stem)}|pg_inventory\.py): "
        self.assertRegex(result.stderr, own, "not pg_inventory's own refusal")
        return result.returncode, None

    def ids(self, bucket, key):
        """The bucket id and the current and other generation ids of a key, newest first."""
        bucket_id, key = self.world.buckets[bucket][0], self.world.key(key)
        gens = self.owner_sql(f"SELECT id FROM generations WHERE bucket_id = {lit(bucket_id)} AND key = {lit(key)} "
                              "ORDER BY id DESC").split()
        return bucket_id, gens

    maxDiff = None

    def test_clean_catalogue_matches_with_exact_counts_and_bytes(self):
        code, report = self.run_tool()
        self.assertEqual((code, report["result"], report["findings"], report["settled"]), (0, "confirmed", {}, {}))
        inventory = {name: tallies["actual"] for name, tallies in report["inventory"].items()}
        for name, tallies in report["inventory"].items():
            self.assertEqual(tallies["expected"], tallies["actual"], name)
        self.assertEqual(inventory, {
            "accounts": {"count": 2, "bytes": 0},
            "access_keys": {"count": 2, "bytes": 0},
            "buckets": {"count": 3, "bytes": 0},
            "empty_buckets": {"count": 1, "bytes": 0},
            "buckets_with_wrapped_key": {"count": 3, "bytes": 0},
            "grants": {"count": 3, "bytes": 0},
            "revoked_keys": {"count": 1, "bytes": 0},
            # doc, empty (0 B), split (5+7+3), doc-copy (shared piece), beta doc, beta old
            "current_versions": {"count": 6, "bytes": 10 + 0 + 15 + 10 + 10 + 2},
            "retained_versions": {"count": 2, "bytes": 10 + 4},
            "retired_versions": {"count": 2, "bytes": 6 + 3},
            "deletion_records": {"count": 2, "bytes": 0 + 8},
            # Twelve pieces, plus doc-copy's second reference to the current doc piece.
            "placements": {"count": 13, "bytes": 10 + 10 + 0 + 15 + 10 + 4 + 10 + 6 + 8 + 3 + 2},
            "protected_pieces": {"count": 7, "bytes": 10 + 0 + 4 + 10 + 6 + 8 + 2},
            "unprotected_pieces": {"count": 5, "bytes": 10 + 15 + 3},
            "deleted_pieces": {"count": 0, "bytes": 0},
            "pieces_with_article_plan": {"count": 5, "bytes": 10 + 15 + 3},
            "pieces_with_wrapped_key": {"count": 12, "bytes": 40 + 28},
            "key_floors": {"count": 2, "bytes": 0},
            "unpublished_floors": {"count": 0, "bytes": 0},
            # Every version but the delete marker: the 47 B current, 14 B retained less the
            # marker, 9 B retired and the 8 B deleted generation.
            "generation_records": {"count": 11, "bytes": 47 + 14 + 9 + 8},
            "records_with_wrapped_keys": {"count": 11, "bytes": 78},
            "tombstone_records": {"count": 2, "bytes": 0},
            "revocation_records": {"count": 1, "bytes": 0},
            "plan_records": {"count": 5, "bytes": 10 + 15 + 3},
        })

    def test_segmented_records_match_with_exact_counts_and_bytes(self):
        self.load(segmented_scenario)
        code, report = self.run_tool()
        self.assertEqual((code, report["result"], report["findings"]), (0, "confirmed", {}))
        a, b = (obj["record"]["generation"]["size"] for obj in segmented())
        expected = {"accounts": {"count": 4, "bytes": 0}, "buckets": {"count": 5, "bytes": 0},
                    "current_versions": {"count": 8, "bytes": 47 + a + b},
                    "placements": {"count": 13 + 7 + 5, "bytes": 78 + a + b},
                    "generation_records": {"count": 13, "bytes": 78 + a + b},
                    "records_with_wrapped_keys": {"count": 13, "bytes": 78 + a + b}}
        for name, tally in expected.items():
            self.assertEqual(report["inventory"][name], {"expected": tally, "actual": tally}, name)

    def record_name(self, gid):
        return next(name for name in self.world.records if name.endswith(gid) and "/del/" not in name)

    def test_detects_each_recovery_record_fault(self):
        """The catalogue matches the ledger in every case; only the recovery evidence is wrong."""
        alpha, beta = self.world.handles["alpha"], self.world.handles["beta"]
        _, (doc_v2, doc_v1) = self.ids(alpha, "doc")
        _, (split,) = self.ids(alpha, "split")
        _, (beta_doc,) = self.ids(beta, "doc")
        _, (_, old_v1) = self.ids(beta, "old")
        clean = self.world.records

        def edited(change):
            records = copy.deepcopy(clean)
            change(records)
            return records

        def stale(records):
            record = records[self.record_name(split)]
            record["generation"]["size"] = 12
            record["extents"].pop()

        def uncovered(records):
            records[self.record_name(old_v1)]["extents"][0]["wrapped_file_key"] = b64(b"")

        def unpublished(at, source=beta_doc, *, rename_only=False):
            def change(records):
                extra = copy.deepcopy(records[self.record_name(source)])
                gid = f"g_{at:013x}{'0' * 16}"
                if not rename_only:
                    extra["generation"]["id"] = gid
                records[self.record_name(source).replace(source, gid)] = extra
            return change

        def tombstone_lost(records):
            del records[next(n for n, r in records.items() if "/del/" in n and r["key"] == self.world.key("tmp"))]

        def plan_lost(records):
            del records[next(n for n in records if "/art/" in n)]

        def revocation_lost(records):
            del records[next(n for n in records if n.startswith("m/rk/"))]

        def revocation_of_another_key(records):
            records[next(n for n in records if n.startswith("m/rk/"))]["access_key_id"] = "AKother"

        def plan_of_another_account(records):
            # The first account's first plan (the retained doc's piece), under the second account's records.
            name = next(n for n in records if n.startswith("m/art/"))
            records[name.replace("m/", list(self.world.roots.values())[1], 1)] = records.pop(name)

        cases = {
            "record missing": (
                edited(lambda r: r.pop(self.record_name(beta_doc))),
                {"wrong": {"recovery_missing.generation": {"count": 1, "bytes": 10}}},
                {"count": 10, "bytes": 68}),
            "record stale": (
                edited(stale),
                {"wrong": {"recovery_stale": {"count": 1, "bytes": 15, "fields": {"extents": 1, "size": 1}}}},
                {"count": 11, "bytes": 75}),
            "record names another version": (
                edited(lambda r: r.__setitem__(self.record_name(doc_v2), copy.deepcopy(r[self.record_name(doc_v1)]))),
                {"wrong": {"recovery_wrong_version": {"count": 1, "bytes": 10}}},
                {"count": 11, "bytes": 78}),
            "record lacks key coverage": (
                edited(uncovered),
                {"wrong": {"recovery_key_uncovered": {"count": 1, "bytes": 3},
                           "recovery_wrong_content": {"count": 1, "bytes": 3, "fields": {"wrapped_file_key": 1}}}},
                {"count": 11, "bytes": 78}),
            # Nothing the snapshot holds explains it: pending, lost, or stored after the snapshot.
            "record without a catalogue version": (
                edited(unpublished(T0 + 30 * DAY)),
                {"unknown": {"unpublished_record": {"count": 1, "bytes": 10, "evidence": {"no_trace": 1}}}},
                {"count": 12, "bytes": 88}),
            "tombstone missing": (
                edited(tombstone_lost),
                {"wrong": {"recovery_missing.tombstone": {"count": 1, "bytes": 8}}},
                {"count": 11, "bytes": 78}),
            "posted plan's record missing": (
                edited(plan_lost), {"wrong": {"recovery_missing.plan": {"count": 1, "bytes": 10}}},
                {"count": 11, "bytes": 78}),
            # A restore from an older export would bring the key back.
            "revocation record missing": (
                edited(revocation_lost), {"wrong": {"recovery_missing.revocation": {"count": 1, "bytes": 0}}},
                {"count": 11, "bytes": 78}),
            "revocation record names another key": (
                edited(revocation_of_another_key), {"wrong": {"recovery_wrong_revocation": {"count": 1, "bytes": 0}}},
                {"count": 11, "bytes": 78}),
            "plan record in another account's records": (
                edited(plan_of_another_account), {"wrong": {"recovery_wrong_plan": {"count": 1, "bytes": 10}}},
                {"count": 11, "bytes": 78}),
        }
        for case, (records, expected, generation_records) in cases.items():
            with self.subTest(case):
                code, report = self.run_tool(records=self.world.record_lines(records))
                self.assertEqual((code, report["result"]), {"wrong": (3, "wrong"), "unknown": (2, "unknown")}[
                    next(iter(expected))])
                self.assertEqual(report["findings"], expected)
                self.assertEqual(report["inventory"]["generation_records"],
                                 {"expected": {"count": 11, "bytes": 78}, "actual": generation_records})
        # Only a matching retry can be settled under a newer unversioned write.
        for source in (beta_doc, doc_v1):
            with self.subTest("older retry names another generation", versioned=source == doc_v1):
                records = edited(unpublished(T0 - 30 * DAY, source, rename_only=True))
                code, report = self.run_tool(records=self.world.record_lines(records))
                self.assertEqual((code, report["result"], report["findings"], report["settled"]),
                                 (3, "wrong", {"wrong": {"recovery_wrong_version": {"count": 1, "bytes": 10}}}, {}))
        code, report = self.run_tool(records=self.world.record_lines(edited(unpublished(T0 - 30 * DAY))))
        self.assertEqual((code, report["result"], report["settled"]),
                         (0, "confirmed", {"records_under_a_newer_version": {"count": 1, "bytes": 10}}))
        # With versioning a replay lists it below the newer version: a refused PUT whose record stayed.
        code, report = self.run_tool(records=self.world.record_lines(edited(unpublished(T0 - 30 * DAY, doc_v1))))
        self.assertEqual((code, report["result"], report["findings"], report["settled"]),
                         (2, "unknown", {"unknown": {"unpublished_record": {"count": 1, "bytes": 10,
                                                                             "evidence": {"no_trace": 1}}}}, {}))

    def faults(self):
        """Each fault of the catalogue in the current load, with the findings it must produce."""
        alpha, beta, revoked = (self.world.handles[k] for k in ("alpha", "beta", "revoked"))
        alpha_id, (doc_v2, doc_v1) = self.ids(alpha, "doc")
        beta_id, (_, old_v1) = self.ids(beta, "old")
        _, (split,) = self.ids(alpha, "split")
        _, (beta_doc,) = self.ids(beta, "doc")
        faults = {
            "retained version lost": (
                f"DELETE FROM generation_extents WHERE generation_id = {lit(doc_v1)};"
                f"DELETE FROM articles WHERE extent_id IN (SELECT id FROM extents WHERE generation_id = {lit(doc_v1)});"
                f"DELETE FROM extents WHERE generation_id = {lit(doc_v1)};"
                f"DELETE FROM generations WHERE id = {lit(doc_v1)};",
                {"wrong": {"missing_from_catalogue.version": {"count": 1, "bytes": 10},
                           "missing_from_catalogue.placement": {"count": 1, "bytes": 10},
                           "missing_from_catalogue.piece": {"count": 1, "bytes": 10}},
                 # Its plan record stays, and no piece in the snapshot says what it is worth. Its
                 # generation record stays too: a replay lists it again below the current version.
                 "unknown": {"plan_unconfirmed": {"count": 1, "bytes": 0, "bytes_unknown": 1,
                                                  "evidence": {"no_plan": 1}},
                             "unpublished_record": {"count": 1, "bytes": 10, "evidence": {"no_trace": 1}}}}),
            "versions swapped, totals equal": (
                f"UPDATE objects SET generation_id = {lit(doc_v1)} WHERE generation_id = {lit(doc_v2)};",
                {"wrong": {"changed.version": {"count": 2, "expected_bytes": 20, "actual_bytes": 20,
                                               "fields": {"current": 2}}}}),
            "orphaned piece": (
                f"INSERT INTO extents (id, bucket_id, state, plain_size, cipher_size, media_header, wrapped_file_key, "
                f"plain_md5, plain_sha256, cipher_sha256, safety_state, created_at) VALUES ('x_orphan', "
                f"{lit(beta_id)}, 'committed', 9, 73, {lit(bytes(48))}, {lit(bytes(73))}, {lit(bytes(16))}, "
                f"{lit(bytes(32))}, {lit(bytes(32))}, 'held', {T0});",
                {"wrong": {"orphaned_piece.catalogue": {"count": 1, "bytes": 9}},
                 "unknown": {"missing_from_ledger.piece": {"count": 1, "bytes": 9}}}),
            "piece placed twice": (
                f"INSERT INTO generation_extents SELECT generation_id, 3, extent_id, 15 FROM generation_extents "
                f"WHERE generation_id = {lit(split)} AND seq = 0;",
                {"wrong": {"duplicate_placement.catalogue": {"count": 1, "bytes": 5},
                           "placement_mismatch.catalogue": {"count": 1, "bytes": 15},
                           "recovery_stale": {"count": 1, "bytes": 15, "fields": {"extents": 1}}},
                 "unknown": {"missing_from_ledger.placement": {"count": 1, "bytes": 5}}}),
            "split file loses a piece": (
                f"DELETE FROM generation_extents WHERE generation_id = {lit(split)} AND seq = 1;",
                {"wrong": {"missing_from_catalogue.placement": {"count": 1, "bytes": 7},
                           "placement_mismatch.catalogue": {"count": 1, "bytes": 15},
                           "orphaned_piece.catalogue": {"count": 1, "bytes": 7},
                           "recovery_stale": {"count": 1, "bytes": 15, "fields": {"extents": 1}}}}),
            "floor lowered": (
                f"UPDATE key_floors SET floor_id = 'g_0000000000000' || repeat('f', 16) "
                f"WHERE bucket_id = {lit(beta_id)};",
                {"wrong": {"stale_cutoff.floor": {"count": 1, "bytes": 0},
                           "changed.floor": {"count": 1, "expected_bytes": 0, "actual_bytes": 0,
                                             "fields": {"floor": 1}},
                           "recovery_missing.tombstone": {"count": 1, "bytes": 8}},
                 # The tombstone now sits above the floor: stored after the snapshot, or the floor is lost.
                 "unknown": {"tombstone_unconfirmed": {"count": 1, "bytes": 0, "evidence": {"above_floor": 1}}}}),
            "wrapped keys missing": (
                f"UPDATE buckets SET bdk_wrapped = '\\x01' WHERE id = {lit(alpha_id)};"
                f"UPDATE extents SET wrapped_file_key = NULL WHERE generation_id = {lit(old_v1)};",
                {"wrong": {"missing_wrapped_key.catalogue": {"count": 2, "bytes": 3},
                           # The records still hold the keys the catalogue lost.
                           "recovery_wrong_content": {"count": 1, "bytes": 3, "fields": {"wrapped_file_key": 1}},
                           "recovery_wrong_bucket": {"count": 6, "bytes": 49, "fields": {"key": 6}},
                           "changed.bucket": {"count": 1, "expected_bytes": 0, "actual_bytes": 0,
                                              "fields": {"wrapped_key": 1}},
                           "changed.piece": {"count": 1, "expected_bytes": 3, "actual_bytes": 3,
                                             "fields": {"wrapped_key": 1}}}}),
            "same file, other account's piece": (
                f"UPDATE generation_extents SET extent_id = (SELECT extent_id FROM generation_extents "
                f"WHERE generation_id = {lit(doc_v2)}) WHERE generation_id = {lit(beta_doc)};",
                {"wrong": {"changed.placement": {"count": 1, "expected_bytes": 10, "actual_bytes": 10,
                                                 "fields": {"piece": 1}},
                           "foreign_placement.catalogue": {"count": 1, "bytes": 10},
                           "orphaned_piece.catalogue": {"count": 1, "bytes": 10},
                           "recovery_stale": {"count": 1, "bytes": 10, "fields": {"extents": 1}}}}),
            # The batch that publishes a write deletes its intents.
            "write intents outlive their publication": (
                insert("write_intents", extent_id="x_left", write_id="w_" + "0" * 32,
                       tenant_id=self.world.buckets[beta][1], generation_id=beta_doc, state="open", created_at=T0),
                {"wrong": {"open_write_published": {"count": 1, "bytes": 0, "bytes_unknown": 1}}}),
            "revoked access restored": (
                f"INSERT INTO access_keys VALUES ({lit(revoked)}, 'p', {lit(wrap(40))}, 1, 'active', {T0});"
                f"INSERT INTO grants VALUES ({lit(revoked)}, {lit(alpha_id)}, 'rw');",
                {"wrong": {"revoked_access_restored.catalogue": {"count": 1, "bytes": 0},
                           "revoked_key_present.catalogue": {"count": 1, "bytes": 0}},
                 "unknown": {"missing_from_ledger.grant": {"count": 1, "bytes": 0},
                             "missing_from_ledger.key": {"count": 1, "bytes": 0}}}),
        }
        return faults

    def test_detects_each_catalogue_fault(self):
        for case in self.faults():
            with self.subTest(case):
                self.load()
                sql, expected = self.faults()[case]
                self.owner_sql(sql)
                code, report = self.run_tool()
                self.assertEqual((code, report["result"]), (3, "wrong"))
                self.assertEqual(report["findings"], expected)

    def test_a_confirmed_write_the_snapshot_lacks_is_wrong(self):
        # Confirmed before the ledger was cut, so committed before the snapshot: lost, whatever the clocks say.
        self.world.put(self.world.handles["beta"], "late", [11])
        code, report = self.run_tool()
        self.assertEqual((code, report["result"]), (3, "wrong"))
        self.assertEqual(report["findings"]["wrong"]["missing_from_catalogue.version"], {"count": 1, "bytes": 11})
        # Its record is listed, and nothing in the snapshot shows its commit.
        self.assertEqual(report["findings"]["unknown"]["unpublished_record"],
                         {"count": 1, "bytes": 11, "evidence": {"no_trace": 1}})
        self.assertEqual(report["inventory"]["current_versions"]["expected"]["count"],
                         report["inventory"]["current_versions"]["actual"]["count"] + 1)

    def test_fails_closed_on_unreadable_catalogue_or_truncated_ledger(self):
        lines = self.world.ledger_lines()
        self.assertEqual(self.run_tool(lines[:-1], refused=True), (1, None))
        missing = self.tmp / "missing.env"
        missing.write_text((self.tmp / "kofra_ro.env").read_text().replace(self.schema, "inv_absent"))
        missing.chmod(0o600)
        self.assertEqual(self.run_tool(env=missing, refused=True), (1, None))

    def engine(self):
        """The built engine itself, without the launcher that would hide a refusal behind Python."""
        engine = native_inventory.find_engine()
        if engine is None:
            self.skipTest("velmora-inventory is not built")
        return engine

    def both(self, lines=None, records=None, offsite=None):
        """Python's run, after the engine by itself gave the same exit and report."""
        inputs = dict(ledger=lines or self.world.ledger_lines(), records=records or self.world.record_lines())
        if offsite:
            inputs["offsite"] = offsite
        args = ["--pg-env", str(self.tmp / "kofra_ro.env")]
        for name, rows in inputs.items():
            path = self.tmp / f"{name}.jsonl"
            path.write_text("\n".join(rows) + "\n")
            args += [f"--{name}", str(path)]
        python, native = (subprocess.run([*command, *args], capture_output=True, text=True, check=False, env={
            **os.environ, "VELMORA_INVENTORY_ENGINE": "python"}) for command in ([sys.executable, str(TOOL)], [self.engine()]))
        self.assertEqual((native.returncode, native.stdout), (python.returncode, python.stdout), native.stderr)
        return python

    def test_the_native_engine_agrees_with_python(self):
        self.assertEqual(self.both().returncode, 0)
        self.assertEqual(self.both(lines=self.world.ledger_lines()[:-1]).returncode, 1)
        rows = [json.loads(line) for line in self.world.ledger_lines()]
        one, two = [r for r in rows if r.get("kind") == "version" and r["attrs"]["current"] and r["attrs"]["size"] == 10][:2]
        one["id"][3], two["id"][3] = two["id"][3], one["id"][3]
        self.assertEqual(self.both(lines=[json.dumps(r) for r in rows]).returncode, 3)
        # A record that names one piece twice: Python compares the content of the last.
        rows = [json.loads(line) for line in self.world.record_lines()]
        split = next(r["record"]["extents"] for r in rows if len(r.get("record", {}).get("extents") or ()) == 3)
        split[0]["id"] = split[1]["id"]
        self.assertEqual(self.both(records=[json.dumps(r) for r in rows]).returncode, 3)
        # A row that names nothing: the closing counts differ, so nothing is compared.
        psql(f'SET session_replication_role = replica; DELETE FROM "{self.schema}".access_keys;')
        self.assertEqual(self.both().returncode, 1)

    def test_the_engine_reads_every_key_wrap_as_python_does(self):
        """Each start of a stored key before a wrap of each length at a limit, under each kind of key.

        The ledger says of each key what Python reads, so one other reading of the engine is a changed key."""
        self.engine()
        starts = (b"", PATH_LIMITS, b'\x02{"\0', PATH_LIMITS[:-1], PATH_LIMITS + b"\0", PATH_LIMITS * 2, b"\x02{\0",
                  b'\x02["b"]\0', b'\x03{"b"}\0', b'\x01{"b"}\0', b"\x02")
        # Zero bytes after the first: only the first one ends the limits.
        wraps = [b"\x01\0".ljust(size, b"\x05")[:size] for size in (0, 1, 41, 42, 80, 81, 82, 1065, 1066)]

        def every_key():
            w = scenario()
            for start, stored, prefix in itertools.product(starts, wraps, ("AKVL", "AIVL", "APVL", "ASVL", "AKID")):
                w.access_key(next(iter(w.roots)), prefix=prefix, wrapped=start + stored)
            return w

        self.load(every_key)
        read = {tuple(ident): attrs for ident, attrs in pg_inventory.read_catalogue(self.tmp / "kofra_ro.env")["key"]}
        keys = {ident: attrs for (kind, ident), attrs in self.world.facts.items() if kind == "key"}
        for ident, attrs in keys.items():
            attrs["wrapped_secret"] = read[ident]["wrapped_secret"]
        whole = sum(attrs["wrapped_secret"] for attrs in keys.values())
        self.assertEqual((whole, len(keys)), (40, 497))
        self.assertEqual(json.loads(self.both().stdout)["findings"], {"wrong": {
            f"missing_wrapped_key.{side}": {"count": len(keys) - whole, "bytes": 0} for side in ("catalogue", "ledger")}})

    def test_the_engine_reads_a_held_tombstone_as_python_does(self):
        """It deletes nothing wherever it is listed, and its two fields come with version 2 alone."""
        self.engine()
        w = self.world
        own = next(n for n, r in w.records.items() if "/del/" in n and r["key"] == w.key("tmp"))
        first, root = w.records[own], own.rpartition("/")[0]
        tid = w.generation_id(first["deleted_at"])
        held = {**first, "v": 2, "generation": w.generation_id(1), "void": False}
        refused, new = {**held, "id": tid}, f"{root}/{tid}"
        for case, code, name, record in (
                ("of a refused delete", 0, new, refused),
                ("void", 0, new, {**refused, "void": True}),
                ("in another order of fields", 0, new, dict(reversed(refused.items()))),
                ("of a bucket the snapshot lacks", 0, new, {**refused, "bucket_id": w.name("b_")}),
                ("where the delete was made", 3, own, held),
                ("void where the delete was made", 3, own, {**held, "void": True}),
                ("under another id", 3, new, held),
                ("in the directory that names no account", 0, f"m/del/{tid}", refused),
                ("in another account's directory", 3, new, {**refused, "bucket_id": w.buckets[w.handles["alpha"]][0]}),
                ("of version 1", 1, new, {**refused, "v": 1}),
                ("of version 3", 1, new, {**refused, "v": 3}),
                ("of version 2.0", 1, new, {**refused, "v": 2.0}),
                ("without its fields", 1, new, {**first, "id": tid, "v": 2}),
                ("of the generation of zeros", 0, new, {**refused, "generation": "g_" + "0" * 29}),
                *((f"of generation {bad!r}", 1, new, {**refused, "generation": bad, "void": void}) for void in (False, True)
                  for bad in ("", "0" * 31, "g_" + "0" * 28, "g_" + "0" * 30, "g_" + "0" * 29 + "\n", "g_" + "A" * 29,
                              "g_" + "0" * 27 + "\u00e9", "x_" + "0" * 29)),
                *((f"without {field}", 1, new, {k: v for k, v in refused.items() if k != field}) for field in refused)):
            with self.subTest(case):
                records = {**w.records, name: record}
                run = self.both(records=w.record_lines(records), offsite=w.offsite_lines([*records, *w.segments]))
                self.assertEqual(run.returncode, code, run.stdout)

        def racing(held):
            # A delete over an open write: the floor it raised still waits for its record.
            def make():
                w = scenario()
                alpha = w.handles["alpha"]
                w.attempt(alpha, "racing", 4)
                tid = w.delete_attempt(alpha, "racing")
                w.tombstone(alpha, w.key("racing"), tid, w.now, held=held)
                return w
            return make

        for held in (None, False, True):
            with self.subTest("an unpublished floor", held=held):
                self.load(racing(held))
                findings = json.loads(self.both().stdout)["findings"]["unknown"]
                self.assertEqual("floor_without_record" in findings, held is not None)

    def with_every_record_form(self):
        """The scenario with a packed plan, a format-2 head, a held tombstone and a key with path limits too.
        The snapshot still confirms it."""
        alpha, key = self.world.handles["alpha"], next(ident[0] for kind, ident in self.world.facts if kind == "key")
        self.owner_sql(f"UPDATE access_keys SET secret_wrapped = {lit(PATH_LIMITS + wrap(40))} "
                       f"WHERE access_key_id = {lit(key)};")
        self.world.tombstone(alpha, self.world.key("doc"), self.world.generation_id(T0), T0, held=False)
        plan = next(name for name in self.world.records if "art/" in name)
        self.packed = plan.rpartition("/")[2]
        packed, parity = b"\x01" + bytes(24) + bytes.fromhex(self.world.plans[self.packed]["check"]), b"parity"
        self.world.records[plan].update(packed=b64(packed), parity=b64(parity))
        self.owner_sql(f"UPDATE extents SET plan = {lit(packed)}, parity = {lit(parity)}, article_count = 1, "
                       f"posted_at = {T0} WHERE id = {lit(self.packed)};")
        name, record = next((n, r) for n, r in self.world.records.items() if len(r.get("extents") or ()) == 3)
        entries, offset = [], 0
        for index, extents in enumerate((record["extents"][:2], record["extents"][2:])):
            sealed, size = secrets.token_bytes(40), sum(e["plain_size"] for e in extents)
            entries.append(dict(seq=extents[0]["seq"], count=len(extents), plain_offset=offset, plain_size=size,
                                sha256=b64(hashlib.sha256(sealed).digest())))
            offset += size
            self.world.segments[f"m/seg/s_1/{index:05}"] = dict(
                sealed=b64(sealed), record=dict(v=2, set="s_1", index=index, extents=extents))
        self.world.records[name] = dict(v=2, bucket=record["bucket"], generation=record["generation"], set="s_1",
                                        segments=entries)

    def test_every_integer_the_engine_reads_at_its_limits(self):
        """Each integer column of the engine's own queries, in one row, at and past the range of safe_int.

        Python alone, the launcher and the engine by itself read the same rows. The engine runs twice:
        a listing past 512 KiB and an extents table past 2 MiB make it read over several connections."""
        engine, limit = self.engine(), 2**53 - 1
        self.with_every_record_form()
        source = (OPS.parents[2] / "crates/velmora-inventory/src/pg.rs").read_text()
        columns = []
        for query in re.findall(r'const Q_\w+: &str =\s*"(.*?)";', source, re.DOTALL):
            table = re.search(r"\bFROM (\w+)", query).group(1)
            columns += [(table, name) for name in re.findall(
                r"(\w+)(?:::bigint|(?: <> 0| = 1| IS NOT NULL)\)::boolean)", query)]
        self.assertGreaterEqual(set(columns), {("generations", "retired_at"), ("extents", "article_count"),
                                               ("articles", "idx"), ("buckets", "disposable")})
        # A row where the column counts: a wrong retired_at here is the only fault, and changes no finding.
        rows = {"extents": f"id = {lit(self.packed)}", "articles": f"extent_id = {lit(self.packed)}",
                "mgmt_keys": "revoked_at_ms IS NOT NULL", "generations": "retired_at IS NOT NULL AND deleted_by IS NULL"}
        admin = f'SET search_path TO "{self.schema}"; SET session_replication_role = replica;\n'
        psql(admin + "ALTER TABLE extents SET (autovacuum_enabled = off); DO $$ BEGIN FOR i IN 1..600 LOOP "
             "UPDATE extents SET key_mode = key_mode; UPDATE articles SET idx = idx; END LOOP; END $$;")
        self.assertGreater(int(self.owner_sql("SELECT pg_relation_size('extents') / 8192")), 256)
        ledger, small, large = (self.tmp / name for name in ("ledger.jsonl", "records.jsonl", "large.jsonl"))
        ledger.write_text("\n".join(self.world.ledger_lines()) + "\n")
        small.write_text("\n".join(self.world.record_lines()) + "\n")
        large.write_text(small.read_text() + " " * 2**19 + "\n")

        def runs():
            """(exit, stdout, stderr) of Python, the launcher and the engine over one and several connections."""
            tool, args = [sys.executable, str(TOOL)], ["--pg-env", str(self.tmp / "kofra_ro.env"), "--ledger", str(ledger)]
            started = [subprocess.Popen(
                [*command, *args, "--records", str(listing)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env={**os.environ, "VELMORA_INVENTORY_BIN": engine, "VELMORA_INVENTORY_ENGINE": chosen})
                for command, listing, chosen in ((tool, small, "python"), (tool, small, ""), ([engine], small, ""),
                                                 ([engine], large, ""))]
            out = [run.communicate() for run in started]
            return [(run.returncode, *text) for run, text in zip(started, out)]

        def check():
            python, launcher, *alone = runs()
            self.assertEqual(launcher, python)
            for native in alone:
                self.assertEqual(native[:2], python[:2], native[2])
            return python[0]

        self.assertEqual(check(), 0)
        for table, column in columns:
            at, before = psql(f"{admin}SELECT ctid, {column} FROM {table} WHERE {rows.get(table, 'true')} "
                              "LIMIT 1;").strip().split("|")
            for value in (limit, -limit, limit + 1, -limit - 1, 2**63 - 1, -2**63, before or "NULL"):
                at = psql(f"{admin}UPDATE {table} SET {column} = {value} WHERE ctid = '{at}' RETURNING ctid;").strip()
                if value == (before or "NULL"):
                    break
                with self.subTest(f"{table}.{column}", value=value):
                    if abs(value) > limit and (table, column) in PYTHON_TAKES_ANY:
                        python, launcher, *alone = runs()
                        self.assertEqual(launcher, python)
                        self.assertEqual([native[0] for native in alone], [1, 1])
                    else:
                        check()
        self.assertEqual(check(), 0)

    def test_the_engine_refuses_every_file_python_refuses(self):
        """Each field of each kind of row gone, given twice or holding another value, and each odd white space.

        The engine by itself either gives Python's exit and report or refuses, and then Python decides."""
        engine = self.engine()
        self.with_every_record_form()
        env, tmp = self.tmp / "kofra_ro.env", self.tmp / "files"
        tmp.mkdir()
        files = {"ledger": self.world.ledger_lines(), "records": self.world.record_lines(),
                 "offsite": self.world.offsite_lines([*self.world.records, *self.world.segments])}
        odd = (None, True, 0, -1, 2, 1.0, "", "x", 1 << 8, 1 << 32, 2**53 - 1, 2**53, -2**53, 10**400, [], {})

        def paths(value, path=()):
            for key in value if isinstance(value, dict) else range(min(len(value), 2)) if isinstance(value, list) else ():
                yield (*path, key)
                yield from paths(value[key], (*path, key))

        def changed(line):
            row = json.loads(line)
            for path in paths(row):
                for value in odd:
                    copied = copy.deepcopy(row)
                    functools.reduce(lambda v, k: v[k], path[:-1], copied)[path[-1]] = value
                    yield json.dumps(copied)
                copied = copy.deepcopy(row)
                holder = functools.reduce(lambda v, k: v[k], path[:-1], copied)
                value = json.dumps(holder.pop(path[-1]))
                yield json.dumps(copied)
                if isinstance(path[-1], str):
                    holder["@"] = 0
                    yield json.dumps(copied)
                    yield json.dumps(copied).replace('"@": 0', f'{json.dumps(path[-1])}: {value}, ' * 2 + '"at": 0')
                    yield json.dumps(copied).replace('"@": 0', ", ".join([f'{json.dumps(path[-1])}: {value}'] * 2))
            for space in "\r\x0b\x0c\x1c\x85\xa0\u2028\u3000\ufeff\0":
                yield from (space + line, line + space, line + "\n" + space, line.replace(": ", ":" + space, 1))

        cases, kinds = [], set()
        for name, lines in files.items():
            for at, line in enumerate(lines):
                row = json.loads(line)
                record = row.get("record", {})
                kind = (name, row.get("kind"), *sorted(row), *sorted(record), bool(record.get("extents")))
                if kind not in kinds:
                    kinds.add(kind)
                    cases += [(name, at, text) for text in changed(line)]
        # Two that take more than one value: a head whose piece counts pass u32, and sizes whose sum passes i64.
        at, head = next((i, json.loads(x)) for i, x in enumerate(files["records"]) if '"segments"' in x)
        first, second = head["record"]["segments"]
        first["count"] = second["seq"] = 2**32 - 1
        cases.append(("records", at, json.dumps(head)))
        records, segments = dict(self.world.records), copy.deepcopy(self.world.segments)
        segment = segments["m/seg/s_1/00000"]["record"]
        segment["extents"] = [{**segment["extents"][0], "plain_size": 2**53 - 1}] * 1025
        del records[head["name"]]
        cases.append(("records", slice(None), "\n".join(self.world.record_lines(records, segments=segments))))

        def args(folder):
            return ["--pg-env", str(env), *(x for name in files for x in (f"--{name}", str(folder / name)))]

        def native(number):
            name, at, text = cases[number]
            folder = tmp / str(number)
            folder.mkdir()
            for other, lines in files.items():
                if other == name:
                    lines = list(lines)
                    lines[at] = [text] if isinstance(at, slice) else text
                (folder / other).write_text("\n".join(lines) + "\n", newline="")
            run = subprocess.run([engine, *args(folder)], capture_output=True, text=True, check=False)
            return run.returncode, run.stdout

        facts = pg_inventory.read_catalogue(env)

        def python(folder):
            out = io.StringIO()
            with (unittest.mock.patch.object(sys, "argv", ["pg_inventory", *args(folder)]),
                  unittest.mock.patch.object(pg_inventory, "read_catalogue", lambda _: facts),
                  contextlib.redirect_stdout(out)):
                try:
                    return pg_inventory.main(), out.getvalue()
                except Exception:  # As diagnostic_main: exit 1, and no report.
                    return 1, ""

        refused, other = 0, []
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            for number, got in enumerate(pool.map(native, range(len(cases)))):
                want = python(tmp / str(number))
                shutil.rmtree(tmp / str(number))
                refused += want[0] == 1
                if got not in (want, (1, "")):
                    other.append((f"engine {got[0]}, Python {want[0]}", cases[number]))
        self.assertGreater(refused, len(cases) // 2)
        self.assertEqual(other[:9], [], f"{len(other)} of {len(cases)}")

    def test_the_engine_refuses_a_connection_file_psql_refuses(self):
        engine = self.engine()
        self.run_tool()  # Writes the inputs.
        args = ["--ledger", str(self.tmp / "ledger.jsonl"), "--records", str(self.tmp / "records.jsonl")]
        for code, changes in ((0, {}), (0, {"PGSSLMODE": "prefer"}), (1, {"PGSSLMODE": "none"}), (1, {"PGSSLMODE": ""}),
                              (1, {"PGSSLMODE": "prefer", "PGSSLROOTCERT": "system"}), (1, {"PGPORT": "0"}),
                              (1, {"PGCONNECT_TIMEOUT": "2s"})):
            with self.subTest(changes):
                env = str(self.connection("changed.env", **changes))
                for command, chosen in (([sys.executable, str(TOOL)], "python"), ([engine], "")):
                    run = subprocess.run([*command, "--pg-env", env, *args], capture_output=True, text=True, check=False,
                                         env={**os.environ, "VELMORA_INVENTORY_ENGINE": chosen})
                    self.assertEqual(run.returncode, code, run.stderr)

    def connection(self, name, **changes):
        """The kofra_ro connection file with other values."""
        rows = dict(line.split("=", 1) for line in (self.tmp / "kofra_ro.env").read_text().splitlines())
        path = self.tmp / name
        path.write_text("".join(f"{k}={v}\n" for k, v in {**rows, **changes}.items()))
        path.chmod(0o600)
        return path

    def test_a_silent_server_costs_little_more_than_psql_s_own_wait(self):
        if native_inventory.find_engine() is None:
            self.skipTest("velmora-inventory is not built")
        tcp, unix = socket.create_server(("127.0.0.1", 0)), socket.socket(socket.AF_UNIX)
        self.addCleanup(tcp.close)
        self.addCleanup(unix.close)
        port = str(tcp.getsockname()[1])
        unix.bind(str(self.tmp / f".s.PGSQL.{port}"))
        unix.listen()  # The kernel accepts for both listeners; nobody ever answers.
        for name, changes in {"tcp": {"PGHOST": "127.0.0.1"}, "unix": {"PGHOST": str(self.tmp)},
                              "tls": {"PGHOST": "127.0.0.1", "PGSSLMODE": "verify-full", "PGSSLROOTCERT": "/none"}}.items():
            with self.subTest(name):
                env = self.connection(f"{name}.env", PGPORT=port, PGCONNECT_TIMEOUT="2", **changes)
                runs, took = [], []
                for engine in ("python", ""):
                    with unittest.mock.patch.dict(os.environ, VELMORA_INVENTORY_ENGINE=engine):
                        start = time.monotonic()
                        runs.append(self.run_tool(env=env, refused=True))
                        took.append(time.monotonic() - start)
                self.assertEqual(runs, [(1, None)] * 2)
                self.assertLess(took[1] - took[0], 1.8, took)

    def test_a_long_query_is_not_cut_by_the_login_limit(self):
        engine = native_inventory.find_engine()
        if engine is None:
            self.skipTest("velmora-inventory is not built")
        self.run_tool()  # Writes the inputs.
        env = self.connection("short.env", PGCONNECT_TIMEOUT="1")
        holder = subprocess.Popen(["psql", "-X", "-qAt"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  env=libpq_env(PGUSER="kofra_migrate"))
        self.addCleanup(holder.communicate)
        holder.stdin.write(f'BEGIN; LOCK TABLE "{self.schema}".extents; SELECT 1;\nSELECT pg_sleep(2.5); COMMIT;\n')
        holder.stdin.flush()
        self.assertEqual(holder.stdout.readline(), "1\n")
        start = time.monotonic()
        run = subprocess.run([engine, "--pg-env", str(env), "--ledger", str(self.tmp / "ledger.jsonl"),
                              "--records", str(self.tmp / "records.jsonl")], capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertGreater(time.monotonic() - start, 2)

    def test_without_complete_recovery_evidence_nothing_is_compared(self):
        """No listing, a cut listing, an old one or a head it cannot verify: unknown, never a match."""
        records = self.world.record_lines()
        n = next(i for i, line in enumerate(records[1:], 1) if record_kind(json.loads(line)["name"]) == "generation")
        head = json.loads(records[n])
        head["record"] = {**head["record"], "v": 2, "set": "s", "segments": []}
        del head["record"]["extents"]
        self.assertEqual(self.run_tool(with_records=False, refused=True), (2, None))
        self.assertEqual(self.run_tool(records=records[:-1], refused=True), (1, None))
        self.assertEqual(self.run_tool(records=records[:n] + records[n + 1:], refused=True), (1, None))
        self.assertEqual(self.run_tool(records=self.world.record_lines(cutoff=T0), refused=True), (1, None))
        self.assertEqual(self.run_tool(records=[*records[:n], json.dumps(head), *records[n + 1:]], refused=True),
                         (1, None))
        # A listing of the first format counts no plans or revocations: it cannot vouch for them.
        old = json.loads(records[0])
        old["format"] = "velmora-recovery-listing/1"
        self.assertEqual(self.run_tool(records=[json.dumps(old), *records[1:]], refused=True), (1, None))



OFFSETS = (-30 * DAY, -DAY, -1, 0, 1, DAY, 30 * DAY)


def base():
    """One account: a plain and a versioned bucket, a granted key and one released object."""
    w = World()
    a = w.account()
    plain, alpha = w.bucket(a), w.bucket(a, "Enabled")
    key = w.access_key(a)
    w.grant(key, plain, "rw")
    w.put(plain, "kept", [5], released=True)
    w.handles = dict(account=a, plain=plain, alpha=alpha, key=key, piece=next(iter(w.plans)))
    return w


# Each pair: two histories that differ only after the snapshot (T), given the
# clock offset of the disputed write. Both must leave the same evidence.

def save(commits_later):
    def history(w, offset):
        plain = w.handles["plain"]
        gid = w.attempt(plain, "doc", 7, offset)
        w.cut()
        if commits_later:
            w.commit(plain, w.key("doc"), gid)
    return history


def delete(commits_later):
    def history(w, offset):
        plain = w.handles["plain"]
        w.put(plain, "doc", [7])
        tid = w.delete_attempt(plain, "doc", offset)
        w.cut()
        if commits_later:
            w.apply_delete(plain, w.key("doc"), int(tid[2:15], 16), tid)
    return history


def revoke_present(after):
    def history(w, offset):
        key = w.handles["key"]
        if not after:
            # The record is stored and the delete batch fails.
            w.revocation_record(key, w.tick() + offset)
        w.cut()
        if after:
            w.revoke(key, offset)
    return history


def revoke_absent(after):
    def history(w, offset):
        a, plain = w.handles["account"], w.handles["plain"]
        if after:
            w.cut()
        # A key from before the management plane: no mgmt_keys row ever records its revocation.
        legacy = w.access_key(a, managed=False)
        w.grant(legacy, plain, "ro")
        w.revoke(legacy, offset, managed=False)
        if not after:
            w.cut()
    return history


# In the pairs below the two histories differ only in events no input records,
# so one builder writes both.

def offsite_only(w, offset):
    """Refused: a newer write published first and the record was removed. Lost: its
    write failed, the newer one published, and the safety copy lost the record."""
    plain, owner = w.handles["plain"], w.handles["account"]
    gid = w.attempt(plain, "doc", 7, offset)
    w.offsite = [*w.records, *w.segments]
    w.put(plain, "doc", [8])
    del w.records[w.roots[owner] + gid]
    w.offsite += [n for n in w.records if n not in w.offsite]
    w.cut()


def plan(rewritten_after):
    def history(w, offset):
        owner, piece = w.handles["account"], w.handles["piece"]
        if rewritten_after:
            w.cut()
            # A repost after T: the catalogue's plan, then its record.
            w.sql.append(f"UPDATE extents SET plan_rev = 1 WHERE id = {lit(piece)};")
        w.plan_record(owner, piece, 1, [w.name() + "@synthetic.invalid"])
        if not rewritten_after:
            # The record was rewritten before T and the catalogue's rewrite is lost.
            w.cut()
    return history


def headless(w, offset):
    """Segments stored before their head: a Complete that failed, or one whose head follows the listing."""
    obj = copy.deepcopy(segmented()[1])
    for s in obj["segments"]:
        for e in s["record"]["extents"]:
            e["created_at"] += offset
            w.names.add(e["id"])
    w.names |= {obj["record"]["set"], obj["record"]["generation"]["id"]}
    w.segments.update({s["name"]: {"sealed": s["sealed"], "record": s["record"]} for s in obj["segments"]})
    w.cut()


def higher_floor(second_commits_later):
    def history(w, offset):
        plain = w.handles["plain"]
        w.attempt(plain, "doc", 7)
        # A second write raises the floor above the first: that proves no replacement.
        second = w.attempt(plain, "doc", 9, offset)
        w.cut()
        if second_commits_later:
            w.commit(plain, w.key("doc"), second)
    return history


def sliced_save(commits_later):
    def history(w, offset):
        plain = w.handles["plain"]
        gid = w.attempt(plain, "doc", 7, offset)
        # A write of two slices: its intents name the generation before its record is stored.
        w.intent(plain, 2, gid=gid, offset=offset)
        w.cut()
        if commits_later:
            w.commit(plain, w.key("doc"), gid)
    return history


def sliced_record_absent(w, offset):
    """Intents name a generation whose record was never stored, or that the listing lost."""
    plain = w.handles["plain"]
    gid = w.attempt(plain, "doc", 7, offset)
    w.intent(plain, 2, gid=gid, offset=offset)
    del w.records[w.roots[w.handles["account"]] + gid]
    w.cut()


def floor_alone(w, offset):
    """The floor is raised; its record was never stored, or the listing lost it."""
    gid = w.attempt(w.handles["plain"], "doc", 7, offset)
    del w.records[w.roots[w.handles["account"]] + gid]
    w.cut()


def open_write(w, offset):
    """Slices stored and no generation id yet: still running when the listing is taken, or the request died."""
    w.intent(w.handles["plain"], 2, offset=offset)
    w.cut()


FLOOR = {"missing_from_ledger.floor": {"count": 1, "bytes": 0}}


def pairs():
    return {
        "delayed vs lost save": (save(True), save(False), {
            "unpublished_record": {"count": 1, "bytes": 7, "evidence": {"unpublished_floor": 1}}, **FLOOR}),
        "failed vs later delete": (delete(False), delete(True), {
            "tombstone_unconfirmed": {"count": 1, "bytes": 7, "evidence": {"live_version_below": 1}}, **FLOOR}),
        "key present: revocation failed vs after T": (revoke_present(False), revoke_present(True), {
            "revocation_unconfirmed": {"count": 1, "bytes": 0, "grants": {"count": 1}}}),
        "key absent: revoked before T vs created and revoked after": (revoke_absent(False), revoke_absent(True), {
            "revocation_unproven": {"count": 1, "bytes": 0}}),
        "off-site only: refused vs lost": (offsite_only, offsite_only, {
            "offsite_only": {"count": 1, "bytes": 0, "bytes_unknown": 1}}),
        "plan rewritten after T vs catalogue rewrite lost": (plan(True), plan(False), {
            "plan_unconfirmed": {"count": 1, "bytes": 5, "evidence": {"revision_differs": 1}}}),
        "segments of a failed Complete vs of a later head": (headless, headless, {
            "segment_without_head": {"count": 3, "bytes": segmented()[1]["record"]["generation"]["size"]}}),
        "higher unpublished floor: second write commits later vs lost": (higher_floor(True), higher_floor(False), {
            "unpublished_record": {"count": 2, "bytes": 16, "evidence": {"floor_above": 1, "unpublished_floor": 1}},
            **FLOOR}),
        "sliced save: delayed vs lost": (sliced_save(True), sliced_save(False), {
            "unpublished_record": {"count": 1, "bytes": 7, "evidence": {"open_intent": 1}}, **FLOOR}),
        "intents naming an absent record: store failed vs record lost": (sliced_record_absent, sliced_record_absent, {
            "open_write": {"count": 1, "bytes": 0, "bytes_unknown": 1, "evidence": {"record_absent": 1}},
            "floor_without_record": {"count": 1, "bytes": 0, "bytes_unknown": 1}, **FLOOR}),
        "unpublished floor without its record: store failed vs record lost": (floor_alone, floor_alone, {
            "floor_without_record": {"count": 1, "bytes": 0, "bytes_unknown": 1}, **FLOOR}),
        "open write without a generation id: running vs died": (open_write, open_write, {
            "open_write": {"count": 1, "bytes": 0, "bytes_unknown": 1, "evidence": {"no_generation": 1}}}),
    }


def resolved(build):
    def make():
        w = base()
        build(w)
        if w.at_cut is None:
            w.cut()
        return w
    return make


def ledger_confirms_save(w):
    plain = w.handles["plain"]
    gid = w.attempt(plain, "doc", 7)
    n = len(w.sql)
    w.commit(plain, w.key("doc"), gid)
    del w.sql[n:]  # confirmed, and the snapshot lacks it


def ledger_confirms_delete(w):
    delete(False)(w, 0)
    n = len(w.sql)
    w.at_cut = None
    w.apply_delete(w.handles["plain"], w.key("doc"), w.now, None)
    del w.sql[n:]


def committed_delete(w):
    plain = w.handles["plain"]
    w.put(plain, "doc", [7])
    tid = w.delete_attempt(plain, "doc")
    w.apply_delete(plain, w.key("doc"), int(tid[2:15], 16), tid)


def revocation_row_with_key(w):
    # A partial revocation: the row says revoked, the key and its grant remain.
    key = w.handles["key"]
    w.revocation_record(key, w.tick())
    w.sql.append(f"UPDATE mgmt_keys SET revoked_at_ms = {w.now} WHERE access_key_id = {lit(key)};")
    w.confirm("revocation", (key,), at=w.now)


def offsite_but_committed(w):
    plain, owner = w.handles["plain"], w.handles["account"]
    gid = w.attempt(plain, "doc", 7)
    w.commit(plain, w.key("doc"), gid)
    w.put(plain, "doc", [8])
    w.offsite = [*w.records, *w.segments]
    del w.records[w.roots[owner] + gid]


def reposted(messages):
    def build(w):
        owner, piece = w.handles["account"], w.handles["piece"]
        w.sql.append(f"UPDATE extents SET plan_rev = 1 WHERE id = {lit(piece)};")
        w.plan_record(owner, piece, 1, messages(w))
    return build


def same_messages(w):
    return w.messages[w.handles["piece"]]


def two_writes_committed(w):
    plain = w.handles["plain"]
    w.attempt(plain, "doc", 7)
    w.commit(plain, w.key("doc"), w.attempt(plain, "doc", 9))


def floor_then_commit(w):
    plain = w.handles["plain"]
    w.commit(plain, w.key("doc"), w.attempt(plain, "doc", 7))


# The independent evidence that settles each pair, where any does.
RESOLVERS = {
    "delayed vs lost save": [
        ("the ledger confirmed the save: lost", ledger_confirms_save, "wrong", "missing_from_catalogue.version"),
        ("a newer version committed: it can never commit", lambda w: (w.attempt(w.handles["plain"], "doc", 7),
                                                                      w.put(w.handles["plain"], "doc", [8])),
         "confirmed", None)],
    "failed vs later delete": [
        ("the ledger confirmed the delete: the snapshot lost it", ledger_confirms_delete, "wrong", "changed.version"),
        ("the delete committed before T", committed_delete, "confirmed", None)],
    "key present: revocation failed vs after T": [
        ("a revocation row while the key is present", revocation_row_with_key, "wrong", "revoked_key_present.catalogue"),
        ("the revocation committed before T", lambda w: w.revoke(w.handles["key"]), "confirmed", None)],
    "key absent: revoked before T vs created and revoked after": [
        ("a managed key: its revocation row", lambda w: w.revoke(w.handles["key"]), "confirmed", None)],
    "off-site only: refused vs lost": [
        ("the catalogue holds its version: the safety copy lost it", offsite_but_committed, "wrong",
         "recovery_missing.generation")],
    "plan rewritten after T vs catalogue rewrite lost": [
        ("the catalogue's plan at the record's revision", reposted(same_messages), "confirmed", None),
        ("the same revision with other articles", reposted(lambda w: [w.name() + "@synthetic.invalid"]), "wrong",
         "recovery_wrong_plan")],
    "segments of a failed Complete vs of a later head": [
        ("the head listed and committed", lambda w: w.segmented(segmented()[1]), "confirmed", None)],
    "higher unpublished floor: second write commits later vs lost": [
        ("the second write committed before T", two_writes_committed, "confirmed", None)],
    "unpublished floor without its record: store failed vs record lost": [
        ("the write committed before T", floor_then_commit, "confirmed", None)],
}


@unittest.skipUnless(os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1",
                     "set VELMORA_TEST_PG_MIGRATE=1 and PG* for a disposable local cluster that serves nothing else")
class Histories(unittest.TestCase):
    """Pairs of histories the evidence at T cannot tell apart, at every clock offset."""

    @classmethod
    def setUpClass(cls):
        host = os.environ.get("PGHOST", "")
        assert host in ("localhost", "127.0.0.1", "::1") or host.startswith("/"), "use a local database"
        for role in ("kofra_migrate", "kofra_app", "kofra_ro"):
            psql(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
                 f"THEN CREATE ROLE {role} LOGIN; END IF; END $$;")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.tmp = Path(tmp.name)
        cls.base = "invh_" + secrets.token_hex(6)
        psql(f"CREATE DATABASE {cls.base}")
        cls.addClassCleanup(psql, f"DROP DATABASE IF EXISTS {cls.base} WITH (FORCE)")
        roles = subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-v", "schema=public",
                                "-f", str(OPS.parent / "pg" / "roles.sql")], capture_output=True, text=True,
                               env=libpq_env(PGDATABASE=cls.base))
        assert roles.returncode == 0, roles.stderr
        cls.env = {role: cls.tmp / f"{role}.env" for role in ("kofra_migrate", "kofra_ro")}
        cls.write_env(cls.base)
        for args in (["--to", "0001"], []):
            run = subprocess.run(["bash", str(OPS / "pg-migrate.sh"), str(cls.env["kofra_migrate"]), *args],
                                 capture_output=True, text=True)
            assert run.returncode == 0, run.stderr

    @classmethod
    def write_env(cls, db):
        lines = [f"PGHOST={os.environ['PGHOST']}", f"PGDATABASE={db}", "PGSCHEMA=public"]
        if os.environ.get("PGPORT"):
            lines.append(f"PGPORT={os.environ['PGPORT']}")
        for role, path in cls.env.items():
            path.write_text("\n".join([*lines, f"PGUSER={role}"]) + "\n")
            path.chmod(0o600)

    def report(self, w):
        """The tool's exit and report on a fresh copy of the migrated catalogue holding w at T."""
        db = "invh_" + secrets.token_hex(6)
        psql(f"CREATE DATABASE {db} TEMPLATE {self.base}")
        try:
            psql("\n".join(w.catalogue_sql()), PGDATABASE=db, PGUSER="kofra_migrate")
            self.write_env(db)
            ledger, listing, offsite = (self.tmp / n for n in ("ledger.jsonl", "records.jsonl", "offsite.jsonl"))
            ledger.write_text("\n".join(w.ledger_lines()) + "\n")
            listing.write_text("\n".join(w.record_lines()) + "\n")
            args = ["--pg-env", str(self.env["kofra_ro"]), "--ledger", str(ledger), "--records", str(listing)]
            if getattr(w, "offsite", None):
                offsite.write_text("\n".join(w.offsite_lines(w.offsite)) + "\n")
                args += ["--offsite", str(offsite)]
            result = subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True)
        finally:
            psql(f"DROP DATABASE IF EXISTS {db} WITH (FORCE)")
        output = result.stdout + result.stderr
        self.assertFalse({n for n in w.names if n in output} or "zq" in output, "output names a synthetic identifier")
        self.assertTrue(result.stdout, result.stderr)
        return result.returncode, json.loads(result.stdout)

    def test_each_pair_stays_unknown_at_every_clock_offset(self):
        for pair, (first, second, disputed) in pairs().items():
            with self.subTest(pair):
                reports = {}
                for offset in OFFSETS:
                    for label, history in (("first", first), ("second", second)):
                        w = base()
                        history(w, offset)
                        reports[(label, offset)] = self.report(w)
                code, report = reports[("first", 0)]
                self.assertEqual((code, report["result"], report["findings"]), (2, "unknown", {"unknown": disputed}))
                # Identical evidence, identical answer: no history and no clock moves it.
                for key, other in reports.items():
                    self.assertEqual(other, reports[("first", 0)], key)

    def test_independent_evidence_settles_each_pair(self):
        for pair, cases in RESOLVERS.items():
            for case, build, result, finding in cases:
                with self.subTest(pair=pair, evidence=case):
                    code, report = self.report(resolved(build)())
                    self.assertEqual((code, report["result"]), ({"confirmed": 0, "wrong": 3}[result], result),
                                     report["findings"])
                    if finding:
                        self.assertIn(finding, report["findings"][result])


if __name__ == "__main__":
    unittest.main()
