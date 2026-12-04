#!/usr/bin/env python3
"""Plan and apply an exact, fenced recovery-record purge on both stores."""

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


class ShredError(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def write_private(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())


def family(name):
    tail = name.removeprefix("m/")
    if tail.startswith("x/"):
        tail = tail.split("/", 2)[-1]
    return tail.startswith(("g_", "del/", "seg/"))


class Store:
    def __init__(self, client, bucket, prefix, versioned):
        self.client = client
        self.bucket = bucket
        self.prefix = prefix
        self.versioned = versioned

    def inventory(self):
        operation = "list_object_versions" if self.versioned else "list_objects_v2"
        pages = self.client.get_paginator(operation)
        records = []
        for page in pages.paginate(Bucket=self.bucket, Prefix=self.prefix + "m/"):
            for kind in ("Versions", "DeleteMarkers") if self.versioned else ("Contents",):
                for entry in page.get(kind, []):
                    key = entry["Key"]
                    if not key.startswith(self.prefix + "m/"):
                        raise ShredError("listing returned a key outside the recovery prefix")
                    name = key.removeprefix(self.prefix)
                    if not family(name):
                        continue
                    marker = kind == "DeleteMarkers"
                    version_id = entry["VersionId"] if self.versioned else None
                    if self.versioned and not version_id:
                        raise ShredError("versioned listing omitted a version ID")
                    records.append({
                        "name": name,
                        "version_id": version_id,
                        "current": entry["IsLatest"] if self.versioned else True,
                        "marker": marker,
                        "etag": None if marker else entry["ETag"],
                        "size": None if marker else entry["Size"],
                    })
        return sorted(records, key=identity)

    def address(self, row):
        args = {"Bucket": self.bucket, "Key": self.prefix + row["name"]}
        if self.versioned:
            args["VersionId"] = row["version_id"]
        return args

    def download(self, row, output):
        response = self.client.get_object(**self.address(row), IfMatch=row["etag"])
        with closing(response["Body"]) as body:
            if response["ETag"] != row["etag"] or response["ContentLength"] != row["size"]:
                raise ShredError("recovery version changed during staging")
            size = 0
            for chunk in body.iter_chunks(chunk_size=1024 * 1024):
                size += len(chunk)
                if size > row["size"]:
                    raise ShredError("recovery version exceeded its listed size")
                output.write(chunk)
            if size != row["size"]:
                raise ShredError("recovery version ended before its listed size")

    def delete(self, row):
        args = self.address(row)
        if not self.versioned:
            args["IfMatch"] = row["etag"]
        self.client.delete_object(**args)


def identity(row):
    return row["name"], row["version_id"] or ""


def plan_store(store, control, args, scratch, scope):
    records = store.inventory()
    # A mistaken store/prefix must not produce an apparently clean plan.
    found = any(r["name"] == control and r["current"] and not r["marker"] for r in records)
    if not found:
        raise ShredError("current recovery listing lacks its positive control")
    with tempfile.TemporaryDirectory(prefix="records-", dir=scratch) as staged:
        staged = Path(staged)
        for i, row in enumerate(records):
            if not row["marker"]:
                with (staged / str(i)).open("xb") as output:
                    store.download(row, output)
        inventory = [{key: value for key, value in row.items() if key not in {"etag", "size"}}
                     for row in records]
        index, plan = staged / "inventory.json", staged / "plan.json"
        write_private(index, canonical(inventory))
        with args.kek.open("rb") as kek:
            outcome = subprocess.run(
                [args.tool, "shred-plan", str(args.active_kek), str(staged), scope, index, plan],
                stdin=kek, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
            )
        if outcome.returncode:
            raise ShredError("authenticated recovery planner refused the inventory")
        planned = json.loads(plan.read_bytes())
    positions = planned["heads"] + planned["segments"]
    if len(positions) != len(set(positions)) or any(not 0 <= i < len(records) for i in positions):
        raise ShredError("planner returned an invalid deletion set")
    if any(records[i]["name"] == control for i in positions):
        raise ShredError("the positive control is in the deletion set")
    return {"inventory": records, "delete": positions, "wraps": planned["wraps"]}


def survivors(store, evidence):
    expected = {identity(row): row for row in evidence["inventory"]}
    names = {row["name"] for row in evidence["inventory"]}
    selected = [evidence["inventory"][i] for i in evidence["delete"]]
    allowed_absent = {identity(row) for row in selected}
    rows = store.inventory()
    live = {identity(row): row for row in rows}
    # Writers may add new record names. The catalogue scope excludes
    # live and open-upload references to the retired extents, so ordinary
    # publication cannot put a target wrap in those records. A new
    # version at any inventoried name is still a change to the proof.
    if (len(rows) != len(live)
            or any(expected.get(ref) != row for ref, row in live.items() if row["name"] in names)
            or expected.keys() - live.keys() - allowed_absent):
        raise ShredError("live recovery inventory differs from the planned inventory")
    return live, selected


def apply(stores, evidence):
    # Check both stores first. On retry, only planned deletions may
    # already be absent. Historical versions go before the current one.
    resolved = [survivors(store, ev) for store, ev in zip(stores, evidence, strict=True)]
    for store, (live, selected) in zip(stores, resolved, strict=True):
        for row in selected:
            if identity(row) in live:
                store.delete(row)
    for store, ev in zip(stores, evidence, strict=True):
        live, selected = survivors(store, ev)
        if any(identity(row) in live for row in selected):
            raise ShredError("selected recovery versions are still present")


def connect(config):
    import boto3

    stores = []
    for kind in ("safety", "offsite"):
        settings = config[kind]
        endpoint = settings["endpoint"]
        if not endpoint.startswith("https://"):
            raise ShredError("the recovery endpoint must use HTTPS")
        client = boto3.Session(profile_name=settings["profile"]).client(
            "s3", endpoint_url=endpoint, region_name=settings["region"],
        )
        stores.append(Store(client, settings["bucket"], settings["prefix"], kind == "offsite"))
    return stores


def run(args):
    config = json.loads(args.config.read_bytes())
    store_identity = [{field: config[kind][field] for field in ("endpoint", "bucket", "prefix", "region", "control")}
                      for kind in ("safety", "offsite")]
    if store_identity[0]["endpoint"] == store_identity[1]["endpoint"] and store_identity[0]["bucket"] == store_identity[1]["bucket"]:
        raise ShredError("the recovery stores must be distinct")
    stores = connect(config)
    if args.apply:
        delete = stores[0].client.meta.service_model.operation_model("DeleteObject")
        if "IfMatch" not in delete.input_shape.members:
            raise ShredError("the primary client lacks conditional DeleteObject")
        raw = args.journal.read_bytes()
        if hashlib.sha256(raw).hexdigest() != args.apply:
            raise ShredError("the journal does not match the reviewed digest")
        journal = json.loads(raw)
        if journal["stores"] != store_identity:
            raise ShredError("the journal is for different recovery stores")
        if hashlib.sha256(args.scope.read_bytes()).hexdigest() != journal["scope_sha256"]:
            raise ShredError("the current catalogue scope differs from the planned scope")
        apply(stores, journal["evidence"])
        print('{"selected_versions_absent":true}')
        return
    if args.kek is None or args.active_kek is None:
        raise ShredError("planning needs an approved scope and its key ring")
    scope_bytes = args.scope.read_bytes()
    with tempfile.TemporaryDirectory(prefix="velmora-shred-") as scratch:
        scope = Path(scratch) / "scope.json"
        write_private(scope, scope_bytes)
        evidence = [plan_store(store, ident["control"], args, scratch, scope)
                    for store, ident in zip(stores, store_identity, strict=True)]
    raw = canonical({"stores": store_identity, "scope_sha256": hashlib.sha256(scope_bytes).hexdigest(),
                     "evidence": evidence})
    write_private(args.journal, raw)
    print(json.dumps({"journal_sha256": hashlib.sha256(raw).hexdigest(),
                      "file_key_wraps": sum(store["wraps"] for store in evidence),
                      "versions_to_delete": sum(len(store["delete"]) for store in evidence)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--scope", type=Path, required=True)
    parser.add_argument("--kek", type=Path)
    parser.add_argument("--active-kek", type=int)
    parser.add_argument("--tool", type=Path, default=Path("velmora-kit"))
    parser.add_argument("--apply", metavar="JOURNAL_SHA256")
    args = parser.parse_args()
    try:
        run(args)
    except ShredError as error:
        print(f"recovery shred: {error}", file=sys.stderr)
        return 1
    except Exception:
        # Provider exceptions and subprocess diagnostics can contain
        # credentials, bucket names or record contents.
        print("recovery shred: input, storage or transport failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
