#!/usr/bin/env python3
"""Plan a disposable site, render Worker configs and check shutdown offline."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

WORKER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WORKER / "ops"))
from dr_drill import unique_fields  # noqa: E402


def plan(stamp):
    if not re.fullmatch(r"[0-9]{8}[a-f0-9]{12}", stamp):
        raise ValueError("invalid drill stamp")
    site = f"ts-velmora-r{stamp}"
    return {
        "stamp": stamp, "worker": f"{site}-s3", "account_id": None, "subdomain": None,
        "tenant_storage_limit_bytes": None,
        "buckets": [f"{site}-{role}" for role in ("safety", "cache")],
        "queues": [f"{site}-{role}" for role in ("post", "verify", "aux", "dlq")],
        "pools": {f"{site}-{branch}-{side}": None for branch in ("src", "rst") for side in ("w", "r")},
    }


def render(inventory, release, digest, *, restored=False, phase="fenced"):
    if phase not in ("fenced", "seed", "serve") or (restored and phase == "seed"):
        raise ValueError("invalid recovery phase")
    serve = phase == "serve"
    expected = plan(inventory["stamp"])
    if inventory.keys() != expected.keys() or inventory["pools"].keys() != expected["pools"].keys():
        raise ValueError("unexpected recovery resources")
    for key in ("worker", "buckets", "queues"):
        if inventory[key] != expected[key]:
            raise ValueError("resource outside the recovery site")
    # Use the plan's order even when inventory came from a sorted JSON file.
    pools = [inventory["pools"][name] for name in expected["pools"]]
    if not restored and pools[2:] == [None, None]:
        pools = pools[:2]
    if len(set(pools)) != len(pools) or not all(
        re.fullmatch("[a-f0-9]{32}", value) for value in [inventory["account_id"], *pools]
    ):
        raise ValueError("expected an account and separate Hyperdrive pools")
    writer, reader = pools[2:] if restored else pools[:2]
    domain = inventory["subdomain"]
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", domain):
        raise ValueError("invalid Workers subdomain")
    limit = inventory["tenant_storage_limit_bytes"]
    if type(limit) is not int or not 1 <= limit < 2**53:
        raise ValueError("expected a positive tenant storage quota")

    actual = subprocess.check_output(
        [sys.executable, "-I", WORKER / "tools/release_digest.py", release], text=True
    ).strip()
    if actual != digest:
        raise ValueError("release digest mismatch")

    with (WORKER / "wrangler.toml").open("rb") as file:
        source = tomllib.load(file)
    # Copy tuning only. Never inherit routes, secrets or production bindings.
    settings = {k: source["vars"][k] for k in (
        "PG_WRITE_TX", "MAX_EXTENT_BYTES", "MAX_PUT_BYTES", "INFLIGHT_BUDGET_BYTES",
        "JOB_BUDGET_BYTES", "REQUIRED_BACKBONES", "SAFETY_MIN_AGE_SECS", "VERIFY_MODE",
        "VERIFY_DELAY_SECS", "RELEASE_AT_VERIFY", "PACKED_PLANS",
    )}
    name = expected["worker"]
    # Management uses catalogue storage counts here. Traffic reports need a separate Durable Object.
    settings.update(
        ENVIRONMENT="prod", S3_HOST=f"{name}.{domain}.workers.dev", S3_REGION="auto",
        CATALOG_BACKEND="pg", CATALOGUE_ID="drill-" + inventory["stamp"],
        TENANT_QUOTAS="on" if serve else "off", TENANT_STORAGE_LIMIT_BYTES=str(limit),
        VELMORA_KEK_ACTIVE="1", NEWSGROUPS="velmora.test." + inventory["stamp"],
        SERVER_SIDE_COPY="off", BUCKET_VERSIONING="off", INTENT_SWEEP="off",
        GC_MODE="off", GC_ORPHANS="off", RECOVERY_COPY="off",
        MGMT_ENTRY="on" if serve else "off", MAINTENANCE="restore" if phase == "fenced" else "off",
    )
    queues = expected["queues"]
    return {
        "name": name, "account_id": inventory["account_id"],
        "main": str(release.resolve() / "entry.js"), "no_bundle": True,
        "compatibility_date": source["compatibility_date"],
        "compatibility_flags": source["compatibility_flags"],
        "workers_dev": True, "preview_urls": False, "logpush": False,
        "observability": {"enabled": False, "logs": {"enabled": False}, "traces": {"enabled": False}},
        "vars": settings,
        "hyperdrive": [{"binding": "CATALOG_PG_W", "id": writer},
                       {"binding": "CATALOG_PG_R", "id": reader}],
        "r2_buckets": [{"binding": role, "bucket_name": bucket}
                       for role, bucket in zip(("SAFETY", "CACHE"), expected["buckets"], strict=True)],
        "queues": {
            "producers": [{"binding": role + "_Q", "queue": queue}
                          for role, queue in zip(("POST", "VERIFY", "AUX"), queues[:-1], strict=True)],
            "consumers": [{"queue": queue, "max_batch_size": 1, "max_concurrency": 1,
                           "max_retries": 3, "retry_delay": 60, "dead_letter_queue": queues[-1]}
                          for queue in queues[:-1]] if serve else [],
        },
    }


def shutdown(site, owned, observed):
    """Compare the serving journal with a fresh, complete runner inventory."""
    expected = plan(site["stamp"])
    account = site["account_id"]
    worker = expected["worker"]
    names = expected["queues"]
    if not re.fullmatch("[a-f0-9]{32}", account) or site["worker"] != worker or site["queues"] != names:
        raise ValueError("unexpected site")
    for record in (owned, observed):
        if (record["account_id"] != account or record["worker"] != worker
                or record["queues"].keys() != set(names)):
            raise ValueError("wrong site or incomplete inventory")
    if observed["clients_stopped"] is not True:
        raise ValueError("stop clients first")

    def count(value):
        if type(value) is not int or value < 0:
            raise ValueError("unknown activity")
        return value

    detach = []
    backlog = {}
    in_flight = 0
    queue_ids, consumer_ids = set(), set()
    for name in names:
        saved = owned["queues"][name]
        current = observed["queues"][name]
        queue, consumer = saved["queue_id"], saved["consumer_id"]
        if (not re.fullmatch("[a-f0-9]{32}", queue) or queue in queue_ids
                or current["queue_id"] != queue):
            raise ValueError("queue identity changed")
        queue_ids.add(queue)
        if consumer is not None:
            if (name == names[-1] or not re.fullmatch("[a-f0-9]{32}", consumer)
                    or consumer in consumer_ids):
                raise ValueError("unexpected consumer ID")
            consumer_ids.add(consumer)
        # An absent attachment is normal after a partial detach. Never adopt a replacement.
        if current["consumers"] != []:
            target = {"type": "worker", "script": worker, "consumer_id": consumer}
            if consumer is None or current["consumers"] != [target]:
                raise ValueError("unexpected attachment")
            detach.append({"queue_id": queue, "consumer_id": consumer})
        backlog[name] = count(current["backlog"])
        in_flight += count(current["in_flight"])
    writes = count(observed["active_writes"])
    return {"account_id": account, "detach": detach, "backlog": backlog,
            "in_flight": in_flight, "active_writes": writes,
            "drained": not (detach or in_flight or writes)}


def read(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_fields)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    layout = commands.add_parser("plan")
    layout.add_argument("stamp")
    config = commands.add_parser("render")
    config.add_argument("inventory", type=Path)
    config.add_argument("release", type=Path)
    config.add_argument("digest")
    config.add_argument("--phase", choices=("fenced", "seed", "serve"), default="fenced")
    config.add_argument("--restored", action="store_true", help="use the restore pools")
    stop = commands.add_parser("shutdown", help="check owned consumers and drain before maintenance")
    for name in ("inventory", "owned", "observed"):
        stop.add_argument(name, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            result = plan(args.stamp)
        elif args.command == "shutdown":
            result = shutdown(read(args.inventory), read(args.owned), read(args.observed))
        else:
            inventory = read(args.inventory)
            result = render(inventory, args.release, args.digest, restored=args.restored, phase=args.phase)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.CalledProcessError):
        if args.command == "shutdown":
            parser.error("check site ownership, client stop and complete queue observations")
        parser.error("check the site inventory, quota, pool pair and release digest")
    print(json.dumps(result, indent=2))
    if args.command == "shutdown" and not result["drained"]:
        sys.exit(3)


if __name__ == "__main__":
    main()
