#!/usr/bin/env python3
"""Deploy and verify the private telemetry receiver."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
WRANGLER = HERE.parent / "s3-bridge/node_modules/.bin/wrangler"
PRODUCTION = "velmora-telemetry"
STAGE = re.compile(r"ts-velmora-[a-z0-9]{1,41}-telemetry")


def api(path, method="GET", missing_ok=False):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    request = Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/{path}",
        method=method, headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            if method == "DELETE" and response.status == 204:
                return None
            body = json.load(response)
    except HTTPError as error:
        if missing_ok and error.code == 404:
            return None
        raise SystemExit(f"Cloudflare collector {method} failed (HTTP {error.code}).") from None
    if not body["success"]:
        raise SystemExit(f"Cloudflare collector {method} failed.")
    return body.get("result")


def active_version(script, missing_ok=False):
    deployments = api(f"{script}/deployments", missing_ok=missing_ok)
    if deployments is None:
        return None
    versions = deployments["deployments"][0]["versions"]
    if len(versions) != 1 or versions[0]["percentage"] != 100:
        raise SystemExit("Expected one collector version at 100%.")
    return versions[0]["version_id"]


def release_message():
    digest = hashlib.sha256()
    for source in ("wrangler.toml", "worker.mjs", "schema.mjs"):
        digest.update(hashlib.sha256((HERE / source).read_bytes()).digest())
    return f"telemetry sha256 {digest.hexdigest()}"


def verify(name):
    script = f"workers/scripts/{name}"
    settings = api(f"{script}/settings")
    obs = settings.get("observability") or {}
    logs = obs.get("logs") or {}
    traces = obs.get("traces") or {}
    endpoints = api(f"{script}/subdomain")
    if (settings.get("bindings") != [] or settings.get("logpush")
            or endpoints["enabled"] or endpoints["previews_enabled"]
            or any(domain["service"] == name for domain in api("workers/domains"))
            or not obs.get("enabled") or not obs.get("redact_query_string")
            or not logs.get("enabled") or logs.get("invocation_logs") is not False
            or not traces.get("enabled")
            or any(stream.get("persist") is not True or stream.get("head_sampling_rate") != 1
                   for stream in (logs, traces))):
        raise SystemExit("Collector settings did not match the private observability configuration.")
    print(f"Verified private collector {name} at {active_version(script)}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("deploy", "verify", "delete"))
    parser.add_argument("name")
    args = parser.parse_args()
    name = args.name
    stage = bool(STAGE.fullmatch(name))
    if not stage and (name != PRODUCTION or args.action == "delete"):
        parser.error("Expected a designated telemetry receiver name.")

    script = f"workers/scripts/{name}"
    if args.action == "delete":
        api(script, "DELETE", missing_ok=True)
        if api(f"{script}/settings", missing_ok=True) is not None:
            raise SystemExit("Staging collector still exists.")
        print(f"Cleanup verified for {name}.")
        return

    if args.action == "deploy":
        if stage and api(f"{script}/settings", missing_ok=True) is not None:
            raise SystemExit("Staging collector already exists.")
        message = release_message()
        if not stage:
            active = active_version(script, missing_ok=True)
            if active is not None:
                details = api(f"{script}/versions/{active}")
                if (details.get("annotations") or {}).get("workers/message") == message:
                    verify(name)
                    return
        result = subprocess.run(
            [str(WRANGLER), "deploy", "--config", str(HERE / "wrangler.toml"),
             "--name", name, "--message", message],
            env={**os.environ, "WRANGLER_SEND_METRICS": "false"},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=180,
        )
        if result.returncode:
            raise SystemExit(f"Collector deploy failed (Wrangler exit {result.returncode}).")
    verify(name)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Collector operation could not verify the provider response or complete the command.") from None
