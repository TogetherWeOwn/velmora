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
from uuid import UUID

HERE = Path(__file__).resolve().parent
WRANGLER = HERE.parent / "s3-bridge/node_modules/.bin/wrangler"
PRODUCTION = "velmora-telemetry"
STAGE = re.compile(r"ts-velmora-[a-z0-9]{1,41}-telemetry")
# Wrangler gets only these settings, never the rest of the job's environment.
WRANGLER_SETTINGS = (
    "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN",
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "CI",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
)


class DeployError(Exception):
    pass


def api(path, method="GET", missing_ok=False):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    if not re.fullmatch(r"[0-9a-f]{32}", account) or not re.fullmatch(r"[!-~]+", token):
        raise DeployError("Invalid Cloudflare account ID or API token.")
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
        raise DeployError(f"Cloudflare collector {method} failed (HTTP {error.code}).") from None
    if not body["success"]:
        raise DeployError(f"Cloudflare collector {method} failed.")
    return body.get("result")


def active_version(script, missing_ok=False):
    deployments = api(f"{script}/deployments", missing_ok=missing_ok)
    if deployments is None:
        return None
    versions = deployments["deployments"][0]["versions"]
    if len(versions) != 1 or versions[0]["percentage"] != 100:
        raise DeployError("Expected one collector version at 100%.")
    return str(UUID(versions[0]["version_id"]))


def release_message():
    digest = hashlib.sha256()
    for source in ("wrangler.toml", "worker.mjs", "schema.mjs"):
        digest.update(hashlib.sha256((HERE / source).read_bytes()).digest())
    return f"telemetry sha256 {digest.hexdigest()}"


def verify(name, expected_version=None):
    script = f"workers/scripts/{name}"
    settings = api(f"{script}/settings")
    obs = settings.get("observability") or {}
    logs = obs.get("logs") or {}
    traces = obs.get("traces") or {}
    endpoints = api(f"{script}/subdomain")
    if (settings.get("bindings") != [] or settings.get("logpush")
            or endpoints["enabled"] or endpoints["previews_enabled"]
            or any(domain["service"] == name for domain in api(f"workers/domains?service={name}"))
            or not obs.get("enabled") or not obs.get("redact_query_string")
            or not logs.get("enabled") or logs.get("invocation_logs") is not False
            or not traces.get("enabled")
            or any(stream.get("persist") is not True or stream.get("head_sampling_rate") != 1
                   for stream in (logs, traces))):
        raise DeployError("Collector settings did not match the private observability configuration.")
    current = active_version(script)
    if expected_version is not None and current != expected_version:
        raise DeployError("Expected collector version is not active.")
    print(f"Verified private collector {name} at {current}.")


def has_release_message(script, version, message):
    details = api(f"{script}/versions/{version}")
    return (details.get("annotations") or {}).get("workers/message") == message


def wrangler(name, *args):
    environment = {key: os.environ[key] for key in WRANGLER_SETTINGS if key in os.environ}
    result = subprocess.run(
        [str(WRANGLER), *args, "--config", str(HERE / "wrangler.toml"), "--name", name],
        env={**environment, "WRANGLER_SEND_METRICS": "false"},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=180, check=False,
    )
    if result.returncode:
        raise DeployError(f"Collector {args[0]} failed (Wrangler exit {result.returncode}).")


def deploy(name, stage):
    script = f"workers/scripts/{name}"
    if stage and api(f"{script}/settings", missing_ok=True) is not None:
        raise DeployError("Staging collector already exists.")
    previous = None if stage else active_version(script, missing_ok=True)
    message = release_message()
    if previous is not None:
        verify(name, previous)
        if has_release_message(script, previous, message):
            return

    candidate = None
    try:
        wrangler(name, "deploy", "--message", message)
        current = active_version(script)
        if not has_release_message(script, current, message):
            raise DeployError("Active collector did not match this release.")
        candidate = current
        verify(name, candidate)
    except Exception:
        if previous is not None:
            current = active_version(script)
            if current != previous:
                is_candidate = (current == candidate if candidate is not None
                                else has_release_message(script, current, message))
                if not is_candidate:
                    raise DeployError("A different collector release is active. Automatic rollback stopped.") from None
                wrangler(name, "rollback", previous, "--yes", "--message", "Collector verification failed")
                verify(name, previous)
                print(f"Restored collector version {previous}.")
        raise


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
            raise DeployError("Staging collector still exists.")
        print(f"Cleanup verified for {name}.")
        return

    if args.action == "deploy":
        deploy(name, stage)
    else:
        verify(name)


if __name__ == "__main__":
    try:
        main()
    except DeployError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("Collector operation could not verify the provider response or complete the command.") from None
