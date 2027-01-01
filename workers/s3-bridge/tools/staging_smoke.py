#!/usr/bin/env python3
"""Deploy and smoke the release modules on an isolated, per-attempt Worker."""

import base64
import http.client
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

FIXTURE = "velmora-release-stage"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
# Commands get only the settings named here, never the rest of the job's environment.
DEPLOY_SETTINGS = (
    "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN",
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "CI",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
)
SMOKE_SETTINGS = ("PATH", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR")


def only(names):
    return {name: os.environ[name] for name in names if name in os.environ}


def cloudflare(path, method="GET", missing_ok=False):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    if not re.fullmatch(r"[0-9a-f]{32}", account):
        raise SystemExit("Invalid Cloudflare account ID")
    if not re.fullmatch(r"[!-~]+", token):
        raise SystemExit("Invalid Cloudflare API token")
    connection = http.client.HTTPSConnection("api.cloudflare.com", timeout=30)
    try:
        connection.request(method, f"/client/v4/accounts/{account}/{path}",
                           headers={"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        if (method == "DELETE" or missing_ok) and response.status == 404:
            return None
        if not 200 <= response.status < 300:
            raise SystemExit(f"Cloudflare staging {method} failed (HTTP {response.status})")
        data = json.load(response)
    finally:
        connection.close()
    if not data["success"]:
        raise SystemExit(f"Cloudflare staging {method} failed")
    return data.get("result")


def staging_config(name, host, database_id, collector):
    with open("wrangler.toml", "rb") as file:
        production = tomllib.load(file)
    return {
        "name": name,
        "main": str(Path("release/entry.js").resolve()),
        "compatibility_date": production["compatibility_date"],
        "compatibility_flags": production.get("compatibility_flags", []),
        "workers_dev": True,
        "preview_urls": False,
        "no_bundle": True,
        "logpush": False,
        "observability": {"enabled": False, "logs": {"enabled": False}, "traces": {"enabled": False}},
        "services": [{"binding": "TELEMETRY", "service": collector, "entrypoint": "S3Observation"}],
        "vars": {
            "TELEMETRY_SAMPLE_PERCENT": "100",
            "ENVIRONMENT": "prod",
            "S3_HOST": host,
            "S3_REGION": "auto",
            "CATALOG_BACKEND": "d1-frozen",
            "MAX_EXTENT_BYTES": "16777216",
            "REQUIRED_BACKBONES": "2",
            "SAFETY_MIN_AGE_SECS": "0",
            "VERIFY_DELAY_SECS": "120",
            "NEWSGROUPS": "alt.binaries.test",
            "VELMORA_KEK_ACTIVE": "1",
            "INFLIGHT_BUDGET_BYTES": "50331648",
            "GC_MODE": "full",
            "MAINTENANCE": "off",
            "SERVER_SIDE_COPY": "off",
            "NNTP_PROVIDERS": json.dumps([{
                "id": "staging", "host": "nntp.invalid", "port": 563, "tls": True,
                "user": "staging", "pass": "staging", "backbone": "staging",
                "post": True, "read": True, "max_conns": 1,
            }]),
        },
        "d1_databases": [{
            "binding": "CATALOG", "database_name": FIXTURE, "database_id": database_id,
        }],
        "r2_buckets": [
            {"binding": "SAFETY", "bucket_name": f"{FIXTURE}-safety"},
            {"binding": "CACHE", "bucket_name": f"{FIXTURE}-cache"},
        ],
        "queues": {"producers": [
            {"binding": "POST_Q", "queue": f"{FIXTURE}-post"},
            {"binding": "VERIFY_Q", "queue": f"{FIXTURE}-verify"},
        ]},
    }


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def gc_dry_run_route(host, admin_token):
    connection = http.client.HTTPSConnection(host, timeout=30)
    try:
        connection.request("GET", "/_admin/gc-dry-run?after=invalid",
                           headers={"Authorization": f"Bearer {admin_token}"})
        response = connection.getresponse()
        if response.status != 400 or response.getheader("Cache-Control") != "no-store":
            raise SystemExit(f"Staging GC dry run route check failed (HTTP {response.status})")
        if json.load(response).get("message") != "Invalid GC cursor.":
            raise SystemExit("Staging GC dry run route did not validate the cursor")
    finally:
        connection.close()


def main():
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    if not all(re.fullmatch(r"[1-9][0-9]{0,15}", part) for part in (run_id, attempt)):
        raise SystemExit("Invalid staging run identity")
    name = f"ts-velmora-s3-{run_id}-{attempt}"
    collector = f"ts-velmora-s3{run_id}r{attempt}-telemetry"
    collector_command = [sys.executable, "-I", "../telemetry/deploy.py"]
    if cloudflare(f"workers/scripts/{collector}/settings", missing_ok=True) is not None:
        raise SystemExit("Staging collector already exists")
    subdomain = cloudflare("workers/subdomain")["subdomain"]
    if not re.fullmatch(LABEL, subdomain):
        raise SystemExit("Invalid Workers account subdomain")
    host = f"{name}.{subdomain}.workers.dev"
    ids = [
        db["uuid"] for db in cloudflare(f"d1/database?name={FIXTURE}")
        if db["name"] == FIXTURE
    ]
    if len(ids) != 1 or not re.fullmatch(UUID, ids[0]):
        raise SystemExit("Expected one dedicated staging D1 database")

    with tempfile.TemporaryDirectory() as work:
        config = Path(work) / "wrangler.json"
        config.write_text(json.dumps(staging_config(name, host, ids[0], collector)))
        secret_file = Path(work) / "secrets.json"
        admin_token = secrets.token_hex(32)
        secret_file.write_text(json.dumps({
            "ADMIN_TOKEN": admin_token,
            "VELMORA_KEK_1": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        }))
        output = Path(work) / "wrangler.ndjson"
        log = Path(work) / "wrangler.log"
        try:
            subprocess.run([*collector_command, "deploy", collector],
                           env=only(DEPLOY_SETTINGS), check=True, timeout=240)
            with log.open("wb") as stream:
                subprocess.run(
                    ["./node_modules/.bin/wrangler", "deploy", "-c", str(config),
                     "--secrets-file", str(secret_file)],
                    env={**only(DEPLOY_SETTINGS), "WRANGLER_SEND_METRICS": "false",
                         "WRANGLER_OUTPUT_FILE_PATH": str(output)},
                    stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=180,
                )
            versions = [
                row["version_id"] for row in map(json.loads, output.read_text().splitlines())
                if row["type"] == "deploy"
            ]
            if len(versions) != 1 or not re.fullmatch(UUID, versions[0]):
                raise SystemExit("Missing staging deployment version")
            subprocess.run(["bash", "smoke/unsigned-get.sh", host], env=only(SMOKE_SETTINGS), check=True)
            gc_dry_run_route(host, admin_token)
            print(f"Staging smoke passed for Worker version {versions[0]}")
        except subprocess.CalledProcessError as error:
            # Wrangler logs can contain account and fixture identifiers.
            # Emit only its Cloudflare error codes and the failed phase.
            if error.cmd[0].endswith("/wrangler"):
                codes = re.findall(r"\[code: (\d+)\]", log.read_text(errors="replace"))
                raise SystemExit(f"Staging deploy failed (Cloudflare codes: {', '.join(codes) or 'none'})") from None
            raise SystemExit("Staging HTTP smoke failed") from None
        finally:
            try:
                cloudflare(f"workers/scripts/{name}", method="DELETE")
            finally:
                subprocess.run([*collector_command, "delete", collector],
                               env=only(DEPLOY_SETTINGS), check=True, timeout=120)


if __name__ == "__main__":
    main()
