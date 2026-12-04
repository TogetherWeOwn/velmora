"""Protected deploy checks for the standalone console."""

import argparse
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from uuid import UUID

APP = Path(__file__).resolve().parents[1]
WRANGLER = APP.parents[1] / "workers/s3-bridge/node_modules/.bin/wrangler"
PRODUCTION = "velmora-console"
PROBE_PATHS = ("/", "/index.html", "/app.js", "/api/buckets")


class DeployError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise DeployError(message)


def cloudflare(path, method="GET", missing_ok=False):
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]
    token = os.environ["CLOUDFLARE_API_TOKEN"]
    require(account and token, "Cloudflare environment credentials are required.")
    request = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/{path}",
        method=method,
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            if method == "DELETE" and response.status == 204:
                return None
            payload = json.load(response)
    except urllib.error.HTTPError as error:
        if missing_ok and error.code == 404:
            return None
        raise DeployError(f"Cloudflare {method} failed (HTTP {error.code}).") from None
    require(payload.get("success") is True, f"Cloudflare {method} failed.")
    return payload["result"]


def wrangler(*args, output_type=None):
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "wrangler.jsonl"
        result = subprocess.run(
            [str(WRANGLER), *args, "--config", str(APP / "wrangler.toml")],
            env={**os.environ, "WRANGLER_OUTPUT_FILE_PATH": str(output), "CI": "true"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=300,
        )
        # Wrangler output can include live binding values and private hostnames.
        require(result.returncode == 0, f"Wrangler {args[0]} failed (exit {result.returncode}).")
        if output_type:
            require(output.exists(), "Wrangler did not report a release version.")
            records = [json.loads(line) for line in output.read_text().splitlines()]
            versions = [r["version_id"] for r in records if r["type"] == output_type]
            require(len(versions) == 1, "Wrangler did not report exactly one release version.")
            return str(UUID(versions[0]))


def verify_observability(settings):
    observability = settings.get("observability") or {}
    require(
        not observability.get("enabled")
        and not (observability.get("logs") or {}).get("enabled")
        and not (observability.get("traces") or {}).get("enabled"),
        "Workers Logs or Traces are enabled.",
    )


def active_version(script):
    versions = cloudflare(f"{script}/deployments")["deployments"][0]["versions"]
    require(len(versions) == 1 and versions[0]["percentage"] == 100, "Expected one active version at 100%.")
    return str(UUID(versions[0]["version_id"]))


def probe(hostname, path):
    with closing(http.client.HTTPSConnection(hostname, timeout=10)) as connection:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.headers, response.read(32)


def wait_for_smoke(check):
    for attempt in range(6):
        try:
            if check():
                return
        except (OSError, http.client.HTTPException):
            pass
        if attempt < 5:
            time.sleep(3)
    raise DeployError("Console HTTP smoke failed.")


def stage():
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    require(re.fullmatch(r"[0-9]{1,20}", run_id) and re.fullmatch(r"[0-9]{1,4}", attempt), "Invalid run identifier.")
    name = f"ts-velmora-console{run_id}r{attempt}-console"
    script = f"workers/scripts/{name}"
    require(cloudflare(f"{script}/settings", missing_ok=True) is None, "Staging Worker already exists.")
    subdomain = cloudflare("workers/subdomain")["subdomain"]
    require(re.fullmatch(r"[a-z0-9-]{1,63}", subdomain), "Invalid workers.dev subdomain.")
    hostname = f"{name}.{subdomain}.workers.dev"

    def denied():
        for path in PROBE_PATHS:
            status, headers, body = probe(hostname, path)
            if (status != 403 or body != b"Forbidden" or headers.get("Cache-Control") != "no-store"
                    or "frame-ancestors 'none'" not in headers.get("Content-Security-Policy", "")):
                return False
        return True

    try:
        version = wrangler("deploy", "--env", "staging", "--name", name, output_type="deploy")
        settings = cloudflare(f"{script}/settings")
        verify_observability(settings)
        require(
            {(b["name"], b["type"]) for b in settings["bindings"]} == {("ASSETS", "assets")},
            "Stage must have only the static asset binding.",
        )
        public = cloudflare(f"{script}/subdomain")
        require(public["enabled"] and not public["previews_enabled"], "Unexpected staging endpoint settings.")
        require(active_version(script) == version, "The staged version is not active.")
        wait_for_smoke(denied)
    finally:
        if cloudflare(f"{script}/settings", missing_ok=True) is not None:
            cloudflare(script, "DELETE", missing_ok=True)
        require(cloudflare(f"{script}/settings", missing_ok=True) is None, "Staging Worker still exists.")
        print(f"Cleanup verified for {name}.", flush=True)

    print(f"Commit {os.environ['GITHUB_SHA']} staged as {version} at https://{hostname}.")
    print("Page, static assets and API returned the console's protected 403. Logs and Traces were off.")


def production():
    script = f"workers/scripts/{PRODUCTION}"
    previous = active_version(script)
    before = cloudflare(f"{script}/settings")
    verify_observability(before)
    bindings = {binding["name"]: binding for binding in before["bindings"]}
    required = {
        "ACCESS_AUD": "plain_text", "ACCESS_TEAM_DOMAIN": "plain_text", "ALLOWED_EMAILS": "plain_text",
        "S3_HOST": "plain_text", "S3_ACCESS_KEY_ID": "secret_text", "S3_SECRET_ACCESS_KEY": "secret_text",
        "ADMIN_TOKEN": "secret_text", "ASSETS": "assets", "S3": "service",
    }
    require(
        all(bindings.get(name, {}).get("type") == kind for name, kind in required.items()),
        "The existing console is missing required bindings.",
    )
    subdomain = cloudflare(f"{script}/subdomain")
    require(not subdomain["enabled"] and not subdomain["previews_enabled"], "Production public previews must be off.")
    domains = [d["hostname"] for d in cloudflare("workers/domains") if d["service"] == PRODUCTION]
    require(len(domains) == 1, "Expected one existing production custom domain.")
    access_team = bindings["ACCESS_TEAM_DOMAIN"]["text"]
    require(re.fullmatch(r"[a-z0-9-]+\.cloudflareaccess\.com", access_team), "Invalid Access team domain.")

    def access_redirect():
        status, headers, _ = probe(domains[0], "/")
        redirect = urlsplit(headers.get("Location", ""))
        return status == 302 and redirect.scheme == "https" and redirect.hostname == access_team

    wait_for_smoke(access_redirect)
    print(f"Previous production version: {previous}.", flush=True)
    version = wrangler("versions", "upload", "--env", "", "--keep-vars", output_type="version-upload")
    require(active_version(script) == previous, "Production changed while uploading the release.")
    try:
        wrangler("versions", "deploy", f"{version}@100%", "--env", "", "--yes")
        require(active_version(script) == version, "The promoted version is not active.")
        after = cloudflare(f"{script}/settings")
        verify_observability(after)
        require(
            {b["name"]: b for b in after["bindings"]} == bindings,
            "Production bindings changed during promotion.",
        )
        require(cloudflare(f"{script}/subdomain") == subdomain, "Production preview settings changed.")
        wait_for_smoke(access_redirect)
    except (DeployError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        if active_version(script) == version:
            wrangler("rollback", previous, "--env", "", "--yes", "--message", "Protected console deploy failed verification")
            require(active_version(script) == previous, "Automatic rollback did not restore the previous version.")
            print(f"Restored production version {previous}.", flush=True)
        raise
    print(f"Commit {os.environ['GITHUB_SHA']} promoted as {version}. Access smoke passed and telemetry is off.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("staging", "production"))
    try:
        {"staging": stage, "production": production}[parser.parse_args().target]()
    except DeployError as error:
        raise SystemExit(str(error)) from None
    except (OSError, KeyError, ValueError, http.client.HTTPException, subprocess.SubprocessError):
        raise SystemExit("Deploy could not verify the provider response or complete the command.") from None
