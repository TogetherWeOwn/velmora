"""Protected deploy checks for the standalone console."""

import argparse
from contextlib import closing
from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from uuid import UUID

_BOUNDARY_DIR = str(Path(__file__).resolve().parents[3] / ".github/scripts")
if _BOUNDARY_DIR not in sys.path:
    sys.path.insert(0, _BOUNDARY_DIR)

from json_boundary import (
    JsonObject,
    decode_json,
    expect_list,
    expect_object,
    load_json_stream,
    optional_bool,
    optional_object,
    optional_str,
    require_bool,
    require_field,
    require_list,
    require_number,
    require_object,
    require_str,
)

APP = Path(__file__).resolve().parents[1]
WRANGLER = APP.parents[1] / "workers/s3-bridge/node_modules/.bin/wrangler"
COLLECTOR = "velmora-telemetry"
COLLECTOR_COMMAND = [sys.executable, "-I", str(APP.parents[1] / "workers/telemetry/deploy.py")]
# Wrangler and the collector tool, which runs Wrangler too, get these variables
# and nothing else, so no other secret in this job's environment reaches them.
CHILD_ENVIRONMENT = (
    "CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN",
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "CI",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
)
PRODUCTION = "velmora-console"
PROBE_PATHS = ("/", "/index.html", "/app.js", "/api/buckets")
ANALYTICS_BINDING = "VELMORA_WEB_ANALYTICS_TOKEN"
VERSION_BINDING = "CF_VERSION_METADATA"
RELEASE_BINDING = "RELEASE_SHA"
VERSION_HEADER = "x-console-version"
# The job is stopped after 15 minutes. A release promotes only while there is still
# time to verify the new version and then to restore the previous one.
RELEASE_SECONDS = 780
VERIFY_SECONDS = 180
ROLLBACK_SECONDS = 480
BEACON_SCRIPT = "https://static.cloudflareinsights.com/beacon.min.js"
BEACON_COLLECTOR = "https://cloudflareinsights.com/cdn-cgi/rum"


class DeployError(Exception):
    pass


@dataclass(frozen=True)
class DeploymentVersion:
    version_id: str
    percentage: float


@dataclass(frozen=True)
class WorkerBinding:
    name: str
    kind: str
    service: str | None
    text: str | None
    raw: JsonObject


@dataclass(frozen=True)
class ObservabilityConfig:
    enabled: bool
    logs_enabled: bool
    traces_enabled: bool


@dataclass(frozen=True)
class WorkerSettings:
    logpush: bool
    observability: ObservabilityConfig
    bindings: tuple[WorkerBinding, ...]


@dataclass(frozen=True)
class SubdomainStatus:
    enabled: bool
    previews_enabled: bool


@dataclass(frozen=True)
class AccountSubdomain:
    subdomain: str


@dataclass(frozen=True)
class CustomDomain:
    hostname: str
    service: str


@dataclass(frozen=True)
class WranglerRecord:
    record_type: str
    version_id: str | None


def require(condition: object, message: str) -> None:
    if not condition:
        raise DeployError(message)


def parse_active_deployment(raw: object) -> list[DeploymentVersion]:
    obj = expect_object(raw, label="Worker deployments", error=DeployError)
    entries = require_list(obj, "deployments", label="Worker deployments", error=DeployError)
    require(entries, "Expected at least one Worker deployment.")
    first = expect_object(entries[0], label="Worker deployments[0]", error=DeployError)
    raw_versions = require_list(first, "versions", label="Worker deployments[0]", error=DeployError)
    versions: list[DeploymentVersion] = []
    for index, item in enumerate(raw_versions):
        label = f"Worker deployments[0].versions[{index}]"
        version_obj = expect_object(item, label=label, error=DeployError)
        versions.append(
            DeploymentVersion(
                version_id=require_str(version_obj, "version_id", label=label, non_empty=True, error=DeployError),
                percentage=require_number(version_obj, "percentage", label=label, error=DeployError),
            )
        )
    return versions


def parse_worker_settings(raw: object) -> WorkerSettings:
    obj = expect_object(raw, label="Worker settings", error=DeployError)
    obs = optional_object(obj, "observability", label="Worker settings", error=DeployError)
    logs = optional_object(obs, "logs", label="Worker observability", error=DeployError)
    traces = optional_object(obs, "traces", label="Worker observability", error=DeployError)
    raw_bindings = require_list(obj, "bindings", label="Worker settings", error=DeployError)
    bindings: list[WorkerBinding] = []
    for index, item in enumerate(raw_bindings):
        label = f"Worker settings.bindings[{index}]"
        binding_obj = expect_object(item, label=label, error=DeployError)
        bindings.append(
            WorkerBinding(
                name=require_str(binding_obj, "name", label=label, non_empty=True, error=DeployError),
                kind=require_str(binding_obj, "type", label=label, non_empty=True, error=DeployError),
                service=optional_str(binding_obj, "service", label=label, error=DeployError),
                text=optional_str(binding_obj, "text", label=label, error=DeployError),
                raw=binding_obj,
            )
        )
    return WorkerSettings(
        logpush=optional_bool(obj, "logpush", label="Worker settings", default=False, error=DeployError),
        observability=ObservabilityConfig(
            enabled=optional_bool(obs, "enabled", label="Worker observability", default=False, error=DeployError),
            logs_enabled=optional_bool(logs, "enabled", label="Worker observability.logs", default=False, error=DeployError),
            traces_enabled=optional_bool(traces, "enabled", label="Worker observability.traces", default=False, error=DeployError),
        ),
        bindings=tuple(bindings),
    )


def parse_subdomain_status(raw: object) -> SubdomainStatus:
    obj = expect_object(raw, label="Worker subdomain", error=DeployError)
    return SubdomainStatus(
        enabled=require_bool(obj, "enabled", label="Worker subdomain", error=DeployError),
        previews_enabled=require_bool(obj, "previews_enabled", label="Worker subdomain", error=DeployError),
    )


def parse_account_subdomain(raw: object) -> AccountSubdomain:
    obj = expect_object(raw, label="Cloudflare subdomain", error=DeployError)
    return AccountSubdomain(
        subdomain=require_str(obj, "subdomain", label="Cloudflare subdomain", non_empty=True, error=DeployError),
    )


def parse_custom_domains(raw: object) -> list[CustomDomain]:
    rows = expect_list(raw, label="Cloudflare custom domains", error=DeployError)
    domains: list[CustomDomain] = []
    for index, item in enumerate(rows):
        label = f"Cloudflare custom domains[{index}]"
        obj = expect_object(item, label=label, error=DeployError)
        domains.append(
            CustomDomain(
                hostname=require_str(obj, "hostname", label=label, non_empty=True, error=DeployError),
                service=require_str(obj, "service", label=label, non_empty=True, error=DeployError),
            )
        )
    return domains


def parse_wrangler_records(text: str, output_type: str) -> list[WranglerRecord]:
    records: list[WranglerRecord] = []
    for index, line in enumerate(text.splitlines()):
        if not line.strip():
            continue
        label = f"Wrangler output line {index + 1}"
        obj = expect_object(decode_json(line, label=label, error=DeployError), label=label, error=DeployError)
        record_type = require_str(obj, "type", label=label, non_empty=True, error=DeployError)
        if record_type == output_type:
            version_id: str | None = require_str(obj, "version_id", label=label, non_empty=True, error=DeployError)
        else:
            version_id = optional_str(obj, "version_id", label=label, error=DeployError)
        records.append(WranglerRecord(record_type=record_type, version_id=version_id))
    return records


def child_environment(**settings: str) -> dict[str, str]:
    return {**{key: os.environ[key] for key in CHILD_ENVIRONMENT if key in os.environ}, **settings}


def run_collector(action: str, name: str, timeout: int) -> None:
    subprocess.run([*COLLECTOR_COMMAND, action, name], env=child_environment(), check=True, timeout=timeout)


def interrupted(signum: int, _frame: object) -> None:
    # Let cleanup run after the first interrupt, even if the runner sends both
    # SIGINT and SIGTERM. The hourly sweep covers hard termination.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise DeployError(f"Deploy interrupted by signal {signum}.")


def cloudflare(path: str, method: str = "GET", missing_ok: bool = False) -> object:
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
            raw = load_json_stream(response, label=f"Cloudflare {method} response", error=DeployError)
    except urllib.error.HTTPError as error:
        if missing_ok and error.code == 404:
            return None
        raise DeployError(f"Cloudflare {method} failed (HTTP {error.code}).") from None
    payload = expect_object(raw, label=f"Cloudflare {method} response", error=DeployError)
    require(
        require_bool(payload, "success", label=f"Cloudflare {method} response", error=DeployError) is True,
        f"Cloudflare {method} failed.",
    )
    return require_field(payload, "result", label=f"Cloudflare {method} response", error=DeployError)


def wrangler(
    *args: str,
    output_type: str | None = None,
    config: Path = APP / "wrangler.toml",
    analytics_token: str | None = None,
    timeout: int = 300,
) -> str | None:
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "wrangler.jsonl"
        if analytics_token is not None:
            secrets = Path(directory) / "secrets.json"
            secrets.write_text(json.dumps({ANALYTICS_BINDING: analytics_token}))
            args = (*args, "--secrets-file", str(secrets))
        result = subprocess.run(
            [str(WRANGLER), *args, "--config", str(config)],
            env=child_environment(WRANGLER_OUTPUT_FILE_PATH=str(output), WRANGLER_SEND_METRICS="false", CI="true"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        # Wrangler output can include live binding values and private hostnames.
        require(result.returncode == 0, f"Wrangler {args[0]} failed (exit {result.returncode}).")
        if output_type:
            require(output.exists(), "Wrangler did not report a release version.")
            records = parse_wrangler_records(output.read_text(), output_type)
            versions = [r.version_id for r in records if r.record_type == output_type and r.version_id is not None]
            require(len(versions) == 1, "Wrangler did not report exactly one release version.")
            return str(UUID(versions[0]))
    return None


def verify_observability(settings: WorkerSettings) -> None:
    obs = settings.observability
    require(
        not settings.logpush
        and not obs.enabled
        and not obs.logs_enabled
        and not obs.traces_enabled,
        "Workers Logs or Traces are enabled.",
    )


def active_version(script: str) -> str:
    versions = parse_active_deployment(cloudflare(f"{script}/deployments"))
    require(len(versions) == 1 and versions[0].percentage == 100, "Expected one active version at 100%.")
    return str(UUID(versions[0].version_id))


def probe(hostname, path, headers=None, *, read_limit=32, deadline):
    timeout = max(1, min(10, deadline - time.monotonic()))
    with closing(http.client.HTTPSConnection(hostname, timeout=timeout)) as connection:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read(read_limit)


def wait_for_smoke(check, seconds=60):
    """Repeats the whole check until one attempt returns None instead of a fixed label for what failed."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            failed = check(deadline)
        except (OSError, http.client.HTTPException):
            failed = "connection"
        if failed is None:
            return
        if time.monotonic() + 3 > deadline:
            raise DeployError(f"Console HTTP smoke failed: {failed}.")
        time.sleep(3)


def page_is_tagged(headers, body, analytics_token):
    expected = f"""src="{BEACON_SCRIPT}" data-cf-beacon='{{"token":"{analytics_token}","spa":false}}'""".encode()
    directives = {
        parts[0]: parts[1:]
        for directive in headers.get("Content-Security-Policy", "").split(";")
        if (parts := directive.split())
    }
    return (
        headers.get("Content-Type", "").startswith("text/html")
        and len(body) <= 65536 and body.count(b"data-cf-beacon=") == 1 and expected in body
        and directives.get("script-src") == ["'self'", BEACON_SCRIPT]
        and directives.get("connect-src") == ["'self'", BEACON_COLLECTOR]
        and headers.get("Referrer-Policy") == "no-referrer"
    )


def staging_config(name: str, collector: str) -> dict[str, object]:
    source = expect_object(
        tomllib.loads((APP / "wrangler.toml").read_text()),
        label="wrangler.toml",
        error=DeployError,
    )
    env_table = require_object(source, "env", label="wrangler.toml", error=DeployError)
    staging = require_object(env_table, "staging", label="wrangler.toml.env", error=DeployError)
    assets = require_object(staging, "assets", label="wrangler.toml.env.staging", error=DeployError)
    obs = require_object(staging, "observability", label="wrangler.toml.env.staging", error=DeployError)
    obs_logs = require_object(obs, "logs", label="wrangler.toml.env.staging.observability", error=DeployError)
    obs_traces = require_object(obs, "traces", label="wrangler.toml.env.staging.observability", error=DeployError)
    assets_dir = require_str(assets, "directory", label="wrangler.toml.env.staging.assets", non_empty=True, error=DeployError)
    return {
        "name": name,
        "main": str(APP / require_str(source, "main", label="wrangler.toml", non_empty=True, error=DeployError)),
        "compatibility_date": require_str(source, "compatibility_date", label="wrangler.toml", non_empty=True, error=DeployError),
        "workers_dev": require_bool(staging, "workers_dev", label="wrangler.toml.env.staging", error=DeployError),
        "preview_urls": require_bool(staging, "preview_urls", label="wrangler.toml.env.staging", error=DeployError),
        "routes": require_list(staging, "routes", label="wrangler.toml.env.staging", error=DeployError),
        "services": [{"binding": "TELEMETRY", "service": collector}],
        "logpush": False,
        "assets": {
            "directory": str(APP / assets_dir),
            "binding": require_str(assets, "binding", label="wrangler.toml.env.staging.assets", non_empty=True, error=DeployError),
            "run_worker_first": require_bool(assets, "run_worker_first", label="wrangler.toml.env.staging.assets", error=DeployError),
        },
        "observability": {
            "enabled": require_bool(obs, "enabled", label="wrangler.toml.env.staging.observability", error=DeployError),
            "logs": {"enabled": require_bool(obs_logs, "enabled", label="wrangler.toml.env.staging.observability.logs", error=DeployError)},
            "traces": {"enabled": require_bool(obs_traces, "enabled", label="wrangler.toml.env.staging.observability.traces", error=DeployError)},
        },
    }


def stage() -> None:
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    require(re.fullmatch(r"[0-9]{1,20}", run_id) and re.fullmatch(r"[0-9]{1,4}", attempt), "Invalid run identifier.")
    name = f"ts-velmora-console{run_id}r{attempt}-console"
    collector = f"ts-velmora-console{run_id}r{attempt}-telemetry"
    script = f"workers/scripts/{name}"
    require(cloudflare(f"workers/scripts/{collector}/settings", missing_ok=True) is None,
            "Staging collector already exists.")
    require(cloudflare(f"{script}/settings", missing_ok=True) is None, "Staging Worker already exists.")
    subdomain = parse_account_subdomain(cloudflare("workers/subdomain")).subdomain
    require(re.fullmatch(r"[a-z0-9-]{1,63}", subdomain), "Invalid workers.dev subdomain.")
    hostname = f"{name}.{subdomain}.workers.dev"

    def denied(deadline):
        for path in PROBE_PATHS:
            status, headers, body = probe(hostname, path, deadline=deadline)
            if (status != 403 or body != b"Forbidden" or headers.get("Cache-Control") != "no-store"
                    or "frame-ancestors 'none'" not in headers.get("Content-Security-Policy", "")):
                return f"signed-out {path} (HTTP {status})"
        return None

    try:
        run_collector("deploy", collector, timeout=240)
        with tempfile.TemporaryDirectory() as directory:
            generated = Path(directory) / "wrangler.json"
            generated.write_text(json.dumps(staging_config(name, collector)))
            version = wrangler("deploy", output_type="deploy", config=generated)
        settings = parse_worker_settings(cloudflare(f"{script}/settings"))
        verify_observability(settings)
        require(
            {(b.name, b.kind) for b in settings.bindings} == {("ASSETS", "assets"), ("TELEMETRY", "service")}
            and next(b for b in settings.bindings if b.name == "TELEMETRY").service == collector,
            "Stage must have only static assets and the isolated collector.",
        )
        public = parse_subdomain_status(cloudflare(f"{script}/subdomain"))
        require(public.enabled and not public.previews_enabled, "Unexpected staging endpoint settings.")
        require(active_version(script) == version, "The staged version is not active.")
        wait_for_smoke(denied)
    finally:
        try:
            if cloudflare(f"{script}/settings", missing_ok=True) is not None:
                cloudflare(script, "DELETE", missing_ok=True)
            require(cloudflare(f"{script}/settings", missing_ok=True) is None, "Staging Worker still exists.")
            print(f"Cleanup verified for {name}.", flush=True)
        finally:
            run_collector("delete", collector, timeout=120)

    print(f"Commit {os.environ['GITHUB_SHA']} staged as {version} on {name} (workers.dev).")
    print("Page, static assets and API returned the console's protected 403. Logs and Traces were off.")


def production() -> None:
    started = time.monotonic()
    analytics_token = os.environ.get(ANALYTICS_BINDING, "")
    require(re.fullmatch(r"[a-f0-9]{32}", analytics_token), "A valid Web Analytics site token is required.")
    script = f"workers/scripts/{PRODUCTION}"
    previous = active_version(script)
    before = parse_worker_settings(cloudflare(f"{script}/settings"))
    verify_observability(before)
    run_collector("verify", COLLECTOR, timeout=120)
    bindings = {binding.name: binding for binding in before.bindings}
    required = {
        "ACCESS_AUD": "plain_text", "ACCESS_TEAM_DOMAIN": "plain_text", "ALLOWED_EMAILS": "plain_text",
        "S3_HOST": "plain_text", "S3_ACCESS_KEY_ID": "secret_text", "S3_SECRET_ACCESS_KEY": "secret_text",
        "ADMIN_TOKEN": "secret_text", "ASSETS": "assets", "S3": "service",
    }
    require(
        all((b := bindings.get(name)) is not None and b.kind == kind for name, kind in required.items()),
        "The existing console is missing required bindings.",
    )
    subdomain = parse_subdomain_status(cloudflare(f"{script}/subdomain"))
    require(not subdomain.enabled and not subdomain.previews_enabled, "Production public previews must be off.")
    domains = [d.hostname for d in parse_custom_domains(cloudflare("workers/domains")) if d.service == PRODUCTION]
    require(len(domains) == 1, "Expected one existing production custom domain.")
    access_team = bindings["ACCESS_TEAM_DOMAIN"].text
    require(access_team is not None and re.fullmatch(r"[a-z0-9-]+\.cloudflareaccess\.com", access_team),
            "Invalid Access team domain.")
    client_id = os.environ.get("CONSOLE_SMOKE_ACCESS_CLIENT_ID", "")
    client_secret = os.environ.get("CONSOLE_SMOKE_ACCESS_CLIENT_SECRET", "")
    require(re.fullmatch(r"[\w.-]{8,128}", client_id, re.ASCII) and re.fullmatch(r"[\w.-]{16,256}", client_secret, re.ASCII),
            "The console smoke service token is required.")

    # One release, the first that carries the service-token check, runs while the
    # active version cannot yet accept the token. The pre-upload and rollback
    # smokes of that release fall back to the unauthenticated Access redirect;
    # the smoke of the promoted version always takes the full token path.
    bootstrap = os.environ.get("CONSOLE_SMOKE_BOOTSTRAP") == "1"

    def production_smoke(deadline, promoted=None, strict=True):
        hostname = domains[0]
        status, headers, _ = probe(hostname, "/", deadline=deadline)
        redirect = urlsplit(headers.get("Location", ""))
        if status != 302 or redirect.scheme != "https" or redirect.hostname != access_team:
            return f"signed-out / (HTTP {status})"
        if bootstrap and not strict:
            return None
        # Access can refuse its own session cookie from a machine identity, so
        # every authenticated request carries the service token itself.
        service_token = {"CF-Access-Client-Id": client_id, "CF-Access-Client-Secret": client_secret}
        checks = [("/api/session", "application/json"), ("/app.js", "javascript"), ("/api/buckets", "application/json")]
        if promoted is not None:
            checks.append(("/", "text/html"))
        for path, content_type in checks:
            status, headers, body = probe(
                hostname, path, service_token, read_limit=65537 if path == "/" else 32, deadline=deadline)
            served = headers.get(VERSION_HEADER)
            if (status == 200 and content_type in headers.get("Content-Type", "") and body
                    and (promoted is None or served == promoted)
                    and (path != "/" or page_is_tagged(headers, body, analytics_token))):
                continue
            if promoted is None:
                return f"signed-in {path} (HTTP {status})"
            origin = "the new version" if served == promoted else "another version" if served else "an unknown version"
            return f"signed-in {path} (HTTP {status} from {origin})"
        return None

    if "TELEMETRY" in bindings:
        require(bindings["TELEMETRY"].kind == "service" and bindings["TELEMETRY"].service == COLLECTOR,
                "The production console points to an unexpected collector.")
    wait_for_smoke(lambda deadline: production_smoke(deadline, strict=not bootstrap))
    print(f"Previous production version: {previous}.", flush=True)
    version = wrangler(
        "versions", "upload", "--env", "", "--keep-vars",
        # The next deploy reads both to know which commit serves.
        "--var", f"{RELEASE_BINDING}:{os.environ['GITHUB_SHA']}", "--tag", os.environ["GITHUB_SHA"],
        output_type="version-upload", analytics_token=analytics_token,
    )
    require(version is not None, "Wrangler did not report a release version.")
    require(active_version(script) == previous, "Production changed while uploading the release.")
    promoting = time.monotonic()
    require(promoting - started <= RELEASE_SECONDS - VERIFY_SECONDS - ROLLBACK_SECONDS,
            "Too little time is left to verify and roll back this release.")
    try:
        wrangler("versions", "deploy", f"{version}@100%", "--env", "", "--yes", timeout=VERIFY_SECONDS)
        require(active_version(script) == version, "The promoted version is not active.")
        after = parse_worker_settings(cloudflare(f"{script}/settings"))
        verify_observability(after)
        promoted_bindings = {b.name: b for b in after.bindings}
        relay = promoted_bindings.get("TELEMETRY")
        analytics = promoted_bindings.pop(ANALYTICS_BINDING, None)
        require(
            analytics is not None and analytics.kind == "secret_text",
            "The promoted console is missing its Web Analytics binding.",
        )
        version_meta = promoted_bindings.pop(VERSION_BINDING, None)
        require(
            version_meta is not None and version_meta.kind == "version_metadata",
            "The promoted console cannot report its version.",
        )
        release = promoted_bindings.pop(RELEASE_BINDING, None)
        require(
            release is not None and release.text == os.environ["GITHUB_SHA"],
            "The promoted console does not name its commit.",
        )
        bindings.pop(ANALYTICS_BINDING, None)
        bindings.pop(RELEASE_BINDING, None)
        bindings.pop(VERSION_BINDING, None)
        require(
            relay is not None and relay.kind == "service" and relay.service == COLLECTOR
            and {k: v.raw for k, v in promoted_bindings.items() if k != "TELEMETRY"}
            == {k: v.raw for k, v in bindings.items() if k != "TELEMETRY"},
            "Production bindings did not match the previous configuration plus the private collector, analytics token, "
            "version and commit.",
        )
        require(parse_subdomain_status(cloudflare(f"{script}/subdomain")) == subdomain,
                "Production preview settings changed.")
        # The control plane reports 100% before every request reaches the new version.
        wait_for_smoke(lambda deadline: production_smoke(deadline, version),
                       promoting + VERIFY_SECONDS - time.monotonic())
        require(active_version(script) == version, "The promoted version did not stay active.")
    except Exception as error:
        # Any failure to verify the promoted build requires rollback if it is
        # still active. Never roll back a version deployed by another writer.
        try:
            current = active_version(script)
        except Exception:
            raise DeployError("Unable to confirm the active version for automatic rollback.") from error
        if current == version:
            wrangler("rollback", previous, "--env", "", "--yes", "--message", "Protected console deploy failed verification")
            require(active_version(script) == previous, "Automatic rollback did not restore the previous version.")
            print(f"Restored production version {previous}.", flush=True)
            wait_for_smoke(lambda deadline: production_smoke(deadline, strict=not bootstrap))
        elif current != previous:
            raise DeployError("A different production version is active. Automatic rollback stopped.") from error
        raise
    print(f"Commit {os.environ['GITHUB_SHA']} promoted as {version}. Authenticated console and S3 smoke and Web Analytics tag passed, native telemetry is off.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("staging", "production"))
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        {"staging": stage, "production": production}[parser.parse_args().target]()
    except DeployError as error:
        raise SystemExit(str(error)) from None
    except Exception:
        raise SystemExit("Deploy could not verify the provider response or complete the command.") from None
