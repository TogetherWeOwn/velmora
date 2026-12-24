#!/usr/bin/env python3
"""Deploy and verify the private telemetry receiver."""

import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from uuid import UUID

_BOUNDARY_DIR = str(Path(__file__).resolve().parents[2] / ".github/scripts")
if _BOUNDARY_DIR not in sys.path:
    sys.path.insert(0, _BOUNDARY_DIR)

from json_boundary import (
    JsonObject,
    JsonValue,
    expect_list,
    expect_object,
    load_json_stream,
    optional_bool,
    optional_object,
    optional_str,
    optional_value,
    require_bool,
    require_list,
    require_number,
    require_str,
)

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


@dataclass(frozen=True)
class DeploymentVersion:
    version_id: str
    percentage: float


@dataclass(frozen=True)
class StreamConfig:
    enabled: bool
    persist: bool | None
    head_sampling_rate: int | float | None
    invocation_logs: bool | None


@dataclass(frozen=True)
class ObservabilitySettings:
    enabled: bool
    redact_query_string: bool
    logs: StreamConfig
    traces: StreamConfig


@dataclass(frozen=True)
class CollectorSettings:
    bindings: list[JsonValue]
    logpush: bool
    observability: ObservabilitySettings


@dataclass(frozen=True)
class SubdomainStatus:
    enabled: bool
    previews_enabled: bool


@dataclass(frozen=True)
class CustomDomain:
    service: str


@dataclass(frozen=True)
class VersionDetails:
    message: str | None


def _optional_bool_or_none(obj: JsonObject, key: str, label: str) -> bool | None:
    value = optional_value(obj, key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise DeployError(f"{label}.{key} must be a boolean")
    return value


def _optional_number_or_none(obj: JsonObject, key: str, label: str) -> int | float | None:
    value = optional_value(obj, key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DeployError(f"{label}.{key} must be a number")
    return value


def _parse_stream(raw: JsonObject, label: str) -> StreamConfig:
    return StreamConfig(
        enabled=optional_bool(raw, "enabled", label=label, default=False, error=DeployError),
        persist=_optional_bool_or_none(raw, "persist", label),
        head_sampling_rate=_optional_number_or_none(raw, "head_sampling_rate", label),
        invocation_logs=_optional_bool_or_none(raw, "invocation_logs", label),
    )


def parse_active_deployment(raw: object) -> list[DeploymentVersion]:
    obj = expect_object(raw, label="collector deployments", error=DeployError)
    entries = require_list(obj, "deployments", label="collector deployments", error=DeployError)
    if not entries:
        raise DeployError("Expected at least one collector deployment.")
    first = expect_object(entries[0], label="collector deployments[0]", error=DeployError)
    raw_versions = require_list(first, "versions", label="collector deployments[0]", error=DeployError)
    versions: list[DeploymentVersion] = []
    for index, item in enumerate(raw_versions):
        label = f"collector deployments[0].versions[{index}]"
        version_obj = expect_object(item, label=label, error=DeployError)
        versions.append(
            DeploymentVersion(
                version_id=require_str(version_obj, "version_id", label=label, non_empty=True, error=DeployError),
                percentage=require_number(version_obj, "percentage", label=label, error=DeployError),
            )
        )
    return versions


def parse_collector_settings(raw: object) -> CollectorSettings:
    obj = expect_object(raw, label="collector settings", error=DeployError)
    obs = optional_object(obj, "observability", label="collector settings", error=DeployError)
    return CollectorSettings(
        bindings=require_list(obj, "bindings", label="collector settings", error=DeployError),
        logpush=optional_bool(obj, "logpush", label="collector settings", default=False, error=DeployError),
        observability=ObservabilitySettings(
            enabled=optional_bool(obs, "enabled", label="collector observability", default=False, error=DeployError),
            redact_query_string=optional_bool(
                obs, "redact_query_string", label="collector observability", default=False, error=DeployError,
            ),
            logs=_parse_stream(
                optional_object(obs, "logs", label="collector observability", error=DeployError),
                "collector observability.logs",
            ),
            traces=_parse_stream(
                optional_object(obs, "traces", label="collector observability", error=DeployError),
                "collector observability.traces",
            ),
        ),
    )


def parse_subdomain_status(raw: object) -> SubdomainStatus:
    obj = expect_object(raw, label="collector subdomain", error=DeployError)
    return SubdomainStatus(
        enabled=require_bool(obj, "enabled", label="collector subdomain", error=DeployError),
        previews_enabled=require_bool(obj, "previews_enabled", label="collector subdomain", error=DeployError),
    )


def parse_custom_domains(raw: object) -> list[CustomDomain]:
    rows = expect_list(raw, label="collector custom domains", error=DeployError)
    domains: list[CustomDomain] = []
    for index, item in enumerate(rows):
        label = f"collector custom domains[{index}]"
        obj = expect_object(item, label=label, error=DeployError)
        domains.append(
            CustomDomain(service=require_str(obj, "service", label=label, non_empty=True, error=DeployError))
        )
    return domains


def parse_version_details(raw: object) -> VersionDetails:
    obj = expect_object(raw, label="collector version details", error=DeployError)
    annotations = optional_object(obj, "annotations", label="collector version details", error=DeployError)
    return VersionDetails(
        message=optional_str(annotations, "workers/message", label="collector version annotations", error=DeployError),
    )


def api(path: str, method: str = "GET", missing_ok: bool = False) -> object:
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
            raw = load_json_stream(response, label=f"Cloudflare collector {method} response", error=DeployError)
    except HTTPError as error:
        if missing_ok and error.code == 404:
            return None
        raise DeployError(f"Cloudflare collector {method} failed (HTTP {error.code}).") from None
    body = expect_object(raw, label=f"Cloudflare collector {method} response", error=DeployError)
    if not require_bool(body, "success", label=f"Cloudflare collector {method} response", error=DeployError):
        raise DeployError(f"Cloudflare collector {method} failed.")
    return optional_value(body, "result")


def active_version(script: str, missing_ok: bool = False) -> str | None:
    deployments = api(f"{script}/deployments", missing_ok=missing_ok)
    if deployments is None:
        return None
    versions = parse_active_deployment(deployments)
    if len(versions) != 1 or versions[0].percentage != 100:
        raise DeployError("Expected one collector version at 100%.")
    return str(UUID(versions[0].version_id))


def release_message() -> str:
    digest = hashlib.sha256()
    for source in ("wrangler.toml", "worker.mjs", "schema.mjs"):
        digest.update(hashlib.sha256((HERE / source).read_bytes()).digest())
    return f"telemetry sha256 {digest.hexdigest()}"


def verify(name: str, expected_version: str | None = None) -> None:
    script = f"workers/scripts/{name}"
    settings = parse_collector_settings(api(f"{script}/settings"))
    obs = settings.observability
    endpoints = parse_subdomain_status(api(f"{script}/subdomain"))
    domains = parse_custom_domains(api(f"workers/domains?service={name}"))
    if (settings.bindings != [] or settings.logpush
            or endpoints.enabled or endpoints.previews_enabled
            or any(domain.service == name for domain in domains)
            or not obs.enabled or not obs.redact_query_string
            or not obs.logs.enabled or obs.logs.invocation_logs is not False
            or not obs.traces.enabled
            or any(stream.persist is not True or stream.head_sampling_rate != 1
                   for stream in (obs.logs, obs.traces))):
        raise DeployError("Collector settings did not match the private observability configuration.")
    current = active_version(script)
    if current is None:
        raise DeployError("Expected an active collector version.")
    if expected_version is not None and current != expected_version:
        raise DeployError("Expected collector version is not active.")
    print(f"Verified private collector {name} at {current}.")


def has_release_message(script: str, version: str, message: str) -> bool:
    details = parse_version_details(api(f"{script}/versions/{version}"))
    return details.message == message


def wrangler(name: str, *args: str) -> None:
    environment = {key: os.environ[key] for key in WRANGLER_SETTINGS if key in os.environ}
    result = subprocess.run(
        [str(WRANGLER), *args, "--config", str(HERE / "wrangler.toml"), "--name", name],
        env={**environment, "WRANGLER_SEND_METRICS": "false"},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=180, check=False,
    )
    if result.returncode:
        raise DeployError(f"Collector {args[0]} failed (Wrangler exit {result.returncode}).")


def deploy(name: str, stage: bool) -> None:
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
        if current is None:
            raise DeployError("Active collector did not match this release.")
        if not has_release_message(script, current, message):
            raise DeployError("Active collector did not match this release.")
        candidate = current
        verify(name, candidate)
    except Exception:
        if previous is not None:
            current = active_version(script)
            if current != previous:
                is_candidate = (
                    current == candidate if candidate is not None
                    else current is not None and has_release_message(script, current, message)
                )
                if not is_candidate:
                    raise DeployError("A different collector release is active. Automatic rollback stopped.") from None
                wrangler(name, "rollback", previous, "--yes", "--message", "Collector verification failed")
                verify(name, previous)
                print(f"Restored collector version {previous}.")
        raise


def main() -> None:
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
