"""Shared self-checking procedure engine for Velmora S3 bridge operations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import datetime
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_REFUSED = 2

SAFE_INT_MAX = 2**53 - 1
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


class OpsRefusal(Exception):
    """Raised when a precondition fails closed before any mutation."""


class OpsFailure(Exception):
    """Raised when an action or post-check fails."""


class NoAnswer(OpsFailure):
    """Raised when a request got no complete answer. The server may still have done it."""


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    data: dict | None = None


@dataclass
class ActionRecord:
    action: str
    applied: bool
    detail: str
    data: dict | None = None


@dataclass
class RollbackPlan:
    command: str
    notes: str = ""
    automated: bool = False


@dataclass
class StepReport:
    command: str
    mode: str
    ok: bool
    pre_checks: list[CheckResult] = field(default_factory=list)
    actions: list[ActionRecord] = field(default_factory=list)
    post_checks: list[CheckResult] = field(default_factory=list)
    rollback: RollbackPlan = field(default_factory=lambda: RollbackPlan(command=""))
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def read_secret_file(path: str | Path, *, label: str = "secret file") -> str:
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError as exc:
        raise OpsRefusal(f"{label} unreadable: {exc.strerror}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise OpsRefusal(f"{label} must be a regular file, not a symlink or directory")
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise OpsRefusal(f"{label} must have mode 0600")
    try:
        val = p.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise OpsRefusal(f"{label} unreadable: {reason}") from exc
    if not val:
        raise OpsRefusal(f"{label} is empty")
    return val


def parse_env_file(path: str | Path, *, label: str = "env file") -> dict[str, str]:
    raw = read_secret_file(path, label=label)
    env: dict[str, str] = {}
    for lineno, line in enumerate(raw.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise OpsRefusal(f"{label} line {lineno} is not KEY=VALUE")
        k, v = s.split("=", 1)
        k = k.strip()
        if not KEY_RE.match(k):
            raise OpsRefusal(f"{label} line {lineno} has invalid variable name")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        env[k] = v
    return env


def split_lf(raw: str) -> list[str]:
    """Split lines on LF only so U+0085 and U+2028 stay intact inside JSON strings."""
    return [line[:-1] if line.endswith("\r") else line for line in raw.split("\n")]


def read_text_file(path: str | Path, *, label: str = "file") -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise OpsRefusal(f"{label} unreadable: {reason}") from exc


def read_lines_file(path: str | Path, *, label: str = "list file", allow_empty: bool = False) -> list[str]:
    raw = read_text_file(path, label=label)
    lines = [s.strip() for s in split_lf(raw) if s.strip()]
    if not allow_empty and not lines:
        raise OpsRefusal(f"{label} is empty")
    return lines


def read_json_file(path: str | Path, *, label: str = "JSON file") -> object:
    raw = read_text_file(path, label=label)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OpsRefusal(f"{label} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc


MAX_OBJECT_EXTENTS_LIMIT = 192 * 4_096
CATALOGUE_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
TENANT_QUOTA_CUTOFF_RE = re.compile(r"^from:([1-9][0-9]*)$")

# Defaults from crates/velmora-bridge/src/config.rs, gate.rs, workers/s3-bridge/src/env.rs, and deploy-production.yml.
SWITCH_VAR_DEFAULTS: dict[str, str] = {
    "VERIFY_MODE": "body",
    "RECORD_LAYOUT": "flat",
    "RELEASE_AT_VERIFY": "off",
    "RECOVERY_COPY": "off",
    "RECOVERY_COPY_PARALLEL_FRESH": "off",
    "SCRUB": "off",
    "EVICTION": "on",
    "SCRUB_REPLAN": "off",
    "MGMT_ENTRY": "off",
    "TENANT_QUOTAS": "off",
    "MGMT_OBJECTS_PRESIGN": "false",
    "INTENT_SWEEP": "off",
    "GC_ORPHANS": "off",
    "DEFER_PART_STAMPS": "off",
    "PACKED_PLANS": "off",
    "PARITY": "off",
    "VERIFY_OVERLAP": "off",
    "COLD_FILL": "reread",
    "REPLAY_READ_AHEAD": "off",
    "MAX_OBJECT_EXTENTS": "10000",
    "SAFETY_READ_ONLY": "off",
    "BUCKET_CORS": "off",
    "BUCKET_VERSIONING": "off",
    "PERMITS": "d1",
    "PERMIT_GATES": "account",
    "PERMIT_SHARDS": "1",
    "D1_ROLLBACK_RETIRED": "0",
    "DEV_TRUST_HTTP": "0",
}


# A default alone does not establish that a switch has a validation rule.
REQUIRED_U32 = {"REQUIRED_BACKBONES", "SAFETY_MIN_AGE_SECS", "VERIFY_DELAY_SECS"}
SCRUB_DEPLOY_BOUNDS = {
    "SCRUB_INTERVAL_DAYS": (1, 3650),
    "SCRUB_FULL_INTERVAL_DAYS": (1, 3650),
    "SCRUB_AGE_SAMPLE_PER_WEEK": (0, 1000),
    "SCRUB_REPAIRS_PER_RUN": (0, 10_000),
    "SCRUB_REPLAN_RECOVERY": (0, 8),
}
OPTIONAL_BOUNDS = {
    **SCRUB_DEPLOY_BOUNDS,
    "POST_SOCKETS": (1, 8),
    "POST_BATCH_SIZE": (1, 5),
    "COLD_SOCKETS": (1, 8),
    "SCRUB_SOCKETS": (1, 8),
    "SCRUB_EXTENTS_PER_RUN": (8, 10_000),
    "SCRUB_RUN_SECS": (30, 290),
    "VERIFY_ESCALATE_SECS": (60, 30 * 86400),
    "PROPAGATION_GRACE_SECS": (0, 2**32 - 1),
    "METRICS_SAMPLE": (1, 10_000),
    "HOT_CAP_BYTES": (0, 2**63 - 1),
}
SUPPORTED_SWITCHES = REQUIRED_U32 | OPTIONAL_BOUNDS.keys() | {
    "ENVIRONMENT", "MAINTENANCE", "SAFETY_READ_ONLY", "EVICTION", "COLD_FILL",
    "GC_MODE", "INTENT_SWEEP", "GC_ORPHANS", "DEFER_PART_STAMPS", "PACKED_PLANS",
    "PARITY", "REPLAY_READ_AHEAD", "RELEASE_AT_VERIFY", "SCRUB", "SCRUB_REPLAN",
    "VERIFY_OVERLAP", "BUCKET_CORS", "BUCKET_VERSIONING", "RECOVERY_COPY",
    "RECOVERY_COPY_PARALLEL_FRESH", "MAX_OBJECT_EXTENTS", "RECORD_LAYOUT",
    "SERVER_SIDE_COPY", "DEV_TRUST_HTTP", "VERIFY_MODE", "CATALOG_BACKEND",
    "D1_ROLLBACK_RETIRED", "MGMT_ENTRY", "MGMT_OBJECTS_PRESIGN", "TENANT_QUOTAS",
    "PERMITS", "PERMIT_GATES", "PERMIT_SHARDS", "CATALOGUE_ID", "HOT_CAP_MODE",
    "RECOVERY_PREFIX", "TENANT_STORAGE_LIMIT_BYTES", "SCRUB_CONFIRM_SECS", "S3_HOSTS",
}


def effective_var(vars_map: dict[str, str], name: str) -> str | None:
    raw = vars_map.get(name)
    if raw is not None and raw != "":
        return raw
    return SWITCH_VAR_DEFAULTS.get(name)


def extract_version_vars(version_json: dict) -> dict[str, str]:
    """Extract Worker vars from a version JSON payload; refuse missing configuration evidence."""
    if not isinstance(version_json, dict):
        raise OpsRefusal("version JSON must be a JSON object")
    if isinstance(version_json.get("vars"), dict):
        return {str(k): str(v) for k, v in version_json["vars"].items()}
    resources = version_json.get("resources")
    bindings = resources.get("bindings") if isinstance(resources, dict) else None
    if not isinstance(bindings, list):
        raise OpsRefusal("version JSON must contain a 'vars' object or a 'resources.bindings' list")
    out: dict[str, str] = {}
    for b in bindings:
        if isinstance(b, dict) and b.get("type") == "plain_text" and "name" in b:
            out[str(b["name"])] = str(b.get("text", ""))
    return out


def read_real_data_ready() -> bool:
    """Read REAL_DATA_READY from crates/velmora-bridge/src/config.rs (fail closed if unreadable)."""
    cfg_path = Path(__file__).resolve().parents[3] / "crates" / "velmora-bridge" / "src" / "config.rs"
    try:
        text = cfg_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    m = re.search(r"(?:pub\s+)?const\s+REAL_DATA_READY\s*:\s*bool\s*=\s*(true|false)\s*;", text)
    return bool(m and m.group(1) == "true")


def check_admin_status(
    status: dict,
    *,
    maintenance: str | None = None,
    replay_unfinished: bool | None = None,
    replay_check_name: str = "replay_finished",
    catalogue_rolled_back: bool | None = None,
    stamp_check_name: str = "stamp_level",
    catalogue_id_mismatch: bool | None = None,
    write_fence_down: bool = False,
    gc_mode: str | None = None,
) -> list[CheckResult]:
    """Fail-closed /_admin/status checks requiring explicit presence and exact type/value."""
    checks: list[CheckResult] = []
    if maintenance is not None:
        reported = "maintenance" in status
        val = status.get("maintenance")
        checks.append(
            CheckResult(
                f"maintenance_{maintenance}",
                reported and val == maintenance,
                f"maintenance={val!r} reported={reported}",
            )
        )
    if replay_unfinished is not None:
        reported = "replay_unfinished" in status
        val = status.get("replay_unfinished")
        checks.append(
            CheckResult(
                replay_check_name,
                reported and val is replay_unfinished,
                f"replay_unfinished={val!r} reported={reported}",
            )
        )
    if catalogue_rolled_back is not None:
        reported = "catalogue_rolled_back" in status
        val = status.get("catalogue_rolled_back")
        checks.append(
            CheckResult(
                stamp_check_name,
                reported and val is catalogue_rolled_back,
                f"catalogue_rolled_back={val!r} reported={reported}",
            )
        )
    if catalogue_id_mismatch is not None:
        reported = "catalogue_id_mismatch" in status
        val = status.get("catalogue_id_mismatch")
        checks.append(
            CheckResult(
                "catalogue_id_matches",
                reported and val is catalogue_id_mismatch,
                f"catalogue_id_mismatch={val!r} reported={reported}",
            )
        )
    if write_fence_down:
        reported = "write_fence" in status
        val = status.get("write_fence")
        checks.append(
            CheckResult(
                "write_fence_down",
                reported and val is None,
                f"write_fence={val!r} reported={reported}",
            )
        )
    if gc_mode is not None:
        reported = "gc_mode" in status
        val = status.get("gc_mode")
        checks.append(
            CheckResult(
                f"gc_mode_{gc_mode}",
                reported and val == gc_mode,
                f"gc_mode={val!r} reported={reported}",
            )
        )
    return checks


def _parse_bounded_int(raw: str, name: str, lo: int, hi: int | None = None) -> tuple[bool, int | None, str]:
    if not re.fullmatch(r"\+?[0-9]+", raw):
        return False, None, f"{name}={raw!r} (must be an unsigned integer)"
    try:
        val = int(raw)
    except ValueError:
        return False, None, f"{name}={raw!r} (must be an integer)"
    if val < lo or (hi is not None and val > hi):
        bound = f"{lo}..={hi}" if hi is not None else f">={lo}"
        return False, val, f"{name}={val} (must be {bound})"
    return True, val, f"{name}={val}"


def validate_worker_vars(
    eff: dict[str, str],
    secret_names: set[str],
    *,
    real_data_ready: bool | None = None,
    parse_s3_hosts=None,
) -> list[CheckResult]:
    """Validate effective Worker vars against config.rs, env.rs, catalog_sql.rs, gate.rs, and deploy-production.yml."""
    checks: list[CheckResult] = []
    if real_data_ready is None:
        real_data_ready = read_real_data_ready()

    def _trimmed(name: str) -> str:
        val = effective_var(eff, name)
        return val.strip() if isinstance(val, str) else ""

    for name in SUPPORTED_SWITCHES.intersection(eff):
        if not isinstance(eff[name], str):
            raise OpsRefusal(f"{name} must be a string")

    env_raw = eff.get("ENVIRONMENT")
    if env_raw is not None:
        checks.append(CheckResult("environment_valid", env_raw in ("dev", "prod"), f"ENVIRONMENT={env_raw!r} (must be 'dev' or 'prod')"))
    is_dev = env_raw == "dev"

    # These workflow inputs are checked before the Worker trims them.
    if not is_dev:
        for name in (
            "RECOVERY_COPY", "RECOVERY_COPY_PARALLEL_FRESH", "VERIFY_MODE",
            "RECORD_LAYOUT", "RELEASE_AT_VERIFY", "SCRUB", "EVICTION",
            "SCRUB_REPLAN", "D1_ROLLBACK_RETIRED", "MGMT_ENTRY", "MGMT_OBJECTS_PRESIGN",
        ):
            if name in eff and eff[name] != eff[name].strip():
                raise OpsRefusal(f"{name} contains surrounding whitespace")
        if eff.get("D1_ROLLBACK_RETIRED") == "0":
            raise OpsRefusal("production D1_ROLLBACK_RETIRED must be unset or 1")

    hot_mode = _trimmed("HOT_CAP_MODE")
    checks.append(CheckResult("hot_cap_mode_valid", hot_mode in ("", "fixed", "shadow", "adaptive"), f"HOT_CAP_MODE={hot_mode!r}"))

    copying = _trimmed("RECOVERY_COPY") == "on"
    prefix = eff.get("RECOVERY_PREFIX", "")
    if copying or (prefix and not is_dev):
        if is_dev:
            valid_prefix = re.fullmatch(r"(?:[a-z0-9_-]+/)+", prefix.strip()) is not None
        else:
            segment = r"[a-z0-9](?:[a-z0-9_-]{0,30}[a-z0-9])?"
            valid_prefix = len(prefix) <= 64 and re.fullmatch(rf"(?:{segment}/)+", prefix) is not None
        checks.append(CheckResult("recovery_prefix_valid", valid_prefix, f"RECOVERY_PREFIX={prefix!r}"))

    maint_raw = eff.get("MAINTENANCE")
    if maint_raw is not None:
        checks.append(CheckResult("maintenance_valid", maint_raw in ("off", "restore"), f"MAINTENANCE={maint_raw!r} (must be 'off' or 'restore')"))
    maint_eff = maint_raw if maint_raw is not None else ""

    sro_raw = _trimmed("SAFETY_READ_ONLY")
    checks.append(CheckResult("safety_read_only_valid", sro_raw in ("", "off", "on"), f"SAFETY_READ_ONLY={sro_raw!r} (must be '', 'off', or 'on')"))
    if sro_raw == "on":
        checks.append(CheckResult("safety_read_only_requires_restore", maint_eff == "restore", f"SAFETY_READ_ONLY='on' MAINTENANCE={maint_eff!r}"))

    evict_raw = _trimmed("EVICTION")
    checks.append(CheckResult("eviction_valid", evict_raw in ("", "on", "paused"), f"EVICTION={evict_raw!r} (must be '', 'on', or 'paused')"))

    cold_fill_raw = _trimmed("COLD_FILL")
    checks.append(CheckResult("cold_fill_valid", cold_fill_raw in ("", "reread", "always"), f"COLD_FILL={cold_fill_raw!r} (must be '', 'reread', or 'always')"))

    gc_raw = eff.get("GC_MODE")
    if gc_raw is not None:
        checks.append(CheckResult("gc_mode_valid", gc_raw in ("off", "disposable", "full"), f"GC_MODE={gc_raw!r} (must be 'off', 'disposable', or 'full')"))
    gc_eff = gc_raw if gc_raw is not None else ""

    for sw in (
        "INTENT_SWEEP",
        "GC_ORPHANS",
        "DEFER_PART_STAMPS",
        "PACKED_PLANS",
        "PARITY",
        "REPLAY_READ_AHEAD",
        "RELEASE_AT_VERIFY",
        "SCRUB",
        "SCRUB_REPLAN",
        "VERIFY_OVERLAP",
        "BUCKET_CORS",
        "BUCKET_VERSIONING",
        "RECOVERY_COPY",
        "RECOVERY_COPY_PARALLEL_FRESH",
    ):
        sw_val = _trimmed(sw)
        if sw_val not in ("", "off", "on"):
            checks.append(CheckResult(f"{sw.lower()}_valid", False, f"{sw}={sw_val!r} (must be '', 'off', or 'on')"))

    if gc_eff == "full":
        if not real_data_ready:
            checks.append(CheckResult("gc_mode_full_requires_real_data_ready", False, "GC_MODE='full' refused while REAL_DATA_READY=false"))
        bv_eff = _trimmed("BUCKET_VERSIONING")
        if bv_eff == "on":
            checks.append(CheckResult("gc_mode_full_incompatible_with_versioning", False, "GC_MODE='full' refused with BUCKET_VERSIONING='on'"))

    defer_eff = _trimmed("DEFER_PART_STAMPS")
    intent_eff = _trimmed("INTENT_SWEEP")
    if defer_eff == "on":
        defer_ok = gc_eff in ("", "off") and intent_eff != "on"
        checks.append(CheckResult("defer_part_stamps_conflicts", defer_ok, f"DEFER_PART_STAMPS='on' GC_MODE={gc_eff!r} INTENT_SWEEP={intent_eff!r}"))

    raw_extents = _trimmed("MAX_OBJECT_EXTENTS") or "10000"
    try:
        if not re.fullmatch(r"\+?[0-9]+", raw_extents):
            raise ValueError
        max_extents = int(raw_extents)
    except ValueError as exc:
        raise OpsRefusal(f"invalid MAX_OBJECT_EXTENTS {raw_extents!r}: must be an integer") from exc
    if max_extents <= 0:
        raise OpsRefusal(f"invalid MAX_OBJECT_EXTENTS {raw_extents!r}: must be a positive integer")
    checks.append(
        CheckResult(
            "max_object_extents_within_limit",
            max_extents <= MAX_OBJECT_EXTENTS_LIMIT,
            f"MAX_OBJECT_EXTENTS={max_extents} limit={MAX_OBJECT_EXTENTS_LIMIT}",
        )
    )

    raw_layout = _trimmed("RECORD_LAYOUT")
    layout = raw_layout or "flat"
    checks.append(CheckResult("record_layout_valid", layout in ("flat", "tenant"), f"RECORD_LAYOUT={raw_layout!r} (must be '', 'flat', or 'tenant')"))
    checks.append(CheckResult("segmented_requires_tenant_layout", not (max_extents > 10_000 and layout != "tenant"), f"MAX_OBJECT_EXTENTS={max_extents} RECORD_LAYOUT={layout}"))

    parity_raw = _trimmed("PARITY")
    packed_raw = _trimmed("PACKED_PLANS")
    if parity_raw == "on":
        checks.append(CheckResult("parity_requires_packed_plans", packed_raw == "on", f"PARITY={parity_raw!r} PACKED_PLANS={packed_raw!r}"))

    ssc_raw = eff.get("SERVER_SIDE_COPY")
    if ssc_raw is not None:
        checks.append(CheckResult("server_side_copy_valid", ssc_raw in ("off", "on"), f"SERVER_SIDE_COPY={ssc_raw!r} (must be 'off' or 'on')"))

    dth_raw = eff.get("DEV_TRUST_HTTP", "")
    checks.append(CheckResult("dev_trust_http_valid", dth_raw in ("", "0", "1"), f"DEV_TRUST_HTTP={dth_raw!r} (must be '', '0', or '1')"))
    if dth_raw == "1":
        checks.append(CheckResult("dev_trust_http_dev_only", is_dev, f"DEV_TRUST_HTTP='1' ENVIRONMENT={env_raw!r}"))

    vm_raw = _trimmed("VERIFY_MODE")
    checks.append(CheckResult("verify_mode_valid", vm_raw in ("", "body", "light"), f"VERIFY_MODE={vm_raw!r} (must be '', 'body', or 'light')"))

    cat_raw = eff.get("CATALOG_BACKEND")
    if cat_raw is not None:
        checks.append(CheckResult("catalog_backend_valid", cat_raw in ("d1", "d1-frozen", "pg", "pg-frozen"), f"CATALOG_BACKEND={cat_raw!r}"))

    ret_raw = _trimmed("D1_ROLLBACK_RETIRED")
    checks.append(CheckResult("d1_rollback_retired_valid", ret_raw in ("", "0", "1"), f"D1_ROLLBACK_RETIRED={ret_raw!r} (must be '', '0', or '1')"))

    if _trimmed("SCRUB") == "on":
        backend_ok = cat_raw in ("pg", "pg-frozen") and ret_raw == "1"
        checks.append(CheckResult("scrub_requires_pg_and_d1_retired", backend_ok, f"CATALOG_BACKEND={cat_raw!r} D1_ROLLBACK_RETIRED={ret_raw!r}"))

    for pg_feat in ("BUCKET_CORS", "BUCKET_VERSIONING"):
        if _trimmed(pg_feat) == "on" and cat_raw is not None:
            checks.append(
                CheckResult(
                    f"{pg_feat.lower()}_requires_pg",
                    cat_raw in ("pg", "pg-frozen"),
                    f"{pg_feat}='on' CATALOG_BACKEND={cat_raw!r}",
                )
            )

    mgmt_raw = _trimmed("MGMT_ENTRY")
    checks.append(CheckResult("mgmt_entry_valid", mgmt_raw in ("", "off", "on"), f"MGMT_ENTRY={mgmt_raw!r} (must be '', 'off', or 'on')"))
    if mgmt_raw == "on":
        required_mgmt_secrets = ("MGMT_TOKEN_SHA256_STANDARD", "MGMT_TOKEN_SHA256_CONFIRMED")
        missing_mgmt_secrets = [s for s in required_mgmt_secrets if s not in secret_names]
        checks.append(
            CheckResult(
                "mgmt_entry_requires_token_secrets",
                not missing_mgmt_secrets,
                "MGMT_TOKEN_SHA256_STANDARD and MGMT_TOKEN_SHA256_CONFIRMED present"
                if not missing_mgmt_secrets
                else f"missing Worker secrets: {', '.join(missing_mgmt_secrets)}",
            )
        )
        checks.append(CheckResult("mgmt_entry_requires_pg_catalog", cat_raw == "pg", f"CATALOG_BACKEND={cat_raw!r}"))

    presign_raw = _trimmed("MGMT_OBJECTS_PRESIGN")
    checks.append(CheckResult("mgmt_objects_presign_valid", presign_raw in ("", "false", "true"), f"MGMT_OBJECTS_PRESIGN={presign_raw!r} (must be '', 'false', or 'true')"))
    from typing import cast
    s3_hosts: list[tuple[str, str]] = []
    if parse_s3_hosts is not None and eff.get("S3_HOSTS"):
        s3_hosts = cast(list[tuple[str, str]], parse_s3_hosts(eff["S3_HOSTS"], eff.get("S3_HOST", "s3.example.test"), allow_ports=is_dev))
    if presign_raw == "true":
        first_customer = next((h for h, cls in s3_hosts if cls == "customer"), None)
        has_custom_customer = first_customer is not None and ":" not in first_customer and first_customer != "workers.dev" and not first_customer.endswith(".workers.dev")
        checks.append(CheckResult("presign_requires_mgmt_and_customer_domain", mgmt_raw == "on" and has_custom_customer, f"MGMT_ENTRY={mgmt_raw!r} first_customer={first_customer!r}"))

    tq_raw = _trimmed("TENANT_QUOTAS") if is_dev else eff.get("TENANT_QUOTAS", "")
    tq_ok = tq_raw in ("", "off", "on")
    if not tq_ok:
        m_tq = TENANT_QUOTA_CUTOFF_RE.fullmatch(tq_raw)
        if m_tq and len(m_tq.group(1)) <= 16:
            cutoff = int(m_tq.group(1))
            tq_ok = 1_000_000_000_000 <= cutoff <= SAFE_INT_MAX
    checks.append(CheckResult("tenant_quotas_valid", tq_ok, f"TENANT_QUOTAS={tq_raw!r}"))

    quotas = tq_ok and tq_raw not in ("", "off")
    if quotas:
        backend_ok = cat_raw in ("pg", "pg-frozen") if is_dev else cat_raw == "pg" and mgmt_raw == "on"
        checks.append(CheckResult("tenant_quotas_backend", backend_ok, f"CATALOG_BACKEND={cat_raw!r} MGMT_ENTRY={mgmt_raw!r}"))
    if quotas or "TENANT_STORAGE_LIMIT_BYTES" in eff:
        limit = eff.get("TENANT_STORAGE_LIMIT_BYTES", "")
        ok, _, detail = _parse_bounded_int(limit, "TENANT_STORAGE_LIMIT_BYTES", 1, SAFE_INT_MAX)
        if quotas and not is_dev:
            ok = ok and bool(re.fullmatch(r"[0-9]{1,16}", limit))
        checks.append(CheckResult("tenant_storage_limit_valid", ok, detail))

    permits_raw = _trimmed("PERMITS")
    checks.append(CheckResult("permits_valid", permits_raw in ("", "d1", "do"), f"PERMITS={permits_raw!r} (must be '', 'd1', or 'do')"))
    pgates_raw = _trimmed("PERMIT_GATES")
    checks.append(CheckResult("permit_gates_valid", pgates_raw in ("", "account", "one"), f"PERMIT_GATES={pgates_raw!r} (must be '', 'account', or 'one')"))
    pshards_raw = _trimmed("PERMIT_SHARDS")
    if pshards_raw:
        ok_ps, _, det_ps = _parse_bounded_int(pshards_raw, "PERMIT_SHARDS", 1, 64)
        checks.append(CheckResult("permit_shards_valid", ok_ps, det_ps))

    cid_raw = _trimmed("CATALOGUE_ID")
    if cid_raw:
        checks.append(CheckResult("catalogue_id_valid", bool(CATALOGUE_ID_RE.match(cid_raw)), f"CATALOGUE_ID={cid_raw!r}"))

    bounds: dict[str, tuple[int, int]] = {
        **OPTIONAL_BOUNDS,
        **{k: (0, 2**32 - 1) for k in REQUIRED_U32},
        "REQUIRED_BACKBONES": (1 if is_dev else 2, 2**32 - 1),
        "SCRUB_CONFIRM_SECS": (1 if is_dev else 3600, 30 * 86400),
    }
    for name, (lo, hi) in bounds.items():
        if name not in eff:
            continue
        raw = eff[name] if not is_dev and name in SCRUB_DEPLOY_BOUNDS else eff[name].strip(" \t\r\n")
        if (not raw and name not in REQUIRED_U32) or (name == "SCRUB_FULL_INTERVAL_DAYS" and raw == "off"):
            continue
        ok, _, detail = _parse_bounded_int(raw, name, lo, hi)
        if not is_dev and name in SCRUB_DEPLOY_BOUNDS:
            ok = ok and bool(re.fullmatch(r"0|[1-9][0-9]{0,4}", raw))
        checks.append(CheckResult(f"{name.lower()}_valid", ok, detail))

    return checks


def write_private_file(path: str | Path, content: str, *, overwrite: bool = False) -> None:
    p = Path(path)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL)
    fd = os.open(p, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def sql_literal(val: str) -> str:
    if "\x00" in val:
        raise OpsRefusal("SQL string literal contains NUL byte")
    return "'" + val.replace("'", "''") + "'"


def read_s3_creds(path: str | Path) -> tuple[str, str]:
    env = parse_env_file(path, label="S3 credentials file")
    kid = env.get("ACCESS_KEY_ID") or env.get("AWS_ACCESS_KEY_ID") or ""
    sec = env.get("SECRET_ACCESS_KEY") or env.get("AWS_SECRET_ACCESS_KEY") or ""
    if not kid or not sec:
        raise OpsRefusal("S3 credentials file must set ACCESS_KEY_ID and SECRET_ACCESS_KEY")
    return kid, sec


def sign_s3_headers(
    method: str,
    url: str,
    body: bytes,
    key_id: str,
    secret: str,
    *,
    region: str = "auto",
    extra: dict[str, str] | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, str]:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    # The Worker checks the signature over the path as sent, so an escape is not encoded again.
    path = parsed.path or "/"
    q_pairs = sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    canon_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in q_pairs
    )
    payload_hash = hashlib.sha256(body).hexdigest()
    ts = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    day = ts[:8]
    headers = {"host": host, "x-amz-content-sha256": payload_hash, "x-amz-date": ts}
    if method == "PUT":
        # urllib adds a Content-Type to a body that has none, and the Worker refuses one that is not signed.
        headers["content-type"] = "application/octet-stream"
    for k, v in (extra or {}).items():
        headers[k.lower()] = v
    names = sorted(headers)
    canon_headers = "".join(f"{n}:{headers[n].strip()}\n" for n in names)
    signed = ";".join(names)
    canonical = "\n".join([method, path, canon_query, canon_headers, signed, payload_hash])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", ts, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()])
    derived = ("AWS4" + secret).encode("utf-8")
    for part in (day, region, "s3", "aws4_request"):
        derived = hmac.new(derived, part.encode("utf-8"), hashlib.sha256).digest()
    sig = hmac.new(derived, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {k: v for k, v in headers.items() if k != "host"}
    out["Authorization"] = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return out


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    bytes_read: int | None = None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> object:
        try:
            return json.loads(self.text())
        except json.JSONDecodeError as exc:
            raise OpsFailure(f"HTTP {self.status} response is not valid JSON: {exc.msg}") from exc


def json_object(value: object, *, label: str) -> dict:
    if not isinstance(value, dict):
        raise OpsFailure(f"{label} returned non-object JSON")
    return value


def require_nonneg_int(obj: dict, key: str, *, label: str) -> int:
    if key not in obj:
        raise OpsFailure(f"{label} missing integer field {key!r}")
    val = obj[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise OpsFailure(f"{label} field {key!r} must be a non-negative integer")
    return val


def require_bool(obj: dict, key: str, *, label: str) -> bool:
    if key not in obj:
        raise OpsFailure(f"{label} missing boolean field {key!r}")
    val = obj[key]
    if not isinstance(val, bool):
        raise OpsFailure(f"{label} field {key!r} must be a boolean")
    return val


def require_list(obj: dict, key: str, *, label: str) -> list:
    if key not in obj:
        raise OpsFailure(f"{label} missing array field {key!r}")
    val = obj[key]
    if not isinstance(val, list):
        raise OpsFailure(f"{label} field {key!r} must be a JSON array")
    return val


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _joined_headers(message: http.client.HTTPMessage) -> dict[str, str]:
    """A repeated field is one list: the Worker and its entry point each send a Server-Timing."""
    return {name.lower(): ", ".join(message.get_all(name) or []) for name in message}


class AdminClient:
    """Minimal stdlib HTTP client for Velmora /_admin/*, /v1/*, and S3 endpoints."""

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        timeout: float = 30.0,
        retry_delay_s: float = 1.0,
        max_retries: int = 3,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retry_delay_s = retry_delay_s
        self.max_retries = max_retries

    @staticmethod
    def _redact_url_query(value: str) -> str:
        return re.sub(r"\?[^\s'\"<>]+", "?<redacted>", value)

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: object | None = None,
        raw_body: bytes | None = None,
        headers: dict[str, str] | None = None,
        retry_statuses: tuple[int, ...] = (),
        timeout: float | None = None,
        discard_body: bool = False,
    ) -> HttpResponse:
        url = path if path.startswith(("http://", "https://")) else f"{self.base_url}{path}"
        parsed_url = urllib.parse.urlsplit(url)
        req_headers: dict[str, str] = {}
        if self.token is not None:
            req_headers["Authorization"] = f"Bearer {self.token}"
        data: bytes | None = raw_body
        if json_body is not None:
            data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        has_auth = any(k.lower() == "authorization" for k in req_headers)
        query_lower = parsed_url.query.lower()
        has_signed_query = any(
            tok in query_lower
            for tok in ("x-amz-signature=", "x-amz-credential=", "x-amz-security-token=", "awsaccesskeyid=")
        )
        if (has_auth or has_signed_query) and parsed_url.scheme != "https" and (parsed_url.hostname or "").lower() not in LOOPBACK_HOSTS:
            kind = "Authorization" if has_auth else "signed query credentials"
            raise OpsRefusal(f"refusing to send {kind} over non-HTTPS URL: {parsed_url.scheme}://{parsed_url.netloc}")

        attempts = self.max_retries + 1 if retry_statuses else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            try:
                with _NO_REDIRECT_OPENER.open(req, timeout=timeout or self.timeout) as resp:
                    if discard_body:
                        discarded = 0
                        while True:
                            chunk = resp.read(65536)
                            if not chunk:
                                break
                            discarded += len(chunk)
                        return HttpResponse(
                            status=resp.status,
                            headers=_joined_headers(resp.headers),
                            body=b"",
                            bytes_read=discarded,
                        )
                    body = resp.read()
                    return HttpResponse(
                        status=resp.status,
                        headers=_joined_headers(resp.headers),
                        body=body,
                        bytes_read=len(body),
                    )
            except urllib.error.HTTPError as exc:
                try:
                    if discard_body:
                        body = exc.read(65536)
                        extra_read = len(body)
                        while True:
                            chunk = exc.read(65536)
                            if not chunk:
                                break
                            extra_read += len(chunk)
                    else:
                        body = exc.read()
                        extra_read = len(body)
                except (http.client.HTTPException, OSError):
                    body = b""
                    extra_read = 0
                resp = HttpResponse(
                    status=exc.code,
                    headers=_joined_headers(exc.headers),
                    body=body,
                    bytes_read=extra_read,
                )
                if exc.code in retry_statuses and attempt + 1 < attempts:
                    if self.retry_delay_s > 0:
                        time.sleep(self.retry_delay_s)
                    continue
                return resp
            except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
                last_exc = exc
                detail = getattr(exc, "reason", None) or str(exc) or type(exc).__name__
                if retry_statuses and attempt + 1 < attempts:
                    if self.retry_delay_s > 0:
                        time.sleep(self.retry_delay_s)
                    continue
                safe_path = self._redact_url_query(path)
                safe_detail = self._redact_url_query(str(detail))
                raise NoAnswer(f"HTTP {method} {safe_path} transport error: {safe_detail}") from exc
        safe_path = self._redact_url_query(path)
        safe_last = self._redact_url_query(str(last_exc))
        raise OpsFailure(f"HTTP {method} {safe_path} failed after retries: {safe_last}")

    def get_json(self, path: str, *, expected: tuple[int, ...] = (200,)) -> tuple[int, object]:
        resp = self.request("GET", path)
        if resp.status not in expected:
            raise OpsFailure(f"GET {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        return resp.status, resp.json()

    def get_status(self) -> dict:
        _, payload = self.get_json("/_admin/status")
        if not isinstance(payload, dict):
            raise OpsFailure("GET /_admin/status returned non-object JSON")
        return payload

    def list_all_keys(self) -> list[dict]:
        keys: list[dict] = []
        after: str | None = None
        seen: set[str] = set()
        while True:
            path = "/_admin/keys"
            if after:
                path += "?" + urllib.parse.urlencode({"after": after})
            _, payload = self.get_json(path)
            if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
                raise OpsFailure("GET /_admin/keys returned unexpected payload")
            for item in payload["keys"]:
                if not isinstance(item, dict) or not isinstance(item.get("access_key_id"), str) or not item["access_key_id"].strip():
                    raise OpsFailure("GET /_admin/keys returned key entry missing non-empty string 'access_key_id'")
                keys.append(item)
            nxt = payload.get("next")
            if not nxt:
                break
            if nxt in seen:
                raise OpsFailure("GET /_admin/keys pagination cursor repeated")
            seen.add(nxt)
            after = str(nxt)
        return keys


class PsqlRunner:
    """Runs PostgreSQL queries via psql with credentials kept strictly in env."""

    def __init__(self, pg_env_file: str | Path, *, psql_bin: str = "psql") -> None:
        self.env_vars = parse_env_file(pg_env_file, label="pg env file")
        self.psql_bin = psql_bin

    def _subprocess_env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env.update(self.env_vars)
        return env

    def query_tsv(self, sql: str) -> list[list[str]]:
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", sql],
                env=self._subprocess_env(),
                capture_output=True,
                text=False,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()[:240]
            raise OpsFailure(f"psql exited {proc.returncode}: {err}")
        rows: list[list[str]] = []
        # Read raw bytes and split only on '\n' so CR, U+0085, and U+2028 stay inside field values.
        stdout_text = proc.stdout.decode("utf-8", errors="replace")
        for line in stdout_text.split("\n"):
            if line == "":
                continue
            rows.append(line.split("\t"))
        return rows

    def query_json_rows(self, sql: str) -> list[dict]:
        wrapped = (
            "SELECT COALESCE(json_agg(t), '[]'::json)::text "
            f"FROM ({sql.rstrip().rstrip(';')}) AS t;"
        )
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", wrapped],
                env=self._subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            raise OpsFailure(f"psql exited {proc.returncode}: {proc.stderr.strip()[:240]}")
        text = proc.stdout.strip() or "[]"
        data = json.loads(text)
        if not isinstance(data, list):
            raise OpsFailure("psql json_agg did not return a JSON array")
        return data

    def execute(self, sql: str) -> str:
        try:
            proc = subprocess.run(
                [self.psql_bin, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-c", sql],
                env=self._subprocess_env(),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise OpsFailure(f"psql binary {self.psql_bin!r} failed: {exc.strerror or exc}") from exc
        if proc.returncode != 0:
            raise OpsFailure(f"psql execute exited {proc.returncode}: {proc.stderr.strip()[:240]}")
        return proc.stdout.strip()


def run_procedure(
    command: str,
    *,
    dry_run: bool,
    pre_check,
    apply_fn,
    post_check,
    rollback_builder,
    mode_label: str | None = None,
) -> tuple[int, StepReport]:
    mode = mode_label or ("dry-run" if dry_run else "apply")
    report = StepReport(command=command, mode=mode, ok=False)
    ctx: dict = {}
    try:
        checks = pre_check(ctx)
        report.pre_checks.extend(checks)
        report.rollback = rollback_builder(ctx)
        failed = [c for c in checks if not c.ok]
        if failed:
            report.error = "; ".join(f"{c.name}: {c.detail}" for c in failed)
            return EXIT_REFUSED, report
    except OpsRefusal as exc:
        report.pre_checks.append(CheckResult("precondition", False, str(exc)))
        report.rollback = rollback_builder(ctx)
        report.error = str(exc)
        return EXIT_REFUSED, report
    except OpsFailure as exc:
        report.pre_checks.append(CheckResult("precondition", False, str(exc)))
        report.rollback = rollback_builder(ctx)
        report.error = str(exc)
        return EXIT_FAILED, report

    if dry_run:
        actions = apply_fn(ctx, True)
        report.actions.extend(actions)
        report.rollback = rollback_builder(ctx)
        report.ok = True
        return EXIT_OK, report

    try:
        actions = apply_fn(ctx, False)
        report.actions.extend(actions)
        ctx.pop("_actions", None)
        report.rollback = rollback_builder(ctx)
        posts = post_check(ctx)
        report.post_checks.extend(posts)
        failed_post = [c for c in posts if not c.ok]
        if failed_post:
            report.error = "; ".join(f"{c.name}: {c.detail}" for c in failed_post)
            return EXIT_FAILED, report
        report.ok = True
        return EXIT_OK, report
    except (Exception, KeyboardInterrupt) as exc:
        # However the command stops, the report keeps what was done and the way back.
        report.actions.extend(ctx.get("_actions") or [])
        report.rollback = rollback_builder(ctx)
        if isinstance(exc, (OpsRefusal, OpsFailure)):
            report.error = str(exc)
        elif isinstance(exc, KeyboardInterrupt):
            report.error = "interrupted before the end"
        else:
            traceback.print_exc()
            report.error = f"unexpected {type(exc).__name__}: {exc}"
        return EXIT_REFUSED if isinstance(exc, OpsRefusal) else EXIT_FAILED, report


def emit_report(code: int, report: StepReport) -> int:
    json.dump(report.to_dict(), sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return code
