#!/usr/bin/env python3
"""Self-checking deploy switch guard, rollback floor, S3 host, and mgmt probe CLI."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_lib import (  # noqa: E402
    HOST_RE,
    LOOPBACK_HOSTS,
    ActionRecord,
    AdminClient,
    CheckResult,
    OpsFailure,
    OpsRefusal,
    RollbackPlan,
    emit_report,
    read_json_file,
    read_secret_file,
    run_procedure,
)

CI_MSG_RE = re.compile(r"^ci\s+(\d+)\.(\d+)\s+([0-9a-f]{7,40})\b")
HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
MAX_PUSH_AGE_DAYS = 7
MAX_EXTRA_S3_HOSTS = 8
# Defaults from crates/velmora-bridge/src/config.rs and .github/workflows/deploy-production.yml.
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
}


def _effective_var(vars_map: dict[str, str], name: str) -> str | None:
    raw = vars_map.get(name)
    if raw is not None and raw != "":
        return raw
    return SWITCH_VAR_DEFAULTS.get(name)


def _parse_s3_hosts(raw: str, primary_host: str) -> list[tuple[str, str]]:
    if not raw.strip():
        return []
    entries: list[tuple[str, str]] = []
    seen = {primary_host.lower()}
    for item in raw.split(","):
        if "=" not in item:
            raise OpsRefusal(f"invalid S3_HOSTS entry (missing '='): {item!r}")
        host, cls = item.split("=", 1)
        if host != host.strip() or host != host.lower() or not HOST_RE.match(host):
            raise OpsRefusal(f"invalid lowercase hostname in S3_HOSTS: {host!r}")
        if cls not in ("legacy", "customer"):
            raise OpsRefusal(f"invalid host class {cls!r} for {host}")
        if host in seen:
            raise OpsRefusal(f"duplicate host in S3_HOSTS: {host}")
        seen.add(host)
        entries.append((host, cls))
    if len(entries) > MAX_EXTRA_S3_HOSTS:
        raise OpsRefusal(f"S3_HOSTS exceeds {MAX_EXTRA_S3_HOSTS} entries")
    all_hosts = [primary_host.lower()] + [h for h, _ in entries]
    for a in all_hosts:
        for b in all_hosts:
            if a != b and a.endswith("." + b):
                raise OpsRefusal(f"host {a} is a subdomain of configured host {b}")
    return entries


def _load_json_or_cmd(file_path: str | None, cmd: list[str]) -> object:
    if file_path:
        return read_json_file(file_path, label=f"input file {file_path}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise OpsFailure(f"command {cmd[0]!r} failed: {exc.strerror or exc}") from exc
    if proc.returncode != 0:
        raise OpsFailure(f"command {' '.join(cmd[:3])} exited {proc.returncode}: {proc.stderr.strip()[:240]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise OpsFailure(f"command {' '.join(cmd[:3])} emitted invalid JSON: {exc.msg}") from exc


def _extract_version_vars(version_json: dict) -> dict[str, str]:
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


def cmd_switch_check(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        if not args.serving_version_json and not args.version_id:
            raise OpsRefusal("--serving-version-json or --version-id is required to read the serving version")
        serving = _load_json_or_cmd(
            args.serving_version_json,
            [args.wrangler_bin, "versions", "view", args.version_id or "", "--json"],
        )
        if not isinstance(serving, dict):
            raise OpsFailure("serving version payload must be a JSON object")
        secrets_raw = _load_json_or_cmd(
            args.secrets_json,
            [args.wrangler_bin, "secret", "list", "--format", "json"],
        )
        if not isinstance(secrets_raw, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip()
            for item in secrets_raw
        ):
            raise OpsRefusal("secrets JSON must be an array of objects with non-empty string 'name' fields")
        secret_names = {item["name"] for item in secrets_raw}
        desired = read_json_file(args.desired_vars_json, label="desired vars JSON")
        if not isinstance(desired, dict):
            raise OpsRefusal("desired vars JSON must be an object")
        serving_vars = _extract_version_vars(serving)
        ctx["serving_vars"] = serving_vars
        ctx["desired_vars"] = desired
        ctx["prior_value"] = _effective_var(serving_vars, args.switch_var)

        checks: list[CheckResult] = []
        ann = serving.get("annotations")
        msg = str((ann.get("workers/message") if isinstance(ann, dict) else None) or serving.get("message") or "")
        m = CI_MSG_RE.match(msg)
        checks.append(CheckResult("ci_message_format", m is not None, f"message={msg!r}"))
        checks.append(
            CheckResult(
                "main_sha_provided",
                bool(args.main_sha),
                f"main_sha={args.main_sha}" if args.main_sha else "--main-sha is required to prove serving version matches tip of main",
            )
        )
        if m and args.main_sha:
            if not HEX_SHA_RE.fullmatch(args.main_sha):
                checks.append(
                    CheckResult(
                        "main_sha_format",
                        False,
                        f"main_sha={args.main_sha!r} must be 7-40 hex chars",
                    )
                )
            else:
                sha = m.group(3).lower()
                main_sha = args.main_sha.lower()
                matches = main_sha.startswith(sha) or sha.startswith(main_sha)
                checks.append(CheckResult("main_tip_matches_serving", matches, f"serving={sha} main={args.main_sha}"))
        checks.append(
            CheckResult(
                "push_run_created_at_provided",
                bool(args.push_run_created_at),
                f"push_run_created_at={args.push_run_created_at}"
                if args.push_run_created_at
                else "--push-run-created-at is required to prove the push run artifact is younger than 7 days",
            )
        )
        if args.push_run_created_at:
            try:
                dt = datetime.fromisoformat(args.push_run_created_at.replace("Z", "+00:00"))
                now = datetime.fromisoformat(args.now_iso.replace("Z", "+00:00")) if args.now_iso else datetime.now(timezone.utc)
            except ValueError as exc:
                raise OpsRefusal(f"invalid ISO timestamp: {exc}") from exc
            if dt.tzinfo is None or now.tzinfo is None:
                raise OpsRefusal("ISO timestamps must include a timezone offset (e.g. Z or +00:00)")
            age_days = (now - dt).total_seconds() / 86400.0
            checks.append(
                CheckResult(
                    "push_run_under_7d",
                    0.0 <= age_days < MAX_PUSH_AGE_DAYS,
                    f"age_days={age_days:.2f} limit={MAX_PUSH_AGE_DAYS}",
                )
            )
        checks.append(
            CheckResult(
                "no_shadowing_secret",
                args.switch_var not in secret_names,
                f"secret {args.switch_var} absent"
                if args.switch_var not in secret_names
                else f"Worker secret {args.switch_var} shadows vars",
            )
        )
        # Refuse unintended drift on every var other than the target switch.
        drift: dict[str, dict] = {}
        all_keys = set(serving_vars) | set(desired)
        for k in sorted(all_keys):
            if k == args.switch_var:
                continue
            sv_eff = _effective_var(serving_vars, k)
            dv_eff = _effective_var(desired, k)
            if sv_eff != dv_eff:
                drift[k] = {"serving": sv_eff, "desired": dv_eff}
        checks.append(
            CheckResult(
                "no_unrelated_var_drift",
                not drift,
                "zero unrelated drift" if not drift else f"unintended drift on {sorted(drift)}",
                data=drift or None,
            )
        )
        # Cross-variable safety invariants from config.rs and deploy-production.yml.
        eff = dict(desired)
        eff[args.switch_var] = args.target_value
        raw_extents = (_effective_var(eff, "MAX_OBJECT_EXTENTS") or "").strip() or "10000"
        try:
            max_extents = int(raw_extents)
        except ValueError as exc:
            raise OpsRefusal(f"invalid MAX_OBJECT_EXTENTS {raw_extents!r}: must be an integer") from exc
        if max_extents <= 0:
            raise OpsRefusal(f"invalid MAX_OBJECT_EXTENTS {raw_extents!r}: must be a positive integer")
        raw_layout = (_effective_var(eff, "RECORD_LAYOUT") or "").strip()
        layout = raw_layout or "flat"
        checks.append(
            CheckResult(
                "record_layout_valid",
                layout in ("flat", "tenant"),
                f"RECORD_LAYOUT={raw_layout!r} (must be '', 'flat', or 'tenant')",
            )
        )
        checks.append(
            CheckResult(
                "segmented_requires_tenant_layout",
                not (max_extents > 10000 and layout != "tenant"),
                f"MAX_OBJECT_EXTENTS={max_extents} RECORD_LAYOUT={layout}",
            )
        )
        parity_raw = (_effective_var(eff, "PARITY") or "").strip()
        packed_raw = (_effective_var(eff, "PACKED_PLANS") or "").strip()
        if parity_raw not in ("", "off", "on"):
            checks.append(CheckResult("parity_valid", False, f"PARITY={parity_raw!r} (must be '', 'off', or 'on')"))
        if packed_raw not in ("", "off", "on"):
            checks.append(CheckResult("packed_plans_valid", False, f"PACKED_PLANS={packed_raw!r} (must be '', 'off', or 'on')"))
        if parity_raw == "on":
            checks.append(
                CheckResult(
                    "parity_requires_packed_plans",
                    packed_raw == "on",
                    f"PARITY={parity_raw!r} PACKED_PLANS={packed_raw!r}",
                )
            )
        if _effective_var(eff, "SCRUB") == "on":
            backend_ok = _effective_var(eff, "CATALOG_BACKEND") in ("pg", "pg-frozen") and _effective_var(eff, "D1_ROLLBACK_RETIRED") == "1"
            checks.append(
                CheckResult(
                    "scrub_requires_pg_and_d1_retired",
                    backend_ok,
                    f"CATALOG_BACKEND={_effective_var(eff, 'CATALOG_BACKEND')} D1_ROLLBACK_RETIRED={_effective_var(eff, 'D1_ROLLBACK_RETIRED')}",
                )
            )
        if _effective_var(eff, "MGMT_ENTRY") == "on":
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
            cat_backend = _effective_var(eff, "CATALOG_BACKEND")
            checks.append(
                CheckResult(
                    "mgmt_entry_requires_pg_catalog",
                    cat_backend == "pg",
                    f"CATALOG_BACKEND={cat_backend!r}",
                )
            )
        if _effective_var(eff, "MGMT_OBJECTS_PRESIGN") == "true":
            s3_hosts = _parse_s3_hosts(_effective_var(eff, "S3_HOSTS") or "", _effective_var(eff, "S3_HOST") or "s3.example.test")
            # Match deploy-production.yml: first customer host must not be workers.dev or *.workers.dev.
            first_customer = next((h for h, cls in s3_hosts if cls == "customer"), None)
            has_custom_customer = (
                first_customer is not None
                and first_customer != "workers.dev"
                and not first_customer.endswith(".workers.dev")
            )
            presign_ok = _effective_var(eff, "MGMT_ENTRY") == "on" and has_custom_customer
            checks.append(
                CheckResult(
                    "presign_requires_mgmt_and_customer_domain",
                    presign_ok,
                    f"MGMT_ENTRY={_effective_var(eff, 'MGMT_ENTRY')} first_customer={first_customer!r}",
                )
            )
        ctx["expected_vars"] = eff
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        detail = f"{args.switch_var}: {ctx.get('prior_value')!r} -> {args.target_value!r}"
        return [ActionRecord("switch-only deploy preflight", False, detail)]

    def post_check(ctx: dict) -> list[CheckResult]:
        if not args.after_version_json:
            return [CheckResult("post_deploy_pending", True, "pass --after-version-json after deploy to verify live switch")]
        after = _load_json_or_cmd(args.after_version_json, [])
        if not isinstance(after, dict):
            return [CheckResult("after_version_object", False, f"after-version payload must be a JSON object, got {type(after).__name__}")]
        after_vars = _extract_version_vars(after)
        expected = ctx.get("expected_vars") or {}
        after_ann = after.get("annotations")
        after_msg = str((after_ann.get("workers/message") if isinstance(after_ann, dict) else None) or after.get("message") or "")
        after_m = CI_MSG_RE.match(after_msg)
        after_sha_ok = bool(
            after_m
            and args.main_sha
            and HEX_SHA_RE.fullmatch(args.main_sha)
            and (args.main_sha.lower().startswith(after_m.group(3).lower()) or after_m.group(3).lower().startswith(args.main_sha.lower()))
        )
        got_target = _effective_var(after_vars, args.switch_var)
        want_target = args.target_value if args.target_value != "" else SWITCH_VAR_DEFAULTS.get(args.switch_var)
        ok_target = got_target == want_target
        after_drift = {
            k: {"expected": _effective_var(expected, k), "after": _effective_var(after_vars, k)}
            for k in sorted(set(expected) | set(after_vars))
            if k != args.switch_var and _effective_var(expected, k) != _effective_var(after_vars, k)
        }
        return [
            CheckResult(
                "after_ci_message_matches_main",
                after_sha_ok,
                f"after_message={after_msg!r} main_sha={args.main_sha}",
            ),
            CheckResult(
                "target_var_live",
                ok_target,
                f"serving {args.switch_var}={got_target!r} expected={want_target!r}",
            ),
            CheckResult(
                "after_no_unrelated_drift",
                not after_drift,
                "zero post-deploy drift" if not after_drift else f"deployed drift on {sorted(after_drift)}",
                data=after_drift or None,
            ),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if "serving_vars" not in ctx:
            return RollbackPlan(
                command=f"Cannot generate rollback: current serving value of {args.switch_var} was not verified.",
                notes="Read the current serving version before changing any switch.",
            )
        prior = ctx.get("prior_value")
        prior_str = prior if prior is not None else "<unset>"
        note = "Rerun the switch-only deploy with the previous value."
        if args.switch_var == "RECORD_LAYOUT":
            note += " Reverting to flat does not lower the rollback floor and requires MAX_OBJECT_EXTENTS <= 10000."
        return RollbackPlan(
            command=f"Set {args.switch_var}={prior_str} in production environment and rerun deploy (production).",
            notes=note,
        )

    code, report = run_procedure(
        "ops_deploy.py switch-check",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _validate_version_item(item: object, *, source: str, idx: int, exc_cls: type[Exception]) -> dict:
    if not isinstance(item, dict):
        raise exc_cls(f"{source} item[{idx}] must be a JSON object")
    vid = item.get("id")
    if not isinstance(vid, str) or not vid.strip():
        raise exc_cls(f"{source} item[{idx}] missing non-empty string 'id'")
    ann = item.get("annotations")
    if ann is not None and not isinstance(ann, dict):
        raise exc_cls(f"{source} item[{idx}] 'annotations' must be a JSON object or null")
    if isinstance(ann, dict):
        for fld in ("workers/message", "workers/triggered_by"):
            val = ann.get(fld)
            if val is not None and not isinstance(val, str):
                raise exc_cls(f"{source} item[{idx}] annotations[{fld!r}] must be a string or null")
    for fld in ("message", "triggered_by"):
        val = item.get(fld)
        if val is not None and not isinstance(val, str):
            raise exc_cls(f"{source} item[{idx}] {fld!r} must be a string or null")
    return item


def _extract_versions_envelope(payload: object, *, source: str, exc_cls: type[Exception]) -> list[dict]:
    if not isinstance(payload, dict):
        raise exc_cls(f"{source} must be a JSON object")
    if "success" in payload and payload["success"] is not True:
        raise exc_cls(f"{source} reported success={payload['success']!r}")
    if "result" not in payload or not isinstance(payload["result"], dict):
        raise exc_cls(f"{source} missing JSON object 'result'")
    result = payload["result"]
    if "items" not in result or not isinstance(result["items"], list):
        raise exc_cls(f"{source} missing JSON array 'result.items'")
    return [_validate_version_item(it, source=source, idx=i, exc_cls=exc_cls) for i, it in enumerate(result["items"])]


def _fetch_all_versions(args: argparse.Namespace) -> list[dict]:
    if args.versions_json:
        data = read_json_file(args.versions_json, label="versions JSON")
        if isinstance(data, list):
            return [_validate_version_item(it, source="versions JSON", idx=i, exc_cls=OpsRefusal) for i, it in enumerate(data)]
        return _extract_versions_envelope(data, source="versions JSON", exc_cls=OpsRefusal)
    if not args.cf_token_file or not args.account_id:
        raise OpsRefusal("--cf-token-file and --account-id are required when --versions-json is omitted")
    token = read_secret_file(args.cf_token_file, label="Cloudflare API token file")
    client = AdminClient(args.cf_api_base, token)
    items: list[dict] = []
    page = 1
    while True:
        path = f"/accounts/{args.account_id}/workers/scripts/{args.script_name}/versions?page={page}&per_page=50"
        _, payload = client.get_json(path)
        batch = _extract_versions_envelope(payload, source=f"versions API page {page}", exc_cls=OpsFailure)
        if not batch:
            break
        items.extend(batch)
        if len(batch) < 50:
            break
        page += 1
    return items


def _is_ancestor(repo_dir: str, floor_sha: str, candidate_sha: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", repo_dir, "merge-base", "--is-ancestor", floor_sha, candidate_sha],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def cmd_rollback_floor(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        checks: list[CheckResult] = []
        has_admin = bool(args.base_url and args.token_file)
        checks.append(
            CheckResult(
                "admin_status_inputs_provided",
                has_admin,
                f"base_url={args.base_url}"
                if has_admin
                else "--base-url and --token-file are required to verify replay_unfinished is false and write_fence is null before rollback",
            )
        )
        if has_admin:
            client = AdminClient(args.base_url, read_secret_file(args.token_file, label="admin token file"))
            status = client.get_status()
            replay_ok = not status.get("replay_unfinished")
            ctx["replay_checked_clean"] = replay_ok
            checks.append(
                CheckResult(
                    "replay_finished",
                    replay_ok,
                    f"replay_unfinished={status.get('replay_unfinished')}",
                )
            )
            # A Worker from before the write fence obeys one but cannot lift it, and doesn't report the field.
            fence_reported = "write_fence" in status
            fence = status.get("write_fence")
            ctx["fence_down"] = fence_reported and fence is None
            checks.append(CheckResult("write_fence_down", ctx["fence_down"], f"write_fence={fence} reported={fence_reported}"))
        versions = _fetch_all_versions(args)
        checks.append(CheckResult("versions_loaded", len(versions) > 0, f"versions={len(versions)}"))
        # Versions arrive newest-first; secret triggers inherit the preceding version's commit.
        ordered = list(reversed(versions))
        resolved: list[dict] = []
        last_ci_sha: str | None = None
        for v in ordered:
            ann = v.get("annotations") or {}
            msg = str(ann.get("workers/message") or v.get("message") or "")
            trig = str(ann.get("workers/triggered_by") or v.get("triggered_by") or "")
            m = CI_MSG_RE.match(msg)
            if m:
                sha = m.group(3)
                last_ci_sha = sha
            elif trig == "secret" and last_ci_sha:
                sha = last_ci_sha
            else:
                sha = None
                last_ci_sha = None
            resolved.append({"id": v.get("id"), "sha": sha, "triggered_by": trig, "message": msg})
        floors = list(args.floor_commit)
        safe = []
        for entry in resolved:
            if not entry["sha"]:
                continue
            if all(_is_ancestor(args.repo, fl, entry["sha"]) for fl in floors):
                safe.append(entry)
        ctx["safe_versions"] = safe
        ctx["oldest_safe"] = safe[0] if safe else None
        checks.append(
            CheckResult(
                "floor_version_found",
                bool(safe),
                f"oldest_safe={safe[0]['id']} ({safe[0]['sha']})" if safe else "no version satisfies all floor commits",
                data={"oldest_safe": ctx["oldest_safe"], "safe_count": len(safe), "floors": floors},
            )
        )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("compute rollback floor", False, "read-only floor calculation", data=ctx.get("oldest_safe"))]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("floor_computed", ctx.get("oldest_safe") is not None, "floor ready")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if not ctx.get("replay_checked_clean") or not ctx.get("fence_down") or not ctx.get("oldest_safe"):
            return RollbackPlan(
                command="Do not roll back until GET /_admin/status confirms replay_unfinished is false and write_fence is null, and a floor version is verified.",
                notes="Never roll back while a replay is unfinished, while a write fence stands, or before verifying the floor.",
            )
        vid = ctx["oldest_safe"].get("id", "<version-id>")
        return RollbackPlan(
            command=f"npx wrangler rollback {vid}",
            notes="Never roll back past this version; roll forward via CI deploy to restore main.",
        )

    code, report = run_procedure(
        "ops_deploy.py rollback-floor",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_probe_s3_hosts(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        extras = _parse_s3_hosts(args.s3_hosts or "", args.primary_host)
        hosts = [(args.primary_host.lower(), "legacy"), *extras]
        ctx["hosts"] = hosts
        checks = [CheckResult("s3_hosts_syntax", True, f"hosts={len(hosts)}")]
        customer_count = sum(1 for _, cls in hosts if cls == "customer")
        if (args.sandbox_probe_url or args.sandbox_probe_path) and customer_count == 0:
            checks.append(
                CheckResult(
                    "sandbox_probe_customer_host_configured",
                    False,
                    "cannot run sandbox probe without a customer host in --s3-hosts",
                )
            )
        if args.sandbox_probe_url and not args.sandbox_probe_path and customer_count > 1:
            checks.append(
                CheckResult(
                    "sandbox_probe_per_customer_host",
                    False,
                    "use --sandbox-probe-path when probing multiple customer hosts so each host is verified",
                )
            )
        client = AdminClient(args.scheme + "://" + hosts[0][0])
        for idx, (host, cls) in enumerate(hosts, 1):
            url = f"{args.scheme}://{host}{args.probe_path}"
            resp = client.request("GET", url)
            ok = resp.status == 403 and "AccessDenied" in resp.text()
            checks.append(CheckResult(f"host_{idx}_{cls}", ok, f"{host} -> HTTP {resp.status}"))
            if cls == "customer" and (args.sandbox_probe_path or args.sandbox_probe_url):
                if args.sandbox_probe_path:
                    sandbox_url = f"{args.scheme}://{host}{args.sandbox_probe_path}"
                else:
                    parsed_sb = urllib.parse.urlsplit(args.sandbox_probe_url)
                    if parsed_sb.scheme.lower() != args.scheme.lower() or parsed_sb.netloc.lower() != host.lower():
                        safe_sb = AdminClient._redact_url_query(args.sandbox_probe_url)
                        checks.append(
                            CheckResult(
                                f"sandbox_probe_url_host_{idx}",
                                False,
                                f"--sandbox-probe-url {safe_sb!r} does not match customer host {args.scheme}://{host}",
                            )
                        )
                        continue
                    sandbox_url = args.sandbox_probe_url
                sresp = client.request("GET", sandbox_url)
                status_ok = sresp.status == 200
                nosniff = sresp.headers.get("x-content-type-options", "").lower() == "nosniff"
                csp_directives = [
                    parts[0]
                    for directive in sresp.headers.get("content-security-policy", "").split(";")
                    if (parts := directive.strip().lower().split())
                ]
                csp = "sandbox" in csp_directives
                safe_sandbox_url = AdminClient._redact_url_query(sandbox_url)
                checks.append(
                    CheckResult(
                        f"customer_sandbox_headers_{idx}",
                        status_ok and nosniff and csp,
                        f"{safe_sandbox_url} status={sresp.status} nosniff={nosniff} sandbox_csp={csp}",
                    )
                )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("probe S3 hosts", False, "read-only host probe", data={"hosts": ctx.get("hosts")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("all_hosts_probed", True, f"probed {len(ctx.get('hosts', []))} host(s)")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Remove the host from VELMORA_S3_HOSTS, let deploy pass, then detach the Custom Domain.",
            notes="Detach a Custom Domain only after the removal deploy passes.",
        )

    code, report = run_procedure(
        "ops_deploy.py probe-s3-hosts",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_probe_mgmt(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        checks: list[CheckResult] = []
        if not args.mgmt_base_url and not args.retire_presign_key:
            checks.append(
                CheckResult(
                    "mgmt_base_url_required",
                    False,
                    "--mgmt-base-url is required unless running standalone --retire-presign-key cutoff",
                )
            )
        if (args.standard_token_file or args.confirmed_token_file) and not args.mgmt_base_url:
            checks.append(
                CheckResult(
                    "mgmt_base_url_for_tokens",
                    False,
                    "--mgmt-base-url is required with --standard-token-file or --confirmed-token-file",
                )
            )
        if args.mgmt_base_url:
            unauth = AdminClient(args.mgmt_base_url)
            r_unauth = unauth.request("GET", "/v1/readiness")
            checks.append(
                CheckResult(
                    "readiness_unauthenticated_401",
                    r_unauth.status == 401,
                    f"GET /v1/readiness (no auth) -> HTTP {r_unauth.status}",
                )
            )
            if args.standard_token_file:
                std = AdminClient(args.mgmt_base_url, read_secret_file(args.standard_token_file, label="standard mgmt token"))
                r_std = std.request("GET", "/v1/readiness")
                std_body = r_std.json() if r_std.status == 200 else None
                ok_std = isinstance(std_body, dict) and std_body.get("status") == "ready"
                checks.append(CheckResult("readiness_standard_200", ok_std, f"HTTP {r_std.status}"))
            if args.confirmed_token_file:
                cnf = AdminClient(args.mgmt_base_url, read_secret_file(args.confirmed_token_file, label="confirmed mgmt token"))
                r_cnf = cnf.request("GET", "/v1/readiness")
                cnf_body = r_cnf.json() if r_cnf.status == 200 else None
                ok_cnf = isinstance(cnf_body, dict) and cnf_body.get("status") == "ready"
                checks.append(CheckResult("readiness_confirmed_200", ok_cnf, f"HTTP {r_cnf.status}"))
        if args.presign_url:
            parsed_pre = urllib.parse.urlsplit(args.presign_url)
            safe_pre = AdminClient._redact_url_query(args.presign_url)
            pre_host = (parsed_pre.hostname or "").lower()
            pre_https_ok = (
                parsed_pre.scheme.lower() == "https" and bool(parsed_pre.netloc)
            ) or (parsed_pre.scheme.lower() == "http" and pre_host in LOOPBACK_HOSTS)
            if not pre_https_ok:
                checks.append(
                    CheckResult(
                        "presign_url_https",
                        False,
                        f"--presign-url must use https (got {safe_pre})",
                    )
                )
            else:
                pre_client = AdminClient(args.mgmt_base_url or args.presign_url)
                r_pre = pre_client.request("GET", args.presign_url, discard_body=True)
                checks.append(CheckResult("presign_download_200", r_pre.status == 200, f"HTTP {r_pre.status}"))
        if args.retire_presign_key:
            checks.append(
                CheckResult(
                    "retire_key_is_aivl",
                    args.retire_presign_key.startswith("AIVL"),
                    f"key={args.retire_presign_key}",
                )
            )
            if not args.admin_base_url or not args.admin_token_file:
                checks.append(CheckResult("admin_creds_for_retire", False, "need --admin-base-url and --admin-token-file"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if not args.retire_presign_key:
            return [ActionRecord("probe management plane", False, "read-only probe")]
        path = f"/_admin/keys/{urllib.parse.quote(args.retire_presign_key, safe='')}"
        if dry_run:
            return [ActionRecord(f"DELETE {path}", False, "planned immediate presign AIVL key retirement")]
        admin = AdminClient(args.admin_base_url, read_secret_file(args.admin_token_file, label="admin token file"))
        resp = admin.request("DELETE", path, retry_statuses=(500,))
        if resp.status not in (204, 404):
            raise OpsFailure(f"DELETE {path} returned HTTP {resp.status}")
        return [ActionRecord(f"DELETE {path}", True, f"retired {args.retire_presign_key} (HTTP {resp.status})")]

    def post_check(ctx: dict) -> list[CheckResult]:
        if not args.retire_presign_key:
            return [CheckResult("mgmt_probe_passed", True, "readiness verified")]
        admin = AdminClient(args.admin_base_url, read_secret_file(args.admin_token_file, label="admin token file"))
        present = any(k.get("access_key_id") == args.retire_presign_key for k in admin.list_all_keys())
        return [CheckResult("aivl_key_absent", not present, f"present={present}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set VELMORA_MGMT_OBJECTS_PRESIGN=false or VELMORA_MGMT_ENTRY=off and run switch-only deploy.",
            notes=(
                "Existing presigned URLs expire within 900 s; for immediate cutoff even with MGMT_ENTRY=off, run "
                "ops_deploy.py probe-mgmt --retire-presign-key AIVL... --admin-base-url <url> --admin-token-file <file>."
            ),
        )

    code, report = run_procedure(
        "ops_deploy.py probe-mgmt",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking deploy guard, rollback floor, and host/mgmt probe CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("switch-check", help="Verify zero unrelated var drift and cross-var rules before/after a switch deploy.")
    sp.add_argument("--switch-var", required=True)
    sp.add_argument("--target-value", required=True)
    sp.add_argument("--desired-vars-json", required=True)
    sp.add_argument("--serving-version-json")
    sp.add_argument("--after-version-json")
    sp.add_argument("--secrets-json")
    sp.add_argument("--version-id")
    sp.add_argument("--wrangler-bin", default="wrangler")
    sp.add_argument("--main-sha")
    sp.add_argument("--push-run-created-at")
    sp.add_argument("--now-iso")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_switch_check)

    sp = sub.add_parser("rollback-floor", help="Compute oldest Worker version satisfying all active floor commits.")
    sp.add_argument("--repo", default=".")
    sp.add_argument("--floor-commit", action="append", required=True)
    sp.add_argument("--versions-json")
    sp.add_argument("--cf-api-base", default="https://api.cloudflare.com/client/v4")
    sp.add_argument("--cf-token-file")
    sp.add_argument("--account-id")
    sp.add_argument("--script-name", default="velmora-s3")
    sp.add_argument("--base-url")
    sp.add_argument("--token-file")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_rollback_floor)

    sp = sub.add_parser("probe-s3-hosts", help="Validate S3_HOSTS and probe unsigned 403 and customer sandbox headers.")
    sp.add_argument("--primary-host", required=True)
    sp.add_argument("--s3-hosts", default="")
    sp.add_argument("--scheme", default="https")
    sp.add_argument("--probe-path", default="/")
    sp.add_argument("--sandbox-probe-path", help="Path probed on each customer host for nosniff + sandbox CSP.")
    sp.add_argument("--sandbox-probe-url")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_probe_s3_hosts)

    sp = sub.add_parser("probe-mgmt", help="Probe MgmtEntry readiness, presign download, or retire an AIVL key.")
    sp.add_argument("--mgmt-base-url", help="Management plane base URL (omit for standalone --retire-presign-key cutoff).")
    sp.add_argument("--standard-token-file")
    sp.add_argument("--confirmed-token-file")
    sp.add_argument("--presign-url")
    sp.add_argument("--retire-presign-key")
    sp.add_argument("--admin-base-url")
    sp.add_argument("--admin-token-file")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_probe_mgmt)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
