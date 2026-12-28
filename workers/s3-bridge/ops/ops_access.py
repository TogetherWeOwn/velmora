#!/usr/bin/env python3
"""Self-checking access key, bucket grant, and tenant assignment commands."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_lib import (  # noqa: E402
    ActionRecord,
    AdminClient,
    CheckResult,
    OpsFailure,
    OpsRefusal,
    PsqlRunner,
    RollbackPlan,
    emit_report,
    read_secret_file,
    run_procedure,
    sql_literal,
    write_private_file,
)

TENANT_RE = re.compile(r"^(?:admin|t_[0-9a-f]{16})$")
SAFE_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:/-]+$")


def _sh_arg(val: str) -> str:
    return val if SAFE_URL_RE.fullmatch(val) else shlex.quote(val)


def _decode_pg_prefix_map(raw_json: str | None) -> dict[str, str] | None:
    if not isinstance(raw_json, str) or not raw_json:
        return None
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or not parsed:
        return None
    out: dict[str, str] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not k or not isinstance(v, str) or not v:
            return None
        out[k] = v
    return out


def _inspect_buckets_pg(
    psql: PsqlRunner,
    *,
    bucket_names: list[str] | None = None,
    bucket_ids: list[str] | None = None,
) -> tuple[dict[str, dict], dict[str, dict]]:
    clauses: list[str] = []
    if bucket_names:
        lits = ", ".join(sql_literal(b) for b in dict.fromkeys(bucket_names))
        clauses.append(f"name IN ({lits})")
    if bucket_ids:
        lits = ", ".join(sql_literal(b) for b in dict.fromkeys(bucket_ids))
        clauses.append(f"id IN ({lits})")
    if not clauses:
        return {}, {}
    rows = psql.query_json_rows(
        f"SELECT id, name, owner FROM buckets WHERE {' OR '.join(clauses)};"
    )
    by_name: dict[str, dict] = {}
    by_id: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        bid = row.get("id")
        bname = row.get("name")
        owner = row.get("owner")
        if isinstance(bid, str) and isinstance(bname, str) and isinstance(owner, str):
            rec = {"id": bid, "name": bname, "owner": owner}
            by_id[bid] = rec
            by_name[bname] = rec
    return by_name, by_id


def _inspect_keys_pg(psql: PsqlRunner, key_ids: list[str]) -> dict[str, dict]:
    """Read key principal and public 0x02 prefix header only (never ciphertext)."""
    unique_ids = list(dict.fromkeys(key_ids))
    if not unique_ids:
        return {}
    lits = ", ".join(sql_literal(k) for k in unique_ids)
    # Match sql/mgmt_keys.rs: project byte 0 and the public 0x02 JSON prefix header only.
    rows = psql.query_json_rows(
        "SELECT k.access_key_id, "
        "k.principal, "
        "CASE WHEN octet_length(k.secret_wrapped) > 0 THEN get_byte(k.secret_wrapped, 0) ELSE NULL END AS wrap_version, "
        "CASE "
        "WHEN octet_length(k.secret_wrapped) > 0 "
        "AND get_byte(k.secret_wrapped, 0) = 2 "
        "AND position(decode('00', 'hex') in k.secret_wrapped) > 2 "
        "THEN convert_from("
        "substr(k.secret_wrapped, 2, position(decode('00', 'hex') in k.secret_wrapped) - 2), "
        "'UTF8'"
        ") "
        "ELSE NULL "
        "END AS prefix_map_json "
        f"FROM access_keys k WHERE k.access_key_id IN ({lits});"
    )
    parsed_maps: dict[str, dict[str, str] | None] = {}
    all_bucket_ids: list[str] = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("access_key_id"), str):
            continue
        kid = row["access_key_id"]
        if row.get("wrap_version") == 2:
            pmap = _decode_pg_prefix_map(row.get("prefix_map_json"))
            parsed_maps[kid] = pmap
            if pmap:
                all_bucket_ids.extend(pmap.keys())
    _, by_id = _inspect_buckets_pg(psql, bucket_ids=all_bucket_ids) if all_bucket_ids else ({}, {})
    out: dict[str, dict] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("access_key_id"), str):
            continue
        kid = row["access_key_id"]
        principal = row.get("principal") if isinstance(row.get("principal"), str) and row.get("principal") else None
        wrap_version = row.get("wrap_version")
        is_scoped = kid.startswith("ASVL")
        prefixes_by_id: dict[str, str] = {}
        prefixes_by_name: dict[str, str] = {}
        if wrap_version == 1:
            prefix_state = "scoped" if is_scoped else "none"
        elif wrap_version == 2:
            pmap = parsed_maps.get(kid)
            if pmap is not None:
                prefixes_by_id = dict(pmap)
                for bid, pref in pmap.items():
                    binfo = by_id.get(bid)
                    if binfo:
                        prefixes_by_name[binfo["name"]] = pref
                prefix_state = "scoped" if is_scoped else "restricted"
            else:
                prefix_state = "unknown"
        else:
            prefix_state = "unknown"
        out[kid] = {
            "access_key_id": kid,
            "principal": principal,
            "wrap_version": wrap_version,
            "prefix_state": prefix_state,
            "prefixes_by_bucket_id": prefixes_by_id,
            "prefixes_by_bucket_name": prefixes_by_name,
            "bucket_names_by_id": {bid: by_id[bid]["name"] for bid in prefixes_by_id if bid in by_id},
        }
    return out


def _resolve_key_info(
    args: argparse.Namespace,
    key_id: str,
) -> tuple[str | None, str, dict[str, str], dict[str, str], dict[str, str], bool | None, PsqlRunner | None]:
    """Resolve key principal and per-grant path limits from PostgreSQL when --pg-env is supplied."""
    flag_owner = str(args.owner) if getattr(args, "owner", None) else None
    default_state = "scoped" if key_id.startswith("ASVL") else "unknown"
    pg_env = getattr(args, "pg_env", None)
    if not pg_env:
        return flag_owner, default_state, {}, {}, {}, None, None
    psql = PsqlRunner(pg_env, psql_bin=getattr(args, "psql_bin", "psql"))
    info = _inspect_keys_pg(psql, [key_id]).get(key_id)
    if info is None:
        return flag_owner, default_state, {}, {}, {}, None, psql
    pg_principal = info["principal"]
    owner_matches: bool | None = None
    if flag_owner is not None and pg_principal is not None:
        owner_matches = pg_principal == flag_owner
    return (
        pg_principal or flag_owner,
        info["prefix_state"],
        info["prefixes_by_bucket_name"],
        info["prefixes_by_bucket_id"],
        info["bucket_names_by_id"],
        owner_matches,
        psql,
    )


def _format_prefix_summary(
    grants: list[dict],
    prefixes_by_bucket_name: dict[str, str],
    prefixes_by_bucket_id: dict[str, str],
    bucket_names_by_id: dict[str, str] | None = None,
) -> tuple[str, str]:
    parts: list[str] = []
    for g in grants:
        b = g["bucket"]
        p = prefixes_by_bucket_name.get(b)
        if p is not None:
            parts.append(f"{b}:{g.get('perm', 'ro')} (prefix={p})")
        else:
            parts.append(f"{b}:{g.get('perm', 'ro')}")
    grant_desc = ", ".join(parts) or "none"
    granted_buckets = {g["bucket"] for g in grants}
    names_by_id = bucket_names_by_id or {}
    extra_parts = [
        f"{bid}={pref}"
        for bid, pref in sorted(prefixes_by_bucket_id.items())
        if not grants or names_by_id.get(bid) not in granted_buckets
    ]
    return grant_desc, ", ".join(extra_parts)


def _replacement_lines(
    base_url: str,
    token_file: str,
    grants: list[dict],
    kind: str,
    principal: str | None = None,
    key_id: str = "",
    *,
    prefix_state: str = "unknown",
    prefixes_by_bucket_name: dict[str, str] | None = None,
    prefixes_by_bucket_id: dict[str, str] | None = None,
    bucket_names_by_id: dict[str, str] | None = None,
) -> tuple[list[str], str, bool]:
    """Return (guidance_or_command_lines, route_kind, is_exact_cli)."""
    p_by_name = prefixes_by_bucket_name or {}
    p_by_id = prefixes_by_bucket_id or {}
    grant_desc, retained_desc = _format_prefix_summary(grants, p_by_name, p_by_id, bucket_names_by_id)
    retained_suffix = f"; retained path limit(s) [{retained_desc}]" if retained_desc else ""
    is_app_password = kind == "app_password" or key_id.startswith("APVL")
    is_scoped = key_id.startswith("ASVL")
    # Scoped keys (ASVL) wrap prefix, expiry, and operation limits omitted by GET /_admin/keys.
    if is_scoped:
        prefix_note = (
            f" Verified 0x02 per-grant path limit(s): [{retained_desc or grant_desc}]."
            if p_by_id
            else " GET /_admin/keys omits both temporary scope and any per-grant path limits."
        )
        if principal == "admin":
            return [
                f"Manual recovery required for admin-owned scoped ASVL key (grants [{grant_desc}]{retained_suffix}): "
                "POST /_admin/keys mints unscoped keys only and management POST /v1/tenants/<tenant_id>/keys rejects admin and requires tenant-owned buckets. "
                "To recreate with scope, move the bucket to an active tenant, issue a scoped key via management POST /v1/tenants/<tenant_id>/keys "
                "with the original scope (prefixes, expires_at_ms, and operations) and any per-grant prefix, then move both back to admin with "
                f"ops_access.py assign-tenant --tenant admin --previous-owner <tenant_id> if needed.{prefix_note} Never issue an unscoped replacement."
            ], "scoped_admin", False
        if principal:
            return [
                f"Issue scoped replacement via management API POST /v1/tenants/{principal}/keys with grants [{grant_desc}]{retained_suffix} "
                f"and the original scope (prefixes, expires_at_ms, and operations).{prefix_note} Never issue an unscoped replacement."
            ], "scoped_tenant", False
        return [
            f"Manual owner verification required for scoped ASVL key (grants [{grant_desc}]{retained_suffix}): "
            "if tenant-owned, issue a scoped replacement via management API POST /v1/tenants/<tenant_id>/keys with the original scope "
            "(prefixes, expires_at_ms, and operations) and any per-grant prefix; if admin-owned, management routes reject admin and POST /_admin/keys is unscoped only, "
            f"so move the bucket to an active tenant to mint the scoped key and move both back to admin if needed.{prefix_note} Never issue an unscoped replacement."
        ], "scoped_unknown", False
    # POST /_admin/keys requires 1-32 buckets; never invent <bucket>:ro for an empty grant list.
    if not grants:
        limit_note = (
            f" Verified retained 0x02 path limit(s): [{retained_desc}]."
            if p_by_id
            else (
                " Per-grant path limits are unknown because GET /_admin/keys omits them; pass --pg-env or inspect management records."
                if prefix_state == "unknown"
                else ""
            )
        )
        return [
            f"Cannot generate a replacement mint command: key had 0 grants (POST /_admin/keys requires 1-32 buckets).{limit_note}"
        ], "empty_grants", False
    # Restricted keys (wrap version 0x02) carry per-grant path limits that ops_access.py cannot reproduce.
    if prefix_state == "restricted":
        if principal == "admin":
            return [
                f"Cannot generate an exact replacement command for admin-owned restricted key (grants [{grant_desc}]{retained_suffix}): "
                "POST /_admin/keys does not accept per-grant path limits and management routes reject admin. "
                "Move the bucket(s) to an active tenant, recreate via POST /v1/tenants/<tenant_id>/keys with the exact prefixes above, "
                "then move them back with assign-tenant --tenant admin --previous-owner <tenant_id> if needed."
            ], "restricted_admin", False
        if principal:
            return [
                f"Issue replacement via management API POST /v1/tenants/{principal}/keys with grants [{grant_desc}]{retained_suffix} "
                "(preserve every per-grant prefix; admin mint-key cannot set per-grant path limits)."
            ], "restricted_tenant", False
        return [
            f"Cannot generate an exact replacement command: key owner is unknown and key carries per-grant path limit(s) (grants [{grant_desc}]{retained_suffix}). "
            "Verify ownership via --pg-env or management records and recreate via POST /v1/tenants/<tenant_id>/keys preserving every prefix."
        ], "restricted_unknown", False
    # Without PostgreSQL wrap verification (or on unknown wrap format), path limits cannot be ruled out.
    if prefix_state != "none":
        return [
            f"Cannot generate an exact replacement command: per-grant path limits are unknown (GET /_admin/keys omits principal and per-grant prefix). "
            f"Recorded grants: [{grant_desc}]. Verify wrap format and limits via --pg-env or independent management records before recreating."
        ], "unknown_limits", False
    # PostgreSQL wrap_version=1 confirmed no per-grant path limits on this non-ASVL key.
    if principal and principal != "admin":
        if is_app_password:
            lines = [
                f"python3 ops/ops_access.py mint-key --base-url {_sh_arg(base_url)} "
                f"--token-file {_sh_arg(token_file)} --bucket <admin-bucket> --perm ro --kind app_password --out-file <0600-creds-file>",
                f"python3 ops/ops_access.py assign-tenant --base-url {_sh_arg(base_url)} "
                f"--token-file {_sh_arg(token_file)} --tenant {_sh_arg(principal)} --previous-owner admin --key <new-key-id> --drop-other-grants",
            ]
            for g in grants:
                lines.append(
                    f"python3 ops/ops_access.py grant-key --base-url {_sh_arg(base_url)} "
                    f"--token-file {_sh_arg(token_file)} --key-id <new-key-id> --bucket {_sh_arg(g['bucket'])} --perm {_sh_arg(g.get('perm', 'ro'))}"
                )
            return lines, "tenant_app_password", True
        return [
            f"Issue replacement via management API POST /v1/tenants/{principal}/keys with grants [{grant_desc}] "
            "(PostgreSQL wrap_version=1 confirmed no per-grant path limits; admin mint-key rejects tenant-owned buckets)."
        ], "tenant", False
    if principal is None:
        return [
            f"Cannot generate an exact replacement command: key owner is unknown (GET /_admin/keys omits principal), "
            f"though PostgreSQL wrap_version=1 confirmed no per-grant path limits. Recorded grants: [{grant_desc}]. "
            "Pass --owner or verify ownership from independent records before recreating."
        ], "unknown_owner", False
    mint_grants = grants[:32]
    extra_grants = grants[32:]
    b_flags = " ".join(f"--bucket {_sh_arg(g['bucket'])}" for g in mint_grants)
    rw_buckets = [g["bucket"] for g in mint_grants if g.get("perm") == "rw"]
    ro_buckets = [g["bucket"] for g in mint_grants if g.get("perm") != "rw"]
    if rw_buckets and ro_buckets:
        lines = [
            f"python3 ops/ops_access.py mint-key --base-url {_sh_arg(base_url)} "
            f"--token-file {_sh_arg(token_file)} {b_flags} --perm ro --kind {_sh_arg(kind)} --out-file <0600-creds-file>"
        ]
        for b in rw_buckets:
            lines.append(
                f"python3 ops/ops_access.py grant-key --base-url {_sh_arg(base_url)} "
                f"--token-file {_sh_arg(token_file)} --key-id <new-key-id> --bucket {_sh_arg(b)} --perm rw"
            )
    else:
        perm = "rw" if rw_buckets else "ro"
        lines = [
            f"python3 ops/ops_access.py mint-key --base-url {_sh_arg(base_url)} "
            f"--token-file {_sh_arg(token_file)} {b_flags} --perm {perm} --kind {_sh_arg(kind)} --out-file <0600-creds-file>"
        ]
    for g in extra_grants:
        lines.append(
            f"python3 ops/ops_access.py grant-key --base-url {_sh_arg(base_url)} "
            f"--token-file {_sh_arg(token_file)} --key-id <new-key-id> --bucket {_sh_arg(g['bucket'])} --perm {_sh_arg(g.get('perm', 'ro'))}"
        )
    return lines, "admin", True


def _unknown_owner_note(grants: list[dict], *, kind: str = "s3", key_id: str = "") -> str:
    grant_desc = ", ".join(f"{g['bucket']}:{g.get('perm', 'ro')}" for g in grants) or "none"
    if kind == "app_password" or key_id.startswith("APVL"):
        return (
            "Key owner is unknown because GET /_admin/keys omits principal: "
            "for an admin-owned app_password, verify per-grant path limits via --pg-env before minting with ops_access.py mint-key --kind app_password; "
            "for a tenant-owned APVL app_password, management key creation accepts only s3 (not app_password), "
            "so mint an app_password on an admin bucket, move it with ops_access.py assign-tenant --tenant <tenant_id> "
            f"--previous-owner admin --key <new-key-id> --drop-other-grants, then restore [{grant_desc}] (verifying any path limits first), "
            "or pass --pg-env to resolve ownership and wrap format automatically."
        )
    return (
        "Key owner is unknown because GET /_admin/keys omits principal: "
        "for an admin-owned key, verify per-grant path limits via --pg-env before running ops_access.py mint-key; "
        "for a tenant-owned S3 key (where admin mint-key fails with 409 CrossOwnerGrantRefused) "
        f"replace via management API POST /v1/tenants/<tenant_id>/keys with grants [{grant_desc}] "
        "preserving any per-grant prefix (and original scope if ASVL), "
        "or pass --pg-env to resolve ownership and wrap format automatically."
    )


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=args.retry_delay_s)


def _check_mutable(status: dict) -> list[CheckResult]:
    maint = status.get("maintenance")
    replay = bool(status.get("replay_unfinished"))
    rolled_back = status.get("catalogue_rolled_back")
    id_mismatch = status.get("catalogue_id_mismatch")
    fence = status.get("write_fence")
    return [
        CheckResult("maintenance_off", maint == "off", f"maintenance={maint}"),
        CheckResult("replay_finished", not replay, f"replay_unfinished={replay}"),
        CheckResult("stamp_level", rolled_back is False, f"catalogue_rolled_back={rolled_back!r}"),
        CheckResult("catalogue_id_matches", id_mismatch is not True, f"catalogue_id_mismatch={id_mismatch!r}"),
        CheckResult("write_fence_down", fence is None, f"write_fence={fence!r}"),
    ]


def cmd_mint_key(args: argparse.Namespace) -> int:
    buckets = list(dict.fromkeys(args.bucket))

    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        checks = [
            CheckResult("bucket_count", 1 <= len(buckets) <= 32, f"buckets={len(buckets)}"),
            CheckResult("perm_valid", args.perm in ("ro", "rw"), f"perm={args.perm}"),
            CheckResult("kind_valid", args.kind in ("s3", "app_password"), f"kind={args.kind}"),
        ]
        if not args.dry_run:
            checks.append(
                CheckResult(
                    "out_file_required",
                    bool(args.out_file),
                    f"out_file={args.out_file}" if args.out_file else "--out-file required on apply so secret is not lost",
                )
            )
        if args.out_file:
            out_p = Path(args.out_file)
            parent_ok = out_p.parent.is_dir() and os.access(out_p.parent, os.W_OK | os.X_OK)
            exists_or_link = out_p.exists() or out_p.is_symlink()
            if exists_or_link and not args.overwrite:
                checks.append(
                    CheckResult(
                        "out_file_path_ready",
                        False,
                        f"output file already exists (pass --overwrite to replace): {out_p}",
                    )
                )
            else:
                target_ok = (not exists_or_link) or (
                    out_p.is_file() and not out_p.is_symlink() and os.access(out_p, os.W_OK)
                )
                checks.append(
                    CheckResult(
                        "out_file_path_ready",
                        parent_ok and target_ok,
                        f"parent_dir={out_p.parent}"
                        if (parent_ok and target_ok)
                        else f"output path not writable or parent directory missing: {out_p}",
                    )
                )
        status = client.get_status()
        checks.extend(_check_mutable(status))
        ctx["keys_before"] = {k["access_key_id"] for k in client.list_all_keys()}
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        client: AdminClient = ctx["client"]
        body = {"buckets": buckets, "perm": args.perm, "kind": args.kind}
        if dry_run:
            return [ActionRecord("POST /_admin/keys", False, "planned key mint", data=body)]
        try:
            resp = client.request("POST", "/_admin/keys", json_body=body)
            if resp.status not in (200, 201):
                raise OpsFailure(f"POST /_admin/keys returned HTTP {resp.status}: {resp.text()[:240]}")
            payload = resp.json()
            if not isinstance(payload, dict) or not payload.get("access_key_id"):
                raise OpsFailure("POST /_admin/keys response missing access_key_id")
        except OpsFailure as exc:
            ctx["mint_ambiguous"] = True
            candidates: list[dict] = []
            try:
                after_keys = client.list_all_keys()
                before_ids = ctx.get("keys_before") or set()
                expected = {(b, args.perm) for b in buckets}
                for k in after_keys:
                    kid = k.get("access_key_id")
                    if not kid or kid in before_ids:
                        continue
                    k_kind = k.get("kind", "s3")
                    k_grants = k.get("grants", [])
                    grants_match = k_kind == args.kind and {(g.get("bucket"), g.get("perm")) for g in k_grants} == expected
                    candidates.append(
                        {
                            "access_key_id": str(kid),
                            "kind": k_kind,
                            "grants": k_grants,
                            "grants_match_request": grants_match,
                        }
                    )
            except OpsFailure:
                candidates = []
            cand_ids = [c["access_key_id"] for c in candidates]
            if cand_ids:
                ctx.setdefault("_actions", []).append(
                    ActionRecord(
                        "POST /_admin/keys",
                        False,
                        f"mint outcome unconfirmed; observed newly listed candidate key(s) (ownership unverified): {', '.join(cand_ids)}",
                        data={
                            "provenance_confirmed": False,
                            "unconfirmed_candidate_keys": candidates,
                            "secret_written_to": "not_written",
                        },
                    )
                )
                raise OpsFailure(
                    f"{exc}; mint outcome unconfirmed; newly listed candidate key(s): {', '.join(cand_ids)}; "
                    "ownership is ambiguous even when grants match and may belong to another operator; verify provenance before taking any action"
                ) from exc
            ctx.setdefault("_actions", []).append(
                ActionRecord(
                    "POST /_admin/keys",
                    False,
                    "mint outcome unconfirmed; inspect GET /_admin/keys and check with other operators before retrying",
                    data={"provenance_confirmed": False, "unconfirmed_candidate_keys": [], "secret_written_to": "not_written"},
                )
            )
            raise
        akid = str(payload["access_key_id"])
        ctx["minted_id"] = akid
        safe_data = {
            "access_key_id": akid,
            "perm": payload.get("perm", args.perm),
            "kind": payload.get("kind", args.kind),
            "secret_written_to": args.out_file or "omitted_from_stdout",
        }
        mint_action = ActionRecord("POST /_admin/keys", True, f"minted {akid}", data=safe_data)
        ctx.setdefault("_actions", []).append(mint_action)
        if args.out_file:
            secret_val = payload.get("secret")
            if not secret_val:
                raise OpsFailure(f"POST /_admin/keys response for {akid} missing secret")
            try:
                write_private_file(
                    args.out_file,
                    f"ACCESS_KEY_ID={akid}\nSECRET_ACCESS_KEY={secret_val}\n",
                    overwrite=args.overwrite,
                )
            except OSError as exc:
                err_desc = exc.strerror or type(exc).__name__
                revoke_path = f"/_admin/keys/{urllib.parse.quote(akid, safe='')}"
                auto_revoked = False
                try:
                    rev = client.request("DELETE", revoke_path, retry_statuses=(500,))
                    auto_revoked = rev.status in (204, 404)
                except OpsFailure:
                    auto_revoked = False
                if auto_revoked:
                    ctx["_actions"].append(
                        ActionRecord(
                            f"DELETE {revoke_path}",
                            True,
                            f"auto-revoked {akid} after out-file write failure",
                            data={"access_key_id": akid},
                        )
                    )
                    raise OpsFailure(
                        f"failed to write {args.out_file} ({err_desc}) after minting {akid}; automatically revoked {akid}"
                    ) from exc
                ctx["_actions"].append(
                    ActionRecord(
                        f"DELETE {revoke_path}",
                        False,
                        f"auto-revoke failed; live key {akid} must be revoked manually",
                        data={"access_key_id": akid},
                    )
                )
                raise OpsFailure(
                    f"failed to write {args.out_file} ({err_desc}) after minting live key {akid}; auto-revoke failed, revoke {akid} using rollback.command"
                ) from exc
        return [mint_action]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        akid = ctx["minted_id"]
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == akid), None)
        grants_ok = bool(found) and {g["bucket"] for g in found.get("grants", [])} >= set(buckets)
        return [
            CheckResult("key_listed", found is not None, f"access_key_id={akid}"),
            CheckResult("grants_present", grants_ok, f"expected={sorted(buckets)}"),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if ctx.get("mint_ambiguous"):
            return RollbackPlan(
                command=(
                    "Inspect GET /_admin/keys and confirm key ownership with other operators; "
                    "do not revoke unconfirmed keys."
                ),
                notes=(
                    "POST /_admin/keys did not confirm a key ID, so provenance of any newly listed key is "
                    "ambiguous even when kind and grants match. Revocation is permanent (writes m/rk/<id>); "
                    "verify ownership out of band before taking any revocation action."
                ),
                automated=False,
            )
        akid = ctx.get("minted_id", "<access_key_id>")
        extra = " --confirm-permanent" if args.kind == "app_password" else ""
        return RollbackPlan(
            command=(
                f"python3 ops/ops_access.py revoke-key --base-url {_sh_arg(args.base_url)} "
                f"--token-file {_sh_arg(args.token_file)} --key-id {_sh_arg(akid)}{extra}"
            ),
            notes="Revocation writes a permanent m/rk/ record and deletes the key.",
            automated=True,
        )

    code, report = run_procedure(
        "ops_access.py mint-key",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_revoke_key(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        checks: list[CheckResult] = []
        if args.owner is not None:
            checks.append(CheckResult("owner_valid", bool(TENANT_RE.match(args.owner)), f"owner={args.owner}"))
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        ctx["key_before"] = found
        if found:
            principal, p_state, p_by_name, p_by_id, b_names_by_id, owner_matches, _ = _resolve_key_info(args, args.key_id)
            ctx["key_owner"] = principal
            ctx["prefix_state"] = p_state
            ctx["prefixes_by_bucket_name"] = p_by_name
            ctx["prefixes_by_bucket_id"] = p_by_id
            ctx["bucket_names_by_id"] = b_names_by_id
            if owner_matches is False:
                checks.append(
                    CheckResult(
                        "owner_matches_pg",
                        False,
                        f"--owner {args.owner} disagrees with PostgreSQL principal {principal}",
                    )
                )
        else:
            ctx["key_owner"] = None
            ctx["prefix_state"] = "unknown"
            ctx["prefixes_by_bucket_name"] = {}
            ctx["prefixes_by_bucket_id"] = {}
            ctx["bucket_names_by_id"] = {}
        checks.append(
            CheckResult(
                "key_exists",
                found is not None,
                f"key {args.key_id} present" if found else f"key {args.key_id} not found",
                data=found,
            )
        )
        # App password 500s on rollback require rolling forward, not revoking.
        if found and found.get("kind") == "app_password" and not args.dry_run:
            checks.append(
                CheckResult(
                    "app_password_confirm",
                    args.confirm_permanent,
                    "pass --confirm-permanent to revoke an APVL app password permanently",
                )
            )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        client: AdminClient = ctx["client"]
        path = f"/_admin/keys/{urllib.parse.quote(args.key_id, safe='')}"
        if dry_run:
            return [ActionRecord(f"DELETE {path}", False, "planned permanent key revocation")]
        resp = client.request("DELETE", path, retry_statuses=(500,))
        if resp.status not in (204, 404):
            raise OpsFailure(f"DELETE {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        return [ActionRecord(f"DELETE {path}", True, f"HTTP {resp.status}")]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        keys = client.list_all_keys()
        still_present = any(k.get("access_key_id") == args.key_id for k in keys)
        return [
            CheckResult(
                "key_absent",
                not still_present,
                f"{args.key_id} absent from /_admin/keys" if not still_present else f"{args.key_id} still listed",
            )
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        before = ctx.get("key_before") or {}
        grants = before.get("grants") or []
        kind = before.get("kind", "s3")
        principal = ctx.get("key_owner")
        prefix_state = ctx.get("prefix_state", "unknown")
        p_by_name = ctx.get("prefixes_by_bucket_name") or {}
        p_by_id = ctx.get("prefixes_by_bucket_id") or {}
        b_names_by_id = ctx.get("bucket_names_by_id") or {}
        lines, owner_kind, _ = _replacement_lines(
            args.base_url,
            args.token_file,
            grants,
            kind,
            principal,
            key_id=args.key_id,
            prefix_state=prefix_state,
            prefixes_by_bucket_name=p_by_name,
            prefixes_by_bucket_id=p_by_id,
            bucket_names_by_id=b_names_by_id,
        )
        if owner_kind == "scoped_admin":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). "
                "Admin-owned scoped ASVL keys require manual recovery: management routes reject admin, POST /_admin/keys is unscoped only, "
                "and GET /_admin/keys omits scope (prefixes, expires_at_ms, and operations). Never issue an unscoped replacement."
            )
        elif owner_kind == "scoped_tenant":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). "
                "Scoped ASVL keys carry scope (prefixes, expires_at_ms, and operations) omitted by GET /_admin/keys; supply the original scope when recreating."
            )
        elif owner_kind == "scoped_unknown":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). "
                "Owner of this scoped ASVL key is unknown because GET /_admin/keys omits principal and scope (prefixes, expires_at_ms, and operations); "
                "pass --pg-env or --owner to resolve ownership, and never issue an unscoped replacement."
            )
        elif owner_kind == "empty_grants":
            note = "Revocation is irreversible (m/rk/<id> stays in SAFETY). Key had 0 grants; do not invent a placeholder bucket grant."
        elif owner_kind == "restricted_admin":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). Key belonged to admin with restricted 0x02 per-grant path limits; "
                "admin mint-key cannot preserve per-grant prefixes."
            )
        elif owner_kind == "restricted_tenant":
            note = (
                f"Revocation is irreversible (m/rk/<id> stays in SAFETY). Key belonged to tenant {principal} with restricted 0x02 per-grant path limits; "
                "recreate via the management plane preserving every prefix."
            )
        elif owner_kind == "restricted_unknown":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). Key has restricted 0x02 per-grant path limits and unknown owner; "
                "verify principal via --pg-env or management records before recreating."
            )
        elif owner_kind == "unknown_limits":
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY). Per-grant path limits are unknown because GET /_admin/keys omits "
                "principal and per-grant prefixes; verify via --pg-env or independent management records before minting a replacement."
            )
        elif owner_kind == "unknown_owner":
            note = f"Revocation is irreversible (m/rk/<id> stays in SAFETY). {_unknown_owner_note(grants, kind=kind, key_id=args.key_id)}"
        elif owner_kind == "tenant_app_password":
            note = (
                f"Revocation is irreversible (m/rk/<id> stays in SAFETY). Key belonged to tenant {principal} as an APVL app_password "
                "(PostgreSQL wrap_version=1 confirmed no per-grant path limits); "
                "management POST /v1/tenants/<tenant>/keys only creates s3 keys, so mint on an admin bucket, assign-tenant with --previous-owner admin --drop-other-grants, and re-grant."
            )
        elif owner_kind == "tenant":
            note = (
                f"Revocation is irreversible (m/rk/<id> stays in SAFETY); key belonged to tenant {principal} "
                "(PostgreSQL wrap_version=1 confirmed no per-grant path limits), so mint the replacement via the management plane."
            )
        else:
            note = (
                "Revocation is irreversible (m/rk/<id> stays in SAFETY); key belonged to admin "
                "and PostgreSQL wrap_version=1 confirmed no per-grant path limits."
            )
        return RollbackPlan(command="\n".join(lines), notes=note, automated=False)

    code, report = run_procedure(
        "ops_access.py revoke-key",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_grant_key(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        checks = [
            CheckResult("perm_valid", args.perm in ("ro", "rw"), f"perm={args.perm}"),
            CheckResult("not_internal_key", not args.key_id.startswith("AIVL"), f"key_id={args.key_id}"),
        ]
        if args.owner is not None:
            checks.append(CheckResult("owner_valid", bool(TENANT_RE.match(args.owner)), f"owner={args.owner}"))
        checks.extend(_check_mutable(client.get_status()))
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        ctx["key_before"] = found
        ctx["path_limit_status"] = "scoped" if args.key_id.startswith("ASVL") else "unknown"
        ctx["effective_prefix"] = None
        if found:
            principal, p_state, p_by_name, p_by_id, b_names_by_id, owner_matches, psql = _resolve_key_info(args, args.key_id)
            ctx["key_owner"] = principal
            ctx["prefix_state"] = p_state
            ctx["prefixes_by_bucket_name"] = p_by_name
            ctx["prefixes_by_bucket_id"] = p_by_id
            ctx["bucket_names_by_id"] = b_names_by_id
            if owner_matches is False:
                checks.append(
                    CheckResult(
                        "owner_matches_pg",
                        False,
                        f"--owner {args.owner} disagrees with PostgreSQL principal {principal}",
                    )
                )
            if p_state == "none":
                ctx["path_limit_status"] = "verified_none"
            elif p_state == "restricted":
                eff_prefix = p_by_name.get(args.bucket)
                if eff_prefix is None and psql is not None:
                    b_by_name, _ = _inspect_buckets_pg(psql, bucket_names=[args.bucket])
                    binfo = b_by_name.get(args.bucket)
                    if binfo:
                        eff_prefix = p_by_id.get(binfo["id"])
                if eff_prefix is not None:
                    ctx["path_limit_status"] = "verified_restricted"
                    ctx["effective_prefix"] = eff_prefix
                else:
                    ctx["path_limit_status"] = "verified_other_buckets_restricted"
            elif p_state == "scoped":
                ctx["path_limit_status"] = "scoped"
            else:
                ctx["path_limit_status"] = "unknown"
        else:
            ctx["key_owner"] = None
            ctx["prefix_state"] = "unknown"
            ctx["prefixes_by_bucket_name"] = {}
            ctx["prefixes_by_bucket_id"] = {}
            ctx["bucket_names_by_id"] = {}
        checks.append(CheckResult("key_exists", found is not None, f"key_id={args.key_id}"))
        if found:
            existing = next((g for g in found.get("grants", []) if g.get("bucket") == args.bucket), None)
            ctx["existing_perm"] = existing["perm"] if existing else None
            narrowing = existing is not None and existing.get("perm") == "rw" and args.perm == "ro"
            checks.append(
                CheckResult(
                    "no_narrowing",
                    not narrowing,
                    "rw -> ro narrowing is refused by server (409); revoke and mint replacement instead"
                    if narrowing
                    else f"existing_perm={ctx['existing_perm']}",
                )
            )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        client: AdminClient = ctx["client"]
        path = f"/_admin/keys/{urllib.parse.quote(args.key_id, safe='')}/grants"
        body = {"bucket": args.bucket, "perm": args.perm}
        if dry_run:
            return [ActionRecord(f"POST {path}", False, "planned bucket grant", data=body)]
        resp = client.request("POST", path, json_body=body)
        if resp.status == 409:
            raise OpsRefusal(f"server refused grant (HTTP 409): {resp.text()[:240]}")
        if resp.status != 200:
            raise OpsFailure(f"POST {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        path_status = ctx.get("path_limit_status", "unknown")
        eff_prefix = ctx.get("effective_prefix")
        if path_status == "verified_restricted":
            limit_detail = f"permission only; retained per-grant path limit applies: prefix={eff_prefix!r}"
        elif path_status == "verified_other_buckets_restricted":
            limit_detail = f"no path limit on {args.bucket}; key carries path limits on other bucket(s)"
        elif path_status == "verified_none":
            limit_detail = "effective_prefix=None (verified via PostgreSQL wrap_version=1)"
        elif path_status == "scoped":
            limit_detail = "permission only; ASVL key carries encrypted temporary scope omitted by admin API"
        else:
            limit_detail = (
                f"permission only; per-grant path limit unverified — any retained prefix on {args.key_id} "
                f"for {args.bucket} still applies (verify via management API or --pg-env)"
            )
        try:
            response_payload = resp.json()
        except OpsFailure:
            ctx.setdefault("_actions", []).append(
                ActionRecord(
                    f"POST {path}",
                    True,
                    f"HTTP 200 received for grant on {args.bucket} with unexpected response body; grant applied, inspect server state",
                    data={
                        "pre_change_grants": (ctx.get("key_before") or {}).get("grants", []),
                        "path_limit_status": path_status,
                        "effective_prefix": eff_prefix,
                    },
                )
            )
            raise
        return [
            ActionRecord(
                f"POST {path}",
                True,
                f"granted {args.perm} on {args.bucket} ({limit_detail})",
                data={
                    "response": response_payload,
                    "pre_change_grants": (ctx.get("key_before") or {}).get("grants", []),
                    "path_limit_status": path_status,
                    "effective_prefix": eff_prefix,
                },
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        grant = next((g for g in (found or {}).get("grants", []) if g.get("bucket") == args.bucket), None)
        ok = grant is not None and grant.get("perm") == args.perm
        path_status = ctx.get("path_limit_status", "unknown")
        eff_prefix = ctx.get("effective_prefix")
        if path_status == "verified_restricted":
            detail = f"observed={grant}; permission only; retained per-grant path limit applies: prefix={eff_prefix!r}"
        elif path_status == "verified_other_buckets_restricted":
            detail = f"observed={grant}; no path limit on {args.bucket}; key carries path limits on other bucket(s)"
        elif path_status == "verified_none":
            detail = f"observed={grant}; effective_prefix=None (verified via PostgreSQL wrap_version=1)"
        elif path_status == "scoped":
            detail = f"observed={grant}; permission only; ASVL key carries encrypted temporary scope omitted by admin API"
        else:
            detail = (
                f"observed={grant}; permission only; per-grant path limit unverified — any retained prefix on "
                f"{args.key_id} for {args.bucket} still applies (verify via management API or --pg-env)"
            )
        return [
            CheckResult(
                "grant_verified",
                ok,
                detail,
                data={"observed": grant, "path_limit_status": path_status, "effective_prefix": eff_prefix},
            )
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        before = ctx.get("key_before") or {}
        kind = before.get("kind", "s3")
        principal = ctx.get("key_owner")
        pre_grants = before.get("grants") or []
        prefix_state = ctx.get("prefix_state", "unknown")
        p_by_name = ctx.get("prefixes_by_bucket_name") or {}
        p_by_id = ctx.get("prefixes_by_bucket_id") or {}
        b_names_by_id = ctx.get("bucket_names_by_id") or {}
        repl_lines, owner_kind, is_exact_cli = _replacement_lines(
            args.base_url,
            args.token_file,
            pre_grants,
            kind,
            principal,
            key_id=args.key_id,
            prefix_state=prefix_state,
            prefixes_by_bucket_name=p_by_name,
            prefixes_by_bucket_id=p_by_id,
            bucket_names_by_id=b_names_by_id,
        )
        base_note = "Single-grant DELETE is 405 and rw->ro narrowing is 409; undoing a grant requires revoking and recreating with verified pre-change grants and limits."
        if is_exact_cli:
            extra = " --confirm-permanent" if kind == "app_password" else ""
            lines = [
                f"python3 ops/ops_access.py revoke-key --base-url {_sh_arg(args.base_url)} "
                f"--token-file {_sh_arg(args.token_file)} --key-id {_sh_arg(args.key_id)}{extra}",
                *repl_lines,
            ]
        else:
            lines = [
                f"Do not revoke {args.key_id} until owner and per-grant path limits are verified from --pg-env or independent management records.",
                *repl_lines,
            ]
        if owner_kind == "scoped_admin":
            note = (
                f"{base_note} Admin-owned scoped ASVL keys require manual recovery: management routes reject admin, "
                "POST /_admin/keys is unscoped only, and GET /_admin/keys omits scope (prefixes, expires_at_ms, and operations)."
            )
        elif owner_kind == "scoped_tenant":
            note = f"{base_note} Scoped ASVL keys carry scope (prefixes, expires_at_ms, and operations) omitted by GET /_admin/keys; supply the original scope."
        elif owner_kind == "scoped_unknown":
            note = (
                f"{base_note} Owner of this scoped ASVL key is unknown because GET /_admin/keys omits principal and scope "
                "(prefixes, expires_at_ms, and operations); pass --pg-env or --owner to resolve ownership."
            )
        elif owner_kind == "empty_grants":
            note = f"{base_note} Key had 0 grants before this change; revoke only after verifying no retained path limits are lost."
        elif owner_kind in ("restricted_admin", "restricted_tenant", "restricted_unknown"):
            note = f"{base_note} Key carries restricted 0x02 per-grant path limits that admin mint-key cannot preserve."
        elif owner_kind == "unknown_limits":
            note = f"{base_note} Per-grant path limits are unknown because GET /_admin/keys omits them; pass --pg-env or check management records."
        elif owner_kind == "unknown_owner":
            note = f"{base_note} {_unknown_owner_note(pre_grants, kind=kind, key_id=args.key_id)}"
        elif owner_kind == "tenant_app_password":
            note = (
                f"{base_note} Key belonged to tenant {principal} as an APVL app_password "
                "(PostgreSQL wrap_version=1 confirmed no per-grant path limits); "
                "management key creation accepts only s3, so use the admin mint, assign-tenant --previous-owner admin, and grant-key steps above."
            )
        elif owner_kind == "tenant":
            note = f"{base_note} Key belonged to tenant {principal} (PostgreSQL wrap_version=1 confirmed no per-grant path limits), so mint the replacement via the management plane."
        else:
            note = base_note
        return RollbackPlan(
            command="\n".join(lines),
            notes=note,
            automated=False,
        )

    code, report = run_procedure(
        "ops_access.py grant-key",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_assign_tenant(args: argparse.Namespace) -> int:
    buckets = list(dict.fromkeys(args.bucket or []))
    keys_arg = list(dict.fromkeys(args.key or []))

    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        ctx["previous_owner_source"] = "unknown"
        ctx["verified_bucket_owners"] = None
        ctx["verified_key_owners"] = None
        checks = [
            CheckResult("tenant_valid", bool(TENANT_RE.match(args.tenant)), f"tenant={args.tenant}"),
            CheckResult(
                "targets_non_empty",
                bool(buckets or keys_arg),
                f"buckets={len(buckets)} keys={len(keys_arg)}",
            ),
            CheckResult("bucket_limit", len(buckets) <= 32, f"buckets={len(buckets)}"),
            CheckResult("key_limit", len(keys_arg) <= 32, f"keys={len(keys_arg)}"),
            CheckResult(
                "no_internal_keys",
                all(not k.startswith("AIVL") for k in keys_arg),
                "AIVL keys cannot be assigned",
            ),
        ]
        prev_flag = args.previous_owner
        prev_valid = True
        if prev_flag is not None:
            prev_valid = bool(TENANT_RE.match(prev_flag))
            checks.append(CheckResult("previous_owner_valid", prev_valid, f"previous_owner={prev_flag}"))
            if not args.pg_env:
                differs = prev_flag != args.tenant
                checks.append(
                    CheckResult(
                        "previous_owner_differs_from_target",
                        differs,
                        f"previous_owner={prev_flag} target={args.tenant}"
                        if differs
                        else f"--previous-owner {prev_flag} equals target --tenant {args.tenant}; verify actual prior owner or pass --pg-env",
                    )
                )
        checks.extend(_check_mutable(client.get_status()))
        all_keys = client.list_all_keys()
        by_id = {k["access_key_id"]: k for k in all_keys}
        missing_keys = [k for k in keys_arg if k not in by_id]
        checks.append(
            CheckResult(
                "keys_exist",
                not missing_keys,
                "all keys found" if not missing_keys else f"missing={missing_keys}",
            )
        )
        # Snapshot grants on moved buckets and keys; separate non-restorable AIVL internal keys.
        bucket_set = set(buckets)
        key_set = set(keys_arg)
        saved_grants: list[dict] = []
        saved_internal_grants: list[dict] = []
        for k in all_keys:
            kid = k["access_key_id"]
            for g in k.get("grants", []):
                if kid in key_set or g["bucket"] in bucket_set:
                    dropped = (kid in key_set) != (g["bucket"] in bucket_set)
                    rec = {
                        "key_id": kid,
                        "bucket": g["bucket"],
                        "perm": g["perm"],
                        "dropped_by_move": dropped,
                        "path_limit_status": "scoped" if kid.startswith("ASVL") else "unknown",
                        "prefix": None,
                    }
                    if kid.startswith("AIVL"):
                        saved_internal_grants.append(rec)
                    else:
                        saved_grants.append(rec)

        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        if psql is not None:
            needed_bucket_names = list(dict.fromkeys(buckets + [g["bucket"] for g in (*saved_grants, *saved_internal_grants)]))
            b_by_name, _ = _inspect_buckets_pg(psql, bucket_names=needed_bucket_names)
            needed_key_ids = list(dict.fromkeys(keys_arg + [g["key_id"] for g in (*saved_grants, *saved_internal_grants)]))
            k_by_id = _inspect_keys_pg(psql, needed_key_ids)
            missing_pg_b = [b for b in buckets if b not in b_by_name]
            missing_pg_k = [k for k in keys_arg if k not in k_by_id]
            pg_found = not missing_pg_b and not missing_pg_k
            checks.append(
                CheckResult(
                    "pg_targets_found",
                    pg_found,
                    "all move targets found in PostgreSQL"
                    if pg_found
                    else f"missing_buckets={missing_pg_b} missing_keys={missing_pg_k}",
                )
            )
            if pg_found:
                verified_b = {b: b_by_name[b]["owner"] for b in buckets}
                verified_k = {k: k_by_id[k]["principal"] for k in keys_arg if k_by_id[k]["principal"]}
                if len(verified_k) != len(keys_arg):
                    checks.append(
                        CheckResult("pg_key_principals_present", False, "one or more target keys lacked principal in PostgreSQL")
                    )
                else:
                    if prev_flag is not None and prev_valid:
                        mismatches = [
                            *[f"{b}={o}" for b, o in verified_b.items() if o != prev_flag],
                            *[f"{k}={o}" for k, o in verified_k.items() if o != prev_flag],
                        ]
                        checks.append(
                            CheckResult(
                                "previous_owner_matches_pg",
                                not mismatches,
                                f"all targets match --previous-owner {prev_flag}"
                                if not mismatches
                                else f"--previous-owner {prev_flag} disagrees with PostgreSQL owner(s): {', '.join(mismatches)}",
                            )
                        )
                    ctx["verified_bucket_owners"] = verified_b
                    ctx["verified_key_owners"] = verified_k
                    ctx["previous_owner_source"] = "pg"
            for rec in (*saved_grants, *saved_internal_grants):
                if rec["key_id"] in key_set and rec["bucket"] in bucket_set:
                    rec["dropped_by_move"] = False
                elif rec["bucket"] in bucket_set:
                    kinfo = k_by_id.get(rec["key_id"])
                    rec["dropped_by_move"] = (kinfo["principal"] != args.tenant) if (kinfo and kinfo["principal"]) else True
                else:
                    binfo = b_by_name.get(rec["bucket"])
                    rec["dropped_by_move"] = (binfo["owner"] != args.tenant) if binfo else True
            for rec in saved_grants:
                kinfo = k_by_id.get(rec["key_id"])
                if not kinfo:
                    rec["path_limit_status"] = "unknown"
                    continue
                p_state = kinfo["prefix_state"]
                if p_state == "none":
                    rec["path_limit_status"] = "verified_none"
                elif p_state == "restricted":
                    pref = kinfo["prefixes_by_bucket_name"].get(rec["bucket"])
                    if pref is None:
                        binfo = b_by_name.get(rec["bucket"])
                        if binfo:
                            pref = kinfo["prefixes_by_bucket_id"].get(binfo["id"])
                    if pref is not None:
                        rec["path_limit_status"] = "verified_restricted"
                        rec["prefix"] = pref
                    else:
                        rec["path_limit_status"] = "verified_other_buckets_restricted"
                elif p_state == "scoped":
                    rec["path_limit_status"] = "scoped"
                else:
                    rec["path_limit_status"] = "unknown"
        elif prev_flag is not None and prev_valid and prev_flag != args.tenant:
            ctx["verified_bucket_owners"] = {b: prev_flag for b in buckets}
            ctx["verified_key_owners"] = {k: prev_flag for k in keys_arg}
            ctx["previous_owner_source"] = "flag"

        ctx["saved_grants"] = saved_grants
        ctx["saved_internal_grants"] = saved_internal_grants
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        client: AdminClient = ctx["client"]
        path = f"/_admin/tenants/{urllib.parse.quote(args.tenant, safe='')}/assign"
        body = {
            "buckets": buckets,
            "keys": keys_arg,
            "drop_other_grants": bool(args.drop_other_grants),
        }
        snapshot_data = {
            "previous_owner_source": ctx.get("previous_owner_source", "unknown"),
            "saved_grants": ctx.get("saved_grants", []),
            "saved_internal_grants": ctx.get("saved_internal_grants", []),
        }
        if dry_run:
            return [
                ActionRecord(
                    f"POST {path}",
                    False,
                    "planned tenant assignment",
                    data={"request": body, **snapshot_data},
                )
            ]
        # The move drops grants that no later run can read back, so they leave this process before it is sent.
        plan = rollback_builder(ctx)
        print(
            "Way back, recorded before the move. If this command is interrupted, use this copy: "
            f"a second run no longer sees the grants the move dropped.\n{plan.command}\n{plan.notes}",
            file=sys.stderr,
            flush=True,
        )
        try:
            resp = client.request("POST", path, json_body=body, retry_statuses=(500, 503))
        except OpsFailure:
            ctx.setdefault("_actions", []).append(
                ActionRecord(
                    f"POST {path}",
                    False,
                    "assignment answer lost or failed; inspect server state and restore saved_grants if move committed",
                    data={"request": body, **snapshot_data},
                )
            )
            raise
        if resp.status == 409:
            raise OpsRefusal(f"assign refused (HTTP 409): {resp.text()[:400]}")
        if resp.status != 200:
            ctx.setdefault("_actions", []).append(
                ActionRecord(
                    f"POST {path}",
                    False,
                    f"HTTP {resp.status} received; assignment may have committed before stamp error, inspect server state and restore saved_grants if committed",
                    data={"request": body, "http_status": resp.status, **snapshot_data},
                )
            )
            raise OpsFailure(f"POST {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        try:
            payload = resp.json()
            if not isinstance(payload, dict):
                raise OpsFailure(
                    f"POST {path} returned unexpected JSON {type(payload).__name__}; expected JSON object"
                )
        except OpsFailure:
            ctx.setdefault("_actions", []).append(
                ActionRecord(
                    f"POST {path}",
                    True,
                    "HTTP 200 received with unexpected response body; inspect server state and restore saved_grants if move committed",
                    data={"request": body, **snapshot_data},
                )
            )
            raise
        ctx["response"] = payload
        scope_note = (
            "ownership only; per-grant path limits verified via PostgreSQL"
            if ctx.get("previous_owner_source") == "pg"
            else "ownership only; retained per-grant path limits are unchanged and omitted by admin API"
        )
        return [
            ActionRecord(
                f"POST {path}",
                True,
                f"assigned to {args.tenant} ({scope_note})",
                data={"response": payload, **snapshot_data},
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        status = client.get_status()
        resp = ctx.get("response")
        if not isinstance(resp, dict):
            return [
                CheckResult("response_is_object", False, f"unexpected response type={type(resp).__name__}"),
                CheckResult(
                    "stamp_still_level",
                    not status.get("catalogue_rolled_back"),
                    f"catalogue_rolled_back={status.get('catalogue_rolled_back')}",
                ),
            ]
        return [
            CheckResult("tenant_matched", resp.get("tenant") == args.tenant, f"tenant={resp.get('tenant')}"),
            CheckResult(
                "stamp_still_level",
                not status.get("catalogue_rolled_back"),
                f"catalogue_rolled_back={status.get('catalogue_rolled_back')}",
            ),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        source = ctx.get("previous_owner_source", "unknown")
        verified_b: dict[str, str] | None = ctx.get("verified_bucket_owners")
        verified_k: dict[str, str] | None = ctx.get("verified_key_owners")
        saved = ctx.get("saved_grants", [])
        internal = ctx.get("saved_internal_grants", [])
        pg_extra = ""
        if args.pg_env:
            pg_extra = f" --pg-env {_sh_arg(args.pg_env)}"
            if args.psql_bin != "psql":
                pg_extra += f" --psql-bin {_sh_arg(args.psql_bin)}"

        def _fmt_grant_rec(g: dict) -> str:
            base = f"{g['key_id']}:{g['bucket']}={g['perm']}"
            if g.get("prefix"):
                return f"{base} (prefix={g['prefix']})"
            return f"{base} ({g.get('path_limit_status', 'unknown')})"

        if source == "unknown" or verified_b is None or verified_k is None:
            cmd = (
                "Cannot generate an exact inverse: previous owner is unknown (the admin API omits bucket owners and key principals). "
                "Pass --previous-owner <owner> or --pg-env <0600-pg-env> before moving, or verify each target's original owner "
                "from independent records before running the inverse move."
            )
            notes_parts: list[str] = []
            if saved:
                notes_parts.append(
                    f"Recorded grant(s) ({len(saved)}); GET /_admin/keys omits per-grant path limits, so verify limits before restoring: "
                    + ", ".join(_fmt_grant_rec(g) for g in saved)
                    + "."
                )
            else:
                notes_parts.append("No non-internal grants were recorded on the moved targets.")
            if internal:
                int_sum = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in internal)
                notes_parts.append(f"Internal AIVL grant(s) are not restorable via grant-key: {int_sum}.")
            return RollbackPlan(command=cmd, notes=" ".join(notes_parts), automated=False)

        by_prior: dict[str, tuple[list[str], list[str]]] = {}
        for b, prior in verified_b.items():
            if prior == args.tenant:
                continue
            by_prior.setdefault(prior, ([], []))[0].append(b)
        for k, prior in verified_k.items():
            if prior == args.tenant:
                continue
            by_prior.setdefault(prior, ([], []))[1].append(k)

        lines: list[str] = []
        for prior in sorted(by_prior):
            p_bkts, p_keys = by_prior[prior]
            b_flags = " ".join(f"--bucket {_sh_arg(b)}" for b in p_bkts)
            k_flags = " ".join(f"--key {_sh_arg(k)}" for k in p_keys)
            cmd_parts = [
                f"python3 ops/ops_access.py assign-tenant --base-url {_sh_arg(args.base_url)}",
                f"--token-file {_sh_arg(args.token_file)}",
                f"--tenant {_sh_arg(prior)}",
                f"--previous-owner {_sh_arg(args.tenant)}",
            ]
            if pg_extra:
                cmd_parts.append(pg_extra.strip())
            if b_flags:
                cmd_parts.append(b_flags)
            if k_flags:
                cmd_parts.append(k_flags)
            lines.append(" ".join(cmd_parts))
        if not lines:
            lines.append("No owner-move inverse needed: verified prior owner already matched target tenant.")

        dropped = [g for g in saved if g.get("dropped_by_move", True)]
        comoved = [g for g in saved if not g.get("dropped_by_move", True)]
        exact_grants = [g for g in dropped if g.get("path_limit_status") == "verified_none"]
        unverified_grants = [g for g in dropped if g.get("path_limit_status") != "verified_none"]
        for g in exact_grants:
            lines.append(
                f"python3 ops/ops_access.py grant-key --base-url {_sh_arg(args.base_url)} "
                f"--token-file {_sh_arg(args.token_file)}{pg_extra} --key-id {_sh_arg(g['key_id'])} --bucket {_sh_arg(g['bucket'])} --perm {_sh_arg(g['perm'])}"
            )

        notes_parts = []
        if exact_grants:
            summary = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in exact_grants)
            notes_parts.append(f"Then restore {len(exact_grants)} verified grant(s) via ops_access.py grant-key: {summary}.")
        if unverified_grants:
            u_summary = ", ".join(_fmt_grant_rec(g) for g in unverified_grants)
            notes_parts.append(
                f"Refusing exact grant-key commands for {len(unverified_grants)} dropped grant(s) because per-grant path limits "
                f"are unknown or restricted (GET/POST /_admin/keys omits prefix): {u_summary}. "
                "Verify limits via --pg-env or restore through the management API."
            )
        if not exact_grants and not unverified_grants:
            notes_parts.append("Then restore 0 dropped grant(s) via ops_access.py grant-key.")
        if comoved:
            c_summary = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in comoved)
            notes_parts.append(f"Co-moved grant(s) retained by the move: {c_summary}.")
        if internal:
            int_sum = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in internal)
            notes_parts.append(f"Internal AIVL grant(s) are not restorable via grant-key: {int_sum}.")
        return RollbackPlan(command="\n".join(lines), notes=" ".join(notes_parts), automated=False)

    code, report = run_procedure(
        "ops_access.py assign-tenant",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking access key, grant, and tenant assignment CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--base-url", required=True)
        sp.add_argument("--token-file", required=True)
        sp.add_argument("--dry-run", action="store_true")
        sp.add_argument("--retry-delay-s", type=float, default=1.0)

    sp = sub.add_parser("mint-key", help="Mint an S3 access key or WebDAV app password.")
    add_common(sp)
    sp.add_argument("--bucket", action="append", required=True)
    sp.add_argument("--perm", choices=("ro", "rw"), required=True)
    sp.add_argument("--kind", choices=("s3", "app_password"), default="s3")
    sp.add_argument("--out-file", help="Write minted credentials to a new 0600 file (refuses existing files unless --overwrite is set).")
    sp.add_argument("--overwrite", action="store_true", help="Overwrite an existing --out-file instead of refusing.")
    sp.set_defaults(func=cmd_mint_key)

    sp = sub.add_parser("revoke-key", help="Permanently revoke an access key (writes m/rk/<id>).")
    add_common(sp)
    sp.add_argument("--key-id", required=True)
    sp.add_argument("--confirm-permanent", action="store_true")
    sp.add_argument("--owner", help="Optional known key principal (admin or t_<16 hex>) for exact replacement route.")
    sp.add_argument("--pg-env", help="Optional 0600 PostgreSQL env file to read access_keys.principal.")
    sp.add_argument("--psql-bin", default="psql")
    sp.set_defaults(func=cmd_revoke_key)

    sp = sub.add_parser("grant-key", help="Grant or widen a key's permission on a same-owner bucket.")
    add_common(sp)
    sp.add_argument("--key-id", required=True)
    sp.add_argument("--bucket", required=True)
    sp.add_argument("--perm", choices=("ro", "rw"), required=True)
    sp.add_argument("--owner", help="Optional known key principal (admin or t_<16 hex>) for exact replacement route.")
    sp.add_argument("--pg-env", help="Optional 0600 PostgreSQL env file to read access_keys.principal.")
    sp.add_argument("--psql-bin", default="psql")
    sp.set_defaults(func=cmd_grant_key)

    sp = sub.add_parser("assign-tenant", help="Move 1-32 buckets and/or keys to an active tenant or admin.")
    add_common(sp)
    sp.add_argument("--tenant", required=True)
    sp.add_argument("--previous-owner", default=None, help="Known prior owner (admin or t_<16 hex>) for exact owner-move inverse.")
    sp.add_argument("--pg-env", help="Optional 0600 PostgreSQL env file to verify target owners and per-grant path limits.")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--bucket", action="append")
    sp.add_argument("--key", action="append")
    sp.add_argument("--drop-other-grants", action="store_true")
    sp.set_defaults(func=cmd_assign_tenant)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
