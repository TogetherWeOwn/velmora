#!/usr/bin/env python3
"""Self-checking access key, bucket grant, and tenant assignment commands."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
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


def _resolve_key_owner(args: argparse.Namespace, key_id: str) -> str | None:
    """Resolve key principal from an authoritative source (--owner or PostgreSQL access_keys)."""
    if getattr(args, "owner", None):
        return str(args.owner)
    pg_env = getattr(args, "pg_env", None)
    if pg_env:
        psql = PsqlRunner(pg_env, psql_bin=getattr(args, "psql_bin", "psql"))
        rows = psql.query_tsv(
            f"SELECT principal FROM access_keys WHERE access_key_id = {sql_literal(key_id)};"
        )
        if rows and rows[0] and rows[0][0]:
            return rows[0][0]
    return None


def _replacement_lines(
    base_url: str,
    token_file: str,
    grants: list[dict],
    kind: str,
    principal: str | None = None,
    key_id: str = "",
) -> tuple[list[str], str]:
    grant_desc = ", ".join(f"{g['bucket']}:{g.get('perm', 'ro')}" for g in grants) or "<bucket>:ro"
    is_app_password = kind == "app_password" or key_id.startswith("APVL")
    is_scoped = key_id.startswith("ASVL")
    # Scoped keys (ASVL) wrap prefix, expiry, and operation limits omitted by GET /_admin/keys.
    if is_scoped:
        if principal == "admin":
            return [
                f"Manual recovery required for admin-owned scoped ASVL key (grants [{grant_desc}]): "
                "POST /_admin/keys mints unscoped keys only and management POST /v1/tenants/<tenant_id>/keys rejects admin and requires tenant-owned buckets. "
                "To recreate with scope, move the bucket to an active tenant, issue a scoped key via management POST /v1/tenants/<tenant_id>/keys "
                "with the original scope (prefixes, expires_at_ms, and operations), then move both back to admin with ops_access.py assign-tenant --tenant admin if needed; "
                "GET /_admin/keys omits scope, so never issue an unscoped replacement."
            ], "scoped_admin"
        if principal:
            return [
                f"Issue scoped replacement via management API POST /v1/tenants/{principal}/keys with grants [{grant_desc}] "
                "and the original scope (prefixes, expires_at_ms, and operations); GET /_admin/keys omits scope, so never issue an unscoped replacement."
            ], "scoped_tenant"
        return [
            f"Manual owner verification required for scoped ASVL key (grants [{grant_desc}]): "
            "if tenant-owned, issue a scoped replacement via management API POST /v1/tenants/<tenant_id>/keys with the original scope "
            "(prefixes, expires_at_ms, and operations); if admin-owned, management routes reject admin and POST /_admin/keys is unscoped only, "
            "so move the bucket to an active tenant to mint the scoped key and move both back to admin if needed; "
            "GET /_admin/keys omits scope, so never issue an unscoped replacement."
        ], "scoped_unknown"
    # Admin mint only accepts admin-owned buckets; tenant-owned keys require tenant-aware replacement.
    if principal and principal != "admin":
        if is_app_password:
            lines = [
                f"python3 ops/ops_access.py mint-key --base-url {base_url} "
                f"--token-file {token_file} --bucket <admin-bucket> --perm ro --kind app_password --out-file <0600-creds-file>",
                f"python3 ops/ops_access.py assign-tenant --base-url {base_url} "
                f"--token-file {token_file} --tenant {principal} --key <new-key-id> --drop-other-grants",
            ]
            for g in grants:
                lines.append(
                    f"python3 ops/ops_access.py grant-key --base-url {base_url} "
                    f"--token-file {token_file} --key-id <new-key-id> --bucket {g['bucket']} --perm {g.get('perm', 'ro')}"
                )
            return lines, "tenant_app_password"
        return [
            f"Issue replacement via management API POST /v1/tenants/{principal}/keys with grants [{grant_desc}] "
            "(if the key was scoped, supply the original scope with prefixes, expires_at_ms, and operations; admin mint-key rejects tenant-owned buckets)."
        ], "tenant"
    owner_kind = "admin" if principal == "admin" else "unknown"
    if not grants:
        return [
            f"python3 ops/ops_access.py mint-key --base-url {base_url} "
            f"--token-file {token_file} --bucket <bucket> --perm ro --kind {kind} --out-file <0600-creds-file>"
        ], owner_kind
    b_flags = " ".join(f"--bucket {g['bucket']}" for g in grants)
    rw_buckets = [g["bucket"] for g in grants if g.get("perm") == "rw"]
    ro_buckets = [g["bucket"] for g in grants if g.get("perm") != "rw"]
    if rw_buckets and ro_buckets:
        lines = [
            f"python3 ops/ops_access.py mint-key --base-url {base_url} "
            f"--token-file {token_file} {b_flags} --perm ro --kind {kind} --out-file <0600-creds-file>"
        ]
        for b in rw_buckets:
            lines.append(
                f"python3 ops/ops_access.py grant-key --base-url {base_url} "
                f"--token-file {token_file} --key-id <new-key-id> --bucket {b} --perm rw"
            )
        return lines, owner_kind
    perm = "rw" if rw_buckets else "ro"
    return [
        f"python3 ops/ops_access.py mint-key --base-url {base_url} "
        f"--token-file {token_file} {b_flags} --perm {perm} --kind {kind} --out-file <0600-creds-file>"
    ], owner_kind


def _unknown_owner_note(grants: list[dict], *, kind: str = "s3", key_id: str = "") -> str:
    grant_desc = ", ".join(f"{g['bucket']}:{g.get('perm', 'ro')}" for g in grants) or "<bucket>:ro"
    if kind == "app_password" or key_id.startswith("APVL"):
        return (
            "Key owner is unknown because GET /_admin/keys omits principal: "
            "for an admin-owned app_password run the ops_access.py mint-key --kind app_password command(s) above; "
            "for a tenant-owned APVL app_password, management key creation accepts only s3 (not app_password), "
            "so mint an app_password on an admin bucket, move it with ops_access.py assign-tenant --tenant <tenant_id> "
            f"--key <new-key-id> --drop-other-grants, then restore [{grant_desc}] via ops_access.py grant-key, "
            "or pass --pg-env or --owner to resolve ownership automatically."
        )
    return (
        "Key owner is unknown because GET /_admin/keys omits principal: "
        "for an admin-owned key run the ops_access.py mint-key command(s) above; "
        "for a tenant-owned S3 key (where admin mint-key fails with 409 CrossOwnerGrantRefused) "
        f"replace via management API POST /v1/tenants/<tenant_id>/keys with grants [{grant_desc}] "
        "(if scoped, such as an ASVL key, include the original scope with prefixes, expires_at_ms, and operations because GET /_admin/keys omits scope), "
        "or pass --pg-env or --owner to resolve ownership automatically."
    )


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=args.retry_delay_s)


def _check_mutable(status: dict) -> list[CheckResult]:
    maint = status.get("maintenance")
    replay = bool(status.get("replay_unfinished"))
    rolled_back = bool(status.get("catalogue_rolled_back"))
    return [
        CheckResult("maintenance_off", maint == "off", f"maintenance={maint}"),
        CheckResult("replay_finished", not replay, f"replay_unfinished={replay}"),
        CheckResult("stamp_level", not rolled_back, f"catalogue_rolled_back={rolled_back}"),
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
                f"python3 ops/ops_access.py revoke-key --base-url {args.base_url} "
                f"--token-file {args.token_file} --key-id {akid}{extra}"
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
        ctx["key_owner"] = _resolve_key_owner(args, args.key_id) if found else None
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
        lines, owner_kind = _replacement_lines(
            args.base_url, args.token_file, grants, kind, principal, key_id=args.key_id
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
        elif owner_kind == "tenant_app_password":
            note = (
                f"Revocation is irreversible (m/rk/<id> stays in SAFETY). Key belonged to tenant {principal} as an APVL app_password; "
                "management POST /v1/tenants/<tenant>/keys only creates s3 keys, so mint on an admin bucket, assign-tenant with --drop-other-grants, and re-grant."
            )
        elif owner_kind == "tenant":
            note = f"Revocation is irreversible (m/rk/<id> stays in SAFETY); key belonged to tenant {principal}, so mint the replacement via the management plane."
        elif owner_kind == "admin":
            note = "Revocation is irreversible (m/rk/<id> stays in SAFETY); key belonged to admin, mint a replacement key to restore access."
        else:
            note = f"Revocation is irreversible (m/rk/<id> stays in SAFETY). {_unknown_owner_note(grants, kind=kind, key_id=args.key_id)}"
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
        ctx["key_owner"] = _resolve_key_owner(args, args.key_id) if found else None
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
        return [
            ActionRecord(
                f"POST {path}",
                True,
                f"granted {args.perm} on {args.bucket}",
                data={"response": resp.json(), "pre_change_grants": (ctx.get("key_before") or {}).get("grants", [])},
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        grant = next((g for g in (found or {}).get("grants", []) if g.get("bucket") == args.bucket), None)
        ok = grant is not None and grant.get("perm") == args.perm
        return [CheckResult("grant_verified", ok, f"observed={grant}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        before = ctx.get("key_before") or {}
        kind = before.get("kind", "s3")
        principal = ctx.get("key_owner")
        pre_grants = before.get("grants") or []
        extra = " --confirm-permanent" if kind == "app_password" else ""
        lines = [
            f"python3 ops/ops_access.py revoke-key --base-url {args.base_url} "
            f"--token-file {args.token_file} --key-id {args.key_id}{extra}"
        ]
        repl_lines, owner_kind = _replacement_lines(
            args.base_url, args.token_file, pre_grants, kind, principal, key_id=args.key_id
        )
        lines.extend(repl_lines)
        base_note = "Single-grant DELETE is 405 and rw->ro narrowing is 409; revoke and re-mint with pre-change grants above."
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
        elif owner_kind == "tenant_app_password":
            note = (
                f"{base_note} Key belonged to tenant {principal} as an APVL app_password; "
                "management key creation accepts only s3, so use the admin mint, assign-tenant, and grant-key steps above."
            )
        elif owner_kind == "unknown":
            note = f"{base_note} {_unknown_owner_note(pre_grants, kind=kind, key_id=args.key_id)}"
        elif owner_kind == "tenant":
            note = f"{base_note} Key belonged to tenant {principal}, so mint the replacement via the management plane."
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
        saved_grants: list[dict] = []
        saved_internal_grants: list[dict] = []
        for k in all_keys:
            kid = k["access_key_id"]
            for g in k.get("grants", []):
                if kid in keys_arg or g["bucket"] in bucket_set:
                    rec = {"key_id": kid, "bucket": g["bucket"], "perm": g["perm"]}
                    if kid.startswith("AIVL"):
                        saved_internal_grants.append(rec)
                    else:
                        saved_grants.append(rec)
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
        if dry_run:
            return [
                ActionRecord(
                    f"POST {path}",
                    False,
                    "planned tenant assignment",
                    data={
                        "request": body,
                        "saved_grants": ctx.get("saved_grants", []),
                        "saved_internal_grants": ctx.get("saved_internal_grants", []),
                    },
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
                    data={
                        "request": body,
                        "saved_grants": ctx.get("saved_grants", []),
                        "saved_internal_grants": ctx.get("saved_internal_grants", []),
                    },
                )
            )
            raise
        if resp.status == 409:
            raise OpsRefusal(f"assign refused (HTTP 409): {resp.text()[:400]}")
        if resp.status != 200:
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
                    data={
                        "request": body,
                        "saved_grants": ctx.get("saved_grants", []),
                        "saved_internal_grants": ctx.get("saved_internal_grants", []),
                    },
                )
            )
            raise
        ctx["response"] = payload
        return [
            ActionRecord(
                f"POST {path}",
                True,
                f"assigned to {args.tenant}",
                data={
                    "response": payload,
                    "saved_grants": ctx.get("saved_grants", []),
                    "saved_internal_grants": ctx.get("saved_internal_grants", []),
                },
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
        b_flags = " ".join(f"--bucket {b}" for b in buckets)
        k_flags = " ".join(f"--key {k}" for k in keys_arg)
        prior = args.previous_owner or "admin"
        lines = [
            (
                f"python3 ops/ops_access.py assign-tenant --base-url {args.base_url} "
                f"--token-file {args.token_file} --tenant {prior} {b_flags} {k_flags}"
            ).strip()
        ]
        saved = ctx.get("saved_grants", [])
        internal = ctx.get("saved_internal_grants", [])
        for g in saved:
            lines.append(
                f"python3 ops/ops_access.py grant-key --base-url {args.base_url} "
                f"--token-file {args.token_file} --key-id {g['key_id']} --bucket {g['bucket']} --perm {g['perm']}"
            )
        if saved:
            summary = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in saved)
            grant_note = f"Then restore {len(saved)} recorded grant(s) via ops_access.py grant-key: {summary}."
        else:
            grant_note = "Then restore 0 recorded grant(s) via ops_access.py grant-key."
        if internal:
            int_sum = ", ".join(f"{g['key_id']}:{g['bucket']}={g['perm']}" for g in internal)
            grant_note += f" Internal AIVL grant(s) are not restorable via grant-key: {int_sum}."
        return RollbackPlan(command="\n".join(lines), notes=grant_note, automated=False)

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
    sp.add_argument("--previous-owner", default="admin")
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
