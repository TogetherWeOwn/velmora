#!/usr/bin/env python3
"""Self-checking access key, bucket grant, and tenant assignment commands."""

from __future__ import annotations

import argparse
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
    RollbackPlan,
    emit_report,
    read_secret_file,
    run_procedure,
    write_private_file,
)

TENANT_RE = re.compile(r"^(?:admin|t_[0-9a-f]{16})$")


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
    client = _client(args)
    buckets = list(dict.fromkeys(args.bucket))

    def pre_check(ctx: dict) -> list[CheckResult]:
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
            parent_ok = out_p.parent.is_dir() and not out_p.is_dir()
            checks.append(
                CheckResult(
                    "out_file_path_ready",
                    parent_ok,
                    f"parent_dir={out_p.parent}" if parent_ok else f"parent directory missing or path is a dir: {out_p}",
                )
            )
        status = client.get_status()
        checks.extend(_check_mutable(status))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        body = {"buckets": buckets, "perm": args.perm, "kind": args.kind}
        if dry_run:
            return [ActionRecord("POST /_admin/keys", False, "planned key mint", data=body)]
        resp = client.request("POST", "/_admin/keys", json_body=body)
        if resp.status not in (200, 201):
            raise OpsFailure(f"POST /_admin/keys returned HTTP {resp.status}: {resp.text()[:240]}")
        payload = resp.json()
        if not isinstance(payload, dict) or not payload.get("access_key_id"):
            raise OpsFailure("POST /_admin/keys response missing access_key_id")
        ctx["minted_id"] = payload["access_key_id"]
        if args.out_file and payload.get("secret"):
            write_private_file(
                args.out_file,
                f"ACCESS_KEY_ID={payload['access_key_id']}\nSECRET_ACCESS_KEY={payload['secret']}\n",
            )
        safe_data = {
            "access_key_id": payload["access_key_id"],
            "perm": payload.get("perm", args.perm),
            "kind": payload.get("kind", args.kind),
            "secret_written_to": args.out_file or "omitted_from_stdout",
        }
        return [ActionRecord("POST /_admin/keys", True, f"minted {payload['access_key_id']}", data=safe_data)]

    def post_check(ctx: dict) -> list[CheckResult]:
        akid = ctx["minted_id"]
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == akid), None)
        grants_ok = bool(found) and {g["bucket"] for g in found.get("grants", [])} >= set(buckets)
        return [
            CheckResult("key_listed", found is not None, f"access_key_id={akid}"),
            CheckResult("grants_present", grants_ok, f"expected={sorted(buckets)}"),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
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
    client = _client(args)

    def pre_check(ctx: dict) -> list[CheckResult]:
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        ctx["key_before"] = found
        checks = [
            CheckResult(
                "key_exists",
                found is not None,
                f"key {args.key_id} present" if found else f"key {args.key_id} not found",
                data=found,
            )
        ]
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
        path = f"/_admin/keys/{urllib.parse.quote(args.key_id, safe='')}"
        if dry_run:
            return [ActionRecord(f"DELETE {path}", False, "planned permanent key revocation")]
        resp = client.request("DELETE", path, retry_statuses=(500,))
        if resp.status not in (204, 404):
            raise OpsFailure(f"DELETE {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        return [ActionRecord(f"DELETE {path}", True, f"HTTP {resp.status}")]

    def post_check(ctx: dict) -> list[CheckResult]:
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
        if grants:
            b_flags = " ".join(f"--bucket {g['bucket']}" for g in grants)
            rw_buckets = [g["bucket"] for g in grants if g.get("perm") == "rw"]
            ro_buckets = [g["bucket"] for g in grants if g.get("perm") != "rw"]
            # Mint mixed grants at ro first so no ro bucket is widened, then grant rw per bucket.
            if rw_buckets and ro_buckets:
                lines = [
                    f"python3 ops/ops_access.py mint-key --base-url {args.base_url} "
                    f"--token-file {args.token_file} {b_flags} --perm ro --kind {kind} --out-file <0600-creds-file>"
                ]
                for b in rw_buckets:
                    lines.append(
                        f"python3 ops/ops_access.py grant-key --base-url {args.base_url} "
                        f"--token-file {args.token_file} --key-id <new-key-id> --bucket {b} --perm rw"
                    )
                cmd = "\n".join(lines)
            else:
                perm = "rw" if rw_buckets else "ro"
                cmd = (
                    f"python3 ops/ops_access.py mint-key --base-url {args.base_url} "
                    f"--token-file {args.token_file} {b_flags} --perm {perm} --kind {kind} --out-file <0600-creds-file>"
                )
        else:
            cmd = (
                f"python3 ops/ops_access.py mint-key --base-url {args.base_url} "
                f"--token-file {args.token_file} --bucket <bucket> --perm ro --out-file <0600-creds-file>"
            )
        return RollbackPlan(
            command=cmd,
            notes="Revocation is irreversible (m/rk/<id> stays in SAFETY); mint a replacement key to restore access.",
            automated=False,
        )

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
    client = _client(args)

    def pre_check(ctx: dict) -> list[CheckResult]:
        checks = [
            CheckResult("perm_valid", args.perm in ("ro", "rw"), f"perm={args.perm}"),
            CheckResult("not_internal_key", not args.key_id.startswith("AIVL"), f"key_id={args.key_id}"),
        ]
        checks.extend(_check_mutable(client.get_status()))
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        ctx["key_before"] = found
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
        path = f"/_admin/keys/{urllib.parse.quote(args.key_id, safe='')}/grants"
        body = {"bucket": args.bucket, "perm": args.perm}
        if dry_run:
            return [ActionRecord(f"POST {path}", False, "planned bucket grant", data=body)]
        resp = client.request("POST", path, json_body=body)
        if resp.status == 409:
            raise OpsRefusal(f"server refused grant (HTTP 409): {resp.text()[:240]}")
        if resp.status != 200:
            raise OpsFailure(f"POST {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        return [ActionRecord(f"POST {path}", True, f"granted {args.perm} on {args.bucket}", data=resp.json())]

    def post_check(ctx: dict) -> list[CheckResult]:
        keys = client.list_all_keys()
        found = next((k for k in keys if k.get("access_key_id") == args.key_id), None)
        grant = next((g for g in (found or {}).get("grants", []) if g.get("bucket") == args.bucket), None)
        ok = grant is not None and grant.get("perm") == args.perm
        return [CheckResult("grant_verified", ok, f"observed={grant}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command=(
                f"python3 ops/ops_access.py revoke-key --base-url {args.base_url} "
                f"--token-file {args.token_file} --key-id {args.key_id}"
            ),
            notes="Single-grant DELETE is 405 and rw->ro narrowing is 409; revoke and re-mint with prior grants.",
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
    client = _client(args)
    buckets = list(dict.fromkeys(args.bucket or []))
    keys_arg = list(dict.fromkeys(args.key or []))

    def pre_check(ctx: dict) -> list[CheckResult]:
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
        # Snapshot every key's grants on moved buckets and moved keys for rollback.
        bucket_set = set(buckets)
        saved_grants: list[dict] = []
        for k in all_keys:
            kid = k["access_key_id"]
            for g in k.get("grants", []):
                if kid in keys_arg or g["bucket"] in bucket_set:
                    saved_grants.append({"key_id": kid, "bucket": g["bucket"], "perm": g["perm"]})
        ctx["saved_grants"] = saved_grants
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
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
                    data={"request": body, "saved_grants": ctx.get("saved_grants", [])},
                )
            ]
        resp = client.request("POST", path, json_body=body, retry_statuses=(500, 503))
        if resp.status == 409:
            raise OpsRefusal(f"assign refused (HTTP 409): {resp.text()[:400]}")
        if resp.status != 200:
            raise OpsFailure(f"POST {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        payload = resp.json()
        ctx["response"] = payload
        return [
            ActionRecord(
                f"POST {path}",
                True,
                f"assigned to {args.tenant}",
                data={"response": payload, "saved_grants": ctx.get("saved_grants", [])},
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        resp = ctx.get("response") or {}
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
    sp.add_argument("--out-file", help="Write minted credentials to a 0600 file.")
    sp.set_defaults(func=cmd_mint_key)

    sp = sub.add_parser("revoke-key", help="Permanently revoke an access key (writes m/rk/<id>).")
    add_common(sp)
    sp.add_argument("--key-id", required=True)
    sp.add_argument("--confirm-permanent", action="store_true")
    sp.set_defaults(func=cmd_revoke_key)

    sp = sub.add_parser("grant-key", help="Grant or widen a key's permission on a same-owner bucket.")
    add_common(sp)
    sp.add_argument("--key-id", required=True)
    sp.add_argument("--bucket", required=True)
    sp.add_argument("--perm", choices=("ro", "rw"), required=True)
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
