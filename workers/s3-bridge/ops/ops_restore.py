#!/usr/bin/env python3
"""Self-checking restore, rollback-stamp, replay remediation, and KEK restore commands."""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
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
)

KEK_NAME_RE = re.compile(r"^VELMORA_KEK_([1-9][0-9]*)$")
B64_32_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
CRON_MARGIN_MS = 300_000


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=args.retry_delay_s)


def cmd_check_rollback_stamp(args: argparse.Namespace) -> int:
    client = _client(args)
    psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None

    def pre_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        ctx["status"] = status
        checks = [
            CheckResult(
                "catalogue_id_matches",
                not bool(status.get("catalogue_id_mismatch")),
                f"catalogue_id_mismatch={status.get('catalogue_id_mismatch')}",
            )
        ]
        if psql is not None:
            rs_rows = psql.query_tsv("SELECT state, since_ms FROM restore_state WHERE id = 1;")
            st_rows = psql.query_tsv("SELECT counter FROM rollback_stamp WHERE id = 1;")
            rs_state = rs_rows[0][0] if rs_rows and len(rs_rows[0]) >= 2 else None
            rs_since = int(rs_rows[0][1]) if rs_rows and len(rs_rows[0]) >= 2 and rs_rows[0][1] else None
            counter = int(st_rows[0][0]) if st_rows and st_rows[0][0] else 0
            ctx["restore_state"] = {"state": rs_state, "since_ms": rs_since}
            ctx["counter"] = counter
            ctx["stamp_key"] = f"rs/{args.catalogue_id}/{counter:020d}"
            # Double-restore trap: replaying with since_ms == -1 invalidates bookmark time.
            double_restore = rs_state == "replaying" and rs_since == -1
            ctx["double_restore_detected"] = double_restore
            checks.append(
                CheckResult(
                    "restore_state_inspected",
                    True,
                    f"state={rs_state} since_ms={rs_since} double_restore={double_restore}",
                    data=ctx["restore_state"],
                )
            )
            if rs_state == "replaying" and rs_since is not None and rs_since >= 0:
                ctx["recommended_since_ms"] = rs_since
                ctx["recommended_margin_ms"] = 0
            elif args.stamp_body_ms is not None:
                ctx["recommended_since_ms"] = max(0, args.stamp_body_ms - CRON_MARGIN_MS)
                ctx["recommended_margin_ms"] = 3_600_000
            else:
                ctx["recommended_since_ms"] = 0
                ctx["recommended_margin_ms"] = 0
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        data = {
            "catalogue_rolled_back": ctx["status"].get("catalogue_rolled_back"),
            "replay_unfinished": ctx["status"].get("replay_unfinished"),
            "stamp_key": ctx.get("stamp_key"),
            "double_restore_detected": ctx.get("double_restore_detected", False),
            "recommended_since_ms": ctx.get("recommended_since_ms"),
            "recommended_margin_ms": ctx.get("recommended_margin_ms"),
        }
        return [ActionRecord("inspect rollback stamp", False, "read-only stamp diagnosis", data=data)]

    def post_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        return [
            CheckResult(
                "status_readable",
                isinstance(status, dict),
                f"catalogue_rolled_back={status.get('catalogue_rolled_back')}",
            )
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if ctx.get("status", {}).get("catalogue_id_mismatch"):
            return RollbackPlan(
                command="Restore the original CATALOGUE_ID variable and redeploy.",
                notes="Never change CATALOGUE_ID on an active catalogue.",
            )
        since_ms = ctx.get("recommended_since_ms", 0)
        margin_ms = ctx.get("recommended_margin_ms", 3_600_000)
        return RollbackPlan(
            command=f"ops/catalog-replay.sh {args.base_url} {since_ms} {margin_ms}",
            notes="Forward-only recovery via replay under MAINTENANCE=restore; never edit rollback_stamp directly.",
        )

    code, report = run_procedure(
        "ops_restore.py check-rollback-stamp",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_resolve_other_bucket(args: argparse.Namespace) -> int:
    client = _client(args)

    def pre_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        report_data = json.loads(Path(args.replay_report).read_text(encoding="utf-8"))
        listed = report_data.get("other_bucket") or []
        in_report = any(
            (item == args.bucket) or (isinstance(item, dict) and item.get("bucket") == args.bucket)
            for item in listed
        )
        return [
            CheckResult("maintenance_restore", status.get("maintenance") == "restore", f"maintenance={status.get('maintenance')}"),
            CheckResult("initial_replay_finished", not status.get("replay_unfinished"), f"replay_unfinished={status.get('replay_unfinished')}"),
            CheckResult("bucket_in_other_bucket", in_report, f"bucket={args.bucket} listed={len(listed)}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        path = f"/{urllib.parse.quote(args.bucket, safe='')}"
        if dry_run:
            return [ActionRecord(f"DELETE {path}", False, "planned stale empty bucket deletion under maintenance")]
        resp = client.request("DELETE", path)
        if resp.status == 409:
            raise OpsRefusal(f"DELETE {path} refused (HTTP 409): stale bucket holds data; stop and choose owner manually")
        if resp.status != 204:
            raise OpsFailure(f"DELETE {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        actions = [ActionRecord(f"DELETE {path}", True, "HTTP 204 stale empty bucket removed")]
        if args.replay_after_cmd:
            proc = subprocess.run(args.replay_after_cmd, shell=False, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise OpsFailure(f"follow-up replay exited {proc.returncode}: {proc.stderr.strip()[:240]}")
            ctx["followup_replay"] = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {"raw": proc.stdout.strip()}
            actions.append(ActionRecord("follow-up replay", True, "completed", data=ctx["followup_replay"]))
        return actions

    def post_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        checks = [
            CheckResult("still_in_maintenance", status.get("maintenance") == "restore", f"maintenance={status.get('maintenance')}")
        ]
        if "followup_replay" in ctx:
            total = ctx["followup_replay"].get("other_bucket_total", 0)
            checks.append(CheckResult("other_bucket_cleared", total == 0, f"other_bucket_total={total}"))
        return checks

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command=f"Keep MAINTENANCE=restore and inspect SAFETY records for {args.bucket}.",
            notes="Deleting an empty stale bucket is irreversible; server refuses with 409 if any data is recorded.",
        )

    code, report = run_procedure(
        "ops_restore.py resolve-other-bucket",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_diff_damaged_unpublished(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        cur = json.loads(Path(args.report).read_text(encoding="utf-8"))
        ctx["cur"] = cur
        replay_exit = cur.get("replay_exit", args.replay_exit)
        checks = [
            CheckResult(
                "diagnostics_complete",
                replay_exit != 3,
                "replay exited 3 (retry may hide damage diagnostics); rerun replay cleanly"
                if replay_exit == 3
                else f"replay_exit={replay_exit}",
            ),
            CheckResult("held_missing_zero", cur.get("held_missing_total", 0) == 0, f"held_missing_total={cur.get('held_missing_total', 0)}"),
            CheckResult("damaged_zero", cur.get("damaged_total", 0) == 0, f"damaged_total={cur.get('damaged_total', 0)}"),
        ]
        entries = cur.get("damaged_unpublished") or []
        prior_ids: set[str] = set()
        if args.prior_report:
            prior = json.loads(Path(args.prior_report).read_text(encoding="utf-8"))
            prior_ids = {str(e.get("id")) for e in (prior.get("damaged_unpublished") or [])}
        ack_keys: set[tuple[str, str]] = set()
        if args.ack_log:
            for line in Path(args.ack_log).read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                ack_keys.add((str(obj["bucket"]), str(obj["key"])))
        acked = [e for e in entries if (str(e.get("bucket")), str(e.get("key"))) in ack_keys]
        known = [e for e in entries if str(e.get("id")) in prior_ids and e not in acked]
        new_unacked = [e for e in entries if e not in acked and e not in known]
        ctx["summary"] = {
            "total": len(entries),
            "acknowledged_data_loss": acked,
            "known_unacknowledged": known,
            "new_unacknowledged": new_unacked,
        }
        checks.append(
            CheckResult(
                "no_acknowledged_loss",
                len(acked) == 0,
                f"acknowledged_loss={len(acked)} known_unacked={len(known)} new_unacked={len(new_unacked)}",
                data=ctx["summary"],
            )
        )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("classify damaged_unpublished", False, "read-only classification", data=ctx.get("summary"))]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("classification_emitted", "summary" in ctx, "summary computed")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Re-upload any acknowledged object from its client source or notify the owner.",
            notes="SAFETY recovery records are never deleted.",
        )

    code, report = run_procedure(
        "ops_restore.py diff-damaged-unpublished",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_verify_restore_post(args: argparse.Namespace) -> int:
    client = _client(args)
    psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None

    def pre_check(ctx: dict) -> list[CheckResult]:
        status = client.get_status()
        ctx["status"] = status
        checks = [
            CheckResult("replay_finished", not status.get("replay_unfinished"), f"replay_unfinished={status.get('replay_unfinished')}"),
            CheckResult("stamp_level", not status.get("catalogue_rolled_back"), f"catalogue_rolled_back={status.get('catalogue_rolled_back')}"),
        ]
        if args.revoked_keys_file:
            revoked = [s.strip() for s in Path(args.revoked_keys_file).read_text(encoding="utf-8").splitlines() if s.strip()]
            live = {k["access_key_id"] for k in client.list_all_keys()}
            leaked = sorted(set(revoked) & live)
            checks.append(CheckResult("revoked_keys_absent", not leaked, f"leaked={leaked}" if leaked else f"checked={len(revoked)}"))
        if psql is not None and args.tenants_file:
            refs = [s.strip() for s in Path(args.tenants_file).read_text(encoding="utf-8").splitlines() if s.strip()]
            missing = []
            for ref in refs:
                rows = psql.query_tsv(f"SELECT id FROM tenants WHERE external_ref = {sql_literal(ref)};")
                if not rows:
                    missing.append(ref)
            checks.append(CheckResult("post_restore_tenants_present", not missing, f"missing={len(missing)} checked={len(refs)}"))
        if psql is not None and args.disabled_tokens_file:
            digests = [s.strip() for s in Path(args.disabled_tokens_file).read_text(encoding="utf-8").splitlines() if s.strip()]
            missing_tok = []
            for dig in digests:
                rows = psql.query_tsv(f"SELECT 1 FROM mgmt_tokens_disabled WHERE token_sha256 = {sql_literal(dig)};")
                if not rows:
                    missing_tok.append(dig[:12])
            checks.append(
                CheckResult("disabled_tokens_present", not missing_tok, f"missing={len(missing_tok)} checked={len(digests)}")
            )
        if args.probe_object_path:
            resp = client.request("GET", args.probe_object_path)
            checks.append(CheckResult("recent_object_read", resp.status == 200, f"GET {args.probe_object_path} -> HTTP {resp.status}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("verify restore state", False, "read-only post-restore verification")]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("ready_to_exit_maintenance", True, "all point-reads and status checks passed")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Keep MAINTENANCE=restore and re-run ops/catalog-replay.sh before reopening writes.",
            notes="Never reopen writes while any point-read or revoked-key check fails.",
        )

    code, report = run_procedure(
        "ops_restore.py verify-restore-post",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _validate_kek_escrow(path: Path, active_version: int | None) -> tuple[list[str], dict[str, str]]:
    raw = read_secret_file(path, label="KEK escrow file")
    secrets: dict[str, str] = {}
    versions: list[int] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        s = line.rstrip("\r")
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            raise OpsRefusal(f"line {lineno} is not VELMORA_KEK_<version>=<value>")
        name, val = s.split("=", 1)
        m = KEK_NAME_RE.match(name)
        if not m:
            raise OpsRefusal(f"line {lineno} has invalid KEK name")
        if not B64_32_RE.match(val):
            raise OpsRefusal(f"{name} is not 43-char base64 with '=' pad")
        decoded = base64.b64decode(val, validate=True)
        if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != val:
            raise OpsRefusal(f"{name} is not canonical base64 of 32 bytes")
        if name in secrets:
            raise OpsRefusal(f"duplicate KEK entry {name}")
        secrets[name] = val
        versions.append(int(m.group(1)))
    if not secrets:
        raise OpsRefusal("escrow file names no KEK")
    if active_version is not None:
        missing = [f"VELMORA_KEK_{v}" for v in range(1, active_version + 1) if f"VELMORA_KEK_{v}" not in secrets]
        if missing:
            raise OpsRefusal(f"escrow file missing required versions: {', '.join(missing)}")
    return list(secrets.keys()), secrets


def cmd_restore_kek(args: argparse.Namespace) -> int:
    wrangler_args = args.wrangler_arg or []

    def pre_check(ctx: dict) -> list[CheckResult]:
        names, secrets = _validate_kek_escrow(Path(args.escrow_file), args.active_version)
        ctx["names"] = names
        ctx["secrets"] = secrets
        return [CheckResult("escrow_valid", True, f"validated {len(names)} KEK(s): {', '.join(names)}")]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        names: list[str] = ctx["names"]
        if dry_run:
            return [ActionRecord("wrangler secret put", False, f"would set {', '.join(names)}", data={"names": names})]
        actions: list[ActionRecord] = []
        for name in names:
            proc = subprocess.run(
                [args.wrangler_bin, "secret", "put", name, *wrangler_args],
                input=ctx["secrets"][name],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise OpsFailure(f"wrangler secret put {name} failed (exit {proc.returncode})")
            actions.append(ActionRecord(f"wrangler secret put {name}", True, "set via stdin"))
        ctx.pop("secrets", None)
        return actions

    def post_check(ctx: dict) -> list[CheckResult]:
        proc = subprocess.run(
            [args.wrangler_bin, "secret", "list", "--format", "json", *wrangler_args],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return [CheckResult("secret_list", False, f"wrangler secret list exited {proc.returncode}")]
        listed = {item["name"] for item in json.loads(proc.stdout) if isinstance(item, dict) and "name" in item}
        missing = [n for n in ctx["names"] if n not in listed]
        return [CheckResult("keks_listed", not missing, "all KEKs present" if not missing else f"missing={missing}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command=f"python3 ops/ops_restore.py restore-kek --escrow-file <prior-escrow-0600>",
            notes="Re-apply the prior 0600 escrow file; never delete an active or historical KEK.",
        )

    code, report = run_procedure(
        "ops_restore.py restore-kek",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking restore and KEK operations CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("check-rollback-stamp", help="Inspect rollback_stamp and restore_state before arming.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env", help="0600 PostgreSQL connection env file.")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--catalogue-id", default="main")
    sp.add_argument("--stamp-body-ms", type=int, help="Timestamp ms read from SAFETY rs/<id>/<counter>.")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--retry-delay-s", type=float, default=1.0)
    sp.set_defaults(func=cmd_check_rollback_stamp)

    sp = sub.add_parser("resolve-other-bucket", help="Remove a stale empty recreated bucket under maintenance.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--bucket", required=True)
    sp.add_argument("--replay-report", required=True)
    sp.add_argument("--replay-after-cmd", nargs="+", help="Optional command to rerun replay after DELETE.")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--retry-delay-s", type=float, default=1.0)
    sp.set_defaults(func=cmd_resolve_other_bucket)

    sp = sub.add_parser("diff-damaged-unpublished", help="Classify replay damaged_unpublished entries.")
    sp.add_argument("--report", required=True)
    sp.add_argument("--prior-report")
    sp.add_argument("--ack-log", help="JSONL file with {bucket, key} acknowledged writes.")
    sp.add_argument("--replay-exit", type=int, default=2)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_diff_damaged_unpublished)

    sp = sub.add_parser("verify-restore-post", help="Verify replay completion, point-reads, and revoked keys.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--tenants-file", help="Newline-separated post-restore external_ref values.")
    sp.add_argument("--disabled-tokens-file", help="Newline-separated post-restore token_sha256 values.")
    sp.add_argument("--revoked-keys-file", help="Newline-separated revoked access_key_id values.")
    sp.add_argument("--probe-object-path", help="Optional GET path to verify readback.")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--retry-delay-s", type=float, default=1.0)
    sp.set_defaults(func=cmd_verify_restore_post)

    sp = sub.add_parser("restore-kek", help="Validate and restore VELMORA_KEK_* secrets from a 0600 escrow file.")
    sp.add_argument("--escrow-file", required=True)
    sp.add_argument("--active-version", type=int)
    sp.add_argument("--wrangler-bin", default="wrangler")
    sp.add_argument("--wrangler-arg", action="append")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_restore_kek)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
