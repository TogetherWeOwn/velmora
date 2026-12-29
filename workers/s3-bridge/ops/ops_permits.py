#!/usr/bin/env python3
"""Self-checking PermitGate inspection, mode-switch, and stranded-row cleanup CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_lib import (  # noqa: E402
    ActionRecord,
    AdminClient,
    CheckResult,
    OpsFailure,
    PsqlRunner,
    RollbackPlan,
    emit_report,
    read_secret_file,
    run_procedure,
)

# PERMIT_SECS (120) + SKEW_MS (5) from crates/velmora-bridge/src/ports.rs & gate.rs.
MIN_STRANDED_WAIT_SECS = 125


def _query_holders(psql: PsqlRunner) -> list[dict]:
    rows = psql.query_tsv(
        "SELECT provider_id, holder, COUNT(*) FROM provider_permits "
        "WHERE holder IS NOT NULL GROUP BY 1, 2 ORDER BY 1, 2;"
    )
    out = []
    for r in rows:
        if len(r) < 3:
            raise OpsFailure(f"malformed provider_permits row returned by PostgreSQL: {r!r}")
        try:
            cnt = int(r[2])
        except ValueError as exc:
            raise OpsFailure(f"malformed count in provider_permits row: {r!r}") from exc
        out.append({"provider_id": r[0], "holder": r[1], "count": cnt})
    return out


def _gate_holders(holders: list[dict]) -> list[dict]:
    return [h for h in holders if h["holder"].startswith(("do-gate:", "do-gate-idle:"))]


def cmd_status(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        holders = _query_holders(psql)
        gates = _gate_holders(holders)
        ctx["holders"] = holders
        ctx["gate_holders"] = gates
        checks = [
            CheckResult(
                "provider_permits_queried",
                True,
                f"total_groups={len(holders)} gate_groups={len(gates)}",
                data={"holders": holders},
            )
        ]
        if args.base_url and args.token_file:
            client = AdminClient(args.base_url, read_secret_file(args.token_file, label="admin token file"))
            st = client.get_status()
            if "providers" not in st or not isinstance(st["providers"], list):
                raise OpsFailure("GET /_admin/status missing array field 'providers'")
            checks.append(CheckResult("admin_status_readable", True, f"providers={len(st['providers'])}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("inspect permit holders", False, "read-only check", data={"gate_holders": ctx.get("gate_holders")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("permit_status_emitted", True, f"gate_groups={len(ctx.get('gate_holders', []))}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Read-only inspection; no rollback required.")

    code, report = run_procedure(
        "ops_permits.py status",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_switch_mode(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        holders = _query_holders(psql)
        gates = _gate_holders(holders)
        ctx["gate_holders"] = gates
        checks = [
            CheckResult("dedicated_deploy", not args.provider_or_pool_changes, "provider limits and pools must stay unchanged in a mode switch"),
            CheckResult(
                "no_traffic_split",
                args.traffic_split_percent == 100,
                f"traffic_percent={args.traffic_split_percent}"
                if args.traffic_split_percent is not None
                else "traffic_percent unknown (pass --traffic-split-percent <0-100>)",
            ),
            CheckResult(
                "permit_gate_binding_present",
                args.has_permit_gate_binding is True,
                "PERMIT_GATE binding must stay attached during both d1 and do"
                if args.has_permit_gate_binding is not None
                else "PERMIT_GATE binding unknown (pass --has-permit-gate-binding or --no-permit-gate-binding)",
            ),
        ]
        if args.target_mode == "d1" and args.require_drained:
            checks.append(
                CheckResult(
                    "zero_gate_holders",
                    len(gates) == 0,
                    "all do-gate rows handed back" if not gates else f"remaining_gate_holders={len(gates)}",
                    data={"gate_holders": gates},
                )
            )
        if args.changing_sharding:
            checks.append(
                CheckResult(
                    "sharding_change_requires_drained_d1",
                    args.target_mode == "d1" and len(gates) == 0,
                    f"target_mode={args.target_mode} gate_holders={len(gates)}",
                )
            )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [
            ActionRecord(
                f"switch PERMITS -> {args.target_mode}",
                False,
                f"verified preconditions for PERMITS={args.target_mode}",
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        if not args.verify_after:
            return [
                CheckResult(
                    "post_deploy_pending",
                    True,
                    f"preflight passed for PERMITS={args.target_mode}; re-run with --verify-after once deployed",
                )
            ]
        psql: PsqlRunner = ctx["psql"]
        holders = _query_holders(psql)
        gates = _gate_holders(holders)
        if args.target_mode == "do":
            if not holders:
                return [
                    CheckResult(
                        "gate_holders_active",
                        False,
                        "no permit holders found; nothing proven (generate active traffic and re-run --verify-after)",
                    )
                ]
            ok = len(gates) == len(holders)
            return [CheckResult("gate_holders_active", ok, f"gate_groups={len(gates)} total_groups={len(holders)}")]
        return [CheckResult("zero_gate_holders_after_switch", len(gates) == 0, f"remaining_gate_groups={len(gates)}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        other = "d1" if args.target_mode == "do" else "do"
        return RollbackPlan(
            command=f"Set PERMITS=\"{other}\" in workers/s3-bridge/wrangler.toml and deploy (keep PERMIT_GATE binding).",
            notes="Never roll back past the [exports.PermitGate] deploy (Cloudflare code 100402).",
        )

    code, report = run_procedure(
        "ops_permits.py switch-mode",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_clear_stranded(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        gates = _gate_holders(_query_holders(psql))
        ctx["stranded"] = gates
        return [
            CheckResult("zero_do_workers", args.confirm_zero_do_workers, "confirm 0 Workers serve PERMITS=do"),
            CheckResult(
                "wait_125s_elapsed",
                args.elapsed_secs >= MIN_STRANDED_WAIT_SECS,
                f"elapsed_secs={args.elapsed_secs} min={MIN_STRANDED_WAIT_SECS}",
            ),
            CheckResult("stranded_rows_counted", True, f"stranded_groups={len(gates)}", data={"stranded": gates}),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [ActionRecord("clear stranded do-gate rows", False, f"would clear {len(ctx['stranded'])} group(s)", data={"stranded": ctx["stranded"]})]
        psql: PsqlRunner = ctx["psql"]
        psql.execute(
            "UPDATE provider_permits SET holder = NULL, lease_until = 0, pool = NULL "
            "WHERE holder LIKE 'do-gate:%' OR holder LIKE 'do-gate-idle:%';"
        )
        return [ActionRecord("clear stranded do-gate rows", True, "UPDATE provider_permits committed")]

    def post_check(ctx: dict) -> list[CheckResult]:
        psql: PsqlRunner = ctx["psql"]
        rem = _gate_holders(_query_holders(psql))
        return [CheckResult("zero_stranded_rows", len(rem) == 0, f"remaining={len(rem)}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set PERMITS=\"do\" and deploy; PermitGate re-seizes slot rows automatically.",
            notes="No manual SQL rollback is needed.",
        )

    code, report = run_procedure(
        "ops_permits.py clear-stranded",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking PermitGate operations CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("status", help="Inspect provider_permits holders and /_admin/status.")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--base-url")
    sp.add_argument("--token-file")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("switch-mode", help="Verify preconditions for switching PERMITS between d1 and do.")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--target-mode", choices=("d1", "do"), required=True)
    sp.add_argument("--provider-or-pool-changes", action="store_true")
    sp.add_argument("--traffic-split-percent", type=int, default=None, help="Explicit traffic split percentage (must be 100).")
    pg_binding = sp.add_mutually_exclusive_group()
    pg_binding.add_argument("--has-permit-gate-binding", action="store_true", help="Confirm PERMIT_GATE binding stays attached.")
    pg_binding.add_argument("--no-permit-gate-binding", dest="has_permit_gate_binding", action="store_false", help="Report missing PERMIT_GATE binding.")
    sp.set_defaults(has_permit_gate_binding=None)
    sp.add_argument("--require-drained", action="store_true")
    sp.add_argument("--changing-sharding", action="store_true")
    sp.add_argument("--verify-after", action="store_true", help="Verify live provider_permits holders after the mode-switch deploy.")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_switch_mode)

    sp = sub.add_parser("clear-stranded", help="Clear stranded do-gate rows after 125 s with zero PERMITS=do Workers.")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--confirm-zero-do-workers", action="store_true")
    sp.add_argument("--elapsed-secs", type=int, required=True)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_clear_stranded)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
