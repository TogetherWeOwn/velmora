#!/usr/bin/env python3
"""Self-checking storage, GC, orphan, versioning, pack-plans, quota, and client config CLI."""

from __future__ import annotations

import argparse
import configparser
from pathlib import Path
import shlex
import sys
import time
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
    check_admin_status,
    emit_report,
    json_object,
    read_json_file,
    read_secret_file,
    read_text_file,
    require_bool,
    require_list,
    require_nonneg_int,
    run_procedure,
    split_lf,
    sql_literal,
)

GRACE_31D_MS = 31 * 24 * 60 * 60 * 1000
MIN_INFLIGHT_16MIB = 43_658_464
MIN_FANOUT = 1 << 20
MAX_FANOUT = 2 << 30
MAX_TENANT_BUCKETS = 100


def _parse_record_extents(path: str | Path) -> set[str]:
    """Parse --mark-kept-from-records strictly as [extent_id, ...] or {'extents': [...]}."""
    raw = read_json_file(path, label="records file")
    if isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and set(raw.keys()) == {"extents"} and isinstance(raw["extents"], list):
        items = raw["extents"]
    else:
        raise OpsRefusal(
            "records file must be a JSON array of extent ID strings or {\"extents\": [...]}; refusing unrecognized shape"
        )
    out: set[str] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, str) or not item.strip():
            raise OpsRefusal(
                f"records file entry {idx} must be a non-empty extent ID string, got {type(item).__name__}"
            )
        out.add(item.strip())
    return out


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=getattr(args, "retry_delay_s", 0.5))


def cmd_gc_preflight(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        ctx["client"] = client
        ctx["psql"] = psql
        now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)
        checks = [
            CheckResult(
                "bucket_versioning_off",
                args.bucket_versioning == "off",
                f"BUCKET_VERSIONING={args.bucket_versioning}"
                if args.bucket_versioning is not None
                else "BUCKET_VERSIONING unknown (pass --bucket-versioning off|on)",
            )
        ]
        skipped_checks: list[str] = []
        if args.last_undone_restore_ms is not None:
            age = now_ms - args.last_undone_restore_ms
            checks.append(
                CheckResult("undone_restore_31d_elapsed", age >= GRACE_31D_MS, f"age_ms={age} need>={GRACE_31D_MS}")
            )
        else:
            skipped_checks.append("undone_restore_31d_elapsed")
        if psql is not None:
            bv = psql.query_tsv("SELECT count(*) FROM bucket_versioning;")
            if not bv or not bv[0] or not bv[0][0].isdigit():
                raise OpsFailure(f"SELECT count(*) FROM bucket_versioning returned malformed result: {bv!r}")
            bv_count = int(bv[0][0])
            checks.append(CheckResult("no_bucket_versioning_rows", bv_count == 0, f"rows={bv_count}"))
            rs = psql.query_tsv("SELECT state, COALESCE(finished_at, 0) FROM restore_state WHERE id = 1;")
            if rs:
                if len(rs[0]) < 2 or not rs[0][1].isdigit():
                    raise OpsFailure(f"restore_state query returned malformed result: {rs!r}")
                st, fin = rs[0][0], int(rs[0][1])
                ok_rs = st != "replaying" and (fin == 0 or (now_ms - fin) >= GRACE_31D_MS)
                checks.append(CheckResult("restore_31d_elapsed", ok_rs, f"state={st} finished_at={fin}"))
        else:
            skipped_checks.extend(["no_bucket_versioning_rows", "restore_31d_elapsed"])
            checks.append(
                CheckResult(
                    "pg_checks_skipped",
                    True,
                    "skipped no_bucket_versioning_rows, restore_31d_elapsed (--pg-env omitted)",
                )
            )
        ctx["skipped_checks"] = skipped_checks
        pages = 0
        scanned = 0
        candidates = 0
        held = 0
        after: str | None = None
        seen: set[str] = set()
        while True:
            path = "/_admin/gc-dry-run" + (f"?after={urllib.parse.quote(after, safe='')}" if after else "")
            resp = client.request("GET", path)
            if resp.status == 409:
                checks.append(CheckResult("gc_dry_run_unblocked", False, f"HTTP 409 blocked: {resp.text()[:240]}"))
                return checks
            if resp.status != 200:
                raise OpsFailure(f"GET {path} returned HTTP {resp.status}: {resp.text()[:240]}")
            data = json_object(resp.json(), label=f"GET {path}")
            if data.get("blocked") is not None:
                checks.append(CheckResult("gc_dry_run_unblocked", False, f"blocked={data['blocked']!r}"))
                return checks
            pages += 1
            scanned += require_nonneg_int(data, "scanned", label=f"GET {path}")
            candidates += len(require_list(data, "candidates", label=f"GET {path}"))
            held += len(require_list(data, "held", label=f"GET {path}"))
            nxt = data.get("next")
            if nxt is not None and not isinstance(nxt, str):
                raise OpsFailure(f"GET {path} field 'next' must be a string or null")
            if not nxt:
                break
            if nxt in seen:
                raise OpsFailure("gc-dry-run cursor repeated")
            seen.add(nxt)
            after = nxt
        ctx["summary"] = {
            "pages": pages,
            "scanned": scanned,
            "candidates": candidates,
            "held": held,
            "skipped_checks": skipped_checks,
        }
        checks.append(CheckResult("gc_dry_run_unblocked", True, f"pages={pages} scanned={scanned} candidates={candidates} held={held}", data=ctx["summary"]))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("GET /_admin/gc-dry-run", False, "read-only GC preflight complete", data=ctx.get("summary"))]

    def post_check(ctx: dict) -> list[CheckResult]:
        skipped = ctx.get("skipped_checks") or []
        if ctx.get("psql") is None:
            detail = f"incomplete (not verified against PostgreSQL); skipped: {', '.join(skipped)}"
        elif skipped:
            detail = f"PostgreSQL and gc-dry-run passed; skipped: {', '.join(skipped)}"
        else:
            detail = "ready for GC_MODE=full deploy"
        return [CheckResult("gc_preflight_complete", "summary" in ctx, detail)]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set GC_MODE=\"off\" in workers/s3-bridge/wrangler.toml and deploy.",
            notes="Keep GC_MODE=off across any restore and for 31 days afterward.",
        )

    code, report = run_procedure(
        "ops_storage.py gc-preflight",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_orphan_check(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)
        marked = psql.query_json_rows(
            "SELECT b.name AS bucket, f.key, f.floor_id FROM key_floors f "
            "JOIN buckets b ON b.id = f.bucket_id WHERE f.unpublished <> 0"
        )
        cursors = psql.query_tsv(
            "SELECT k, v FROM scan_cursors WHERE k = 'orphans' OR k LIKE 'orphans:bucket:%';"
        )
        rs = psql.query_tsv("SELECT state, COALESCE(finished_at, 0) FROM restore_state WHERE id = 1;")
        restore_ok = True
        rs_detail = "no restore_state row"
        if rs:
            if len(rs[0]) < 2 or not rs[0][1].isdigit():
                raise OpsFailure(f"restore_state query returned malformed result: {rs!r}")
            st, fin = rs[0][0], int(rs[0][1])
            restore_ok = st != "replaying" and (fin == 0 or (now_ms - fin) >= GRACE_31D_MS)
            rs_detail = f"state={st} finished_at={fin}"
        marked_list: list[dict[str, str]] = []
        for r in marked:
            if not isinstance(r, dict) or any(r.get(k) is None for k in ("bucket", "key", "floor_id")):
                raise OpsFailure(f"malformed key_floors row returned by PostgreSQL: {r!r}")
            marked_list.append({"bucket": str(r["bucket"]), "key": str(r["key"]), "floor_id": str(r["floor_id"])})
        ctx["marked"] = marked_list
        ctx["cursors"] = {r[0]: r[1] for r in cursors if len(r) >= 2}
        return [
            CheckResult("no_unpublished_key_floors", len(ctx["marked"]) == 0, f"marked_keys={len(ctx['marked'])}"),
            CheckResult("restore_grace_31d_satisfied", restore_ok, rs_detail),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("inspect orphan GC state", False, "read-only check", data={"marked": ctx.get("marked"), "cursors": ctx.get("cursors")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("orphan_state_inspected", True, f"cursors={len(ctx.get('cursors', {}))}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set GC_ORPHANS=\"off\" in workers/s3-bridge/wrangler.toml and deploy before any restore.",
            notes="Keep GC_ORPHANS=off for 31 days after any restore, including undone restores.",
        )

    code, report = run_procedure(
        "ops_storage.py orphan-check",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_abort_stale_uploads(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["client"] = client
        ctx["psql"] = psql
        status = client.get_status()
        rows = psql.query_tsv("SELECT id FROM uploads WHERE state = 'open';")
        ctx["upload_ids"] = [r[0] for r in rows if r and r[0]]
        return [
            *check_admin_status(status, maintenance="restore", gc_mode="off"),
            CheckResult(
                "gc_orphans_off",
                args.gc_orphans == "off",
                f"GC_ORPHANS={args.gc_orphans}"
                if args.gc_orphans is not None
                else "GC_ORPHANS unknown (pass --gc-orphans off|on)",
            ),
            CheckResult("open_uploads_listed", True, f"open_uploads={len(ctx['upload_ids'])}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)
        shred_ms = now_ms + 86_400_000
        ids: list[str] = ctx["upload_ids"]
        if dry_run:
            return [ActionRecord("abort open uploads", False, f"would abort {len(ids)} open upload(s)", data={"upload_ids": ids})]
        psql: PsqlRunner = ctx["psql"]
        actions: list[ActionRecord] = ctx.setdefault("_actions", [])
        for uid in ids:
            lit = sql_literal(uid)
            sql = (
                "BEGIN; "
                "INSERT INTO gc(extent_id, action, due_at) "
                "SELECT p.extent_id, a.action, a.due_at FROM ("
                f"SELECT extent_id FROM upload_parts WHERE upload_id = {lit} "
                f"UNION ALL SELECT extent_id FROM upload_part_extents WHERE upload_id = {lit}"
                ") p JOIN extents e ON e.id = p.extent_id "
                f"CROSS JOIN (SELECT 'delete_safety' AS action, {now_ms} AS due_at "
                f"UNION ALL SELECT 'shred_key', {shred_ms}) a "
                "WHERE e.state = 'staged' "
                f"AND EXISTS (SELECT 1 FROM uploads WHERE id = {lit} AND state = 'open'); "
                f"DELETE FROM upload_part_extents WHERE upload_id = {lit} "
                f"AND EXISTS (SELECT 1 FROM uploads WHERE id = {lit} AND state = 'open'); "
                f"UPDATE uploads SET state = 'aborted', revision = revision + 1 WHERE id = {lit} AND state = 'open'; "
                "COMMIT;"
            )
            psql.execute(sql)
            actions.append(ActionRecord(f"abort upload {uid}", True, "committed"))
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        psql: PsqlRunner = ctx["psql"]
        rows = psql.query_tsv("SELECT id FROM uploads WHERE state = 'open';")
        remaining = [r[0] for r in rows if r and r[0]]
        return [CheckResult("zero_open_uploads", len(remaining) == 0, f"remaining={len(remaining)}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command=f"ops/catalog-replay.sh {args.base_url} <restore_point_ms>",
            notes="Aborted open uploads cannot be resumed; rerun replay and verify held_missing_total == 0.",
        )

    code, report = run_procedure(
        "ops_storage.py abort-stale-uploads",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_pack_plans(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        ctx["psql"] = psql
        status = client.get_status()
        checks = [
            *check_admin_status(status, maintenance="off", replay_unfinished=False),
            CheckResult("limit_valid", 1 <= args.limit <= 500, f"limit={args.limit}"),
        ]
        if psql is not None:
            rows = psql.query_tsv("SELECT COUNT(*) FROM articles;")
            if not rows or not rows[0] or not rows[0][0].isdigit():
                raise OpsFailure(f"SELECT COUNT(*) FROM articles returned malformed result: {rows!r}")
            ctx["articles_before"] = int(rows[0][0])
            checks.append(CheckResult("articles_backlog_counted", True, f"articles={ctx['articles_before']}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [ActionRecord(f"POST /_admin/pack-plans?limit={args.limit}", False, "planned pack-plans loop")]
        client: AdminClient = ctx["client"]
        total_looked = 0
        total_packed = 0
        calls = 0
        ended = False
        partial = ctx.setdefault("_actions", [])
        while calls < args.max_calls:
            resp = client.request("POST", f"/_admin/pack-plans?limit={args.limit}")
            if resp.status == 409:
                raise OpsFailure(f"PACKED_PLANS is off (HTTP 409): {resp.text()[:240]}")
            if resp.status != 200:
                raise OpsFailure(f"POST /_admin/pack-plans returned HTTP {resp.status}: {resp.text()[:240]}")
            body = json_object(resp.json(), label="POST /_admin/pack-plans")
            looked = require_nonneg_int(body, "looked", label="POST /_admin/pack-plans")
            packed = require_nonneg_int(body, "packed", label="POST /_admin/pack-plans")
            step_end = require_bool(body, "end", label="POST /_admin/pack-plans")
            calls += 1
            total_looked += looked
            total_packed += packed
            partial.append(
                ActionRecord(
                    f"POST /_admin/pack-plans (call {calls})",
                    True,
                    f"looked={looked} packed={packed} end={step_end}",
                    data={"call": calls, "looked": looked, "packed": packed, "end": step_end},
                )
            )
            if step_end:
                ended = True
                break
        ctx["pack_summary"] = {"calls": calls, "looked": total_looked, "packed": total_packed, "end": ended}
        return [ActionRecord("POST /_admin/pack-plans", True, f"calls={calls} packed={total_packed} end={ended}", data=ctx["pack_summary"])]

    def post_check(ctx: dict) -> list[CheckResult]:
        summary = ctx.get("pack_summary") or {}
        checks = [CheckResult("reached_end", bool(summary.get("end")), f"end={summary.get('end')}")]
        psql: PsqlRunner | None = ctx.get("psql")
        if psql is not None:
            rows = psql.query_tsv("SELECT COUNT(*) FROM articles;")
            if not rows or not rows[0] or not rows[0][0].isdigit():
                raise OpsFailure(f"SELECT COUNT(*) FROM articles returned malformed result: {rows!r}")
            after = int(rows[0][0])
            checks.append(CheckResult("articles_after_counted", True, f"articles_remaining={after}"))
        return checks

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set PACKED_PLANS=\"off\" to stop packing new extents; never roll back Worker code below packed-plan support.",
            notes="Corrupt packed plans are repaired by ops/catalog-replay.sh, never by deleting extents.plan.",
        )

    code, report = run_procedure(
        "ops_storage.py pack-plans",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_intent_sweep_check(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        ctx["psql"] = psql
        status = client.get_status()
        if "write_intents" not in status or not isinstance(status["write_intents"], dict):
            raise OpsFailure("GET /_admin/status missing object field 'write_intents'")
        wi = status["write_intents"]
        ctx["write_intents"] = wi
        kept = require_nonneg_int(wi, "kept_writes", label="GET /_admin/status write_intents")
        ctx["oldest_kept_at"] = wi.get("oldest_kept_at")
        checks = [
            CheckResult(
                "defer_part_stamps_off",
                args.defer_part_stamps == "off",
                f"DEFER_PART_STAMPS={args.defer_part_stamps}"
                if args.defer_part_stamps is not None
                else "DEFER_PART_STAMPS unknown (pass --defer-part-stamps off|on)",
            ),
            CheckResult(
                "no_unreplayed_kept_writes",
                kept == 0 or args.allow_kept_writes,
                f"kept_writes={kept} oldest_kept_at={ctx['oldest_kept_at']} waiting_writes={wi.get('waiting_writes', 0)}",
                data=wi,
            ),
        ]
        if psql is None:
            checks.append(
                CheckResult(
                    "pg_env_provided",
                    False,
                    "--pg-env is required to verify no deferred write_intents lack generation_id",
                )
            )
        else:
            rows = psql.query_tsv(
                "SELECT extent_id, write_id FROM write_intents WHERE generation_id IS NULL AND state IN ('open', 'abandoned');"
            )
            deferred_extents = sorted({r[0] for r in rows if r and r[0]})
            if args.mark_kept_from_records:
                rec_extents = _parse_record_extents(args.mark_kept_from_records)
                matched = sorted(e for e in deferred_extents if e in rec_extents)
                unmatched = sorted(e for e in deferred_extents if e not in rec_extents)
                ctx["mark_extents"] = matched
                ctx["unmatched_deferred_extents"] = unmatched
                audit_ok = len(unmatched) == 0 or bool(args.complete_records_inventory)
                if not unmatched:
                    detail = f"deferred={len(deferred_extents)} matching_records={len(matched)} unmatched=0"
                elif args.complete_records_inventory:
                    detail = (
                        f"deferred={len(deferred_extents)} matching_records={len(matched)} "
                        f"unmatched_without_record={len(unmatched)} ({unmatched[:10]}); asserted complete inventory"
                    )
                else:
                    detail = (
                        f"deferred={len(deferred_extents)} matching_records={len(matched)} "
                        f"unmatched={len(unmatched)} ({unmatched[:10]}); "
                        "records file does not cover every deferred extent (pass --complete-records-inventory only if scanned completely)"
                    )
                checks.append(
                    CheckResult(
                        "deferred_intents_audited",
                        audit_ok,
                        detail,
                        data={
                            "deferred": deferred_extents,
                            "matched": matched,
                            "unmatched": unmatched,
                            "complete_records_inventory": bool(args.complete_records_inventory),
                        },
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "no_unchecked_deferred_intents",
                        len(deferred_extents) == 0,
                        "zero deferred write_intents"
                        if not deferred_extents
                        else f"found {len(deferred_extents)} deferred write_intents with generation_id IS NULL; pass --mark-kept-from-records before enabling INTENT_SWEEP=on",
                    )
                )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        extents = ctx.get("mark_extents") or []
        if not extents:
            return [ActionRecord("check write_intents", False, "no deferred intents require state='kept' update")]
        if dry_run:
            return [ActionRecord("UPDATE write_intents SET state='kept'", False, f"would mark {len(extents)} row(s)", data={"extents": extents})]
        psql: PsqlRunner = ctx["psql"]
        actions = ctx.setdefault("_actions", [])
        for eid in extents:
            psql.execute(f"UPDATE write_intents SET state = 'kept' WHERE extent_id = {sql_literal(eid)};")
            actions.append(ActionRecord(f"UPDATE write_intents SET state='kept' ({eid})", True, "marked kept", data={"extent_id": eid}))
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        psql: PsqlRunner | None = ctx.get("psql")
        unmatched = ctx.get("unmatched_deferred_extents") or []
        if ctx.get("mark_extents") and psql is not None:
            ids_sql = ", ".join(sql_literal(i) for i in ctx["mark_extents"])
            rows = psql.query_tsv(f"SELECT count(*) FROM write_intents WHERE extent_id IN ({ids_sql}) AND state <> 'kept';")
            if not rows or not rows[0] or not rows[0][0].isdigit():
                raise OpsFailure(f"write_intents count query returned malformed result: {rows!r}")
            rem = int(rows[0][0])
            detail = (
                f"unmarked={rem} marked_kept={len(ctx['mark_extents'])} unmatched_without_record={len(unmatched)}"
                if unmatched
                else f"unmarked={rem}"
            )
            return [CheckResult("deferred_intents_marked_kept", rem == 0, detail)]
        if unmatched:
            return [
                CheckResult(
                    "write_intents_verified",
                    True,
                    f"marked_kept=0 unmatched_without_record={len(unmatched)} ({unmatched[:10]}); complete inventory asserted",
                )
            ]
        return [CheckResult("write_intents_verified", True, "ready for INTENT_SWEEP=on")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        oldest = ctx.get("oldest_kept_at")
        if oldest is not None:
            cmd = f"ops/catalog-replay.sh {args.base_url} {oldest}"
            note = "Replay from <= oldest_kept_at under MAINTENANCE=restore; set INTENT_SWEEP=off to halt sweeping."
        else:
            cmd = "Set INTENT_SWEEP=\"off\" in workers/s3-bridge/wrangler.toml and deploy."
            note = "Rows and slices remain safely stored until a later sweep."
        return RollbackPlan(command=cmd, notes=note)

    code, report = run_procedure(
        "ops_storage.py intent-sweep-check",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_quota_preflight(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["client"] = client
        ctx["psql"] = psql
        _, raw_snap = client.get_json("/_admin/ops-snapshot")
        snap = json_object(raw_snap, label="GET /_admin/ops-snapshot")
        seeded = require_bool(snap, "seeded", label="GET /_admin/ops-snapshot")
        rows = psql.query_tsv(
            "SELECT t.id, t.external_ref, t.created_at_ms, "
            "COUNT(b.id) AS buckets, COALESCE(SUM(ub.live_bytes), 0) AS bytes "
            "FROM tenants t "
            "LEFT JOIN buckets b ON b.owner = t.id "
            "LEFT JOIN usage_buckets ub ON ub.bucket_id = b.id AND ub.kind = 1 "
            "WHERE t.external_ref <> 'ops-canary' "
            "GROUP BY t.id, t.external_ref, t.created_at_ms;"
        )
        over = []
        max_created = 0
        for r in rows:
            if len(r) < 5:
                raise OpsFailure(f"malformed tenant quota row returned by PostgreSQL: {r!r}")
            try:
                tid, _ref, created, b_cnt, used_b = r[0], r[1], int(r[2]), int(r[3]), int(r[4])
            except ValueError as exc:
                raise OpsFailure(f"malformed numeric field in tenant quota row: {r!r}") from exc
            max_created = max(max_created, created)
            if b_cnt > MAX_TENANT_BUCKETS or used_b > args.storage_limit_bytes:
                over.append({"tenant": tid, "buckets": b_cnt, "bytes": used_b, "created_at_ms": created})
        ctx["over"] = over
        ctx["recommended_var"] = "on" if not over else f"from:{max_created + 1}"
        return [
            CheckResult("usage_counters_seeded", seeded, f"seeded={seeded}"),
            CheckResult(
                "existing_tenants_within_limits",
                len(over) == 0 or args.allow_cutoff,
                f"over_limit={len(over)} recommended_TENANT_QUOTAS={ctx['recommended_var']}",
                data={"over_limit": over, "recommended_TENANT_QUOTAS": ctx["recommended_var"]},
            ),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [
            ActionRecord(
                "audit tenant quotas",
                False,
                f"recommended VELMORA_TENANT_QUOTAS={ctx.get('recommended_var')}",
                data={"recommended_TENANT_QUOTAS": ctx.get("recommended_var")},
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("quota_audit_ready", "recommended_var" in ctx, f"value={ctx.get('recommended_var')}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set VELMORA_TENANT_QUOTAS=off in production environment and deploy via deploy-production.yml.",
            notes="Hold customer billing for any interval affected by tenant_usage_flush_failed or metering rollback.",
        )

    code, report = run_procedure(
        "ops_storage.py quota-preflight",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_check_client_config(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        checks: list[CheckResult] = []
        if args.inflight_budget_bytes is not None:
            ok_b = args.inflight_budget_bytes >= MIN_INFLIGHT_16MIB
            checks.append(
                CheckResult(
                    "inflight_budget_fits_cold_rebuild",
                    ok_b,
                    f"INFLIGHT_BUDGET_BYTES={args.inflight_budget_bytes} min={MIN_INFLIGHT_16MIB}",
                )
            )
        if args.get_fanout_bytes is not None:
            ok_f = args.get_fanout_bytes == 0 or (MIN_FANOUT <= args.get_fanout_bytes <= MAX_FANOUT)
            checks.append(
                CheckResult(
                    "get_fanout_bytes_valid",
                    ok_f,
                    f"GET_FANOUT_BYTES={args.get_fanout_bytes} allowed=0 or {MIN_FANOUT}..={MAX_FANOUT}",
                )
            )
        if args.aws_config:
            raw_cfg = read_text_file(args.aws_config, label="aws config")
            cp = configparser.ConfigParser(interpolation=None)
            sec = args.aws_profile
            try:
                cp.read_string(raw_cfg)
                s3_block = cp.get(sec, "s3", fallback="") if cp.has_section(sec) else ""
            except configparser.Error as exc:
                raise OpsRefusal(f"aws config invalid INI: {exc}") from exc
            s3_vals: dict[str, str] = {}
            for lineno, raw_line in enumerate(split_lf(s3_block), 1):
                line = raw_line.strip()
                if not line or line.startswith(("#", ";")):
                    continue
                if "=" not in line:
                    raise OpsRefusal(f"aws config section [{sec}] s3 line {lineno} is not key = value: {line!r}")
                sk, sv = line.split("=", 1)
                s3_vals[sk.strip()] = sv.strip()
            checks.append(CheckResult("aws_profile_present", cp.has_section(sec), f"section={sec}"))
            for k, expected in (
                ("multipart_threshold", "16MB"),
                ("multipart_chunksize", "16MB"),
                ("max_concurrent_requests", "16"),
                ("preferred_transfer_client", "classic"),
            ):
                got = s3_vals.get(k)
                checks.append(CheckResult(f"aws_{k}", got == expected, f"got={got!r} expected={expected!r}"))
        if args.rclone_flags:
            tokens: list[str] = []
            for item in args.rclone_flags:
                try:
                    tokens.extend(shlex.split(item))
                except ValueError as exc:
                    raise OpsRefusal(f"invalid --rclone-flags syntax: {exc}") from exc
            kv_flags: dict[str, str] = {}
            bool_flags: set[str] = set()
            disable_http2: bool | None = None
            disable_http2_raw: str | None = None
            i = 0
            while i < len(tokens):
                tok = tokens[i]
                if tok.startswith("--") and "=" in tok:
                    fk, fv = tok.split("=", 1)
                    kv_flags[fk] = fv
                    if fk == "--s3-disable-http2":
                        disable_http2 = fv.lower() == "true"
                        disable_http2_raw = tok
                elif tok in ("--s3-upload-cutoff", "--s3-chunk-size") and i + 1 < len(tokens):
                    kv_flags[tok] = tokens[i + 1]
                    i += 1
                else:
                    bool_flags.add(tok)
                    if tok == "--s3-disable-http2":
                        disable_http2 = True
                        disable_http2_raw = tok
                i += 1
            for flag, expected in (("--s3-upload-cutoff", "16M"), ("--s3-chunk-size", "16M")):
                got = kv_flags.get(flag)
                checks.append(CheckResult(f"rclone_{flag}", got == expected, f"got={got!r} expected={expected!r}"))
            checks.append(
                CheckResult(
                    "rclone_--s3-disable-http2",
                    disable_http2 is True,
                    f"got={disable_http2_raw!r} expected='--s3-disable-http2' or '--s3-disable-http2=true'",
                )
            )
        if not checks:
            checks.append(CheckResult("inputs_provided", False, "pass --aws-config, --rclone-flags, or budget/fanout args"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("check client and fanout config", False, "read-only config validation")]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("client_config_valid", True, "all profile invariants satisfied")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Revert ~/.aws/config, rclone flags, or set GET_FANOUT_BYTES=\"0\" and deploy.",
            notes="Do not restart rclone rcd while active transfers are running.",
        )

    code, report = run_procedure(
        "ops_storage.py check-client-config",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_feature_switch_check(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        feat = args.feature
        checks = [
            CheckResult(
                "catalog_backend",
                True,
                f"CATALOG_BACKEND={args.catalog_backend}"
                if args.catalog_backend is not None
                else "CATALOG_BACKEND=unspecified",
            )
        ]
        if feat == "BUCKET_CORS":
            checks.append(
                CheckResult(
                    "requires_pg",
                    args.catalog_backend == "pg",
                    f"backend={args.catalog_backend}"
                    if args.catalog_backend is not None
                    else "backend unknown (pass --catalog-backend pg|...)",
                )
            )
            checks.append(CheckResult("migration_0004_applied", "0004" in (args.applied_stage or []), "requires PG stage 0004"))
        elif feat == "BUCKET_VERSIONING":
            checks.append(
                CheckResult(
                    "requires_pg",
                    args.catalog_backend == "pg",
                    f"backend={args.catalog_backend}"
                    if args.catalog_backend is not None
                    else "backend unknown (pass --catalog-backend pg|...)",
                )
            )
            checks.append(
                CheckResult(
                    "gc_mode_not_full",
                    args.gc_mode is not None and args.gc_mode != "full",
                    f"GC_MODE={args.gc_mode}"
                    if args.gc_mode is not None
                    else "GC_MODE unknown (pass --gc-mode off|dry-run|full)",
                )
            )
            stages = set(args.applied_stage or [])
            checks.append(
                CheckResult("migrations_0014_to_0016", {"0014", "0015", "0016"}.issubset(stages), f"stages={sorted(stages)}")
            )
        elif feat == "RELEASE_AT_VERIFY":
            schema_ok = args.catalog_backend == "pg" or "0026" in (args.applied_stage or [])
            checks.append(
                CheckResult(
                    "requires_pg_or_0026",
                    schema_ok,
                    "schema ready" if schema_ok else "pass --catalog-backend pg or --applied-stage 0026",
                )
            )
        elif feat == "DEFER_PART_STAMPS":
            checks.append(
                CheckResult(
                    "gc_mode_off",
                    args.gc_mode == "off",
                    f"GC_MODE={args.gc_mode}"
                    if args.gc_mode is not None
                    else "GC_MODE unknown (pass --gc-mode off|dry-run|full)",
                )
            )
            checks.append(
                CheckResult(
                    "intent_sweep_off",
                    args.intent_sweep == "off",
                    f"INTENT_SWEEP={args.intent_sweep}"
                    if args.intent_sweep is not None
                    else "INTENT_SWEEP unknown (pass --intent-sweep off|on)",
                )
            )
        elif feat == "LARGE_OBJECTS":
            checks.append(
                CheckResult(
                    "record_layout_tenant",
                    args.record_layout == "tenant",
                    f"RECORD_LAYOUT={args.record_layout}"
                    if args.record_layout is not None
                    else "RECORD_LAYOUT unknown (pass --record-layout tenant|flat)",
                )
            )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord(f"preflight {args.feature}", False, "read-only feature switch validation")]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("feature_preflight_ok", True, f"{args.feature} invariants verified")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        notes = {
            "BUCKET_VERSIONING": "Once any bucket_versioning row exists, NEVER roll back Worker below versioning support while writes are open.",
            "DEFER_PART_STAMPS": "Remove DEFER_PART_STAMPS and keep INTENT_SWEEP=off until deferred write_intents are audited.",
            "LARGE_OBJECTS": "Lowering MAX_OBJECT_EXTENTS stops new large writes; never roll back below segmented record reader.",
        }
        return RollbackPlan(
            command=f"Disable {args.feature} in config/environment and redeploy.",
            notes=notes.get(args.feature, "Reverting this switch has no rollback floor."),
        )

    code, report = run_procedure(
        "ops_storage.py feature-switch-check",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking storage, GC, orphan, quota, and switch CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("gc-preflight", help="Paginate /_admin/gc-dry-run and verify 31-day restore/versioning gates.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--bucket-versioning", default=None, help="Explicit BUCKET_VERSIONING setting (must be off).")
    sp.add_argument("--last-undone-restore-ms", type=int)
    sp.add_argument("--now-ms", type=int)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_gc_preflight)

    sp = sub.add_parser("orphan-check", help="Inspect key_floors.unpublished, orphans cursors, and 31-day restore gate.")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--now-ms", type=int)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_orphan_check)

    sp = sub.add_parser("abort-stale-uploads", help="Abort open uploads under maintenance after a >30-day restore.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--gc-orphans", default=None, help="Explicit GC_ORPHANS setting (must be off).")
    sp.add_argument("--now-ms", type=int)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_abort_stale_uploads)

    sp = sub.add_parser("pack-plans", help="Loop POST /_admin/pack-plans until end=true.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--limit", type=int, default=500)
    sp.add_argument("--max-calls", type=int, default=1000)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_pack_plans)

    sp = sub.add_parser("intent-sweep-check", help="Inspect write_intents and audit deferred part intents.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--defer-part-stamps", default=None, help="Explicit DEFER_PART_STAMPS setting (must be off).")
    sp.add_argument("--allow-kept-writes", action="store_true")
    sp.add_argument("--mark-kept-from-records")
    sp.add_argument(
        "--complete-records-inventory",
        action="store_true",
        help="Assert --mark-kept-from-records came from a complete recovery-records scan so unmatched deferred intents have no record.",
    )
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_intent_sweep_check)

    sp = sub.add_parser("quota-preflight", help="Verify seeded counters and audit managed tenants against quota limits.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--storage-limit-bytes", type=int, default=1_099_511_627_776)
    sp.add_argument("--allow-cutoff", action="store_true")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_quota_preflight)

    sp = sub.add_parser("check-client-config", help="Validate aws-cli, rclone, INFLIGHT_BUDGET_BYTES, and GET_FANOUT_BYTES.")
    sp.add_argument("--aws-config")
    sp.add_argument("--aws-profile", default="default")
    sp.add_argument("--rclone-flags", nargs="*")
    sp.add_argument("--inflight-budget-bytes", type=int)
    sp.add_argument("--get-fanout-bytes", type=int)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_check_client_config)

    sp = sub.add_parser("feature-switch-check", help="Check preconditions for BUCKET_CORS, BUCKET_VERSIONING, RELEASE_AT_VERIFY, DEFER_PART_STAMPS, LARGE_OBJECTS.")
    sp.add_argument("--feature", choices=("BUCKET_CORS", "BUCKET_VERSIONING", "RELEASE_AT_VERIFY", "DEFER_PART_STAMPS", "LARGE_OBJECTS"), required=True)
    sp.add_argument("--catalog-backend", default=None, help="Explicit CATALOG_BACKEND setting.")
    sp.add_argument("--gc-mode", default=None, help="Explicit GC_MODE setting.")
    sp.add_argument("--intent-sweep", default=None, help="Explicit INTENT_SWEEP setting.")
    sp.add_argument("--record-layout", default=None, help="Explicit RECORD_LAYOUT setting.")
    sp.add_argument("--applied-stage", action="append")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_feature_switch_check)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
