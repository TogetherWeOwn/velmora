#!/usr/bin/env python3
"""Self-checking scrub watch, safety hold, durability fence, VL015, and replan repair CLI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import time
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ops_lib import (  # noqa: E402
    ActionRecord,
    AdminClient,
    CheckResult,
    HttpResponse,
    NoAnswer,
    OpsFailure,
    OpsRefusal,
    PsqlRunner,
    RollbackPlan,
    emit_report,
    extract_version_vars,
    json_object,
    read_json_file,
    read_secret_file,
    read_text_file,
    require_list,
    run_procedure,
    split_lf,
    sql_literal,
)

JOB_MAX_AGE_SECS = 16 * 60
REPLAN_ROLLBACK_WAIT_SECS = 15 * 60
MAX_REPLAN_BATCH = 8
MAX_PROOF_ATTEMPTS = 5
# A drill answers after its last read and can wait 40 s for each extent (COLD_WAIT_MS in fetch.rs).
DRILL_SECS_PER_EXTENT = 60.0
MIN_PART_BYTES = 5 * 1024 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_SCRUB_INDEXES = {
    "extents_scrub_pending",
    "extents_scrub_enrolled",
    "extents_scrub_watch",
    "scrub_copies_stat_loss_due",
    "scrub_copies_full_loss_due",
    "scrub_copies_age",
    "scrub_copies_unkeyed",
}


def cmd_watch(args: argparse.Namespace) -> int:
    now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)

    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        state_rows = psql.query_json_rows(
            "SELECT runs, checked, ok, suspect, repaired, unrecoverable, stalled, incidents, "
            "bytes_read, last_run_at, last_unrecoverable_at, last_incident_at, last_incident, "
            "incident_body_by, lease_until FROM scrub_state"
        )
        state = state_rows[0] if state_rows else {}
        backbones_data: dict[str, dict] = {}
        for bb in args.backbone:
            lit = sql_literal(bb)
            due = psql.query_json_rows(
                f"SELECT count(*) FILTER (WHERE stat_at <= {now_ms}) AS stat_overdue, "
                f"count(*) FILTER (WHERE full_at <= {now_ms}) AS full_overdue, "
                "min(LEAST(stat_at, full_at)) AS oldest_due_at, "
                f"count(*) FILTER (WHERE stat_at > {now_ms} AND stat_at <= {now_ms + 86400000}) AS stat_next_day, "
                f"count(*) FILTER (WHERE full_at > {now_ms} AND full_at <= {now_ms + 86400000}) AS full_next_day "
                f"FROM scrub_copies WHERE backbone = {lit} AND LEAST(stat_at, full_at) <= {now_ms + 86400000}"
            )
            losses = psql.query_json_rows(
                "SELECT count(*) AS losses_due, min(due_at) AS oldest_due_at, min(loss_at) AS oldest_loss_at FROM ("
                f"SELECT stat_at AS due_at, stat_loss_at AS loss_at FROM scrub_copies WHERE backbone = {lit} AND stat_loss_at IS NOT NULL AND stat_at <= {now_ms} "
                "UNION ALL "
                f"SELECT full_at, full_loss_at FROM scrub_copies WHERE backbone = {lit} AND full_loss_at IS NOT NULL AND full_at <= {now_ms}) l"
            )
            backbones_data[bb] = {"due": due[0] if due else {}, "losses": losses[0] if losses else {}}
        sample_rows = psql.query_tsv(
            "SELECT k, v FROM scan_cursors WHERE k >= 'scrub-sample:' AND k < 'scrub-sample;';"
        )
        samples = {r[0]: r[1] for r in sample_rows if len(r) >= 2}
        snap = {"now_ms": now_ms, "state": state, "backbones": backbones_data, "age_samples": samples}
        ctx["snapshot"] = snap

        pause_triggers: list[str] = []
        flows: dict[str, dict] = {}
        answered_map: dict[str, dict[str, int]] = {}
        if args.log_file:
            for line in split_lf(read_text_file(args.log_file, label="scrub log file")):
                if "ended=stopped" in line:
                    pause_triggers.append("run ended=stopped")
                if "scrub-incident" in line:
                    pause_triggers.append("scrub-incident logged")
                m = re.search(r"due_answered_by_backbone=(\{[^}]*\})", line)
                if m:
                    try:
                        parsed = json.loads(m.group(1))
                    except json.JSONDecodeError as exc:
                        raise OpsRefusal(f"scrub log file contains invalid due_answered_by_backbone JSON: {exc.msg}") from exc
                    if not isinstance(parsed, dict):
                        raise OpsRefusal("scrub log file due_answered_by_backbone must be a JSON object")
                    for bb, counts in parsed.items():
                        acc = answered_map.setdefault(bb, {"stat": 0, "full": 0})
                        try:
                            if isinstance(counts, list) and len(counts) == 2:
                                acc["stat"] += int(counts[0])
                                acc["full"] += int(counts[1])
                            elif isinstance(counts, dict):
                                acc["stat"] += int(counts.get("stat", 0))
                                acc["full"] += int(counts.get("full", 0))
                            else:
                                raise OpsRefusal(f"scrub log file invalid counts for backbone {bb!r}")
                        except (ValueError, TypeError) as exc:
                            raise OpsRefusal(f"scrub log file invalid numeric counts for backbone {bb!r}") from exc
        if args.prev_snapshot:
            prev = read_json_file(args.prev_snapshot, label="previous snapshot")
            if not isinstance(prev, dict):
                raise OpsRefusal("previous snapshot must be a JSON object")
            prev_state = prev.get("state")
            if not isinstance(prev_state, dict):
                raise OpsRefusal("previous snapshot missing object field 'state'")
            prev_backbones = prev.get("backbones")
            if not isinstance(prev_backbones, dict):
                raise OpsRefusal("previous snapshot missing object field 'backbones'")

            def _req_int(obj: dict, field_name: str, label: str) -> int:
                if field_name not in obj:
                    raise OpsRefusal(f"{label} missing integer field {field_name!r}")
                val = obj[field_name]
                if isinstance(val, bool) or not isinstance(val, int):
                    raise OpsRefusal(f"{label} field {field_name!r} must be an integer")
                return val

            if int(state.get("incidents", 0)) > _req_int(prev_state, "incidents", "previous snapshot state"):
                pause_triggers.append("scrub-incident count rose")
            if int(state.get("unrecoverable", 0)) > _req_int(prev_state, "unrecoverable", "previous snapshot state"):
                pause_triggers.append("unrecoverable count rose")
            for bb in args.backbone:
                bb_obj = prev_backbones.get(bb)
                if not isinstance(bb_obj, dict) or not isinstance(bb_obj.get("due"), dict):
                    raise OpsRefusal(f"previous snapshot missing backbones[{bb!r}].due object")
                prev_due = bb_obj["due"]
                cur_due = backbones_data[bb]["due"]
                for kind in ("stat", "full"):
                    start_od = _req_int(prev_due, f"{kind}_overdue", f"previous snapshot backbones[{bb!r}].due")
                    end_od = int(cur_due.get(f"{kind}_overdue", 0))
                    ans = answered_map.get(bb, {}).get(kind, 0)
                    came_due = end_od - start_od + ans
                    flows[f"{bb}:{kind}"] = {
                        "answered": ans,
                        "came_due": came_due,
                        "shrinking": ans > came_due or end_od == 0,
                    }
        ctx["flows"] = flows
        ctx["pause_triggers"] = sorted(set(pause_triggers))
        if args.out_snapshot and not args.dry_run:
            Path(args.out_snapshot).write_text(json.dumps(snap, indent=2, sort_keys=True), encoding="utf-8")
        return [
            CheckResult("scrub_state_loaded", bool(state_rows), f"runs={state.get('runs', 0)}"),
            CheckResult(
                "no_pause_triggers",
                not ctx["pause_triggers"],
                "healthy" if not ctx["pause_triggers"] else f"triggers={ctx['pause_triggers']}",
                data={"flows": flows, "pause_triggers": ctx["pause_triggers"]},
            ),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("scrub watch snapshot", False, "read-only snapshot", data={"snapshot": ctx.get("snapshot"), "flows": ctx.get("flows")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("watch_complete", "snapshot" in ctx, "snapshot recorded")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Set VELMORA_SCRUB_REPAIRS_PER_RUN=0 via ops_scrub.py fence-check if pause triggers fire.",
            notes="Stage 0020 Worker rollback needs no fence; keep stage 0020 indexes.",
        )

    code, report = run_procedure(
        "ops_scrub.py watch",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_hold_status(args: argparse.Namespace) -> int:
    now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)

    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        ctx["psql"] = psql
        checks: list[CheckResult] = []
        versions = read_json_file(args.serving_versions_json, label="serving versions JSON")
        if isinstance(versions, dict):
            versions = [versions]
        if not isinstance(versions, list):
            raise OpsRefusal("serving versions JSON must be a JSON object or array")
        checks.append(CheckResult("versions_loaded", len(versions) > 0, f"versions={len(versions)}"))
        all_held = True
        for idx, v in enumerate(versions, 1):
            if not isinstance(v, dict):
                raise OpsRefusal(f"serving versions JSON entry {idx} must be a JSON object")
            vvars = extract_version_vars(v)
            raw_age = vvars.get("SAFETY_MIN_AGE_SECS", "0")
            try:
                age = int(raw_age)
            except ValueError as exc:
                raise OpsRefusal(f"version {idx} invalid SAFETY_MIN_AGE_SECS {raw_age!r}: must be an integer") from exc
            evict = vvars.get("EVICTION", "on")
            ok_v = age > 0 and evict == "paused"
            all_held = all_held and ok_v
            checks.append(CheckResult(f"version_{idx}_hold_live", ok_v, f"SAFETY_MIN_AGE_SECS={age} EVICTION={evict}"))
        checks.append(
            CheckResult(
                "drain_16m_elapsed",
                args.elapsed_since_deploy_secs >= JOB_MAX_AGE_SECS,
                f"elapsed={args.elapsed_since_deploy_secs}s min={JOB_MAX_AGE_SECS}s",
            )
        )
        if psql is not None:
            where = "WHERE stage = 'release'"
            if args.extent_id:
                lits = ", ".join(sql_literal(e) for e in args.extent_id)
                where += f" AND extent_id IN ({lits})"
            rows = psql.query_tsv(f"SELECT COALESCE(min(next_at), 0) FROM outbox {where};")
            if not rows or not rows[0] or not rows[0][0].isdigit():
                raise OpsFailure(f"outbox min(next_at) query returned malformed result: {rows!r}")
            min_next = int(rows[0][0])
            headroom_h = (min_next - now_ms) / 3_600_000.0 if min_next else None
            ctx["min_next_at"] = min_next or None
            ctx["headroom_hours"] = headroom_h
            ok_hr = headroom_h is None or headroom_h >= args.min_headroom_hours
            checks.append(
                CheckResult(
                    "release_headroom_sufficient",
                    ok_hr,
                    f"min_next_at={min_next} headroom_h={headroom_h}",
                )
            )
        # Issue #570 blocks ending the hold after a replacement until write-drain proof exists.
        if args.check_end_hold:
            checks.append(
                CheckResult(
                    "issue_570_write_drain_proof",
                    bool(args.write_drain_proof_570),
                    "BLOCKED by #570: Worker cannot prove no in-flight CopyObject; keep hold active and extend SAFETY_MIN_AGE_SECS"
                    if not args.write_drain_proof_570
                    else f"proof={args.write_drain_proof_570}",
                )
            )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("verify safety hold", False, "read-only hold verification", data={"min_next_at": ctx.get("min_next_at"), "headroom_hours": ctx.get("headroom_hours")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        if ctx.get("psql") is None:
            return [CheckResult("hold_verified", True, "incomplete (release_headroom_sufficient skipped; --pg-env omitted)")]
        return [CheckResult("hold_verified", True, "hold state verified")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Keep SAFETY_MIN_AGE_SECS raised and VELMORA_EVICTION=paused; extend SAFETY_MIN_AGE_SECS >= 16m before min(next_at).",
            notes="Shorter SAFETY_MIN_AGE_SECS does not pull back already-deferred next_at timestamps.",
        )

    code, report = run_procedure(
        "ops_scrub.py hold-status",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_fence_check(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        v = read_json_file(args.serving_version_json, label="serving version JSON")
        vvars = extract_version_vars(v)
        step = args.step
        checks: list[CheckResult] = []
        if step in (2, 3):
            checks.append(CheckResult("eviction_paused", vvars.get("EVICTION") == "paused", f"EVICTION={vvars.get('EVICTION')}"))
            checks.append(
                CheckResult(
                    "repairs_zero",
                    vvars.get("SCRUB_REPAIRS_PER_RUN") == "0",
                    f"SCRUB_REPAIRS_PER_RUN={vvars.get('SCRUB_REPAIRS_PER_RUN')}",
                )
            )
            checks.append(
                CheckResult(
                    "wait_16m_elapsed",
                    args.elapsed_secs >= JOB_MAX_AGE_SECS,
                    f"elapsed={args.elapsed_secs}s min={JOB_MAX_AGE_SECS}s",
                )
            )
        elif step == 4:
            checks.append(CheckResult("eviction_restored", vvars.get("EVICTION", "on") == "on", f"EVICTION={vvars.get('EVICTION', 'on')}"))
            if bool(args.log_file) != bool(args.expected_rule_fingerprint):
                checks.append(
                    CheckResult(
                        "evict_sweep_inputs_paired",
                        False,
                        "pass both --log-file and --expected-rule-fingerprint together for step 4 verification",
                    )
                )
            elif args.log_file and args.expected_rule_fingerprint:
                logs = read_text_file(args.log_file, label="evict sweep log file")
                done = (
                    re.search(
                        rf"(?<![A-Za-z0-9_.-])evict-sweep-done\s+rule={re.escape(args.expected_rule_fingerprint)}(?![A-Za-z0-9_.:-])",
                        logs,
                    )
                    is not None
                )
                checks.append(CheckResult("evict_sweep_done", done, f"rule={args.expected_rule_fingerprint}"))
        else:
            checks.append(CheckResult("step1_ready", True, "deploy EVICTION=paused and SCRUB_REPAIRS_PER_RUN=0 first"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord(f"durability fence step {args.step}", False, "fence gate checked")]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("fence_step_ok", True, f"step {args.step} passed")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Re-run the 4-step durability fence with the previous release-rule values in step 3.",
            notes="Never roll back a SCRUB or release-rule change without the 16-minute fence.",
        )

    code, report = run_procedure(
        "ops_scrub.py fence-check",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_invalid_indexes(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["psql"] = psql
        rows = psql.query_tsv("SELECT indexrelid::regclass::text FROM pg_index WHERE NOT indisvalid;")
        invalid = [r[0].split(".")[-1] for r in rows if r and r[0]]
        unknown = [idx for idx in invalid if idx not in ALLOWED_SCRUB_INDEXES]
        ctx["invalid"] = invalid
        return [
            CheckResult(
                "only_known_scrub_indexes_invalid",
                len(unknown) == 0,
                f"invalid={invalid}" if not unknown else f"unknown_invalid_indexes={unknown}",
            )
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        invalid = ctx["invalid"]
        if dry_run:
            return [ActionRecord("DROP INDEX CONCURRENTLY", False, f"would drop {invalid}", data={"indexes": invalid})]
        psql: PsqlRunner = ctx["psql"]
        actions = ctx.setdefault("_actions", [])
        for idx in invalid:
            psql.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {idx};")
            actions.append(ActionRecord(f"DROP INDEX CONCURRENTLY IF EXISTS {idx}", True, "dropped"))
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        psql: PsqlRunner = ctx["psql"]
        rows = psql.query_tsv("SELECT indexrelid::regclass::text FROM pg_index WHERE NOT indisvalid;")
        rem = [r[0] for r in rows if r and r[0]]
        return [CheckResult("no_invalid_indexes", len(rem) == 0, f"remaining={rem}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="ops/pg-migrate.sh <pg.env> && ops/pg-migrate.sh <pg.env> --verify",
            notes="Re-run pg-migrate.sh to recreate dropped invalid indexes cleanly.",
        )

    code, report = run_procedure(
        "ops_scrub.py invalid-indexes",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _uses_sql(extents: list[str]) -> str:
    lits = ", ".join(sql_literal(e) for e in extents)
    return (
        "SELECT ge.extent_id AS extent, b.name AS bucket, g.key, g.id AS generation, g.size, ge.seq, "
        "COALESCE(p.generation_id = g.id, false) AS is_current, "
        "ge.plain_offset AS first, ge.plain_offset + e.plain_size - 1 AS last, "
        "encode(e.plain_sha256, 'hex') AS plain_sha256 "
        "FROM generation_extents ge JOIN extents e ON e.id = ge.extent_id "
        "JOIN generations g ON g.id = ge.generation_id AND g.state = 'live' "
        "JOIN buckets b ON b.id = g.bucket_id "
        "LEFT JOIN objects p ON p.bucket_id = g.bucket_id AND p.key = g.key "
        f"WHERE ge.extent_id IN ({lits}) ORDER BY ge.extent_id, g.id, ge.seq"
    )


def _extent_state_sql(extent: str) -> str:
    lit = sql_literal(extent)
    return (
        "SELECT e.id AS extent, o.generation_id AS generation, o.stage, o.next_at, e.safety_state, "
        "e.scrub_result, e.released_at, e.plan_rev, "
        "encode(sha256(e.plan), 'hex') AS plan_sha256, "
        "encode(sha256(e.parity), 'hex') AS parity_sha256, "
        "encode(e.cipher_sha256, 'hex') AS cipher_sha256 "
        f"FROM outbox o JOIN extents e ON e.id = o.extent_id WHERE e.id = {lit}"
    )


def _state_unchanged(before: dict, after: dict) -> bool:
    scrub_ok = {"repairing", "stalled", "unrecoverable"}
    for k in set(before) | set(after):
        if k == "next_at":
            continue
        if k == "scrub_result" and before.get(k) in scrub_ok and after.get(k) in scrub_ok:
            continue
        if before.get(k) != after.get(k):
            return False
    return True


def _replan_call(
    client: AdminClient,
    action: str,
    extents: list[dict],
    *,
    retry: bool = False,
    partial_actions: list[ActionRecord] | None = None,
) -> dict:
    record = ActionRecord(
        f"POST /_admin/replan ({action})",
        False,
        "no verified answer; some rows may be done. The same command can be sent again",
        data={
            "action": action,
            "http_status": None,
            "outcome_verified": False,
            "extents": [str(t.get("extent", "")) for t in extents],
        },
    )
    if partial_actions is not None:
        # Recorded before it is sent: a lost answer or Ctrl-C must not hide that rows may have changed.
        partial_actions.append(record)
    resp = client.request(
        "POST",
        "/_admin/replan",
        json_body={"action": action, "extents": extents},
        retry_statuses=(500, 503) if retry else (),
    )
    record.data["http_status"] = resp.status
    if resp.status != 200:
        if 400 <= resp.status < 500:
            record.detail = f"server refused with HTTP {resp.status}; no rows were changed"
        raise OpsFailure(f"POST /_admin/replan ({action}) returned HTTP {resp.status}: {resp.text()[:240]}")
    try:
        body = json_object(resp.json(), label=f"POST /_admin/replan ({action})")
        if "action" in body and body["action"] != action:
            raise OpsFailure(f"POST /_admin/replan ({action}) returned mismatched action {body['action']!r}")
        rows = require_list(body, "rows", label=f"POST /_admin/replan ({action})")
        if len(rows) != len(extents):
            raise OpsFailure(
                f"POST /_admin/replan ({action}) returned {len(rows)} row(s) for {len(extents)} extent(s)"
            )
        for idx, row in enumerate(rows):
            row_obj = json_object(row, label=f"POST /_admin/replan ({action}) row[{idx}]")
            if not isinstance(row_obj.get("outcome"), str):
                raise OpsFailure(f"POST /_admin/replan ({action}) row[{idx}] missing string 'outcome'")
        return body
    except OpsFailure:
        record.detail = "HTTP 200 received with malformed response body; outcome unverified, inspect server state before retrying"
        raise


def _drill(client: AdminClient, path: str, span: int) -> HttpResponse | None:
    """One drill attempt. None is what the manual calls no answer: a 503, or none at all."""
    # Only the last part of an upload is below 5 MiB, so this is the most extents the range can touch.
    extents = span // MIN_PART_BYTES + 2
    try:
        resp = client.request("POST", path, timeout=DRILL_SECS_PER_EXTENT * extents)
    except NoAnswer:
        return None
    return None if resp.status == 503 else resp


def cmd_replan_batch(args: argparse.Namespace) -> int:
    action = args.action

    def pre_check(ctx: dict) -> list[CheckResult]:
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        client = (
            AdminClient(args.base_url, read_secret_file(args.token_file, label="admin token file"), retry_delay_s=args.retry_delay_s)
            if args.base_url and args.token_file
            else None
        )
        ctx["psql"] = psql
        ctx["client"] = client
        if action == "rollback-precheck":
            checks = [
                CheckResult(
                    "replan_off",
                    args.scrub_replan == "off",
                    f"SCRUB_REPLAN={args.scrub_replan}"
                    if args.scrub_replan is not None
                    else "SCRUB_REPLAN unknown (pass --scrub-replan off|on)",
                ),
                CheckResult(
                    "replan_recovery_zero",
                    args.scrub_replan_recovery == 0,
                    f"SCRUB_REPLAN_RECOVERY={args.scrub_replan_recovery}"
                    if args.scrub_replan_recovery is not None
                    else "SCRUB_REPLAN_RECOVERY unknown (pass --scrub-replan-recovery <n>)",
                ),
                CheckResult("wait_15m_elapsed", args.elapsed_secs >= REPLAN_ROLLBACK_WAIT_SECS, f"elapsed={args.elapsed_secs}s min={REPLAN_ROLLBACK_WAIT_SECS}s"),
            ]
            if psql is None:
                checks.append(
                    CheckResult(
                        "pg_env_provided",
                        False,
                        "--pg-env is required to verify zero outbox rows in stage='post' with plan_rev > 1",
                    )
                )
            else:
                rows = psql.query_tsv(
                    "SELECT count(*) FROM outbox o JOIN extents e ON e.id = o.extent_id "
                    "WHERE o.stage = 'post' AND e.plan_rev > 1;"
                )
                if not rows or not rows[0] or not rows[0][0].isdigit():
                    raise OpsFailure(f"outbox rollback count query returned malformed result: {rows!r}")
                cnt = int(rows[0][0])
                checks.append(CheckResult("no_post_stage_plan_rev_gt_1", cnt == 0, f"count={cnt}"))
            return checks

        if client is None or psql is None:
            return [CheckResult("client_and_pg_required", False, "--base-url, --token-file, and --pg-env required")]
        targets = read_json_file(args.targets_json, label="targets JSON")
        if not isinstance(targets, list) or not (1 <= len(targets) <= MAX_REPLAN_BATCH):
            raise OpsRefusal(f"targets_json must hold 1..={MAX_REPLAN_BATCH} extent targets")
        for idx, t in enumerate(targets, 1):
            if not isinstance(t, dict) or not isinstance(t.get("extent"), str) or not t["extent"].strip():
                raise OpsRefusal(f"targets_json entry {idx} must be a JSON object with non-empty string 'extent'")
        ctx["targets"] = targets
        extent_ids = [t["extent"] for t in targets]
        checks = [
            CheckResult("batch_size_within_limit", len(targets) <= args.max_batch, f"targets={len(targets)} max={args.max_batch}"),
        ]
        if action == "undo":
            missing_live = [t["extent"] for t in targets if t.get("live_at") is None]
            checks.append(
                CheckResult(
                    "undo_live_at_explicit",
                    not missing_live,
                    "explicit live_at present on all targets" if not missing_live else f"missing live_at in targets_json for {missing_live}",
                )
            )
            return checks

        uses = psql.query_json_rows(_uses_sql(extent_ids))
        ctx["uses"] = uses
        by_ext: dict[str, list[dict]] = {e: [] for e in extent_ids}
        for u in uses:
            by_ext.setdefault(u["extent"], []).append(u)
        bad_uses = []
        for e, rows in by_ext.items():
            if not rows:
                bad_uses.append(f"{e}:no_live_uses")
            for r in rows:
                if not r.get("is_current"):
                    bad_uses.append(f"{e}:non_current_version")
                if int(r["size"]) != 0 and int(r["last"]) < int(r["first"]):
                    bad_uses.append(f"{e}:invalid_range")
        checks.append(
            CheckResult("uses_provable", not bad_uses, "all uses current and provable" if not bad_uses else f"issues={bad_uses}")
        )
        if args.serving_version_json:
            v = read_json_file(args.serving_version_json, label="serving version JSON")
            vvars = extract_version_vars(v)
            raw_age = vvars.get("SAFETY_MIN_AGE_SECS", "0")
            try:
                age = int(raw_age)
            except ValueError as exc:
                raise OpsRefusal(f"invalid SAFETY_MIN_AGE_SECS {raw_age!r}: must be an integer") from exc
            hold_ok = age > 0 and vvars.get("EVICTION") == "paused"
            checks.append(CheckResult("safety_hold_active", hold_ok, f"SAFETY_MIN_AGE_SECS={vvars.get('SAFETY_MIN_AGE_SECS')} EVICTION={vvars.get('EVICTION')}"))
        elif action == "arm":
            checks.append(
                CheckResult(
                    "safety_hold_active",
                    False,
                    "--serving-version-json required to prove active safety hold before arming",
                )
            )
        insp = _replan_call(client, "inspect", targets)
        ctx["inspect"] = insp
        if action == "arm":
            # An armed row answers "running" and a second arm leaves it alone, so an interrupted arm can be repeated.
            running = [r["extent"] for r in insp["rows"] if r["outcome"] == "running"]
            not_ready = [r["extent"] for r in insp["rows"] if r["outcome"] not in ("ready", "running")]
            detail = f"already_running={running}" if running else "all ready"
            checks.append(CheckResult("all_targets_ready", not not_ready, detail if not not_ready else f"not_ready={not_ready}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if action == "rollback-precheck":
            return [ActionRecord("rollback precheck", False, "checked replan rollback gates")]
        client: AdminClient = ctx["client"]
        psql: PsqlRunner = ctx["psql"]
        targets = ctx["targets"]
        if action == "inspect":
            return [ActionRecord("POST /_admin/replan (inspect)", False, "inspected targets", data={"inspect": ctx["inspect"], "uses": ctx["uses"]})]
        if action == "arm":
            if dry_run:
                return [ActionRecord("POST /_admin/replan (arm)", False, f"would arm {len(targets)} row(s)")]
            res = _replan_call(client, "arm", targets, retry=True, partial_actions=ctx.setdefault("_actions", []))
            ctx["arm_result"] = res
            outcomes = [r["outcome"] for r in res["rows"]]
            detail = f"armed {outcomes.count('armed')} row(s), {outcomes.count('running')} already running"
            return [ActionRecord("POST /_admin/replan (arm)", "armed" in outcomes, detail, data=res)]
        if action == "undo":
            if dry_run:
                return [ActionRecord("POST /_admin/replan (undo)", False, f"would undo {len(targets)} row(s)")]
            # Require caller-recorded live_at so retries cannot silently undo a newer activation.
            res = _replan_call(client, "undo", targets, retry=True, partial_actions=ctx.setdefault("_actions", []))
            ctx["undo_result"] = res
            return [ActionRecord("POST /_admin/replan (undo)", True, f"undo sent for {len(targets)} row(s)", data=res)]
        if action == "prove-uses":
            if dry_run:
                return [ActionRecord("prove-uses", False, f"would prove {len(ctx['uses'])} use(s)")]
            return _run_prove_uses(client, psql, targets, ctx["uses"], args.retry_delay_s, ctx)
        if action == "prove-full":
            if dry_run:
                return [ActionRecord("prove-full", False, "would read full version(s) from Usenet")]
            return _run_prove_full(client, psql, targets, ctx["uses"], args.chunk_bytes, args.retry_delay_s, ctx)
        raise OpsRefusal(f"unknown action {action}")

    def post_check(ctx: dict) -> list[CheckResult]:
        if action == "arm":
            rows = (ctx.get("arm_result") or {}).get("rows")
            ok = (
                isinstance(rows, list)
                and len(rows) == len(ctx["targets"])
                and all(isinstance(r, dict) and r.get("outcome") in ("armed", "running") for r in rows)
            )
            outcomes = [r.get("outcome") if isinstance(r, dict) else None for r in rows] if isinstance(rows, list) else []
            return [CheckResult("armed_verified", ok, f"outcomes={outcomes}")]
        if action == "undo":
            rows = (ctx.get("undo_result") or {}).get("rows")
            ok = (
                isinstance(rows, list)
                and len(rows) == len(ctx["targets"])
                and all(isinstance(r, dict) and r.get("outcome") == "undone" for r in rows)
            )
            outcomes = [r.get("outcome") if isinstance(r, dict) else None for r in rows] if isinstance(rows, list) else []
            return [CheckResult("undo_verified", ok, f"outcomes={outcomes}")]
        if action in ("prove-uses", "prove-full"):
            verdict = ctx.get("proof_verdict", {})
            return [
                CheckResult(
                    f"{action}_all_proven",
                    bool(verdict.get("all_proven")),
                    json.dumps(verdict, sort_keys=True),
                    data=verdict,
                )
            ]
        return [CheckResult(f"{action}_ok", True, "completed")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if action == "prove-uses":
            return RollbackPlan(
                command="Set VELMORA_SCRUB_REPLAN_RECOVERY=0 to stop arming. No undo authorized.",
                notes=(
                    "Complete drill history under this live_at cannot be established from the CLI (Worker and catalogue "
                    "do not record prior, concurrent, or interrupted /_admin/drill reads), so prove-uses keeps "
                    "undo_authorized false and emits no undo targets or ready undo command. Never undo on a "
                    "digest-matching answer with rebuilt>0, 503/exhausted attempts, overwritten generation, healed row, "
                    "or full-read mismatch. Manual operator recovery per ops/README.md step 5 requires verifying from "
                    "complete operator records that no attempt at any use of the extent matched under this live_at."
                ),
            )
        return RollbackPlan(
            command=(
                "Set VELMORA_SCRUB_REPLAN_RECOVERY=0 to stop arming; for a confirmed 2nd-attempt mismatch on a new plan only, "
                "write a single-row targets file including the captured live_at from part 1 and run "
                "ops_scrub.py replan-batch --action undo --targets-json <undo-targets.json>"
            ),
            notes=(
                "Never undo on a digest-matching answer with rebuilt>0, 503/exhausted attempts, overwritten generation, "
                "healed row, or full-read mismatch. A confirmed 2nd-attempt mismatch on a new plan authorizes undo "
                "regardless of rebuilt if no attempt matched under this live_at."
            ),
        )

    code, report = run_procedure(
        f"ops_scrub.py replan-batch ({action})",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _classify_settled(insp: dict, target: dict) -> tuple[str | None, str]:
    out = insp.get("outcome")
    stage = insp.get("stage")
    step = insp.get("step")
    rev = insp.get("plan_rev")
    t_rev = int(target["plan_rev"])
    if out == "replaced" and stage == "release" and step == "live" and rev == t_rev + 1:
        return "new_plan", "held"
    if out == "running" and stage == "release" and step != "live" and rev == t_rev:
        return "healed", "held"
    if out == "not-dead" and stage == "done" and rev == t_rev:
        return "healed_released", "released"
    return None, ""


def _pg_matches_before(st: dict, insp: dict, target: dict, case: str, expected_safety: str) -> bool:
    if (
        st.get("generation") != target["generation"]
        or st.get("cipher_sha256") != target["cipher_sha256"]
        or st.get("stage") != insp.get("stage")
        or st.get("plan_rev") != insp.get("plan_rev")
        or st.get("safety_state") != expected_safety
    ):
        return False
    if case == "new_plan" and st.get("scrub_result") not in ("repairing", "stalled", "unrecoverable"):
        return False
    return True


def _range_matches(got_range: object, size: int, first: int, last: int) -> bool:
    if size == 0:
        return got_range is None
    if isinstance(got_range, dict):
        return got_range.get("first") == first and got_range.get("last") == last
    return got_range == [first, last]


_UNSET = object()


def _run_prove_uses(
    client: AdminClient,
    psql: PsqlRunner,
    targets: list[dict],
    recorded_uses: list[dict],
    retry_delay_s: float,
    ctx: dict,
) -> list[ActionRecord]:
    extent_ids = [t["extent"] for t in targets]
    by_target = {t["extent"]: t for t in targets}
    results: list[dict] = []
    all_proven = True
    record: dict[str, object] = {
        "all_proven": False,
        "uses": results,
        "extents_checked": extent_ids,
        "transient_mismatches": [],
        "undo_targets": [],
        "history_complete": False,
        "history_status": (
            "complete drill history cannot be established from the CLI; undo_authorized stays false"
        ),
    }
    action = ActionRecord("prove-uses 4-part drill", True, f"stopped before all {len(recorded_uses)} use(s) had a verdict", data=record)
    # Filled in as the work goes on, so the report has the finished uses however the command stops.
    ctx["_actions"] = [action]

    for use in recorded_uses:
        ext = use["extent"]
        target = by_target[ext]
        attempts = 0
        mismatches = 0
        seen_live_at: object = _UNSET
        verdict = "stopped_without_verdict"
        entry: dict[str, object] = {
            "extent": ext,
            "generation": use["generation"],
            "seq": use["seq"],
            "attempts": attempts,
            "mismatches": mismatches,
            "live_at": None,
            "verdict": verdict,
            "undo_authorized": False,
        }
        results.append(entry)

        while attempts < MAX_PROOF_ATTEMPTS:
            attempts += 1
            entry["attempts"] = attempts
            insp_before = _replan_call(client, "inspect", [target])["rows"][0]
            case, expected_safety = _classify_settled(insp_before, target)
            live_at = insp_before.get("live_at")
            entry["live_at"] = live_at
            if seen_live_at is not _UNSET and live_at != seen_live_at:
                verdict = "activation_changed"
                all_proven = False
                break
            if seen_live_at is _UNSET:
                seen_live_at = live_at
            uses_before = psql.query_json_rows(_uses_sql([ext]))
            state_before_rows = psql.query_json_rows(_extent_state_sql(ext))
            if (
                case is None
                or not state_before_rows
                or uses_before != [u for u in recorded_uses if u["extent"] == ext]
                or not _pg_matches_before(state_before_rows[0], insp_before, target, case, expected_safety)
            ):
                verdict = "state_changed_before"
                all_proven = False
                break
            st_before = state_before_rows[0]
            is_new_plan = case == "new_plan"

            path = f"/_admin/drill/{urllib.parse.quote(use['bucket'], safe='')}/{urllib.parse.quote(use['key'], safe='')}"
            if int(use["size"]) > 0:
                path += f"?range={int(use['first'])}-{int(use['last'])}"
            resp = _drill(client, path, int(use["last"]) - int(use["first"]) + 1)
            if resp is None:
                if attempts < MAX_PROOF_ATTEMPTS and retry_delay_s > 0:
                    time.sleep(retry_delay_s)
                verdict = "no_answer_exhausted"
                continue
            if resp.status != 200:
                verdict = f"unexpected_http_{resp.status}"
                all_proven = False
                break
            body = json_object(resp.json(), label=f"POST {path}")
            rebuilt = body.get("rebuilt")
            size_val = body.get("size")
            extents_val = body.get("extents")
            identity_ok = (
                body.get("source") == "nntp"
                and isinstance(extents_val, int)
                and not isinstance(extents_val, bool)
                and extents_val == 1
                and body.get("generation") == use["generation"]
                and isinstance(size_val, int)
                and not isinstance(size_val, bool)
                and size_val == int(use["size"])
                and _range_matches(body.get("range"), int(use["size"]), int(use["first"]), int(use["last"]))
                and isinstance(rebuilt, int)
                and not isinstance(rebuilt, bool)
                and rebuilt >= 0
            )
            if not identity_ok:
                verdict = "wrong_object_or_fields"
                all_proven = False
                break

            uses_after = psql.query_json_rows(_uses_sql([ext]))
            state_after_rows = psql.query_json_rows(_extent_state_sql(ext))
            insp_after = _replan_call(client, "inspect", [target])["rows"][0]
            if (
                uses_after != uses_before
                or not state_after_rows
                or not _state_unchanged(st_before, state_after_rows[0])
                or _classify_settled(insp_after, target) != (case, expected_safety)
                or insp_after.get("live_at") != live_at
                or not _pg_matches_before(state_after_rows[0], insp_after, target, case, expected_safety)
            ):
                verdict = "state_changed_after"
                all_proven = False
                break

            digest = str(body.get("plaintext_sha256") or "")
            digest_matches = body.get("match") is True and digest == use["plain_sha256"]
            if digest_matches:
                if rebuilt == 0:
                    verdict = "proven"
                    break
                verdict = f"rebuilt_{rebuilt}_stop_no_undo"
                all_proven = False
                break

            if body.get("match") is False or (body.get("match") is True and HEX64_RE.match(digest)):
                mismatches += 1
                entry["mismatches"] = mismatches
                if mismatches == 1 and attempts < MAX_PROOF_ATTEMPTS:
                    continue
                all_proven = False
                if mismatches == 1:
                    # No attempt is left to confirm it, and one mismatch never takes a plan back.
                    verdict = "unconfirmed_mismatch"
                    break
                verdict = "confirmed_mismatch"
                if not is_new_plan:
                    entry["undo_refusal_reason"] = "not a new plan"
                elif live_at is None:
                    entry["undo_refusal_reason"] = "missing live_at; complete drill history cannot be established"
                else:
                    # The CLI cannot establish that no prior, concurrent, or interrupted drill matched under live_at.
                    entry["undo_refusal_reason"] = (
                        "complete drill history under this live_at cannot be established from the CLI"
                    )
                break
            verdict = "unclear_answer"
            all_proven = False
            break

        if verdict != "proven":
            all_proven = False
        entry["verdict"] = verdict
        if verdict == "proven" and mismatches > 0:
            entry["transient_mismatch"] = True
            entry["warning"] = "attempt mismatched before matching; report this case"
        if not all_proven:
            break

    record["all_proven"] = all_proven
    record["transient_mismatches"] = [r["extent"] for r in results if r.get("transient_mismatch")]
    ctx["proof_verdict"] = record
    action.detail = f"all_proven={all_proven}"
    return [action]


def _run_prove_full(
    client: AdminClient,
    psql: PsqlRunner,
    targets: list[dict],
    recorded_uses: list[dict],
    chunk_bytes: int,
    retry_delay_s: float,
    ctx: dict,
) -> list[ActionRecord]:
    by_target = {t["extent"]: t for t in targets}
    versions: dict[tuple[str, str, str, int], list[dict]] = {}
    for u in recorded_uses:
        versions.setdefault((u["bucket"], u["key"], u["generation"], int(u["size"])), []).append(u)
    results: list[dict] = []
    all_proven = True
    record: dict[str, object] = {"all_proven": False, "versions": results}
    action = ActionRecord("prove-full contiguous drill", True, f"stopped before all {len(versions)} version(s) had a verdict", data=record)
    ctx["_actions"] = [action]
    for (bucket, key, gen, size), v_uses in versions.items():
        verdict = "stopped_without_verdict"
        entry: dict[str, object] = {
            "bucket": bucket,
            "generation": gen,
            "size": size,
            "bytes_matched": 0,
            "proven": False,
            "verdict": verdict,
            "undo_authorized": False,
        }
        results.append(entry)
        v_extents = sorted({u["extent"] for u in v_uses})
        # Part 1: Before checks for every repaired extent in this version.
        before_states: dict[str, tuple[list[dict], dict, dict, str, str]] = {}
        ok_ver = True
        for ext in v_extents:
            t = by_target[ext]
            insp = _replan_call(client, "inspect", [t])["rows"][0]
            case, expected_safety = _classify_settled(insp, t)
            u_now = psql.query_json_rows(_uses_sql([ext]))
            st_rows = psql.query_json_rows(_extent_state_sql(ext))
            if (
                case is None
                or not st_rows
                or u_now != [u for u in recorded_uses if u["extent"] == ext]
                or not _pg_matches_before(st_rows[0], insp, t, case, expected_safety)
            ):
                verdict = "state_changed_before"
                ok_ver = False
                break
            before_states[ext] = (u_now, st_rows[0], insp, case, expected_safety)

        pos = 0
        state_tok = None
        while ok_ver and (pos < size or (size == 0 and pos == 0)):
            last = min(pos + chunk_bytes - 1, size - 1) if size > 0 else 0
            path = f"/_admin/drill/{urllib.parse.quote(bucket, safe='')}/{urllib.parse.quote(key, safe='')}"
            params = []
            if size > 0:
                params.append(f"range={pos}-{last}")
            if state_tok:
                params.append(f"state={urllib.parse.quote(state_tok, safe='')}")
            if params:
                path += "?" + "&".join(params)
            resp = None
            for attempt in range(MAX_PROOF_ATTEMPTS):
                resp = _drill(client, path, last - pos + 1)
                if resp is not None:
                    break
                if attempt + 1 < MAX_PROOF_ATTEMPTS and retry_delay_s > 0:
                    time.sleep(retry_delay_s)
            if resp is None or resp.status != 200:
                verdict = "no_answer_exhausted" if resp is None else f"unexpected_http_{resp.status}"
                ok_ver = False
                break
            body = json_object(resp.json(), label=f"POST {path}")
            running = body.get("running")
            run_bytes = running.get("bytes") if isinstance(running, dict) else None
            size_val = body.get("size")
            rebuilt_val = body.get("rebuilt")
            expected_bytes = last + 1 if size > 0 else 0
            state_tok_raw = body.get("state")
            if (
                body.get("source") != "nntp"
                or body.get("generation") != gen
                or not isinstance(size_val, int)
                or isinstance(size_val, bool)
                or size_val != size
                or not _range_matches(body.get("range"), size, pos, last)
                or body.get("match") is not True
                or not isinstance(rebuilt_val, int)
                or isinstance(rebuilt_val, bool)
                or rebuilt_val != 0
                or not isinstance(run_bytes, int)
                or isinstance(run_bytes, bool)
                or run_bytes != expected_bytes
                or (state_tok_raw is not None and not isinstance(state_tok_raw, str))
            ):
                verdict = "range_not_proven"
                ok_ver = False
                break
            state_tok = state_tok_raw
            pos = expected_bytes
            entry["bytes_matched"] = pos
            if size == 0:
                break

        # Part 3: After checks for every repaired extent in this version.
        if ok_ver:
            for ext, (u_before, st_before, insp_before, case, expected_safety) in before_states.items():
                u_after = psql.query_json_rows(_uses_sql([ext]))
                st_after = psql.query_json_rows(_extent_state_sql(ext))
                insp_after = _replan_call(client, "inspect", [by_target[ext]])["rows"][0]
                if (
                    u_after != u_before
                    or not st_after
                    or not _state_unchanged(st_before, st_after[0])
                    or _classify_settled(insp_after, by_target[ext]) != (case, expected_safety)
                    or insp_after.get("live_at") != insp_before.get("live_at")
                    or not _pg_matches_before(st_after[0], insp_after, by_target[ext], case, expected_safety)
                ):
                    verdict = "state_changed_after"
                    ok_ver = False
                    break

        all_proven = all_proven and ok_ver
        entry["proven"] = ok_ver
        entry["verdict"] = "proven" if ok_ver else verdict
        if not all_proven:
            break
    if all_proven:
        final_uses = psql.query_json_rows(_uses_sql([t["extent"] for t in targets]))
        if final_uses != recorded_uses:
            all_proven = False
            record["final_uses_changed"] = True
            record["final_uses"] = final_uses
    record["all_proven"] = all_proven
    ctx["proof_verdict"] = record
    action.detail = f"all_proven={all_proven}"
    return [action]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking scrub, hold, durability fence, and replan repair CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("watch", help="Run Watching it queries, age-sample check, and snapshot flow diff.")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--backbone", action="append", required=True)
    sp.add_argument("--now-ms", type=int)
    sp.add_argument("--prev-snapshot")
    sp.add_argument("--out-snapshot")
    sp.add_argument("--log-file")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("hold-status", help="Verify active safety-copy hold, release headroom, and #570 end-hold gate.")
    sp.add_argument("--serving-versions-json", required=True)
    sp.add_argument("--elapsed-since-deploy-secs", type=int, required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--extent-id", action="append")
    sp.add_argument("--now-ms", type=int)
    sp.add_argument("--min-headroom-hours", type=float, default=24.0)
    sp.add_argument("--check-end-hold", action="store_true")
    sp.add_argument("--write-drain-proof-570")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_hold_status)

    sp = sub.add_parser("fence-check", help="Check Durability Fence step 1-4 preconditions and 16-minute drain.")
    sp.add_argument("--step", type=int, choices=(1, 2, 3, 4), required=True)
    sp.add_argument("--serving-version-json", required=True)
    sp.add_argument("--elapsed-secs", type=int, default=0)
    sp.add_argument("--log-file")
    sp.add_argument("--expected-rule-fingerprint")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_fence_check)

    sp = sub.add_parser("invalid-indexes", help="Detect and drop invalid concurrent scrub indexes (VL015).")
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_invalid_indexes)

    sp = sub.add_parser("replan-batch", help="Self-checking SCRUB_REPLAN_RECOVERY inspect/arm/prove/undo/rollback CLI.")
    sp.add_argument("--action", choices=("inspect", "arm", "prove-uses", "prove-full", "undo", "rollback-precheck"), required=True)
    sp.add_argument("--base-url")
    sp.add_argument("--token-file")
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--targets-json")
    sp.add_argument("--serving-version-json")
    sp.add_argument("--max-batch", type=int, default=8)
    sp.add_argument("--chunk-bytes", type=int, default=16 * 1024 * 1024)
    sp.add_argument("--retry-delay-s", type=float, default=600.0)
    sp.add_argument("--scrub-replan", default=None, help="Explicit SCRUB_REPLAN setting (required for rollback-precheck).")
    sp.add_argument("--scrub-replan-recovery", type=int, default=None, help="Explicit SCRUB_REPLAN_RECOVERY setting (required for rollback-precheck).")
    sp.add_argument("--elapsed-secs", type=int, default=0)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_replan_batch)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
