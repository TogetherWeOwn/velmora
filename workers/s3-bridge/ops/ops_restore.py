#!/usr/bin/env python3
"""Self-checking restore, rollback-stamp, replay remediation, and KEK restore commands."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.parse

OPS_DIR = Path(__file__).resolve().parent
WORKER_DIR = OPS_DIR.parent
sys.path.insert(0, str(OPS_DIR))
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
    read_json_file,
    read_lines_file,
    read_s3_creds,
    read_secret_file,
    read_text_file,
    run_procedure,
    sign_s3_headers,
    split_lf,
    sql_literal,
)

KEK_NAME_RE = re.compile(r"^VELMORA_KEK_([1-9][0-9]*)$")
B64_32_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
CRON_MARGIN_MS = 300_000
BUCKET_ID_NOTICE = (
    "Without --pg-env, this command trusts bucket IDs from --record-evidence. "
    "Pass --pg-env to check that the current catalogue bucket ID differs."
)
REPLAY_REQUIRED_TOTALS = ("held_missing_total", "damaged_total", "other_bucket_total", "unchecked_total")
REPLAY_REQUIRED_LISTS = (
    "held_missing",
    "damaged",
    "other_bucket",
    "unreadable",
    "unpublishable",
    "twins",
    "damaged_unpublished",
)


def _validate_replay_report_shape(report: dict) -> list[str]:
    issues: list[str] = []
    for k in REPLAY_REQUIRED_TOTALS:
        if k not in report:
            issues.append(f"missing {k}")
        else:
            val = report[k]
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                issues.append(f"{k} must be a non-negative integer")
    for k in REPLAY_REQUIRED_LISTS:
        if k not in report:
            issues.append(f"missing {k}")
        elif not isinstance(report[k], list):
            issues.append(f"{k} must be a JSON array")
    return issues


def _split_lf(raw: str) -> list[str]:
    return split_lf(raw)


def _read_lines(path: str | Path, *, label: str, allow_empty: bool = False) -> list[str]:
    return read_lines_file(path, label=label, allow_empty=allow_empty)


def _parse_replay_report_text(raw: str, *, label: str = "replay report") -> dict:
    # Accept raw JSON or saved catalog-replay.sh stdout ("catalog-replay: complete..." + JSON).
    # Split only on LF so unescaped U+0085 / U+2028 inside JSON strings are preserved.
    lines = _split_lf(raw)
    idx = 0
    while idx < len(lines):
        s = lines[idx].strip()
        if not s or s.startswith("catalog-replay:"):
            idx += 1
            continue
        break
    payload_text = "\n".join(lines[idx:]).strip()
    if not payload_text:
        raise OpsRefusal(f"{label} is empty")
    try:
        obj = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise OpsRefusal(f"{label} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(obj, dict):
        raise OpsRefusal(f"{label} must be a JSON object")
    return obj


def _load_replay_report(path: str | Path, *, label: str = "replay report") -> dict:
    raw = read_text_file(path, label=label)
    return _parse_replay_report_text(raw, label=label)


def _load_record_evidence(path: str | Path) -> list[dict]:
    raw = read_text_file(path, label="record evidence").strip()
    if not raw:
        raise OpsRefusal("record evidence file is empty")
    items: list[dict] = []
    if raw.startswith("[") or raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    raise OpsRefusal("record evidence list entries must be JSON objects")
                items.append(entry)
        elif isinstance(parsed, dict):
            if isinstance(parsed.get("records"), list):
                for entry in parsed["records"]:
                    if not isinstance(entry, dict):
                        raise OpsRefusal("record evidence records entries must be JSON objects")
                    items.append(entry)
            elif "id" in parsed and "bucket" in parsed:
                items.append(parsed)
            else:
                for rec_id, val in parsed.items():
                    if isinstance(val, dict) and val.get("bucket") and val.get("bucket_id"):
                        items.append({"id": str(rec_id), "bucket": str(val["bucket"]), "bucket_id": val.get("bucket_id")})
                    else:
                        raise OpsRefusal(
                            f"record evidence entry for {rec_id!r} must be an object with non-empty 'bucket' and 'bucket_id'"
                        )
        else:
            for lineno, line in enumerate(_split_lf(raw), 1):
                s = line.strip()
                if not s:
                    continue
                try:
                    entry = json.loads(s)
                except json.JSONDecodeError as exc:
                    raise OpsRefusal(f"record evidence line {lineno} invalid JSON: {exc.msg}") from exc
                if not isinstance(entry, dict):
                    raise OpsRefusal(f"record evidence line {lineno} must be a JSON object")
                items.append(entry)
    else:
        raise OpsRefusal("record evidence must be JSON or JSONL")
    normalized: list[dict] = []
    for entry in items:
        rec_id = entry.get("id").strip() if isinstance(entry.get("id"), str) else ""
        bucket = entry.get("bucket").strip() if isinstance(entry.get("bucket"), str) else ""
        bucket_id = entry.get("bucket_id").strip() if isinstance(entry.get("bucket_id"), str) else ""
        if not rec_id or not bucket or not bucket_id:
            raise OpsRefusal("every record evidence entry requires non-empty string id, bucket, and bucket_id")
        normalized.append({"id": rec_id, "bucket": bucket, "bucket_id": bucket_id})
    return normalized


def _load_resolutions(path: str | Path) -> list[dict]:
    raw = read_text_file(path, label="resolutions file").strip()
    if not raw:
        raise OpsRefusal("resolutions file is empty")
    entries: list[dict] = []
    if raw.startswith("["):
        parsed = read_json_file(path, label="resolutions file")
        if not isinstance(parsed, list):
            raise OpsRefusal("resolutions file must contain a JSON array or JSONL")
        entries = parsed
    else:
        for lineno, line in enumerate(_split_lf(raw), 1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError as exc:
                raise OpsRefusal(f"resolutions line {lineno} invalid JSON: {exc.msg}") from exc
            entries.append(obj)
    out: list[dict] = []
    seen_by_id: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id") or not isinstance(entry.get("acknowledged"), bool):
            raise OpsRefusal("each resolution entry requires id, boolean acknowledged, and resolution note")
        rid = str(entry["id"])
        prev = seen_by_id.get(rid)
        if prev is not None and prev != entry:
            raise OpsRefusal(f"resolutions file contains conflicting entries for record {rid!r}")
        seen_by_id[rid] = entry
        out.append(entry)
    return out


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=args.retry_delay_s)


def cmd_check_rollback_stamp(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        status = client.get_status()
        ctx["status"] = status
        checks = check_admin_status(status, catalogue_id_mismatch=False)
        if psql is not None:
            rs_rows = psql.query_tsv("SELECT state, since_ms FROM restore_state WHERE id = 1;")
            st_rows = psql.query_tsv("SELECT counter, catalogue_id FROM rollback_stamp WHERE id = 1;")
            rs_state = rs_rows[0][0] if rs_rows and len(rs_rows[0]) >= 2 else None
            rs_since = int(rs_rows[0][1]) if rs_rows and len(rs_rows[0]) >= 2 and rs_rows[0][1] else None
            counter = int(st_rows[0][0]) if st_rows and st_rows[0][0] else 0
            row_cat_id = st_rows[0][1] if st_rows and len(st_rows[0]) >= 2 and st_rows[0][1] else args.catalogue_id
            ctx["restore_state"] = {"state": rs_state, "since_ms": rs_since}
            ctx["counter"] = counter
            ctx["catalogue_id"] = row_cat_id
            ctx["stamp_key"] = f"rs/{row_cat_id}/{counter:020d}"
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
            "catalogue_id": ctx.get("catalogue_id"),
            "stamp_key": ctx.get("stamp_key"),
            "double_restore_detected": ctx.get("double_restore_detected", False),
            "recommended_since_ms": ctx.get("recommended_since_ms"),
            "recommended_margin_ms": ctx.get("recommended_margin_ms"),
        }
        return [ActionRecord("inspect rollback stamp", False, "read-only stamp diagnosis", data=data)]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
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
            command=(
                f"VELMORA_ADMIN_TOKEN_FILE={shlex.quote(args.token_file)} "
                f"ops/catalog-replay.sh {shlex.quote(args.base_url)} {since_ms} {margin_ms}"
            ),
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
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        status = client.get_status()
        report_data = _load_replay_report(args.replay_report)
        raw_list = report_data.get("other_bucket")
        list_valid = isinstance(raw_list, list) and all(isinstance(item, str) and item.strip() for item in raw_list)
        listed_ids = [item.strip() for item in raw_list if isinstance(item, str) and item.strip()] if isinstance(raw_list, list) else []
        raw_total = report_data.get("other_bucket_total")
        total_valid = isinstance(raw_total, int) and not isinstance(raw_total, bool) and raw_total >= 0
        total = raw_total if total_valid else -1
        list_complete = total_valid and list_valid and len(listed_ids) == total
        checks = [
            *check_admin_status(
                status,
                maintenance="restore",
                replay_unfinished=False,
                replay_check_name="initial_replay_finished",
            ),
            CheckResult(
                "other_bucket_present",
                total_valid and list_valid and total > 0 and len(listed_ids) > 0,
                f"other_bucket_total={raw_total!r} listed={len(listed_ids)}",
            ),
            CheckResult(
                "other_bucket_list_complete",
                list_complete,
                f"listed={len(listed_ids)} other_bucket_total={raw_total!r}"
                if list_complete
                else f"listed={len(listed_ids)} other_bucket_total={raw_total!r} (truncated or invalid replay list; disable REPLAY_READ_AHEAD or rerun until complete)",
            ),
            CheckResult("bucket_not_record_id", args.bucket not in listed_ids, f"bucket={args.bucket}"),
        ]
        if not args.record_evidence:
            checks.append(
                CheckResult(
                    "record_evidence_provided",
                    False,
                    "--record-evidence is required to prove which bucket the other_bucket write record IDs belong to",
                )
            )
            return checks
        evidence = _load_record_evidence(args.record_evidence)
        ev_by_id: dict[str, dict] = {}
        conflicts: list[str] = []
        for rec in evidence:
            prev = ev_by_id.get(rec["id"])
            if prev is not None and (prev["bucket"] != rec["bucket"] or prev["bucket_id"] != rec["bucket_id"]):
                conflicts.append(rec["id"])
            else:
                ev_by_id[rec["id"]] = rec
        checks.append(
            CheckResult(
                "consistent_record_evidence",
                not conflicts,
                "consistent" if not conflicts else f"conflicting evidence for record IDs: {sorted(set(conflicts))}",
            )
        )
        missing_ev = [rid for rid in listed_ids if rid not in ev_by_id]
        checks.append(
            CheckResult(
                "all_listed_records_evidenced",
                len(listed_ids) > 0 and not missing_ev,
                f"evidenced={len(listed_ids) - len(missing_ev)}/{len(listed_ids)}"
                if not missing_ev
                else f"unlinked other_bucket record IDs: {missing_ev[:5]}",
            )
        )
        matched = [ev_by_id[rid] for rid in listed_ids if rid in ev_by_id]
        matched_buckets = sorted({m["bucket"] for m in matched})
        checks.append(
            CheckResult(
                "unambiguous_target_bucket",
                matched_buckets == [args.bucket],
                f"target={args.bucket} evidenced_buckets={matched_buckets}",
            )
        )
        missing_bucket_ids = [m["id"] for m in matched if not m.get("bucket_id")]
        matched_bucket_ids = sorted({m["bucket_id"] for m in matched if m.get("bucket_id")})
        checks.append(
            CheckResult(
                "unambiguous_record_bucket_id",
                not missing_bucket_ids and len(matched_bucket_ids) == 1,
                f"record_bucket_ids={matched_bucket_ids}"
                if not missing_bucket_ids and len(matched_bucket_ids) == 1
                else (
                    f"missing bucket_id for record ID(s): {missing_bucket_ids[:5]}"
                    if missing_bucket_ids
                    else f"ambiguous: multiple record bucket_ids {matched_bucket_ids} share name {args.bucket}"
                ),
            )
        )
        if psql is None:
            checks.append(CheckResult("bucket_id_source", True, BUCKET_ID_NOTICE))
        else:
            if not missing_bucket_ids and len(matched_bucket_ids) == 1:
                rows = psql.query_tsv(f"SELECT id FROM buckets WHERE name = {sql_literal(args.bucket)};")
                cat_id = rows[0][0] if rows and rows[0] else None
                distinct = cat_id is not None and cat_id != matched_bucket_ids[0]
                checks.append(
                    CheckResult(
                        "catalogue_bucket_is_stale_copy",
                        distinct,
                        f"catalogue_bucket_id={cat_id} record_bucket_id={matched_bucket_ids[0]}",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "catalogue_bucket_is_stale_copy",
                        False,
                        "cannot verify stale bucket id without a single verified record bucket_id",
                    )
                )
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        client: AdminClient = ctx["client"]
        path = f"/{urllib.parse.quote(args.bucket, safe='')}"
        if dry_run:
            return [ActionRecord(f"DELETE {path}", False, "planned stale empty bucket deletion under maintenance")]
        resp = client.request("DELETE", path)
        if resp.status == 409:
            raise OpsRefusal(f"DELETE {path} refused (HTTP 409): stale bucket holds data; stop and choose owner manually")
        if resp.status != 204:
            raise OpsFailure(f"DELETE {path} returned HTTP {resp.status}: {resp.text()[:240]}")
        actions = ctx.setdefault("_actions", [])
        actions.append(ActionRecord(f"DELETE {path}", True, "HTTP 204 stale empty bucket removed"))
        if args.replay_after_cmd:
            try:
                proc = subprocess.run(args.replay_after_cmd, shell=False, capture_output=True, text=True, check=False)
            except OSError as exc:
                raise OpsFailure(f"follow-up replay failed to start: {exc.strerror or exc}") from exc
            if proc.returncode != 0:
                raise OpsFailure(f"follow-up replay exited {proc.returncode}: {proc.stderr.strip()[:240]}")
            try:
                followup = _parse_replay_report_text(proc.stdout, label="follow-up replay")
            except OpsRefusal as exc:
                raise OpsFailure(f"follow-up replay emitted invalid report: {exc}") from exc
            total_val = followup.get("other_bucket_total")
            if (
                "other_bucket_total" not in followup
                or isinstance(total_val, bool)
                or not isinstance(total_val, int)
                or total_val < 0
            ):
                raise OpsFailure("follow-up replay report missing valid non-negative integer other_bucket_total")
            if "other_bucket" not in followup or not isinstance(followup["other_bucket"], list):
                raise OpsFailure("follow-up replay report missing JSON array field other_bucket")
            other_list = followup["other_bucket"]
            ctx["followup_replay"] = followup
            actions.append(
                ActionRecord(
                    "follow-up replay",
                    True,
                    f"completed (other_bucket_total={total_val})",
                    data=followup,
                )
            )
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        status = client.get_status()
        checks = [
            CheckResult("still_in_maintenance", status.get("maintenance") == "restore", f"maintenance={status.get('maintenance')}")
        ]
        if "followup_replay" in ctx:
            followup = ctx["followup_replay"]
            total = followup.get("other_bucket_total")
            other_list = followup.get("other_bucket")
            cleared = (
                isinstance(total, int)
                and not isinstance(total, bool)
                and total == 0
                and isinstance(other_list, list)
                and len(other_list) == 0
            )
            checks.append(
                CheckResult(
                    "other_bucket_cleared",
                    cleared,
                    f"other_bucket_total={total} listed={len(other_list) if isinstance(other_list, list) else 'absent'}",
                )
            )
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
        cur = _load_replay_report(args.report)
        ctx["cur"] = cur
        replay_exit = args.replay_exit
        shape_issues = _validate_replay_report_shape(cur)
        checks = [
            CheckResult(
                "replay_exit_provided",
                replay_exit is not None,
                f"replay_exit={replay_exit}"
                if replay_exit is not None
                else "--replay-exit is required (pass catalog-replay.sh exit status; never accept exit 3)",
            ),
            CheckResult(
                "replay_report_shape",
                not shape_issues,
                "all required replay totals and lists present"
                if not shape_issues
                else f"incomplete replay report: {', '.join(shape_issues)}",
            ),
        ]
        if replay_exit is not None:
            checks.append(
                CheckResult(
                    "diagnostics_complete",
                    replay_exit in (0, 2),
                    "replay exited 3 (retry may hide damage diagnostics); rerun replay cleanly"
                    if replay_exit == 3
                    else (
                        f"replay_exit={replay_exit}"
                        if replay_exit in (0, 2)
                        else f"replay_exit={replay_exit} (replay did not finish cleanly)"
                    ),
                )
            )
        if shape_issues:
            return checks

        held_missing_total = cur["held_missing_total"]
        held_missing = cur["held_missing"]
        damaged_total = cur["damaged_total"]
        damaged = cur["damaged"]
        other_bucket_total = cur["other_bucket_total"]
        other_bucket = cur["other_bucket"]
        unchecked_total = cur["unchecked_total"]
        unreadable = cur["unreadable"]
        unpublishable = cur["unpublishable"]
        twins = cur["twins"]
        # PostgreSQL restore step 6: damaged_unpublished must be the only non-empty list and unchecked_total must be 0.
        checks.extend(
            [
                CheckResult(
                    "held_missing_zero",
                    held_missing_total == 0 and len(held_missing) == 0,
                    f"held_missing_total={held_missing_total} listed={len(held_missing)}",
                ),
                CheckResult(
                    "damaged_zero",
                    damaged_total == 0 and len(damaged) == 0,
                    f"damaged_total={damaged_total} listed={len(damaged)}",
                ),
                CheckResult(
                    "other_bucket_zero",
                    other_bucket_total == 0 and len(other_bucket) == 0,
                    f"other_bucket_total={other_bucket_total} listed={len(other_bucket)}",
                ),
                CheckResult(
                    "unchecked_zero",
                    unchecked_total == 0,
                    f"unchecked_total={unchecked_total}"
                    if unchecked_total == 0
                    else f"unchecked_total={unchecked_total} (account for every unchecked extent before continuing per README restore step 6)",
                ),
                CheckResult("unreadable_empty", len(unreadable) == 0, f"unreadable={len(unreadable)}"),
                CheckResult("unpublishable_empty", len(unpublishable) == 0, f"unpublishable={len(unpublishable)}"),
                CheckResult("twins_empty", len(twins) == 0, f"twins={len(twins)}"),
            ]
        )
        entries = cur["damaged_unpublished"]
        if any(
            not isinstance(e, dict)
            or not isinstance(e.get("id"), str)
            or not e["id"].strip()
            or not isinstance(e.get("bucket"), str)
            or not e["bucket"].strip()
            or not isinstance(e.get("key"), str)
            or not e["key"].strip()
            for e in entries
        ):
            raise OpsRefusal("damaged_unpublished entries must be JSON objects with non-empty id, bucket, and key")
        prior_resolved: dict[str, str] = {}
        prior_resolved_entries: dict[str, dict] = {}
        prior_seen_ids: set[str] = set()
        prior_raw_entries: list[dict] = []
        if args.prior_report:
            prior = _load_replay_report(args.prior_report, label="prior replay report")
            if prior.get("command") == "ops_restore.py diff-damaged-unpublished":
                if prior.get("ok") is not True:
                    raise OpsRefusal("prior classification report did not succeed (ok != true)")
                p_actions = prior.get("actions") or []
                summary = p_actions[0].get("data") if p_actions and isinstance(p_actions[0], dict) else None
                if not isinstance(summary, dict):
                    raise OpsRefusal("prior classification report missing classification summary")
                if (summary.get("acknowledged_data_loss") or []) or (summary.get("unresolved") or []):
                    raise OpsRefusal("prior classification report contains acknowledged loss or unresolved entries")
                for group_key in ("resolved_unacknowledged", "known_unacknowledged"):
                    for rec in summary.get(group_key) or []:
                        if not isinstance(rec, dict) or not rec.get("id") or not str(rec.get("resolution") or "").strip():
                            raise OpsRefusal(f"prior classification report {group_key} entry missing id or resolution")
                        rid = str(rec["id"])
                        res_text = str(rec["resolution"]).strip()
                        if rid in prior_resolved and prior_resolved[rid] != res_text:
                            raise OpsRefusal(f"prior classification report contains conflicting entries for record {rid!r}")
                        prior_resolved[rid] = res_text
                        prior_resolved_entries[rid] = rec
                        prior_seen_ids.add(rid)
            else:
                prior_issues = _validate_replay_report_shape(prior)
                if prior_issues:
                    raise OpsRefusal(f"incomplete prior replay report: {', '.join(prior_issues)}")
                raw_prior = prior["damaged_unpublished"]
                if any(
                    not isinstance(e, dict)
                    or not isinstance(e.get("id"), str)
                    or not e["id"].strip()
                    or not isinstance(e.get("bucket"), str)
                    or not e["bucket"].strip()
                    or not isinstance(e.get("key"), str)
                    or not e["key"].strip()
                    for e in raw_prior
                ):
                    raise OpsRefusal(
                        "prior replay report damaged_unpublished entries must be JSON objects with non-empty id, bucket, and key"
                    )
                prior_raw_entries = list(raw_prior)
                prior_seen_ids = {str(e.get("id")) for e in prior_raw_entries if e.get("id")}
        ack_keys: set[tuple[str, str]] = set()
        ack_ids: set[str] = set()
        if args.ack_log:
            for lineno, s in enumerate(_read_lines(args.ack_log, label="ack log", allow_empty=True), 1):
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError as exc:
                    raise OpsRefusal(f"ack log line {lineno} invalid JSON: {exc.msg}") from exc
                if not isinstance(obj, dict):
                    raise OpsRefusal(f"ack log line {lineno} must be a JSON object")
                if "bucket" in obj and "key" in obj:
                    ack_keys.add((str(obj["bucket"]), str(obj["key"])))
                if obj.get("id"):
                    ack_ids.add(str(obj["id"]))
        res_by_id: dict[str, dict] = {}
        if args.resolutions_file:
            for rec in _load_resolutions(args.resolutions_file):
                res_by_id[str(rec["id"])] = rec

        acked: list[dict] = []
        known: list[dict] = []
        resolved_new: list[dict] = []
        unresolved: list[dict] = []
        cur_ids: set[str] = set()
        for e in entries:
            eid = str(e.get("id"))
            if e.get("id"):
                cur_ids.add(eid)
            res = res_by_id.get(eid)
            is_acked = (
                (str(e.get("bucket")), str(e.get("key"))) in ack_keys
                or eid in ack_ids
                or (res is not None and res.get("acknowledged") is True)
            )
            if is_acked:
                acked.append(e)
            elif res is not None and res.get("acknowledged") is False and str(res.get("resolution") or "").strip():
                resolved_new.append({**e, "resolution": str(res["resolution"]).strip(), "in_prior_report": eid in prior_seen_ids})
            elif eid in prior_resolved:
                known.append({**e, "resolution": prior_resolved[eid]})
            else:
                unresolved.append({**e, "in_prior_report": eid in prior_seen_ids})
        # Classify first-pass raw replay entries omitted by a later replay so unresolved/acked damage cannot vanish.
        for pe in prior_raw_entries:
            peid = str(pe.get("id"))
            if pe.get("id") and peid in cur_ids:
                continue
            res = res_by_id.get(peid) if pe.get("id") else None
            is_acked = (
                (str(pe.get("bucket")), str(pe.get("key"))) in ack_keys
                or (bool(pe.get("id")) and peid in ack_ids)
                or (res is not None and res.get("acknowledged") is True)
            )
            base_pe = {**pe, "in_prior_report": True, "in_current_report": False}
            if is_acked:
                acked.append(base_pe)
            elif res is not None and res.get("acknowledged") is False and str(res.get("resolution") or "").strip():
                resolved_new.append({**base_pe, "resolution": str(res["resolution"]).strip()})
            else:
                unresolved.append(base_pe)
        # Also catch new acknowledgment evidence contradicting an omitted entry from a prior classification report.
        for rid, rec in prior_resolved_entries.items():
            if rid in cur_ids:
                continue
            res = res_by_id.get(rid)
            is_acked = (
                (str(rec.get("bucket")), str(rec.get("key"))) in ack_keys
                or rid in ack_ids
                or (res is not None and res.get("acknowledged") is True)
            )
            if is_acked:
                acked.append({**rec, "in_prior_report": True, "in_current_report": False})
        # Never ignore acknowledged: true in --resolutions-file just because the ID is absent from the reports.
        for rid, rec in res_by_id.items():
            if rid in cur_ids or rid in prior_seen_ids:
                continue
            if rec.get("acknowledged") is True:
                acked.append({**rec, "in_prior_report": False, "in_current_report": False})
        ctx["summary"] = {
            "total": len(acked) + len(known) + len(resolved_new) + len(unresolved),
            "acknowledged_data_loss": acked,
            "known_unacknowledged": known,
            "resolved_unacknowledged": resolved_new,
            "unresolved": unresolved,
        }
        checks.append(
            CheckResult(
                "no_acknowledged_loss",
                len(acked) == 0,
                f"acknowledged_loss={len(acked)} known_unacked={len(known)} resolved={len(resolved_new)} unresolved={len(unresolved)}",
                data=ctx["summary"],
            )
        )
        checks.append(
            CheckResult(
                "all_entries_resolved",
                len(unresolved) == 0,
                "all damaged_unpublished entries resolved"
                if not unresolved
                else f"unresolved={len(unresolved)}; pass --resolutions-file or --prior-report after checking client ack logs",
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


def _probe_object(args: argparse.Namespace) -> CheckResult:
    """Read one object as an S3 client does. The S3 path refuses the admin bearer token."""
    path = args.probe_object_path
    bucket, sep, key = path[1:].partition("/") if path.startswith("/") else ("", "", "")
    if not path.startswith("/") or "?" in path or "#" in path or not (bucket and sep and key):
        raise OpsRefusal(
            "--probe-object-path must be /<bucket>/<key> (non-empty bucket and key, without a query): "
            "the command signs the request itself, so pass no presigned URL, and write %, ? and # in a key as %25, %3F and %23"
        )
    key_id, secret = read_s3_creds(args.s3_creds_file)
    client = AdminClient(args.base_url)
    url = client.base_url + urllib.parse.quote(path, safe="/%-_.~")
    resp = client.request("GET", url, headers=sign_s3_headers("GET", url, b"", key_id, secret), discard_body=True)
    detail = f"GET {path} as {key_id} -> HTTP {resp.status}"
    if resp.status != 200:
        code = re.search(r"<Code>([A-Za-z]+)</Code>", resp.text())
        detail += f" {code.group(1)}" if code else ""
        # The Worker answers NoSuchBucket for a key without a grant, so only NoSuchKey clears the credentials.
        if resp.status < 500 and not (code and code.group(1) == "NoSuchKey"):
            detail += "; before another replay, check the key, its grant on this bucket and this machine's clock"
    return CheckResult("recent_object_read", resp.status == 200, detail)


def cmd_verify_restore_post(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin) if args.pg_env else None
        status = client.get_status()
        ctx["status"] = status
        checks = check_admin_status(
            status,
            replay_unfinished=False,
            catalogue_rolled_back=False,
            catalogue_id_mismatch=False,
            write_fence_down=True,
        )
        if args.tenants_file and psql is None:
            checks.append(CheckResult("pg_env_for_tenants", False, "--pg-env is required when --tenants-file is supplied"))
        if args.disabled_tokens_file and psql is None:
            checks.append(CheckResult("pg_env_for_disabled_tokens", False, "--pg-env is required when --disabled-tokens-file is supplied"))
        if psql is not None:
            if not args.tenants_file and not args.no_post_restore_tenants:
                checks.append(
                    CheckResult(
                        "tenants_check_supplied",
                        False,
                        "pass --tenants-file <file> or --no-post-restore-tenants for PostgreSQL restore step 7",
                    )
                )
            if not args.disabled_tokens_file and not args.no_post_restore_disabled_tokens:
                checks.append(
                    CheckResult(
                        "disabled_tokens_check_supplied",
                        False,
                        "pass --disabled-tokens-file <file> or --no-post-restore-disabled-tokens for PostgreSQL restore step 7",
                    )
                )
        elif not any((args.tenants_file, args.disabled_tokens_file, args.revoked_keys_file, args.probe_object_path)):
            checks.append(
                CheckResult(
                    "verification_inputs_supplied",
                    False,
                    "supply PostgreSQL step 7 inputs (--pg-env with lists), --revoked-keys-file, "
                    "or --probe-object-path with --s3-creds-file",
                )
            )
        if args.revoked_keys_file:
            revoked = _read_lines(args.revoked_keys_file, label="revoked keys file")
            live = {k["access_key_id"] for k in client.list_all_keys()}
            leaked = sorted(set(revoked) & live)
            checks.append(CheckResult("revoked_keys_absent", not leaked, f"leaked={leaked}" if leaked else f"checked={len(revoked)}"))
        if psql is not None and args.tenants_file:
            refs = _read_lines(args.tenants_file, label="tenants file")
            missing = []
            for ref in refs:
                rows = psql.query_tsv(f"SELECT id FROM tenants WHERE external_ref = {sql_literal(ref)};")
                if not rows:
                    missing.append(ref)
            checks.append(CheckResult("post_restore_tenants_present", not missing, f"missing={len(missing)} checked={len(refs)}"))
        if psql is not None and args.disabled_tokens_file:
            digests = _read_lines(args.disabled_tokens_file, label="disabled tokens file")
            missing_tok = []
            for dig in digests:
                rows = psql.query_tsv(f"SELECT 1 FROM mgmt_tokens_disabled WHERE token_sha256 = {sql_literal(dig)};")
                if not rows:
                    missing_tok.append(dig[:12])
            checks.append(
                CheckResult("disabled_tokens_present", not missing_tok, f"missing={len(missing_tok)} checked={len(digests)}")
            )
        if bool(args.probe_object_path) != bool(args.s3_creds_file):
            checks.append(
                CheckResult("probe_inputs_paired", False, "--probe-object-path and --s3-creds-file are required together")
            )
        elif args.probe_object_path:
            checks.append(_probe_object(args))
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
    worker_dir = Path(args.worker_dir).resolve() if args.worker_dir else WORKER_DIR
    wrangler_bin = args.wrangler_bin
    if os.sep in wrangler_bin or (os.altsep and os.altsep in wrangler_bin):
        wrangler_bin = str(Path(wrangler_bin).resolve())

    def pre_check(ctx: dict) -> list[CheckResult]:
        checks = [
            CheckResult(
                "worker_dir_exists",
                worker_dir.is_dir(),
                f"worker_dir={worker_dir}" if worker_dir.is_dir() else f"worker directory missing: {worker_dir}",
            )
        ]
        names, secrets = _validate_kek_escrow(Path(args.escrow_file), args.active_version)
        ctx["names"] = names
        ctx["secrets"] = secrets
        checks.append(CheckResult("escrow_valid", True, f"validated {len(names)} KEK(s): {', '.join(names)}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        names: list[str] = ctx["names"]
        if dry_run:
            return [
                ActionRecord(
                    "wrangler secret put",
                    False,
                    f"would set {', '.join(names)}",
                    data={"names": names, "worker_dir": str(worker_dir)},
                )
            ]
        actions: list[ActionRecord] = ctx.setdefault("_actions", [])
        for name in names:
            try:
                proc = subprocess.run(
                    [wrangler_bin, "secret", "put", name, *wrangler_args],
                    input=ctx["secrets"][name],
                    cwd=str(worker_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError as exc:
                ctx.pop("secrets", None)
                raise OpsFailure(f"wrangler binary {wrangler_bin!r} failed: {exc.strerror or exc}") from exc
            if proc.returncode != 0:
                ctx.pop("secrets", None)
                raise OpsFailure(f"wrangler secret put {name} failed (exit {proc.returncode})")
            actions.append(ActionRecord(f"wrangler secret put {name}", True, "set via stdin"))
        ctx.pop("secrets", None)
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        try:
            proc = subprocess.run(
                [wrangler_bin, "secret", "list", "--format", "json", *wrangler_args],
                cwd=str(worker_dir),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            return [CheckResult("secret_list", False, f"wrangler binary failed: {exc.strerror or exc}")]
        if proc.returncode != 0:
            return [CheckResult("secret_list", False, f"wrangler secret list exited {proc.returncode}")]
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return [CheckResult("secret_list", False, f"wrangler secret list invalid JSON: {exc.msg}")]
        if not isinstance(parsed, list):
            return [CheckResult("secret_list", False, f"wrangler secret list returned {type(parsed).__name__}")]
        listed = {item["name"] for item in parsed if isinstance(item, dict) and "name" in item}
        missing = [n for n in ctx["names"] if n not in listed]
        return [CheckResult("keks_listed", not missing, "all KEKs present" if not missing else f"missing={missing}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        parts = ["python3", "ops/ops_restore.py", "restore-kek", "--escrow-file", "<prior-escrow-0600>"]
        if args.active_version is not None:
            parts.extend(["--active-version", str(args.active_version)])
        if args.worker_dir:
            parts.extend(["--worker-dir", shlex.quote(args.worker_dir)])
        if wrangler_bin != "wrangler":
            parts.extend(["--wrangler-bin", shlex.quote(wrangler_bin)])
        for warg in wrangler_args:
            parts.append(f"--wrangler-arg={shlex.quote(warg)}")
        return RollbackPlan(
            command=" ".join(parts),
            notes="Re-apply the prior 0600 escrow file against the same Worker target; never delete an active or historical KEK.",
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

    sp = sub.add_parser("resolve-other-bucket", help="Remove a stale empty recreated bucket under maintenance.", description=BUCKET_ID_NOTICE)
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--bucket", required=True)
    sp.add_argument("--replay-report", required=True)
    sp.add_argument(
        "--record-evidence",
        help="JSON array, JSONL, or {id: {bucket, bucket_id}} file mapping every other_bucket record ID to both bucket name and bucket_id.",
    )
    sp.add_argument("--pg-env", help="Optional 0600 PostgreSQL connection env file to verify stale bucket id.")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--replay-after-cmd", nargs="+", help="Optional command to rerun replay after DELETE.")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--retry-delay-s", type=float, default=1.0)
    sp.set_defaults(func=cmd_resolve_other_bucket)

    sp = sub.add_parser("diff-damaged-unpublished", help="Classify replay damaged_unpublished entries.")
    sp.add_argument("--report", required=True)
    sp.add_argument("--prior-report")
    sp.add_argument("--ack-log", help="JSONL file with {bucket, key} acknowledged writes.")
    sp.add_argument("--resolutions-file", help="JSON or JSONL file recording {id, acknowledged, resolution} per entry.")
    sp.add_argument("--replay-exit", type=int, default=None, help="Exit status of ops/catalog-replay.sh (0 or 2; never 3).")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_diff_damaged_unpublished)

    sp = sub.add_parser("verify-restore-post", help="Verify replay completion, point-reads, and revoked keys.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--tenants-file", help="Newline-separated post-restore external_ref values.")
    sp.add_argument("--no-post-restore-tenants", action="store_true", help="Confirm zero tenants were created after T.")
    sp.add_argument("--disabled-tokens-file", help="Newline-separated post-restore token_sha256 values.")
    sp.add_argument("--no-post-restore-disabled-tokens", action="store_true", help="Confirm zero mgmt tokens were disabled after T.")
    sp.add_argument("--revoked-keys-file", help="Newline-separated revoked access_key_id values.")
    sp.add_argument("--probe-object-path", help="Read this /<bucket>/<key> with a signed GET (needs --s3-creds-file).")
    sp.add_argument("--s3-creds-file", help="0600 file with ACCESS_KEY_ID and SECRET_ACCESS_KEY of a key that can read the object.")
    sp.add_argument("--dry-run", action="store_true")
    sp.add_argument("--retry-delay-s", type=float, default=1.0)
    sp.set_defaults(func=cmd_verify_restore_post)

    sp = sub.add_parser("restore-kek", help="Validate and restore VELMORA_KEK_* secrets from a 0600 escrow file.")
    sp.add_argument("--escrow-file", required=True)
    sp.add_argument("--active-version", type=int)
    sp.add_argument("--worker-dir", help="Worker directory for wrangler commands (defaults to workers/s3-bridge).")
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
