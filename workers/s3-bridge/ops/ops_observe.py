#!/usr/bin/env python3
"""Self-checking usage counters, Analytics Engine queries, wasm symbolication, CX probe, and recovery-site CLI."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.parse

OPS_DIR = Path(__file__).resolve().parent
WORKER_DIR = OPS_DIR.parent
sys.path.insert(0, str(OPS_DIR))
sys.path.insert(0, str(WORKER_DIR / "tools"))
from ops_lib import (  # noqa: E402
    ActionRecord,
    AdminClient,
    CheckResult,
    LOOPBACK_HOSTS,
    OpsFailure,
    OpsRefusal,
    PsqlRunner,
    RollbackPlan,
    check_admin_status,
    emit_report,
    json_object,
    read_json_file,
    read_s3_creds,
    read_secret_file,
    read_text_file,
    require_bool,
    require_list,
    require_nonneg_int,
    run_procedure,
    sign_s3_headers,
    sql_literal,
    write_private_file,
)

CX_PROBE_BUCKET = "velmora-cx-probe"
CX_PROBE_KEY = "fixture.txt"
CX_PROBE_BODY = b"velmora cx probe fixture v1\n"
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"


def _client(args: argparse.Namespace) -> AdminClient:
    token = read_secret_file(args.token_file, label="admin token file")
    return AdminClient(args.base_url, token, retry_delay_s=getattr(args, "retry_delay_s", 0.5))


def _sh_arg(val: str) -> str:
    return val if re.fullmatch(r"https?://[A-Za-z0-9._:/-]+", val) else shlex.quote(val)


def _read_ops_snapshot(client: AdminClient) -> dict:
    _, raw_snap = client.get_json("/_admin/ops-snapshot")
    snap = json_object(raw_snap, label="GET /_admin/ops-snapshot")
    seeded = require_bool(snap, "seeded", label="GET /_admin/ops-snapshot")
    recount = snap.get("recount")
    if recount is not None and not isinstance(recount, dict):
        raise OpsFailure("GET /_admin/ops-snapshot field 'recount' must be an object or null")
    last_recount = snap.get("last_recount")
    if last_recount is not None and not isinstance(last_recount, dict):
        raise OpsFailure("GET /_admin/ops-snapshot field 'last_recount' must be an object or null")
    return {"seeded": seeded, "recount": recount, "last_recount": last_recount}


def _recount_cmd(args: argparse.Namespace, *, adopt: bool = False, restart: bool = False) -> str:
    parts = [
        "python3",
        "ops/ops_observe.py",
        "usage-recount",
        "--base-url",
        _sh_arg(args.base_url),
        "--token-file",
        _sh_arg(args.token_file),
    ]
    if args.steps != 4:
        parts.extend(["--steps", str(args.steps)])
    if args.chunk != 2000:
        parts.extend(["--chunk", str(args.chunk)])
    if restart:
        parts.append("--restart")
    if adopt:
        parts.append("--adopt")
    return " ".join(parts)


def _new_last_recount(before: dict | None, after: dict | None) -> dict | None:
    if isinstance(after, dict) and after != before:
        return after
    return None


def cmd_usage_recount(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        status = client.get_status()
        snap_before = _read_ops_snapshot(client)
        ctx["seeded_before"] = snap_before["seeded"]
        ctx["recount_before"] = snap_before["recount"]
        ctx["last_recount_before"] = snap_before["last_recount"]
        rec_running = bool((snap_before["recount"] or {}).get("running"))
        return [
            *check_admin_status(status, maintenance="off", replay_unfinished=False),
            CheckResult("ops_snapshot_before", True, f"seeded={snap_before['seeded']} recount_running={rec_running}"),
            CheckResult("steps_valid", 1 <= args.steps <= 16, f"steps={args.steps}"),
            CheckResult("chunk_valid", 1 <= args.chunk <= 4000, f"chunk={args.chunk}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        params = {"steps": str(args.steps), "chunk": str(args.chunk)}
        if args.adopt:
            params["adopt"] = "1"
        if args.restart:
            params["restart"] = "1"
        qs = urllib.parse.urlencode(params)
        if dry_run:
            return [ActionRecord(f"POST /_admin/usage/recount?{qs}", False, "planned recount loop")]
        client: AdminClient = ctx["client"]
        calls = 0
        finished = False
        partial = ctx.setdefault("_actions", [])
        ctx["recount_sent"] = True
        try:
            while calls < args.max_calls:
                call_qs = qs if calls == 0 else urllib.parse.urlencode({"steps": str(args.steps), "chunk": str(args.chunk), **({"adopt": "1"} if args.adopt else {})})
                resp = client.request("POST", f"/_admin/usage/recount?{call_qs}")
                if resp.status != 200:
                    raise OpsFailure(f"POST /_admin/usage/recount returned HTTP {resp.status}: {resp.text()[:240]}")
                body = json_object(resp.json(), label="POST /_admin/usage/recount")
                if "finished" not in body:
                    raise OpsFailure("POST /_admin/usage/recount missing field 'finished'")
                fin_raw = body["finished"]
                if fin_raw is not None and not isinstance(fin_raw, (bool, dict)):
                    raise OpsFailure("POST /_admin/usage/recount field 'finished' must be null, object, or boolean")
                if isinstance(fin_raw, dict) and "adopted" in fin_raw and not isinstance(fin_raw["adopted"], bool):
                    raise OpsFailure("POST /_admin/usage/recount field 'finished.adopted' must be a boolean")
                if "rows" in body:
                    require_nonneg_int(body, "rows", label="POST /_admin/usage/recount")
                if "started" in body and not isinstance(body["started"], bool):
                    raise OpsFailure("POST /_admin/usage/recount field 'started' must be a boolean")
                if isinstance(body.get("recount"), dict):
                    ctx["last_recount_state"] = body["recount"]
                if isinstance(body.get("last_recount"), dict):
                    ctx["last_recount_record"] = body["last_recount"]
                calls += 1
                step_fin = fin_raw is True or isinstance(fin_raw, dict)
                partial.append(ActionRecord(f"POST /_admin/usage/recount (call {calls})", True, f"finished={step_fin}"))
                if step_fin:
                    finished = True
                    ctx["adopted"] = fin_raw.get("adopted") if isinstance(fin_raw, dict) else None
                    ctx["finished_payload"] = fin_raw
                    break
        except OpsFailure as exc:
            ctx["recount_error"] = str(exc)
            try:
                snap_after = _read_ops_snapshot(client)
            except OpsFailure as snap_exc:
                ctx["snapshot_after"] = None
                ctx["new_last_recount"] = None
                partial.append(
                    ActionRecord(
                        "GET /_admin/ops-snapshot (after error)",
                        False,
                        f"snapshot unavailable: {snap_exc}",
                    )
                )
                raise OpsFailure(
                    f"{exc}; outcome unknown because GET /_admin/ops-snapshot failed ({snap_exc}). "
                    "Inspect GET /_admin/ops-snapshot before re-running usage-recount."
                ) from exc
            ctx["snapshot_after"] = snap_after
            new_last = _new_last_recount(ctx.get("last_recount_before"), snap_after.get("last_recount"))
            ctx["new_last_recount"] = new_last
            rec_state = snap_after.get("recount")
            partial.append(
                ActionRecord(
                    "GET /_admin/ops-snapshot (after error)",
                    True,
                    f"seeded={snap_after['seeded']} new_last_recount={bool(new_last)} recount_running={bool((rec_state or {}).get('running'))}",
                    data=snap_after,
                )
            )
            if isinstance(new_last, dict):
                last_adopted = new_last.get("adopted")
                if last_adopted is True:
                    raise OpsFailure(
                        f"{exc}; GET /_admin/ops-snapshot shows a new finished recount "
                        f"(adopted=true, rows={new_last.get('rows')}, drift={new_last.get('drift')}) — counters were replaced."
                    ) from exc
                if last_adopted is False:
                    if args.adopt:
                        restart_cmd = _recount_cmd(args, adopt=True, restart=True)
                        raise OpsFailure(
                            f"{exc}; GET /_admin/ops-snapshot shows a new finished recount (adopted=false); "
                            f"counters were not changed. Run `{restart_cmd}`."
                        ) from exc
                    raise OpsFailure(
                        f"{exc}; GET /_admin/ops-snapshot shows a new finished comparison recount "
                        f"(adopted=false, rows={new_last.get('rows')}, drift={new_last.get('drift')}) — counters were not changed."
                    ) from exc
            if isinstance(rec_state, dict) and rec_state.get("running") is True:
                if args.adopt and rec_state.get("adopt") is True:
                    continue_cmd = _recount_cmd(args, adopt=True, restart=False)
                    raise OpsFailure(
                        f"{exc}; GET /_admin/ops-snapshot shows the adopting recount is still running "
                        f"(rows_seen={rec_state.get('rows_seen')}). Run `{continue_cmd}` (without --restart) to continue."
                    ) from exc
                if args.adopt and rec_state.get("adopt") is False:
                    restart_cmd = _recount_cmd(args, adopt=True, restart=True)
                    raise OpsFailure(
                        f"{exc}; GET /_admin/ops-snapshot shows an open comparison pass "
                        f"(adopt=false, rows_seen={rec_state.get('rows_seen')}). Run `{restart_cmd}`."
                    ) from exc
                if not args.adopt:
                    if rec_state.get("adopt") is False or ctx.get("seeded_before") is False:
                        plain_cmd = _recount_cmd(args, adopt=False, restart=False)
                        raise OpsFailure(
                            f"{exc}; GET /_admin/ops-snapshot shows the recount is still running "
                            f"(rows_seen={rec_state.get('rows_seen')}, adopt={rec_state.get('adopt')}). "
                            f"Run `{plain_cmd}` (without --restart) to continue."
                        ) from exc
                    raise OpsFailure(
                        f"{exc}; GET /_admin/ops-snapshot shows an open adopting pass "
                        f"(adopt=true, rows_seen={rec_state.get('rows_seen')}); continuing without --restart "
                        "will replace live totals, or run with --restart for a fresh comparison pass."
                    ) from exc
            raise OpsFailure(
                f"{exc}; outcome unknown — GET /_admin/ops-snapshot did not confirm a new finished recount or running pass. "
                "Inspect GET /_admin/ops-snapshot before re-running usage-recount."
            ) from exc
        if not finished:
            try:
                snap_after = _read_ops_snapshot(client)
                ctx["snapshot_after"] = snap_after
                ctx["new_last_recount"] = _new_last_recount(ctx.get("last_recount_before"), snap_after.get("last_recount"))
            except OpsFailure:
                ctx["snapshot_after"] = None
        ctx["recount_calls"] = calls
        ctx["finished"] = finished
        return [
            ActionRecord(
                "POST /_admin/usage/recount",
                True,
                f"calls={calls} finished={finished} adopted={ctx.get('adopted')}",
                data={
                    "calls": calls,
                    "finished": finished,
                    "adopted": ctx.get("adopted"),
                    "finished_payload": ctx.get("finished_payload"),
                },
            )
        ]

    def post_check(ctx: dict) -> list[CheckResult]:
        snap = _read_ops_snapshot(ctx["client"])
        seeded = snap["seeded"]
        finished = bool(ctx.get("finished"))
        checks = [
            CheckResult("recount_finished", finished, f"finished={finished}"),
            CheckResult("counters_seeded", seeded, f"seeded={seeded}"),
        ]
        if args.adopt:
            continue_cmd = _recount_cmd(args, adopt=True, restart=False)
            restart_cmd = _recount_cmd(args, adopt=True, restart=True)
            if finished:
                adopted = ctx.get("adopted")
                if adopted is True:
                    adopt_detail = "finished.adopted=true (counters updated)"
                elif adopted is False:
                    adopt_detail = (
                        "finished.adopted=false; an earlier comparison pass was already open so the server ignored "
                        f"adopt=1 and the counters were not changed. Run `{restart_cmd}` (or rerun with --adopt now that "
                        "the comparison pass has ended) to replace the counters."
                    )
                else:
                    adopt_detail = (
                        f"finished.adopted={adopted!r}; outcome unconfirmed — inspect GET /_admin/ops-snapshot "
                        f"before deciding whether to run `{restart_cmd}`."
                    )
                checks.append(CheckResult("counters_adopted", adopted is True, adopt_detail))
            else:
                rec_state = (ctx.get("snapshot_after") or snap).get("recount") or ctx.get("last_recount_state")
                if isinstance(rec_state, dict) and rec_state.get("running") is True and rec_state.get("adopt") is True:
                    adopt_detail = (
                        f"adopting recount is still running (rows_seen={rec_state.get('rows_seen')}); "
                        f"run `{continue_cmd}` (without --restart) to continue it."
                    )
                elif isinstance(rec_state, dict) and rec_state.get("running") is True and rec_state.get("adopt") is False:
                    adopt_detail = (
                        f"an open comparison pass (adopt=false, rows_seen={rec_state.get('rows_seen')}) is running "
                        f"so adopt=1 was ignored; run `{restart_cmd}` to restart as an adopting pass."
                    )
                else:
                    adopt_detail = (
                        "recount did not finish and running state is unconfirmed; inspect GET /_admin/ops-snapshot "
                        f"before re-running `{continue_cmd}`."
                    )
                checks.append(CheckResult("counters_adopted", False, adopt_detail))
        return checks

    def rollback_builder(ctx: dict) -> RollbackPlan:
        seeded_before = ctx.get("seeded_before")
        usage_off_cmd = (
            f"python3 ops/ops_observe.py usage-off --base-url {_sh_arg(args.base_url)} "
            f"--token-file {_sh_arg(args.token_file)}"
        )
        continue_cmd = _recount_cmd(args, adopt=True, restart=False)
        restart_cmd = _recount_cmd(args, adopt=True, restart=True)
        snap_after = ctx.get("snapshot_after")
        new_last = ctx.get("new_last_recount")
        err_rec_state = snap_after.get("recount") if isinstance(snap_after, dict) else None
        loop_rec_state = (snap_after or {}).get("recount") or ctx.get("last_recount_state")

        if args.dry_run:
            if seeded_before is False:
                return RollbackPlan(
                    command=usage_off_cmd,
                    notes="POST /_admin/usage/off disables usage counters cleanly (counters were off before this run).",
                    automated=True,
                )
            if seeded_before is True:
                will_adopt = args.adopt or (
                    not args.restart
                    and isinstance(ctx.get("recount_before"), dict)
                    and ctx["recount_before"].get("running") is True
                    and ctx["recount_before"].get("adopt") is True
                )
                if will_adopt:
                    return RollbackPlan(
                        command="No automated rollback: counters are already on, so this pass will replace live totals without saving the previous ones.",
                        notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                        automated=False,
                    )
                return RollbackPlan(
                    command="No rollback needed: counters are already on and plain usage-recount does not replace live totals.",
                    notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                    automated=False,
                )
            return RollbackPlan(
                command="Counter state before dry-run is unknown; inspect GET /_admin/ops-snapshot before acting.",
                automated=False,
            )

        if not ctx.get("recount_sent"):
            return RollbackPlan(command="Nothing was changed; no rollback required.", automated=False)

        if ctx.get("recount_error"):
            if isinstance(new_last, dict):
                if new_last.get("adopted") is True:
                    if seeded_before is False:
                        return RollbackPlan(
                            command=usage_off_cmd,
                            notes="GET /_admin/ops-snapshot shows the recount finished with adopted=true and seeded counters from off.",
                            automated=True,
                        )
                    return RollbackPlan(
                        command=(
                            "No automated rollback: GET /_admin/ops-snapshot shows the recount finished with "
                            "adopted=true and replaced live totals that were already on."
                        ),
                        notes=(
                            f"last_recount rows={new_last.get('rows')} drift={new_last.get('drift')}. "
                            "Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on)."
                        ),
                        automated=False,
                    )
                if new_last.get("adopted") is False:
                    if args.adopt:
                        return RollbackPlan(
                            command=restart_cmd,
                            notes="GET /_admin/ops-snapshot shows the recount finished with adopted=false; counters were not changed because an earlier comparison pass was open.",
                            automated=True,
                        )
                    return RollbackPlan(
                        command="No rollback needed: GET /_admin/ops-snapshot shows the comparison pass finished with adopted=false and did not replace live totals.",
                        automated=False,
                    )
            if isinstance(err_rec_state, dict) and err_rec_state.get("running") is True:
                if args.adopt and err_rec_state.get("adopt") is True:
                    return RollbackPlan(
                        command=continue_cmd,
                        notes=f"GET /_admin/ops-snapshot shows the adopting recount is still running (rows_seen={err_rec_state.get('rows_seen')}); rerun without --restart to continue.",
                        automated=True,
                    )
                if args.adopt and err_rec_state.get("adopt") is False:
                    return RollbackPlan(
                        command=restart_cmd,
                        notes="An open comparison pass (adopt=false) is running, so adopt=1 was ignored; --restart --adopt restarts from zero as an adopting pass.",
                        automated=True,
                    )
                if not args.adopt:
                    if err_rec_state.get("adopt") is False or seeded_before is False:
                        return RollbackPlan(
                            command=_recount_cmd(args, adopt=False, restart=False),
                            notes=f"GET /_admin/ops-snapshot shows the recount is still running (rows_seen={err_rec_state.get('rows_seen')}, adopt={err_rec_state.get('adopt')}); rerun without --restart to continue.",
                            automated=True,
                        )
                    return RollbackPlan(
                        command="An open adopting pass (adopt=true) is still running; inspect GET /_admin/ops-snapshot before deciding whether to continue or restart.",
                        notes=f"rows_seen={err_rec_state.get('rows_seen')}. Continuing without --restart will replace live totals; pass --restart for a fresh comparison pass.",
                        automated=False,
                    )
            return RollbackPlan(
                command="Outcome unknown; inspect GET /_admin/ops-snapshot (recount and last_recount) before re-running usage-recount.",
                notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                automated=False,
            )

        if not ctx.get("finished"):
            if args.adopt:
                if isinstance(loop_rec_state, dict) and loop_rec_state.get("running") is True and loop_rec_state.get("adopt") is True:
                    return RollbackPlan(
                        command=continue_cmd,
                        notes=f"Adopting recount is still running (rows_seen={loop_rec_state.get('rows_seen')}); rerun without --restart to continue.",
                        automated=True,
                    )
                if isinstance(loop_rec_state, dict) and loop_rec_state.get("running") is True and loop_rec_state.get("adopt") is False:
                    return RollbackPlan(
                        command=restart_cmd,
                        notes="An open comparison pass (adopt=false) is running, so adopt=1 was ignored; --restart --adopt restarts from zero as an adopting pass.",
                        automated=True,
                    )
                return RollbackPlan(
                    command="Recount did not finish and running state is unconfirmed; inspect GET /_admin/ops-snapshot before re-running.",
                    notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                    automated=False,
                )
            if isinstance(loop_rec_state, dict) and loop_rec_state.get("running") is True:
                if loop_rec_state.get("adopt") is True and seeded_before is True:
                    return RollbackPlan(
                        command="An open adopting pass (adopt=true) is still running; inspect GET /_admin/ops-snapshot before deciding whether to continue or restart.",
                        notes=f"rows_seen={loop_rec_state.get('rows_seen')}. Continuing without --restart will replace live totals; pass --restart for a fresh comparison pass.",
                        automated=False,
                    )
                return RollbackPlan(
                    command=_recount_cmd(args, adopt=False, restart=False),
                    notes=f"Comparison recount is still running (rows_seen={loop_rec_state.get('rows_seen')}); rerun to continue.",
                    automated=True,
                )
            return RollbackPlan(
                command="Recount did not finish and running state is unconfirmed; inspect GET /_admin/ops-snapshot before re-running.",
                automated=False,
            )

        if args.adopt and ctx.get("adopted") is False:
            return RollbackPlan(
                command=restart_cmd,
                notes="Counters were not changed (finished.adopted=false) because an earlier comparison pass was already open so adopt=1 was ignored; --restart --adopt (or a second --adopt run now that the pass ended) updates the counters.",
                automated=True,
            )
        if args.adopt and ctx.get("adopted") is not True:
            return RollbackPlan(
                command="Outcome unconfirmed (finished.adopted was not a boolean); inspect GET /_admin/ops-snapshot before acting.",
                notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                automated=False,
            )
        if seeded_before is False:
            return RollbackPlan(
                command=usage_off_cmd,
                notes="POST /_admin/usage/off disables usage counters cleanly (counters were off before this run).",
                automated=True,
            )
        if seeded_before is True:
            if ctx.get("adopted") is True:
                return RollbackPlan(
                    command="No automated rollback: counters were already on before this recount replaced live totals (finished.adopted=true), and previous totals were not saved.",
                    notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                    automated=False,
                )
            if ctx.get("adopted") is False:
                return RollbackPlan(
                    command="No rollback needed: counters were already on and this recount finished with adopted=false without replacing live totals.",
                    notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                    automated=False,
                )
            return RollbackPlan(
                command="No automated rollback: counters were already on and finished.adopted was not reported; inspect GET /_admin/ops-snapshot before acting.",
                notes="Do not run usage-off (it turns seeded=false and can cause 503s when tenant quotas are on).",
                automated=False,
            )
        return RollbackPlan(
            command="Counter state before this run was unknown; inspect GET /_admin/ops-snapshot before deciding whether to run usage-off.",
            automated=False,
        )

    code, report = run_procedure(
        "ops_observe.py usage-recount",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_usage_off(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        status = client.get_status()
        snap_before = _read_ops_snapshot(client)
        ctx["seeded_before"] = snap_before["seeded"]
        return [
            *check_admin_status(status, maintenance="off", replay_unfinished=False),
            CheckResult("ops_snapshot_before", True, f"seeded={snap_before['seeded']}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [ActionRecord("POST /_admin/usage/off", False, "planned disabling usage counters")]
        client: AdminClient = ctx["client"]
        partial = ctx.setdefault("_actions", [])
        ctx["usage_off_sent"] = True
        try:
            resp = client.request("POST", "/_admin/usage/off")
            if resp.status != 200:
                raise OpsFailure(f"POST /_admin/usage/off returned HTTP {resp.status}: {resp.text()[:240]}")
        except OpsFailure as exc:
            ctx["usage_off_error"] = str(exc)
            try:
                snap_after = _read_ops_snapshot(client)
            except OpsFailure as snap_exc:
                ctx["snapshot_after"] = None
                partial.append(
                    ActionRecord(
                        "GET /_admin/ops-snapshot (after error)",
                        False,
                        f"snapshot unavailable: {snap_exc}",
                    )
                )
                raise OpsFailure(
                    f"{exc}; outcome unknown because GET /_admin/ops-snapshot failed ({snap_exc}). "
                    "Inspect GET /_admin/ops-snapshot before re-running usage-off or usage-recount."
                ) from exc
            ctx["snapshot_after"] = snap_after
            partial.append(
                ActionRecord(
                    "GET /_admin/ops-snapshot (after error)",
                    True,
                    f"seeded={snap_after['seeded']}",
                    data=snap_after,
                )
            )
            if snap_after["seeded"] is True:
                raise OpsFailure(f"{exc}; GET /_admin/ops-snapshot shows seeded=true — counters are still on.") from exc
            raise OpsFailure(f"{exc}; GET /_admin/ops-snapshot shows seeded=false — counters were turned off.") from exc
        return [ActionRecord("POST /_admin/usage/off", True, "counters off")]

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        _, raw_buckets = client.get_json("/_admin/usage/buckets")
        buckets = json_object(raw_buckets, label="GET /_admin/usage/buckets")
        seeded = require_bool(buckets, "seeded", label="GET /_admin/usage/buckets")
        return [CheckResult("counters_disabled", not seeded, f"seeded={seeded}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        seeded_before = ctx.get("seeded_before")
        recount_cmd = (
            f"python3 ops/ops_observe.py usage-recount --base-url {_sh_arg(args.base_url)} "
            f"--token-file {_sh_arg(args.token_file)}"
        )
        if not args.dry_run and not ctx.get("usage_off_sent"):
            return RollbackPlan(command="Nothing was changed; no rollback required.", automated=False)
        if ctx.get("usage_off_error"):
            snap_after = ctx.get("snapshot_after")
            if isinstance(snap_after, dict) and snap_after.get("seeded") is True:
                return RollbackPlan(
                    command="Counters are still on (GET /_admin/ops-snapshot shows seeded=true); no rollback required.",
                    automated=False,
                )
            if isinstance(snap_after, dict) and snap_after.get("seeded") is False:
                if seeded_before is True:
                    return RollbackPlan(
                        command=recount_cmd,
                        notes="Re-seed usage counters via usage-recount. Note: usage-off zeroes hourly event totals, which usage-recount cannot restore.",
                        automated=True,
                    )
                return RollbackPlan(
                    command="Counters were already off; no rollback required.",
                    automated=False,
                )
            return RollbackPlan(
                command="Outcome unknown; inspect GET /_admin/ops-snapshot (seeded) before deciding whether to run usage-recount.",
                automated=False,
            )
        if seeded_before is True:
            return RollbackPlan(
                command=recount_cmd,
                notes="Re-seed usage counters via usage-recount. Note: usage-off zeroes hourly event totals, which usage-recount cannot restore.",
                automated=True,
            )
        if seeded_before is False:
            return RollbackPlan(
                command="Counters were already off; no rollback required.",
                automated=False,
            )
        return RollbackPlan(
            command="Counter state before this run was unknown; inspect GET /_admin/ops-snapshot before deciding whether to run usage-recount.",
            automated=False,
        )

    code, report = run_procedure(
        "ops_observe.py usage-off",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _analytics_sql(query_name: str, dataset: str, hours: int) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_]+", dataset):
        raise OpsRefusal(f"invalid dataset identifier: {dataset}")
    if query_name == "5xx":
        return (
            "SELECT double1 AS status, blob3 AS route, blob4 AS operation, blob6 AS stage, "
            "blob7 AS error_class, blob8 AS cause, blob9 AS provider_code, blob10 AS tenant_bucket, "
            f"SUM(_sample_interval) AS requests FROM {dataset} "
            f"WHERE timestamp >= NOW() - INTERVAL '{hours}' HOUR AND index1 = 'req.error.v1' "
            "GROUP BY status, route, operation, stage, error_class, cause, provider_code, tenant_bucket "
            "ORDER BY requests DESC LIMIT 100"
        )
    if query_name == "failure-stages":
        return (
            "SELECT blob2 AS method, blob6 AS stage, blob7 AS size_class, blob8 AS tier, "
            f"SUM(_sample_interval * double5) AS requests FROM {dataset} "
            f"WHERE timestamp >= NOW() - INTERVAL '{hours}' HOUR AND index1 = 'req' AND blob4 = 's3' AND double1 >= 500 "
            "GROUP BY method, stage, size_class, tier ORDER BY requests DESC LIMIT 100"
        )
    if query_name == "r2-per-tb":
        return (
            "SELECT "
            "SUM(CASE WHEN index1 = 'get.r2.v1' THEN _sample_interval * (double1 + double2 + double3 + double4) ELSE 0 END) AS read_ops, "
            "SUM(CASE WHEN index1 = 'get.r2.v1' THEN _sample_interval * (double5 + double6 + double7 + double8) ELSE 0 END) AS write_ops, "
            "SUM(CASE WHEN index1 = 'get.body.v1' THEN _sample_interval * double1 ELSE 0 END) AS body_bytes "
            f"FROM {dataset} WHERE timestamp >= NOW() - INTERVAL '{hours}' HOUR "
            "AND index1 IN ('get.r2.v1', 'get.body.v1')"
        )
    if query_name == "r2-per-req":
        return (
            "SELECT blob2 AS operation, SUM(_sample_interval) AS requests, "
            "SUM(_sample_interval * (double1 + double2 + double3 + double4 + double5 + double6 + double7 + double8 + double9 + double10)) AS r2_ops "
            f"FROM {dataset} WHERE timestamp >= NOW() - INTERVAL '{hours}' HOUR AND index1 = 'metadata.r2.v1' "
            "GROUP BY operation"
        )
    # entry.mjs writes blob8='Thrown' on caught JS traps; also check Workers Analytics scriptThrewException.
    return (
        f"SELECT blob3 AS route, blob7 AS error_class, blob8 AS cause, SUM(_sample_interval) AS errors FROM {dataset} "
        f"WHERE timestamp >= NOW() - INTERVAL '{hours}' HOUR AND index1 = 'req.error.v1' AND blob8 = 'Thrown' "
        "GROUP BY route, error_class, cause"
    )


def cmd_analytics(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        sql = _analytics_sql(args.query, args.dataset, args.hours)
        ctx["sql"] = sql
        checks = [CheckResult("query_built", True, f"query={args.query} dataset={args.dataset} hours={args.hours}")]
        if not args.dry_run and (not args.cf_account_id or not args.cf_token_file):
            checks.append(CheckResult("cf_credentials", False, "--cf-account-id and --cf-token-file required without --dry-run"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        extra_data: dict = {"sql": ctx["sql"]}
        if args.query == "triage-exception":
            extra_data["workers_analytics_graphql_metric"] = "scriptThrewException grouped by version and UTC minute"
        if dry_run:
            return [ActionRecord("Analytics Engine SQL", False, "planned read-only query", data=extra_data)]
        token = read_secret_file(args.cf_token_file, label="Cloudflare analytics token")
        client = AdminClient(args.cf_api_base, token)
        resp = client.request(
            "POST",
            f"/accounts/{args.cf_account_id}/analytics_engine/sql",
            raw_body=ctx["sql"].encode("utf-8"),
            headers={"Content-Type": "text/plain"},
        )
        if resp.status != 200:
            raise OpsFailure(f"Analytics Engine SQL returned HTTP {resp.status}: {resp.text()[:240]}")
        data = json_object(resp.json(), label="Analytics Engine SQL")
        rows = require_list(data, "data", label="Analytics Engine SQL")
        ctx["rows"] = [json_object(r, label=f"Analytics Engine SQL row[{i}]") for i, r in enumerate(rows)]
        extra_data["rows"] = ctx["rows"]
        return [ActionRecord("Analytics Engine SQL", True, f"rows={len(ctx['rows'])}", data=extra_data)]

    def post_check(ctx: dict) -> list[CheckResult]:
        rows = ctx.get("rows") or []
        if args.query == "r2-per-req":
            nonzero: list[dict] = []
            for idx, r in enumerate(rows):
                if "r2_ops" not in r:
                    raise OpsFailure(f"Analytics Engine SQL row[{idx}] missing numeric field 'r2_ops'")
                raw_ops = r["r2_ops"]
                if isinstance(raw_ops, bool) or raw_ops is None:
                    raise OpsFailure(f"Analytics Engine SQL row[{idx}] field 'r2_ops' must be numeric, got {raw_ops!r}")
                try:
                    ops_val = float(raw_ops)
                except (ValueError, TypeError) as exc:
                    raise OpsFailure(f"Analytics Engine SQL row[{idx}] field 'r2_ops' must be numeric, got {raw_ops!r}") from exc
                if not math.isfinite(ops_val):
                    raise OpsFailure(f"Analytics Engine SQL row[{idx}] field 'r2_ops' must be finite, got {raw_ops!r}")
                if ops_val != 0.0:
                    nonzero.append(r)
            return [CheckResult("metadata_zero_r2_ops", not nonzero, f"nonzero_metadata_ops={len(nonzero)}")]
        return [CheckResult("analytics_rows_returned", isinstance(rows, list), f"rows={len(rows)}")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Read-only Analytics Engine query; no rollback required.")

    code, report = run_procedure(
        f"ops_observe.py analytics ({args.query})",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_request_lookup(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        ray = args.request_id.strip()
        # Strip trailing 3-4 char colo suffix unless it ends with -local.
        if not ray.endswith("-local") and "-" in ray:
            head, tail = ray.rsplit("-", 1)
            if 3 <= len(tail) <= 4 and tail.isalpha():
                ray = head
        bucket_hash = hashlib.sha256(args.bucket.encode("utf-8")).hexdigest()[:16] if args.bucket else None
        raw_wrangler = read_text_file(WORKER_DIR / "wrangler.toml", label="wrangler.toml")
        try:
            wrangler = tomllib.loads(raw_wrangler)
        except tomllib.TOMLDecodeError as exc:
            raise OpsRefusal(f"wrangler.toml is not valid TOML: {exc}") from exc
        logs_enabled = bool(((wrangler.get("observability") or {}).get("logs") or {}).get("enabled", False))
        ctx["lookup"] = {
            "requestId": ray,
            "bucketHash": bucket_hash,
            "filter": f"requestId == {ray}",
            "wrangler_observability_logs_enabled": logs_enabled,
        }
        return [
            CheckResult("request_id_normalized", bool(ray), f"requestId={ray}"),
            CheckResult(
                "observability_policy_reported",
                True,
                f"wrangler.toml [observability.logs].enabled={logs_enabled} (use private telemetry collector when false)",
            ),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("build request lookup filter", False, "read-only derivation", data=ctx["lookup"])]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("filter_ready", bool(ctx["lookup"]["requestId"]), ctx["lookup"]["filter"])]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Read-only lookup helper; no rollback required.")

    code, report = run_procedure(
        "ops_observe.py request-lookup",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _visible_ascii(value: str) -> bool:
    return all("!" <= c <= "~" for c in value)


def _valid_object_path(path: str) -> bool:
    if not path.startswith("/") or any(c in path for c in "?#\\") or not _visible_ascii(path):
        return False
    bucket, sep, key = path[1:].partition("/")
    return bool(bucket and sep and key)


def _key_unused(url: str, key_id: str, secret: str) -> CheckResult:
    """A probe PUT must not replace an object, so anything but a 404 refuses the key."""
    head = AdminClient(url).request("HEAD", url, headers=sign_s3_headers("HEAD", url, b"", key_id, secret))
    detail = {
        200: "an object is already there and the probe would replace it, so pick an unused key",
        404: "no object there",
    }.get(head.status, "could not check that the key is unused")
    return CheckResult("target_key_unused", head.status == 404, f"HEAD {urllib.parse.urlsplit(url).path} -> HTTP {head.status}: {detail}")


def cmd_put_timing(args: argparse.Namespace) -> int:
    url = args.base_url.rstrip("/") + args.object_path

    def pre_check(ctx: dict) -> list[CheckResult]:
        checks = [
            CheckResult(
                "target_path_valid",
                _valid_object_path(args.object_path),
                f"path={args.object_path} (use /<bucket>/<key> without query or fragment, "
                "percent-encode backslashes, spaces, controls and non-ASCII)",
            ),
            CheckResult("payload_within_extent", 0 <= args.bytes <= 16 * 1024 * 1024, f"bytes={args.bytes}"),
        ]
        if not args.dry_run:
            kid, sec = read_s3_creds(args.s3_creds_file) if args.s3_creds_file else ("", "")
            ctx["s3_creds"] = (kid, sec)
            checks.append(CheckResult("s3_creds_loaded", bool(kid and sec), "0600 S3 SigV4 credentials required"))
            if all(c.ok for c in checks):
                checks.append(_key_unused(url, kid, sec))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            cleanup = "the object is kept" if args.keep_object else "then DELETE it with If-Match"
            plan = f"planned: refuse if an object is already there, PUT {args.bytes} bytes with x-kofra-timing and If-None-Match: *, {cleanup}"
            return [ActionRecord(f"PUT {args.object_path}", False, f"{plan}. A dry run does not check the key")]
        kid, sec = ctx["s3_creds"]
        client = AdminClient(args.base_url)
        payload = b"t" * args.bytes
        put_headers = sign_s3_headers("PUT", url, payload, kid, sec, extra={"x-kofra-timing": "1", "if-none-match": "*"})
        ctx["put_sent"] = True
        t0 = time.monotonic()
        resp = client.request("PUT", url, raw_body=payload, headers=put_headers)
        wall_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if resp.status == 412:
            ctx["put_rejected"] = True
            raise OpsFailure(
                f"PUT {args.object_path} returned HTTP 412 (key became occupied after HEAD; existing object untouched)"
            )
        if resp.status == 501:
            ctx["put_rejected"] = True
            raise OpsFailure(
                f"PUT {args.object_path} returned HTTP 501 (conditional If-None-Match: * writes are unsupported; aborting probe)"
            )
        if resp.status not in (200, 201):
            if 400 <= resp.status < 500:
                ctx["put_rejected"] = True
            raise OpsFailure(f"PUT {args.object_path} returned HTTP {resp.status}")
        etag = (resp.headers.get("etag") or "").strip()
        ctx["put_etag"] = etag or None
        st = resp.headers.get("server-timing", "")
        hops = {}
        for part in st.split(","):
            m = re.match(r"\s*([a-zA-Z0-9_-]+)\s*;\s*dur=([0-9]+(?:\.[0-9]+)?)", part)
            if m:
                hops[m.group(1)] = float(m.group(2))
        ctx["timing"] = {"wall_ms": wall_ms, "server_timing": st, "hops": hops, "etag": ctx["put_etag"]}
        actions = ctx["_actions"] = [ActionRecord(f"PUT {args.object_path}", True, f"wall_ms={wall_ms}", data=ctx["timing"])]
        if not args.keep_object:
            if etag:
                del_headers = sign_s3_headers("DELETE", url, b"", kid, sec, extra={"if-match": etag})
                dresp = client.request("DELETE", url, headers=del_headers)
                ctx["cleanup_status"] = dresp.status
                if dresp.status == 412:
                    actions.append(
                        ActionRecord(
                            f"DELETE {args.object_path}",
                            False,
                            f"HTTP 412: object was replaced after probe PUT (ETag no longer {etag}); left intact",
                        )
                    )
                else:
                    actions.append(ActionRecord(f"DELETE {args.object_path}", dresp.status in (200, 204), f"HTTP {dresp.status}"))
            else:
                ctx["cleanup_status"] = "skipped_missing_etag"
                actions.append(
                    ActionRecord(
                        f"DELETE {args.object_path}",
                        False,
                        "skipped automatic DELETE because PUT returned no ETag",
                    )
                )
        return actions

    def post_check(ctx: dict) -> list[CheckResult]:
        # The entry point times every answer, so only the handler's own total shows that the probe header worked.
        hops = ctx.get("timing", {}).get("hops") or {}
        checks = [CheckResult("server_timing_parsed", "total" in hops, f"hops={hops}")]
        if not args.keep_object:
            cs = ctx.get("cleanup_status")
            if cs == 412:
                detail = f"DELETE HTTP 412 (object replaced after probe PUT; ETag no longer {ctx.get('put_etag')}, left intact)"
            elif cs == "skipped_missing_etag":
                detail = "skipped automatic DELETE because PUT returned no ETag"
            else:
                detail = f"DELETE HTTP {cs}"
            checks.append(CheckResult("test_object_cleaned", cs in (200, 204), detail))
        return checks

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if not ctx.get("put_sent") or ctx.get("put_rejected"):
            return RollbackPlan(command="Nothing was written; no rollback required.")
        if ctx.get("cleanup_status") in (200, 204):
            return RollbackPlan(command="Probe object was already deleted; no rollback required.")
        if ctx.get("cleanup_status") == 412:
            return RollbackPlan(
                command=f"Do not DELETE {url} unconditionally: object was replaced after probe PUT (If-Match: {ctx.get('put_etag')} returned 412).",
                notes="Inspect the key manually; cleanup refused with HTTP 412 because If-Match no longer matched.",
            )
        if ctx.get("put_etag"):
            return RollbackPlan(
                command=f"DELETE {url} (with If-Match: {ctx['put_etag']})",
                notes="Disposable probe object; delete conditionally only while ETag still matches.",
            )
        return RollbackPlan(
            command=f"Inspect {url} before deleting (PUT returned no ETag; do not issue an unconditional DELETE).",
            notes="Verify ownership of the object before manual cleanup.",
        )

    code, report = run_procedure(
        "ops_observe.py put-timing",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _read_u32_leb(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _parse_wasm_func_names(data: bytes) -> dict[int, str]:
    if not data.startswith(WASM_MAGIC):
        raise OpsRefusal("file is not a valid WebAssembly binary")
    pos = 8
    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_u32_leb(data, pos)
        end = pos + sec_len
        if sec_id == 0:
            name_len, p = _read_u32_leb(data, pos)
            sec_name = data[p : p + name_len].decode("utf-8", errors="replace")
            p += name_len
            if sec_name == "name":
                funcs: dict[int, str] = {}
                while p < end:
                    sub_id = data[p]
                    p += 1
                    sub_len, p = _read_u32_leb(data, p)
                    sub_end = p + sub_len
                    if sub_id == 1:
                        count, q = _read_u32_leb(data, p)
                        for _ in range(count):
                            idx, q = _read_u32_leb(data, q)
                            nlen, q = _read_u32_leb(data, q)
                            funcs[idx] = data[q : q + nlen].decode("utf-8", errors="replace")
                            q += nlen
                    p = sub_end
                return funcs
        pos = end
    return {}


def cmd_symbolicate_wasm(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        m = re.search(r"wasm-function\[(\d+)\]", args.frame)
        idx = int(m.group(1)) if m else (int(args.frame) if args.frame.isdigit() else None)
        if idx is None:
            return [CheckResult("frame_parsed", False, f"cannot parse function index from {args.frame!r}")]
        ctx["func_index"] = idx
        wasm_path = Path(args.wasm)
        if not wasm_path.is_file():
            return [CheckResult("wasm_exists", False, f"missing {wasm_path}")]
        try:
            names = _parse_wasm_func_names(wasm_path.read_bytes())
        except (OSError, IndexError) as exc:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
            raise OpsRefusal(f"wasm binary unreadable or truncated: {reason}") from exc
        ctx["symbol"] = names.get(idx)
        return [
            CheckResult("name_section_present", bool(names), f"named_functions={len(names)}"),
            CheckResult("symbol_found", ctx["symbol"] is not None, f"wasm-function[{idx}] -> {ctx['symbol']}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("resolve wasm symbol", False, f"{ctx['func_index']} -> {ctx.get('symbol')}", data={"index": ctx["func_index"], "symbol": ctx.get("symbol")})]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("symbol_resolved", ctx.get("symbol") is not None, str(ctx.get("symbol")))]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Read-only Wasm symbolication; no rollback required.")

    code, report = run_procedure(
        "ops_observe.py symbolicate-wasm",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _observe_unconfirmed_keys(
    client: AdminClient,
    seen_before: set[str],
    expected_perm: str,
) -> list[dict]:
    """List keys that appeared since pre-check as unconfirmed candidates (never proven provenance)."""
    try:
        after = client.list_all_keys()
    except OpsFailure:
        return []
    expected = {(CX_PROBE_BUCKET, expected_perm)}
    out: list[dict] = []
    for k in after:
        kid = k.get("access_key_id")
        if not kid or kid in seen_before:
            continue
        k_kind = k.get("kind", "s3")
        k_grants = k.get("grants", [])
        grants_match = k_kind == "s3" and {(g.get("bucket"), g.get("perm")) for g in k_grants} == expected
        out.append(
            {
                "access_key_id": str(kid),
                "kind": k_kind,
                "grants": k_grants,
                "grants_match_request": grants_match,
            }
        )
    return out


def cmd_cx_probe_setup(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        st = client.get_status()
        checks = [
            *check_admin_status(st, maintenance="off", replay_unfinished=False),
        ]
        if not args.dry_run:
            checks.append(CheckResult("out_file_provided", bool(args.out_file), "--out-file required to store minted ro secret in mode 0600"))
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
        ctx["keys_before"] = {k["access_key_id"] for k in client.list_all_keys()}
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [ActionRecord("bootstrap velmora-cx-probe", False, "planned bucket, temp rw SigV4 PUT fixture.txt, revoke rw, mint ro key to 0600 out-file")]
        client: AdminClient = ctx["client"]
        actions = ctx.setdefault("_actions", [])
        seen_keys: set[str] = set(ctx.get("keys_before") or set())
        ctx["setup_started"] = True

        r_bkt = client.request("PUT", f"/{CX_PROBE_BUCKET}")
        if r_bkt.status not in (200, 409):
            raise OpsFailure(f"PUT /{CX_PROBE_BUCKET} -> HTTP {r_bkt.status}")
        actions.append(ActionRecord(f"PUT /{CX_PROBE_BUCKET}", True, f"HTTP {r_bkt.status}"))

        try:
            r_rw = client.request("POST", "/_admin/keys", json_body={"buckets": [CX_PROBE_BUCKET], "perm": "rw"})
            if r_rw.status not in (200, 201):
                raise OpsFailure(f"mint temp rw key -> HTTP {r_rw.status}")
            rw_data = r_rw.json()
            if not isinstance(rw_data, dict) or not rw_data.get("access_key_id") or not rw_data.get("secret"):
                raise OpsFailure("mint temp rw key response missing access_key_id or secret")
        except OpsFailure as exc:
            ctx["mint_ambiguous"] = True
            candidates = _observe_unconfirmed_keys(client, seen_keys, "rw")
            cand_ids = [c["access_key_id"] for c in candidates]
            actions.append(
                ActionRecord(
                    "POST /_admin/keys (temp rw)",
                    False,
                    f"mint outcome unconfirmed; observed newly listed candidate key(s) (ownership unverified): {', '.join(cand_ids)}"
                    if cand_ids
                    else "mint outcome unconfirmed; inspect GET /_admin/keys and check with other operators",
                    data={"provenance_confirmed": False, "unconfirmed_candidate_keys": candidates},
                )
            )
            if cand_ids:
                raise OpsFailure(
                    f"{exc}; temp rw mint outcome unconfirmed; newly listed candidate key(s): {', '.join(cand_ids)}; "
                    "ownership is ambiguous even when grants match and may belong to another operator; verify provenance before taking any action"
                ) from exc
            raise
        rw_id, rw_secret = str(rw_data["access_key_id"]), str(rw_data["secret"])
        seen_keys.add(rw_id)
        actions.append(ActionRecord("POST /_admin/keys (temp rw)", True, f"minted temp rw key {rw_id}", data={"rw_key_id": rw_id}))
        try:
            obj_url = f"{args.base_url.rstrip('/')}/{CX_PROBE_BUCKET}/{CX_PROBE_KEY}"
            sig_headers = sign_s3_headers("PUT", obj_url, CX_PROBE_BODY, rw_id, rw_secret)
            s3_client = AdminClient(args.base_url)
            r_obj = s3_client.request("PUT", obj_url, raw_body=CX_PROBE_BODY, headers=sig_headers)
            if r_obj.status not in (200, 201):
                raise OpsFailure(f"PUT fixture -> HTTP {r_obj.status}")
            actions.append(ActionRecord(f"PUT /{CX_PROBE_BUCKET}/{CX_PROBE_KEY}", True, f"{len(CX_PROBE_BODY)} bytes (SigV4)"))
        finally:
            try:
                r_del = client.request("DELETE", f"/_admin/keys/{rw_id}", retry_statuses=(500,))
                ctx["rw_revoked"] = r_del.status in (204, 404)
                actions.append(ActionRecord(f"DELETE /_admin/keys/{rw_id}", ctx["rw_revoked"], f"HTTP {r_del.status}", data={"rw_key_id": rw_id}))
            except OpsFailure as rev_exc:
                ctx["rw_revoked"] = False
                actions.append(ActionRecord(f"DELETE /_admin/keys/{rw_id}", False, f"revoke failed ({rev_exc}); revoke temp key {rw_id} manually", data={"rw_key_id": rw_id}))

        try:
            r_ro = client.request("POST", "/_admin/keys", json_body={"buckets": [CX_PROBE_BUCKET], "perm": "ro"})
            if r_ro.status not in (200, 201):
                raise OpsFailure(f"mint ro key -> HTTP {r_ro.status}")
            ro_data = r_ro.json()
            if not isinstance(ro_data, dict) or not ro_data.get("access_key_id"):
                raise OpsFailure("mint ro key response missing access_key_id")
        except OpsFailure as exc:
            ctx["mint_ambiguous"] = True
            candidates = _observe_unconfirmed_keys(client, seen_keys, "ro")
            cand_ids = [c["access_key_id"] for c in candidates]
            actions.append(
                ActionRecord(
                    "mint ro probe key",
                    False,
                    f"mint outcome unconfirmed; observed newly listed candidate key(s) (ownership unverified): {', '.join(cand_ids)}"
                    if cand_ids
                    else "mint outcome unconfirmed; inspect GET /_admin/keys and check with other operators",
                    data={
                        "provenance_confirmed": False,
                        "unconfirmed_candidate_keys": candidates,
                        "secret_written_to": "not_written",
                    },
                )
            )
            if cand_ids:
                raise OpsFailure(
                    f"{exc}; ro mint outcome unconfirmed; newly listed candidate key(s): {', '.join(cand_ids)}; "
                    "ownership is ambiguous even when grants match and may belong to another operator; verify provenance before taking any action"
                ) from exc
            raise
        ro_id = str(ro_data["access_key_id"])
        ctx["ro_key_id"] = ro_id
        ro_action = ActionRecord(
            "mint ro probe key",
            True,
            f"minted {ro_id}",
            data={"ro_key_id": ro_id, "out_file": args.out_file},
        )
        actions.append(ro_action)
        if not ro_data.get("secret"):
            raise OpsFailure(f"mint ro key response for {ro_id} missing secret")
        try:
            write_private_file(
                args.out_file,
                f"VELMORA_CX_PROBE_KEY_ID={ro_id}\nVELMORA_CX_PROBE_SECRET={ro_data['secret']}\n",
                overwrite=args.overwrite,
            )
        except OSError as exc:
            err_desc = exc.strerror or type(exc).__name__
            revoke_path = f"/_admin/keys/{urllib.parse.quote(ro_id, safe='')}"
            auto_revoked = False
            try:
                rev = client.request("DELETE", revoke_path, retry_statuses=(500,))
                auto_revoked = rev.status in (204, 404)
            except OpsFailure:
                auto_revoked = False
            if auto_revoked:
                ctx["ro_auto_revoked"] = True
                actions.append(
                    ActionRecord(
                        f"DELETE {revoke_path}",
                        True,
                        f"auto-revoked {ro_id} after out-file write failure",
                        data={"ro_key_id": ro_id},
                    )
                )
                raise OpsFailure(
                    f"failed to write {args.out_file} ({err_desc}) after minting {ro_id}; automatically revoked {ro_id}"
                ) from exc
            actions.append(
                ActionRecord(
                    f"DELETE {revoke_path}",
                    False,
                    f"auto-revoke failed; live key {ro_id} must be revoked manually",
                    data={"ro_key_id": ro_id},
                )
            )
            raise OpsFailure(
                f"failed to write {args.out_file} ({err_desc}) after minting live key {ro_id}; auto-revoke failed, revoke {ro_id} using rollback.command"
            ) from exc
        ro_action.detail = f"key_id={ro_id} written to 0600 file"
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        keys = {k["access_key_id"] for k in client.list_all_keys()}
        return [
            CheckResult("temp_rw_revoked", bool(ctx.get("rw_revoked")), "temporary rw key revoked"),
            CheckResult("ro_key_present", ctx.get("ro_key_id") in keys, f"ro_key_id={ctx.get('ro_key_id')}"),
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
                    "verify ownership out of band before taking any teardown or revocation action."
                ),
                automated=False,
            )
        if not args.dry_run and not ctx.get("setup_started"):
            return RollbackPlan(command="Nothing was changed; no rollback required.", automated=False)
        if ctx.get("ro_auto_revoked"):
            return RollbackPlan(
                command=(
                    "The minted ro key was already auto-revoked; inspect or remove velmora-cx-probe only "
                    "if you no longer need the bucket and fixture."
                ),
                automated=False,
            )
        if not args.dry_run and not ctx.get("ro_key_id"):
            return RollbackPlan(
                command="No ro key was minted; inspect GET /_admin/keys and bucket velmora-cx-probe before cleaning up.",
                automated=False,
            )
        ro = ctx.get("ro_key_id", "<ro_key_id>")
        return RollbackPlan(
            command=(
                f"python3 ops/ops_observe.py cx-probe-teardown --base-url {_sh_arg(args.base_url)} "
                f"--token-file {_sh_arg(args.token_file)} --ro-key-id {ro} --workflow-disabled"
            ),
            notes="Disable .github/workflows/cx-probe.yml before revoking the ro key.",
            automated=True,
        )

    code, report = run_procedure(
        "ops_observe.py cx-probe-setup",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_cx_probe_teardown(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        client = _client(args)
        ctx["client"] = client
        ctx["keys_before"] = {k["access_key_id"] for k in client.list_all_keys()}
        return [
            CheckResult("workflow_disabled_first", args.workflow_disabled, "disable cx-probe.yml before revoking ro key"),
            CheckResult("ro_key_specified", bool(args.ro_key_id), f"ro_key_id={args.ro_key_id}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [ActionRecord("teardown velmora-cx-probe", False, f"would revoke {args.ro_key_id}, SigV4 DELETE fixture via temp rw key, and DELETE bucket")]
        client: AdminClient = ctx["client"]
        actions = ctx.setdefault("_actions", [])
        seen_keys: set[str] = set(ctx.get("keys_before") or set())
        ctx["teardown_started"] = True
        r_rev = client.request("DELETE", f"/_admin/keys/{args.ro_key_id}", retry_statuses=(500,))
        if r_rev.status not in (204, 404):
            raise OpsFailure(f"DELETE ro key -> HTTP {r_rev.status}")
        actions.append(ActionRecord(f"DELETE /_admin/keys/{args.ro_key_id}", True, f"HTTP {r_rev.status}"))

        try:
            r_rw = client.request("POST", "/_admin/keys", json_body={"buckets": [CX_PROBE_BUCKET], "perm": "rw"})
            if r_rw.status not in (200, 201):
                raise OpsFailure(f"mint temp rw key -> HTTP {r_rw.status}")
            rw_data = r_rw.json()
            if not isinstance(rw_data, dict) or not rw_data.get("access_key_id") or not rw_data.get("secret"):
                raise OpsFailure("mint temp rw key response missing access_key_id or secret")
        except OpsFailure as exc:
            candidates = _observe_unconfirmed_keys(client, seen_keys, "rw")
            cand_ids = [c["access_key_id"] for c in candidates]
            actions.append(
                ActionRecord(
                    "POST /_admin/keys (temp rw)",
                    False,
                    f"mint outcome unconfirmed; observed newly listed candidate key(s) (ownership unverified): {', '.join(cand_ids)}"
                    if cand_ids
                    else "mint outcome unconfirmed; inspect GET /_admin/keys and check with other operators",
                    data={"provenance_confirmed": False, "unconfirmed_candidate_keys": candidates},
                )
            )
            if cand_ids:
                raise OpsFailure(
                    f"{exc}; temp rw mint outcome unconfirmed; newly listed candidate key(s): {', '.join(cand_ids)}; "
                    "ownership is ambiguous even when grants match; verify provenance before taking any action"
                ) from exc
            raise
        rw_id, rw_secret = str(rw_data["access_key_id"]), str(rw_data["secret"])
        actions.append(ActionRecord("POST /_admin/keys (temp rw)", True, f"minted temp rw key {rw_id}", data={"rw_key_id": rw_id}))
        try:
            obj_url = f"{args.base_url.rstrip('/')}/{CX_PROBE_BUCKET}/{CX_PROBE_KEY}"
            sig_headers = sign_s3_headers("DELETE", obj_url, b"", rw_id, rw_secret)
            r_del_obj = AdminClient(args.base_url).request("DELETE", obj_url, headers=sig_headers)
            if r_del_obj.status not in (200, 204, 404):
                raise OpsFailure(f"DELETE fixture -> HTTP {r_del_obj.status}")
            actions.append(ActionRecord(f"DELETE /{CX_PROBE_BUCKET}/{CX_PROBE_KEY}", True, f"HTTP {r_del_obj.status} (SigV4)"))
        finally:
            try:
                r_drop_rw = client.request("DELETE", f"/_admin/keys/{rw_id}", retry_statuses=(500,))
                ctx["rw_revoked"] = r_drop_rw.status in (204, 404)
                actions.append(ActionRecord(f"DELETE /_admin/keys/{rw_id}", ctx["rw_revoked"], f"HTTP {r_drop_rw.status}", data={"rw_key_id": rw_id}))
            except OpsFailure as rev_exc:
                ctx["rw_revoked"] = False
                actions.append(ActionRecord(f"DELETE /_admin/keys/{rw_id}", False, f"revoke failed ({rev_exc}); revoke temp key {rw_id} manually", data={"rw_key_id": rw_id}))

        r_del_bkt = client.request("DELETE", f"/{CX_PROBE_BUCKET}")
        if r_del_bkt.status not in (204, 404):
            raise OpsFailure(f"DELETE /{CX_PROBE_BUCKET} -> HTTP {r_del_bkt.status}")
        actions.append(ActionRecord(f"DELETE /{CX_PROBE_BUCKET}", True, f"HTTP {r_del_bkt.status}"))
        return list(actions)

    def post_check(ctx: dict) -> list[CheckResult]:
        client: AdminClient = ctx["client"]
        keys = {k["access_key_id"] for k in client.list_all_keys()}
        return [
            CheckResult("ro_key_removed", args.ro_key_id not in keys, f"ro_key_id={args.ro_key_id}"),
            CheckResult("temp_rw_revoked", bool(ctx.get("rw_revoked")), "temporary rw key revoked"),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        if not args.dry_run and not ctx.get("teardown_started"):
            return RollbackPlan(command="Nothing was changed; no rollback required.", automated=False)
        return RollbackPlan(
            command=(
                f"python3 ops/ops_observe.py cx-probe-setup --base-url {_sh_arg(args.base_url)} "
                f"--token-file {_sh_arg(args.token_file)} --out-file <0600-file>"
            ),
            notes="Re-bootstrap fixture and mint a fresh ro key, then re-enable cx-probe.yml.",
            automated=True,
        )

    code, report = run_procedure(
        "ops_observe.py cx-probe-teardown",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _valid_probe_url(url: str) -> bool:
    # urlsplit strips tabs and newlines, so check the original URL first.
    if not _visible_ascii(url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        # urlsplit defers port validation until the port is read.
        port = parsed.port
    except ValueError:
        return False
    host = parsed.hostname
    if not host or parsed.username is not None or parsed.password is not None:
        return False
    if parsed.netloc.startswith("["):
        # urlsplit validates the IPv6 address but can ignore text after ']'.
        if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", parsed.netloc):
            return False
    else:
        name = host.removesuffix(".")
        if len(name) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in name.split(".")
        ):
            return False
    return (
        (parsed.scheme == "https" or (parsed.scheme == "http" and host in LOOPBACK_HOSTS))
        and not parsed.netloc.endswith(":")
        and (port is None or 1 <= port <= 65535)
        and "?" not in url
        and "#" not in url
        and _valid_object_path(parsed.path)
    )


def cmd_recovery_site_storage(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        if args.over_quota_put_url is not None and not _valid_probe_url(args.over_quota_put_url):
            return [
                CheckResult(
                    "over_quota_put_url_valid",
                    False,
                    "--over-quota-put-url must be https://<host>/<bucket>/<key> without query or fragment "
                    "(HTTP allowed on loopback). Percent-encode backslashes, spaces, controls and non-ASCII in the key.",
                )
            ]
        mgmt = AdminClient(args.mgmt_base_url, read_secret_file(args.mgmt_token_file, label="mgmt token"))
        admin = AdminClient(args.admin_base_url, read_secret_file(args.admin_token_file, label="admin token"))
        _, raw_snap = admin.get_json("/_admin/ops-snapshot")
        snap = json_object(raw_snap, label="GET /_admin/ops-snapshot")
        seeded = require_bool(snap, "seeded", label="GET /_admin/ops-snapshot")
        # Paginate wire::Page<wire::BucketUsage>: {"items": [{"bucket": ...}], "next": ...}.
        observed: dict[str, tuple[int, int]] = {}
        cursor: str | None = None
        seen: set[str] = set()
        while True:
            path = f"/v1/tenants/{args.tenant}/usage/buckets"
            if cursor:
                path += "?" + urllib.parse.urlencode({"after": cursor})
            _, raw_page = mgmt.get_json(path)
            page = json_object(raw_page, label=f"GET {path}")
            page_items = require_list(page, "items", label=f"GET {path}")
            for idx, item in enumerate(page_items):
                item_obj = json_object(item, label=f"GET {path} item[{idx}]")
                bkt = item_obj.get("bucket")
                if not isinstance(bkt, str) or not bkt:
                    raise OpsFailure(f"GET {path} item[{idx}] missing non-empty string 'bucket'")
                obj_cnt = require_nonneg_int(item_obj, "object_count", label=f"GET {path} item[{idx}]")
                stored_b = require_nonneg_int(item_obj, "stored_bytes", label=f"GET {path} item[{idx}]")
                observed[bkt] = (obj_cnt, stored_b)
            nxt = page.get("next")
            if nxt is not None and not isinstance(nxt, str):
                raise OpsFailure(f"GET {path} field 'next' must be a string or null")
            if not nxt:
                break
            if nxt in seen:
                raise OpsFailure("usage/buckets pagination cursor repeated")
            seen.add(nxt)
            cursor = nxt
        ledger = read_json_file(args.ledger_json, label="ledger JSON")
        if not isinstance(ledger, dict):
            raise OpsRefusal("ledger JSON must be an object")
        expected: dict[str, tuple[int, int]] = {}
        for k, v in ledger.items():
            if not isinstance(v, dict):
                raise OpsRefusal(f"ledger entry for {k!r} must be an object")
            oc = v.get("object_count")
            sb = v.get("stored_bytes")
            if isinstance(oc, bool) or not isinstance(oc, int) or oc < 0:
                raise OpsRefusal(f"ledger entry {k!r} field 'object_count' must be a non-negative integer")
            if isinstance(sb, bool) or not isinstance(sb, int) or sb < 0:
                raise OpsRefusal(f"ledger entry {k!r} field 'stored_bytes' must be a non-negative integer")
            expected[str(k)] = (oc, sb)
        checks = [
            CheckResult("counters_seeded", seeded, f"seeded={seeded}"),
            CheckResult("bucket_totals_match_ledger", observed == expected, f"observed={observed} expected={expected}"),
        ]
        if args.over_quota_put_url and not args.dry_run:
            if not args.s3_creds_file:
                checks.append(CheckResult("over_quota_s3_creds", False, "--s3-creds-file required with --over-quota-put-url"))
            else:
                kid, sec = read_s3_creds(args.s3_creds_file)
                # AdminClient recognizes absolute URLs by their lowercase scheme.
                url = urllib.parse.urlsplit(args.over_quota_put_url).geturl()
                unused = _key_unused(url, kid, sec)
                checks.append(unused)
                if unused.ok:
                    payload = b"over-quota"
                    sig_headers = sign_s3_headers("PUT", url, payload, kid, sec, extra={"if-none-match": "*"})
                    r = AdminClient(args.admin_base_url).request("PUT", url, raw_body=payload, headers=sig_headers)
                    if r.status == 412:
                        checks.append(
                            CheckResult(
                                "over_quota_403",
                                False,
                                "HTTP 412: another writer created the object after HEAD; existing object preserved and over-quota was not verified",
                            )
                        )
                    else:
                        ok_q = r.status == 403 and "StorageQuotaExceeded" in r.text()
                        oq_etag = (r.headers.get("etag") or "").strip()
                        if r.status == 200:
                            stored = (
                                f"; the PUT was accepted, so delete the test object conditionally with If-Match: {oq_etag}"
                                if oq_etag
                                else "; the PUT was accepted without an ETag, so inspect the key before deleting"
                            )
                        else:
                            stored = ""
                        checks.append(CheckResult("over_quota_403", ok_q, f"HTTP {r.status}{stored}"))
        return checks

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("verify recovery site storage", False, "checked bucket totals and over-quota refusal")]

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("storage_accounting_verified", True, "matches ledger")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Delete any disposable test keys and stop drill on any unexpected 503.")

    code, report = run_procedure(
        "ops_observe.py recovery-site-storage",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def cmd_recovery_site_refused_post(args: argparse.Namespace) -> int:
    now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)

    def pre_check(ctx: dict) -> list[CheckResult]:
        admin = _client(args)
        psql = PsqlRunner(args.pg_env, psql_bin=args.psql_bin)
        ctx["admin"] = admin
        ctx["psql"] = psql
        st = admin.get_status()
        ctx["dispatch_before"] = st.get("last_dispatch_at")
        rows = psql.query_json_rows(
            "SELECT extent_id, generation_id, stage, next_at, sent_at, lease_until "
            f"FROM outbox WHERE extent_id = {sql_literal(args.extent_id)}"
        )
        row = rows[0] if rows else None
        if args.verify_after:
            ok_row = row is not None and row.get("stage") == "done" and not row.get("lease_until")
            row_check = CheckResult("post_row_done", ok_row, f"row={row}")
        else:
            next_at = row.get("next_at") if row is not None else None
            due_now = next_at is not None and int(next_at) <= now_ms
            ok_row = (
                row is not None
                and row.get("stage") == "post"
                and row.get("sent_at") is None
                and not row.get("lease_until")
                and due_now
            )
            row_check = CheckResult("stalled_post_row_matched", ok_row, f"row={row} now_ms={now_ms}")
        return [
            *check_admin_status(st, maintenance="off", replay_unfinished=False),
            row_check,
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        return [ActionRecord("check refused post notification", False, "verified stalled post precondition; invoke single SITE.scheduled() externally")]

    def post_check(ctx: dict) -> list[CheckResult]:
        if not args.verify_after:
            return [CheckResult("post_dispatch_pending", True, "re-run with --verify-after after single SITE.scheduled() call")]
        admin: AdminClient = ctx["admin"]
        st = admin.get_status()
        dead = require_nonneg_int(st, "dead", label="GET /_admin/status")
        if "outbox" not in st or not isinstance(st["outbox"], dict):
            raise OpsFailure("GET /_admin/status missing object field 'outbox'")
        outbox = st["outbox"]
        empty_ob = True
        for stage in ("post", "verify", "release"):
            if stage in outbox:
                if require_nonneg_int(outbox, stage, label="GET /_admin/status outbox") != 0:
                    empty_ob = False
        return [
            CheckResult("dead_zero", dead == 0, f"dead={dead}"),
            CheckResult("outbox_drained", empty_ob, f"outbox={outbox}"),
        ]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(
            command="Keep clients paused, remove the single-use private SITE caller, and preserve outbox and SAFETY copy.",
            notes="Never re-upload, clear sent_at, or loop scheduled dispatch.",
        )

    code, report = run_procedure(
        "ops_observe.py recovery-site-refused-post",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def _resolve_executable(spec: str) -> str | None:
    if not spec:
        return None
    if os.sep in spec or (os.altsep and os.altsep in spec):
        p = os.path.abspath(spec)
        return p if os.path.isfile(p) and os.access(p, os.X_OK) else None
    found = shutil.which(spec)
    return os.path.abspath(found) if found else None


def _write_exec_shim(shim_dir: Path, name: str, target: str) -> None:
    shim_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    shim = shim_dir / name
    # Remove only this tool's shim directory from PATH while preserving empty PATH entries (leading/middle/trailing colons)
    # and sibling tool overrides (e.g. --psql-bin), so a wrapper calling the next binary on PATH cannot recurse.
    shim.write_text(
        f"#!/bin/sh\n"
        f"_drop={shlex.quote(str(shim_dir))}\n"
        f'_rest=$PATH\n'
        f'_new=""\n'
        f'_sep=""\n'
        f"while :; do\n"
        f"  case $_rest in\n"
        f"    *:*) _entry=${{_rest%%:*}}; _rest=${{_rest#*:}}; _more=1 ;;\n"
        f"    *)   _entry=$_rest; _more=0 ;;\n"
        f"  esac\n"
        f'  if [ "$_entry" != "$_drop" ]; then\n'
        f'    _new="${{_new}}${{_sep}}${{_entry}}"\n'
        f'    _sep=":"\n'
        f"  fi\n"
        f'  [ "$_more" = 1 ] || break\n'
        f"done\n"
        f'PATH="$_new" exec {shlex.quote(target)} "$@"\n',
        encoding="utf-8",
    )
    os.chmod(shim, 0o700)


def _same_invocation_path(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    # Compare lexical paths rather than inodes so distinct multicall argv[0] aliases are preserved.
    return os.path.abspath(a) == os.path.abspath(b)


def cmd_local_ci_omitted(args: argparse.Namespace) -> int:
    def pre_check(ctx: dict) -> list[CheckResult]:
        cmds = [
            ("test_pg_inventory", [sys.executable, "-m", "unittest", "test_pg_inventory", "test_pg_inventory_integrity"]),
            ("test_dr_drill", [sys.executable, "-m", "unittest", "test_dr_drill"]),
            ("segment_boundary", ["bash", str(OPS_DIR / "segment_boundary.sh")]),
        ]
        ctx["commands"] = cmds
        psql_resolved = _resolve_executable(args.psql_bin)
        cargo_resolved = _resolve_executable(args.cargo_bin)
        ctx["resolved_psql"] = psql_resolved
        ctx["resolved_cargo"] = cargo_resolved
        return [
            CheckResult("psql_present", psql_resolved is not None, f"psql={args.psql_bin}"),
            CheckResult("cargo_present", cargo_resolved is not None, f"cargo={args.cargo_bin}"),
            CheckResult("pg_host_configured", bool(args.pg_host or args.dry_run), f"PGHOST={args.pg_host}"),
        ]

    def apply_fn(ctx: dict, dry_run: bool) -> list[ActionRecord]:
        if dry_run:
            return [
                ActionRecord(name, False, " ".join(cmd))
                for name, cmd in ctx["commands"]
            ]
        env = {
            "VELMORA_TEST_PG_MIGRATE": "1",
            "PGHOST": args.pg_host,
            "PGPORT": str(args.pg_port),
            "PGUSER": args.pg_user,
            "PGDATABASE": args.pg_database,
        }
        actions: list[ActionRecord] = []
        ctx["_actions"] = actions
        overrides: list[tuple[str, str]] = []
        from typing import cast
        resolved_psql = cast(dict[object, object], ctx).get("resolved_psql")
        resolved_cargo = cast(dict[object, object], ctx).get("resolved_cargo")
        if args.psql_bin != "psql" and isinstance(resolved_psql, str) and not _same_invocation_path(resolved_psql, shutil.which("psql")):
            overrides.append(("psql", resolved_psql))
        if args.cargo_bin != "cargo" and isinstance(resolved_cargo, str) and not _same_invocation_path(resolved_cargo, shutil.which("cargo")):
            overrides.append(("cargo", resolved_cargo))
        with contextlib.ExitStack() as stack:
            run_env = {**os.environ, **env}
            if overrides:
                root_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="velmora-ci-bins-")))
                shim_dirs: list[str] = []
                for shim_name, target in overrides:
                    tool_dir = root_dir / shim_name
                    _write_exec_shim(tool_dir, shim_name, target)
                    shim_dirs.append(str(tool_dir))
                orig_path = os.environ.get("PATH", "")
                run_env["PATH"] = f"{os.pathsep.join(shim_dirs)}{os.pathsep}{orig_path}"
            for name, cmd in ctx["commands"]:
                cwd = OPS_DIR if name == "test_pg_inventory" else (WORKER_DIR / "tools" if name == "test_dr_drill" else WORKER_DIR)
                proc = subprocess.run(cmd, cwd=cwd, env=run_env, capture_output=True, text=True, check=False, timeout=1800)
                if proc.returncode != 0:
                    raise OpsFailure(f"{name} exited {proc.returncode}: {proc.stderr[-300:]}")
                actions.append(ActionRecord(name, True, "passed"))
        return actions

    def post_check(ctx: dict) -> list[CheckResult]:
        return [CheckResult("all_local_checks_passed", True, "inventory, drill, and segment_boundary passed")]

    def rollback_builder(ctx: dict) -> RollbackPlan:
        return RollbackPlan(command="Stop and delete the disposable local PostgreSQL cluster.", notes="Disposable local test only.")

    code, report = run_procedure(
        "ops_observe.py local-ci-omitted",
        dry_run=args.dry_run,
        pre_check=pre_check,
        apply_fn=apply_fn,
        post_check=post_check,
        rollback_builder=rollback_builder,
    )
    return emit_report(code, report)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Self-checking observability, usage, wasm, CX probe, and recovery-site CLI.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("usage-recount", help="Seed or adopt usage counters via POST /_admin/usage/recount.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--steps", type=int, default=4)
    sp.add_argument("--chunk", type=int, default=2000)
    sp.add_argument("--adopt", action="store_true")
    sp.add_argument("--restart", action="store_true")
    sp.add_argument("--max-calls", type=int, default=200)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_usage_recount)

    sp = sub.add_parser("usage-off", help="Disable usage counters via POST /_admin/usage/off.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_usage_off)

    sp = sub.add_parser("analytics", help="Run code-matched Analytics Engine SQL diagnostic queries.")
    sp.add_argument("--query", choices=("5xx", "failure-stages", "r2-per-tb", "r2-per-req", "triage-exception"), required=True)
    sp.add_argument("--dataset", default="velmora_requests")
    sp.add_argument("--hours", type=int, default=1)
    sp.add_argument("--cf-api-base", default="https://api.cloudflare.com/client/v4")
    sp.add_argument("--cf-account-id")
    sp.add_argument("--cf-token-file")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_analytics)

    sp = sub.add_parser("request-lookup", help="Normalize cf-ray, hash bucket name, and check wrangler observability policy.")
    sp.add_argument("--request-id", required=True)
    sp.add_argument("--bucket")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_request_lookup)

    sp = sub.add_parser("put-timing", help="Measure PutObject Server-Timing hops with SigV4 and x-kofra-timing: 1.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument(
        "--object-path",
        required=True,
        help="Unused /<bucket>/<key>. The probe writes and then deletes it, and refuses a key that holds an object.",
    )
    sp.add_argument("--s3-creds-file", help="0600 file with ACCESS_KEY_ID and SECRET_ACCESS_KEY.")
    sp.add_argument("--bytes", type=int, default=1024)
    sp.add_argument("--keep-object", action="store_true")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_put_timing)

    sp = sub.add_parser("symbolicate-wasm", help="Resolve wasm-function[N] using an unstripped Wasm binary's name section.")
    sp.add_argument("--wasm", required=True)
    sp.add_argument("--frame", required=True)
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_symbolicate_wasm)

    sp = sub.add_parser("cx-probe-setup", help="Bootstrap velmora-cx-probe bucket, fixture, and ro key.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--out-file", help="New 0600 file to store minted VELMORA_CX_PROBE_KEY_ID and SECRET (refuses existing files unless --overwrite is set).")
    sp.add_argument("--overwrite", action="store_true", help="Overwrite an existing --out-file instead of refusing.")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_cx_probe_setup)

    sp = sub.add_parser("cx-probe-teardown", help="Revoke probe ro key and delete fixture/bucket after disabling workflow.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--ro-key-id", required=True)
    sp.add_argument("--workflow-disabled", action="store_true")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_cx_probe_teardown)

    sp = sub.add_parser("recovery-site-storage", help="Reconcile empty recovery site bucket storage and test over-quota 403.")
    sp.add_argument("--mgmt-base-url", required=True)
    sp.add_argument("--mgmt-token-file", required=True)
    sp.add_argument("--admin-base-url", required=True)
    sp.add_argument("--admin-token-file", required=True)
    sp.add_argument("--tenant", required=True)
    sp.add_argument("--ledger-json", required=True)
    sp.add_argument("--over-quota-put-url")
    sp.add_argument("--s3-creds-file", help="0600 S3 credentials file for over-quota PUT.")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_recovery_site_storage)

    sp = sub.add_parser("recovery-site-refused-post", help="Verify stalled post row before/after single SITE.scheduled() dispatch.")
    sp.add_argument("--base-url", required=True)
    sp.add_argument("--token-file", required=True)
    sp.add_argument("--pg-env", required=True)
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--extent-id", required=True)
    sp.add_argument("--now-ms", type=int, help="Override current timestamp ms for due next_at check.")
    sp.add_argument("--verify-after", action="store_true")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_recovery_site_refused_post)

    sp = sub.add_parser("local-ci-omitted", help="Run local PostgreSQL inventory, drill, and segment_boundary checks.")
    sp.add_argument("--pg-host", default="")
    sp.add_argument("--pg-port", type=int, default=5432)
    sp.add_argument("--pg-user", default="postgres")
    sp.add_argument("--pg-database", default="postgres")
    sp.add_argument("--psql-bin", default="psql")
    sp.add_argument("--cargo-bin", default="cargo")
    sp.add_argument("--dry-run", action="store_true")
    sp.set_defaults(func=cmd_local_ci_omitted)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
