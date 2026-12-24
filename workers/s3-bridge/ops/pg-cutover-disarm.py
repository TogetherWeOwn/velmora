#!/usr/bin/env python3
"""F1/F7 fences and R0 disarm on D1, or compute the R1b replay start offline."""

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
from secrets import token_hex
import subprocess
import sys
import tempfile
from time import time_ns

_OPS_DIR = str(Path(__file__).resolve().parent)
if _OPS_DIR not in sys.path:
    sys.path.insert(0, _OPS_DIR)
_BOUNDARY_DIR = str(Path(__file__).resolve().parents[3] / ".github/scripts")
if _BOUNDARY_DIR not in sys.path:
    sys.path.insert(0, _BOUNDARY_DIR)

from json_boundary import (
    JsonValue,
    canonical_json,
    decode_json,
    expect_list,
    expect_object,
    optional_int,
    optional_object,
    optional_value,
    require_bool,
    require_field,
    require_int,
    require_list,
    require_nullable_int,
    require_object,
    require_str,
)
from pg_catalog import (
    F7_PREFIX, D1_UUID, RESTORE_COLUMNS, Failure, cloudflare, d1_query, diagnostic_main, f1_receipt,
    ident, idents, json_input, require, safe_int, validate_f1,
)


@dataclass(frozen=True)
class D1QueryResult:
    results: list[JsonValue]
    changes: int | None


@dataclass(frozen=True)
class WorkerDeployment:
    deployment_id: str
    created_on_ms: int
    version_ids: tuple[str, ...]


@dataclass(frozen=True)
class DeploymentsPage:
    deployments: tuple[WorkerDeployment, ...]
    page: int | None
    total_pages: int | None


@dataclass(frozen=True)
class VersionBinding:
    name: str
    binding_type: str
    text: str | None


@dataclass(frozen=True)
class ReplayCensus:
    f1_attempt_id: str
    d1_uuid: str
    held_count: int
    s_held_ms: int | None


def parse_d1_result(raw: object, *, require_success: bool, require_meta: bool, message: str) -> D1QueryResult:
    try:
        obj = expect_object(raw, label="D1 result")
        if require_success:
            require(require_bool(obj, "success", label="D1 result") is True, message)
        rows = require_list(obj, "results", label="D1 result")
        changes: int | None = None
        if require_meta:
            meta = require_object(obj, "meta", label="D1 result")
            changes = require_int(meta, "changes", label="D1 result.meta")
    except ValueError:
        raise Failure(message) from None
    return D1QueryResult(results=rows, changes=changes)


def parse_deployments_page(raw: object) -> DeploymentsPage:
    try:
        body = expect_object(raw, label="deployments response")
        result = require_object(body, "result", label="deployments response")
        entries = require_list(result, "deployments", label="deployments response.result")
    except ValueError:
        raise Failure("Worker deploy history does not cover F1") from None
    require(bool(entries), "Worker deploy history does not cover F1")
    deployments: list[WorkerDeployment] = []
    for entry in entries:
        try:
            deployment = expect_object(entry, label="deployment")
        except ValueError:
            raise Failure("Worker deploy history has an unreadable entry") from None
        when = timestamp_ms(optional_value(deployment, "created_on"))
        try:
            ident_ = require_str(deployment, "id", label="deployment", non_empty=True)
        except ValueError:
            raise Failure("Worker deploy history has a gap or invalid order") from None
        try:
            raw_versions = require_list(deployment, "versions", label="deployment")
        except ValueError:
            raise Failure("Worker deployment versions are unreadable") from None
        require(bool(raw_versions), "Worker deployment versions are unreadable")
        version_ids: list[str] = []
        for item in raw_versions:
            try:
                version_obj = expect_object(item, label="deployment version")
                version = require_str(version_obj, "version_id", label="deployment version", non_empty=True)
            except ValueError:
                raise Failure("Worker deployment version is unreadable") from None
            require(bool(D1_UUID.fullmatch(version)), "Worker deployment version is unreadable")
            version_ids.append(version)
        deployments.append(WorkerDeployment(deployment_id=ident_, created_on_ms=when, version_ids=tuple(version_ids)))
    page: int | None = None
    total_pages: int | None = None
    try:
        info = optional_object(body, "result_info", label="deployments response")
    except ValueError:
        info = None
    if info is not None:
        try:
            page = optional_int(info, "page", label="deployments result_info")
        except ValueError:
            page = None
        try:
            total_pages = optional_int(info, "total_pages", label="deployments result_info")
        except ValueError:
            total_pages = None
    return DeploymentsPage(deployments=tuple(deployments), page=page, total_pages=total_pages)


def parse_version_bindings(raw: object) -> tuple[VersionBinding, ...]:
    try:
        body = expect_object(raw, label="version response")
        props = require_object(body, "result", label="version response")
        resources = require_object(props, "resources", label="version response.result")
        raw_bindings = require_list(resources, "bindings", label="version response.result.resources")
        bindings: list[VersionBinding] = []
        for item in raw_bindings:
            entry = expect_object(item, label="version binding")
            name = require_str(entry, "name", label="version binding")
            binding_type = require_str(entry, "type", label="version binding")
            raw_text = optional_value(entry, "text")
            bindings.append(
                VersionBinding(
                    name=name,
                    binding_type=binding_type,
                    text=raw_text if isinstance(raw_text, str) else None,
                )
            )
    except ValueError:
        raise Failure("Worker version bindings are unreadable") from None
    return tuple(bindings)


def parse_replay_census(raw: object) -> ReplayCensus:
    try:
        obj = expect_object(raw, label="F3 census")
    except ValueError:
        raise Failure("invalid F3 held-extent census") from None
    try:
        attempt_id = require_str(obj, "f1_attempt_id", label="F3 census")
        d1_uuid = require_str(obj, "d1_uuid", label="F3 census")
    except ValueError:
        raise Failure("F3 census does not match the F1 attempt") from None
    try:
        held = require_nullable_int(obj, "s_held_ms", label="F3 census")
        count = require_int(obj, "held_count", label="F3 census", low=0)
    except ValueError:
        raise Failure("invalid F3 held-extent census") from None
    require(
        held is None if count == 0 else safe_int(held),
        "invalid F3 held-extent census",
    )
    return ReplayCensus(f1_attempt_id=attempt_id, d1_uuid=d1_uuid, held_count=count, s_held_ms=held)


def _is_returning_id_one(row: object) -> bool:
    try:
        obj = expect_object(row, label="D1 returning row")
        return require_int(obj, "id", label="D1 returning row") == 1 and canonical_json(obj) == '{"id": 1}'
    except ValueError:
        return False


def prepare_receipt(source, target):
    receipt = json_input(source)
    require("restore_state_before" in receipt and "f1_attempt_id" not in receipt and "restore_state_armed" not in receipt,
            "prepare F1 from an unarmed receipt containing the exact pre-arm row")
    before = receipt["restore_state_before"]
    require(before is None or (isinstance(before, dict) and safe_int(before.get("started_at"))),
            "invalid pre-arm epoch")
    attempt = token_hex(16)
    armed = dict.fromkeys(RESTORE_COLUMNS)
    armed.update(id=1, state="replaying", since_ms=-1, reached_after=attempt,
                 started_at=0 if before is None else before["started_at"] + 1)
    receipt.update(f1_attempt_id=attempt, restore_state_armed=armed)
    validate_f1(receipt)
    with target.open("x", encoding="utf-8") as out:
        json.dump(receipt, out, sort_keys=True)
        out.write("\n")


def literal(value):
    if value is None:
        return "NULL"
    if type(value) is int:
        return str(value)
    return f"CAST(X'{value.encode('utf-8').hex()}' AS TEXT)"


def guard(record):
    cols = RESTORE_COLUMNS[1:]
    return "id = 1 AND " + " AND ".join(f"{ident(k)} IS ?" for k in cols), [record[k] for k in cols]


def statement(operation, receipt):
    before, armed = receipt["restore_state_before"], receipt["restore_state_armed"]
    key = F7_PREFIX + receipt["f1_attempt_id"]
    cols = RESTORE_COLUMNS[1:]
    if operation == "mark-f7":
        where, match = guard(armed)
        return ("INSERT INTO meta(k,v) SELECT ?,? WHERE EXISTS (SELECT 1 FROM restore_state WHERE "
                + where + ") ON CONFLICT(k) DO NOTHING RETURNING 1 AS id", [key, time_ns()//1_000_000, *match])
    if operation == "arm-f1":
        if before is None:
            sql = (f"INSERT INTO restore_state ({idents(RESTORE_COLUMNS)}) SELECT {', '.join(['?']*8)} "
                   "WHERE NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='_velmora_import_incomplete') "
                   "ON CONFLICT(id) DO NOTHING RETURNING id")
            return sql, [armed[k] for k in RESTORE_COLUMNS]
        where, match = guard(before)
        set_to = armed
        where += " AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='_velmora_import_incomplete')"
    else:
        where, match = guard(armed)
        where += " AND NOT EXISTS (SELECT 1 FROM meta WHERE k=?)"
        match.append(key)
        if before is None:
            return f"DELETE FROM restore_state WHERE {where} RETURNING id", match
        set_to = before
    sets = ", ".join(f"{ident(k)} = ?" for k in cols)
    return f"UPDATE restore_state SET {sets} WHERE {where} RETURNING id", [*(set_to[k] for k in cols), *match]


def local_query(args, sql, params) -> D1QueryResult:
    require(args.config and args.database and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", args.database),
            "local operation requires a Wrangler config and D1 binding or database name")
    with tempfile.TemporaryDirectory(prefix="velmora-d1-cutover-") as tmp:
        path = Path(tmp) / "cutover.sql"
        path.write_text(sql.replace("?", "{}").format(*map(literal, params)) + ";\n")
        cmd = [args.wrangler, "d1", "execute", args.database, "--config", str(args.config),
               "--local", "--file", str(path), "--json"]
        if args.persist_to:
            cmd.extend(["--persist-to", str(args.persist_to)])
        env = dict(os.environ, WRANGLER_SEND_METRICS="false", WRANGLER_WRITE_LOGS="false")
        env.pop("WRANGLER_LOG", None)
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, check=False)
    require(result.returncode == 0, f"Wrangler D1 operation exited {result.returncode}; outcome unknown, stop")
    try:
        data = expect_list(decode_json(result.stdout, label="D1 local response"), label="D1 local response")
    except ValueError:
        raise Failure("D1 local response invalid; stop") from None
    require(len(data) == 1, "D1 local response invalid; stop")
    return parse_d1_result(data[0], require_success=True, require_meta=False, message="D1 local response invalid; stop")


def timestamp_ms(value: object) -> int:
    require(isinstance(value, str), "invalid Worker deployment timestamp")
    if not isinstance(value, str):
        raise AssertionError("unreachable")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None, "invalid Worker deployment timezone")
    return int(parsed.timestamp() * 1000)


def verify_deploy_history(worker, receipt, cf=cloudflare):
    require(isinstance(worker, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", worker)
            and worker == receipt.get("worker_name"), "Worker does not match the F1 receipt")
    path = f"/workers/scripts/{worker}"
    cutoff = receipt["f1_started_at_ms"]
    previous: int | None = None
    seen: set[str] = set()
    checked: set[str] = set()
    for page in range(1, 51):
        page_data = parse_deployments_page(cf(path + f"/deployments?page={page}&per_page=50"))
        for deployment in page_data.deployments:
            when = deployment.created_on_ms
            ident_ = deployment.deployment_id
            require(ident_ not in seen and (previous is None or when <= previous),
                    "Worker deploy history has a gap or invalid order")
            seen.add(ident_)
            previous = when
            if when < cutoff:
                return
            for version in deployment.version_ids:
                if version in checked:
                    continue
                bindings = parse_version_bindings(cf(path + f"/versions/{version}"))

                def plain(name: str, items: tuple[VersionBinding, ...] = bindings) -> str | None:
                    values = [b.text for b in items if b.name == name and b.binding_type == "plain_text"]
                    return values[0] if len(values) == 1 else None

                backend = plain("CATALOG_BACKEND")
                require(backend in ("d1", "d1-frozen", "pg", "pg-frozen"), "Worker catalogue backend is unreadable")
                require(backend not in ("pg", "pg-frozen") or plain("MAINTENANCE") == "restore",
                        "a Postgres deployment admitted writes after F1; R0 is forbidden")
                checked.add(version)
        require(
            page_data.page == page and page_data.total_pages is not None and page < page_data.total_pages,
            "Worker deploy history is truncated before F1",
        )
    require(False, "Worker deploy history exceeds the F1 safety window")


def _expected_before_results(receipt: Mapping[str, object]) -> list[JsonValue]:
    try:
        receipt_obj = expect_object(receipt, label="F1 receipt")
        before = require_field(receipt_obj, "restore_state_before", label="F1 receipt")
        if before is None:
            return []
        return [expect_object(before, label="F1 receipt restore_state_before")]
    except ValueError:
        raise Failure("invalid F1 receipt restore_state_before; stop") from None


def run_d1(args, receipt: Mapping[str, object]) -> None:
    if args.remote:
        require(not args.config and not args.persist_to, "--config and --persist-to are local only")
        require(args.database == receipt["d1_uuid"], "D1 UUID does not match the F1 receipt")
        if args.operation == "r0":
            require(args.confirm_r0, "remote R0 requires --confirm-r0")
            verify_deploy_history(args.worker, receipt)
        else:
            require(args.confirm_fence, "remote fence operation requires --confirm-fence")
        query = lambda sql, p: parse_d1_result(
            d1_query(args.database, sql, p),
            require_success=False,
            require_meta=True,
            message="D1 remote response invalid; outcome unknown, stop",
        )
    else:
        query = lambda sql, p: local_query(args, sql, p)
    sql, params = statement(args.operation, receipt)
    result = query(sql, params)
    rows = result.results
    require(
        rows == [] or (len(rows) == 1 and _is_returning_id_one(rows[0])),
        "D1 returning rows invalid; outcome unknown, stop",
    )
    changes = result.changes if args.remote else len(rows)
    require(type(changes) is int and changes == len(rows), "D1 change count inconsistent; stop")
    if changes == 0 and args.operation == "r0":
        current = query(f"SELECT {idents(RESTORE_COLUMNS)} FROM restore_state WHERE id=1", ())
        expected_results = _expected_before_results(receipt)
        if current.results == expected_results:
            require(False, "R0 changed 0 rows; D1 already matches the pre-arm row, but this did not authorize a version rollback")
        require(False, "D1 disarm changed 0 rows; live row differs or F7 started, stop")
    require(changes == 1, "D1 fence changed 0 rows; do not deploy or continue")
    report = dict(changes=changes, f1_attempt_id=receipt["f1_attempt_id"], d1_uuid=receipt["d1_uuid"])
    if args.operation == "mark-f7":
        report["f7_marked_at_ms"] = params[1]
    print(json.dumps(report))


def replay_start(receipt, census):
    parsed = parse_replay_census(census)
    require(
        parsed.f1_attempt_id == receipt["f1_attempt_id"] and parsed.d1_uuid == receipt["d1_uuid"],
        "F3 census does not match the F1 attempt",
    )
    start = receipt["f1_started_at_ms"]
    held = parsed.s_held_ms
    since = max(0, min(start, held if held is not None else start) - 600_000)
    print(json.dumps({"since_ms": since, "margin_ms": 0}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--f1", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare-f1", type=Path, help="write a new private F1 receipt from the pre-arm record")
    mode.add_argument("--r1b-census", help="read pg-copy JSON (or - for stdin) and report the replay start")
    mode.add_argument("--local", action="store_true")
    mode.add_argument("--remote", action="store_true")
    parser.add_argument("--operation", choices=("r0", "arm-f1", "mark-f7"), default="r0")
    parser.add_argument("--confirm-r0", action="store_true")
    parser.add_argument("--confirm-fence", action="store_true")
    parser.add_argument("--worker")
    parser.add_argument("--database")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--persist-to", type=Path)
    parser.add_argument("--wrangler", default="wrangler")
    args = parser.parse_args()
    if args.prepare_f1:
        prepare_receipt(args.f1, args.prepare_f1)
        return
    receipt = f1_receipt(args.f1)
    if args.r1b_census:
        replay_start(receipt, json_input(args.r1b_census))
    else:
        run_d1(args, receipt)


if __name__ == "__main__":
    raise SystemExit(diagnostic_main(main))
