#!/usr/bin/env python3
"""Generate and verify code-owned operational facts in ops/FACTS.generated.md."""

from __future__ import annotations

import argparse
import difflib
import json
from pathlib import Path
import re
import sys
import tomllib

OPS_DIR = Path(__file__).resolve().parent
WORKER_DIR = OPS_DIR.parent
REPO_ROOT = WORKER_DIR.parents[1]
DEFAULT_OUT = OPS_DIR / "FACTS.generated.md"


def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _extract_rust_consts(rel: str, names: tuple[str, ...]) -> dict[str, str]:
    text = _read(rel)
    found: dict[str, str] = {}
    for name in names:
        m = re.search(rf"(?:pub\s+)?const\s+{re.escape(name)}\s*:\s*[^=]+=\s*([^;]+);", text)
        if not m:
            raise RuntimeError(f"missing const {name} in {rel}")
        found[name] = " ".join(m.group(1).split())
    return found


def _extract_admin_routes() -> tuple[list[str], list[str]]:
    ingress = _read("crates/velmora-bridge/src/ingress.rs")
    m = re.search(r"ADMIN_READ_ROUTES\s*:\s*\[[^\]]+\]\s*=\s*\[([\s\S]*?)\];", ingress)
    if not m:
        raise RuntimeError("missing ADMIN_READ_ROUTES in ingress.rs")
    read_routes = re.findall(r'"(/_admin/[^"]+)"', m.group(1))

    admin = _read("crates/velmora-bridge/src/service/admin.rs")
    routes: set[str] = set()
    for hit in re.findall(r'"(/[^"]+)"\s+if\s+(?:get|post)\b', admin):
        if hit.startswith("/") and hit != "/_admin":
            routes.add("/_admin" + hit)
    # Extract parameterized admin route templates including required suffixes.
    if 'rest.strip_prefix("/dev/")' in admin and '"guard-selftest"' in admin:
        routes.add("/_admin/dev/guard-selftest")
    if 'rest.strip_prefix("/objects/")' in admin:
        routes.add("/_admin/objects/{bucket}/{key}")
    if 'rest.strip_prefix("/evict/")' in admin:
        routes.add("/_admin/evict/{bucket}/{key}")
    if 'rest.strip_prefix("/drill/")' in admin:
        routes.add("/_admin/drill/{bucket}/{key}")
    if 'rest.strip_prefix("/keys/")' in admin:
        if 'strip_suffix("/grants")' in admin:
            routes.add("/_admin/keys/{id}/grants")
        if "revoke_key(" in admin:
            routes.add("/_admin/keys/{id}")
    if re.search(r'\.strip_prefix\("/tenants/"\)[\s\S]{0,80}\.strip_suffix\("/assign"\)', admin):
        routes.add("/_admin/tenants/{id}/assign")
    usage = _read("workers/s3-bridge/src/usage.rs")
    m_dl = re.search(r'ADMIN_DOWNLOADS_PATH\s*:\s*&str\s*=\s*"([^"]+)"', usage)
    if m_dl:
        routes.add(m_dl.group(1))
    return sorted(routes), read_routes


def _extract_mgmt_routes() -> tuple[list[str], list[tuple[str, str]]]:
    route_rs = _read("crates/velmora-bridge/src/mgmt/route.rs")
    paths_rs = _read("crates/velmora-mgmt-types/src/paths.rs")
    consts: dict[str, str] = {}
    for src in (paths_rs, route_rs):
        for name, val in re.findall(r'const\s+([A-Z0-9_]+)\s*:\s*&str\s*=\s*"(/v1/[^"]+)"', src):
            consts[name] = val
    m_srv = re.search(r"pub const SERVED\s*:\s*&\[\(&str,\s*&str\)\]\s*=\s*&\[([\s\S]*?)\];", route_rs)
    if not m_srv:
        raise RuntimeError("missing SERVED in crates/velmora-bridge/src/mgmt/route.rs")
    served_pairs: list[str] = []
    for method, sym in re.findall(r'\("([A-Z]+)",\s*([A-Z0-9_]+)\)', m_srv.group(1)):
        if sym not in consts:
            raise RuntimeError(f"unresolved SERVED route const {sym}")
        served_pairs.append(f"{method} {consts[sym]}")
    m_ns = re.search(r"NOT_SERVED\s*:\s*&\[\(&str,\s*&str\)\]\s*=\s*&\[([\s\S]*?)\];", paths_rs)
    if not m_ns:
        raise RuntimeError("missing NOT_SERVED in velmora-mgmt-types/src/paths.rs")
    not_served = re.findall(r'\("([A-Z]+)",\s*"(/v1/[^"]+)"\)', m_ns.group(1))
    return sorted(set(served_pairs)), not_served


def _extract_metrics_indices() -> tuple[list[str], list[str], list[str]]:
    metrics_rs = _read("crates/velmora-bridge/src/metrics.rs")
    download_rs = _read("crates/velmora-bridge/src/metrics/download.rs")
    indices = sorted(
        set(
            ["req", "cold", "job"]
            + re.findall(r'"((?:req\.error|get\.r2|metadata\.r2|get\.body|get\.body_error)\.v\d+)"', metrics_rs + download_rs)
        )
    )
    m_stage = re.search(r"pub enum FailureStage\s*\{([\s\S]*?)\}", metrics_rs)
    stages = re.findall(r"^\s*([A-Z][A-Za-z0-9_]+),", m_stage.group(1), re.M) if m_stage else []
    m_tier = re.search(r"pub enum ServeTier\s*\{([\s\S]*?)\}", metrics_rs)
    tiers = re.findall(r"^\s*([A-Z][A-Za-z0-9_]+),", m_tier.group(1), re.M) if m_tier else []
    return indices, stages, tiers


def _extract_job_metrics_sample() -> tuple[str, str]:
    w_metrics = _read("workers/s3-bridge/src/metrics.rs")
    m_var = re.search(r'JsValue::from_str\("(JOB_METRICS_SAMPLE)"\)', w_metrics)
    if not m_var:
        raise RuntimeError("missing JOB_METRICS_SAMPLE binding in workers/s3-bridge/src/metrics.rs")
    c_metrics = _read("crates/velmora-bridge/src/metrics.rs")
    m_def = re.search(r"pub fn job_sample\([^)]*\)\s*->\s*u32\s*\{\s*raw\.map_or\((\d+),", c_metrics)
    if not m_def:
        raise RuntimeError("missing job_sample default in crates/velmora-bridge/src/metrics.rs")
    return m_var.group(1), m_def.group(1)


def _extract_scrub_alerts() -> list[str]:
    scrub_rs = _read("crates/velmora-bridge/src/scrub.rs")
    return sorted(set(re.findall(r'"(scrub-[a-z-]+)\b', scrub_rs)))


def _extract_hotctl_enums() -> tuple[list[str], list[str], str]:
    hotctl_rs = _read("crates/velmora-bridge/src/hotctl.rs")
    m_r = re.search(r"impl Reason\s*\{[\s\S]*?match self\s*\{([\s\S]*?)\}\s*\}", hotctl_rs)
    reasons = re.findall(r'=>\s*"([^"]+)"', m_r.group(1)) if m_r else []
    m_s = re.search(r"impl Step\s*\{[\s\S]*?match self\s*\{([\s\S]*?)\}\s*\}", hotctl_rs)
    steps = re.findall(r'=>\s*"([^"]+)"', m_s.group(1)) if m_s else []
    m_rh = re.search(r"pub const REUSE_HOURS\s*:\s*[^=]+=\s*(\[[^\]]+\]);", hotctl_rs)
    reuse_hours = m_rh.group(1) if m_rh else "[]"
    return reasons, steps, reuse_hours


def _extract_deploy_forbidden_vars() -> list[str]:
    yml = _read(".github/workflows/deploy-production.yml")
    forbidden = set(re.findall(r"the prod section of the shipped file sets ([A-Z0-9_]+)", yml))
    m_scrub = re.search(r"scrub_names\s*=\s*\(([\s\S]*?)\)", yml)
    if m_scrub:
        forbidden.update(re.findall(r'"([A-Z0-9_]+)"', m_scrub.group(1)))
    return sorted(forbidden)


def _extract_pg_migrations() -> list[str]:
    pg_dir = WORKER_DIR / "pg"
    return sorted(p.name for p in pg_dir.glob("[0-9][0-9][0-9][0-9]_*.sql"))


def render_facts() -> str:
    wrangler = tomllib.loads(_read("workers/s3-bridge/wrangler.toml"))
    prod_vars: dict[str, str] = {str(k): str(v) for k, v in (wrangler.get("vars") or {}).items()}
    dev_vars: dict[str, str] = {
        str(k): str(v) for k, v in ((wrangler.get("env") or {}).get("dev", {}).get("vars") or {}).items()
    }
    obs = wrangler.get("observability") or {}
    obs_enabled = bool(obs.get("enabled", False))
    obs_logs = bool((obs.get("logs") or {}).get("enabled", False))
    obs_traces = bool((obs.get("traces") or {}).get("enabled", False))
    datasets = [d.get("dataset", "") for d in (wrangler.get("analytics_engine_datasets") or [])]

    cfg_consts = _extract_rust_consts(
        "crates/velmora-bridge/src/config.rs",
        (
            "REAL_DATA_READY",
            "MAX_EXTENT_BYTES_LIMIT",
            "MAX_PUT_BYTES_LIMIT",
            "MAX_OBJECT_BYTES_LIMIT",
            "DEFAULT_SLICE_BYTES",
            "SINGLE_RECORD_EXTENTS",
            "ORPHAN_GRACE_MS",
            "FULL_GC_GRACE_MS",
            "DEFAULT_HOT_CAP_BYTES",
            "COLD_FILL_REREAD_MS",
            "DEFAULT_POST_SOCKETS",
            "DEFAULT_COLD_SOCKETS",
            "MAX_COLD_SOCKETS",
            "MAX_JOB_BUDGET_BYTES",
            "DEFAULT_PROPAGATION_GRACE_SECS",
            "DEFAULT_METRICS_SAMPLE",
            "MAX_EXTRA_S3_HOSTS",
        ),
    )
    hotctl_consts = _extract_rust_consts(
        "crates/velmora-bridge/src/hotctl.rs",
        ("MEASURABLE_MAX_BYTES", "EXTENT_BYTES", "HIT_KEY", "UNSURE_KEY"),
    )
    admin_routes, admin_read_routes = _extract_admin_routes()
    mgmt_served, mgmt_not_served = _extract_mgmt_routes()
    metrics_indices, failure_stages, serve_tiers = _extract_metrics_indices()
    job_sample_var, job_sample_default = _extract_job_metrics_sample()
    scrub_alerts = _extract_scrub_alerts()
    hotctl_reasons, hotctl_steps, reuse_hours = _extract_hotctl_enums()
    forbidden_vars = _extract_deploy_forbidden_vars()
    pg_migrations = _extract_pg_migrations()

    # Behavioral contract asserted directly against hotctl::decide & Bridge in ops_hotctl_facts.rs.
    hotctl_contract = {
        "prod_safety_min_age_secs": int(prod_vars["SAFETY_MIN_AGE_SECS"]),
        "prod_hot_cap_bytes": int(prod_vars["HOT_CAP_BYTES"]),
        "first_ever_shadow": {
            "reason": "hold_err",
            "step": "hold",
            "cap_after": int(prod_vars["HOT_CAP_BYTES"]),
        },
        "return_from_fixed_after_72h_300_rpd": {
            "reason": "idle",
            "step": "shrink",
            "target": 96_636_764_160,
            "cap_after": int(prod_vars["HOT_CAP_BYTES"]),
        },
        "fixed_preserves_meta_sample": True,
        "failed_flush_next_reason": "hold_unsure",
        "held_safety_copies_counted_as_hits": True,
        "held_safety_copies_in_evictable_bytes": False,
        "observability_logs_enabled": obs_logs,
    }

    lines: list[str] = [
        "# Velmora S3 bridge operational facts (generated)",
        "",
        "Generated from code by `python3 -I workers/s3-bridge/ops/generate_facts.py --write`.",
        "Do not hand-edit. CI checks freshness (`test_generate_facts.py`) and runtime contracts (`ops_hotctl_facts.rs`).",
        "",
        "## Shipped `wrangler.toml` settings",
        "",
        f"- Observability: `enabled={obs_enabled}`, `logs={obs_logs}`, `traces={obs_traces}`.",
        f"- Analytics Engine `METRICS` datasets: `{', '.join(datasets)}`.",
        f"- Durable Object export `PermitGate`: `{'PermitGate' in (wrangler.get('exports') or {})}`.",
        "",
        "| Variable | Production (`[vars]`) | Dev (`[env.dev.vars]`) |",
        "|---|---|---|",
    ]
    for key in sorted(set(prod_vars) | set(dev_vars)):
        pv = f"`{prod_vars[key]}`" if key in prod_vars else "unset"
        dv = f"`{dev_vars[key]}`" if key in dev_vars else "unset"
        lines.append(f"| `{key}` | {pv} | {dv} |")

    lines.extend(
        [
            "",
            "## Production variables managed exclusively by `.github/workflows/deploy-production.yml`",
            "",
            ", ".join(f"`{v}`" for v in forbidden_vars),
            "",
            "## Core bridge constants (`crates/velmora-bridge/src/config.rs`)",
            "",
            "| Constant | Expression |",
            "|---|---|",
        ]
    )
    for k, v in cfg_consts.items():
        lines.append(f"| `{k}` | `{v}` |")

    lines.extend(
        [
            "",
            "## Admin routes (`/_admin/*`)",
            "",
            "- Read-only token (`ADMIN_READ_TOKEN`) routes: " + ", ".join(f"`{r}`" for r in admin_read_routes),
            "- All `/_admin/*` routes: " + ", ".join(f"`{r}`" for r in admin_routes),
            "",
            "## Management plane routes (`/v1/*`)",
            "",
            "- Served: " + ", ".join(f"`{r}`" for r in mgmt_served),
            "- `NOT_SERVED` (`404`): " + ", ".join(f"`{m} {p}`" for m, p in mgmt_not_served),
            "",
            "## Analytics Engine `METRICS` schemas",
            "",
            "- `index1` values: " + ", ".join(f"`{i}`" for i in metrics_indices),
            "- `FailureStage`: " + ", ".join(f"`{s}`" for s in failure_stages),
            "- `ServeTier`: " + ", ".join(f"`{t}`" for t in serve_tiers),
            f"- `{job_sample_var}` default: `{job_sample_default}` (`0` disables, `1` records every job).",
            "",
            "## Scrub alerts (`crates/velmora-bridge/src/scrub.rs`)",
            "",
            ", ".join(f"`{a}`" for a in scrub_alerts),
            "",
            "## Hot-cache controller (`crates/velmora-bridge/src/hotctl.rs`)",
            "",
            f"- `MEASURABLE_MAX_BYTES`: `{hotctl_consts['MEASURABLE_MAX_BYTES']}`, `EXTENT_BYTES`: `{hotctl_consts['EXTENT_BYTES']}`, `REUSE_HOURS`: `{reuse_hours}`.",
            "- `Reason` values: " + ", ".join(f"`{r}`" for r in hotctl_reasons),
            "- `Step` values: " + ", ".join(f"`{s}`" for s in hotctl_steps),
            "",
            "Executable runtime contract checked by `crates/velmora-bridge/tests/ops_hotctl_facts.rs`:",
            "",
            "```json hotctl-contract",
            json.dumps(hotctl_contract, indent=2, sort_keys=True),
            "```",
            "",
            "## PostgreSQL schema stages (`workers/s3-bridge/pg/`)",
            "",
            f"Total stages: `{len(pg_migrations)}` (`{pg_migrations[0]}` through `{pg_migrations[-1]}`).",
            "",
            ", ".join(f"`{m}`" for m in pg_migrations),
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Generate or verify workers/s3-bridge/ops/FACTS.generated.md.")
    p.add_argument("--output", default=str(DEFAULT_OUT))
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = p.parse_args(argv)

    out_path = Path(args.output)
    rendered = render_facts()
    if args.write:
        out_path.write_text(rendered, encoding="utf-8")
        print(f"wrote {out_path} ({len(rendered.encode('utf-8'))} bytes)")
        return 0

    if not out_path.exists():
        print(f"missing generated facts file: {out_path}", file=sys.stderr)
        return 1
    existing = out_path.read_text(encoding="utf-8")
    if existing != rendered:
        diff = difflib.unified_diff(
            existing.splitlines(keepends=True),
            rendered.splitlines(keepends=True),
            fromfile=str(out_path),
            tofile="generated",
        )
        sys.stderr.writelines(diff)
        print(
            "FACTS.generated.md is out of date. Run: python3 -I workers/s3-bridge/ops/generate_facts.py --write",
            file=sys.stderr,
        )
        return 1
    print(f"OK: {out_path} matches code ({len(rendered.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
