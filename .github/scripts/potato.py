#!/usr/bin/env python3
"""Fast, affected-area checks for the commits Git is about to send."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

WORKER = "workers/s3-bridge/"
ENTRY_INPUTS = {WORKER + name for name in ("entry.mjs", "entry-marker.mjs", "wrangler.toml")}
OPS_TESTS = {
    "catalog-export.sh": "tools/test_catalog_export.py",
    "cx_readback.py": "tools/test_cx_readback.py",
    "dr_drill.py": "tools/test_dr_drill.py",
    "pg-copy.py": "tools/test_pg_copy.py",
    "pg-migrate.sh": "tools/test_pg_migrate.py",
    "recovery_shred.py": "ops/test_recovery_shred.py",
    "test_recovery_shred.py": "ops/test_recovery_shred.py",
}


def git(*args):
    return subprocess.check_output(("git", *args))


def paths(*args):
    return [os.fsdecode(path) for path in git(*args).split(b"\0") if path]


def check(*args, **kwargs):
    print("pre-push:", *(arg if arg.isprintable() else repr(arg) for arg in args), flush=True)
    subprocess.run(args, check=True, **kwargs)


def scan_commits(base, revision):
    # Use the base policy, as CI does. Scan patches per commit so a secret
    # introduced and then deleted in the same push still fails.
    with tempfile.TemporaryDirectory(prefix="velmora-pre-push-") as directory:
        policy = Path(directory)
        for name in (".gitleaks.toml", ".gitleaksignore"):
            entry = git("ls-tree", "--name-only", base, "--", name)
            fallback = b"[extend]\nuseDefault = true\n" if name.endswith(".toml") else b""
            contents = git("show", f"{base}:{name}") if entry else fallback
            (policy / name).write_bytes(contents)
        # Gitleaks also loads an ignore file from its git source directory.
        # Point it at the Git directory so it cannot load the branch's file.
        source = os.fsdecode(git("rev-parse", "--absolute-git-dir").strip())
        check(
            "gitleaks", "git", source, "--redact", "--no-banner", "--verbose",
            "--ignore-gitleaks-allow", f"--config={policy / '.gitleaks.toml'}",
            f"--gitleaks-ignore-path={policy / '.gitleaksignore'}",
            f"--log-opts=--text --diff-merges=first-parent {revision}",
        )


def rust_input(path):
    return Path(path).suffix in {".rs", ".toml", ".lock", ".sql"} or any(
        folder in path for folder in ("/tests/fixtures/", "/testdata/")
    ) or path.startswith("crates/velmora-bridge/tests/pg-") and path.endswith(".txt")


def check_rust(changed):
    flags = ("--locked", "--offline")
    bridge = "velmora-bridge"
    worker = "velmora-s3-bridge"
    pg_load = "velmora-pg-load"
    shared = any(path in {"Cargo.toml", "Cargo.lock"} or path.startswith(
        (".cargo/", "vendor/")
    ) for path in changed)
    if changed & ENTRY_INPUTS:
        check("cargo", "test", *flags, "-p", bridge, "--features", "testkit",
              "--lib", "the_entry_module_agrees")
    if not shared and not any(
        path.startswith(("crates/", "workers/s3-bridge/", "workers/pg-load/", "workers/nntp-probe/"))
        and rust_input(path)
        for path in changed
    ):
        return
    check("cargo", "fmt", "--all", "--", "--check")
    metadata = json.loads(subprocess.check_output(
        ("cargo", "metadata", *flags, "--format-version=1", "--no-deps")
    ))
    members = {
        Path(pkg["manifest_path"]).parent.relative_to(Path.cwd()).as_posix(): pkg
        for pkg in metadata["packages"] if pkg["id"] in metadata["workspace_members"]
    }
    selected = {
        pkg["name"]: (directory, pkg) for directory, pkg in members.items()
        if shared or any(path.startswith(directory + "/") and rust_input(path)
                         for path in changed)
    }
    probe = "workers/nntp-probe/Cargo.toml"
    if any(path.startswith("workers/nntp-probe/") for path in changed):
        check("cargo", "fmt", "--manifest-path", probe, "--", "--check")
        check("cargo", "clippy", *flags, "--manifest-path", probe,
              "--target", "wasm32-unknown-unknown", "--", "-D", "warnings")
    affected = set(selected)
    # A library edit can also break callers whose own files did not change.
    while True:
        dependents = {pkg["name"] for pkg in members.values() if
                      any(dep["name"] in affected for dep in pkg["dependencies"])}
        if dependents <= affected:
            break
        affected.update(dependents)
    native = sorted(affected - {pg_load, worker})
    if native:
        packages = [arg for package in native for arg in ("-p", package)]
        features = []
        if bridge in native:
            features += ["--features", f"{bridge}/testkit"]
        if "velmora-recover" in native:
            features += ["--features", "velmora-recover/recovery-cli"]
        check("cargo", "clippy", *flags, *packages, *features, "--all-targets", "--", "-D", "warnings")
    wasm = affected & {worker, pg_load}
    if native:
        # Worker compilation catches API and feature changes in library crates.
        wasm = wasm | {worker}
    for package in sorted(wasm):
        check("cargo", "clippy", *flags, "-p", package,
              "--target", "wasm32-unknown-unknown", "--", "-D", "warnings")
    if bridge in selected or worker in selected:
        # These tests cover SQL bind arity and SQLite DDL without a PG service.
        # A Worker-only change only needs the SQL tests that cross that boundary.
        unit_filter = [] if any(path.startswith(f"crates/{bridge}/src/") for path in changed) else [
            "pg_manifest_tests"
        ]
        check("cargo", "test", *flags, "-p", bridge, "--features", "testkit,pg-test-record",
              "--lib", *unit_filter)
        check("cargo", "test", *flags, "-p", bridge, "--features", "testkit",
              "--test", "contract", "ddl_applies_cleanly_with_fixed_times")
    for package in sorted(selected.keys() - {pg_load, worker}):
        directory, pkg = selected[package]
        fixtures = any(path.startswith(directory + "/tests/fixtures/") for path in changed)
        for target in pkg["targets"]:
            path = Path(target["src_path"]).relative_to(Path.cwd()).as_posix()
            if "test" in target["kind"] and (path in changed or fixtures):
                check("cargo", "test", *flags, "-p", package,
                      "--test", target["name"], *features_for_test(package, target))
        # Bridge runs its library tests with the catalogue features above.
        if package != bridge and any(
            path.startswith((directory + "/src/", directory + "/testdata/"))
            and rust_input(path) for path in changed
        ) and any("lib" in target["kind"] and target["test"] for target in pkg["targets"]):
            check("cargo", "test", *flags, "-p", package, "--lib")


def features_for_test(package, target):
    features = list(target.get("required-features", []))
    if package == "velmora-bridge":
        features.append("testkit")
    return ["--features", ",".join(features)] if features else []


def check_other(changed, head):
    existing = [path for path in changed if Path(path).is_file()]
    shell = [path for path in existing if path.endswith(".sh") or path.startswith(".githooks/")]
    for path in shell:
        check("bash", "-n", "--", path)
    for path in existing:
        if path.endswith((".js", ".mjs", ".cjs")):
            check("node", "--check", "./" + path)
        if path.endswith(".py"):
            check(sys.executable, "-I", "-B", "-c",
                  "import pathlib, sys; p = pathlib.Path(sys.argv[1]); compile(p.read_bytes(), str(p), 'exec')",
                  path)
    workflows = [path for path in existing if path.startswith((".github/workflows/", ".github/actions/"))
                 and path.endswith((".yml", ".yaml"))]
    if workflows:
        check("zizmor", "--offline", "--no-config", "--no-ignores", "--strict-collection",
              "--persona=auditor", *workflows)
    if any(path.startswith(("apps/console/src/", "apps/console/public/", "apps/console/test/"))
           or path == "apps/console/package.json" for path in changed):
        node_tests(head, "apps/console/test/", ".test.js")
    if any(path.startswith(WORKER + "test/") for path in changed) or changed & ENTRY_INPUTS:
        node_tests(head, WORKER + "test/", ".test.mjs")
    if any(path.startswith(("workers/alerts/src/", "workers/alerts/test/", "workers/alerts/package"))
           for path in changed):
        alerts = Path("workers/alerts")
        check("npm", "ci", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", cwd=alerts)
        # The other alerts tests create PostgreSQL schemas. Use the fake
        # bindings locally and leave the service-backed suite to CI.
        check("node", "--test", "test/mail-alerts.test.js", "test/queue-lag.test.js", cwd=alerts)
    if any(path.startswith(".githooks/") or path in {
        ".github/scripts/potato.py", ".github/scripts/test-pre-push.py"
    } for path in changed):
        check(sys.executable, "-I", ".github/scripts/test-pre-push.py")
    tools = Path(WORKER) / "tools"
    if any(path.startswith(WORKER) and path.endswith(".sql") for path in changed):
        check(sys.executable, "-I", str(tools / "test_dr_drill.py"),
              "FormatTest.test_every_catalogue_table_is_classified")
    if changed.intersection({WORKER + "bundle.sh", WORKER + "wrangler.toml",
                             str(tools / "size_check.sh")}):
        changed = changed | {str(tools / "test_bundle_size.py")}
    if ".github/workflows/ci.yml" in changed:
        changed = changed | {str(tools / "test_deploy_config.py")}
    selected = {WORKER + test for source, test in OPS_TESTS.items()
                if WORKER + "ops/" + source in changed}
    # Run the existing tool test whose implementation or test was edited.
    for test in sorted(tools.glob("test_*.py")):
        implementation = tools / test.name.removeprefix("test_")
        if str(test) in changed or str(implementation) in changed:
            selected.add(str(test))
    for test in sorted(selected):
        # Recovery shred's tests import the script from their own directory.
        mode = ("-E", "-B") if test.startswith(WORKER + "ops/") else ("-I",)
        # The full export matrix takes close to two minutes on its own.
        cases = (
            "CatalogueScripts.test_export",
            "CatalogueScripts.test_invalid_export_settings",
            "CatalogueScripts.test_export_rejects_dump_without_schema_before_any_upload",
            "CatalogueScripts.test_import_round_trip",
        ) if test.endswith("/test_catalog_export.py") else ()
        check(sys.executable, *mode, test, *cases)


def node_tests(head, directory, suffix):
    tests = [path for path in paths("ls-tree", "-r", "--name-only", "-z", head,
                                   "--", directory) if path.endswith(suffix)]
    if not tests:
        raise ValueError(f"No Node tests found in {directory}")
    check("node", "--test", *tests)


def check_size(revision):
    # GitHub rejects files over 100 MiB. Check all blobs introduced by the
    # update, including a large file added and removed before the final tree.
    objects = git("rev-list", "--objects", "--no-object-names", revision)
    sizes = subprocess.check_output(
        ("git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"),
        input=objects,
    )
    for entry in sizes.splitlines():
        oid, kind, size = entry.split()
        if kind == b"blob" and int(size) > 100 * 1024 * 1024:
            raise ValueError(f"Git blob {oid.decode()} exceeds GitHub's 100 MiB limit")


def main():
    remote, url = sys.argv[1:]
    updates = [line.split() for line in sys.stdin if line.strip()]
    tips = {local for _, local, _, _ in updates if local.strip("0")}
    if not tips:
        return
    head = git("rev-parse", "HEAD").decode().strip()
    if any(git("rev-parse", tip + "^{commit}").decode().strip() != head for tip in tips):
        raise ValueError("Check out each ref being pushed so checks can run against its committed tree.")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("Commit or stash local changes before pushing.")
    # Use the PR's whole patch on every update, including the first branch push.
    base = git("merge-base", "refs/remotes/origin/main", head).decode().strip()
    changed = set()
    # If pushing directly to main, the old advertised tip is also a base.
    ranges = {base}
    for _, local, target, previous in updates:
        if local.strip("0") and target == "refs/heads/main" and previous.strip("0"):
            ranges.add(git("merge-base", previous, head).decode().strip())
    for start in sorted(ranges):
        check("git", "diff", "--check", start, head)
        changed.update(paths("diff", "--no-renames", "--name-only", "-z", start, head))
    origin = os.fsdecode(git("remote", "get-url", "origin").strip())
    revisions = {f"{start}..{head}" for start in ranges}
    if url != origin:
        # Cached origin refs say nothing about a mirror or other push URL.
        # Use the advertised old commit when known. A new endpoint can receive
        # the entire reachable history, so scan it when no old tip is known.
        revisions = set()
        for _, local, _, previous in updates:
            if not local.strip("0"):
                continue
            known = previous.strip("0") and subprocess.run(
                ("git", "cat-file", "-e", previous + "^{commit}"), check=False
            ).returncode == 0
            revisions.add(f"{previous}..{head}" if known else head)
        if head in revisions:
            revisions = {head}
    for revision in sorted(revisions):
        check_size(revision)
        scan_commits(base, revision)
    check_other(changed, head)
    check_rust(changed)
    if git("rev-parse", "HEAD").decode().strip() != head or git("status", "--porcelain"):
        raise ValueError("The worktree changed during checks. Retry the push from the original clean tree.")
    print(f"pre-push: passed for {remote} at {head[:12]}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"pre-push: {error}")
