#!/usr/bin/env python3
"""Fast, affected-area checks for the commits Git is about to send."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def git(*args):
    return subprocess.check_output(("git", *args))


def paths(*args):
    return [os.fsdecode(path) for path in git(*args).split(b"\0") if path]


def check(*args, **kwargs):
    print("pre-push:", *args, flush=True)
    subprocess.run(args, check=True, **kwargs)


def scan_commits(base, head):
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
            "gitleaks", "git", source, "--redact", "--no-banner",
            "--ignore-gitleaks-allow", f"--config={policy / '.gitleaks.toml'}",
            f"--gitleaks-ignore-path={policy / '.gitleaksignore'}",
            f"--log-opts=--text --diff-merges=first-parent {base}..{head}",
        )


def check_rust(changed):
    flags = ("--locked", "--offline")
    bridge = "velmora-bridge"
    worker = "velmora-s3-bridge"
    pg_load = "velmora-pg-load"
    shared = any(path in {"Cargo.toml", "Cargo.lock"} or path.startswith(
        (".cargo/", "vendor/")
    ) for path in changed)
    if not shared and not any(
        path.startswith(("crates/", "workers/s3-bridge/", "workers/pg-load/", "workers/nntp-probe/"))
        and Path(path).suffix in {".rs", ".toml", ".lock", ".sql"}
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
        if shared or any(path.startswith(directory + "/") and
                         Path(path).suffix in {".rs", ".toml", ".sql"}
                         for path in changed)
    }
    probe = "workers/nntp-probe/Cargo.toml"
    if any(path.startswith("workers/nntp-probe/") for path in changed):
        check("cargo", "fmt", "--manifest-path", probe, "--", "--check")
        check("cargo", "clippy", *flags, "--manifest-path", probe,
              "--target", "wasm32-unknown-unknown", "--", "-D", "warnings")
    native = sorted(selected.keys() - {pg_load, worker})
    if native:
        packages = [arg for package in native for arg in ("-p", package)]
        features = []
        if bridge in native:
            features += ["--features", f"{bridge}/testkit"]
        if "velmora-recover" in native:
            features += ["--features", "velmora-recover/recovery-cli"]
        check("cargo", "clippy", *flags, *packages, *features, "--all-targets", "--", "-D", "warnings")
    wasm = selected.keys() & {worker, pg_load}
    if native:
        # Worker compilation catches API and feature changes in library crates.
        wasm = wasm | {worker}
    for package in sorted(wasm):
        check("cargo", "clippy", *flags, "-p", package,
              "--target", "wasm32-unknown-unknown", "--", "-D", "warnings")
    if bridge in selected or worker in selected:
        # These tests cover SQL bind arity and SQLite DDL without a PG service.
        check("cargo", "test", *flags, "-p", bridge, "--features", "testkit,pg-test-record",
              "--lib", "pg_manifest_tests")
        check("cargo", "test", *flags, "-p", bridge, "--features", "testkit",
              "--test", "contract", "ddl_applies_cleanly_with_fixed_times")
    for package in native:
        directory, pkg = selected[package]
        for target in pkg["targets"]:
            path = Path(target["src_path"]).relative_to(Path.cwd()).as_posix()
            if "test" in target["kind"] and path in changed:
                check("cargo", "test", *flags, "-p", package,
                      "--test", target["name"], *features_for_test(package, target))
        if package != bridge and any(
            path.startswith(directory + "/src/") and path.endswith(".rs") for path in changed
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
    worker = "workers/s3-bridge/"
    if any(path.startswith(worker + "test/") or path == worker + "entry.mjs" for path in changed):
        node_tests(head, worker + "test/", ".test.mjs")
    tools = Path(worker) / "tools"
    if any(path.startswith(worker) and path.endswith(".sql") for path in changed):
        check(sys.executable, "-I", str(tools / "test_dr_drill.py"),
              "FormatTest.test_every_catalogue_table_is_classified")
    if changed.intersection({worker + "bundle.sh", worker + "wrangler.toml",
                             str(tools / "size_check.sh")}):
        changed = changed | {str(tools / "test_bundle_size.py")}
    # Run the existing tool test whose implementation or test was edited.
    for test in sorted(tools.glob("test_*.py")):
        implementation = tools / test.name.removeprefix("test_")
        if str(test) in changed or str(implementation) in changed:
            check(sys.executable, "-I", str(test))


def node_tests(head, directory, suffix):
    tests = [path for path in paths("ls-tree", "-r", "--name-only", "-z", head,
                                   "--", directory) if path.endswith(suffix)]
    if not tests:
        raise ValueError(f"No Node tests found in {directory}")
    check("node", "--test", *tests)


def check_size(base, head):
    # GitHub rejects files over 100 MiB. Check all blobs introduced by the
    # update, including a large file added and removed before the final tree.
    objects = git("rev-list", "--objects", "--no-object-names", f"{base}..{head}")
    sizes = subprocess.check_output(
        ("git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"),
        input=objects,
    )
    for entry in sizes.splitlines():
        oid, kind, size = entry.split()
        if kind == b"blob" and int(size) > 100 * 1024 * 1024:
            raise ValueError(f"Git blob {oid.decode()} exceeds GitHub's 100 MiB limit")


def main():
    remote, _url = sys.argv[1:]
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
        check_size(start, head)
        scan_commits(start, head)
    check_other(changed, head)
    check_rust(changed)
    print(f"pre-push: passed for {remote} at {head[:12]}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"pre-push: {error}")
