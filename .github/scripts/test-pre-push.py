#!/usr/bin/env python3
"""Prove a normal git push runs the installed hook in a linked worktree."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
FILES = (".githooks/install", ".githooks/pre-push", ".github/scripts/potato.py")


def audit_scripts():
    # Keep agent entry points from disabling Git hooks. Assemble the strings
    # here so the audit can scan its own source along with the other scripts.
    flags = re.compile(
        r"--no" + r"-verify\b|\bHUSKY" + r"=['\"]?0\b|"
        r"core\.hooks" + r"path\s*=\s*['\"]?/dev/null",
        re.IGNORECASE,
    )
    files = subprocess.check_output(
        ("git", "ls-files", "-z", "--", ".github", ".githooks", ".t3", "scripts", "bin"),
        cwd=ROOT,
    )
    for name in filter(None, os.fsdecode(files).split("\0")):
        if flags.search((ROOT / name).read_text(errors="replace")):
            raise SystemExit(f"Git hook bypass in {name}")


def test_push():
    with tempfile.TemporaryDirectory(prefix="velmora-hook-test-") as directory:
        root = Path(directory)
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        # A Git hook exports repository-local variables. Clear them before
        # initializing fixtures so their Git commands use the fixture's cwd.
        local_vars = subprocess.check_output(("git", "rev-parse", "--local-env-vars"), text=True)
        for name in local_vars.splitlines():
            env.pop(name, None)
        env["PATH"] = str(root) + os.pathsep + env["PATH"]

        def run(*cmd, cwd=root, succeeds=True):
            result = subprocess.run(cmd, cwd=cwd, env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            if (result.returncode == 0) != succeeds:
                raise RuntimeError(f"{cmd}: {result.stdout}")
            return result.stdout

        clone, remote, linked = (root / name for name in ("local", "remote", "linked"))
        run("git", "init", "-q", "--bare", str(remote))
        run("git", "init", "-q", "-b", "main", str(clone))
        for name in FILES:
            source = ROOT / name
            assert source.is_file() and (name.endswith(".py") or os.access(source, os.X_OK)), name
            dest = clone / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
        run("git", "config", "user.name", "Pre-push test", cwd=clone)
        run("git", "config", "user.email", "prepush@example.invalid", cwd=clone)
        run("git", "remote", "add", "origin", str(remote), cwd=clone)
        run("git", "add", ".", cwd=clone)
        run("git", "commit", "-qm", "base", cwd=clone)
        base = run("git", "rev-parse", "HEAD", cwd=clone).strip()
        run("git", "update-ref", "refs/remotes/origin/main", base, cwd=clone)
        run("./.githooks/install", cwd=clone)
        assert run("git", "config", "--get", "core.hooksPath", cwd=clone).strip() == ".githooks"
        run("git", "worktree", "add", "-qb", "candidate", str(linked), cwd=clone)

        # A fake scanner makes the integration test fast and verifies that a
        # required check's failure aborts an actual push to a local bare remote.
        scanner = root / "gitleaks"
        scanner.write_text("#!/bin/sh\necho 'fixture scanner rejected commit' >&2\nexit 1\n")
        scanner.chmod(0o755)
        (linked / "README.md").write_text("one changed line\n")
        run("git", "add", "README.md", cwd=linked)
        run("git", "commit", "-qm", "change", cwd=linked)
        push = ("git", "push", "origin", "HEAD:refs/heads/candidate")
        assert "fixture scanner rejected commit" in run(*push, cwd=linked, succeeds=False)
        run("git", "show-ref", "--verify", "refs/heads/candidate", cwd=remote, succeeds=False)

        scanner.write_text("#!/bin/sh\nexit 0\n")
        (linked / "README.md").write_text("dirty worktree\n")
        assert "Commit or stash" in run(*push, cwd=linked, succeeds=False)
        run("git", "restore", "README.md", cwd=linked)
        assert "pre-push: passed" in run(*push, cwd=linked)

        shared = root / "shared-hooks"
        shared.mkdir()
        dispatcher = shared / "pre-push"
        dispatcher.write_text("#!/bin/sh\n"
                              "# Dispatches to the tracked .githooks/pre-push hook.\n"
                              'exec .githooks/pre-push "$@"\n')
        dispatcher.chmod(0o755)
        run("git", "config", "core.hooksPath", str(shared), cwd=clone)
        run("./.githooks/install", cwd=linked)
        assert run("git", "config", "--get", "core.hooksPath", cwd=linked).strip() == str(shared)

        # A direct push must include the advertised old main tip even when
        # the configured PR base already contains the commit being sent.
        run("git", "update-ref", "refs/heads/main", base, cwd=remote)
        run("git", "update-ref", "refs/remotes/origin/main", "HEAD", cwd=linked)
        scanner.write_text("#!/bin/sh\n"
                           'for arg do range=${arg##* }; done\n'
                           'if [ "$(git rev-list --count "$range")" -gt 0 ]; then\n'
                           "  echo 'fixture found outgoing changes' >&2\n"
                           "  exit 1\n"
                           "fi\n")
        result = run("git", "push", "origin", "HEAD:refs/heads/main", cwd=linked, succeeds=False)
        assert "fixture found outgoing changes" in result
        assert run("git", "rev-parse", "main", cwd=remote).strip() == base

        mirror = root / "mirror"
        run("git", "init", "-q", "--bare", str(mirror))
        run("git", "remote", "add", "mirror", str(mirror), cwd=linked)
        result = run("git", "push", "mirror", "HEAD:refs/heads/candidate", cwd=linked, succeeds=False)
        assert "fixture found outgoing changes" in result
        run("git", "show-ref", "--verify", "refs/heads/candidate", cwd=mirror, succeeds=False)


if __name__ == "__main__":
    audit_scripts()
    test_push()
    print("pre-push installer, linked worktree, push rejection and script audit passed")
