"""Run pg_inventory's comparison in the native engine built from this checkout.

`crates/velmora-inventory` compares the same facts faster. Its exit code alone proves nothing: any
program can exit 0. So this accepts a report only from a binary that

- answers a fresh nonce with the digest of this checkout's rules (pg_inventory.py, pg_catalog.py) and
  of its own sources, before it is given any input or connection file, and
- ends its report with a digest of that nonce, its exit code and the report itself.

That catches a wrong, old or broken program. It does not catch one written to forge these digests.

Anything else returns None and pg_inventory.py does the whole comparison itself: no binary, one that
cannot run, another program, an old build, a crash, a cut report. So does a refusal (exit 1), so that
the Python code alone decides what is refused and says why.

The binary is VELMORA_INVENTORY_BIN if set, else `velmora-inventory` beside this file, else the
checkout's target/release. PATH is never searched. VELMORA_INVENTORY_ENGINE=python skips all of this.
"""

import hashlib
import os
import selectors
import stat
import subprocess
import sys
import time

OPS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(OPS, "..", "..", ".."))
PROTOCOL = "velmora-inventory-engine/1"
RULES = ("workers/s3-bridge/ops/pg_catalog.py", "workers/s3-bridge/ops/pg_inventory.py")
# The same list as in crates/velmora-inventory/build.rs.
SOURCES = ("Cargo.lock", "Cargo.toml", "crates/velmora-inventory/Cargo.toml", "crates/velmora-inventory/build.rs",
           "crates/velmora-inventory/src", "vendor/tokio-postgres-0.7.18/Cargo.toml",
           "vendor/tokio-postgres-0.7.18/src")
RESULTS = {0: "confirmed", 2: "unknown", 3: "wrong", 4: "damaged"}
FLAGS = {"--pg-env", "--ledger", "--records", "--offsite"}
# All the engine may see of the environment: no PG* variable and no credential.
ENV = ("HOME", "LD_LIBRARY_PATH", "RAYON_NUM_THREADS")
IDENTIFY_SECS = 5


def tree_digest(names, root=ROOT):
    found = []
    for name in names:
        path = os.path.join(root, name)
        if os.path.isdir(path):
            for folder, _, files in os.walk(path):
                found += [os.path.relpath(os.path.join(folder, f), root).replace(os.sep, "/") for f in files]
        else:
            found.append(name)
    digest = hashlib.sha256()
    for name in sorted(found):
        with open(os.path.join(root, name), "rb") as source:
            body = source.read()
        digest.update(f"{name}\n{len(body)}\n".encode() + body)
    return digest.hexdigest()


def line(rules, source, *parts):
    body = "\n".join((PROTOCOL, rules, source, *parts))
    return f"{PROTOCOL} {hashlib.sha256(body.encode()).hexdigest()}\n".encode()


def input_args(argv):
    """argv if it is only the four options, each once with a regular file; else None, for argparse.

    A pipe can be read once, so nothing would be left for Python after a failed native run."""
    names, paths = argv[::2], argv[1::2]
    if len(argv) % 2 or len(set(names)) != len(names) or not FLAGS - {"--offsite"} <= set(names) <= FLAGS:
        return None
    try:
        regular = all(not p.startswith("-") and stat.S_ISREG(os.stat(p).st_mode) for p in paths)
    except (OSError, ValueError):
        return None
    return argv if regular else None


def find_engine():
    if explicit := os.environ.get("VELMORA_INVENTORY_BIN"):
        return os.path.abspath(explicit)
    for path in (os.path.join(OPS, "velmora-inventory"), os.path.join(ROOT, "target", "release", "velmora-inventory")):
        if os.path.lexists(path):
            return path
    return None


def first_answer(command, env, limit):
    """The exit code and at most `limit` bytes of output of a program that may be any program."""
    deadline = time.monotonic() + IDENTIFY_SECS
    with selectors.DefaultSelector() as ready, subprocess.Popen(
            command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as run:
        try:
            ready.register(run.stdout, selectors.EVENT_READ)
            out = b""
            while len(out) < limit:
                if not ready.select(max(0, deadline - time.monotonic())):
                    return None, b""
                chunk = os.read(run.stdout.fileno(), limit - len(out))
                if not chunk:
                    return run.wait(max(0, deadline - time.monotonic())), out
                out += chunk
            return None, b""
        except subprocess.TimeoutExpired:
            return None, b""
        finally:
            run.kill()


def compare(engine, args):
    """(exit code, report) from the engine, or (None, why not); no reason for its own refusal."""
    env = {name: os.environ[name] for name in ENV if name in os.environ}
    rules, source, nonce = tree_digest(RULES), tree_digest(SOURCES), os.urandom(16).hex()
    want = line(rules, source, "identify", nonce)
    if first_answer([engine, "--identify", nonce], env, len(want) + 1) != (0, want):
        return None, "it is not the engine built from this checkout"
    run = subprocess.run([engine, *args, "--attest", nonce], env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    if run.returncode == 1:
        return None, None
    report = run.stdout[:-len(want)]
    digest = hashlib.sha256(report).hexdigest()
    if (run.returncode not in RESULTS or not report.isascii()
            or run.stdout[-len(want):] != line(rules, source, "report", nonce, str(run.returncode), digest)
            or f'\n "result": "{RESULTS[run.returncode]}"'.encode() not in report):
        return None, "it did not finish its report"
    return run.returncode, report.decode("ascii")


def verdict(argv):
    """The native engine's (exit code, report), or None when Python must do the comparison."""
    if os.environ.get("VELMORA_INVENTORY_ENGINE") == "python":
        return None
    try:
        args, engine = input_args(argv), find_engine()
        if args is None or engine is None:
            return None
        code, out = compare(engine, args)
    except OSError as error:
        code, out = None, f"it cannot run: {type(error).__name__}"
    if code is not None:
        return code, out
    if out:
        print(f"pg_inventory: native engine not used, comparing in Python ({out})", file=sys.stderr)
    return None
