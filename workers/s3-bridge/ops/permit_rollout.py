"""Whether production may move between two versions of the S3 Worker without the permit pools
going over their limit, and whether the permit pool guard may be removed.

    permit_rollout.py CONFIG SERVING [TARGET]

SERVING and TARGET are Worker version ids. Without TARGET, the target is the build of this
checkout with CONFIG, and the answer covers the deploy and its rollback. Prints `true` when
the move needs the guard and the guard is live, `false` when the move does not need it.
Any other outcome is a refusal: exit 1 and the reason.

Workers from before #538 renew a permit without the pool rule. A move between one of those
and a Worker that has the rule needs the guard in the database that both use. A move between
two Workers of the same kind and with the same lease times changes nothing, so it needs no
guard. A move between two PostgreSQL Workers is refused when their lease times differ, or
when those of one are not known."""

from collections import namedtuple
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))  # python3 -I leaves it out.
from pg_catalog import Failure, pg_settings, require
import permit_guard

BRIDGE = Path(__file__).resolve().parent.parent
REPOSITORY = "https://github.com/TogetherWeOwn/velmora"
CONNECTION = "VELMORA_PG_CHECK_CONNECTION"
BY_HAND = "VELMORA_WORKER_SOURCE"  # "<version id> <commit>" of a version that was deployed by hand.
# Every statement that Workers renew a permit with, and whether it has the pool rule. Any other one counts as unknown.
# The PR that changes the statement adds it here, once somebody has compared it with the guard.
RENEWAL = ("UPDATE provider_permits SET lease_until = ?5 + CASE background WHEN 1 THEN ?4 ELSE ?6 END "
           "WHERE provider_id = ?1 AND slot = ?2 AND token = ?3 AND lease_until >= ?5")
RENEWALS = {RENEWAL: False, RENEWAL + (
    " AND NOT EXISTS (SELECT 1 FROM provider_permits AS other WHERE other.pool = provider_permits.pool "
    "AND other.lease_until < ?7 AND other.lease_until - CASE other.background WHEN 1 THEN ?4 ELSE ?6 END "
    "> provider_permits.lease_until)"): True}
CRATE = "crates/velmora-bridge/src"
CI_MESSAGE = re.compile(r"ci [0-9]+\.[0-9]+ ([0-9a-f]{40})")
LISTED = 10  # `wrangler deployments list` shows no more than this.
SECRETS = ("CLOUDFLARE_API_TOKEN", CONNECTION)
ON_POSTGRES = {None: False, "d1": False, "d1-frozen": False, "pg": True, "pg-frozen": True}  # As the Worker reads it.

# rule and leases (as in permit_guard.lease_times) are None when the source of the version is not known.
Worker = namedtuple("Worker", "name rule leases postgres hyperdrive")


def say(text):
    print(f"permit pool guard: {text}", file=sys.stderr, flush=True)


@contextmanager
def readable():
    """An answer of another shape than expected is a refusal, without a trace of its contents."""
    try:
        yield
    except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
        raise Failure(f"an answer could not be read ({type(error).__name__})") from None


def environment(secret=None):
    """For a child process: only a named secret reaches it."""
    return {k: v for k, v in os.environ.items() if k not in SECRETS or k == secret}


class Production:
    """Reads the live Worker through wrangler, and nothing else. All reads share one time limit."""

    def __init__(self, config, seconds=120):
        self.config, self.end = config, time.monotonic() + seconds
        self.views, self.sources = {}, {}

    def tries(self, program, start, seconds, final=(0,)):
        """Up to three tries until the exit code is a final one. `start` runs its program within the seconds it gets."""
        for attempt in range(3):
            if attempt:
                time.sleep(1)
            left = min(seconds, self.end - time.monotonic())
            require(left > 0, "the checks took too long")
            try:
                done = start(left)
            except subprocess.TimeoutExpired:
                raise Failure(f"{program} did not answer in time") from None
            if done.returncode in final:
                break
        return done

    def wrangler(self, *args):
        done = self.tries("wrangler", lambda left: subprocess.run(
            ["node_modules/.bin/wrangler", *args, "-c", self.config, "--env="], cwd=BRIDGE,  # The child looks it up from cwd.
            env=environment("CLOUDFLARE_API_TOKEN"), timeout=left,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False), 30)
        # Only the API's code is shown: the text can name the account and the database.
        codes = re.findall(r"\[code: ([0-9]+)\]", done.stderr + done.stdout)
        require(done.returncode == 0, f"wrangler {args[0]} {args[1]} failed (exit {done.returncode}"
                + (f", code {codes[-1]})" if codes else ")"))
        start = re.search(r"^[\[{]", done.stdout, re.M)  # Some commands print a banner first.
        require(start, f"wrangler {args[0]} {args[1]} gave no JSON")
        return json.loads(done.stdout[start.start():])

    def view(self, version):
        require(re.fullmatch(r"[0-9a-f-]{36}", version), "a Worker version id is needed")
        if version not in self.views:
            self.views[version] = self.wrangler("versions", "view", version, "--json")
        return self.views[version]

    def deployments(self):
        return sorted(self.wrangler("deployments", "list", "--json"), key=lambda d: d["created_on"], reverse=True)

    def commit(self, version):
        """The commit in the message of CI's deploy. A version without that message can be named by
        hand. `wrangler secret put` makes one too: it counts as the listed CI version with the same script."""
        def named(view):
            return CI_MESSAGE.fullmatch((view.get("annotations") or {}).get("workers/message") or "")

        view = self.view(version)
        if named(view):
            return named(view)[1]
        by_hand = os.environ.get(BY_HAND, "")
        if by_hand:
            told = re.fullmatch(r"([0-9a-f-]{36}) ([0-9a-f]{40})", by_hand)
            require(told, f"{BY_HAND} is not a version id and a full commit")
            if told[1] == version:
                say(f"version {version} was built from {told[2]}, as {BY_HAND} says")
                return told[2]
        script = view["resources"].get("script")
        for listed in dict.fromkeys(v["version_id"] for d in self.deployments() for v in d["versions"]):
            other = self.view(listed)
            if named(other) and script and script.get("etag") and other["resources"]["script"].get("etag") == script["etag"]:
                return named(other)[1]
        return None

    def source(self, commit):
        """(rule, leases) in the Worker's source at a commit of the public repository, or of this checkout."""
        def git(repository, *args, final=(0,)):
            done = self.tries("git", lambda left: subprocess.run(
                ["git", "-C", str(repository), *args], env=environment(), timeout=left,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False), 60, final)
            require(done.returncode == 0, f"git {args[0]} failed for commit {commit[:12]}")
            return done.stdout

        def read(repository):
            return read_source(lambda path: git(repository, "show", f"{commit}:{path}", final=range(256)))

        if commit not in self.sources:
            with tempfile.TemporaryDirectory() as tmp:
                try:
                    self.sources[commit] = read(BRIDGE)
                except Failure:
                    git(tmp, "init", "-q", "--bare")
                    git(tmp, "fetch", "-q", "--depth=1", "--no-tags", REPOSITORY, commit)
                    self.sources[commit] = read(tmp)
        return self.sources[commit]

    def facts(self, version):
        """(rule, leases) of a version. They never change, so a deploy job keeps them for its rollback. By
        then GitHub can be gone, and the deploy has moved the oldest version out of the list."""
        kept = os.environ.get("RUNNER_TEMP") and Path(os.environ["RUNNER_TEMP"]) / f"velmora-worker-{version}.json"
        try:
            with readable():
                if kept and kept.exists():
                    rule, leases = json.loads(kept.read_text(encoding="utf-8"))
                    return rule, tuple(leases)
                commit = self.commit(version)
                require(commit, "its message names no commit")
                rule, leases = self.source(commit)
                if kept:
                    kept.write_text(json.dumps([rule, leases]), encoding="utf-8")
                return rule, leases
        except Failure as unread:
            say(f"{unread}; version {version} counts as unknown")
            return None, None

    def deployed(self, version):
        view = self.view(version)
        bindings = {b["name"]: b for b in view["resources"]["bindings"]}
        backend = bindings.get("CATALOG_BACKEND")
        return Worker(f"version {version}", *self.facts(version),
                      on_postgres(f"version {version}", backend and (backend.get("text") or "")),
                      bindings.get("CATALOG_PG_W", {}).get("id"))

    def built(self):
        with open(BRIDGE / self.config, "rb") as config_file:
            config = tomllib.load(config_file)
        try:
            rule, leases = read_source(lambda path: (BRIDGE.parent.parent / path).read_text(encoding="utf-8"))
        except Failure as unread:
            say(f"{unread}; this build counts as unknown")
            rule = leases = None
        return Worker("this build", rule, leases, on_postgres("this build", config.get("vars", {}).get("CATALOG_BACKEND")),
                      next((h["id"] for h in config.get("hyperdrive", ()) if h["binding"] == "CATALOG_PG_W"), None))

    def require_same_database(self, worker, connection_file, role):
        """The database of the connection file must be the one that this version writes to."""
        require(worker.hyperdrive, f"{worker.name} has no CATALOG_PG_W binding")
        settings, schema, _ = pg_settings(connection_file, role)
        origin = self.wrangler("hyperdrive", "get", worker.hyperdrive)["origin"]

        def place(whose, host, port, database, user):
            # One host can run several servers. Without a port in the file, psql uses 5432. Hyperdrive has no
            # such default: an origin behind Access names no port.
            require(re.fullmatch(r"[1-9][0-9]{0,4}", str(port)) and int(port) < 65536, f"{whose} has no plain port number")
            return host.lower(), int(port), database, user.partition(".")[2]  # The branch is in the login name.

        require(schema == "public"
                and place(f"the database of {worker.name}", origin["host"], origin.get("port"), origin["database"], origin["user"])
                == place("the connection file", settings["host"], settings["port"], settings["dbname"], settings["user"]),
                f"the connection file names another database than the one {worker.name} uses")


def on_postgres(whose, backend):
    require(backend in ON_POSTGRES, f"{whose} has an invalid CATALOG_BACKEND")
    return ON_POSTGRES[backend]


def read_source(read):
    permits = read(f"{CRATE}/sql/permits.rs")
    # One plain text, no second one such as RENEW_PERMIT_PG, and a function without branches that ends with it.
    texts = re.findall(r'\bconst RENEW_PERMIT\w*\b(?:: &str = "(.*?)";)?', permits, re.S)
    statement = " ".join(re.sub(r"\\\n\s*", "", "".join(texts)).split())
    sent = re.search(r"\bfn renew_stmt\([^{}]*\{[^{}]*\n    Ok\(\(RENEW_PERMIT, params\)\)\n\}", permits)
    require(len(texts) == 1 and statement in RENEWALS and sent,
            "the Worker source renews a permit with a statement that this check does not know")
    ports, gate = read(f"{CRATE}/ports.rs"), read(f"{CRATE}/gate.rs")

    def number(name, text):
        found = re.search(rf"\bconst {name}: \w+ = ([0-9_]+);", text)
        return int(found[1]) if found else 0

    return RENEWALS[statement], (number("PERMIT_SECS", ports) * 1000, number("READ_PERMIT_SECS", ports) * 1000,
                                  number("SEIZED_UNTIL_MS", gate))


def require_live_guard(production, workers):
    text = os.environ.get(CONNECTION, "")
    require(text, f"the guard is needed and {CONNECTION} is not set, so the database cannot be checked")
    with tempfile.TemporaryDirectory() as tmp:
        connection_file = Path(tmp) / "pg.env"
        connection_file.touch(mode=0o600)
        connection_file.write_text(text, encoding="utf-8")
        for worker in {w.hyperdrive: w for w in workers}.values():
            production.require_same_database(worker, connection_file, "kofra_ro")
        done = production.tries("bash", lambda left: subprocess.run(
            ["bash", str(BRIDGE / "ops/pg-migrate.sh"), str(connection_file), "--permit-guard", "check"], env=environment(), timeout=left,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False), 30, (0, 3))
        # The runner's own words only: it never passes on what the server or libpq said.
        said = (done.stderr or done.stdout).strip().splitlines() or ["the check of the guard gave no answer"]
        require(done.returncode == 0, said[-1])


def require_same_leases(one, other):
    """The pool rule takes the start of a permit from its end and the lease time. For a permit of
    a Worker with another lease time that is wrong: a renewal in time is refused, or a late one
    goes through. A number that was not found in the source is 0."""
    for worker in (one, other):
        require(worker.leases and all(worker.leases), f"the lease times of {worker.name} are not known")
    require(one.leases == other.leases, f"the lease times of {one.name} and {other.name} differ")


def move(production, one, other):
    """Prints whether the move, in either direction, needs the guard. Refuses it without one."""
    for worker in (one, other):
        say(f"{worker.name}: " + ("no PostgreSQL catalogue" if not worker.postgres else
                                  {True: "has the pool rule", False: "from before the pool rule",
                                   None: "source not known"}[worker.rule]))
    postgres = one.postgres and other.postgres
    if postgres:
        require_same_leases(one, other)
    if not postgres or one.rule is other.rule:
        say("not needed: both sides treat a late renewal alike")
        print("false")
        return
    require(one.leases == permit_guard.lease_times(), "both sides use other lease times than the guard")
    require_live_guard(production, (one, other))
    say("needed, and live in the database that both sides use")
    print("true")


def require_removable(connection_file):
    """Every version that served in the last day must have the pool rule itself, all with the same
    lease times, and the serving one must use the database of the connection file."""
    production = Production("wrangler.toml")
    with readable():
        listed = production.deployments()
        recent, since = [], datetime.now(timezone.utc) - permit_guard.DRAIN
        for deployment in listed:
            recent += [v["version_id"] for v in deployment["versions"]]
            if datetime.fromisoformat(deployment["created_on"]) <= since:
                break
        else:
            require(0 < len(listed) < LISTED, "wrangler does not list every version that served in the last 24 hours")
        for version in dict.fromkeys(recent):
            worker = production.deployed(version)
            require(worker.rule is True, f"{worker.name} served in the last 24 hours and "
                    + ("is from before the pool rule" if worker.rule is False else "its source is not known")
                    + "; the guard stays")
            require_same_leases(worker, production.deployed(recent[0]))
        for version in {v["version_id"] for v in listed[0]["versions"]}:
            production.require_same_database(production.deployed(version), connection_file, "kofra_migrate")
        # The reads above can take two minutes.
        require(production.deployments() == listed, "production changed during the check; the guard stays")


def main(argv):
    require(len(argv) in (2, 3), "usage: permit_rollout.py CONFIG SERVING [TARGET]")
    production = Production(argv[0])
    with readable():
        move(production, production.deployed(argv[1]), production.deployed(argv[2]) if argv[2:] else production.built())


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Failure as refused:
        say(f'REFUSED: {refused}. "The permit pool guard" in workers/s3-bridge/pg/README.md says what to do.')
        sys.exit(1)
