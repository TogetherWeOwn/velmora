"""The production deploy job's decisions about the permit pool guard, rehearsed offline.

The steps from "Record the active Worker version" to the rollback are taken from
deploy-production.yml and run in its order, under its conditions, with a stand-in for wrangler
and psql. Nothing here reaches Cloudflare, GitHub or a real database.

The removal tests need the disposable cluster of test_pg_migrate.py and its environment."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

BRIDGE = Path(__file__).resolve().parents[1]
WORKFLOW = BRIDGE.parents[1] / ".github" / "workflows" / "deploy-production.yml"
sys.path[:0] = [str(BRIDGE / "ops")]
sys.dont_write_bytecode = True
import permit_guard
import permit_rollout

SOURCES = ("sql/permits.rs", "ports.rs", "gate.rs")
OLD, NEW, HAND, SECRET_PUT, OLD_180, NEW_180 = (f"{n}0000000-0000-4000-8000-000000000000" for n in "123456")
CONNECTION = "PGHOST=db.example.invalid\nPGDATABASE=catalogue\nPGUSER=kofra_ro.branch1\nPGBRANCHID=branch1\nPGSSLMODE=verify-full\n"
ORIGIN = {"host": "db.example.invalid", "port": 5432, "database": "catalogue", "user": "kofra_app.branch1"}

WRANGLER = r'''#!/usr/bin/env python3
import json, os, signal, subprocess, sys
root = os.environ["FAKE"]
cloud = json.load(open(root + "/cloud.json"))
args = sys.argv[1:]
open(root + "/calls", "a").write(" ".join(args[:3]) + "\n")
def save(): json.dump(cloud, open(root + "/cloud.json", "w"))
def serve(version):
    cloud["deployments"].append({"created_on": cloud["now"], "versions": [{"version_id": version, "percentage": 100}]}); save()
what = " ".join(args[:2])
origin = cloud["origin"]
if what.startswith(cloud["moves at"]): cloud.update({"origin": cloud["moved"], "moves at": "-"}); save()
nth = f"{what} {open(root + '/calls').read().count(what)}"
if nth in cloud["runs"]: subprocess.run(cloud["runs"][nth], check=True)
if what in cloud["fails"]:
    sys.exit("request failed [code: 10000]")
if what == "deployments status":
    if not cloud["deployments"]: sys.exit("This Worker does not exist [code: 10007]")
    print(json.dumps(cloud["deployments"][-1]))
elif what == "deployments list":
    print(json.dumps(cloud["deployments"][-10:]))
elif what == "versions view":
    v = cloud["versions"][args[2]]
    print(json.dumps({"id": args[2], "annotations": {"workers/message": v["message"]} if v["message"] else {},
        "resources": {"script": {"etag": v["etag"]}, "bindings": [
            {"type": "plain_text", "name": "CATALOG_BACKEND", "text": v["backend"]},
            {"type": "hyperdrive", "name": "CATALOG_PG_W", "id": v.get("hyperdrive", "hyper1")}]}}))
elif what == "hyperdrive get":
    origin = origin if args[2] == "hyper1" else cloud["moved"]
    print(" wrangler 4.161.0\n-----------------\n" + json.dumps({"id": args[2], "origin": origin}, indent=2))
elif args[0] == "deploy":
    cloud["versions"][cloud["new"]] = {"message": args[args.index("--message") + 1], "etag": "new", "backend": cloud["backend"]}
    serve(cloud["new"])
    if cloud["deploy"] == "cancelled": os.kill(os.getppid(), signal.SIGTERM); sys.exit(143)
    open(os.environ["WRANGLER_OUTPUT_FILE_PATH"], "a").write(json.dumps({"type": "deploy", "version_id": cloud["new"]}) + "\n")
elif args[0] == "rollback":
    serve(args[1])
elif what != "d1 migrations":
    sys.exit("unexpected command: " + " ".join(args))
if nth in cloud["serves"]: serve(cloud["serves"][nth])
'''
# Two servers on one host that differ in the port only: 5433 has its own facts, or those of the other.
PSQL = '''#!/bin/sh
facts="$FAKE/facts"; [ "$PGPORT" != 5433 ] || [ ! -f "$facts.5433" ] || facts="$facts.5433"
[ -f "$facts" ] || exit 2
echo "psql $PGPORT" >> "$FAKE/calls"
cat > /dev/null; cat "$facts"
'''


def worker_source(rule, permit_secs=120):
    pool = " AND NOT EXISTS (SELECT 1 FROM provider_permits AS other WHERE other.pool = provider_permits.pool)" if rule else ""
    return {"sql/permits.rs": f'const RENEW_PERMIT: &str = "UPDATE provider_permits SET lease_until = ?5{pool}";\n',
            "ports.rs": f"pub const PERMIT_SECS: u32 = {permit_secs};\npub const READ_PERMIT_SECS: u32 = 35;\n",
            "gate.rs": "pub const SEIZED_UNTIL_MS: i64 = 4_102_444_800_000;\n"}


def deploy_steps():
    """The deploy job's steps from the record of the active version to the rollback."""
    job = WORKFLOW.read_text().split("\n  deploy:\n", 1)[1].split("\n  deploy-alerts:\n", 1)[0]
    steps = []
    for block in re.split(r"^      - ", job.split("\n    steps:\n", 1)[1], flags=re.M)[1:]:
        head, _, run = ("        " + block).partition("        run: ")
        fields = dict(re.findall(r"^        ([a-z-]+): (.+)$", head, re.M))
        # A block is indented by 10. Comments of the next step come after it, further left.
        body = "\n".join(line[10:] for line in run.splitlines()[1:] if not line.strip() or line.startswith(" " * 10))
        body = body if run.startswith("|\n") else run.splitlines()[0] if run else ""
        env = dict(re.findall(r"^          ([A-Z0-9_]+): (.+)$", head, re.M))
        steps.append({**fields, "run": body, "env": env})
    names = [s.get("name") for s in steps]
    return steps[names.index("Record the active Worker version"):names.index("Roll back to the recorded version") + 1]


class Rehearsal:
    """One production, one checkout and one database, all made up, in a temporary folder."""

    def __init__(self, case, serving, build, *, facts="live", connection=CONNECTION, backend="pg", permit_secs=120):
        tmp = tempfile.TemporaryDirectory()
        case.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bridge = self.root / "repo" / "workers" / "s3-bridge"
        for part in ("ops", "pg", "migrations", "migrations-local"):
            if (BRIDGE / part).is_dir():
                shutil.copytree(BRIDGE / part, self.bridge / part)
        origin = self.root / "origin"
        self.git("init", "-q", str(origin))
        self.commits = {(rule, secs): self.commit(origin, worker_source(rule, secs))
                        for secs in (120, 180) for rule in (False, True)}
        self.write(self.root / "repo", worker_source(build, permit_secs))
        self.head = self.commits[build, permit_secs]
        for path, text in ((self.bridge / "node_modules/.bin/wrangler", WRANGLER), (self.root / "bin/psql", PSQL)):
            path.parent.mkdir(parents=True)
            path.write_text(text)
            path.chmod(0o755)
        for name in ("wrangler.toml", "wrangler.deploy.toml"):
            (self.bridge / name).write_text(f'[vars]\nCATALOG_BACKEND = "{backend}"\n'
                                            '[[hyperdrive]]\nbinding = "CATALOG_PG_W"\nid = "hyper1"\n')
        smoke = self.bridge / "smoke/unsigned-get.sh"
        smoke.parent.mkdir()
        smoke.write_text('cp "$FAKE/facts.later" "$FAKE/facts" 2>/dev/null\n[ -f "$FAKE/healthy" ]\n')
        (self.root / "healthy").touch()
        (self.root / "calls").touch()

        def version(rule, etag, message=True, secs=120):
            return {"message": f"ci 7.1 {self.commits[rule, secs]}" if message else None, "etag": etag, "backend": backend}

        self.cloud = {"now": self.ago(hours=0), "origin": ORIGIN, "backend": backend, "new": "9" + OLD[1:],
                      "deploy": "ok", "fails": [], "runs": {}, "serves": {}, "deployments": [], "moves at": "-", "moved": {**ORIGIN, "port": 5433},
                      "versions": {OLD: version(False, "old"), NEW: version(True, "rule"),
                                   HAND: version(False, "hand", message=False),
                                   SECRET_PUT: version(False, "old", message=False),
                                   OLD_180: version(False, "old180", secs=180), NEW_180: version(True, "rule180", secs=180)}}
        self.served = serving if isinstance(serving, list) else [(48, serving)] if serving else []
        for hours, served in self.served:
            self.cloud["deployments"].append({"created_on": self.ago(hours=hours),
                                              "versions": [{"version_id": served, "percentage": 100}]})
        self.connection = connection
        self.set_facts(facts)

    @staticmethod
    def ago(**ago):
        return (datetime.now(timezone.utc) - timedelta(**ago)).isoformat().replace("+00:00", "Z")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def write(self, root, files):
        for name, text in files.items():
            path = root / permit_rollout.CRATE / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def commit(self, origin, files):
        self.write(origin, files)
        self.git("-C", str(origin), "add", "-A")
        self.git("-C", str(origin), "commit", "-q", "-m", "source")
        return self.git("-C", str(origin), "rev-parse", "HEAD")

    def set_facts(self, state, name="facts"):
        """What the database answers: live, absent, altered, or None for no answer."""
        facts = permit_guard.expected("public")
        if state == "absent":
            facts.update(triggers={}, functions={})
        if state == "altered":
            facts["triggers"][permit_guard.NAME]["enabled"] = "D"
        path = self.root / name
        path.write_text(json.dumps(facts) + "\n") if state else path.unlink(missing_ok=True)

    def env(self, **extra):
        return {"PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "HOME": str(self.root), "FAKE": str(self.root),
                "RUNNER_TEMP": str(self.root), "GITHUB_SHA": self.head, "GITHUB_RUN_ID": "8", "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_OUTPUT": str(self.root / "output"), "GITHUB_STEP_SUMMARY": str(self.root / "summary"),
                "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.file://{self.root / 'origin'}.insteadOf",
                "GIT_CONFIG_VALUE_0": permit_rollout.REPOSITORY, **extra}

    def deploy(self, d1="false"):
        """Runs the job's steps as GitHub does. Returns (job result, ids of the steps that ran)."""
        (self.root / "cloud.json").write_text(json.dumps(self.cloud))
        (self.root / "summary").touch()
        outputs = {"fresh": {"fresh": "true"}, "d1-migrations": {"apply": d1}}
        known = {"secrets.CLOUDFLARE_API_TOKEN": "token", "secrets.CLOUDFLARE_ACCOUNT_ID": "account",
                 "secrets.VELMORA_PG_CHECK_CONNECTION": self.connection, "vars.VELMORA_S3_HOST": "s3.example.invalid",
                 "vars.VELMORA_S3_HOSTS": "", "runner.temp": str(self.root)}
        result, ran, self.log = "success", [], ""

        def value(name):
            step = re.fullmatch(r"steps\.([\w-]+)\.outputs\.([\w-]+)", name)
            return outputs.get(step[1], {}).get(step[2], "") if step else known[name]

        for step in deploy_steps():
            condition = re.sub(r"^\$\{\{ | \}\}$", "", step["if"])
            always = re.search(r"\b(failure|cancelled)\(\)", condition)
            for name, state in (("failure", "failure"), ("cancelled", "cancelled")):
                condition = condition.replace(f"{name}()", str(result == state))
            condition = re.sub(r"steps\.[\w-]+\.outputs\.[\w-]+", lambda m: repr(value(m[0])), condition)
            if not (always or result == "success") or not eval(condition.replace("&&", "and").replace("||", "or")):
                continue
            (self.root / "output").write_text("")
            env = {name: re.sub(r"\$\{\{ (.+?) \}\}", lambda m: value(m[1]), text) for name, text in step["env"].items()}
            (self.root / "step.sh").write_text(step["run"])
            done = subprocess.run(["bash", "-e", str(self.root / "step.sh")], cwd=self.root / "repo" / step["working-directory"],
                                  env=self.env(**env), capture_output=True, text=True, timeout=60)
            ran.append(step.get("id", step["name"]))
            self.log += done.stdout + done.stderr
            outputs[step.get("id")] = dict(line.split("=", 1) for line in (self.root / "output").read_text().splitlines())
            if done.returncode:
                result = "cancelled" if done.returncode < 0 else "failure" if result == "success" else result
        self.cloud = json.loads((self.root / "cloud.json").read_text())
        self.calls = (self.root / "calls").read_text()
        return result, ran

    def check(self, *versions):
        """The check that comes before a rollback by hand."""
        (self.root / "cloud.json").write_text(json.dumps(self.cloud))
        return subprocess.run(["python3", "-I", "ops/permit_rollout.py", "wrangler.toml", *versions], cwd=self.bridge,
                              env=self.env(VELMORA_PG_CHECK_CONNECTION=self.connection), capture_output=True, text=True)

    @property
    def active(self):
        return self.cloud["deployments"][-1]["versions"][0]["version_id"] if self.cloud["deployments"] else None


class DeployJobTest(unittest.TestCase):
    maxDiff = None

    def rehearse(self, serving, build, *, smoke=True, later=None, deploy="ok", d1="false", fails=(), cloud=(), other=None, **options):
        """`other` is what the server on port 5433 answers, when it is not the same as the one on 5432."""
        r = Rehearsal(self, serving, build, **options)
        r.cloud.update({"deploy": deploy, "fails": list(fails), **dict(cloud)})
        if other:
            r.set_facts(other, "facts.5433")
        if not smoke:
            (r.root / "healthy").unlink()
        if later:
            r.set_facts(later, "facts.later")
        r.result, r.ran = r.deploy(d1)
        r.deployed = r.cloud["new"] in r.cloud["versions"]
        return r

    def assert_refused_before_the_deploy(self, r, reason):
        self.assertIn(reason, r.log)
        self.assertEqual((r.result, r.deployed, r.active), ("failure", False, r.served[-1][1]), r.log)
        self.assertIn("nothing to roll back", r.log)

    def test_two_workers_of_one_kind_deploy_and_roll_back_without_the_guard(self):
        # `wrangler secret put` over CI's OLD: another version id and no message, the same script.
        for serving, build, secs in (([(48, OLD)], False, 120), ([(48, NEW)], True, 120), ([(48, OLD), (2, SECRET_PUT)], False, 120),
                                     ([(48, OLD_180)], False, 180), ([(48, NEW_180)], True, 180)):
            with self.subTest(serving=serving, build=build):
                r = self.rehearse(serving, build, permit_secs=secs, connection="", facts=None)
                self.assertEqual((r.result, r.active), ("success", r.cloud["new"]), r.log)
                r = self.rehearse(serving, build, permit_secs=secs, connection="", facts=None, smoke=False)
                self.assertEqual((r.result, r.deployed, r.active), ("failure", True, serving[-1][1]), r.log)
                self.assertNotIn("hyperdrive", r.calls)
                self.assertNotIn("psql", r.calls)

    def test_workers_with_different_lease_times_are_refused_in_both_directions(self):
        for old, new, rule in ((OLD, OLD_180, False), (NEW, NEW_180, True)):
            for serving, target, secs in ((old, new, 180), (new, old, 120)):
                with self.subTest(rule=rule, secs=secs):
                    self.assert_refused_before_the_deploy(self.rehearse(serving, rule, permit_secs=secs), "lease times")
                    by_hand = Rehearsal(self, serving, rule).check(serving, target)
                    self.assertEqual((by_hand.returncode, by_hand.stdout), (1, ""), by_hand.stderr)
                    self.assertIn("lease times", by_hand.stderr)

    def test_the_first_worker_with_the_rule_deploys_and_rolls_back_over_a_live_guard(self):
        for serving, build in ((OLD, True), (NEW, False), (HAND, True), (HAND, False)):
            with self.subTest(serving=serving, build=build):
                r = self.rehearse(serving, build)
                self.assertEqual((r.result, r.active), ("success", r.cloud["new"]), r.log)
        failed = self.rehearse(OLD, True, smoke=False)
        self.assertEqual((failed.result, failed.active, failed.calls.count("psql")), ("failure", OLD, 2), failed.log)
        # Stopped after the version went live and before wrangler named it.
        cancelled = self.rehearse(OLD, True, deploy="cancelled")
        self.assertEqual((cancelled.result, cancelled.active, cancelled.calls.count("psql")), ("cancelled", OLD, 2), cancelled.log)
        self.assertNotIn("smoke", cancelled.ran)

    def test_nothing_is_deployed_without_a_live_guard_in_the_right_database(self):
        for serving, build in ((OLD, True), (NEW, False), (HAND, False)):
            with self.subTest(serving=serving, build=build):
                self.assert_refused_before_the_deploy(self.rehearse(serving, build, facts="absent"), "not installed")
        cases = {
            "trigger permit_pool_guard: enabled": {"facts": "altered"},
            "psql connection or client failure": {"facts": None},
            "VELMORA_PG_CHECK_CONNECTION is not set": {"connection": ""},
            "names another database": {"connection": CONNECTION.replace("branch1", "branch2")},
            "PGUSER must name kofra_ro": {"connection": CONNECTION.replace("kofra_ro", "kofra_migrate")},
            "wrangler hyperdrive get failed (exit 1, code 10000)": {"fails": ["hyperdrive get"]},
            "other lease times than the guard": {"permit_secs": 180},
            "has no plain port number": {"cloud": {"origin": {k: v for k, v in ORIGIN.items() if k != "port"}}},
        }
        for reason, options in cases.items():
            with self.subTest(reason=reason):
                r = self.rehearse(OLD, True, **options)
                self.assert_refused_before_the_deploy(r, reason)
                self.assertNotIn("branch1", r.log)

    def test_a_guard_on_another_port_of_the_same_host_does_not_count(self):
        on_5433, moved = CONNECTION + "PGPORT=5433\n", {"origin": {**ORIGIN, "port": 5433}}
        # The Worker uses the server without the guard, and the secret names the one that has it.
        for options in ({"facts": "live", "other": "absent", "cloud": moved}, {"facts": "absent", "other": "live", "connection": on_5433}):
            for serving, build in ((OLD, True), (NEW, False)):
                with self.subTest(serving=serving, **options):
                    r = self.rehearse(serving, build, **options)
                    self.assert_refused_before_the_deploy(r, "names another database")
                    self.assertNotIn("psql", r.calls)
        # Each version has its own Hyperdrive config, and only one of the two servers has the guard.
        for secret in (CONNECTION, on_5433):
            r = Rehearsal(self, OLD, True, facts="live", connection=secret)
            r.set_facts("absent" if secret == CONNECTION else "live", "facts.5433")
            r.cloud["versions"][OLD]["hyperdrive"] = "hyper2"
            for versions in ((OLD, NEW), (NEW, OLD)):
                self.assertIn("names another database", r.check(*versions).stderr)
            r.result, r.ran = r.deploy()
            r.deployed = r.cloud["new"] in r.cloud["versions"]
            self.assert_refused_before_the_deploy(r, "names another database")
        # Both name the same server, on the default port and on another one.
        for port, options in ((5432, {"facts": "live", "other": "absent"}),
                              (5433, {"facts": "absent", "other": "live", "connection": on_5433, "cloud": moved})):
            for ending, result in (({}, "success"), ({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
                with self.subTest(port=port, **ending):
                    r = self.rehearse(OLD, True, **options, **ending)
                    self.assertEqual((r.result, r.active), (result, r.cloud["new"] if result == "success" else OLD), r.log)
                    self.assertEqual(set(re.findall("psql .*", r.calls)), {f"psql {port}"})
        # The Worker's database changes to the server without the guard while the new version is live.
        for ending, result in (({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
            with self.subTest(moved=True, **ending):
                r = self.rehearse(OLD, True, facts="live", other="absent", cloud={"moves at": "deploy -c"}, **ending)
                self.assertEqual((r.result, r.active), (result, r.cloud["new"]), r.log)
                self.assertIn("names another database", r.log)
                self.assertNotIn("rollback", r.calls)

    def test_a_rollback_is_refused_when_the_guard_is_gone_since_the_deploy(self):
        for later, reason in (("absent", "not installed"), ("altered", "enabled")):
            with self.subTest(later=later):
                r = self.rehearse(OLD, True, smoke=False, later=later)
                self.assertEqual((r.result, r.active), ("failure", r.cloud["new"]), r.log)
                self.assertIn(reason, r.log)
                self.assertIn("--permit-guard install", (r.root / "summary").read_text())

    def test_a_version_that_another_person_deploys_during_the_last_check_is_not_rolled_back(self):
        for ending, result in (({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
            with self.subTest(**ending):
                r = self.rehearse(OLD, True, cloud={"serves": {"hyperdrive get 2": HAND}}, **ending)
                self.assertEqual((r.result, r.active), (result, HAND), r.log)
                self.assertIn("went live during the check", r.log)

    def test_d1_and_the_first_deploy_are_left_as_they_were(self):
        r = self.rehearse(OLD, True, backend="d1", d1="true", connection="", facts=None, smoke=False)
        self.assertEqual((r.result, r.active), ("failure", OLD), r.log)
        self.assertIn("d1 migrations apply", r.calls)
        r = self.rehearse(None, True, connection="", facts=None)
        self.assertEqual((r.result, r.active), ("success", r.cloud["new"]), r.log)
        self.assertNotIn("permit-guard", r.ran)

    def test_the_worker_source_of_this_tree_can_be_read_and_has_the_lease_times_of_the_guard(self):
        root = BRIDGE.parents[1]
        _, leases = permit_rollout.read_source(lambda path: (root / path).read_text())
        self.assertEqual(leases, permit_guard.lease_times(),
                         "the guard's SQL holds the lease times of the Worker: change both, with a new pin")
        config = tomllib.loads((BRIDGE / "wrangler.toml").read_text())
        self.assertIn("CATALOG_PG_W", [h["binding"] for h in config["hyperdrive"]])


class DecisionTest(unittest.TestCase):
    def assert_refused(self, reason, call, *args):
        with self.assertRaisesRegex(permit_rollout.Failure, reason), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            call(*args)

    def test_only_equal_and_plain_ports_name_the_same_database(self):
        production = permit_rollout.Production("wrangler.toml")
        worker = permit_rollout.Worker("version", True, None, True, "hyper1")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pg.env"
            path.touch(mode=0o600)

            def compare(in_file, in_hyperdrive):
                path.write_text(CONNECTION + ("" if in_file is None else f"PGPORT={in_file}\n"))
                production.wrangler = lambda *_: {"origin": {**ORIGIN, "port": in_hyperdrive}}
                production.require_same_database(worker, path, "kofra_ro")

            for ports in ((None, 5432), ("5432", 5432), ("5433", 5433), ("5433", "5433"), ("65535", 65535)):
                compare(*ports)
            for ports in ((None, 5433), ("5432", 5433), ("5433", 5432)):
                with self.subTest(ports=ports):
                    self.assert_refused("names another database", compare, *ports)
            for ports in (("", 5432), ("5433 ", 5433), ("05433", 5433), ("5432,5433", 5432), ("0", 0), ("65536", 65536),
                          ("x", "x"), ("5432", None), ("5432", True), ("5432", 5432.5)):
                with self.subTest(ports=ports):
                    self.assert_refused("has no plain port number", compare, *ports)

    def test_every_lease_time_must_be_known_and_equal(self):
        times = permit_guard.lease_times()

        def move(rule, *leases, postgres=True):
            with redirect_stdout(io.StringIO()) as answer, redirect_stderr(io.StringIO()):
                permit_rollout.move(None, *(permit_rollout.Worker("version", rule, own, postgres, "hyper1") for own in leases))
            return answer.getvalue()

        for rule in (False, True):
            self.assertEqual(move(rule, times, times), "false\n")
            for n in range(3):
                changed = (*times[:n], times[n] + 1000, *times[n + 1:])
                self.assertEqual(move(rule, changed, changed), "false\n")
                self.assertEqual(move(rule, times, changed, postgres=False), "false\n")
                unread = (*times[:n], 0, *times[n + 1:])
                for leases in ((times, changed), (changed, times), (unread, unread)):
                    with self.subTest(rule=rule, leases=leases):
                        self.assert_refused("lease times", move, rule, *leases)


@unittest.skipUnless(os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1", "needs the cluster of test_pg_migrate.py")
class RemovalTest(unittest.TestCase):
    """--permit-guard remove against a real database that the made-up production uses."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(BRIDGE / "tools"))
        from test_pg_migrate import ROLES, libpq_env, psql
        cls.database, cls.psql = "guard_" + secrets.token_hex(6), staticmethod(psql)
        for role in ROLES:
            psql(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') "
                 f"THEN CREATE ROLE {role} LOGIN; END IF; END $$;")
        psql(f"CREATE DATABASE {cls.database}")
        cls.addClassCleanup(psql, f"DROP DATABASE {cls.database} WITH (FORCE)")
        subprocess.run(["psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", cls.database, "-f", str(BRIDGE / "pg/roles.sql")],
                       check=True, capture_output=True, env=libpq_env())
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.env_file = Path(tmp.name) / "pg.env"
        cls.env_file.touch(mode=0o600)
        cls.origin = {"host": os.environ["PGHOST"], "port": int(os.environ.get("PGPORT", "5432")), "database": cls.database,
                      "user": "kofra_app"}
        cls.env_file.write_text(f"PGHOST={cls.origin['host']}\nPGPORT={cls.origin['port']}\n"
                                f"PGDATABASE={cls.database}\nPGUSER=kofra_migrate\n")
        cls.migrate()

    @classmethod
    def migrate(cls, *args, rehearsal=None):
        script = (rehearsal.bridge if rehearsal else BRIDGE) / "ops/pg-migrate.sh"
        env = {**os.environ, **rehearsal.env(PATH=os.environ["PATH"])} if rehearsal else None
        return subprocess.run(["bash", str(script), str(cls.env_file), *args], capture_output=True, text=True, env=env)

    def remove(self, served, **cloud):
        r = Rehearsal(self, served, True)
        r.cloud.update({"origin": self.origin, "moved": {**self.origin, "port": self.origin["port"] + 1}, **cloud})
        (r.root / "cloud.json").write_text(json.dumps(r.cloud))
        return self.migrate("--permit-guard", "remove", rehearsal=r)

    def test_the_guard_is_removed_only_when_no_older_worker_can_still_run(self):
        self.assertEqual(self.migrate("--permit-guard", "install").returncode, 0)
        elsewhere, other_port = {**self.origin, "database": "another"}, {**self.origin, "port": self.origin["port"] + 1}
        older = {"deployments list 1": OLD}
        refusals = (
            ("is from before the pool rule", [(48, OLD)], {}),
            ("is from before the pool rule", [(48, OLD), (3, NEW)], {}),
            ("its source is not known", [(48, HAND)], {}),
            ("does not list every version", [(n / 10, NEW) for n in range(10, 0, -1)], {}),
            ("names another database", [(48, NEW)], {"origin": elsewhere}),
            ("names another database", [(48, NEW)], {"origin": other_port}),
            ("lease times", [(48, NEW_180), (3, NEW)], {}),
            ("wrangler deployments list failed", [(48, NEW)], {"fails": ["deployments list"]}),
            # A rollback to an older Worker while the guard is taken out: it is put back.
            ("the guard was installed again", [(48, NEW)], {"serves": older}),
            # The Worker's database changes in the same moment.
            ("the guard was installed again", [(48, NEW)], {"moves at": "hyperdrive get"}),
        )
        for reason, served, cloud in refusals:
            with self.subTest(reason=reason, served=served):
                refused = self.remove(served, **cloud)
                self.assertEqual(refused.returncode, 1, refused.stdout)
                self.assertIn(reason, refused.stderr)
                self.assertEqual(self.migrate("--permit-guard", "check").returncode, 0)
        # As above, and the database takes no new connection when the guard has to be put back.
        close = {"deployments list 2": ["psql", "-Xqc", f"ALTER DATABASE {self.database} CONNECTION LIMIT 0"]}
        refused = self.remove([(48, NEW)], serves=older, runs=close)
        self.psql(f"ALTER DATABASE {self.database} CONNECTION LIMIT -1")
        self.assertEqual((refused.returncode, self.migrate("--permit-guard", "check").returncode), (1, 3), refused.stderr)
        for said in ("is from before the pool rule", "Treat it as not installed", "--permit-guard install"):
            self.assertIn(said, refused.stderr)
        self.assertEqual(self.migrate("--permit-guard", "install").returncode, 0)
        removed = self.remove([(200, OLD), (48, NEW), (3, NEW)])
        self.assertIn("permit pool guard: removed", removed.stdout, removed.stderr)
        self.assertEqual(self.migrate("--permit-guard", "check").returncode, 3)
        self.assertIn("already absent", self.remove([(48, NEW)]).stdout)
        verified = self.migrate("--verify")
        self.assertIn("Permit pool guard: not installed", verified.stdout, verified.stderr)
        self.assertEqual(self.migrate("--permit-guard", "install").returncode, 0)
        self.assertEqual(self.migrate("--verify").returncode, 0)


if __name__ == "__main__":
    unittest.main()
