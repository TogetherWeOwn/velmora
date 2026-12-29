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
from unittest import mock

BRIDGE = Path(__file__).resolve().parents[1]
WORKFLOW = BRIDGE.parents[1] / ".github" / "workflows" / "deploy-production.yml"
sys.path[:0] = [str(BRIDGE / "ops")]
sys.dont_write_bytecode = True
import permit_guard
import permit_rollout

SOURCES = ("sql/permits.rs", "ports.rs", "gate.rs")
OLD, NEW, HAND, SECRET_PUT, OLD_180, NEW_180, OTHER_WORDS = (f"{n}0000000-0000-4000-8000-000000000000" for n in "1234567")
CONNECTION = "PGHOST=db.example.invalid\nPGDATABASE=catalogue\nPGUSER=kofra_ro.branch1\nPGBRANCHID=branch1\nPGSSLMODE=verify-full\n"
ORIGIN = {"host": "db.example.invalid", "port": 5432, "database": "catalogue", "user": "kofra_app.branch1"}

WRANGLER = r'''#!/usr/bin/env python3
import json, os, signal, subprocess, sys
root = os.environ["FAKE"]
cloud = json.load(open(root + "/cloud.json"))
args = sys.argv[1:]
open(root + "/calls", "a").write(" ".join(args[:3]) + "\n")
if os.environ.get("VELMORA_PG_CHECK_CONNECTION"): sys.exit("the login of the database reached wrangler")
def save(): json.dump(cloud, open(root + "/cloud.json", "w"))
def serve(version):  # An id, or a list of [id, percentage].
    split = [[version, 100]] if isinstance(version, str) else version
    cloud["deployments"].append({"created_on": cloud["now"], "versions": [{"version_id": v, "percentage": p} for v, p in split]}); save()
what = " ".join(args[:2])
origin = cloud["origin"]
if what.startswith(cloud["moves at"]): cloud.update({"origin": cloud["moved"], "moves at": "-"}); save()
nth = f"{what} {open(root + '/calls').read().count(what)}"
if nth in cloud["runs"]: subprocess.run(cloud["runs"][nth], check=True)
if what in cloud["fails"] or cloud["answers"].get(nth, "") is None:
    sys.exit("request failed [code: 10000]")
if nth in cloud["answers"]: print(cloud["answers"][nth]); sys.exit()
if what == "deployments status":
    if not cloud["deployments"]: sys.exit("This Worker does not exist [code: 10007]")
    print(json.dumps(cloud["deployments"][-1]))
elif what == "deployments list":
    print(json.dumps(cloud["deployments"][-10:]))
elif what == "versions view":
    v = cloud["versions"][args[2]]
    print(json.dumps({"id": args[2], "annotations": {"workers/message": v["message"]} if v["message"] else {},
        "resources": {"script": {"etag": v["etag"]}, "bindings": [
            *([{"type": "plain_text", "name": "CATALOG_BACKEND", "text": v["backend"]}] if v["backend"] else []),
            {"type": "hyperdrive", "name": "CATALOG_PG_W", "id": v.get("hyperdrive", "hyper1")}]}}))
elif what == "hyperdrive get":
    origin = origin if args[2] == "hyper1" else cloud["moved"]
    print(" wrangler 4.161.0\n-----------------\n" + json.dumps({"id": args[2], "origin": origin}, indent=2))
elif args[0] == "deploy":
    cloud["versions"][cloud["new"]] = {"message": args[args.index("--message") + 1], "etag": "new", "backend": cloud["backend"]}
    serve(cloud["new"])
    if cloud["deploy"] != "cancelled":
        open(os.environ["WRANGLER_OUTPUT_FILE_PATH"], "a").write(json.dumps({"type": "deploy", "version_id": cloud["new"]}) + "\n")
elif args[0] == "rollback":
    serve(args[1])
elif what != "d1 migrations":
    sys.exit("unexpected command: " + " ".join(args))
if nth in cloud["breaks"]: cloud["fails"].append(cloud["breaks"][nth]); save()
if nth in cloud["serves"]: serve(cloud["serves"][nth])
if args[0] == "deploy" and cloud["deploy"] == "cancelled": os.kill(os.getppid(), signal.SIGTERM); sys.exit(143)
'''
# Two servers on one host that differ in the port only: 5433 has its own facts, or those of the other.
PSQL = '''#!/bin/sh
facts="$FAKE/facts"; [ "$PGPORT" != 5433 ] || [ ! -f "$facts.5433" ] || facts="$facts.5433"
[ -f "$facts" ] || exit 2
echo "psql $PGPORT" >> "$FAKE/calls"
cat > /dev/null; cat "$facts"
'''


# As in the Workers before #538 and since.
RENEW_STMT = r"""pub(super) fn renew_stmt(p: &Permit, now: UnixMs) -> Result<super::uploads::Stmt> {
    let mut params = permit_params(p)?;
    params.extend([
        SqlValue::Int(ttl_ms(PermitClass::Background)),
        ms(now),
        SqlValue::Int(ttl_ms(PermitClass::Read)),
    ]);
    Ok((RENEW_PERMIT, params))
}

const RENEW_PERMIT: &str = "UPDATE provider_permits \
         SET lease_until = ?5 + CASE background WHEN 1 THEN ?4 ELSE ?6 END \
         WHERE provider_id = ?1 AND slot = ?2 AND token = ?3 AND lease_until >= ?5";
"""
WITH_THE_RULE = r"""lease_until >= ?5 \
           AND NOT EXISTS (SELECT 1 FROM provider_permits AS other \
             WHERE other.pool = provider_permits.pool AND other.lease_until < ?7 \
               AND other.lease_until - CASE other.background WHEN 1 THEN ?4 ELSE ?6 END \
                 > provider_permits.lease_until)";
"""


def worker_source(rule, permit_secs=120):
    """rule: whether the Worker has the pool rule, or "other words": it has, with another alias."""
    permits = RENEW_STMT.replace('lease_until >= ?5";\n', WITH_THE_RULE) if rule else RENEW_STMT
    if rule == "other words":
        permits = permits.replace("AS other", "AS peer").replace("other.", "peer.")
    return {"sql/permits.rs": permits,
            "ports.rs": f"pub const PERMIT_SECS: u32 = {permit_secs};\npub const READ_PERMIT_SECS: u32 = 35;\n",
            "gate.rs": "pub const SEIZED_UNTIL_MS: i64 = 4_102_444_800_000;\n"}


def deploy_steps():
    """The ids of the deploy job's steps, and the steps from the record of the active version to the rollback."""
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
    return [s["id"] for s in steps if "id" in s], steps[names.index("Record the active Worker version"):names.index("Roll back to the recorded version") + 1]


class Rehearsal:
    """One production, one checkout and one database, all made up, in a temporary folder."""

    def __init__(self, case, serving, build, *, facts="live", connection=CONNECTION, backend="pg", permit_secs=120):
        tmp = tempfile.TemporaryDirectory()
        case.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bridge = self.root / "repo" / "workers" / "s3-bridge"
        self.by_hand = ""
        for part in ("ops", "pg", "migrations", "migrations-local"):
            if (BRIDGE / part).is_dir():
                shutil.copytree(BRIDGE / part, self.bridge / part)
        origin = self.root / "origin"
        self.git("init", "-q", str(origin))
        self.commits = {(rule, secs): self.commit(origin, worker_source(rule, secs))
                        for secs in (120, 180) for rule in (False, True, "other words")}
        self.head = self.commits[build, permit_secs]
        # Only the built commit is here, so the check has to fetch the others, as for one that is not on main.
        self.git("init", "-q", str(self.root / "repo"))
        self.git("-C", str(self.root / "repo"), "fetch", "-q", "--depth=1", f"file://{origin}", self.head)
        self.git("-C", str(self.root / "repo"), "checkout", "-q", "FETCH_HEAD")
        for path, text in ((self.bridge / "node_modules/.bin/wrangler", WRANGLER), (self.root / "bin/psql", PSQL),
                           (self.root / "bin/sleep", "#!/bin/sh\n")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            path.chmod(0o755)
        for name in ("wrangler.toml", "wrangler.deploy.toml"):
            (self.bridge / name).write_text("[vars]\n" + (f'CATALOG_BACKEND = "{backend}"\n' if backend else "") +
                                            '[[hyperdrive]]\nbinding = "CATALOG_PG_W"\nid = "hyper1"\n')
        smoke = self.bridge / "smoke/unsigned-get.sh"
        smoke.parent.mkdir()
        smoke.write_text('cp "$FAKE/facts.later" "$FAKE/facts" 2>/dev/null\n[ ! -f "$FAKE/cancel" ] || kill -TERM $PPID\n[ -f "$FAKE/healthy" ]\n')
        (self.root / "healthy").touch()
        (self.root / "calls").touch()

        def version(rule, etag, message=True, secs=120):
            return {"message": f"ci 7.1 {self.commits[rule, secs]}" if message else None, "etag": etag, "backend": backend}

        self.cloud = {"now": self.ago(hours=0), "origin": ORIGIN, "backend": backend, "new": "9" + OLD[1:],
                      "deploy": "ok", "fails": [], "answers": {}, "runs": {}, "serves": {}, "breaks": {}, "deployments": [], "moves at": "-", "moved": {**ORIGIN, "port": 5433},
                      "versions": {OLD: version(False, "old"), NEW: version(True, "rule"),
                                   HAND: version(False, "hand", message=False),
                                   SECRET_PUT: version(False, "old", message=False),
                                   OTHER_WORDS: version("other words", "words"),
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
        """What the database answers: live, absent, altered, retiring, or None for no answer."""
        facts = permit_guard.expected("public")
        if state == "absent":
            facts.update(triggers={}, functions={})
        if state == "retiring":
            facts["mark"] = "retiring since 1800000000"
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
        ids, steps = deploy_steps()
        outputs = {**{name: {} for name in ids}, "d1-migrations": {"apply": d1}}
        known = {"secrets.CLOUDFLARE_API_TOKEN": "token", "secrets.CLOUDFLARE_ACCOUNT_ID": "account",
                 "secrets.VELMORA_PG_CHECK_CONNECTION": self.connection, "vars.VELMORA_S3_HOST": "s3.example.invalid",
                 "vars.VELMORA_WORKER_SOURCE": self.by_hand,
                 "vars.VELMORA_S3_HOSTS": "", "runner.temp": str(self.root)}
        result, ran, self.log = "success", [], ""

        def value(name):
            step = re.fullmatch(r"steps\.([\w-]+)\.outputs\.([\w-]+)", name)
            # GitHub reads a step that the job does not have as empty, so its condition would skip a check in silence.
            return outputs[step[1]].get(step[2], "") if step else known[name]

        for step in steps:
            condition = re.sub(r"^\$\{\{ | \}\}$", "", step.get("if", "True"))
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
                              env=self.env(VELMORA_PG_CHECK_CONNECTION=self.connection, VELMORA_WORKER_SOURCE=self.by_hand),
                              capture_output=True, text=True)

    @property
    def active(self):
        """The version that serves, or all of them in a split."""
        return " ".join(v["version_id"] for v in self.cloud["deployments"][-1]["versions"]) if self.cloud["deployments"] else None


class DeployJobTest(unittest.TestCase):
    maxDiff = None

    def rehearse(self, serving, build, *, smoke=True, later=None, deploy="ok", d1="false", fails=(), cloud=(), other=None,
                 by_hand="", **options):
        """`other` is what the server on port 5433 answers, when it is not the same as the one on 5432."""
        r = Rehearsal(self, serving, build, **options)
        r.cloud.update({"deploy": deploy, "fails": list(fails), **dict(cloud)})
        r.by_hand = by_hand.format(old=r.commits[False, 120], new=r.commits[True, 120], old_180=r.commits[False, 180])
        if other:
            r.set_facts(other, "facts.5433")
        if not smoke:
            (r.root / "healthy").unlink()
        if smoke == "cancelled":
            (r.root / "cancel").touch()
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
        # Both have 180 s, only one has the pool rule, and the live guard reckons with 120 s.
        for serving, rule in ((OLD_180, True), (NEW_180, False)):
            with self.subTest(serving=serving):
                self.assert_refused_before_the_deploy(self.rehearse(serving, rule, permit_secs=180), "other lease times than the guard")

    def test_the_first_worker_with_the_rule_deploys_and_rolls_back_over_a_live_guard(self):
        for serving, build in ((OLD, True), (NEW, False), ([(48, OLD), (2, SECRET_PUT)], True)):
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
        for serving, build in ((OLD, True), (NEW, False)):
            with self.subTest(serving=serving, build=build):
                self.assert_refused_before_the_deploy(self.rehearse(serving, build, facts="absent"), "not installed")
                self.assert_refused_before_the_deploy(self.rehearse(serving, build, facts="retiring"), "can count on it")
        cases = {
            "trigger permit_pool_guard: enabled": {"facts": "altered"},
            "psql connection or client failure": {"facts": None},
            "VELMORA_PG_CHECK_CONNECTION is not set": {"connection": ""},
            "names another database": {"connection": CONNECTION.replace("branch1", "branch2")},
            "PGUSER must name kofra_ro": {"connection": CONNECTION.replace("kofra_ro", "kofra_migrate")},
            "wrangler hyperdrive get failed (exit 1, code 10000)": {"fails": ["hyperdrive get"]},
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
        for later, reason in (("absent", "not installed"), ("altered", "enabled"), ("retiring", "can count on it")):
            with self.subTest(later=later):
                r = self.rehearse(OLD, True, smoke=False, later=later)
                self.assertEqual((r.result, r.active), ("failure", r.cloud["new"]), r.log)
                self.assertIn(reason, r.log)
                self.assertIn("--permit-guard install", (r.root / "summary").read_text())

    def test_a_version_without_a_known_source_is_refused_before_anything_changes(self):
        put = [(48, OLD), (2, SECRET_PUT)]
        cases = (
            (HAND, {}), (HAND, {"fails": ["deployments list"]}), (put, {"fails": ["deployments list"]}),
            ([(n / 10, NEW) for n in range(10, 0, -1)] + [(0, SECRET_PUT)], {}),  # Its CI version is not listed any more.
            (HAND, {"by_hand": f"{OLD} {{old}}"}), (HAND, {"by_hand": "{old}"}),
            (HAND, {"by_hand": f"{HAND} {'0' * 40}"}), (HAND, {"by_hand": f"{HAND} {{old_180}}"}),
        )
        for serving, options in cases:
            serving = serving if isinstance(serving, list) else [(48, serving)]
            for build in (True, False):
                with self.subTest(serving=serving[-1], build=build, **options):
                    r = self.rehearse(serving, build, **options)
                    self.assert_refused_before_the_deploy(r, "the lease times of ")
                    self.assertNotIn("psql", r.calls)
        by_hand = Rehearsal(self, HAND, True)
        for versions in ((HAND, NEW), (NEW, HAND), (HAND, OLD), (OLD, HAND)):
            refused = by_hand.check(*versions)
            self.assertEqual((refused.returncode, refused.stdout), (1, ""), refused.stderr)
            self.assertIn(f"the lease times of version {HAND} are not known", refused.stderr)

    def test_a_renewal_statement_that_the_check_does_not_know_is_refused_in_both_directions(self):
        # Read as "no rule", each of these would go ahead without the guard, or count as proven with it.
        unknown = "a statement that this check does not know"
        for facts, connection in (("live", CONNECTION), (None, "")):
            for serving, build in ((OLD, "other words"), (NEW, "other words"), (OTHER_WORDS, False), (OTHER_WORDS, True),
                                   (OTHER_WORDS, "other words")):
                with self.subTest(serving=serving, build=build, facts=facts):
                    self.assert_refused_before_the_deploy(self.rehearse(serving, build, facts=facts, connection=connection), unknown)
            for versions in ((OLD, OTHER_WORDS), (OTHER_WORDS, OLD), (NEW, OTHER_WORDS), (OTHER_WORDS, NEW)):
                with self.subTest(by_hand=versions, facts=facts):
                    by_hand = Rehearsal(self, OLD, False, facts=facts, connection=connection).check(*versions)
                    self.assertEqual((by_hand.returncode, by_hand.stdout), (1, ""), by_hand.stderr)
                    self.assertIn(unknown, by_hand.stderr)
        for serving, build in ((OLD, "other words"), (OTHER_WORDS, False)):  # D1 has no guard and needs no answer.
            for smoke in (True, False):
                with self.subTest(d1=True, serving=serving, smoke=smoke):
                    r = self.rehearse(serving, build, smoke=smoke, backend="d1", facts=None, connection="")
                    self.assertEqual((r.result, r.active), ("success", r.cloud["new"]) if smoke else ("failure", serving), r.log)

    def test_a_version_whose_commit_is_named_by_hand_is_checked_like_any_other(self):
        for build, facts, connection in ((True, "live", CONNECTION), (False, None, "")):
            for ending, result in (({}, "success"), ({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
                with self.subTest(build=build, **ending):
                    r = self.rehearse(HAND, build, by_hand=f"{HAND} {{old}}", facts=facts, connection=connection, **ending)
                    self.assertEqual((r.result, r.deployed, r.active), (result, True, r.cloud["new"] if result == "success" else HAND), r.log)
        self.assert_refused_before_the_deploy(self.rehearse(HAND, True, by_hand=f"{HAND} {{old}}", facts="absent"), "not installed")

    def test_the_rollback_does_not_need_the_source_from_the_network_again(self):
        for ending, result in (({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
            for serving in ([(48, OLD)], [(48, OLD), (2, SECRET_PUT)]):
                with self.subTest(serving=serving, **ending):
                    # The repository can no longer be reached once the new version is live.
                    gone = {"runs": {"deploy -c 1": ["sh", "-c", 'mv "$FAKE/origin" "$FAKE/gone"']}}
                    r = self.rehearse(serving, True, cloud=gone, **ending)
                    self.assertEqual((r.result, r.deployed, r.active), (result, True, serving[-1][1]), r.log)
        r = Rehearsal(self, OLD, True)
        (r.root / "origin").rename(r.root / "gone")
        r.result, r.ran = r.deploy()
        r.deployed = r.cloud["new"] in r.cloud["versions"]
        self.assert_refused_before_the_deploy(r, f"the lease times of version {OLD} are not known")
        self.assertIn("git fetch failed", r.log)

    def test_a_version_that_another_person_deploys_during_the_last_check_is_not_rolled_back(self):
        # The job sees the other version, or its last look at the serving version fails.
        for ending, result in (({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
            for breaks, seen in (({}, HAND), ({"hyperdrive get 2": "deployments status"}, "unknown")):
                with self.subTest(seen=seen, **ending):
                    r = self.rehearse(OLD, True, cloud={"serves": {"hyperdrive get 2": HAND}, "breaks": breaks}, **ending)
                    self.assertEqual((r.result, r.active), (result, HAND), r.log)
                    self.assertIn(f"the active version is '{seen}'", r.log)

    def test_the_rollback_needs_an_answer_that_this_version_serves_alone(self):
        # Status is read before the deploy (1, 2), and in the rollback up to three times at each of its two looks (from 3 on).
        def reads(answer, *numbers):
            return {"answers": {f"deployments status {n}": answer for n in numbers}}

        new, down = "9" + OLD[1:], {"breaks": {"deployments status 2": "deployments status"}}
        by_hand, between = {"serves": {"deploy -c 1": HAND}}, {"serves": {"deployments status 3": HAND}}
        cases = (  # What happens, and the version that must serve at the end.
            ("always readable", {}, OLD),
            ("twice unreadable at each look", reads(None, 3, 4, 6, 7), OLD),
            ("unreadable at the first look only", reads(None, 3, 4, 5), OLD),
            ("unreadable at the last look", reads(None, 4, 5, 6), new),
            ("no JSON at the last look", reads("<html>", 4, 5, 6), new),
            ("at 50% at the last look", reads(json.dumps({"versions": [{"version_id": new, "percentage": 50}]}), 4), new),
            ("unreadable since the deploy", down, new),
            ("deployed by hand, then unreadable", {**by_hand, **down}, HAND),
            ("deployed by hand, readable at the last look only", {**by_hand, **reads(None, 3, 4, 5)}, HAND),
            ("deployed by hand between the looks", between, HAND),
            ("deployed by hand between the looks, then unreadable", {**between, **reads(None, 4, 5, 6)}, HAND),
            ("split by hand between the looks", {"serves": {"deployments status 3": [[new, 90], [HAND, 10]]}}, f"{new} {HAND}"),
        )
        endings = (({"smoke": False}, "failure"), ({"smoke": "cancelled"}, "cancelled"), ({"deploy": "cancelled"}, "cancelled"))
        for n, (name, cloud, live) in enumerate(cases):
            for m, build in enumerate((False, True)):  # The guard is not needed, and needed.
                ending, result = endings[(n + m) % 3]
                # Stopped before wrangler named the version: only the first look can find out that it is this run's.
                expected = new if name == "unreadable at the first look only" and "deploy" in ending else live
                with self.subTest(name, guard_needed=build, **ending):
                    r = self.rehearse(OLD, build, cloud=cloud, **ending)
                    self.assertEqual((r.result, r.deployed, r.active), (result, True, expected), r.log)
                    self.assertEqual("psql" in r.calls, build)
                    calls = [" ".join(call.split()[:2]) for call in r.calls.splitlines()]
                    if expected == OLD:
                        self.assertEqual(calls[-2:], ["deployments status", f"rollback {OLD}"])
                    else:
                        self.assertNotIn(f"rollback {OLD}", calls)
                        self.assertIn("To recover: 'The rollback is not confirmed'", (r.root / "summary").read_text())

    def test_a_version_that_another_person_deploys_during_the_first_check_stops_the_deploy(self):
        for serving, build, at in ((OLD, True, "hyperdrive get 1"), (NEW, True, "versions view 1")):
            with self.subTest(serving=serving):
                r = self.rehearse(serving, build, cloud={"serves": {at: HAND}})
                self.assertEqual((r.result, r.deployed, r.active), ("failure", False, HAND), r.log)
                self.assertIn("went live during the check", r.log)

    def test_the_rollback_knows_a_secret_change_whose_first_version_is_no_longer_listed(self):
        # wrangler lists ten deployments, and the deploy itself is the eleventh.
        served = [(48, OLD), *((n, NEW) for n in range(20, 12, -1)), (2, SECRET_PUT)]
        for ending, result in (({"smoke": False}, "failure"), ({"deploy": "cancelled"}, "cancelled")):
            with self.subTest(**ending):
                r = self.rehearse(served, True, **ending)
                self.assertEqual((r.result, r.deployed, r.active), (result, True, SECRET_PUT), r.log)

    def test_d1_and_the_first_deploy_are_left_as_they_were(self):
        r = self.rehearse(OLD, True, backend="d1", d1="true", connection="", facts=None, smoke=False)
        self.assertEqual((r.result, r.active), ("failure", OLD), r.log)
        self.assertIn("d1 migrations apply", r.calls)
        # The Worker uses D1 when CATALOG_BACKEND is missing. D1 has no pool guard, so no source is needed.
        for backend, serving, build in (("d1", HAND, True), ("d1-frozen", OLD_180, True), (None, OLD, True), (None, HAND, False)):
            with self.subTest(backend=backend):
                r = self.rehearse(serving, build, backend=backend, connection="", facts=None)
                self.assertEqual((r.result, r.active), ("success", r.cloud["new"]), r.log)
                self.assertNotIn("psql", r.calls)
        r = self.rehearse(OLD, True, backend="postgres", connection="", facts=None)
        self.assert_refused_before_the_deploy(r, "has an invalid CATALOG_BACKEND")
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

    def test_only_a_backend_that_the_worker_accepts_is_read(self):
        for backend, answer in ((None, False), ("d1", False), ("d1-frozen", False), ("pg", True), ("pg-frozen", True)):
            self.assertIs(permit_rollout.on_postgres("version", backend), answer)
        for backend in ("", "D1", "postgres", True, 1):
            with self.subTest(backend=backend):
                self.assert_refused("invalid CATALOG_BACKEND", permit_rollout.on_postgres, "version", backend)

    def test_only_the_statements_of_known_workers_say_whether_a_worker_has_the_rule(self):
        def rule(text):
            files = {**worker_source(False), "sql/permits.rs": text}
            return permit_rollout.read_source(lambda path: files[path.removeprefix(permit_rollout.CRATE + "/")])[0]

        old, new = (worker_source(has)["sql/permits.rs"] for has in (False, True))
        for text, has in ((old, False), (new, True)):
            self.assertIs(rule(text), has)
            self.assertIs(rule(text.replace("\n         ", "\n    ")), has, "rustfmt can move the lines")
            changes = {
                "another alias": (("AS other", "AS peer"), ("other.", "peer.")), "another comparison": (("until >= ?5", "until > ?5"),),
                "a later limit": (("until >= ?5", "until + 1000 >= ?5"),), "one condition less": ((" AND token = ?3", ""),),
                "one condition more": (("WHERE provider_id", "WHERE pool IS NULL AND provider_id"),),
                "the rule in a WITH": (('"UPDATE', '"WITH late AS (SELECT 1) UPDATE'),),
                "a statement for PostgreSQL only": (("const RENEW_PERMIT:", 'const RENEW_PERMIT_PG: &str = "UPDATE";\nconst RENEW_PERMIT:'),),
                "the old text in a comment": (("const RENEW_PERMIT:", '// const RENEW_PERMIT: &str = "";\nconst RENEW_PERMIT:'),),
                "a text put together": (('= "UPDATE provider_permits', '= concat!("UPDATE provider_permits'),),
                "no text": (("const RENEW_PERMIT:", "const RENEWAL:"),),
                "another text is sent": (("Ok((RENEW_PERMIT, params))", "// Ok((RENEW_PERMIT, params))\n    Ok((POOLED, params))"),),
                "another text is sent at times": (("    Ok((", "    if p.pooled() {\n        return Ok((POOLED, params));\n    }\n    Ok(("),),
            }
            for name, pairs in changes.items():
                changed = text
                for before, after in pairs:
                    changed = changed.replace(before, after)
                with self.subTest(has=has, change=name):
                    if name == "another alias" and not has:
                        self.assertEqual(changed, text)
                        continue
                    self.assertNotEqual(changed, text)
                    self.assert_refused("does not know", rule, changed)

    def test_every_lease_time_must_be_known_and_equal(self):
        times = permit_guard.lease_times()

        def move(rule, *leases, postgres=True):
            with redirect_stdout(io.StringIO()) as answer, redirect_stderr(io.StringIO()):
                permit_rollout.move(None, *(permit_rollout.Worker("version", rule, own, postgres, "hyper1") for own in leases))
            return answer.getvalue()

        for rule in (False, True):
            self.assertEqual(move(rule, times, times), "false\n")
            self.assertEqual(move(rule, None, times, postgres=False), "false\n")
            for leases in ((None, times), (times, None), (None, None)):
                self.assert_refused("are not known", move, rule, *leases)
            for n in range(3):
                changed = (*times[:n], times[n] + 1000, *times[n + 1:])
                self.assertEqual(move(rule, changed, changed), "false\n")
                self.assertEqual(move(rule, times, changed, postgres=False), "false\n")
                unread = (*times[:n], 0, *times[n + 1:])
                for leases in ((times, changed), (changed, times), (unread, unread)):
                    with self.subTest(rule=rule, leases=leases):
                        self.assert_refused("lease times", move, rule, *leases)


class ProgramTest(unittest.TestCase):
    """How the check starts wrangler, git and the migration runner, with one stand-in for all three."""

    # Line n of the plan is what call n does: an exit code, or "hang".
    STAND_IN = """#!/bin/sh
echo "${0##*/} in $PWD, token ${CLOUDFLARE_API_TOKEN:-no}, login ${VELMORA_PG_CHECK_CONNECTION:-no}" >> "$FAKE/calls"
{ printf '<%s>' "$@"; echo; } >> "$FAKE/args"
answer=$(sed -n "$(wc -l < "$FAKE/calls")p" "$FAKE/plan")
[ "$answer" != hang ] || exec tail -f /dev/null
echo "{}"; exit "$answer"
"""
    COMMIT = "a" * 40

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.bridge, elsewhere = self.root / "bridge", self.root / "elsewhere"
        for path in (self.bridge / "node_modules/.bin/wrangler", self.root / "bin/git", self.root / "bin/bash"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.STAND_IN)
            path.chmod(0o755)
        # The check starts in another folder, which has a wrangler of its own.
        shutil.copytree(self.bridge, elsewhere)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(elsewhere)
        for patch in (mock.patch.object(permit_rollout, "BRIDGE", self.bridge), mock.patch.object(permit_rollout.time, "sleep"),
                      mock.patch.dict(os.environ, {"PATH": f"{self.root / 'bin'}:{os.environ['PATH']}", "FAKE": str(self.root),
                                                   "CLOUDFLARE_API_TOKEN": "t", permit_rollout.CONNECTION: "l"})):
            patch.start()
            self.addCleanup(patch.stop)

    def read(self, program, plan, seconds=60, config="wrangler.toml"):
        """Runs one read. Returns the reason of its refusal, or None, and what the program was called with."""
        (self.root / "plan").write_text("\n".join(str(step) for step in plan) + "\n")
        for name in ("calls", "args"):
            (self.root / name).write_text("")
        production = permit_rollout.Production(config, seconds)
        reads = {"wrangler": lambda: production.view(OLD), "git": lambda: production.source(self.COMMIT),
                 "bash": lambda: permit_rollout.require_live_guard(production, ())}
        try:
            with permit_rollout.readable():
                reads[program]()
            refused = None
        except permit_rollout.Failure as failure:
            refused = str(failure)
        return refused, (self.root / "calls").read_text().splitlines(), (self.root / "args").read_text().splitlines()

    def test_each_program_gets_plain_arguments_and_no_secret_but_its_own(self):
        config = 'a.toml; touch "$FAKE/shell" $(touch "$FAKE/shell") `touch "$FAKE/shell"`'
        self.assertEqual(self.read("wrangler", [0], config=config),
                         (None, [f"wrangler in {self.bridge}, token t, login no"], [f"<versions><view><{OLD}><--json><-c><{config}><--env=>"]))
        refused, calls, args = self.read("git", [128, 0, 0, 128])
        self.assertEqual((refused, set(calls)), (f"git show failed for commit {self.COMMIT[:12]}",
                                                 {f"git in {self.root}/elsewhere, token no, login no"}))
        self.assertRegex("\n".join(args), f"^<-C><{self.bridge}><show><{self.COMMIT}:[^>]+>\n<-C><([^>]+)><init><-q><--bare>\n"
                         rf"<-C><\1><fetch><-q><--depth=1><--no-tags><{permit_rollout.REPOSITORY}><{self.COMMIT}>\n<-C><\1><show><[^>]+>$")
        refused, calls, args = self.read("bash", [0])
        self.assertEqual((refused, calls), (None, [f"bash in {self.root}/elsewhere, token no, login no"]))
        self.assertRegex(args[0], f"^<{self.bridge}/ops/pg-migrate.sh><[^>]+/pg.env><--permit-guard><check>$")
        self.assertFalse((self.root / "shell").exists())

    def test_a_failed_program_is_tried_three_times_and_a_final_answer_counts_at_once(self):
        fetch = [128, 0]  # Not in this checkout, then a new repository.
        for program, plan, reason, calls in (
                ("wrangler", [1, 1, 0], None, 3), ("wrangler", [1, 1, 1, 0], "wrangler versions view failed (exit 1)", 3),
                ("git", [*fetch, 1, 1, 0, 128], "git show failed", 6), ("git", [*fetch, 1, 1, 1, 0], "git fetch failed", 5),
                ("bash", [1, 1, 0], None, 3), ("bash", [1, 1, 1, 0], "{}", 3), ("bash", [3, 0], "{}", 1)):
            with self.subTest(program=program, plan=plan):
                refused, called, _ = self.read(program, plan)
                self.assertEqual(len(called), calls)
                self.assertTrue(refused is None if reason is None else refused and refused.startswith(reason), refused)

    def test_a_program_without_an_answer_is_a_refusal(self):
        for program, plan in (("wrangler", ["hang", 0]), ("git", [128, 0, "hang", 0]), ("bash", ["hang", 0])):
            with self.subTest(program=program):
                refused, calls, _ = self.read(program, plan, seconds=2)
                self.assertEqual((refused, len(calls)), (f"{program} did not answer in time", len(plan) - 1))
                self.assertEqual(self.read(program, [0], seconds=0), ("the checks took too long", [], []))
        (self.bridge / "node_modules/.bin/wrangler").unlink()
        self.assertEqual(self.read("wrangler", [0]), ("an answer could not be read (FileNotFoundError)", [], []))


@unittest.skipUnless(os.environ.get("VELMORA_TEST_PG_MIGRATE") == "1", "needs the cluster of test_pg_migrate.py")
class RemovalTest(unittest.TestCase):
    """--permit-guard remove against a real database that the made-up production uses."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(BRIDGE / "tools"))
        from test_pg_migrate import ROLES, libpq_env, psql
        cls.database, cls.libpq_env = "guard_" + secrets.token_hex(6), staticmethod(libpq_env)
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

    def remove(self, served=((48, NEW),), **cloud):
        r = Rehearsal(self, list(served), True)
        r.cloud.update({"origin": self.origin, "moved": {**self.origin, "port": self.origin["port"] + 1}, **cloud})
        (r.root / "cloud.json").write_text(json.dumps(r.cloud))
        return self.migrate("--permit-guard", "remove", rehearsal=r)

    def sql(self, sql, user="kofra_migrate"):
        done = subprocess.run(["psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-d", self.database, "-U", user, "-c", sql],
                              capture_output=True, text=True, env=self.libpq_env())
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def announce(self, hours=25):
        """The guard as `remove` leaves it at first, some hours ago."""
        self.migrate("--permit-guard", "install")
        self.sql("COMMENT ON FUNCTION permit_pool_guard() IS "
                 f"'retiring since {int((datetime.now(timezone.utc) - timedelta(hours=hours)).timestamp())}'")

    def assert_the_guard_works(self):
        """A late renewal is skipped: the other account of the pool took the place in the meantime."""
        self.assertEqual(self.sql("WITH other AS (SELECT 1) UPDATE provider_permits SET lease_until = 1000200000 "
                                  "WHERE provider_id = 'a' RETURNING 1"), "")

    def test_the_guard_goes_in_two_steps_a_day_apart(self):
        self.migrate("--permit-guard", "install")
        self.sql("TRUNCATE provider_permits; INSERT INTO provider_permits (provider_id, slot, token, holder, lease_until, pool, background) "
                 "VALUES ('a', 0, 1, 'x', 1000000000, 'pool', 1), ('b', 0, 1, 'y', 1000130000, 'pool', 1)", "postgres")
        self.assert_the_guard_works()
        announced = self.remove([(200, OLD), (48, NEW), (3, NEW)])
        self.assertEqual(announced.returncode, 3, announced.stderr)
        self.assertIn("Run --permit-guard remove again in 24 hours", announced.stdout)
        self.assert_the_guard_works()
        # The deploy job stops counting on it at once, and it stays until the day is over.
        self.assertEqual(self.migrate("--permit-guard", "check").returncode, 3)
        self.assertIn("live, and announced for removal", self.migrate("--verify").stdout)
        for hours in (0, 23):
            self.announce(hours)
            early = self.remove()
            self.assertEqual(early.returncode, 3, early.stderr)
            self.assertIn("still there", early.stdout)
        self.assertIn("permit pool guard: installed", self.migrate("--permit-guard", "install").stdout)
        self.assertEqual(self.migrate("--permit-guard", "check").returncode, 0)
        self.announce()
        removed = self.remove([(200, OLD), (48, NEW), (3, NEW)])
        self.assertIn("permit pool guard: removed", removed.stdout, removed.stderr)
        self.assertEqual(self.migrate("--permit-guard", "check").returncode, 3)
        self.assertIn("already absent", self.remove().stdout)
        self.assertIn("Permit pool guard: not installed", self.migrate("--verify").stdout)
        self.assertEqual(self.migrate("--permit-guard", "install").returncode, 0)
        self.assertEqual(self.migrate("--verify").returncode, 0)

    def test_a_removal_that_does_not_finish_leaves_the_guard(self):
        elsewhere, other_port = {**self.origin, "database": "another"}, {**self.origin, "port": self.origin["port"] + 1}
        # The runner dies during any of its reads of production.
        kill = ["sh", "-c", "kill -9 $(ps -o ppid= -p $PPID)"]
        cases = (
            ("is from before the pool rule", [(48, OLD)], {}),
            ("is from before the pool rule", [(48, OLD), (3, NEW)], {}),
            ("its source is not known", [(48, HAND)], {}),
            ("its source is not known", [(48, OTHER_WORDS), (3, NEW)], {}),
            ("does not list every version", [(n / 10, NEW) for n in range(10, 0, -1)], {}),
            ("names another database", [(48, NEW)], {"origin": elsewhere}),
            ("names another database", [(48, NEW)], {"origin": other_port}),
            ("lease times", [(48, NEW_180), (3, NEW)], {}),
            ("wrangler deployments list failed", [(48, NEW)], {"fails": ["deployments list"]}),
            # An older Worker goes live during the check, or the last look at production fails.
            ("production changed during the check", [(48, NEW)], {"serves": {"deployments list 1": OLD}}),
            ("wrangler deployments list failed", [(48, NEW)], {"breaks": {"hyperdrive get 1": "deployments list"}}),
            ("", [(48, NEW)], {"runs": {"deployments list 1": kill}}), ("", [(48, NEW)], {"runs": {"hyperdrive get 1": kill}}),
            ("", [(48, NEW)], {"runs": {"deployments list 2": kill}}),
        )
        for prepare, state in ((lambda: self.migrate("--permit-guard", "install"), 0), (self.announce, 3)):
            prepare()
            for reason, served, cloud in cases:
                with self.subTest(reason=reason, served=served, announced=bool(state), **cloud):
                    stopped = self.remove(served, **cloud)
                    self.assertNotIn(stopped.returncode, (0, 3), stopped.stdout)
                    self.assertIn(reason, stopped.stderr)
                    self.assertEqual(self.migrate("--permit-guard", "check").returncode, state)
                    self.assertEqual(self.sql("SELECT count(*) FROM pg_trigger WHERE tgname = 'permit_pool_guard'"), "1")

    def test_open_writes_and_a_change_of_mind_stop_the_removal(self):
        self.announce()
        writer = subprocess.Popen(["psql", "-XqAt", "-d", self.database], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                  env=self.libpq_env())
        self.addCleanup(writer.kill)  # A test that fails here must not leave its lock to the next one.
        writer.stdin.write("BEGIN; LOCK TABLE provider_permits IN ROW EXCLUSIVE MODE; SELECT 'open';\n")
        writer.stdin.flush()
        self.assertEqual(writer.stdout.readline(), "open\n")
        busy = self.remove()
        self.assertEqual((busy.returncode, busy.stderr.count("checking again")), (1, 3), busy.stderr)
        self.assertIn("the guard is still there", busy.stderr)
        # The mark comes and goes beside the open write.
        self.assertIn("installed", self.migrate("--permit-guard", "install").stdout)
        self.assertEqual(self.remove().returncode, 3)
        writer.communicate("COMMIT;\n")
        self.announce()
        kept = self.remove(runs={"deployments list 2": ["psql", "-Xqd", self.database, "-U", "kofra_migrate", "-c",
                                                        "COMMENT ON FUNCTION permit_pool_guard() IS NULL"]})
        self.assertEqual(kept.returncode, 1, kept.stdout)
        self.assertIn("was changed in the meantime", kept.stderr)
        self.assertEqual(self.migrate("--permit-guard", "check").returncode, 0)


if __name__ == "__main__":
    unittest.main()
