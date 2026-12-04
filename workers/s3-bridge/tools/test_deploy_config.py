#!/usr/bin/env python3
"""Tests for the production config generator of the deploy job.

The generator is the Python script of the step "Generate the production
wrangler config" in .github/workflows/ci.yml. These tests take the
script from that file as it stands and run it with the call the step
makes (`python3 -I - wrangler.toml wrangler.deploy.toml`), on the
shipped wrangler.toml and with made-up values. No credential, no
network. The step itself is held to one shape (see Step): its shell is
`set -euo pipefail`, that call and the script, and nothing else, so
that what runs here is all that runs there.

Run: python3 -I tools/test_deploy_config.py

With DEPLOY_CONFIG_BASELINE=<path of another ci.yml> the generator of
that file runs beside this one: wherever the record layout is not asked
for, the two must write the same bytes (see BaselineTest).
"""

import itertools
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

sys.dont_write_bytecode = True

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.normpath(os.path.join(_HERE, "..", "..", ".."))
CI_YML = os.path.join(_ROOT, ".github", "workflows", "ci.yml")
WRANGLER_TOML = os.path.join(_HERE, "..", "wrangler.toml")

STEP = "- name: Generate the production wrangler config"
STRICT = "set -euo pipefail"
CALL = "python3 -I - wrangler.toml wrangler.deploy.toml <<'PY'"
END = "PY"
# The keys of the step, in this order. No `shell:`, no
# `continue-on-error:`: the default shell stops at the first failure
# and a failed step fails the job.
STEP_KEYS = ["if", "working-directory", "env", "run"]

# Made-up values of the right shape. Neither is a real host or database.
HOST = "s3.generator-test.example"
DBID = "0f0e0d0c-0b0a-4908-8706-050403020100"
PREFIX = "generator-test/records/"
HD_WRITE = "0123456789abcdef0123456789abcdef"
HD_READ = "fedcba9876543210fedcba9876543210"
HD_FILLS = {
    'id = "<write Hyperdrive config ID>"': f'id = "{HD_WRITE}"',
    'id = "<read Hyperdrive config ID>"': f'id = "{HD_READ}"',
}
REQUIRED = {
    "VELMORA_S3_HOST": HOST,
    "VELMORA_D1_DATABASE_ID": DBID,
    "VELMORA_HYPERDRIVE_WRITE_ID": HD_WRITE,
    "VELMORA_HYPERDRIVE_READ_ID": HD_READ,
}

SWITCH = "VELMORA_RECORD_LAYOUT"
LARGE_OBJECT_PROFILE = "VELMORA_LARGE_OBJECT_PROFILE"
TENANT_LINE = 'RECORD_LAYOUT = "tenant"'
REFUSED_VALUE = "VELMORA_RECORD_LAYOUT must be unset, flat or tenant"
REFUSED_SHIPPED = "the prod section of the shipped file sets RECORD_LAYOUT"
LOG = "record layout in the generated config: "
REFUSED_READ_BACK = "the generated config does not carry the record layout that was asked for"
REFUSED_TOML = "the generated config is not valid TOML with a prod [vars] table"

# The segment writer: on when MAX_OBJECT_EXTENTS is above what one
# recovery record holds.
WRITER = "MAX_OBJECT_EXTENTS"
SINGLE_RECORD_EXTENTS = 10000
REFUSED_WRITER = (
    f"the generated config sets MAX_OBJECT_EXTENTS above {SINGLE_RECORD_EXTENTS} "
    "(segmented records) while the record layout is flat"
)
BRIDGE_SRC = os.path.join(_ROOT, "crates", "velmora-bridge", "src")


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def indent_of(line):
    return len(line) - len(line.lstrip())


class Step:
    """The generator step of a ci.yml: its script and what it is given.

    The step must have this shape and no other, or nothing is run:

        - name: Generate the production wrangler config
          if: ...
          working-directory: ...
          env:
            NAME: ${{ vars.NAME }}      (one line for each variable)
          run: |
            set -euo pipefail
            python3 -I - wrangler.toml wrangler.deploy.toml <<'PY'
            (the script)
            PY

    A shell line before, between or after these would run in the deploy
    and not in the tests, so there is none.
    """

    def __init__(self, ci_text):
        lines = ci_text.split("\n")
        at = [i for i, line in enumerate(lines) if line.strip() == STEP]
        if len(at) != 1:
            raise AssertionError(f"expected one step {STEP!r}, found {len(at)}")
        self.line = at[0]
        level = indent_of(lines[self.line])
        self.stop = next(
            (i for i in range(self.line + 1, len(lines))
             if lines[i].strip() and indent_of(lines[i]) <= level),
            len(lines),
        )
        self.lines = lines[self.line:self.stop]
        while self.lines and not self.lines[-1].strip():
            self.lines.pop()
        # The keys of the step are the lines two columns right of its dash.
        key_pad = " " * (level + 2)
        keys = [
            (i, line[len(key_pad):].split(":", 1)[0])
            for i, line in enumerate(self.lines)
            if i and line.startswith(key_pad) and not line[len(key_pad):].startswith((" ", "#"))
        ]
        self.keys = [name for _, name in keys]
        if self.keys != STEP_KEYS:
            raise AssertionError(f"the step has the keys {self.keys}, expected {STEP_KEYS}")
        where = dict((name, i) for i, name in keys)
        if self.lines[where["env"]] != key_pad + "env:":
            raise AssertionError("the step's env is not a table of its own lines")
        if self.lines[where["run"]] != key_pad + "run: |":
            raise AssertionError("the step's run is not a `|` block")
        # `NAME: ${{ vars.NAME }}` lines of the step's env table, and no
        # line of another form.
        self.env = {}
        for line in self.lines[where["env"] + 1: where["run"]]:
            m = re.fullmatch(r"\s+([A-Z0-9_]+): \$\{\{ (.+) \}\}", line)
            if not m or m.group(1) in self.env:
                raise AssertionError(f"an env line of the step is not `NAME: ${{{{ ... }}}}`: {line!r}")
            self.env[m.group(1)] = m.group(2)
        # The run block, as the shell gets it: YAML takes the indentation
        # of the first line off every line.
        block = self.lines[where["run"] + 1:]
        if not block or indent_of(block[0]) <= len(key_pad):
            raise AssertionError("the step's run block is empty")
        pad = block[0][: indent_of(block[0])]
        shell = []
        for line in block:
            if line.strip() and not line.startswith(pad):
                raise AssertionError(f"a line of the run block is left of the block: {line!r}")
            shell.append(line[len(pad):] if line.strip() else "")
        self.shell = shell
        # `set -euo pipefail`, the call, the script, the end of the
        # script. The shell ends the script at the first line that is
        # `PY`, so that line must be the last one of the block.
        if shell[:2] != [STRICT, CALL] or len(shell) < 4:
            raise AssertionError(f"the run block does not start with {STRICT!r} and {CALL!r}")
        if shell.index(END) != len(shell) - 1:
            raise AssertionError(f"the run block does not end with the script's {END!r} line")
        self.script = "\n".join(shell[2:-1]) + "\n"

    def run(self, toml_text, env):
        """Returns (exit code, stdout, stderr, bytes written or None)."""
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "wrangler.toml"), "w", encoding="utf-8", newline="") as f:
                f.write(toml_text)
            given = {"PATH": os.environ.get("PATH", "")}
            given.update(REQUIRED)
            given.update({k: v for k, v in env.items() if v is not None})
            for name, value in env.items():
                if value is None:
                    given.pop(name, None)
            done = subprocess.run(
                [sys.executable, "-I", "-", "wrangler.toml", "wrangler.deploy.toml"],
                input=self.script.encode("utf-8"),
                cwd=tmp,
                env=given,
                capture_output=True,
                timeout=60,
                check=False,
            )
            out = os.path.join(tmp, "wrangler.deploy.toml")
            written = None
            if os.path.exists(out):
                with open(out, "rb") as f:
                    written = f.read()
            return (
                done.returncode,
                done.stdout.decode("utf-8"),
                done.stderr.decode("utf-8"),
                written,
            )


def prod_end(lines):
    """Index of the first [env.*] table header: the prod section ends there."""
    return next(
        (i for i, line in enumerate(lines) if re.match(r"\s*\[\[?env\.", line)),
        len(lines),
    )


def without_switches(toml_text):
    """What the generator wrote before any switch existed, worked out here
    and not by the generator: the shipped text with the production placeholders
    filled and the prod [build] table dropped. Every other byte stays."""
    lines = toml_text.split("\n")
    end = prod_end(lines)
    fills = {
        'S3_HOST = "velmora-s3.<account>.workers.dev"': f'S3_HOST = "{HOST}"',
        'database_id = "<from wrangler d1 create>"': f'database_id = "{DBID}"',
        **HD_FILLS,
    }
    out, in_build = [], False
    for i, line in enumerate(lines):
        word = line.strip()
        if i < end and word == "[build]":
            in_build = True
            continue
        if in_build and not word.startswith("["):
            continue
        in_build = False
        if i < end and word in fills:
            line = line[: indent_of(line)] + fills[word]
        out.append(line)
    return "\n".join(out).encode("utf-8")


def with_older(toml_text, older):
    """What the generator wrote for a setting of the two older switches
    before the record layout existed, worked out here: without_switches()
    and the one replacement each of the two switches makes."""
    want = without_switches(toml_text)
    swaps = []
    if older.get("VELMORA_VERIFY_MODE") == "light":
        swaps.append((b'\nVERIFY_MODE = "body"\n', b'\nVERIFY_MODE = "light"\n'))
    if older.get("VELMORA_RECOVERY_COPY") == "on":
        prefix = older["VELMORA_RECOVERY_PREFIX"]
        swaps.append((
            b'\nRECOVERY_COPY = "off"\n',
            f'\nRECOVERY_COPY = "on"\nRECOVERY_PREFIX = "{prefix}"\n'.encode("utf-8"),
        ))
    for old, new in swaps:
        if want.count(old) != 1:
            raise AssertionError(f"expected one line {old!r}, found {want.count(old)}")
        want = want.replace(old, new)
    return want


def add_after(toml_text, anchor, new_line):
    """The shipped text with one line more, after the prod line `anchor`."""
    lines = toml_text.split("\n")
    hits = [i for i in range(prod_end(lines)) if lines[i].strip() == anchor]
    if len(hits) != 1:
        raise AssertionError(f"expected one prod line {anchor!r}, found {len(hits)}")
    return "\n".join(lines[: hits[0] + 1] + [new_line] + lines[hits[0] + 1:])


class GeneratorCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ci = read(CI_YML)
        cls.step = Step(cls.ci)
        cls.shipped = read(WRANGLER_TOML)

    def ok(self, env, toml_text=None):
        code, out, err, written = self.step.run(self.shipped if toml_text is None else toml_text, env)
        self.assertEqual(code, 0, f"{env!r}: {err}")
        self.assertIsNotNone(written, env)
        return out, written

    def refused(self, env, message, toml_text=None):
        code, out, err, written = self.step.run(self.shipped if toml_text is None else toml_text, env)
        self.assertNotEqual(code, 0, env)
        self.assertIn(message, err, env)
        self.assertIsNone(written, f"{env!r}: a refusal must leave no file")
        self.assertNotIn("record layout", out, env)
        return err


# The values under which the record layout is not asked for.
NOT_ASKED = (None, "", "flat")
# Every setting of the two older switches: the layout must not depend on them.
OLDER = [
    {"VELMORA_RECOVERY_COPY": copy, "VELMORA_RECOVERY_PREFIX": prefix, "VELMORA_VERIFY_MODE": mode}
    for (copy, prefix), mode in itertools.product(
        ((None, None), ("off", None), ("off", PREFIX), ("on", PREFIX)),
        (None, "body", "light"),
    )
]


class PostQueuesTest(GeneratorCase):
    def test_shipped_and_generated_production_configs_bind_eight_post_shards(self):
        _, generated = self.ok({})
        suffixes = ["", *(str(n) for n in range(2, 9))]
        expected = [(f"POST_Q{s}", f"velmora-post{s}") for s in suffixes]
        for name, config in (("shipped", self.shipped), ("generated", generated.decode("utf-8"))):
            with self.subTest(config=name):
                queues = tomllib.loads(config)["queues"]
                self.assertEqual(
                    [(q["binding"], q["queue"]) for q in queues["producers"]
                     if q["binding"].startswith("POST_Q")],
                    expected,
                )
                consumers = [q for q in queues["consumers"] if q["queue"].startswith("velmora-post")]
                self.assertCountEqual([q["queue"] for q in consumers], [q for _, q in expected])
                for q in consumers:
                    self.assertEqual(q["max_batch_size"], 1, q["queue"])
                    self.assertEqual(q["max_concurrency"], 3, q["queue"])
                    self.assertEqual(q["max_retries"], 20, q["queue"])
                    self.assertEqual(q["retry_delay"], 60, q["queue"])
                    self.assertEqual(q["dead_letter_queue"], "velmora-dlq", q["queue"])


class S3HostsTest(GeneratorCase):
    switch = "VELMORA_S3_HOSTS"
    log = "extra S3 hosts in the generated config: "
    first = "s3.customer.example"
    second = "s3.legacy.example"

    def test_unset_or_empty_preserves_the_baseline(self):
        _, baseline = self.ok({})
        for value in (None, ""):
            out, written = self.ok({self.switch: value})
            self.assertEqual(written, baseline)
            self.assertNotIn(b"\nS3_HOSTS", written)
            self.assertNotIn("S3_HOSTS", tomllib.loads(written.decode("utf-8"))["vars"])
            self.assertEqual(out.splitlines()[-1], self.log + "0")
            self.assertNotIn(HOST, out)

    def test_set_adds_one_line_after_the_primary_host_and_logs_only_classes(self):
        shipped_host = 'S3_HOST = "velmora-s3.<account>.workers.dev"'
        indented = self.shipped.replace(shipped_host, "  " + shipped_host, 1)
        _, baseline = self.ok({}, indented)
        for value, summary in (
            (f"{self.first}=customer", "1 (customer)"),
            (f"{self.first}=customer,{self.second}=legacy", "2 (customer,legacy)"),
        ):
            with self.subTest(value=value):
                out, written = self.ok({self.switch: value}, indented)
                line = f'  S3_HOSTS = "{value}"'
                expected = add_after(baseline.decode("utf-8"), f'S3_HOST = "{HOST}"', line)
                self.assertEqual(written, expected.encode("utf-8"))
                self.assertEqual(written.count(b"S3_HOSTS ="), 1)
                self.assertEqual(tomllib.loads(written.decode("utf-8"))["vars"]["S3_HOSTS"], value)
                self.assertEqual(out.splitlines()[-1], self.log + summary)
                for host in (HOST, self.first, self.second):
                    self.assertNotIn(host, out)

    def test_invalid_lists_are_refused_before_writing(self):
        message = (
            "VELMORA_S3_HOSTS must be a comma separated list of <lowercase host>=legacy|customer, "
            "at most 8, without S3_HOST, a repeat or a subdomain of another host"
        )
        for value in (
            "A.example=customer", "a.example:443=customer", " a.example=customer",
            "a.example =customer", "a.example=customer\n", "a.example=Customer",
            "a.example=public", "a.example", "a.example=", "=legacy",
            ",a.example=customer", "a.example=customer,", "a.example=customer,,b.example=legacy",
            "a.example=customer,a.example=legacy", f"{HOST}=customer",
            f"eu.{HOST}=customer", f"{HOST.split('.', 1)[1]}=customer",
            "a.example=legacy,x.a.example=customer",
            "x.a.example=customer,a.example=legacy",
            ",".join(f"s3-{i}.example=legacy" for i in range(9)),
        ):
            with self.subTest(value=value):
                self.refused({self.switch: value}, message)

    def test_a_shipped_prod_host_list_is_refused_whatever_is_asked(self):
        for anchor, line in (
            ('VERIFY_MODE = "body"', 'S3_HOSTS = ""'),
            ('VERIFY_MODE = "body"', '  "S3_HOSTS" = "extra.example=legacy"'),
            ("[build]", 'S3_HOSTS = "extra.example=legacy"'),
            ("[vars]", 'nested = { S3_HOSTS = "extra.example=legacy" }'),
        ):
            doctored = add_after(self.shipped, anchor, line)
            for value in (None, "", f"{self.first}=customer", "invalid"):
                with self.subTest(line=line, value=value):
                    self.refused(
                        {self.switch: value}, "the prod section of the shipped file sets S3_HOSTS",
                        doctored,
                    )


class RecordLayoutTest(GeneratorCase):
    def test_the_shipped_file_names_no_layout(self):
        doc = tomllib.loads(self.shipped)
        self.assertNotIn("RECORD_LAYOUT", doc["vars"])
        for name, env in doc.get("env", {}).items():
            self.assertNotIn("RECORD_LAYOUT", env.get("vars", {}), name)

    def test_unset_or_flat_writes_the_file_from_before_the_switch(self):
        before = without_switches(self.shipped)
        for value in NOT_ASKED:
            out, written = self.ok({SWITCH: value})
            self.assertEqual(written, before, repr(value))
            self.assertEqual(out.splitlines()[-2], LOG + "flat", repr(value))
            self.assertNotIn(b"\nRECORD_LAYOUT", written, repr(value))
            self.assertNotIn("RECORD_LAYOUT", tomllib.loads(written.decode("utf-8"))["vars"])

    def test_unset_or_flat_adds_nothing_under_any_older_switch(self):
        seen = set()
        for older in OLDER:
            want = with_older(self.shipped, older)
            seen.add(want)
            for value in NOT_ASKED:
                _, written = self.ok({**older, SWITCH: value})
                self.assertEqual(written, want, f"{older!r} {value!r}")
        # body or light, copy off or on: four files, and no more.
        self.assertEqual(len(seen), 4)

    def test_tenant_adds_one_line_to_the_prod_vars(self):
        for older in OLDER:
            _, flat = self.ok({**older, SWITCH: "flat"})
            out, tenant = self.ok({**older, SWITCH: "tenant"})
            self.assertEqual(out.splitlines()[-2], LOG + "tenant", older)
            lines = flat.decode("utf-8").split("\n")
            mode = older["VELMORA_VERIFY_MODE"] or "body"
            at = [i for i, line in enumerate(lines) if line == f'VERIFY_MODE = "{mode}"']
            self.assertEqual(len(at), 1, older)
            want = lines[: at[0] + 1] + [TENANT_LINE] + lines[at[0] + 1:]
            self.assertEqual(tenant.decode("utf-8").split("\n"), want, older)
            # The line is in the prod [vars] table and nowhere else, and
            # nothing else of the document moved.
            flat_doc = tomllib.loads(flat.decode("utf-8"))
            tenant_doc = tomllib.loads(tenant.decode("utf-8"))
            self.assertEqual(tenant_doc["vars"].pop("RECORD_LAYOUT"), "tenant", older)
            self.assertEqual(tenant_doc, flat_doc, older)
            self.assertEqual(tenant.count(b"RECORD_LAYOUT ="), 1, older)

    def test_any_other_value_fails_and_writes_nothing(self):
        for value in (
            "Tenant", "TENANT", "Flat", "FLAT", " tenant", "tenant ", "tenant\n", " flat",
            "flat\n", " ", "on", "off", "1", "true", "default", "t_0000000000000000",
            "m/x/", "m/x/t_0000000000000000/", "flat,tenant", "tenant,flat", '"tenant"',
            'tenant"\nMAINTENANCE = "restore', "tenant\nRECORD_LAYOUT = \"flat\"", "ténant",
        ):
            for older in (OLDER[0], OLDER[-1]):
                self.refused({**older, SWITCH: value}, REFUSED_VALUE)

    def test_a_shipped_file_that_sets_the_layout_is_refused_whatever_is_asked(self):
        anchor = 'VERIFY_MODE = "body"'
        for line in (
            'RECORD_LAYOUT = "flat"', TENANT_LINE, '  RECORD_LAYOUT = "tenant"',
            "RECORD_LAYOUT=\"tenant\"", 'RECORD_LAYOUT = ""',
        ):
            doctored = add_after(self.shipped, anchor, line)
            for value in (*NOT_ASKED, "tenant"):
                self.refused({SWITCH: value}, REFUSED_SHIPPED, doctored)

    def test_a_layout_the_line_check_does_not_see_is_caught_on_read_back(self):
        anchor = 'VERIFY_MODE = "body"'
        # A quoted key is the same key to TOML and is not matched as a line.
        for line in ('"RECORD_LAYOUT" = "tenant"', '"RECORD_LAYOUT" = "flat"', "'RECORD_LAYOUT' = \"x\""):
            doctored = add_after(self.shipped, anchor, line)
            for value in NOT_ASKED:
                self.refused({SWITCH: value}, REFUSED_READ_BACK, doctored)
            # With "tenant" the key would be there twice: not valid TOML.
            self.refused({SWITCH: "tenant"}, REFUSED_TOML, doctored)

    def test_the_log_names_the_layout_and_no_value(self):
        for value, name in ((None, "flat"), ("flat", "flat"), ("tenant", "tenant")):
            out, _ = self.ok({**OLDER[-1], SWITCH: value})
            self.assertEqual(out.count("record layout"), 1, value)
            self.assertIn(f"{LOG}{name}\n", out, value)
            for secret in (HOST, DBID, PREFIX):
                self.assertNotIn(secret, out, value)

    def test_the_step_hands_the_variable_to_the_script_before_the_deploy(self):
        step = self.step
        self.assertEqual(step.env.get(SWITCH), f"vars.{SWITCH}")
        # Every variable the script reads is handed to it, from `vars`
        # under its own name, and nothing is handed that it does not read.
        read_by_script = set(re.findall(r'os\.environ\.get\("([A-Z0-9_]+)"', step.script))
        self.assertEqual(read_by_script, set(step.env))
        for name, source in step.env.items():
            self.assertEqual(source, f"vars.{name}")
        self.assertIn(SWITCH, read_by_script)
        # A refusal ends the job before any Wrangler command, including
        # the deployment status read before migrations and deployment.
        lines = self.ci.split("\n")
        deploy = lines.index("  deploy:")
        first_wrangler = next(
            i for i, line in enumerate(lines[deploy:], deploy)
            if "./node_modules/.bin/wrangler " in line and not line.lstrip().startswith("#")
        )
        self.assertLessEqual(step.stop, first_wrangler, lines[first_wrangler])
        for later in ("name: Record the active Worker version", "- name: Apply D1 migrations (remote)",
                      "name: Deploy the Worker"):
            hits = [i for i, line in enumerate(lines) if line.strip() == later]
            self.assertEqual(len(hits), 1, later)
            self.assertLess(step.line, hits[0], later)
        # Nothing outside the step chooses a layout.
        outside = [
            line for i, line in enumerate(lines)
            if "RECORD_LAYOUT" in line and not line.strip().startswith("#")
            and not step.line <= i < step.stop
        ]
        self.assertEqual(outside, [])

    def test_the_step_is_the_script_and_nothing_else(self):
        # Step() refuses any other shape; this holds the shape in a test
        # of its own, by name.
        step = self.step
        self.assertEqual(step.keys, STEP_KEYS)
        self.assertEqual(step.shell[:2], [STRICT, CALL])
        self.assertEqual(step.shell[-1], END)
        self.assertEqual("\n".join(step.shell[2:-1]) + "\n", step.script)
        self.assertEqual(step.shell.count(END), 1)
        # Inside the step the layout is named by the env line and by the
        # script, and by no other line.
        named = [line.strip() for line in step.lines if "RECORD_LAYOUT" in line]
        in_script = [line.strip() for line in step.script.split("\n") if "RECORD_LAYOUT" in line]
        self.assertEqual(named, [f"{SWITCH}: ${{{{ vars.{SWITCH} }}}}"] + in_script)

    def test_a_step_of_another_shape_is_not_run(self):
        lines = self.ci.split("\n")
        step = self.step
        call = next(i for i in range(step.line, step.stop) if lines[i].strip() == CALL)
        end = next(i for i in range(call, step.stop) if lines[i].strip() == END)
        run = next(i for i in range(step.line, call) if lines[i].strip() == "run: |")
        pad = lines[call][: indent_of(lines[call])]
        key_pad = lines[run][: indent_of(lines[run])]

        def put(at, *new):
            return "\n".join(lines[:at] + list(new) + lines[at:])

        def drop(at):
            return "\n".join(lines[:at] + lines[at + 1:])

        Step(put(step.stop, ""))  # the file as it stands, one empty line more: accepted
        for name, text in {
            "a shell line before the call": put(call, pad + f"export {SWITCH}=tenant"),
            "a shell line before set": put(call - 1, pad + f"export {SWITCH}=tenant"),
            "a shell line after the script": put(end + 1, pad + "sed -i /RECORD_LAYOUT/d wrangler.deploy.toml"),
            "an echo after the script": put(end + 1, pad + "echo 'RECORD_LAYOUT = \"tenant\"' >> wrangler.deploy.toml"),
            "a command after the script": put(end + 1, pad + "true"),
            "a status that is ignored": "\n".join(lines[:call] + [lines[call] + " || true"] + lines[call + 1:]),
            "another interpreter call": "\n".join(lines[:call] + [lines[call].replace("-I ", "")] + lines[call + 1:]),
            "no strict mode": drop(call - 1),
            "set +e before the call": put(call, pad + "set +e"),
            "a second end line": put(end, pad + END),
            "the script moved right of the call": "\n".join(
                lines[:call] + [pad + "{"] + ["  " + line if line.strip() else line for line in lines[call:end + 1]]
                + [pad + "} || true"] + lines[end + 1:]),
            "continue-on-error": put(run, key_pad + "continue-on-error: true"),
            "another shell": put(run, key_pad + "shell: bash {0}"),
            "a literal in env": put(run, key_pad + f"  {SWITCH}_DEFAULT: tenant"),
            "the variable twice in env": put(run, lines[run - 1]),
            "a key after run": put(end + 1, key_pad + "continue-on-error: true"),
        }.items():
            self.assertNotEqual(text, self.ci, name)
            with self.assertRaises(AssertionError, msg=name):
                Step(text)


class LargeObjectProfileTest(GeneratorCase):
    def test_profile_requires_tenant_layout_and_changes_only_size_limits(self):
        self.assertEqual(self.step.env[LARGE_OBJECT_PROFILE], f"vars.{LARGE_OBJECT_PROFILE}")
        _, baseline = self.ok({SWITCH: "tenant"})
        for profile, put_bytes, extents in (
            ("256-gib", "103809024", "42768"),
            ("1-tib", "134217728", "141072"),
            ("1-tb", "103809024", "70000"),
        ):
            with self.subTest(profile=profile):
                self.refused({LARGE_OBJECT_PROFILE: profile}, REFUSED_WRITER)
                out, written = self.ok({SWITCH: "tenant", LARGE_OBJECT_PROFILE: profile})
                expected = tomllib.loads(baseline.decode("utf-8"))
                expected["vars"].update(MAX_PUT_BYTES=put_bytes, MAX_OBJECT_EXTENTS=extents)
                if profile == "1-tb":
                    expected["vars"].update(SLICE_BYTES="16777216", MAX_OBJECT_BYTES="1000000000000")
                self.assertEqual(tomllib.loads(written.decode("utf-8")), expected)
                self.assertIn(f"large object profile in the generated config: {profile},", out)

    def test_unknown_profile_is_refused(self):
        self.refused(
            {LARGE_OBJECT_PROFILE: "5-tb"},
            "VELMORA_LARGE_OBJECT_PROFILE must be unset, 256-gib, 1-tb or 1-tib",
        )

    def test_profile_refuses_a_conflicting_shipped_extent_limit(self):
        source = add_after(self.shipped, 'MAX_PUT_BYTES = "103809024"', 'MAX_OBJECT_EXTENTS = "20000"')
        self.refused(
            {SWITCH: "tenant", LARGE_OBJECT_PROFILE: "256-gib"},
            "the shipped prod [vars] do not have the large object profile baseline",
            source,
        )


class SegmentWriterTest(GeneratorCase):
    """The record layout against the segment writer: a config that lets
    an object have more extents than one record holds is generated only
    with the tenant layout."""

    ANCHOR = 'VERIFY_MODE = "body"'

    def with_extents(self, value_toml):
        return add_after(self.shipped, self.ANCHOR, f"{WRITER} = {value_toml}")

    def test_the_shipped_file_leaves_the_writer_off(self):
        doc = tomllib.loads(self.shipped)
        self.assertNotIn(WRITER, doc["vars"])

    def bridge_const(self, name):
        """The value of `pub const <name>: u32` in the bridge: a number,
        or the value of the one other constant it is set to."""
        found = []
        for file in sorted(os.listdir(BRIDGE_SRC)):
            if file.endswith(".rs"):
                found += re.findall(
                    rf"^pub const {name}: u32 = ([^;]+);$", read(os.path.join(BRIDGE_SRC, file)), re.M)
        self.assertEqual(len(found), 1, name)
        if re.fullmatch(r"[0-9_]+", found[0]):
            return int(found[0].replace("_", ""))
        other = re.fullmatch(r"(?:[a-z_]+::)*([A-Z_]+)", found[0])
        self.assertIsNotNone(other, f"{name} = {found[0]}")
        return self.bridge_const(other.group(1))

    def test_the_number_is_the_one_of_the_bridge(self):
        self.assertEqual(self.bridge_const("SINGLE_RECORD_EXTENTS"), SINGLE_RECORD_EXTENTS)
        self.assertIn(f"single = {SINGLE_RECORD_EXTENTS}\n", self.step.script)

    def test_absent_is_off_in_the_worker_too(self):
        # The generator takes an absent or empty MAX_OBJECT_EXTENTS as
        # the writer off. That is true only while the value the Worker
        # takes then is no more than one record holds. A build that
        # raises it must make the generator take absent as on.
        config = read(os.path.join(BRIDGE_SRC, "config.rs"))
        arm = re.findall(
            r'match optional_u64\(&get, "MAX_OBJECT_EXTENTS"\)\? \{\n\s*None => ([A-Z_]+),\n', config)
        self.assertEqual(len(arm), 1, "the Worker's read of MAX_OBJECT_EXTENTS has another shape")
        self.assertLessEqual(self.bridge_const(arm[0]), SINGLE_RECORD_EXTENTS, arm[0])
        # Unset and empty are one case there, as they are here: the
        # function gives `None` for everything but a value that is not
        # empty after a trim.
        body = re.findall(r"\nfn optional_u64\([^{]*\{\n(.*?)\n\}\n", config, re.S)
        self.assertEqual(len(body), 1)
        arms = [line.strip() for line in body[0].split("\n")]
        self.assertEqual(arms[0], "match get(name) {")
        self.assertEqual(arms[1], "Some(v) if !v.trim().is_empty() => v")
        self.assertEqual(arms[-2:], ["_ => Ok(None),", "}"])

    def test_the_writer_on_is_refused_with_the_flat_layout(self):
        for value in (
            '"10001"', '"131072"', '" 10001 "', '"99999"', '"100000"', '"18446744073709551615"',
            # Not a plain number: the Worker reads some of these as a
            # number, the generator takes every one as on.
            '"+10001"', '"+1"', '"10k"', '"0x2711"', '"1e5"', '"١٠٠٠١"', '"on"', '"-1"',
            # Not a string at all.
            "10001", "20000", "1", "true", '["10001"]',
        ):
            doctored = self.with_extents(value)
            for older in (OLDER[0], OLDER[-1]):
                for layout in NOT_ASKED:
                    self.refused({**older, SWITCH: layout}, REFUSED_WRITER, doctored)

    def one_line_more(self, flat, tenant, what):
        """`tenant` is `flat` with the layout line after the VERIFY_MODE
        line and no other byte changed."""
        lines = flat.decode("utf-8").split("\n")
        at = [i for i, line in enumerate(lines) if line == self.ANCHOR]
        self.assertEqual(len(at), 1, what)
        want = lines[: at[0] + 1] + [TENANT_LINE] + lines[at[0] + 1:]
        self.assertEqual(tenant.decode("utf-8").split("\n"), want, what)

    def test_the_writer_on_is_generated_with_the_tenant_layout(self):
        for value in ('"10001"', '"131072"', '" 10001 "'):
            doctored = self.with_extents(value)
            out, written = self.ok({SWITCH: "tenant"}, doctored)
            doc = tomllib.loads(written.decode("utf-8"))
            self.assertEqual(doc["vars"]["RECORD_LAYOUT"], "tenant", value)
            self.assertEqual(doc["vars"][WRITER], tomllib.loads(f"v = {value}")["v"], value)
            self.assertEqual(out.splitlines()[-2], LOG + "tenant", value)
            # The bytes: what the step wrote for this file before the
            # rule, and the one line.
            self.one_line_more(without_switches(doctored), written, value)

    def test_the_writer_off_is_generated_with_either_layout(self):
        for value in ('"10000"', '"1"', '"0"', '" 10000 "', '"09999"', '""', '"  "'):
            doctored = self.with_extents(value)
            for older in (OLDER[0], OLDER[-1]):
                # The bytes the step wrote for this file before the
                # rule, worked out here.
                want = with_older(doctored, older)
                self.assertIn(f"\n{WRITER} = {value}\n".encode("utf-8"), want, value)
                for layout in NOT_ASKED:
                    _, written = self.ok({**older, SWITCH: layout}, doctored)
                    self.assertEqual(written, want, f"{value} {layout!r} {older!r}")
            _, written = self.ok({SWITCH: "tenant"}, doctored)
            self.one_line_more(without_switches(doctored), written, value)

    def test_a_writer_line_the_eye_does_not_see_is_still_read(self):
        # A quoted key, and a key set in a later line of the prod [vars]
        # table: the check reads the document, not the lines.
        for line in (f'"{WRITER}" = "10001"', f"'{WRITER}' = \"131072\""):
            doctored = add_after(self.shipped, self.ANCHOR, line)
            self.refused({SWITCH: "flat"}, REFUSED_WRITER, doctored)
            self.ok({SWITCH: "tenant"}, doctored)

    def test_another_environment_does_not_count(self):
        # The writer on in [env.dev] only: the prod table decides.
        lines = self.shipped.split("\n")
        at = [i for i, line in enumerate(lines) if line.startswith("vars = {") and i > prod_end(lines) - 1]
        self.assertEqual(len(at), 1)
        lines[at[0]] = lines[at[0]].replace("vars = { ", f'vars = {{ {WRITER} = "131072", ', 1)
        doctored = "\n".join(lines)
        self.assertEqual(tomllib.loads(doctored)["env"]["dev"]["vars"][WRITER], "131072")
        for layout in (*NOT_ASKED, "tenant"):
            self.ok({SWITCH: layout}, doctored)


class OlderSwitchesTest(GeneratorCase):
    """The switches the step had before: held here so that the record
    layout cannot change them unseen."""

    def test_verify_mode(self):
        _, body = self.ok({"VELMORA_VERIFY_MODE": "body"})
        self.assertEqual(body, without_switches(self.shipped))
        _, light = self.ok({"VELMORA_VERIFY_MODE": "light"})
        self.assertEqual(light, body.replace(b'\nVERIFY_MODE = "body"\n', b'\nVERIFY_MODE = "light"\n'))
        self.assertNotEqual(light, body)
        self.refused({"VELMORA_VERIFY_MODE": "sampled"}, "VELMORA_VERIFY_MODE must be unset, body or light")

    def test_recovery_copy(self):
        _, off = self.ok({"VELMORA_RECOVERY_COPY": "off", "VELMORA_RECOVERY_PREFIX": PREFIX})
        self.assertEqual(off, without_switches(self.shipped))
        _, on = self.ok({"VELMORA_RECOVERY_COPY": "on", "VELMORA_RECOVERY_PREFIX": PREFIX})
        self.assertEqual(
            on,
            off.replace(
                b'\nRECOVERY_COPY = "off"\n',
                f'\nRECOVERY_COPY = "on"\nRECOVERY_PREFIX = "{PREFIX}"\n'.encode("utf-8"),
            ),
        )
        self.assertNotEqual(on, off)
        self.refused({"VELMORA_RECOVERY_COPY": "on"}, "VELMORA_RECOVERY_PREFIX is missing")
        self.refused({"VELMORA_RECOVERY_COPY": "yes"}, "VELMORA_RECOVERY_COPY must be unset, off or on")

    def test_required_values(self):
        self.refused({"VELMORA_S3_HOST": None}, "VELMORA_S3_HOST is missing")
        self.refused({"VELMORA_D1_DATABASE_ID": "not-a-uuid"}, "VELMORA_D1_DATABASE_ID is missing")


class RecoveryCopyParallelFreshTest(GeneratorCase):
    switch = "RECOVERY_COPY_PARALLEL_FRESH"

    def test_the_step_uses_the_production_variable(self):
        self.assertEqual(self.step.env.get(self.switch), f"vars.{self.switch}")

    def test_unset_empty_and_off_preserve_the_shipped_default(self):
        for value in (None, "", "off"):
            with self.subTest(value=value):
                _, written = self.ok({self.switch: value})
                self.assertEqual(written, without_switches(self.shipped))
                self.assertNotIn(self.switch, tomllib.loads(written.decode("utf-8"))["vars"])

    def test_on_adds_only_the_prod_vars_binding(self):
        for copy in ("off", "on"):
            with self.subTest(copy=copy):
                older = {"VELMORA_RECOVERY_COPY": copy, "VELMORA_RECOVERY_PREFIX": PREFIX}
                _, written = self.ok({**older, self.switch: "on"})
                before = tomllib.loads(with_older(self.shipped, older).decode("utf-8"))
                after = tomllib.loads(written.decode("utf-8"))
                self.assertEqual(after["vars"].pop(self.switch, None), "on")
                self.assertEqual(after, before)

    def test_other_values_are_refused_without_writing(self):
        for value in ("ON", "true", " on", "on\n"):
            with self.subTest(value=value):
                self.refused({self.switch: value}, f"{self.switch} must be unset, off or on")

    def test_a_shipped_binding_cannot_enable_the_switch_by_default(self):
        doctored = add_after(self.shipped, 'RECOVERY_COPY = "off"', f'"{self.switch}" = "on"')
        self.refused({}, f"the generated config does not carry the {self.switch} setting that was asked for", doctored)


class ReleaseAtVerifyTest(GeneratorCase):
    switch = "VELMORA_RELEASE_AT_VERIFY"
    shipped_line = 'RELEASE_AT_VERIFY = "off"'

    def test_the_step_uses_the_production_variable(self):
        self.assertEqual(self.step.env.get(self.switch), f"vars.{self.switch}")

    def test_unset_empty_and_off_preserve_the_shipped_default(self):
        self.assertEqual(tomllib.loads(self.shipped)["vars"]["RELEASE_AT_VERIFY"], "off")
        for value in (None, "", "off"):
            with self.subTest(value=value):
                out, written = self.ok({self.switch: value})
                self.assertIn("release-at-verify off", out.splitlines()[0])
                self.assertEqual(written, without_switches(self.shipped))

    def test_on_changes_only_the_prod_vars_line(self):
        out, written = self.ok({self.switch: "on"})
        self.assertIn("release-at-verify on", out.splitlines()[0])
        before = without_switches(self.shipped)
        line = f"\n{self.shipped_line}\n".encode("utf-8")
        self.assertEqual(before.count(line), 1)
        self.assertEqual(tomllib.loads(written.decode("utf-8"))["vars"]["RELEASE_AT_VERIFY"], "on")
        self.assertEqual(written, before.replace(line, b'\nRELEASE_AT_VERIFY = "on"\n'))

    def test_other_values_are_refused_without_writing(self):
        for value in ("ON", "Off", "yes", "1", " on", "off ", "on\n"):
            with self.subTest(value=value):
                self.refused({self.switch: value}, "VELMORA_RELEASE_AT_VERIFY must be unset, off or on")

    def test_a_multiline_value_cannot_masquerade_as_the_shipped_line(self):
        for value in ("off", "on"):
            with self.subTest(value=value):
                alternate = self.shipped.replace(self.shipped_line, f'RELEASE_AT_VERIFY="{value}"', 1)
                doctored = add_after(alternate, "[vars]", f"note = '''\n{self.shipped_line}\n'''")
                self.refused(
                    {self.switch: value},
                    "the shipped RELEASE_AT_VERIFY line is not the prod [vars] assignment",
                    doctored,
                )

    def test_shipped_line_must_appear_once_in_prod_vars(self):
        missing = self.shipped.replace(self.shipped_line + "\n", "", 1)
        for doctored, message in (
            (missing, "expected exactly one prod line"),
            (add_after(self.shipped, self.shipped_line, self.shipped_line), "expected exactly one prod line"),
            (add_after(missing, "[build]", self.shipped_line),
             "the shipped RELEASE_AT_VERIFY line is not the prod [vars] assignment"),
        ):
            for value in (None, "on"):
                with self.subTest(message=message, value=value):
                    self.refused({self.switch: value}, message, doctored)


# The scrub's numeric settings, as the Worker names them.
NUMBERS = (
    "SCRUB_INTERVAL_DAYS",
    "SCRUB_FULL_INTERVAL_DAYS",
    "SCRUB_AGE_SAMPLE_PER_WEEK",
    "SCRUB_REPAIRS_PER_RUN",
)


class ScrubSettingsTest(GeneratorCase):
    """The scrub and its durability fence: seven production variables,
    each one line in the prod [vars] table when set, nothing otherwise."""

    # GitHub variable -> Worker variable.
    names = {
        "VELMORA_SCRUB": "SCRUB",
        "VELMORA_EVICTION": "EVICTION",
        "VELMORA_SCRUB_INTERVAL_DAYS": "SCRUB_INTERVAL_DAYS",
        "VELMORA_SCRUB_FULL_INTERVAL_DAYS": "SCRUB_FULL_INTERVAL_DAYS",
        "VELMORA_SCRUB_AGE_SAMPLE_PER_WEEK": "SCRUB_AGE_SAMPLE_PER_WEEK",
        "VELMORA_SCRUB_REPAIRS_PER_RUN": "SCRUB_REPAIRS_PER_RUN",
        "VELMORA_D1_ROLLBACK_RETIRED": "D1_ROLLBACK_RETIRED",
    }
    log = "scrub and fence settings in the generated config: "
    # The settings of the switch-on (no full read-back on a schedule, the
    # weekly sample), in the order the lines are written.
    on = {
        "VELMORA_SCRUB": "on",
        "VELMORA_SCRUB_INTERVAL_DAYS": "90",
        "VELMORA_SCRUB_FULL_INTERVAL_DAYS": "off",
        "VELMORA_SCRUB_AGE_SAMPLE_PER_WEEK": "16",
        "VELMORA_SCRUB_REPAIRS_PER_RUN": "8",
        "VELMORA_D1_ROLLBACK_RETIRED": "1",
    }

    def settings_of(self, written):
        """The scrub settings of a generated file, and the file without them."""
        config = tomllib.loads(written.decode("utf-8"))
        found = {name: config["vars"].pop(name) for name in self.names.values() if name in config["vars"]}
        return found, config

    def test_the_step_uses_the_production_variables(self):
        for name in self.names:
            self.assertEqual(self.step.env.get(name), f"vars.{name}")

    def test_the_shipped_file_sets_none_of_them(self):
        prod = tomllib.loads(self.shipped)["vars"]
        for name in self.names.values():
            self.assertNotIn(name, prod)

    def test_unset_empty_and_the_defaults_write_the_file_from_before(self):
        defaults = {"VELMORA_SCRUB": "off", "VELMORA_EVICTION": "on"}
        for name in self.names:
            for value in (None, "", defaults.get(name, "")):
                with self.subTest(name=name, value=value):
                    out, written = self.ok({name: value})
                    self.assertEqual(written, without_switches(self.shipped))
                    self.assertIn(self.log + "none (scrub off, eviction on)", out.splitlines())

    def test_the_switch_on_adds_one_line_each_after_release_at_verify(self):
        out, written = self.ok(self.on)
        text = written.decode("utf-8")
        want = "\n".join(
            ['RELEASE_AT_VERIFY = "off"']
            + [f'{self.names[k]} = "{v}"' for k, v in self.on.items()]
        )
        self.assertEqual(text.count(want), 1, text)
        found, rest = self.settings_of(written)
        self.assertEqual(found, {self.names[k]: v for k, v in self.on.items()})
        _, baseline = self.settings_of(without_switches(self.shipped))
        self.assertEqual(rest, baseline, "nothing else changes")
        summary = ", ".join(f"{self.names[k]}={v}" for k, v in self.on.items())
        self.assertIn(self.log + summary, out.splitlines())

    def test_each_step_of_the_fence_generates(self):
        steps = [
            # 1. Pause eviction and repairs (the scrub still off).
            {"VELMORA_EVICTION": "paused", "VELMORA_SCRUB_REPAIRS_PER_RUN": "0"},
            # 3. The change, still paused.
            {**self.on, "VELMORA_EVICTION": "paused", "VELMORA_SCRUB_REPAIRS_PER_RUN": "0"},
            # 4. Eviction on, repairs restored.
            self.on,
            # Turning it off: step 3 with the scrub off.
            {"VELMORA_SCRUB": "off", "VELMORA_EVICTION": "paused", "VELMORA_SCRUB_REPAIRS_PER_RUN": "0",
             "VELMORA_D1_ROLLBACK_RETIRED": "1"},
        ]
        for env in steps:
            with self.subTest(env=env):
                _, written = self.ok(env)
                found, _ = self.settings_of(written)
                expected = {
                    self.names[k]: v for k, v in env.items()
                    if (k, v) not in (("VELMORA_SCRUB", "off"), ("VELMORA_EVICTION", "on"))
                }
                self.assertEqual(found, expected)

    def test_bounds_are_the_workers(self):
        accepted = {
            "VELMORA_SCRUB_INTERVAL_DAYS": ("1", "30", "3650"),
            "VELMORA_SCRUB_FULL_INTERVAL_DAYS": ("1", "90", "3650", "off"),
            "VELMORA_SCRUB_AGE_SAMPLE_PER_WEEK": ("0", "16", "1000"),
            "VELMORA_SCRUB_REPAIRS_PER_RUN": ("0", "8", "10000"),
        }
        for name, values in accepted.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    found, _ = self.settings_of(self.ok({name: value})[1])
                    self.assertEqual(found, {self.names[name]: value})
        refused = {
            "VELMORA_SCRUB_INTERVAL_DAYS": ("0", "3651", "off"),
            "VELMORA_SCRUB_FULL_INTERVAL_DAYS": ("0", "3651", "never", "OFF"),
            "VELMORA_SCRUB_AGE_SAMPLE_PER_WEEK": ("1001", "off"),
            "VELMORA_SCRUB_REPAIRS_PER_RUN": ("10001",),
        }
        malformed = ("-1", "+5", "090", " 90", "90 ", "9e1", "1.5", "90\n", "x")
        for name, values in refused.items():
            for value in values + malformed:
                with self.subTest(name=name, value=value):
                    self.refused({name: value}, f"{name} must be unset, or a whole number from")
        for name, values, message in (
            ("VELMORA_SCRUB", ("ON", "true", " on", "on\n", "1"), "VELMORA_SCRUB must be unset, off or on"),
            ("VELMORA_EVICTION", ("off", "PAUSED", "paused "), "VELMORA_EVICTION must be unset, on or paused"),
            ("VELMORA_D1_ROLLBACK_RETIRED", ("0", "true", "yes", " 1"), "VELMORA_D1_ROLLBACK_RETIRED must be unset or 1"),
        ):
            for value in values:
                with self.subTest(name=name, value=value):
                    self.refused({name: value}, message)

    def test_the_numeric_bounds_are_the_bridges(self):
        # The bounds `ScrubConfig::from_vars` parses each number with
        # (`number_or(get, "NAME", default, (min, max))`, each bound a
        # literal or a `pub const` of config.rs), read from the bridge's
        # config.rs, against what the generator accepts. Every one of the
        # four must be found in that shape: a bound written any other way
        # (an expression, say) fails here rather than going unchecked.
        config = read(os.path.join(BRIDGE_SRC, "config.rs"))
        consts = dict(re.findall(r"^pub const ([A-Z_]+): u32 = ([0-9_]+);$", config, re.M))

        def number(word):
            word = consts.get(word, word)
            if not re.fullmatch(r"[0-9][0-9_]*", word):
                self.fail(f"a number_or bound in config.rs is not a literal or a pub const: {word!r}")
            return int(word.replace("_", ""))

        bounds = {}
        for name in NUMBERS:
            m = re.search(
                rf'number_or\(\s*get,\s*"{name}",\s*[^,]+,\s*\(\s*([A-Z_0-9]+),\s*([A-Z_0-9]+)\s*\)',
                config)
            self.assertIsNotNone(
                m, f"config.rs parses {name} with number_or(get, \"{name}\", default, (min, max)) "
                   "with literal or pub const bounds")
            bounds[name] = tuple(map(number, m.groups()))
        self.assertEqual(sorted(bounds), sorted(NUMBERS))
        for name, (low, high) in bounds.items():
            with self.subTest(name=name):
                var = "VELMORA_" + name
                for ok in (low, high):
                    found, _ = self.settings_of(self.ok({var: str(ok)})[1])
                    self.assertEqual(found, {name: str(ok)})
                if low > 0:
                    self.refused({var: str(low - 1)}, f"{var} must be unset, or a whole number from")
                self.refused({var: str(high + 1)}, f"{var} must be unset, or a whole number from")

    def test_off_is_refused_for_every_number_but_the_full_cadence(self):
        # Only the full read-back has an `off`; the Worker refuses it for
        # every other number (number_or parses digits only).
        for name in NUMBERS:
            if name == "SCRUB_FULL_INTERVAL_DAYS":
                continue
            with self.subTest(name=name):
                var = "VELMORA_" + name
                self.refused({var: "off"}, f"{var} must be unset, or a whole number from")

    def test_off_is_accepted_only_where_the_bridge_parses_it(self):
        # The generator writes SCRUB_FULL_INTERVAL_DAYS = "off"; a Worker
        # whose ScrubConfig::from_vars does not map it to no full cadence
        # refuses its whole configuration. So the bridge of this tree must
        # parse it, or this generator must not ship.
        found, _ = self.settings_of(self.ok({"VELMORA_SCRUB_FULL_INTERVAL_DAYS": "off"})[1])
        self.assertEqual(found, {"SCRUB_FULL_INTERVAL_DAYS": "off"})
        config = read(os.path.join(BRIDGE_SRC, "config.rs"))
        self.assertRegex(
            config,
            r'(?s)get\("SCRUB_FULL_INTERVAL_DAYS"\)[^;]*?Some\("off"\)\s*=>\s*None',
            "config.rs does not parse SCRUB_FULL_INTERVAL_DAYS=off: merge the bridge change first",
        )

    def test_scrub_on_needs_postgres_and_the_d1_rollback_retired(self):
        no_retired = {**self.on, "VELMORA_D1_ROLLBACK_RETIRED": None}
        self.refused(no_retired, "VELMORA_SCRUB is on and VELMORA_D1_ROLLBACK_RETIRED is not 1")
        self.ok({"VELMORA_D1_ROLLBACK_RETIRED": "1"})
        for backend, allowed in (("d1", False), ("d1-frozen", False), ("pg-frozen", True)):
            with self.subTest(backend=backend):
                doctored = self.shipped.replace('\nCATALOG_BACKEND = "pg"\n', f'\nCATALOG_BACKEND = "{backend}"\n', 1)
                self.assertNotEqual(doctored, self.shipped)
                if allowed:
                    self.ok(self.on, doctored)
                else:
                    self.refused(self.on, "the production CATALOG_BACKEND is not pg or pg-frozen", doctored)

    def test_a_shipped_setting_is_refused_whatever_is_asked(self):
        for line in ('SCRUB = "on"', '"EVICTION" = "paused"', "  SCRUB_REPAIRS_PER_RUN = '8'",
                     'D1_ROLLBACK_RETIRED = "1"'):
            doctored = add_after(self.shipped, 'RELEASE_AT_VERIFY = "off"', line)
            for env in ({}, self.on):
                with self.subTest(line=line, env=env):
                    self.refused(env, "the prod section of the shipped file sets a scrub or fence setting", doctored)


class TenantQuotaConfigTest(GeneratorCase):
    switch = "VELMORA_TENANT_QUOTAS"

    def test_explicit_and_unset_values(self):
        env = {"VELMORA_MGMT_ENTRY": "on"}
        for value in (None, "off", "on", "from:1764892800000", "from:9007199254740991"):
            with self.subTest(value=value):
                _, written = self.ok({**env, self.switch: value})
                self.assertEqual(tomllib.loads(written.decode())["vars"].get("TENANT_QUOTAS"), value)
        invalid_values = (
            "true",
            "from:1764892800",
            "from:01764892800000",
            "from:9007199254740992",
            'from:1764892800000"',
        )
        for invalid in invalid_values:
            with self.subTest(invalid=invalid):
                self.refused(
                    {self.switch: invalid},
                    "VELMORA_TENANT_QUOTAS must be unset, off, on or from:<Unix milliseconds>",
                )

    def test_enabled_quotas_require_writable_postgres_and_management(self):
        msg = "tenant quotas require writable PostgreSQL, management entry and a valid storage limit"
        self.refused({self.switch: "on"}, msg)
        self.refused({self.switch: "from:1764892800000"}, msg)
        d1 = self.shipped.replace('CATALOG_BACKEND = "pg"', 'CATALOG_BACKEND = "d1"', 1)
        self.refused({"VELMORA_MGMT_ENTRY": "on", self.switch: "on"}, "production CATALOG_BACKEND is not pg", d1)
        missing_limit = self.shipped.replace('TENANT_STORAGE_LIMIT_BYTES = "1099511627776"', '# allocation omitted', 1)
        self.refused({"VELMORA_MGMT_ENTRY": "on", self.switch: "on"}, msg, missing_limit)


class ManagementEntryTest(GeneratorCase):
    switch = "VELMORA_MGMT_ENTRY"
    log = "management entry in the generated config: "

    def test_the_step_uses_the_production_variable(self):
        self.assertEqual(self.step.env.get(self.switch), "vars.VELMORA_MGMT_ENTRY")

    def test_unset_or_empty_preserves_the_baseline_bytes(self):
        for env in ({}, {self.switch: ""}):
            with self.subTest(env=env):
                out, written = self.ok(env)
                self.assertEqual(written, without_switches(self.shipped))
                self.assertIn(self.log + "off (unset)", out.splitlines())

    def test_on_adds_only_the_prod_vars_binding(self):
        out, written = self.ok({self.switch: "on"})
        config = tomllib.loads(written.decode("utf-8"))
        self.assertEqual(config["vars"].get("MGMT_ENTRY"), "on")
        self.assertEqual(written.replace(b'\nMGMT_ENTRY = "on"\n', b"\n", 1), without_switches(self.shipped))
        self.assertIn(self.log + "on", out.splitlines())

    def test_explicit_off_writes_off(self):
        out, written = self.ok({self.switch: "off"})
        config = tomllib.loads(written.decode("utf-8"))
        self.assertEqual(config["vars"].get("MGMT_ENTRY"), "off")
        self.assertEqual(written.replace(b'\nMGMT_ENTRY = "off"\n', b"\n", 1), without_switches(self.shipped))
        self.assertIn(self.log + "off", out.splitlines())

    def test_invalid_values_are_refused_without_echoing_them(self):
        for value in ("invalid-management-setting", "ON", " on", "off ", "\n"):
            with self.subTest(value=value):
                err = self.refused({self.switch: value}, "VELMORA_MGMT_ENTRY must be unset, on or off")
                self.assertNotIn("invalid-management-setting", err)

    def test_on_requires_pg_in_the_generated_prod_vars(self):
        for backend in (None, "d1", "d1-frozen", "pg-frozen"):
            with self.subTest(backend=backend):
                assignment = "\n" if backend is None else f'\nCATALOG_BACKEND = "{backend}"\n'
                doctored = self.shipped.replace('\nCATALOG_BACKEND = "pg"\n', assignment, 1)
                self.assertNotEqual(doctored, self.shipped)
                # An environment value alone must not satisfy the guard.
                self.refused({self.switch: "on", "CATALOG_BACKEND": "pg"},
                             "VELMORA_MGMT_ENTRY is on and the production CATALOG_BACKEND is not pg", doctored)
                self.ok({self.switch: "off"}, doctored)

    def test_a_shipped_binding_cannot_enable_the_switch_by_default(self):
        doctored = add_after(self.shipped, 'RELEASE_AT_VERIFY = "off"', '"MGMT_ENTRY" = "on"')
        self.refused({}, "the prod section of the shipped file sets MGMT_ENTRY", doctored)

    def test_generated_switch_matches_the_worker_parser(self):
        gate = read(os.path.join(BRIDGE_SRC, "mgmt", "gate.rs"))
        switch = re.search(r'^pub const SWITCH: &str = "([A-Z_]+)";', gate, re.M)
        self.assertIsNotNone(switch, "could not read SWITCH from mgmt/gate.rs")
        parser = re.search(
            r'pub fn from_parts\([^{}]*\)\s*->\s*Result<MgmtConfig, [^>]+>\s*\{\s*'
            r'match switch\.as_deref\(\)\.map\(str::trim\)\s*\{\s*'
            r'None\s*\|\s*Some\("([a-z]+)"\)\s*=>\s*Ok\(MgmtConfig::Off\),\s*'
            r'Some\("([a-z]+)"\)\s*=>\s*TokenHashes::from_vars\(secret\)\.map\(MgmtConfig::On\),\s*'
            r'Some\(_\)\s*=>\s*Err\(SWITCH\),\s*\}',
            gate,
        )
        self.assertIsNotNone(parser, "could not read the switch states from MgmtConfig::from_parts in mgmt/gate.rs")
        key = switch.group(1)
        worker_states = {None: "Off", parser.group(1): "Off", parser.group(2): "On"}
        for value, state in ((None, "Off"), ("off", "Off"), ("on", "On")):
            with self.subTest(value=value):
                _, written = self.ok({self.switch: value})
                generated_value = tomllib.loads(written.decode("utf-8"))["vars"].get(key)
                self.assertEqual(generated_value, value, f"generator disagrees with Worker SWITCH {key!r}")
                self.assertEqual(worker_states.get(generated_value), state,
                                 f"Worker does not map {key}={generated_value!r} to {state}")


class ConsoleDownloadTest(GeneratorCase):
    switch = "VELMORA_MGMT_OBJECTS_PRESIGN"
    binding = "MGMT_OBJECTS_PRESIGN"
    log = "console downloads in the generated config: "
    prerequisites = {
        "VELMORA_MGMT_ENTRY": "on",
        "VELMORA_S3_HOSTS": "s3.customer.example=customer",
    }

    def test_only_true_changes_the_generated_config(self):
        self.assertEqual(self.step.env.get(self.switch), f"vars.{self.switch}")
        _, baseline = self.ok(self.prerequisites)
        for value in ("", "false"):
            out, written = self.ok({**self.prerequisites, self.switch: value})
            self.assertEqual(written, baseline)
            self.assertIn(self.log + "off", out.splitlines())
        out, written = self.ok({**self.prerequisites, self.switch: "true"})
        self.assertEqual(tomllib.loads(written.decode())["vars"][self.binding], "true")
        self.assertEqual(written.replace(b'\nMGMT_OBJECTS_PRESIGN = "true"\n', b"\n", 1), baseline)
        self.assertIn(self.log + "on", out.splitlines())

    def test_opt_in_requires_management_and_a_customer_endpoint(self):
        for hosts, mgmt in (("", "on"), ("s3.legacy.example=legacy", "on"),
                            ("s3.customer.workers.dev=customer", "on"),
                            ("s3.customer.example=customer", "off")):
            with self.subTest(hosts=hosts, mgmt=mgmt):
                self.refused({
                    "VELMORA_MGMT_ENTRY": mgmt,
                    "VELMORA_S3_HOSTS": hosts,
                    self.switch: "true",
                }, f"{self.switch} requires MGMT_ENTRY on and a customer S3 host")

    def test_invalid_or_shipped_binding_is_refused(self):
        self.refused({self.switch: "TRUE"}, f"{self.switch} must be unset, false or true")
        doctored = add_after(self.shipped, 'RELEASE_AT_VERIFY = "off"', f'{self.binding} = "true"')
        self.refused({}, f"the prod section of the shipped file sets {self.binding}", doctored)


class HyperdriveTest(GeneratorCase):
    def with_catalog_backend(self, value=None):
        # Use explicit fixtures even when the shipped config selects a backend.
        before, header, after = self.shipped.partition("\n[vars]\n")
        prod_vars, separator, rest = after.partition("\n[")
        prod_vars = re.sub(r"(?m)^CATALOG_BACKEND[ \t]*=.*(?:\n|$)", "", prod_vars)
        assignment = "" if value is None else f"CATALOG_BACKEND = {value}\n"
        return before + header + assignment + prod_vars + separator + rest

    def test_correct_production_bindings_without_backend_switch(self):
        _, written = self.ok({"CATALOG_BACKEND": "pg"}, self.with_catalog_backend())
        config = tomllib.loads(written.decode())
        self.assertEqual(config["hyperdrive"], [
            {"binding": "CATALOG_PG_W", "id": HD_WRITE},
            {"binding": "CATALOG_PG_R", "id": HD_READ},
        ])
        self.assertNotIn("CATALOG_BACKEND", config["vars"])
        self.assertNotIn("hyperdrive", config["env"]["dev"])
        self.assertEqual(config["d1_databases"][0]["binding"], "CATALOG")

    def test_requires_both_valid_ids_without_echoing_bad_input(self):
        invalid = 'not-an-id\"\nCATALOG_BACKEND = \"pg'
        for name in ("VELMORA_HYPERDRIVE_WRITE_ID", "VELMORA_HYPERDRIVE_READ_ID"):
            for value in (None, "", invalid):
                with self.subTest(name=name, value=value):
                    self.refused({name: value}, name)
                    code, out, err, written = self.step.run(self.shipped, {name: value})
                    self.assertNotIn("not-an-id", out + err)
        self.refused({"VELMORA_HYPERDRIVE_READ_ID": HD_WRITE}, "must be different")

    def test_refuses_missing_or_miswired_bindings(self):
        for changed, error in (
            (self.shipped.replace('id = "<write Hyperdrive config ID>"', '', 1),
             "expected exactly one prod line"),
            (self.shipped.replace('binding = "CATALOG_PG_W"', 'binding = "OTHER"', 1),
             "production writer and reader Hyperdrive bindings"),
        ):
            self.refused({}, error, changed)

    def test_preserves_explicit_catalog_backend_modes(self):
        for mode in ("d1", "d1-frozen", "pg", "pg-frozen"):
            with self.subTest(mode=mode):
                _, written = self.ok({}, self.with_catalog_backend(f'"{mode}"'))
                self.assertEqual(tomllib.loads(written.decode())["vars"]["CATALOG_BACKEND"], mode)

    def test_refuses_invalid_catalog_backend_modes(self):
        for value in ('"postgres"', '""', '"PG"', '" pg"', '"pg-frozen "', 'true', '1'):
            with self.subTest(value=value):
                self.refused({}, "invalid CATALOG_BACKEND", self.with_catalog_backend(value))


@unittest.skipUnless(
    os.environ.get("DEPLOY_CONFIG_BASELINE"),
    "set DEPLOY_CONFIG_BASELINE to the ci.yml of the commit to compare with",
)
class BaselineTest(GeneratorCase):
    """Beside the generator of another ci.yml (the one in production, for
    a change of the generator): with the layout not asked for, the same
    bytes for every setting of the older switches, and the same first
    log line apart from the release-at-verify summary suffix."""

    def test_same_bytes_as_the_baseline_when_the_layout_is_not_asked_for(self):
        baseline = Step(read(os.environ["DEPLOY_CONFIG_BASELINE"]))
        self.assertNotEqual(baseline.script, self.step.script, "the baseline is this very generator")
        compared = 0
        suffix = ", release-at-verify off"
        for older in OLDER:
            code, out, err, want = baseline.run(self.shipped, older)
            self.assertEqual(code, 0, f"{older!r}: {err}")
            baseline_summary = out.splitlines()[0].removesuffix(suffix)
            for value in NOT_ASKED:
                got_out, got = self.ok({**older, SWITCH: value})
                expected = want
                # A baseline predating the Hyperdrive bindings preserves
                # the placeholders verbatim. Account only for the new fills.
                for old, new in HD_FILLS.items():
                    expected = expected.replace(("\n" + old + "\n").encode(),
                                                ("\n" + new + "\n").encode(), 1)
                self.assertEqual(got, expected, f"{older!r} {value!r}")
                summary = got_out.splitlines()[0].removesuffix(suffix)
                self.assertEqual(summary, baseline_summary, f"{older!r} {value!r}")
                compared += 1
        self.assertEqual(compared, len(OLDER) * len(NOT_ASKED))
        for bad in (
            {"VELMORA_VERIFY_MODE": "sampled"},
            {"VELMORA_RECOVERY_COPY": "on"},
            {"VELMORA_S3_HOST": "Not A Host"},
        ):
            code, _, err, written = baseline.run(self.shipped, bad)
            self.assertNotEqual(code, 0, bad)
            self.assertIsNone(written, bad)
            self.refused(bad, err.strip())


if __name__ == "__main__":
    unittest.main(verbosity=2)
