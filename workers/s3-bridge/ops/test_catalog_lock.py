"""Competing catalogue transfers with a local Wrangler stand-in."""

import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest
import uuid


OPS = Path(__file__).resolve().parent
WRANGLER = r"""#!/usr/bin/env bash
if [[ $1 == --version ]]; then
    jq -r '.packages["node_modules/wrangler"].version' package-lock.json
    exit
fi
echo "$1 $2" >> "$CALLS"
if [[ "$1 $2" == 'd1 info' ]]; then
    [[ -z $FAIL_INFO ]] || exit 1
    printf '{"uuid":"%s","name":"fixture"}\n' "$VELMORA_IMPORT_DATABASE_ID"
    exit
fi
if [[ -n $GATE ]]; then
    echo ready >&"$GATE"
    read -rt 15 -u "$GATE" || exit 2
fi
echo "fixture transfer failed" >&2
exit 1
"""


class CatalogueLock(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        shutil.copytree(OPS, self.root / "ops")
        common = self.root / "ops/catalog-common.sh"
        common.write_text(common.read_text().replace("/var/tmp", str(self.root)))
        shutil.copyfile(OPS.parent / "package-lock.json", self.root / "package-lock.json")
        stub = self.root / "node_modules/.bin/wrangler"
        stub.parent.mkdir(parents=True)
        stub.write_text(WRANGLER)
        stub.chmod(0o700)
        self.calls = self.root / "calls"
        self.env = dict(PATH=os.defpath, CALLS=str(self.calls), CLOUDFLARE_ACCOUNT_ID="0" * 32,
                        VELMORA_D1="source-binding", VELMORA_IMPORT_DATABASE_ID=str(uuid.uuid4()))

    def command(self, action):
        args = ["target-binding", "123"] if action == "import" else []
        return [self.root / "ops" / f"catalog-{action}.sh", *args]

    def test_transfers_exclude_each_other_until_exit(self):
        for holder in ("export", "import"):
            with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as other:
                env = dict(self.env, TMPDIR=first, HOME=first)

                def attempt(action, tmp=other, **overrides):
                    self.calls.write_text("")
                    result = subprocess.run(self.command(action), capture_output=True, text=True, timeout=10,
                                            env={**env, "TMPDIR": tmp, "HOME": tmp, **overrides})
                    self.assertNotEqual(result.returncode, 0)
                    return result

                parent, child = socket.socketpair()
                parent.settimeout(10)
                with parent, child, subprocess.Popen(
                    self.command(holder), env=dict(env, GATE=str(child.fileno())),
                    pass_fds=(child.fileno(),), stderr=subprocess.PIPE, text=True,
                ) as running:
                    try:
                        self.assertEqual(parent.recv(32), b"ready\n")
                        for action, tmp in ((holder, first), ("export", other), ("import", other)):
                            with self.subTest(holder=holder, contender=action, same_tmp=tmp == first):
                                result = attempt(action, tmp)
                                self.assertIn("is running", result.stderr)
                                self.assertEqual(self.calls.read_text().splitlines(),
                                                 [] if holder == action == "export" else ["d1 info"])
                        with self.subTest(unresolved_during=holder):
                            result = attempt("export", VELMORA_D1="unknown", FAIL_INFO="yes")
                            self.assertIn("is running", result.stderr)
                            self.assertEqual(self.calls.read_text().splitlines(), ["d1 info"])
                        attempt("export", VELMORA_D1="other", VELMORA_IMPORT_DATABASE_ID=str(uuid.uuid4()))
                        self.assertIn("r2 object", self.calls.read_text())
                    finally:
                        parent.sendall(b"go\n")
                        _, stderr = running.communicate(timeout=10)
                self.assertNotEqual(running.returncode, 0)
                attempt(holder)
                self.assertIn("r2 object" if holder == "export" else "d1 execute", self.calls.read_text())
            with self.subTest(logs=holder):
                prefix = "catalogue transfer logs kept in "
                self.assertIn(prefix, stderr)
                logs = Path(stderr.split(prefix)[1].splitlines()[0])
                self.assertTrue(any("fixture transfer failed" in log.read_text() for log in logs.glob("*.log")))
