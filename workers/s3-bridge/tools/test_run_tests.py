#!/usr/bin/env python3
"""run_tests.py runs each test once, keeps class fixtures whole and reports a failure."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).with_name("run_tests.py")
SOURCE = """
import unittest
from pathlib import Path

LOG = Path(__file__).with_name("log")

def note(line):
    with LOG.open("a") as log:
        log.write(line + "\\n")

class Shared(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        note("set up")

    def test_a(self):
        note("a")

    def test_b(self):
        note("b")

class Alone(unittest.TestCase):
    def test_c(self):
        note("c")

    def test_d(self):
        note("d")
        {last}
"""


class RunTests(unittest.TestCase):
    def run_on(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                Path(tmp, name).write_text(text)
            done = subprocess.run([sys.executable, "-I", str(RUNNER), tmp], capture_output=True, text=True, timeout=60)
            log = Path(tmp, "log")
            return done, sorted(log.read_text().split("\n")[:-1]) if log.exists() else []

    def test_each_test_runs_once_and_a_class_fixture_once(self):
        done, log = self.run_on({"test_x.py": SOURCE.format(last="pass")})
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(log, ["a", "b", "c", "d", "set up"])
        self.assertIn("ran 4 of 4 tests, 0 skipped, 0 groups failed", done.stdout)

    def test_a_failure_is_reported(self):
        done, log = self.run_on({"test_x.py": SOURCE.format(last="self.fail('broken')")})
        self.assertEqual(done.returncode, 1)
        self.assertEqual(log, ["a", "b", "c", "d", "set up"])
        self.assertIn("broken", done.stderr)

    def test_a_file_that_does_not_load_and_an_empty_directory_fail(self):
        self.assertEqual(self.run_on({"test_x.py": "import no_such_module"})[0].returncode, 1)
        self.assertEqual(self.run_on({})[0].returncode, 1)

    def test_setup_class_and_module_skips_pass(self):
        done, _ = self.run_on({
            "test_class.py": (
                "import unittest\n"
                "class Skipped(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls): raise unittest.SkipTest('needs fixture')\n"
                "    def test_a(self): self.fail('must not run')\n"
                "    def test_b(self): self.fail('must not run')\n"
                "class Kept(unittest.TestCase):\n"
                "    def test_c(self): self.assertEqual(1, 1)\n"
            ),
            "test_mod.py": (
                "import unittest\n"
                "def setUpModule(): raise unittest.SkipTest('needs module fixture')\n"
                "class Skipped(unittest.TestCase):\n"
                "    def test_a(self): self.fail('must not run')\n"
            ),
        })
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ran 4 of 4 tests, 2 skipped, 0 groups failed", done.stdout)


if __name__ == "__main__":
    unittest.main()
