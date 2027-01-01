#!/usr/bin/env python3
"""Runs the tests that `unittest discover` finds in a directory, one process per CPU.

usage: python3 -I run_tests.py <directory>
"""
import io
import multiprocessing
import os
import sys
import unittest
from concurrent.futures import ProcessPoolExecutor, as_completed
from unittest import util


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.ran: list[str] = []
        self.seen: set[int] = set()

    def startTest(self, test):
        super().startTest(test)
        self.ran.append(test.id())
        self.seen.add(id(test))


def cases(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from cases(test)
        else:
            yield test


def units(tests):
    """The tests in groups that can run apart: shared fixtures keep a group whole."""
    groups = {}
    for number, test in enumerate(tests):
        cls, module = type(test), sys.modules.get(type(test).__module__)
        if hasattr(module, "setUpModule") or hasattr(module, "tearDownModule"):
            key = module.__name__
        elif any(name in base.__dict__ for base in cls.__mro__ if base is not unittest.TestCase
                 for name in ("setUpClass", "tearDownClass")):
            key = cls
        else:
            key = number
        groups.setdefault(key, []).append(test)
    return list(groups.values())


def run(number: int):
    unit = UNITS[number]
    out = io.StringIO()
    result = unittest.TextTestRunner(out, resultclass=Result).run(unittest.TestSuite(unit))
    if not isinstance(result, Result):
        raise TypeError(f"expected Result, got {type(result).__name__}")
    skipped_fixtures = {test.id() for test, _ in result.skipped}
    ran: list[str] = list(result.ran)
    fixture_skipped: list[str] = []
    for test in unit:
        if isinstance(test, unittest.TestCase) and id(test) not in result.seen and (
            f"setUpModule ({test.__class__.__module__})" in skipped_fixtures
            or f"setUpClass ({util.strclass(test.__class__)})" in skipped_fixtures
        ):
            fixture_skipped.append(test.id())
    return ran, fixture_skipped, len(result.skipped), result.wasSuccessful(), out.getvalue()


def main(directory):
    global UNITS
    tests = list(cases(unittest.defaultTestLoader.discover(directory, "test_*.py")))
    UNITS = units(tests)
    ran: list[str] = []
    fixture_skipped: list[str] = []
    skipped, failed = 0, 0
    # `fork` hands each process the tests found above.
    with ProcessPoolExecutor(os.cpu_count(), multiprocessing.get_context("fork")) as pool:
        for done in as_completed([pool.submit(run, number) for number in range(len(UNITS))]):
            names, skipped_names, skips, passed, output = done.result()
            ran += names
            fixture_skipped += skipped_names
            skipped += skips
            if not passed:
                failed += 1
                print(output, file=sys.stderr)
    missed = sorted(test.id() for test in tests) != sorted(ran + fixture_skipped)
    print(f"{directory}: ran {len(ran)} of {len(tests)} tests, {skipped} skipped, {failed} groups failed")
    return 1 if failed or missed or not tests else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
