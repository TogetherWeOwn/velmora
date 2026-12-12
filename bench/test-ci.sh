#!/usr/bin/env bash
set -euo pipefail

python3 -I -m unittest discover -s bench -p 'test_*.py'

python3 -m venv "${RUNNER_TEMP:?}/opening-day-tests"
test_python="$RUNNER_TEMP/opening-day-tests/bin/python"
"$test_python" -I -m pip install --disable-pip-version-check --only-binary=:all: boto3==1.44.14
"$test_python" -I -m unittest discover -s bench/opening-day -p 'test_*.py'
"$test_python" -I -m unittest discover -s bench/replay -p 'test_*.py'
