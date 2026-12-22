#!/usr/bin/env bash
# Writes format-2 records across the segment split with the bridge's writer
# (recovery_segment_boundary.rs), checks pg_inventory.py against them, then
# disables each detection in a scratch copy and requires the tests to fail:
# every test run, and only by failed assertions. A crash proves nothing.
set -euo pipefail

ops=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$ops/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/segment-boundary.XXXXXX")
trap 'rm -rf "$work"' EXIT
export VELMORA_BOUNDARY_RECORDS="$work/records"
mkdir "$VELMORA_BOUNDARY_RECORDS"

# The writer runs on the testkit's SQLite catalogue, as fixture_env in
# test_pg_inventory.py: its PostgreSQL selector needs testkit-pg.
(cd "$root" && env -u VELMORA_TEST_PG_URL cargo test -q -p velmora-bridge \
  --test recovery_segment_boundary -- --ignored --exact boundary_records --nocapture)
ls -l "$VELMORA_BOUNDARY_RECORDS"

run() {
  python3 -I -m unittest discover -s "$1" -p test_pg_inventory_boundary.py 2>&1
}
intact=$(run "$ops") || { echo "$intact"; exit 1; }
tail -n 3 <<<"$intact"
grep -qx OK <<<"$intact" || { echo "the intact records skipped a test"; exit 1; }
ran=$(sed -n 's/^Ran \([0-9]*\) tests* in .*/\1/p' <<<"$intact")

# Each line: a detection, then the Python statement that makes it and what
# replaces it.
mutations=(
  'missing|failed["missing"] += 1|pass'
  'digest|("digest", segment["sha256"] == entry["sha256"])|("digest", True)'
  'index|("index", segment["index"] == index)|("index", True)'
  'count|("count", len(segment["extents"]) == entry["count"])|("count", True)'
  'run|("run", run)|("run", True)'
  'size|("size", offset - entry["plain_offset"] == entry["plain_size"])|("size", True)'
  'stale piece|diff = [f for f in want if want[f] != record["summary"][f]]|diff = []'
  'listing count|require(len(rows[kind]) == n,|require(True,'
)
failed=0
for m in "${mutations[@]}"; do
  IFS='|' read -r name from to <<<"$m"
  scratch="$work/mutant"
  rm -rf "$scratch"
  cp -r "$ops" "$scratch"
  python3 -I - "$scratch/pg_inventory.py" "$from" "$to" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, f"not exactly one {old!r}"
open(path, "w").write(text.replace(old, new))
EOF
  out=$(run "$scratch" || true)
  if ! grep -q "^Ran $ran tests* in " <<<"$out" || grep -qE '^ERROR:|^FAILED \(.*errors=' <<<"$out"; then
    echo "mutant '$name': the tests crashed or did not all run"
    failed=1
  elif ! grep -qE '^FAILED \(failures=[0-9]+\)$' <<<"$out"; then
    echo "mutant '$name': tests still pass"
    failed=1
  else
    undetected=$(grep -c "'confirmed' != '" <<<"$out" || true)
    echo "mutant '$name': $(grep -E '^FAILED' <<<"$out"); faults reported as confirmed: $undetected"
  fi
done
exit "$failed"
