#!/usr/bin/env bash
# Runs the checks a change needs instead of everything, so agents get an answer in seconds.
# Usage: scripts/check-changed.sh [base-ref]   (default: merge-base with origin/main)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

base=${1:-$(git merge-base HEAD "origin/main" 2>/dev/null || git rev-parse --verify -q HEAD~1 || git hash-object -t tree /dev/null)}
changed=$({ git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)

if [ -z "$changed" ]; then
  echo "check-changed: nothing changed against $base"
  exit 0
fi
# A change that touches only docs cannot break the build, so it skips the tools.
if ! printf '%s\n' "$changed" | grep -qvE '\.(md|mdx|txt)$|^docs/|^LICENSE'; then
  echo "check-changed: docs only, nothing to run"
  exit 0
fi

make fmt-check lint typecheck
# Cargo's own cache decides what to rebuild, so the tests run for the whole workspace.
make test
