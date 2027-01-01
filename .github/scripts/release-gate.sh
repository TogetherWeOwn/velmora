#!/usr/bin/env bash
# Stops a production release unless its commit is the head of main and the required `Check` passed on that commit.
# Needs GH_TOKEN with `checks: read` and `contents: read`. Anything it cannot read stops the release too.
set -euo pipefail
api="repos/$GITHUB_REPOSITORY/commits"
# 15368 is GitHub Actions, so no other app can report this check.
checks=$(gh api "$api/$GITHUB_SHA/check-runs?check_name=Check&app_id=15368&filter=latest" |
  jq -er '[.check_runs[] | .conclusion // .status] | unique | join(", ")')
if [[ $checks != success ]]; then
  echo "::error::Check on $GITHUB_SHA is ${checks:-missing}, not success. Start a new run once it passes."
  exit 1
fi
# Read main last: it can move on while the Check is read.
head=$(gh api "$api/main" | jq -er .sha)
if [[ $head != "$GITHUB_SHA" ]]; then
  echo "::error::main is at $head, not at $GITHUB_SHA. Start a new run from main."
  exit 1
fi
echo "$GITHUB_SHA is the head of main and its Check passed."
