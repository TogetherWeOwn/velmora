#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GIT_INDEX_FILE="$tmp/index"
export BASE_SHA
BASE_SHA=$(git rev-parse HEAD)
git read-tree HEAD
last=$(git ls-tree --name-only HEAD:workers/s3-bridge/pg | grep '^[0-9]\{4\}_.*\.sql$' | tail -1)
printf -v next '%04d' "$((10#${last:0:4} + 1))"
check=(python3 -I scripts/check-pg-migrations.py --staged)
"${check[@]}"
stage_sql() {
  git update-index --add --cacheinfo 100644 "$(printf '%s\n' "$2" | git hash-object -w --stdin)" "workers/s3-bridge/$1/${next}_trial.sql"
}
reject() {
  if "${check[@]}" >"$tmp/output" 2>&1; then
    echo "Expected rejection of $1" >&2
    exit 1
  fi
  grep -iF "$1" "$tmp/output" || { cat "$tmp/output"; exit 1; }
}
stage_sql pg 'DROP TABLE scrub_copies;'
reject 'DROP'
stage_sql pg 'DO $$ BEGIN DROP TABLE scrub_copies; END $$;'
reject 'unsupported statement'
stage_sql pg 'ALTER TABLE scrub_copies ALTER COLUMN stat_at TYPE text;'
reject 'ALTER COLUMN TYPE'
index='CREATE INDEX IF NOT EXISTS trial_index ON scrub_copies(stat_at);'
stage_sql migrations-local "$index"
stage_sql pg "$index"
reject 'use a concurrent index'
stage_sql pg $'-- velmora: no-transaction\nCREATE INDEX CONCURRENTLY IF NOT EXISTS trial_index ON scrub_copies(stat_at);'
"${check[@]}"
stage_sql pg 'CREATE TABLE trial_table (id bigint PRIMARY KEY);'
stage_sql migrations-local 'CREATE TABLE trial_table (id INTEGER PRIMARY KEY);'
"${check[@]}"
