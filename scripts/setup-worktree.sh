#!/usr/bin/env bash
# Sets up a fresh worktree of Velmora.
# T3 runs setup in the background, so agents can start before it ends.
# `setup-running` holds this PID until setup ends with `setup-done` or
# `setup-failed`, so agents wait instead of racing it with their own install.
set -euo pipefail

worktree=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
marker_dir="$worktree/.t3"
log="$marker_dir/setup.log"
mkdir -p "$marker_dir"
rm -f "$marker_dir/setup-done" "$marker_dir/setup-failed"
echo "$$" >"$marker_dir/setup-running"

# A cancelled or crashed setup must still leave a marker, or agents would wait forever.
finish() {
  local code=$?
  trap - EXIT
  if [ "$code" -eq 0 ]; then
    : >"$marker_dir/setup-done"
  else
    {
      echo "Setup exited with code $code."
      tail -n 30 "$log" 2>/dev/null || true
    } >"$marker_dir/setup-failed"
  fi
  rm -f "$marker_dir/setup-running"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

if [ -z "${T3CODE_PROJECT_ROOT:-}" ]; then
  echo "T3CODE_PROJECT_ROOT is not set. Run this through the t3.json setup action." >&2
  exit 1
fi

# Install exactly what the lockfile says; a stale lockfile must fail, not be rewritten.
cd "$worktree"
git config core.hooksPath .githooks
cargo fetch --locked 2>&1 | tee "$log"

# Worktrees link main-checkout env files; replace only symlinks so real files always survive.
# The list starts with one file and grows with the project.
# shellcheck disable=SC2043
for file in workers/s3-bridge/.dev.vars; do
  source_file="$T3CODE_PROJECT_ROOT/$file"
  [ -e "$source_file" ] || [ -L "$source_file" ] || continue
  if [ ! -f "$source_file" ]; then
    echo "Skipping $file: $source_file is not a regular file." >&2
    continue
  fi
  target="$worktree/$file"
  if [ -e "$target" ] && [ ! -L "$target" ]; then continue; fi
  mkdir -p "$(dirname "$target")"
  ln -sfn "$source_file" "$target"
done
