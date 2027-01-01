#!/usr/bin/env bash
# usage: check-changed.sh [--staged | <base>]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ ${1:-} == --staged ]]; then
  python3 -I scripts/check-pg-migrations.py --staged
  diff=(--cached)
  changed=$(git diff --cached --name-only)
else
  base=${1:-$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse --verify -q HEAD~1 || git hash-object -t tree /dev/null)}
  diff=("$base")
  changed=$({ git diff --name-only "$base"; git ls-files --others --exclude-standard; } | sort -u)
fi

node .github/scripts/check-comment-length.cjs "${diff[@]}"

packages=$(cargo metadata --locked --no-deps --format-version 1 | jq -r --arg root "$PWD/" --arg changed "$changed" '
  ($changed | split("\n") | map(select(length > 0 and (endswith(".md") | not)))) as $paths
  | ($paths | any(test("^(Cargo\\.(toml|lock)|clippy\\.toml|rustfmt\\.toml|rust-toolchain|\\.cargo/|vendor/)"))) as $all
  | .packages[]
  | (.manifest_path | ltrimstr($root) | rtrimstr("Cargo.toml")) as $dir
  | select($all or any($paths[]; startswith($dir)))
  | .name')
if [[ -z $packages ]]; then
  echo "check-changed: no Rust package changed"
  exit 0
fi

args=()
for package in $packages; do args+=(-p "$package"); done
if grep -qx velmora-recover <<< "$packages"; then
  args+=(--features velmora-recover/recovery-cli)
fi
cargo fmt --all --check
cargo clippy --locked "${args[@]}" --all-targets -- -D warnings
if [[ ${diff[0]} != --cached ]]; then
  cargo test --locked "${args[@]}"
fi
