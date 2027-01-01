#!/usr/bin/env bash
# usage: check-changed.sh [--staged | <base>]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

py_paths_dir=""
cleanup() {
  local dir="$py_paths_dir"
  py_paths_dir=""
  if [[ -n "$dir" ]]; then
    rm -rf -- "$dir"
  fi
}
trap cleanup EXIT
trap 'cleanup; trap - INT; kill -INT $$' INT
trap 'cleanup; trap - TERM; kill -TERM $$' TERM
trap 'cleanup; trap - HUP; kill -HUP $$' HUP

if [[ ${1:-} == --staged ]]; then
  python3 -I scripts/check-pg-migrations.py --staged
  diff=(--cached)
  changed=$(git diff --cached --name-only)
else
  base=${1:-$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse --verify -q HEAD~1 || git hash-object -t tree /dev/null)}
  diff=("$base")
  py_paths_dir=$(mktemp -d)
  py_paths_file="$py_paths_dir/changed.nul"
  git diff --no-renames --name-only -z "$base" -- > "$py_paths_file"
  git ls-files --others --exclude-standard -z >> "$py_paths_file"
  changed_tracked=$(git diff --name-only "$base" --)
  changed_untracked=$(git ls-files --others --exclude-standard)
  changed=$(printf '%s\n%s\n' "$changed_tracked" "$changed_untracked" | LC_ALL=C sort -u | sed '/^$/d')
fi

node .github/scripts/check-comment-length.cjs "${diff[@]}"

if [[ ${1:-} == --staged ]]; then
  bash scripts/lint-python.sh --staged
else
  py_config_changed=0
  py_files=()
  while IFS= read -r -d '' path; do
    case "$path" in
      ruff.toml|pyrightconfig.json|*/pyrightconfig.json|.basedpyright/*.json|scripts/lint-python.sh)
        py_config_changed=1
        ;;
      *.py)
        if [[ -f "$path" ]]; then
          dup=0
          if [[ "${#py_files[@]}" -gt 0 ]]; then
            for existing in "${py_files[@]}"; do
              if [[ "$existing" == "$path" ]]; then
                dup=1
                break
              fi
            done
          fi
          if [[ "$dup" -eq 0 ]]; then
            py_files+=("$path")
          fi
        else
          py_config_changed=1
        fi
        ;;
    esac
  done < "$py_paths_file"
  if [[ "$py_config_changed" -eq 1 ]]; then
    bash scripts/lint-python.sh
  elif [[ "${#py_files[@]}" -gt 0 ]]; then
    bash scripts/lint-python.sh -- "${py_files[@]}"
  fi
fi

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
