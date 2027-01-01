#!/usr/bin/env bash
set -euo pipefail

RUFF_VERSION="0.17.8"
BASEDPYRIGHT_VERSION="1.40.3"
BASEDPYRIGHT_SHA256="4909b980a0b0114876f3338afcc2597376a6bf48bd46576efa6d3b51d8fcba8b"

root=$(git rev-parse --show-toplevel)
cd "$root"

staged=0
update_baseline=0
tree=""
explicit_files=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --staged)
      staged=1
      shift
      ;;
    --update-baseline)
      update_baseline=1
      shift
      ;;
    --tree)
      [[ $# -ge 2 && -n "$2" ]] || { echo "usage: $0 [--staged] [--tree <tree-ish>] [--update-baseline] [-- <paths...>]" >&2; exit 2; }
      tree="$2"
      shift 2
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        explicit_files+=("$1")
        shift
      done
      ;;
    -*)
      echo "usage: $0 [--staged] [--tree <tree-ish>] [--update-baseline] [-- <paths...>]" >&2
      exit 2
      ;;
    *)
      explicit_files+=("$1")
      shift
      ;;
  esac
done

sha256_check() {
  local expected="$1" file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | sha256sum -c - >/dev/null
  else
    printf '%s  %s\n' "$expected" "$file" | shasum -a 256 -c - >/dev/null
  fi
}

cache_root="${PYTHON_LINT_CACHE:-${RUNNER_TEMP:-${XDG_CACHE_HOME:-$HOME/.cache}}/python-lint}"

platform_target() {
  local os arch
  os=$(uname -s)
  arch=$(uname -m)
  case "${os}_${arch}" in
    Linux_x86_64|Linux_amd64)   printf '%s\n' "x86_64-unknown-linux-gnu" ;;
    Linux_aarch64|Linux_arm64)  printf '%s\n' "aarch64-unknown-linux-gnu" ;;
    Darwin_x86_64|Darwin_amd64) printf '%s\n' "x86_64-apple-darwin" ;;
    Darwin_arm64|Darwin_aarch64) printf '%s\n' "aarch64-apple-darwin" ;;
    *) echo "unsupported platform for python lint tools: ${os}_${arch}" >&2; exit 1 ;;
  esac
}

resolve_astral_tool() {
  local tool="$1" version="$2" repo="$3"
  local target asset sha url dir bin tmp_dir
  if [[ -z "${GITHUB_ACTIONS:-}" ]] && command -v "$tool" >/dev/null 2>&1; then
    if [[ "$("$tool" --version 2>/dev/null | awk '{print $1, $2}')" == "$tool $version" ]]; then
      command -v "$tool"
      return 0
    fi
  fi
  dir="$cache_root/${tool}-${version}"
  bin="$dir/$tool"
  if [[ -x "$bin" ]] && [[ "$("$bin" --version 2>/dev/null | awk '{print $1, $2}')" == "$tool $version" ]]; then
    printf '%s\n' "$bin"
    return 0
  fi
  target=$(platform_target)
  asset="${tool}-${target}.tar.gz"
  case "${tool}_${target}" in
    ruff_x86_64-unknown-linux-gnu)  sha="eb8f0373b712c82e328f85665d1db98ca3442c7e3a7bf6ba64bc9cbaaf94d5d5" ;;
    ruff_aarch64-unknown-linux-gnu) sha="331d7d3e4a1c2f2faf54336f796c5b77f31befd57fab370b9eeec02b29c46e19" ;;
    ruff_x86_64-apple-darwin)       sha="5e195932481573e33ff329a081bf115d0f6aa551d81375810e6a23dcdedf6fb4" ;;
    ruff_aarch64-apple-darwin)      sha="4a03725c823daa642e533db3a50b8d76b11149626ec39b0bcc1ad4b356704f5b" ;;
    *) echo "no pinned checksum for ${tool} on ${target}" >&2; exit 1 ;;
  esac
  url="https://github.com/${repo}/releases/download/${version}/${asset}"
  mkdir -p "$dir"
  tmp_dir=$(mktemp -d "$dir/tmp.XXXXXX")
  if ! curl -fsSL --retry 3 -o "$tmp_dir/pkg.tgz" "$url" \
    || ! sha256_check "$sha" "$tmp_dir/pkg.tgz" \
    || ! tar -xzf "$tmp_dir/pkg.tgz" -C "$tmp_dir" "${tool}-${target}/${tool}"; then
    rm -rf "$tmp_dir"
    exit 1
  fi
  chmod +x "$tmp_dir/${tool}-${target}/${tool}"
  mv -f "$tmp_dir/${tool}-${target}/${tool}" "$bin"
  rm -rf "$tmp_dir"
  printf '%s\n' "$bin"
}

resolve_basedpyright() {
  local dir="$cache_root/basedpyright-${BASEDPYRIGHT_VERSION}"
  local entry="$dir/package/index.js"
  local url tmp_dir lock_dir
  if [[ -f "$entry" ]]; then
    printf '%s\n' "$entry"
    return 0
  fi
  url="https://registry.npmjs.org/basedpyright/-/basedpyright-${BASEDPYRIGHT_VERSION}.tgz"
  mkdir -p "$cache_root"
  tmp_dir=$(mktemp -d "$cache_root/basedpyright-tmp.XXXXXX")
  if ! curl -fsSL --retry 3 -o "$tmp_dir/pkg.tgz" "$url" \
    || ! sha256_check "$BASEDPYRIGHT_SHA256" "$tmp_dir/pkg.tgz" \
    || ! tar -xzf "$tmp_dir/pkg.tgz" -C "$tmp_dir"; then
    rm -rf "$tmp_dir"
    exit 1
  fi
  rm -f "$tmp_dir/pkg.tgz"
  lock_dir="$cache_root/.basedpyright-${BASEDPYRIGHT_VERSION}.lock"
  if mkdir "$lock_dir" 2>/dev/null; then
    if [[ ! -f "$entry" ]]; then
      rm -rf -- "$dir"
      mv "$tmp_dir" "$dir"
    else
      rm -rf -- "$tmp_dir"
    fi
    rmdir "$lock_dir" 2>/dev/null || true
    printf '%s\n' "$entry"
    return 0
  fi
  for _ in 1 2 3 4 5; do
    if [[ -f "$entry" ]]; then
      rm -rf -- "$tmp_dir"
      printf '%s\n' "$entry"
      return 0
    fi
    sleep 0.05
  done
  if [[ -f "$entry" ]]; then
    rm -rf -- "$tmp_dir"
    printf '%s\n' "$entry"
  else
    printf '%s\n' "$tmp_dir/package/index.js"
  fi
}

ensure_stdlib_venv() {
  local venv="$cache_root/stdlib-venv-3.11-bp"
  local tmp_venv lock_dir
  if [[ -x "$venv/bin/python" && -f "$venv/pyvenv.cfg" ]]; then
    printf '%s\n' "$venv/bin/python"
    return 0
  fi
  mkdir -p "$cache_root"
  tmp_venv=$(mktemp -d "$cache_root/stdlib-venv-tmp.XXXXXX")
  if ! python3 -m venv --without-pip "$tmp_venv"; then
    rm -rf -- "$tmp_venv"
    exit 1
  fi
  lock_dir="$cache_root/.stdlib-venv-3.11-bp.lock"
  if mkdir "$lock_dir" 2>/dev/null; then
    if [[ ! -x "$venv/bin/python" || ! -f "$venv/pyvenv.cfg" ]]; then
      rm -rf -- "$venv"
      mv "$tmp_venv" "$venv"
    else
      rm -rf -- "$tmp_venv"
    fi
    rmdir "$lock_dir" 2>/dev/null || true
    printf '%s\n' "$venv/bin/python"
    return 0
  fi
  for _ in 1 2 3 4 5; do
    if [[ -x "$venv/bin/python" && -f "$venv/pyvenv.cfg" ]]; then
      rm -rf -- "$tmp_venv"
      printf '%s\n' "$venv/bin/python"
      return 0
    fi
    sleep 0.05
  done
  if [[ -x "$venv/bin/python" && -f "$venv/pyvenv.cfg" ]]; then
    rm -rf -- "$tmp_venv"
    printf '%s\n' "$venv/bin/python"
  else
    printf '%s\n' "$tmp_venv/bin/python"
  fi
}

compact_baseline() {
  local file="$1"
  [[ -f "$file" ]] || return 0
  python3 - "$file" <<'PY'
import json, sys
from pathlib import Path
p = Path(sys.argv[1])
data = json.loads(p.read_text(encoding="utf-8"))
files = data.get("files", {})
lines = ['{"files":{']
items = sorted(files.items())
for i, (k, v) in enumerate(items):
    comma = "," if i + 1 < len(items) else ""
    lines.append(f'{json.dumps(k)}:{json.dumps(v, separators=(",", ":"))}{comma}')
lines.append("}}")
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY
}

list_py_files0() {
  local workdir="$1"
  local target="${2:-.}"
  (
    cd "$workdir"
    find "$target" \
      \( -name .git -o -name .venv -o -name .t3 -o -name .wrangler -o -name .idea \
         -o -name node_modules -o -name target -o -name __pycache__ \
         -o -name .pytest_cache -o -name .ruff_cache -o -name build -o -name dist \) -prune \
      -o -type f -name '*.py' -print0
  )
}

run_bp() {
  local dir="$1" bp_entry="$2" stdlib_py="$3"
  shift 3
  (
    cd "$dir"
    env -u VIRTUAL_ENV -u CONDA_PREFIX node "$bp_entry" --pythonpath "$stdlib_py" "$@"
  )
}

run_checks() {
  local workdir="$1"
  shift
  local ruff_bin bp_entry stdlib_py
  ruff_bin=$(resolve_astral_tool "ruff" "$RUFF_VERSION" "astral-sh/ruff")
  bp_entry=$(resolve_basedpyright)
  stdlib_py=$(ensure_stdlib_venv)

  local full_mode=0
  if [[ "$#" -eq 0 || ( "$#" -eq 1 && "$1" == "." ) ]]; then
    full_mode=1
  fi

  if [[ "$update_baseline" -eq 1 ]]; then
    (
      cd "$workdir"
      "$ruff_bin" check --no-cache -- .
    )
    if [[ -f "$workdir/pyrightconfig.json" ]]; then
      run_bp "$workdir" "$bp_entry" "$stdlib_py" --writebaseline >/dev/null || true
      compact_baseline "$workdir/.basedpyright/baseline.json"
    fi
    if [[ -f "$workdir/.github/scripts/pyrightconfig.json" ]]; then
      run_bp "$workdir/.github/scripts" "$bp_entry" "$stdlib_py" --writebaseline >/dev/null || true
      compact_baseline "$workdir/.basedpyright/github-scripts-baseline.json"
    fi
    if [[ -f "$workdir/.agents/pyrightconfig.json" ]]; then
      run_bp "$workdir/.agents" "$bp_entry" "$stdlib_py" --writebaseline >/dev/null || true
      compact_baseline "$workdir/.basedpyright/agents-baseline.json"
    fi
    if [[ -f "$workdir/workers/telemetry/pyrightconfig.json" ]]; then
      run_bp "$workdir/workers/telemetry" "$bp_entry" "$stdlib_py" --writebaseline >/dev/null || true
      compact_baseline "$workdir/.basedpyright/telemetry-baseline.json"
    fi
    if [[ -f "$workdir/pyrightconfig.json" ]]; then
      run_bp "$workdir" "$bp_entry" "$stdlib_py"
    fi
    if [[ -f "$workdir/.github/scripts/pyrightconfig.json" ]]; then
      run_bp "$workdir/.github/scripts" "$bp_entry" "$stdlib_py"
    fi
    if [[ -f "$workdir/.agents/pyrightconfig.json" ]]; then
      run_bp "$workdir/.agents" "$bp_entry" "$stdlib_py"
    fi
    if [[ -f "$workdir/workers/telemetry/pyrightconfig.json" ]]; then
      run_bp "$workdir/workers/telemetry" "$bp_entry" "$stdlib_py"
    fi
    return 0
  fi

  local has_root=0
  local has_gh=0
  local has_agents=0
  local has_telemetry=0
  local path

  if [[ "$full_mode" -eq 1 ]]; then
    while IFS= read -r -d '' path; do
      path="${path#./}"
      [[ -n "$path" ]] || continue
      case "$path" in
        .github/scripts/*) has_gh=1 ;;
        .agents/*) has_agents=1 ;;
        workers/telemetry/*) has_telemetry=1 ;;
        *) has_root=1 ;;
      esac
    done < <(list_py_files0 "$workdir")
    if [[ "$has_root" -eq 1 || "$has_gh" -eq 1 || "$has_agents" -eq 1 || "$has_telemetry" -eq 1 ]]; then
      [[ -f "$workdir/ruff.toml" ]] || { echo "lint-python: missing ruff.toml" >&2; return 1; }
    fi
    (
      cd "$workdir"
      "$ruff_bin" check --no-cache -- .
    )
    if [[ "$has_root" -eq 1 ]]; then
      [[ -f "$workdir/pyrightconfig.json" ]] || { echo "lint-python: missing pyrightconfig.json" >&2; return 1; }
      run_bp "$workdir" "$bp_entry" "$stdlib_py"
    fi
    if [[ "$has_gh" -eq 1 ]]; then
      [[ -f "$workdir/.github/scripts/pyrightconfig.json" ]] || { echo "lint-python: missing .github/scripts/pyrightconfig.json" >&2; return 1; }
      run_bp "$workdir/.github/scripts" "$bp_entry" "$stdlib_py"
    fi
    if [[ "$has_agents" -eq 1 ]]; then
      [[ -f "$workdir/.agents/pyrightconfig.json" ]] || { echo "lint-python: missing .agents/pyrightconfig.json" >&2; return 1; }
      run_bp "$workdir/.agents" "$bp_entry" "$stdlib_py"
    fi
    if [[ "$has_telemetry" -eq 1 ]]; then
      [[ -f "$workdir/workers/telemetry/pyrightconfig.json" ]] || { echo "lint-python: missing workers/telemetry/pyrightconfig.json" >&2; return 1; }
      run_bp "$workdir/workers/telemetry" "$bp_entry" "$stdlib_py"
    fi
    return 0
  fi

  local root_py=()
  local gh_py=()
  local agents_py=()
  local telemetry_py=()
  local norm_paths=()
  local entry sub_path
  route_py_path() {
    local p="$1"
    case "$p" in
      .agents) agents_py+=(".") ;;
      .agents/*) agents_py+=("${p#.agents/}") ;;
      .github/scripts) gh_py+=(".") ;;
      .github/scripts/*) gh_py+=("${p#.github/scripts/}") ;;
      workers/telemetry) telemetry_py+=(".") ;;
      workers/telemetry/*) telemetry_py+=("${p#workers/telemetry/}") ;;
      *) root_py+=("$p") ;;
    esac
  }
  for entry in "$@"; do
    path="$entry"
    path="${path#"$workdir"/}"
    path="${path#"$root"/}"
    path="${path#./}"
    path="${path%/}"
    [[ -n "$path" ]] || path="."
    norm_paths+=("$path")
    if [[ "$path" == "." ]]; then
      run_checks "$workdir" .
      return $?
    elif [[ -d "$workdir/$path" ]]; then
      while IFS= read -r -d '' sub_path; do
        sub_path="${sub_path#./}"
        [[ -n "$sub_path" ]] || continue
        route_py_path "$sub_path"
      done < <(list_py_files0 "$workdir" "$path")
    else
      route_py_path "$path"
    fi
  done

  (
    cd "$workdir"
    "$ruff_bin" check --no-cache -- "${norm_paths[@]}"
  )
  if [[ "${#root_py[@]}" -gt 0 ]]; then
    [[ -f "$workdir/pyrightconfig.json" ]] || { echo "lint-python: missing pyrightconfig.json" >&2; return 1; }
    run_bp "$workdir" "$bp_entry" "$stdlib_py" "${root_py[@]}"
  fi
  if [[ "${#gh_py[@]}" -gt 0 ]]; then
    [[ -f "$workdir/.github/scripts/pyrightconfig.json" ]] || { echo "lint-python: missing .github/scripts/pyrightconfig.json" >&2; return 1; }
    run_bp "$workdir/.github/scripts" "$bp_entry" "$stdlib_py" "${gh_py[@]}"
  fi
  if [[ "${#agents_py[@]}" -gt 0 ]]; then
    [[ -f "$workdir/.agents/pyrightconfig.json" ]] || { echo "lint-python: missing .agents/pyrightconfig.json" >&2; return 1; }
    run_bp "$workdir/.agents" "$bp_entry" "$stdlib_py" "${agents_py[@]}"
  fi
  if [[ "${#telemetry_py[@]}" -gt 0 ]]; then
    [[ -f "$workdir/workers/telemetry/pyrightconfig.json" ]] || { echo "lint-python: missing workers/telemetry/pyrightconfig.json" >&2; return 1; }
    run_bp "$workdir/workers/telemetry" "$bp_entry" "$stdlib_py" "${telemetry_py[@]}"
  fi
}

if [[ "$staged" -eq 0 && -z "$tree" ]]; then
  if [[ "${#explicit_files[@]}" -gt 0 ]]; then
    run_checks "$root" "${explicit_files[@]}"
  else
    run_checks "$root" .
  fi
  exit 0
fi

git_dir=$(git rev-parse --absolute-git-dir)
tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
scratch=""
cleanup() {
  local dir="$scratch"
  scratch=""
  if [[ -n "$dir" ]]; then
    rm -rf -- "$dir"
  fi
}
trap cleanup EXIT
trap 'cleanup; trap - INT; kill -INT $$' INT
trap 'cleanup; trap - TERM; kill -TERM $$' TERM
trap 'cleanup; trap - HUP; kill -HUP $$' HUP

scratch=$(mktemp -d "${tmp_base}/python-lint-staged.XXXXXX")

if [[ -z "$tree" ]]; then
  snapshot_index="$scratch/snapshot.index"
  src_index=$(git rev-parse --git-path index)
  if [[ -e "$src_index" || -L "$src_index" ]]; then
    cp -- "$src_index" "$snapshot_index"
  fi
  tree=$(GIT_DIR="$git_dir" GIT_INDEX_FILE="$snapshot_index" git write-tree)
else
  tree=$(GIT_DIR="$git_dir" git rev-parse --verify -q "${tree}^{tree}")
fi

changed_py=()
config_changed=0
changed_list="$scratch/changed.nul"

if GIT_DIR="$git_dir" git rev-parse --verify -q HEAD >/dev/null 2>&1; then
  GIT_DIR="$git_dir" git diff-tree -r --no-renames --no-commit-id --name-status -z HEAD "$tree" > "$changed_list"
  while IFS= read -r -d '' status && IFS= read -r -d '' path; do
    case "$path" in
      ruff.toml|pyrightconfig.json|*/pyrightconfig.json|.basedpyright/*.json|scripts/lint-python.sh)
        config_changed=1
        ;;
      *.py)
        case "$status" in
          D*) config_changed=1 ;;
          *) changed_py+=("$path") ;;
        esac
        ;;
    esac
  done < "$changed_list"
else
  GIT_DIR="$git_dir" git ls-tree -r --name-only -z "$tree" > "$changed_list"
  while IFS= read -r -d '' path; do
    case "$path" in
      ruff.toml|pyrightconfig.json|*/pyrightconfig.json|.basedpyright/*.json|scripts/lint-python.sh)
        config_changed=1
        ;;
      *.py)
        changed_py+=("$path")
        ;;
    esac
  done < "$changed_list"
fi

if [[ "$config_changed" -eq 0 && "${#changed_py[@]}" -eq 0 ]]; then
  exit 0
fi

copy="$scratch/work"
read_index="$scratch/read-tree.index"
mkdir -p "$copy"
GIT_DIR="$git_dir" GIT_INDEX_FILE="$read_index" git --work-tree="$copy" read-tree --reset -u "$tree"

if [[ "$config_changed" -eq 1 ]]; then
  run_checks "$copy" .
else
  run_checks "$copy" "${changed_py[@]}"
fi
