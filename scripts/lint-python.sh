#!/usr/bin/env bash
set -euo pipefail

RUFF_VERSION="0.17.8"
TY_VERSION="1.5.0"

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
    ty_x86_64-unknown-linux-gnu)    sha="de0fbbcdecc1de7c6afc6f27719e342786113836ee1dc493c998b5a311e95e2e" ;;
    ty_aarch64-unknown-linux-gnu)   sha="c36bc9968dcc9dd8788bd220eef0b3d988e9e160cb4326ef43fb2796466eddd2" ;;
    ty_x86_64-apple-darwin)         sha="64919a4531c11e0af258d966fd0f87cb8e9db60d708885be50be695f2dce80ca" ;;
    ty_aarch64-apple-darwin)        sha="96d7d389ffea673a1e5e2c4123a47eb59ea5726af0ffa120f9f7e3925afc2d0b" ;;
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

ensure_stdlib_venv() {
  local venv="$cache_root/stdlib-venv-3.11"
  if [[ ! -f "$venv/pyvenv.cfg" || ! -d "$venv/lib/python3.11/site-packages" ]]; then
    mkdir -p "$venv/lib/python3.11/site-packages"
    cat > "$venv/pyvenv.cfg" <<'CFG'
home = /usr/bin
include-system-site-packages = false
version = 3.11.0
CFG
  fi
  printf '%s\n' "$venv"
}

ensure_telemetry_config() {
  local cfg="$cache_root/telemetry-ty-3.11.toml"
  if [[ ! -f "$cfg" ]]; then
    mkdir -p "$cache_root"
    cat > "$cfg" <<'CFG'
[environment]
python-version = "3.11"
python-platform = "linux"
CFG
  fi
  printf '%s\n' "$cfg"
}

run_telemetry_ty() {
  local ty_bin="$1" stdlib_venv="$2" workdir="$3"
  shift 3
  local telemetry_cfg
  telemetry_cfg=$(ensure_telemetry_config)
  local extra_args=(--extra-search-path "$workdir/workers/telemetry")
  if [[ -d "$workdir/.github/scripts" ]]; then
    extra_args+=(--extra-search-path "$workdir/.github/scripts")
  fi
  env -u VIRTUAL_ENV -u CONDA_PREFIX "$ty_bin" check --no-progress \
    --project "$workdir" \
    --config-file "$telemetry_cfg" \
    --python "$stdlib_venv" \
    "${extra_args[@]}" \
    -- "$@"
}

run_checks() {
  local workdir="$1"
  shift
  local ruff_bin ty_bin stdlib_venv
  ruff_bin=$(resolve_astral_tool "ruff" "$RUFF_VERSION" "astral-sh/ruff")
  ty_bin=$(resolve_astral_tool "ty" "$TY_VERSION" "astral-sh/ty")
  stdlib_venv=$(ensure_stdlib_venv)

  local ty_args=(check --no-progress --project "$workdir" --python "$stdlib_venv")
  if [[ "$update_baseline" -eq 1 ]]; then
    ty_args+=(--baseline "$workdir/.ty-baseline.json" --update-baseline)
  elif [[ -f "$workdir/.ty-baseline.json" ]]; then
    ty_args+=(--baseline "$workdir/.ty-baseline.json")
  fi

  (
    cd "$workdir"
    "$ruff_bin" check --no-cache -- "$@"
    if [[ $# -eq 1 && "$1" == "." ]]; then
      env -u VIRTUAL_ENV -u CONDA_PREFIX "$ty_bin" "${ty_args[@]}" -- .
      # workers/telemetry/deploy.py shares a basename with apps/console/tools/deploy.py.
      if [[ -d "$workdir/workers/telemetry" ]]; then
        run_telemetry_ty "$ty_bin" "$stdlib_venv" "$workdir" "$workdir/workers/telemetry"
      fi
      exit 0
    fi
    local main_targets=()
    local telemetry_targets=()
    local path
    for path in "$@"; do
      case "$path" in
        workers/telemetry|workers/telemetry/*)
          telemetry_targets+=("$workdir/$path")
          ;;
        *)
          main_targets+=("$path")
          ;;
      esac
    done
    if [[ "${#main_targets[@]}" -gt 0 ]]; then
      env -u VIRTUAL_ENV -u CONDA_PREFIX "$ty_bin" "${ty_args[@]}" -- "${main_targets[@]}"
    fi
    if [[ "${#telemetry_targets[@]}" -gt 0 ]]; then
      run_telemetry_ty "$ty_bin" "$stdlib_venv" "$workdir" "${telemetry_targets[@]}"
    fi
  )
}

if [[ "$staged" -eq 0 ]]; then
  if [[ "${#explicit_files[@]}" -gt 0 ]]; then
    run_checks "$root" "${explicit_files[@]}"
  else
    run_checks "$root" .
  fi
  exit 0
fi

if [[ -z "$tree" ]]; then
  tree=$(git write-tree)
fi

changed_py=()
config_changed=0

collect_changed() {
  if git rev-parse --verify -q HEAD >/dev/null 2>&1; then
    git diff-tree -r --no-commit-id --name-only --diff-filter=ACMR -z HEAD "$tree"
  else
    git ls-tree -r --name-only -z "$tree"
  fi
}

while IFS= read -r -d '' path; do
  case "$path" in
    ruff.toml|ty.toml|.ty-baseline.json|scripts/lint-python.sh)
      config_changed=1
      ;;
    *.py)
      changed_py+=("$path")
      ;;
  esac
done < <(collect_changed)

if [[ "$config_changed" -eq 0 && "${#changed_py[@]}" -eq 0 ]]; then
  exit 0
fi

copy=$(git rev-parse --absolute-git-dir)/python-lint-staged
mkdir -p "$copy"
GIT_INDEX_FILE="$copy.index" git --work-tree="$copy" read-tree --reset -u "$tree"

if [[ "$config_changed" -eq 1 ]]; then
  run_checks "$copy" .
else
  run_checks "$copy" "${changed_py[@]}"
fi
