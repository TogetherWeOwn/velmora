#!/usr/bin/env bash
# The wasm is built with fixed-width SIMD (`simd128`): the yEnc codec and
# SHA-256 take their 128-bit paths. Workers support Wasm SIMD
# (https://developers.cloudflare.com/workers/runtime-apis/webassembly/,
# "Supported proposals"). A runtime without it rejects the module at
# load, so the local e2e (workerd) fails loudly rather than run slowly.
# RUSTFLAGS in the environment replaces any `rustflags` of a cargo config
# file; the repo has none. Add flags here, not there.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

worker_build_version=0.8.7
worker_build=worker-build
if ! version=$(worker-build --version 2>/dev/null) || [[ $version != "$worker_build_version" ]]; then
  install_root="$PWD/.wb/$worker_build_version"
  worker_build="$install_root/bin/worker-build"
  if ! version=$("$worker_build" --version 2>/dev/null) || [[ $version != "$worker_build_version" ]]; then
    cargo install -q --locked --force worker-build --version "$worker_build_version" --root "$install_root"
  fi
fi

remap=$(cargo metadata --locked --format-version 1 | python3 -I tools/registry_src_dirs.py)
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+simd128${remap}" "$worker_build" --release
python3 -I tools/strip_wasm.py strip build/index_bg.wasm --unstripped symbols/index_bg.unstripped.wasm
