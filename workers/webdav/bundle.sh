#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

version=0.8.7
builder=worker-build
if [[ $(worker-build --version 2>/dev/null) != "$version" ]]; then
  root="$PWD/../s3-bridge/.wb/$version"
  builder="$root/bin/worker-build"
  if [[ $("$builder" --version 2>/dev/null) != "$version" ]]; then
    cargo install --locked worker-build --version "$version" --root "$root"
  fi
fi
"$builder" --release
