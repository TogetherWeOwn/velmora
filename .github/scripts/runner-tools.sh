#!/usr/bin/env bash
# Installs what CI jobs take from GitHub's hosted Ubuntu image, on a runner
# without it (Boat runners are Ubuntu 24.04 sandboxes). ci.yml runs it only
# off GitHub-hosted runners. WANT_RUST=true adds rustup in the runner user's
# home (the job's own step picks the toolchain); WANT_NODE=true adds Node.js
# with npm. Both always install and go first on PATH, so a Rust or Node the
# image already has (Boat ships nvm Node, apt Node 20 and a rustup) is never
# used instead. Each download is pinned to its published SHA-256 digest; a
# replaced artifact fails closed.
set -euo pipefail

RUSTUP_VERSION="1.29.3"
RUSTUP_SHA256="b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55"
# The Node.js release on GitHub's ubuntu-latest image.
NODE_VERSION="24.22.3"
NODE_SHA256="4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb"

work="$(mktemp -d "${RUNNER_TEMP:?}/runner-tools.XXXXXX")"

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential ca-certificates curl file gh git gzip jq netcat-openbsd \
  openssl pkg-config postgresql-client python3 python3-venv sqlite3 unzip \
  xz-utils zip

if [ "${WANT_RUST:-false}" = "true" ]; then
  export RUSTUP_HOME="$HOME/.rustup" CARGO_HOME="$HOME/.cargo"
  curl -fsSL --connect-timeout 10 --max-time 120 --retry 3 -o "$work/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"
  echo "${RUSTUP_SHA256}  $work/rustup-init" | sha256sum -c -
  chmod +x "$work/rustup-init"
  "$work/rustup-init" -y --profile minimal --default-toolchain none --no-modify-path
  {
    echo "RUSTUP_HOME=$RUSTUP_HOME"
    echo "CARGO_HOME=$CARGO_HOME"
  } >> "$GITHUB_ENV"
  echo "$CARGO_HOME/bin" >> "$GITHUB_PATH"
  "$CARGO_HOME/bin/rustup" --version
fi

if [ "${WANT_NODE:-false}" = "true" ]; then
  archive="node-v${NODE_VERSION}-linux-x64.tar.xz"
  curl -fsSL --connect-timeout 10 --max-time 120 --retry 3 -o "$work/$archive" \
    "https://nodejs.org/dist/v${NODE_VERSION}/${archive}"
  echo "${NODE_SHA256}  $work/$archive" | sha256sum -c -
  dest="$HOME/.local/node-v${NODE_VERSION}"
  mkdir -p "$dest"
  tar -xJf "$work/$archive" -C "$dest" --strip-components=1
  echo "$dest/bin" >> "$GITHUB_PATH"
  "$dest/bin/node" --version
fi

rm -r -- "$work"
