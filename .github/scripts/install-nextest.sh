#!/usr/bin/env bash
set -euo pipefail

asset="cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-musl.tar.gz"
release="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/$asset"
archive="$RUNNER_TEMP/velmora-nextest/archive.tar.gz"
bin="$RUNNER_TEMP/nextest-bin"

verify() {
  [[ -f "$1" ]] && printf '%s  %s\n' "$NEXTEST_SHA256" "$1" | sha256sum --strict --status -c -
}

if verify "$archive"; then
  echo "Using the verified cargo-nextest archive from cache."
else
  mkdir -p -- "${archive%/*}"
  download=$(mktemp "${archive}.XXXXXX")
  trap 'if [[ -f "$download" ]]; then rm -- "$download"; fi' EXIT
  for attempt in 1 2 3 4; do
    # A cached GitHub release redirect can point to an expired signed URL.
    # Request a fresh redirect on every attempt, including the first one.
    if curl --disable -fsSL --proto '=https' --proto-redir '=https' \
      --connect-timeout 10 --max-time 60 --header 'Cache-Control: no-cache' \
      --output "$download" "$release?fresh=$(date +%s%N)-$attempt" && verify "$download"; then
      mv -- "$download" "$archive"
      break
    fi
    if (( attempt == 4 )); then
      echo "Could not download and verify the pinned cargo-nextest archive." >&2
      exit 1
    fi
    sleep "$((attempt * attempt))"
  done
fi

mkdir -p -- "$bin"
tar -xzf "$archive" -C "$bin"
"$bin/cargo-nextest" nextest --version
printf '%s\n' "$bin" >> "$GITHUB_PATH"
