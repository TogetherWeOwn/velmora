#!/usr/bin/env bash
# Check that the Worker starts and answers with an S3 authorization error.
set -euo pipefail
(( $# > 0 ))
body=$(mktemp)
trap 'rm -- "$body"' EXIT

index=0
for host in "$@"; do
  index=$((index + 1))
  if ! [[ "$host" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]]; then
    echo "smoke: invalid host at index ${index}"
    exit 1
  fi
  echo "smoke: checking host ${index}"
  for attempt in 1 2 3 4 5 6; do
    code=$(curl -sS -o "$body" -w '%{http_code}' --connect-timeout 10 --max-time 30 \
      "https://${host}/" || true)
    echo "attempt ${attempt}: HTTP ${code}"
    if [ "$code" = "403" ] && grep -q '<Code>AccessDenied</Code>' "$body"; then
      continue 2
    fi
    sleep 10
  done
  echo "smoke: expected HTTP 403 AccessDenied for an unsigned GET, last got ${code} (host index ${index})"
  exit 1
done
