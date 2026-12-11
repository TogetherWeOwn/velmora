#!/usr/bin/env bash

set -euo pipefail
set +x
umask 077

FILE=${1:?usage: ops/kek-restore.sh <escrow file> [wrangler args]}
shift
[ -f "$FILE" ] || { echo "kek-restore: no such file" >&2; exit 1; }
[ "$(stat -c %a "$FILE")" = 600 ] || { echo "kek-restore: the escrow file must have mode 0600" >&2; exit 1; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$HERE/.."

names=()
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  case "$line" in '' | '#'*) continue ;; esac
  name=${line%%=*}
  if ! [[ "$name" =~ ^VELMORA_KEK_[1-9][0-9]*$ ]] || [ "$name" = "$line" ]; then
    echo "kek-restore: line $n is not VELMORA_KEK_<version>=<value>" >&2
    exit 1
  fi
  # `printf` is a builtin: the value is in no argv.
  value=${line#*=}
  value=${value%$'\r'}
  if ! [[ "$value" =~ ^[A-Za-z0-9+/]{43}=$ ]] ||
    [ "$(printf '%s' "$value" | base64 -d 2>/dev/null | wc -c)" -ne 32 ] ||
    [ "$(printf '%s' "$value" | base64 -d 2>/dev/null | base64 -w 0)" != "$value" ]; then
    echo "kek-restore: the value of $name is not canonical base64 of 32 bytes" >&2
    exit 1
  fi
  names+=("$name")
done <"$FILE"
unset value line
[ "${#names[@]}" -gt 0 ] || { echo "kek-restore: the file names no KEK" >&2; exit 1; }

LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT
for name in "${names[@]}"; do
  if ! sed -n "s/^$name=//p" "$FILE" | head -n 1 | tr -d '\r\n' |
    npx wrangler secret put "$name" "$@" >"$LOG" 2>&1; then
    echo "kek-restore: wrangler secret put $name failed:" >&2
    grep -v -e '^$' "$LOG" | tail -n 10 >&2
    exit 1
  fi
  echo "kek-restore: set $name"
done
