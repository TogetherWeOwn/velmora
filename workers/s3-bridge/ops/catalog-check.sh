#!/usr/bin/env bash
# Reads back from Usenet what the last replay left unchecked, and names the
# lost files: ops/catalog-check.sh <base-url>, with VELMORA_ADMIN_TOKEN_FILE.
# Exit status: 0 = all read back whole; 1 = not finished; 2 = files are lost;
# 4 = some could not be read. README.md, "Restore", step 4, says what to do.

set -euo pipefail
set +x
umask 077

BASE=${1:?usage: ops/catalog-check.sh <base-url>}
BASE=${BASE%/}
: "${VELMORA_ADMIN_TOKEN_FILE:?file with the admin bearer}"
[ "$(stat -c %a "$VELMORA_ADMIN_TOKEN_FILE")" = 600 ] || {
  echo "catalog-check: $VELMORA_ADMIN_TOKEN_FILE must have mode 0600" >&2
  exit 1
}

WORK=$(mktemp -d)
trap 'rm -r -- "$WORK"' EXIT
# The bearer reaches curl through a 0600 header file, never through argv.
{
  printf 'authorization: Bearer '
  tr -d '\r\n' <"$VELMORA_ADMIN_TOKEN_FILE"
  printf '\n'
} >"$WORK/auth"

echo '{"whole":0,"lost":[],"unresolved":[],"totals":[]}' >"$WORK/total.json"
body='{}'
calls=0
while :; do
  calls=$((calls + 1))
  for try in 1 2 3 4 5 6; do
    : >"$WORK/step.json"
    status=$(curl -sS -o "$WORK/step.json" -w '%{http_code}' --max-time 300 \
      -X POST -H @"$WORK/auth" -H 'content-type: application/json' \
      --data-binary "$body" "$BASE/_admin/restore/check") || status=000
    case "$status" in 000 | 5??) ;; *) break ;; esac
    [ "$try" = 6 ] || {
      echo "catalog-check: call $calls answered $status; sent again in 35 s" >&2
      sleep 35
    }
  done
  if [ "$status" != 200 ]; then
    echo "catalog-check: call $calls answered $status:" >&2
    head -c 600 "$WORK/step.json" >&2 2>/dev/null || true
    echo >&2
    exit 1
  fi
  # The first and the last answer must have the total. Slurped, so that an
  # empty answer is refused too.
  if ! jq -c -s --slurpfile t "$WORK/total.json" --argjson c "$calls" '
    (if length == 1 then .[0] else error("not one answer") end) as $s
    | $s
    | if ([.whole, .lost, .unresolved] | map(type)) == ["number", "array", "array"] and has("next")
        and ((.unchecked_total | type) == "number" or ($c > 1 and .next != null))
      then $t[0] else error("not an answer of the check") end
    | .whole += $s.whole
    | .lost += $s.lost
    | .unresolved += $s.unresolved
    | .totals += [$s.unchecked_total | values]' "$WORK/step.json" >"$WORK/total.next"; then
    echo "catalog-check: call $calls gave no whole answer" >&2
    exit 1
  fi
  mv "$WORK/total.next" "$WORK/total.json"
  jq -r --argjson c "$calls" '
    "catalog-check: call \($c): \(.whole) of \(.totals[0]) extents whole, \(.lost | length) lost, \(.unresolved | length) unresolved"' \
    "$WORK/total.json" >&2
  [ "$(jq -r '.next == null' "$WORK/step.json")" != true ] || break
  body=$(jq -c '{cursor: .next}' "$WORK/step.json")
done

jq '.lost_files = ([.lost[].files[]] | unique_by(.id))
  | .lost_files_unlisted = ([.lost[] | .files_total - (.files | length)] | add // 0)' "$WORK/total.json"
if [ "$(jq -r '(.whole + (.lost | length) + (.unresolved | length)) as $n
    | (.totals | length) > 0 and all(.totals[]; . == $n)' "$WORK/total.json")" != true ]; then
  echo "catalog-check: the number of unchecked extents does not match what was read; run it again" >&2
  exit 1
fi
if [ "$(jq -r '.lost | length' "$WORK/total.json")" != 0 ]; then
  echo "catalog-check: files are lost, see lost_files above; keep maintenance on" >&2
  exit 2
fi
if [ "$(jq -r '.unresolved | length' "$WORK/total.json")" != 0 ]; then
  echo "catalog-check: some extents could not be read from every provider; they may be lost" >&2
  echo "catalog-check: keep maintenance on, bring the providers back, and run it again" >&2
  exit 4
fi
echo "catalog-check: every extent was read back whole" >&2
