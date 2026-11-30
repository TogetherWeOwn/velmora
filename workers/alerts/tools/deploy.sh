#!/usr/bin/env bash
set -euo pipefail

: "${ALERTS_INGEST_URL:?Missing alerts smoke URL}"

wrangler=../s3-bridge/node_modules/.bin/wrangler
config=wrangler.deploy.toml
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT

if [[ -e "$config" ]]; then
  echo "Alerts deploy config already exists"
  exit 1
fi
trap 'if [[ -f "$config" ]]; then rm -- "$config"; fi; rm -r -- "$scratch"' EXIT
umask 077
python3 -I tools/render-deploy-config.py "$config"
wr() { "$wrangler" "$@" --config "$config" --env ""; }
active_version() {
  wr deployments status --json 2>"$scratch/wrangler.log" \
    | jq -er 'select((.versions | length) == 1 and .versions[0].percentage == 100) | .versions[0].version_id'
}

if ! previous=$(active_version); then
  echo "Could not read the active alerts version"
  exit 1
fi
message="ci ${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT} ${GITHUB_SHA}"
echo "Previous alerts version: $previous"

rollback() {
  local active deployed_message
  if ! active=$(active_version); then
    echo "Could not read the active alerts version after a failed deploy"
    return 1
  fi
  if [[ "$active" = "$previous" ]]; then
    return 0
  fi
  deployed_message=$(wr versions view "$active" --json 2>"$scratch/wrangler.log" \
    | jq -r '.annotations["workers/message"] // empty') || return 1
  if [[ "$deployed_message" != "$message" ]]; then
    echo "Active alerts version belongs to a different deployment"
    return 1
  fi
  wr rollback "$previous" --message "Alerts deploy or smoke failed" -y >"$scratch/wrangler.log" 2>&1 || return 1
  [[ "$(active_version)" = "$previous" ]] || return 1
  echo "Restored alerts version: $previous"
}

check_deploy() {
  local active
  active=$(active_version) && [[ "$active" != "$previous" ]] || return 1
  wr versions view "$active" --json >"$scratch/version.json" 2>"$scratch/wrangler.log" || return 1
  jq -e --arg msg "$message" --arg pool "$VELMORA_HYPERDRIVE_READ_ID" \
    '.annotations["workers/message"] == $msg and
      ([.resources.bindings[] | select(.type == "d1") | .name] == ["STATE"]) and
      ([.resources.bindings[] | select(.type == "hyperdrive") | [.name, .id]] == [["CATALOG_PG_R", $pool]])' \
    "$scratch/version.json" >/dev/null || return 1
  local body
  body=$(curl -fsS --retry 4 --retry-all-errors --max-time 10 "${ALERTS_INGEST_URL%/}/" 2>"$scratch/smoke.log") || return 1
  [[ "$body" = ok ]] || return 1
  echo "Active alerts version: $active"
}

trap 'rollback || echo "::error::Could not restore the previous alerts version"; exit 1' INT TERM
if ! wr deploy --message "$message" >"$scratch/wrangler.log" 2>&1 || ! check_deploy; then
  echo "Alerts deployment or smoke check failed"
  rollback || echo "::error::Could not restore the previous alerts version"
  exit 1
fi
