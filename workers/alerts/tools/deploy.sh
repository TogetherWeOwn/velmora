#!/usr/bin/env bash
set -euo pipefail

: "${ALERTS_INGEST_URL:?Missing alerts smoke URL}"

wrangler=../s3-bridge/node_modules/.bin/wrangler
config=wrangler.toml
deploy_config=wrangler.deploy.toml
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT

wr() { "$wrangler" "$@" --config "$config" --env ""; }
settings_url="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/scripts/velmora-alerts"
cf_settings() {
  curl --silent --fail --max-time 10 \
    --header @<(printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN") "$@"
}
read_observability() {
  cf_settings "$settings_url/settings" |
    jq -ceS 'select(.success == true and (.result | type == "object")) | {observability: .result.observability}'
}
active_version() {
  wr deployments status "$@" --json 2>"$scratch/wrangler.log" \
    | jq -er 'select((.versions | length) == 1 and .versions[0].percentage == 100) | .versions[0].version_id'
}

# A rerun of only this job has a newer attempt than the one that deployed S3.
expected_s3="ci ${GITHUB_RUN_ID}.${S3_RUN_ATTEMPT:?Missing the attempt that deployed S3} ${GITHUB_SHA}"
if ! s3_version=$(active_version --name velmora-s3) ||
  ! s3_message=$(wr versions view "$s3_version" --name velmora-s3 --json 2>"$scratch/wrangler.log" \
    | jq -er '.annotations["workers/message"]') ||
  [[ "$s3_message" != "$expected_s3" ]]; then
  echo "S3 production is not on this deployment"
  exit 1
fi

if ! previous=$(active_version); then
  echo "Could not read the active alerts version"
  exit 1
fi
if ! wr versions view "$previous" --json >"$scratch/previous.json" 2>"$scratch/wrangler.log"; then
  echo "Could not read the previous alerts configuration"
  exit 1
fi

# Carry the current STATE database and sender forward without requiring
# separate production variables or printing their values.
VELMORA_ALERTS_FROM=$(jq -er '.resources.bindings[] | select(.type == "plain_text" and .name == "ALERT_FROM") | .text' "$scratch/previous.json")
VELMORA_ALERTS_STATE_ID=$(jq -er '.resources.bindings[] | select(.type == "d1" and .name == "STATE") | .id' "$scratch/previous.json")
export VELMORA_ALERTS_FROM VELMORA_ALERTS_STATE_ID
if [[ -e "$deploy_config" ]]; then
  echo "Alerts deploy config already exists"
  exit 1
fi
trap 'if [[ -f "$deploy_config" ]]; then rm -- "$deploy_config"; fi; rm -r -- "$scratch"' EXIT
umask 077
python3 -I tools/render-deploy-config.py "$deploy_config"
config=$deploy_config

# `deploy` checked the pending migrations with the version that served then. Under another version they could break it.
if [[ "$previous" != "${CHECKED_ALERTS_VERSION:?Missing the alerts version that the migrations were checked with}" ]] &&
  ! jq -e --arg sha "$GITHUB_SHA" '.annotations["workers/tag"] == $sha' "$scratch/previous.json" >/dev/null; then
  echo "The alerts version changed since the migrations were checked. Start a new run from main."
  exit 1
fi
wr d1 migrations apply velmora-alerts --remote

revision=$(git -C ../.. ls-tree -r HEAD -- workers/alerts/src workers/alerts/tools \
  workers/alerts/package.json workers/alerts/package-lock.json workers/alerts/wrangler.toml \
  workers/s3-bridge/package-lock.json | sha256sum | cut -d ' ' -f 1)
# shellcheck disable=SC2016
check_bindings='([.resources.bindings[] | select(.type == "d1") | .name] == ["STATE"]) and
  ([.resources.bindings[] | select(.type == "hyperdrive") | [.name, .id]] == [["CATALOG_PG_R", $pool]])'
if jq -e --arg suffix " alerts=$revision" --arg pool "$VELMORA_HYPERDRIVE_READ_ID" \
  "(.annotations[\"workers/message\"] // \"\" | endswith(\$suffix)) and ($check_bindings)" \
  "$scratch/previous.json" >/dev/null; then
  echo "Alerts revision is already live"
  exit 0
fi

env -u CLOUDFLARE_API_TOKEN -u CLOUDFLARE_ACCOUNT_ID npm ci --ignore-scripts --no-audit --no-fund
if ! read_observability >"$scratch/previous-observability.json"; then
  echo "Could not read the previous alerts observability settings"
  exit 1
fi
if [[ "$(active_version)" != "$previous" ]]; then
  echo "Active alerts version changed before deployment"
  exit 1
fi

message="$expected_s3 alerts=$revision"
echo "Previous alerts version: $previous"

restore_observability() {
  local saved="$scratch/previous-observability.json"
  read_observability >"$scratch/active-observability.json" || return 1
  if cmp -s "$saved" "$scratch/active-observability.json"; then
    return 0
  fi
  # A null observability field is a no-op on the settings API. Explicitly
  # disable both signals when the previous deploy had no settings.
  jq -c '.observability //= {enabled: false, logs: {enabled: false}, traces: {enabled: false}}' "$saved" |
    cf_settings --request PATCH --header 'Content-Type: application/json' --data-binary @- "$settings_url/script-settings" |
    jq -e '.success == true' >/dev/null || return 1
  read_observability | cmp -s "$saved" -
}

rollback() {
  local active deployed_message
  if ! active=$(active_version); then
    echo "Could not read the active alerts version after a failed deploy"
    return 1
  fi
  if [[ "$active" != "$previous" ]]; then
    deployed_message=$(wr versions view "$active" --json 2>"$scratch/wrangler.log" \
      | jq -r '.annotations["workers/message"] // empty') || return 1
    if [[ "$deployed_message" != "$message" ]]; then
      echo "Active alerts version belongs to a different deployment"
      return 1
    fi
  fi
  # Version rollback leaves these script-wide settings active. Restore
  # them before returning traffic to the previous version.
  if ! restore_observability; then
    echo "Could not restore the previous alerts observability settings"
    return 1
  fi
  [[ "$active" != "$previous" ]] || return 0
  wr rollback "$previous" --message "Alerts deploy or smoke failed" -y >"$scratch/wrangler.log" 2>&1 || return 1
  [[ "$(active_version)" = "$previous" ]] || return 1
  echo "Restored alerts version: $previous"
}

check_deploy() {
  local active
  active=$(active_version) && [[ "$active" != "$previous" ]] || return 1
  wr versions view "$active" --json >"$scratch/version.json" 2>"$scratch/wrangler.log" || return 1
  jq -e --arg msg "$message" --arg pool "$VELMORA_HYPERDRIVE_READ_ID" \
    "(.annotations[\"workers/message\"] == \$msg) and ($check_bindings)" \
    "$scratch/version.json" >/dev/null || return 1
  local body
  body=$(curl -fsS --retry 4 --retry-all-errors --max-time 10 "${ALERTS_INGEST_URL%/}/" 2>"$scratch/smoke.log") || return 1
  [[ "$body" = ok ]] || return 1
  echo "Active alerts version: $active"
}

trap 'rollback || echo "::error::Could not restore the previous alerts version"; exit 1' INT TERM
# The next production deploy reads RELEASE_SHA and the tag to know which commit serves.
if ! wr deploy --message "$message" --var "RELEASE_SHA:$GITHUB_SHA" --tag "$GITHUB_SHA" >"$scratch/wrangler.log" 2>&1 || ! check_deploy; then
  echo "Alerts deployment or smoke check failed"
  rollback || echo "::error::Could not restore the previous alerts version"
  exit 1
fi
