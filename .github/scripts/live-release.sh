#!/usr/bin/env bash
# Usage: live-release.sh [WORKER[:SOURCE] ...]. Prints every commit that can be the live release, because a deploy ships
# every merge since then and its migrations have to work with all of that code: the newest successful deploy, each later
# one that may have changed production, this commit, and what the named Workers serve. What it cannot read stops it.
# Needs the full history, GH_TOKEN (`actions: read`, `statuses: read`), CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN.
set -euo pipefail
shopt -s inherit_errexit
trap 'echo "::error::Could not find out which release is live." >&2' ERR
api="repos/$GITHUB_REPOSITORY"
cloudflare() {
  curl --fail --silent --show-error --max-time 20 --retry 2 \
    --header @<(printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN") \
    "https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/scripts/$1"
}
# This step comes before anything that changes production.
check="Check the migrations against the live release"
newest=
for sha in $(git rev-list --first-parent --max-count=300 HEAD); do
  # An earlier success counts: a later run for the same commit can fail and leave it live. Velmora also recorded a success
  # for a commit that it skipped because a newer one was deploying.
  live=$(gh api "$api/commits/$sha/statuses?per_page=100" --paginate |
    jq -rs 'any(.[][]; .context == "deploy / production" and .state == "success" and (.description // "" | startswith("Superseded") | not))')
  case $live in
    true) echo "$sha"; newest=$sha; break ;;
    false) ;;
    *) echo "::error::The deploy status of $sha is unreadable." >&2; exit 1 ;;
  esac
  # GitHub records a run before its first step, so a deploy cannot start without one.
  runs=$(gh api "$api/actions/workflows/deploy-production.yml/runs?head_sha=$sha&per_page=100" |
    jq -r 'if (.total_count | type) != "number" then "unreadable"
      elif .total_count != (.workflow_runs | length) then "unlisted"
      else .workflow_runs[] | "\(.status)/\(.id)/\(.run_attempt)" end')
  changed=false
  for run in $runs; do
    IFS=/ read -r status id attempts <<<"$run"
    if [[ $status == unreadable ]]; then
      echo "::error::The deploy runs of $sha are unreadable." >&2
      exit 1
    fi
    # Only a finished run that has this step can prove that it was stopped.
    if [[ $status != completed ]] || ! git grep -qF -e "- name: $check" "$sha" -- .github/workflows/deploy-production.yml; then
      changed=true
      break
    fi
    # Every attempt is listed, every step has a result, and the check passed in none of them.
    stopped=$(gh api "$api/actions/runs/$id/jobs?filter=all&per_page=100" |
      jq --argjson attempts "$attempts" --arg check "$check" '.total_count == (.jobs | length)
        and ([.jobs[].run_attempt] | unique | length) == $attempts
        and all(.jobs[]; .conclusion == "skipped" or ((.steps | length) > 0 and all(.steps[]; .conclusion != null)))
        and all(.jobs[].steps[]?; .name != $check or .conclusion != "success")')
    if [[ $stopped != true ]]; then
      changed=true
      break
    fi
  done
  if [[ $changed == true ]]; then echo "$sha"; fi
done
if [[ -z $newest ]]; then
  echo "::error::None of the last 300 commits on main has a successful production deploy." >&2
  exit 1
fi
# A commit that has the code of $1 and follows the newest release. The migrations of that release are applied already, so
# only later ones can still break this code.
after_newest() {
  git -c user.name=live-release -c user.email=none commit-tree -p "$newest" -m "The code of $1" "$1^{tree}"
}
# The same deploy ships the code of this commit.
after_newest HEAD
# A rollback by hand leaves no record on GitHub, so ask Cloudflare which versions serve. A deploy uploads its version while
# it runs, so the upload time names the run and its commit, however that run ended.
details() {
  cloudflare "$1/versions/$2" | jq -er '.result
    | "\(.number | numbers) \(.resources.script.etag | strings) \(.metadata.created_on | sub("[.][0-9]+Z$"; "Z") | fromdate | todate) \(.annotations["workers/triggered_by"] // "unknown")"'
}
# Prints the commit of each deploy that was going on at one of the given times, or nothing when one of these times has no
# deploy: what was uploaded then is unknown, whatever the others say. A run can start again for 30 days after it
# was created, and does nothing between two attempts. GitHub lists at most 1000 runs for one question, so ask for a week
# at a time.
deployed_at() {
  if (($# == 0)); then return; fi
  local from to end runs= found sha id attempts made attempt going
  from=$(jq -nr '$ARGS.positional | min | fromdate - 32 * 86400 | todate' --args "$@")
  end=$(jq -nr '$ARGS.positional | max' --args "$@")
  while [[ $from < $end ]]; do
    to=$(jq -nr --arg from "$from" --arg end "$end" '[($from | fromdate + 7 * 86400 | todate), $end] | min')
    runs+=$(gh api "$api/actions/workflows/deploy-production.yml/runs?branch=main&created=$from..$to&per_page=100" --paginate |
      jq -cs 'if length == 0 or any(.[]; .total_count | type != "number") or (map(.workflow_runs | length) | add) != .[0].total_count
        then error("GitHub did not list every deploy run") else .[].workflow_runs[] end')$'\n'
    from=$to
  done
  # A run that waits since it was created has done nothing.
  found=$(jq -rs 'if any(.[]; [.status, .created_at, .updated_at] | all(type == "string") | not) then error("unreadable run") else . end
    | [.[] | select(.status == "completed" or .updated_at != .created_at)] as $runs
    | [$ARGS.positional[] as $made | $runs[]
      | select(.created_at <= $made and (.status != "completed" or .updated_at >= $made))
      | if [.head_sha, .id, .run_attempt | type] == ["string", "number", "number"]
        then "\(.head_sha) \(.id) \(.run_attempt) \($made)" else error("unreadable run") end] | unique[]' --args "$@" <<<"$runs")
  while read -r sha id attempts made; do
    if [[ -z $sha ]]; then continue; fi
    for ((attempt = 1; attempt <= attempts; attempt++)); do
      going=$(gh api "$api/actions/runs/$id/attempts/$attempt" | jq -r --arg made "$made" '
        if [.status, .run_started_at, .updated_at] | all(type == "string")
        then .run_started_at <= $made and (.status != "completed" or .updated_at >= $made) else error("unreadable attempt") end')
      if [[ $going == true ]]; then
        echo "$made $sha"
        break
      fi
    done
  done <<<"$found" | sort -u | jq -Rrs '[splits("\n") | select(. != "") | split(" ")]
    | if (map(.[0]) | unique) == ($ARGS.positional | unique) then map(.[1]) | unique[] else empty end' --args "$@"
}
for name in "$@"; do
  worker=${name%%:*}
  versions=$(cloudflare "$worker/deployments" |
    jq -er '.result.deployments[0].versions[] | select(.percentage > 0) | .version_id')
  for version in $versions; do
    serving=$(details "$worker" "$version")
    read -r number code made by <<<"$serving"
    uploads=("$made")
    if [[ $by != upload && $by != version_upload ]]; then
      # A changed secret makes a new version of code that was uploaded before. The etag tells which code, but not which
      # container came with it, so each upload of that code counts. Cloudflare can serve only the last 100 versions.
      older=$(cloudflare "$worker/versions?per_page=100" | jq -r --argjson number "$number" '.result.items[]
        | select(.number < $number and (.annotations["workers/triggered_by"] | . == "upload" or . == "version_upload")) | .id')
      uploads=()
      for id in $older; do
        upload=$(details "$worker" "$id")
        read -r _ same made _ <<<"$upload"
        if [[ $same == "$code" ]]; then uploads+=("$made"); fi
      done
    fi
    releases=$(deployed_at "${uploads[@]}")
    if [[ -z $releases ]]; then
      echo "::error::No deploy uploaded the code that $worker serves, or not every upload of it has a known deploy. Roll it back to a version from a deploy, then start again." >&2
      exit 1
    fi
    for sha in $releases; do
      # The migration check also reads the code of this commit, which covers a Worker with the same source.
      if [[ $name == *:* ]] && git diff --quiet "$sha" HEAD -- "${name#*:}"; then continue; fi
      if [[ $sha == "$newest" ]]; then continue; fi
      if ! git merge-base --is-ancestor "$sha" "$newest"; then
        echo "$sha"
        continue
      fi
      after_newest "$sha"
    done
  done
done
