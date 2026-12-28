#!/usr/bin/env bash
# Usage: live-release.sh [WORKER[:SOURCE] ...]. Prints every commit that can be the live release, because a deploy ships
# every merge since then and its migrations have to work with all of that code: the newest successful deploy, each later
# one that may have changed production, this commit, and what the named Workers serve. What it cannot read stops it.
# Needs the full history, GH_TOKEN (`actions: read`, `statuses: read`), CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN.
set -euo pipefail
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
  # An earlier success counts: a later run for the same commit can fail and leave it live.
  live=$(gh api "$api/commits/$sha/statuses?per_page=100" |
    jq -r 'any(.[]; .context == "deploy / production" and .state == "success")')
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
# it runs, so the upload time names the run and its commit. Any other version, for example after a secret was changed by
# hand, can have the code of every earlier release.
for name in "$@"; do
  worker=${name%%:*}
  versions=$(cloudflare "$worker/deployments" |
    jq -er '.result.deployments[0].versions[] | select(.percentage > 0) | .version_id')
  for version in $versions; do
    upload=$(cloudflare "$worker/versions/$version" |
      jq -er '.result | "\(.metadata.created_on | sub("[.][0-9]+Z$"; "Z") | fromdate | todate) \(.annotations["workers/triggered_by"])"')
    made=${upload% *}
    releases=$(gh api "$api/actions/workflows/deploy-production.yml/runs?branch=main&created=%3C%3D$made&per_page=100" |
      jq -er --arg made "$made" --arg by "${upload#* }" '
        # A run that waits since it was created has done nothing.
        [.workflow_runs[] | select(.status == "completed" or .updated_at != .created_at)] as $runs
        | [$runs[] | select(($by == "upload" or $by == "version_upload") and (.status != "completed" or .updated_at >= $made))]
        | if . == [] then [$runs[] | select(.conclusion == "success")] else . end
        | [.[].head_sha] | unique | if . == [] then error("no deploy before \($made)") else .[] end')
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
