#!/usr/bin/env bash
# Prints every commit on main that can be the live release: the newest one whose production deploy succeeded, and each
# later one whose deploy may have changed production. Such a run can leave its code live when a smoke test fails or its
# status is lost. A deploy ships every merge since then, so its migrations have to work with all of that code.
# Needs the full history and GH_TOKEN with `actions: read` and `statuses: read`. Anything it cannot read stops the release.
set -euo pipefail
api="repos/$GITHUB_REPOSITORY"
# This step comes before anything that changes production.
check="Check the migrations against the live release"
for sha in $(git rev-list --first-parent --max-count=300 HEAD); do
  # An earlier success counts: a later run for the same commit can fail and leave it live.
  live=$(gh api "$api/commits/$sha/statuses?per_page=100" |
    jq -r 'any(.[]; .context == "deploy / production" and .state == "success")')
  case $live in
    true) echo "$sha"; exit 0 ;;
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
echo "::error::None of the last 300 commits on main has a successful production deploy." >&2
exit 1
