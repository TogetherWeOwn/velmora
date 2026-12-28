#!/usr/bin/env bash
# Prints every commit on main that can be the live release: the newest one whose production deploy succeeded, and each
# later one whose deploy started. Such a run can leave its code live when a smoke test fails or its status is lost.
# A deploy ships every merge since then, so its migrations have to work with all of that code, not with the merge before.
# Needs the full history and GH_TOKEN with `actions: read` and `statuses: read`. Anything it cannot read stops the release.
set -euo pipefail
api="repos/$GITHUB_REPOSITORY"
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
  started=$(gh api "$api/actions/workflows/deploy-production.yml/runs?head_sha=$sha&per_page=1" |
    jq -r '.total_count | if type == "number" then . > 0 else "unreadable" end')
  case $started in
    true) echo "$sha" ;;
    false) ;;
    *) echo "::error::The deploy runs of $sha are unreadable." >&2; exit 1 ;;
  esac
done
echo "::error::None of the last 300 commits on main has a successful production deploy." >&2
exit 1
