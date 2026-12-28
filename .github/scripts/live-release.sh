#!/usr/bin/env bash
# Prints the live release: the newest commit on main whose production deploy succeeded.
# A deploy ships every merge since then, so its migrations have to work with that code, not with the merge before them.
# Needs the full history and GH_TOKEN with `statuses: read`. Anything it cannot read stops the release.
set -euo pipefail
for sha in $(git rev-list --first-parent --max-count=300 HEAD); do
  # An earlier success counts: a later run for the same commit can fail and leave it live.
  live=$(gh api "repos/$GITHUB_REPOSITORY/commits/$sha/statuses?per_page=100" |
    jq -r 'any(.[]; .context == "deploy / production" and .state == "success")')
  case $live in
    true) echo "$sha"; exit 0 ;;
    false) ;;
    *) echo "::error::The deploy status of $sha is unreadable." >&2; exit 1 ;;
  esac
done
echo "::error::None of the last 300 commits on main has a successful production deploy." >&2
exit 1
