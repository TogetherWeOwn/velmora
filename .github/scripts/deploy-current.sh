#!/usr/bin/env bash
# Prints true when this commit is the one production should get, and false when a newer run deploys. A push that changes
# only the paths-ignore files of deploy-production.yml starts no run, so this commit also counts while main differs from it
# only in those files. Fails, and so deploys nothing, when it cannot compare the two commits.
set -euo pipefail
workflow=.github/workflows/deploy-production.yml
git fetch --quiet --no-tags --depth=1 "https://github.com/${GITHUB_REPOSITORY}" refs/heads/main
tip=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
# The newest workflow decides which pushes start a run, so its list counts, also when a merge has just changed the list.
ignored=$(git show "$tip:$workflow" | sed -n '/^    paths-ignore:$/,/^  [^ ]/s/^      - \(.*\)$/:(top,exclude,glob)\1/p')
[[ -n $ignored ]] || { echo "::error::no paths-ignore in $workflow at $tip" >&2; exit 1; }
mapfile -t ignored <<< "$ignored"
# Without rename detection, a file moved out of an ignored folder or into one counts as changed.
status=0
git diff --quiet --no-renames "$GITHUB_SHA" "$tip" -- ':(top)' "${ignored[@]}" || status=$?
case $status in
  0)
    echo "deploy: main is at ${tip}, which has the same deployed files as ${GITHUB_SHA}" >&2
    echo true
    ;;
  1)
    echo "Deploy skipped: main moved from \`${GITHUB_SHA}\` to \`${tip}\`; the newer run deploys." | tee -a "$GITHUB_STEP_SUMMARY" >&2
    echo false
    ;;
  *)
    echo "::error::could not compare ${GITHUB_SHA} with ${tip}" >&2
    exit 1
    ;;
esac
