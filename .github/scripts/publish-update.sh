#!/usr/bin/env bash
# Commits the changes that the update scripts made, tests them with the whole pipeline on a branch of their own, and
# moves main to them if they pass, which releases them. If they don't pass, main stays as it is.
# It needs gh and git to be logged in, and runs only in the update workflow.
set -euo pipefail

branch=automatic-update

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git commit --quiet --all --message "Update what the agent is built with"
commit=$(git rev-parse HEAD)

# GitHub doesn't start the pipeline for what a workflow pushes, so ask for it.
git push --force origin "HEAD:refs/heads/$branch"
gh workflow run pipeline.yml --ref "$branch"
result=
for _ in $(seq 90); do
  sleep 20
  result=$(gh run list --workflow pipeline.yml --branch "$branch" --commit "$commit" --limit 1 \
    --json status,conclusion,url --jq '.[] | select(.status == "completed") | "\(.conclusion) \(.url)"')
  [ -n "$result" ] && break
done
if [ "${result%% *}" != success ]; then
  echo "The update didn't pass the pipeline, so main stays as it is: ${result:-no result after 30 minutes}"
  exit 1
fi

# This fails if main changed in the meantime. The next run then starts again from there.
git push origin HEAD:refs/heads/main
gh workflow run pipeline.yml --ref main
git push origin --delete "$branch"
