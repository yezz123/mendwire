#!/usr/bin/env bash
# Lists what to do before this repository becomes public, and changes nothing.
# Making it public also shows the whole history, every issue and pull request,
# the logs of all workflow runs, and the caches.
set -euo pipefail

cd "$(dirname "$0")/.."
repository=${1:-yezz123/mendwire}
left=0
ok() { echo "ok    $1"; }
todo() {
  echo "TO DO $1"
  left=$((left + 1))
}

for file in LICENSE SECURITY.md; do
  if [ -f "$file" ]; then ok "$file exists"; else todo "add $file"; fi
done

if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  todo "run this in a full clone, so that the whole history can be searched"
elif [ ! -d .git ]; then
  todo "run this in a normal clone: Gitleaks cannot read the history from a worktree"
else
  gitleaks=$(sed -n 's/^FROM \(ghcr.io\/gitleaks\/gitleaks:[^ ]*\).*/\1/p' internal/scanner/Dockerfile)
  if docker run --rm --network none --cap-drop ALL --read-only --volume "$PWD:/repo:ro" --env GIT_CONFIG_COUNT=1 \
    --env GIT_CONFIG_KEY_0=safe.directory --env GIT_CONFIG_VALUE_0=/repo "$gitleaks" git /repo --redact --no-banner --log-level warn; then
    ok "Gitleaks found no secret in the history"
  else
    todo "look at what Gitleaks found in the history, and revoke every real secret"
  fi
fi

# These show which projects are vulnerable, and how.
if grep -Eqs "^ *repository: *[\"']?${repository}[\"']? *$" mendwire.yml; then
  todo "keep mendwire.yml and the timed workflows in a private repository"
else
  ok "mendwire.yml keeps no issues in this repository"
fi
issues=$(gh api --paginate "repos/$repository/issues?state=all&per_page=100" --jq '.[] | select(.pull_request == null) | select(any(.labels[].name; startswith("mendwire"))) | .number' | wc -l | tr -d ' ')
if [ "$issues" = 0 ]; then ok "there are no tracking issues"; else todo "move or delete $issues tracking issues"; fi
for workflow in mendwire.yml triage.yml; do
  if ! runs=$(gh api "repos/$repository/actions/workflows/$workflow/runs?per_page=1" --jq .total_count 2>&1); then
    if [[ $runs != *"HTTP 404"* ]]; then
      todo "look for runs of $workflow by hand, because GitHub did not answer: $runs"
      continue
    fi
    runs=0 # there is no such workflow
  fi
  if [ "$runs" = 0 ]; then ok "there are no logs of $workflow"; else todo "delete $runs runs of $workflow with their logs and results"; fi
done
caches=$(gh api "repos/$repository/actions/caches?key=mendwire-memory-&per_page=1" --jq .total_count)
if [ "$caches" = 0 ]; then ok "there is no memory of the agent"; else todo "delete $caches caches mendwire-memory-*, which hold the agent's answers"; fi
if [ -n "$(git log -1 --format=%h -- docs/triage)" ]; then echo "NOTE  the history still shows docs/triage, the plan of the team"; fi

echo
if [ "$left" -gt 0 ]; then
  echo "$left left before $repository can become public."
  exit 1
fi
echo "$repository is ready to become public."
