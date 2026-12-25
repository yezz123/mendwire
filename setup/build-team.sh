#!/usr/bin/env bash
# Builds the program for a team of agents into the folder $1, and gives the job the
# Bun back that it had before.
set -euo pipefail

cd "$(dirname "$0")/../team"

# First of all, because the job may go on when the build fails.
if [ -n "$JOB_BUN" ]; then echo "$JOB_BUN" >> "$GITHUB_PATH"; fi

bun install --frozen-lockfile --ignore-scripts
bun run build "$1/mendwire-team"
