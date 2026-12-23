#!/usr/bin/env bash
# Builds Mendwire into the folder $1, for both actions, and gives the job the Go
# back that it had before.
set -euo pipefail

cd "$(dirname "$0")/.."

# First of all, because the job may go on when the build fails.
echo "GOTOOLCHAIN=$JOB_TOOLCHAIN" >> "$GITHUB_ENV"
if [ -n "$JOB_GO" ]; then echo "$JOB_GO" >> "$GITHUB_PATH"; fi

# The job can have other values for its own code.
export CGO_ENABLED=0 GOFLAGS="" GOOS="" GOARCH="" GOWORK=off
go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/yezz123/mendwire/internal/cli.version=$VERSION" -o "$1/" ./cmd/mendwire
{
  echo "version=$("$1/mendwire" version | cut -d ' ' -f 2)"
  echo "path=$1/mendwire$(go env GOEXE)"
} >> "$GITHUB_OUTPUT"
