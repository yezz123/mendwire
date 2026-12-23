#!/usr/bin/env bash
# Builds Mendwire into the folder $1, for both actions, and gives the job the Go
# back that it had before.
set -euo pipefail

cd "$(dirname "$0")/.."

# First of all, because the job may go on when the build fails.
echo "GOTOOLCHAIN=$JOB_TOOLCHAIN" >> "$GITHUB_ENV"
if [ -n "$JOB_GO" ]; then echo "$JOB_GO" >> "$GITHUB_PATH"; fi

# The job can have other settings for its own code. Emptying them is not enough,
# because Go then takes what `go env -w` has saved.
unset GOROOT GOEXPERIMENT
GOOS=$(go env GOHOSTOS) GOARCH=$(go env GOHOSTARCH)
export GOOS GOARCH CGO_ENABLED=0 GO111MODULE=on GOFLAGS=-mod=readonly GOWORK=off
go build -trimpath -buildvcs=false -ldflags "-s -w -X github.com/yezz123/mendwire/internal/cli.version=$VERSION" -o "$1/" ./cmd/mendwire

built=$("$1/mendwire" version | cut -d ' ' -f 2) # alone, so that a failure ends the script
{
  echo "version=$built"
  echo "path=$1/mendwire$(go env GOEXE)"
} >> "$GITHUB_OUTPUT"
