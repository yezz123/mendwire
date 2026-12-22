#!/usr/bin/env bash
# Tests the check inside a docker build: a vulnerable image must fail its build,
# a clean one must pass, and nothing of Mendwire may stay in the result.
# Usage: test-docker.sh [IMAGE]
set -euo pipefail

image=${1:-ghcr.io/yezz123/mendwire:dev}
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
container=
cleanup() {
  if [ -n "$container" ]; then docker rm "$container" >/dev/null; fi
  docker image rm mendwire-test:clean >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
fail() {
  echo "FAILED: $1" >&2
  cat "$work/log" >&2
  exit 1
}

secret=()
if [ -n "${GITHUB_TOKEN:-}" ]; then secret=(--secret "id=github_token,env=GITHUB_TOKEN"); fi

echo "A vulnerable image fails its build"
if docker build --progress plain --no-cache-filter checked ${secret[@]+"${secret[@]}"} \
  --build-arg MENDWIRE="$image" --build-arg BASE=node:26.14.0-alpine \
  "$here/examples/docker" >"$work/log" 2>&1; then
  fail "the build passed"
fi
# Make sure it failed because of the finding, and not for another reason.
grep -q 'CVE-2026-143945' "$work/log" || fail "the known vulnerability is not in the output"
grep -q 'exit code: 1$' "$work/log" || fail "the check did not exit with code 1"

# An image without a shell, certificates or anything else is the hardest case.
echo "A clean image passes, and nothing is added to it"
mkdir -p "$work/clean/node_modules/tiny"
echo '{"name": "mendwire-test-package", "version": "1.0.0"}' >"$work/clean/node_modules/tiny/package.json"
cat >"$work/clean/Dockerfile" <<EOF
FROM scratch AS app
COPY node_modules /app/node_modules
FROM app AS checked
RUN --mount=type=bind,from=$image,source=/mendwire,target=/mendwire ["/mendwire", "check", "--rootfs", "/"]
EOF
docker build --progress plain --no-cache-filter checked --tag mendwire-test:clean "$work/clean" >"$work/log" 2>&1 || fail "the build failed"
grep -q 'No known vulnerabilities in 1 component' "$work/log" || fail "the package was not checked"
container=$(docker create mendwire-test:clean none)
if docker export "$container" | tar -t | grep -x 'mendwire'; then fail "Mendwire is still in the image"; fi

echo "All good"
