#!/usr/bin/env bash
# Tests `mendwire fix` with the real npm, uv and Go: each must move an old
# package to a version without its known vulnerabilities. Needs the network.
# Usage: test-fix.sh [IMAGE]
set -euo pipefail

# The script runs itself again in the image, which has all three. So nothing
# stays on this machine.
if [ "${1:-}" != inside ]; then
  here=$(cd "$(dirname "$0")" && pwd)
  exec docker run --rm --env GITHUB_TOKEN --volume "$here:/scripts:ro" \
    --entrypoint /scripts/test-fix.sh "${1:-ghcr.io/yezz123/mendwire:dev-runner}" inside
fi

work=$(mktemp -d)
export HOME=$work/home

project() { # NAME
  echo
  echo "== $1"
  mkdir -p "$work/$1"
  cd "$work/$1"
}

# Expects that the update replaces OLD, a line of FILE.
fix() { # PACKAGE FILE OLD
  grep -q "$3" "$2" || { echo "FAILED: $2 does not have the old version" >&2; exit 1; }
  mendwire fix --package "$1"
  if grep -q "$3" "$2"; then echo "FAILED: $2 still has the old version" >&2; exit 1; fi
}

project npm
echo '{"name": "test", "version": "1.0.0", "private": true}' >package.json
npm install --package-lock-only --no-audit --no-fund --silent minimist@1.2.0
fix minimist package-lock.json 'minimist-1\.2\.0\.tgz'

project uv
cat >pyproject.toml <<'END'
[project]
name = "test"
version = "1.0.0"
requires-python = ">=3.12"
dependencies = ["jinja2==2.10"]
END
uv lock --quiet
sed -i 's/==2\.10/>=2.10/' pyproject.toml
fix jinja2 uv.lock '^version = "2\.10"$'

project go
go mod init example.com/test
echo 'package test; import _ "golang.org/x/text/language"' >test.go
go get golang.org/x/text@v0.3.7
fix golang.org/x/text go.mod 'golang.org/x/text v0\.3\.7'

echo
echo "All good"
