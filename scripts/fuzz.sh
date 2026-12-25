#!/usr/bin/env bash
# Tries random inputs on every fuzz test, one after the other. When one fails, the
# others still run. At the end it shows each input that Go saved, because nobody
# else can find it again: the next run tries other ones.
# Usage: fuzz.sh TIME MINIMIZETIME, such as fuzz.sh 30s 100x
set -euo pipefail

cd "$(dirname "$0")/.."
failed=()
packages=$(go list ./...)
for package in $packages; do
  names=$(go test -list '^Fuzz' "$package")
  for name in $(grep '^Fuzz' <<<"$names" || true); do
    go test -run '^$' -fuzz "^$name\$" -fuzztime "$1" -fuzzminimizetime "$2" "$package" || failed+=("$package $name")
  done
done
if [ ${#failed[@]} -eq 0 ]; then exit 0; fi

echo
echo "These failed:"
printf '  %s\n' "${failed[@]}"
# Go writes an input with escapes, so it stays on its line and cannot give orders
# to GitHub.
git ls-files --others --exclude-standard -- '*testdata/fuzz/*' | while read -r file; do
  echo
  echo "$file:"
  head -c 4000 "$file"
  if [ "$(wc -c <"$file")" -gt 4000 ]; then echo " ... and more, which is only in the file"; fi
done
exit 1
