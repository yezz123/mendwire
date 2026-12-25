#!/usr/bin/env bash
# Writes the Homebrew formulas and the Chocolatey package of a release.
# Usage: packages.sh VERSION CHECKSUMS OUTPUT
#
# CHECKSUMS is the file checksums.txt of the release. BASE_URL replaces the
# address of its files, for tests.
set -euo pipefail

version=${1#v} checksums=$2 output=$3
here=$(cd "$(dirname "$0")/.." && pwd)
base=${BASE_URL:-https://github.com/yezz123/mendwire/releases/download/v$version}

# Both end up inside quotes in Ruby and PowerShell.
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "\"$version\" is not a version" >&2; exit 1; }
[[ $base =~ ^https?://[0-9A-Za-z./:_-]+$ ]] || { echo "\"$base\" is not an address" >&2; exit 1; }

replace=(-e "s|@VERSION@|$version|g" -e "s|@BASE_URL@|$base|g")
for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64; do
  for program in mendwire mendwire-team; do
    sum=$(awk -v name="${program}_${version}_$platform" '$2 == name ".tar.gz" || $2 == name ".zip" { print $1 }' "$checksums")
    [[ $sum =~ ^[0-9a-f]{64}$ ]] || { echo "$checksums has no checksum of $program for $platform" >&2; exit 1; }
    part=${program#mendwire} # empty, or -team
    replace+=(-e "s|@SHA256_${part:+${part#-}_}$platform@|$sum|g")
  done
done

mkdir -p "$output/homebrew" "$output/chocolatey/tools"
for file in homebrew/mendwire.rb homebrew/mendwire-team.rb chocolatey/mendwire.nuspec chocolatey/tools/chocolateyinstall.ps1; do
  sed "${replace[@]}" "$here/packaging/$file" >"$output/$file"
  if grep -n '@[A-Za-z0-9_]*@' "$output/$file"; then echo "$file still has a placeholder" >&2; exit 1; fi
done
echo "Wrote the packages for $version to $output"
