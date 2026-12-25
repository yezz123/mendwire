#!/usr/bin/env bash
# Checks that everything is ready, then signs and pushes the tag of a release.
# The Release workflow does the rest.
# Usage: release.sh VERSION, such as 0.2.0 or 0.2.0-rc.1
set -euo pipefail

fail() {
  echo "Not released: $1" >&2
  exit 1
}

# Lists what docs/releasing.md says to set up once and is still missing. That
# stops no release, because its jobs can run again later.
not_ready() {
  local secrets token
  secrets=$(gh secret list --repo "$repository" --json name --jq '.[].name')
  gh api "repos/$tap" --silent 2>/dev/null || echo "Not set up: the repository $tap does not exist, so Homebrew gets nothing"
  grep -qx HOMEBREW_TAP_TOKEN <<<"$secrets" || echo "Not set up: without the secret HOMEBREW_TAP_TOKEN, Homebrew keeps the old version"
  grep -qx CHOCOLATEY_API_KEY <<<"$secrets" || echo "Not set up: without the secret CHOCOLATEY_API_KEY, Chocolatey keeps the old version"
  # Asks like someone who is not logged in.
  token=$(curl -fs "https://ghcr.io/token?scope=repository:$repository:pull" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p' || true)
  curl -fs -o /dev/null -H "Authorization: Bearer $token" "https://ghcr.io/v2/$repository/tags/list" || echo "Not set up: the image ghcr.io/$repository is private"
  curl -fs -o /dev/null "https://github.com/marketplace/actions/mendwire-check" || echo "Not set up: the action is not in the GitHub Marketplace"
}

given=${1:?usage: release.sh VERSION} version=${given#v} tag=v${given#v}
repository=yezz123/mendwire tap=yezz123/homebrew-tap
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "\"$version\" is not a version such as 0.2.0"
[ -z "$(git status --porcelain)" ] || fail "there are changes that are not committed"
[ "$(git branch --show-current)" = main ] || fail "releases are made from main"
git fetch --quiet --tags origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || fail "main is not the same as on GitHub"
if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then fail "$tag exists already"; fi

if [[ $version != *-* ]]; then
  old=$(grep -roE 'yezz123/mendwire(/setup)?@v[0-9][0-9A-Za-z.-]*' README.md docs examples | grep -vE "@$tag\$" | sort -u || true)
  [ -z "$old" ] || fail "these files still name another version:"$'\n'"$old"
  newer=$(grep -rnoE 'newer than version [0-9.]+[0-9]' README.md docs --include='*.md' --include='*.mdx' | grep -vE " ${version//./\\.}\$" || true)
  [ -z "$newer" ] || fail "these pages still say that a part is in no release:"$'\n'"$newer"
fi

result=$(gh run list --repo "$repository" --workflow ci.yml --branch main --commit "$(git rev-parse HEAD)" --limit 1 --json conclusion --jq '.[0].conclusion // "missing"')
[ "$result" = success ] || fail "CI has not passed for this commit (${result:-still running})"

last=$(git describe --tags --abbrev=0 2>/dev/null || true)
echo "Changes since ${last:-the beginning}:"
git log --no-merges --format='  %s' "${last:+$last..}HEAD"
if [[ $version == *-* ]]; then
  echo "$tag is a pre-release: Homebrew, Chocolatey and the newest images stay as they are."
else
  not_ready
fi
read -r -p "Release $tag? [y/N] " answer
[ "$answer" = y ] || fail "you did not answer y"

git tag --sign --message "Mendwire $version" "$tag"
git push origin "refs/tags/$tag"
echo "Follow it with: gh run watch --repo $repository"
