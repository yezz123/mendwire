#!/usr/bin/env bash
# Builds the images for every platform, pushes them and signs them.
# Usage: release-images.sh v1.2.3
set -euo pipefail

export VERSION=${1#v}
export REGISTRY=${REGISTRY:-ghcr.io/yezz123/mendwire}
metadata=$(mktemp)
trap 'rm -f "$metadata"' EXIT

docker buildx bake release --push --no-cache --metadata-file "$metadata"
for target in mendwire-release runner-release; do
  digest=$(jq --exit-status --raw-output --arg target "$target" '.[$target]["containerimage.digest"]' "$metadata")
  cosign sign --yes "$REGISTRY@$digest"
done
