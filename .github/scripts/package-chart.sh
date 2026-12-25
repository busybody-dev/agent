#!/usr/bin/env bash
# Packages the Helm chart for an image, with the digest of that image in it. A digest is the hash of an image. Unlike a
# tag, it can never point to something else, so the chart always installs the image that it was tested with.
# It needs helm and jq, and changes Chart.yaml.
# Usage: package-chart.sh <version> <image file>
# The image file is what "docker save" makes of one image.
set -euo pipefail

usage="usage: package-chart.sh <version> <image file>"
version=${1:?$usage}
image=${2:?$usage}

digest=$(tar --extract --to-stdout --file "$image" index.json | jq --raw-output '.manifests[].digest')
if ! [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "$image must have the digest of one image, but it has: $digest"
  exit 1
fi
sed --in-place "s/^  imageDigest: .*/  imageDigest: $digest/" charts/agent/Chart.yaml
helm package charts/agent --version "$version" --app-version "$version"
