#!/usr/bin/env bash
# Checks a release the way people get it: without a login, on a machine that has nothing of it yet. The image and the
# chart must be public and signed, the chart must install that image, and whoever doesn't choose a version must get
# this one, or a newer one that came out in the meantime. The SBOMs must be on the release page.
# It needs docker, helm, cosign and curl.
# Usage: check-release.sh <version>
set -euo pipefail

version=${1:?usage: check-release.sh <version>}
repo=ghcr.io/$GITHUB_REPOSITORY
chart=ghcr.io/${GITHUB_REPOSITORY%/*}/charts/agent

for signed in "$repo:$version" "$chart:$version"; do
  cosign verify --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$signed" >/dev/null
done
docker pull "$repo:$version"
installs=$(helm template check "oci://$chart" --version "$version" --set 'token=x,decoys[0].type=ssh,decoys[0].port=22')
if ! grep --quiet --fixed-strings "image: \"$repo:$version\"" <<<"$installs"; then
  echo "The chart doesn't install $repo:$version."
  exit 1
fi

for arch in amd64 arm64; do
  sbom=$(curl --fail --silent --show-error --location --retry 5 "https://github.com/$GITHUB_REPOSITORY/releases/download/$version/sbom-$arch.json")
  if ! grep --quiet '"spdxVersion"' <<<"$sbom"; then
    echo "sbom-$arch.json on the release page isn't an SBOM."
    exit 1
  fi
done

docker pull "$repo:latest"
latest=$(docker image inspect "$repo:latest" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')
newest=$(helm show chart "oci://$chart" | sed -n 's/^version: //p')
for got in "latest image:$latest" "newest chart:$newest"; do
  if [ "$(printf '%s\n' "$version" "${got#*:}" | sort --version-sort | tail -n 1)" != "${got#*:}" ]; then
    echo "The ${got%:*} is ${got#*:}, which is older than $version."
    exit 1
  fi
done
echo "$version is out, and works without a login."
