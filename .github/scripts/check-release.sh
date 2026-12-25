#!/usr/bin/env bash
# Checks a release the way people get it: without a login, on a machine that has nothing of it yet. The image and the
# chart must be public and signed, the chart must install that image, and whoever doesn't choose a version must get
# this one, or a newer one that came out in the meantime.
# It needs docker, helm and cosign.
# Usage: check-release.sh <version>
set -euo pipefail

version=${1:?usage: check-release.sh <version>}
repo=ghcr.io/$GITHUB_REPOSITORY
chart=ghcr.io/${GITHUB_REPOSITORY%/*}/charts/agent

for signed in "$repo:$version" "$chart:$version"; do
  cosign verify --certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$signed" >/dev/null
done
digest=$(docker buildx imagetools inspect "$repo:$version" --format '{{.Manifest.Digest}}' | grep '^sha256:')
docker pull "$repo:$version@$digest"
installs=$(helm template check "oci://$chart" --version "$version" --set 'token=x,decoys[0].type=ssh,decoys[0].port=22')
if ! grep --quiet --fixed-strings "image: \"$repo:$version@$digest\"" <<<"$installs"; then
  echo "The chart doesn't install $repo:$version@$digest."
  exit 1
fi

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
