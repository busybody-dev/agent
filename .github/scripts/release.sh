#!/usr/bin/env bash
# Publishes the image that passed every test. It has one for each kind of processor, and whoever pulls it gets the
# right one. Signs it, attaches the SBOMs, publishes the Helm chart, moves "latest" to the image and publishes the
# release notes. It never builds anything.
# It needs docker (logged in), skopeo, helm, cosign, syft and gh, and runs only in the pipeline.
# Usage: release.sh <version> <chart file> <image file> <local image>...
# The local images are the ones in the image file, for the SBOMs. The tag of each is its kind of processor, such as
# agent:arm64.
set -euo pipefail

usage="usage: release.sh <version> <chart file> <image file> <local image>..."
version=${1:?$usage}
chart=${2:?$usage}
file=${3:?$usage}
: "${4:?$usage}"
images=("${@:4}")
repo=ghcr.io/$GITHUB_REPOSITORY
charts=ghcr.io/${GITHUB_REPOSITORY%/*}/charts

last=$(gh release list --limit 1 --json tagName --jq '.[0].tagName // ""')
if [ -n "$last" ]; then
  if git merge-base --is-ancestor HEAD "$last"; then
    echo "$last already has this change, so there is nothing to release."
    exit 0
  fi
  if [ "$(printf '%s\n' "$last" "$version" | sort --version-sort | tail -n 1)" != "$version" ] || [ "$last" = "$version" ]; then
    echo "$version isn't newer than the last release, $last. Push again to get a new version."
    exit 1
  fi
fi

# The chart was tested with this image, and installs only this one. So the image must keep its digest, which is why this
# copies the file as it is instead of using "docker push".
digest=$(helm show chart "$chart" | sed -n 's/^  imageDigest: //p' | grep '^sha256:')
skopeo copy --all --preserve-digests --retry-times 3 "oci-archive:$file" "docker://$repo:$version"
digest_of() { docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' | grep '^sha256:'; }
uploaded=$(digest_of "$repo:$version")
if [ "$uploaded" != "$digest" ]; then
  echo "The chart installs $digest, but the image is $uploaded."
  exit 1
fi
signed=$repo@$digest

for image in "${images[@]}"; do
  syft scan "docker:$image" --output "spdx-json=sbom-${image##*:}.json"
done
cosign sign --yes "$signed"
for image in "${images[@]}"; do
  cosign attest --yes --type spdxjson --predicate "sbom-${image##*:}.json" "$signed"
done
# Check it the way the README tells people to.
identity=(--certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify "${identity[@]}" "$signed" >/dev/null
cosign verify-attestation "${identity[@]}" --type spdxjson "$signed" >/dev/null

# The chart installs the image, so it comes after the image.
helm push "$chart" "oci://$charts"
chart_digest=$(digest_of "$charts/agent:$version")
cosign sign --yes "$charts/agent@$chart_digest"
cosign verify "${identity[@]}" "$charts/agent@$chart_digest" >/dev/null

docker buildx imagetools create --tag "$repo:latest" "$signed"

{
  .github/scripts/release-notes.sh "$last"
  printf '\n**Image:** `%s:%s`\n\n`%s`\n' "$repo" "$version" "$digest"
  printf '\n**Helm chart:** `oci://%s/agent`, version `%s`\n\n`%s`\n' "$charts" "$version" "$chart_digest"
} >notes.md
gh release create "$version" --target "$GITHUB_SHA" --title "$version" --notes-file notes.md --latest
echo "released=true" >>"$GITHUB_OUTPUT"
