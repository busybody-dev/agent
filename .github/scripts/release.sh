#!/usr/bin/env bash
# Publishes the images that passed every test, one for each kind of processor, as one image: whoever pulls it gets
# the right one. Signs it, attaches the SBOMs, publishes the Helm chart, moves "latest" to the image and publishes the
# release notes with the SBOMs. It never builds anything.
# It needs docker (logged in), helm, cosign, syft and gh, and runs only in the pipeline.
# Usage: release.sh <version> <chart file> <local image>...
# The tag of each local image is its kind of processor, such as agent:arm64.
set -euo pipefail

usage="usage: release.sh <version> <chart file> <local image>..."
version=${1:?$usage}
chart=${2:?$usage}
: "${3:?$usage}"
images=("${@:3}")
repo=ghcr.io/$GITHUB_REPOSITORY
charts=ghcr.io/${GITHUB_REPOSITORY%/*}/charts

# A draft is what is left of a release that was stopped halfway.
last=$(gh release list --exclude-drafts --limit 1 --json tagName --jq '.[0].tagName // ""')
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

# A digest is the hash of an image. Unlike a tag, it can never point to something else. Each image briefly has the
# version as its tag, because Docker can't upload without one. In the end, the tag points to all of them together.
digests=()
sboms=()
for image in "${images[@]}"; do
  sbom=sbom-${image##*:}.json
  syft scan "docker:$image" --output "spdx-json=$sbom"
  sboms+=("$sbom")
  docker tag "$image" "$repo:$version"
  docker push "$repo:$version"
  digest=$(docker image inspect "$image" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep "^$repo@")
  digests+=("$digest")
done
docker buildx imagetools create --tag "$repo:$version" "${digests[@]}"
digest_of() { docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' | grep '^sha256:'; }
digest=$(digest_of "$repo:$version")
signed=$repo@$digest

cosign sign --yes "$signed"
for sbom in "${sboms[@]}"; do
  cosign attest --yes --type spdxjson --predicate "$sbom" "$signed"
done
# Check it the way the README tells people to.
identity=(--certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify "${identity[@]}" "$signed" >/dev/null
cosign verify-attestation "${identity[@]}" --type spdxjson "$signed" >/dev/null

# The chart installs the image of the same version, so it comes after the image.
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
# The SBOMs are here too, for people without cosign. Files can't be added to a release later.
gh release create "$version" "${sboms[@]}" --target "$GITHUB_SHA" --title "$version" --notes-file notes.md --latest
echo "released=true" >>"$GITHUB_OUTPUT"
