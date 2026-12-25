#!/usr/bin/env bash
# Publishes the images that passed every test, one for each kind of processor, as one image: whoever pulls it gets
# the right one. Signs it, attaches the SBOMs, moves "latest" to it and publishes the release notes. It never builds
# anything.
# It needs docker (logged in), cosign, syft and gh, and runs only in the pipeline.
# Usage: release.sh <version> <local image>...
# The tag of each local image is its kind of processor, such as agent:arm64.
set -euo pipefail

version=${1:?usage: release.sh <version> <local image>...}
: "${2:?usage: release.sh <version> <local image>...}"
images=("${@:2}")
repo=ghcr.io/$GITHUB_REPOSITORY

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

# A digest is the hash of an image. Unlike a tag, it can never point to something else. Each image briefly has the
# version as its tag, because Docker can't upload without one. In the end, the tag points to all of them together.
digests=()
for image in "${images[@]}"; do
  syft scan "docker:$image" --output "spdx-json=sbom-${image##*:}.json"
  docker tag "$image" "$repo:$version"
  docker push "$repo:$version"
  digest=$(docker image inspect "$image" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep "^$repo@")
  digests+=("$digest")
done
docker buildx imagetools create --tag "$repo:$version" "${digests[@]}"
digest=$(docker buildx imagetools inspect "$repo:$version" --format '{{.Manifest.Digest}}' | grep '^sha256:')
signed=$repo@$digest

cosign sign --yes "$signed"
for image in "${images[@]}"; do
  cosign attest --yes --type spdxjson --predicate "sbom-${image##*:}.json" "$signed"
done
# Check it the way the README tells people to.
identity=(--certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify "${identity[@]}" "$signed" >/dev/null
cosign verify-attestation "${identity[@]}" --type spdxjson "$signed" >/dev/null

docker buildx imagetools create --tag "$repo:latest" "$signed"

{
  .github/scripts/release-notes.sh "$last"
  printf '\n**Image:** `%s:%s`\n\n`%s`\n' "$repo" "$version" "$digest"
} >notes.md
gh release create "$version" --target "$GITHUB_SHA" --title "$version" --notes-file notes.md --latest
