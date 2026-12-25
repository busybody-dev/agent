#!/usr/bin/env bash
# Publishes an image that passed every test: signs it, attaches an SBOM, moves "latest" to it and publishes the
# release notes. It never builds anything.
# It needs docker (logged in), cosign, syft and gh, and runs only in the pipeline.
# Usage: release.sh <local image> <version>
set -euo pipefail

image=${1:?usage: release.sh <local image> <version>}
version=${2:?usage: release.sh <local image> <version>}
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

syft scan "docker:$image" --output spdx-json=sbom.json
docker tag "$image" "$repo:$version"
docker push "$repo:$version"
# The digest is the hash of the image. Unlike a tag, it can never point to something else.
signed=$(docker image inspect "$repo:$version" --format '{{range .RepoDigests}}{{println .}}{{end}}' | grep "^$repo@")

cosign sign --yes "$signed"
cosign attest --yes --type spdxjson --predicate sbom.json "$signed"
# Check it the way the README tells people to.
identity=(--certificate-identity "https://github.com/$GITHUB_REPOSITORY/.github/workflows/pipeline.yml@refs/heads/main"
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)
cosign verify "${identity[@]}" "$signed" >/dev/null
cosign verify-attestation "${identity[@]}" --type spdxjson "$signed" >/dev/null

docker tag "$image" "$repo:latest"
docker push "$repo:latest"

{
  .github/scripts/release-notes.sh "$last"
  printf '\n**Image:** `%s:%s`\n\n`%s`\n' "$repo" "$version" "${signed#*@}"
} >notes.md
gh release create "$version" --target "$GITHUB_SHA" --title "$version" --notes-file notes.md --latest
