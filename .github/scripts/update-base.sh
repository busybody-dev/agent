#!/usr/bin/env bash
# Moves the build to the newest Go version and its newest base image, if that changes anything in our image: the
# Go version, or the list of certificate authorities. It edits the files and adds the release note, but doesn't
# commit.
set -euo pipefail

old=$(sed -n 's/^FROM .*\(golang:.*\) AS build$/\1/p' Dockerfile | grep .) || {
  echo "The Dockerfile has no line that starts with FROM, has golang: and ends with AS build."
  exit 1
}
version=$(curl --fail --silent --show-error --retry 3 'https://go.dev/dl/?mode=json' | jq -er '.[0].version | ltrimstr("go")')
# This fails in the first hours after a Go release, until its image is there. The next run tries again.
digest=$(docker buildx imagetools inspect "golang:$version-trixie" --format '{{.Manifest.Digest}}')
new=golang:$version-trixie@$digest

certificates() { docker run --rm "$1" sha256sum /etc/ssl/certs/ca-certificates.crt; }
notes=()
if [ "${old%%-*}" != "${new%%-*}" ]; then
  notes+=("- The agent is now built with Go $version.")
fi
if [ "$old" != "$new" ]; then
  before=$(certificates "$old")
  after=$(certificates "$new")
  if [ "$before" != "$after" ]; then
    notes+=("- Updated the list of certificate authorities that the image trusts.")
  fi
fi
if [ ${#notes[@]} -eq 0 ]; then
  echo "Everything is up to date."
  exit 0
fi

sed --in-place "s|^\\(FROM .*\\)golang:.* AS build\$|\\1$new AS build|" Dockerfile
sed --in-place "s|^go .*|go $version|" go.mod
heading="## $(date --utc +%F)"
if ! grep --quiet --line-regexp "$heading" CHANGELOG.md; then
  # The newest date comes first.
  first=$(grep --line-number --max-count 1 '^## ' CHANGELOG.md | cut -d : -f 1)
  sed --in-place "${first}i $heading\n\n" CHANGELOG.md
fi
line=$(grep --line-number --max-count 1 --line-regexp "$heading" CHANGELOG.md | cut -d : -f 1)
printf '%s\n' "${notes[@]}" | sed --in-place "$((line + 1))r /dev/stdin" CHANGELOG.md
printf '%s\n' "${notes[@]}"
