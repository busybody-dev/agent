#!/usr/bin/env bash
# Adds release notes to CHANGELOG.md, under today's date at the top, and prints them.
# Usage: add-notes.sh <note>...
set -euo pipefail

: "${1:?usage: add-notes.sh <note>...}"
heading="## $(date --utc +%F)"
if ! grep --quiet --line-regexp "$heading" CHANGELOG.md; then
  # The newest date comes first.
  first=$(grep --line-number --max-count 1 '^## ' CHANGELOG.md | cut -d : -f 1)
  sed --in-place "${first}i $heading\n\n" CHANGELOG.md
fi
line=$(grep --line-number --max-count 1 --line-regexp "$heading" CHANGELOG.md | cut -d : -f 1)
printf -- '- %s\n' "$@" | sed --in-place "$((line + 1))r /dev/stdin" CHANGELOG.md
printf -- '- %s\n' "$@"
