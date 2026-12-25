#!/usr/bin/env bash
# Prints the lines added to CHANGELOG.md since a release, or all of them if there was none yet.
# Usage: release-notes.sh [tag of the last release]
set -euo pipefail

if [ -n "${1:-}" ]; then
  # Only the notes, without the dates above them.
  notes=$(git diff --unified=0 "$1" HEAD -- CHANGELOG.md | sed -n '/^+++ /d; /^+## /d; s/^+//p')
else
  notes=$(sed -n '/^## /,$p' CHANGELOG.md)
fi
if [ -z "${notes//[[:space:]]/}" ]; then
  notes="Nothing changed for the people who run the agent."
fi
echo "$notes"
