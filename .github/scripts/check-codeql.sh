#!/usr/bin/env bash
# Fails if CodeQL found anything, and lists it.
# Usage: check-codeql.sh <folder with SARIF files>
set -euo pipefail

files=$(find "${1:?usage: check-codeql.sh <folder>}" -name '*.sarif' | grep .) || {
  echo "CodeQL left no results in $1."
  exit 1
}
found=$(jq -r '.runs[].results[] | "  \(.locations[0].physicalLocation | "\(.artifactLocation.uri):\(.region.startLine)"): \(.message.text) (\(.ruleId))"' $files)
if [ -n "$found" ]; then
  echo "CodeQL found these problems:"
  echo "$found"
  exit 1
fi
echo "CodeQL found no problems."
