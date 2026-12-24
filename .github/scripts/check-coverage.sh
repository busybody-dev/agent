#!/usr/bin/env bash
# Fails if any statement in a Go coverage profile wasn't run, and lists where.
# Usage: check-coverage.sh cover.out
set -euo pipefail

profile=${1:?usage: check-coverage.sh <profile>}

if [ "$(head -n 1 "$profile" | cut -d ' ' -f 1)" != "mode:" ]; then
  echo "$profile is not a Go coverage profile."
  exit 1
fi

# Each line is: file.go:start,end statements times-run
missed=$(awk 'NR > 1 && $2 > 0 && $3 == 0 { print "  " $1 }' "$profile")
if [ -n "$missed" ]; then
  echo "Coverage is below 100%. No test runs these lines:"
  echo "$missed"
  exit 1
fi
echo "Coverage is 100%."
