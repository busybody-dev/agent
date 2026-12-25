#!/usr/bin/env bash
# Fails if any statement wasn't run in any of the Go coverage profiles, and lists where.
# Usage: check-coverage.sh <profile>...
set -euo pipefail

if [ $# -eq 0 ]; then
  echo "usage: check-coverage.sh <profile>..."
  exit 1
fi
for profile in "$@"; do
  if [ "$(head -n 1 "$profile" | cut -d ' ' -f 1)" != "mode:" ]; then
    echo "$profile is not a Go coverage profile."
    exit 1
  fi
done

# Each line is: file.go:start,end statements times-run
missed=$(awk 'FNR > 1 && $2 > 0 { run[$1] += $3 } END { for (place in run) if (!run[place]) print "  " place }' "$@" | sort)
if [ -n "$missed" ]; then
  echo "Coverage is below 100%. No test runs these lines:"
  echo "$missed"
  exit 1
fi
echo "Coverage is 100%."
