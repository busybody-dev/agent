#!/usr/bin/env bash
# Runs every fuzz test in the repo on random input for a while, and shows the input if one fails.
# Usage: fuzz.sh <time for each test, such as 30s>
set -euo pipefail

time=${1:?give the time for each test, such as 30s}

# "go test" can only fuzz one test at a time.
tests=$(go test -list '^Fuzz' -json ./... | jq -r 'select(.Action == "output" and (.Output | startswith("Fuzz"))) | .Package + " " + .Output' | grep .) || {
  echo "Found no fuzz tests."
  exit 1
}

failed=0
while read -r package name; do
  echo "--- $name in $package"
  if ! go test -run '^$' -fuzz "^$name\$" -fuzztime "$time" "$package" </dev/null; then
    failed=1
    # Go saves the input in a new file. The pipeline throws that away, so show it.
    dir=$(go list -f '{{.Dir}}' "$package")/testdata/fuzz/$name/
    git ls-files --others -- "$dir*" | while read -r file; do
      echo "Fix the problem, and commit this input as $file so that it stays tested:"
      cat "$file"
    done
  fi
done <<<"$tests"
exit "$failed"
