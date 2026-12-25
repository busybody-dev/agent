#!/usr/bin/env bash
# Moves the Go tools that our scripts run to their newest versions, whichever tools we use. A tool is a line with
# "go run" and a version in a script, and running that script must check something. If the newest version of a tool
# doesn't pass, this keeps the old one, goes on with the others and fails at the end, because then someone has to look.
set -euo pipefail

failed=
for script in .github/scripts/*.sh; do
  tool=$(sed -n 's/^exec go run \([^ ]*@v[^ ]*\) .*/\1/p' "$script")
  [ -n "$tool" ] || continue
  package=${tool%@*}
  # Go only knows the versions of a module, and the package is in a folder of it, at any depth.
  module=$package
  until newest=$package@$(go list -m -f '{{.Version}}' "$module@latest"); do
    if [ "${module%/*}" = "$module" ]; then
      echo "Can't find the newest version of $package. See above."
      failed=yes
      continue 2
    fi
    module=${module%/*}
  done
  [ "$newest" != "$tool" ] || continue
  sed --in-place "s|$tool|$newest|" "$script"
  if "$script"; then
    echo "Updated $tool to ${newest#*@}."
  else
    echo "$newest doesn't pass, so ${tool#*@} stays. See above for what it says."
    sed --in-place "s|$newest|$tool|" "$script"
    failed=yes
  fi
done
[ -z "$failed" ]
