#!/usr/bin/env bash
# Moves every Go library with a known vulnerability to the version that fixes it, whichever libraries we use. It leaves
# the others alone. It edits the files and adds the release notes, but doesn't commit. If the agent is still
# vulnerable after that, it fails, because then someone has to look.
set -euo pipefail

# Prints the newest of these versions. For Go, v1.0.0-rc.1 comes before v1.0.0. For sort, it only does with "~" for "-".
newest() {
  printf '%s\n' "$@" | tr - '~' | sort --version-sort | tail -n 1 | tr '~' -
}

version_of() {
  go list -m -f '{{.Version}}' "$1" </dev/null
}

# Go's own vulnerabilities are also in the report, as "stdlib". A new Go version fixes those, and update-base.sh gets it.
report=$(.github/scripts/check-vulnerabilities.sh -json)
fixes=$(jq -rs '[.[].finding | values | select(.fixed_version and (.trace[0].module | contains(".")))] | group_by(.trace[0].module)[] |
  [.[0].trace[0].module, (map(.fixed_version) | unique | join(",")), (map(.osv) | unique | join(","))] | join(" ")' <<<"$report")
while read -r module versions ids; do
  [ -n "$module" ] || break
  # Several vulnerabilities can have different fixes. The newest one has them all.
  version=$(newest ${versions//,/ })
  # The update of another library can have brought a newer version than that. To go back from it, Go would also undo the
  # update of the other library, so leave it.
  current=$(version_of "$module")
  [ "$(newest "$current" "$version")" != "$current" ] || continue
  # The fix can be a commit that comes before a release. Take the first release that has it, if it's out.
  go get "$module@>=$version" </dev/null || go get "$module@$version" </dev/null
done <<<"$fixes"

# Only now, because every update above can also move the others.
notes=()
while read -r module versions ids; do
  [ -n "$module" ] || break
  version=$(version_of "$module")
  notes+=("Security: updated the library $module to $version, which fixes ${ids//,/, }.")
done <<<"$fixes"
if [ ${#notes[@]} -gt 0 ]; then
  go mod tidy
  .github/scripts/add-notes.sh "${notes[@]}"
fi

if ! .github/scripts/check-vulnerabilities.sh; then
  echo "The agent uses code with a known vulnerability, and no update fixes it yet. See above."
  exit 1
fi
