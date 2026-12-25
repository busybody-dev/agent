#!/usr/bin/env bash
# Runs a command as the same user, but with the NET_RAW capability and no other. It needs sudo.
# Usage: go test -exec "$PWD/.github/scripts/with-net-raw.sh" ./...
set -euo pipefail

exec sudo --preserve-env setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
  --bounding-set=-all,+net_raw --inh-caps=-all,+net_raw --ambient-caps=-all,+net_raw -- "$@"
