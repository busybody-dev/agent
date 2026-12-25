#!/usr/bin/env bash
# Fails if staticcheck finds a mistake in our Go code, including the end-to-end tests.
set -euo pipefail

exec go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags e2e ./...
