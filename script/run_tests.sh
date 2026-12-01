#!/usr/bin/env bash

set -o pipefail

# Gin initializes its mode from the environment in every test binary.
export GIN_MODE=test

color=0
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  color=1
fi

# Keep package summaries readable without hiding diagnostics from failed tests.
go test -mod=vendor "$@" ./... | awk -v color="$color" '
  /^\?[[:space:]]+[^[:space:]]+[[:space:]]+\[no test files\][[:space:]]*$/ { next }
  color && /^(ok[[:space:]]|PASS$)/ { sub(/^(ok|PASS)/, "\033[32m&\033[0m") }
  color && /^FAIL([[:space:]]|$)/ { sub(/^FAIL/, "\033[31m&\033[0m") }
  { print }
'
