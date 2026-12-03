#!/usr/bin/env bash

set -o pipefail

# Gin initializes its mode from the environment in every test binary.
export GIN_MODE=test

color=0
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  color=1
fi

CGO_ENABLED=1 go test -mod=vendor "$@" ./...

echo
echo
echo "Running tests with CGO_ENABLED=0"
echo
echo
CGO_ENABLED=0 go test -mod=vendor "$@" ./...
