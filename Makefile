BINARY = secrets-web
INSTALL_DIR ?= $(or $(shell go env GOBIN),$(shell go env GOPATH)/bin)
GOARCH = amd64
RELEASE_VERSION = v$(shell sed -n 's/^const VERSION = "\([^" ]*\)"/\1/p' secrets-web.go)
GIT_COMMIT = $(shell git rev-parse --short HEAD 2>/dev/null)
GIT_DIRTY = $(shell git diff --quiet 2>/dev/null && git diff --cached --quiet 2>/dev/null || echo -dirty)
GIT_TAG = $(shell git describe --tags --exact-match HEAD 2>/dev/null)
BUILD_VERSION ?= $(if $(filter $(RELEASE_VERSION),$(GIT_TAG)),$(RELEASE_VERSION)$(GIT_DIRTY),$(RELEASE_VERSION)$(if $(GIT_COMMIT),-g$(GIT_COMMIT),-development)$(GIT_DIRTY))
GO_BUILD = CGO_ENABLED=0 GOARCH=${GOARCH} go build -mod=vendor -ldflags="-X main.version=$(BUILD_VERSION)"

all: clean vendor test linux freebsd openbsd darwin windows

clean:
	rm -rf bin/

vendor:
	go mod tidy
	go mod vendor

linux: vendor
	GOOS=linux ${GO_BUILD} -o bin/linux_${GOARCH}/${BINARY}

freebsd: vendor
	GOOS=freebsd ${GO_BUILD} -o bin/freebsd_${GOARCH}/${BINARY}

openbsd: vendor
	GOOS=openbsd ${GO_BUILD} -o bin/openbsd_${GOARCH}/${BINARY}

darwin: vendor
	GOOS=darwin ${GO_BUILD} -o bin/darwin_${GOARCH}/${BINARY}

windows: vendor
	GOOS=windows ${GO_BUILD} -o bin/windows_${GOARCH}/${BINARY}.exe

vet: vendor
	go vet -mod=vendor ./...

test: vet
	script/run_tests.sh
	node --test script/test_secret_browser.js

race: vendor
	GIN_MODE=test go test -mod=vendor -race ./...

vulncheck: vendor
	GOFLAGS=-mod=mod go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

install: vendor
	install -d "$(INSTALL_DIR)"
	go build -mod=vendor -ldflags="-X main.version=$(BUILD_VERSION)" -o "$(INSTALL_DIR)/$(BINARY)" .

dev:
	script/dev.sh

dev_run: vendor
	XDG_CONFIG_HOME=$(CURDIR)/tmp go run -ldflags="-X main.version=$(BUILD_VERSION)" secrets-web.go serve --cert none --cert-priv-key none --port 8080 --pid tmp/dev.pid

release:
	script/release.sh --check
	$(MAKE) all race vulncheck BUILD_VERSION=$(RELEASE_VERSION)
	script/release.sh

.PHONY: vet race vulncheck all clean vendor linux freebsd openbsd darwin windows test install dev dev_run release
