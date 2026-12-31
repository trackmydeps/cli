# Runs Go in Docker when it isn't installed; the build and module caches stay in .go/.
GO_IMAGE := golang:1.27.5
LINT_IMAGE := golangci/golangci-lint:v2.16.0
GORELEASER_IMAGE := goreleaser/goreleaser:v2.20.7
DOCKER := mkdir -p .go && docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -e GOCACHE=/tmp/.cache/go -e GOMODCACHE=/tmp/.cache/mod -v $(CURDIR):/src -v $(CURDIR)/.go:/tmp/.cache -w /src

ifeq ($(shell command -v go 2>/dev/null),)
GO := $(DOCKER) $(GO_IMAGE) go
LINT := $(DOCKER) $(LINT_IMAGE) golangci-lint
GORELEASER := $(DOCKER) $(GORELEASER_IMAGE)
else
GO := go
LINT := golangci-lint
GORELEASER := goreleaser
endif

.PHONY: test lint build snapshot tidy

test:
	$(GO) test -race ./...

lint:
	$(LINT) run

build:
	$(GO) build -trimpath -ldflags "-s -w" -o dist/cve-monitor ./cmd/cve-monitor

snapshot:
	$(GORELEASER) release --snapshot --clean --skip=publish

tidy:
	$(GO) mod tidy
