BINARY := kubectl-bastion
PKG := ./cmd/kubectl-bastion
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

GOBIN_DIR := $(shell go env GOBIN)
ifeq ($(strip $(GOBIN_DIR)),)
GOBIN_DIR := $(shell go env GOPATH)/bin
endif

.PHONY: build install test vet tidy clean where

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

install:
	CGO_ENABLED=0 go install -ldflags "$(LDFLAGS)" $(PKG)
	@echo "Installed $(BINARY) to $(GOBIN_DIR)"
	@echo "Make sure that directory is on your PATH, then verify with: kubectl plugin list"

where:
	@echo $(GOBIN_DIR)

test:
	go test ./...

vet:
	go vet ./...
	GOOS=windows go vet ./...

tidy:
	go mod tidy

clean:
	rm -rf bin
