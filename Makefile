# GXQS Core Makefile
# Usage:
#   make build      – compile all packages
#   make test       – run all tests
#   make vet        – run go vet
#   make bench      – run benchmarks
#   make run        – start a single-node validator
#   make clean      – remove build artifacts

BINARY   := gxqsd
CMD_DIR  := ./cmd/gxqsd
BUILD_DIR := bin

GO       ?= go
GOFLAGS  ?=
TESTFLAGS ?= -timeout 600s -race -count=1

.PHONY: all build test vet bench run clean

all: build

## build: compile all packages and the gxqsd binary
build:
	@mkdir -p $(BUILD_DIR)
	$(GO) build $(GOFLAGS) -o $(BUILD_DIR)/$(BINARY) $(CMD_DIR)
	$(GO) build $(GOFLAGS) ./...

## test: run the full test suite
test:
	$(GO) test $(TESTFLAGS) ./...

## vet: run go vet on all packages
vet:
	$(GO) vet ./...

## bench: run all benchmarks
bench:
	$(GO) test -bench=. -benchmem -benchtime=5s -timeout=120s \
		./benchmarks/... \
		./crypto/... \
		./consensus/...

## run: start a single-node validator on default ports
run: build
	$(BUILD_DIR)/$(BINARY) \
		-validator \
		-chain-id 1 \
		-rpc-addr 127.0.0.1:8545 \
		-p2p-addr 0.0.0.0:9000 \
		-moniker "local-validator"

## clean: remove build artifacts
clean:
	rm -rf $(BUILD_DIR)
