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
TESTFLAGS ?= -timeout 1800s -race -count=1
LDFLAGS  ?= -buildid= -s -w

.PHONY: all build build-beta test test-race vet bench ci-bench-gate run stress-pqc clean

all: build

## build: compile all packages and the gxqsd binary
build:
	@mkdir -p $(BUILD_DIR)
	$(GO) build $(GOFLAGS) -trimpath -ldflags "$(LDFLAGS)" -o $(BUILD_DIR)/$(BINARY) $(CMD_DIR)
	$(GO) build $(GOFLAGS) -trimpath ./...

## build-beta: production beta build for Linux with PQC AVX2 optimisations
## Produces a trimmed, reproducible binary suitable for deployment on
## AVX2-capable Linux hosts.
build-beta:
	@mkdir -p $(BUILD_DIR)
	GOOS=linux $(GO) build -trimpath -ldflags "$(LDFLAGS)" -tags pqc_avx2 \
		-o $(BUILD_DIR)/$(BINARY)-beta $(CMD_DIR)

## test: run the full test suite
test:
	$(GO) test $(TESTFLAGS) ./...

## test-race: run tests in race mode with -short for CI-friendly runtime
## Passes -short to skip SLH-DSA signing tests that are impractically slow
## under the race detector (SPHINCS+ takes >120 s/sign with instrumentation).
test-race:
	$(GO) test $(TESTFLAGS) -race -short ./...

## vet: run go vet on all packages
vet:
	$(GO) vet ./...

## bench: run all benchmarks
bench:
	$(GO) test -bench=. -benchmem -benchtime=5s -timeout=120s \
		./benchmarks/... \
		./crypto/... \
		./consensus/...

## ci-bench-gate: enforce minimum TPS threshold from BenchmarkTPS
ci-bench-gate:
	./scripts/bench_gate.sh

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

## stress-pqc: flood a local gxqsd node with ML-DSA and SLH-DSA transactions
## to exercise the PQC-weighted priority queue under load.
## Requires a running node (make run) and the stress tool in ./cmd/stress.
stress-pqc:
	@echo "Running PQC stress test against local node..."
	$(GO) test -v -run TestStress -timeout 120s -tags pqc_avx2 ./tests/...
