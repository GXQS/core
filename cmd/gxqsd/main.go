// Command gxqsd is the GXQS full-node daemon.
//
// It reads configuration from environment variables (see .env.example),
// bootstraps a GXQS node with a fresh genesis validator key, and runs until
// it receives SIGINT or SIGTERM.
//
// Usage:
//
//	gxqsd
//
// Implemented environment variables:
//
//	GXQS_CHAIN_ID       Chain ID (default: 1)
//	GXQS_LISTEN_ADDR    P2P listen address (default: 0.0.0.0:26656)
//	GXQS_API_ADDR       HTTP API address   (default: 0.0.0.0:8080)
//	GXQS_LOG_LEVEL      Log level: debug|info|warn|error (default: info)
//
// Additional variables listed in .env.example (GXQS_VALIDATOR_SEED,
// GXQS_PEERS, GXQS_BLOCK_TIME_MS) are reserved for future use.
package main

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/node"
	"github.com/gxqs/core/types"
)

func main() {
	logger := newLogger(envOr("GXQS_LOG_LEVEL", "info"))
	slog.SetDefault(logger)

	chainID := types.ChainID(envUint64("GXQS_CHAIN_ID", 1))
	listenAddr := envOr("GXQS_LISTEN_ADDR", "0.0.0.0:26656")
	apiAddr := envOr("GXQS_API_ADDR", "0.0.0.0:8080")

	slog.Info("starting GXQS node",
		"chain_id", chainID,
		"listen", listenAddr,
		"api", apiAddr,
	)

	// Generate a fresh validator key for this run.  In production, load from
	// a persisted key file or HSM.
	var seed [mldsa.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		slog.Error("failed to generate validator seed", "err", err)
		os.Exit(1)
	}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		slog.Error("failed to generate validator key", "err", err)
		os.Exit(1)
	}

	addr := types.DeriveAddress(kp.Public[:])
	slog.Info("validator address", "address", addr)

	val := &types.Validator{
		Address:        addr,
		MLDSAPublicKey: kp.Public[:],
		VotingPower:    100,
		Status:         types.ValidatorActive,
		Moniker:        "gxqsd",
	}

	cfg := node.Config{
		ChainID:           chainID,
		SelfAddress:       addr,
		ValidatorPrivKey:  &kp.Private,
		ValidatorPubKey:   &kp.Public,
		InitialValidators: []*types.Validator{val},
	}

	n, err := node.NewNode(cfg)
	if err != nil {
		slog.Error("failed to create node", "err", err)
		os.Exit(1)
	}

	slog.Info("node created", "height", n.Height())

	// Wait for shutdown signal.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	slog.Info("shutting down", "signal", sig)
}

// envOr returns the value of the named environment variable, or fallback if
// the variable is unset or empty.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envUint64 parses the named environment variable as a uint64.  Returns
// fallback if unset, empty, or unparseable.
func envUint64(key string, fallback uint64) uint64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warn: invalid %s=%q, using default %d\n", key, v, fallback)
		return fallback
	}
	return n
}

// newLogger constructs a structured slog.Logger at the requested level.
func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}
