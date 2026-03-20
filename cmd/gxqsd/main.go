// Command gxqsd is the GXQS full-node daemon.
//
// It reads configuration from environment variables (see .env.example),
// bootstraps a GXQS node with a validator key, starts an HTTP API server,
// and runs until it receives SIGINT or SIGTERM.
//
// Usage:
//
//	gxqsd
//
// Implemented environment variables:
//
//	GXQS_CHAIN_ID         Chain ID (default: 1)
//	GXQS_LISTEN_ADDR      P2P listen address — reserved for future P2P layer (default: 0.0.0.0:26656)
//	GXQS_API_ADDR         HTTP API listen address (default: 0.0.0.0:8080)
//	GXQS_LOG_LEVEL        Log level: debug|info|warn|error (default: info)
//	GXQS_VALIDATOR_SEED   Hex-encoded 32-byte seed for the validator ML-DSA key.
//	                      If unset, a fresh random seed is generated each run
//	                      (ephemeral identity — not suitable for production).
//
// Additional variables listed in .env.example (GXQS_PEERS, GXQS_BLOCK_TIME_MS)
// are reserved for future use.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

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
		"p2p_listen", listenAddr,
		"api", apiAddr,
	)

	// Determine the validator seed.  If GXQS_VALIDATOR_SEED is set it must be
	// a hex string encoding exactly mldsa.SeedSize (32) bytes; that seed is
	// used deterministically so the node identity survives restarts.
	// When the variable is unset or empty a fresh random seed is generated,
	// which is suitable for testing but not for production validators.
	var seed [mldsa.SeedSize]byte
	if seedHex := strings.TrimSpace(os.Getenv("GXQS_VALIDATOR_SEED")); seedHex != "" {
		b, err := hex.DecodeString(seedHex)
		if err != nil {
			slog.Error("GXQS_VALIDATOR_SEED is not valid hex", "err", err)
			os.Exit(1)
		}
		if len(b) != mldsa.SeedSize {
			slog.Error("GXQS_VALIDATOR_SEED has wrong length",
				"want", mldsa.SeedSize, "got", len(b))
			os.Exit(1)
		}
		copy(seed[:], b)
		slog.Info("loaded validator seed from GXQS_VALIDATOR_SEED")
	} else {
		if _, err := rand.Read(seed[:]); err != nil {
			slog.Error("failed to generate validator seed", "err", err)
			os.Exit(1)
		}
		slog.Info("generated ephemeral validator seed (set GXQS_VALIDATOR_SEED for a persistent identity)")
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

	// Start the HTTP API server.
	srv, srvErr, err := startAPIServer(apiAddr, n)
	if err != nil {
		slog.Error("failed to start HTTP API", "addr", apiAddr, "err", err)
		os.Exit(1)
	}

	// Wait for a shutdown signal or an unexpected API server failure.
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-quit:
		slog.Info("shutting down", "signal", sig)
	case err := <-srvErr:
		slog.Error("HTTP API failed unexpectedly", "err", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Warn("HTTP server shutdown error", "err", err)
	}
}

// startAPIServer binds the listening socket, launches the HTTP API server in
// a background goroutine, and returns the *http.Server and a receive-only
// error channel.  The listener is bound synchronously before returning so any
// "address already in use" error surfaces immediately (fail-fast).
//
// If the background goroutine encounters any error other than
// http.ErrServerClosed it sends that error on the returned channel; the caller
// should select on it alongside its shutdown signal and exit non-zero so the
// container or init system can restart the process.
//
// Endpoints:
//
//	GET /healthz  — liveness probe; returns 200 OK with body "ok"
//	GET /status   — returns current chain height as plain text
func startAPIServer(addr string, n *node.Node) (*http.Server, <-chan error, error) {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("ok\n")); err != nil {
			slog.Debug("healthz write error", "err", err)
		}
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("height=" + uint64str(uint64(n.Height())) + "\n")); err != nil {
			slog.Debug("status write error", "err", err)
		}
	})

	// Pre-bind so that a port-in-use error is returned synchronously rather
	// than silently swallowed inside a goroutine.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("HTTP API listening", "addr", addr)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			slog.Error("HTTP API error", "err", err)
			errCh <- err
		}
	}()

	return srv, errCh, nil
}

// uint64str converts a uint64 to its decimal string representation.
func uint64str(n uint64) string {
	return strconv.FormatUint(n, 10)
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
// fallback if unset, empty, or unparseable.  Parse errors are emitted as
// structured warnings so all log output stays machine-parseable JSON.
func envUint64(key string, fallback uint64) uint64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		slog.Warn("invalid env var, using default",
			"key", key, "value", v, "default", fallback)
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
