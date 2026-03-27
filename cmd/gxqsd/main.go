// Command gxqsd is the GXQS full node daemon.
//
// Usage:
//
//	gxqsd [flags]
//
// Flags:
//
//	-chain-id   uint    Chain ID (default 1)
//	-rpc-addr   string  RPC listen address (default "127.0.0.1:8545")
//	-p2p-addr   string  P2P listen address (default "0.0.0.0:9000")
//	-data-dir   string  Data directory (default "data")
//	-moniker    string  Validator moniker (default "gxqs-node")
//	-validator          Run as a consensus-participating validator node
//
// The daemon bootstraps a single-node network by default and is ready to
// accept peers via the P2P layer and transactions via the HTTP RPC API.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gxqs/core/config"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/node"
	"github.com/gxqs/core/rpc"
	"github.com/gxqs/core/types"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("gxqsd: %v", err)
	}
}

func run() error {
	// ── CLI flags ──────────────────────────────────────────────────────────
	var (
		chainID   = flag.Uint64("chain-id", config.DefaultChainID, "chain ID")
		rpcAddr   = flag.String("rpc-addr", config.DefaultRPCAddr, "RPC listen address")
		p2pAddr   = flag.String("p2p-addr", config.DefaultP2PAddr, "P2P listen address")
		dataDir   = flag.String("data-dir", "data", "data directory")
		moniker   = flag.String("moniker", "gxqs-node", "validator moniker")
		validator = flag.Bool("validator", false, "run as a validator node")
	)
	flag.Parse()

	// ── Build NodeConfig ───────────────────────────────────────────────────
	cfg := config.DefaultNodeConfig()
	cfg.Chain.ID = *chainID
	cfg.Chain.DataDir = *dataDir
	cfg.P2P.ListenAddr = *p2pAddr
	cfg.RPC.ListenAddr = *rpcAddr
	cfg.Validator.Enabled = *validator
	cfg.Validator.Moniker = *moniker

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// ── Generate or load validator keys ────────────────────────────────────
	var (
		privKey *mldsa.PrivateKey
		pubKey  *mldsa.PublicKey
	)
	if cfg.Validator.Enabled {
		kp, err := generateValidatorKeys()
		if err != nil {
			return fmt.Errorf("key generation failed: %w", err)
		}
		privKey = &kp.Private
		pubKey = &kp.Public
		log.Printf("gxqsd: validator address %s", types.DeriveAddress(pubKey[:]))
	}

	// ── Initialise genesis validator set ───────────────────────────────────
	var validators []*types.Validator
	if cfg.Validator.Enabled && pubKey != nil {
		validators = append(validators, &types.Validator{
			Address:        types.DeriveAddress(pubKey[:]),
			MLDSAPublicKey: pubKey[:],
			VotingPower:    cfg.Validator.VotingPower,
			Status:         types.ValidatorActive,
			Moniker:        cfg.Validator.Moniker,
		})
	}

	selfAddr := types.Address{}
	if pubKey != nil {
		selfAddr = types.DeriveAddress(pubKey[:])
	}

	// ── Start the full node ────────────────────────────────────────────────
	n, err := node.NewNode(node.Config{
		ChainID:           types.ChainID(cfg.Chain.ID),
		SelfAddress:       selfAddr,
		ValidatorPrivKey:  privKey,
		ValidatorPubKey:   pubKey,
		InitialValidators: validators,
	})
	if err != nil {
		return fmt.Errorf("node init failed: %w", err)
	}

	// ── Start the RPC server ───────────────────────────────────────────────
	if cfg.RPC.Enabled {
		rpcCfg := rpc.DefaultConfig()
		rpcCfg.ListenAddr = cfg.RPC.ListenAddr
		srv := rpc.NewServer(rpcCfg, n, n, n)
		if err := srv.Start(); err != nil {
			return fmt.Errorf("rpc server failed to start: %w", err)
		}
		log.Printf("gxqsd: RPC server listening on %s", rpcCfg.ListenAddr)
	}

	log.Printf("gxqsd: chain=%d height=%d", cfg.Chain.ID, n.Height())
	log.Printf("gxqsd: node started (press Ctrl+C to stop)")

	// ── Wait for shutdown signal ───────────────────────────────────────────
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Printf("gxqsd: shutting down")
	return nil
}

// generateValidatorKeys creates a fresh ML-DSA key pair for the validator.
// In a production deployment this should load keys from the configured key
// file; the in-memory path is provided for quick-start / testing.
func generateValidatorKeys() (*mldsa.KeyPair, error) {
	var seed [mldsa.SeedSize]byte
	// Use a deterministic seed derived from the process environment so that
	// the address is stable across restarts in demo mode. In production, the
	// seed would be loaded from an encrypted key store.
	hostname, _ := os.Hostname()
	hs := []byte(hostname)
	for i, b := range hs {
		seed[i%mldsa.SeedSize] ^= b
	}
	return mldsa.GenerateKey(seed)
}
