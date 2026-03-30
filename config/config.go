// Package config defines the GXQS node configuration schema.
//
// Configuration is layered: built-in defaults are overridden by a TOML/JSON
// config file and then by environment variables.  For the purposes of this
// package the struct definitions, validation, and constructor helpers are
// provided; the CLI layer in cmd/gxqsd handles file loading.
package config

import (
	"errors"
	"fmt"
	"time"
)

// DefaultChainID is the chain identifier used when no explicit value is set.
const DefaultChainID uint64 = 1

// Default timing constants aligned with the GXQS engineering specification.
const (
	DefaultBlockTime     = 400 * time.Millisecond
	DefaultFinalityLimit = 2 * time.Second
	DefaultRPCAddr       = "127.0.0.1:8545"
	DefaultP2PAddr       = "0.0.0.0:9000"
	DefaultMaxPeers      = 50
	DefaultMempoolSize   = 10_000
	DefaultGasLimit      = uint64(10_000_000)
)

// NodeConfig is the top-level configuration structure for a GXQS node.
type NodeConfig struct {
	// Chain holds chain-level parameters.
	Chain ChainConfig `json:"chain" toml:"chain"`
	// Consensus holds BFT engine parameters.
	Consensus ConsensusConfig `json:"consensus" toml:"consensus"`
	// P2P holds networking parameters.
	P2P P2PConfig `json:"p2p" toml:"p2p"`
	// RPC holds the HTTP RPC server parameters.
	RPC RPCConfig `json:"rpc" toml:"rpc"`
	// Mempool holds mempool parameters.
	Mempool MempoolConfig `json:"mempool" toml:"mempool"`
	// Validator holds validator identity and key paths.
	Validator ValidatorConfig `json:"validator" toml:"validator"`
}

// ChainConfig holds chain-level settings.
type ChainConfig struct {
	// ID is the chain identifier; must match the genesis block.
	ID uint64 `json:"id" toml:"id"`
	// DataDir is the path to the on-disk data directory.
	DataDir string `json:"data_dir" toml:"data_dir"`
	// GenesisFile is the path to the genesis configuration file.
	GenesisFile string `json:"genesis_file" toml:"genesis_file"`
	// MaxBlockGas is the block gas limit.
	MaxBlockGas uint64 `json:"max_block_gas" toml:"max_block_gas"`
}

// ConsensusConfig holds BFT consensus engine parameters.
type ConsensusConfig struct {
	// BlockTime is the target time between blocks.
	BlockTime time.Duration `json:"block_time" toml:"block_time"`
	// FinalityTimeout is the maximum round duration before a view change.
	FinalityTimeout time.Duration `json:"finality_timeout" toml:"finality_timeout"`
	// CreateEmptyBlocks controls whether the proposer creates empty blocks
	// when the mempool is empty.
	CreateEmptyBlocks bool `json:"create_empty_blocks" toml:"create_empty_blocks"`
}

// P2PConfig holds peer-to-peer network settings.
type P2PConfig struct {
	// ListenAddr is the TCP address the node listens on for P2P connections.
	ListenAddr string `json:"listen_addr" toml:"listen_addr"`
	// ExternalAddr is the address advertised to peers (optional).
	ExternalAddr string `json:"external_addr" toml:"external_addr"`
	// Seeds is a list of seed node addresses used for initial peer discovery.
	Seeds []string `json:"seeds" toml:"seeds"`
	// MaxPeers is the maximum number of concurrent peer connections.
	MaxPeers int `json:"max_peers" toml:"max_peers"`
	// MaxInboundPeers caps inbound connections; defaults to MaxPeers/2.
	MaxInboundPeers int `json:"max_inbound_peers" toml:"max_inbound_peers"`
	// PeerExchangeEnabled enables gossip-based peer discovery.
	PeerExchangeEnabled bool `json:"peer_exchange" toml:"peer_exchange"`
	// MessageRateLimit is the maximum number of messages per second accepted
	// from a single peer.
	MessageRateLimit int `json:"message_rate_limit" toml:"message_rate_limit"`
}

// RPCConfig holds HTTP JSON-RPC server settings.
type RPCConfig struct {
	// Enabled controls whether the RPC server is started.
	Enabled bool `json:"enabled" toml:"enabled"`
	// ListenAddr is the TCP address for the RPC server.
	ListenAddr string `json:"listen_addr" toml:"listen_addr"`
	// CORSAllowedOrigins lists allowed CORS origins.
	CORSAllowedOrigins []string `json:"cors_allowed_origins" toml:"cors_allowed_origins"`
	// MaxRequestBodyBytes caps the size of incoming JSON bodies.
	MaxRequestBodyBytes int64 `json:"max_request_body_bytes" toml:"max_request_body_bytes"`
}

// MempoolConfig holds mempool settings.
type MempoolConfig struct {
	// MaxSize is the maximum number of pending transactions.
	MaxSize int `json:"max_size" toml:"max_size"`
	// MaxTxGas is the maximum gas limit allowed per individual transaction.
	MaxTxGas uint64 `json:"max_tx_gas" toml:"max_tx_gas"`
	// TTL is the duration after which un-mined transactions are evicted.
	TTL time.Duration `json:"ttl" toml:"ttl"`
}

// ValidatorConfig holds validator key and identity settings.
type ValidatorConfig struct {
	// Enabled marks this node as a consensus-participating validator.
	Enabled bool `json:"enabled" toml:"enabled"`
	// Moniker is a human-readable name for the validator.
	Moniker string `json:"moniker" toml:"moniker"`
	// MLDSAKeyFile is the path to the PEM/raw ML-DSA private key file.
	MLDSAKeyFile string `json:"mldsa_key_file" toml:"mldsa_key_file"`
	// VotingPower is the initial self-reported voting power (genesis only).
	VotingPower int64 `json:"voting_power" toml:"voting_power"`
}

// DefaultNodeConfig returns a NodeConfig populated with sensible defaults.
func DefaultNodeConfig() NodeConfig {
	return NodeConfig{
		Chain: ChainConfig{
			ID:          DefaultChainID,
			DataDir:     "data",
			MaxBlockGas: DefaultGasLimit,
		},
		Consensus: ConsensusConfig{
			BlockTime:         DefaultBlockTime,
			FinalityTimeout:   DefaultFinalityLimit,
			CreateEmptyBlocks: true,
		},
		P2P: P2PConfig{
			ListenAddr:          DefaultP2PAddr,
			MaxPeers:            DefaultMaxPeers,
			MaxInboundPeers:     DefaultMaxPeers / 2,
			PeerExchangeEnabled: true,
			MessageRateLimit:    100,
		},
		RPC: RPCConfig{
			Enabled:             true,
			ListenAddr:          DefaultRPCAddr,
			MaxRequestBodyBytes: 1 << 20, // 1 MiB
		},
		Mempool: MempoolConfig{
			MaxSize:  DefaultMempoolSize,
			MaxTxGas: DefaultGasLimit,
			TTL:      10 * time.Minute,
		},
		Validator: ValidatorConfig{
			VotingPower: 100,
		},
	}
}

// Validate returns an error if the configuration is semantically invalid.
func (c *NodeConfig) Validate() error {
	if c.Chain.ID == 0 {
		return errors.New("config: chain.id must be > 0")
	}
	if c.Consensus.BlockTime <= 0 {
		return errors.New("config: consensus.block_time must be > 0")
	}
	if c.Consensus.FinalityTimeout < c.Consensus.BlockTime {
		return fmt.Errorf("config: finality_timeout (%s) must be >= block_time (%s)",
			c.Consensus.FinalityTimeout, c.Consensus.BlockTime)
	}
	if c.P2P.MaxPeers <= 0 {
		return errors.New("config: p2p.max_peers must be > 0")
	}
	if c.Mempool.MaxSize <= 0 {
		return errors.New("config: mempool.max_size must be > 0")
	}
	if c.Validator.Enabled && c.Validator.MLDSAKeyFile == "" {
		return errors.New("config: validator.mldsa_key_file is required when validator is enabled")
	}
	return nil
}
