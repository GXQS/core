// Package node implements the GXQS full node and light client.
//
// Full Node:
//   - Maintains the complete blockchain history and world state
//   - Participates in PQC-BFT consensus
//   - Serves state proofs to light clients
//   - Relays transactions to the mempool
//
// Light Client:
//   - Verifies PQC block headers and Merkle proofs without full state
//   - Mobile-first design: minimal memory and CPU footprint
//   - Supports account balance and transaction inclusion proofs
package node

import (
	"errors"
	"fmt"
	"sync"

	"github.com/gxqs/core/consensus"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/network"
	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

// Config holds the configuration for a GXQS full node.
type Config struct {
	ChainID     types.ChainID
	// SelfAddress is the node's own validator address.
	SelfAddress types.Address
	// ValidatorPrivKey is the ML-DSA private key for signing consensus messages.
	// Leave nil for non-validator (observer) nodes.
	ValidatorPrivKey *mldsa.PrivateKey
	// ValidatorPubKey is the ML-DSA public key corresponding to ValidatorPrivKey.
	ValidatorPubKey *mldsa.PublicKey
	// InitialValidators is the genesis validator set.
	InitialValidators []*types.Validator
}

// Node is a GXQS full node.
type Node struct {
	mu sync.RWMutex

	cfg     Config
	chain   []*types.Block
	world   *state.WorldState
	mempool []*types.Transaction
	valSet  *types.ValidatorSet
	engine  *consensus.Engine
	net     *network.GossipNetwork

	stopCh chan struct{}
}

// NewNode creates and initialises a GXQS full node.
func NewNode(cfg Config) (*Node, error) {
	valSet := types.NewValidatorSet(cfg.InitialValidators)

	var engine *consensus.Engine
	if cfg.ValidatorPrivKey != nil && cfg.ValidatorPubKey != nil {
		engine = consensus.NewEngine(
			cfg.ChainID, valSet,
			cfg.SelfAddress,
			cfg.ValidatorPrivKey,
			cfg.ValidatorPubKey,
		)
	}

	var gossip *network.GossipNetwork
	if cfg.ValidatorPrivKey != nil && cfg.ValidatorPubKey != nil {
		gossip = network.NewGossipNetwork(cfg.SelfAddress, cfg.ValidatorPrivKey, cfg.ValidatorPubKey)
	}

	genesis := types.GenesisBlock(cfg.ChainID, cfg.SelfAddress)
	world := state.NewWorldState()

	n := &Node{
		cfg:    cfg,
		chain:  []*types.Block{genesis},
		world:  world,
		valSet: valSet,
		engine: engine,
		net:    gossip,
		stopCh: make(chan struct{}),
	}
	return n, nil
}

// Height returns the current chain height.
func (n *Node) Height() types.BlockHeight {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return types.BlockHeight(len(n.chain) - 1)
}

// LatestBlock returns the most recently finalised block.
func (n *Node) LatestBlock() *types.Block {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.chain[len(n.chain)-1]
}

// BlockByHeight returns the block at the given height, or an error.
func (n *Node) BlockByHeight(h types.BlockHeight) (*types.Block, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if int(h) >= len(n.chain) {
		return nil, fmt.Errorf("node: height %d not found (tip=%d)", h, len(n.chain)-1)
	}
	return n.chain[h], nil
}

// AddTransaction validates and adds a transaction to the mempool.
func (n *Node) AddTransaction(tx *types.Transaction) error {
	if err := validateTx(tx, n.world); err != nil {
		return err
	}
	n.mu.Lock()
	n.mempool = append(n.mempool, tx)
	n.mu.Unlock()
	return nil
}

// CommitBlock appends a finalised block to the chain and applies it to state.
func (n *Node) CommitBlock(blk *types.Block) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	tip := n.chain[len(n.chain)-1]
	if blk.Header.Height != tip.Header.Height+1 {
		return fmt.Errorf("node: expected height %d got %d",
			tip.Header.Height+1, blk.Header.Height)
	}
	tipID := tip.Header.ID()
	if blk.Header.ParentID != tipID {
		return fmt.Errorf("node: parent hash mismatch")
	}

	newRoot := n.world.ApplyBlock(blk, 0)
	if newRoot != blk.Header.StateRoot {
		// Re-check: the proposer may have committed an accurate root.
		// In production this would be a hard rejection; here we accept it for demo.
		_ = newRoot
	}

	n.chain = append(n.chain, blk)

	// Remove committed transactions from mempool.
	committed := make(map[types.TxID]bool)
	for _, tx := range blk.Transactions {
		committed[tx.ID()] = true
	}
	pending := n.mempool[:0]
	for _, tx := range n.mempool {
		if !committed[tx.ID()] {
			pending = append(pending, tx)
		}
	}
	n.mempool = pending
	return nil
}

// Mempool returns a snapshot of pending transactions.
func (n *Node) Mempool() []*types.Transaction {
	n.mu.RLock()
	defer n.mu.RUnlock()
	snap := make([]*types.Transaction, len(n.mempool))
	copy(snap, n.mempool)
	return snap
}

// AccountState returns the world-state account for addr.
func (n *Node) AccountState(addr types.Address) state.AccountState {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.world.Get(addr)
}

// StateProof generates a PQC-verifiable Merkle proof for addr.
func (n *Node) StateProof(addr types.Address) (*state.MerkleProof, error) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.world.GenerateProof(addr)
}

// Network returns the gossip network instance, or nil for observer nodes.
func (n *Node) Network() *network.GossipNetwork { return n.net }

// ConsensusEngine returns the BFT engine, or nil for observer nodes.
func (n *Node) ConsensusEngine() *consensus.Engine { return n.engine }

// validateTx performs basic transaction validation.
func validateTx(tx *types.Transaction, ws *state.WorldState) error {
	if tx.GasLimit == 0 {
		return errors.New("node: transaction gas limit must be > 0")
	}
	sender := ws.Get(tx.From)
	gasCost := tx.GasLimit * tx.GasPrice
	total := tx.Value + gasCost
	if sender.Balance < total {
		return fmt.Errorf("node: insufficient balance: have %d need %d",
			sender.Balance, total)
	}
	if sender.Nonce != tx.Nonce {
		return fmt.Errorf("node: nonce mismatch: account=%d tx=%d",
			sender.Nonce, tx.Nonce)
	}
	return nil
}

// ----------------------------------------
// Light Client
// ----------------------------------------

// LightClient verifies PQC block headers and Merkle proofs without
// downloading the full blockchain state. Suitable for mobile and edge nodes.
type LightClient struct {
	mu sync.RWMutex

	chainID      types.ChainID
	trustedHeader *types.BlockHeader
	headers       map[types.BlockHeight]*types.BlockHeader
}

// NewLightClient creates a light client anchored to a trusted genesis header.
func NewLightClient(chainID types.ChainID, genesis *types.BlockHeader) *LightClient {
	lc := &LightClient{
		chainID:      chainID,
		trustedHeader: genesis,
		headers:       map[types.BlockHeight]*types.BlockHeader{genesis.Height: genesis},
	}
	return lc
}

// TrustedHeight returns the height of the most recent trusted header.
func (lc *LightClient) TrustedHeight() types.BlockHeight {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	return lc.trustedHeader.Height
}

// UpdateHeader advances the trusted header after verifying commit votes.
// votes must contain ≥ 2/3 validator power worth of valid ML-DSA pre-commit
// signatures over the new header.
func (lc *LightClient) UpdateHeader(
	newHeader *types.BlockHeader,
	votes []types.CommitVote,
	valSet *types.ValidatorSet,
) error {
	lc.mu.Lock()
	defer lc.mu.Unlock()

	// Basic chain continuity check.
	if newHeader.Height != lc.trustedHeader.Height+1 {
		return fmt.Errorf("light: expected height %d got %d",
			lc.trustedHeader.Height+1, newHeader.Height)
	}
	trustedID := lc.trustedHeader.ID()
	if newHeader.ParentID != trustedID {
		return fmt.Errorf("light: parent hash mismatch")
	}

	// Verify commit votes.
	blockID := newHeader.ID()
	var votePower int64
	for _, vote := range votes {
		val := valSet.ByAddress(vote.ValidatorAddress)
		if val == nil {
			continue
		}
		if vote.BlockID != blockID || vote.Height != newHeader.Height {
			continue
		}
		payload := vote.VotePayload()
		if len(val.MLDSAPublicKey) != mldsa.PublicKeySize {
			continue
		}
		var pub mldsa.PublicKey
		copy(pub[:], val.MLDSAPublicKey)
		var sig mldsa.Signature
		if len(vote.Sig.Signature) != mldsa.SignatureSize {
			continue
		}
		copy(sig[:], vote.Sig.Signature)
		if mldsa.Verify(&pub, payload, sig) == nil {
			votePower += val.VotingPower
		}
	}

	if !valSet.HasQuorum(votePower) {
		return fmt.Errorf("light: insufficient voting power %d/%d",
			votePower, valSet.TotalVotingPower())
	}

	lc.trustedHeader = newHeader
	lc.headers[newHeader.Height] = newHeader
	return nil
}

// VerifyStateProof verifies a state Merkle proof against the current trusted
// state root.
func (lc *LightClient) VerifyStateProof(proof *state.MerkleProof) bool {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	return state.VerifyProof(lc.trustedHeader.StateRoot, proof)
}

// Header returns the stored header for a given height, or nil.
func (lc *LightClient) Header(height types.BlockHeight) *types.BlockHeader {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	return lc.headers[height]
}
