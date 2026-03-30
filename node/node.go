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
	"github.com/gxqs/core/wallet"
)

// Config holds the configuration for a GXQS full node.
type Config struct {
	ChainID types.ChainID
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
// The full validate-and-enqueue operation is performed under a single write
// lock so that no concurrent CommitBlock can mutate the world state between
// validation and insertion (eliminates the TOCTOU race).
func (n *Node) AddTransaction(tx *types.Transaction) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if err := validateTx(tx, n.world, n.cfg.ChainID); err != nil {
		return err
	}
	n.mempool = append(n.mempool, tx)
	return nil
}

// CommitBlock appends a finalised block to the chain and applies it to state.
// The block's declared StateRoot must match the post-execution computed root;
// for non-genesis blocks a zero StateRoot is also rejected. The world state is
// snapshotted before execution and restored on any validation failure, so a
// rejected block never leaves the node state partially mutated.
func (n *Node) CommitBlock(blk *types.Block) error {
	n.mu.Lock()
	defer n.mu.Unlock()

	// Chain-ID binding: reject blocks from a different chain.
	if blk.Header.ChainID != n.cfg.ChainID {
		return fmt.Errorf("node: block chain ID mismatch: block=%d node=%d",
			blk.Header.ChainID, n.cfg.ChainID)
	}

	tip := n.chain[len(n.chain)-1]
	if blk.Header.Height != tip.Header.Height+1 {
		return fmt.Errorf("node: expected height %d got %d",
			tip.Header.Height+1, blk.Header.Height)
	}
	tipID := tip.Header.ID()
	if blk.Header.ParentID != tipID {
		return fmt.Errorf("node: parent hash mismatch")
	}

	// Verify TxRoot: the header must commit to exactly the transaction list
	// that is stored in the block body, protecting light-client inclusion proofs.
	expectedTxRoot := types.ComputeTxRoot(blk.Transactions)
	if blk.Header.TxRoot != expectedTxRoot {
		return fmt.Errorf("node: tx root mismatch: computed %s, header %s",
			expectedTxRoot.Hex(), blk.Header.TxRoot.Hex())
	}

	// Snapshot state before execution so we can roll back on failure.
	snap := n.world.Snapshot()

	// Validate every transaction's signature and chain binding before applying
	// state. This prevents a block with forged transactions from being accepted
	// as long as the proposer sets StateRoot accordingly.
	for _, tx := range blk.Transactions {
		if tx.ChainID != n.cfg.ChainID {
			n.world.Restore(snap)
			return fmt.Errorf("node: tx %s chain ID mismatch: tx=%d node=%d",
				tx.ID().Hex(), tx.ChainID, n.cfg.ChainID)
		}
		if err := wallet.VerifyTransaction(tx); err != nil {
			n.world.Restore(snap)
			return fmt.Errorf("node: tx %s invalid signature: %w", tx.ID().Hex(), err)
		}
	}

	newRoot := n.world.ApplyBlock(blk, 0)

	// Non-genesis blocks must declare a non-zero StateRoot that matches the
	// computed post-execution root.
	if blk.Header.Height > 0 {
		if blk.Header.StateRoot == (types.Hash32{}) {
			n.world.Restore(snap)
			return fmt.Errorf("node: block at height %d has zero state root", blk.Header.Height)
		}
		if newRoot != blk.Header.StateRoot {
			n.world.Restore(snap)
			return fmt.Errorf("node: state root mismatch: computed %s, header %s",
				newRoot.Hex(), blk.Header.StateRoot.Hex())
		}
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

// StateRoot returns the SHA-3 Merkle root of the current world state.
func (n *Node) StateRoot() types.Hash32 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.world.Root()
}

// DryRunStateRoot computes the SHA3 Merkle root that would result from
// applying txs to the current world state without mutating it.
// This is useful when constructing a block header before calling CommitBlock.
func (n *Node) DryRunStateRoot(txs []*types.Transaction) types.Hash32 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	snap := n.world.Snapshot()
	blk := &types.Block{Transactions: txs}
	root := n.world.ApplyBlock(blk, 0)
	n.world.Restore(snap)
	return root
}

// Network returns the gossip network instance, or nil for observer nodes.
func (n *Node) Network() *network.GossipNetwork { return n.net }

// ConsensusEngine returns the BFT engine, or nil for observer nodes.
func (n *Node) ConsensusEngine() *consensus.Engine { return n.engine }

// validateTx performs basic transaction validation: chain-ID binding, PQC
// signature verification, overflow-safe balance/gas checks, and nonce check.
func validateTx(tx *types.Transaction, ws *state.WorldState, chainID types.ChainID) error {
	if tx.GasLimit == 0 {
		return errors.New("node: transaction gas limit must be > 0")
	}
	// Chain-ID binding prevents cross-chain replay.
	if tx.ChainID != chainID {
		return fmt.Errorf("node: chain ID mismatch: tx=%d node=%d", tx.ChainID, chainID)
	}
	// Verify the PQC signature so unsigned/forged transactions are rejected.
	if err := wallet.VerifyTransaction(tx); err != nil {
		return fmt.Errorf("node: transaction signature invalid: %w", err)
	}
	sender := ws.Get(tx.From)

	// Overflow-safe gas cost: GasLimit × GasPrice.
	gasCost, overflow := safeMul(tx.GasLimit, tx.GasPrice)
	if overflow {
		return errors.New("node: gas cost overflow")
	}
	// Overflow-safe total: Value + gasCost.
	total, overflow := safeAdd(tx.Value, gasCost)
	if overflow {
		return errors.New("node: value + gas cost overflow")
	}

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

// safeMul returns a*b and true if the multiplication would overflow uint64.
func safeMul(a, b uint64) (uint64, bool) {
	if a == 0 || b == 0 {
		return 0, false
	}
	result := a * b
	return result, result/a != b
}

// safeAdd returns a+b and true if the addition would overflow uint64.
func safeAdd(a, b uint64) (uint64, bool) {
	result := a + b
	return result, result < a
}

// ----------------------------------------
// Light Client
// ----------------------------------------

// LightClient verifies PQC block headers and Merkle proofs without
// downloading the full blockchain state. Suitable for mobile and edge nodes.
type LightClient struct {
	mu sync.RWMutex

	chainID       types.ChainID
	trustedHeader *types.BlockHeader
	headers       map[types.BlockHeight]*types.BlockHeader
}

// NewLightClient creates a light client anchored to a trusted genesis header.
func NewLightClient(chainID types.ChainID, genesis *types.BlockHeader) *LightClient {
	lc := &LightClient{
		chainID:       chainID,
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

	// Reject headers from a different chain.
	if newHeader.ChainID != lc.chainID {
		return fmt.Errorf("light: chain ID mismatch: header=%d expected=%d",
			newHeader.ChainID, lc.chainID)
	}

	// Basic chain continuity check.
	if newHeader.Height != lc.trustedHeader.Height+1 {
		return fmt.Errorf("light: expected height %d got %d",
			lc.trustedHeader.Height+1, newHeader.Height)
	}
	trustedID := lc.trustedHeader.ID()
	if newHeader.ParentID != trustedID {
		return fmt.Errorf("light: parent hash mismatch")
	}

	// Verify commit votes, deduplicating by validator address so that
	// a vote list with duplicate entries cannot inflate voting power.
	blockID := newHeader.ID()
	var votePower int64
	counted := make(map[types.Address]struct{})
	for _, vote := range votes {
		// Skip duplicate votes from the same validator.
		if _, already := counted[vote.ValidatorAddress]; already {
			continue
		}
		val := valSet.ByAddress(vote.ValidatorAddress)
		if val == nil {
			continue
		}
		// Enforce height, round, and block ID consistency.
		if vote.BlockID != blockID || vote.Height != newHeader.Height || vote.Round != newHeader.Round {
			continue
		}
		// Require ML-DSA pre-commit signatures only.
		if vote.Sig.Scheme != types.SchemeMLDSA {
			continue
		}
		payload := vote.PreCommitPayload()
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
			counted[vote.ValidatorAddress] = struct{}{}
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
