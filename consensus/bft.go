// Package consensus implements the GXQS PQC-secured BFT consensus protocol.
//
// The protocol follows a three-phase pipeline:
//
//  1. Proposal – the designated proposer assembles a block and broadcasts
//     it signed with ML-DSA.
//  2. Pre-Vote – validators verify the proposal and broadcast a pre-vote.
//  3. Pre-Commit – on ≥ 2/3 pre-votes, validators broadcast a pre-commit.
//  4. Finalization – on ≥ 2/3 pre-commits, the block is considered final.
//
// All messages are signed with ML-DSA-65 and verified before processing.
// Target metrics: 300–500 ms block time, ≤ 2 s deterministic finality.
package consensus

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// Step enumerates the phases of a single BFT round.
type Step uint8

const (
	StepPropose Step = iota
	StepPreVote
	StepPreCommit
	StepFinal
)

// ErrInvalidSignature is returned when a message carries an invalid PQC signature.
var ErrInvalidSignature = errors.New("consensus: invalid PQC signature")

// ErrInvalidProposer is returned when the proposal comes from the wrong proposer.
var ErrInvalidProposer = errors.New("consensus: invalid proposer")

// Message is the base interface for all consensus protocol messages.
type Message interface {
	msgType() string
}

// ProposalMsg carries a proposed block from the designated proposer.
type ProposalMsg struct {
	Block     *types.Block
	Signature types.PQCSignature
}

func (m *ProposalMsg) msgType() string { return "proposal" }

// PreVoteMsg carries a validator's pre-vote for a block ID.
type PreVoteMsg struct {
	Vote      types.CommitVote
	Signature types.PQCSignature
}

func (m *PreVoteMsg) msgType() string { return "prevote" }

// PreCommitMsg carries a validator's pre-commit vote for a finalized block ID.
type PreCommitMsg struct {
	Vote      types.CommitVote
	Signature types.PQCSignature
}

func (m *PreCommitMsg) msgType() string { return "precommit" }

// RoundState tracks the state of one BFT round.
type RoundState struct {
	Height     types.BlockHeight
	Round      uint32
	Step       Step
	Proposal   *types.Block
	PreVotes   map[types.Address]types.CommitVote
	PreCommits map[types.Address]types.CommitVote
}

// Engine is the GXQS PQC-BFT consensus engine.
// It drives state transitions for a single validator node.
type Engine struct {
	mu sync.Mutex

	chainID      types.ChainID
	valSet       *types.ValidatorSet
	selfAddress  types.Address
	selfPrivKey  *mldsa.PrivateKey
	selfPubKey   *mldsa.PublicKey
	currentState *RoundState

	// finalizedBlocks receives blocks that have achieved 2/3 pre-commit quorum.
	finalizedBlocks chan *types.Block

	// blockTimeTarget is the desired block interval (default 400 ms).
	blockTimeTarget time.Duration
}

// NewEngine creates a new consensus engine for a validator.
func NewEngine(
	chainID types.ChainID,
	valSet *types.ValidatorSet,
	selfAddress types.Address,
	privKey *mldsa.PrivateKey,
	pubKey *mldsa.PublicKey,
) *Engine {
	return &Engine{
		chainID:         chainID,
		valSet:          valSet,
		selfAddress:     selfAddress,
		selfPrivKey:     privKey,
		selfPubKey:      pubKey,
		finalizedBlocks: make(chan *types.Block, 64),
		blockTimeTarget: 400 * time.Millisecond,
	}
}

// FinalizedBlocks returns a channel that delivers finalized blocks.
func (e *Engine) FinalizedBlocks() <-chan *types.Block {
	return e.finalizedBlocks
}

// StartHeight initialises the engine for the given height and round.
func (e *Engine) StartHeight(height types.BlockHeight, round uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.currentState = &RoundState{
		Height:     height,
		Round:      round,
		Step:       StepPropose,
		PreVotes:   make(map[types.Address]types.CommitVote),
		PreCommits: make(map[types.Address]types.CommitVote),
	}
}

// HandleProposal processes an incoming ProposalMsg.
// Returns the signed pre-vote message to broadcast, or an error.
func (e *Engine) HandleProposal(msg *ProposalMsg) (*PreVoteMsg, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.currentState
	if st == nil || st.Step != StepPropose {
		return nil, errors.New("consensus: not in propose step")
	}

	blk := msg.Block
	hdr := blk.Header

	// Verify the proposer is correct for this height/round.
	expectedProposer := e.valSet.Proposer(st.Height, st.Round)
	if expectedProposer == nil {
		return nil, errors.New("consensus: empty validator set")
	}
	if hdr.ProposerAddress != expectedProposer.Address {
		return nil, fmt.Errorf("%w: got %s want %s",
			ErrInvalidProposer, hdr.ProposerAddress, expectedProposer.Address)
	}

	// Verify the proposer's ML-DSA signature over the proposal.
	blockID := hdr.ID()
	payload := types.ProposerPayload(blockID, st.Height, st.Round)
	if err := verifyMLDSA(msg.Signature, payload, expectedProposer.MLDSAPublicKey); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}

	st.Proposal = blk
	st.Step = StepPreVote

	// Build and sign a pre-vote.
	return e.buildPreVote(blockID, st.Height, st.Round)
}

// HandlePreVote processes an incoming PreVoteMsg.
// Once ≥ 2/3 pre-votes accumulate for the current proposal, returns the
// pre-commit message to broadcast.
func (e *Engine) HandlePreVote(msg *PreVoteMsg) (*PreCommitMsg, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.currentState
	if st == nil {
		return nil, errors.New("consensus: not started")
	}

	// Only accept pre-votes during the pre-vote phase.
	if st.Step != StepPreVote {
		return nil, fmt.Errorf("consensus: received pre-vote in wrong step %d", st.Step)
	}
	// Require a proposal before accepting pre-votes so that votes are always
	// bound to a concrete block ID.
	if st.Proposal == nil {
		return nil, errors.New("consensus: cannot accept pre-votes: no proposal established")
	}

	vote := msg.Vote

	// Validate that the vote matches the current height and round.
	if vote.Height != st.Height || vote.Round != st.Round {
		return nil, fmt.Errorf("consensus: pre-vote height/round mismatch (got %d/%d want %d/%d)",
			vote.Height, vote.Round, st.Height, st.Round)
	}

	// Validate that the vote is for the current proposal's block ID.
	if vote.BlockID != st.Proposal.Header.ID() {
		return nil, fmt.Errorf("consensus: pre-vote block ID mismatch")
	}

	val := e.valSet.ByAddress(vote.ValidatorAddress)
	if val == nil {
		return nil, fmt.Errorf("consensus: unknown validator %s", vote.ValidatorAddress)
	}

	// Verify PQC signature using the pre-vote domain-separated payload.
	if err := verifyMLDSA(msg.Signature, vote.PreVotePayload(), val.MLDSAPublicKey); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}

	st.PreVotes[vote.ValidatorAddress] = vote

	// Check for 2/3+ pre-vote quorum using HasQuorum for consistency.
	if e.valSet.HasQuorum(e.preVotePower(st)) {
		st.Step = StepPreCommit
		blockID := st.Proposal.Header.ID()
		return e.buildPreCommit(blockID, st.Height, st.Round)
	}
	return nil, nil
}

// HandlePreCommit processes an incoming PreCommitMsg.
// Once ≥ 2/3 pre-commits accumulate for the current proposal, the block is
// finalised and sent to FinalizedBlocks().
func (e *Engine) HandlePreCommit(msg *PreCommitMsg) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.currentState
	if st == nil {
		return errors.New("consensus: not started")
	}

	// Only accept pre-commits during the pre-commit phase.
	if st.Step != StepPreCommit {
		return fmt.Errorf("consensus: received pre-commit in wrong step %d", st.Step)
	}
	// Require a proposal before accepting pre-commits.
	if st.Proposal == nil {
		return errors.New("consensus: cannot accept pre-commits: no proposal established")
	}

	vote := msg.Vote

	// Validate that the pre-commit matches the current height and round.
	if vote.Height != st.Height || vote.Round != st.Round {
		return fmt.Errorf("consensus: pre-commit height/round mismatch (got %d/%d want %d/%d)",
			vote.Height, vote.Round, st.Height, st.Round)
	}

	// Validate that the pre-commit is for the current proposal's block ID.
	if vote.BlockID != st.Proposal.Header.ID() {
		return fmt.Errorf("consensus: pre-commit block ID mismatch")
	}

	val := e.valSet.ByAddress(vote.ValidatorAddress)
	if val == nil {
		return fmt.Errorf("consensus: unknown validator %s", vote.ValidatorAddress)
	}

	if err := verifyMLDSA(msg.Signature, vote.PreCommitPayload(), val.MLDSAPublicKey); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}

	st.PreCommits[vote.ValidatorAddress] = vote

	// Check for 2/3+ pre-commit quorum using HasQuorum for consistency.
	if e.valSet.HasQuorum(e.preCommitPower(st)) {
		st.Step = StepFinal
		// Attach commits to the block.
		commits := make([]types.CommitVote, 0, len(st.PreCommits))
		for _, c := range st.PreCommits {
			commits = append(commits, c)
		}
		st.Proposal.Commits = commits

		select {
		case e.finalizedBlocks <- st.Proposal:
		default:
		}
	}
	return nil
}

// buildPreVote creates a signed pre-vote for the given block.
func (e *Engine) buildPreVote(blockID types.BlockID, height types.BlockHeight, round uint32) (*PreVoteMsg, error) {
	vote := types.CommitVote{
		ValidatorAddress: e.selfAddress,
		BlockID:          blockID,
		Height:           height,
		Round:            round,
	}
	sig, err := mldsa.Sign(e.selfPrivKey, vote.PreVotePayload())
	if err != nil {
		return nil, err
	}
	pqcSig := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: e.selfPubKey.Bytes(),
		Signature: sig[:],
	}
	return &PreVoteMsg{Vote: vote, Signature: pqcSig}, nil
}

// buildPreCommit creates a signed pre-commit for the given block.
func (e *Engine) buildPreCommit(blockID types.BlockID, height types.BlockHeight, round uint32) (*PreCommitMsg, error) {
	vote := types.CommitVote{
		ValidatorAddress: e.selfAddress,
		BlockID:          blockID,
		Height:           height,
		Round:            round,
	}
	sig, err := mldsa.Sign(e.selfPrivKey, vote.PreCommitPayload())
	if err != nil {
		return nil, err
	}
	pqcSig := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: e.selfPubKey.Bytes(),
		Signature: sig[:],
	}
	return &PreCommitMsg{Vote: vote, Signature: pqcSig}, nil
}

// preVotePower sums the voting power of validators that have cast a pre-vote.
func (e *Engine) preVotePower(st *RoundState) int64 {
	var power int64
	for addr := range st.PreVotes {
		if v := e.valSet.ByAddress(addr); v != nil {
			power += v.VotingPower
		}
	}
	return power
}

// preCommitPower sums the voting power of validators that have cast a pre-commit.
func (e *Engine) preCommitPower(st *RoundState) int64 {
	var power int64
	for addr := range st.PreCommits {
		if v := e.valSet.ByAddress(addr); v != nil {
			power += v.VotingPower
		}
	}
	return power
}

// verifyMLDSA verifies an ML-DSA signature carried in a PQCSignature.
// pubKeyBytes is the validator's registered public key; it must have exactly
// PublicKeySize bytes. A mismatch between the message-embedded key and the
// registered key is rejected so that the registered key always takes precedence.
func verifyMLDSA(sig types.PQCSignature, payload, pubKeyBytes []byte) error {
	if sig.Scheme != types.SchemeMLDSA {
		return fmt.Errorf("consensus: unexpected signature scheme %d", sig.Scheme)
	}
	var pub mldsa.PublicKey
	if len(sig.PublicKey) != mldsa.PublicKeySize {
		return fmt.Errorf("consensus: wrong public key length %d", len(sig.PublicKey))
	}
	copy(pub[:], sig.PublicKey)

	// Cross-check against the registered key for the validator.  A missing or
	// wrong-length registered key is treated as an error to prevent bypassing
	// identity binding via a malformed validator record.
	if len(pubKeyBytes) != mldsa.PublicKeySize {
		return fmt.Errorf("consensus: registered key has wrong length %d", len(pubKeyBytes))
	}
	var registeredPub mldsa.PublicKey
	copy(registeredPub[:], pubKeyBytes)
	if pub != registeredPub {
		return errors.New("consensus: public key mismatch")
	}

	var mlSig mldsa.Signature
	if len(sig.Signature) != mldsa.SignatureSize {
		return fmt.Errorf("consensus: wrong signature length %d", len(sig.Signature))
	}
	copy(mlSig[:], sig.Signature)
	return mldsa.Verify(&pub, payload, mlSig)
}
