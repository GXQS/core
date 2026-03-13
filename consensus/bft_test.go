package consensus_test

import (
	"testing"

	"github.com/gxqs/core/consensus"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// buildValidator creates a validator with fresh ML-DSA keys.
func buildValidator(t *testing.T, seed byte, power int64, moniker string) (*types.Validator, *mldsa.PrivateKey, *mldsa.PublicKey) {
	t.Helper()
	s := [mldsa.SeedSize]byte{}
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := types.DeriveAddress(kp.Public[:])
	v := &types.Validator{
		Address:        addr,
		MLDSAPublicKey: kp.Public[:],
		VotingPower:    power,
		Status:         types.ValidatorActive,
		Moniker:        moniker,
	}
	return v, &kp.Private, &kp.Public
}

func TestConsensusRoundHappyPath(t *testing.T) {
	// Three validators with equal voting power.
	v1, priv1, pub1 := buildValidator(t, 0x01, 100, "alice")
	v2, priv2, pub2 := buildValidator(t, 0x02, 100, "bob")
	v3, priv3, pub3 := buildValidator(t, 0x03, 100, "carol")

	valSet := types.NewValidatorSet([]*types.Validator{v1, v2, v3})

	height := types.BlockHeight(1)
	round := uint32(0)

	// Determine the actual proposer for height=1, round=0.
	// index = (1+0)%3 = 1 → the second validator in the power-sorted set.
	// All three validators have equal power (100), so stable sort preserves
	// insertion order; index 1 is v2 ("bob").
	proposer := valSet.Proposer(height, round)
	if proposer == nil {
		t.Fatal("no proposer selected")
	}

	// Pick the right private key for the proposer.
	var proposerPriv *mldsa.PrivateKey
	var proposerPub *mldsa.PublicKey
	switch proposer.Address {
	case v1.Address:
		proposerPriv, proposerPub = priv1, pub1
	case v2.Address:
		proposerPriv, proposerPub = priv2, pub2
	case v3.Address:
		proposerPriv, proposerPub = priv3, pub3
	default:
		t.Fatalf("unknown proposer %s", proposer.Address)
	}

	// Build a proposal block.
	genesis := types.GenesisBlock(1, proposer.Address)
	hdr := types.BlockHeader{
		ChainID:         1,
		Height:          height,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: proposer.Address,
		Round:           round,
	}
	block := types.NewBlock(hdr, nil)
	blockID := block.Header.ID()

	// Sign the proposal.
	payload := types.ProposerPayload(blockID, height, round)
	sig, err := mldsa.Sign(proposerPriv, payload)
	if err != nil {
		t.Fatalf("proposal sign: %v", err)
	}
	proposal := &consensus.ProposalMsg{
		Block: block,
		Signature: types.PQCSignature{
			Scheme:    types.SchemeMLDSA,
			PublicKey: proposerPub.Bytes(),
			Signature: sig[:],
		},
	}

	// Engine for a non-proposer validator.
	var nonProposerPriv *mldsa.PrivateKey
	var nonProposerPub *mldsa.PublicKey
	var nonProposerAddr types.Address
	for _, v := range []*types.Validator{v1, v2, v3} {
		if v.Address != proposer.Address {
			switch v.Address {
			case v1.Address:
				nonProposerPriv, nonProposerPub = priv1, pub1
			case v2.Address:
				nonProposerPriv, nonProposerPub = priv2, pub2
			case v3.Address:
				nonProposerPriv, nonProposerPub = priv3, pub3
			}
			nonProposerAddr = v.Address
			break
		}
	}

	eng := consensus.NewEngine(1, valSet, nonProposerAddr, nonProposerPriv, nonProposerPub)
	eng.StartHeight(height, round)

	// Handle the proposal.
	preVoteMsg, err := eng.HandleProposal(proposal)
	if err != nil {
		t.Fatalf("HandleProposal: %v", err)
	}
	if preVoteMsg == nil {
		t.Fatal("expected pre-vote message from HandleProposal")
	}

	// Build pre-vote messages from all three validators.
	buildVote := func(addr types.Address, priv *mldsa.PrivateKey, pub *mldsa.PublicKey) *consensus.PreVoteMsg {
		vote := types.CommitVote{
			ValidatorAddress: addr,
			BlockID:          blockID,
			Height:           height,
			Round:            round,
		}
		s, _ := mldsa.Sign(priv, vote.PreVotePayload())
		return &consensus.PreVoteMsg{
			Vote: vote,
			Signature: types.PQCSignature{
				Scheme:    types.SchemeMLDSA,
				PublicKey: pub.Bytes(),
				Signature: s[:],
			},
		}
	}

	preCommitMsg, err := eng.HandlePreVote(buildVote(v1.Address, priv1, pub1))
	if err != nil {
		t.Fatalf("HandlePreVote v1: %v", err)
	}
	// One pre-vote is insufficient for quorum with power 100/300.
	if preCommitMsg != nil {
		t.Fatal("should not have quorum with only 1 pre-vote")
	}

	preCommitMsg, err = eng.HandlePreVote(buildVote(v2.Address, priv2, pub2))
	if err != nil {
		t.Fatalf("HandlePreVote v2: %v", err)
	}
	// Two votes (200/300 = exactly 2/3) should NOT yet achieve quorum (need strictly > 2/3).
	if preCommitMsg != nil {
		t.Fatal("should not have quorum with only 200/300 power (need strictly > 2/3)")
	}

	preCommitMsg, err = eng.HandlePreVote(buildVote(v3.Address, priv3, pub3))
	if err != nil {
		t.Fatalf("HandlePreVote v3: %v", err)
	}
	// Three votes (300/300 > 2/3) should now achieve quorum.
	if preCommitMsg == nil {
		t.Fatal("expected pre-commit after all three validators pre-voted")
	}

	// Build pre-commits from all validators.
	buildCommit := func(addr types.Address, priv *mldsa.PrivateKey, pub *mldsa.PublicKey) *consensus.PreCommitMsg {
		vote := types.CommitVote{
			ValidatorAddress: addr,
			BlockID:          blockID,
			Height:           height,
			Round:            round,
		}
		s, _ := mldsa.Sign(priv, vote.PreCommitPayload())
		return &consensus.PreCommitMsg{
			Vote: vote,
			Signature: types.PQCSignature{
				Scheme:    types.SchemeMLDSA,
				PublicKey: pub.Bytes(),
				Signature: s[:],
			},
		}
	}

	if err := eng.HandlePreCommit(buildCommit(v1.Address, priv1, pub1)); err != nil {
		t.Fatalf("HandlePreCommit v1: %v", err)
	}
	if err := eng.HandlePreCommit(buildCommit(v2.Address, priv2, pub2)); err != nil {
		t.Fatalf("HandlePreCommit v2: %v", err)
	}
	if err := eng.HandlePreCommit(buildCommit(v3.Address, priv3, pub3)); err != nil {
		t.Fatalf("HandlePreCommit v3: %v", err)
	}

	// After 2/3 pre-commits, the block should be finalized.
	select {
	case finalized := <-eng.FinalizedBlocks():
		if finalized.Header.Height != height {
			t.Fatalf("finalized block height mismatch: got %d want %d",
				finalized.Header.Height, height)
		}
	default:
		t.Fatal("block not finalized after quorum pre-commits")
	}
}

func TestConsensusRejectsWrongProposer(t *testing.T) {
	v1, priv1, pub1 := buildValidator(t, 0x01, 100, "alice")
	v2, _, _ := buildValidator(t, 0x02, 100, "bob")

	valSet := types.NewValidatorSet([]*types.Validator{v1, v2})
	eng := consensus.NewEngine(1, valSet, v1.Address, priv1, pub1)
	eng.StartHeight(1, 0)

	// v1 tries to propose, but the proposer for height=1,round=0 might be v2.
	proposer := valSet.Proposer(1, 0)
	if proposer == nil {
		t.Skip("no proposer")
	}
	if proposer.Address == v1.Address {
		t.Skip("v1 is the actual proposer, skip wrong-proposer test")
	}

	// v1 creates a proposal impersonating itself.
	genesis := types.GenesisBlock(1, v1.Address)
	hdr := types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: v1.Address, // wrong proposer
		Round:           0,
	}
	block := types.NewBlock(hdr, nil)
	blockID := block.Header.ID()
	payload := types.ProposerPayload(blockID, 1, 0)
	sig, _ := mldsa.Sign(priv1, payload)

	proposal := &consensus.ProposalMsg{
		Block: block,
		Signature: types.PQCSignature{
			Scheme:    types.SchemeMLDSA,
			PublicKey: pub1.Bytes(),
			Signature: sig[:],
		},
	}

	_, err := eng.HandleProposal(proposal)
	if err == nil {
		t.Fatal("expected error for wrong proposer")
	}
}
