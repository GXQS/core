package node_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/node"
	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

func buildNodeConfig(t *testing.T, seed byte) node.Config {
	t.Helper()
	s := [mldsa.SeedSize]byte{seed}
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := types.DeriveAddress(kp.Public[:])
	return node.Config{
		ChainID:     1,
		SelfAddress: addr,
		ValidatorPrivKey: &kp.Private,
		ValidatorPubKey:  &kp.Public,
		InitialValidators: []*types.Validator{
			{
				Address:        addr,
				MLDSAPublicKey: kp.Public[:],
				VotingPower:    100,
				Status:         types.ValidatorActive,
			},
		},
	}
}

func TestNodeInitialization(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, err := node.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	if n.Height() != 0 {
		t.Fatalf("expected height 0 (genesis), got %d", n.Height())
	}

	genesis := n.LatestBlock()
	if genesis == nil {
		t.Fatal("genesis block is nil")
	}
	if genesis.Header.Height != 0 {
		t.Fatalf("genesis height should be 0, got %d", genesis.Header.Height)
	}
}

func TestNodeAddTransaction(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, err := node.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	// Fund the sender address in the world state.
	sender := types.Address{0xAB}
	recipient := types.Address{0xCD}

	// Inject balance directly (in production this would be via genesis state).
	// We use AccountState to pre-fund.
	// Since we can't reach the private world state from the node directly,
	// we test with a zero-balance sender (should fail validation).
	tx := &types.Transaction{
		ChainID:  1,
		Nonce:    0,
		From:     sender,
		To:       recipient,
		Value:    100,
		GasLimit: 21000,
		GasPrice: 0,
	}

	// Sender has no balance, so AddTransaction should fail.
	if err := n.AddTransaction(tx); err == nil {
		t.Fatal("expected error for underfunded sender")
	}
}

func TestNodeCommitBlock(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, err := node.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	genesis := n.LatestBlock()
	hdr := types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: cfg.SelfAddress,
	}
	blk := types.NewBlock(hdr, nil)

	if err := n.CommitBlock(blk); err != nil {
		t.Fatalf("CommitBlock: %v", err)
	}

	if n.Height() != 1 {
		t.Fatalf("expected height 1 after commit, got %d", n.Height())
	}

	retrieved, err := n.BlockByHeight(1)
	if err != nil {
		t.Fatalf("BlockByHeight(1): %v", err)
	}
	if retrieved.Header.Height != 1 {
		t.Fatalf("unexpected height: %d", retrieved.Header.Height)
	}
}

func TestNodeCommitBlockWrongHeight(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, _ := node.NewNode(cfg)
	genesis := n.LatestBlock()

	// Skip height 1 and try to commit height 2.
	hdr := types.BlockHeader{
		ChainID:  1,
		Height:   2,
		ParentID: genesis.Header.ID(),
	}
	blk := types.NewBlock(hdr, nil)
	if err := n.CommitBlock(blk); err == nil {
		t.Fatal("expected error for wrong height block")
	}
}

func TestLightClientUpdateHeader(t *testing.T) {
	s := [mldsa.SeedSize]byte{0x01}
	kp, _ := mldsa.GenerateKey(s)
	addr := types.DeriveAddress(kp.Public[:])

	val := &types.Validator{
		Address:        addr,
		MLDSAPublicKey: kp.Public[:],
		VotingPower:    100,
		Status:         types.ValidatorActive,
	}
	valSet := types.NewValidatorSet([]*types.Validator{val})

	genesis := &types.BlockHeader{
		ChainID: 1,
		Height:  0,
	}
	lc := node.NewLightClient(1, genesis)

	if lc.TrustedHeight() != 0 {
		t.Fatalf("expected trusted height 0, got %d", lc.TrustedHeight())
	}

	// Build block 1.
	newHeader := &types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.ID(),
		ProposerAddress: addr,
	}

	// Create a commit vote with a valid ML-DSA signature.
	blockID := newHeader.ID()
	vote := types.CommitVote{
		ValidatorAddress: addr,
		BlockID:          blockID,
		Height:           1,
		Round:            0,
	}
	sig, _ := mldsa.Sign(&kp.Private, vote.VotePayload())
	vote.Sig = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public[:],
		Signature: sig[:],
	}

	if err := lc.UpdateHeader(newHeader, []types.CommitVote{vote}, valSet); err != nil {
		t.Fatalf("UpdateHeader: %v", err)
	}

	if lc.TrustedHeight() != 1 {
		t.Fatalf("expected trusted height 1, got %d", lc.TrustedHeight())
	}
}

func TestLightClientVerifyStateProof(t *testing.T) {
	ws := state.NewWorldState()
	addr := types.Address{0x42}
	ws.Set(addr, state.AccountState{Balance: 1000})
	root := ws.Root()

	stateHeader := &types.BlockHeader{
		ChainID:   1,
		Height:    0,
		StateRoot: root,
	}
	lc := node.NewLightClient(1, stateHeader)

	proof, err := ws.GenerateProof(addr)
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}

	if !lc.VerifyStateProof(proof) {
		t.Fatal("state proof verification failed")
	}
}
