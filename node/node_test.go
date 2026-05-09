package node_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/node"
	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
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
		ChainID:          1,
		SelfAddress:      addr,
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

	// Build an unsigned transaction. validateTx now verifies the PQC signature,
	// so an unsigned transaction must be rejected regardless of balance.
	tx := &types.Transaction{
		ChainID:  1,
		Nonce:    0,
		From:     sender,
		To:       recipient,
		Value:    100,
		GasLimit: 21000,
		GasPrice: 0,
	}

	// No signature → AddTransaction must fail.
	if err := n.AddTransaction(tx); err == nil {
		t.Fatal("expected error for unsigned transaction")
	}
}

func TestNodeCommitBlock(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, err := node.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	genesis := n.LatestBlock()
	// For height > 0, CommitBlock now requires a non-zero StateRoot that
	// matches the post-execution world-state root. For an empty block the state
	// doesn't change, so the expected root equals the current state root.
	expectedRoot := n.StateRoot()
	hdr := types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: cfg.SelfAddress,
		StateRoot:       expectedRoot,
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
		ChainID:   1,
		Height:    2,
		ParentID:  genesis.Header.ID(),
		StateRoot: n.StateRoot(),
	}
	blk := types.NewBlock(hdr, nil)
	if err := n.CommitBlock(blk); err == nil {
		t.Fatal("expected error for wrong height block")
	}
}

func TestNodeCommitBlockWrongStateRoot(t *testing.T) {
	cfg := buildNodeConfig(t, 0x01)
	n, _ := node.NewNode(cfg)
	genesis := n.LatestBlock()

	// Set a deliberately wrong StateRoot.
	var wrongRoot types.Hash32
	wrongRoot[0] = 0xFF // non-zero, but wrong
	hdr := types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: cfg.SelfAddress,
		StateRoot:       wrongRoot,
	}
	blk := types.NewBlock(hdr, nil)
	if err := n.CommitBlock(blk); err == nil {
		t.Fatal("expected error for wrong state root")
	}
	// Node height must remain 0 after the failed commit (state rolled back).
	if n.Height() != 0 {
		t.Fatalf("node height should remain 0 after failed commit, got %d", n.Height())
	}
}

func TestDryRunStateRootIsDeterministicAndNonMutating(t *testing.T) {
	cfg := buildNodeConfig(t, 0x04)
	n, err := node.NewNode(cfg)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	w, err := wallet.Generate(1, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}
	tx, err := w.BuildAndSign(&wallet.TxInput{
		To:       cfg.SelfAddress,
		Value:    0,
		GasLimit: 21_000,
		GasPrice: 0,
	})
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	beforeRoot := n.StateRoot()
	dryRoot := n.DryRunStateRoot([]*types.Transaction{tx})

	if got := n.StateRoot(); got != beforeRoot {
		t.Fatalf("DryRunStateRoot mutated world state: before=%s after=%s", beforeRoot.Hex(), got.Hex())
	}
	if n.Height() != 0 {
		t.Fatalf("DryRunStateRoot mutated chain height: got %d want 0", n.Height())
	}

	genesis := n.LatestBlock()
	blk := types.NewBlock(types.BlockHeader{
		ChainID:         1,
		Height:          1,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: cfg.SelfAddress,
	}, []*types.Transaction{tx})
	blk.Header.StateRoot = dryRoot

	if err := n.CommitBlock(blk); err != nil {
		t.Fatalf("CommitBlock with DryRunStateRoot: %v", err)
	}
	if got := n.StateRoot(); got != dryRoot {
		t.Fatalf("committed root mismatch: got %s want %s", got.Hex(), dryRoot.Hex())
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

	// Create a commit vote with a valid ML-DSA signature over the pre-commit payload.
	blockID := newHeader.ID()
	vote := types.CommitVote{
		ValidatorAddress: addr,
		BlockID:          blockID,
		Height:           1,
		Round:            0,
	}
	sig, _ := mldsa.Sign(&kp.Private, vote.PreCommitPayload())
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
