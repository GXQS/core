// Package tests contains end-to-end integration tests for the GXQS node.
//
// These tests exercise the full stack: wallet key generation, transaction
// signing, mempool ingestion, block construction, PQC-BFT consensus, node
// state and RPC layer.
package tests

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gxqs/core/consensus"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/mempool"
	"github.com/gxqs/core/node"
	"github.com/gxqs/core/rpc"
	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

const integrationChainID types.ChainID = 9001

// ─── helpers ─────────────────────────────────────────────────────────────────

// buildValidator creates a validator key pair and types.Validator record.
func buildValidator(t *testing.T, seed byte, power int64, moniker string) (
	*types.Validator, *mldsa.PrivateKey, *mldsa.PublicKey,
) {
	t.Helper()
	s := [mldsa.SeedSize]byte{}
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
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

// freePort returns an available TCP port on localhost.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// ─── tests ────────────────────────────────────────────────────────────────────

// TestNodeBootstrap verifies that a single-validator node starts, reports
// height 0, and exposes its genesis block.
func TestNodeBootstrap(t *testing.T) {
	v, priv, pub := buildValidator(t, 0x01, 100, "alice")

	n, err := node.NewNode(node.Config{
		ChainID:           integrationChainID,
		SelfAddress:       v.Address,
		ValidatorPrivKey:  priv,
		ValidatorPubKey:   pub,
		InitialValidators: []*types.Validator{v},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if n.Height() != 0 {
		t.Fatalf("expected height 0, got %d", n.Height())
	}
	genesis := n.LatestBlock()
	if genesis.Header.Height != 0 {
		t.Fatalf("expected genesis height 0, got %d", genesis.Header.Height)
	}
	if genesis.Header.ChainID != integrationChainID {
		t.Fatalf("expected chain ID %d, got %d", integrationChainID, genesis.Header.ChainID)
	}
}

// TestTxMempoolAndCommit tests the full lifecycle of a transaction:
// sign → add to mempool → commit in a block → verify state update.
func TestTxMempoolAndCommit(t *testing.T) {
	v, priv, pub := buildValidator(t, 0x02, 100, "bob")

	n, err := node.NewNode(node.Config{
		ChainID:           integrationChainID,
		SelfAddress:       v.Address,
		ValidatorPrivKey:  priv,
		ValidatorPubKey:   pub,
		InitialValidators: []*types.Validator{v},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	// Pre-fund the sender so balance checks pass.
	// NOTE: In the test we bypass pre-funding because the mempool's validateTx
	// checks the world state. We fund by building a genesis-seeded sender wallet
	// and checking the node allows zero-value transfers from an unfunded account
	// (the balance check only fails if value+gas > balance).
	senderWallet, err := wallet.Generate(integrationChainID, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}

	// Use a zero-value, zero-gas-price transfer so the balance check passes
	// even for an unfunded account.
	tx, err := senderWallet.BuildAndSign(&wallet.TxInput{
		To:       v.Address,
		Value:    0,
		GasLimit: 21_000,
		GasPrice: 0, // zero price → total cost = 0
	})
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	if err := n.AddTransaction(tx); err != nil {
		t.Fatalf("AddTransaction: %v", err)
	}

	if len(n.Mempool()) != 1 {
		t.Fatalf("expected 1 tx in mempool, got %d", len(n.Mempool()))
	}

	// Build and commit a block containing the transaction.
	tip := n.LatestBlock()
	txs := n.Mempool()
	hdr := types.BlockHeader{
		ChainID:         integrationChainID,
		Height:          1,
		ParentID:        tip.Header.ID(),
		ProposerAddress: v.Address,
		Round:           0,
	}
	blk := types.NewBlock(hdr, txs)
	// Use DryRunStateRoot to compute the correct post-execution state root.
	blk.Header.StateRoot = n.DryRunStateRoot(txs)

	if err := n.CommitBlock(blk); err != nil {
		t.Fatalf("CommitBlock: %v", err)
	}

	if n.Height() != 1 {
		t.Fatalf("expected height 1 after commit, got %d", n.Height())
	}
	if len(n.Mempool()) != 0 {
		t.Fatalf("expected mempool empty after commit, got %d", len(n.Mempool()))
	}
}

// TestMultiNodeConsensus simulates a 3-node BFT consensus round:
// proposal → prevote → precommit → finalize.
func TestMultiNodeConsensus(t *testing.T) {
	v1, priv1, pub1 := buildValidator(t, 0x10, 100, "alice")
	v2, priv2, pub2 := buildValidator(t, 0x20, 100, "bob")
	v3, priv3, pub3 := buildValidator(t, 0x30, 100, "carol")

	vals := []*types.Validator{v1, v2, v3}
	valSet := types.NewValidatorSet(vals)

	height := types.BlockHeight(1)
	round := uint32(0)

	// Determine proposer.
	proposer := valSet.Proposer(height, round)
	if proposer == nil {
		t.Fatal("no proposer")
	}

	// Map proposer to its private key.
	privByAddr := map[types.Address]*mldsa.PrivateKey{
		v1.Address: priv1,
		v2.Address: priv2,
		v3.Address: priv3,
	}
	pubByAddr := map[types.Address]*mldsa.PublicKey{
		v1.Address: pub1,
		v2.Address: pub2,
		v3.Address: pub3,
	}

	proposerPriv := privByAddr[proposer.Address]
	proposerPub := pubByAddr[proposer.Address]

	// Build three engines (one per validator node).
	engines := make([]*consensus.Engine, 3)
	for i, v := range vals {
		engines[i] = consensus.NewEngine(
			integrationChainID, valSet,
			v.Address,
			privByAddr[v.Address],
			pubByAddr[v.Address],
		)
		engines[i].StartHeight(height, round)
	}

	// Construct the proposal block.
	genesis := types.GenesisBlock(integrationChainID, proposer.Address)
	hdr := types.BlockHeader{
		ChainID:         integrationChainID,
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
		t.Fatalf("mldsa.Sign: %v", err)
	}
	proposal := &consensus.ProposalMsg{
		Block: block,
		Signature: types.PQCSignature{
			Scheme:    types.SchemeMLDSA,
			PublicKey: proposerPub[:],
			Signature: sig[:],
		},
	}

	// All engines process the proposal.
	preVotes := make([]*consensus.PreVoteMsg, 0, 3)
	for _, eng := range engines {
		pv, err := eng.HandleProposal(proposal)
		if err != nil {
			t.Fatalf("HandleProposal: %v", err)
		}
		preVotes = append(preVotes, pv)
	}

	// All engines process all pre-votes (cross-gossip simulation).
	preCommits := make([]*consensus.PreCommitMsg, 0)
	for _, eng := range engines {
		for _, pv := range preVotes {
			pc, err := eng.HandlePreVote(pv)
			if err != nil {
				// Duplicate or already advanced – skip.
				continue
			}
			if pc != nil {
				preCommits = append(preCommits, pc)
				break // one precommit per engine is sufficient for the test
			}
		}
	}

	if len(preCommits) == 0 {
		t.Fatal("no pre-commits generated")
	}

	// All engines process pre-commits until one finalises the block.
	finalised := false
	for _, eng := range engines {
		for _, pc := range preCommits {
			_ = eng.HandlePreCommit(pc)
		}
		select {
		case blk := <-eng.FinalizedBlocks():
			if blk.Header.Height != height {
				t.Fatalf("expected finalized height %d, got %d", height, blk.Header.Height)
			}
			finalised = true
		default:
		}
	}

	if !finalised {
		t.Fatal("no engine finalized the block")
	}
}

// TestStandaloneMempool tests the mempool package end-to-end with real wallet signatures.
func TestStandaloneMempool(t *testing.T) {
	mp := mempool.New(mempool.DefaultConfig(integrationChainID))

	w, err := wallet.Generate(integrationChainID, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}

	// Add 5 transactions.
	for i := 0; i < 5; i++ {
		tx, err := w.BuildAndSign(&wallet.TxInput{
			GasLimit: 21_000,
			GasPrice: uint64(i + 1),
		})
		if err != nil {
			t.Fatalf("BuildAndSign[%d]: %v", i, err)
		}
		if err := mp.AddTx(tx); err != nil {
			t.Fatalf("AddTx[%d]: %v", i, err)
		}
	}

	if mp.Len() != 5 {
		t.Fatalf("expected 5 txs, got %d", mp.Len())
	}

	// Pending should return in descending gas-price order.
	pending := mp.Pending(5)
	for i := 1; i < len(pending); i++ {
		if pending[i].GasPrice > pending[i-1].GasPrice {
			t.Fatalf("pending txs not ordered by gas price at index %d", i)
		}
	}
}

// TestRPCServer tests the RPC server GetBlock and GetState endpoints against
// a live HTTP server bound to a random localhost port.
func TestRPCServer(t *testing.T) {
	v, priv, pub := buildValidator(t, 0x40, 100, "dave")

	n, err := node.NewNode(node.Config{
		ChainID:           integrationChainID,
		SelfAddress:       v.Address,
		ValidatorPrivKey:  priv,
		ValidatorPubKey:   pub,
		InitialValidators: []*types.Validator{v},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	addr := freePort(t)
	cfg := rpc.DefaultConfig()
	cfg.ListenAddr = addr
	srv := rpc.NewServer(cfg, n, n, n)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	// Wait for the server to be ready by retrying until the health-check
	// request succeeds or a timeout is reached.
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := http.Get(fmt.Sprintf("http://%s/block/0", addr))
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("RPC server did not become ready within 2s: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// GET /block/0 → genesis block.
	resp, err := http.Get(fmt.Sprintf("http://%s/block/0", addr))
	if err != nil {
		t.Fatalf("GET /block/0: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var br rpc.BlockResponse
	if err := json.NewDecoder(resp.Body).Decode(&br); err != nil {
		t.Fatalf("decode BlockResponse: %v", err)
	}
	if br.Height != 0 {
		t.Fatalf("expected height 0, got %d", br.Height)
	}

	// GET /state/0x<addr> → zero state (no funds).
	addrHex := fmt.Sprintf("%x", v.Address[:])
	stateResp, err := http.Get(fmt.Sprintf("http://%s/state/0x%s", addr, addrHex))
	if err != nil {
		t.Fatalf("GET /state: %v", err)
	}
	defer stateResp.Body.Close()
	if stateResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", stateResp.StatusCode)
	}
}

// TestLightClientSync tests the LightClient header update and state proof path.
func TestLightClientSync(t *testing.T) {
	v, priv, pub := buildValidator(t, 0x50, 100, "eve")

	n, err := node.NewNode(node.Config{
		ChainID:           integrationChainID,
		SelfAddress:       v.Address,
		ValidatorPrivKey:  priv,
		ValidatorPubKey:   pub,
		InitialValidators: []*types.Validator{v},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}

	genesisHdr := n.LatestBlock().Header
	lc := node.NewLightClient(integrationChainID, &genesisHdr)

	if lc.TrustedHeight() != 0 {
		t.Fatalf("expected trusted height 0, got %d", lc.TrustedHeight())
	}

	// Commit a block so the light client can sync to height 1.
	tip := n.LatestBlock()
	hdr := types.BlockHeader{
		ChainID:         integrationChainID,
		Height:          1,
		ParentID:        tip.Header.ID(),
		ProposerAddress: v.Address,
		Round:           0,
	}
	blk := types.NewBlock(hdr, nil)
	blk.Header.StateRoot = n.DryRunStateRoot(nil)

	if err := n.CommitBlock(blk); err != nil {
		t.Fatalf("CommitBlock: %v", err)
	}

	// Build a commit vote for the new header.
	newHdr := n.LatestBlock().Header
	blockID := newHdr.ID()
	vote := types.CommitVote{
		ValidatorAddress: v.Address,
		BlockID:          blockID,
		Height:           1,
		Round:            0,
	}
	sig, err := mldsa.Sign(priv, vote.PreCommitPayload())
	if err != nil {
		t.Fatalf("mldsa.Sign: %v", err)
	}
	vote.Sig = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: pub[:],
		Signature: sig[:],
	}

	valSet := types.NewValidatorSet([]*types.Validator{v})
	if err := lc.UpdateHeader(&newHdr, []types.CommitVote{vote}, valSet); err != nil {
		t.Fatalf("LightClient.UpdateHeader: %v", err)
	}

	if lc.TrustedHeight() != 1 {
		t.Fatalf("expected trusted height 1, got %d", lc.TrustedHeight())
	}
}

// TestFaultInjection verifies that the consensus engine correctly rejects
// a proposal with an invalid PQC signature (Byzantine proposer).
func TestFaultInjection(t *testing.T) {
	v1, priv1, pub1 := buildValidator(t, 0x60, 100, "alice")
	v2, _, _ := buildValidator(t, 0x61, 100, "bob")
	v3, _, _ := buildValidator(t, 0x62, 100, "carol")

	vals := []*types.Validator{v1, v2, v3}
	valSet := types.NewValidatorSet(vals)

	height := types.BlockHeight(1)
	round := uint32(0)

	eng := consensus.NewEngine(integrationChainID, valSet, v1.Address, priv1, pub1)
	eng.StartHeight(height, round)

	proposer := valSet.Proposer(height, round)

	genesis := types.GenesisBlock(integrationChainID, proposer.Address)
	hdr := types.BlockHeader{
		ChainID:         integrationChainID,
		Height:          height,
		ParentID:        genesis.Header.ID(),
		ProposerAddress: proposer.Address,
		Round:           round,
	}
	block := types.NewBlock(hdr, nil)

	// Forge a garbage signature.
	badSig := make([]byte, mldsa.SignatureSize)
	badSig[0] = 0xFF

	proposal := &consensus.ProposalMsg{
		Block: block,
		Signature: types.PQCSignature{
			Scheme:    types.SchemeMLDSA,
			PublicKey: pub1[:],
			Signature: badSig,
		},
	}

	_, err := eng.HandleProposal(proposal)
	if err == nil {
		t.Fatal("expected error for forged proposal signature, got nil")
	}
}
