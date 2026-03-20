package types_test

import (
	"strings"
	"testing"

	"github.com/gxqs/core/types"
)

func TestDeriveAddress(t *testing.T) {
	pub := make([]byte, 100)
	for i := range pub {
		pub[i] = byte(i)
	}
	addr := types.DeriveAddress(pub)
	if addr.IsZero() {
		t.Fatal("derived address is zero")
	}

	// Deterministic.
	addr2 := types.DeriveAddress(pub)
	if addr != addr2 {
		t.Fatal("DeriveAddress not deterministic")
	}

	// Different key → different address.
	addr3 := types.DeriveAddress([]byte("different key"))
	if addr == addr3 {
		t.Fatal("different keys produced same address")
	}
}

func TestTransactionID(t *testing.T) {
	tx := &types.Transaction{
		ChainID:  1,
		Nonce:    42,
		Value:    1000,
		GasLimit: 21000,
		GasPrice: 1,
	}
	id := tx.ID()

	// Same tx → same ID.
	if id != tx.ID() {
		t.Fatal("transaction ID not deterministic")
	}

	// Mutate nonce → different ID.
	tx2 := *tx
	tx2.Nonce = 43
	if id == tx2.ID() {
		t.Fatal("different transactions have same ID")
	}
}

func TestBlockHeaderID(t *testing.T) {
	hdr := types.BlockHeader{
		ChainID: 1,
		Height:  100,
	}
	id := hdr.ID()
	id2 := hdr.ID()
	if id != id2 {
		t.Fatal("block header ID not deterministic")
	}

	hdr2 := hdr
	hdr2.Height = 101
	if id == hdr2.ID() {
		t.Fatal("different headers have same ID")
	}
}

func TestGenesisBlock(t *testing.T) {
	var proposer types.Address
	for i := range proposer {
		proposer[i] = byte(i)
	}
	genesis := types.GenesisBlock(1, proposer)
	if genesis.Header.Height != 0 {
		t.Fatalf("genesis height should be 0, got %d", genesis.Header.Height)
	}
	if genesis.Header.ProposerAddress != proposer {
		t.Fatal("genesis proposer mismatch")
	}
}

func TestValidatorSet(t *testing.T) {
	addr1 := types.Address{0x01}
	addr2 := types.Address{0x02}

	vals := []*types.Validator{
		{Address: addr1, VotingPower: 100, Status: types.ValidatorActive},
		{Address: addr2, VotingPower: 50, Status: types.ValidatorActive},
	}
	vs := types.NewValidatorSet(vals)

	if vs.Len() != 2 {
		t.Fatalf("expected 2 validators, got %d", vs.Len())
	}
	if vs.TotalVotingPower() != 150 {
		t.Fatalf("expected total power 150, got %d", vs.TotalVotingPower())
	}
	if !vs.HasQuorum(101) {
		t.Fatal("101 out of 150 should have quorum")
	}
	if vs.HasQuorum(100) {
		t.Fatal("100 out of 150 should not have quorum (need strictly >2/3)")
	}
}

func TestBlockHeaderValidate(t *testing.T) {
	// No signature — always valid.
	hdr := types.BlockHeader{ChainID: 1, Height: 1}
	if err := hdr.Validate(); err != nil {
		t.Fatalf("Validate on unsigned header: %v", err)
	}

	// Valid signature size (ML-DSA-65 is 3309 bytes).
	hdr.ProposerSignature = make([]byte, 3309)
	if err := hdr.Validate(); err != nil {
		t.Fatalf("Validate with valid 3309-byte sig: %v", err)
	}

	// Too short.
	hdr.ProposerSignature = make([]byte, 100)
	if err := hdr.Validate(); err == nil {
		t.Fatal("Validate should reject too-short signature")
	} else if !strings.Contains(err.Error(), "too short") {
		t.Fatalf("expected 'too short' in error, got: %v", err)
	}

	// Too long.
	hdr.ProposerSignature = make([]byte, types.MaxPQCSignatureBytes+1)
	if err := hdr.Validate(); err == nil {
		t.Fatal("Validate should reject too-long signature")
	}

	// Exactly at MinPQCSignatureBytes — valid.
	hdr.ProposerSignature = make([]byte, types.MinPQCSignatureBytes)
	if err := hdr.Validate(); err != nil {
		t.Fatalf("Validate at MinPQCSignatureBytes: %v", err)
	}

	// Exactly at MaxPQCSignatureBytes — valid.
	hdr.ProposerSignature = make([]byte, types.MaxPQCSignatureBytes)
	if err := hdr.Validate(); err != nil {
		t.Fatalf("Validate at MaxPQCSignatureBytes: %v", err)
	}
}

func TestMerkleRoot(t *testing.T) {
	// Build four transactions with distinct nonces.
	txs := make([]*types.Transaction, 4)
	for i := range txs {
		txs[i] = &types.Transaction{
			ChainID:  1,
			Nonce:    uint64(i),
			GasLimit: 21000,
		}
	}

	// The TxRoot in a block created from these transactions should be
	// deterministic: two calls with the same inputs must produce the same root.
	blk1 := types.NewBlock(types.BlockHeader{ChainID: 1, Height: 1}, txs)
	blk2 := types.NewBlock(types.BlockHeader{ChainID: 1, Height: 1}, txs)

	if blk1.Header.TxRoot == (types.Hash32{}) {
		t.Error("TxRoot should not be the zero hash for non-empty tx list")
	}
	if blk1.Header.TxRoot != blk2.Header.TxRoot {
		t.Errorf("TxRoot is non-deterministic: got %s and %s",
			blk1.Header.TxRoot.Hex(), blk2.Header.TxRoot.Hex())
	}

	// An empty block should have a non-zero TxRoot (SHA3-256 of "empty").
	emptyBlk := types.NewBlock(types.BlockHeader{ChainID: 1, Height: 2}, nil)
	if emptyBlk.Header.TxRoot == (types.Hash32{}) {
		t.Error("empty TxRoot should not be the zero hash")
	}
	// A non-empty TxRoot should differ from the empty TxRoot.
	if blk1.Header.TxRoot == emptyBlk.Header.TxRoot {
		t.Error("TxRoot with transactions should differ from empty TxRoot")
	}
}
