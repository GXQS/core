package mempool

import (
	"testing"

	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

// newSignedTxWithData creates a signed transaction with a specific payload size.
func newSignedTxWithData(t *testing.T, w *wallet.Wallet, gasPrice uint64, data []byte) *types.Transaction {
	t.Helper()
	tx, err := w.BuildAndSign(&wallet.TxInput{
		To:       types.Address{},
		Value:    0,
		GasLimit: 21_000,
		GasPrice: gasPrice,
		Data:     data,
	})
	if err != nil {
		t.Fatalf("BuildAndSign failed: %v", err)
	}
	return tx
}

func TestPriorityQueue_BasicAddAndPending(t *testing.T) {
	cfg := DefaultPQConfig(testChainID)
	pq := NewPriorityQueue(cfg)
	w := newWallet(t)

	tx := newSignedTx(t, w, 1000)
	if err := pq.Add(tx); err != nil {
		t.Fatalf("Add failed: %v", err)
	}
	if pq.Len() != 1 {
		t.Fatalf("expected len=1 got %d", pq.Len())
	}
	pending := pq.Pending(10)
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending, got %d", len(pending))
	}
}

func TestPriorityQueue_DuplicateRejected(t *testing.T) {
	pq := NewPriorityQueue(DefaultPQConfig(testChainID))
	w := newWallet(t)
	tx := newSignedTx(t, w, 500)

	if err := pq.Add(tx); err != nil {
		t.Fatalf("first Add failed: %v", err)
	}
	if err := pq.Add(tx); err != ErrDuplicateTx {
		t.Fatalf("expected ErrDuplicateTx on duplicate, got %v", err)
	}
}

func TestPriorityQueue_ChainIDMismatch(t *testing.T) {
	pq := NewPriorityQueue(DefaultPQConfig(testChainID))
	w2, _ := wallet.Generate(999, nil)
	tx, _ := w2.BuildAndSign(&wallet.TxInput{GasLimit: 21_000, GasPrice: 10})
	if err := pq.Add(tx); err == nil {
		t.Fatal("expected chain ID mismatch error")
	}
}

// TestPriorityQueue_ScoreOrdering verifies that Pending returns transactions
// ordered by Score = GasPrice / ResourceWeight (highest first).
func TestPriorityQueue_ScoreOrdering(t *testing.T) {
	pq := NewPriorityQueue(DefaultPQConfig(testChainID))

	w1 := newWallet(t)
	w2 := newWallet(t)
	w3 := newWallet(t)

	// tx1: small payload, high gas price → high score
	// tx2: large payload, medium gas price → lower score (weight increases)
	// tx3: small payload, low gas price → lowest score
	tx1 := newSignedTx(t, w1, 10_000)
	tx2 := newSignedTxWithData(t, w2, 500, make([]byte, 4096))
	tx3 := newSignedTx(t, w3, 100)

	for _, tx := range []*types.Transaction{tx3, tx1, tx2} {
		if err := pq.Add(tx); err != nil {
			t.Fatalf("Add failed: %v", err)
		}
	}

	pending := pq.Pending(3)
	if len(pending) != 3 {
		t.Fatalf("expected 3 pending, got %d", len(pending))
	}

	// Scores: tx1 = 10000/weight_small, tx2 = 500/weight_large, tx3 = 100/weight_small
	// tx1 should come first (highest score).
	if pending[0].GasPrice != 10_000 {
		t.Errorf("expected tx1 (gasPrice=10000) first, got gasPrice=%d", pending[0].GasPrice)
	}
}

func TestPriorityQueue_ByteCapEviction(t *testing.T) {
	// Each signed tx is approximately estimateTxBytes(tx) bytes:
	//   112 (fixed) + mldsa.PublicKeySize (1952) + mldsa.SignatureSize (3309) = 5373 bytes.
	// Set MaxBytes to fit exactly 2 txs but require eviction for a 3rd.
	const txSize = int64(112 + 1952 + 3309) // 5373 bytes
	cfg := DefaultPQConfig(testChainID)
	cfg.MaxBytes = txSize * 2 // fits tx1+tx2, eviction required for tx3

	pq := NewPriorityQueue(cfg)
	w1 := newWallet(t)
	w2 := newWallet(t)
	w3 := newWallet(t)

	tx1 := newSignedTx(t, w1, 100)   // lowest score – candidate for eviction
	tx2 := newSignedTx(t, w2, 500)   // medium score
	tx3 := newSignedTx(t, w3, 5_000) // highest score – should survive

	if err := pq.Add(tx1); err != nil {
		t.Fatalf("Add(tx1) failed: %v", err)
	}
	if err := pq.Add(tx2); err != nil {
		t.Fatalf("Add(tx2) failed: %v", err)
	}

	// tx3 has a higher score than tx1; tx1 should be evicted to make room.
	if err := pq.Add(tx3); err != nil {
		t.Fatalf("Add(tx3) failed (should evict tx1): %v", err)
	}

	// The queue must not exceed the byte cap.
	if pq.BytesUsed() > cfg.MaxBytes {
		t.Errorf("BytesUsed %d exceeds MaxBytes %d", pq.BytesUsed(), cfg.MaxBytes)
	}

	// tx1 (lowest score) must have been evicted.
	pending := pq.Pending(0)
	for _, tx := range pending {
		if tx.ID() == tx1.ID() {
			t.Error("tx1 (lowest score) should have been evicted but is still present")
		}
	}

	// tx2 and tx3 must still be in the queue.
	found2, found3 := false, false
	for _, tx := range pending {
		if tx.ID() == tx2.ID() {
			found2 = true
		}
		if tx.ID() == tx3.ID() {
			found3 = true
		}
	}
	if !found2 {
		t.Error("tx2 should still be in the queue")
	}
	if !found3 {
		t.Error("tx3 should still be in the queue")
	}
}

func TestPriorityQueue_Remove(t *testing.T) {
	pq := NewPriorityQueue(DefaultPQConfig(testChainID))
	w := newWallet(t)
	tx := newSignedTx(t, w, 200)
	_ = pq.Add(tx)
	pq.Remove(tx.ID())
	if pq.Len() != 0 {
		t.Fatalf("expected len=0 after Remove, got %d", pq.Len())
	}
}

func TestPriorityQueue_RemoveBatch(t *testing.T) {
	pq := NewPriorityQueue(DefaultPQConfig(testChainID))
	w := newWallet(t)
	tx1 := newSignedTx(t, w, 100)
	tx2 := newSignedTx(t, w, 200)
	_ = pq.Add(tx1)
	_ = pq.Add(tx2)

	pq.RemoveBatch([]types.TxID{tx1.ID()})
	if pq.Len() != 1 {
		t.Fatalf("expected len=1 after RemoveBatch, got %d", pq.Len())
	}
}

func TestResourceWeight(t *testing.T) {
	// Zero-byte payload: weight should be dominated by MLDSAVerificationCost.
	tx := &types.Transaction{}
	w := resourceWeight(tx)
	expected := MLDSAVerificationCost * 0.8
	if expected < 1 {
		expected = 1
	}
	if w != expected {
		t.Errorf("resourceWeight(%v) = %f, want %f", tx, w, expected)
	}

	// 1000-byte payload: weight = 1000*0.2 + MLDSAVerificationCost*0.8
	tx2 := &types.Transaction{Data: make([]byte, 1000)}
	w2 := resourceWeight(tx2)
	expected2 := 1000*0.2 + MLDSAVerificationCost*0.8
	if w2 != expected2 {
		t.Errorf("resourceWeight with 1000-byte payload = %f, want %f", w2, expected2)
	}
}
