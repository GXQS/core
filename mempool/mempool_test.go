package mempool

import (
	"testing"
	"time"

	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

const testChainID types.ChainID = 42

// newSignedTx creates a signed transaction using a fresh wallet key pair.
func newSignedTx(t *testing.T, w *wallet.Wallet, gasPrice uint64) *types.Transaction {
	t.Helper()
	tx, err := w.BuildAndSign(&wallet.TxInput{
		To:       types.Address{},
		Value:    0,
		GasLimit: 21_000,
		GasPrice: gasPrice,
	})
	if err != nil {
		t.Fatalf("BuildAndSign failed: %v", err)
	}
	return tx
}

func newWallet(t *testing.T) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Generate(testChainID, nil)
	if err != nil {
		t.Fatalf("wallet.Generate failed: %v", err)
	}
	return w
}

func TestAddTx_Basic(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	w := newWallet(t)
	tx := newSignedTx(t, w, 100)

	if err := mp.AddTx(tx); err != nil {
		t.Fatalf("AddTx failed: %v", err)
	}
	if mp.Len() != 1 {
		t.Fatalf("expected len=1 got %d", mp.Len())
	}
}

func TestAddTx_Duplicate(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	w := newWallet(t)
	tx := newSignedTx(t, w, 100)

	if err := mp.AddTx(tx); err != nil {
		t.Fatalf("first AddTx failed: %v", err)
	}
	if err := mp.AddTx(tx); err != ErrDuplicateTx {
		t.Fatalf("expected ErrDuplicateTx, got %v", err)
	}
}

func TestAddTx_ZeroGasLimit(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	w := newWallet(t)
	// Build manually with zero gas limit (BuildAndSign enforces > 0 indirectly).
	tx := &types.Transaction{
		ChainID:  testChainID,
		From:     w.Address(),
		GasLimit: 0,
		GasPrice: 100,
	}
	if err := mp.AddTx(tx); err != ErrInvalidGasLimit {
		t.Fatalf("expected ErrInvalidGasLimit, got %v", err)
	}
}

func TestAddTx_ChainIDMismatch(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	// Use a wallet with a different chain ID so the tx carries that ID.
	w2, _ := wallet.Generate(999, nil)
	tx, _ := w2.BuildAndSign(&wallet.TxInput{GasLimit: 21_000, GasPrice: 10})
	if err := mp.AddTx(tx); err == nil {
		t.Fatal("expected chain ID mismatch error")
	}
}

func TestPending_OrderByGasPrice(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	w := newWallet(t)

	// Three transactions at different gas prices from the same wallet
	// (different nonces because BuildAndSign increments nonce).
	tx1 := newSignedTx(t, w, 10)  // nonce 0
	tx2 := newSignedTx(t, w, 50)  // nonce 1
	tx3 := newSignedTx(t, w, 30)  // nonce 2

	for _, tx := range []*types.Transaction{tx1, tx2, tx3} {
		if err := mp.AddTx(tx); err != nil {
			t.Fatalf("AddTx failed: %v", err)
		}
	}

	pending := mp.Pending(3)
	if len(pending) != 3 {
		t.Fatalf("expected 3 pending, got %d", len(pending))
	}
	// First should be highest gas price (50).
	if pending[0].GasPrice != 50 {
		t.Fatalf("expected highest gas-price first (50), got %d", pending[0].GasPrice)
	}
}

func TestRemoveBatch(t *testing.T) {
	mp := New(DefaultConfig(testChainID))
	w := newWallet(t)

	tx1 := newSignedTx(t, w, 10) // nonce 0
	tx2 := newSignedTx(t, w, 20) // nonce 1

	_ = mp.AddTx(tx1)
	_ = mp.AddTx(tx2)

	mp.RemoveBatch([]types.TxID{tx1.ID()})
	if mp.Len() != 1 {
		t.Fatalf("expected len=1 after RemoveBatch, got %d", mp.Len())
	}
}

func TestCapacityEviction(t *testing.T) {
	cfg := DefaultConfig(testChainID)
	cfg.MaxSize = 2
	mp := New(cfg)

	w1 := newWallet(t)
	w2 := newWallet(t)
	w3 := newWallet(t)

	tx1 := newSignedTx(t, w1, 10)
	tx2 := newSignedTx(t, w2, 20)
	tx3 := newSignedTx(t, w3, 30) // higher price – should evict tx1

	_ = mp.AddTx(tx1)
	_ = mp.AddTx(tx2)
	if err := mp.AddTx(tx3); err != nil {
		t.Fatalf("expected tx3 to be accepted (higher price), got %v", err)
	}
	if mp.Len() != 2 {
		t.Fatalf("expected len=2, got %d", mp.Len())
	}
	// tx1 (price=10) should have been evicted.
	for _, tx := range mp.Pending(0) {
		if tx.GasPrice == 10 {
			t.Fatal("expected cheapest tx to be evicted")
		}
	}
}

func TestTTLEviction(t *testing.T) {
	cfg := DefaultConfig(testChainID)
	cfg.TTL = 50 * time.Millisecond
	mp := New(cfg)

	w := newWallet(t)
	tx := newSignedTx(t, w, 100)
	_ = mp.AddTx(tx)

	time.Sleep(100 * time.Millisecond)

	// Calling Pending should trigger TTL eviction.
	pending := mp.Pending(0)
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending after TTL, got %d", len(pending))
	}
}
