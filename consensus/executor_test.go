package consensus

import (
	"context"
	"testing"
	"time"

	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

// buildBlockWithSignedTxs creates a Block with n signed transactions for testing.
func buildBlockWithSignedTxs(t *testing.T, n int) *types.Block {
	t.Helper()
	txs := make([]*types.Transaction, n)
	for i := 0; i < n; i++ {
		w, err := wallet.Generate(1, nil)
		if err != nil {
			t.Fatalf("wallet.Generate: %v", err)
		}
		tx, err := w.BuildAndSign(&wallet.TxInput{
			GasLimit: 21_000,
			GasPrice: uint64(i + 1),
		})
		if err != nil {
			t.Fatalf("BuildAndSign: %v", err)
		}
		txs[i] = tx
	}
	hdr := types.BlockHeader{
		ChainID: 1,
		Height:  1,
	}
	return types.NewBlock(hdr, txs)
}

func TestExecutor_VerifyBlock_AllValid(t *testing.T) {
	ex := NewExecutor(DefaultExecutorConfig())
	blk := buildBlockWithSignedTxs(t, 5)

	results, err := ex.VerifyBlock(context.Background(), blk)
	if err != nil {
		t.Fatalf("VerifyBlock returned error: %v", err)
	}
	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}
	for i, r := range results {
		if r.Err != nil {
			t.Errorf("result[%d] has error: %v", i, r.Err)
		}
	}
}

func TestExecutor_VerifyBlock_EmptyBlock(t *testing.T) {
	ex := NewExecutor(DefaultExecutorConfig())
	hdr := types.BlockHeader{ChainID: 1, Height: 0}
	blk := types.NewBlock(hdr, nil)

	results, err := ex.VerifyBlock(context.Background(), blk)
	if err != nil {
		t.Fatalf("unexpected error for empty block: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results for empty block, got %d", len(results))
	}
}

func TestExecutor_VerifyBlock_InvalidSignature(t *testing.T) {
	ex := NewExecutor(DefaultExecutorConfig())
	blk := buildBlockWithSignedTxs(t, 2)

	// Corrupt the first transaction's signature.
	blk.Transactions[0].Sig.Signature[0] ^= 0xFF

	results, err := ex.VerifyBlock(context.Background(), blk)
	if err == nil {
		t.Fatal("expected error for block with invalid signature")
	}
	_ = results
}

func TestExecutor_BackoffSignal(t *testing.T) {
	// Use a very short adaptive threshold to ensure the backoff fires.
	cfg := ExecutorConfig{
		WorkerCount:       1,
		AdaptiveThreshold: 1 * time.Nanosecond,
	}
	ex := NewExecutor(cfg)
	blk := buildBlockWithSignedTxs(t, 3)

	_, _ = ex.VerifyBlock(context.Background(), blk)

	select {
	case backoff := <-ex.BackoffCh:
		if backoff.SuggestedMaxTxs < 1 {
			t.Errorf("SuggestedMaxTxs should be >= 1, got %d", backoff.SuggestedMaxTxs)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("expected ConsensusBackoff signal but got none")
	}
}

func TestExecutor_ContextCancellation(t *testing.T) {
	cfg := ExecutorConfig{
		WorkerCount:       1, // single worker to make cancellation observable
		AdaptiveThreshold: DefaultAdaptiveThreshold,
	}
	ex := NewExecutor(cfg)
	blk := buildBlockWithSignedTxs(t, 10)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	_, err := ex.VerifyBlock(ctx, blk)
	if err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestSuggestedMaxTxs(t *testing.T) {
	tests := []struct {
		name      string
		count     int
		elapsed   time.Duration
		threshold time.Duration
		wantMin   int
		wantMax   int
	}{
		{"no overshoot", 100, 100 * time.Millisecond, 150 * time.Millisecond, 100, 100},
		{"2x overshoot", 100, 300 * time.Millisecond, 150 * time.Millisecond, 40, 60},
		{"10x overshoot", 100, 1500 * time.Millisecond, 150 * time.Millisecond, 5, 15},
		{"zero elapsed", 50, 0, 150 * time.Millisecond, 50, 50},
		{"zero count", 0, 300 * time.Millisecond, 150 * time.Millisecond, 0, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := suggestedMaxTxs(tc.count, tc.elapsed, tc.threshold)
			if got < tc.wantMin || got > tc.wantMax {
				t.Errorf("suggestedMaxTxs(%d, %v, %v) = %d; want [%d, %d]",
					tc.count, tc.elapsed, tc.threshold, got, tc.wantMin, tc.wantMax)
			}
		})
	}
}
