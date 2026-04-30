// Package consensus - executor.go implements the Dynamic CPU Guard for GXQS.
//
// The executor maintains the 300 ms–500 ms block time target by:
//
//  1. Verifying all ML-DSA transaction signatures in a bounded goroutine pool
//     (runtime.NumCPU() workers) so that multi-core machines are fully utilised.
//
//  2. Monitoring wall-clock verification time. If signature verification for a
//     proposed block exceeds the AdaptiveThreshold (150 ms by default), the
//     executor emits a ConsensusBackoff signal on its BackoffCh channel. The
//     proposer can subscribe to this channel and reduce the next block's
//     transaction density accordingly.
package consensus

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

// DefaultAdaptiveThreshold is the verification duration above which the
// executor signals ConsensusBackoff to the proposer.
const DefaultAdaptiveThreshold = 150 * time.Millisecond

// ConsensusBackoff is sent on Executor.BackoffCh when signature verification
// for a block exceeds the adaptive threshold, instructing the proposer to
// reduce the next block's transaction count.
type ConsensusBackoff struct {
	// Height is the block height that triggered the backoff.
	Height types.BlockHeight
	// VerificationDuration is how long the verification actually took.
	VerificationDuration time.Duration
	// SuggestedMaxTxs is a heuristic upper bound for the next block derived
	// by scaling the current tx count down proportionally to the overshoot.
	SuggestedMaxTxs int
}

// VerificationResult holds the outcome of verifying a single transaction.
type VerificationResult struct {
	// TxID is the transaction identifier.
	TxID types.TxID
	// Err is non-nil if verification failed.
	Err error
}

// ExecutorConfig holds configuration for the Executor.
type ExecutorConfig struct {
	// WorkerCount is the size of the bounded goroutine pool. Defaults to
	// runtime.NumCPU() when zero.
	WorkerCount int
	// AdaptiveThreshold is the verification duration above which a
	// ConsensusBackoff is emitted. Defaults to DefaultAdaptiveThreshold when zero.
	AdaptiveThreshold time.Duration
}

// DefaultExecutorConfig returns an ExecutorConfig with production-ready defaults.
func DefaultExecutorConfig() ExecutorConfig {
	return ExecutorConfig{
		WorkerCount:       runtime.NumCPU(),
		AdaptiveThreshold: DefaultAdaptiveThreshold,
	}
}

// Executor is the GXQS parallel signature verification engine.
//
// It exposes a single entry point – VerifyBlock – that verifies all
// transactions in a proposed block concurrently. Callers should subscribe to
// BackoffCh to receive adaptive load-shedding signals.
type Executor struct {
	cfg ExecutorConfig

	// BackoffCh delivers ConsensusBackoff signals when verification is slow.
	// The channel is buffered (capacity 16) to prevent the Executor from
	// blocking when the proposer is not actively consuming signals.
	BackoffCh chan ConsensusBackoff

	// workerPool is a semaphore channel that bounds goroutine concurrency.
	workerPool chan struct{}
}

// NewExecutor creates a new Executor with the given configuration.
func NewExecutor(cfg ExecutorConfig) *Executor {
	if cfg.WorkerCount <= 0 {
		cfg.WorkerCount = runtime.NumCPU()
	}
	if cfg.AdaptiveThreshold <= 0 {
		cfg.AdaptiveThreshold = DefaultAdaptiveThreshold
	}
	pool := make(chan struct{}, cfg.WorkerCount)
	for i := 0; i < cfg.WorkerCount; i++ {
		pool <- struct{}{}
	}
	return &Executor{
		cfg:        cfg,
		BackoffCh:  make(chan ConsensusBackoff, 16),
		workerPool: pool,
	}
}

// VerifyBlock verifies all transaction signatures in blk using the bounded
// worker pool. It returns a slice of VerificationResults (one per transaction)
// and a combined error that is non-nil if any verification failed.
//
// If the total verification time exceeds cfg.AdaptiveThreshold, a
// ConsensusBackoff is sent (non-blocking) to BackoffCh.
//
// ctx can be used to stop scheduling additional verification work and allow
// VerifyBlock to return early (for example, on timeout). Already-started
// signature checks are not interrupted and will run to completion because
// wallet.VerifyTransaction is not context-aware.
func (ex *Executor) VerifyBlock(ctx context.Context, blk *types.Block) ([]VerificationResult, error) {
	if blk == nil {
		return nil, errors.New("consensus/executor: nil block")
	}
	txs := blk.Transactions
	if len(txs) == 0 {
		return nil, nil
	}

	start := time.Now()

	results := make([]VerificationResult, len(txs))
	var wg sync.WaitGroup
	wg.Add(len(txs))

	for i, tx := range txs {
		// Acquire a worker slot (blocks until one is available or ctx is done).
		select {
		case <-ctx.Done():
			// Context cancelled: record an error for remaining unstarted txs.
			for j := i; j < len(txs); j++ {
				results[j] = VerificationResult{
					TxID: txs[j].ID(),
					Err:  ctx.Err(),
				}
				wg.Done()
			}
			wg.Wait()
			return results, ctx.Err()
		case <-ex.workerPool:
		}

		go func(idx int, t *types.Transaction) {
			defer func() {
				ex.workerPool <- struct{}{} // release worker slot
				wg.Done()
			}()
			id := t.ID()
			err := wallet.VerifyTransaction(t)
			results[idx] = VerificationResult{TxID: id, Err: err}
		}(i, tx)
	}

	wg.Wait()
	elapsed := time.Since(start)

	// Collect errors.
	var errs []error
	for _, r := range results {
		if r.Err != nil {
			errs = append(errs, fmt.Errorf("tx %s: %w", r.TxID.Hex(), r.Err))
		}
	}

	// Emit backoff signal if verification was slow.
	if elapsed > ex.cfg.AdaptiveThreshold {
		suggested := suggestedMaxTxs(len(txs), elapsed, ex.cfg.AdaptiveThreshold)
		backoff := ConsensusBackoff{
			Height:               blk.Header.Height,
			VerificationDuration: elapsed,
			SuggestedMaxTxs:      suggested,
		}
		select {
		case ex.BackoffCh <- backoff:
		default: // non-blocking; drop if consumer is not keeping up
		}
	}

	if len(errs) > 0 {
		return results, errors.Join(errs...)
	}
	return results, nil
}

// suggestedMaxTxs computes a heuristic upper bound on the number of
// transactions the next block should contain, derived by scaling the current
// count down in proportion to how much the verification overshot the threshold.
// The return value is always clamped to [1, currentCount] to prevent the
// suggestion from ever exceeding the current tx count.
func suggestedMaxTxs(currentCount int, elapsed, threshold time.Duration) int {
	if elapsed <= 0 || threshold <= 0 || currentCount <= 0 {
		return currentCount
	}
	// Scale = threshold / elapsed  (< 1.0 when elapsed > threshold)
	scale := float64(threshold) / float64(elapsed)
	if scale >= 1.0 {
		// No overshoot: no reduction needed.
		return currentCount
	}
	suggested := int(float64(currentCount) * scale)
	if suggested < 1 {
		suggested = 1
	}
	return suggested
}
