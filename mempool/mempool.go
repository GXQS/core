// Package mempool implements the GXQS transaction mempool.
//
// The mempool provides:
//   - Gas-price priority ordering: higher gas-price transactions are selected
//     first by the block proposer.
//   - Deduplication: a transaction with a known ID is rejected with
//     ErrDuplicateTx so that replays are rejected before signature verification.
//   - Nonce management: only one pending transaction per (sender, nonce) pair
//     is kept; a new transaction at the same nonce replaces the old one only
//     if it offers a strictly higher gas price (fee bump).
//   - TTL eviction: transactions older than Config.TTL are purged on the next
//     AddTx or Pending call so the mempool does not grow unboundedly.
//   - Capacity cap: when the pool is full the lowest-gas-price transaction is
//     evicted to make room (add fails if the new tx has the lowest price).
//   - Signature verification: every incoming transaction is verified with
//     wallet.VerifyTransaction so unsigned / forged transactions never enter.
package mempool

import (
	"container/heap"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

// ErrDuplicateTx is returned when the transaction ID is already in the pool.
var ErrDuplicateTx = errors.New("mempool: duplicate transaction")

// ErrMempoolFull is returned when the pool is at capacity and the new
// transaction offers a gas price that is not higher than the cheapest pending
// transaction.
var ErrMempoolFull = errors.New("mempool: pool full – gas price too low to replace cheapest tx")

// ErrInvalidGasLimit is returned when GasLimit is zero.
var ErrInvalidGasLimit = errors.New("mempool: gas limit must be > 0")

// ErrGasLimitExceeded is returned when the transaction gas limit exceeds the
// per-transaction maximum set in Config.
var ErrGasLimitExceeded = errors.New("mempool: gas limit exceeds per-tx maximum")

// entry is the internal representation of a mempool transaction.
type entry struct {
	tx        *types.Transaction
	addedAt   time.Time
	heapIndex int // index within the max-heap; maintained by heap.Interface
}

// txHeap is a max-heap ordered by GasPrice.
type txHeap []*entry

func (h txHeap) Len() int           { return len(h) }
func (h txHeap) Less(i, j int) bool { return h[i].tx.GasPrice > h[j].tx.GasPrice }
func (h txHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}
func (h *txHeap) Push(x any) {
	e := x.(*entry)
	e.heapIndex = len(*h)
	*h = append(*h, e)
}
func (h *txHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	e.heapIndex = -1
	return e
}

// Config holds mempool settings.
type Config struct {
	// MaxSize is the maximum number of pending transactions.
	MaxSize int
	// MaxTxGas is the maximum gas limit allowed per individual transaction.
	// Zero means unlimited.
	MaxTxGas uint64
	// TTL is the duration after which un-mined transactions are evicted.
	// Zero means no TTL.
	TTL time.Duration
	// ChainID binds the mempool to a specific chain; transactions with a
	// different chain ID are rejected.
	ChainID types.ChainID
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig(chainID types.ChainID) Config {
	return Config{
		MaxSize:  10_000,
		MaxTxGas: 10_000_000,
		TTL:      10 * time.Minute,
		ChainID:  chainID,
	}
}

// Mempool is the GXQS transaction pool.
type Mempool struct {
	mu sync.Mutex

	cfg Config

	// byID is the primary deduplication map.
	byID map[types.TxID]*entry

	// byNonce allows per-sender nonce management: sender → nonce → entry.
	byNonce map[types.Address]map[uint64]*entry

	// pq is the gas-price priority max-heap for proposer selection.
	pq txHeap
}

// New creates a new Mempool with the given Config.
func New(cfg Config) *Mempool {
	if cfg.MaxSize <= 0 {
		cfg.MaxSize = 10_000
	}
	return &Mempool{
		cfg:     cfg,
		byID:    make(map[types.TxID]*entry),
		byNonce: make(map[types.Address]map[uint64]*entry),
	}
}

// AddTx validates and adds a transaction to the mempool.
// The following checks are performed in order:
//  1. GasLimit > 0
//  2. ChainID matches
//  3. GasLimit <= MaxTxGas (if configured)
//  4. Duplicate ID check
//  5. PQC signature verification (wallet.VerifyTransaction)
//  6. Capacity management (evict lowest-price or reject)
//  7. Nonce conflict (replace-by-fee)
func (m *Mempool) AddTx(tx *types.Transaction) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if tx.GasLimit == 0 {
		return ErrInvalidGasLimit
	}
	if tx.ChainID != m.cfg.ChainID {
		return fmt.Errorf("mempool: chain ID mismatch: tx=%d pool=%d",
			tx.ChainID, m.cfg.ChainID)
	}
	if m.cfg.MaxTxGas > 0 && tx.GasLimit > m.cfg.MaxTxGas {
		return ErrGasLimitExceeded
	}

	// Evict expired entries before checking capacity so stale txs don't
	// consume slots.
	if m.cfg.TTL > 0 {
		m.evictExpired()
	}

	id := tx.ID()
	if _, dup := m.byID[id]; dup {
		return ErrDuplicateTx
	}

	// Verify PQC signature.
	if err := wallet.VerifyTransaction(tx); err != nil {
		return fmt.Errorf("mempool: invalid signature: %w", err)
	}

	// Check nonce conflict: if a tx from the same sender with the same nonce
	// is already in the pool, only replace it if the new one has a strictly
	// higher gas price (fee bump).
	if senderNonces, ok := m.byNonce[tx.From]; ok {
		if existing, conflict := senderNonces[tx.Nonce]; conflict {
			if tx.GasPrice <= existing.tx.GasPrice {
				return fmt.Errorf("mempool: nonce %d already queued with gas-price %d; need > %d to replace",
					tx.Nonce, existing.tx.GasPrice, existing.tx.GasPrice)
			}
			// Fee bump: remove the old entry before inserting the new one.
			m.remove(existing)
		}
	}

	// Capacity check: if we are at capacity, evict the cheapest tx if the
	// new one is cheaper still, or return an error.
	if len(m.byID) >= m.cfg.MaxSize {
		if len(m.pq) == 0 {
			return ErrMempoolFull
		}
		// The heap is a max-heap; the cheapest tx is found by linear scan.
		cheapestIdx := m.cheapestIndex()
		cheapest := m.pq[cheapestIdx]
		if tx.GasPrice <= cheapest.tx.GasPrice {
			return ErrMempoolFull
		}
		m.remove(cheapest)
	}

	e := &entry{tx: tx, addedAt: time.Now()}
	heap.Push(&m.pq, e)
	m.byID[id] = e
	if _, ok := m.byNonce[tx.From]; !ok {
		m.byNonce[tx.From] = make(map[uint64]*entry)
	}
	m.byNonce[tx.From][tx.Nonce] = e
	return nil
}

// Pending returns up to n transactions ordered by gas price (highest first).
// If n <= 0 all pending (non-expired) transactions are returned.
func (m *Mempool) Pending(n int) []*types.Transaction {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cfg.TTL > 0 {
		m.evictExpired()
	}

	if n <= 0 || n > len(m.pq) {
		n = len(m.pq)
	}

	// Copy the heap so we can drain it without mutating state.
	snapshot := make(txHeap, len(m.pq))
	copy(snapshot, m.pq)
	heap.Init(&snapshot)

	result := make([]*types.Transaction, 0, n)
	for len(result) < n && snapshot.Len() > 0 {
		e := heap.Pop(&snapshot).(*entry)
		result = append(result, e.tx)
	}
	return result
}

// Remove removes a transaction by ID from the mempool.
// It is a no-op if the transaction is not in the pool.
func (m *Mempool) Remove(id types.TxID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.byID[id]; ok {
		m.remove(e)
	}
}

// RemoveBatch removes a set of committed transaction IDs from the mempool.
// This is called after a block is committed to purge the included transactions.
func (m *Mempool) RemoveBatch(ids []types.TxID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		if e, ok := m.byID[id]; ok {
			m.remove(e)
		}
	}
}

// Len returns the current number of transactions in the mempool.
func (m *Mempool) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byID)
}

// remove evicts an entry from all internal data structures.
// Must be called with m.mu held.
func (m *Mempool) remove(e *entry) {
	id := e.tx.ID()
	delete(m.byID, id)
	if senderNonces, ok := m.byNonce[e.tx.From]; ok {
		delete(senderNonces, e.tx.Nonce)
		if len(senderNonces) == 0 {
			delete(m.byNonce, e.tx.From)
		}
	}
	if e.heapIndex >= 0 && e.heapIndex < len(m.pq) {
		heap.Remove(&m.pq, e.heapIndex)
	}
}

// evictExpired removes all entries older than cfg.TTL.
// Must be called with m.mu held.
func (m *Mempool) evictExpired() {
	deadline := time.Now().Add(-m.cfg.TTL)
	// Iterate over a snapshot of IDs to avoid modifying the map while ranging.
	toEvict := make([]*entry, 0)
	for _, e := range m.byID {
		if e.addedAt.Before(deadline) {
			toEvict = append(toEvict, e)
		}
	}
	for _, e := range toEvict {
		m.remove(e)
	}
}

// cheapestIndex returns the heap index of the lowest-gas-price transaction.
// Must be called with m.mu held and len(m.pq) > 0.
func (m *Mempool) cheapestIndex() int {
	minIdx := 0
	for i, e := range m.pq {
		if e.tx.GasPrice < m.pq[minIdx].tx.GasPrice {
			minIdx = i
		}
	}
	return minIdx
}
