// Package mempool - priority_queue.go implements a PQC-weighted resource-aware
// transaction queue for the GXQS Production Beta.
//
// Each transaction is assigned a ResourceWeight that accounts for the overhead
// of ML-DSA signature verification:
//
//	Weight = (len(Payload) * 0.2) + (MLDSAVerificationCost * 0.8)
//
// Transactions are scored by Score = GasPrice / Weight, so that high-fee
// transactions that are also cheap to verify are prioritised first.
//
// A global MaxMempoolBytes cap (512 MB by default) prevents unbounded memory
// growth. When the pool is full the lowest-Score transaction is evicted via a
// Min-Heap before the new transaction is inserted. If the new transaction has
// a lower Score than the current minimum it is rejected instead.
package mempool

import (
	"container/heap"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// DefaultMaxMempoolBytes is the default global memory ceiling for the
// PQC-weighted queue (512 MiB).
const DefaultMaxMempoolBytes int64 = 512 * 1024 * 1024

// MLDSAVerificationCost is the estimated CPU cost of one ML-DSA-65 signature
// verification expressed in "payload byte equivalent" units. This constant
// calibrates the Weight formula so that the PQC overhead (≈ 80 % of weight)
// dominates for typical small transactions while still rewarding larger
// payloads that carry their own fee premium.
//
// The value (3,309) mirrors the ML-DSA-65 signature size in bytes, giving an
// intuitive reference: verifying one signature costs roughly as much as
// processing 3,309 payload bytes.
const MLDSAVerificationCost = float64(mldsa.SignatureSize)

// ErrPQQueueFull is returned when the resource-weighted queue is at its byte
// capacity and the new transaction's Score is not high enough to evict the
// current minimum.
var ErrPQQueueFull = errors.New("mempool: PQC queue full – resource score too low to evict cheapest entry")

// pqEntry is the internal record stored in the weighted priority queue.
type pqEntry struct {
	tx        *types.Transaction
	weight    float64   // ResourceWeight = payloadWeight*0.2 + verificationWeight*0.8
	score     float64   // Score = GasPrice / weight
	sizeBytes int64     // serialised byte footprint used for the memory cap
	addedAt   time.Time // insertion timestamp for TTL enforcement
	index     int       // heap position; maintained by heap.Interface
}

// pqMinHeap is a min-heap ordered by score (lowest score at the root) so that
// the cheapest transaction can be evicted in O(log n) when the pool is full.
type pqMinHeap []*pqEntry

func (h pqMinHeap) Len() int           { return len(h) }
func (h pqMinHeap) Less(i, j int) bool { return h[i].score < h[j].score }
func (h pqMinHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *pqMinHeap) Push(x any) {
	e := x.(*pqEntry)
	e.index = len(*h)
	*h = append(*h, e)
}
func (h *pqMinHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	e.index = -1
	return e
}

// pqMaxHeap is a max-heap ordered by score (highest score at the root) for
// efficient proposer selection (best-scoring transactions first).
type pqMaxHeap []*pqEntry

func (h pqMaxHeap) Len() int           { return len(h) }
func (h pqMaxHeap) Less(i, j int) bool { return h[i].score > h[j].score }
func (h pqMaxHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	// Note: index field is managed by the min-heap; max-heap is a read-only copy.
}
func (h *pqMaxHeap) Push(x any) { *h = append(*h, x.(*pqEntry)) }
func (h *pqMaxHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return e
}

// PQConfig holds configuration for the PQC-weighted priority queue.
type PQConfig struct {
	// MaxBytes is the maximum total byte footprint of all queued transactions.
	// Defaults to DefaultMaxMempoolBytes (512 MiB) when zero.
	MaxBytes int64
	// TTL is the duration after which un-mined transactions are evicted.
	// Zero disables TTL.
	TTL time.Duration
	// ChainID binds the queue to a specific chain.
	ChainID types.ChainID
}

// DefaultPQConfig returns a PQConfig with production-ready defaults.
func DefaultPQConfig(chainID types.ChainID) PQConfig {
	return PQConfig{
		MaxBytes: DefaultMaxMempoolBytes,
		TTL:      10 * time.Minute,
		ChainID:  chainID,
	}
}

// PriorityQueue is a thread-safe, PQC-weighted transaction queue.
//
// It provides O(log n) insertion and eviction and O(n log n) ordered retrieval
// for the block proposer. All operations are safe for concurrent use.
type PriorityQueue struct {
	mu sync.Mutex

	cfg PQConfig

	// minHeap supports O(log n) eviction of the lowest-Score entry.
	minHeap pqMinHeap

	// byID deduplicates transactions.
	byID map[types.TxID]*pqEntry

	// currentBytes is the approximate memory footprint of all queued transactions.
	// Accessed atomically outside the lock for cheap monitoring.
	currentBytes atomic.Int64
}

// NewPriorityQueue creates a new PriorityQueue with the given config.
func NewPriorityQueue(cfg PQConfig) *PriorityQueue {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxMempoolBytes
	}
	return &PriorityQueue{
		cfg:  cfg,
		byID: make(map[types.TxID]*pqEntry),
	}
}

// Add inserts tx into the queue. It returns an error when:
//   - the transaction's ChainID does not match the queue's ChainID,
//   - the transaction is a duplicate,
//   - the transaction's estimated size alone exceeds MaxBytes, or
//   - the queue is at its byte limit and the transaction's Score is not high
//     enough to evict sufficient entries to make room.
func (pq *PriorityQueue) Add(tx *types.Transaction) error {
	pq.mu.Lock()
	defer pq.mu.Unlock()

	if tx.ChainID != pq.cfg.ChainID {
		return fmt.Errorf("mempool/pq: chain ID mismatch: tx=%d queue=%d",
			tx.ChainID, pq.cfg.ChainID)
	}

	// TTL eviction before capacity check.
	if pq.cfg.TTL > 0 {
		pq.evictExpiredLocked()
	}

	id := tx.ID()
	if _, dup := pq.byID[id]; dup {
		return ErrDuplicateTx
	}

	e := newPQEntry(tx)

	// Reject immediately if the transaction alone exceeds the cap.
	if e.sizeBytes > pq.cfg.MaxBytes {
		return ErrPQQueueFull
	}

	// Evict the cheapest entries in a loop until we have enough room, or until
	// we run out of entries with a lower score than the new transaction.
	for pq.currentBytes.Load()+e.sizeBytes > pq.cfg.MaxBytes {
		if pq.minHeap.Len() == 0 {
			return ErrPQQueueFull
		}
		cheapest := pq.minHeap[0]
		if e.score <= cheapest.score {
			// New transaction is not valuable enough to displace existing entries.
			return ErrPQQueueFull
		}
		pq.removeLocked(cheapest)
	}

	heap.Push(&pq.minHeap, e)
	pq.byID[id] = e
	pq.currentBytes.Add(e.sizeBytes)
	return nil
}

// Pending returns up to n transactions ordered by score (highest first).
// If n <= 0, all queued transactions are returned.
func (pq *PriorityQueue) Pending(n int) []*types.Transaction {
	pq.mu.Lock()
	defer pq.mu.Unlock()

	if pq.cfg.TTL > 0 {
		pq.evictExpiredLocked()
	}

	total := pq.minHeap.Len()
	if n <= 0 || n > total {
		n = total
	}

	// Build a max-heap snapshot for ordered retrieval without mutating state.
	snapshot := make(pqMaxHeap, total)
	for i, e := range pq.minHeap {
		snapshot[i] = e
	}
	heap.Init(&snapshot)

	result := make([]*types.Transaction, 0, n)
	for len(result) < n && snapshot.Len() > 0 {
		e := heap.Pop(&snapshot).(*pqEntry)
		result = append(result, e.tx)
	}
	return result
}

// Remove removes the transaction with the given ID from the queue.
// It is a no-op if the transaction is not present.
func (pq *PriorityQueue) Remove(id types.TxID) {
	pq.mu.Lock()
	defer pq.mu.Unlock()
	if e, ok := pq.byID[id]; ok {
		pq.removeLocked(e)
	}
}

// RemoveBatch removes a set of transaction IDs from the queue in one call.
func (pq *PriorityQueue) RemoveBatch(ids []types.TxID) {
	pq.mu.Lock()
	defer pq.mu.Unlock()
	for _, id := range ids {
		if e, ok := pq.byID[id]; ok {
			pq.removeLocked(e)
		}
	}
}

// Len returns the number of transactions currently in the queue.
func (pq *PriorityQueue) Len() int {
	pq.mu.Lock()
	defer pq.mu.Unlock()
	return pq.minHeap.Len()
}

// BytesUsed returns the current approximate byte footprint of all queued
// transactions. This call is lock-free and suitable for monitoring.
func (pq *PriorityQueue) BytesUsed() int64 {
	return pq.currentBytes.Load()
}

// removeLocked removes e from all internal structures.
// Must be called with pq.mu held.
func (pq *PriorityQueue) removeLocked(e *pqEntry) {
	id := e.tx.ID()
	delete(pq.byID, id)
	if e.index >= 0 && e.index < pq.minHeap.Len() {
		heap.Remove(&pq.minHeap, e.index)
	}
	pq.currentBytes.Add(-e.sizeBytes)
}

// evictExpiredLocked removes all entries older than cfg.TTL.
// Must be called with pq.mu held.
func (pq *PriorityQueue) evictExpiredLocked() {
	deadline := time.Now().Add(-pq.cfg.TTL)
	var toEvict []*pqEntry
	for _, e := range pq.minHeap {
		if e.addedAt.Before(deadline) {
			toEvict = append(toEvict, e)
		}
	}
	for _, e := range toEvict {
		pq.removeLocked(e)
	}
}

// newPQEntry constructs a pqEntry for tx, computing its ResourceWeight and Score.
func newPQEntry(tx *types.Transaction) *pqEntry {
	weight := resourceWeight(tx)
	score := float64(0)
	if weight > 0 {
		score = float64(tx.GasPrice) / weight
	}
	sz := estimateTxBytes(tx)
	return &pqEntry{
		tx:        tx,
		weight:    weight,
		score:     score,
		sizeBytes: sz,
		addedAt:   time.Now(),
		index:     -1,
	}
}

// resourceWeight computes the ResourceWeight for a transaction:
//
//	Weight = (len(Payload) * 0.2) + (MLDSAVerificationCost * 0.8)
//
// where Payload is tx.Data (the application-layer payload). A minimum weight
// of 1 is enforced so that Score computation never divides by zero.
func resourceWeight(tx *types.Transaction) float64 {
	payloadLen := float64(len(tx.Data))
	w := payloadLen*0.2 + MLDSAVerificationCost*0.8
	if w < 1 {
		w = 1
	}
	return w
}

// estimateTxBytes estimates the serialised byte footprint of a transaction for
// memory-cap accounting. It sums the fixed-size fields and variable-length slices.
func estimateTxBytes(tx *types.Transaction) int64 {
	// Fixed fields: ChainID(8) + Nonce(8) + From(32) + To(32) + Value(8) +
	//   GasLimit(8) + GasPrice(8) + Timestamp(8) = 112 bytes
	const fixedSize = 112
	size := int64(fixedSize)
	size += int64(len(tx.Data))
	size += int64(len(tx.Sig.PublicKey))
	size += int64(len(tx.Sig.Signature))
	return size
}
