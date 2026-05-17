// Package memory provides an in-memory implementation of [storage.Store].
//
// MemStore is backed by a sorted Go map and supports prefix iteration in
// lexicographic key order.  It is intended for testing and single-node
// development environments.  For production validators, replace it with a
// crash-safe embedded engine (e.g., Badger or LMDB).
//
// MemStore also implements [storage.Batch] via [MemStore.NewBatch], enabling
// atomic multi-key writes in tests and development.
package memory

import (
	"bytes"
	"sort"
	"sync"

	"github.com/gxqs/core/storage"
)

// MemStore is a thread-safe in-memory [storage.Store].
type MemStore struct {
	mu   sync.RWMutex
	data map[string][]byte
}

// New returns an empty [MemStore].
func New() *MemStore {
	return &MemStore{data: make(map[string][]byte)}
}

// Get implements [storage.Store].
func (m *MemStore) Get(key []byte) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[string(key)]
	if !ok {
		return nil, storage.ErrKeyNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// Set implements [storage.Store].
func (m *MemStore) Set(key, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := make([]byte, len(value))
	copy(v, value)
	m.data[string(key)] = v
	return nil
}

// Delete implements [storage.Store].
func (m *MemStore) Delete(key []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, string(key))
	return nil
}

// Has implements [storage.Store].
func (m *MemStore) Has(key []byte) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.data[string(key)]
	return ok, nil
}

// Iterate implements [storage.Store].  Keys are visited in lexicographic order.
// Iteration stops when fn returns false.
func (m *MemStore) Iterate(prefix []byte, fn func(key, value []byte) bool) error {
	m.mu.RLock()
	// Snapshot matching keys while holding the read lock.
	type kv struct{ k, v []byte }
	var pairs []kv
	for k, v := range m.data {
		kb := []byte(k)
		if len(prefix) == 0 || bytes.HasPrefix(kb, prefix) {
			kc := make([]byte, len(kb))
			copy(kc, kb)
			vc := make([]byte, len(v))
			copy(vc, v)
			pairs = append(pairs, kv{kc, vc})
		}
	}
	m.mu.RUnlock()

	sort.Slice(pairs, func(i, j int) bool {
		return bytes.Compare(pairs[i].k, pairs[j].k) < 0
	})
	for _, p := range pairs {
		if !fn(p.k, p.v) {
			break
		}
	}
	return nil
}

// Close implements [storage.Store].  For MemStore this is a no-op.
func (m *MemStore) Close() error { return nil }

// NewBatch implements [storage.Batch].
func (m *MemStore) NewBatch() storage.WriteBatch {
	return &memBatch{store: m}
}

// memBatch accumulates writes and deletes for an atomic commit.
type memBatch struct {
	mu   sync.Mutex
	ops  []batchOp
	store *MemStore
}

type batchOp struct {
	del bool
	k   []byte
	v   []byte
}

// Set queues a key-value write in the batch.
func (b *memBatch) Set(key, value []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := make([]byte, len(key))
	copy(k, key)
	v := make([]byte, len(value))
	copy(v, value)
	b.ops = append(b.ops, batchOp{k: k, v: v})
}

// Delete queues a key deletion in the batch.
func (b *memBatch) Delete(key []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := make([]byte, len(key))
	copy(k, key)
	b.ops = append(b.ops, batchOp{del: true, k: k})
}

// Write commits all queued operations atomically under a single store lock.
func (b *memBatch) Write() error {
	b.mu.Lock()
	ops := b.ops
	b.mu.Unlock()

	b.store.mu.Lock()
	defer b.store.mu.Unlock()
	for _, op := range ops {
		if op.del {
			delete(b.store.data, string(op.k))
		} else {
			b.store.data[string(op.k)] = op.v
		}
	}
	return nil
}

// Reset discards all queued operations.
func (b *memBatch) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ops = b.ops[:0]
}
