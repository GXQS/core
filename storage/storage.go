// Package storage defines the embedded key-value store interface used by GXQS
// validator nodes.
//
// GXQS validators require an embedded, crash-safe KV store with no external
// database dependencies.  This package defines the [Store] interface that all
// storage backends must implement.  The canonical in-memory implementation
// lives in [storage/memory].
//
// # Forbidden backends for validators
//
// PostgreSQL and other client-server databases MUST NOT be used for validator
// state storage.  Only embedded engines (e.g., Badger, LMDB, this package's
// memory implementation) are permitted, ensuring that a validator node has no
// external runtime dependencies.
//
// # Key encoding
//
// Keys are arbitrary byte slices.  Callers are responsible for namespacing
// their keys to avoid collisions (e.g., prefix "state/" for world-state
// entries, "block/" for block headers).
package storage

import "errors"

// ErrKeyNotFound is returned by [Store.Get] when a key does not exist.
var ErrKeyNotFound = errors.New("storage: key not found")

// Store is the minimal interface for a GXQS embedded key-value store.
// All methods must be safe for concurrent use unless otherwise documented.
type Store interface {
	// Get retrieves the value for key.
	// Returns [ErrKeyNotFound] when the key does not exist.
	Get(key []byte) ([]byte, error)

	// Set stores value under key, overwriting any existing value.
	Set(key, value []byte) error

	// Delete removes key from the store.
	// Deleting a non-existent key is a no-op and returns nil.
	Delete(key []byte) error

	// Has reports whether key exists in the store.
	Has(key []byte) (bool, error)

	// Iterate calls fn for every key with the given prefix, in lexicographic
	// key order.  Iteration stops early when fn returns false.
	// The key and value slices passed to fn are valid only for the duration
	// of each fn call; callers must copy them if they need to outlive the call.
	Iterate(prefix []byte, fn func(key, value []byte) bool) error

	// Close releases all resources held by the store.
	// After Close, the behaviour of any other method is undefined.
	Close() error
}

// Batch is an optional interface for stores that support atomic batch writes.
// Use type-assertion to check whether a [Store] implements Batch.
type Batch interface {
	// NewBatch returns a write batch.
	NewBatch() WriteBatch
}

// WriteBatch accumulates a set of Set and Delete operations for atomic commit.
type WriteBatch interface {
	// Set queues a key-value write.
	Set(key, value []byte)
	// Delete queues a key deletion.
	Delete(key []byte)
	// Write commits all queued operations atomically.
	Write() error
	// Reset discards all queued operations without committing.
	Reset()
}
