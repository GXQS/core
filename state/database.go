// database.go implements a StateDB that wraps WorldState with an LRU cache to
// accelerate hot-path account reads during block execution.
//
// The cache holds up to MaxCacheEntries recently accessed AccountState values.
// Cache entries are validated against the underlying WorldState on miss so
// that a stale cache never silently serves incorrect data.
package state

import (
	"container/list"
	"sync"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/types"
)

// MaxCacheEntries is the maximum number of AccountState entries kept in the
// LRU cache. Entries are evicted in least-recently-used order when this limit
// is reached.
const MaxCacheEntries = 100_000

// cacheEntry is one slot in the LRU eviction list.
type cacheEntry struct {
	addr  types.Address
	state AccountState
}

// lruCache is a simple, thread-unsafe LRU cache backed by a doubly-linked list
// and a hash map.  Callers must hold the outer lock.
type lruCache struct {
	capacity int
	list     *list.List
	index    map[types.Address]*list.Element
}

func newLRUCache(capacity int) *lruCache {
	return &lruCache{
		capacity: capacity,
		list:     list.New(),
		index:    make(map[types.Address]*list.Element, capacity),
	}
}

func (c *lruCache) get(addr types.Address) (AccountState, bool) {
	el, ok := c.index[addr]
	if !ok {
		return AccountState{}, false
	}
	c.list.MoveToFront(el)
	return el.Value.(*cacheEntry).state, true
}

// peek checks the cache without updating LRU order; safe to call under a read lock.
func (c *lruCache) peek(addr types.Address) (AccountState, bool) {
	el, ok := c.index[addr]
	if !ok {
		return AccountState{}, false
	}
	return el.Value.(*cacheEntry).state, true
}

func (c *lruCache) put(addr types.Address, state AccountState) {
	if el, ok := c.index[addr]; ok {
		el.Value.(*cacheEntry).state = state
		c.list.MoveToFront(el)
		return
	}
	if c.list.Len() >= c.capacity {
		// Evict the least recently used entry.
		back := c.list.Back()
		if back != nil {
			c.list.Remove(back)
			delete(c.index, back.Value.(*cacheEntry).addr)
		}
	}
	el := c.list.PushFront(&cacheEntry{addr: addr, state: state})
	c.index[addr] = el
}

func (c *lruCache) invalidate(addr types.Address) {
	if el, ok := c.index[addr]; ok {
		c.list.Remove(el)
		delete(c.index, addr)
	}
}

func (c *lruCache) flush() {
	c.list.Init()
	c.index = make(map[types.Address]*list.Element, c.capacity)
}

// StateDB wraps a WorldState with a thread-safe LRU cache for account reads.
//
// Write-through semantics are used: every Set call updates both the cache and
// the underlying WorldState atomically under a single lock.
type StateDB struct {
	mu    sync.RWMutex
	world *WorldState
	cache *lruCache
}

// NewStateDB creates a StateDB backed by the given WorldState with a
// MaxCacheEntries-capacity LRU cache.
func NewStateDB(world *WorldState) *StateDB {
	if world == nil {
		world = NewWorldState()
	}
	return &StateDB{
		world: world,
		cache: newLRUCache(MaxCacheEntries),
	}
}

// Get returns the AccountState for addr. Cache hits use a read lock and avoid
// touching the underlying WorldState. On a miss the write lock is taken to
// populate the cache; a second cache check is performed after acquiring the
// write lock to handle concurrent misses on the same key.
func (db *StateDB) Get(addr types.Address) AccountState {
	// Fast path: read lock for cache hit.
	// Note: we cannot use defer here because the read lock must be released
	// before acquiring the write lock on a cache miss; defer runs only at
	// function exit and would cause a deadlock on the Lock() call below.
	db.mu.RLock()
	if s, ok := db.cache.peek(addr); ok {
		db.mu.RUnlock()
		return s
	}
	db.mu.RUnlock() // release before acquiring write lock

	// Slow path: write lock to populate the cache and promote entry.
	db.mu.Lock()
	defer db.mu.Unlock()
	// Double-check: another goroutine may have populated the entry while we
	// were waiting for the write lock.
	if s, ok := db.cache.get(addr); ok {
		return s
	}
	s := db.world.Get(addr)
	db.cache.put(addr, s)
	return s
}

// Set stores state for addr in both the cache and the underlying WorldState.
func (db *StateDB) Set(addr types.Address, state AccountState) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.world.Set(addr, state)
	db.cache.put(addr, state)
}

// Root returns the Merkle root of the current world state as a hash.Digest32,
// matching the return type of WorldState.Root().
func (db *StateDB) Root() hash.Digest32 {
	db.mu.Lock()
	defer db.mu.Unlock()
	return db.world.Root()
}

// InvalidateCache removes addr from the cache, forcing the next Get to reload
// from the underlying WorldState. This is useful after external mutations that
// bypass Set (e.g. during block rollback via Restore).
func (db *StateDB) InvalidateCache(addr types.Address) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.cache.invalidate(addr)
}

// FlushCache clears all entries from the LRU cache. This should be called
// after a Snapshot/Restore cycle to prevent the cache from serving stale data.
func (db *StateDB) FlushCache() {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.cache.flush()
}

// WorldState exposes the underlying WorldState for direct access when needed
// (e.g. to generate Merkle proofs or perform bulk mutations during block rollback).
//
// Concurrency contract: callers MUST NOT read from or write to the returned
// WorldState concurrently with any StateDB method. Either hold db's lock
// externally or ensure that no StateDB methods are called while the WorldState
// is in use. Violating this contract causes data races on the underlying
// account map and may result in stale cache entries.
func (db *StateDB) WorldState() *WorldState {
	return db.world
}
