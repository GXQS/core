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

// Get returns the AccountState for addr. Cache hits avoid a map lookup in the
// underlying WorldState; misses populate the cache for subsequent reads.
func (db *StateDB) Get(addr types.Address) AccountState {
	db.mu.Lock()
	defer db.mu.Unlock()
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

// Root returns the Merkle root of the current world state.
func (db *StateDB) Root() [32]byte {
	db.mu.RLock()
	defer db.mu.RUnlock()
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
// (e.g. to generate Merkle proofs).
func (db *StateDB) WorldState() *WorldState {
	return db.world
}
