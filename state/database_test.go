package state_test

import (
	"testing"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

func TestStateDBGetSetBasic(t *testing.T) {
	ws := state.NewWorldState()
	db := state.NewStateDB(ws)

	var addr types.Address
	addr[0] = 0x01

	// Initial get returns zero state.
	s := db.Get(addr)
	if s.Balance != 0 || s.Nonce != 0 {
		t.Fatalf("expected zero state, got %+v", s)
	}

	// Set and retrieve.
	db.Set(addr, state.AccountState{Balance: 1000, Nonce: 5})
	s = db.Get(addr)
	if s.Balance != 1000 || s.Nonce != 5 {
		t.Fatalf("expected balance=1000 nonce=5, got %+v", s)
	}
}

func TestStateDBCacheHit(t *testing.T) {
	ws := state.NewWorldState()
	db := state.NewStateDB(ws)

	var addr types.Address
	addr[1] = 0x42

	db.Set(addr, state.AccountState{Balance: 777})

	// Second Get should come from cache; result must match.
	s := db.Get(addr)
	if s.Balance != 777 {
		t.Fatalf("expected balance=777 from cache, got %d", s.Balance)
	}
}

func TestStateDBRootConsistency(t *testing.T) {
	ws := state.NewWorldState()
	db := state.NewStateDB(ws)

	var a, b types.Address
	a[0], b[0] = 0xAA, 0xBB

	db.Set(a, state.AccountState{Balance: 100})
	db.Set(b, state.AccountState{Balance: 200})

	r1 := db.Root()
	// Root must be deterministic.
	r2 := db.Root()
	if r1 != r2 {
		t.Fatal("Root is not deterministic")
	}
	if r1 == (hash.Digest32{}) {
		t.Fatal("Root should not be zero")
	}
}

func TestStateDBFlushCacheAndReread(t *testing.T) {
	ws := state.NewWorldState()
	db := state.NewStateDB(ws)

	var addr types.Address
	addr[0] = 0x99
	db.Set(addr, state.AccountState{Balance: 500})

	db.FlushCache()

	// After flush the data is still in WorldState; Get should reload from there.
	s := db.Get(addr)
	if s.Balance != 500 {
		t.Fatalf("expected balance=500 after cache flush, got %d", s.Balance)
	}
}

func TestStateDBInvalidateCache(t *testing.T) {
	ws := state.NewWorldState()
	db := state.NewStateDB(ws)

	var addr types.Address
	addr[0] = 0x11
	db.Set(addr, state.AccountState{Balance: 300})

	// Invalidate the cache entry.
	db.InvalidateCache(addr)

	// Set via WorldState directly (bypassing cache).
	ws.Set(addr, state.AccountState{Balance: 999})

	// Get should reload from WorldState and return the updated value.
	s := db.Get(addr)
	if s.Balance != 999 {
		t.Fatalf("expected balance=999 after invalidation, got %d", s.Balance)
	}
}
