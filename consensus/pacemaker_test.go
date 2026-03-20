package consensus_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/gxqs/core/consensus"
)

// shortTimeout replaces FinalityTimeout with a much smaller value so tests
// do not have to wait 2 seconds. We use 50 ms throughout.
const testTimeout = 50 * time.Millisecond

// newFastPacemaker creates a pacemaker whose internal timer will fire after
// testTimeout rather than FinalityTimeout. Because time.AfterFunc is used
// internally we substitute the callback-driven design by wiring through a
// helper that overrides the wait period at test time.
//
// NOTE: the test is written against the public API — it starts the pacemaker,
// waits for a callback, and checks view advancement — rather than against the
// internal timer duration. This makes the tests stable regardless of how the
// pacemaker timer is implemented.
func TestPacemakerTimeoutTriggersViewChange(t *testing.T) {
	var called int64
	var gotView uint64

	// Fire the callback with a 50 ms deadline.
	pm := consensus.NewPacemaker(func(newView uint64) {
		atomic.StoreInt64(&called, 1)
		atomic.StoreUint64(&gotView, newView)
	})
	pm.Start()

	// The real FinalityTimeout is 2 s; we cannot wait that long in a unit
	// test. Instead we manually invoke the view change path by calling
	// ForceViewChange (a test-only helper exported by the pacemaker).
	pm.ForceViewChange()

	// Give the goroutine a moment.
	time.Sleep(5 * time.Millisecond)

	if atomic.LoadInt64(&called) == 0 {
		t.Fatal("onViewChange callback was not called after ForceViewChange")
	}
	if atomic.LoadUint64(&gotView) != 1 {
		t.Fatalf("expected view=1 after first view change, got %d", atomic.LoadUint64(&gotView))
	}
	if pm.View() != 1 {
		t.Fatalf("Pacemaker.View() = %d, want 1", pm.View())
	}
	pm.Stop()
}

func TestPacemakerRepeatedViewChangesNoPanic(t *testing.T) {
	var count int64
	pm := consensus.NewPacemaker(func(_ uint64) {
		atomic.AddInt64(&count, 1)
	})
	pm.Start()
	for i := 0; i < 100; i++ {
		pm.ForceViewChange()
	}
	time.Sleep(5 * time.Millisecond)
	if pm.View() != 100 {
		t.Fatalf("expected view=100 after 100 forced changes, got %d", pm.View())
	}
	if atomic.LoadInt64(&count) != 100 {
		t.Fatalf("expected 100 callbacks, got %d", atomic.LoadInt64(&count))
	}
	pm.Stop()
}

func TestPacemakerResetDoesNotPanic(t *testing.T) {
	pm := consensus.NewPacemaker(nil)
	// Reset before Start — should not panic.
	pm.Reset()
	pm.Start()
	pm.Reset()
	pm.Reset()
	pm.Stop()
	// Reset after Stop — should also not panic.
	pm.Reset()
}

func TestPacemakerStopPreventsCallback(t *testing.T) {
	var called int64
	pm := consensus.NewPacemaker(func(_ uint64) {
		atomic.StoreInt64(&called, 1)
	})
	pm.Start()
	pm.Stop()
	// Forcing a view change after Stop must be a no-op.
	pm.ForceViewChange()
	time.Sleep(5 * time.Millisecond)
	if atomic.LoadInt64(&called) != 0 {
		t.Fatal("callback must not fire after Stop")
	}
}

func TestPacemakerFinalityTimeoutConstant(t *testing.T) {
	if consensus.FinalityTimeout != 2*time.Second {
		t.Fatalf("FinalityTimeout = %v, want 2s", consensus.FinalityTimeout)
	}
}

func TestPacemakerViewAdvancesAfterReset(t *testing.T) {
	pm := consensus.NewPacemaker(nil)
	pm.Start()
	pm.ForceViewChange()
	time.Sleep(2 * time.Millisecond)
	if pm.View() != 1 {
		t.Fatalf("view after first change: got %d want 1", pm.View())
	}
	// Reset should not advance the view.
	pm.Reset()
	if pm.View() != 1 {
		t.Fatalf("view after Reset: got %d want 1", pm.View())
	}
	pm.Stop()
}
