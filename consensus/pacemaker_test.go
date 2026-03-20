package consensus_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/gxqs/core/consensus"
)

// testTimeout is a short duration used in place of FinalityTimeout so that
// timer-driven tests complete quickly.
const testTimeout = 50 * time.Millisecond

func TestPacemakerTimeoutTriggersViewChange(t *testing.T) {
	var called int64
	var gotView uint64

	pm := consensus.NewPacemaker(func(newView uint64) {
		atomic.StoreInt64(&called, 1)
		atomic.StoreUint64(&gotView, newView)
	})
	pm.Start()

	// ForceViewChange immediately advances the view and fires the callback
	// synchronously in the caller's goroutine.
	pm.ForceViewChange()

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

// TestPacemakerTimerDrivenViewChange validates the real timer-driven path by
// using NewPacemakerWithTimeout with a short duration so the test does not
// have to wait 2 seconds.
func TestPacemakerTimerDrivenViewChange(t *testing.T) {
	var called int64
	var gotView uint64

	pm := consensus.NewPacemakerWithTimeout(func(newView uint64) {
		atomic.StoreInt64(&called, 1)
		atomic.StoreUint64(&gotView, newView)
	}, testTimeout)
	pm.Start()

	// Wait for the timer goroutine to fire; bound the wait so the test fails
	// clearly rather than hanging if the timer is broken.
	deadline := time.Now().Add(testTimeout + 200*time.Millisecond)
	for {
		if atomic.LoadInt64(&called) != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("onViewChange was not called within %v", testTimeout+200*time.Millisecond)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if v := atomic.LoadUint64(&gotView); v != 1 {
		t.Fatalf("timer-driven view change: got view=%d want 1", v)
	}
	if pm.View() != 1 {
		t.Fatalf("Pacemaker.View() = %d, want 1", pm.View())
	}
	pm.Stop()
}

// TestPacemakerTimerConsecutiveFires verifies that consecutive timer fires each
// advance the view by exactly 1 with no double-counting (validates the
// generation-counter fix for the timer-race condition).
func TestPacemakerTimerConsecutiveFires(t *testing.T) {
	var callCount int64
	pm := consensus.NewPacemakerWithTimeout(func(_ uint64) {
		atomic.AddInt64(&callCount, 1)
	}, testTimeout)
	pm.Start()

	// Wait for exactly 2 timer fires (2× testTimeout + slack).
	time.Sleep(2*testTimeout + 30*time.Millisecond)
	pm.Stop()

	// Give any in-flight goroutine time to complete.
	time.Sleep(5 * time.Millisecond)

	got := atomic.LoadInt64(&callCount)
	if got != 2 {
		t.Fatalf("expected exactly 2 timer-driven view changes, got %d", got)
	}
	if pm.View() != 2 {
		t.Fatalf("View() = %d, want 2", pm.View())
	}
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
