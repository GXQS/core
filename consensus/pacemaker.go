package consensus

import (
	"sync"
	"time"
)

// FinalityTimeout is the maximum time a round may take before the pacemaker
// triggers a deterministic view change. This enforces the 2-second finality
// invariant described in the GXQS engineering specification.
const FinalityTimeout = 2 * time.Second

// Pacemaker drives the BFT consensus view-change protocol.
//
// When a block fails to reach finality within FinalityTimeout, the pacemaker
// increments the current view and fires an optional callback so the consensus
// engine can broadcast a view-change message.  The timer is automatically
// reset on each view change so progress can continue in the next round.
//
// Callback dispatch:
//   - When the internal timer fires, onViewChange is called from the timer
//     goroutine.
//   - When ForceViewChange is called explicitly, onViewChange is called
//     synchronously in the caller's goroutine.
//
// In both cases callers must ensure the callback is safe to call from any
// goroutine.
//
// Usage:
//
//	pm := NewPacemaker(func(view uint64) {
//	    // broadcast ViewChangeMsg for view
//	})
//	pm.Start() // begin timing
//	// on successful block finality:
//	pm.Reset()
//	// on explicit stop:
//	pm.Stop()
type Pacemaker struct {
	mu           sync.Mutex
	currentView  uint64
	timer        *time.Timer
	generation   uint64 // incremented on every timer restart; stale callbacks are ignored
	timeout      time.Duration
	onViewChange func(newView uint64)
	stopped      bool
}

// NewPacemaker creates a new Pacemaker using the standard FinalityTimeout of
// 2 seconds. onViewChange is called each time a view change occurs; it may
// be nil.
func NewPacemaker(onViewChange func(newView uint64)) *Pacemaker {
	return &Pacemaker{onViewChange: onViewChange, timeout: FinalityTimeout}
}

// NewPacemakerWithTimeout creates a Pacemaker with a custom timeout duration.
// This is primarily useful for tests that need a shorter timeout than the
// production 2-second value.
func NewPacemakerWithTimeout(onViewChange func(newView uint64), timeout time.Duration) *Pacemaker {
	return &Pacemaker{onViewChange: onViewChange, timeout: timeout}
}

// Start begins the FinalityTimeout countdown for the current view.
// It is safe to call Start multiple times; subsequent calls before the timer
// fires are no-ops (the existing timer continues).
func (p *Pacemaker) Start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.timer != nil {
		return
	}
	p.restartTimer()
}

// Reset restarts the timeout countdown, typically called when the current
// round achieves finality and the engine advances to the next height/round.
// Reset is safe to call while the timer is running or after it has fired.
func (p *Pacemaker) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	p.restartTimer()
}

// Stop permanently cancels the pacemaker. A stopped pacemaker ignores all
// subsequent Start/Reset calls and will never fire another view change.
func (p *Pacemaker) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	if p.timer != nil {
		p.timer.Stop()
	}
}

// View returns the current view number.
func (p *Pacemaker) View() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.currentView
}

// ForceViewChange immediately advances to the next view without waiting for
// the timer to expire. This is the path taken when the consensus engine
// receives a view-change quorum from its peers, or when triggered by tests.
// The onViewChange callback is called synchronously in the caller's goroutine.
func (p *Pacemaker) ForceViewChange() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.currentView++
	newView := p.currentView
	// Restart the timer so the new view gets a fresh budget.
	p.restartTimer()
	cb := p.onViewChange
	p.mu.Unlock()

	if cb != nil {
		cb(newView)
	}
}

// restartTimer stops any existing timer and creates a new one for the current
// generation.  Every new timer closure captures a unique generation token so
// stale callbacks (goroutines queued before a Stop/Reset) can detect that they
// are no longer current and exit early without advancing the view.
//
// Must be called with p.mu held.
func (p *Pacemaker) restartTimer() {
	if p.timer != nil {
		p.timer.Stop()
	}
	p.generation++
	gen := p.generation
	d := p.timeout
	p.timer = time.AfterFunc(d, func() { p.timerFired(gen) })
}

// timerFired is called by the timer goroutine when the timeout elapses for
// generation gen.  If the pacemaker has been stopped or the generation has
// changed (meaning a Reset or ForceViewChange already replaced this timer),
// the call is silently discarded.
func (p *Pacemaker) timerFired(gen uint64) {
	p.mu.Lock()
	if p.stopped || p.generation != gen {
		p.mu.Unlock()
		return
	}
	p.currentView++
	newView := p.currentView
	// Restart the timer for the next view immediately.
	p.restartTimer()
	cb := p.onViewChange
	p.mu.Unlock()

	if cb != nil {
		cb(newView)
	}
}
