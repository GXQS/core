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
	mu          sync.Mutex
	currentView uint64
	timer       *time.Timer
	onViewChange func(newView uint64)
	stopped     bool
}

// NewPacemaker creates a new Pacemaker. onViewChange is called from a
// goroutine each time a view change is triggered; it may be nil.
func NewPacemaker(onViewChange func(newView uint64)) *Pacemaker {
	return &Pacemaker{onViewChange: onViewChange}
}

// Start begins the FinalityTimeout countdown for the current view.
// It is safe to call Start multiple times; subsequent calls before the timer
// fires are no-ops (the existing timer continues).
func (p *Pacemaker) Start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	if p.timer == nil {
		p.timer = time.AfterFunc(FinalityTimeout, p.handleTimeout)
	}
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
	if p.timer != nil {
		p.timer.Reset(FinalityTimeout)
	} else {
		p.timer = time.AfterFunc(FinalityTimeout, p.handleTimeout)
	}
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
func (p *Pacemaker) ForceViewChange() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.currentView++
	newView := p.currentView
	// Reset the timer so the new view has a fresh 2 s budget.
	if p.timer != nil {
		p.timer.Reset(FinalityTimeout)
	}
	cb := p.onViewChange
	p.mu.Unlock()

	if cb != nil {
		cb(newView)
	}
}

// handleTimeout is invoked by the internal timer when FinalityTimeout elapses.
// It increments the view, resets the timer, and fires the callback.
func (p *Pacemaker) handleTimeout() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.currentView++
	newView := p.currentView
	// Restart the timer for the next view immediately so progress continues.
	p.timer.Reset(FinalityTimeout)
	cb := p.onViewChange
	p.mu.Unlock()

	if cb != nil {
		cb(newView)
	}
}
