// Package events implements the GXQS deterministic event sourcing engine.
//
// All state mutations in the GXQS protocol are recorded as immutable,
// hash-chained events in an [EventLog].  The log is append-only: once written,
// an event can never be modified or deleted.  Replaying the log from any
// checkpoint deterministically reconstructs the protocol state at that point.
//
// # Hash chain
//
// Each event includes the SHA3-256 hash of its predecessor (PrevHash), forming
// an explicit hash chain analogous to a blockchain.  Tampering with any event
// invalidates all subsequent hashes, making corruption immediately detectable.
//
// # Checkpointing
//
// [EventLog.Checkpoint] captures a lightweight snapshot of the log head at
// any index.  Snapshots allow fast recovery: instead of replaying from genesis,
// a node can load the nearest checkpoint and replay only the trailing events.
//
// # Determinism guarantee
//
// Given the same sequence of (EventType, payload) inputs, [EventLog.Append]
// always produces identical hashes regardless of platform, time zone, or Go
// version.  The only non-deterministic field is [Event.TimeNano], which
// callers may ignore for hash-chain verification.
package events

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"github.com/gxqs/core/crypto/hash"
)

// EventType is a dot-delimited string identifier for an event category.
// Registered event types follow the pattern "<domain>.<action>", e.g.
// "block.finalized" or "validator.slashed".
type EventType string

// Built-in event types emitted by the GXQS protocol.
const (
	// TypeBlockFinalized is emitted after a block achieves ≥ 2/3 pre-commits.
	TypeBlockFinalized EventType = "block.finalized"
	// TypeTransactionExecuted is emitted for each transaction applied to state.
	TypeTransactionExecuted EventType = "transaction.executed"
	// TypeValidatorSlashed is emitted when a validator is penalised.
	TypeValidatorSlashed EventType = "validator.slashed"
	// TypeValidatorUpdated is emitted when the active validator set changes.
	TypeValidatorUpdated EventType = "validator.updated"
	// TypeStateCheckpoint is emitted every CheckpointInterval events.
	TypeStateCheckpoint EventType = "state.checkpoint"
)

// CheckpointInterval is the number of events between automatic checkpoints.
const CheckpointInterval = 10_000

// Event is an immutable record of a single protocol state transition.
// Once appended to an [EventLog], an Event is never modified.
type Event struct {
	// Index is the zero-based, monotonically increasing position in the log.
	Index uint64
	// Type identifies the event category.
	Type EventType
	// Payload carries the serialised, event-specific data.
	Payload []byte
	// PrevHash is the SHA3-256 hash of the preceding event (all-zeros for the
	// genesis event at index 0).
	PrevHash hash.Digest32
	// Hash is SHA3-256( Index || Type || Payload || PrevHash ).
	Hash hash.Digest32
	// TimeNano is the Unix nanosecond timestamp at the time of appending.
	// It is informational only and is NOT included in the Hash computation.
	TimeNano int64
}

// computeHash derives the canonical hash for an event.
// hash = SHA3-256( bigEndian(index,8) || typeLen(1) || type || payload || prevHash(32) )
func computeHash(index uint64, typ EventType, payload []byte, prev hash.Digest32) hash.Digest32 {
	typeBytes := []byte(typ)
	buf := make([]byte, 8+1+len(typeBytes)+len(payload)+32)
	binary.BigEndian.PutUint64(buf[0:], index)
	buf[8] = byte(len(typeBytes))
	copy(buf[9:], typeBytes)
	copy(buf[9+len(typeBytes):], payload)
	copy(buf[9+len(typeBytes)+len(payload):], prev[:])
	return hash.SHA3256(buf)
}

// Checkpoint is a lightweight snapshot of an [EventLog] at a specific index.
// It enables fast recovery by avoiding a full replay from genesis.
type Checkpoint struct {
	// Index is the log index at which this checkpoint was taken.
	Index uint64
	// HeadHash is the [Event.Hash] of the event at Index.
	HeadHash hash.Digest32
	// TimeNano is the wall-clock time at which the checkpoint was created.
	TimeNano int64
}

// ErrEmptyLog is returned when an operation requires at least one event but
// the log is empty.
var ErrEmptyLog = errors.New("events: log is empty")

// ErrIndexOutOfRange is returned when a requested index exceeds the log length.
var ErrIndexOutOfRange = errors.New("events: index out of range")

// ErrHashMismatch is returned by [EventLog.Verify] when a hash chain break is
// detected.
var ErrHashMismatch = errors.New("events: hash chain integrity violation")

// EventLog is a thread-safe, append-only, hash-chained event log.
//
// All methods are safe for concurrent use.  The underlying slice grows
// without shrinking; for long-running nodes use checkpoints to manage memory
// (future: persist to storage.Store and evict old events from RAM).
type EventLog struct {
	mu      sync.RWMutex
	events  []*Event
	head    hash.Digest32 // hash of the most recent event; zero when empty
}

// NewEventLog creates an empty EventLog.
func NewEventLog() *EventLog {
	return &EventLog{}
}

// Append adds a new event to the log.
// It computes and stores the hash chain link before returning the finalised
// *Event.  Append is safe for concurrent use.
func (l *EventLog) Append(typ EventType, payload []byte) *Event {
	l.mu.Lock()
	defer l.mu.Unlock()

	idx := uint64(len(l.events))
	prev := l.head
	h := computeHash(idx, typ, payload, prev)

	// Copy payload to avoid aliasing with the caller's buffer.
	p := make([]byte, len(payload))
	copy(p, payload)

	ev := &Event{
		Index:    idx,
		Type:     typ,
		Payload:  p,
		PrevHash: prev,
		Hash:     h,
		TimeNano: time.Now().UnixNano(),
	}
	l.events = append(l.events, ev)
	l.head = h
	return ev
}

// Event returns the event at the given index, or [ErrIndexOutOfRange] if index
// is beyond the current log length.
func (l *EventLog) Event(index uint64) (*Event, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if index >= uint64(len(l.events)) {
		return nil, ErrIndexOutOfRange
	}
	return l.events[index], nil
}

// Len returns the number of events currently in the log.
func (l *EventLog) Len() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return uint64(len(l.events))
}

// Head returns the hash of the most recent event, or a zero digest if the log
// is empty.
func (l *EventLog) Head() hash.Digest32 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.head
}

// Checkpoint returns a [Checkpoint] at the given index.
// Returns [ErrIndexOutOfRange] when index is beyond the current log length, or
// [ErrEmptyLog] when the log is empty.
func (l *EventLog) Checkpoint(index uint64) (*Checkpoint, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if len(l.events) == 0 {
		return nil, ErrEmptyLog
	}
	if index >= uint64(len(l.events)) {
		return nil, ErrIndexOutOfRange
	}
	return &Checkpoint{
		Index:    index,
		HeadHash: l.events[index].Hash,
		TimeNano: time.Now().UnixNano(),
	}, nil
}

// Replay calls handler for every event in [from, to).
// Replay is deterministic: the same log always produces the same call sequence.
// Returns [ErrIndexOutOfRange] if to exceeds the log length.
// Returns immediately with handler's error if handler returns a non-nil error.
func (l *EventLog) Replay(from, to uint64, handler func(*Event) error) error {
	l.mu.RLock()
	n := uint64(len(l.events))
	l.mu.RUnlock()

	if to > n {
		return ErrIndexOutOfRange
	}
	for i := from; i < to; i++ {
		l.mu.RLock()
		ev := l.events[i]
		l.mu.RUnlock()
		if err := handler(ev); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks the integrity of the hash chain for all events in [from, to).
// Returns [ErrHashMismatch] at the first broken link, or nil if the chain is
// intact.
func (l *EventLog) Verify(from, to uint64) error {
	l.mu.RLock()
	n := uint64(len(l.events))
	l.mu.RUnlock()

	if to > n {
		return ErrIndexOutOfRange
	}

	var prevHash hash.Digest32
	if from > 0 {
		l.mu.RLock()
		prevHash = l.events[from-1].Hash
		l.mu.RUnlock()
	}

	for i := from; i < to; i++ {
		l.mu.RLock()
		ev := l.events[i]
		l.mu.RUnlock()

		if ev.PrevHash != prevHash {
			return ErrHashMismatch
		}
		expected := computeHash(ev.Index, ev.Type, ev.Payload, ev.PrevHash)
		if ev.Hash != expected {
			return ErrHashMismatch
		}
		prevHash = ev.Hash
	}
	return nil
}
