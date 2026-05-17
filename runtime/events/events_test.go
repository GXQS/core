package events_test

import (
	"errors"
	"testing"

	"github.com/gxqs/core/runtime/events"
)

// TestAppendAndRetrieve verifies basic append and event retrieval.
func TestAppendAndRetrieve(t *testing.T) {
	log := events.NewEventLog()
	if log.Len() != 0 {
		t.Fatalf("new log should be empty, got len %d", log.Len())
	}

	ev := log.Append(events.TypeBlockFinalized, []byte("payload-0"))
	if ev.Index != 0 {
		t.Fatalf("first event index should be 0, got %d", ev.Index)
	}
	if ev.Type != events.TypeBlockFinalized {
		t.Fatalf("wrong event type: %q", ev.Type)
	}
	if log.Len() != 1 {
		t.Fatalf("expected len 1, got %d", log.Len())
	}

	got, err := log.Event(0)
	if err != nil {
		t.Fatalf("Event(0): %v", err)
	}
	if got.Index != ev.Index || got.Hash != ev.Hash {
		t.Fatalf("retrieved event does not match appended event")
	}
}

// TestHashChain verifies that each event correctly chains to its predecessor.
func TestHashChain(t *testing.T) {
	log := events.NewEventLog()
	n := 5
	for i := 0; i < n; i++ {
		log.Append(events.TypeTransactionExecuted, []byte{byte(i)})
	}

	if err := log.Verify(0, uint64(n)); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// Verify that the zero-hash precedes the first event.
	first, _ := log.Event(0)
	var zero [32]byte
	if first.PrevHash != zero {
		t.Fatal("first event PrevHash should be zero")
	}

	// Verify each event's PrevHash equals the previous event's Hash.
	for i := 1; i < n; i++ {
		prev, _ := log.Event(uint64(i - 1))
		cur, _ := log.Event(uint64(i))
		if cur.PrevHash != prev.Hash {
			t.Fatalf("event %d PrevHash does not match event %d Hash", i, i-1)
		}
	}
}

// TestHeadUpdates verifies that Head() tracks the latest event.
func TestHeadUpdates(t *testing.T) {
	log := events.NewEventLog()
	var zero [32]byte
	if log.Head() != zero {
		t.Fatal("empty log Head should be zero")
	}

	ev1 := log.Append(events.TypeBlockFinalized, []byte("a"))
	if log.Head() != ev1.Hash {
		t.Fatal("Head should equal the latest event hash")
	}

	ev2 := log.Append(events.TypeBlockFinalized, []byte("b"))
	if log.Head() != ev2.Hash {
		t.Fatal("Head not updated after second append")
	}
}

// TestReplay verifies deterministic replay.
func TestReplay(t *testing.T) {
	log := events.NewEventLog()
	payloads := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d")}
	for _, p := range payloads {
		log.Append(events.TypeTransactionExecuted, p)
	}

	var collected []uint64
	err := log.Replay(1, 3, func(ev *events.Event) error {
		collected = append(collected, ev.Index)
		return nil
	})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if len(collected) != 2 || collected[0] != 1 || collected[1] != 2 {
		t.Fatalf("unexpected replay indices: %v", collected)
	}
}

// TestReplayHandlerError verifies that Replay aborts on handler error.
func TestReplayHandlerError(t *testing.T) {
	log := events.NewEventLog()
	for i := 0; i < 5; i++ {
		log.Append(events.TypeBlockFinalized, []byte{byte(i)})
	}

	sentinel := errors.New("stop")
	count := 0
	err := log.Replay(0, 5, func(ev *events.Event) error {
		count++
		if count == 3 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if count != 3 {
		t.Fatalf("handler called %d times, expected 3", count)
	}
}

// TestCheckpoint verifies checkpoint creation.
func TestCheckpoint(t *testing.T) {
	log := events.NewEventLog()

	// Empty log.
	if _, err := log.Checkpoint(0); !errors.Is(err, events.ErrEmptyLog) {
		t.Fatalf("expected ErrEmptyLog, got %v", err)
	}

	for i := 0; i < 4; i++ {
		log.Append(events.TypeStateCheckpoint, []byte{byte(i)})
	}

	cp, err := log.Checkpoint(2)
	if err != nil {
		t.Fatalf("Checkpoint(2): %v", err)
	}
	if cp.Index != 2 {
		t.Fatalf("checkpoint index: want 2, got %d", cp.Index)
	}
	ev2, _ := log.Event(2)
	if cp.HeadHash != ev2.Hash {
		t.Fatal("checkpoint HeadHash does not match event hash at index")
	}
}

// TestOutOfRangeErrors validates index-out-of-range error returns.
func TestOutOfRangeErrors(t *testing.T) {
	log := events.NewEventLog()
	log.Append(events.TypeBlockFinalized, nil)

	if _, err := log.Event(99); !errors.Is(err, events.ErrIndexOutOfRange) {
		t.Fatalf("expected ErrIndexOutOfRange, got %v", err)
	}
	if err := log.Replay(0, 99, func(*events.Event) error { return nil }); !errors.Is(err, events.ErrIndexOutOfRange) {
		t.Fatalf("expected ErrIndexOutOfRange from Replay, got %v", err)
	}
	if err := log.Verify(0, 99); !errors.Is(err, events.ErrIndexOutOfRange) {
		t.Fatalf("expected ErrIndexOutOfRange from Verify, got %v", err)
	}
}
