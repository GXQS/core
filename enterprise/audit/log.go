// Package audit provides a quantum-resistant, tamper-proof audit log for
// GXQS enterprise deployments.
//
// Each log entry is signed with SLH-DSA-SHAKE-192s (SPHINCS+) for long-term
// archival security. Entries are committed into an append-only Merkle tree so
// that the integrity of any time range can be proven with a compact proof
// chain. This satisfies SOC 2 Type II requirements for immutable audit trails.
package audit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/slhdsa"
	"github.com/gxqs/core/types"
)

// OperationType classifies an auditable event.
type OperationType string

const (
	OpTransfer   OperationType = "TRANSFER"
	OpStake      OperationType = "STAKE"
	OpUnstake    OperationType = "UNSTAKE"
	OpGovernance OperationType = "GOVERNANCE"
	OpSlash      OperationType = "SLASH"
	OpBridge     OperationType = "BRIDGE"
)

// LogEntry is a single immutable audit record.
type LogEntry struct {
	// Sequence is the monotonically increasing entry number.
	Sequence uint64
	// Timestamp is the Unix millisecond timestamp of the operation.
	Timestamp int64
	// Operation classifies the auditable event.
	Operation OperationType
	// Entity is the primary address involved in the operation.
	Entity types.Address
	// Metadata carries operation-specific encoded data (e.g. serialised tx).
	Metadata []byte
	// QCSignature is the SLH-DSA-SHAKE-192s signature providing long-term
	// quantum-safe archival proof that this entry was produced by the logger.
	QCSignature []byte
}

// Bytes returns the canonical serialisation of the log entry, excluding
// QCSignature, for use as the signing payload.
func (e *LogEntry) Bytes() []byte {
	opBytes := []byte(e.Operation)
	buf := make([]byte, 8+8+4+len(opBytes)+types.AddressSize+4+len(e.Metadata))
	off := 0
	binary.BigEndian.PutUint64(buf[off:], e.Sequence)
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(e.Timestamp))
	off += 8
	binary.BigEndian.PutUint32(buf[off:], uint32(len(opBytes)))
	off += 4
	copy(buf[off:], opBytes)
	off += len(opBytes)
	copy(buf[off:], e.Entity[:])
	off += types.AddressSize
	binary.BigEndian.PutUint32(buf[off:], uint32(len(e.Metadata)))
	off += 4
	copy(buf[off:], e.Metadata)
	return buf
}

// Hash returns the SHA3-256 commitment to this log entry (signed payload).
func (e *LogEntry) Hash() hash.Digest32 {
	return hash.SHA3256(e.Bytes())
}

// AuditLog is a tamper-proof, sequenced log backed by a Merkle tree and
// protected with SLH-DSA long-term signatures.
//
// All methods are safe for concurrent use.
type AuditLog struct {
	mu        sync.Mutex
	signer    *slhdsa.KeyPair
	entries   []*LogEntry
	leaves    []hash.Digest32
	sequencer uint64
}

// NewAuditLog creates an empty AuditLog. signer is used to produce
// SLH-DSA long-term signatures on each appended entry.
func NewAuditLog(signer *slhdsa.KeyPair) (*AuditLog, error) {
	if signer == nil {
		return nil, errors.New("audit: signer must not be nil")
	}
	return &AuditLog{signer: signer}, nil
}

// Append signs and appends a new log entry. It assigns the next sequence
// number, timestamps the entry, produces an SLH-DSA signature, and commits
// the entry hash to the internal Merkle tree.
func (a *AuditLog) Append(op OperationType, entity types.Address, metadata []byte) (*LogEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	entry := &LogEntry{
		Sequence:  a.sequencer,
		Timestamp: time.Now().UnixMilli(),
		Operation: op,
		Entity:    entity,
		Metadata:  metadata,
	}

	sig, err := a.signer.Sign(entry.Bytes())
	if err != nil {
		return nil, fmt.Errorf("audit: signing failed: %w", err)
	}
	entry.QCSignature = sig

	a.entries = append(a.entries, entry)
	entryHash := entry.Hash()
	a.leaves = append(a.leaves, hash.MerkleLeaf(entryHash[:]))
	a.sequencer++
	return entry, nil
}

// Root returns the current Merkle root over all appended entries.
// Returns the zero hash for an empty log.
func (a *AuditLog) Root() hash.Digest32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.leaves) == 0 {
		return hash.Digest32{}
	}
	return merkleRoot(a.leaves)
}

// Len returns the number of log entries.
func (a *AuditLog) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}

// Entry returns the log entry at the given zero-based index.
func (a *AuditLog) Entry(idx int) (*LogEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if idx < 0 || idx >= len(a.entries) {
		return nil, fmt.Errorf("audit: index %d out of range [0, %d)", idx, len(a.entries))
	}
	return a.entries[idx], nil
}

// Verify checks the SLH-DSA signature on every entry from sequence [from, to)
// and returns any verification failure.
func (a *AuditLog) Verify(from, to uint64, verifyPubKey []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.entries {
		if e.Sequence < from || e.Sequence >= to {
			continue
		}
		if err := slhdsa.Verify(verifyPubKey, e.Bytes(), e.QCSignature); err != nil {
			return fmt.Errorf("audit: entry %d signature invalid: %w", e.Sequence, err)
		}
	}
	return nil
}

// VerifyIntegrity recomputes the Merkle leaf for every stored entry and
// checks that it matches the committed leaf in the internal tree. It also
// re-verifies the SLH-DSA signature on each entry so that both the tree
// structure and individual entry authenticity are confirmed.
//
// Returns an error if any tampering is detected.
func (a *AuditLog) VerifyIntegrity(verifyPubKey []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.entries) != len(a.leaves) {
		return errors.New("audit: integrity check failed: entry and leaf count mismatch")
	}

	// Recompute each leaf from the stored entry bytes and compare against the
	// committed leaf in the Merkle tree. Any discrepancy indicates that either
	// the entry bytes or the committed leaf have been modified after the fact.
	recomputedLeaves := make([]hash.Digest32, len(a.entries))
	for i, e := range a.entries {
		// Validate that entries are in canonical, strictly-monotonic sequence
		// order. An adversary who reorders or duplicates entries while keeping
		// the leaf hashes consistent would otherwise pass the leaf-hash checks.
		if e.Sequence != uint64(i) {
			return fmt.Errorf("audit: integrity check failed: entry at position %d has sequence %d (expected %d)", i, e.Sequence, i)
		}
		entryHash := e.Hash()
		recomputed := hash.MerkleLeaf(entryHash[:])
		if recomputed != a.leaves[i] {
			return fmt.Errorf("audit: integrity check failed: entry %d leaf mismatch", e.Sequence)
		}
		recomputedLeaves[i] = recomputed
		// Re-verify the SLH-DSA signature for every entry.
		if err := slhdsa.Verify(verifyPubKey, e.Bytes(), e.QCSignature); err != nil {
			return fmt.Errorf("audit: integrity check failed: entry %d signature invalid: %w", e.Sequence, err)
		}
	}

	// Final structural check: the root derived from the recomputed leaves must
	// equal the root derived from the stored leaves. If an adversary modified
	// the stored leaves slice without touching the entries, this detects it.
	if len(recomputedLeaves) > 0 {
		computedRoot := merkleRoot(recomputedLeaves)
		storedRoot := merkleRoot(a.leaves)
		if computedRoot != storedRoot {
			return errors.New("audit: integrity check failed: Merkle root mismatch – log may have been tampered with")
		}
	}
	return nil
}

// merkleRoot computes a balanced binary Merkle root over leaves.
func merkleRoot(leaves []hash.Digest32) hash.Digest32 {
	if len(leaves) == 1 {
		return leaves[0]
	}
	if len(leaves)%2 != 0 {
		leaves = append(leaves, leaves[len(leaves)-1])
	}
	next := make([]hash.Digest32, len(leaves)/2)
	for i := range next {
		next[i] = hash.MerkleInterior(leaves[2*i], leaves[2*i+1])
	}
	return merkleRoot(next)
}
