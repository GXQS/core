// Package state - pruning.go implements MMR-based block commitments and
// periodic state snapshotting for GXQS Production Beta.
//
// # Merkle Mountain Range (MMR)
//
// A Merkle Mountain Range is an append-only accumulator that provides
// O(log n) proofs for any included element while only requiring O(log n)
// peaks to be retained. This is ideal for mobile light clients that need
// to verify that a particular block was committed without downloading the
// full block history.
//
// The MMR peaks are stored compactly; each peak is the root of a complete
// binary Merkle sub-tree whose size is a power of two. When two adjacent
// sub-trees of equal size are formed they are merged (bagged) into a single
// larger tree – exactly the standard MMR append operation.
//
// # Snapshotting
//
// Every SnapshotInterval blocks (default 10 000) the current WorldState is
// deep-copied into a Snapshot. Fast-sync nodes download the nearest snapshot
// and replay only the blocks since that snapshot, dramatically reducing
// initial sync time even when block headers carry large PQC signatures.
package state

import (
	"errors"
	"fmt"
	"sync"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/types"
)

// DefaultSnapshotInterval is the number of blocks between consecutive state
// snapshots (10,000 blocks).
const DefaultSnapshotInterval types.BlockHeight = 10_000

// MMR is a thread-safe Merkle Mountain Range accumulator over block IDs.
//
// Each appended element is the SHA3-256 block ID (types.BlockID). The MMR
// maintains a list of "peaks", each the root of a complete power-of-two
// binary Merkle sub-tree. Appending an element is O(log n) amortised.
type MMR struct {
	mu sync.Mutex

	// peaks holds the current mountain peaks ordered from largest to
	// smallest (left to right in the canonical MMR layout).
	peaks []hash.Digest32

	// count is the total number of elements appended.
	count uint64
}

// NewMMR creates an empty Merkle Mountain Range.
func NewMMR() *MMR {
	return &MMR{}
}

// Append adds a new leaf (blockID) to the MMR.
// It returns the updated root commitment after the append.
func (m *MMR) Append(blockID types.BlockID) hash.Digest32 {
	m.mu.Lock()
	defer m.mu.Unlock()

	leaf := hash.MerkleLeaf(blockID[:])
	m.peaks = mmrAppend(m.peaks, leaf, m.count)
	m.count++
	return m.bagPeaks()
}

// Root returns the current MMR root commitment (the "bagged" peaks).
// Returns the zero digest for an empty MMR.
func (m *MMR) Root() hash.Digest32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bagPeaks()
}

// Count returns the number of elements appended to the MMR.
func (m *MMR) Count() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.count
}

// Peaks returns a copy of the current MMR peaks for persistence.
func (m *MMR) Peaks() []hash.Digest32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]hash.Digest32, len(m.peaks))
	copy(out, m.peaks)
	return out
}

// mmrAppend appends a leaf to a set of MMR peaks (no locking; called with lock held).
// It implements the standard MMR merge: whenever two peaks of the same height
// are adjacent they are combined into a parent node.
func mmrAppend(peaks []hash.Digest32, leaf hash.Digest32, count uint64) []hash.Digest32 {
	newPeak := leaf
	n := count
	for n&1 == 1 {
		// Merge the rightmost peak with the new peak to form a parent.
		top := peaks[len(peaks)-1]
		peaks = peaks[:len(peaks)-1]
		newPeak = hash.MerkleInterior(top, newPeak)
		n >>= 1
	}
	return append(peaks, newPeak)
}

// bagPeaks combines all peaks into a single root by folding right-to-left.
// An empty MMR returns the zero hash.
// Must be called with m.mu held.
func (m *MMR) bagPeaks() hash.Digest32 {
	if len(m.peaks) == 0 {
		return hash.Digest32{}
	}
	// Fold from right to left: bag = H(peak[n-1], bag)
	// We start from the rightmost (smallest) peak and accumulate leftward.
	bag := m.peaks[len(m.peaks)-1]
	for i := len(m.peaks) - 2; i >= 0; i-- {
		bag = hash.MerkleInterior(m.peaks[i], bag)
	}
	return bag
}

// MMRProof is an inclusion proof for a single leaf in an MMR.
// It can be verified by re-deriving the peak for the leaf's sub-tree and then
// checking that it matches one of the stored peaks.
type MMRProof struct {
	// LeafHash is the hash of the proven leaf (MerkleLeaf of the block ID).
	LeafHash hash.Digest32
	// Siblings are the sibling hashes on the path from the leaf to its peak.
	Siblings []hash.Digest32
	// PeakIndex is the index of the peak in the peaks list that this proof
	// targets.
	PeakIndex int
	// Peaks is a snapshot of all MMR peaks at the time the proof was generated.
	Peaks []hash.Digest32
	// Position is the 0-based position of the leaf within its sub-tree.
	Position uint64
}

// GenerateProof generates an inclusion proof for the leaf at the given
// 0-based leaf index. The proof can be verified with VerifyMMRProof against
// the MMR root.
//
// allLeaves must contain the MerkleLeaf hashes of every element appended to
// the MMR in insertion order (len(allLeaves) must equal the current MMR
// count). For production deployments, leaves should be retained in persistent
// storage and supplied from that store.
func (m *MMR) GenerateProof(leafIndex uint64, leafHash hash.Digest32, allLeaves []hash.Digest32) (*MMRProof, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if leafIndex >= m.count {
		return nil, fmt.Errorf("state/mmr: leaf index %d out of range (count=%d)", leafIndex, m.count)
	}
	if uint64(len(allLeaves)) != m.count {
		return nil, errors.New("state/mmr: allLeaves length must equal MMR count")
	}

	// Copy peaks without calling m.Peaks() (which would re-acquire the lock).
	peaks := make([]hash.Digest32, len(m.peaks))
	copy(peaks, m.peaks)

	// Determine which sub-tree (peak) contains this leaf.
	peakIdx, subTreeStart, subTreeSize := findSubTree(m.count, leafIndex)
	if peakIdx < 0 {
		return nil, fmt.Errorf("state/mmr: could not locate leaf %d in any sub-tree", leafIndex)
	}

	// Build proof path within the sub-tree.
	localLeaves := allLeaves[subTreeStart : subTreeStart+subTreeSize]
	localIdx := leafIndex - subTreeStart
	siblings, err := buildMMRSiblings(localLeaves, localIdx)
	if err != nil {
		return nil, err
	}

	return &MMRProof{
		LeafHash:  leafHash,
		Siblings:  siblings,
		PeakIndex: peakIdx,
		Peaks:     peaks,
		Position:  localIdx,
	}, nil
}

// findSubTree returns (peakIndex, subTreeStart, subTreeSize) for the sub-tree
// that contains the leaf at leafIndex in an MMR with totalCount leaves.
// Peaks are ordered from the largest sub-tree to the smallest.
func findSubTree(totalCount, leafIndex uint64) (peakIdx int, start, size uint64) {
	var pos uint64
	peakIdx = 0
	for bit := uint64(1) << 63; bit > 0; bit >>= 1 {
		if totalCount&bit != 0 {
			if leafIndex < pos+bit {
				return peakIdx, pos, bit
			}
			pos += bit
			peakIdx++
		}
	}
	return -1, 0, 0
}

// buildMMRSiblings builds the Merkle sibling path for a leaf within a
// complete binary sub-tree of the given leaves.
func buildMMRSiblings(leaves []hash.Digest32, leafIdx uint64) ([]hash.Digest32, error) {
	if len(leaves) == 0 {
		return nil, errors.New("state/mmr: empty sub-tree leaves")
	}
	// Convert leaves to MerkleLeaf hashes for this sub-tree.
	cur := make([]hash.Digest32, len(leaves))
	copy(cur, leaves)

	var siblings []hash.Digest32
	idx := int(leafIdx)

	for len(cur) > 1 {
		if len(cur)%2 != 0 {
			// Pad with a duplicate of the last leaf (standard practice).
			cur = append(cur, cur[len(cur)-1])
		}
		siblingIdx := idx ^ 1
		if siblingIdx < len(cur) {
			siblings = append(siblings, cur[siblingIdx])
		}
		next := make([]hash.Digest32, len(cur)/2)
		for i := range next {
			next[i] = hash.MerkleInterior(cur[2*i], cur[2*i+1])
		}
		cur = next
		idx /= 2
	}
	return siblings, nil
}

// VerifyMMRProof verifies an MMRProof against the expected MMR root.
func VerifyMMRProof(root hash.Digest32, proof *MMRProof) bool {
	if proof == nil || len(proof.Peaks) == 0 {
		return false
	}
	if proof.PeakIndex < 0 || proof.PeakIndex >= len(proof.Peaks) {
		return false
	}

	// Re-derive the peak root from the leaf and the sibling path.
	cur := proof.LeafHash
	idx := proof.Position
	for _, sibling := range proof.Siblings {
		if idx%2 == 0 {
			cur = hash.MerkleInterior(cur, sibling)
		} else {
			cur = hash.MerkleInterior(sibling, cur)
		}
		idx /= 2
	}

	// The derived peak must match the stored peak at PeakIndex.
	if cur != proof.Peaks[proof.PeakIndex] {
		return false
	}

	// The bagged peaks must produce the expected root.
	bag := proof.Peaks[len(proof.Peaks)-1]
	for i := len(proof.Peaks) - 2; i >= 0; i-- {
		bag = hash.MerkleInterior(proof.Peaks[i], bag)
	}
	return bag == root
}

// StateSnapshot is a point-in-time deep copy of the WorldState together with
// the MMR root and block height at which it was taken.
type StateSnapshot struct {
	// Height is the block height at which this snapshot was taken.
	Height types.BlockHeight
	// StateRoot is the Merkle root of the world state at Height.
	StateRoot hash.Digest32
	// MMRRoot is the MMR root commitment at Height.
	MMRRoot hash.Digest32
	// WorldState is the deep-copied world state at Height.
	WorldState *WorldState
}

// DefaultMaxSnapshots is the default maximum number of snapshots retained
// in memory. When the limit is exceeded the oldest snapshot is discarded.
// Set to 0 to retain all snapshots (not recommended for long-running nodes).
const DefaultMaxSnapshots = 5

// SnapshotManager manages periodic state snapshots and MMR commitments.
//
// It is designed for use by the block executor: after each block is applied,
// call NotifyBlock. The manager will take a snapshot automatically every
// SnapshotInterval blocks. At most MaxSnapshots snapshots are kept in memory;
// when the limit is exceeded the oldest is discarded to bound memory use.
type SnapshotManager struct {
	mu sync.Mutex

	snapshotInterval types.BlockHeight
	maxSnapshots     int
	mmr              *MMR
	snapshots        []*StateSnapshot
}

// NewSnapshotManager creates a SnapshotManager with the given interval.
// Pass 0 to use the default (DefaultSnapshotInterval = 10 000).
// The in-memory snapshot count is capped at DefaultMaxSnapshots.
func NewSnapshotManager(snapshotInterval types.BlockHeight) *SnapshotManager {
	if snapshotInterval == 0 {
		snapshotInterval = DefaultSnapshotInterval
	}
	return &SnapshotManager{
		snapshotInterval: snapshotInterval,
		maxSnapshots:     DefaultMaxSnapshots,
		mmr:              NewMMR(),
	}
}

// NotifyBlock should be called after each block is successfully applied to
// the world state. It appends the block ID to the MMR and, if this is a
// snapshot height, takes a snapshot. If maxSnapshots > 0 the oldest snapshot
// is discarded when the retention limit is exceeded.
func (sm *SnapshotManager) NotifyBlock(blk *types.Block, ws *WorldState) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	blockID := blk.Header.ID()
	sm.mmr.Append(blockID)

	height := blk.Header.Height
	if height > 0 && height%sm.snapshotInterval == 0 {
		snap := &StateSnapshot{
			Height:     height,
			StateRoot:  ws.Root(),
			MMRRoot:    sm.mmr.Root(),
			WorldState: deepCopyWorldState(ws),
		}
		sm.snapshots = append(sm.snapshots, snap)
		// Enforce retention policy: discard oldest snapshot(s) beyond the cap.
		if sm.maxSnapshots > 0 {
			for len(sm.snapshots) > sm.maxSnapshots {
				sm.snapshots[0] = nil // release reference for GC
				sm.snapshots = sm.snapshots[1:]
			}
		}
	}
}

// LatestSnapshot returns the most recent StateSnapshot, or nil if no snapshots
// have been taken yet.
func (sm *SnapshotManager) LatestSnapshot() *StateSnapshot {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if len(sm.snapshots) == 0 {
		return nil
	}
	return sm.snapshots[len(sm.snapshots)-1]
}

// SnapshotAt returns the snapshot taken at exactly the given height, or an
// error if no such snapshot exists.
func (sm *SnapshotManager) SnapshotAt(height types.BlockHeight) (*StateSnapshot, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	for _, s := range sm.snapshots {
		if s.Height == height {
			return s, nil
		}
	}
	return nil, fmt.Errorf("state: no snapshot at height %d", height)
}

// MMRRoot returns the current MMR root commitment.
func (sm *SnapshotManager) MMRRoot() hash.Digest32 {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.mmr.Root()
}

// GenerateProof generates an MMR inclusion proof for a block committed to this
// manager's accumulator. It delegates to the internal MMR without exposing the
// mutable accumulator to callers.
//
// allLeaves must contain the MerkleLeaf hashes of every block appended via
// NotifyBlock, in order (len must equal the internal MMR count).
func (sm *SnapshotManager) GenerateProof(leafIndex uint64, leafHash hash.Digest32, allLeaves []hash.Digest32) (*MMRProof, error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.mmr.GenerateProof(leafIndex, leafHash, allLeaves)
}

// deepCopyWorldState creates an independent copy of ws suitable for long-term
// snapshot storage.
func deepCopyWorldState(ws *WorldState) *WorldState {
	snap := ws.Snapshot()
	newWS := NewWorldState()
	newWS.Restore(snap)
	return newWS
}
