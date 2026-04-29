package state

import (
	"testing"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/types"
)

// makeBlockID generates a deterministic BlockID for testing.
func makeBlockID(n int) types.BlockID {
	data := make([]byte, 8)
	data[0] = byte(n >> 24)
	data[1] = byte(n >> 16)
	data[2] = byte(n >> 8)
	data[3] = byte(n)
	return hash.SHA3256(data)
}

func TestMMR_Append_And_Root(t *testing.T) {
	m := NewMMR()

	r0 := m.Append(makeBlockID(1))
	if r0 == (hash.Digest32{}) {
		t.Fatal("root should be non-zero after first append")
	}

	r1 := m.Append(makeBlockID(2))
	if r1 == r0 {
		t.Fatal("root should change after second append")
	}

	if m.Count() != 2 {
		t.Fatalf("expected count=2, got %d", m.Count())
	}
}

func TestMMR_Root_Empty(t *testing.T) {
	m := NewMMR()
	if m.Root() != (hash.Digest32{}) {
		t.Fatal("empty MMR root should be zero hash")
	}
}

func TestMMR_Peaks_Consistent(t *testing.T) {
	m := NewMMR()
	for i := 0; i < 8; i++ {
		m.Append(makeBlockID(i))
	}
	peaks := m.Peaks()
	// 8 leaves = one complete tree, so exactly 1 peak.
	if len(peaks) != 1 {
		t.Errorf("expected 1 peak for 8 leaves, got %d", len(peaks))
	}
}

func TestMMR_Peaks_NonPowerOfTwo(t *testing.T) {
	m := NewMMR()
	for i := 0; i < 7; i++ {
		m.Append(makeBlockID(i))
	}
	// 7 = 4+2+1 → 3 peaks expected.
	peaks := m.Peaks()
	if len(peaks) != 3 {
		t.Errorf("expected 3 peaks for 7 leaves, got %d", len(peaks))
	}
}

func TestMMR_VerifyProof(t *testing.T) {
	m := NewMMR()
	const n = 8
	leaves := make([]hash.Digest32, n)
	for i := 0; i < n; i++ {
		id := makeBlockID(i)
		leaves[i] = hash.MerkleLeaf(id[:])
		m.Append(id)
	}

	root := m.Root()

	// Generate and verify a proof for each leaf.
	for i := 0; i < n; i++ {
		proof, err := m.GenerateProof(uint64(i), leaves[i], leaves)
		if err != nil {
			t.Fatalf("GenerateProof(%d) failed: %v", i, err)
		}
		if !VerifyMMRProof(root, proof) {
			t.Errorf("VerifyMMRProof failed for leaf %d", i)
		}
	}
}

func TestMMR_VerifyProof_WrongRoot(t *testing.T) {
	m := NewMMR()
	const n = 4
	leaves := make([]hash.Digest32, n)
	for i := 0; i < n; i++ {
		id := makeBlockID(i)
		leaves[i] = hash.MerkleLeaf(id[:])
		m.Append(id)
	}

	proof, _ := m.GenerateProof(0, leaves[0], leaves)
	var wrongRoot hash.Digest32
	wrongRoot[0] = 0xFF
	if VerifyMMRProof(wrongRoot, proof) {
		t.Fatal("VerifyMMRProof should fail with wrong root")
	}
}

func TestSnapshotManager_BasicFlow(t *testing.T) {
	sm := NewSnapshotManager(3) // snapshot every 3 blocks for fast testing

	ws := NewWorldState()
	ws.Set(types.Address{1}, AccountState{Balance: 1000})

	for h := types.BlockHeight(1); h <= 6; h++ {
		hdr := types.BlockHeader{Height: h}
		blk := types.NewBlock(hdr, nil)
		sm.NotifyBlock(blk, ws)
	}

	// Snapshots should have been taken at heights 3 and 6.
	snap3, err := sm.SnapshotAt(3)
	if err != nil {
		t.Fatalf("SnapshotAt(3) failed: %v", err)
	}
	if snap3.Height != 3 {
		t.Errorf("expected height=3, got %d", snap3.Height)
	}

	snap6, err := sm.SnapshotAt(6)
	if err != nil {
		t.Fatalf("SnapshotAt(6) failed: %v", err)
	}
	if snap6.Height != 6 {
		t.Errorf("expected height=6, got %d", snap6.Height)
	}

	latest := sm.LatestSnapshot()
	if latest == nil || latest.Height != 6 {
		t.Errorf("LatestSnapshot height should be 6")
	}
}

func TestSnapshotManager_MMRRootChanges(t *testing.T) {
	sm := NewSnapshotManager(0) // use default interval

	ws := NewWorldState()

	hdr1 := types.BlockHeader{Height: 1}
	hdr2 := types.BlockHeader{Height: 2}
	blk1 := types.NewBlock(hdr1, nil)
	blk2 := types.NewBlock(hdr2, nil)

	sm.NotifyBlock(blk1, ws)
	root1 := sm.MMRRoot()

	sm.NotifyBlock(blk2, ws)
	root2 := sm.MMRRoot()

	if root1 == root2 {
		t.Fatal("MMR root should change after each block notification")
	}
}

func TestSnapshotManager_NoSnapshotBeforeInterval(t *testing.T) {
	sm := NewSnapshotManager(10)
	ws := NewWorldState()

	for h := types.BlockHeight(1); h <= 9; h++ {
		hdr := types.BlockHeader{Height: h}
		blk := types.NewBlock(hdr, nil)
		sm.NotifyBlock(blk, ws)
	}

	if sm.LatestSnapshot() != nil {
		t.Fatal("should have no snapshot before interval is reached")
	}
}

func TestSnapshotManager_SnapshotAt_NotFound(t *testing.T) {
	sm := NewSnapshotManager(0)
	if _, err := sm.SnapshotAt(999); err == nil {
		t.Fatal("expected error for non-existent snapshot height")
	}
}

func TestDeepCopyWorldState(t *testing.T) {
	ws := NewWorldState()
	addr := types.Address{42}
	ws.Set(addr, AccountState{Balance: 9999})

	copy := deepCopyWorldState(ws)
	copy.Set(addr, AccountState{Balance: 0})

	// Original should be unchanged.
	if ws.Get(addr).Balance != 9999 {
		t.Fatal("deepCopy should not affect original")
	}
}
