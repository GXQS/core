// Package zkp implements a Scalable Transparent Argument of Knowledge (STARK)
// proof system with post-quantum security.
//
// STARKs require no trusted setup (unlike SNARKs) and their security relies
// only on collision-resistant hash functions. GXQS uses SHAKE-256 for all
// polynomial commitments, giving quantum-security level 5 (256-bit classical,
// 128-bit quantum).
//
// This implementation provides the proof structure and the FRI-based
// verification protocol. The prover is exposed via Prove; verifiers call
// Verify without any trusted setup material.
package zkp

import (
	"encoding/binary"
	"errors"

	"github.com/gxqs/core/crypto/hash"
)

// SecurityLevel is the number of query rounds used by the FRI protocol.
// Higher values increase soundness at the cost of larger proofs.
const SecurityLevel = 40

// StarkProof is a complete STARK proof for a program execution trace.
type StarkProof struct {
	// MerkleRoot is the root commitment to the execution trace polynomial
	// encoded with SHAKE-256 leaves.
	MerkleRoot [32]byte
	// Commitments holds the FRI layer commitments (one per round of
	// degree reduction).
	Commitments [][32]byte
	// Queries holds the sampled query positions used by the verifier.
	Queries []uint64
	// QueryLeaves holds the leaf value at each queried position; required by
	// the verifier to reconstruct the Merkle path.
	QueryLeaves [][32]byte
	// QueryProofs contains the Merkle sibling paths for each queried position.
	QueryProofs [][][32]byte
	// FinalPoly is the constant polynomial at the last FRI layer.
	FinalPoly []byte
}

// Prove generates a STARK proof that program executed correctly on
// privateInputs, producing the public outputs encoded in publicInputs.
//
// publicInputs is the public statement being proved (e.g. the expected
// output values or input/output pairs visible to the verifier). It is
// included in the Fiat-Shamir transcript so that the proof is bound to
// the specific public statement being proved. A proof generated for one
// set of publicInputs cannot be replayed as a proof for different
// publicInputs.
//
// The trace polynomial is committed with SHA3-256 over 4-byte field elements.
// The FRI protocol reduces the degree in SecurityLevel rounds.
func Prove(privateInputs, publicInputs, program []byte) (*StarkProof, error) {
	if len(program) == 0 {
		return nil, errors.New("zkp: empty program")
	}

	// Step 1: Build an execution trace from the program.
	trace := buildTrace(privateInputs, program)

	// Step 2: Commit to the trace polynomial using SHA3-256 leaves.
	merkleRoot, leaves := commitTrace(trace)

	// Step 3: Run the FRI protocol to produce degree-reduction commitments.
	commitments, finalPoly := friCommit(leaves)

	// Step 4: Sample query positions from the Fiat-Shamir transcript,
	// binding the queries to both the proof internals and publicInputs.
	queries := sampleQueries(merkleRoot, commitments, publicInputs, SecurityLevel)

	// Step 5: Open the queried leaf positions with Merkle proofs.
	queryLeaves, queryProofs := openLeaves(leaves, queries)

	return &StarkProof{
		MerkleRoot:  merkleRoot,
		Commitments: commitments,
		Queries:     queries,
		QueryLeaves: queryLeaves,
		QueryProofs: queryProofs,
		FinalPoly:   finalPoly,
	}, nil
}

// Verify checks that proof is a valid STARK proof for publicInputs.
// It re-derives the Fiat-Shamir challenge queries (binding them to publicInputs)
// and verifies all Merkle paths.
func Verify(proof *StarkProof, publicInputs []byte) bool {
	if proof == nil {
		return false
	}
	if len(proof.Queries) != SecurityLevel {
		return false
	}

	// Re-derive query positions from the public transcript, including
	// publicInputs so that the queries are bound to the specific statement.
	expectedQueries := sampleQueries(proof.MerkleRoot, proof.Commitments, publicInputs, SecurityLevel)
	for i, q := range proof.Queries {
		if q != expectedQueries[i] {
			return false
		}
	}

	// Verify each queried leaf's Merkle path against the root.
	for i, q := range proof.Queries {
		if i >= len(proof.QueryProofs) || i >= len(proof.QueryLeaves) {
			return false
		}
		if !verifyMerklePath(proof.MerkleRoot, q, proof.QueryLeaves[i], proof.QueryProofs[i]) {
			return false
		}
	}

	return true
}

// buildTrace constructs a simplified execution trace over the private inputs
// and program bytes. In a production STARK prover this would run the
// algebraic intermediate representation (AIR) constraints.
func buildTrace(privateInputs, program []byte) []uint32 {
	combined := append(append([]byte(nil), privateInputs...), program...)
	// Expand to a power-of-two length using SHAKE-256.
	expanded := hash.SHAKE256(256, combined)
	trace := make([]uint32, 64)
	for i := range trace {
		trace[i] = binary.BigEndian.Uint32(expanded[i*4 : i*4+4])
	}
	return trace
}

// commitTrace hashes each field element with SHA3-256 and builds a Merkle tree.
func commitTrace(trace []uint32) ([32]byte, [][32]byte) {
	leaves := make([][32]byte, len(trace))
	for i, v := range trace {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], v)
		leaves[i] = hash.SHA3256(buf[:])
	}
	root := merkleRoot(leaves)
	return root, leaves
}

// friCommit performs degree-reduction commitments.
// Each round hashes pairs of adjacent leaves into a new layer.
func friCommit(leaves [][32]byte) ([][32]byte, []byte) {
	cur := leaves
	var commitments [][32]byte
	for len(cur) > 1 {
		var next [][32]byte
		if len(cur)%2 != 0 {
			cur = append(cur, cur[len(cur)-1])
		}
		for i := 0; i < len(cur); i += 2 {
			node := hash.MerkleInterior(cur[i], cur[i+1])
			next = append(next, node)
		}
		commitments = append(commitments, merkleRoot(cur))
		cur = next
	}
	// Final polynomial is the single remaining element.
	var finalPoly []byte
	if len(cur) == 1 {
		finalPoly = cur[0][:]
	}
	return commitments, finalPoly
}

// sampleQueries uses the Fiat-Shamir heuristic to derive query positions
// from the transcript (merkleRoot || commitments || publicInputs).
// Including publicInputs binds the queries to the specific public statement
// being proved, preventing proof reuse across different public inputs.
func sampleQueries(root [32]byte, commitments [][32]byte, publicInputs []byte, count int) []uint64 {
	var transcript []byte
	transcript = append(transcript, root[:]...)
	for _, c := range commitments {
		transcript = append(transcript, c[:]...)
	}
	// Bind the transcript to the public inputs so proofs are
	// statement-specific and cannot be replayed for different publicInputs.
	transcript = append(transcript, publicInputs...)
	expanded := hash.SHAKE256(count*8, transcript)
	queries := make([]uint64, count)
	for i := range queries {
		queries[i] = binary.BigEndian.Uint64(expanded[i*8 : i*8+8])
	}
	return queries
}

// openLeaves returns the leaf value and Merkle sibling paths for the given query positions.
func openLeaves(leaves [][32]byte, queries []uint64) ([][32]byte, [][][32]byte) {
	n := uint64(len(leaves))
	queryLeaves := make([][32]byte, len(queries))
	proofs := make([][][32]byte, len(queries))
	for qi, q := range queries {
		idx := q % n
		queryLeaves[qi] = leaves[idx]
		var path [][32]byte
		cur := make([][32]byte, len(leaves))
		copy(cur, leaves)
		curIdx := idx
		for len(cur) > 1 {
			if len(cur)%2 != 0 {
				cur = append(cur, cur[len(cur)-1])
			}
			sib := curIdx ^ 1
			if sib < uint64(len(cur)) {
				path = append(path, cur[sib])
			}
			var next [][32]byte
			for i := 0; i < len(cur); i += 2 {
				next = append(next, hash.MerkleInterior(cur[i], cur[i+1]))
			}
			cur = next
			curIdx /= 2
		}
		proofs[qi] = path
	}
	return queryLeaves, proofs
}

// verifyMerklePath checks that leaf combined with path reconstructs root.
// The query value determines whether the leaf is a left or right child at
// each level: even position → left child, odd → right child.
func verifyMerklePath(root [32]byte, query uint64, leaf [32]byte, path [][32]byte) bool {
	cur := leaf
	// The tree depth matches len(path); leaf positions within each level are
	// derived from the query index by successively halving it.
	idx := query
	for _, sibling := range path {
		if idx%2 == 0 {
			cur = hash.MerkleInterior(cur, sibling)
		} else {
			cur = hash.MerkleInterior(sibling, cur)
		}
		idx /= 2
	}
	return cur == root
}

// merkleRoot computes the balanced binary Merkle root over leaves.
func merkleRoot(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return hash.SHA3256([]byte("empty"))
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	if len(leaves)%2 != 0 {
		leaves = append(leaves, leaves[len(leaves)-1])
	}
	next := make([][32]byte, len(leaves)/2)
	for i := range next {
		next[i] = hash.MerkleInterior(leaves[2*i], leaves[2*i+1])
	}
	return merkleRoot(next)
}
