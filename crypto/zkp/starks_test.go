package zkp_test

import (
	"testing"

	"github.com/gxqs/core/crypto/zkp"
)

func TestProveAndVerify(t *testing.T) {
	privateInputs := []byte{0x01, 0x02, 0x03}
	program := []byte{0x10, 0x20, 0x30, 0x40}
	publicInputs := []byte{0x99}

	proof, err := zkp.Prove(privateInputs, publicInputs, program)
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	if proof == nil {
		t.Fatal("expected non-nil proof")
	}
	if proof.MerkleRoot == ([32]byte{}) {
		t.Fatal("MerkleRoot should not be zero")
	}
	if len(proof.Commitments) == 0 {
		t.Fatal("Commitments should be non-empty")
	}
	if len(proof.Queries) != zkp.SecurityLevel {
		t.Fatalf("expected %d queries, got %d", zkp.SecurityLevel, len(proof.Queries))
	}

	if !zkp.Verify(proof, publicInputs) {
		t.Fatal("Verify returned false for a valid proof")
	}
}

func TestProveEmptyProgramReturnsError(t *testing.T) {
	if _, err := zkp.Prove(nil, nil, nil); err == nil {
		t.Fatal("expected error for empty program")
	}
}

func TestVerifyNilProofReturnsFalse(t *testing.T) {
	if zkp.Verify(nil, nil) {
		t.Fatal("Verify(nil) should return false")
	}
}

func TestVerifyTamperedQueriesReturnsFalse(t *testing.T) {
	proof, err := zkp.Prove([]byte("input"), nil, []byte("prog"))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	// Tamper with one query.
	if len(proof.Queries) > 0 {
		proof.Queries[0] ^= 0xDEADBEEF
	}
	if zkp.Verify(proof, nil) {
		t.Fatal("Verify should return false for tampered queries")
	}
}

// TestVerifyDifferentPublicInputsReturnsFalse verifies that a proof generated
// for one set of publicInputs cannot be passed off as valid for different
// publicInputs (publicInputs are bound into the Fiat-Shamir transcript).
func TestVerifyDifferentPublicInputsReturnsFalse(t *testing.T) {
	proof, err := zkp.Prove([]byte("private"), []byte("public-A"), []byte("prog"))
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	// Verify with different publicInputs must fail.
	if zkp.Verify(proof, []byte("public-B")) {
		t.Fatal("Verify should return false for different publicInputs")
	}
}
