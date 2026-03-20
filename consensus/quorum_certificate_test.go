package consensus_test

import (
	"strings"
	"testing"

	"github.com/gxqs/core/consensus"
	"github.com/gxqs/core/crypto/mldsa"
)

// validSig returns a byte slice of exactly mldsa.SignatureSize bytes (3 309 B),
// which is within [PQCSigMinBytes, PQCSigMaxBytes] and is therefore accepted
// by QuorumCertificate.AddSignature without a real signature check.
func validSig() []byte {
	return make([]byte, mldsa.SignatureSize)
}

// validPub returns a byte slice of exactly mldsa.PublicKeySize bytes.
func validPub() []byte {
	return make([]byte, mldsa.PublicKeySize)
}

func TestQCAddSignatureHappyPath(t *testing.T) {
	qc := &consensus.QuorumCertificate{View: 1, BlockHash: make([]byte, 32)}
	if err := qc.AddSignature(validPub(), validSig()); err != nil {
		t.Fatalf("AddSignature: unexpected error: %v", err)
	}
	if len(qc.Signatures) != 1 {
		t.Fatalf("expected 1 signature, got %d", len(qc.Signatures))
	}
}

func TestQCAddSignatureRejectsBadPublicKeySize(t *testing.T) {
	qc := &consensus.QuorumCertificate{}
	err := qc.AddSignature(make([]byte, 3), validSig())
	if err == nil {
		t.Fatal("expected error for wrong public key size")
	}
	if !strings.Contains(err.Error(), "validator key length") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestQCAddSignatureRejectsTooShortSig(t *testing.T) {
	qc := &consensus.QuorumCertificate{}
	err := qc.AddSignature(validPub(), make([]byte, 100))
	if err == nil {
		t.Fatal("expected error for too-short signature")
	}
	if !strings.Contains(err.Error(), "too short") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestQCAddSignatureRejectsTooLongSig(t *testing.T) {
	qc := &consensus.QuorumCertificate{}
	err := qc.AddSignature(validPub(), make([]byte, consensus.PQCSigMaxBytes+1))
	if err == nil {
		t.Fatal("expected error for too-long signature")
	}
	if !strings.Contains(err.Error(), "too long") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestQCValidatePassesOnCleanCertificate(t *testing.T) {
	qc := &consensus.QuorumCertificate{View: 2}
	for i := 0; i < 3; i++ {
		if err := qc.AddSignature(validPub(), validSig()); err != nil {
			t.Fatalf("AddSignature[%d]: %v", i, err)
		}
	}
	if err := qc.Validate(); err != nil {
		t.Fatalf("Validate on clean QC: %v", err)
	}
}

func TestQCValidateEmptyCertificate(t *testing.T) {
	qc := &consensus.QuorumCertificate{}
	// An empty QC has no entries to validate and should pass structural checks.
	if err := qc.Validate(); err != nil {
		t.Fatalf("Validate on empty QC should pass, got: %v", err)
	}
}

func TestNaiveAggregatorCombinesSignatures(t *testing.T) {
	agg := consensus.NewNaiveAggregator()
	sigs := []consensus.PartialSig{
		{Validator: validPub(), Sig: validSig()},
		{Validator: validPub(), Sig: validSig()},
	}
	out, err := agg.Aggregate(sigs)
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	// Naive aggregation concatenates; output should be 2× SignatureSize bytes.
	expected := 2 * mldsa.SignatureSize
	if len(out) != expected {
		t.Fatalf("aggregate length: got %d want %d", len(out), expected)
	}
}

func TestNaiveAggregatorRejectsEmpty(t *testing.T) {
	agg := consensus.NewNaiveAggregator()
	_, err := agg.Aggregate(nil)
	if err == nil {
		t.Fatal("expected error for empty partial-sig slice")
	}
}

func TestQCAddSignatureIsolatesInputBuffers(t *testing.T) {
	qc := &consensus.QuorumCertificate{View: 1, BlockHash: make([]byte, 32)}

	pub := make([]byte, mldsa.PublicKeySize)
	pub[0] = 0xAA
	sig := make([]byte, mldsa.SignatureSize)
	sig[0] = 0xBB

	if err := qc.AddSignature(pub, sig); err != nil {
		t.Fatalf("AddSignature: %v", err)
	}

	// Mutate the original slices after insertion.
	pub[0] = 0x00
	sig[0] = 0x00

	// The stored entries must be unaffected by the mutation.
	if qc.Signatures[0].Validator[0] != 0xAA {
		t.Fatal("AddSignature should have copied the validator key; mutation affected stored value")
	}
	if qc.Signatures[0].Sig[0] != 0xBB {
		t.Fatal("AddSignature should have copied the signature; mutation affected stored value")
	}
}

func TestPQCSigBoundsConsistency(t *testing.T) {
	// Import types inline to keep this file self-contained at package level.
	// The test verifies the size-bound constants used by QC are consistent
	// with the BlockHeader constants.
	if consensus.PQCSigMinBytes < 2000 {
		t.Errorf("PQCSigMinBytes too low: %d", consensus.PQCSigMinBytes)
	}
	if consensus.PQCSigMaxBytes > 8192 {
		t.Errorf("PQCSigMaxBytes unreasonably large: %d", consensus.PQCSigMaxBytes)
	}
	if mldsa.SignatureSize < consensus.PQCSigMinBytes ||
		mldsa.SignatureSize > consensus.PQCSigMaxBytes {
		t.Errorf("mldsa.SignatureSize (%d) is outside PQC sig bounds [%d, %d]",
			mldsa.SignatureSize, consensus.PQCSigMinBytes, consensus.PQCSigMaxBytes)
	}
}
