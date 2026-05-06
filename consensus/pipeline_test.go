package consensus_test

import (
	"errors"
	"testing"

	"github.com/gxqs/core/consensus"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// TestBatchVerifyVotesAggregatesAllErrors verifies that BatchVerifyVotes returns
// an aggregated error wrapping every individual verification failure rather than
// stopping at the first invalid signature.
func TestBatchVerifyVotesAggregatesAllErrors(t *testing.T) {
	v := consensus.NewSignatureVerifier(4)

	// Build a valid (payload, signature, pubkey) triple for reference.
	seed := [mldsa.SeedSize]byte{0xAA}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload := []byte("test-payload")
	sig, err := mldsa.Sign(&kp.Private, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	validSig := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public.Bytes(),
		Signature: sig[:],
	}

	// Build two jobs with invalid (garbage) signatures.
	badSig1 := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public.Bytes(),
		Signature: []byte("garbage-signature-1"),
	}
	badSig2 := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public.Bytes(),
		Signature: []byte("garbage-signature-2"),
	}

	jobs := []consensus.VoteVerifyJob{
		{Sig: validSig, Payload: payload, RegisteredPubKeyBytes: kp.Public.Bytes()},
		{Sig: badSig1, Payload: payload, RegisteredPubKeyBytes: kp.Public.Bytes()},
		{Sig: badSig2, Payload: payload, RegisteredPubKeyBytes: kp.Public.Bytes()},
	}

	result := v.BatchVerifyVotes(jobs)
	if result == nil {
		t.Fatal("expected error from BatchVerifyVotes with invalid jobs, got nil")
	}

	// Unwrap: the result must be a multi-error containing both bad-signature
	// failures. errors.Join wraps all constituent errors; each must be non-nil.
	joinedErrs := result.(interface{ Unwrap() []error })
	unwrapped := joinedErrs.Unwrap()
	if len(unwrapped) != 2 {
		t.Fatalf("expected 2 errors in joined error, got %d: %v", len(unwrapped), result)
	}
	for i, e := range unwrapped {
		if e == nil {
			t.Fatalf("unwrapped error[%d] is nil", i)
		}
	}
}

// TestBatchVerifyVotesEmptyIsNil verifies that no error is returned for an empty batch.
func TestBatchVerifyVotesEmptyIsNil(t *testing.T) {
	v := consensus.NewSignatureVerifier(2)
	if err := v.BatchVerifyVotes(nil); err != nil {
		t.Fatalf("expected nil for empty batch, got: %v", err)
	}
	if err := v.BatchVerifyVotes([]consensus.VoteVerifyJob{}); err != nil {
		t.Fatalf("expected nil for empty slice, got: %v", err)
	}
}

// TestBatchVerifyVotesAllValidIsNil verifies that a batch of all-valid signatures
// returns nil.
func TestBatchVerifyVotesAllValidIsNil(t *testing.T) {
	v := consensus.NewSignatureVerifier(4)

	seed := [mldsa.SeedSize]byte{0xBB}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload := []byte("valid-payload")
	sig, err := mldsa.Sign(&kp.Private, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	validSig := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public.Bytes(),
		Signature: sig[:],
	}

	jobs := []consensus.VoteVerifyJob{
		{Sig: validSig, Payload: payload, RegisteredPubKeyBytes: kp.Public.Bytes()},
		{Sig: validSig, Payload: payload, RegisteredPubKeyBytes: kp.Public.Bytes()},
	}
	if err := v.BatchVerifyVotes(jobs); err != nil {
		t.Fatalf("expected nil for all-valid batch, got: %v", err)
	}
}

// TestBatchVerifyVotesSingleFailureReturnsError verifies that a single invalid
// job causes the error returned by errors.Join to be non-nil.
func TestBatchVerifyVotesSingleFailureReturnsError(t *testing.T) {
	v := consensus.NewSignatureVerifier(1)

	seed := [mldsa.SeedSize]byte{0xCC}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	badSig := types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public.Bytes(),
		Signature: []byte("not-a-real-signature"),
	}

	jobs := []consensus.VoteVerifyJob{
		{Sig: badSig, Payload: []byte("pay"), RegisteredPubKeyBytes: kp.Public.Bytes()},
	}
	result := v.BatchVerifyVotes(jobs)
	if result == nil {
		t.Fatal("expected non-nil error for invalid single job")
	}
	// errors.Join with a single error wraps it; check it is non-nil via Is/unwrap.
	if errors.Join(result) == nil {
		t.Fatal("errors.Join of result should still be non-nil")
	}
}
