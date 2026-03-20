package crypto_test

import (
	"testing"

	"github.com/gxqs/core/crypto"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/crypto/mlkem"
)

// newTestSigner creates a DilithiumSigner from a deterministic seed.
func newTestSigner(t *testing.T, seed byte) *crypto.DilithiumSigner {
	t.Helper()
	var s [mldsa.SeedSize]byte
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	ds, err := crypto.NewDilithiumSigner(kp.Private[:], kp.Public[:])
	if err != nil {
		t.Fatalf("NewDilithiumSigner: %v", err)
	}
	return ds
}

// TestDilithiumSignerInterface verifies that DilithiumSigner satisfies both
// the Signer and Verifier interfaces at compile time and at runtime.
func TestDilithiumSignerInterface(t *testing.T) {
	var _ crypto.Signer = (*crypto.DilithiumSigner)(nil)
	var _ crypto.Verifier = (*crypto.DilithiumSigner)(nil)
	var _ crypto.Verifier = crypto.DilithiumVerifier{}

	ds := newTestSigner(t, 0x01)

	msg := []byte("gxqs-pqc-test-message")
	sig, err := ds.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != mldsa.SignatureSize {
		t.Fatalf("signature length: got %d want %d", len(sig), mldsa.SignatureSize)
	}

	pub := ds.PublicKey()
	if len(pub) != mldsa.PublicKeySize {
		t.Fatalf("public key length: got %d want %d", len(pub), mldsa.PublicKeySize)
	}

	if !ds.Verify(pub, msg, sig) {
		t.Fatal("Verify should return true for a valid signature")
	}

	// Tampered message must fail.
	tampered := append([]byte{}, msg...)
	tampered[0] ^= 0xFF
	if ds.Verify(pub, tampered, sig) {
		t.Fatal("Verify should return false for tampered message")
	}

	// Standalone verifier must also work.
	var dv crypto.DilithiumVerifier
	if !dv.Verify(pub, msg, sig) {
		t.Fatal("DilithiumVerifier.Verify should return true for a valid signature")
	}
}

func TestDilithiumSignerKeySizeValidation(t *testing.T) {
	// Too-short private key.
	_, err := crypto.NewDilithiumSigner(make([]byte, 3), make([]byte, mldsa.PublicKeySize))
	if err == nil {
		t.Fatal("expected error for short private key")
	}

	// Too-short public key.
	_, err = crypto.NewDilithiumSigner(make([]byte, mldsa.PrivateKeySize), make([]byte, 3))
	if err == nil {
		t.Fatal("expected error for short public key")
	}
}

func TestDilithiumVerifierReturnsFalseOnBadKeyLength(t *testing.T) {
	var dv crypto.DilithiumVerifier
	if dv.Verify(make([]byte, 3), []byte("msg"), make([]byte, mldsa.SignatureSize)) {
		t.Fatal("should reject pub key with wrong length")
	}
	ds := newTestSigner(t, 0x02)
	if dv.Verify(ds.PublicKey(), []byte("msg"), make([]byte, 5)) {
		t.Fatal("should reject sig with wrong length")
	}
}

func TestKyberKEMInterface(t *testing.T) {
	var _ crypto.KEM = crypto.KyberKEM{}

	var seed [mlkem.SeedSize]byte
	seed[0] = 0xAB
	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("mlkem.GenerateKey: %v", err)
	}

	kem := crypto.KyberKEM{}
	ct, ss1, err := kem.Encapsulate(kp.Encapsulation[:])
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if len(ct) == 0 || len(ss1) == 0 {
		t.Fatal("Encapsulate returned empty output")
	}

	ss2, err := kem.Decapsulate(kp.Decapsulation[:], ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}

	if len(ss1) != len(ss2) {
		t.Fatalf("shared secret length mismatch: %d != %d", len(ss1), len(ss2))
	}
	for i := range ss1 {
		if ss1[i] != ss2[i] {
			t.Fatalf("shared secret mismatch at byte %d", i)
		}
	}
}

func TestKyberKEMKeySizeValidation(t *testing.T) {
	kem := crypto.KyberKEM{}

	// Bad encapsulation key.
	_, _, err := kem.Encapsulate(make([]byte, 3))
	if err == nil {
		t.Fatal("expected error for bad encapsulation key size")
	}

	// Bad decapsulation key.
	var seed [mlkem.SeedSize]byte
	kp, _ := mlkem.GenerateKey(seed)
	ct, _, _ := mlkem.Encapsulate(&kp.Encapsulation)
	_, err = kem.Decapsulate(make([]byte, 3), ct[:])
	if err == nil {
		t.Fatal("expected error for bad decapsulation key size")
	}
}
