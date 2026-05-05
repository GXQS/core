package mldsa_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
)

func TestPrivateKeyZeroize(t *testing.T) {
	seed := [mldsa.SeedSize]byte{}
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var zeroKey mldsa.PrivateKey
	if kp.Private == zeroKey {
		t.Fatal("freshly generated private key should not be all zeros")
	}

	kp.Private.Zeroize()

	if kp.Private != zeroKey {
		t.Fatal("Zeroize did not zero all private key bytes")
	}
}

func TestPrivateKeyZeroizePreventsFurtherSigning(t *testing.T) {
	seed := [mldsa.SeedSize]byte{0xBB}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	kp.Private.Zeroize()

	// Signing with a zeroed key should either fail or produce a signature
	// that cannot be verified by the original public key.
	sig, err := mldsa.Sign(&kp.Private, []byte("test"))
	if err != nil {
		// The underlying library detected the invalid key – this is acceptable.
		return
	}
	// If Sign didn't error, the signature must fail verification.
	if mldsa.Verify(&kp.Public, []byte("test"), sig) == nil {
		t.Fatal("signature from a zeroed key should not verify against the original public key")
	}
}
