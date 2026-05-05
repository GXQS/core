package mlkem_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mlkem"
)

func TestValidateCiphertextCorrectLength(t *testing.T) {
	seed := [mlkem.SeedSize]byte{0xAA}
	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, _, err := mlkem.Encapsulate(&kp.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if err := mlkem.ValidateCiphertext(ct[:]); err != nil {
		t.Fatalf("ValidateCiphertext on valid ciphertext: %v", err)
	}
}

func TestValidateCiphertextWrongLength(t *testing.T) {
	if err := mlkem.ValidateCiphertext([]byte{0x01, 0x02}); err == nil {
		t.Fatal("expected error for too-short ciphertext")
	}
}

func TestValidateCiphertextAllOnesHeader(t *testing.T) {
	ct := make([]byte, mlkem.CiphertextSize)
	for i := 0; i < 32; i++ {
		ct[i] = 0xFF
	}
	if err := mlkem.ValidateCiphertext(ct); err == nil {
		t.Fatal("expected error for all-ones pattern in header bytes")
	}
}

func TestDecapsulateZeroizedKey(t *testing.T) {
	seed := [mlkem.SeedSize]byte{0x55}
	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ct, _, err := mlkem.Encapsulate(&kp.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	// Zeroize and confirm the key is unusable.
	kp.Decapsulation.Zeroize()
	_, err = mlkem.Decapsulate(&kp.Decapsulation, ct)
	// After zeroization the key is invalid; the call should error.
	if err == nil {
		t.Fatal("expected error when decapsulating with a zeroized key")
	}
}

func TestDecapsulationKeyZeroize(t *testing.T) {
	seed := [mlkem.SeedSize]byte{0x77}
	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	// Verify the key is non-zero before zeroization.
	var allZero mlkem.DecapsulationKey
	if kp.Decapsulation == allZero {
		t.Fatal("freshly generated key should not be all zeros")
	}
	kp.Decapsulation.Zeroize()
	if kp.Decapsulation != allZero {
		t.Fatal("Zeroize did not zero all key bytes")
	}
}
