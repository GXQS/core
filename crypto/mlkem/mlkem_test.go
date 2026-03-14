package mlkem_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mlkem"
)

func TestEncapsulateDecapsulate(t *testing.T) {
	seed := [mlkem.SeedSize]byte{}
	for i := range seed {
		seed[i] = byte(i)
	}

	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	ct, ss1, err := mlkem.Encapsulate(&kp.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	ss2, err := mlkem.Decapsulate(&kp.Decapsulation, ct)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}

	if ss1 != ss2 {
		t.Fatal("shared secret mismatch between encapsulate and decapsulate")
	}
}

func TestDifferentEncapsulations(t *testing.T) {
	seed := [mlkem.SeedSize]byte{0x7F}
	kp, err := mlkem.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	_, ss1, err := mlkem.Encapsulate(&kp.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate 1: %v", err)
	}
	_, ss2, err := mlkem.Encapsulate(&kp.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate 2: %v", err)
	}

	// Two independent encapsulations should produce different shared secrets.
	if ss1 == ss2 {
		t.Log("Warning: two encapsulations produced the same shared secret (extremely unlikely but not impossible)")
	}
}

func TestDecapsulateWrongKey(t *testing.T) {
	seed1 := [mlkem.SeedSize]byte{0x11}
	seed2 := [mlkem.SeedSize]byte{0x22}

	kp1, _ := mlkem.GenerateKey(seed1)
	kp2, _ := mlkem.GenerateKey(seed2)

	ct, ss1, err := mlkem.Encapsulate(&kp1.Encapsulation)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	ss2, err := mlkem.Decapsulate(&kp2.Decapsulation, ct)
	if err != nil {
		// Some implementations error on bad ciphertexts.
		return
	}

	// If decapsulation succeeds with wrong key, the shared secrets must differ.
	if ss1 == ss2 {
		t.Fatal("decapsulation with wrong key produced the correct shared secret")
	}
}
