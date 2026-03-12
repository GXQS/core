package mldsa_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
)

func TestSignAndVerify(t *testing.T) {
	seed := [mldsa.SeedSize]byte{}
	for i := range seed {
		seed[i] = byte(i)
	}

	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("GXQS transaction payload")
	sig, err := mldsa.Sign(&kp.Private, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := mldsa.Verify(&kp.Public, msg, sig); err != nil {
		t.Fatalf("Verify valid signature: %v", err)
	}
}

func TestVerifyWrongMessage(t *testing.T) {
	seed := [mldsa.SeedSize]byte{0x42}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("original message")
	sig, err := mldsa.Sign(&kp.Private, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	wrong := []byte("tampered message")
	if err := mldsa.Verify(&kp.Public, wrong, sig); err == nil {
		t.Fatal("expected verification failure on tampered message")
	}
}

func TestVerifyWrongKey(t *testing.T) {
	seed1 := [mldsa.SeedSize]byte{0x01}
	seed2 := [mldsa.SeedSize]byte{0x02}

	kp1, err := mldsa.GenerateKey(seed1)
	if err != nil {
		t.Fatalf("GenerateKey kp1: %v", err)
	}
	kp2, err := mldsa.GenerateKey(seed2)
	if err != nil {
		t.Fatalf("GenerateKey kp2: %v", err)
	}

	msg := []byte("test")
	sig, err := mldsa.Sign(&kp1.Private, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := mldsa.Verify(&kp2.Public, msg, sig); err == nil {
		t.Fatal("expected verification failure with wrong public key")
	}
}

func TestDeterministicKeys(t *testing.T) {
	seed := [mldsa.SeedSize]byte{0xAB}

	kp1, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	kp2, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if kp1.Public != kp2.Public {
		t.Fatal("key generation not deterministic: public keys differ")
	}
	if kp1.Private != kp2.Private {
		t.Fatal("key generation not deterministic: private keys differ")
	}
}
