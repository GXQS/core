package slhdsa_test

import (
	"testing"

	"github.com/gxqs/core/crypto/slhdsa"
)

func TestSignAndVerify(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("GXQS archival signature test")
	sig, err := slhdsa.Sign(kp.Private, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := slhdsa.Verify(kp.Public, msg, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyTamperedMessage(t *testing.T) {
	kp, err := slhdsa.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	msg := []byte("original")
	sig, err := slhdsa.Sign(kp.Private, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := slhdsa.Verify(kp.Public, []byte("tampered"), sig); err == nil {
		t.Fatal("expected failure on tampered message")
	}
}

func TestVerifyWrongKey(t *testing.T) {
	kp1, _ := slhdsa.GenerateKey(nil)
	kp2, _ := slhdsa.GenerateKey(nil)

	sig, err := slhdsa.Sign(kp1.Private, []byte("msg"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := slhdsa.Verify(kp2.Public, []byte("msg"), sig); err == nil {
		t.Fatal("expected failure with wrong public key")
	}
}
