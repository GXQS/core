package gxvm_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/gxvm"
)

func newTestKey(t *testing.T, seed byte) *mldsa.PrivateKey {
	t.Helper()
	s := [mldsa.SeedSize]byte{}
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &kp.Private
}

func TestCommitRevealHappyPath(t *testing.T) {
	priv := newTestKey(t, 0x01)
	var seed [32]byte
	copy(seed[:], "test-seed-vrf-commit-reveal")

	rc := gxvm.CommitRandomness(priv, seed, 100)
	if rc.Commitment == ([32]byte{}) {
		t.Fatal("commitment should not be zero")
	}

	// Reveal after the required delay.
	if err := gxvm.RevealRandomness(rc, priv, 105); err != nil {
		t.Fatalf("RevealRandomness: %v", err)
	}
	if rc.Reveal == nil {
		t.Fatal("expected Reveal to be populated")
	}
	if !gxvm.VerifyReveal(rc) {
		t.Fatal("VerifyReveal returned false for valid reveal")
	}
}

func TestCommitRevealTooEarly(t *testing.T) {
	priv := newTestKey(t, 0x02)
	var seed [32]byte
	rc := gxvm.CommitRandomness(priv, seed, 100)

	// Attempt reveal before CommitRevealDelay blocks.
	if err := gxvm.RevealRandomness(rc, priv, 104); err == nil {
		t.Fatal("expected error when revealing too early")
	}
}

func TestCommitRevealDoubleRevealRejected(t *testing.T) {
	priv := newTestKey(t, 0x03)
	var seed [32]byte
	rc := gxvm.CommitRandomness(priv, seed, 10)

	if err := gxvm.RevealRandomness(rc, priv, 15); err != nil {
		t.Fatalf("first reveal: %v", err)
	}
	// Second reveal attempt should fail.
	if err := gxvm.RevealRandomness(rc, priv, 16); err == nil {
		t.Fatal("expected error on double reveal")
	}
}

func TestVerifyRevealNilReturnsFalse(t *testing.T) {
	if gxvm.VerifyReveal(nil) {
		t.Fatal("VerifyReveal(nil) should return false")
	}
}

func TestVerifyRevealWithoutRevealReturnsFalse(t *testing.T) {
	priv := newTestKey(t, 0x04)
	var seed [32]byte
	rc := gxvm.CommitRandomness(priv, seed, 1)
	// Don't reveal – Reveal is nil.
	if gxvm.VerifyReveal(rc) {
		t.Fatal("VerifyReveal should return false when Reveal is nil")
	}
}
