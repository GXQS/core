package mpc_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/enterprise/mpc"
)

func buildParty(t *testing.T, seed byte, id uint32) (*mpc.PartyInfo, *mldsa.PrivateKey) {
	t.Helper()
	s := [mldsa.SeedSize]byte{}
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pi := &mpc.PartyInfo{
		ID:              id,
		SigningPublicKey: &kp.Public,
	}
	return pi, &kp.Private
}

func TestDistributedKeyGen(t *testing.T) {
	p1, _ := buildParty(t, 0x01, 1)
	p2, _ := buildParty(t, 0x02, 2)
	p3, _ := buildParty(t, 0x03, 3)

	cfg := &mpc.MPCConfig{
		Threshold: 2,
		Parties:   []*mpc.PartyInfo{p1, p2, p3},
	}

	agg, err := mpc.DistributedKeyGen(cfg)
	if err != nil {
		t.Fatalf("DistributedKeyGen: %v", err)
	}
	if len(agg.PartyKeys) != 3 {
		t.Fatalf("expected 3 party keys, got %d", len(agg.PartyKeys))
	}
	if agg.Threshold != 2 {
		t.Fatalf("expected threshold=2, got %d", agg.Threshold)
	}
}

func TestThresholdSignAndVerify(t *testing.T) {
	p1, priv1 := buildParty(t, 0x10, 1)
	p2, priv2 := buildParty(t, 0x20, 2)
	p3, priv3 := buildParty(t, 0x30, 3)

	cfg := &mpc.MPCConfig{
		Threshold: 2,
		Parties:   []*mpc.PartyInfo{p1, p2, p3},
	}

	agg, err := mpc.DistributedKeyGen(cfg)
	if err != nil {
		t.Fatalf("DistributedKeyGen: %v", err)
	}

	msg := []byte("GXQS threshold signing message")
	privKeys := map[uint32]*mldsa.PrivateKey{1: priv1, 2: priv2, 3: priv3}

	partials, err := mpc.ThresholdSign(msg, cfg, privKeys)
	if err != nil {
		t.Fatalf("ThresholdSign: %v", err)
	}
	if len(partials) < cfg.Threshold {
		t.Fatalf("expected at least %d partials, got %d", cfg.Threshold, len(partials))
	}

	if err := mpc.VerifyThresholdSignature(msg, partials, agg, cfg.Parties); err != nil {
		t.Fatalf("VerifyThresholdSignature: %v", err)
	}
}

func TestDistributedKeyGenThresholdExceedsParties(t *testing.T) {
	p1, _ := buildParty(t, 0x01, 1)
	cfg := &mpc.MPCConfig{Threshold: 5, Parties: []*mpc.PartyInfo{p1}}
	if _, err := mpc.DistributedKeyGen(cfg); err == nil {
		t.Fatal("expected error when threshold > party count")
	}
}
