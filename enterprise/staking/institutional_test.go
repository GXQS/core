package staking_test

import (
	"math/big"
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/enterprise/staking"
	"github.com/gxqs/core/types"
)

func buildValidatorKey(t *testing.T, seed byte) (*types.Address, *mldsa.PrivateKey, *mldsa.PublicKey) {
	t.Helper()
	s := [mldsa.SeedSize]byte{}
	s[0] = seed
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := types.DeriveAddress(kp.Public[:])
	return &addr, &kp.Private, &kp.Public
}

func TestRegisterAndGetStake(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, _, _ := buildValidatorKey(t, 0x01)

	stake := &staking.InstitutionalStake{
		InstitutionName:  "Acme Corp",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(1_000_000),
		LockupBlocks:     10_000,
	}
	if err := reg.Register(stake); err != nil {
		t.Fatalf("Register: %v", err)
	}

	got, err := reg.GetStake(*addr)
	if err != nil {
		t.Fatalf("GetStake: %v", err)
	}
	if got.Cmp(big.NewInt(1_000_000)) != 0 {
		t.Fatalf("expected 1_000_000, got %s", got)
	}
}

func TestSlashReducesStake(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, submitterPriv, submitterPub := buildValidatorKey(t, 0x02)

	stake := &staking.InstitutionalStake{
		InstitutionName:  "SlashMe Ltd",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(1_000_000),
		LockupBlocks:     1,
	}
	if err := reg.Register(stake); err != nil {
		t.Fatalf("Register: %v", err)
	}

	evidencePayload := []byte("equivocation evidence bytes")
	sig, err := mldsa.Sign(submitterPriv, evidencePayload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	ev := &staking.SlashEvidence{
		ValidatorAddress:   *addr,
		EvidencePayload:    evidencePayload,
		EvidenceSignature:  sig,
		SubmitterPublicKey: *submitterPub,
	}
	slashed, err := reg.Slash(ev)
	if err != nil {
		t.Fatalf("Slash: %v", err)
	}

	// 5% of 1_000_000 = 50_000
	if slashed.Cmp(big.NewInt(50_000)) != 0 {
		t.Fatalf("expected slash amount 50_000, got %s", slashed)
	}

	remaining, _ := reg.GetStake(*addr)
	if remaining.Cmp(big.NewInt(950_000)) != 0 {
		t.Fatalf("expected remaining stake 950_000, got %s", remaining)
	}

	burned := reg.TotalBurned()
	if burned.Cmp(big.NewInt(50_000)) != 0 {
		t.Fatalf("expected total burned 50_000, got %s", burned)
	}
}

func TestSlashInvalidEvidenceRejected(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, _, submitterPub := buildValidatorKey(t, 0x03)

	stake := &staking.InstitutionalStake{
		InstitutionName:  "Honest Corp",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(500_000),
	}
	_ = reg.Register(stake)

	// Use a garbage signature.
	var badSig mldsa.Signature
	badSig[0] = 0xFF

	ev := &staking.SlashEvidence{
		ValidatorAddress:   *addr,
		EvidencePayload:    []byte("fake evidence"),
		EvidenceSignature:  badSig,
		SubmitterPublicKey: *submitterPub,
	}
	if _, err := reg.Slash(ev); err == nil {
		t.Fatal("expected error for invalid evidence signature")
	}
}

func TestRegisterUnknownValidatorGetStake(t *testing.T) {
	reg := staking.NewStakingRegistry()
	var unknown types.Address
	unknown[0] = 0xFF
	if _, err := reg.GetStake(unknown); err == nil {
		t.Fatal("expected error for unknown validator")
	}
}
