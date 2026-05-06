package staking_test

import (
	"errors"
	"math/big"
	"testing"

	"github.com/gxqs/core/crypto/hash"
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

func buildEvidence(t *testing.T, addr types.Address, submitterPriv *mldsa.PrivateKey, submitterPub *mldsa.PublicKey, payload []byte) *staking.SlashEvidence {
	t.Helper()
	// Sign over SHA3-256(ValidatorAddress || payload) to bind the address,
	// matching the canonical payload used by verifyEvidence in the registry.
	signedMsg := hash.SHA3256(addr[:], payload)
	sig, err := mldsa.Sign(submitterPriv, signedMsg[:])
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return &staking.SlashEvidence{
		ValidatorAddress:   addr,
		EvidencePayload:    payload,
		EvidenceSignature:  sig,
		SubmitterPublicKey: *submitterPub,
	}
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

	ev := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("equivocation evidence bytes"))
	slashed, err := reg.Slash(ev, 1)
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
	if _, err := reg.Slash(ev, 1); err == nil {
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

// TestSlashCircuitBreakerTriggered verifies that slashing is rejected when the
// cumulative slashed amount in one block would exceed MaxSlashPercentPerBlock.
//
// Scenario (stake = 1_000_000, SlashRate = 5%, MaxSlashPercentPerBlock = 10%):
//
//	Block start  stake = 1_000_000, maxAllowed = 100_000
//	Slash 1:  slashAmount = 50_000  → total = 50_000  ≤ 100_000 → OK
//	Slash 2:  slashAmount = 47_500  → total = 97_500  ≤ 100_000 → OK
//	Slash 3:  slashAmount = 45_125  → total = 142_625 > 100_000 → BLOCKED
func TestSlashCircuitBreakerTriggered(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, submitterPriv, submitterPub := buildValidatorKey(t, 0x10)

	reg.Register(&staking.InstitutionalStake{
		InstitutionName:  "CircuitTest",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(1_000_000),
	})

	// Slash twice in block 42 (bringing total to ~9.75%, within limit).
	ev1 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("evidence-1"))
	if _, err := reg.Slash(ev1, 42); err != nil {
		t.Fatalf("first slash should succeed: %v", err)
	}

	ev2 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("evidence-2"))
	if _, err := reg.Slash(ev2, 42); err != nil {
		t.Fatalf("second slash should succeed: %v", err)
	}

	// Third slash in the same block 42 exceeds the 10% per-block limit.
	ev3 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("evidence-3"))
	_, err := reg.Slash(ev3, 42)
	if !errors.Is(err, staking.ErrSlashCircuitBreaker) {
		t.Fatalf("expected ErrSlashCircuitBreaker, got: %v", err)
	}
}

// TestSlashStaleBlockNumRejected verifies that providing an older blockNum
// does not reset the per-block slash counter and is rejected with ErrStaleBlockNum.
func TestSlashStaleBlockNumRejected(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, submitterPriv, submitterPub := buildValidatorKey(t, 0x12)

	reg.Register(&staking.InstitutionalStake{
		InstitutionName:  "StaleTest",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(1_000_000),
	})

	// Establish current block as 10.
	ev1 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("ev-block10"))
	if _, err := reg.Slash(ev1, 10); err != nil {
		t.Fatalf("initial slash at block 10: %v", err)
	}

	// Attempt to slash with an older block number (5 < 10); must be rejected.
	ev2 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("ev-stale"))
	_, err := reg.Slash(ev2, 5)
	if !errors.Is(err, staking.ErrStaleBlockNum) {
		t.Fatalf("expected ErrStaleBlockNum for old blockNum, got: %v", err)
	}
}

// TestNotifyBlockStaleRejected verifies that NotifyBlock rejects stale numbers.
func TestNotifyBlockStaleRejected(t *testing.T) {
	reg := staking.NewStakingRegistry()
	if err := reg.NotifyBlock(5); err != nil {
		t.Fatalf("NotifyBlock(5): %v", err)
	}
	if err := reg.NotifyBlock(3); !errors.Is(err, staking.ErrStaleBlockNum) {
		t.Fatalf("expected ErrStaleBlockNum for stale NotifyBlock, got: %v", err)
	}
	// Same block number is idempotent (not stale).
	if err := reg.NotifyBlock(5); err != nil {
		t.Fatalf("NotifyBlock(5) idempotent: %v", err)
	}
}

// TestSlashCircuitBreakerResetsOnNewBlock verifies that the per-block slash
// counter resets when a new block number is provided.
func TestSlashCircuitBreakerResetsOnNewBlock(t *testing.T) {
	reg := staking.NewStakingRegistry()
	addr, submitterPriv, submitterPub := buildValidatorKey(t, 0x11)

	reg.Register(&staking.InstitutionalStake{
		InstitutionName:  "ResetTest",
		ValidatorAddress: *addr,
		StakeAmount:      big.NewInt(1_000_000),
	})

	// Slash twice in block 1 (bringing total to ~9.75%, within limit).
	ev1 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("ev-block1-a"))
	if _, err := reg.Slash(ev1, 1); err != nil {
		t.Fatalf("block1 first slash: %v", err)
	}
	ev2 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("ev-block1-b"))
	if _, err := reg.Slash(ev2, 1); err != nil {
		t.Fatalf("block1 second slash: %v", err)
	}

	// Block 2: per-block counter resets, first slash in block 2 should succeed.
	ev3 := buildEvidence(t, *addr, submitterPriv, submitterPub, []byte("ev-block2-a"))
	if _, err := reg.Slash(ev3, 2); err != nil {
		t.Fatalf("block2 first slash should succeed after reset: %v", err)
	}
}

