package compliance_test

import (
	"math/big"
	"testing"

	"github.com/gxqs/core/enterprise/compliance"
	"github.com/gxqs/core/types"
)

func makeAddr(b byte) types.Address {
	var a types.Address
	a[0] = b
	return a
}

func makeTx(from, to types.Address, value uint64) *types.Transaction {
	return &types.Transaction{
		From:  from,
		To:    to,
		Value: value,
	}
}

func TestComplianceSanctionedSender(t *testing.T) {
	cfg := compliance.NewComplianceConfig(nil, false, nil)
	sanctioned := makeAddr(0xDE)
	cfg.AddSanction(sanctioned)

	tx := makeTx(sanctioned, makeAddr(0x01), 100)
	if err := cfg.Validate(tx, nil); err == nil {
		t.Fatal("expected error for sanctioned sender")
	}
}

func TestComplianceSanctionedRecipient(t *testing.T) {
	cfg := compliance.NewComplianceConfig(nil, false, nil)
	sanctioned := makeAddr(0xAD)
	cfg.AddSanction(sanctioned)

	tx := makeTx(makeAddr(0x01), sanctioned, 50)
	if err := cfg.Validate(tx, nil); err == nil {
		t.Fatal("expected error for sanctioned recipient")
	}
}

func TestComplianceJurisdictionAllow(t *testing.T) {
	cfg := compliance.NewComplianceConfig([]string{"US", "GB"}, false, nil)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 10)
	proof := &compliance.TransactionProof{Jurisdiction: "US"}
	if err := cfg.Validate(tx, proof); err != nil {
		t.Fatalf("expected no error for allowed jurisdiction, got: %v", err)
	}
}

func TestComplianceJurisdictionDeny(t *testing.T) {
	cfg := compliance.NewComplianceConfig([]string{"US"}, false, nil)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 10)
	proof := &compliance.TransactionProof{Jurisdiction: "KP"}
	if err := cfg.Validate(tx, proof); err == nil {
		t.Fatal("expected error for denied jurisdiction")
	}
}

func TestComplianceTravelRuleEnforced(t *testing.T) {
	threshold := big.NewInt(1000)
	cfg := compliance.NewComplianceConfig(nil, true, threshold)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 5000)
	// No proof → travel rule violation.
	if err := cfg.Validate(tx, nil); err == nil {
		t.Fatal("expected travel rule error without proof")
	}
}

func TestComplianceTravelRuleWithProof(t *testing.T) {
	threshold := big.NewInt(1000)
	cfg := compliance.NewComplianceConfig(nil, true, threshold)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 5000)
	proof := &compliance.TransactionProof{TravelRulePayload: []byte(`{"originator":"Alice"}`)}
	if err := cfg.Validate(tx, proof); err != nil {
		t.Fatalf("expected no error with travel rule proof, got: %v", err)
	}
}

func TestComplianceTravelRuleBelowThreshold(t *testing.T) {
	threshold := big.NewInt(10000)
	cfg := compliance.NewComplianceConfig(nil, true, threshold)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 100)
	// Below threshold → no travel rule needed.
	if err := cfg.Validate(tx, nil); err != nil {
		t.Fatalf("expected no error below threshold, got: %v", err)
	}
}

func TestComplianceRemoveSanction(t *testing.T) {
	cfg := compliance.NewComplianceConfig(nil, false, nil)
	addr := makeAddr(0x55)
	cfg.AddSanction(addr)
	cfg.RemoveSanction(addr)

	tx := makeTx(addr, makeAddr(0x01), 10)
	if err := cfg.Validate(tx, nil); err != nil {
		t.Fatalf("expected no error after removing sanction, got: %v", err)
	}
}

// TestComplianceNilTransactionReturnsError verifies that Validate does not
// panic on a nil transaction and returns a descriptive error instead.
func TestComplianceNilTransactionReturnsError(t *testing.T) {
	cfg := compliance.NewComplianceConfig(nil, false, nil)
	if err := cfg.Validate(nil, nil); err == nil {
		t.Fatal("expected error for nil transaction")
	}
}

// TestComplianceTravelRuleAtExactThreshold verifies that a transfer amount
// exactly equal to the threshold does NOT trigger the travel rule (the rule
// activates only when amount > threshold).
func TestComplianceTravelRuleAtExactThreshold(t *testing.T) {
	threshold := big.NewInt(1000)
	cfg := compliance.NewComplianceConfig(nil, true, threshold)

	// Value equals threshold (not strictly greater), so no proof is required.
	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 1000)
	if err := cfg.Validate(tx, nil); err != nil {
		t.Fatalf("expected no travel rule error at exact threshold, got: %v", err)
	}
}

// TestComplianceEmptyJurisdictionListSkipsCheck verifies that setting an empty
// AllowedJurisdictions list disables jurisdiction enforcement entirely.
func TestComplianceEmptyJurisdictionListSkipsCheck(t *testing.T) {
	cfg := compliance.NewComplianceConfig([]string{}, false, nil)

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 10)
	// No proof provided; with an empty list there should be no jurisdiction error.
	if err := cfg.Validate(tx, nil); err != nil {
		t.Fatalf("expected no error for empty jurisdiction list, got: %v", err)
	}
}

// TestComplianceConcurrentSanctionsUpdate verifies that AddSanction and
// Validate can run concurrently without a data race (requires -race flag).
func TestComplianceConcurrentSanctionsUpdate(t *testing.T) {
	cfg := compliance.NewComplianceConfig(nil, false, nil)
	addr := makeAddr(0xCC)

	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			cfg.AddSanction(addr)
			cfg.RemoveSanction(addr)
		}
		close(done)
	}()

	tx := makeTx(makeAddr(0x01), makeAddr(0x02), 1)
	for i := 0; i < 100; i++ {
		_ = cfg.Validate(tx, nil)
	}
	<-done
}
