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
