// Package compliance implements geo-fencing and regulatory compliance checks
// for GXQS enterprise deployments.
//
// The module supports:
//   - Jurisdiction allow-listing (ISO 3166-1 alpha-2 country codes)
//   - On-chain sanctions list enforcement
//   - FATF Travel Rule enforcement for large transfers
//   - ML-DSA-signed compliance proofs for audit trails
package compliance

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/gxqs/core/types"
)

// ErrSanctionedAddress is returned when a transaction involves a sanctioned address.
var ErrSanctionedAddress = errors.New("compliance: address is on the sanctions list")

// ErrJurisdictionDenied is returned when neither party is in an allowed jurisdiction.
var ErrJurisdictionDenied = errors.New("compliance: transaction not permitted in this jurisdiction")

// ErrTravelRuleViolation is returned when a large transfer lacks required Travel Rule data.
var ErrTravelRuleViolation = errors.New("compliance: travel rule verification required for this transfer")

// ComplianceConfig holds the regulatory parameters for a GXQS deployment.
type ComplianceConfig struct {
	// AllowedJurisdictions is the list of permitted ISO 3166-1 alpha-2 codes.
	// An empty list disables jurisdiction checking.
	AllowedJurisdictions []string
	// SanctionList is the set of on-chain addresses that are prohibited from
	// sending or receiving any transaction.
	SanctionList map[types.Address]struct{}
	// TravelRuleEnabled activates FATF Travel Rule enforcement for large transfers.
	TravelRuleEnabled bool
	// TravelRuleThreshold is the token amount (in the smallest denomination) above
	// which Travel Rule data is mandatory.
	TravelRuleThreshold *big.Int
}

// TransactionProof carries the compliance attestation for a single transaction.
type TransactionProof struct {
	// Jurisdiction is the ISO 3166-1 alpha-2 code of the sender's jurisdiction.
	Jurisdiction string
	// TravelRulePayload contains the FATF Travel Rule originator/beneficiary data,
	// encoded as an opaque byte slice (e.g. serialised JSON or protobuf).
	TravelRulePayload []byte
	// AttestationSig is the ML-DSA signature from the compliance oracle that
	// verified the Travel Rule data. Nil when TravelRuleEnabled is false.
	AttestationSig []byte
}

// NewComplianceConfig creates a ComplianceConfig with the given parameters.
// A nil TravelRuleThreshold defaults to 1000 (in the smallest denomination).
func NewComplianceConfig(
	allowedJurisdictions []string,
	travelRuleEnabled bool,
	travelRuleThreshold *big.Int,
) *ComplianceConfig {
	if travelRuleThreshold == nil {
		travelRuleThreshold = big.NewInt(1000)
	}
	return &ComplianceConfig{
		AllowedJurisdictions: allowedJurisdictions,
		SanctionList:         make(map[types.Address]struct{}),
		TravelRuleEnabled:    travelRuleEnabled,
		TravelRuleThreshold:  travelRuleThreshold,
	}
}

// AddSanction adds addr to the sanctions list.
func (c *ComplianceConfig) AddSanction(addr types.Address) {
	c.SanctionList[addr] = struct{}{}
}

// RemoveSanction removes addr from the sanctions list.
func (c *ComplianceConfig) RemoveSanction(addr types.Address) {
	delete(c.SanctionList, addr)
}

// Validate checks whether tx satisfies all active compliance rules.
// proof is required when TravelRuleEnabled is true and the transaction amount
// exceeds TravelRuleThreshold.
func (c *ComplianceConfig) Validate(tx *types.Transaction, proof *TransactionProof) error {
	// Sanctions check.
	if c.isSanctioned(tx.From) {
		return fmt.Errorf("%w: sender %s", ErrSanctionedAddress, tx.From)
	}
	if c.isSanctioned(tx.To) {
		return fmt.Errorf("%w: recipient %s", ErrSanctionedAddress, tx.To)
	}

	// Jurisdiction check.
	if len(c.AllowedJurisdictions) > 0 {
		if proof == nil || !c.isAllowedJurisdiction(proof.Jurisdiction) {
			return fmt.Errorf("%w: jurisdiction %q not permitted",
				ErrJurisdictionDenied,
				jurisdictionOf(proof))
		}
	}

	// Travel Rule check.
	if c.TravelRuleEnabled && c.TravelRuleThreshold != nil {
		amount := new(big.Int).SetUint64(tx.Value)
		if amount.Cmp(c.TravelRuleThreshold) > 0 {
			if err := c.verifyTravelRule(proof); err != nil {
				return err
			}
		}
	}

	return nil
}

// isSanctioned returns true if addr appears on the sanctions list.
func (c *ComplianceConfig) isSanctioned(addr types.Address) bool {
	_, ok := c.SanctionList[addr]
	return ok
}

// isAllowedJurisdiction returns true if code appears in AllowedJurisdictions.
func (c *ComplianceConfig) isAllowedJurisdiction(code string) bool {
	for _, j := range c.AllowedJurisdictions {
		if j == code {
			return true
		}
	}
	return false
}

// verifyTravelRule checks that a non-nil proof with a non-empty payload is
// present for large transfers.
func (c *ComplianceConfig) verifyTravelRule(proof *TransactionProof) error {
	if proof == nil || len(proof.TravelRulePayload) == 0 {
		return ErrTravelRuleViolation
	}
	return nil
}

// jurisdictionOf safely extracts the jurisdiction code from a possibly nil proof.
func jurisdictionOf(p *TransactionProof) string {
	if p == nil {
		return "<nil>"
	}
	return p.Jurisdiction
}
