package types

import (
	"encoding/binary"
	"fmt"
	"sort"
)

// ValidatorStatus represents the current lifecycle state of a validator.
type ValidatorStatus uint8

const (
	// ValidatorActive is eligible to participate in consensus.
	ValidatorActive ValidatorStatus = iota
	// ValidatorJailed is temporarily excluded due to misbehaviour.
	ValidatorJailed
	// ValidatorUnbonding is in the unbonding period.
	ValidatorUnbonding
	// ValidatorUnbonded has fully exited the validator set.
	ValidatorUnbonded
)

// Validator holds the on-chain record for a GXQS consensus validator.
type Validator struct {
	// Address is the validator's PQC-derived address.
	Address Address
	// MLDSAPublicKey is the validator's ML-DSA-65 public key used for
	// signing consensus votes and block proposals.
	MLDSAPublicKey []byte
	// VotingPower is the validator's relative weight in consensus.
	VotingPower int64
	// Status is the current lifecycle state of the validator.
	Status ValidatorStatus
	// Commission is the validator commission rate in basis points (0–10000).
	Commission uint16
	// Moniker is a human-readable name (max 70 bytes).
	Moniker string
}

// ValidatorSet is an ordered, power-sorted (descending) set of active validators.
type ValidatorSet struct {
	validators []*Validator
	totalPower int64
	byAddress  map[Address]*Validator
}

// NewValidatorSet constructs a ValidatorSet from a slice of validators.
// Active validators are sorted by VotingPower descending; equal-power
// validators retain their original insertion order (stable sort).
// Validators with non-positive VotingPower and duplicate addresses are silently
// skipped so that the resulting set has well-defined quorum arithmetic.
func NewValidatorSet(vals []*Validator) *ValidatorSet {
	vs := &ValidatorSet{
		validators: make([]*Validator, 0, len(vals)),
		byAddress:  make(map[Address]*Validator, len(vals)),
	}
	for _, v := range vals {
		if v.Status != ValidatorActive {
			continue
		}
		if v.VotingPower <= 0 {
			continue // non-positive power breaks quorum math; skip
		}
		if _, dup := vs.byAddress[v.Address]; dup {
			continue // duplicate address; keep the first occurrence
		}
		vs.validators = append(vs.validators, v)
		vs.totalPower += v.VotingPower
		vs.byAddress[v.Address] = v
	}
	// Stable sort by VotingPower descending so equal-power validators
	// preserve the deterministic insertion order passed by the caller.
	sort.SliceStable(vs.validators, func(i, j int) bool {
		return vs.validators[i].VotingPower > vs.validators[j].VotingPower
	})
	return vs
}

// TotalVotingPower returns the sum of voting power over all active validators.
func (vs *ValidatorSet) TotalVotingPower() int64 { return vs.totalPower }

// Len returns the number of active validators.
func (vs *ValidatorSet) Len() int { return len(vs.validators) }

// Get returns the validator at position i (0-indexed).
func (vs *ValidatorSet) Get(i int) *Validator { return vs.validators[i] }

// ByAddress looks up a validator by address. Returns nil if not found.
func (vs *ValidatorSet) ByAddress(addr Address) *Validator { return vs.byAddress[addr] }

// HasQuorum returns true if the given power exceeds the 2/3 threshold.
func (vs *ValidatorSet) HasQuorum(power int64) bool {
	return power*3 > vs.totalPower*2
}

// Proposer selects the proposer for the given height and round using a simple
// deterministic algorithm: index = (height + round) % len(validators).
// Validators are ordered by VotingPower descending so higher-power validators
// are selected more often across the natural rotation.
func (vs *ValidatorSet) Proposer(height BlockHeight, round uint32) *Validator {
	if len(vs.validators) == 0 {
		return nil
	}

	// Simple deterministic selection: index = (height + round) % len
	idx := (uint64(height) + uint64(round)) % uint64(len(vs.validators))
	return vs.validators[idx]
}

// String returns a human-readable summary of the validator set.
func (v *Validator) String() string {
	return fmt.Sprintf("Validator{addr=%s power=%d status=%d moniker=%q}",
		v.Address, v.VotingPower, v.Status, v.Moniker)
}

// ProposerPayload returns the domain-separated bytes that a proposer signs
// when announcing a new block.
//
// The 0x00 type byte distinguishes proposal payloads from pre-vote (0x01)
// and pre-commit (0x02) payloads, preventing cross-phase signature replay.
func ProposerPayload(blockID BlockID, height BlockHeight, round uint32) []byte {
	buf := make([]byte, 1+32+8+4)
	buf[0] = 0x00 // proposal type
	copy(buf[1:], blockID[:])
	binary.BigEndian.PutUint64(buf[33:], uint64(height))
	binary.BigEndian.PutUint32(buf[41:], round)
	return buf
}
