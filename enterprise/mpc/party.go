// Package mpc implements threshold Multi-Party Computation (MPC) for
// institutional-grade quantum-safe key custody.
//
// The t-of-n threshold signing model requires at least t of n parties to
// co-operate to produce a valid signature, limiting the blast radius of a
// single key compromise. All inter-party communication channels are
// bootstrapped with ML-KEM-768 for quantum-safe session establishment, and
// partial signatures use ML-DSA-65.
package mpc

import (
	"errors"
	"fmt"
	"sort"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/crypto/mlkem"
)

// MPCConfig describes the parameters for a distributed key-generation or
// threshold signing ceremony.
type MPCConfig struct {
	// Threshold is the minimum number of parties required to produce a
	// signature (t in t-of-n).
	Threshold int
	// Parties lists all n co-signers.
	Parties []*PartyInfo
}

// PartyInfo holds the public parameters for a single MPC participant.
type PartyInfo struct {
	// ID is a unique numeric identifier for this party.
	ID uint32
	// SigningPublicKey is the party's ML-DSA-65 public key, used to verify
	// partial signatures during threshold signing.
	SigningPublicKey *mldsa.PublicKey
	// EncapsulationKey is the party's ML-KEM-768 encapsulation key, used to
	// establish a quantum-safe encrypted channel with this party.
	EncapsulationKey *mlkem.EncapsulationKey
	// Endpoint is the network address of this party (e.g. "10.0.0.1:9001").
	Endpoint string
}

// AggregatePublicKey is the combined public verification key derived from
// t-of-n distributed key generation. Verifiers use this key to check final
// threshold signatures without knowledge of any individual party's share.
type AggregatePublicKey struct {
	// KeyID is the SHA3-256 commitment to the set of party public keys.
	KeyID [32]byte
	// PartyKeys lists each party's contribution in party-ID order.
	PartyKeys []*mldsa.PublicKey
	// Threshold is the minimum signature count required.
	Threshold int
}

// PartialSignature is one party's contribution to a threshold signature.
type PartialSignature struct {
	PartyID   uint32
	Signature mldsa.Signature
}

// DistributedKeyGen simulates the distributed key-generation ceremony.
// Each party contributes its public key; the aggregate key is the SHA3-256
// commitment over the party key bytes sorted by party ID (ascending).
// Sorting ensures the KeyID is deterministic regardless of the order in
// which Parties are listed in config.
//
// In a production deployment each party would independently generate a
// key share and publish a zero-knowledge commitment; this implementation
// captures the aggregation and verification logic.
func DistributedKeyGen(config *MPCConfig) (*AggregatePublicKey, error) {
	if config == nil {
		return nil, errors.New("mpc: nil config")
	}
	if config.Threshold <= 0 {
		return nil, errors.New("mpc: threshold must be positive")
	}
	if len(config.Parties) < config.Threshold {
		return nil, fmt.Errorf("mpc: threshold %d exceeds party count %d",
			config.Threshold, len(config.Parties))
	}

	// Sort parties by ID for deterministic commitment regardless of input order.
	sorted := make([]*PartyInfo, len(config.Parties))
	copy(sorted, config.Parties)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	// Reject duplicate party IDs.
	for i := 1; i < len(sorted); i++ {
		if sorted[i].ID == sorted[i-1].ID {
			return nil, fmt.Errorf("mpc: duplicate party ID %d", sorted[i].ID)
		}
	}

	keys := make([]*mldsa.PublicKey, len(sorted))
	var commitment []byte
	for i, p := range sorted {
		if p.SigningPublicKey == nil {
			return nil, fmt.Errorf("mpc: party %d has nil signing public key", p.ID)
		}
		keys[i] = p.SigningPublicKey
		commitment = append(commitment, p.SigningPublicKey[:]...)
	}

	keyID := hash.SHA3256(commitment)
	return &AggregatePublicKey{
		KeyID:     keyID,
		PartyKeys: keys,
		Threshold: config.Threshold,
	}, nil
}

// ThresholdSign collects partial ML-DSA-65 signatures from the provided
// parties and assembles a threshold signature. It verifies each partial
// signature against the corresponding party's public key and returns the
// concatenated signature set once at least Threshold valid partial
// signatures have been collected.
//
// msg is the pre-hashed message payload that all parties sign.
// privKeys maps party ID → private key (for in-process simulation; production
// would use the network transport layer instead).
func ThresholdSign(
	msg []byte,
	config *MPCConfig,
	privKeys map[uint32]*mldsa.PrivateKey,
) ([]PartialSignature, error) {
	if config == nil {
		return nil, errors.New("mpc: nil config")
	}
	if len(privKeys) < config.Threshold {
		return nil, fmt.Errorf("mpc: only %d parties available, need %d",
			len(privKeys), config.Threshold)
	}

	var partials []PartialSignature
	for _, party := range config.Parties {
		if len(partials) >= config.Threshold {
			break
		}
		if party == nil {
			continue
		}
		if party.SigningPublicKey == nil {
			return nil, fmt.Errorf("mpc: party %d has nil signing public key", party.ID)
		}
		priv, ok := privKeys[party.ID]
		if !ok {
			continue
		}
		if priv == nil {
			return nil, fmt.Errorf("mpc: party %d has nil private key", party.ID)
		}
		sig, err := mldsa.Sign(priv, msg)
		if err != nil {
			return nil, fmt.Errorf("mpc: party %d signing failed: %w", party.ID, err)
		}
		// Verify own partial signature before contributing.
		if err := mldsa.Verify(party.SigningPublicKey, msg, sig); err != nil {
			return nil, fmt.Errorf("mpc: party %d produced invalid partial signature: %w", party.ID, err)
		}
		partials = append(partials, PartialSignature{
			PartyID:   party.ID,
			Signature: sig,
		})
	}

	if len(partials) < config.Threshold {
		return nil, fmt.Errorf("mpc: only %d valid partial signatures collected, need %d",
			len(partials), config.Threshold)
	}
	return partials, nil
}

// VerifyThresholdSignature verifies that the provided partial signatures
// constitute a valid t-of-n threshold signature over msg. It checks that:
//
//  1. agg is non-nil and at least Threshold partial signatures are present.
//  2. Each partial signature verifies under the corresponding party's
//     ML-DSA-65 public key.
//  3. No party has contributed more than one partial signature.
func VerifyThresholdSignature(
	msg []byte,
	partials []PartialSignature,
	agg *AggregatePublicKey,
	parties []*PartyInfo,
) error {
	if agg == nil {
		return errors.New("mpc: nil aggregate key")
	}
	if len(partials) < agg.Threshold {
		return fmt.Errorf("mpc: insufficient partial signatures: got %d, need %d",
			len(partials), agg.Threshold)
	}

	partyByID := make(map[uint32]*PartyInfo, len(parties))
	for _, p := range parties {
		partyByID[p.ID] = p
	}

	seen := make(map[uint32]struct{}, len(partials))
	for _, ps := range partials {
		if _, dup := seen[ps.PartyID]; dup {
			return fmt.Errorf("mpc: duplicate partial signature from party %d", ps.PartyID)
		}
		seen[ps.PartyID] = struct{}{}

		party, ok := partyByID[ps.PartyID]
		if !ok {
			return fmt.Errorf("mpc: unknown party ID %d", ps.PartyID)
		}
		if err := mldsa.Verify(party.SigningPublicKey, msg, ps.Signature); err != nil {
			return fmt.Errorf("mpc: party %d partial signature invalid: %w", ps.PartyID, err)
		}
	}
	return nil
}
