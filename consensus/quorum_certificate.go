package consensus

import (
	"errors"
	"fmt"

	"github.com/gxqs/core/crypto/mldsa"
)

// PQCSigMinBytes and PQCSigMaxBytes define the accepted size range for
// per-validator partial signatures inside a QuorumCertificate.
// The bounds are intentionally wider than the exact ML-DSA-65 size (3 309 B)
// to accommodate future parameter-set migrations.
const (
	PQCSigMinBytes = 2000
	PQCSigMaxBytes = 5120
)

// PartialSig holds a single validator's contribution to a QuorumCertificate.
type PartialSig struct {
	// Validator is the serialised ML-DSA-65 public key of the signer.
	Validator []byte
	// Sig is the ML-DSA-65 signature over the QC payload.
	Sig []byte
}

// QuorumCertificate aggregates partial signatures from ≥ 2/3 of the validator
// set for a given view and block hash.  Each entry is validated on insertion
// so the certificate can never contain malformed signatures.
type QuorumCertificate struct {
	// View is the BFT round for which this QC was produced.
	View uint64
	// BlockHash is the hash of the block certified by this QC.
	BlockHash []byte
	// Signatures holds the ordered list of contributing validator signatures.
	Signatures []PartialSig
}

// AddSignature appends a validated partial signature to the QC.
//
// Validation rules:
//   - val (validator public key) must be exactly mldsa.PublicKeySize bytes.
//   - sig must be within [PQCSigMinBytes, PQCSigMaxBytes].
//
// Returns an error without modifying the QC if either check fails.
func (qc *QuorumCertificate) AddSignature(val []byte, sig []byte) error {
	if len(val) != mldsa.PublicKeySize {
		return fmt.Errorf("consensus: QC validator key length %d != %d",
			len(val), mldsa.PublicKeySize)
	}
	if len(sig) < PQCSigMinBytes {
		return fmt.Errorf("consensus: QC signature too short: %d < %d",
			len(sig), PQCSigMinBytes)
	}
	if len(sig) > PQCSigMaxBytes {
		return fmt.Errorf("consensus: QC signature too long: %d > %d",
			len(sig), PQCSigMaxBytes)
	}
	// Copy the input slices so the QC remains immutable even if the caller
	// later mutates or reuses the original buffers (common when decoding
	// network messages).
	valCopy := append([]byte(nil), val...)
	sigCopy := append([]byte(nil), sig...)
	qc.Signatures = append(qc.Signatures, PartialSig{
		Validator: valCopy,
		Sig:       sigCopy,
	})
	return nil
}

// Validate checks that every entry in the QC satisfies the size invariants.
// It returns the first error encountered, or nil when all entries are valid.
func (qc *QuorumCertificate) Validate() error {
	for i, ps := range qc.Signatures {
		if len(ps.Validator) != mldsa.PublicKeySize {
			return fmt.Errorf("consensus: QC entry %d has wrong validator key length %d",
				i, len(ps.Validator))
		}
		if len(ps.Sig) < PQCSigMinBytes || len(ps.Sig) > PQCSigMaxBytes {
			return fmt.Errorf("consensus: QC entry %d signature length %d out of bounds [%d, %d]",
				i, len(ps.Sig), PQCSigMinBytes, PQCSigMaxBytes)
		}
	}
	return nil
}

// ThresholdAggregator is a forward-looking interface for future threshold /
// aggregated signature schemes.  The current implementation uses individual
// ML-DSA-65 partial signatures; once a post-quantum threshold scheme is
// standardised, this interface can be implemented without changing call sites.
type ThresholdAggregator interface {
	// Aggregate combines the provided partial signatures into a single
	// aggregate signature, or returns an error if aggregation fails.
	Aggregate(sigs []PartialSig) ([]byte, error)
}

// naiveAggregator is a stub implementation that concatenates partial
// signatures without true cryptographic aggregation.  It exists solely to
// wire up call sites and must be replaced before production use.
//
// This type intentionally implements ThresholdAggregator so that consensus
// code already uses the interface boundary.
type naiveAggregator struct{}

// NewNaiveAggregator returns a stub ThresholdAggregator. Replace this with a
// real lattice-based threshold aggregator when available.
func NewNaiveAggregator() ThresholdAggregator { return naiveAggregator{} }

// Aggregate concatenates partial signatures as a placeholder.
func (naiveAggregator) Aggregate(sigs []PartialSig) ([]byte, error) {
	if len(sigs) == 0 {
		return nil, errors.New("consensus: no signatures to aggregate")
	}
	var out []byte
	for _, ps := range sigs {
		out = append(out, ps.Sig...)
	}
	return out, nil
}
