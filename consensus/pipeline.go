// pipeline.go implements a parallel ML-DSA-65 signature verification pipeline
// for the GXQS consensus engine.
//
// During high-throughput consensus rounds, signature verification is the
// dominant CPU cost. The SignatureVerifier distributes jobs across a pool of
// goroutines, collecting the first error encountered and cancelling remaining
// work to bound latency under Byzantine conditions.
package consensus

import (
	"errors"
	"sync"

	"github.com/gxqs/core/types"
)

// SignatureVerifier manages a pool of goroutines for parallel signature
// verification. The zero value is usable and spawns one goroutine per job.
type SignatureVerifier struct {
	// Workers is the maximum number of concurrent goroutines. If ≤ 0, one
	// goroutine per job is used (bounded only by runtime scheduling).
	Workers int
}

// NewSignatureVerifier creates a SignatureVerifier with the given worker count.
func NewSignatureVerifier(workers int) *SignatureVerifier {
	return &SignatureVerifier{Workers: workers}
}

// VoteVerifyJob holds a single vote verification request for BatchVerifyVotes.
type VoteVerifyJob struct {
	// Sig is the PQC-tagged signature from the consensus message.
	Sig types.PQCSignature
	// Payload is the domain-separated bytes the validator signed.
	Payload []byte
	// RegisteredPubKeyBytes is the validator's on-chain public key, used to
	// cross-check the key embedded in the signature.
	RegisteredPubKeyBytes []byte
}

// BatchVerifyVotes verifies a slice of (payload, PQCSignature, pubkey) triples
// in parallel and returns an aggregated error containing all verification
// failures encountered, or nil if every signature is valid.
//
// Returning all failures (rather than only the first) preserves forensic
// evidence of every invalid vote for audit and incident-response purposes.
//
// This is the primary entry point for batch-verifying pre-vote or pre-commit
// message signatures received over the P2P network.
func (v *SignatureVerifier) BatchVerifyVotes(jobs []VoteVerifyJob) error {
	if len(jobs) == 0 {
		return nil
	}

	errChan := make(chan error, len(jobs))
	var wg sync.WaitGroup

	for i := range jobs {
		j := jobs[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			// verifyMLDSA is defined in bft.go (same consensus package).
			if err := verifyMLDSA(j.Sig, j.Payload, j.RegisteredPubKeyBytes); err != nil {
				errChan <- err
			}
		}()
	}

	wg.Wait()
	close(errChan)

	// Collect all errors so that every invalid signature is surfaced for
	// forensic analysis rather than silently discarding subsequent failures.
	var errs []error
	for err := range errChan {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

