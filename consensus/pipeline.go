// pipeline.go implements a parallel ML-DSA-65 signature verification pipeline
// for the GXQS consensus engine.
//
// During high-throughput consensus rounds, signature verification is the
// dominant CPU cost. The SignatureVerifier distributes jobs across a bounded
// pool of goroutines, collecting all errors encountered so that every invalid
// vote is surfaced for forensic analysis.
package consensus

import (
	"errors"
	"sync"

	"github.com/gxqs/core/types"
)

// defaultWorkers is used when Workers ≤ 0.
const defaultWorkers = 8

// SignatureVerifier manages a bounded pool of goroutines for parallel signature
// verification. Workers controls the maximum concurrency; if ≤ 0, defaultWorkers
// is used.
type SignatureVerifier struct {
	// Workers is the maximum number of concurrent goroutines. If ≤ 0,
	// defaultWorkers (8) is used.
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
// using a bounded worker pool and returns an aggregated error containing all
// verification failures encountered, or nil if every signature is valid.
//
// The concurrency is bounded by v.Workers (or defaultWorkers if ≤ 0).
// Returning all failures (rather than only the first) preserves forensic
// evidence of every invalid vote for audit and incident-response purposes.
func (v *SignatureVerifier) BatchVerifyVotes(jobs []VoteVerifyJob) error {
	if len(jobs) == 0 {
		return nil
	}

	workers := v.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	errChan := make(chan error, len(jobs))
	jobChan := make(chan VoteVerifyJob, len(jobs))

	// Enqueue all jobs before spawning workers to avoid blocking.
	for _, j := range jobs {
		jobChan <- j
	}
	close(jobChan)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobChan {
				// verifyMLDSA is defined in bft.go (same consensus package).
				if err := verifyMLDSA(j.Sig, j.Payload, j.RegisteredPubKeyBytes); err != nil {
					errChan <- err
				}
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

