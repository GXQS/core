// vrf.go implements a commit-reveal randomness scheme for GXQS.
//
// Validators commit to block randomness before revealing it, preventing
// last-revealer manipulation. A validator computes a commitment to a
// secret derived from its private key and a public seed, then reveals
// the secret after a mandatory delay of CommitRevealDelay blocks.
//
// The secret is derived using SHAKE-256 over the private key material
// and the seed, ensuring that only the key holder can produce the
// correct reveal while maintaining quantum resistance.
package gxvm

import (
	"errors"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
)

// CommitRevealDelay is the minimum number of blocks that must pass between
// a randomness commitment and its reveal.
const CommitRevealDelay = 5

// RandomnessCommitment captures a validator's commitment to a future random value.
type RandomnessCommitment struct {
	// Commitment is the SHA3-256 hash of (secret || seed), where secret is
	// derived from the validator's private key.
	Commitment hash.Digest32
	// Seed is the public input mixed into the commitment.
	Seed [32]byte
	// CommitBlock is the block height at which the commitment was recorded.
	CommitBlock uint64
	// Reveal holds the revealed secret bytes after the delay has elapsed.
	// Nil before revelation.
	Reveal []byte
}

// deriveVRFSecret derives a 64-byte pseudorandom secret from a private key
// and seed using SHAKE-256. Domain separation via the "VRF_SECRET_V1" prefix
// ensures the derivation is bound to this specific protocol context and cannot
// be confused with other SHAKE-256 usages of the same key material.
func deriveVRFSecret(privKey *mldsa.PrivateKey, seed [32]byte) []byte {
	// Domain-separated derivation: prefix binds this output to the VRF protocol.
	return hash.SHAKE256(64, []byte("VRF_SECRET_V1"), privKey[:], seed[:])
}

// CommitRandomness creates a randomness commitment for the given seed at
// commitBlock. The validator must call RevealRandomness after
// commitBlock + CommitRevealDelay blocks have passed.
//
// Returns an error if privKey is nil.
func CommitRandomness(privKey *mldsa.PrivateKey, seed [32]byte, commitBlock uint64) (*RandomnessCommitment, error) {
	if privKey == nil {
		return nil, errors.New("gxvm: nil private key")
	}
	secret := deriveVRFSecret(privKey, seed)
	commitment := hash.SHA3256(secret, seed[:])
	return &RandomnessCommitment{
		Commitment:  commitment,
		Seed:        seed,
		CommitBlock: commitBlock,
	}, nil
}

// RevealRandomness reveals the committed randomness secret. It enforces the
// commit-reveal delay: currentBlock must be at least
// commitment.CommitBlock + CommitRevealDelay.
//
// Returns an error if rc or privKey is nil, if the delay has not been
// satisfied, if the commitment has already been revealed, or if the derived
// secret does not match the stored commitment.
func RevealRandomness(rc *RandomnessCommitment, privKey *mldsa.PrivateKey, currentBlock uint64) error {
	if rc == nil {
		return errors.New("gxvm: nil commitment")
	}
	if privKey == nil {
		return errors.New("gxvm: nil private key")
	}
	if currentBlock < rc.CommitBlock+CommitRevealDelay {
		return errors.New("gxvm: reveal not allowed before commit-reveal delay has elapsed")
	}
	if rc.Reveal != nil {
		return errors.New("gxvm: randomness already revealed")
	}

	secret := deriveVRFSecret(privKey, rc.Seed)

	// Verify the derived secret matches the commitment before exposing it.
	expected := hash.SHA3256(secret, rc.Seed[:])
	if expected != rc.Commitment {
		return errors.New("gxvm: derived secret does not match commitment")
	}

	rc.Reveal = secret
	return nil
}

// VerifyReveal checks that the revealed bytes in rc are consistent with
// the stored commitment and seed. Returns true only if the proof is valid.
func VerifyReveal(rc *RandomnessCommitment) bool {
	if rc == nil || rc.Reveal == nil {
		return false
	}
	expected := hash.SHA3256(rc.Reveal, rc.Seed[:])
	return expected == rc.Commitment
}
