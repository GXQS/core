// Package hybrid implements hybrid Ed25519 + Dilithium2 digital signatures.
//
// A HybridSigner signs messages with BOTH classical Ed25519 and
// post-quantum Dilithium2 (CRYSTALS-Dilithium, category-2) producing a single
// combined signature.  An attacker must break BOTH schemes to forge a
// signature:
//
//   - Classical threat model: Ed25519 provides the classical security baseline.
//   - Quantum threat model: Dilithium2 remains secure against quantum
//     adversaries even after Ed25519 is broken.
//
// The implementation delegates to cloudflare/circl's eddilithium2 package
// which combines the two algorithms into a single key pair and signature using
// a deterministic XOF-derived key schedule.
//
// # Graceful degradation
//
// Signatures produced by this package always contain both classical and PQC
// components.  When verifying, [Verifier.Verify] requires BOTH portions to be
// valid.  A caller that must accept pre-migration (Ed25519-only) signatures
// should use a separate Ed25519 verifier rather than this package.
//
// # Wire format
//
// Public key:  eddilithium2.PublicKeySize bytes (mode2 || ed25519 portions)
// Private key: eddilithium2.PrivateKeySize bytes
// Signature:   eddilithium2.SignatureSize bytes (mode2 || ed25519 portions)
//
// All sizes are available as the exported constants in this package.
package hybrid

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/cloudflare/circl/sign/eddilithium2"

	"github.com/gxqs/core/crypto"
)

// SeedSize is the byte length of the seed for deterministic key generation.
const SeedSize = eddilithium2.SeedSize

// PublicKeySize is the byte length of a serialised hybrid public key.
const PublicKeySize = eddilithium2.PublicKeySize

// PrivateKeySize is the byte length of a serialised hybrid private key.
const PrivateKeySize = eddilithium2.PrivateKeySize

// SignatureSize is the byte length of a hybrid signature.
const SignatureSize = eddilithium2.SignatureSize

// Signer implements [crypto.Signer] using the hybrid Ed25519+Dilithium2 scheme.
type Signer struct {
	pub      *eddilithium2.PublicKey
	priv     *eddilithium2.PrivateKey
	pubBytes []byte // cached serialised public key
}

// GenerateSigner generates a new hybrid Signer using the provided random
// reader.  Pass nil to use [crypto/rand.Reader].
func GenerateSigner(random io.Reader) (*Signer, error) {
	if random == nil {
		random = rand.Reader
	}
	pub, priv, err := eddilithium2.GenerateKey(random)
	if err != nil {
		return nil, err
	}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &Signer{pub: pub, priv: priv, pubBytes: pubBytes}, nil
}

// GenerateSignerFromSeed derives a deterministic Signer from a fixed-size seed.
// The same seed always produces the same key pair.
func GenerateSignerFromSeed(seed [SeedSize]byte) (*Signer, error) {
	pub, priv := eddilithium2.NewKeyFromSeed(&seed)
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &Signer{pub: pub, priv: priv, pubBytes: pubBytes}, nil
}

// NewSigner reconstructs a Signer from serialised private and public key bytes.
// Both slices must have the correct sizes ([PrivateKeySize] and [PublicKeySize]).
func NewSigner(privBytes, pubBytes []byte) (*Signer, error) {
	if len(privBytes) != PrivateKeySize {
		return nil, errors.New("hybrid: wrong private key size")
	}
	if len(pubBytes) != PublicKeySize {
		return nil, errors.New("hybrid: wrong public key size")
	}
	var priv eddilithium2.PrivateKey
	if err := priv.UnmarshalBinary(privBytes); err != nil {
		return nil, err
	}
	var pub eddilithium2.PublicKey
	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		return nil, err
	}
	pk := make([]byte, len(pubBytes))
	copy(pk, pubBytes)
	return &Signer{pub: &pub, priv: &priv, pubBytes: pk}, nil
}

// Sign implements [crypto.Signer].  It signs msg with the combined
// Ed25519+Dilithium2 private key.  The resulting signature is
// [SignatureSize] bytes and covers both classical and PQC components.
func (s *Signer) Sign(msg []byte) (crypto.Signature, error) {
	sig := make([]byte, SignatureSize)
	eddilithium2.SignTo(s.priv, msg, sig)
	return sig, nil
}

// PublicKey implements [crypto.Signer].  It returns a copy of the serialised
// hybrid public key.
func (s *Signer) PublicKey() crypto.PublicKey {
	pk := make([]byte, len(s.pubBytes))
	copy(pk, s.pubBytes)
	return pk
}

// Verifier implements [crypto.Verifier] using the hybrid Ed25519+Dilithium2
// scheme.
type Verifier struct{}

// Verify implements [crypto.Verifier].  Both the Ed25519 and Dilithium2
// components of the signature must be valid for Verify to return true.
//
// pub must be exactly [PublicKeySize] bytes and sig must be exactly
// [SignatureSize] bytes; any other length returns false immediately.
func (Verifier) Verify(pub crypto.PublicKey, msg []byte, sig crypto.Signature) bool {
	if len(pub) != PublicKeySize || len(sig) != SignatureSize {
		return false
	}
	var pk eddilithium2.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return false
	}
	return eddilithium2.Verify(&pk, msg, sig)
}
