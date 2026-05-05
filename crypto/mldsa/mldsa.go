// Package mldsa implements the ML-DSA (Module-Lattice-Based Digital Signature
// Algorithm) as specified in NIST FIPS 204. This is the primary signature
// scheme used in GXQS for transaction signing, consensus votes, and validator
// attestations.
//
// ML-DSA-65 (security level 3, equivalent to AES-192) is the default parameter
// set, providing a strong balance of performance and security.
package mldsa

import (
	"errors"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// PublicKeySize is the size of an ML-DSA-65 public key in bytes.
	PublicKeySize = mldsa65.PublicKeySize
	// PrivateKeySize is the size of an ML-DSA-65 private key in bytes.
	PrivateKeySize = mldsa65.PrivateKeySize
	// SignatureSize is the size of an ML-DSA-65 signature in bytes.
	SignatureSize = mldsa65.SignatureSize
	// SeedSize is the size of the seed used to generate a key pair.
	SeedSize = mldsa65.SeedSize
)

// PublicKey is an ML-DSA-65 public key.
type PublicKey [PublicKeySize]byte

// PrivateKey is an ML-DSA-65 private key.
type PrivateKey [PrivateKeySize]byte

// Signature is an ML-DSA-65 signature.
type Signature [SignatureSize]byte

// KeyPair holds an ML-DSA-65 key pair.
type KeyPair struct {
	Public  PublicKey
	Private PrivateKey
}

// GenerateKey generates a new ML-DSA-65 key pair using the provided seed.
// The seed must be exactly SeedSize bytes.
func GenerateKey(seed [SeedSize]byte) (*KeyPair, error) {
	pub, priv := mldsa65.NewKeyFromSeed(&seed)

	kp := &KeyPair{}
	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}
	copy(kp.Public[:], pubBytes)
	copy(kp.Private[:], privBytes)
	return kp, nil
}

// Sign creates an ML-DSA-65 signature over msg using the private key.
func Sign(priv *PrivateKey, msg []byte) (Signature, error) {
	var circlPriv mldsa65.PrivateKey
	if err := circlPriv.UnmarshalBinary(priv[:]); err != nil {
		return Signature{}, err
	}

	var out Signature
	if err := mldsa65.SignTo(&circlPriv, msg, nil, false, out[:]); err != nil {
		return Signature{}, err
	}
	return out, nil
}

// Verify verifies an ML-DSA-65 signature over msg using the public key.
// Returns nil if the signature is valid, otherwise returns an error.
func Verify(pub *PublicKey, msg []byte, sig Signature) error {
	var circlPub mldsa65.PublicKey
	if err := circlPub.UnmarshalBinary(pub[:]); err != nil {
		return err
	}

	if !mldsa65.Verify(&circlPub, msg, nil, sig[:]) {
		return errors.New("mldsa: signature verification failed")
	}
	return nil
}

// Bytes returns the raw bytes of the public key.
func (pk *PublicKey) Bytes() []byte {
	b := make([]byte, PublicKeySize)
	copy(b, pk[:])
	return b
}

// Bytes returns the raw bytes of the private key.
func (sk *PrivateKey) Bytes() []byte {
	b := make([]byte, PrivateKeySize)
	copy(b, sk[:])
	return b
}

// Zeroize overwrites the private key bytes with zeros, preventing key material
// from remaining in memory after use.
// The caller must not use the key after calling Zeroize.
func (sk *PrivateKey) Zeroize() {
	for i := range sk {
		sk[i] = 0
	}
}
