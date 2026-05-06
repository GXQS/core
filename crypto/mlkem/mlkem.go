// Package mlkem implements the ML-KEM (Module-Lattice-Based Key-Encapsulation
// Mechanism) as specified in NIST FIPS 203. ML-KEM is used in GXQS for secure
// session establishment, encrypted P2P channels, and wallet-to-node
// communication.
//
// ML-KEM-768 (security level 3, equivalent to AES-192) is the default
// parameter set.
package mlkem

import (
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

const (
	// PublicKeySize is the size of an ML-KEM-768 public key in bytes.
	PublicKeySize = mlkem768.PublicKeySize
	// PrivateKeySize is the size of an ML-KEM-768 private key in bytes.
	PrivateKeySize = mlkem768.PrivateKeySize
	// CiphertextSize is the size of an ML-KEM-768 ciphertext in bytes.
	CiphertextSize = mlkem768.CiphertextSize
	// SharedKeySize is the size of the shared secret produced by KEM in bytes.
	SharedKeySize = mlkem768.SharedKeySize
	// SeedSize is the seed size for deterministic key generation.
	SeedSize = mlkem768.KeySeedSize
)

// EncapsulationKey is an ML-KEM-768 public encapsulation key.
type EncapsulationKey [PublicKeySize]byte

// DecapsulationKey is an ML-KEM-768 private decapsulation key.
type DecapsulationKey [PrivateKeySize]byte

// Ciphertext is an ML-KEM-768 ciphertext.
type Ciphertext [CiphertextSize]byte

// SharedKey is the shared secret produced by key encapsulation.
type SharedKey [SharedKeySize]byte

// KeyPair holds an ML-KEM-768 key pair.
type KeyPair struct {
	Encapsulation EncapsulationKey
	Decapsulation DecapsulationKey
}

// GenerateKey generates a new ML-KEM-768 key pair from a seed of SeedSize bytes.
func GenerateKey(seed [SeedSize]byte) (*KeyPair, error) {
	pub, priv := mlkem768.NewKeyFromSeed(seed[:])

	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}

	kp := &KeyPair{}
	copy(kp.Encapsulation[:], pubBytes)
	copy(kp.Decapsulation[:], privBytes)
	return kp, nil
}

// ValidateCiphertext performs a defensive sanity check on raw ciphertext bytes
// before decapsulation. It verifies the length and rejects obviously degenerate
// patterns (e.g. all-0xFF values in the first 32 bytes) that fall outside
// legitimate ML-KEM-768 ciphertext encodings.
func ValidateCiphertext(ct []byte) error {
	if len(ct) != CiphertextSize {
		return fmt.Errorf("mlkem: invalid ciphertext length: got %d, want %d", len(ct), CiphertextSize)
	}
	// Reject all-ones patterns in the first 32 bytes – a degenerate encoding
	// not produced by any honest encapsulation.
	for i := 0; i < 32; i++ {
		if ct[i] != 0xFF {
			return nil
		}
	}
	return errors.New("mlkem: ciphertext contains invalid all-ones pattern in header bytes")
}


// Returns the ciphertext and shared secret.
func Encapsulate(ek *EncapsulationKey) (Ciphertext, SharedKey, error) {
	var circlPub mlkem768.PublicKey
	if err := circlPub.Unpack(ek[:]); err != nil {
		return Ciphertext{}, SharedKey{}, err
	}

	ct := make([]byte, CiphertextSize)
	ss := make([]byte, SharedKeySize)
	circlPub.EncapsulateTo(ct, ss, nil)

	var ciphertext Ciphertext
	var sharedKey SharedKey
	copy(ciphertext[:], ct)
	copy(sharedKey[:], ss)
	return ciphertext, sharedKey, nil
}

// Decapsulate recovers the shared secret from a ciphertext using the decapsulation key.
// It validates the ciphertext and rejects an all-zero (zeroized) key before invoking
// the underlying KEM primitive.
func Decapsulate(dk *DecapsulationKey, ct Ciphertext) (SharedKey, error) {
	if err := ValidateCiphertext(ct[:]); err != nil {
		// ValidateCiphertext already includes the "mlkem:" prefix; return directly
		// to avoid duplicating it (e.g. "mlkem: mlkem: ...").
		return SharedKey{}, err
	}

	// Reject an all-zero decapsulation key. A zeroized key is not a valid KEM
	// private key and must never be used for decapsulation.
	var zero DecapsulationKey
	if *dk == zero {
		return SharedKey{}, errors.New("mlkem: zeroized decapsulation key")
	}

	var circlPriv mlkem768.PrivateKey
	if err := circlPriv.Unpack(dk[:]); err != nil {
		return SharedKey{}, errors.New("mlkem: invalid decapsulation key")
	}

	ss := make([]byte, SharedKeySize)
	circlPriv.DecapsulateTo(ss, ct[:])

	var sharedKey SharedKey
	copy(sharedKey[:], ss)
	return sharedKey, nil
}

// Bytes returns the raw bytes of the encapsulation key.
func (ek *EncapsulationKey) Bytes() []byte {
	b := make([]byte, PublicKeySize)
	copy(b, ek[:])
	return b
}

// Bytes returns the raw bytes of the decapsulation key.
func (dk *DecapsulationKey) Bytes() []byte {
	b := make([]byte, PrivateKeySize)
	copy(b, dk[:])
	return b
}

// Zeroize overwrites the decapsulation key bytes with zeros, preventing
// private key material from remaining in memory after use.
// The caller must not use the key after calling Zeroize.
func (dk *DecapsulationKey) Zeroize() {
	for i := range dk {
		dk[i] = 0
	}
}
