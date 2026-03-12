// Package hash provides SHA-3 and SHAKE hashing primitives for GXQS.
// These quantum-resistant hash functions are used throughout the protocol
// for state commitments, Merkle proofs, and address derivation.
package hash

import (
	"encoding/hex"

	"golang.org/x/crypto/sha3"
)

const (
	// Size256 is the output size of SHA3-256 in bytes.
	Size256 = 32
	// Size512 is the output size of SHA3-512 in bytes.
	Size512 = 64
	// SizeSHAKE128 is the default output size of SHAKE128 in bytes.
	SizeSHAKE128 = 32
	// SizeSHAKE256 is the default output size of SHAKE256 in bytes.
	SizeSHAKE256 = 64
)

// Digest32 is a 32-byte hash value.
type Digest32 [Size256]byte

// Digest64 is a 64-byte hash value.
type Digest64 [Size512]byte

// Hex returns the hex-encoded string of the digest.
func (d Digest32) Hex() string { return hex.EncodeToString(d[:]) }

// Hex returns the hex-encoded string of the digest.
func (d Digest64) Hex() string { return hex.EncodeToString(d[:]) }

// SHA3256 computes the SHA3-256 hash of data.
func SHA3256(data ...[]byte) Digest32 {
	h := sha3.New256()
	for _, d := range data {
		h.Write(d)
	}
	var out Digest32
	copy(out[:], h.Sum(nil))
	return out
}

// SHA3512 computes the SHA3-512 hash of data.
func SHA3512(data ...[]byte) Digest64 {
	h := sha3.New512()
	for _, d := range data {
		h.Write(d)
	}
	var out Digest64
	copy(out[:], h.Sum(nil))
	return out
}

// SHAKE128 computes a variable-length SHAKE128 hash of data with the given output length.
func SHAKE128(outLen int, data ...[]byte) []byte {
	h := sha3.NewShake128()
	for _, d := range data {
		h.Write(d)
	}
	out := make([]byte, outLen)
	h.Read(out)
	return out
}

// SHAKE256 computes a variable-length SHAKE256 hash of data with the given output length.
func SHAKE256(outLen int, data ...[]byte) []byte {
	h := sha3.NewShake256()
	for _, d := range data {
		h.Write(d)
	}
	out := make([]byte, outLen)
	h.Read(out)
	return out
}

// MerkleLeaf computes the Merkle leaf hash for the given data using SHA3-256.
func MerkleLeaf(data []byte) Digest32 {
	return SHA3256([]byte{0x00}, data)
}

// MerkleInterior computes the Merkle interior node hash for left and right children.
func MerkleInterior(left, right Digest32) Digest32 {
	return SHA3256([]byte{0x01}, left[:], right[:])
}
