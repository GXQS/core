package crypto

import (
	"github.com/gxqs/core/crypto/mldsa"
)

// DilithiumSigner is a Signer/Verifier implementation backed by ML-DSA-65
// (cloudflare/circl mldsa65). It satisfies both the Signer and Verifier
// interfaces so a single instance can be used for sign-and-verify workflows.
type DilithiumSigner struct {
	priv mldsa.PrivateKey
	pub  mldsa.PublicKey
}

// NewDilithiumSigner constructs a DilithiumSigner from an existing ML-DSA-65
// key pair. Both priv and pub must be exactly mldsa.PrivateKeySize /
// mldsa.PublicKeySize bytes respectively.
func NewDilithiumSigner(priv []byte, pub []byte) (*DilithiumSigner, error) {
	if len(priv) != mldsa.PrivateKeySize {
		return nil, &KeySizeError{"DilithiumSigner private key", mldsa.PrivateKeySize, len(priv)}
	}
	if len(pub) != mldsa.PublicKeySize {
		return nil, &KeySizeError{"DilithiumSigner public key", mldsa.PublicKeySize, len(pub)}
	}
	ds := &DilithiumSigner{}
	copy(ds.priv[:], priv)
	copy(ds.pub[:], pub)
	return ds, nil
}

// Sign implements Signer. The message is signed with the ML-DSA-65 private key.
func (d *DilithiumSigner) Sign(msg []byte) (Signature, error) {
	sig, err := mldsa.Sign(&d.priv, msg)
	if err != nil {
		return nil, err
	}
	return sig[:], nil
}

// PublicKey implements Signer. Returns a copy of the serialised ML-DSA-65 public key.
func (d *DilithiumSigner) PublicKey() PublicKey {
	pk := make([]byte, mldsa.PublicKeySize)
	copy(pk, d.pub[:])
	return pk
}

// Verify implements Verifier using ML-DSA-65.
func (d *DilithiumSigner) Verify(pub PublicKey, msg []byte, sig Signature) bool {
	if len(pub) != mldsa.PublicKeySize || len(sig) != mldsa.SignatureSize {
		return false
	}
	var pk mldsa.PublicKey
	copy(pk[:], pub)
	var s mldsa.Signature
	copy(s[:], sig)
	return mldsa.Verify(&pk, msg, s) == nil
}

// DilithiumVerifier is a standalone Verifier backed by ML-DSA-65. Use this
// when only verification (no signing) is needed, e.g. in validators that
// should not hold a private key.
type DilithiumVerifier struct{}

// Verify implements Verifier using ML-DSA-65.
func (DilithiumVerifier) Verify(pub PublicKey, msg []byte, sig Signature) bool {
	if len(pub) != mldsa.PublicKeySize || len(sig) != mldsa.SignatureSize {
		return false
	}
	var pk mldsa.PublicKey
	copy(pk[:], pub)
	var s mldsa.Signature
	copy(s[:], sig)
	return mldsa.Verify(&pk, msg, s) == nil
}

// KeySizeError is returned when a key has an unexpected byte length.
type KeySizeError struct {
	Name     string
	Expected int
	Got      int
}

func (e *KeySizeError) Error() string {
	return "crypto: " + e.Name + " has wrong size: expected " +
		itoa(e.Expected) + ", got " + itoa(e.Got)
}

// itoa converts an integer to its decimal string representation without
// importing fmt. It handles zero, positive, and negative values.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	buf := [20]byte{}
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte(n%10) + '0'
		n /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
