// Package slhdsa implements SLH-DSA (Stateless Hash-Based Digital Signature
// Algorithm) as specified in NIST FIPS 205. SLH-DSA (formerly SPHINCS+) is
// used in GXQS as a stateless fallback signature scheme for long-term archival
// security and high-value transactions.
//
// SLH-DSA-SHAKE-192s is used as the default parameter set (category 3,
// SHAKE-based), providing a strong security margin with a compact signature
// size optimised for long-term archival use.
package slhdsa

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// paramID selects SLH-DSA-SHAKE-192s: category-3 SHAKE-based, small variant.
const paramID = slhdsa.SHAKE_192s

// KeyPair holds an SLH-DSA key pair using the native circl types so that the
// parameter ID is always available without additional serialization overhead.
type KeyPair struct {
	// Public is the serialised public key bytes (prefixed with paramID byte).
	Public []byte
	// Private is the serialised private key bytes (prefixed with paramID byte).
	Private []byte

	// native keys retained for signing without re-parsing the param ID.
	pubKey  slhdsa.PublicKey
	privKey slhdsa.PrivateKey
}

// GenerateKey generates a new SLH-DSA key pair using the provided random reader.
// Pass nil to use crypto/rand.
func GenerateKey(random io.Reader) (*KeyPair, error) {
	if random == nil {
		random = rand.Reader
	}
	pub, priv, err := slhdsa.GenerateKey(random, paramID)
	if err != nil {
		return nil, err
	}

	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	privBytes, err := priv.MarshalBinary()
	if err != nil {
		return nil, err
	}

	// Prefix with the paramID so deserialisation can recover it.
	kp := &KeyPair{
		Public:  append([]byte{byte(paramID)}, pubBytes...),
		Private: append([]byte{byte(paramID)}, privBytes...),
		pubKey:  pub,
		privKey: priv,
	}
	return kp, nil
}

// Sign creates a randomized SLH-DSA signature over msg using the KeyPair's private key.
func (kp *KeyPair) Sign(msg []byte) ([]byte, error) {
	sig, err := slhdsa.SignRandomized(&kp.privKey, rand.Reader, slhdsa.NewMessage(msg), nil)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// Sign creates a randomized SLH-DSA signature over msg using serialised private key bytes
// that were previously produced by KeyPair.Private.
func Sign(privBytes, msg []byte) ([]byte, error) {
	priv, err := unmarshalPrivKey(privBytes)
	if err != nil {
		return nil, err
	}
	sig, err := slhdsa.SignRandomized(priv, rand.Reader, slhdsa.NewMessage(msg), nil)
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify verifies an SLH-DSA signature over msg using serialised public key bytes
// that were previously produced by KeyPair.Public.
// Returns nil if the signature is valid, otherwise returns an error.
func Verify(pubBytes, msg, sig []byte) error {
	pub, err := unmarshalPubKey(pubBytes)
	if err != nil {
		return err
	}
	if !slhdsa.Verify(pub, slhdsa.NewMessage(msg), sig, nil) {
		return errors.New("slhdsa: signature verification failed")
	}
	return nil
}

// unmarshalPrivKey recovers an SLH-DSA private key from prefixed bytes.
func unmarshalPrivKey(b []byte) (*slhdsa.PrivateKey, error) {
	if len(b) < 1 {
		return nil, errors.New("slhdsa: empty private key bytes")
	}
	id := slhdsa.ID(b[0])
	priv := slhdsa.PrivateKey{ID: id}
	if err := priv.UnmarshalBinary(b[1:]); err != nil {
		return nil, err
	}
	return &priv, nil
}

// unmarshalPubKey recovers an SLH-DSA public key from prefixed bytes.
func unmarshalPubKey(b []byte) (*slhdsa.PublicKey, error) {
	if len(b) < 1 {
		return nil, errors.New("slhdsa: empty public key bytes")
	}
	id := slhdsa.ID(b[0])
	pub := slhdsa.PublicKey{ID: id}
	if err := pub.UnmarshalBinary(b[1:]); err != nil {
		return nil, err
	}
	return &pub, nil
}
