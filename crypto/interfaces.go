// Package crypto exposes post-quantum cryptographic interfaces and adapters
// used throughout the GXQS protocol. Concrete implementations are provided by
// the sub-packages (crypto/mldsa, crypto/mlkem) and wired together through the
// types defined here, enabling QAPi-style decoupling of crypto internals from
// consensus and node code.
package crypto

// PublicKey is a raw byte slice representing a PQC public key.
type PublicKey []byte

// PrivateKey is a raw byte slice representing a PQC private key.
// Callers must treat the contents as secret.
type PrivateKey []byte

// Signature is a raw byte slice representing a PQC signature.
type Signature []byte

// Signer is implemented by any type that can produce a PQC signature over an
// arbitrary message and expose its corresponding public key.
type Signer interface {
	// Sign creates a signature over msg.
	Sign(msg []byte) (Signature, error)
	// PublicKey returns the serialised public key for this signer.
	PublicKey() PublicKey
}

// Verifier is implemented by any type that can verify a PQC signature.
type Verifier interface {
	// Verify returns true when sig is a valid signature over msg by the key pub.
	Verify(pub PublicKey, msg []byte, sig Signature) bool
}

// KEM is implemented by any type that provides a post-quantum key-encapsulation
// mechanism (e.g. ML-KEM-768).
type KEM interface {
	// Encapsulate generates a one-time shared secret and a ciphertext that
	// can be decapsulated by the holder of the corresponding private key.
	Encapsulate(pub PublicKey) (ciphertext []byte, sharedSecret []byte, err error)
	// Decapsulate recovers the shared secret from a ciphertext using priv.
	Decapsulate(priv PrivateKey, ciphertext []byte) (sharedSecret []byte, err error)
}
