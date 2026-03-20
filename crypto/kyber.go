package crypto

import (
	"github.com/gxqs/core/crypto/mlkem"
)

// KyberKEM is a KEM implementation backed by ML-KEM-768
// (cloudflare/circl mlkem768).
type KyberKEM struct{}

// Encapsulate implements KEM. pub must be exactly mlkem.PublicKeySize bytes.
func (KyberKEM) Encapsulate(pub PublicKey) ([]byte, []byte, error) {
	if len(pub) != mlkem.PublicKeySize {
		return nil, nil, &KeySizeError{"KyberKEM encapsulation key", mlkem.PublicKeySize, len(pub)}
	}
	var ek mlkem.EncapsulationKey
	copy(ek[:], pub)
	ct, ss, err := mlkem.Encapsulate(&ek)
	if err != nil {
		return nil, nil, err
	}
	return ct[:], ss[:], nil
}

// Decapsulate implements KEM. priv must be exactly mlkem.PrivateKeySize bytes.
func (KyberKEM) Decapsulate(priv PrivateKey, ciphertext []byte) ([]byte, error) {
	if len(priv) != mlkem.PrivateKeySize {
		return nil, &KeySizeError{"KyberKEM decapsulation key", mlkem.PrivateKeySize, len(priv)}
	}
	if len(ciphertext) != mlkem.CiphertextSize {
		return nil, &KeySizeError{"KyberKEM ciphertext", mlkem.CiphertextSize, len(ciphertext)}
	}
	var dk mlkem.DecapsulationKey
	copy(dk[:], priv)
	var ct mlkem.Ciphertext
	copy(ct[:], ciphertext)
	ss, err := mlkem.Decapsulate(&dk, ct)
	if err != nil {
		return nil, err
	}
	return ss[:], nil
}
