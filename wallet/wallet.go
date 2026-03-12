// Package wallet implements the GXQS Smart Wallet SDK.
//
// GXQS wallets use multi-PQC key bundles containing:
//   - An ML-DSA-65 key for everyday transaction signing
//   - An ML-KEM-768 key for encrypted communication
//   - An SLH-DSA key for long-term archival / high-value operations
//
// Addresses are derived from the ML-DSA public key using SHA3-256.
// The wallet supports account abstraction, social recovery (M-of-N
// guardian quorum), and deterministic key derivation from a seed phrase.
package wallet

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/crypto/mlkem"
	"github.com/gxqs/core/crypto/slhdsa"
	"github.com/gxqs/core/types"
)

// KeyBundle holds the three PQC key pairs that make up a GXQS wallet.
type KeyBundle struct {
	// Signing holds the ML-DSA-65 key pair used for transaction signing.
	Signing mldsa.KeyPair
	// Encryption holds the ML-KEM-768 key pair for secure messaging.
	Encryption mlkem.KeyPair
	// Archival holds the SLH-DSA key pair for long-term archival signatures.
	Archival slhdsa.KeyPair
}

// Wallet is a GXQS smart wallet.
type Wallet struct {
	address  types.Address
	keys     *KeyBundle
	chainID  types.ChainID
	nonce    uint64
	guardians []Guardian
	threshold int
}

// Guardian represents a social-recovery guardian (M-of-N recovery).
type Guardian struct {
	// Address is the guardian's GXQS address.
	Address types.Address
	// MLDSAPublicKey is the guardian's ML-DSA public key.
	MLDSAPublicKey []byte
	// Weight is the guardian's recovery vote weight.
	Weight int
}

// Generate creates a new Wallet with freshly generated PQC key pairs.
// Pass nil to use crypto/rand.
func Generate(chainID types.ChainID, random io.Reader) (*Wallet, error) {
	if random == nil {
		random = rand.Reader
	}

	// Sample 32-byte seed for ML-DSA.
	var mldsaSeed [mldsa.SeedSize]byte
	if _, err := io.ReadFull(random, mldsaSeed[:]); err != nil {
		return nil, fmt.Errorf("wallet: failed to generate ML-DSA seed: %w", err)
	}

	// Sample 64-byte seed for ML-KEM.
	var mlkemSeed [mlkem.SeedSize]byte
	if _, err := io.ReadFull(random, mlkemSeed[:]); err != nil {
		return nil, fmt.Errorf("wallet: failed to generate ML-KEM seed: %w", err)
	}

	sigKP, err := mldsa.GenerateKey(mldsaSeed)
	if err != nil {
		return nil, fmt.Errorf("wallet: ML-DSA key generation failed: %w", err)
	}

	encKP, err := mlkem.GenerateKey(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("wallet: ML-KEM key generation failed: %w", err)
	}

	archKP, err := slhdsa.GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("wallet: SLH-DSA key generation failed: %w", err)
	}

	addr := types.DeriveAddress(sigKP.Public[:])

	return &Wallet{
		address: addr,
		keys: &KeyBundle{
			Signing:    *sigKP,
			Encryption: *encKP,
			Archival:   *archKP,
		},
		chainID: chainID,
	}, nil
}

// GenerateFromSeed creates a deterministic Wallet from a 64-byte seed.
// The same seed always produces the same keys and address.
func GenerateFromSeed(chainID types.ChainID, seed []byte) (*Wallet, error) {
	if len(seed) < 64 {
		return nil, errors.New("wallet: seed must be at least 64 bytes")
	}

	// Derive sub-seeds deterministically.
	mldsaDigest := hash.SHA3256([]byte("mldsa"), seed[:32])
	mlkemDigest := hash.SHA3512([]byte("mlkem"), seed[32:64])

	var mldsaSeed [mldsa.SeedSize]byte
	copy(mldsaSeed[:], mldsaDigest[:])

	var mlkemSeed [mlkem.SeedSize]byte
	copy(mlkemSeed[:], mlkemDigest[:])

	sigKP, err := mldsa.GenerateKey(mldsaSeed)
	if err != nil {
		return nil, err
	}

	encKP, err := mlkem.GenerateKey(mlkemSeed)
	if err != nil {
		return nil, err
	}

	// SLH-DSA is not deterministically derived from seed in this implementation;
	// use a deterministic SHAKE-256 stream as a random source.
	shakeRand := newShakeReader(seed, "slhdsa")
	archKP, err := slhdsa.GenerateKey(shakeRand)
	if err != nil {
		return nil, err
	}

	addr := types.DeriveAddress(sigKP.Public[:])
	return &Wallet{
		address: addr,
		keys: &KeyBundle{
			Signing:    *sigKP,
			Encryption: *encKP,
			Archival:   *archKP,
		},
		chainID: chainID,
	}, nil
}

// Address returns the wallet's GXQS address.
func (w *Wallet) Address() types.Address { return w.address }

// MLDSAPublicKey returns the raw ML-DSA-65 public key bytes.
func (w *Wallet) MLDSAPublicKey() []byte { return w.keys.Signing.Public[:] }

// MLKEMEncapsulationKey returns the raw ML-KEM-768 encapsulation key bytes.
func (w *Wallet) MLKEMEncapsulationKey() []byte { return w.keys.Encryption.Encapsulation[:] }

// SLHDSAPublicKey returns the raw SLH-DSA public key bytes.
func (w *Wallet) SLHDSAPublicKey() []byte { return w.keys.Archival.Public }

// Nonce returns the current transaction nonce for the wallet.
func (w *Wallet) Nonce() uint64 { return w.nonce }

// IncrementNonce advances the wallet nonce.
func (w *Wallet) IncrementNonce() { w.nonce++ }

// SignTransaction signs a transaction using ML-DSA and returns the modified transaction.
func (w *Wallet) SignTransaction(tx *types.Transaction) error {
	tx.From = w.address
	tx.Nonce = w.nonce
	tx.ChainID = w.chainID

	payload := tx.SigningPayload()
	sig, err := mldsa.Sign(&w.keys.Signing.Private, payload)
	if err != nil {
		return fmt.Errorf("wallet: ML-DSA sign failed: %w", err)
	}
	tx.Sig = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: w.keys.Signing.Public[:],
		Signature: sig[:],
	}
	return nil
}

// VerifyTransaction verifies the PQC signature on a transaction.
func VerifyTransaction(tx *types.Transaction) error {
	sig := tx.Sig
	payload := tx.SigningPayload()

	switch sig.Scheme {
	case types.SchemeMLDSA:
		var pub mldsa.PublicKey
		if len(sig.PublicKey) != mldsa.PublicKeySize {
			return errors.New("wallet: invalid ML-DSA public key length")
		}
		copy(pub[:], sig.PublicKey)

		var mlSig mldsa.Signature
		if len(sig.Signature) != mldsa.SignatureSize {
			return errors.New("wallet: invalid ML-DSA signature length")
		}
		copy(mlSig[:], sig.Signature)
		return mldsa.Verify(&pub, payload, mlSig)

	case types.SchemeSLHDSA:
		return slhdsa.Verify(sig.PublicKey, payload, sig.Signature)

	default:
		return fmt.Errorf("wallet: unsupported signature scheme %d", sig.Scheme)
	}
}

// SetGuardians configures social recovery with a guardian list and threshold.
// threshold is the minimum total Weight required to authorise key recovery.
func (w *Wallet) SetGuardians(guardians []Guardian, threshold int) error {
	if threshold <= 0 {
		return errors.New("wallet: recovery threshold must be positive")
	}
	totalWeight := 0
	for _, g := range guardians {
		totalWeight += g.Weight
	}
	if threshold > totalWeight {
		return fmt.Errorf("wallet: threshold %d exceeds total guardian weight %d",
			threshold, totalWeight)
	}
	w.guardians = guardians
	w.threshold = threshold
	return nil
}

// RecoveryPayload returns the bytes that guardians sign to approve key recovery.
// newPubKey is the ML-DSA public key of the replacement wallet.
func RecoveryPayload(oldAddr types.Address, newPubKey []byte) []byte {
	buf := make([]byte, types.AddressSize+len(newPubKey)+8)
	copy(buf, oldAddr[:])
	copy(buf[types.AddressSize:], newPubKey)
	binary.BigEndian.PutUint64(buf[types.AddressSize+len(newPubKey):], 0xDEADBEEFCAFEBABE)
	return buf
}

// VerifyRecovery checks that enough guardian signatures are present to
// authorise a wallet recovery operation.
func (w *Wallet) VerifyRecovery(newPubKey []byte, guardianSigs map[types.Address][]byte) error {
	payload := RecoveryPayload(w.address, newPubKey)
	var collectedWeight int

	for addr, sig := range guardianSigs {
		var found *Guardian
		for i := range w.guardians {
			if w.guardians[i].Address == addr {
				found = &w.guardians[i]
				break
			}
		}
		if found == nil {
			continue
		}

		var pub mldsa.PublicKey
		if len(found.MLDSAPublicKey) != mldsa.PublicKeySize {
			continue
		}
		copy(pub[:], found.MLDSAPublicKey)
		var mlSig mldsa.Signature
		if len(sig) != mldsa.SignatureSize {
			continue
		}
		copy(mlSig[:], sig)
		if err := mldsa.Verify(&pub, payload, mlSig); err == nil {
			collectedWeight += found.Weight
		}
	}

	if collectedWeight < w.threshold {
		return fmt.Errorf("wallet: recovery threshold not met (%d/%d)",
			collectedWeight, w.threshold)
	}
	return nil
}

// EncryptMessage encapsulates a shared secret for the target wallet using ML-KEM-768.
// Returns the ciphertext and shared key; the sender should use the shared key
// to derive a symmetric encryption key (e.g., via HKDF-SHA3).
func EncryptMessage(targetEncKey *mlkem.EncapsulationKey) (mlkem.Ciphertext, mlkem.SharedKey, error) {
	return mlkem.Encapsulate(targetEncKey)
}

// DecryptMessage decapsulates a ciphertext using the wallet's ML-KEM-768 key.
func (w *Wallet) DecryptMessage(ct mlkem.Ciphertext) (mlkem.SharedKey, error) {
	return mlkem.Decapsulate(&w.keys.Encryption.Decapsulation, ct)
}

// TxInput is a convenience type for building transactions with a wallet.
type TxInput struct {
	To       types.Address
	Value    uint64
	GasLimit uint64
	GasPrice uint64
	Data     []byte
}

// AddressKey is an alias for types.Address used as a map key in recovery operations.
type AddressKey = types.Address

// BuildAndSign builds a Transaction from TxInput, signs it with ML-DSA, and
// advances the wallet nonce.
func (w *Wallet) BuildAndSign(inp *TxInput) (*types.Transaction, error) {
	tx := &types.Transaction{
		To:       inp.To,
		Value:    inp.Value,
		GasLimit: inp.GasLimit,
		GasPrice: inp.GasPrice,
		Data:     inp.Data,
	}
	if err := w.SignTransaction(tx); err != nil {
		return nil, err
	}
	w.nonce++
	return tx, nil
}

// SignBytes signs an arbitrary byte slice with ML-DSA and returns the signature bytes.
func (w *Wallet) SignBytes(data []byte) ([]byte, error) {
	sig, err := mldsa.Sign(&w.keys.Signing.Private, data)
	if err != nil {
		return nil, err
	}
	return sig[:], nil
}

// MLKEMEncapsulationKeyObj returns the ML-KEM-768 encapsulation key object.
func (w *Wallet) MLKEMEncapsulationKeyObj() *mlkem.EncapsulationKey {
	return &w.keys.Encryption.Encapsulation
}
type shakeReader struct {
	buf    []byte
	offset int
}

func newShakeReader(seed []byte, domain string) io.Reader {
	out := hash.SHAKE256(512, []byte(domain), seed)
	return &shakeReader{buf: out}
}

func (s *shakeReader) Read(p []byte) (int, error) {
	n := copy(p, s.buf[s.offset:])
	s.offset += n
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
