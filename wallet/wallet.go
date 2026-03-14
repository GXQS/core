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
	"time"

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
	address   types.Address
	keys      *KeyBundle
	chainID   types.ChainID
	nonce     uint64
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

// GenerateFromSeed creates a deterministic Wallet from a seed of at least 64 bytes.
// The entire seed is incorporated into the KDF so that no byte is silently ignored.
// The same seed always produces the same keys and address.
func GenerateFromSeed(chainID types.ChainID, seed []byte) (*Wallet, error) {
	if len(seed) < 64 {
		return nil, errors.New("wallet: seed must be at least 64 bytes")
	}

	// Hash the entire seed (not a fixed slice) to derive per-algorithm sub-seeds,
	// ensuring extra bytes beyond 64 are not silently discarded.
	mldsaDigest := hash.SHA3256([]byte("mldsa"), seed)
	mlkemDigest := hash.SHA3512([]byte("mlkem"), seed)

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

// MLDSAPublicKey returns a copy of the raw ML-DSA-65 public key bytes.
func (w *Wallet) MLDSAPublicKey() []byte {
	pk := make([]byte, len(w.keys.Signing.Public))
	copy(pk, w.keys.Signing.Public[:])
	return pk
}

// MLKEMEncapsulationKey returns a copy of the raw ML-KEM-768 encapsulation key bytes.
func (w *Wallet) MLKEMEncapsulationKey() []byte {
	pk := make([]byte, len(w.keys.Encryption.Encapsulation))
	copy(pk, w.keys.Encryption.Encapsulation[:])
	return pk
}

// SLHDSAPublicKey returns a copy of the raw SLH-DSA public key bytes.
func (w *Wallet) SLHDSAPublicKey() []byte {
	pk := make([]byte, len(w.keys.Archival.Public))
	copy(pk, w.keys.Archival.Public)
	return pk
}

// Nonce returns the current transaction nonce for the wallet.
func (w *Wallet) Nonce() uint64 { return w.nonce }

// IncrementNonce advances the wallet nonce.
func (w *Wallet) IncrementNonce() { w.nonce++ }

// SignTransaction signs a transaction using ML-DSA and returns the modified transaction.
// It sets tx.From, tx.Nonce, tx.ChainID, and tx.Timestamp before signing so
// the complete, deterministic payload is covered by the signature.
func (w *Wallet) SignTransaction(tx *types.Transaction) error {
	tx.From = w.address
	tx.Nonce = w.nonce
	tx.ChainID = w.chainID
	tx.Timestamp = time.Now().UnixMilli()

	payload := tx.SigningPayload()
	sig, err := mldsa.Sign(&w.keys.Signing.Private, payload)
	if err != nil {
		return fmt.Errorf("wallet: ML-DSA sign failed: %w", err)
	}
	tx.Sig = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: w.MLDSAPublicKey(), // defensive copy via MLDSAPublicKey()
		Signature: sig[:],
	}
	return nil
}

// VerifyTransaction verifies the PQC signature on a transaction and checks
// that the signer public key derives the From address, preventing an attacker
// from setting tx.From to an arbitrary funded address.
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
		if err := mldsa.Verify(&pub, payload, mlSig); err != nil {
			return err
		}
		// Bind sender: the signing key must derive the From address.
		if tx.From != types.DeriveAddress(sig.PublicKey) {
			return errors.New("wallet: signer public key does not derive tx.From address")
		}
		return nil

	case types.SchemeSLHDSA:
		if err := slhdsa.Verify(sig.PublicKey, payload, sig.Signature); err != nil {
			return err
		}
		// Bind sender: the signing key must derive the From address.
		if tx.From != types.DeriveAddress(sig.PublicKey) {
			return errors.New("wallet: signer public key does not derive tx.From address")
		}
		return nil

	default:
		return fmt.Errorf("wallet: unsupported signature scheme %d", sig.Scheme)
	}
}

// SetGuardians configures social recovery with a guardian list and threshold.
// threshold is the minimum total Weight required to authorise key recovery.
// Each guardian must have a positive Weight, a unique Address, and a valid
// ML-DSA public key. A defensive copy of the slice is stored so that later
// external mutations cannot alter the wallet's recovery policy.
func (w *Wallet) SetGuardians(guardians []Guardian, threshold int) error {
	if threshold <= 0 {
		return errors.New("wallet: recovery threshold must be positive")
	}

	seen := make(map[types.Address]struct{}, len(guardians))
	validated := make([]Guardian, 0, len(guardians))
	totalWeight := 0

	for i, g := range guardians {
		if g.Weight <= 0 {
			return fmt.Errorf("wallet: guardian at index %d has non-positive weight %d", i, g.Weight)
		}
		if len(g.MLDSAPublicKey) != mldsa.PublicKeySize {
			return fmt.Errorf("wallet: guardian at index %d has invalid ML-DSA public key length %d (want %d)",
				i, len(g.MLDSAPublicKey), mldsa.PublicKeySize)
		}
		if _, dup := seen[g.Address]; dup {
			return fmt.Errorf("wallet: duplicate guardian address at index %d", i)
		}
		seen[g.Address] = struct{}{}
		totalWeight += g.Weight
		// Defensive copy of the public key bytes.
		pubKeyCopy := make([]byte, len(g.MLDSAPublicKey))
		copy(pubKeyCopy, g.MLDSAPublicKey)
		validated = append(validated, Guardian{
			Address:        g.Address,
			MLDSAPublicKey: pubKeyCopy,
			Weight:         g.Weight,
		})
	}

	if threshold > totalWeight {
		return fmt.Errorf("wallet: threshold %d exceeds total guardian weight %d",
			threshold, totalWeight)
	}
	w.guardians = validated
	w.threshold = threshold
	return nil
}

// RecoveryPayload returns the bytes that guardians sign to approve key recovery.
// The payload is SHA3-256("gxqs-recovery" || chainID || old_addr || new_pub_key),
// providing unambiguous domain separation and chain binding.
func RecoveryPayload(chainID types.ChainID, oldAddr types.Address, newPubKey []byte) []byte {
	const domain = "gxqs-recovery"
	chainIDBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(chainIDBuf, uint64(chainID))
	raw := append([]byte(domain), chainIDBuf...)
	raw = append(raw, oldAddr[:]...)
	raw = append(raw, newPubKey...)
	d := hash.SHA3256(raw)
	return d[:]
}

// VerifyRecovery checks that enough guardian signatures are present to
// authorise a wallet recovery operation.
func (w *Wallet) VerifyRecovery(newPubKey []byte, guardianSigs map[types.Address][]byte) error {
	if len(newPubKey) != mldsa.PublicKeySize {
		return fmt.Errorf("wallet: recovery new public key has wrong length %d (want %d)",
			len(newPubKey), mldsa.PublicKeySize)
	}
	payload := RecoveryPayload(w.chainID, w.address, newPubKey)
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
// targetEncKey is passed by value to avoid aliasing the caller's key material.
// Returns the ciphertext and shared key; the sender should use the shared key
// to derive a symmetric encryption key (e.g., via HKDF-SHA3).
func EncryptMessage(targetEncKey mlkem.EncapsulationKey) (mlkem.Ciphertext, mlkem.SharedKey, error) {
	return mlkem.Encapsulate(&targetEncKey)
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

// MLKEMEncapsulationKeyObj returns a copy of the ML-KEM-768 encapsulation key
// object. A copy is returned (not a pointer) to prevent callers from mutating
// internal wallet key material.
func (w *Wallet) MLKEMEncapsulationKeyObj() mlkem.EncapsulationKey {
	return w.keys.Encryption.Encapsulation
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
