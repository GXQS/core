// Package bridge implements the GXQS "Teleport" cross-chain bridge with
// quantum-safe protection against "Harvest Now, Decrypt Later" (HNDL) attacks.
//
// # Dual-Signature Scheme
//
// Every cross-chain transaction (CrossChainTx) requires two independent
// signatures:
//
//  1. A classical Ed25519 signature – fast and widely supported by existing
//     bridge relayers and on-chain verifiers on the remote chain.
//
//  2. A post-quantum ML-DSA-65 signature – protects against a future quantum
//     adversary that might break Ed25519 retroactively.
//
// Both signatures must be valid for the transaction to be accepted. An attacker
// would need to simultaneously break both Ed25519 and ML-DSA-65, which is
// considered computationally infeasible with current and foreseeable technology.
//
// # Quantum-Safe Timelock
//
// Funds are held in escrow until a PQCFinalityProof is submitted by the GXQS
// state-machine. The proof attests that the initiating transaction is
// irreversibly committed at a sufficient depth on the GXQS chain. Until the
// proof is verified, the bridge rejects all release requests, preventing
// "fast withdrawal" attacks where an adversary attempts to claim funds before
// the source transaction reaches finality.
package bridge

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// ErrInvalidEd25519Sig is returned when the Ed25519 signature on a
// CrossChainTx is missing, malformed, or does not verify.
var ErrInvalidEd25519Sig = errors.New("bridge: invalid Ed25519 signature")

// ErrInvalidMLDSASig is returned when the ML-DSA-65 signature on a
// CrossChainTx does not verify.
var ErrInvalidMLDSASig = errors.New("bridge: invalid ML-DSA-65 signature")

// ErrFinalityProofRequired is returned when a release is attempted before a
// valid PQCFinalityProof has been registered for the transaction.
var ErrFinalityProofRequired = errors.New("bridge: PQC finality proof required before release")

// ErrDuplicateTx is returned when a CrossChainTx ID is already known to the protector.
var ErrDuplicateCrossChainTx = errors.New("bridge: duplicate cross-chain transaction")

// ErrUnknownTx is returned when the referenced CrossChainTx ID is not known.
var ErrUnknownCrossChainTx = errors.New("bridge: unknown cross-chain transaction")

// CrossChainTxStatus represents the lifecycle state of a CrossChainTx.
type CrossChainTxStatus uint8

const (
	// StatusPending means the transaction has been received but finality has
	// not yet been proven.
	StatusPending CrossChainTxStatus = iota
	// StatusFinalized means a PQCFinalityProof has been verified and funds can
	// now be released.
	StatusFinalized
	// StatusReleased means funds have been released to the recipient.
	StatusReleased
)

// CrossChainTx is a cross-chain transfer protected by a dual-signature scheme.
//
// It embeds the standard GXQS Transaction for on-chain accounting and adds the
// fields required for bridge operation.
type CrossChainTx struct {
	// BaseTx is the underlying GXQS transaction carrying the transfer value,
	// fee, and ML-DSA-65 (PQC) signature via BaseTx.Sig.
	BaseTx *types.Transaction

	// SourceChainID identifies the originating chain.
	SourceChainID types.ChainID
	// DestChainID identifies the destination chain.
	DestChainID types.ChainID

	// Ed25519PublicKey is the sender's 32-byte Ed25519 public key.
	Ed25519PublicKey []byte
	// Ed25519Signature is the Ed25519 signature over CrossChainPayload.
	Ed25519Signature []byte

	// TimelockExpiry is the Unix millisecond timestamp before which
	// released funds will not be honoured. Zero disables the timelock
	// (for testing only; production deployments should always set a value).
	TimelockExpiry int64
}

// CrossChainPayload returns the canonical byte payload that both signatures
// cover. Using a shared payload ensures that neither signature can be extracted
// and replayed on its own.
//
// Layout:
//
//	"gxqs-bridge" (11 bytes domain prefix)
//	|| SourceChainID (8 bytes)
//	|| DestChainID (8 bytes)
//	|| BaseTxID (32 bytes)
//	|| TimelockExpiry (8 bytes)
func (tx *CrossChainTx) CrossChainPayload() []byte {
	const domain = "gxqs-bridge"
	id := tx.BaseTx.ID()
	buf := make([]byte, len(domain)+8+8+32+8)
	off := 0
	copy(buf[off:], domain)
	off += len(domain)
	binary.BigEndian.PutUint64(buf[off:], uint64(tx.SourceChainID))
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(tx.DestChainID))
	off += 8
	copy(buf[off:], id[:])
	off += 32
	binary.BigEndian.PutUint64(buf[off:], uint64(tx.TimelockExpiry))
	return buf
}

// ID returns the unique identifier for this cross-chain transaction, derived
// as SHA3-256 of the canonical payload.
func (tx *CrossChainTx) ID() types.Hash32 {
	return hash.SHA3256(tx.CrossChainPayload())
}

// PQCFinalityProof is submitted by the GXQS state-machine to attest that a
// cross-chain transaction's source transaction has reached irreversible
// finality on the GXQS chain.
type PQCFinalityProof struct {
	// CrossChainTxID is the ID of the CrossChainTx this proof finalises.
	CrossChainTxID types.Hash32
	// BlockHeight is the GXQS block height at which finality was achieved.
	BlockHeight types.BlockHeight
	// StateRoot is the GXQS state root at BlockHeight.
	StateRoot types.Hash32
	// ProposerSignature is the proposer's ML-DSA-65 signature over the proof
	// payload, providing a quantum-safe attestation.
	ProposerSignature types.PQCSignature
}

// FinalityProofPayload returns the bytes the proposer signs for a finality proof.
//
// Layout:
//
//	"gxqs-finality" (13 bytes domain prefix)
//	|| CrossChainTxID (32 bytes)
//	|| BlockHeight (8 bytes)
//	|| StateRoot (32 bytes)
func FinalityProofPayload(proof *PQCFinalityProof) []byte {
	const domain = "gxqs-finality"
	buf := make([]byte, len(domain)+32+8+32)
	off := 0
	copy(buf[off:], domain)
	off += len(domain)
	copy(buf[off:], proof.CrossChainTxID[:])
	off += 32
	binary.BigEndian.PutUint64(buf[off:], uint64(proof.BlockHeight))
	off += 8
	copy(buf[off:], proof.StateRoot[:])
	return buf
}

// escrowRecord tracks the state of a single CrossChainTx inside the Protector.
type escrowRecord struct {
	tx       *CrossChainTx
	status   CrossChainTxStatus
	proofAt  time.Time // wall time when finality was proven
}

// Protector is the GXQS bridge protector. It manages the lifecycle of
// CrossChainTxs: verification, escrow, finality proofing, and release.
//
// All methods are safe for concurrent use.
type Protector struct {
	mu sync.Mutex

	// escrow maps CrossChainTxID → escrowRecord.
	escrow map[types.Hash32]*escrowRecord
}

// NewProtector creates an empty Protector ready to accept cross-chain transactions.
func NewProtector() *Protector {
	return &Protector{
		escrow: make(map[types.Hash32]*escrowRecord),
	}
}

// Submit validates and admits a CrossChainTx into escrow. It performs:
//  1. Ed25519 signature verification over CrossChainPayload.
//  2. ML-DSA-65 signature verification via the BaseTx's embedded PQCSignature.
//
// On success the transaction is placed in StatusPending; funds remain locked
// until a matching PQCFinalityProof is submitted.
func (p *Protector) Submit(tx *CrossChainTx) error {
	if tx == nil || tx.BaseTx == nil {
		return errors.New("bridge: nil CrossChainTx or BaseTx")
	}

	payload := tx.CrossChainPayload()

	// 1. Verify Ed25519 classical signature.
	if err := verifyEd25519(tx.Ed25519PublicKey, payload, tx.Ed25519Signature); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEd25519Sig, err)
	}

	// 2. Verify ML-DSA-65 PQC signature embedded in BaseTx.
	if err := verifyMLDSACrossChain(tx.BaseTx, payload); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidMLDSASig, err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	id := tx.ID()
	if _, dup := p.escrow[id]; dup {
		return ErrDuplicateCrossChainTx
	}

	p.escrow[id] = &escrowRecord{tx: tx, status: StatusPending}
	return nil
}

// ProveFinalityProof registers a PQCFinalityProof for a pending CrossChainTx.
// The proof's ML-DSA signature is verified against the provided proposer public
// key bytes. On success the transaction advances to StatusFinalized.
func (p *Protector) ProveFinalityProof(proof *PQCFinalityProof, proposerPubKey []byte) error {
	if proof == nil {
		return errors.New("bridge: nil PQCFinalityProof")
	}

	// Verify the ML-DSA signature on the finality proof payload.
	proofPayload := FinalityProofPayload(proof)
	if err := verifyMLDSASignature(proof.ProposerSignature, proofPayload, proposerPubKey); err != nil {
		return fmt.Errorf("bridge: finality proof signature invalid: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	rec, ok := p.escrow[proof.CrossChainTxID]
	if !ok {
		return ErrUnknownCrossChainTx
	}
	if rec.status != StatusPending {
		return fmt.Errorf("bridge: transaction already in status %d", rec.status)
	}

	rec.status = StatusFinalized
	rec.proofAt = time.Now()
	return nil
}

// Release marks a finalized CrossChainTx as released. It enforces the
// quantum-safe timelock: the timelock expiry stored in the transaction must
// have passed before funds can be released.
func (p *Protector) Release(txID types.Hash32) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	rec, ok := p.escrow[txID]
	if !ok {
		return ErrUnknownCrossChainTx
	}
	if rec.status == StatusPending {
		return ErrFinalityProofRequired
	}
	if rec.status == StatusReleased {
		return fmt.Errorf("bridge: transaction already released")
	}

	// Enforce timelock.
	expiry := rec.tx.TimelockExpiry
	if expiry > 0 && time.Now().UnixMilli() < expiry {
		return fmt.Errorf("bridge: timelock not expired (expires at %d ms)", expiry)
	}

	rec.status = StatusReleased
	return nil
}

// Status returns the current CrossChainTxStatus for the given tx ID.
// Returns an error if the ID is unknown.
func (p *Protector) Status(txID types.Hash32) (CrossChainTxStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.escrow[txID]
	if !ok {
		return 0, ErrUnknownCrossChainTx
	}
	return rec.status, nil
}

// verifyEd25519 verifies an Ed25519 signature.
func verifyEd25519(pubKey, message, sig []byte) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("bridge: Ed25519 public key must be %d bytes, got %d",
			ed25519.PublicKeySize, len(pubKey))
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("bridge: Ed25519 signature must be %d bytes, got %d",
			ed25519.SignatureSize, len(sig))
	}
	if !ed25519.Verify(ed25519.PublicKey(pubKey), message, sig) {
		return errors.New("bridge: Ed25519 signature verification failed")
	}
	return nil
}

// verifyMLDSACrossChain verifies the ML-DSA-65 signature embedded in tx.Sig
// over the provided payload (not the transaction signing payload, since the
// cross-chain payload is distinct). The BaseTx.Sig is repurposed here: the
// public key and signature bytes are used directly while the payload is the
// cross-chain payload rather than the standard transaction payload.
func verifyMLDSACrossChain(tx *types.Transaction, payload []byte) error {
	sig := tx.Sig
	if sig.Scheme != types.SchemeMLDSA {
		return fmt.Errorf("bridge: expected ML-DSA scheme, got %d", sig.Scheme)
	}
	return verifyMLDSASignature(sig, payload, sig.PublicKey)
}

// verifyMLDSASignature verifies an ML-DSA-65 PQCSignature over payload using
// the provided registered public key bytes.
func verifyMLDSASignature(sig types.PQCSignature, payload, registeredPubKey []byte) error {
	if sig.Scheme != types.SchemeMLDSA {
		return fmt.Errorf("bridge: expected ML-DSA scheme, got %d", sig.Scheme)
	}
	if len(sig.PublicKey) != mldsa.PublicKeySize {
		return fmt.Errorf("bridge: ML-DSA public key wrong length: %d", len(sig.PublicKey))
	}
	if len(sig.Signature) != mldsa.SignatureSize {
		return fmt.Errorf("bridge: ML-DSA signature wrong length: %d", len(sig.Signature))
	}
	if len(registeredPubKey) != mldsa.PublicKeySize {
		return fmt.Errorf("bridge: registered ML-DSA key wrong length: %d", len(registeredPubKey))
	}

	var pub mldsa.PublicKey
	copy(pub[:], sig.PublicKey)

	var regPub mldsa.PublicKey
	copy(regPub[:], registeredPubKey)
	if pub != regPub {
		return errors.New("bridge: ML-DSA public key mismatch")
	}

	var mlSig mldsa.Signature
	copy(mlSig[:], sig.Signature)

	return mldsa.Verify(&pub, payload, mlSig)
}
