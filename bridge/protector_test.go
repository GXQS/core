package bridge

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
	"github.com/gxqs/core/wallet"
)

// buildCrossChainTx builds a valid CrossChainTx for testing.
// BaseTx is a fully-signed GXQS transaction (BaseTx.Sig covers
// BaseTx.SigningPayload()). The cross-chain payload is separately signed in
// MLDSASignature (ML-DSA-65) and Ed25519Signature (Ed25519).
func buildCrossChainTx(t *testing.T) (*CrossChainTx, ed25519.PrivateKey, *wallet.Wallet) {
	t.Helper()

	const srcChain types.ChainID = 1
	const dstChain types.ChainID = 2

	// Generate Ed25519 key pair.
	ed25519Pub, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	// Generate ML-DSA wallet.
	w, err := wallet.Generate(srcChain, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}

	// Build and sign BaseTx normally (standard GXQS transaction signature).
	baseTx, err := w.BuildAndSign(&wallet.TxInput{
		To:       types.Address{},
		Value:    1_000,
		GasLimit: 21_000,
		GasPrice: 100,
	})
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	cctx := &CrossChainTx{
		BaseTx:           baseTx,
		SourceChainID:    srcChain,
		DestChainID:      dstChain,
		Ed25519PublicKey: ed25519Pub,
		TimelockExpiry:   0, // no timelock for basic tests
	}

	// Sign the cross-chain payload with Ed25519.
	payload := cctx.CrossChainPayload()
	cctx.Ed25519Signature = ed25519.Sign(ed25519Priv, payload)

	// Sign the cross-chain payload with ML-DSA (dedicated cross-chain field).
	mldsaSig, err := w.SignBytes(payload)
	if err != nil {
		t.Fatalf("SignBytes: %v", err)
	}
	cctx.MLDSASignature = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: w.MLDSAPublicKey(),
		Signature: mldsaSig,
	}

	return cctx, ed25519Priv, w
}

func TestProtector_Submit_Valid(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)

	if err := p.Submit(cctx); err != nil {
		t.Fatalf("Submit failed: %v", err)
	}

	status, err := p.Status(cctx.ID())
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if status != StatusPending {
		t.Errorf("expected StatusPending, got %d", status)
	}
}

func TestProtector_Submit_Duplicate(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)

	_ = p.Submit(cctx)
	if err := p.Submit(cctx); err != ErrDuplicateCrossChainTx {
		t.Fatalf("expected ErrDuplicateCrossChainTx, got %v", err)
	}
}

func TestProtector_Submit_BadEd25519Sig(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	cctx.Ed25519Signature[0] ^= 0xFF // corrupt signature

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for invalid Ed25519 signature")
	}
}

func TestProtector_Submit_BadMLDSASig(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	cctx.MLDSASignature.Signature[0] ^= 0xFF // corrupt ML-DSA cross-chain signature

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for invalid ML-DSA signature")
	}
}

func TestProtector_Submit_ZeroSourceChainID(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	cctx.SourceChainID = 0 // invalid

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for zero SourceChainID")
	}
}

func TestProtector_Submit_ChainIDMismatch(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	cctx.SourceChainID = 99 // does not match BaseTx.ChainID (1)

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for ChainID mismatch")
	}
}

func TestProtector_Submit_NegativeTimelock(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	cctx.TimelockExpiry = -1 // must be non-negative

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for negative TimelockExpiry")
	}
}

func TestProtector_Submit_AddressBindingMismatch(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)

	// Replace MLDSASignature public key with a different wallet's key.
	w2, err := wallet.Generate(cctx.SourceChainID, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}
	cctx.MLDSASignature.PublicKey = w2.MLDSAPublicKey()
	// BaseTx.From still points to the original wallet's address, so the
	// address binding check must reject this.

	if err := p.Submit(cctx); err == nil {
		t.Fatal("expected error for address binding mismatch")
	}
}

func TestProtector_Release_WithoutProof(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	_ = p.Submit(cctx)

	if err := p.Release(cctx.ID()); err != ErrFinalityProofRequired {
		t.Fatalf("expected ErrFinalityProofRequired, got %v", err)
	}
}

func TestProtector_FullLifecycle(t *testing.T) {
	p := NewProtector()
	cctx, _, _ := buildCrossChainTx(t)
	_ = p.Submit(cctx)

	// Generate a proposer ML-DSA key pair to sign the finality proof.
	var seed [mldsa.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	kp, err := mldsa.GenerateKey(seed)
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}

	proof := &PQCFinalityProof{
		CrossChainTxID: cctx.ID(),
		BlockHeight:    100,
	}

	// Sign the finality proof payload with ML-DSA.
	proofPayload := FinalityProofPayload(proof)
	sig, err := mldsa.Sign(&kp.Private, proofPayload)
	if err != nil {
		t.Fatalf("mldsa.Sign: %v", err)
	}
	proof.ProposerSignature = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public[:],
		Signature: sig[:],
	}

	// Submit finality proof.
	if err := p.ProveFinalityProof(proof, kp.Public[:]); err != nil {
		t.Fatalf("ProveFinalityProof failed: %v", err)
	}

	// Verify status changed to Finalized.
	status, _ := p.Status(cctx.ID())
	if status != StatusFinalized {
		t.Errorf("expected StatusFinalized, got %d", status)
	}

	// Release should succeed.
	if err := p.Release(cctx.ID()); err != nil {
		t.Fatalf("Release failed: %v", err)
	}

	// Second release should fail.
	if err := p.Release(cctx.ID()); err == nil {
		t.Fatal("expected error on double release")
	}
}

func TestProtector_Timelock(t *testing.T) {
	p := NewProtector()

	const srcChain types.ChainID = 1
	const dstChain types.ChainID = 2

	w, err := wallet.Generate(srcChain, nil)
	if err != nil {
		t.Fatalf("wallet.Generate: %v", err)
	}
	baseTx, err := w.BuildAndSign(&wallet.TxInput{
		To: types.Address{}, Value: 500, GasLimit: 21_000, GasPrice: 50,
	})
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	ed25519Pub, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	cctx := &CrossChainTx{
		BaseTx:           baseTx,
		SourceChainID:    srcChain,
		DestChainID:      dstChain,
		Ed25519PublicKey: ed25519Pub,
		TimelockExpiry:   time.Now().Add(30 * time.Second).UnixMilli(),
	}

	payload := cctx.CrossChainPayload()
	cctx.Ed25519Signature = ed25519.Sign(ed25519Priv, payload)
	mldsaSig, err := w.SignBytes(payload)
	if err != nil {
		t.Fatalf("SignBytes: %v", err)
	}
	cctx.MLDSASignature = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: w.MLDSAPublicKey(),
		Signature: mldsaSig,
	}

	if err := p.Submit(cctx); err != nil {
		t.Fatalf("Submit failed: %v", err)
	}

	// Prove finality.
	var seed [mldsa.SeedSize]byte
	_, _ = rand.Read(seed[:])
	kp, _ := mldsa.GenerateKey(seed)
	proof := &PQCFinalityProof{CrossChainTxID: cctx.ID(), BlockHeight: 10}
	proofPayload := FinalityProofPayload(proof)
	sig, _ := mldsa.Sign(&kp.Private, proofPayload)
	proof.ProposerSignature = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: kp.Public[:],
		Signature: sig[:],
	}
	_ = p.ProveFinalityProof(proof, kp.Public[:])

	// Release should fail because timelock has not expired.
	if err := p.Release(cctx.ID()); err == nil {
		t.Fatal("expected timelock error, got nil")
	}
}

func TestProtector_UnknownTx(t *testing.T) {
	p := NewProtector()
	var id types.Hash32
	if _, err := p.Status(id); err != ErrUnknownCrossChainTx {
		t.Fatalf("expected ErrUnknownCrossChainTx, got %v", err)
	}
}

