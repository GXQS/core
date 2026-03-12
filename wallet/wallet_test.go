package wallet_test

import (
	"testing"

	"github.com/gxqs/core/wallet"
)

func TestGenerateWallet(t *testing.T) {
	w, err := wallet.Generate(1, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if w.Address().IsZero() {
		t.Fatal("generated wallet has zero address")
	}
}

func TestGenerateFromSeed(t *testing.T) {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}

	w1, err := wallet.GenerateFromSeed(1, seed)
	if err != nil {
		t.Fatalf("GenerateFromSeed: %v", err)
	}
	w2, err := wallet.GenerateFromSeed(1, seed)
	if err != nil {
		t.Fatalf("GenerateFromSeed second call: %v", err)
	}

	if w1.Address() != w2.Address() {
		t.Fatal("GenerateFromSeed not deterministic: addresses differ")
	}
}

func TestSignAndVerifyTransaction(t *testing.T) {
	w, err := wallet.Generate(1, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	tx := &wallet.TxInput{
		To:       w.Address(),
		Value:    100,
		GasLimit: 21000,
		GasPrice: 1,
		Data:     nil,
	}
	signedTx, err := w.BuildAndSign(tx)
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	if err := wallet.VerifyTransaction(signedTx); err != nil {
		t.Fatalf("VerifyTransaction: %v", err)
	}
}

func TestVerifyTamperedTransaction(t *testing.T) {
	w, err := wallet.Generate(1, nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}

	tx := &wallet.TxInput{
		To:       w.Address(),
		Value:    100,
		GasLimit: 21000,
		GasPrice: 1,
	}
	signedTx, err := w.BuildAndSign(tx)
	if err != nil {
		t.Fatalf("BuildAndSign: %v", err)
	}

	// Tamper with the value.
	signedTx.Value = 9999999
	if err := wallet.VerifyTransaction(signedTx); err == nil {
		t.Fatal("expected verification failure on tampered transaction")
	}
}

func TestSocialRecovery(t *testing.T) {
	// Create victim wallet.
	victim, err := wallet.Generate(1, nil)
	if err != nil {
		t.Fatalf("Generate victim: %v", err)
	}

	// Create guardian wallets.
	g1, _ := wallet.Generate(1, nil)
	g2, _ := wallet.Generate(1, nil)
	g3, _ := wallet.Generate(1, nil)

	guardians := []wallet.Guardian{
		{Address: g1.Address(), MLDSAPublicKey: g1.MLDSAPublicKey(), Weight: 1},
		{Address: g2.Address(), MLDSAPublicKey: g2.MLDSAPublicKey(), Weight: 1},
		{Address: g3.Address(), MLDSAPublicKey: g3.MLDSAPublicKey(), Weight: 1},
	}
	if err := victim.SetGuardians(guardians, 2); err != nil {
		t.Fatalf("SetGuardians: %v", err)
	}

	// Create a replacement wallet.
	replacement, _ := wallet.Generate(1, nil)
	newPubKey := replacement.MLDSAPublicKey()

	// Have two guardians sign the recovery payload.
	payload := wallet.RecoveryPayload(victim.Address(), newPubKey)
	sig1, err := g1.SignBytes(payload)
	if err != nil {
		t.Fatalf("g1 sign: %v", err)
	}
	sig2, err := g2.SignBytes(payload)
	if err != nil {
		t.Fatalf("g2 sign: %v", err)
	}

	guardianSigs := map[wallet.AddressKey][]byte{
		wallet.AddressKey(g1.Address()): sig1,
		wallet.AddressKey(g2.Address()): sig2,
	}

	if err := victim.VerifyRecovery(newPubKey, guardianSigs); err != nil {
		t.Fatalf("VerifyRecovery with 2/3 guardians: %v", err)
	}

	// Only one guardian — should fail.
	oneSig := map[wallet.AddressKey][]byte{
		wallet.AddressKey(g1.Address()): sig1,
	}
	if err := victim.VerifyRecovery(newPubKey, oneSig); err == nil {
		t.Fatal("expected recovery failure with only 1/3 guardians")
	}
}

func TestMLKEMEncapsulateDecapsulate(t *testing.T) {
	alice, _ := wallet.Generate(1, nil)
	bob, _ := wallet.Generate(1, nil)

	encKey := bob.MLKEMEncapsulationKeyObj()
	ct, ss1, err := wallet.EncryptMessage(encKey)
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}

	ss2, err := bob.DecryptMessage(ct)
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}

	_ = alice
	if ss1 != ss2 {
		t.Fatal("shared secrets do not match")
	}
}
