package state_test

import (
	"testing"

	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

func TestWorldStateBasicOps(t *testing.T) {
	ws := state.NewWorldState()

	addr := types.Address{0x01}
	// Initially zero.
	acc := ws.Get(addr)
	if acc.Balance != 0 {
		t.Fatalf("expected zero balance, got %d", acc.Balance)
	}

	ws.Set(addr, state.AccountState{Balance: 1000, Nonce: 5})
	acc = ws.Get(addr)
	if acc.Balance != 1000 {
		t.Fatalf("expected 1000, got %d", acc.Balance)
	}
	if acc.Nonce != 5 {
		t.Fatalf("expected nonce 5, got %d", acc.Nonce)
	}
}

func TestWorldStateRoot(t *testing.T) {
	ws := state.NewWorldState()

	addr1 := types.Address{0x01}
	addr2 := types.Address{0x02}

	ws.Set(addr1, state.AccountState{Balance: 100})
	root1 := ws.Root()

	ws.Set(addr2, state.AccountState{Balance: 200})
	root2 := ws.Root()

	if root1 == root2 {
		t.Fatal("root should change after adding a new account")
	}

	// Root should be deterministic.
	root3 := ws.Root()
	if root2 != root3 {
		t.Fatal("root is not deterministic")
	}
}

func TestWorldStateRootDeterministic(t *testing.T) {
	// Insert same accounts in different order — root must be equal.
	ws1 := state.NewWorldState()
	ws1.Set(types.Address{0x01}, state.AccountState{Balance: 100})
	ws1.Set(types.Address{0x02}, state.AccountState{Balance: 200})

	ws2 := state.NewWorldState()
	ws2.Set(types.Address{0x02}, state.AccountState{Balance: 200})
	ws2.Set(types.Address{0x01}, state.AccountState{Balance: 100})

	if ws1.Root() != ws2.Root() {
		t.Fatal("state root differs with different insertion order")
	}
}

func TestMerkleProof(t *testing.T) {
	ws := state.NewWorldState()
	addrs := []types.Address{{0x01}, {0x02}, {0x03}, {0x04}}
	for i, a := range addrs {
		ws.Set(a, state.AccountState{Balance: uint64(i * 100)})
	}

	root := ws.Root()

	for _, a := range addrs {
		proof, err := ws.GenerateProof(a)
		if err != nil {
			t.Fatalf("GenerateProof(%v): %v", a, err)
		}
		if !state.VerifyProof(root, proof) {
			t.Fatalf("VerifyProof failed for address %v", a)
		}
	}
}

func TestMerkleProofWrongRoot(t *testing.T) {
	ws := state.NewWorldState()
	ws.Set(types.Address{0x01}, state.AccountState{Balance: 100})

	proof, err := ws.GenerateProof(types.Address{0x01})
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}

	// Different root — proof should fail.
	ws2 := state.NewWorldState()
	ws2.Set(types.Address{0x01}, state.AccountState{Balance: 999})
	wrongRoot := ws2.Root()

	if state.VerifyProof(wrongRoot, proof) {
		t.Fatal("proof should not verify against wrong root")
	}
}

func TestApplyBlock(t *testing.T) {
	ws := state.NewWorldState()

	sender := types.Address{0x01}
	recipient := types.Address{0x02}

	ws.Set(sender, state.AccountState{Balance: 10000, Nonce: 0})
	ws.Set(recipient, state.AccountState{Balance: 0})

	tx := &types.Transaction{
		ChainID:  1,
		Nonce:    0,
		From:     sender,
		To:       recipient,
		Value:    500,
		GasLimit: 21000,
		GasPrice: 0,
	}

	blk := &types.Block{
		Header:       types.BlockHeader{Height: 1},
		Transactions: []*types.Transaction{tx},
	}

	ws.ApplyBlock(blk, 0)

	senderAcc := ws.Get(sender)
	if senderAcc.Balance != 9500 {
		t.Fatalf("sender balance: expected 9500, got %d", senderAcc.Balance)
	}
	if senderAcc.Nonce != 1 {
		t.Fatalf("sender nonce: expected 1, got %d", senderAcc.Nonce)
	}

	recipientAcc := ws.Get(recipient)
	if recipientAcc.Balance != 500 {
		t.Fatalf("recipient balance: expected 500, got %d", recipientAcc.Balance)
	}
}
