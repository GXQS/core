// Package state provides the world state, Merkle tree, and PQC state-proof
// primitives for GXQS.
//
// The world state is a key-value store whose root commitment is a SHA3-256
// Merkle root included in every block header. Light clients can verify
// individual state entries using the accompanying Merkle proof without
// downloading the full state.
package state

import (
	"errors"
	"sort"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/types"
)

// AccountState holds the on-chain state for a single account.
type AccountState struct {
	// Nonce is the number of outbound transactions sent by this account.
	Nonce uint64
	// Balance is the native token balance in the smallest denomination.
	Balance uint64
	// CodeHash is the SHA3-256 hash of any contract bytecode, or zero for EOAs.
	CodeHash hash.Digest32
	// StorageRoot is the Merkle root of the account's contract storage.
	StorageRoot hash.Digest32
}

// WorldState is the top-level key-value mapping from Address → AccountState.
// It maintains a sorted set of keys so that the Merkle root is deterministic.
type WorldState struct {
	accounts map[types.Address]*AccountState
	keys     []types.Address // sorted for deterministic root
	dirty    bool
	root     hash.Digest32
}

// stateSnapshot holds a point-in-time copy of WorldState for rollback.
type stateSnapshot struct {
	accounts map[types.Address]*AccountState
	keys     []types.Address
	root     hash.Digest32
	dirty    bool
}

// Snapshot captures the current world state for later rollback.
// The dirty flag is preserved so that Restore correctly reinstates whether
// the root needs recomputation.
func (ws *WorldState) Snapshot() *stateSnapshot {
	accounts := make(map[types.Address]*AccountState, len(ws.accounts))
	for k, v := range ws.accounts {
		copied := *v
		accounts[k] = &copied
	}
	keys := make([]types.Address, len(ws.keys))
	copy(keys, ws.keys)
	return &stateSnapshot{accounts: accounts, keys: keys, root: ws.root, dirty: ws.dirty}
}

// Restore reverts the world state to the given snapshot, including the dirty flag.
func (ws *WorldState) Restore(snap *stateSnapshot) {
	ws.accounts = snap.accounts
	ws.keys = snap.keys
	ws.root = snap.root
	ws.dirty = snap.dirty
}

// NewWorldState creates an empty world state.
func NewWorldState() *WorldState {
	return &WorldState{
		accounts: make(map[types.Address]*AccountState),
		dirty:    true, // force root computation on first access
	}
}

// Get returns the account state for addr, or a zero-value AccountState if not present.
func (ws *WorldState) Get(addr types.Address) AccountState {
	if a := ws.accounts[addr]; a != nil {
		return *a
	}
	return AccountState{}
}

// Set stores account state for addr.
func (ws *WorldState) Set(addr types.Address, state AccountState) {
	if _, ok := ws.accounts[addr]; !ok {
		ws.keys = append(ws.keys, addr)
	}
	ws.accounts[addr] = &state
	ws.dirty = true
}

// Root returns the Merkle root of the current world state.
// The root is recomputed lazily when the state has changed.
func (ws *WorldState) Root() hash.Digest32 {
	if !ws.dirty {
		return ws.root
	}
	ws.root = ws.computeRoot()
	ws.dirty = false
	return ws.root
}

// computeRoot sorts all accounts by address and builds a Merkle tree over
// (address, accountHash) leaf pairs.
func (ws *WorldState) computeRoot() hash.Digest32 {
	if len(ws.keys) == 0 {
		return hash.SHA3256([]byte("empty-state"))
	}

	sort.Slice(ws.keys, func(i, j int) bool {
		for k := 0; k < types.AddressSize; k++ {
			if ws.keys[i][k] != ws.keys[j][k] {
				return ws.keys[i][k] < ws.keys[j][k]
			}
		}
		return false
	})

	leaves := make([]hash.Digest32, len(ws.keys))
	for i, addr := range ws.keys {
		acc := ws.accounts[addr]
		leafData := accountLeafData(addr, acc)
		leaves[i] = hash.MerkleLeaf(leafData)
	}
	return merkleRoot(leaves)
}

// accountLeafData serialises an (address, account) pair for hashing.
func accountLeafData(addr types.Address, acc *AccountState) []byte {
	buf := make([]byte, types.AddressSize+8+8+32+32)
	copy(buf[0:], addr[:])
	putUint64(buf[32:], acc.Nonce)
	putUint64(buf[40:], acc.Balance)
	copy(buf[48:], acc.CodeHash[:])
	copy(buf[80:], acc.StorageRoot[:])
	return buf
}

func putUint64(b []byte, v uint64) {
	b[0] = byte(v >> 56)
	b[1] = byte(v >> 48)
	b[2] = byte(v >> 40)
	b[3] = byte(v >> 32)
	b[4] = byte(v >> 24)
	b[5] = byte(v >> 16)
	b[6] = byte(v >> 8)
	b[7] = byte(v)
}

// merkleRoot builds a balanced binary Merkle tree over leaves.
func merkleRoot(leaves []hash.Digest32) hash.Digest32 {
	if len(leaves) == 1 {
		return leaves[0]
	}
	if len(leaves)%2 != 0 {
		leaves = append(leaves, leaves[len(leaves)-1])
	}
	next := make([]hash.Digest32, len(leaves)/2)
	for i := range next {
		next[i] = hash.MerkleInterior(leaves[2*i], leaves[2*i+1])
	}
	return merkleRoot(next)
}

// MerkleProof is a Merkle inclusion proof for a single leaf.
type MerkleProof struct {
	// Leaf is the hash of the proven leaf.
	Leaf hash.Digest32
	// Path contains the sibling hashes from leaf to root.
	Path []hash.Digest32
	// Indices records 0 (left child) or 1 (right child) at each level.
	Indices []uint8
}

// GenerateProof generates a Merkle inclusion proof for the given address.
// Returns an error if the address is not present in the state.
func (ws *WorldState) GenerateProof(addr types.Address) (*MerkleProof, error) {
	acc, ok := ws.accounts[addr]
	if !ok {
		return nil, errors.New("state: address not found in world state")
	}

	// Rebuild sorted keys.
	sortedKeys := make([]types.Address, len(ws.keys))
	copy(sortedKeys, ws.keys)
	sort.Slice(sortedKeys, func(i, j int) bool {
		for k := 0; k < types.AddressSize; k++ {
			if sortedKeys[i][k] != sortedKeys[j][k] {
				return sortedKeys[i][k] < sortedKeys[j][k]
			}
		}
		return false
	})

	// Find leaf index.
	idx := -1
	for i, k := range sortedKeys {
		if k == addr {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, errors.New("state: address key not found")
	}

	leaves := make([]hash.Digest32, len(sortedKeys))
	for i, k := range sortedKeys {
		a := ws.accounts[k]
		leaves[i] = hash.MerkleLeaf(accountLeafData(k, a))
	}

	leaf := hash.MerkleLeaf(accountLeafData(addr, acc))
	path, indices := buildProofPath(leaves, idx)

	return &MerkleProof{
		Leaf:    leaf,
		Path:    path,
		Indices: indices,
	}, nil
}

// buildProofPath collects the sibling hashes for the leaf at leafIdx.
func buildProofPath(leaves []hash.Digest32, leafIdx int) ([]hash.Digest32, []uint8) {
	var path []hash.Digest32
	var indices []uint8

	cur := make([]hash.Digest32, len(leaves))
	copy(cur, leaves)
	idx := leafIdx

	for len(cur) > 1 {
		if len(cur)%2 != 0 {
			cur = append(cur, cur[len(cur)-1])
		}
		siblingIdx := idx ^ 1
		path = append(path, cur[siblingIdx])
		indices = append(indices, uint8(idx%2))

		next := make([]hash.Digest32, len(cur)/2)
		for i := range next {
			next[i] = hash.MerkleInterior(cur[2*i], cur[2*i+1])
		}
		cur = next
		idx /= 2
	}
	return path, indices
}

// VerifyProof verifies a Merkle proof against the given root.
// Returns false for nil or malformed proofs (mismatched Path/Indices lengths).
func VerifyProof(root hash.Digest32, proof *MerkleProof) bool {
	if proof == nil {
		return false
	}
	if len(proof.Path) != len(proof.Indices) {
		return false
	}
	cur := proof.Leaf
	for i, sibling := range proof.Path {
		if proof.Indices[i] != 0 && proof.Indices[i] != 1 {
			return false // non-canonical index: reject to prevent malleable proofs
		}
		if proof.Indices[i] == 0 {
			cur = hash.MerkleInterior(cur, sibling)
		} else {
			cur = hash.MerkleInterior(sibling, cur)
		}
	}
	return cur == root
}

// ApplyBlock applies all transactions in a block to the world state and
// returns the new state root. Basic transfer semantics are applied:
// deduct gas + value from sender, credit value to recipient.
//
// gasPrice is the block-wide minimum gas price; if non-zero it overrides
// tx.GasPrice so that blocks can enforce a floor price.
func (ws *WorldState) ApplyBlock(blk *types.Block, gasPrice uint64) hash.Digest32 {
	for _, tx := range blk.Transactions {
		sender := ws.Get(tx.From)
		recipient := ws.Get(tx.To)

		// Determine effective gas price.
		effectiveGasPrice := tx.GasPrice
		if gasPrice != 0 {
			effectiveGasPrice = gasPrice
		}

		// Overflow-safe gas cost: GasLimit × effectiveGasPrice
		gasCost, overflow := safeMul(tx.GasLimit, effectiveGasPrice)
		if overflow {
			// Integer overflow in gas cost: skip this transaction.
			// Such a tx should never reach block execution (validateTx rejects it),
			// but we guard here as defence-in-depth.
			continue
		}
		// Overflow-safe total: Value + gasCost
		total, overflow := safeAdd(tx.Value, gasCost)
		if overflow {
			// Integer overflow in total cost: skip this transaction.
			continue
		}

		if sender.Balance < total {
			// Skip transactions the sender cannot afford.
			continue
		}
		if sender.Nonce != tx.Nonce {
			// Skip transactions with wrong nonce.
			continue
		}

		sender.Balance -= total
		sender.Nonce++

		// Overflow-safe credit to recipient.
		newBalance, overflow := safeAdd(recipient.Balance, tx.Value)
		if overflow {
			// Integer overflow in recipient balance: skip rather than corrupt state.
			continue
		}
		recipient.Balance = newBalance

		ws.Set(tx.From, sender)
		ws.Set(tx.To, recipient)
	}
	return ws.Root()
}

// safeMul returns a*b and true if the multiplication overflows uint64.
func safeMul(a, b uint64) (uint64, bool) {
	if a == 0 || b == 0 {
		return 0, false
	}
	result := a * b
	return result, result/a != b
}

// safeAdd returns a+b and true if the addition overflows uint64.
func safeAdd(a, b uint64) (uint64, bool) {
	result := a + b
	return result, result < a
}
