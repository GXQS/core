// Package types defines the core data structures used throughout the GXQS
// protocol: blocks, transactions, addresses, and validators.
package types

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/gxqs/core/crypto/hash"
)

// AddressSize is the number of bytes in a GXQS address.
// Addresses are derived from PQC public keys via SHA3-256.
const AddressSize = 32

// Address is a 32-byte identifier derived from an ML-DSA public key.
type Address [AddressSize]byte

// String returns the hex representation of the address.
func (a Address) String() string { return "0x" + hex.EncodeToString(a[:]) }

// IsZero returns true if the address is the zero address.
func (a Address) IsZero() bool { return a == (Address{}) }

// AddressFromBytes creates an Address from a byte slice.
// If the slice is shorter than AddressSize it is zero-padded on the left.
func AddressFromBytes(b []byte) Address {
	var a Address
	if len(b) >= AddressSize {
		copy(a[:], b[len(b)-AddressSize:])
	} else {
		copy(a[AddressSize-len(b):], b)
	}
	return a
}

// DeriveAddress derives a GXQS address from a raw public key using SHA3-256.
func DeriveAddress(pubKeyBytes []byte) Address {
	d := hash.SHA3256(pubKeyBytes)
	return AddressFromBytes(d[:])
}

// Hash32 is a 32-byte cryptographic hash (SHA3-256 output).
type Hash32 = hash.Digest32

// ZeroHash is the zero value for Hash32.
var ZeroHash Hash32

// TxID is a transaction identifier (SHA3-256 of the serialised transaction).
type TxID = Hash32

// BlockID is a block identifier (SHA3-256 of the serialised block header).
type BlockID = Hash32

// BlockHeight is a monotonically increasing block number.
type BlockHeight uint64

// ChainID identifies a GXQS chain.
type ChainID uint64

// SignatureScheme identifies which PQC algorithm was used to produce a signature.
type SignatureScheme uint8

const (
	// SchemeMLDSA indicates the ML-DSA-65 signature scheme.
	SchemeMLDSA SignatureScheme = iota + 1
	// SchemeSLHDSA indicates the SLH-DSA-SHAKE-192s signature scheme.
	SchemeSLHDSA
)

// PQCSignature is a scheme-tagged digital signature.
type PQCSignature struct {
	Scheme    SignatureScheme
	PublicKey []byte
	Signature []byte
}

// Transaction represents a GXQS transaction.
type Transaction struct {
	ChainID   ChainID
	Nonce     uint64
	From      Address
	To        Address
	Value     uint64
	Data      []byte
	GasLimit  uint64
	GasPrice  uint64
	Timestamp int64
	Sig       PQCSignature
}

// ID computes the transaction identifier as SHA3-256 of the signing payload.
func (tx *Transaction) ID() TxID {
	return hash.SHA3256(tx.signingPayload())
}

// signingPayload serialises the transaction fields covered by the signature.
// Layout: ChainID(8) || Nonce(8) || From(32) || To(32) || Value(8) ||
//
//	GasLimit(8) || GasPrice(8) || Timestamp(8) || Data(variable)
//
// = 6 × uint64 + 2 × Address + len(Data)
func (tx *Transaction) signingPayload() []byte {
	buf := make([]byte, 8*6+AddressSize*2+len(tx.Data))
	off := 0
	binary.BigEndian.PutUint64(buf[off:], uint64(tx.ChainID))
	off += 8
	binary.BigEndian.PutUint64(buf[off:], tx.Nonce)
	off += 8
	copy(buf[off:], tx.From[:])
	off += AddressSize
	copy(buf[off:], tx.To[:])
	off += AddressSize
	binary.BigEndian.PutUint64(buf[off:], tx.Value)
	off += 8
	binary.BigEndian.PutUint64(buf[off:], tx.GasLimit)
	off += 8
	binary.BigEndian.PutUint64(buf[off:], tx.GasPrice)
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(tx.Timestamp))
	off += 8
	copy(buf[off:], tx.Data)
	return buf
}

// SigningPayload returns the bytes that should be signed for this transaction.
func (tx *Transaction) SigningPayload() []byte { return tx.signingPayload() }

// PQC signature size bounds for block header validation.
// The lower bound is generous enough to accommodate current (ML-DSA-65:
// 3 309 bytes) and near-future parameter sets.  The upper bound prevents
// malformed / oversized entries from being accepted.
const (
	// MinPQCSignatureBytes is the minimum acceptable byte length for a
	// PQC signature stored in a block header.
	MinPQCSignatureBytes = 2000
	// MaxPQCSignatureBytes is the maximum acceptable byte length for a
	// PQC signature stored in a block header.
	MaxPQCSignatureBytes = 5120
)

// BlockHeader contains the metadata for a GXQS block.
type BlockHeader struct {
	// ChainID identifies the chain.
	ChainID ChainID
	// Height is the block number.
	Height BlockHeight
	// ParentID is the hash of the previous block header.
	ParentID BlockID
	// StateRoot is the Merkle root of the world state after this block.
	StateRoot Hash32
	// TxRoot is the Merkle root of all transactions in this block.
	TxRoot Hash32
	// Timestamp is the Unix millisecond timestamp.
	Timestamp int64
	// ProposerAddress is the address of the block proposer.
	ProposerAddress Address
	// Round is the BFT round in which this block was proposed.
	Round uint32
	// ProposerSignature is the proposer's PQC signature over the header ID.
	// It is dynamically sized (typically ~3.3 KB for ML-DSA-65) and is not
	// included in the header ID computation.  When non-nil it must be within
	// [MinPQCSignatureBytes, MaxPQCSignatureBytes].
	ProposerSignature []byte
}

// Validate performs a structural check on the block header.
// It returns an error when the ProposerSignature is present but outside the
// accepted size bounds [MinPQCSignatureBytes, MaxPQCSignatureBytes].
// A nil / zero-length ProposerSignature is accepted so that draft and genesis
// blocks (which carry no signature yet) pass validation.
func (h *BlockHeader) Validate() error {
	if len(h.ProposerSignature) == 0 {
		return nil
	}
	if len(h.ProposerSignature) < MinPQCSignatureBytes {
		return fmt.Errorf("types: ProposerSignature too short: %d < %d",
			len(h.ProposerSignature), MinPQCSignatureBytes)
	}
	if len(h.ProposerSignature) > MaxPQCSignatureBytes {
		return fmt.Errorf("types: ProposerSignature too long: %d > %d",
			len(h.ProposerSignature), MaxPQCSignatureBytes)
	}
	return nil
}

// serialise returns the deterministic byte encoding of the header.
func (h *BlockHeader) serialise() []byte {
	buf := make([]byte, 8+8+32+32+32+8+AddressSize+4)
	off := 0
	binary.BigEndian.PutUint64(buf[off:], uint64(h.ChainID))
	off += 8
	binary.BigEndian.PutUint64(buf[off:], uint64(h.Height))
	off += 8
	copy(buf[off:], h.ParentID[:])
	off += 32
	copy(buf[off:], h.StateRoot[:])
	off += 32
	copy(buf[off:], h.TxRoot[:])
	off += 32
	binary.BigEndian.PutUint64(buf[off:], uint64(h.Timestamp))
	off += 8
	copy(buf[off:], h.ProposerAddress[:])
	off += AddressSize
	binary.BigEndian.PutUint32(buf[off:], h.Round)
	return buf
}

// ID returns the SHA3-256 hash of the serialised block header.
func (h *BlockHeader) ID() BlockID {
	return hash.SHA3256(h.serialise())
}

// Block is a complete GXQS block containing a header, transactions, and
// BFT commit votes from validators.
type Block struct {
	Header       BlockHeader
	Transactions []*Transaction
	// Commits holds the PQC-signed pre-commit votes from ≥ 2/3 validators.
	Commits []CommitVote
}

// CommitVote is a validator's pre-commit vote for a block.
type CommitVote struct {
	// ValidatorAddress is the signer's address.
	ValidatorAddress Address
	// BlockID is the hash of the block being committed.
	BlockID BlockID
	// Height is the block height being committed.
	Height BlockHeight
	// Round is the BFT round.
	Round uint32
	// Sig is the PQC signature over the vote payload.
	Sig PQCSignature
}

// VotePayload returns the bytes that validators sign for a vote.
// This is kept for backwards-compatible use; prefer PreVotePayload or
// PreCommitPayload to prevent cross-phase signature replay.
func (v *CommitVote) VotePayload() []byte {
	buf := make([]byte, 32+8+4)
	copy(buf, v.BlockID[:])
	binary.BigEndian.PutUint64(buf[32:], uint64(v.Height))
	binary.BigEndian.PutUint32(buf[40:], v.Round)
	return buf
}

// PreVotePayload returns the domain-separated bytes that validators sign for a
// pre-vote. The 0x01 type byte distinguishes pre-votes from pre-commits so that
// a valid pre-vote signature cannot be replayed as a pre-commit.
func (v *CommitVote) PreVotePayload() []byte {
	buf := make([]byte, 1+32+8+4)
	buf[0] = 0x01 // pre-vote type
	copy(buf[1:], v.BlockID[:])
	binary.BigEndian.PutUint64(buf[33:], uint64(v.Height))
	binary.BigEndian.PutUint32(buf[41:], v.Round)
	return buf
}

// PreCommitPayload returns the domain-separated bytes that validators sign for a
// pre-commit. The 0x02 type byte distinguishes pre-commits from pre-votes so
// that a valid pre-commit signature cannot be replayed as a pre-vote.
func (v *CommitVote) PreCommitPayload() []byte {
	buf := make([]byte, 1+32+8+4)
	buf[0] = 0x02 // pre-commit type
	copy(buf[1:], v.BlockID[:])
	binary.BigEndian.PutUint64(buf[33:], uint64(v.Height))
	binary.BigEndian.PutUint32(buf[41:], v.Round)
	return buf
}

// NewBlock assembles a block from a header and transactions.
// The TxRoot is computed from the provided transactions.
func NewBlock(header BlockHeader, txs []*Transaction) *Block {
	header.Timestamp = time.Now().UnixMilli()
	header.TxRoot = computeTxRoot(txs)
	return &Block{
		Header:       header,
		Transactions: txs,
	}
}

// computeTxRoot computes the Merkle root of a transaction list.
func computeTxRoot(txs []*Transaction) Hash32 {
	return ComputeTxRoot(txs)
}

// ComputeTxRoot computes the Merkle root of a transaction list and is the
// canonical way to derive the TxRoot field for a block header.
func ComputeTxRoot(txs []*Transaction) Hash32 {
	if len(txs) == 0 {
		return hash.SHA3256([]byte("empty"))
	}
	leaves := make([]Hash32, len(txs))
	for i, tx := range txs {
		id := tx.ID()
		leaves[i] = hash.MerkleLeaf(id[:])
	}
	return merkleRoot(leaves)
}

// merkleRoot computes the root of a binary Merkle tree from a slice of leaves.
func merkleRoot(leaves []Hash32) Hash32 {
	if len(leaves) == 1 {
		return leaves[0]
	}
	if len(leaves)%2 != 0 {
		leaves = append(leaves, leaves[len(leaves)-1])
	}
	next := make([]Hash32, len(leaves)/2)
	for i := range next {
		next[i] = hash.MerkleInterior(leaves[2*i], leaves[2*i+1])
	}
	return merkleRoot(next)
}

// GenesisBlock creates the genesis block for a new GXQS chain.
func GenesisBlock(chainID ChainID, proposer Address) *Block {
	hdr := BlockHeader{
		ChainID:         chainID,
		Height:          0,
		ParentID:        ZeroHash,
		Timestamp:       time.Now().UnixMilli(),
		ProposerAddress: proposer,
	}
	return NewBlock(hdr, nil)
}

// String returns a human-readable summary of a block.
func (b *Block) String() string {
	return fmt.Sprintf("Block{height=%d id=%s txs=%d}",
		b.Header.Height, b.Header.ID().Hex(), len(b.Transactions))
}
