// Package staking implements institutional-grade staking with PQC custody and
// on-chain slashing for GXQS enterprise deployments.
//
// Institutions register a named stake backed by one or more t-of-n
// multi-signature wallets. Evidence-based slashing deducts a configurable
// percentage of the stake and burns the slashed amount, disincentivising
// equivocation and other misbehaviour.
package staking

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// ErrInvalidEvidence is returned when slashing evidence fails signature verification.
var ErrInvalidEvidence = errors.New("staking: slashing evidence is invalid")

// ErrUnknownValidator is returned when the given address is not registered.
var ErrUnknownValidator = errors.New("staking: unknown validator address")

// ErrInsufficientStake is returned when the slash amount exceeds the stake.
var ErrInsufficientStake = errors.New("staking: insufficient stake for slashing")

// ErrSlashCircuitBreaker is returned when a slash would exceed MaxSlashPercentPerBlock
// for the current block, preventing total stake loss in a single block.
var ErrSlashCircuitBreaker = errors.New("staking: slash rejected – MaxSlashPercentPerBlock circuit breaker triggered")

// ErrStaleBlockNum is returned when a blockNum older than the registry's
// current block is provided, preventing per-block circuit-breaker bypass via
// replayed or out-of-order block numbers.
var ErrStaleBlockNum = errors.New("staking: blockNum is older than the current block")

// SlashRate is the fraction of stake deducted for equivocation (5 %).
// Expressed as a rational: SlashNumerator / SlashDenominator.
const (
	SlashNumerator   = 5
	SlashDenominator = 100

	// MaxSlashPercentPerBlock is the maximum total percentage of a validator's
	// stake that can be slashed within a single block. This circuit breaker
	// prevents a burst of evidence submissions from draining an entire stake
	// position in one block.
	MaxSlashPercentPerBlock = 10
)

// InstitutionalStake records an institution's staked position.
type InstitutionalStake struct {
	// InstitutionName is a human-readable identifier.
	InstitutionName string
	// ValidatorAddress is the on-chain address that receives block rewards
	// and can be slashed.
	ValidatorAddress types.Address
	// StakeAmount is the amount staked in the smallest token denomination.
	StakeAmount *big.Int
	// LockupBlocks is the number of blocks the stake is locked up before
	// it can be withdrawn.
	LockupBlocks uint64
	// CommitBlock is the block height at which the stake was committed.
	CommitBlock uint64
	// MultiSigWallets are the t-of-n custody addresses.
	MultiSigWallets []types.Address
	// PQCMerkleRoot is the SHA3-256 commitment to the stake metadata, used as
	// a tamper-evident proof of the staked position.
	PQCMerkleRoot [32]byte
}

// computeMerkleRoot returns a hash commitment over stake fields including the
// current StakeAmount, so the root reflects any slashing modifications.
//
// Variable-length fields (InstitutionName, StakeAmount) are length-prefixed
// with a big-endian uint64 to prevent ambiguous encodings where different
// combinations of field values produce the same byte sequence.
func (s *InstitutionalStake) computeMerkleRoot() [32]byte {
	// lenBuf is reused across all length-prefix writes to avoid repeated
	// stack allocations. It is overwritten with the correct value immediately
	// before each append, so there is no risk of stale data.
	var lenBuf [8]byte
	var data []byte

	// Length-prefix InstitutionName to prevent collision with ValidatorAddress.
	nameBytes := []byte(s.InstitutionName)
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(nameBytes)))
	data = append(data, lenBuf[:]...)
	data = append(data, nameBytes...)

	// ValidatorAddress is fixed-size; no prefix needed.
	data = append(data, s.ValidatorAddress[:]...)

	// Include StakeAmount so the root reflects slashing.
	if s.StakeAmount != nil {
		stakeBytes := s.StakeAmount.Bytes()
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(stakeBytes)))
		data = append(data, lenBuf[:]...)
		data = append(data, stakeBytes...)
	} else {
		binary.BigEndian.PutUint64(lenBuf[:], 0)
		data = append(data, lenBuf[:]...)
	}

	// MultiSigWallets are fixed-size addresses; no prefix needed.
	for _, w := range s.MultiSigWallets {
		data = append(data, w[:]...)
	}
	return hash.SHA3256(data)
}

// SlashEvidence carries the proof of validator misbehaviour used to trigger
// slashing.
type SlashEvidence struct {
	// ValidatorAddress is the misbehaving validator.
	ValidatorAddress types.Address
	// EvidencePayload is the raw bytes that attest to the misbehaviour (e.g.
	// two conflicting signed block headers at the same height).
	EvidencePayload []byte
	// EvidenceSignature is an ML-DSA-65 signature over EvidencePayload produced
	// by the evidence submitter (typically another validator or an auditor).
	EvidenceSignature mldsa.Signature
	// SubmitterPublicKey is the ML-DSA-65 public key of the evidence submitter.
	SubmitterPublicKey mldsa.PublicKey
}

// StakingRegistry tracks all institutional stakes and applies slashing.
//
// All methods are safe for concurrent use.
type StakingRegistry struct {
	mu     sync.Mutex
	stakes map[types.Address]*InstitutionalStake
	// burned accumulates the total slashed-and-burned token amount.
	burned *big.Int
	// blockSlashed tracks the total amount slashed per validator in the
	// current block, used to enforce the MaxSlashPercentPerBlock circuit breaker.
	blockSlashed    map[types.Address]*big.Int
	currentBlockNum uint64
}

// NewStakingRegistry creates an empty registry.
func NewStakingRegistry() *StakingRegistry {
	return &StakingRegistry{
		stakes:       make(map[types.Address]*InstitutionalStake),
		burned:       new(big.Int),
		blockSlashed: make(map[types.Address]*big.Int),
	}
}

// Register adds a new institutional stake. The PQCMerkleRoot is computed and
// stored at registration time.
func (r *StakingRegistry) Register(stake *InstitutionalStake) error {
	if stake == nil {
		return errors.New("staking: nil stake")
	}
	if stake.StakeAmount == nil || stake.StakeAmount.Sign() <= 0 {
		return errors.New("staking: stake amount must be positive")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.stakes[stake.ValidatorAddress]; exists {
		return fmt.Errorf("staking: validator %s already registered", stake.ValidatorAddress)
	}
	stake.PQCMerkleRoot = stake.computeMerkleRoot()
	r.stakes[stake.ValidatorAddress] = stake
	return nil
}

// GetStake returns the current stake for the given validator address.
func (r *StakingRegistry) GetStake(addr types.Address) (*big.Int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.stakes[addr]
	if !ok {
		return nil, ErrUnknownValidator
	}
	return new(big.Int).Set(s.StakeAmount), nil
}

// Slash verifies the slashing evidence and deducts SlashRate of the
// validator's stake, accumulating the slashed amount in the burned pool.
//
// blockNum is the current block height. If the total amount already slashed
// from this validator in blockNum exceeds MaxSlashPercentPerBlock of their
// original stake at block start, ErrSlashCircuitBreaker is returned to prevent
// total stake drain in a single block.
func (r *StakingRegistry) Slash(evidence *SlashEvidence, blockNum uint64) (*big.Int, error) {
	if err := verifyEvidence(evidence); err != nil {
		return nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Enforce monotonic block numbers: reject blockNum values older than the
	// current block to prevent a malicious caller from resetting the per-block
	// slash counter and bypassing the MaxSlashPercentPerBlock circuit breaker.
	if blockNum < r.currentBlockNum {
		return nil, fmt.Errorf("%w: got %d, current is %d", ErrStaleBlockNum, blockNum, r.currentBlockNum)
	}
	// Reset per-block slash tracking when a new block begins.
	if blockNum > r.currentBlockNum {
		r.blockSlashed = make(map[types.Address]*big.Int)
		r.currentBlockNum = blockNum
	}

	stake, ok := r.stakes[evidence.ValidatorAddress]
	if !ok {
		return nil, ErrUnknownValidator
	}

	// slashAmount = stake * SlashNumerator / SlashDenominator
	slashAmount := new(big.Int).Mul(stake.StakeAmount, big.NewInt(SlashNumerator))
	slashAmount.Div(slashAmount, big.NewInt(SlashDenominator))

	if slashAmount.Cmp(stake.StakeAmount) > 0 {
		return nil, ErrInsufficientStake
	}

	// Circuit breaker: reject the slash if the total slashed from this
	// validator in the current block would exceed MaxSlashPercentPerBlock.
	alreadySlashed := r.blockSlashed[evidence.ValidatorAddress]
	if alreadySlashed == nil {
		alreadySlashed = new(big.Int)
	}
	totalSlashAfter := new(big.Int).Add(alreadySlashed, slashAmount)
	// maxAllowed = (stake + alreadySlashed) * MaxSlashPercentPerBlock / 100
	// (stake + alreadySlashed) approximates the stake at block start.
	stakeAtBlockStart := new(big.Int).Add(stake.StakeAmount, alreadySlashed)
	maxAllowed := new(big.Int).Mul(stakeAtBlockStart, big.NewInt(MaxSlashPercentPerBlock))
	maxAllowed.Div(maxAllowed, big.NewInt(100))
	if totalSlashAfter.Cmp(maxAllowed) > 0 {
		return nil, ErrSlashCircuitBreaker
	}

	stake.StakeAmount.Sub(stake.StakeAmount, slashAmount)
	r.burned.Add(r.burned, slashAmount)
	r.blockSlashed[evidence.ValidatorAddress] = totalSlashAfter
	// Recompute the Merkle root after the stake change.
	stake.PQCMerkleRoot = stake.computeMerkleRoot()
	return new(big.Int).Set(slashAmount), nil
}

// TotalBurned returns the cumulative slashed-and-burned amount.
func (r *StakingRegistry) TotalBurned() *big.Int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return new(big.Int).Set(r.burned)
}

// NotifyBlock advances the registry's current block number, resetting the
// per-block slash tracking used by the MaxSlashPercentPerBlock circuit breaker.
// Call this once at the start of each new block before applying slashes.
//
// Returns ErrStaleBlockNum if blockNum is older than the current block, to
// prevent accidental resets that would bypass the circuit breaker.
func (r *StakingRegistry) NotifyBlock(blockNum uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if blockNum < r.currentBlockNum {
		return fmt.Errorf("%w: got %d, current is %d", ErrStaleBlockNum, blockNum, r.currentBlockNum)
	}
	if blockNum > r.currentBlockNum {
		r.blockSlashed = make(map[types.Address]*big.Int)
		r.currentBlockNum = blockNum
	}
	return nil
}

// verifyEvidence checks the ML-DSA signature on the evidence payload.
//
// The signature is verified over SHA3-256(ValidatorAddress || EvidencePayload)
// rather than EvidencePayload alone. Binding the ValidatorAddress into the
// signed bytes prevents a replay attack where a valid (payload, signature)
// pair is reused with a different ValidatorAddress to slash an innocent validator.
func verifyEvidence(e *SlashEvidence) error {
	if e == nil {
		return ErrInvalidEvidence
	}
	// Bind ValidatorAddress to prevent replay across different validators.
	signedMsg := hash.SHA3256(e.ValidatorAddress[:], e.EvidencePayload)
	if err := mldsa.Verify(&e.SubmitterPublicKey, signedMsg[:], e.EvidenceSignature); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	return nil
}
