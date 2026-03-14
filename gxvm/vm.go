// Package gxvm implements the GXQS Virtual Machine (GXVM), a deterministic
// quantum-inspired smart contract execution environment.
//
// GXVM supports:
//   - Standard arithmetic and stack operations
//   - State read/write operations
//   - Probabilistic branching via verifiable randomness
//   - Multi-path execution with deterministic merge
//   - PQC signature verification opcodes
//   - Verifiable random function (VRF) output sampling
//
// All probabilistic behaviour is derived from block-committed entropy so
// outcomes are fully deterministic and reproducible by all nodes.
package gxvm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// Opcode is a single GXVM instruction byte.
type Opcode byte

// GXVM opcode definitions.
const (
	// --- Arithmetic ---
	OpNOP Opcode = 0x00
	OpADD Opcode = 0x01
	OpSUB Opcode = 0x02
	OpMUL Opcode = 0x03
	OpDIV Opcode = 0x04
	OpMOD Opcode = 0x05
	OpAND Opcode = 0x06
	OpOR  Opcode = 0x07
	OpXOR Opcode = 0x08
	OpNOT Opcode = 0x09
	OpSHL Opcode = 0x0A
	OpSHR Opcode = 0x0B
	OpEQ  Opcode = 0x0C
	OpLT  Opcode = 0x0D
	OpGT  Opcode = 0x0E

	// --- Stack ---
	OpPUSH Opcode = 0x10
	OpPOP  Opcode = 0x11
	OpDUP  Opcode = 0x12
	OpSWAP Opcode = 0x13

	// --- Control flow ---
	OpJUMP   Opcode = 0x20
	OpJUMPI  Opcode = 0x21 // Conditional jump
	OpCALL   Opcode = 0x22
	OpRETURN Opcode = 0x23
	OpREVERT Opcode = 0x24
	OpHALT   Opcode = 0x25

	// --- State ---
	OpSLOAD   Opcode = 0x30 // Load from contract storage
	OpSSTORE  Opcode = 0x31 // Store to contract storage
	OpBALANCE Opcode = 0x32
	OpCALLER  Opcode = 0x33
	OpCALLVAL Opcode = 0x34

	// --- Quantum / Probabilistic ---
	OpVRF     Opcode = 0x40 // Push verifiable random uint64 derived from block entropy
	OpPBRANCH Opcode = 0x41 // Probabilistic branch: jump if VRF < threshold
	OpMPATH   Opcode = 0x42 // Begin multi-path execution frame
	OpMERGE   Opcode = 0x43 // Merge multi-path frame results

	// --- PQC ---
	OpMLDSAVERIFY Opcode = 0x50 // Verify ML-DSA-65 signature on stack data
	OpHASH256     Opcode = 0x51 // SHA3-256 of top-of-stack bytes

	// --- Blockchain context ---
	OpBLOCKHEIGHT Opcode = 0x60
	OpBLOCKHASH   Opcode = 0x61
	OpTIMESTAMP   Opcode = 0x62
	OpGASLIMIT    Opcode = 0x63
	OpGASUSED     Opcode = 0x64
)

// GasTable defines the gas cost for each opcode.
var GasTable = map[Opcode]uint64{
	OpNOP: 1, OpADD: 3, OpSUB: 3, OpMUL: 5, OpDIV: 5, OpMOD: 5,
	OpAND: 3, OpOR: 3, OpXOR: 3, OpNOT: 3, OpSHL: 3, OpSHR: 3,
	OpEQ: 3, OpLT: 3, OpGT: 3,
	OpPUSH: 3, OpPOP: 2, OpDUP: 3, OpSWAP: 3,
	OpJUMP: 8, OpJUMPI: 10, OpCALL: 40, OpRETURN: 5, OpREVERT: 5, OpHALT: 0,
	OpSLOAD: 200, OpSSTORE: 5000, OpBALANCE: 400, OpCALLER: 2, OpCALLVAL: 2,
	OpVRF: 50, OpPBRANCH: 60, OpMPATH: 100, OpMERGE: 100,
	OpMLDSAVERIFY: 2000, OpHASH256: 30,
	OpBLOCKHEIGHT: 2, OpBLOCKHASH: 20, OpTIMESTAMP: 2, OpGASLIMIT: 2, OpGASUSED: 2,
}

// ExecutionContext carries the environment available to a contract execution.
type ExecutionContext struct {
	// BlockHeader is the header of the block containing the transaction.
	BlockHeader types.BlockHeader
	// Caller is the address that initiated the call.
	Caller types.Address
	// CallValue is the amount of native tokens transferred to the contract.
	CallValue uint64
	// GasLimit is the maximum gas available for execution.
	GasLimit uint64
	// Entropy is 32 bytes of block-committed randomness (derived from block hash).
	Entropy [32]byte
}

// Storage is a contract's persistent key-value store.
type Storage map[uint64]uint64

// ExecutionResult is the outcome of a contract execution.
type ExecutionResult struct {
	// Success indicates whether execution completed without a REVERT.
	Success bool
	// ReturnValue is the value left on the stack top at RETURN/HALT.
	ReturnValue uint64
	// GasUsed is the amount of gas consumed.
	GasUsed uint64
	// Logs contains emitted events (simplified as SHA3-256 hashes of data).
	Logs []hash.Digest32
	// Error holds the revert reason or execution error.
	Error error
}

const maxStackDepth = 1024

// VM is the GXVM execution engine.
type VM struct {
	code    []byte
	stack   []uint64
	storage Storage
	ctx     *ExecutionContext
	gasUsed uint64
	pc      int
	logs    []hash.Digest32
}

// NewVM creates a new VM instance for executing contract bytecode.
func NewVM(code []byte, storage Storage, ctx *ExecutionContext) *VM {
	if storage == nil {
		storage = make(Storage)
	}
	return &VM{
		code:    code,
		stack:   make([]uint64, 0, 64),
		storage: storage,
		ctx:     ctx,
	}
}

// Execute runs the contract until HALT, RETURN, REVERT, or gas exhaustion.
func (vm *VM) Execute() *ExecutionResult {
	for vm.pc < len(vm.code) {
		op := Opcode(vm.code[vm.pc])
		vm.pc++

		// Charge gas.
		gasCost := GasTable[op]
		if gasCost == 0 && op != OpHALT {
			gasCost = 1
		}
		if vm.gasUsed+gasCost > vm.ctx.GasLimit {
			return vm.revert(errors.New("gxvm: out of gas"))
		}
		vm.gasUsed += gasCost

		if err := vm.execute(op); err != nil {
			if errors.Is(err, errHalt) {
				ret := uint64(0)
				if len(vm.stack) > 0 {
					ret = vm.stack[len(vm.stack)-1]
				}
				return &ExecutionResult{
					Success:     true,
					ReturnValue: ret,
					GasUsed:     vm.gasUsed,
					Logs:        vm.logs,
				}
			}
			if errors.Is(err, errReturn) {
				ret := uint64(0)
				if len(vm.stack) > 0 {
					ret = vm.stack[len(vm.stack)-1]
				}
				return &ExecutionResult{
					Success:     true,
					ReturnValue: ret,
					GasUsed:     vm.gasUsed,
					Logs:        vm.logs,
				}
			}
			return vm.revert(err)
		}
	}
	// Implicit halt at end of code.
	ret := uint64(0)
	if len(vm.stack) > 0 {
		ret = vm.stack[len(vm.stack)-1]
	}
	return &ExecutionResult{
		Success:     true,
		ReturnValue: ret,
		GasUsed:     vm.gasUsed,
		Logs:        vm.logs,
	}
}

var errHalt = errors.New("halt")
var errReturn = errors.New("return")

func (vm *VM) revert(err error) *ExecutionResult {
	return &ExecutionResult{
		Success: false,
		GasUsed: vm.gasUsed,
		Error:   err,
	}
}

func (vm *VM) push(v uint64) error {
	if len(vm.stack) >= maxStackDepth {
		return errors.New("gxvm: stack overflow")
	}
	vm.stack = append(vm.stack, v)
	return nil
}

func (vm *VM) pop() (uint64, error) {
	if len(vm.stack) == 0 {
		return 0, errors.New("gxvm: stack underflow")
	}
	n := len(vm.stack) - 1
	v := vm.stack[n]
	vm.stack = vm.stack[:n]
	return v, nil
}

func (vm *VM) peek() (uint64, error) {
	if len(vm.stack) == 0 {
		return 0, errors.New("gxvm: stack underflow")
	}
	return vm.stack[len(vm.stack)-1], nil
}

// execute dispatches one opcode.
func (vm *VM) execute(op Opcode) error {
	switch op {
	case OpNOP:
		return nil

	// --- Arithmetic ---
	case OpADD:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a + b)

	case OpSUB:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a - b)

	case OpMUL:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a * b)

	case OpDIV:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		if b == 0 {
			return errors.New("gxvm: division by zero")
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a / b)

	case OpMOD:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		if b == 0 {
			return errors.New("gxvm: modulo by zero")
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a % b)

	case OpAND:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a & b)

	case OpOR:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a | b)

	case OpXOR:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(a ^ b)

	case OpNOT:
		a, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(^a)

	case OpSHL:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		if b >= 64 {
			return vm.push(0)
		}
		return vm.push(a << b)

	case OpSHR:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		if b >= 64 {
			return vm.push(0)
		}
		return vm.push(a >> b)

	case OpEQ:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		if a == b {
			return vm.push(1)
		}
		return vm.push(0)

	case OpLT:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		if a < b {
			return vm.push(1)
		}
		return vm.push(0)

	case OpGT:
		b, err := vm.pop()
		if err != nil {
			return err
		}
		a, err := vm.pop()
		if err != nil {
			return err
		}
		if a > b {
			return vm.push(1)
		}
		return vm.push(0)

	// --- Stack ---
	case OpPUSH:
		// Next 8 bytes are the uint64 value to push.
		if vm.pc+8 > len(vm.code) {
			return errors.New("gxvm: PUSH requires 8 bytes operand")
		}
		val := binary.BigEndian.Uint64(vm.code[vm.pc : vm.pc+8])
		vm.pc += 8
		return vm.push(val)

	case OpPOP:
		_, err := vm.pop()
		return err

	case OpDUP:
		v, err := vm.peek()
		if err != nil {
			return err
		}
		return vm.push(v)

	case OpSWAP:
		if len(vm.stack) < 2 {
			return errors.New("gxvm: SWAP requires at least 2 items")
		}
		n := len(vm.stack)
		vm.stack[n-1], vm.stack[n-2] = vm.stack[n-2], vm.stack[n-1]
		return nil

	// --- Control flow ---
	case OpJUMP:
		dest, err := vm.pop()
		if err != nil {
			return err
		}
		if int(dest) >= len(vm.code) {
			return fmt.Errorf("gxvm: JUMP destination %d out of bounds", dest)
		}
		vm.pc = int(dest)
		return nil

	case OpJUMPI:
		cond, err := vm.pop()
		if err != nil {
			return err
		}
		dest, err := vm.pop()
		if err != nil {
			return err
		}
		if cond != 0 {
			if int(dest) >= len(vm.code) {
				return fmt.Errorf("gxvm: JUMPI destination %d out of bounds", dest)
			}
			vm.pc = int(dest)
		}
		return nil

	case OpRETURN:
		return errReturn

	case OpREVERT:
		reason, err := vm.pop()
		if err != nil {
			return fmt.Errorf("gxvm: REVERT stack underflow: %w", err)
		}
		return fmt.Errorf("gxvm: REVERT(%d)", reason)

	case OpHALT:
		return errHalt

	// --- State ---
	case OpSLOAD:
		key, err := vm.pop()
		if err != nil {
			return err
		}
		return vm.push(vm.storage[key])

	case OpSSTORE:
		val, err := vm.pop()
		if err != nil {
			return err
		}
		key, err := vm.pop()
		if err != nil {
			return err
		}
		vm.storage[key] = val
		return nil

	case OpBALANCE:
		// Simplified: pushes call value as proxy for balance.
		return vm.push(vm.ctx.CallValue)

	case OpCALLER:
		// Push the low 8 bytes (bytes 24–31) of the caller address.
		var addrNum uint64
		for i := 24; i < 32; i++ {
			addrNum = (addrNum << 8) | uint64(vm.ctx.Caller[i])
		}
		return vm.push(addrNum)

	case OpCALLVAL:
		return vm.push(vm.ctx.CallValue)

	// --- Quantum / Probabilistic ---
	case OpVRF:
		// Derive a deterministic pseudorandom uint64 from block entropy + gas used.
		vrfInput := make([]byte, 32+8)
		copy(vrfInput, vm.ctx.Entropy[:])
		binary.BigEndian.PutUint64(vrfInput[32:], vm.gasUsed)
		d := hash.SHA3256(vrfInput)
		val := binary.BigEndian.Uint64(d[:8])
		return vm.push(val)

	case OpPBRANCH:
		// PBRANCH: pop threshold (0..math.MaxUint64) and destination.
		// Jump to destination if VRF < threshold.
		threshold, err := vm.pop()
		if err != nil {
			return err
		}
		dest, err := vm.pop()
		if err != nil {
			return err
		}
		vrfInput := make([]byte, 32+8)
		copy(vrfInput, vm.ctx.Entropy[:])
		binary.BigEndian.PutUint64(vrfInput[32:], vm.gasUsed)
		d := hash.SHA3256(vrfInput)
		vrfVal := binary.BigEndian.Uint64(d[:8])
		if vrfVal < threshold {
			if int(dest) >= len(vm.code) {
				return fmt.Errorf("gxvm: PBRANCH destination %d out of bounds", dest)
			}
			vm.pc = int(dest)
		}
		return nil

	case OpMPATH:
		// Multi-path: push a path count marker (simplified as a no-op marker).
		return vm.push(math.MaxUint64)

	case OpMERGE:
		// Merge: pop until path marker, XOR all values as a deterministic merge.
		var result uint64
		for len(vm.stack) > 0 {
			v, err := vm.pop()
			if err != nil {
				break
			}
			if v == math.MaxUint64 {
				break
			}
			result ^= v
		}
		return vm.push(result)

	// --- PQC ---
	case OpMLDSAVERIFY:
		// OpMLDSAVERIFY is reserved for ML-DSA signature verification within
		// GXVM smart contracts. The full inline-binary stack interface is not
		// yet finalised; returning an error prevents contracts from relying on
		// an insecure stub that always succeeds.
		return errors.New("gxvm: OpMLDSAVERIFY is not yet implemented")

	case OpHASH256:
		// Pop a uint64 value, hash its bytes, push the low 8 bytes of the hash.
		v, err := vm.pop()
		if err != nil {
			return err
		}
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, v)
		d := hash.SHA3256(buf)
		result := binary.BigEndian.Uint64(d[:8])
		return vm.push(result)

	// --- Blockchain context ---
	case OpBLOCKHEIGHT:
		return vm.push(uint64(vm.ctx.BlockHeader.Height))

	case OpBLOCKHASH:
		id := vm.ctx.BlockHeader.ID()
		return vm.push(binary.BigEndian.Uint64(id[:8]))

	case OpTIMESTAMP:
		return vm.push(uint64(vm.ctx.BlockHeader.Timestamp))

	case OpGASLIMIT:
		return vm.push(vm.ctx.GasLimit)

	case OpGASUSED:
		return vm.push(vm.gasUsed)

	default:
		return fmt.Errorf("gxvm: unknown opcode 0x%02x", op)
	}
}

// VerifyMLDSAOp is a convenience function for the OpMLDSAVERIFY semantic:
// it verifies an ML-DSA signature over msg using the provided public key bytes.
func VerifyMLDSAOp(pubKeyBytes, msg, sigBytes []byte) bool {
	var pub mldsa.PublicKey
	if len(pubKeyBytes) != mldsa.PublicKeySize {
		return false
	}
	copy(pub[:], pubKeyBytes)
	var sig mldsa.Signature
	if len(sigBytes) != mldsa.SignatureSize {
		return false
	}
	copy(sig[:], sigBytes)
	return mldsa.Verify(&pub, msg, sig) == nil
}
