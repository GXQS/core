package gxvm_test

import (
	"testing"

	"github.com/gxqs/core/gxvm"
	"github.com/gxqs/core/types"
)

func baseCtx() *gxvm.ExecutionContext {
	return &gxvm.ExecutionContext{
		BlockHeader: types.BlockHeader{Height: 1},
		GasLimit:    1_000_000,
	}
}

func TestArithmetic(t *testing.T) {
	// PUSH 10, PUSH 20, ADD, HALT → should return 30
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 10,
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 20,
		byte(gxvm.OpADD),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if !result.Success {
		t.Fatalf("expected success, got error: %v", result.Error)
	}
	if result.ReturnValue != 30 {
		t.Fatalf("expected return value 30, got %d", result.ReturnValue)
	}
}

func TestSubtract(t *testing.T) {
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 50,
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 15,
		byte(gxvm.OpSUB),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if !result.Success {
		t.Fatalf("expected success: %v", result.Error)
	}
	if result.ReturnValue != 35 {
		t.Fatalf("expected 35, got %d", result.ReturnValue)
	}
}

func TestMultiply(t *testing.T) {
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 7,
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 6,
		byte(gxvm.OpMUL),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if result.ReturnValue != 42 {
		t.Fatalf("expected 42, got %d", result.ReturnValue)
	}
}

func TestDivisionByZero(t *testing.T) {
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 10,
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 0,
		byte(gxvm.OpDIV),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if result.Success {
		t.Fatal("expected failure on division by zero")
	}
}

func TestStackStorage(t *testing.T) {
	// PUSH key=42, PUSH val=100, SSTORE, PUSH key=42, SLOAD, HALT
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 42,
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 100,
		byte(gxvm.OpSSTORE),
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 42,
		byte(gxvm.OpSLOAD),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if !result.Success {
		t.Fatalf("expected success: %v", result.Error)
	}
	if result.ReturnValue != 100 {
		t.Fatalf("expected 100, got %d", result.ReturnValue)
	}
}

func TestConditionalJump(t *testing.T) {
// JUMPI pops cond first (top of stack), then dest.
// Layout (each PUSH = 1 opcode + 8 bytes = 9 bytes total):
//   0..8:  PUSH 28  (dest)
//   9..17: PUSH 1   (cond = truthy)
//   18:    JUMPI    → cond=pop()=1, dest=pop()=28 → jump to 28
//   19..27: PUSH 999 (should be skipped because we jump over it)
//   28:    HALT
code := []byte{
byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 28,         // push dest=28
byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 1,           // push cond=1
byte(gxvm.OpJUMPI),                                    // jump to 28 if cond != 0
byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0x03, 0xe7,     // push 999 (should be skipped)
byte(gxvm.OpHALT),                                     // offset 28
}
vm := gxvm.NewVM(code, nil, baseCtx())
result := vm.Execute()
if !result.Success {
t.Fatalf("expected success: %v", result.Error)
}
// JUMPI jumped over PUSH 999, so stack is empty at HALT → return value 0.
if result.ReturnValue == 999 {
t.Fatal("JUMPI did not skip the PUSH 999 instruction")
}
}


func TestVRFDeterminism(t *testing.T) {
	// Two executions with same entropy should produce same VRF value.
	ctx1 := baseCtx()
	copy(ctx1.Entropy[:], []byte("deterministic-entropy-for-test-0"))
	ctx2 := baseCtx()
	copy(ctx2.Entropy[:], []byte("deterministic-entropy-for-test-0"))

	code := []byte{
		byte(gxvm.OpVRF),
		byte(gxvm.OpHALT),
	}

	vm1 := gxvm.NewVM(code, nil, ctx1)
	vm2 := gxvm.NewVM(code, nil, ctx2)

	r1 := vm1.Execute()
	r2 := vm2.Execute()

	if !r1.Success || !r2.Success {
		t.Fatal("VRF execution should succeed")
	}
	if r1.ReturnValue != r2.ReturnValue {
		t.Fatal("VRF should be deterministic with same entropy")
	}
}

func TestHash256Opcode(t *testing.T) {
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 42,
		byte(gxvm.OpHASH256),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if !result.Success {
		t.Fatalf("HASH256 failed: %v", result.Error)
	}
	// Result should be non-zero.
	if result.ReturnValue == 0 {
		t.Fatal("HASH256 of 42 should not be zero")
	}
}

func TestOutOfGas(t *testing.T) {
	ctx := baseCtx()
	ctx.GasLimit = 5 // Very low gas limit.

	code := make([]byte, 0, 100)
	// Push many values until gas is exhausted.
	for i := 0; i < 10; i++ {
		code = append(code,
			byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, byte(i),
		)
	}
	code = append(code, byte(gxvm.OpHALT))

	vm := gxvm.NewVM(code, nil, ctx)
	result := vm.Execute()
	if result.Success {
		t.Fatal("expected out-of-gas failure")
	}
}

func TestRevert(t *testing.T) {
	code := []byte{
		byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 1,
		byte(gxvm.OpREVERT),
	}
	vm := gxvm.NewVM(code, nil, baseCtx())
	result := vm.Execute()
	if result.Success {
		t.Fatal("expected REVERT to fail execution")
	}
}

func TestBlockchainContext(t *testing.T) {
	ctx := baseCtx()
	ctx.BlockHeader.Height = 42
	ctx.BlockHeader.Timestamp = 1700000000

	code := []byte{
		byte(gxvm.OpBLOCKHEIGHT),
		byte(gxvm.OpHALT),
	}
	vm := gxvm.NewVM(code, nil, ctx)
	result := vm.Execute()
	if !result.Success {
		t.Fatalf("BLOCKHEIGHT: %v", result.Error)
	}
	if result.ReturnValue != 42 {
		t.Fatalf("expected block height 42, got %d", result.ReturnValue)
	}
}
