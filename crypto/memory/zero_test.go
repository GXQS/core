package memory_test

import (
	"testing"

	"github.com/gxqs/core/crypto/memory"
)

func TestZeroizeBytesAllZero(t *testing.T) {
	b := []byte{0x01, 0x02, 0x03, 0xFF, 0xAB}
	memory.ZeroizeBytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte[%d] = 0x%02X, want 0x00", i, v)
		}
	}
}

func TestZeroizeBytesEmpty(t *testing.T) {
	// Should not panic on empty slice.
	memory.ZeroizeBytes([]byte{})
}

func TestZeroizeBytesNil(t *testing.T) {
	// Should not panic on nil slice.
	memory.ZeroizeBytes(nil)
}

func TestZeroizeArray32AllZero(t *testing.T) {
	var arr [32]byte
	for i := range arr {
		arr[i] = byte(i + 1)
	}
	memory.ZeroizeArray32(&arr)
	for i, v := range arr {
		if v != 0 {
			t.Fatalf("arr[%d] = 0x%02X, want 0x00", i, v)
		}
	}
}
