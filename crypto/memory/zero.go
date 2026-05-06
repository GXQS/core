// Package memory provides utilities for securely handling sensitive key material
// in memory, including zeroization helpers to prevent private key remnants after use.
package memory

import (
	"sync/atomic"
	"unsafe"
)

// ZeroizeBytes overwrites b with zeros and then performs an atomic memory
// barrier to prevent the compiler from optimising away the zeroing loop.
//
// runtime.KeepAlive alone does not guarantee that the zeroing loop will not be
// eliminated by the compiler in all Go versions. The atomic.StorePointer call
// acts as a sequentially-consistent memory barrier: because the compiler cannot
// reason across an atomic store, it is forced to materialise the zeroing writes
// before the store.
func ZeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	// Memory barrier: prevents the compiler from reordering or eliminating
	// the zeroing loop above.
	atomic.StorePointer((*unsafe.Pointer)(unsafe.Pointer(&b)), nil)
}

// ZeroizeArray32 overwrites a 32-byte array with zeros and applies the same
// atomic memory barrier used by ZeroizeBytes.
func ZeroizeArray32(b *[32]byte) {
	for i := range b {
		b[i] = 0
	}
	// Memory barrier: store nil to a local pointer variable so the compiler
	// cannot eliminate the zeroing loop above. We use a local variable rather
	// than storing into the array itself to avoid overwriting already-zeroed data.
	p := unsafe.Pointer(b)
	atomic.StorePointer(&p, nil)
}
