// Package memory provides utilities for securely handling sensitive key material
// in memory, including zeroization helpers to prevent private key remnants after use.
package memory

import "runtime"

// ZeroizeBytes overwrites b with zeros. The call to runtime.KeepAlive prevents
// the compiler from optimising away the zeroing loop when b is no longer
// referenced in the calling scope.
func ZeroizeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// ZeroizeArray32 overwrites a 32-byte array with zeros.
func ZeroizeArray32(b *[32]byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
