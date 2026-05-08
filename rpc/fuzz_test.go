package rpc

import "testing"

// FuzzDecodeHex exercises the decodeHex helper with arbitrary byte sequences
// to ensure it never panics regardless of input.
func FuzzDecodeHex(f *testing.F) {
	// Seed corpus: empty string, no-prefix hex, 0x-prefixed hex, invalid inputs.
	f.Add("")
	f.Add("0x")
	f.Add("0xdeadbeef")
	f.Add("deadbeef")
	f.Add("0xGG")
	f.Add("xyz")

	f.Fuzz(func(t *testing.T, s string) {
		// Must not panic; errors are acceptable.
		_, _ = decodeHex(s)
	})
}
