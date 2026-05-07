package rpc

import "testing"

func FuzzDecodeHex(f *testing.F) {
	f.Add("0xdeadbeef")
	f.Add("deadbeef")
	f.Add("")
	f.Add("0x")
	f.Fuzz(func(t *testing.T, in string) {
		_, _ = decodeHex(in)
	})
}
