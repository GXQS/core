package hash_test

import (
	"testing"

	"github.com/gxqs/core/crypto/hash"
)

func TestSHA3256(t *testing.T) {
	data := []byte("GXQS quantum-safe blockchain")
	d := hash.SHA3256(data)
	if len(d) != hash.Size256 {
		t.Fatalf("expected %d bytes, got %d", hash.Size256, len(d))
	}

	// Deterministic: same input → same output.
	d2 := hash.SHA3256(data)
	if d != d2 {
		t.Fatal("SHA3-256 not deterministic")
	}

	// Different input → different output.
	d3 := hash.SHA3256([]byte("different"))
	if d == d3 {
		t.Fatal("SHA3-256 collision on different inputs")
	}
}

func TestSHA3512(t *testing.T) {
	d := hash.SHA3512([]byte("test"))
	if len(d) != hash.Size512 {
		t.Fatalf("expected %d bytes, got %d", hash.Size512, len(d))
	}
}

func TestSHAKE256(t *testing.T) {
	out := hash.SHAKE256(64, []byte("test"))
	if len(out) != 64 {
		t.Fatalf("expected 64 bytes, got %d", len(out))
	}
}

func TestMerkleLeafAndInterior(t *testing.T) {
	leaf := hash.MerkleLeaf([]byte("leaf data"))
	interior := hash.MerkleInterior(leaf, leaf)

	// Leaf and interior should differ even with same input.
	if leaf == interior {
		t.Fatal("leaf hash equals interior hash — domain separation broken")
	}
}

func TestDigestHex(t *testing.T) {
	d := hash.SHA3256([]byte("hello"))
	hex := d.Hex()
	if len(hex) != 64 { // 32 bytes = 64 hex chars
		t.Fatalf("expected 64 hex chars, got %d", len(hex))
	}
}
