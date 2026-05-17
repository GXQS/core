package memory_test

import (
	"errors"
	"testing"

	"github.com/gxqs/core/storage"
	"github.com/gxqs/core/storage/memory"
)

func TestGetSetDelete(t *testing.T) {
	s := memory.New()

	// Non-existent key.
	if _, err := s.Get([]byte("k")); !errors.Is(err, storage.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got %v", err)
	}

	// Set and retrieve.
	if err := s.Set([]byte("k"), []byte("v")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	val, err := s.Get([]byte("k"))
	if err != nil {
		t.Fatalf("Get after Set: %v", err)
	}
	if string(val) != "v" {
		t.Fatalf("expected %q, got %q", "v", val)
	}

	// Delete.
	if err := s.Delete([]byte("k")); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get([]byte("k")); !errors.Is(err, storage.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound after Delete, got %v", err)
	}

	// Double delete is a no-op.
	if err := s.Delete([]byte("k")); err != nil {
		t.Fatalf("double Delete: %v", err)
	}
}

func TestHas(t *testing.T) {
	s := memory.New()
	ok, err := s.Has([]byte("missing"))
	if err != nil || ok {
		t.Fatalf("Has on missing key: ok=%v err=%v", ok, err)
	}
	_ = s.Set([]byte("present"), []byte("1"))
	ok, err = s.Has([]byte("present"))
	if err != nil || !ok {
		t.Fatalf("Has on present key: ok=%v err=%v", ok, err)
	}
}

func TestIterate(t *testing.T) {
	s := memory.New()
	keys := []string{"aa/1", "aa/2", "bb/1", "aa/3"}
	for _, k := range keys {
		_ = s.Set([]byte(k), []byte("x"))
	}

	// Prefix "aa/" should yield 3 keys in sorted order.
	var collected []string
	_ = s.Iterate([]byte("aa/"), func(key, _ []byte) bool {
		collected = append(collected, string(key))
		return true
	})
	if len(collected) != 3 {
		t.Fatalf("expected 3 prefix matches, got %d: %v", len(collected), collected)
	}
	for i := 1; i < len(collected); i++ {
		if collected[i-1] > collected[i] {
			t.Fatalf("keys not in lexicographic order: %v", collected)
		}
	}
}

func TestIterateEarlyStop(t *testing.T) {
	s := memory.New()
	for i := byte(0); i < 10; i++ {
		_ = s.Set([]byte{i}, []byte{i})
	}
	count := 0
	_ = s.Iterate(nil, func(_, _ []byte) bool {
		count++
		return count < 3
	})
	if count != 3 {
		t.Fatalf("expected 3 iterations before stop, got %d", count)
	}
}

func TestBatchWrite(t *testing.T) {
	s := memory.New()
	_ = s.Set([]byte("existing"), []byte("old"))

	batch := s.NewBatch()
	batch.Set([]byte("new1"), []byte("v1"))
	batch.Set([]byte("new2"), []byte("v2"))
	batch.Delete([]byte("existing"))
	if err := batch.Write(); err != nil {
		t.Fatalf("Write: %v", err)
	}

	for _, k := range []string{"new1", "new2"} {
		if _, err := s.Get([]byte(k)); err != nil {
			t.Fatalf("expected key %q after batch write, err=%v", k, err)
		}
	}
	if _, err := s.Get([]byte("existing")); !errors.Is(err, storage.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound for deleted key, got %v", err)
	}
}

func TestBatchReset(t *testing.T) {
	s := memory.New()
	batch := s.NewBatch()
	batch.Set([]byte("k"), []byte("v"))
	batch.Reset()
	if err := batch.Write(); err != nil {
		t.Fatalf("Write after Reset: %v", err)
	}
	if _, err := s.Get([]byte("k")); !errors.Is(err, storage.ErrKeyNotFound) {
		t.Fatalf("key should not exist after Reset+Write, got %v", err)
	}
}

func TestValueIsolation(t *testing.T) {
	s := memory.New()
	v := []byte("hello")
	_ = s.Set([]byte("k"), v)
	// Mutate original slice.
	v[0] = 'X'
	got, _ := s.Get([]byte("k"))
	if got[0] == 'X' {
		t.Fatal("Set should copy the value; original mutation leaked into store")
	}

	got[0] = 'Z'
	got2, _ := s.Get([]byte("k"))
	if got2[0] == 'Z' {
		t.Fatal("Get should return a copy; mutation of returned slice leaked into store")
	}
}

func TestClose(t *testing.T) {
	s := memory.New()
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
