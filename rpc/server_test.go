package rpc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

// ─── stubs ───────────────────────────────────────────────────────────────────

type stubChain struct {
	blocks []*types.Block
}

func (s *stubChain) Height() types.BlockHeight {
	return types.BlockHeight(len(s.blocks) - 1)
}
func (s *stubChain) BlockByHeight(h types.BlockHeight) (*types.Block, error) {
	if int(h) >= len(s.blocks) {
		return nil, fmt.Errorf("not found")
	}
	return s.blocks[h], nil
}

type stubState struct{}

func (s *stubState) AccountState(addr types.Address) state.AccountState {
	return state.AccountState{Balance: 1000, Nonce: 3}
}

type stubSubmitter struct {
	lastTx *types.Transaction
	err    error
}

func (s *stubSubmitter) AddTransaction(tx *types.Transaction) error {
	s.lastTx = tx
	return s.err
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func newTestServer(t *testing.T) (*Server, *stubChain, *stubSubmitter) {
	t.Helper()
	genesis := types.GenesisBlock(1, types.Address{})
	chain := &stubChain{blocks: []*types.Block{genesis}}
	st := &stubState{}
	sub := &stubSubmitter{}
	srv := NewServer(DefaultConfig(), chain, st, sub)
	return srv, chain, sub
}

func doGet(t *testing.T, srv *Server, path string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	return w.Result()
}

func doPost(t *testing.T, srv *Server, path string, body any) *http.Response {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	return w.Result()
}

// ─── tests ────────────────────────────────────────────────────────────────────

func TestGetBlock_Genesis(t *testing.T) {
	srv, _, _ := newTestServer(t)
	resp := doGet(t, srv, "/block/0")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var br BlockResponse
	mustDecode(t, resp.Body, &br)
	if br.Height != 0 {
		t.Fatalf("expected height 0, got %d", br.Height)
	}
}

func TestGetBlock_Latest(t *testing.T) {
	srv, _, _ := newTestServer(t)
	resp := doGet(t, srv, "/block/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestGetBlock_NotFound(t *testing.T) {
	srv, _, _ := newTestServer(t)
	resp := doGet(t, srv, "/block/99")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
}

func TestGetState(t *testing.T) {
	srv, _, _ := newTestServer(t)
	addr := types.Address{}
	resp := doGet(t, srv, "/state/0x"+fmt.Sprintf("%x", addr[:]))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var ar AccountStateResponse
	mustDecode(t, resp.Body, &ar)
	if ar.Balance != 1000 {
		t.Fatalf("expected balance 1000, got %d", ar.Balance)
	}
	if ar.Nonce != 3 {
		t.Fatalf("expected nonce 3, got %d", ar.Nonce)
	}
}

func TestGetState_InvalidAddress(t *testing.T) {
	srv, _, _ := newTestServer(t)
	resp := doGet(t, srv, "/state/0xZZZZ")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestSubmitTx_MethodNotAllowed(t *testing.T) {
	srv, _, _ := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/tx", nil)
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestSubmitTx_InvalidJSON(t *testing.T) {
	srv, _, _ := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/tx", bytes.NewBufferString("not-json"))
	w := httptest.NewRecorder()
	srv.mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestPublishEvent(t *testing.T) {
	srv, _, _ := newTestServer(t)
	// Just verify Publish doesn't panic with no subscribers.
	srv.Publish([]byte(`{"type":"block","height":1}`))
}

func TestDecodeHex(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"0xdeadbeef", "deadbeef"},
		{"deadbeef", "deadbeef"},
		{"", ""},
	}
	for _, tc := range cases {
		b, err := decodeHex(tc.input)
		if err != nil {
			t.Fatalf("decodeHex(%q): %v", tc.input, err)
		}
		got := fmt.Sprintf("%x", b)
		if got != tc.want {
			t.Fatalf("decodeHex(%q): got %q want %q", tc.input, got, tc.want)
		}
	}
}

func mustDecode(t *testing.T, r io.Reader, v any) {
	t.Helper()
	if err := json.NewDecoder(r).Decode(v); err != nil {
		t.Fatalf("json.Decode failed: %v", err)
	}
}

// FuzzDecodeHex ensures decodeHex never panics on arbitrary input.
func FuzzDecodeHex(f *testing.F) {
	f.Add("0xdeadbeef")
	f.Add("deadbeef")
	f.Add("")
	f.Add("0x")
	f.Add("gg") // invalid hex
	f.Fuzz(func(t *testing.T, s string) {
		// Must not panic; errors are acceptable.
		_, _ = decodeHex(s)
	})
}
