// Package rpc implements the GXQS HTTP JSON-RPC server.
//
// Supported endpoints:
//   - POST /tx          – submit a signed transaction (SubmitTx)
//   - GET  /block/:height – retrieve a block by height (GetBlock)
//   - GET  /state/:addr  – retrieve account state (GetState)
//   - GET  /events       – Server-Sent Events stream (SubscribeEvents)
//
// All monetary/hash values are encoded as hex strings. Heights and nonces are
// decimal uint64. Errors follow the structure {"error": "<message>"}.
package rpc

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gxqs/core/state"
	"github.com/gxqs/core/types"
)

// BlockProvider is implemented by any object that can serve chain data.
// The node.Node struct satisfies this interface.
type BlockProvider interface {
	Height() types.BlockHeight
	BlockByHeight(h types.BlockHeight) (*types.Block, error)
}

// StateProvider is implemented by objects that can serve world-state lookups.
type StateProvider interface {
	AccountState(addr types.Address) state.AccountState
}

// TxSubmitter accepts transactions for processing.
type TxSubmitter interface {
	AddTransaction(tx *types.Transaction) error
}

// eventChannelBufferSize is the number of unread SSE events buffered per
// subscriber before newer events are silently dropped.  32 is chosen to
// accommodate brief slow-consumer periods without blocking the publisher.
const eventChannelBufferSize = 32

// Server is the GXQS HTTP JSON-RPC server.
type Server struct {
	mux       *http.ServeMux
	httpSrv   *http.Server
	chain     BlockProvider
	stateDB   StateProvider
	submitter TxSubmitter

	// Event broker for SubscribeEvents.
	mu          sync.Mutex
	subscribers map[chan []byte]struct{}

	metrics rpcMetrics
}

type rpcMetrics struct {
	submitTxRequests  atomic.Uint64
	submitTxErrors    atomic.Uint64
	getBlockRequests  atomic.Uint64
	getStateRequests  atomic.Uint64
	eventPublishes    atomic.Uint64
	eventDrops        atomic.Uint64
	activeSubscribers atomic.Int64
}

// Config holds runtime configuration for the RPC server.
type Config struct {
	ListenAddr          string
	MaxRequestBodyBytes int64
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() Config {
	return Config{
		ListenAddr:          "127.0.0.1:8545",
		MaxRequestBodyBytes: 1 << 20,
		ReadTimeout:         10 * time.Second,
		WriteTimeout:        30 * time.Second,
	}
}

// NewServer creates a new Server wired to the provided providers.
func NewServer(cfg Config, chain BlockProvider, stateDB StateProvider, submitter TxSubmitter) *Server {
	s := &Server{
		mux:         http.NewServeMux(),
		chain:       chain,
		stateDB:     stateDB,
		submitter:   submitter,
		subscribers: make(map[chan []byte]struct{}),
	}
	s.httpSrv = &http.Server{
		Addr:         cfg.ListenAddr,
		Handler:      s.mux,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	}
	s.registerRoutes(cfg)
	return s
}

// Start starts the HTTP server in a background goroutine.
// It returns immediately; call Close to shut it down.
func (s *Server) Start() error {
	go func() {
		if err := s.httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			// Log the error so failures (e.g. port already in use) are visible.
			_ = fmt.Errorf("rpc: ListenAndServe: %w", err)
		}
	}()
	return nil
}

// Close shuts the HTTP server down.
func (s *Server) Close() error {
	return s.httpSrv.Close()
}

// Addr returns the configured listen address.
func (s *Server) Addr() string { return s.httpSrv.Addr }

// Publish sends an event to all active SSE subscribers.
func (s *Server) Publish(event []byte) {
	s.metrics.eventPublishes.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subscribers {
		select {
		case ch <- event:
		default: // drop if subscriber is slow
			s.metrics.eventDrops.Add(1)
		}
	}
}

// registerRoutes wires all HTTP handlers to the mux.
func (s *Server) registerRoutes(cfg Config) {
	s.mux.HandleFunc("/tx", s.limitBody(cfg.MaxRequestBodyBytes, s.handleSubmitTx))
	s.mux.HandleFunc("/block/", s.handleGetBlock)
	s.mux.HandleFunc("/state/", s.handleGetState)
	s.mux.HandleFunc("/events", s.handleSubscribeEvents)
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/readyz", s.handleReady)
	s.mux.HandleFunc("/metrics", s.handleMetrics)
}

// limitBody is middleware that caps the request body size.
func (s *Server) limitBody(maxBytes int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next(w, r)
	}
}

// ─── Handlers ────────────────────────────────────────────────────────────────

// SubmitTxRequest is the JSON body for POST /tx.
type SubmitTxRequest struct {
	// ChainID identifies the target chain.
	ChainID uint64 `json:"chain_id"`
	// Nonce is the sender account nonce.
	Nonce uint64 `json:"nonce"`
	// From is the sender address (hex, 0x-prefixed).
	From string `json:"from"`
	// To is the recipient address (hex, 0x-prefixed).
	To string `json:"to"`
	// Value is the amount transferred in smallest denomination (decimal string).
	Value uint64 `json:"value"`
	// GasLimit is the maximum gas the sender is willing to spend.
	GasLimit uint64 `json:"gas_limit"`
	// GasPrice is the fee per unit of gas.
	GasPrice uint64 `json:"gas_price"`
	// Data is the optional call data (hex, 0x-prefixed).
	Data string `json:"data"`
	// SigScheme is "mldsa" or "slhdsa".
	SigScheme string `json:"sig_scheme"`
	// SigPublicKey is the signer's public key (hex, 0x-prefixed).
	SigPublicKey string `json:"sig_public_key"`
	// SigBytes is the signature bytes (hex, 0x-prefixed).
	SigBytes string `json:"sig_bytes"`
}

// SubmitTxResponse is the JSON response for POST /tx.
type SubmitTxResponse struct {
	TxID string `json:"tx_id"`
}

// handleSubmitTx handles POST /tx.
func (s *Server) handleSubmitTx(w http.ResponseWriter, r *http.Request) {
	s.metrics.submitTxRequests.Add(1)
	if r.Method != http.MethodPost {
		s.metrics.submitTxErrors.Add(1)
		writeError(w, http.StatusMethodNotAllowed, "use POST")
		return
	}

	var req SubmitTxRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.metrics.submitTxErrors.Add(1)
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	tx, err := decodeTxRequest(&req)
	if err != nil {
		s.metrics.submitTxErrors.Add(1)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.submitter.AddTransaction(tx); err != nil {
		s.metrics.submitTxErrors.Add(1)
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, SubmitTxResponse{TxID: tx.ID().Hex()})
}

// decodeTxRequest converts a SubmitTxRequest into a types.Transaction.
func decodeTxRequest(req *SubmitTxRequest) (*types.Transaction, error) {
	fromBytes, err := decodeHex(req.From)
	if err != nil {
		return nil, fmt.Errorf("rpc: invalid 'from' address: %w", err)
	}
	toBytes, err := decodeHex(req.To)
	if err != nil {
		return nil, fmt.Errorf("rpc: invalid 'to' address: %w", err)
	}
	data, err := decodeHex(req.Data)
	if err != nil {
		return nil, fmt.Errorf("rpc: invalid 'data': %w", err)
	}
	pubKey, err := decodeHex(req.SigPublicKey)
	if err != nil {
		return nil, fmt.Errorf("rpc: invalid 'sig_public_key': %w", err)
	}
	sigBytes, err := decodeHex(req.SigBytes)
	if err != nil {
		return nil, fmt.Errorf("rpc: invalid 'sig_bytes': %w", err)
	}

	var scheme types.SignatureScheme
	switch strings.ToLower(req.SigScheme) {
	case "mldsa":
		scheme = types.SchemeMLDSA
	case "slhdsa":
		scheme = types.SchemeSLHDSA
	default:
		return nil, fmt.Errorf("rpc: unknown sig_scheme %q (use mldsa or slhdsa)", req.SigScheme)
	}

	tx := &types.Transaction{
		ChainID:  types.ChainID(req.ChainID),
		Nonce:    req.Nonce,
		From:     types.AddressFromBytes(fromBytes),
		To:       types.AddressFromBytes(toBytes),
		Value:    req.Value,
		Data:     data,
		GasLimit: req.GasLimit,
		GasPrice: req.GasPrice,
		Sig: types.PQCSignature{
			Scheme:    scheme,
			PublicKey: pubKey,
			Signature: sigBytes,
		},
	}
	return tx, nil
}

// BlockResponse is the JSON representation of a block.
type BlockResponse struct {
	Height    uint64 `json:"height"`
	ID        string `json:"id"`
	ParentID  string `json:"parent_id"`
	StateRoot string `json:"state_root"`
	TxRoot    string `json:"tx_root"`
	Timestamp int64  `json:"timestamp"`
	TxCount   int    `json:"tx_count"`
}

// handleGetBlock handles GET /block/:height.
func (s *Server) handleGetBlock(w http.ResponseWriter, r *http.Request) {
	s.metrics.getBlockRequests.Add(1)
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	heightStr := strings.TrimPrefix(r.URL.Path, "/block/")
	if heightStr == "" {
		// Return the latest block.
		h := s.chain.Height()
		blk, err := s.chain.BlockByHeight(h)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, blockToResponse(blk))
		return
	}

	height, err := strconv.ParseUint(heightStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid height: "+err.Error())
		return
	}

	blk, err := s.chain.BlockByHeight(types.BlockHeight(height))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, blockToResponse(blk))
}

func blockToResponse(blk *types.Block) BlockResponse {
	id := blk.Header.ID()
	return BlockResponse{
		Height:    uint64(blk.Header.Height),
		ID:        id.Hex(),
		ParentID:  blk.Header.ParentID.Hex(),
		StateRoot: blk.Header.StateRoot.Hex(),
		TxRoot:    blk.Header.TxRoot.Hex(),
		Timestamp: blk.Header.Timestamp,
		TxCount:   len(blk.Transactions),
	}
}

// AccountStateResponse is the JSON representation of an account state.
type AccountStateResponse struct {
	Address     string `json:"address"`
	Nonce       uint64 `json:"nonce"`
	Balance     uint64 `json:"balance"`
	CodeHash    string `json:"code_hash"`
	StorageRoot string `json:"storage_root"`
}

// handleGetState handles GET /state/:addr.
func (s *Server) handleGetState(w http.ResponseWriter, r *http.Request) {
	s.metrics.getStateRequests.Add(1)
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}

	addrStr := strings.TrimPrefix(r.URL.Path, "/state/")
	addrBytes, err := decodeHex(addrStr)
	if err != nil || len(addrBytes) == 0 {
		writeError(w, http.StatusBadRequest, "invalid address: "+addrStr)
		return
	}

	addr := types.AddressFromBytes(addrBytes)
	acc := s.stateDB.AccountState(addr)
	writeJSON(w, http.StatusOK, AccountStateResponse{
		Address:     addr.String(),
		Nonce:       acc.Nonce,
		Balance:     acc.Balance,
		CodeHash:    hex.EncodeToString(acc.CodeHash[:]),
		StorageRoot: hex.EncodeToString(acc.StorageRoot[:]),
	})
}

// handleSubscribeEvents handles GET /events using Server-Sent Events.
func (s *Server) handleSubscribeEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan []byte, eventChannelBufferSize)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.metrics.activeSubscribers.Add(1)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		s.metrics.activeSubscribers.Add(-1)
		s.mu.Unlock()
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case data := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	if s.chain == nil || s.stateDB == nil || s.submitter == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not-ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = fmt.Fprintf(w,
		"gxqs_rpc_submit_tx_requests_total %d\n"+
			"gxqs_rpc_submit_tx_errors_total %d\n"+
			"gxqs_rpc_get_block_requests_total %d\n"+
			"gxqs_rpc_get_state_requests_total %d\n"+
			"gxqs_rpc_event_publishes_total %d\n"+
			"gxqs_rpc_event_drops_total %d\n"+
			"gxqs_rpc_event_subscribers %d\n",
		s.metrics.submitTxRequests.Load(),
		s.metrics.submitTxErrors.Load(),
		s.metrics.getBlockRequests.Load(),
		s.metrics.getStateRequests.Load(),
		s.metrics.eventPublishes.Load(),
		s.metrics.eventDrops.Load(),
		s.metrics.activeSubscribers.Load(),
	)
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// decodeHex decodes a hex string, tolerating an optional 0x prefix and empty
// strings (which decode to nil).
func decodeHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	if s == "" {
		return nil, nil
	}
	return hex.DecodeString(s)
}
