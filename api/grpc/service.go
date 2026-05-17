// Package grpc defines the Go service interfaces for the GXQS gRPC API.
//
// These interfaces are the Go-level protocol contract for consumers of the
// GXQS Core node.  They mirror the service definitions in the canonical
// Protobuf schemas at /proto/services/wallet.proto and
// /proto/services/exployer.proto.
//
// Wallet and Exployer applications MUST program against these interfaces (or
// their generated proto equivalents) and MUST NOT define their own protocol
// types.
//
// # Architecture
//
//   - [WalletService] – API for the GXQS Wallet application (submit txs, query state).
//   - [ExployerService] – API for the GXQS block explorer (read-only, historical queries).
//   - Both services are read-only with respect to consensus; neither participates
//     in block production or validator management.
//
// # Generated code
//
// When protoc is available, the recommended workflow is to generate Go stubs
// from /proto/services/*.proto (see /proto/README.md) and implement those
// generated interfaces rather than the hand-written ones here.  The hand-written
// interfaces serve as the authoritative contract in environments without a
// protobuf toolchain.
package grpc

import (
	"context"

	"github.com/gxqs/core/types"
	statedb "github.com/gxqs/core/state"
)

// ---- Shared types -----------------------------------------------------------

// PQCSignature mirrors proto PQCSignature.
type PQCSignature struct {
	Scheme    uint32
	PublicKey []byte
	Signature []byte
}

// ChainEvent mirrors proto ChainEvent emitted in streaming APIs.
type ChainEvent struct {
	EventType string
	Height    uint64
	Payload   []byte
	Timestamp int64
	EventHash []byte
}

// ValidatorInfo describes a single active validator.
type ValidatorInfo struct {
	Address     []byte
	VotingPower int64
	PublicKey   []byte
}

// ---- WalletService ----------------------------------------------------------

// SubmitTransactionRequest mirrors proto SubmitTransactionRequest.
type SubmitTransactionRequest struct {
	Transaction *types.Transaction
}

// SubmitTransactionResponse mirrors proto SubmitTransactionResponse.
type SubmitTransactionResponse struct {
	TxID     []byte
	Accepted bool
	Error    string
}

// GetAccountStateRequest mirrors proto GetAccountStateRequest.
type GetAccountStateRequest struct {
	Address types.Address
}

// GetAccountStateResponse mirrors proto GetAccountStateResponse.
type GetAccountStateResponse struct {
	Nonce       uint64
	Balance     uint64
	CodeHash    []byte
	StorageRoot []byte
}

// GetBlockRequest mirrors proto GetBlockRequest.
type GetBlockRequest struct {
	Height  types.BlockHeight
	BlockID types.BlockID
}

// GetBlockResponse mirrors proto GetBlockResponse.
type GetBlockResponse struct {
	Block *types.Block
	Found bool
}

// GetTransactionRequest mirrors proto GetTransactionRequest.
type GetTransactionRequest struct {
	TxID types.TxID
}

// GetTransactionResponse mirrors proto GetTransactionResponse.
type GetTransactionResponse struct {
	Transaction *types.Transaction
	BlockHeight uint64
	Found       bool
}

// StreamEventsRequest mirrors proto StreamEventsRequest.
type StreamEventsRequest struct {
	FromHeight uint64
	EventTypes []string
}

// EventSender is implemented by the server-side stream in [WalletService.StreamEvents].
// The gRPC generated stub satisfies this interface automatically.
type EventSender interface {
	Send(ev *ChainEvent) error
	Context() context.Context
}

// WalletService is the gRPC service interface for the GXQS Wallet application.
// Implementations must be safe for concurrent use.
type WalletService interface {
	// SubmitTransaction submits a signed transaction to the node's mempool.
	SubmitTransaction(ctx context.Context, req *SubmitTransactionRequest) (*SubmitTransactionResponse, error)

	// GetAccountState returns the current on-chain state for an address.
	GetAccountState(ctx context.Context, req *GetAccountStateRequest) (*GetAccountStateResponse, error)

	// GetBlock returns a finalized block by height or block ID.
	GetBlock(ctx context.Context, req *GetBlockRequest) (*GetBlockResponse, error)

	// GetTransaction returns a transaction by its ID.
	GetTransaction(ctx context.Context, req *GetTransactionRequest) (*GetTransactionResponse, error)

	// StreamEvents pushes real-time chain events to the caller.
	// The server sends events until the context is cancelled or an error occurs.
	StreamEvents(req *StreamEventsRequest, stream EventSender) error
}

// ---- ExployerService --------------------------------------------------------

// ExployerGetBlockRequest mirrors proto ExployerGetBlockRequest.
type ExployerGetBlockRequest struct {
	Height  types.BlockHeight
	BlockID types.BlockID
}

// ExployerGetBlockResponse mirrors proto ExployerGetBlockResponse.
type ExployerGetBlockResponse struct {
	Block *types.Block
	Found bool
}

// ExployerGetTransactionRequest mirrors proto ExployerGetTransactionRequest.
type ExployerGetTransactionRequest struct {
	TxID types.TxID
}

// ExployerGetTransactionResponse mirrors proto ExployerGetTransactionResponse.
type ExployerGetTransactionResponse struct {
	Transaction *types.Transaction
	BlockHeight uint64
	Position    uint32
	Found       bool
}

// ListTransactionsRequest mirrors proto ListTransactionsRequest.
type ListTransactionsRequest struct {
	Address    types.Address
	FromHeight uint64
	ToHeight   uint64
	Limit      uint32
	PageToken  string
}

// TransactionRecord combines a transaction with its block inclusion info.
type TransactionRecord struct {
	Transaction *types.Transaction
	BlockHeight uint64
	Position    uint32
}

// ListTransactionsResponse mirrors proto ListTransactionsResponse.
type ListTransactionsResponse struct {
	Records       []*TransactionRecord
	HasMore       bool
	NextPageToken string
}

// StreamBlocksRequest mirrors proto StreamBlocksRequest.
type StreamBlocksRequest struct {
	FromHeight uint64
}

// BlockSender is implemented by the server-side stream in [ExployerService.StreamBlocks].
type BlockSender interface {
	Send(blk *types.Block) error
	Context() context.Context
}

// GetChainInfoRequest mirrors proto GetChainInfoRequest.
type GetChainInfoRequest struct{}

// GetChainInfoResponse mirrors proto GetChainInfoResponse.
type GetChainInfoResponse struct {
	ChainID           uint64
	LatestHeight      uint64
	LatestBlockID     []byte
	LatestTimestamp   int64
	TotalTransactions uint64
}

// GetValidatorSetRequest mirrors proto GetValidatorSetRequest.
type GetValidatorSetRequest struct {
	Height uint64
}

// GetValidatorSetResponse mirrors proto GetValidatorSetResponse.
type GetValidatorSetResponse struct {
	Validators []*ValidatorInfo
	Height     uint64
}

// ExployerService is the gRPC service interface for the GXQS block explorer.
// All methods are read-only; the Exployer does not submit transactions or
// participate in consensus.
type ExployerService interface {
	// GetBlock returns a finalized block by height or block ID.
	GetBlock(ctx context.Context, req *ExployerGetBlockRequest) (*ExployerGetBlockResponse, error)

	// GetTransaction returns a transaction by its ID.
	GetTransaction(ctx context.Context, req *ExployerGetTransactionRequest) (*ExployerGetTransactionResponse, error)

	// ListTransactions returns paginated transactions for a given address.
	ListTransactions(ctx context.Context, req *ListTransactionsRequest) (*ListTransactionsResponse, error)

	// StreamBlocks pushes newly finalized blocks to the caller starting from
	// FromHeight.  The stream continues until the context is cancelled.
	StreamBlocks(req *StreamBlocksRequest, stream BlockSender) error

	// GetChainInfo returns chain-level metadata.
	GetChainInfo(ctx context.Context, req *GetChainInfoRequest) (*GetChainInfoResponse, error)

	// GetValidatorSet returns the active validator set at a given height.
	GetValidatorSet(ctx context.Context, req *GetValidatorSetRequest) (*GetValidatorSetResponse, error)
}

// Ensure the AccountState conversion helper is available to service
// implementations without importing the state package directly.

// AccountStateFromDB converts a [state.AccountState] to
// [GetAccountStateResponse] for use in WalletService implementations.
func AccountStateFromDB(s statedb.AccountState) *GetAccountStateResponse {
	return &GetAccountStateResponse{
		Nonce:       s.Nonce,
		Balance:     s.Balance,
		CodeHash:    s.CodeHash[:],
		StorageRoot: s.StorageRoot[:],
	}
}
