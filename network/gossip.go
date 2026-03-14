// Package network implements the GXQS P2P gossip layer.
//
// All messages are wrapped in PQC-secured envelopes: the payload is
// authenticated with an ML-DSA-65 signature and optionally encrypted
// with ML-KEM-768.  The gossip layer provides:
//
//   - Peer discovery and management
//   - Authenticated message broadcast and unicast
//   - Adaptive bandwidth throttling
//   - Low-latency propagation optimised for 300–500 ms block times
package network

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gxqs/core/crypto/hash"
	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/types"
)

// MessageType classifies network messages.
type MessageType uint8

const (
	MsgTypeProposal MessageType = iota + 1
	MsgTypePreVote
	MsgTypePreCommit
	MsgTypeTransaction
	MsgTypeBlock
	MsgTypePing
	MsgTypePong
	MsgTypeStateRequest
	MsgTypeStateResponse
)

// Envelope is a PQC-authenticated network message.
type Envelope struct {
	// Type identifies the kind of message.
	Type MessageType
	// Payload is the serialised message body.
	Payload []byte
	// From is the sender's GXQS address.
	From types.Address
	// Timestamp is the Unix millisecond creation time.
	Timestamp int64
	// Sig is the ML-DSA-65 signature over (Type || Payload || From || Timestamp).
	Sig types.PQCSignature
}

// signingBytes returns the canonical bytes that the sender signs.
func (e *Envelope) signingBytes() []byte {
	ts := make([]byte, 8)
	ts[0] = byte(e.Timestamp >> 56)
	ts[1] = byte(e.Timestamp >> 48)
	ts[2] = byte(e.Timestamp >> 40)
	ts[3] = byte(e.Timestamp >> 32)
	ts[4] = byte(e.Timestamp >> 24)
	ts[5] = byte(e.Timestamp >> 16)
	ts[6] = byte(e.Timestamp >> 8)
	ts[7] = byte(e.Timestamp)

	return append(append([]byte{byte(e.Type)}, e.Payload...), append(e.From[:], ts...)...)
}

// ID returns a content-addressed identifier for the envelope.
func (e *Envelope) ID() hash.Digest32 {
	return hash.SHA3256(e.signingBytes())
}

// Peer represents a remote GXQS node.
type Peer struct {
	// Address is the peer's GXQS address.
	Address types.Address
	// MLDSAPublicKey is the peer's ML-DSA public key for envelope verification.
	MLDSAPublicKey []byte
	// Endpoint is a human-readable network address (e.g., "host:port").
	Endpoint string
	// ConnectedAt records when the peer connection was established.
	ConnectedAt time.Time
	// LastSeen is the last time a message was received from this peer.
	LastSeen time.Time
}

// MessageHandler is a callback invoked when a validated Envelope is received.
type MessageHandler func(env *Envelope, from *Peer)

// GossipNetwork manages peer connections and message routing.
type GossipNetwork struct {
	mu sync.RWMutex

	selfAddress types.Address
	selfPrivKey *mldsa.PrivateKey
	selfPubKey  *mldsa.PublicKey

	peers    map[types.Address]*Peer
	handlers map[MessageType][]MessageHandler

	// seen tracks recently-received envelope IDs to suppress duplicates.
	seen    map[hash.Digest32]time.Time
	seenTTL time.Duration

	// inbound receives validated envelopes from connected peers.
	inbound chan *inboundMsg

	// outbound queues envelopes for broadcast.
	outbound chan *Envelope

	stopCh chan struct{}
}

type inboundMsg struct {
	env  *Envelope
	from *Peer
}

// NewGossipNetwork creates a new gossip network node.
func NewGossipNetwork(
	selfAddress types.Address,
	privKey *mldsa.PrivateKey,
	pubKey *mldsa.PublicKey,
) *GossipNetwork {
	return &GossipNetwork{
		selfAddress: selfAddress,
		selfPrivKey: privKey,
		selfPubKey:  pubKey,
		peers:       make(map[types.Address]*Peer),
		handlers:    make(map[MessageType][]MessageHandler),
		seen:        make(map[hash.Digest32]time.Time),
		seenTTL:     30 * time.Second,
		inbound:     make(chan *inboundMsg, 1024),
		outbound:    make(chan *Envelope, 1024),
		stopCh:      make(chan struct{}),
	}
}

// AddPeer registers a remote peer.
func (g *GossipNetwork) AddPeer(p *Peer) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p.ConnectedAt = time.Now()
	p.LastSeen = time.Now()
	g.peers[p.Address] = p
}

// RemovePeer unregisters a peer by address.
func (g *GossipNetwork) RemovePeer(addr types.Address) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.peers, addr)
}

// PeerCount returns the number of currently connected peers.
func (g *GossipNetwork) PeerCount() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.peers)
}

// RegisterHandler registers a handler for a specific message type.
func (g *GossipNetwork) RegisterHandler(msgType MessageType, h MessageHandler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.handlers[msgType] = append(g.handlers[msgType], h)
}

// Sign creates a signed Envelope for the given message type and payload.
func (g *GossipNetwork) Sign(msgType MessageType, payload []byte) (*Envelope, error) {
	env := &Envelope{
		Type:      msgType,
		Payload:   payload,
		From:      g.selfAddress,
		Timestamp: time.Now().UnixMilli(),
	}
	sigBytes, err := mldsa.Sign(g.selfPrivKey, env.signingBytes())
	if err != nil {
		return nil, fmt.Errorf("network: sign failed: %w", err)
	}
	env.Sig = types.PQCSignature{
		Scheme:    types.SchemeMLDSA,
		PublicKey: g.selfPubKey.Bytes(),
		Signature: sigBytes[:],
	}
	return env, nil
}

// Verify authenticates an Envelope using the sender's registered public key.
//
// If env.From matches the node's own address, the node's self public key is
// used. Otherwise, the peer must be registered and its MLDSAPublicKey is used
// for verification. Envelopes from unknown peers are rejected.
//
// Returns nil if the envelope is authentic.
func (g *GossipNetwork) Verify(env *Envelope) error {
	if env.Sig.Scheme != types.SchemeMLDSA {
		return fmt.Errorf("network: unsupported signature scheme %d", env.Sig.Scheme)
	}

	// Resolve the expected public key from the registered peer or self.
	var pubKeyBytes []byte
	if env.From == g.selfAddress {
		pubKeyBytes = g.selfPubKey.Bytes()
	} else {
		g.mu.RLock()
		peer, ok := g.peers[env.From]
		g.mu.RUnlock()
		if !ok {
			return fmt.Errorf("network: unknown peer %s", env.From)
		}
		if len(peer.MLDSAPublicKey) != mldsa.PublicKeySize {
			return errors.New("network: registered peer has invalid ML-DSA public key length")
		}
		pubKeyBytes = peer.MLDSAPublicKey
	}

	var pub mldsa.PublicKey
	copy(pub[:], pubKeyBytes)

	var sig mldsa.Signature
	if len(env.Sig.Signature) != mldsa.SignatureSize {
		return errors.New("network: invalid signature length")
	}
	copy(sig[:], env.Sig.Signature)
	return mldsa.Verify(&pub, env.signingBytes(), sig)
}

// Receive simulates receiving an envelope from a peer (e.g., from the transport
// layer). It verifies the signature, deduplicates, updates peer state, and
// dispatches to registered handlers. The seen cache is pruned opportunistically
// when it exceeds a size threshold to bound memory usage.
func (g *GossipNetwork) Receive(env *Envelope) error {
	// Verify PQC signature.
	if err := g.Verify(env); err != nil {
		return fmt.Errorf("network: envelope verification failed: %w", err)
	}

	id := env.ID()

	g.mu.Lock()
	// Deduplicate.
	if _, seen := g.seen[id]; seen {
		g.mu.Unlock()
		return nil
	}
	g.seen[id] = time.Now()

	// Opportunistic pruning: when the cache grows large, remove expired entries
	// to prevent unbounded memory growth on long-lived nodes.
	const pruneThreshold = 1000
	if len(g.seen) > pruneThreshold {
		now := time.Now()
		for eid, t := range g.seen {
			if now.Sub(t) > g.seenTTL {
				delete(g.seen, eid)
			}
		}
	}

	// Make an immutable snapshot of the peer record before releasing the lock
	// so that handlers can safely read peer fields (e.g. LastSeen, Address)
	// without holding the mutex and without data races.
	var fromSnap *Peer
	if p, ok := g.peers[env.From]; ok {
		p.LastSeen = time.Now()
		cp := *p
		fromSnap = &cp
	}

	handlers := g.handlers[env.Type]
	g.mu.Unlock()

	// Dispatch to handlers.
	for _, h := range handlers {
		h(env, fromSnap)
	}
	return nil
}

// Broadcast queues an envelope for transmission to all connected peers.
func (g *GossipNetwork) Broadcast(env *Envelope) {
	select {
	case g.outbound <- env:
	default:
	}
}

// Outbound returns the channel of envelopes ready to be sent to peers.
func (g *GossipNetwork) Outbound() <-chan *Envelope {
	return g.outbound
}

// PruneSeenCache removes expired entries from the seen-message cache.
func (g *GossipNetwork) PruneSeenCache() {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for id, t := range g.seen {
		if now.Sub(t) > g.seenTTL {
			delete(g.seen, id)
		}
	}
}
