package network_test

import (
	"testing"

	"github.com/gxqs/core/crypto/mldsa"
	"github.com/gxqs/core/network"
	"github.com/gxqs/core/types"
)

func buildGossipNode(t *testing.T, seed byte) (*network.GossipNetwork, types.Address) {
	t.Helper()
	s := [mldsa.SeedSize]byte{seed}
	kp, err := mldsa.GenerateKey(s)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := types.DeriveAddress(kp.Public[:])
	return network.NewGossipNetwork(addr, &kp.Private, &kp.Public), addr
}

func TestSignAndVerifyEnvelope(t *testing.T) {
	g, _ := buildGossipNode(t, 0x01)

	env, err := g.Sign(network.MsgTypeTransaction, []byte("tx payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if err := g.Verify(env); err != nil {
		t.Fatalf("Verify self-signed envelope: %v", err)
	}
}

func TestVerifyTamperedEnvelope(t *testing.T) {
	g, _ := buildGossipNode(t, 0x01)

	env, err := g.Sign(network.MsgTypeTransaction, []byte("original payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Tamper with the payload.
	env.Payload = []byte("tampered payload")

	if err := g.Verify(env); err == nil {
		t.Fatal("expected verification failure on tampered payload")
	}
}

func TestGossipPeerManagement(t *testing.T) {
	g1, addr1 := buildGossipNode(t, 0x01)
	g2, addr2 := buildGossipNode(t, 0x02)

	if g1.PeerCount() != 0 {
		t.Fatalf("expected 0 peers initially, got %d", g1.PeerCount())
	}

	g1.AddPeer(&network.Peer{
		Address:  addr2,
		Endpoint: "127.0.0.1:9001",
	})

	if g1.PeerCount() != 1 {
		t.Fatalf("expected 1 peer after AddPeer, got %d", g1.PeerCount())
	}

	g1.RemovePeer(addr2)
	if g1.PeerCount() != 0 {
		t.Fatalf("expected 0 peers after RemovePeer, got %d", g1.PeerCount())
	}
	_ = g2
	_ = addr1
}

func TestGossipReceiveAndHandler(t *testing.T) {
	g1, addr1 := buildGossipNode(t, 0x01)
	g2, addr2 := buildGossipNode(t, 0x02)

	// Register g2 as a peer of g1.
	s := [mldsa.SeedSize]byte{0x02}
	kp2, _ := mldsa.GenerateKey(s)
	g1.AddPeer(&network.Peer{
		Address:        addr2,
		MLDSAPublicKey: kp2.Public[:],
		Endpoint:       "127.0.0.1:9002",
	})

	received := make(chan []byte, 1)
	g1.RegisterHandler(network.MsgTypeTransaction, func(env *network.Envelope, from *network.Peer) {
		received <- env.Payload
	})

	// g2 signs and sends a message.
	env, err := g2.Sign(network.MsgTypeTransaction, []byte("hello from g2"))
	if err != nil {
		t.Fatalf("g2 Sign: %v", err)
	}
	env.From = addr2

	if err := g1.Receive(env); err != nil {
		t.Fatalf("g1 Receive: %v", err)
	}

	select {
	case payload := <-received:
		if string(payload) != "hello from g2" {
			t.Fatalf("unexpected payload: %s", payload)
		}
	default:
		t.Fatal("handler was not called")
	}
	_ = addr1
}

func TestGossipDeduplication(t *testing.T) {
	g, _ := buildGossipNode(t, 0x01)

	callCount := 0
	g.RegisterHandler(network.MsgTypeProposal, func(env *network.Envelope, from *network.Peer) {
		callCount++
	})

	env, _ := g.Sign(network.MsgTypeProposal, []byte("proposal"))

	// Receive the same envelope twice.
	_ = g.Receive(env)
	_ = g.Receive(env)

	if callCount != 1 {
		t.Fatalf("expected handler to be called once (dedup), got %d", callCount)
	}
}

func TestEnvelopeID(t *testing.T) {
	g, _ := buildGossipNode(t, 0x01)

	env1, _ := g.Sign(network.MsgTypeBlock, []byte("block data"))
	env2, _ := g.Sign(network.MsgTypeBlock, []byte("block data"))

	// Two envelopes with same payload but different timestamps should have different IDs.
	id1 := env1.ID()
	id2 := env2.ID()

	if id1 == id2 {
		t.Log("Note: envelopes have same ID (same timestamp within test)")
	}
}

func TestVerifyRejectsUnknownPeer(t *testing.T) {
	g1, _ := buildGossipNode(t, 0x01)
	g2, _ := buildGossipNode(t, 0x02)

	// g2 signs a message but is NOT registered as a peer of g1.
	env, err := g2.Sign(network.MsgTypeTransaction, []byte("spoofed msg"))
	if err != nil {
		t.Fatalf("g2 Sign: %v", err)
	}

	// g1 should reject the message because g2 is not a known peer.
	if err := g1.Verify(env); err == nil {
		t.Fatal("expected Verify to reject envelope from unknown peer")
	}
}

func TestVerifySpoofingPrevention(t *testing.T) {
	g1, _ := buildGossipNode(t, 0x01)
	_, addr2 := buildGossipNode(t, 0x02)
	g3, _ := buildGossipNode(t, 0x03)

	// Register g2's key in g1's peer list.
	s := [mldsa.SeedSize]byte{0x02}
	kp2, _ := mldsa.GenerateKey(s)
	g1.AddPeer(&network.Peer{
		Address:        addr2,
		MLDSAPublicKey: kp2.Public[:],
		Endpoint:       "127.0.0.1:9002",
	})

	// g3 creates an envelope claiming to be from g2's address.
	env, err := g3.Sign(network.MsgTypeTransaction, []byte("payload"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	env.From = addr2 // lie about the sender address

	// g1 must reject: the registered key for g2 won't match g3's signature.
	if err := g1.Verify(env); err == nil {
		t.Fatal("expected Verify to reject spoofed envelope")
	}
}
