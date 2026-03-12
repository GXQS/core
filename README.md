# GXQS Core — Quantum-Safe Layer-1 Blockchain

[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![PQC](https://img.shields.io/badge/Crypto-NIST_PQC-green)](https://csrc.nist.gov/projects/post-quantum-cryptography)

**GXQS** is an ultra-lightweight, high-throughput, **quantum-safe Layer-1** protocol engineered for the post-quantum era. It integrates NIST-standardised PQC algorithms directly into consensus, wallet architecture, and smart-contract execution.

---

## 🔐 Post-Quantum Cryptography

| Standard | Algorithm | Use |
|----------|-----------|-----|
| NIST FIPS 204 | **ML-DSA-65** (Dilithium) | Transaction signing, consensus votes |
| NIST FIPS 203 | **ML-KEM-768** (Kyber) | Key encapsulation, encrypted channels |
| NIST FIPS 205 | **SLH-DSA-SHAKE-192s** (SPHINCS+) | Archival signatures, long-term security |
| — | **SHA-3 / SHAKE-256** | State hashing, Merkle proofs, address derivation |

All algorithms are sourced from the [`cloudflare/circl`](https://github.com/cloudflare/circl) library.

---

## ⚡ Performance Targets

| Metric | Target |
|--------|--------|
| Block time | 300–500 ms |
| Deterministic finality | ≤ 2 s |
| Throughput | 5 000+ TPS (commodity hardware) |
| Consensus | PQC-BFT (3-phase: propose → pre-vote → pre-commit) |

---

## 📂 Repository Structure

```
core/
├── crypto/
│   ├── hash/       SHA-3 / SHAKE hashing primitives
│   ├── mldsa/      ML-DSA-65 (NIST FIPS 204) — primary signature scheme
│   ├── mlkem/      ML-KEM-768 (NIST FIPS 203) — key encapsulation
│   └── slhdsa/     SLH-DSA-SHAKE-192s (NIST FIPS 205) — archival signatures
├── types/          Block, Transaction, Address, Validator types
├── consensus/      PQC-BFT engine (propose / pre-vote / pre-commit)
├── state/          World state, SHA-3 Merkle tree, state proofs
├── wallet/         Multi-PQC key bundles, social recovery, ML-KEM messaging
├── gxvm/           Quantum-inspired smart contract VM
├── network/        PQC-authenticated P2P gossip layer
├── node/           Full node + light client
└── docs/
    ├── whitepaper/ Protocol whitepaper (Markdown)
    └── specs/      Cryptographic specification
```

---

## 🚀 Quick Start

```bash
# Clone and build
git clone https://github.com/gxqs/core.git
cd core
go build ./...

# Run tests
go test ./...
```

**Requirements:** Go 1.24+

---

## 🧠 Core Components

### Cryptographic Primitives (`crypto/`)

```go
import (
    "github.com/gxqs/core/crypto/mldsa"
    "github.com/gxqs/core/crypto/mlkem"
    "github.com/gxqs/core/crypto/slhdsa"
    "github.com/gxqs/core/crypto/hash"
)

// ML-DSA: sign and verify
kp, _ := mldsa.GenerateKey(seed)
sig, _ := mldsa.Sign(&kp.Private, message)
err  := mldsa.Verify(&kp.Public, message, sig)

// ML-KEM: key encapsulation
kemKP, _ := mlkem.GenerateKey(seed)
ct, ss1, _ := mlkem.Encapsulate(&kemKP.Encapsulation)
ss2, _  := mlkem.Decapsulate(&kemKP.Decapsulation, ct)
// ss1 == ss2

// SHA-3 hashing
digest := hash.SHA3256(data)
```

### Smart Wallet (`wallet/`)

Wallets contain three PQC key pairs and support social recovery and ML-KEM encrypted messaging:

```go
w, _ := wallet.Generate(chainID, nil)
// or deterministically:
w, _ := wallet.GenerateFromSeed(chainID, seed)

tx, _ := w.BuildAndSign(&wallet.TxInput{To: recipient, Value: 100, GasLimit: 21000})
err   := wallet.VerifyTransaction(tx)

// Social recovery
w.SetGuardians(guardians, threshold)
err = w.VerifyRecovery(newPubKey, guardianSigs)

// ML-KEM encrypted channel
ct, sharedKey, _ := wallet.EncryptMessage(bob.MLKEMEncapsulationKeyObj())
sharedKey2, _    := bob.DecryptMessage(ct)
```

### PQC-BFT Consensus (`consensus/`)

Three-phase BFT with ML-DSA signatures at every step:

```go
engine := consensus.NewEngine(chainID, valSet, selfAddr, privKey, pubKey)
engine.StartHeight(height, round)

preVote, _  := engine.HandleProposal(proposalMsg)
preCommit, _ := engine.HandlePreVote(preVoteMsg)
engine.HandlePreCommit(preCommitMsg)

// Receive finalised blocks:
blk := <-engine.FinalizedBlocks()
```

### World State & Merkle Proofs (`state/`)

```go
ws := state.NewWorldState()
ws.Set(addr, state.AccountState{Balance: 1000})
root := ws.Root()          // SHA-3 Merkle root

proof, _ := ws.GenerateProof(addr)
ok := state.VerifyProof(root, proof)   // light-client verification
```

### GXVM Smart Contract VM (`gxvm/`)

Deterministic quantum-inspired VM with probabilistic branching and PQC opcodes:

```go
code := []byte{
    byte(gxvm.OpPUSH), 0, 0, 0, 0, 0, 0, 0, 42,  // PUSH 42
    byte(gxvm.OpVRF),                               // verifiable random uint64
    byte(gxvm.OpADD),                               // 42 + VRF
    byte(gxvm.OpHALT),
}
vm := gxvm.NewVM(code, storage, &ctx)
result := vm.Execute()
```

### Full Node & Light Client (`node/`)

```go
// Full node
n, _ := node.NewNode(cfg)
n.AddTransaction(tx)
n.CommitBlock(blk)
proof, _ := n.StateProof(addr)

// Light client (mobile-friendly)
lc := node.NewLightClient(chainID, genesisHeader)
lc.UpdateHeader(newHeader, commitVotes, valSet)
lc.VerifyStateProof(proof)
```

---

## 🔒 Security Model

GXQS is designed to be secure against:

- **Classical adversaries** — standard cryptographic hardness assumptions
- **Quantum adversaries** — all algorithms are post-quantum (NIST-standardised)
- **Hybrid adversaries** — both simultaneously

Harvest-Now-Decrypt-Later (HNDL) attacks are mitigated because no classical-crypto material is ever transmitted.

---

## 📜 License

Apache 2.0 — see [LICENSE](LICENSE)
