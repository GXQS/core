# GXQS Whitepaper
## Quantum-Safe, Ultra-Low-Latency Layer-1 Blockchain
### Version 1.0

---

## 1. Abstract

Quantum Blockchain **GXQS** is a next-generation Layer-1 protocol engineered for a post-quantum world. It integrates NIST-standardised post-quantum cryptography (PQC) directly into consensus, identity, wallet architecture, and smart-contract execution. GXQS achieves ultra-low latency (300–500 ms block times), deterministic finality (≤ 2 seconds), and high throughput (5 000+ TPS) on commodity hardware.

GXQS introduces:

- PQC-native BFT consensus
- Multi-PQC identity and wallet architecture
- Deterministic, quantum-inspired smart-contract VM (GXVM)
- Mobile-first, light-client-friendly node design
- Quantum-safe state proofs and transaction validation

GXQS is designed to remain secure against classical and quantum adversaries while enabling new classes of applications built on probabilistic, multi-path, and quantum-inspired logic.

---

## 2. Introduction

Modern blockchains rely on classical cryptography — primarily elliptic-curve signatures (secp256k1, ed25519). These primitives are vulnerable to Shor's algorithm, meaning sufficiently powerful quantum computers can:

- Derive private keys from public keys
- Forge signatures
- Break consensus assumptions
- Compromise historical and future transactions

This creates a global threat: **Harvest-Now, Decrypt-Later (HNDL)** — attackers capture encrypted data today and decrypt it once quantum computers mature.

GXQS eliminates this threat by adopting PQC from genesis. It is not a migration or patch; it is a protocol designed for the quantum era.

---

## 3. Threat Model

GXQS assumes adversaries with:

- Classical computing resources
- Quantum computing resources (Shor's / Grover's algorithm)
- Ability to perform HNDL attacks
- Network-level attacks (eclipse, DoS, partitioning)
- Signature forgery attempts
- State manipulation attempts
- Smart-contract exploitation

GXQS is secure under classical, quantum, and hybrid adversaries.

---

## 4. Cryptographic Foundations

GXQS uses NIST-standardised PQC algorithms (see `docs/specs/crypto.md` for full details):

| FIPS Standard | Algorithm | Security Level | Use |
|---------------|-----------|----------------|-----|
| FIPS 204 | ML-DSA-65 | Category 3 | Signatures |
| FIPS 203 | ML-KEM-768 | Category 3 | Key encapsulation |
| FIPS 205 | SLH-DSA-SHAKE-192s | Category 3 | Archival signatures |
| — | SHA-3 / SHAKE-256 | Quantum-resistant | Hashing |

### Crypto-Agility

GXQS supports future PQC migrations without breaking addresses, wallets, consensus, or smart contracts. The `SignatureScheme` byte in every signature envelope allows transparent algorithm upgrades.

---

## 5. Consensus Architecture

GXQS uses a **PQC-secured BFT consensus** optimised for low latency and deterministic finality.

### 5.1 Consensus Pipeline

```
┌─────────────────────────────────────────────────────────────────┐
│  Block N-1 finalised                                            │
└──────────────────────────────┬──────────────────────────────────┘
                               │
              ┌────────────────▼───────────────────┐
              │  PROPOSE                           │
              │  Proposer assembles block,         │
              │  signs with ML-DSA-65              │
              └────────────────┬───────────────────┘
                               │
              ┌────────────────▼───────────────────┐
              │  PRE-VOTE                          │
              │  Validators verify ML-DSA sig,     │
              │  broadcast signed pre-vote         │
              └────────────────┬───────────────────┘
                               │ ≥ 2/3 power
              ┌────────────────▼───────────────────┐
              │  PRE-COMMIT                        │
              │  Validators aggregate PQC sigs,    │
              │  broadcast signed pre-commit       │
              └────────────────┬───────────────────┘
                               │ ≥ 2/3 power
              ┌────────────────▼───────────────────┐
              │  FINALISED                         │
              │  Block N committed,                │
              │  state root updated                │
              └────────────────────────────────────┘
```

### 5.2 Performance Targets

- **300–500 ms** block time
- **≤ 2 seconds** deterministic finality
- **5 000+ TPS** on commodity hardware

---

## 6. Network Architecture

### 6.1 Node Types

| Type | Description |
|------|-------------|
| Full Node | Stores full state, participates in consensus |
| Light Client | Verifies PQC state proofs without full history |
| Mobile Node | Optimised for low-power edge devices |

### 6.2 Gossip Layer

- PQC-secured message envelopes (ML-DSA-65 authenticated)
- Content-addressed deduplication
- Adaptive bandwidth throttling
- Low-latency propagation (target < 200 ms network hop)

### 6.3 State Sync

- PQC-verified Merkle proofs (SHA-3 tree)
- Stateless client support
- Efficient snapshot distribution

---

## 7. GXVM — Quantum-Inspired Smart Contract VM

GXVM introduces deterministic, quantum-inspired execution with:

### 7.1 Instruction Categories

| Category | Opcodes | Description |
|----------|---------|-------------|
| Arithmetic | ADD, SUB, MUL, DIV, MOD, AND, OR, XOR | Standard 64-bit integer operations |
| Stack | PUSH, POP, DUP, SWAP | Stack management |
| Control flow | JUMP, JUMPI, CALL, RETURN, REVERT, HALT | Branching and calls |
| State | SLOAD, SSTORE, BALANCE, CALLER, CALLVAL | Contract storage and context |
| Quantum | VRF, PBRANCH, MPATH, MERGE | Probabilistic and multi-path execution |
| PQC | MLDSAVERIFY, HASH256 | Quantum-safe signature verification |
| Blockchain | BLOCKHEIGHT, BLOCKHASH, TIMESTAMP, GASLIMIT | Chain context |

### 7.2 Determinism

All probabilistic behaviour (VRF, PBRANCH) is derived from:

- Block-committed entropy (SHAKE-256 of block ID + execution state)
- Deterministic across all nodes given the same block

---

## 8. Wallet Architecture

### 8.1 Multi-PQC Key Bundle

```
Wallet {
  Signing    : ML-DSA-65 keypair     (everyday signing)
  Encryption : ML-KEM-768 keypair    (encrypted messaging)
  Archival   : SLH-DSA keypair       (long-term archival)
}
```

### 8.2 Address Derivation

```
address = SHA3-256(ml_dsa_public_key)
```

### 8.3 Social Recovery (M-of-N)

Guardian-based key recovery with configurable threshold weight, fully PQC-authenticated.

---

## 9. Light-Client Protocol

GXQS supports full PQC-verified light clients:

1. The light client maintains only the latest trusted block header.
2. It accepts new headers backed by ≥ 2/3 validator pre-commit signatures (ML-DSA verified).
3. State queries are answered via SHA-3 Merkle proofs against the trusted state root.

Light clients can verify:
- Transactions (Merkle inclusion in TxRoot)
- Account balances (Merkle proof against StateRoot)
- Block finality (pre-commit quorum signatures)

---

## 10. Performance Benchmarks

| Metric | GXQS | Solana | Ethereum | Avalanche |
|--------|------|--------|----------|-----------|
| TPS | **5 000+** | 1 000–4 000 | 15–30 | 4 500 |
| Block Time | **300–500 ms** | 400 ms | 12 s | 1–2 s |
| Finality | **≤ 2 s** | 2–4 s | 5–12 min | 1–2 s |
| Quantum-Safe | **Yes** | No | No | No |

---

## 11. Roadmap

| Phase | Deliverable |
|-------|-------------|
| Phase 1 (current) | Core protocol: PQC consensus, GXVM, Wallet SDK |
| Phase 2 | Light clients, mobile nodes, PQC state proofs |
| Phase 3 | Bridges, DEX, PQC identity layer |
| Phase 4 | Enterprise compliance modules, institutional wallets |

---

## 12. Conclusion

GXQS is the first blockchain designed from the ground up for the post-quantum era. By integrating PQC into every layer — consensus, wallets, contracts, and networking — GXQS delivers:

- Quantum-safe security (NIST FIPS 203/204/205)
- Ultra-low latency (300–500 ms)
- Deterministic finality (≤ 2 s)
- Mobile-first scalability
- Quantum-inspired programmability

GXQS is not an evolution of existing chains. It is a **new category** of blockchain built for a world where quantum computers are real adversaries.

---

## Appendix A — Glossary

| Term | Definition |
|------|-----------|
| PQC | Post-Quantum Cryptography |
| ML-DSA | Module-Lattice-Based Digital Signature Algorithm (FIPS 204) |
| ML-KEM | Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203) |
| SLH-DSA | Stateless Hash-Based Digital Signature Algorithm (FIPS 205) |
| BFT | Byzantine Fault Tolerance |
| GXVM | GXQS Virtual Machine |
| HNDL | Harvest-Now, Decrypt-Later attack |
| VRF | Verifiable Random Function |
