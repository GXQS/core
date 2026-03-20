# PR #3 — Post-Quantum Consensus Bridge: Engineering Directive

**Status:** Stabilized  
**Target branch:** `main`  
**Invariant compliance:** PQC Sovereignty ✓ · 2 s Finality ✓ · Propagation Budget ✓ · QAPi Boundary ✓

---

## 1. Motivation

GXQS is designed from genesis to be quantum-safe. PR #3 solidifies the
post-quantum foundation by:

1. Exposing clean **crypto interfaces** (`Signer`, `Verifier`, `KEM`) so that
   the consensus engine and network layer depend on abstractions rather than
   concrete CIRCL types.
2. Adding a **deterministic 2-second pacemaker** that enforces the finality SLA
   mandated by the GXQS whitepaper.
3. Updating **consensus data structures** (`QuorumCertificate`, `BlockHeader`)
   to explicitly support PQC signature sizes and reject malformed entries.
4. Providing a **`bootstrap.ps1`** build-time invariant checker.

---

## 2. Architecture Overview

```
┌──────────────────────────────────────────────────────────────┐
│  consensus/Engine                                            │
│   ├── Pacemaker (2 s finality rule)                          │
│   ├── QuorumCertificate (PQC-aware, validated on insert)     │
│   └── bft.go (proposal / pre-vote / pre-commit pipeline)     │
│         │                                                    │
│         │  depends on interfaces, not concrete CIRCL types   │
│         ▼                                                    │
│  crypto/   (package crypto — QAPi boundary)                  │
│   ├── interfaces.go  — Signer, Verifier, KEM                 │
│   ├── dilithium.go   — DilithiumSigner / DilithiumVerifier   │
│   │     └── uses crypto/mldsa (ML-DSA-65 / CIRCL)           │
│   └── kyber.go       — KyberKEM                              │
│         └── uses crypto/mlkem (ML-KEM-768 / CIRCL)           │
└──────────────────────────────────────────────────────────────┘
```

The `crypto` package acts as the **QAPi adapter boundary**: external code uses
`crypto.Signer`, `crypto.Verifier`, and `crypto.KEM`; the CIRCL-specific
implementations live in the sub-packages (`crypto/mldsa`, `crypto/mlkem`).

---

## 3. Crypto Interface Layer

### 3.1 Interfaces (`crypto/interfaces.go`)

| Interface  | Methods                                  | Purpose                         |
|------------|------------------------------------------|---------------------------------|
| `Signer`   | `Sign([]byte) (Signature, error)`        | Create PQC signatures           |
|            | `PublicKey() PublicKey`                  | Expose the signing public key   |
| `Verifier` | `Verify(PublicKey, []byte, Signature) bool` | Verify PQC signatures        |
| `KEM`      | `Encapsulate(PublicKey) (ct, ss, error)` | Key encapsulation               |
|            | `Decapsulate(PrivateKey, ct) (ss, error)`| Key decapsulation               |

### 3.2 Concrete Implementations

| Type                | Implements       | Algorithm        |
|---------------------|------------------|------------------|
| `DilithiumSigner`   | `Signer`         | ML-DSA-65        |
| `DilithiumSigner`   | `Verifier`       | ML-DSA-65        |
| `DilithiumVerifier` | `Verifier`       | ML-DSA-65        |
| `KyberKEM`          | `KEM`            | ML-KEM-768       |

All implementations are thin wrappers over `crypto/mldsa` and `crypto/mlkem`
which call into cloudflare/circl directly.

### 3.3 Key / Signature Sizes (ML-DSA-65)

| Field          | Size (bytes) |
|----------------|-------------|
| Public key     | 1 952       |
| Private key    | 4 032       |
| Signature      | 3 309       |
| Seed           | 32          |

---

## 4. Block Header Changes

`types.BlockHeader` gains a new field:

```go
ProposerSignature []byte  // dynamically sized; validated before block acceptance
```

The `Validate()` method enforces:

- Empty / nil signature: always accepted (genesis blocks, draft headers).
- Non-empty signature: must be in `[MinPQCSignatureBytes, MaxPQCSignatureBytes]`
  = `[2000, 5120]` bytes.

The ML-DSA-65 signature (3 309 bytes) is comfortably within this range.  
`ProposerSignature` is **not** included in the `BlockHeader.ID()` computation
(it is over the ID, not part of it).

---

## 5. Pacemaker — 2-Second Finality Rule

### 5.1 Constant

```go
// consensus/pacemaker.go
const FinalityTimeout = 2 * time.Second
```

### 5.2 Behaviour

| Event                        | Effect                                          |
|------------------------------|-------------------------------------------------|
| `Pacemaker.Start()`          | Begins the 2 s countdown for the current view  |
| Timer fires (no finality)    | Increments view; resets timer; fires callback   |
| `Pacemaker.ForceViewChange()`| Immediate view change (quorum from peers / test)|
| `Pacemaker.Reset()`          | Restarts the 2 s countdown (block finalized)    |
| `Pacemaker.Stop()`           | Permanently cancels; no further callbacks       |

### 5.3 Safety Properties

- All state mutations are protected by `sync.Mutex`.
- The timer is restarted *inside* the lock before the callback is fired, so
  each new view begins its own 2 s budget immediately.
- `Stop()` is idempotent and safe to call multiple times.
- `ForceViewChange()` is a no-op after `Stop()`.

---

## 6. Quorum Certificate (PQC-Aware)

### 6.1 Structure

```go
type QuorumCertificate struct {
    View       uint64
    BlockHash  []byte
    Signatures []PartialSig
}

type PartialSig struct {
    Validator []byte  // ML-DSA-65 public key (1 952 bytes)
    Sig       []byte  // ML-DSA-65 signature  (3 309 bytes)
}
```

### 6.2 Validation on Insert

`AddSignature(val, sig)` enforces on every call:

- `len(val) == mldsa.PublicKeySize` (1 952)
- `PQCSigMinBytes ≤ len(sig) ≤ PQCSigMaxBytes` (2 000 – 5 120)

Violations return an error; the QC is never left in a partially-modified state
from a failed insert.

### 6.3 Threshold Aggregation (Stub)

`ThresholdAggregator` is an interface reserved for future lattice-based
threshold signature aggregation.  A `naiveAggregator` stub (concatenation) is
provided via `NewNaiveAggregator()`.

> **TODO (follow-up):** Replace `naiveAggregator` with a real PQC threshold
> scheme once one is standardised by NIST.  Call sites already use the
> `ThresholdAggregator` interface so no consensus-path changes are required.

---

## 7. Propagation Budget Analysis (Heuristic)

| Quantity                     | Value          |
|------------------------------|----------------|
| ML-DSA-65 signature size     | 3 309 bytes    |
| Typical block header (total) | ≈ 4–5 KB       |
| P2P bandwidth (realistic)    | 100 Mbps       |
| Raw transmission time        | ≈ 0.3 ms       |
| Dilithium verify latency     | 0.5–0.9 ms/core|
| Gossip fanout (√N, N=100)    | 10 hops        |
| Total estimated propagation  | **≪ 500 ms**   |

These are *heuristic estimates*, not verified benchmarks. Add `go test -bench`
coverage when hardware targets are fixed.

---

## 8. Bootstrap Invariants (`bootstrap.ps1`)

| Check | Failure condition |
|-------|-------------------|
| Classical-crypto scan | `ecdsa`, `"crypto/rsa"`, `secp256k1` in consensus-critical packages |
| FinalityTimeout | Not `2 * time.Second` in `consensus/pacemaker.go` |
| Sig-size constants | `PQCSigMinBytes` / `PQCSigMaxBytes` missing from `consensus/quorum_certificate.go` |
| BlockHeader.Validate | Method not present in `types/types.go` |
| `go build ./...` | Compilation failure |

Run with: `pwsh bootstrap.ps1`

---

## 9. Remaining Mock / Stub Areas

| Area                        | Status     | Follow-up                                      |
|-----------------------------|------------|------------------------------------------------|
| `ThresholdAggregator`       | Stub only  | Replace with PQC threshold scheme when standardised |
| Propagation benchmark       | Heuristic  | Add `go test -bench` for real hardware numbers  |
| Parallel signature verify   | Not yet    | SIMD/goroutine fan-out in future milestone      |
| Leader rotation             | Round-robin| Weighted VRF rotation planned for future PR     |

---

## 10. Testing Coverage

| Test file                                  | Coverage                                     |
|--------------------------------------------|----------------------------------------------|
| `crypto/crypto_test.go`                    | DilithiumSigner, DilithiumVerifier, KyberKEM |
| `consensus/pacemaker_test.go`              | Timeout, repeated changes, reset, stop, constant |
| `consensus/quorum_certificate_test.go`     | AddSignature bounds, Validate, NaiveAggregator |
| `types/types_test.go`                      | BlockHeader.Validate sig-size bounds         |
| `consensus/bft_test.go`                    | Happy-path BFT round, wrong-proposer rejection |
