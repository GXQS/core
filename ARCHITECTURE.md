# GXQS Core Architecture

## System Overview
[Diagram of consensus → event sourcing → storage]

## Protocol Authority
- `/proto` is canonical source consumed by Wallet and Exployer
- Breaking changes require MAJOR version bump across all repos

## Deterministic Execution
- Event sourcing with SHA3-256 hash chain
- Replay guarantees: same input → same output

## Post-Quantum Cryptography
- Hybrid Ed25519 + Dilithium2 signatures
- Fallback to classical if PQC fails

## Storage Contract
- Validators: Embedded KV (Badger/LMDB) - NO PostgreSQL
- Archive nodes: PostgreSQL (optional)

## gRPC Services
- `WalletService` (submit tx, get state, stream events)
- `ExployerService` (query blocks, transactions, validator set)