# GXQS Cryptographic Specification

## 1. Overview

GXQS uses exclusively NIST-standardised post-quantum cryptographic algorithms.
No classical crypto (RSA, ECDSA, secp256k1, ed25519) is used anywhere in the protocol.

---

## 2. Algorithm Selection

### 2.1 ML-DSA-65 (FIPS 204) — Primary Signature Scheme

- **Security level:** Category 3 (≈ AES-192)
- **Public key size:** 1 952 bytes
- **Private key size:** 4 032 bytes
- **Signature size:** 3 309 bytes
- **Uses:** Transaction signing, consensus pre-votes, pre-commits, block proposals, network envelope authentication

### 2.2 ML-KEM-768 (FIPS 203) — Key Encapsulation

- **Security level:** Category 3 (≈ AES-192)
- **Encapsulation key size:** 1 184 bytes
- **Decapsulation key size:** 2 400 bytes
- **Ciphertext size:** 1 088 bytes
- **Shared key size:** 32 bytes
- **Uses:** Wallet-to-node encrypted channels, P2P session establishment

### 2.3 SLH-DSA-SHAKE-192s (FIPS 205) — Archival Signatures

- **Security level:** Category 3 (≈ AES-192)
- **Parameter set:** SHAKE-based, small variant (optimises signature size at cost of signing speed)
- **Uses:** Long-term archival signatures, high-value transactions, governance proposals

### 2.4 SHA-3 / SHAKE

- **SHA3-256:** Block header IDs, transaction IDs, Merkle leaves, address derivation
- **SHA3-512:** Key derivation, extended digests
- **SHAKE-256:** Variable-length output, deterministic PRF streams

---

## 3. Address Derivation

```
address = SHA3-256(ml_dsa_65_public_key)[last 32 bytes]
```

Addresses are 32 bytes (256 bits). The use of SHA3-256 as a one-way function
prevents public key recovery from the address, providing quantum-safe address hiding.

---

## 4. Transaction Signing

The signing payload for a transaction covers all mutable fields:

```
payload = ChainID || Nonce || From || To || Value || GasLimit || GasPrice || Timestamp || Data
```

The ML-DSA-65 deterministic (non-randomised) signature variant is used to avoid
the need for a trusted random source at signing time.

---

## 5. Merkle Tree

GXQS uses a standard binary Merkle tree with domain-separated leaf and interior hashes:

```
leaf_hash(data)         = SHA3-256(0x00 || data)
interior_hash(L, R)     = SHA3-256(0x01 || L || R)
```

Domain separation (prefix 0x00 / 0x01) prevents second-preimage attacks.

---

## 6. Consensus Message Authentication

All consensus messages (proposals, pre-votes, pre-commits) are wrapped in
ML-DSA-65 authenticated envelopes. The signed payload always includes:

- Message type
- Block ID (SHA3-256 of the block header)
- Block height
- BFT round number

This prevents replay attacks across rounds and heights.

---

## 7. Network Envelope Format

```
Envelope {
  Type      : uint8
  Payload   : []byte
  From      : Address (32 bytes)
  Timestamp : int64 (Unix milliseconds)
  Sig       : PQCSignature {
    Scheme    : uint8 (1 = ML-DSA, 2 = SLH-DSA)
    PublicKey : []byte
    Signature : []byte
  }
}
```

The signed bytes are: `Type || Payload || From || Timestamp` (big-endian).

---

## 8. Wallet Key Bundle

Each GXQS wallet contains three PQC key pairs:

| Key | Algorithm | Purpose |
|-----|-----------|---------|
| Signing | ML-DSA-65 | Transaction and message signing |
| Encryption | ML-KEM-768 | Encrypted channel establishment |
| Archival | SLH-DSA-SHAKE-192s | Long-term archival signatures |

---

## 9. Social Recovery

Social recovery uses an M-of-N weighted guardian scheme:

1. The wallet owner pre-registers N guardians with weights w₁…wₙ and a threshold T.
2. To recover access, guardians sign the payload: `SHA3-256("gxqs-recovery" || chainID || old_addr || new_pub_key)`.
3. Recovery is authorised if the total weight of valid signatures ≥ T.

All guardian signatures use ML-DSA-65. The payload includes `chainID` to prevent cross-chain replay attacks.

---

## 10. Crypto-Agility

The `SignatureScheme` byte in `PQCSignature` enables future algorithm migrations:

| Value | Algorithm |
|-------|-----------|
| 0x01 | ML-DSA-65 |
| 0x02 | SLH-DSA-SHAKE-192s |
| 0x03–0xFF | Reserved for future NIST PQC algorithms |

New algorithms can be added without breaking existing addresses, wallets, or consensus.
