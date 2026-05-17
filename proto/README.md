# GXQS Protocol Buffer Schemas — Canonical Source of Truth

This directory contains the **canonical Protobuf schema definitions** for the
entire GXQS ecosystem.  No protocol type shall be defined outside these files.
Wallet and Exployer are **read-only consumers** of the definitions here.

## Directory layout

```
proto/
├── transaction.proto      – Transaction envelope and PQC signature
├── block.proto            – Block header, commit votes, and full blocks
├── consensus.proto        – Consensus protocol messages
└── services/
    ├── wallet.proto       – WalletService (Wallet consumes this)
    └── exployer.proto     – ExployerService (Exployer consumes this)
```

## Generating Go code

Install the required tools:

```sh
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
```

Then run from the repository root:

```sh
protoc \
  --go_out=. --go_opt=paths=source_relative \
  --go-grpc_out=. --go-grpc_opt=paths=source_relative \
  -I proto \
  proto/*.proto proto/services/*.proto
```

Generated files are placed under `proto/gen/` and **must not be edited by
hand**.  Always regenerate from the `.proto` source.

## Versioning

All changes to `.proto` files follow semantic versioning:

| Change type                        | Required bump |
|------------------------------------|---------------|
| Adding optional fields             | MINOR         |
| Renaming / removing fields         | MAJOR         |
| Adding new message or service      | MINOR         |
| Breaking wire-format change        | MAJOR         |

Breaking changes require a new `v2/` sub-directory and MAJOR version bump
across all consumer repositories.
