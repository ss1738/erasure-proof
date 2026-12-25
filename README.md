# erasure-proof

Verifiable **GDPR Art. 17** & **NIST SP 800-88** crypto-shredding and disposition attestation engine.

Holds **zero personal data** in its audit log — only 32-byte ciphertext commitments, subject hashes, lawful-basis codes, and an append-only **BLAKE3 Merkle Mountain Range (MMR)** with **Ed25519-signed** inclusion certificates.

## Features

- **Envelope Crypto-Shredding (`src/crypto_shred.rs`):** Per-record 256-bit AES-256-GCM Data Encryption Key (DEK), zeroized and deleted on erasure trigger.
- **GDPR Retention Vault (`src/vault.rs`):** One-shot controller seal, dual-keyed `withdraw_consent` (data subject or controller), retention-extension guard once erasure is forced, and natural-deadline evaluation.
- **NIST SP 800-88 Attestation & Negative Proofs (`src/attestation.rs`):** Tracks `CryptoShred`, `Clear`, `Purge`, `Destroy`, and `MlUnlearn` obligations and emits tamper-evident `NegativeProof` events if a deadline lapses un-attested.
- **Tamper-Evident MMR Ledger (`src/mmr.rs`, `src/ledger.rs`):** Domain-separated BLAKE3 MMR (`LEAF_DST`, `MMR_NODE_DST`), strict `mmr_size` validation, `O(log n)` inclusion proofs, and Ed25519-signed JSON / printable HTML certificates.
- **CLI & HTTP Sidecar (`src/main.rs`, `src/api.rs`):** Standalone `clap` CLI and Axum REST API.

## Quickstart (CLI)

```bash
# 1. Initialize keystore + MMR ledger
cargo run -- --state store.json init

# 2. Encrypt & seal a record (1-hour retention TTL)
cargo run -- --state store.json seal --id v1 --subject alice --ttl 3600 --data "sensitive-record"

# 3. Decrypt while active
cargo run -- --state store.json decrypt --id v1

# 4. Subject withdraws consent -> DEK is zeroized & deleted, signed cert emitted
cargo run -- --state store.json withdraw --id v1 --by alice --cert-out cert.json

# 5. Independently verify certificate against MMR root
ROOT=$(cargo run --quiet -- --state store.json root)
cargo run -- --state store.json verify --cert cert.json --root "$ROOT"
```

## HTTP API Sidecar

```bash
cargo run -- --state store.json serve --bind 127.0.0.1:8080
```

Endpoints:
- `GET /health` · `GET /root`
- `POST /vaults/seal` · `GET /vaults/{id}/decrypt` · `POST /vaults/{id}/withdraw`
- `POST /deadlines/check` · `POST /verify`
- `GET /certificates/{leaf_index}` · `GET /certificates/{leaf_index}/html`

## Tests

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
