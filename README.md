# erasure-proof

![erasure-proof](assets/og-card.jpg)

`erasure-proof` is a standalone Rust CLI and HTTP sidecar for **crypto-shredding** and **verifiable data deletion** (ISO/IEC 27001, NIST SP 800-88, EU/UK GDPR Art. 17, India DPDP, US CCPA/HIPAA, Brazil LGPD, Canada PIPEDA, Singapore PDPA, Japan APPI).

## Live Simulation & Proof

https://github.com/ss1738/erasure-proof/raw/main/assets/demo-simulation.mp4

![Live simulation state after consent withdrawal and MMR proof verification](assets/demo-final.png)

## How it works

```
App payload ──▶ encrypt with fresh 256-bit DEK (AES-256-GCM)
                    │
                    ├──▶ wrap DEK under master KEK (ERASURE_KEK)
                    └──▶ record zero-PII commitment in BLAKE3 MMR
                                │
User requests deletion / TTL expires
                    │
                    ├──▶ delete wrapped DEK (ciphertext unrecoverable, HTTP 410)
                    └──▶ emit Ed25519 + MMR Disposition Certificate (JSON / HTML)
```

- **No PII in the audit log:** Only 32-byte ciphertext commitments, subject hashes, and statutory basis codes are appended to the Merkle Mountain Range (MMR).
- **Encrypted keystore:** Both the controller Ed25519 signing key and active per-record DEKs are AES-256-GCM wrapped under `ERASURE_KEK`.
- **Negative proofs:** If an erasure obligation deadline passes without an attestation, `check-deadlines` emits an `ObligationMissed` event.

## Quickstart (CLI)

```bash
export ERASURE_KEK="replace-with-strong-passphrase"

# 1. Initialize KEK-wrapped keystore and MMR ledger
cargo run -- --state store.json init

# 2. Encrypt and seal a record
#    Frameworks: iso27001, gdpr, dpdp, ccpa, hipaa, lgpd, pipeda, pdpa, appi, nist
cargo run -- --state store.json seal \
  --id user-101 \
  --subject alice@example.com \
  --obligation dpdp \
  --ttl 3600 \
  --data "sensitive-record"

# 3. Decrypt while active
cargo run -- --state store.json decrypt --id user-101

# 4. Withdraw consent -> deletes DEK and writes signed certificate
cargo run -- --state store.json withdraw --id user-101 --by alice@example.com --cert-out cert.json

# 5. Independently verify certificate against MMR root
ROOT=$(cargo run --quiet -- --state store.json root)
cargo run -- --state store.json verify --cert cert.json --root "$ROOT"
```

## HTTP API Sidecar

```bash
export ERASURE_KEK="replace-with-strong-passphrase"
export ERASURE_API_TOKEN="replace-with-bearer-token"

cargo run -- --state store.json serve --bind 0.0.0.0:8080
```

Open `http://127.0.0.1:8080/demo` for the interactive walkthrough UI.

### Endpoints

- `GET /health` (public)
- `GET /demo` (interactive walkthrough UI)
- `GET /root`
- `POST /vaults/seal`
- `GET /vaults/{id}/decrypt` (returns `410 Gone` after key shred)
- `POST /vaults/{id}/withdraw`
- `POST /deadlines/check` (run this on a schedule: the server has no timer, so expired records stop decrypting at once but their DEKs are destroyed by this call)
- `POST /verify`
- `GET /certificates/{leaf_index}`
- `GET /certificates/{leaf_index}/html`
- `GET /audit/bundle` and `GET /audit/bundle/html` (optional `?dsar_ticket=`)
- `POST /anchor`, `GET /anchors`

Vault IDs are single-use. Sealing an ID that was used before returns `409`, even after it was shredded.

## Verification

Run the tests and lints:

```bash
cargo clippy --all-targets -- -D warnings
cargo test
```
