# AGENTS.md — `erasure-proof`

Guidance for AI coding agents and autonomous engineering tools working in `ss1738/erasure-proof`.

## Overview

`erasure-proof` (Apache-2.0, Rust 2021, MSRV 1.89) is a standalone CLI and Axum HTTP sidecar for instant crypto-shredding, pseudonymous BLAKE3 MMR audit logging, Ed25519-signed NIST SP 800-88 Rev. 2 disposition certificates, operator-role dual-control, legal holds, epoch-root backup invalidation, and offline auditor evidence bundle verification.

## Module Map (`src/`)

- `crypto_shred.rs` — AES-256-GCM per-record DEK encryption, KEK wrapping, ciphertext commitments, zeroize-on-drop.
- `kms.rs` — `KekProvider` (`local-hyok`, HashiCorp Vault Transit, pure-Rust SigV4 AWS KMS).
- `mmr.rs` — Domain-separated BLAKE3 Merkle Mountain Range accumulator & inclusion proofs.
- `vault.rs` — Retention vault lifecycle, lawful/obligation bases, dual-control state machine, DSAR ticket validation, `parent_ids` lineage.
- `attestation.rs` — Obligation windows, `NegativeProof`, `PostShredVerification`, global framework labels.
- `ledger.rs` — `DispositionEvent`, `DispositionCertificate`, `DispositionLedger`, Ed25519 signing/verification, timestamp anchors.
- `erasure_state.rs` — Erasure requests/deadlines and legal hold state helpers.
- `epoch_root.rs` — Epoch-root key rotation invalidating pre-erasure keystore backups (SQLite `--epoch-root`).
- `store.rs` — Core in-memory engine + 3-way split JSON persistence (`data`, `keystore` mode `0600`, `ledger`).
- `sqlite_store.rs` — 3-way isolated SQLite persistence (`data/data.db`, `keystore/keystore.db` with `secure_delete=ON` + WAL truncate + mode-switch `VACUUM`, `ledger/ledger.db` with WORM abort triggers).
- `timestamp.rs` — Pure-Rust DER RFC 3161 `TimeStampReq`/`TimeStampResp` encoder & verifier.
- `rekor.rs` — Sigstore Rekor v1/v2 anchoring preserving signed log entries.
- `bundle.rs` / `bundle_verify.rs` — Zero-PII Auditor Evidence Bundle export and offline trustless `verify-bundle` checks.
- `operators.rs` — Multi-operator Bearer token parsing and RBAC role enforcement (`app`, `requester`, `approver`, `holds`, `auditor`, `scheduler`).
- `webhook.rs` — Best-effort HMAC-SHA256 (`X-Erasure-Signature`) event webhooks.
- `api.rs` — Axum router, HTTP handlers, HTML certificate & bundle rendering.
- `main.rs` — Clap CLI (`init`, `seal`, `decrypt`, `withdraw`, `request-shred`, `approve-shred`, `cancel-shred`, `place-hold`, `release-hold`, `reconcile-tombstones`, `check-deadlines`, `anchor`, `export-bundle`, `verify-bundle`, `verify`, `root`, `serve`).

## Verification Commands

```bash
cargo clippy --all-targets -- -D warnings
cargo test
```

## Non-Negotiable Invariants

- Never log, persist, or embed plaintext payloads, raw DEKs, or `ERASURE_KEK` in the audit ledger, certificates, bundles, logs, or error strings.
- Never allow a single operator to self-approve a dual-control erasure, regardless of roles.
- Never bypass an active legal hold on any key-destruction path.
- Never allow a vault ID to be reused after sealing or shredding (`409 Conflict`).
- Keep `SECURITY.md` and `README.md` honest about what software can and cannot prove.
- Commit author policy for this repo: `ss1738 <196954366+ss1738@users.noreply.github.com>`.
