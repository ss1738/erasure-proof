# Changelog

## 0.4.0 (2026-12-26)

### Changed in ways that can break a setup
- Approving an erasure over HTTP needs a separate token for each operator (`ERASURE_APPROVER_TOKENS`). The shared `ERASURE_API_TOKEN` can no longer approve.
- Withdrawing a record is refused while a record derived from it still needs two-person approval.
- The container runs as user 10001 instead of root. The README has the command for existing volumes.
- Building needs Rust 1.89 or later.

### Added
- Roles for operator tokens: `app`, `requester`, `approver`, `holds`, `auditor`, `scheduler`.
- Separate stores for ciphertexts, keys and the ledger, as JSON files or SQLite.
- Two-person erasure, due dates in the ledger, legal holds, and erasure of derived records.
- `--epoch-root`, which makes keystore copies taken before an erasure unusable.
- Evidence bundles, and `verify-bundle` to check them offline.
- Anchoring with RFC 3161 authorities and Rekor logs.
- Key wrapping with Vault Transit or AWS KMS. Tested against mock servers only.
- Apache-2.0 licence and a security policy.
- Compose and Kubernetes files, Python and TypeScript clients, and CI.

### Security
- Ledger subject references are salted, and the salt is destroyed with the key. Entries written by 0.1 stay unsalted.
- SQLite updated for CVE-2026-119375 (RUSTSEC-2026-0459) and curve25519-dalek for RUSTSEC-2026-0620.

## 0.1.0

- First version: per-record keys, a BLAKE3 Merkle Mountain Range ledger and signed certificates.
