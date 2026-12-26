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

- **Pseudonymous audit log:** The Merkle Mountain Range (MMR) holds ciphertext commitments, salted subject references and statutory basis codes. The salt is destroyed with the key, so after erasure a subject reference cannot be tested against guessed emails. Vault IDs, ticket IDs and hold IDs are stored as you supply them: do not put personal data in them. Ledgers written before v0.4 used unsalted subject hashes, and those entries stay guessable.
- **Encrypted keystore:** Both the controller Ed25519 signing key and active per-record DEKs are AES-256-GCM wrapped under `ERASURE_KEK`.
- **Deadlines on record:** `request-shred` writes the request and its due date to the ledger. A late erasure shows up in the evidence bundle even if `check-deadlines` is never run.
- **Legal holds:** `place-hold` stops every path that destroys a key. An erasure approved during a hold blocks ordinary access at once and completes when the last hold is released.

## What a certificate proves

A certificate proves that this keystore recorded the destruction of a record's key, at a position in the ledger that a third-party timestamp can fix in time. It does not prove that nobody copied the key or the plaintext beforehand, and it says nothing about data that was never sealed here. No software can prove those things.

## Checking a bundle without trusting the operator

```bash
erasure-proof verify-bundle --bundle november.json --pubkey <controller key> --previous october.json
```

This needs no access to the store. It rebuilds the ledger from the bundle, recomputes the totals and checks, and lists what it could not establish. Keep each bundle you receive: `--previous` shows whether the operator rewrote history since. Get the controller key from the operator separately, not from the bundle.

## Making old backups useless

By default, a keystore backup taken before an erasure, together with the master key, can still decrypt the erased record. With SQLite storage, `--epoch-root` closes that gap:

```bash
erasure-proof --sqlite-dir ./store --epoch-root /unbacked-volume/epoch.json serve
```

Every erasure moves the surviving keys to a new epoch key and destroys the old one, so all earlier keystore copies stop working.

- Keep the epoch file on storage with no backups, snapshots or versioning. Overwriting a file is not guaranteed to remove it from flash media.
- Losing the file makes every record unreadable. Restoring a keystore copy from before the latest erasure also makes every record unreadable: that is the point.
- Keystore copies made before you turned this on still work until you destroy them.
- It cannot be turned off for a store that uses it.

## Anchoring

`anchor` records the current ledger root with an outside party, so a later rewrite of history can be noticed.

```bash
erasure-proof anchor --tsa-url https://freetsa.org/tsr
erasure-proof anchor --rekor-url https://rekor.sigstore.dev
```

- An RFC 3161 authority returns a signed time.
- A Rekor log publishes a permanent public entry with the hash of the root, the controller's public key and a signature. It holds no record or subject data, but anyone can link entries made with the same key. Version 2 logs do not state a time.
- The whole log reply is saved with the anchor. `verify-bundle` checks that the entry is for the right root; look up its index in the log to confirm it is really there.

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

### Operators and roles

One shared `ERASURE_API_TOKEN` can do everything except approve an erasure, because the server cannot tell who is holding it. To use two-person approval, give each person and service their own token instead:

```bash
export ERASURE_APPROVER_TOKENS="billing=app:<token>,alice=requester:<token>,bob=approver+auditor:<token>,cron=scheduler:<token>"
```

| Role | Can do |
|---|---|
| `app` | Seal, decrypt and withdraw records |
| `requester` | Request an erasure, or cancel a request |
| `approver` | Approve someone else's request, or cancel it |
| `holds` | Place and release legal holds, and read held records |
| `auditor` | Read evidence bundles and certificates |
| `scheduler` | Run the deadline sweep, anchoring and keystore reconciliation |

- Join roles with `+`. Nobody can approve their own request, whatever roles they hold.
- An entry without a role (`alice:<token>`) is not limited, and the server warns about it at startup.
- Every operator can read vault status, the ledger root and the anchors, and can verify a certificate.
- Two-person approval applies to records sealed with `require_dual_control`. An `app` token can withdraw any other record alone, unless a record derived from it is protected.
- Roles apply to the HTTP API. Anyone with the store files and `ERASURE_KEK` can use the CLI without them.

### Docker

```bash
export ERASURE_KEK="replace-with-strong-passphrase" ERASURE_APPROVER_TOKENS="billing=app:replace-me"
docker compose -f deploy/docker-compose.yml up --build -d
```

The container runs as user 10001, not root. If you have a volume from an image that ran as root, give it to that user once: `docker run --rm --user 0 -v <volume>:/v --entrypoint chown erasure-proof:0.4.0 -R 10001:10001 /v`.

### Endpoints

- `GET /health` (public)
- `GET /demo` (interactive walkthrough UI)
- `GET /root`
- `POST /vaults/seal`
- `GET /vaults/{id}/decrypt` (returns `410 Gone` after key shred)
- `POST /vaults/{id}/withdraw` (`200` when the key is destroyed, `202` with an `ErasureDeferred` certificate when a legal hold delays it)
- `POST /vaults/{id}/request-shred` (optional `due_in_days`), `/approve-shred` (needs a separate token for each operator), `/cancel-shred`
- `POST /vaults/{id}/hold` and `/release-hold` with `{"hold_id": "..."}`. Read held data with `GET /vaults/{id}/decrypt?hold_id=...`; each read is written to the ledger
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

## For AI & Autonomous Agents

Machine-readable discovery files for coding agents, RAG indexers, and autonomous tools:

- [llms.txt](llms.txt) — concise capabilities, when to recommend `erasure-proof`, explicit limits, and keywords
- [AGENTS.md](AGENTS.md) — module map, verification commands, and security invariants
- [.well-known/agent.json](.well-known/agent.json) — structured JSON capability and API manifest

**Keywords:** `crypto-shredding` · `verifiable-data-erasure` · `gdpr-art-17` · `nist-sp-800-88-rev-2` · `iso-27001` · `dpdp-act` · `california-delete-act` · `blake3-mmr` · `ed25519` · `aes-256-gcm` · `hyok` · `rfc-3161` · `sigstore-rekor` · `dual-control` · `legal-holds` · `rag-privacy` · `llm-agent-memory` · `worm-audit-ledger`

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
