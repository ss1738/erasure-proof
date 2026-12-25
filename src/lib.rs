//! Verifiable GDPR Art. 17 / NIST SP 800-88 erasure attestation engine.
//!
//! Extracted from EvaporChain's `GdprVault`, `ErasureAttestation`, and
//! domain-separated BLAKE3 `MerkleMountainRange` accumulator — stripped of
//! consensus, P2P, and VM overhead.

pub mod api;
pub mod attestation;
pub mod crypto_shred;
pub mod ledger;
pub mod mmr;
pub mod store;
pub mod vault;

pub use api::{render_certificate_html, router, AppState};
pub use attestation::{
    AttestationError, AttestationStatus, ErasureAttestation, NegativeProof, ObligationBasis,
    SanitizationMethod, SealAttestationParams,
};
pub use crypto_shred::{
    commit_ciphertext, decrypt_with_dek, encrypt_with_new_dek, CryptoShredError, DataEncryptionKey,
    SealedPayload,
};
pub use ledger::{DispositionCertificate, DispositionEvent, DispositionLedger};
pub use mmr::{MMRPosition, MMRProof, MerkleMountainRange};
pub use store::{ErasureStore, StoreError};
pub use vault::{
    LawfulBasis, RetentionVault, SealVaultParams, ShredReason, ShredTrigger, VaultError,
    VaultStatus,
};
