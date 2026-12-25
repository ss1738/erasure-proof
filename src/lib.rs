//! Verifiable global data-erasure & NIST SP 800-88 attestation engine.

pub mod api;
pub mod attestation;
pub mod crypto_shred;
pub mod demo;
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
    commit_ciphertext, decrypt_with_dek, derive_kek, encrypt_with_new_dek, unwrap_secret,
    wrap_secret, CryptoShredError, DataEncryptionKey, SealedPayload, WrappedSecret,
};
pub use ledger::{DispositionCertificate, DispositionEvent, DispositionLedger};
pub use mmr::{MMRPosition, MMRProof, MerkleMountainRange};
pub use store::{ErasureStore, StoreError};
pub use vault::{
    LawfulBasis, RetentionVault, SealVaultParams, ShredReason, ShredTrigger, VaultError,
    VaultStatus,
};
