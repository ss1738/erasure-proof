//! Verifiable global data-erasure & NIST SP 800-88 attestation engine.

pub mod api;
pub mod attestation;
pub mod bundle;
pub mod bundle_verify;
pub mod crypto_shred;
pub mod demo;
pub mod epoch_root;
pub mod erasure_state;
pub mod kms;
pub mod ledger;
pub mod mmr;
pub mod operators;
pub mod rekor;
pub mod sqlite_store;
pub mod store;
pub mod timestamp;
pub mod vault;
pub mod webhook;

pub use api::{render_certificate_html, router, AppState};
pub use operators::{parse_operator_tokens, Operator, Role};
pub use attestation::{
    AttestationError, AttestationStatus, ErasureAttestation, NegativeProof, ObligationBasis,
    PostShredVerification, SanitizationMethod, SealAttestationParams,
};
pub use bundle::{
    build_evidence_bundle, render_bundle_html, AnchorStatusEntry, AuditorEvidenceBundle,
    BundleSummary, ComplianceFrameworkCheck,
};
pub use crypto_shred::{
    blind_subject, commit_ciphertext, decrypt_with_dek, derive_kek, encrypt_with_new_dek, unwrap_secret,
    wrap_secret, CryptoShredError, DataEncryptionKey, SealedPayload, WrappedSecret,
};
pub use kms::{
    format_amz_date, sign_aws_sigv4, sign_aws_sigv4_with_token, AwsKmsProvider, HyokInfo,
    KekProvider, KekProviderKind,
    KmsError, LocalKekProvider, VaultTransitProvider,
};
pub use ledger::{
    DispositionCertificate, DispositionEvent, DispositionLedger, TimestampAnchor,
    TimestampProvider,
};
pub use mmr::{MMRPosition, MMRProof, MerkleMountainRange};
pub use sqlite_store::{
    compact_and_scrub_keystore, load_sqlite_audit_ledger, load_sqlite_store,
    load_sqlite_store_strict, save_sqlite_store, SqlitePaths,
};
pub use store::{
    keystore_path_for, ledger_path_for, ErasureStore, SealPolicy, StoreError, StorePaths,
};
pub use rekor::anchor_rekor;
pub use timestamp::{
    anchor_rfc3161, build_rfc3161_request, parse_generalized_time,
    parse_rfc3161_response, sha256_digest, verify_anchor_imprint, verify_rfc3161_token_digest,
    ParsedTsaResponse, TimestampError,
};
pub use vault::{
    validate_dsar_ticket_id, LawfulBasis, PendingShredRequest, RetentionVault, SealVaultParams,
    ShredReason, ShredTrigger, VaultError, VaultStatus,
};
pub use webhook::{dispatch_webhook, sign_webhook_payload, WebhookConfig, WebhookPayload};
