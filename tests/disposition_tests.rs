use erasure_proof::{
    mmr::{hash_leaf, MerkleMountainRange},
    AttestationError, AttestationStatus, DispositionCertificate, DispositionEvent,
    DispositionLedger, ErasureAttestation, LawfulBasis, ObligationBasis, RetentionVault,
    SanitizationMethod, SealAttestationParams, SealVaultParams, ShredReason, VaultError,
    VaultStatus,
};

#[test]
fn vault_lifecycle_and_consent_withdrawal_invariants() {
    let controller = [0xAAu8; 32];
    let subject = [0xBBu8; 32];
    let stranger = [0xCCu8; 32];
    let ct_commit = [0x11u8; 32];

    let mut vault = RetentionVault::new("v-1", controller);
    assert_eq!(vault.status(), VaultStatus::Unsealed);

    // Stranger cannot seal
    assert_eq!(
        vault.seal(
            stranger,
            SealVaultParams {
                ct_commitment: ct_commit,
                subject_ref: subject,
                lawful_basis: LawfulBasis::Consent,
                obligation_basis: ObligationBasis::GdprArt17,
                now: 10,
                expires_at: 100,
            }
        ),
        Err(VaultError::UnauthorizedController)
    );

    // Controller seals once
    vault
        .seal(
            controller,
            SealVaultParams {
                ct_commitment: ct_commit,
                subject_ref: subject,
                lawful_basis: LawfulBasis::Consent,
                obligation_basis: ObligationBasis::GdprArt17,
                now: 10,
                expires_at: 100,
            },
        )
        .unwrap();
    assert_eq!(vault.status(), VaultStatus::Sealed);
    assert_eq!(
        vault.seal(
            controller,
            SealVaultParams {
                ct_commitment: ct_commit,
                subject_ref: subject,
                lawful_basis: LawfulBasis::Consent,
                obligation_basis: ObligationBasis::GdprArt17,
                now: 10,
                expires_at: 100,
            }
        ),
        Err(VaultError::AlreadySealed)
    );

    // Controller can extend before withdrawal
    vault.extend_retention(controller, 200).unwrap();

    // Stranger cannot withdraw consent
    assert_eq!(
        vault.withdraw_consent(stranger, 50),
        Err(VaultError::UnauthorizedErasureRequester)
    );

    // Subject withdraws consent (Art. 7(3))
    let trigger = vault.withdraw_consent(subject, 50).unwrap();
    assert_eq!(trigger.reason, ShredReason::ConsentWithdrawn);
    assert_eq!(vault.status(), VaultStatus::ErasureForced);

    // Controller cannot silently override subject's withdrawal via extend_retention
    assert_eq!(
        vault.extend_retention(controller, 300),
        Err(VaultError::ErasureAlreadyForced)
    );
}

#[test]
fn vault_natural_deadline_triggers_shred() {
    let controller = [0xAAu8; 32];
    let subject = [0xBBu8; 32];
    let ct_commit = [0x22u8; 32];

    let mut vault = RetentionVault::new("v-2", controller);
    vault
        .seal(
            controller,
            SealVaultParams {
                ct_commitment: ct_commit,
                subject_ref: subject,
                lawful_basis: LawfulBasis::Contract,
                obligation_basis: ObligationBasis::Iso27001,
                now: 10,
                expires_at: 100,
            },
        )
        .unwrap();

    assert!(vault.evaluate_deadline(99).is_none());
    let trigger = vault.evaluate_deadline(100).expect("deadline reached");
    assert_eq!(trigger.reason, ShredReason::NaturalDeadline);
    assert_eq!(vault.status(), VaultStatus::Evaporated);
    assert!(vault.evaluate_deadline(101).is_none());
}

#[test]
fn attestation_positive_and_negative_proof_paths() {
    let controller = [0xAAu8; 32];
    let subject = [0xBBu8; 32];
    let stranger = [0xCCu8; 32];
    let data_ref = [0x33u8; 32];

    // Positive path
    let mut att = ErasureAttestation::new("a-1", controller);
    assert_eq!(att.status(), AttestationStatus::NotOpened);
    att.seal(
        controller,
        SealAttestationParams {
            data_commitment: data_ref,
            subject_ref: subject,
            obligation_basis: ObligationBasis::GdprArt17,
            method: SanitizationMethod::MlUnlearn,
            now: 10,
            deadline: 100,
        },
    )
    .unwrap();
    assert_eq!(att.status(), AttestationStatus::Open);

    assert_eq!(
        att.attest_erasure(stranger, 1, 50),
        Err(AttestationError::UnauthorizedController)
    );
    assert_eq!(
        att.attest_erasure(controller, 0, 50),
        Err(AttestationError::InvalidVerificationCode)
    );

    att.attest_erasure(controller, 1, 50).unwrap();
    assert_eq!(att.status(), AttestationStatus::Attested);
    // Attested window past deadline emits NO negative proof
    assert!(att.check_deadline(200).is_none());

    // Negative proof path (deadline lapsed un-attested)
    let mut missed = ErasureAttestation::new("a-2", controller);
    missed
        .seal(
            controller,
            SealAttestationParams {
                data_commitment: data_ref,
                subject_ref: subject,
                obligation_basis: ObligationBasis::CcpaAb1008,
                method: SanitizationMethod::CryptoShred,
                now: 10,
                deadline: 100,
            },
        )
        .unwrap();
    assert!(missed.check_deadline(99).is_none());
    let neg = missed.check_deadline(100).expect("negative proof emitted");
    assert_eq!(neg.deadline_epoch, 100);
    assert_eq!(missed.status(), AttestationStatus::LapsedUnattested);
    assert_eq!(
        missed.attest_erasure(controller, 1, 101),
        Err(AttestationError::WindowLapsed)
    );
}

#[test]
fn mmr_inclusion_proof_and_tamper_resistance() {
    let mut mmr = MerkleMountainRange::new();
    let leaves: Vec<[u8; 32]> = (0..11u8).map(|i| hash_leaf(&[i])).collect();
    for &leaf in &leaves {
        mmr.append(leaf);
    }
    let root = mmr.root();

    for (i, &leaf) in leaves.iter().enumerate() {
        let mut proof = mmr.prove(i as u64).unwrap();
        assert!(MerkleMountainRange::verify(&proof, &leaf, &root));

        // Wrong leaf fails
        assert!(!MerkleMountainRange::verify(&proof, &[0xFF; 32], &root));

        // H-3 forged mmr_size fails
        proof.mmr_size += 1;
        assert!(!MerkleMountainRange::verify(&proof, &leaf, &root));
    }
}

#[test]
fn disposition_certificate_verifies_and_rejects_tampering() {
    let mut ledger = DispositionLedger::new();
    let pos = ledger.record(DispositionEvent::ErasureAttested {
        attestation_id: "att-99".into(),
        data_commitment: [0x44; 32],
        subject_ref: [0x55; 32],
        obligation_basis: ObligationBasis::NistProgram,
        method: SanitizationMethod::Purge,
        verification_code: 1,
        attested_at: 42,
    });

    let root = ledger.root();
    let mut cert: DispositionCertificate = ledger.issue_certificate(pos.leaf_index).unwrap();
    assert!(cert.verify(&root));

    // Tampering with event payload invalidates certificate
    if let DispositionEvent::ErasureAttested {
        ref mut attested_at,
        ..
    } = cert.event
    {
        *attested_at = 999;
    }
    assert!(!cert.verify(&root));
}

#[test]
fn envelope_crypto_shred_and_signed_certificate_flow() {
    use erasure_proof::{CryptoShredError, ErasureStore, StoreError};

    let mut store = ErasureStore::new_random();
    let subject = *blake3::hash(b"user-42").as_bytes();
    let secret = b"sensitive-kyc-passport-bytes";

    let seal_cert = store
        .seal_record(
            "v-kyc-42",
            subject,
            LawfulBasis::Consent,
            ObligationBasis::DpdpAct,
            secret,
            (100, 500),
        )
        .unwrap();
    assert!(seal_cert.verify(&store.ledger.root()));
    assert_eq!(store.decrypt_record("v-kyc-42").unwrap(), secret);

    // Subject withdraws consent -> DEK is shredded, ciphertext unrecoverable
    let shred_cert = store.withdraw_and_shred("v-kyc-42", subject, 200).unwrap();
    assert!(shred_cert.verify(&store.ledger.root()));
    assert!(matches!(
        shred_cert.event,
        DispositionEvent::ErasureAttested {
            obligation_basis: ObligationBasis::DpdpAct,
            ..
        }
    ));
    assert!(matches!(
        store.decrypt_record("v-kyc-42"),
        Err(StoreError::Crypto(CryptoShredError::KeyShredded))
    ));

    // Tampering with Ed25519 signature invalidates certificate
    let mut bad_cert = shred_cert.clone();
    if let Some(ref mut sig) = bad_cert.signature {
        sig[0] ^= 0xFF;
    }
    assert!(!bad_cert.verify(&store.ledger.root()));
}

#[test]
fn html_certificate_renders_and_escapes_fields() {
    use erasure_proof::{render_certificate_html, ErasureStore};

    let mut store = ErasureStore::new_random();
    let subject = *blake3::hash(b"user-html").as_bytes();
    let cert = store
        .seal_record(
            "v-<script>",
            subject,
            LawfulBasis::Consent,
            ObligationBasis::Iso27001,
            b"abc",
            (10, 20),
        )
        .unwrap();
    let html = render_certificate_html(&cert);
    assert!(html.contains("Retention Vault Sealed"));
    assert!(html.contains("v-&lt;script&gt;"));
    assert!(!html.contains("<script>"));
}
