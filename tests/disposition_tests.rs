use erasure_proof::{
    derive_kek,
    mmr::{hash_leaf, MerkleMountainRange},
    render_certificate_html, router, AppState, AttestationError, AttestationStatus,
    CryptoShredError, DispositionCertificate, DispositionEvent, DispositionLedger,
    ErasureAttestation, ErasureStore, LawfulBasis, ObligationBasis, RetentionVault,
    SanitizationMethod, SealAttestationParams, SealVaultParams, ShredReason, StoreError,
    VaultError, VaultStatus,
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
    assert!(att.check_deadline(200).is_none());

    // Negative proof path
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
        assert!(!MerkleMountainRange::verify(&proof, &[0xFF; 32], &root));
        proof.mmr_size += 1;
        assert!(!MerkleMountainRange::verify(&proof, &leaf, &root));
    }
}

#[test]
fn disposition_certificate_verifies_and_rejects_tampering() {
    let mut ledger = DispositionLedger::new();
    let pos = ledger
        .record(DispositionEvent::ErasureAttested {
            attestation_id: "att-99".into(),
            data_commitment: [0x44; 32],
            subject_ref: [0x55; 32],
            obligation_basis: ObligationBasis::NistProgram,
            method: SanitizationMethod::Purge,
            verification_code: 1,
            attested_at: 42,
        })
        .unwrap();

    let root = ledger.root();
    let mut cert: DispositionCertificate = ledger.issue_certificate(pos.leaf_index).unwrap();
    assert!(cert.verify(&root));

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
    let kek = derive_kek("test-master-kek-secret");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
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

    let mut bad_cert = shred_cert.clone();
    if let Some(ref mut sig) = bad_cert.signature {
        sig[0] ^= 0xFF;
    }
    assert!(!bad_cert.verify(&store.ledger.root()));
}

#[test]
fn html_certificate_renders_and_escapes_fields() {
    let kek = derive_kek("test-master-kek-html");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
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

#[test]
fn store_save_load_roundtrip_wraps_keys_and_rejects_wrong_kek() {
    let dir = std::env::temp_dir().join(format!("ep-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("store.json");

    let kek = derive_kek("correct-kek-passphrase");
    let wrong_kek = derive_kek("wrong-kek-passphrase");
    let subject = *blake3::hash(b"roundtrip-user").as_bytes();

    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    store
        .seal_record(
            "v-rt",
            subject,
            LawfulBasis::Contract,
            ObligationBasis::LgpdArt16,
            b"pii-payload",
            (100, 900),
        )
        .unwrap();
    store.save(&path).unwrap();

    // Plaintext secret and raw KEK must not appear in persisted JSON
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains("pii-payload"));
    assert!(!on_disk.contains("correct-kek-passphrase"));

    // Wrong KEK fails immediately on load
    assert!(ErasureStore::load(&path, wrong_kek).is_err());

    // Correct KEK reloads, decrypts, shreds, and persists shredded state
    let mut reloaded = ErasureStore::load(&path, kek).unwrap();
    assert_eq!(reloaded.decrypt_record("v-rt").unwrap(), b"pii-payload");
    reloaded.withdraw_and_shred("v-rt", subject, 200).unwrap();
    reloaded.save(&path).unwrap();

    let after_shred = ErasureStore::load(&path, kek).unwrap();
    assert!(matches!(
        after_shred.decrypt_record("v-rt"),
        Err(StoreError::Crypto(CryptoShredError::KeyShredded))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

async fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth_header = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let body_str = body.unwrap_or("");
    let content_headers = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_str.len()
        )
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth_header}{content_headers}\r\n{body_str}"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

#[tokio::test]
async fn http_api_auth_and_error_status_codes() {
    let dir = std::env::temp_dir().join(format!("ep-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("api-store.json");

    let kek = derive_kek("api-test-master-kek");
    let store = ErasureStore::new_with_kek(kek).unwrap();
    let token = "super-secret-api-token";
    let app = router(AppState::new(store, path, Some(token.into())));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // /health is public
    let (status, _) = send_http(addr, "GET", "/health", None, None).await;
    assert_eq!(status, 200);

    // Protected route rejects missing or wrong token
    let (status, _) = send_http(addr, "GET", "/root", None, None).await;
    assert_eq!(status, 401);
    let (status, _) = send_http(addr, "GET", "/root", Some("wrong"), None).await;
    assert_eq!(status, 401);

    // Missing vault -> 404
    let (status, _) = send_http(addr, "GET", "/vaults/nope/decrypt", Some(token), None).await;
    assert_eq!(status, 404);

    // Seal -> 200, Decrypt -> 200, Withdraw -> 200, Decrypt after shred -> 410 Gone
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some(token),
        Some(r#"{"id":"h1","subject":"alice","ttl_secs":3600,"data":"secret-msg"}"#),
    )
    .await;
    assert_eq!(status, 200);

    let (status, body) = send_http(addr, "GET", "/vaults/h1/decrypt", Some(token), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("secret-msg"));

    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/h1/withdraw",
        Some(token),
        Some(r#"{"by":"alice"}"#),
    )
    .await;
    assert_eq!(status, 200);

    let (status, _) = send_http(addr, "GET", "/vaults/h1/decrypt", Some(token), None).await;
    assert_eq!(status, 410);

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
