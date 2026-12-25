use ed25519_dalek::{Signer, SigningKey};
use erasure_proof::{
    build_rfc3161_request, derive_kek, format_amz_date,
    mmr::{hash_leaf, MerkleMountainRange},
    parse_generalized_time, parse_operator_tokens, parse_rfc3161_response, render_certificate_html,
    router, sha256_digest, sign_aws_sigv4, sign_webhook_payload, verify_anchor_imprint, AppState,
    AttestationError, AttestationStatus, CryptoShredError, DispositionCertificate,
    DispositionEvent, DispositionLedger, ErasureAttestation, ErasureStore, KekProvider,
    KekProviderKind, LawfulBasis, LocalKekProvider, ObligationBasis, RetentionVault,
    SanitizationMethod, SealAttestationParams, SealPolicy, SealVaultParams, ShredReason,
    StoreError, StorePaths, TimestampAnchor, TimestampProvider, VaultError, VaultStatus,
};

#[test]
fn vault_lifecycle_and_consent_withdrawal_invariants() {
    let controller = [0xAAu8; 32];
    let subject = [0xBBu8; 32];
    let stranger = [0xCCu8; 32];
    let ct_commit = [0x11u8; 32];

    let mut vault = RetentionVault::new("v-1", controller);
    assert_eq!(vault.status(), VaultStatus::Unsealed);

    let params = SealVaultParams {
        ct_commitment: ct_commit,
        subject_ref: subject,
        lawful_basis: LawfulBasis::Consent,
        obligation_basis: ObligationBasis::GdprArt17,
        require_dual_control: false,
        require_dsar_ticket: false,
        now: 10,
        expires_at: 100,
    };

    // Stranger cannot seal
    assert_eq!(
        vault.seal(stranger, params),
        Err(VaultError::UnauthorizedController)
    );

    // Controller seals once
    vault.seal(controller, params).unwrap();
    assert_eq!(vault.status(), VaultStatus::Sealed);
    assert_eq!(
        vault.seal(controller, params),
        Err(VaultError::AlreadySealed)
    );

    // Controller can extend before withdrawal
    vault.extend_retention(controller, 200).unwrap();

    // Stranger cannot withdraw consent
    assert_eq!(
        vault.withdraw_consent(stranger, None, 50),
        Err(VaultError::UnauthorizedErasureRequester)
    );

    // Subject withdraws consent (Art. 7(3))
    let trigger = vault
        .withdraw_consent(subject, Some("GDPR-2026-0412".into()), 50)
        .unwrap();
    assert_eq!(trigger.reason, ShredReason::ConsentWithdrawn);
    assert_eq!(trigger.dsar_ticket_id.as_deref(), Some("GDPR-2026-0412"));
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
                require_dual_control: false,
                require_dsar_ticket: false,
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
fn dual_control_and_mandatory_dsar_ticket_invariants() {
    let controller = [0xAAu8; 32];
    let subject = [0xBBu8; 32];
    let op_alice = [0x11u8; 32];
    let op_bob = [0x22u8; 32];

    let mut vault = RetentionVault::new("v-dc", controller);
    vault
        .seal(
            controller,
            SealVaultParams {
                ct_commitment: [0x99u8; 32],
                subject_ref: subject,
                lawful_basis: LawfulBasis::Consent,
                obligation_basis: ObligationBasis::GdprArt17,
                require_dual_control: true,
                require_dsar_ticket: true,
                now: 10,
                expires_at: 1000,
            },
        )
        .unwrap();

    // Single-step withdraw is blocked
    assert_eq!(
        vault.withdraw_consent(controller, Some("GDPR-2026-0001".into()), 20),
        Err(VaultError::DualControlRequired)
    );

    // Missing or invalid DSAR ticket is rejected
    assert_eq!(
        vault.request_shred(op_alice, None, 20),
        Err(VaultError::DsarTicketRequired)
    );
    assert_eq!(
        vault.request_shred(op_alice, Some("   ".into()), 20),
        Err(VaultError::InvalidDsarTicket)
    );

    // Valid step 1
    vault
        .request_shred(op_alice, Some(" GDPR-2026-0412 ".into()), 20)
        .unwrap();

    // Self-approval blocked
    assert_eq!(
        vault.approve_shred(op_alice, 25),
        Err(VaultError::DualControlSameApprover)
    );

    // Distinct approver succeeds with trimmed ticket ID and actor hashes
    let trigger = vault.approve_shred(op_bob, 30).unwrap();
    assert_eq!(trigger.dsar_ticket_id.as_deref(), Some("GDPR-2026-0412"));
    assert_eq!(trigger.requested_by, Some(op_alice));
    assert_eq!(trigger.approved_by, Some(op_bob));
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
            dsar_ticket_id: Some("NIST-2026-0099".into()),
            requested_by: Some([0x11; 32]),
            approved_by: Some([0x22; 32]),
            verification_code: 1,
            post_shred_verification: None,
            attested_at: 42,
        })
        .unwrap();

    let root = ledger.root();
    let mut cert: DispositionCertificate = ledger.issue_certificate(pos.leaf_index).unwrap();
    assert_eq!(cert.tool_version, env!("CARGO_PKG_VERSION"));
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
fn envelope_crypto_shred_embeds_post_shred_verification_and_signed_cert() {
    let kek = derive_kek("test-master-kek-secret");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    let subject = *blake3::hash(b"user-42").as_bytes();
    let secret = b"sensitive-kyc-passport-bytes";

    let seal_cert = store
        .seal_record(
            "v-kyc-42",
            subject,
            SealPolicy {
                lawful_basis: LawfulBasis::Consent,
                obligation_basis: ObligationBasis::DpdpAct,
                require_dual_control: false,
                require_dsar_ticket: true,
            },
            secret,
            (100, 500),
        )
        .unwrap();
    assert!(seal_cert.verify(&store.ledger.root()));
    assert_eq!(store.decrypt_record("v-kyc-42").unwrap(), secret);

    let shred_cert = store
        .withdraw_and_shred("v-kyc-42", subject, Some("DPDP-2026-0042".into()), 200)
        .unwrap();
    assert!(shred_cert.verify(&store.ledger.root()));

    match &shred_cert.event {
        DispositionEvent::ErasureAttested {
            obligation_basis,
            dsar_ticket_id,
            post_shred_verification,
            verification_code,
            ..
        } => {
            assert_eq!(*obligation_basis, ObligationBasis::DpdpAct);
            assert_eq!(dsar_ticket_id.as_deref(), Some("DPDP-2026-0042"));
            assert_eq!(*verification_code, 1);
            let psv = post_shred_verification.as_ref().expect("post-shred test embedded");
            assert!(psv.passed());
            assert!(psv.ciphertext_intact);
            assert!(psv.keystore_entry_absent);
            assert!(psv.decrypt_returned_key_shredded);
            assert!(psv.random_dek_rejected);
        }
        other => panic!("expected ErasureAttested, got {other:?}"),
    }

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
fn three_way_split_and_backup_resurrection_defense() {
    let dir = std::env::temp_dir().join(format!("ep-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("store.json");
    let paths = StorePaths::from_base(&path);

    let kek = derive_kek("correct-kek-passphrase");
    let wrong_kek = derive_kek("wrong-kek-passphrase");
    let subject = *blake3::hash(b"roundtrip-user").as_bytes();

    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    store
        .seal_record(
            "v-rt",
            subject,
            SealPolicy {
                lawful_basis: LawfulBasis::Contract,
                obligation_basis: ObligationBasis::LgpdArt16,
                require_dual_control: false,
                require_dsar_ticket: false,
            },
            b"pii-payload",
            (100, 900),
        )
        .unwrap();
    store.save_to_paths(&paths).unwrap();

    // Verify physical 3-way separation and policy markers
    let data_json = std::fs::read_to_string(&paths.data_path).unwrap();
    let ks_json = std::fs::read_to_string(&paths.keystore_path).unwrap();
    let ledger_json = std::fs::read_to_string(&paths.ledger_path).unwrap();

    assert!(!data_json.contains("pii-payload"));
    assert!(!data_json.contains("wrapped_deks"));
    assert!(!data_json.contains("\"mmr\""));
    assert!(ks_json.contains("DO_NOT_BACKUP_TO_WORM"));
    assert!(!ks_json.contains("pii-payload"));
    assert!(ledger_json.contains("WORM_ARCHIVE_FOREVER"));
    assert!(!ledger_json.contains("wrapped_deks"));
    assert!(!ledger_json.contains("ciphertext"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&paths.keystore_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Wrong KEK fails immediately
    assert!(ErasureStore::load_from_paths(&paths, wrong_kek).is_err());

    // Snapshot stale keystore BEFORE shred (simulates Friday backup!)
    let stale_keystore_snapshot = std::fs::read(&paths.keystore_path).unwrap();

    // Shred record and persist
    let mut reloaded = ErasureStore::load_from_paths(&paths, kek).unwrap();
    assert_eq!(reloaded.decrypt_record("v-rt").unwrap(), b"pii-payload");
    reloaded
        .withdraw_and_shred("v-rt", subject, Some("LGPD-2026-101".into()), 200)
        .unwrap();
    reloaded.save_to_paths(&paths).unwrap();

    // CHAOS TEST: restore stale pre-shred keystore snapshot!
    std::fs::write(&paths.keystore_path, &stale_keystore_snapshot).unwrap();

    // Strict loader must detect resurrection attempt
    assert!(matches!(
        ErasureStore::load_strict(&paths, kek),
        Err(StoreError::ResurrectionBlocked(_))
    ));

    // Standard loader must scrub the resurrected DEK immediately against WORM ledger
    let after_restore = ErasureStore::load_from_paths(&paths, kek).unwrap();
    assert_eq!(after_restore.resurrections_blocked, vec!["v-rt".to_string()]);
    assert!(matches!(
        after_restore.decrypt_record("v-rt"),
        Err(StoreError::Crypto(CryptoShredError::KeyShredded))
    ));

    // Audit ledger remains readable even after keystore is completely destroyed!
    std::fs::remove_file(&paths.keystore_path).unwrap();
    let audit_ledger = ErasureStore::load_audit_ledger(&paths.data_path).unwrap();
    assert_eq!(audit_ledger.len(), 3);
    assert!(audit_ledger.controller_pubkey.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lineage_cascade_shreds_derived_child_vaults() {
    let kek = derive_kek("lineage-test-master-kek");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    let subject = *blake3::hash(b"user-ai").as_bytes();
    let policy = SealPolicy::default();

    store
        .seal_record("turn-1", subject, policy, b"raw user chat", (10, 900))
        .unwrap();
    store
        .seal_record("summary-1", subject, policy, b"derived summary", (11, 900))
        .unwrap();
    store
        .set_parent_ids("summary-1", vec!["turn-1".into()])
        .unwrap();
    store
        .seal_record("embed-1", subject, policy, b"derived vector", (12, 900))
        .unwrap();
    store
        .set_parent_ids("embed-1", vec!["summary-1".into()])
        .unwrap();

    store
        .withdraw_and_shred("turn-1", subject, Some("GDPR-2026-AI".into()), 20)
        .unwrap();
    let cascaded = store
        .cascade_shred_descendants(
            "turn-1",
            Some("GDPR-2026-AI".into()),
            Some(subject),
            None,
            20,
        )
        .unwrap();
    assert_eq!(cascaded.len(), 2);
    assert!(store.decrypt_record("turn-1").is_err());
    assert!(store.decrypt_record("summary-1").is_err());
    assert!(store.decrypt_record("embed-1").is_err());
}

#[tokio::test]
async fn hyok_local_kek_provider_and_sigv4_helpers() {
    let kek = derive_kek("hyok-provider-test-kek");
    let provider = KekProvider::Local(LocalKekProvider { kek });
    assert_eq!(provider.kind(), KekProviderKind::LocalHyok);
    let info = provider.info();
    assert!(info.instant_shred_capable);
    assert!(info.bypasses_cloud_soft_delete);

    let dek = [0x5Au8; 32];
    let wrapped = provider.wrap(&dek).await.unwrap();
    assert_eq!(wrapped.provider.as_deref(), Some("local-hyok"));
    assert_eq!(provider.unwrap(&wrapped).await.unwrap(), dek);

    assert_eq!(format_amz_date(0), "19700101T000000Z");
    let auth = sign_aws_sigv4(
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        "kms",
        "kms.us-east-1.amazonaws.com",
        "TrentService.Encrypt",
        "20261225T120000Z",
        "20261225",
        b"{}",
    );
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261225/us-east-1/kms/aws4_request"));
    assert!(auth.contains("Signature="));
}

#[test]
fn rfc3161_request_and_response_parser_verify_imprint_and_time() {
    let mmr_root = [0x77u8; 32];
    let (req_der, expected_digest) = build_rfc3161_request(&mmr_root, 0x123456789ABCDEF0);
    assert_eq!(req_der[0], 0x30);
    assert_eq!(expected_digest, sha256_digest(&mmr_root));

    // Construct a minimal synthetic granted TimeStampResp containing SHA-256 imprint + GeneralizedTime
    let oid_sha256: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    let mut inner = Vec::new();
    inner.extend_from_slice(oid_sha256);
    inner.extend_from_slice(&[0x05, 0x00, 0x04, 0x20]);
    inner.extend_from_slice(&expected_digest);
    let gt = b"20261225153000Z";
    inner.push(0x18);
    inner.push(gt.len() as u8);
    inner.extend_from_slice(gt);

    let status_seq = [0x30, 0x03, 0x02, 0x01, 0x00]; // PKIStatusInfo { status = granted (0) }
    let mut body = Vec::new();
    body.extend_from_slice(&status_seq);
    body.extend_from_slice(&inner);
    let mut resp_der = vec![0x30, body.len() as u8];
    resp_der.extend_from_slice(&body);

    let parsed = parse_rfc3161_response(&resp_der).unwrap();
    assert_eq!(parsed.status, 0);
    assert_eq!(parsed.message_imprint_sha256, Some(expected_digest));
    assert_eq!(parsed.gen_time_unix, parse_generalized_time("20261225153000Z"));

    let anchor = TimestampAnchor {
        provider: TimestampProvider::Rfc3161Tsa,
        endpoint: "https://freetsa.org/tsr".into(),
        anchored_root: mmr_root,
        anchored_leaf_count: 1,
        message_imprint_sha256: parsed.message_imprint_sha256,
        token_der_hex: None,
        rekor_log_index: None,
        rekor_uuid: None,
        rekor_entry: None,
        gen_time_unix: parsed.gen_time_unix,
        anchored_at_local: 100,
    };
    assert!(verify_anchor_imprint(&anchor));

    let mut tampered = anchor;
    tampered.anchored_root[0] ^= 0xFF;
    assert!(!verify_anchor_imprint(&tampered));
}

#[test]
fn webhook_hmac_signature_is_deterministic() {
    let sig1 = sign_webhook_payload("secret-key", b"{\"event\":\"shred\"}");
    let sig2 = sign_webhook_payload("secret-key", b"{\"event\":\"shred\"}");
    let sig3 = sign_webhook_payload("other-key", b"{\"event\":\"shred\"}");
    assert!(sig1.starts_with("sha256="));
    assert_eq!(sig1, sig2);
    assert_ne!(sig1, sig3);
}

#[test]
fn html_certificate_renders_nist_rev2_fields_and_escapes_html() {
    let kek = derive_kek("test-master-kek-html");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    let subject = *blake3::hash(b"user-html").as_bytes();
    store
        .seal_record(
            "v-<script>",
            subject,
            SealPolicy::default(),
            b"abc",
            (10, 20),
        )
        .unwrap();
    let cert = store
        .withdraw_and_shred("v-<script>", subject, Some("GDPR-<tag>".into()), 15)
        .unwrap();
    let html = render_certificate_html(&cert);
    assert!(html.contains("NIST SP 800-88 Rev. 2"));
    assert!(html.contains(&format!("erasure-proof v{}", env!("CARGO_PKG_VERSION"))));
    assert!(html.contains("GDPR-&lt;tag&gt;"));
    assert!(html.contains("Post-Shred Test:</span> <strong>PASS</strong>"));
    assert!(html.contains("Unanchored"));
    assert!(!html.contains("<script>"));
    assert!(!html.contains("<tag>"));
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
async fn http_api_multi_operator_dual_control_and_subject_signature() {
    let dir = std::env::temp_dir().join(format!("ep-api-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("api-store.json");

    let kek = derive_kek("api-test-master-kek");
    let store = ErasureStore::new_with_kek(kek).unwrap();
    let mut state = AppState::new(store, path, None);
    state.operator_tokens =
        parse_operator_tokens("alice:tok-alice-123,bob:tok-bob-456").unwrap();

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Public health + HYOK info auth gate
    let (status, body) = send_http(addr, "GET", "/health", None, None).await;
    assert_eq!(status, 200);
    assert!(body.contains("local-hyok"));
    let (status, _) = send_http(addr, "GET", "/hyok/info", None, None).await;
    assert_eq!(status, 401);
    let (status, body) = send_http(addr, "GET", "/hyok/info", Some("tok-alice-123"), None).await;
    assert_eq!(status, 200);
    assert!(body.contains("bypasses_cloud_soft_delete"));

    // Seal dual-control + mandatory DSAR ticket vault
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some("tok-alice-123"),
        Some(
            r#"{"id":"h1","subject":"alice","ttl_secs":3600,"data":"secret-msg","require_dual_control":true,"require_dsar_ticket":true}"#,
        ),
    )
    .await;
    assert_eq!(status, 200);

    // Alice cannot spoof bob in request-shred body
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/h1/request-shred",
        Some("tok-alice-123"),
        Some(r#"{"requester":"bob","dsar_ticket_id":"GDPR-2026-99"}"#),
    )
    .await;
    assert_eq!(status, 403);

    // Alice submits request with DSAR ticket
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/h1/request-shred",
        Some("tok-alice-123"),
        Some(r#"{"dsar_ticket_id":"GDPR-2026-99"}"#),
    )
    .await;
    assert_eq!(status, 200);

    // Alice cannot self-approve
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/h1/approve-shred",
        Some("tok-alice-123"),
        Some(r#"{}"#),
    )
    .await;
    assert_eq!(status, 400);

    // Bob approves -> shreds DEK + embeds post-shred negative test
    let (status, body) = send_http(
        addr,
        "POST",
        "/vaults/h1/approve-shred",
        Some("tok-bob-456"),
        Some(r#"{}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("GDPR-2026-99"));
    assert!(body.contains("decrypt_returned_key_shredded\":true"));

    // Decrypt after shred -> 410 Gone
    let (status, _) = send_http(
        addr,
        "GET",
        "/vaults/h1/decrypt",
        Some("tok-bob-456"),
        None,
    )
    .await;
    assert_eq!(status, 410);

    // Subject-signed withdrawal flow with Ed25519 keypair
    let subject_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let subject_pk_hex = hex::encode(subject_sk.verifying_key().to_bytes());
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some("tok-alice-123"),
        Some(r#"{"id":"h2","subject":"ignored","ttl_secs":3600,"data":"signed-msg"}"#),
    )
    .await;
    assert_eq!(status, 200);
    let _ = subject_pk_hex;
    let msg = b"erasure-proof:withdraw:h2:GDPR-2026-SIG";
    let sig_hex = hex::encode(subject_sk.sign(msg).to_bytes());
    // Subject PK does not match hash("ignored") -> rejected cleanly with 400 UnauthorizedErasureRequester
    let (status, _) = send_http(
        addr,
        "POST",
        "/vaults/h2/withdraw",
        Some("tok-alice-123"),
        Some(&format!(
            r#"{{"dsar_ticket_id":"GDPR-2026-SIG","subject_pubkey":"{subject_pk_hex}","signature":"{sig_hex}"}}"#
        )),
    )
    .await;
    assert_eq!(status, 400);

    // Reconcile endpoint reports clean keystore
    let (status, body) = send_http(
        addr,
        "POST",
        "/keystore/reconcile",
        Some("tok-alice-123"),
        Some(r#"{}"#),
    )
    .await;
    assert_eq!(status, 200);
    assert!(body.contains("\"scrubbed_count\":0"));

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
