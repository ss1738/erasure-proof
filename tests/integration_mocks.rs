//! End-to-end integration tests with local Axum mock servers for:
//! - 3-way hardened SQLite backend (WORM triggers, 0600 perms, backup-resurrection defense, WAL scrub)
//! - HashiCorp Vault Transit KEK provider wired through `/vaults/seal` -> `/decrypt` -> `/withdraw`
//! - AWS KMS SigV4 provider round-trip
//! - Batch RFC 3161 TSA & Sigstore Rekor v2 anchoring + HTML cert & CLI token verification
//! - HMAC-SHA256 signed webhook delivery
//! - Subject-signed Ed25519 GDPR Art. 17 withdrawal positive path
//! - `GET /vaults/{id}` status and `POST /vaults/{id}/cancel-shred`

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use erasure_proof::{
    build_evidence_bundle, derive_kek, load_sqlite_audit_ledger, load_sqlite_store,
    load_sqlite_store_strict, render_bundle_html, router, save_sqlite_store, sign_webhook_payload,
    verify_rfc3161_token_digest, AppState, AuditorEvidenceBundle, AwsKmsProvider,
    CryptoShredError, ErasureStore, KekProvider, LawfulBasis, ObligationBasis, SealPolicy,
    SqlitePaths, StoreError, VaultTransitProvider, WebhookConfig,
};
use rusqlite::Connection;

async fn send_http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let body_str = body.unwrap_or("");
    let hdrs = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_str.len()
        )
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{auth}{hdrs}\r\n{body_str}"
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

#[test]
fn sqlite_three_way_store_worm_triggers_and_resurrection_chaos() {
    let dir = std::env::temp_dir().join(format!("ep-sqlite-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = SqlitePaths::in_dir(&dir);

    let kek = derive_kek("sqlite-master-kek-secret");
    let subject = *blake3::hash(b"sqlite-user").as_bytes();
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    let policy = SealPolicy {
        lawful_basis: LawfulBasis::Consent,
        obligation_basis: ObligationBasis::GdprArt17,
        require_dual_control: false,
        require_dsar_ticket: true,
    };

    store
        .seal_record("vault-secret-xyz", subject, policy, b"passport-data", (10, 900))
        .unwrap();
    save_sqlite_store(&store, &paths).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&paths.keystore_db)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // WORM triggers on ledger.db must reject UPDATE and DELETE
    {
        let conn = Connection::open(&paths.ledger_db).unwrap();
        assert!(conn
            .execute("UPDATE events SET leaf_hash_hex = '00'", [])
            .is_err());
        assert!(conn.execute("DELETE FROM events", []).is_err());
    }

    // Snapshot pre-shred keystore.db (Friday backup simulation)
    let stale_ks = std::fs::read(&paths.keystore_db).unwrap();

    // Shred record and persist (triggers DELETE + wal_checkpoint(TRUNCATE) + mode-switch VACUUM)
    let mut reloaded = load_sqlite_store(&paths, kek).unwrap();
    assert_eq!(
        reloaded.decrypt_record("vault-secret-xyz").unwrap(),
        b"passport-data"
    );
    reloaded
        .withdraw_and_shred("vault-secret-xyz", subject, Some("GDPR-SQL-1".into()), 20)
        .unwrap();
    save_sqlite_store(&reloaded, &paths).unwrap();

    // Verify logical hygiene: shredded vault_id bytes scrubbed from keystore.db & -wal (if present)
    let ks_bytes = std::fs::read(&paths.keystore_db).unwrap();
    assert!(
        !ks_bytes
            .windows(b"vault-secret-xyz".len())
            .any(|w| w == b"vault-secret-xyz"),
        "vault_id should be scrubbed from keystore.db after secure_delete + VACUUM"
    );
    let wal_path = paths.keystore_db.with_file_name("keystore.db-wal");
    if wal_path.exists() {
        let wal_bytes = std::fs::read(&wal_path).unwrap();
        assert!(
            !wal_bytes
                .windows(b"vault-secret-xyz".len())
                .any(|w| w == b"vault-secret-xyz"),
            "vault_id should be scrubbed from keystore.db-wal after TRUNCATE checkpoint"
        );
    }

    // CHAOS TEST: restore stale pre-shred keystore.db backup!
    std::fs::write(&paths.keystore_db, &stale_ks).unwrap();
    let _ = std::fs::remove_file(&wal_path);

    // Strict loader catches resurrection attempt
    assert!(matches!(
        load_sqlite_store_strict(&paths, kek),
        Err(StoreError::ResurrectionBlocked(_))
    ));

    // Re-restore stale backup and verify standard loader auto-scrubs it permanently
    std::fs::write(&paths.keystore_db, &stale_ks).unwrap();
    let scrubbed_store = load_sqlite_store(&paths, kek).unwrap();
    assert_eq!(
        scrubbed_store.resurrections_blocked,
        vec!["vault-secret-xyz".to_string()]
    );
    assert!(matches!(
        scrubbed_store.decrypt_record("vault-secret-xyz"),
        Err(StoreError::Crypto(CryptoShredError::KeyShredded))
    ));

    // Audit ledger survives total deletion of keystore.db!
    std::fs::remove_file(&paths.keystore_db).unwrap();
    let ledger = load_sqlite_audit_ledger(&paths.ledger_db).unwrap();
    assert_eq!(ledger.len(), 3);
    assert!(ledger.controller_pubkey.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn vault_transit_provider_end_to_end_via_http_api() {
    let store_map: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let vault_app = Router::new()
        .route(
            "/v1/transit/encrypt/erasure-kek",
            post({
                let m = store_map.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let m = m.clone();
                    async move {
                        assert_eq!(
                            headers.get("X-Vault-Token").and_then(|v| v.to_str().ok()),
                            Some("vault-root-tok")
                        );
                        let pt = body["plaintext"].as_str().unwrap().to_string();
                        let id = format!("vault:v1:{}", m.lock().unwrap().len() + 1);
                        m.lock().unwrap().insert(id.clone(), pt);
                        Json(serde_json::json!({ "data": { "ciphertext": id } }))
                    }
                }
            }),
        )
        .route(
            "/v1/transit/decrypt/erasure-kek",
            post({
                let m = store_map.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let m = m.clone();
                    async move {
                        let ct = body["ciphertext"].as_str().unwrap();
                        let pt = m.lock().unwrap().get(ct).cloned().unwrap();
                        Json(serde_json::json!({ "data": { "plaintext": pt } }))
                    }
                }
            }),
        );

    let v_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v_addr = v_listener.local_addr().unwrap();
    let v_srv = tokio::spawn(async move {
        axum::serve(v_listener, vault_app).await.unwrap();
    });

    let dir = std::env::temp_dir().join(format!("ep-vt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let kek = derive_kek("local-signing-key-kek");
    let store = ErasureStore::new_with_kek(kek).unwrap();
    let provider =
        VaultTransitProvider::new(format!("http://{v_addr}"), "vault-root-tok", "transit", "erasure-kek")
            .unwrap();
    let mut state = AppState::new(store, dir.join("store.json"), Some("api-tok".into()));
    let kp = KekProvider::VaultTransit(provider);
    state.hyok_info = kp.info();
    state.kek_provider = Some(Arc::new(kp));

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let (st, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some("api-tok"),
        Some(r#"{"id":"vt1","subject":"alice","ttl_secs":3600,"data":"hsm-protected-secret"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, body) = send_http(addr, "GET", "/vaults/vt1/decrypt", Some("api-tok"), None).await;
    assert_eq!(st, 200);
    assert!(body.contains("hsm-protected-secret"));

    let (st, _) = send_http(
        addr,
        "POST",
        "/vaults/vt1/withdraw",
        Some("api-tok"),
        Some(r#"{"by":"alice","dsar_ticket_id":"GDPR-VT-1"}"#),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _) = send_http(addr, "GET", "/vaults/vt1/decrypt", Some("api-tok"), None).await;
    assert_eq!(st, 410);

    srv.abort();
    v_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn aws_kms_provider_sigv4_mock_roundtrip() {
    let kms_app = Router::new().route(
        "/",
        post(|headers: HeaderMap, body: Bytes| async move {
            let auth = headers
                .get("Authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
            let target = headers
                .get("X-Amz-Target")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            match target {
                "TrentService.Encrypt" => {
                    let pt = B64.decode(json["Plaintext"].as_str().unwrap()).unwrap();
                    let ct: Vec<u8> = pt.into_iter().map(|b| b ^ 0xA5).collect();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "CiphertextBlob": B64.encode(ct) })),
                    )
                }
                "TrentService.Decrypt" => {
                    let ct = B64.decode(json["CiphertextBlob"].as_str().unwrap()).unwrap();
                    let pt: Vec<u8> = ct.into_iter().map(|b| b ^ 0xA5).collect();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "Plaintext": B64.encode(pt) })),
                    )
                }
                _ => (StatusCode::BAD_REQUEST, Json(serde_json::json!({}))),
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, kms_app).await.unwrap();
    });

    let provider = AwsKmsProvider::new(
        "arn:aws:kms:us-east-1:123456789012:key/test",
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        Some(format!("http://{addr}")),
    )
    .unwrap();
    let dek = [0x3Cu8; 32];
    let wrapped = provider.wrap(&dek).await.unwrap();
    assert_eq!(wrapped.provider.as_deref(), Some("aws-kms"));
    assert_eq!(provider.unwrap(&wrapped).await.unwrap(), dek);

    srv.abort();
}

#[tokio::test]
async fn rfc3161_rekor_v2_webhook_and_subject_signature_positive_path() {
    // Mock RFC 3161 TSA echoing back the request's SHA-256 imprint with GeneralizedTime
    let tsa_app = Router::new().route(
        "/tsr",
        post(|body: Bytes| async move {
            let oid = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
            let pos = body
                .windows(oid.len())
                .position(|w| w == oid)
                .expect("sha256 oid in request");
            let digest = &body[pos + oid.len() + 4..pos + oid.len() + 36];

            let mut inner = Vec::new();
            inner.extend_from_slice(oid);
            inner.extend_from_slice(&[0x05, 0x00, 0x04, 0x20]);
            inner.extend_from_slice(digest);
            let gt = b"20261225160000Z";
            inner.push(0x18);
            inner.push(gt.len() as u8);
            inner.extend_from_slice(gt);

            let mut resp_body = vec![0x30, 0x03, 0x02, 0x01, 0x00];
            resp_body.extend_from_slice(&inner);
            let mut out = vec![0x30, resp_body.len() as u8];
            out.extend_from_slice(&resp_body);
            out
        }),
    );

    // Mock Rekor v2 endpoint. Signature checks are covered in regression_tests.rs.
    let rekor_app = Router::new().route(
        "/api/v2/log/entries",
        post(|Json(body): Json<serde_json::Value>| async move {
            let entry = serde_json::json!({
                "spec": { "hashedRekordV002": {
                    "data": { "digest": body["hashedRekordRequestV002"]["digest"] }
                } }
            });
            Json(serde_json::json!({
                "logIndex": "42",
                "canonicalizedBody": B64.encode(entry.to_string())
            }))
        }),
    );

    // Mock webhook receiver capturing (signature_header, raw_body)
    type CapturedWebhook = Arc<Mutex<Option<(String, Vec<u8>)>>>;
    let captured: CapturedWebhook = Arc::new(Mutex::new(None));
    let wh_app = Router::new().route(
        "/hook",
        post({
            let cap = captured.clone();
            move |headers: HeaderMap, body: Bytes| {
                let cap = cap.clone();
                async move {
                    let sig = headers
                        .get("X-Erasure-Signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *cap.lock().unwrap() = Some((sig, body.to_vec()));
                    StatusCode::OK
                }
            }
        }),
    );

    let tsa_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tsa_addr = tsa_l.local_addr().unwrap();
    let tsa_srv = tokio::spawn(async move { axum::serve(tsa_l, tsa_app).await.unwrap() });

    let rk_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rk_addr = rk_l.local_addr().unwrap();
    let rk_srv = tokio::spawn(async move { axum::serve(rk_l, rekor_app).await.unwrap() });

    let wh_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wh_addr = wh_l.local_addr().unwrap();
    let wh_srv = tokio::spawn(async move { axum::serve(wh_l, wh_app).await.unwrap() });

    let dir = std::env::temp_dir().join(format!("ep-mock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let kek = derive_kek("mock-test-master-kek");
    let store = ErasureStore::new_with_kek(kek).unwrap();
    let mut state = AppState::new(store, dir.join("store.json"), Some("tok".into()));
    state.tsa_url = Some(format!("http://{tsa_addr}/tsr"));
    state.webhook = Some(WebhookConfig {
        url: format!("http://{wh_addr}/hook"),
        secret: Some("wh-secret".into()),
    });

    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Direct Ed25519 subject_pubkey seal + status + cancel-shred
    let sk = SigningKey::from_bytes(&[0x7Au8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let (st, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some("tok"),
        Some(&format!(
            r#"{{"id":"s1","subject_pubkey":"{pk_hex}","ttl_secs":3600,"data":"user-owned","require_dual_control":true}}"#
        )),
    )
    .await;
    assert_eq!(st, 200);

    let (st, body) = send_http(addr, "GET", "/vaults/s1", Some("tok"), None).await;
    assert_eq!(st, 200);
    assert!(body.contains("\"has_dek\":true"));

    let (st, _) = send_http(
        addr,
        "POST",
        "/vaults/s1/request-shred",
        Some("tok"),
        Some(r#"{"requester":"alice","dsar_ticket_id":"GDPR-CANCEL-1"}"#),
    )
    .await;
    assert_eq!(st, 200);
    let (st, body) = send_http(addr, "POST", "/vaults/s1/cancel-shred", Some("tok"), Some("{}")).await;
    assert_eq!(st, 200);
    assert!(body.contains("\"status\":\"cancelled\""));

    // Positive Ed25519 subject-signed withdrawal path
    let (st, _) = send_http(
        addr,
        "POST",
        "/vaults/seal",
        Some("tok"),
        Some(&format!(
            r#"{{"id":"s2","subject_pubkey":"{pk_hex}","ttl_secs":3600,"data":"signed-pii"}}"#
        )),
    )
    .await;
    assert_eq!(st, 200);
    let msg = b"erasure-proof:withdraw:s2:GDPR-SIG-OK";
    let sig_hex = hex::encode(sk.sign(msg).to_bytes());
    let (st, body) = send_http(
        addr,
        "POST",
        "/vaults/s2/withdraw",
        Some("tok"),
        Some(&format!(
            r#"{{"dsar_ticket_id":"GDPR-SIG-OK","subject_pubkey":"{pk_hex}","signature":"{sig_hex}"}}"#
        )),
    )
    .await;
    assert_eq!(st, 200);
    assert!(body.contains("GDPR-SIG-OK"));

    // Verify HMAC-signed webhook arrived
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let (sig_hdr, raw_body) = captured
        .lock()
        .unwrap()
        .clone()
        .expect("webhook should have been delivered");
    assert_eq!(sig_hdr, sign_webhook_payload("wh-secret", &raw_body));

    // Anchor to mock RFC 3161 TSA and verify DER token digest
    let (st, body) = send_http(addr, "POST", "/anchor", Some("tok"), Some("{}")).await;
    assert_eq!(st, 200);
    let anchor: serde_json::Value = serde_json::from_str(&body).unwrap();
    let tok_hex = anchor["token_der_hex"].as_str().unwrap();
    let root_bytes: [u8; 32] = serde_json::from_value::<Vec<u8>>(anchor["anchored_root"].clone())
        .unwrap()
        .try_into()
        .unwrap();
    let parsed = verify_rfc3161_token_digest(tok_hex, &root_bytes).unwrap();
    assert_eq!(parsed.status, 0);
    assert!(parsed.gen_time_unix.is_some());

    // Anchor to mock Rekor v2 endpoint
    let (st, body) = send_http(
        addr,
        "POST",
        "/anchor",
        Some("tok"),
        Some(&format!(r#"{{"rekor_url":"http://{rk_addr}"}}"#)),
    )
    .await;
    assert_eq!(st, 200);
    assert!(body.contains(r#""rekor_log_index":42"#));

    // Verify /anchors lists both & HTML certificate shows RFC 3161 anchor
    let (st, body) = send_http(addr, "GET", "/anchors", Some("tok"), None).await;
    assert_eq!(st, 200);
    assert!(body.contains("Rfc3161Tsa"));
    assert!(body.contains("SigstoreRekor"));

    let (st, html) = send_http(addr, "GET", "/certificates/3/html", Some("tok"), None).await;
    assert_eq!(st, 200);
    assert!(html.contains("Rfc3161Tsa"));

    srv.abort();
    tsa_srv.abort();
    rk_srv.abort();
    wh_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn auditor_evidence_bundle_summarizes_filters_and_detects_tampering() {
    let dir = std::env::temp_dir().join(format!("ep-bundle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let kek = derive_kek("bundle-test-master-kek");
    let mut store = ErasureStore::new_with_kek(kek).unwrap();
    let alice = *blake3::hash(b"alice").as_bytes();
    let bob = *blake3::hash(b"bob").as_bytes();
    let policy = SealPolicy {
        lawful_basis: LawfulBasis::Consent,
        obligation_basis: ObligationBasis::GdprArt17,
        require_dual_control: true,
        require_dsar_ticket: true,
    };

    store
        .seal_record("b1", alice, policy, b"secret-1", (10, 900))
        .unwrap();
    store
        .request_shred("b1", alice, Some("GDPR-BUNDLE-1".into()), 15)
        .unwrap();
    store.approve_shred("b1", bob, 20).unwrap();

    store
        .seal_record(
            "b2",
            alice,
            SealPolicy::default(),
            b"secret-2",
            (10, 900),
        )
        .unwrap();
    store
        .withdraw_and_shred("b2", alice, Some("GDPR-BUNDLE-2".into()), 25)
        .unwrap();

    let paths = SqlitePaths::in_dir(&dir);
    save_sqlite_store(&store, &paths).unwrap();

    // Read-only audit-ledger bundle works even after deleting keystore.db!
    std::fs::remove_file(&paths.keystore_db).unwrap();
    let ledger = load_sqlite_audit_ledger(&paths.ledger_db).unwrap();
    let ro_bundle = build_evidence_bundle(&ledger, None, None, 100).unwrap();
    assert_eq!(ro_bundle.summary.vaults_sealed, 2);
    assert_eq!(ro_bundle.summary.shreds_executed, 2);
    assert_eq!(ro_bundle.summary.dual_control_shreds, 1);
    assert_eq!(ro_bundle.summary.attestations_passed, 2);
    assert_eq!(ro_bundle.summary.unique_dsar_tickets.len(), 2);
    assert!(ro_bundle.verify_bundle_hash());

    let mut tampered = ro_bundle.clone();
    tampered.summary.shreds_executed = 999;
    assert!(!tampered.verify_bundle_hash());

    let html = render_bundle_html(&ro_bundle);
    assert!(html.contains("NIST SP 800-88 Rev. 2 Final"));
    assert!(html.contains("GDPR-BUNDLE-1"));

    // HTTP endpoint filtering by dsar_ticket
    let state = AppState::new(store, dir.join("store.json"), Some("tok".into()));
    let app = router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let (st, body) = send_http(
        addr,
        "GET",
        "/audit/bundle?dsar_ticket=GDPR-BUNDLE-1",
        Some("tok"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let filtered: AuditorEvidenceBundle = serde_json::from_str(&body).unwrap();
    assert_eq!(filtered.summary.shreds_executed, 1);
    assert_eq!(filtered.summary.dual_control_shreds, 1);
    assert_eq!(filtered.summary.unique_dsar_tickets, vec!["GDPR-BUNDLE-1"]);
    assert!(filtered.verify_bundle_hash());
    assert!(filtered.controller_signature.is_some());

    let (st, html_resp) = send_http(addr, "GET", "/audit/bundle/html", Some("tok"), None).await;
    assert_eq!(st, 200);
    assert!(html_resp.contains("Auditor Evidence Bundle"));

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
