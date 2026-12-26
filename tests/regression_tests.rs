//! Regression tests for defects found in the v0.4.0 review.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use axum::{routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use erasure_proof::{
    anchor_rekor, anchor_rfc3161, build_evidence_bundle, derive_kek, load_sqlite_audit_ledger,
    load_sqlite_store, verify_anchor_imprint,
    router, save_sqlite_store, sha256_digest, sign_aws_sigv4_with_token, AppState,
    AuditorEvidenceBundle, DispositionCertificate, DispositionEvent, DispositionLedger, ErasureStore,
    MerkleMountainRange, parse_operator_tokens, SealPolicy,
    SqlitePaths, StorePaths,
    TimestampAnchor, TimestampProvider,
};
use erasure_proof::bundle_verify::verify_bundle;
use erasure_proof::store::StoreError;
use rusqlite::Connection;

const KEK: &str = "regression-master-kek";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ep-reg-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn subject() -> [u8; 32] {
    *blake3::hash(b"user").as_bytes()
}

fn new_store() -> ErasureStore {
    ErasureStore::new_with_kek(derive_kek(KEK)).unwrap()
}

fn seal(store: &mut ErasureStore, id: &str, window: (u64, u64), parents: &[&str]) {
    store
        .seal_record(id, subject(), SealPolicy::default(), b"secret", window)
        .unwrap();
    store
        .set_parent_ids(id, parents.iter().map(|p| p.to_string()).collect())
        .unwrap();
}

fn shred_count(store: &ErasureStore, id: &str) -> usize {
    store
        .ledger
        .events()
        .iter()
        .filter(|(e, _)| matches!(e, DispositionEvent::ShredTriggered { vault_id, .. } if vault_id == id))
        .count()
}

async fn serve(state: AppState) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
    addr
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_erasure-proof"))
        .env_remove("ERASURE_API_TOKEN")
        .env_remove("ERASURE_APPROVER_TOKENS")
        .env("ERASURE_KEK", KEK)
        .args(args)
        .output()
        .unwrap()
}

// ---- vault identity ----

#[test]
fn shredded_vault_id_cannot_be_reused() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store.withdraw_and_shred("v", subject(), None, 20).unwrap();
    // Reuse would let the next load's reconciliation destroy the new record's DEK.
    let reused = store.seal_record("v", subject(), SealPolicy::default(), b"new", (30, 900));
    assert!(reused.is_err());
}

#[test]
fn active_vault_id_cannot_be_overwritten() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    let second = store.seal_record("v", subject(), SealPolicy::default(), b"other", (30, 900));
    assert!(second.is_err());
    assert_eq!(store.decrypt_record("v").unwrap(), b"secret");
}

// ---- deadlines and lineage ----

#[test]
fn withdrawn_vault_is_not_shredded_again_at_its_deadline() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store
        .withdraw_and_shred("v", subject(), Some("T-1".into()), 20)
        .unwrap();
    assert!(store.check_deadlines(1000).unwrap().is_empty());
    assert_eq!(shred_count(&store, "v"), 1);
}

#[test]
fn cascade_reaches_grandchildren_of_an_already_shredded_child() {
    let mut store = new_store();
    seal(&mut store, "root", (10, 9000), &[]);
    seal(&mut store, "mid", (10, 9000), &["root"]);
    seal(&mut store, "leaf", (10, 9000), &["mid"]);
    store.withdraw_and_shred("mid", subject(), None, 20).unwrap();
    store.withdraw_and_shred("root", subject(), None, 30).unwrap();
    store
        .cascade_shred_descendants("root", None, None, None, 30)
        .unwrap();
    assert!(store.decrypt_record("leaf").is_err());
}

#[test]
fn cli_withdraw_cascades_to_derived_vaults() {
    let dir = TempDir::new("cli-cascade");
    let base = dir.path().join("store.json");
    let mut store = new_store();
    seal(&mut store, "root", (10, 9_000_000_000), &[]);
    seal(&mut store, "summary", (10, 9_000_000_000), &["root"]);
    store.save(&base).unwrap();
    let state = base.to_str().unwrap();
    assert!(cli(&["--state", state, "withdraw", "--id", "root"]).status.success());
    let out = cli(&["--state", state, "decrypt", "--id", "summary"]);
    assert!(!out.status.success(), "derived record still readable");
}

// ---- HTTP API ----

#[tokio::test]
async fn api_refuses_future_deadline_sweep() {
    let dir = TempDir::new("future");
    let mut store = new_store();
    seal(&mut store, "v", (10, 9_000_000_000), &[]);
    let state = AppState::new(store, dir.path().join("s.json"), None);
    let shared = state.store.clone();
    let addr = serve(state).await;
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/deadlines/check"))
        .json(&serde_json::json!({ "now": 9_000_000_001u64 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 400);
    assert!(shared.lock().unwrap().decrypt_record("v").is_ok());
}

#[tokio::test]
async fn api_does_not_decrypt_past_retention_deadline() {
    let dir = TempDir::new("expired");
    let mut store = new_store();
    seal(&mut store, "v", (10, 20), &[]);
    let addr = serve(AppState::new(store, dir.path().join("s.json"), None)).await;
    let resp = reqwest::get(format!("http://{addr}/vaults/v/decrypt")).await.unwrap();
    assert_eq!(resp.status().as_u16(), 410);
}

#[tokio::test]
async fn api_rejects_overflowing_ttl_and_stays_up() {
    let dir = TempDir::new("ttl");
    let addr = serve(AppState::new(new_store(), dir.path().join("s.json"), None)).await;
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/vaults/seal"))
        .json(&serde_json::json!({ "id": "v", "subject": "u", "ttl_secs": u64::MAX, "data": "d" }))
        .send()
        .await;
    let health = reqwest::get(format!("http://{addr}/health")).await.unwrap();
    assert_eq!(health.status().as_u16(), 200, "server lock poisoned");
    assert_eq!(resp.unwrap().status().as_u16(), 400);
}

#[tokio::test]
async fn api_cascade_certificates_carry_the_normalised_ticket() {
    let dir = TempDir::new("ticket");
    let mut store = new_store();
    seal(&mut store, "root", (10, 9_000_000_000), &[]);
    seal(&mut store, "summary", (10, 9_000_000_000), &["root"]);
    let state = AppState::new(store, dir.path().join("s.json"), None);
    let shared = state.store.clone();
    let addr = serve(state).await;
    reqwest::Client::new()
        .post(format!("http://{addr}/vaults/root/withdraw"))
        .json(&serde_json::json!({ "dsar_ticket_id": " T-1 " }))
        .send()
        .await
        .unwrap();
    let store = shared.lock().unwrap();
    let bundle = build_evidence_bundle(&store.ledger, None, Some("T-1".into()), 1).unwrap();
    assert_eq!(bundle.summary.shreds_executed, 2);
}

#[test]
fn serve_refuses_public_bind_with_blank_tokens() {
    for var in ["ERASURE_API_TOKEN", "ERASURE_APPROVER_TOKENS"] {
        let dir = TempDir::new(var);
        let mut child = Command::new(env!("CARGO_BIN_EXE_erasure-proof"))
            .env_remove("ERASURE_API_TOKEN")
            .env_remove("ERASURE_APPROVER_TOKENS")
            .env("ERASURE_KEK", KEK)
            .env(var, "")
            .args(["--state", dir.path().join("s.json").to_str().unwrap()])
            .args(["serve", "--bind", "0.0.0.0:0"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let exited = child.try_wait().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(exited.is_some_and(|s| !s.success()), "{var}=\"\" served without auth");
    }
}

// ---- evidence bundle ----

fn satisfied(store: &ErasureStore, ticket: Option<&str>, framework: &str) -> bool {
    build_evidence_bundle(&store.ledger, None, ticket.map(Into::into), 1)
        .unwrap()
        .compliance_checks
        .iter()
        .find(|c| c.framework.contains(framework))
        .unwrap()
        .satisfied
}

fn anchor(provider: TimestampProvider, root: [u8; 32], leaves: u64) -> TimestampAnchor {
    TimestampAnchor {
        provider,
        endpoint: "x".into(),
        anchored_root: root,
        anchored_leaf_count: leaves,
        message_imprint_sha256: Some(sha256_digest(&root)),
        token_der_hex: None,
        rekor_log_index: None,
        rekor_uuid: None,
        rekor_entry: None,
        gen_time_unix: None,
        anchored_at_local: 1,
    }
}

#[test]
fn bundle_for_unknown_ticket_does_not_pass() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    assert!(!satisfied(&store, Some("NO-SUCH-TICKET"), "GDPR"));
    assert!(!satisfied(&store, Some("NO-SUCH-TICKET"), "NIST"));
}

#[test]
fn bundle_gdpr_check_fails_when_any_withdrawal_lacks_a_ticket() {
    let mut store = new_store();
    seal(&mut store, "a", (10, 900), &[]);
    seal(&mut store, "b", (10, 900), &[]);
    store
        .withdraw_and_shred("a", subject(), Some("T-1".into()), 20)
        .unwrap();
    store.withdraw_and_shred("b", subject(), None, 20).unwrap();
    assert!(!satisfied(&store, None, "GDPR"));
}

#[test]
fn bundle_rejects_local_clock_and_foreign_anchors() {
    let mut store = new_store();
    seal(&mut store, "a", (10, 900), &[]);
    let mut local = anchor(TimestampProvider::LocalClockUnverified, store.ledger.root(), 1);
    local.message_imprint_sha256 = None;
    store.ledger.record_anchor(local);
    store
        .ledger
        .record_anchor(anchor(TimestampProvider::Rfc3161Tsa, [7u8; 32], 1));
    assert!(!satisfied(&store, None, "Timestamping"));
}

#[tokio::test]
async fn tsa_reply_without_a_token_is_not_recorded_as_an_anchor() {
    let app = Router::new().route(
        "/",
        post(|| async { vec![0x30u8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00] }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    assert!(anchor_rfc3161(&format!("http://{addr}/"), [1u8; 32], 1, 1).await.is_err());
}

// ---- storage ----

#[test]
fn auditing_a_missing_ledger_fails_and_creates_nothing() {
    let dir = TempDir::new("missing");
    let db = dir.path().join("ledger.db");
    assert!(load_sqlite_audit_ledger(&db).is_err());
    assert!(!db.exists());
}

#[test]
fn stale_sqlite_writer_cannot_resurrect_a_dek() {
    let dir = TempDir::new("writers");
    let paths = SqlitePaths::in_dir(dir.path());
    let mut server = new_store();
    seal(&mut server, "v", (10, 900), &[]);
    save_sqlite_store(&server, &paths).unwrap();

    let mut other = load_sqlite_store(&paths, derive_kek(KEK)).unwrap();
    other.withdraw_and_shred("v", subject(), None, 20).unwrap();
    save_sqlite_store(&other, &paths).unwrap();

    seal(&mut server, "w", (30, 900), &[]);
    let stale = save_sqlite_store(&server, &paths);
    let deks: i64 = Connection::open(&paths.keystore_db)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM wrapped_deks WHERE vault_id = 'v'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(deks, 0, "shredded DEK written back to keystore.db");
    assert!(stale.is_err());
}

#[test]
fn stale_json_writer_cannot_resurrect_a_dek() {
    let dir = TempDir::new("json-writers");
    let paths = StorePaths::from_base(&dir.path().join("s.json"));
    let mut server = new_store();
    seal(&mut server, "v", (10, 900), &[]);
    server.save_to_paths(&paths).unwrap();

    let mut other = ErasureStore::load_from_paths(&paths, derive_kek(KEK)).unwrap();
    other.withdraw_and_shred("v", subject(), None, 20).unwrap();
    other.save_to_paths(&paths).unwrap();

    seal(&mut server, "w", (30, 900), &[]);
    assert!(server.save_to_paths(&paths).is_err());
    let reloaded = ErasureStore::load_from_paths(&paths, derive_kek(KEK)).unwrap();
    assert!(reloaded.decrypt_record("v").is_err());
}

#[test]
fn shred_evidence_survives_a_crash_before_the_keystore_write() {
    let dir = TempDir::new("crash");
    let paths = StorePaths::from_base(&dir.path().join("s.json"));
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store.save_to_paths(&paths).unwrap();
    store.withdraw_and_shred("v", subject(), None, 20).unwrap();
    // Point the keystore at a directory so that step fails, as a crash there would.
    let broken = StorePaths {
        keystore_path: dir.path().to_path_buf(),
        ..paths.clone()
    };
    assert!(store.save_to_paths(&broken).is_err());

    let mut recovered = ErasureStore::load_from_paths(&paths, derive_kek(KEK)).unwrap();
    assert_eq!(shred_count(&recovered, "v"), 1);
    assert!(recovered.decrypt_record("v").is_err());
    assert!(recovered.check_deadlines(1000).unwrap().is_empty());
}

#[test]
fn edited_sqlite_event_is_detected_on_load() {
    let dir = TempDir::new("tamper");
    let paths = SqlitePaths::in_dir(dir.path());
    let mut store = new_store();
    seal(&mut store, "victim", (10, 900), &[]);
    save_sqlite_store(&store, &paths).unwrap();
    let conn = Connection::open(&paths.ledger_db).unwrap();
    conn.execute_batch(
        "DROP TRIGGER events_no_update;
         UPDATE events SET event_json = replace(event_json, 'victim', 'forged');",
    )
    .unwrap();
    drop(conn);
    assert!(load_sqlite_audit_ledger(&paths.ledger_db).is_err());
}

#[test]
fn edited_json_ledger_event_is_detected_on_load() {
    let dir = TempDir::new("json-tamper");
    let paths = StorePaths::from_base(&dir.path().join("s.json"));
    let mut store = new_store();
    seal(&mut store, "victim", (10, 900), &[]);
    store.save_to_paths(&paths).unwrap();
    let text = std::fs::read_to_string(&paths.ledger_path).unwrap();
    std::fs::write(&paths.ledger_path, text.replace("victim", "forged")).unwrap();
    assert!(ErasureStore::load_audit_ledger(&paths.data_path).is_err());
}

// ---- CLI and deployment ----

#[test]
fn init_refuses_to_overwrite_an_existing_store() {
    for mode in ["--state", "--sqlite-dir"] {
        let dir = TempDir::new(&format!("init{mode}"));
        let target = dir.path().join("s.json");
        let target = target.to_str().unwrap();
        assert!(cli(&[mode, target, "init"]).status.success());
        assert!(!cli(&[mode, target, "init"]).status.success(), "{mode} store overwritten");
    }
}

#[test]
fn first_kubernetes_start_on_empty_volumes_succeeds() {
    let dir = TempDir::new("k8s");
    let root = dir.path().to_str().unwrap();
    for tier in ["data", "keystore", "ledger"] {
        std::fs::create_dir(dir.path().join(tier)).unwrap();
    }
    let out = cli(&["--sqlite-dir", root, "reconcile-tombstones", "--strict"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!dir.path().join("data/data.db").exists());
}

#[test]
fn sqlite_ledger_can_be_audited_from_read_only_media() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("ro #1?");
    let paths = SqlitePaths::in_dir(dir.path());
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    save_sqlite_store(&store, &paths).unwrap();
    let ledger_dir = paths.ledger_db.parent().unwrap();
    std::fs::set_permissions(ledger_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let loaded = load_sqlite_audit_ledger(&paths.ledger_db);
    std::fs::set_permissions(ledger_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(loaded.unwrap().len(), 1);
}

// ---- upgrades (fixtures were written by the published v0.1.0 binary) ----

#[test]
fn v0_1_certificate_still_verifies() {
    let cert: DispositionCertificate =
        serde_json::from_str(include_str!("fixtures/v0_1_cert.json")).unwrap();
    let mut root = [0u8; 32];
    hex::decode_to_slice(include_str!("fixtures/v0_1_root.txt").trim(), &mut root).unwrap();
    assert!(cert.verify(&root));

    let mut forged = cert;
    if let DispositionEvent::ErasureAttested { dsar_ticket_id, .. } = &mut forged.event {
        *dsar_ticket_id = Some("ADDED-LATER".into());
    }
    assert!(!forged.verify(&root), "v0.1 never committed to a ticket");
}

#[test]
fn v0_1_store_migrates_to_both_backends() {
    let kek = derive_kek("legacy-test-kek-123");
    let dir = TempDir::new("migrate");
    let paths = StorePaths::from_base(&dir.path().join("s.json"));
    std::fs::write(&paths.data_path, include_str!("fixtures/v0_1_store.json")).unwrap();

    let store = ErasureStore::load_from_paths(&paths, kek).unwrap();
    store.save_to_paths(&paths).unwrap();
    let split = ErasureStore::load_from_paths(&paths, kek).unwrap();
    assert_eq!(split.decrypt_record("old-2").unwrap(), b"y");
    assert!(split.decrypt_record("old-1").is_err());
    assert!(!std::fs::read_to_string(&paths.data_path).unwrap().contains("wrapped_deks"));

    let sqlite = SqlitePaths::in_dir(dir.path().join("db"));
    save_sqlite_store(&split, &sqlite).unwrap();
    let migrated = load_sqlite_store(&sqlite, kek).unwrap();
    assert_eq!(migrated.ledger.root(), split.ledger.root());
    assert_eq!(migrated.decrypt_record("old-2").unwrap(), b"y");
}

// ---- AWS SigV4 (expected signatures generated with botocore) ----

#[test]
fn sigv4_matches_botocore_with_and_without_a_session_token() {
    let sign = |token| {
        sign_aws_sigv4_with_token(
            token,
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "kms",
            "kms.us-east-1.amazonaws.com",
            "TrentService.Encrypt",
            "20261225T120000Z",
            "20261225",
            b"{}",
        )
    };
    assert!(sign(None)
        .ends_with("ec66f4a78c56197fea7ce44669c9098cd81dbb3cb9abcaa8e4de2330191722f2"));
    assert!(sign(Some("SESSIONTOKEN"))
        .ends_with("5f4dfc2fc05fee940dbfaa88175c00593452a12cc5b0eefbb8335969e7802adc"));
}

// ---- ledger privacy ----

#[test]
fn ledger_never_exposes_a_guessable_subject() {
    let guess = subject();
    let mut store = new_store();
    seal(&mut store, "a", (10, 900), &[]);
    seal(&mut store, "b", (10, 900), &[]);
    store.withdraw_and_shred("a", guess, None, 20).unwrap();

    let mut refs = Vec::new();
    for (event, _) in store.ledger.events() {
        match event {
            DispositionEvent::VaultSealed { subject_ref, .. } => refs.push(*subject_ref),
            DispositionEvent::ShredTriggered { subject_ref, requested_by, .. }
            | DispositionEvent::ErasureAttested { subject_ref, requested_by, .. } => {
                assert_eq!(requested_by.unwrap(), *subject_ref, "requested by the subject");
                assert_ne!(*subject_ref, guess);
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
    assert!(!refs.contains(&guess));
    assert_ne!(refs[0], refs[1], "one person's records must not be linkable");
}

#[test]
fn blinded_subject_can_still_withdraw_after_a_reload_but_a_stranger_cannot() {
    let dir = TempDir::new("blind");
    let paths = SqlitePaths::in_dir(dir.path());
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    save_sqlite_store(&store, &paths).unwrap();
    let mut store = load_sqlite_store(&paths, derive_kek(KEK)).unwrap();
    assert!(store.withdraw_and_shred("v", [9u8; 32], None, 20).is_err());
    store.withdraw_and_shred("v", subject(), None, 20).unwrap();
    assert!(!store.wrapped_deks.contains_key("v"), "salt must go with the DEK");
}

// ---- anchored certificates ----

#[test]
fn proofs_against_every_earlier_root_verify() {
    let mut mmr = MerkleMountainRange::new();
    let leaves: Vec<[u8; 32]> = (0..40u8).map(|i| [i; 32]).collect();
    let mut roots = Vec::new();
    for leaf in &leaves {
        mmr.append(*leaf);
        roots.push(mmr.root());
    }
    for count in 1..=40u64 {
        let root = roots[count as usize - 1];
        assert_eq!(mmr.root_at(count), Some(root));
        for index in 0..count {
            let proof = mmr.prove_at(index, count).unwrap();
            assert!(MerkleMountainRange::verify(&proof, &leaves[index as usize], &root));
        }
        assert!(mmr.prove_at(count, count).is_none());
    }
    assert!(mmr.root_at(0).is_none() && mmr.root_at(41).is_none());
}

#[test]
fn certificate_proves_it_was_under_the_anchored_root() {
    let mut store = new_store();
    seal(&mut store, "a", (10, 900), &[]);
    let anchored = anchor(TimestampProvider::Rfc3161Tsa, store.ledger.root(), 1);
    store.ledger.record_anchor(anchored.clone());
    seal(&mut store, "b", (10, 900), &[]);

    let early = store.ledger.issue_certificate(0).unwrap();
    assert!(early.is_covered_by_anchor());
    // An older timestamp cannot be borrowed for a later event.
    let mut late = store.ledger.issue_certificate(1).unwrap();
    late.timestamp_anchor = Some(anchored);
    late.anchor_proof = early.anchor_proof;
    assert!(!late.is_covered_by_anchor());
}

// ---- legal holds and request deadlines ----

const DAY: u64 = 86_400;

fn events_of(store: &ErasureStore) -> Vec<&DispositionEvent> {
    store.ledger.events().iter().map(|(event, _)| event).collect()
}

#[test]
fn hold_blocks_every_way_of_destroying_a_key() {
    let mut store = new_store();
    for id in ["withdraw", "expire", "parent"] {
        seal(&mut store, id, (10, 900), &[]);
    }
    seal(&mut store, "child", (10, 9_000), &["parent"]);
    for id in ["withdraw", "expire", "child"] {
        store.place_hold(id, "case-1", 11).unwrap();
    }

    let cert = store.withdraw_and_shred("withdraw", subject(), None, 20).unwrap();
    assert!(matches!(cert.event, DispositionEvent::ErasureDeferred { .. }));
    let parent = store.withdraw_and_shred("parent", subject(), Some("T-1".into()), 20).unwrap();
    assert_eq!(store.cascade_from_certificate("parent", &parent, 20).unwrap().len(), 1);
    store.check_deadlines(1_000).unwrap();

    for id in ["withdraw", "expire", "child"] {
        assert!(store.wrapped_deks.contains_key(id), "{id} was destroyed under a hold");
        assert!(store.ensure_within_retention(id, 21).is_err(), "{id} is still readable");
        assert!(store.decrypt_record(id).is_ok(), "held data must be preserved");
    }
    assert!(!store.wrapped_deks.contains_key("parent"));
    let count = store.ledger.len();
    assert!(store.check_deadlines(1_001).unwrap().is_empty(), "deferral recorded once");
    assert_eq!(store.ledger.len(), count);
}

#[test]
fn erasure_completes_only_when_the_last_hold_is_released() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store.place_hold("v", "case-1", 11).unwrap();
    store.place_hold("v", "case-2", 11).unwrap();
    store.withdraw_and_shred("v", subject(), Some("T-9".into()), 20).unwrap();

    assert!(store.release_hold("v", "unknown", 30).is_err());
    assert!(store.release_hold("v", "case-1", 30).unwrap().is_none());
    assert!(store.wrapped_deks.contains_key("v"));
    let cert = store.release_hold("v", "case-2", 40).unwrap().unwrap();
    assert!(!store.wrapped_deks.contains_key("v"));
    assert_eq!(cert.event.dsar_ticket_id(), Some("T-9"), "original ticket is kept");
    assert!(cert.verify(&store.ledger.root()));
    assert!(store.place_hold("v", "case-3", 50).is_err(), "too late to hold");
}

#[test]
fn releasing_a_hold_without_a_waiting_erasure_destroys_nothing() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store.place_hold("v", "case-1", 11).unwrap();
    assert!(store.release_hold("v", "case-1", 12).unwrap().is_none());
    assert!(store.decrypt_record("v").is_ok());
    assert!(store.ensure_within_retention("v", 13).is_ok());
}

#[test]
fn restoring_an_old_data_file_does_not_forget_a_hold() {
    let dir = TempDir::new("hold-restore");
    let paths = SqlitePaths::in_dir(dir.path());
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    save_sqlite_store(&store, &paths).unwrap();
    let old = std::fs::read(&paths.data_db).unwrap();
    store.place_hold("v", "case-1", 11).unwrap();
    store.withdraw_and_shred("v", subject(), None, 20).unwrap();
    save_sqlite_store(&store, &paths).unwrap();
    std::fs::write(&paths.data_db, old).unwrap();

    let mut store = load_sqlite_store(&paths, derive_kek(KEK)).unwrap();
    store.check_deadlines(5_000).unwrap();
    assert!(store.wrapped_deks.contains_key("v"));
    assert!(store.ensure_within_retention("v", 21).is_err());
}

#[test]
fn late_request_shows_in_the_bundle_even_if_the_sweep_never_runs() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900 * DAY), &[]);
    let due = store.request_shred("v", subject(), Some("T-2".into()), 100).unwrap();
    let check = |store: &ErasureStore, now| {
        let bundle = build_evidence_bundle(&store.ledger, None, Some("T-2".into()), now).unwrap();
        bundle.compliance_checks[3].satisfied
    };
    assert!(check(&store, due - 1));
    assert!(!check(&store, due));

    // Finishing late does not hide it either, and the miss is recorded once.
    store.approve_shred("v", [7u8; 32], due + 5).unwrap();
    store.check_deadlines(due + 6).unwrap();
    assert!(!check(&store, due + 7));
    let misses = events_of(&store)
        .iter()
        .filter(|e| matches!(e, DispositionEvent::ObligationMissed(_)))
        .count();
    assert_eq!(misses, 1);
}

#[test]
fn sweep_reports_a_missed_request_and_a_hold_is_not_a_miss() {
    let mut store = new_store();
    seal(&mut store, "late", (10, 900 * DAY), &[]);
    seal(&mut store, "held", (10, 900 * DAY), &[]);
    store.request_shred_within("late", [8u8; 32], None, 100, Some(1)).unwrap();
    store.request_shred_within("held", [8u8; 32], None, 100, Some(1)).unwrap();
    store.place_hold("held", "case-1", 101).unwrap();
    store.approve_shred("held", [7u8; 32], 102).unwrap();

    let issued = store.check_deadlines(100 + 2 * DAY).unwrap();
    assert_eq!(issued.len(), 1);
    let DispositionEvent::ObligationMissed(miss) = &issued[0].event else {
        panic!("expected a miss");
    };
    assert_eq!(miss.vault_id.as_deref(), Some("late"));
}

#[test]
fn subject_filing_their_own_request_is_not_exposed_and_cannot_approve_it() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900), &[]);
    store.request_shred("v", subject(), None, 20).unwrap();
    assert!(store.approve_shred("v", subject(), 21).is_err());
    let cert = store.approve_shred("v", [7u8; 32], 22).unwrap();
    let DispositionEvent::ErasureAttested { requested_by, subject_ref, .. } = cert.event else {
        panic!("expected an attestation");
    };
    assert_eq!(requested_by, Some(subject_ref));
    assert_ne!(requested_by, Some(subject()));
}

#[test]
fn cancelling_a_request_stays_on_record() {
    let mut store = new_store();
    seal(&mut store, "v", (10, 900 * DAY), &[]);
    let due = store.request_shred("v", subject(), None, 20).unwrap();
    store.cancel_shred("v", due + 1).unwrap();
    let events = events_of(&store);
    assert!(events.iter().any(|e| matches!(e, DispositionEvent::ObligationMissed(_))));
    assert!(matches!(events.last(), Some(DispositionEvent::ErasureRequestCancelled { .. })));
}

#[test]
fn certificate_html_escapes_caller_supplied_ids() {
    let mut store = new_store();
    seal(&mut store, "<script>alert(1)</script>", (10, 900), &[]);
    let cert = store.ledger.issue_certificate(0).unwrap();
    assert!(!erasure_proof::render_certificate_html(&cert).contains("<script>alert"));
}

// ---- epoch root: erased keys must stay dead in old backups ----

struct EpochFixture {
    dir: TempDir,
    paths: SqlitePaths,
    root: std::path::PathBuf,
}

impl EpochFixture {
    /// Two sealed records, saved, with a full copy of all three databases taken after.
    fn new(name: &str, with_root: bool) -> (Self, ErasureStore) {
        let dir = TempDir::new(name);
        let root = dir.path().join("root").join("epoch.json");
        let mut paths = SqlitePaths::in_dir(dir.path().join("live"));
        if with_root {
            paths = paths.with_epoch_root(&root);
        }
        let mut store = new_store();
        seal(&mut store, "erase", (10, 900), &[]);
        seal(&mut store, "keep", (10, 900), &[]);
        save_sqlite_store(&store, &paths).unwrap();
        let fixture = Self { dir, paths, root };
        for (from, to) in fixture.backup_pairs() {
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            // Fold the WAL in so the copied file is complete.
            rusqlite::Connection::open(&from)
                .unwrap()
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
            std::fs::copy(from, to).unwrap();
        }
        (fixture, store)
    }

    fn backup(&self) -> SqlitePaths {
        SqlitePaths {
            epoch_root: self.paths.epoch_root.clone(),
            ..SqlitePaths::in_dir(self.dir.path().join("backup"))
        }
    }

    fn backup_pairs(&self) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
        let (live, backup) = (&self.paths, self.backup());
        vec![
            (live.data_db.clone(), backup.data_db),
            (live.keystore_db.clone(), backup.keystore_db),
            (live.ledger_db.clone(), backup.ledger_db),
        ]
    }

    fn load(&self) -> Result<ErasureStore, StoreError> {
        load_sqlite_store(&self.paths, derive_kek(KEK))
    }

    fn held_keys(&self) -> Vec<serde_json::Value> {
        serde_json::from_slice(&std::fs::read(&self.root).unwrap()).unwrap()
    }
}

#[test]
fn full_backup_plus_master_key_revives_an_erased_record_only_without_an_epoch_root() {
    for with_root in [false, true] {
        let (fixture, mut store) = EpochFixture::new("epoch-backup", with_root);
        store.withdraw_and_shred("erase", subject(), None, 20).unwrap();
        save_sqlite_store(&store, &fixture.paths).unwrap();

        let revived = load_sqlite_store(&fixture.backup(), derive_kek(KEK));
        if with_root {
            assert!(matches!(revived, Err(StoreError::EpochRetired)));
        } else {
            assert!(revived.unwrap().decrypt_record("erase").is_ok(), "documents the gap");
        }
        let live = fixture.load().unwrap();
        assert!(live.decrypt_record("keep").is_ok());
        assert!(live.decrypt_record("erase").is_err());
    }
}

#[test]
fn epoch_changes_only_on_erasure_and_never_leaves_two_keys() {
    let (fixture, mut store) = EpochFixture::new("epoch-rotate", true);
    let first = fixture.held_keys();
    seal(&mut store, "third", (10, 900), &[]);
    save_sqlite_store(&store, &fixture.paths).unwrap();
    assert_eq!(fixture.held_keys(), first);
    assert!(load_sqlite_store(&fixture.backup(), derive_kek(KEK)).is_ok());

    store.withdraw_and_shred("erase", subject(), None, 20).unwrap();
    save_sqlite_store(&store, &fixture.paths).unwrap();
    assert_eq!(fixture.held_keys().len(), 1);
    assert_ne!(fixture.held_keys(), first);
}

#[test]
fn crash_on_either_side_of_the_epoch_commit_loses_nothing() {
    let (fixture, mut store) = EpochFixture::new("epoch-crash", true);
    let old = fixture.held_keys()[0].clone();
    let write_both = |a: &serde_json::Value, b: &serde_json::Value| {
        std::fs::write(&fixture.root, serde_json::to_vec(&vec![a, b]).unwrap()).unwrap();
    };

    // Crash after the new key was written but before the keystore commit.
    let unused = serde_json::to_value([9u8; 32]).unwrap();
    write_both(&old, &unused);
    assert!(fixture.load().unwrap().decrypt_record("keep").is_ok());
    assert_eq!(fixture.held_keys(), vec![old.clone()]);

    // Crash after the commit but before the old key was destroyed.
    store.withdraw_and_shred("erase", subject(), None, 20).unwrap();
    save_sqlite_store(&store, &fixture.paths).unwrap();
    let new = fixture.held_keys()[0].clone();
    write_both(&old, &new);
    assert!(fixture.load().unwrap().decrypt_record("keep").is_ok());
    assert_eq!(fixture.held_keys(), vec![new]);
    assert!(load_sqlite_store(&fixture.backup(), derive_kek(KEK)).is_err());
}

#[test]
fn erasure_finished_during_recovery_also_changes_the_epoch() {
    let (fixture, mut store) = EpochFixture::new("epoch-recover", true);
    let before = fixture.held_keys();
    store.withdraw_and_shred("erase", subject(), None, 20).unwrap();
    save_sqlite_store(&store, &fixture.paths).unwrap();

    // Put back the state of a crash right after the ledger was written.
    std::fs::write(&fixture.root, serde_json::to_vec(&before).unwrap()).unwrap();
    for suffix in ["-wal", "-shm"] {
        let mut side = fixture.paths.keystore_db.clone().into_os_string();
        side.push(suffix);
        let _ = std::fs::remove_file(side);
    }
    std::fs::copy(fixture.backup().keystore_db, &fixture.paths.keystore_db).unwrap();

    let recovered = fixture.load().unwrap();
    assert!(recovered.decrypt_record("erase").is_err());
    assert_ne!(fixture.held_keys(), before);
    assert!(load_sqlite_store(&fixture.backup(), derive_kek(KEK)).is_err());
}

#[test]
fn epoch_root_cannot_be_forgotten_or_taken_from_another_store() {
    let (fixture, _) = EpochFixture::new("epoch-misuse", true);
    let held = fixture.held_keys();
    let without = SqlitePaths { epoch_root: None, ..fixture.paths.clone() };
    assert!(matches!(
        load_sqlite_store(&without, derive_kek(KEK)),
        Err(StoreError::EpochRootRequired)
    ));

    let other = SqlitePaths::in_dir(fixture.dir.path().join("other")).with_epoch_root(&fixture.root);
    assert!(matches!(
        save_sqlite_store(&new_store(), &other),
        Err(StoreError::EpochRootInUse)
    ));
    assert_eq!(fixture.held_keys(), held);
}

#[test]
fn existing_store_can_adopt_an_epoch_root() {
    let (fixture, mut store) = EpochFixture::new("epoch-adopt", false);
    let upgraded = fixture.paths.clone().with_epoch_root(&fixture.root);
    let loaded = load_sqlite_store(&upgraded, derive_kek(KEK)).unwrap();
    save_sqlite_store(&loaded, &upgraded).unwrap();
    assert!(load_sqlite_store(&upgraded, derive_kek(KEK)).unwrap().decrypt_record("keep").is_ok());
    seal(&mut store, "x", (10, 900), &[]);
    assert!(save_sqlite_store(&store, &fixture.paths).is_err(), "protection cannot be dropped");
}

// ---- offline bundle verification ----

/// Recompute hash and signature, as a dishonest operator with the key could.
fn reseal(bundle: &mut AuditorEvidenceBundle, key: &ed25519_dalek::SigningKey) {
    use ed25519_dalek::Signer;
    // Same field order as the struct, which is what the hash covers.
    let text = serde_json::to_string(&*bundle).unwrap();
    let body = format!("{}}}", &text[..text.find(",\"bundle_hash_blake3\"").unwrap()]);
    let hash = blake3::hash(body.as_bytes());
    bundle.bundle_hash_blake3 = hex::encode(hash.as_bytes());
    bundle.controller_signature = Some(hex::encode(key.sign(hash.as_bytes()).to_bytes()));
    assert!(bundle.verify_bundle_hash(), "test must reproduce the real hash");
}

fn bundle_fixture() -> (ErasureStore, AuditorEvidenceBundle) {
    let mut store = new_store();
    seal(&mut store, "a", (10, 900 * DAY), &[]);
    seal(&mut store, "b", (10, 900 * DAY), &[]);
    let due = store.request_shred("a", subject(), Some("T-1".into()), 20).unwrap();
    store.approve_shred("a", [7u8; 32], due + 1).unwrap();
    let key = store.signing_key().unwrap();
    let bundle = build_evidence_bundle(&store.ledger, Some(&key), None, due + 2).unwrap();
    (store, bundle)
}

#[test]
fn honest_bundle_verifies_and_the_key_must_be_the_expected_one() {
    let (store, bundle) = bundle_fixture();
    let key = hex::encode(store.controller_id().unwrap());
    let report = verify_bundle(&bundle, Some(&key), None);
    assert!(report.passed(), "{:?}", report.problems);
    assert!(!verify_bundle(&bundle, Some(&"00".repeat(32)), None).passed());
}

#[test]
fn operator_cannot_sign_a_false_summary_or_hide_an_event() {
    let (store, honest) = bundle_fixture();
    let key = store.signing_key().unwrap();
    assert_eq!(honest.summary.obligations_missed, 1);

    let mut lie = honest.clone();
    lie.summary.obligations_missed = 0;
    reseal(&mut lie, &key);
    assert!(!verify_bundle(&lie, None, None).passed());

    let mut lie = honest.clone();
    lie.compliance_checks[3].satisfied = true;
    reseal(&mut lie, &key);
    assert!(!verify_bundle(&lie, None, None).passed());

    let mut lie = honest.clone();
    lie.certificates.retain(|c| !matches!(c.event, DispositionEvent::ObligationMissed(_)));
    reseal(&mut lie, &key);
    assert!(!verify_bundle(&lie, None, None).passed());
    lie.total_ledger_events = lie.certificates.len();
    reseal(&mut lie, &key);
    assert!(!verify_bundle(&lie, None, None).passed());
}

#[test]
fn previous_bundle_exposes_a_rewritten_history() {
    let (mut store, earlier) = bundle_fixture();
    store.withdraw_and_shred("b", subject(), Some("T-2".into()), 50 * DAY).unwrap();
    let key = store.signing_key().unwrap();
    let later = build_evidence_bundle(&store.ledger, Some(&key), None, 51 * DAY).unwrap();
    assert!(verify_bundle(&later, None, Some(&earlier)).passed());

    // Same operator, same key, but a clean new ledger without the missed deadline.
    let mut rewritten = DispositionLedger::new();
    rewritten.controller_pubkey = store.ledger.controller_pubkey;
    for (event, _) in store.ledger.events() {
        if !matches!(event, DispositionEvent::ObligationMissed(_)) {
            rewritten.record(event.clone()).unwrap();
        }
    }
    let forged = build_evidence_bundle(&rewritten, Some(&key), None, 51 * DAY).unwrap();
    assert!(!verify_bundle(&forged, None, Some(&earlier)).passed());
}

#[test]
fn single_ticket_bundle_says_what_it_cannot_show() {
    let (store, _) = bundle_fixture();
    let bundle = build_evidence_bundle(&store.ledger, None, Some("T-1".into()), 40 * DAY).unwrap();
    let report = verify_bundle(&bundle, None, None);
    assert!(report.passed(), "{:?}", report.problems);
    assert!(report.not_checked.iter().any(|n| n.contains("single-ticket")));
}

// ---- Rekor ----

/// Check a request as Rekor does: the key and signature must verify over the digest alone.
fn rekor_accepts(digest_len: usize, signature: &[u8], spki: &[u8], root: [u8; 32]) -> bool {
    use ed25519_dalek::{Digest, Sha512, Signature, VerifyingKey};
    let key = VerifyingKey::from_bytes(spki[12..].try_into().unwrap()).unwrap();
    let signature = Signature::from_slice(signature).unwrap();
    digest_len == 64
        && key
            .verify_prehashed(Sha512::new_with_prefix(root), None, &signature)
            .is_ok()
}

async fn serve_mock(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn b64(value: &serde_json::Value) -> Vec<u8> {
    B64.decode(value.as_str().unwrap()).unwrap()
}

const ROOT: [u8; 32] = [9; 32];

#[tokio::test]
async fn rekor_v2_gets_a_verifiable_signature_and_the_entry_is_kept() {
    let app = Router::new().route(
        "/api/v2/log/entries",
        post(|Json(body): Json<serde_json::Value>| async move {
            let request = &body["hashedRekordRequestV002"];
            let verifier = &request["signature"]["verifier"];
            assert_eq!(verifier["keyDetails"], "PKIX_ED25519_PH");
            assert!(rekor_accepts(
                b64(&request["digest"]).len(),
                &b64(&request["signature"]["content"]),
                &b64(&verifier["publicKey"]["rawBytes"]),
                ROOT,
            ));
            let entry = serde_json::json!({
                "spec": { "hashedRekordV002": { "data": { "digest": request["digest"] } } }
            });
            Json(serde_json::json!({
                "logIndex": "7",
                "integratedTime": "0",
                "canonicalizedBody": B64.encode(entry.to_string())
            }))
        }),
    );
    let key = new_store().signing_key().unwrap();
    let mut anchor = anchor_rekor(&serve_mock(app).await, &key, ROOT, 1, 5).await.unwrap();
    assert_eq!(anchor.rekor_log_index, Some(7));
    assert_eq!(anchor.gen_time_unix, None, "a v2 log states no time");
    assert!(verify_anchor_imprint(&anchor));

    anchor.anchored_root = [1; 32];
    assert!(!verify_anchor_imprint(&anchor), "entry is for another root");
    anchor.anchored_root = ROOT;
    anchor.rekor_entry = None;
    assert!(!verify_anchor_imprint(&anchor), "a bare index proves nothing");
}

#[tokio::test]
async fn rekor_v1_is_used_when_v2_is_missing_and_a_repeat_finds_the_first_entry() {
    use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get};
    use std::sync::{Arc, Mutex};
    type Log = Arc<Mutex<Option<serde_json::Value>>>;

    async fn add(State(log): State<Log>, Json(body): Json<serde_json::Value>) -> impl IntoResponse {
        let spec = &body["spec"];
        assert_eq!(spec["data"]["hash"]["algorithm"], "sha512");
        let pem = String::from_utf8(b64(&spec["signature"]["publicKey"]["content"])).unwrap();
        assert!(rekor_accepts(
            hex::decode(spec["data"]["hash"]["value"].as_str().unwrap()).unwrap().len(),
            &b64(&spec["signature"]["content"]),
            &B64.decode(pem.lines().nth(1).unwrap()).unwrap(),
            ROOT,
        ));
        let mut log = log.lock().unwrap();
        if log.is_some() {
            let location = [("location", "/api/v1/log/entries/abc")];
            return (StatusCode::CONFLICT, location).into_response();
        }
        let entry = serde_json::json!({ "abc": {
            "logIndex": 3, "integratedTime": 1000, "body": B64.encode(body.to_string())
        } });
        *log = Some(entry.clone());
        (StatusCode::CREATED, Json(entry)).into_response()
    }
    async fn read(State(log): State<Log>) -> Json<serde_json::Value> {
        Json(log.lock().unwrap().clone().unwrap())
    }
    let app = Router::new()
        .route("/api/v1/log/entries", post(add))
        .route("/api/v1/log/entries/abc", get(read))
        .with_state(Log::default());
    let url = serve_mock(app).await;
    let key = new_store().signing_key().unwrap();
    for _ in 0..2 {
        let anchor = anchor_rekor(&url, &key, ROOT, 1, 5).await.unwrap();
        assert_eq!(anchor.rekor_uuid.as_deref(), Some("abc"));
        assert_eq!((anchor.rekor_log_index, anchor.gen_time_unix), (Some(3), Some(1000)));
        assert!(verify_anchor_imprint(&anchor));
    }
}

#[tokio::test]
async fn rekor_reply_for_another_root_is_refused() {
    let app = Router::new().route(
        "/api/v2/log/entries",
        post(|| async {
            let entry = serde_json::json!({
                "spec": { "hashedRekordV002": { "data": { "digest": B64.encode([0u8; 64]) } } }
            });
            Json(serde_json::json!({
                "logIndex": "7", "canonicalizedBody": B64.encode(entry.to_string())
            }))
        }),
    );
    let key = new_store().signing_key().unwrap();
    assert!(anchor_rekor(&serve_mock(app).await, &key, ROOT, 1, 5).await.is_err());
}

#[tokio::test]
async fn an_unchanged_ledger_is_not_sent_to_rekor_twice() {
    let mut store = new_store();
    seal(&mut store, "a", (10, 900), &[]);
    let url = "https://log.example";
    assert!(store.ledger.rekor_anchor_for_root(url).is_none());
    let mut saved = anchor(TimestampProvider::SigstoreRekor, store.ledger.root(), 1);
    saved.endpoint = url.into();
    store.ledger.record_anchor(saved.clone());
    assert_eq!(store.ledger.rekor_anchor_for_root(url), None, "no saved entry");
    let digest = <ed25519_dalek::Sha512 as ed25519_dalek::Digest>::digest(saved.anchored_root);
    let body = serde_json::json!({ "spec": { "data": { "hash": { "value": hex::encode(digest) } } } });
    saved.rekor_log_index = Some(3);
    saved.rekor_entry = Some(
        serde_json::json!({ "abc": { "logIndex": 3, "body": B64.encode(body.to_string()) } }).to_string(),
    );
    store.ledger.record_anchor(saved.clone());
    assert_eq!(store.ledger.rekor_anchor_for_root(url), Some(saved));
    assert_eq!(store.ledger.rekor_anchor_for_root("https://other.example"), None);
    seal(&mut store, "b", (10, 900), &[]);
    assert_eq!(store.ledger.rekor_anchor_for_root(url), None, "the root moved on");
}

#[cfg(unix)]
#[test]
fn serve_exits_cleanly_when_asked_to_stop() {
    use std::io::{BufRead, BufReader};
    let dir = TempDir::new("stop");
    let mut child = Command::new(env!("CARGO_BIN_EXE_erasure-proof"))
        .env("ERASURE_KEK", KEK)
        .args(["--state", dir.path().join("s.json").to_str().unwrap()])
        .args(["serve", "--bind", "127.0.0.1:0"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert!(line.contains("listening"), "{line}");
    std::thread::sleep(std::time::Duration::from_millis(200));
    Command::new("kill").arg(child.id().to_string()).status().unwrap();
    // A process killed by the signal has no exit code.
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

// ---- operator roles ----

async fn call(addr: std::net::SocketAddr, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
    let resp = reqwest::Client::new()
        .request(method.parse().unwrap(), format!("http://{addr}{path}"))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    (resp.status().as_u16(), resp.text().await.unwrap())
}

const FOREVER: (u64, u64) = (10, 9_000_000_000);

fn seal_dual_control(store: &mut ErasureStore, id: &str, parents: &[&str]) {
    let policy = SealPolicy { require_dual_control: true, ..SealPolicy::default() };
    store.seal_record(id, subject(), policy, b"secret", FOREVER).unwrap();
    store
        .set_parent_ids(id, parents.iter().map(|p| p.to_string()).collect())
        .unwrap();
}

#[tokio::test]
async fn shared_token_cannot_play_both_requester_and_approver() {
    let dir = TempDir::new("shared-token");
    let mut store = new_store();
    seal_dual_control(&mut store, "v", &[]);
    let state = AppState::new(store, dir.path().join("s.json"), Some("tok".into()));
    let shared = state.store.clone();
    let addr = serve(state).await;
    let (status, _) = call(addr, "POST", "/vaults/v/request-shred", "tok", r#"{"requester":"alice"}"#).await;
    assert_eq!(status, 200);
    let (status, _) = call(addr, "POST", "/vaults/v/approve-shred", "tok", r#"{"approver":"bob"}"#).await;
    assert_eq!(status, 403);
    assert!(shared.lock().unwrap().decrypt_record("v").is_ok());
}

#[test]
fn one_person_cannot_destroy_a_dual_control_record_through_its_parent() {
    let mut store = new_store();
    seal(&mut store, "root", FOREVER, &[]);
    seal(&mut store, "mid", FOREVER, &["root"]);
    seal_dual_control(&mut store, "leaf", &["mid"]);
    let withdrawn = store
        .withdraw_and_shred("root", subject(), None, 20)
        .and_then(|cert| store.cascade_from_certificate("root", &cert, 20));
    assert!(withdrawn.is_err());
    for id in ["root", "mid", "leaf"] {
        assert!(store.decrypt_record(id).is_ok(), "{id} was destroyed by one person");
    }

    // Two people can still erase the whole tree.
    store.request_shred("root", [1u8; 32], None, 30).unwrap();
    let cert = store.approve_shred("root", [2u8; 32], 31).unwrap();
    store.cascade_from_certificate("root", &cert, 31).unwrap();
    assert!(store.decrypt_record("leaf").is_err());

    // Once the protected record is gone it no longer blocks a withdrawal.
    seal(&mut store, "again", FOREVER, &[]);
    store.set_parent_ids("leaf", vec!["again".into()]).unwrap();
    assert!(store.withdraw_and_shred("again", subject(), None, 40).is_ok());
}

#[tokio::test]
async fn each_role_reaches_only_its_own_endpoints() {
    const ROLES: [&str; 6] = ["app", "requester", "approver", "holds", "auditor", "scheduler"];
    let all: &[&str] = &ROLES;
    let routes: [(&str, &str, &[&str]); 21] = [
        ("GET", "/root", all),
        ("GET", "/hyok/info", all),
        ("GET", "/anchors", all),
        ("GET", "/vaults/none", all),
        ("POST", "/verify", all),
        ("POST", "/vaults/seal", &["app"]),
        ("GET", "/vaults/none/decrypt", &["app"]),
        ("GET", "/vaults/none/decrypt?hold_id=h", &["holds"]),
        ("POST", "/vaults/none/withdraw", &["app"]),
        ("POST", "/vaults/none/request-shred", &["requester"]),
        ("POST", "/vaults/none/approve-shred", &["approver"]),
        ("POST", "/vaults/none/cancel-shred", &["requester", "approver"]),
        ("POST", "/vaults/none/hold", &["holds"]),
        ("POST", "/vaults/none/release-hold", &["holds"]),
        ("POST", "/keystore/reconcile", &["scheduler"]),
        ("POST", "/deadlines/check", &["scheduler"]),
        ("POST", "/anchor", &["scheduler"]),
        ("GET", "/audit/bundle", &["auditor"]),
        ("GET", "/audit/bundle/html", &["auditor"]),
        ("GET", "/certificates/0", &["auditor"]),
        ("GET", "/certificates/0/html", &["auditor"]),
    ];
    let dir = TempDir::new("roles");
    let mut state = AppState::new(new_store(), dir.path().join("s.json"), None);
    let entries: Vec<_> = ROLES.iter().map(|r| format!("{r}-user={r}:tok-{r}")).collect();
    state.operator_tokens =
        parse_operator_tokens(&format!("{},open:tok-open", entries.join(","))).unwrap();
    let addr = serve(state).await;
    for (method, path, allowed) in routes {
        for role in ROLES {
            let (status, body) = call(addr, method, path, &format!("tok-{role}"), "{}").await;
            assert_ne!(status, 401, "{role} {method} {path}");
            assert_eq!(status != 403, allowed.contains(&role), "{role} {method} {path}: {status} {body}");
        }
        let (status, _) = call(addr, method, path, "tok-open", "{}").await;
        assert!(status != 401 && status != 403, "a token without roles lost {method} {path}");
        let (status, _) = call(addr, method, path, "wrong", "{}").await;
        assert_eq!(status, 401, "{method} {path}");
    }
}

#[tokio::test]
async fn dual_control_erasure_takes_a_requester_and_another_person() {
    let dir = TempDir::new("two-people");
    let mut store = new_store();
    seal_dual_control(&mut store, "v", &[]);
    let mut state = AppState::new(store, dir.path().join("s.json"), None);
    // Alice holds both roles, on two tokens and on one.
    state.operator_tokens = parse_operator_tokens(
        "alice=requester:a1, alice=approver:a2, alice=requester+approver:a3, bob=approver:b",
    )
    .unwrap();
    let addr = serve(state).await;
    let ask = |action: &'static str, token: &'static str| async move {
        call(addr, "POST", &format!("/vaults/v/{action}"), token, "{}").await.0
    };
    assert_eq!(ask("request-shred", "b").await, 403);
    assert_eq!(ask("request-shred", "a1").await, 200);
    assert_eq!(ask("approve-shred", "a1").await, 403);
    assert_eq!(ask("approve-shred", "a2").await, 400);
    assert_eq!(ask("approve-shred", "a3").await, 400);
    assert_eq!(ask("approve-shred", "b").await, 200);
}

#[test]
fn operator_token_mistakes_are_refused_without_printing_the_token() {
    for bad in [
        "alice=requestor:s3cret",
        "alice=:s3cret",
        "=app:s3cret",
        "alice=app:",
        "s3cret",
        "alice:s3cret,bob:s3cret",
    ] {
        let err = parse_operator_tokens(bad).expect_err(bad);
        assert!(!err.contains("s3cret"), "{err}");
    }
    // A token may contain ':' or '='.
    let map = parse_operator_tokens("alice=app:to:k=en").unwrap();
    assert!(map.contains_key(blake3::hash(b"to:k=en").as_bytes()));
    assert!(parse_operator_tokens("alice:k=en==").unwrap().values().all(|op| op.roles.is_none()));
}
