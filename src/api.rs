//! Axum HTTP API sidecar with Bearer auth and NIST SP 800-88 printable HTML certificates.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};

use crate::attestation::ObligationBasis;
use crate::crypto_shred::CryptoShredError;
use crate::demo::DEMO_HTML;
use crate::ledger::{DispositionCertificate, DispositionEvent};
use crate::store::{ErasureStore, StoreError};
use crate::vault::LawfulBasis;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<ErasureStore>>,
    pub state_path: PathBuf,
    pub api_token: Option<String>,
}

impl AppState {
    pub fn new(store: ErasureStore, state_path: PathBuf, api_token: Option<String>) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            state_path,
            api_token,
        }
    }
}

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/root", get(get_root))
        .route("/vaults/seal", post(seal_vault))
        .route("/vaults/{id}/decrypt", get(decrypt_vault))
        .route("/vaults/{id}/withdraw", post(withdraw_vault))
        .route("/deadlines/check", post(check_deadlines))
        .route("/verify", post(verify_certificate))
        .route("/certificates/{leaf_index}", get(get_certificate))
        .route("/certificates/{leaf_index}/html", get(get_certificate_html))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/health", get(health))
        .route("/demo", get(demo_ui))
        .merge(protected)
        .with_state(state)
}

async fn demo_ui() -> Html<&'static str> {
    Html(DEMO_HTML)
}

async fn require_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let Some(expected) = state.api_token.as_deref() else {
        return Ok(next.run(req).await);
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");

    // Constant-time comparison via blake3::Hash::eq (uses constant_time_eq).
    if blake3::hash(provided.as_bytes()) != blake3::hash(expected.as_bytes()) {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into()));
    }

    Ok(next.run(req).await)
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::VaultNotFound(msg) => ApiError(StatusCode::NOT_FOUND, msg),
            StoreError::Crypto(CryptoShredError::KeyShredded) => {
                ApiError(StatusCode::GONE, err.to_string())
            }
            StoreError::Vault(e) => ApiError(StatusCode::BAD_REQUEST, e.to_string()),
            StoreError::Attestation(e) => ApiError(StatusCode::BAD_REQUEST, e.to_string()),
            other => ApiError(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn subject_hash(subject: &str) -> [u8; 32] {
    *blake3::hash(subject.as_bytes()).as_bytes()
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    mmr_root: String,
    events: usize,
    vaults: usize,
}

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    Ok(Json(HealthResponse {
        status: "ok",
        mmr_root: hex::encode(store.ledger.root()),
        events: store.ledger.len(),
        vaults: store.vaults.len(),
    }))
}

#[derive(Serialize)]
struct RootResponse {
    mmr_root: String,
    events: usize,
}

async fn get_root(State(state): State<AppState>) -> Result<Json<RootResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    Ok(Json(RootResponse {
        mmr_root: hex::encode(store.ledger.root()),
        events: store.ledger.len(),
    }))
}

#[derive(Deserialize)]
struct SealRequest {
    id: String,
    subject: String,
    #[serde(default = "default_basis")]
    basis: LawfulBasis,
    #[serde(default)]
    obligation_basis: ObligationBasis,
    ttl_secs: u64,
    data: String,
}

fn default_basis() -> LawfulBasis {
    LawfulBasis::Consent
}

async fn seal_vault(
    State(state): State<AppState>,
    Json(req): Json<SealRequest>,
) -> Result<Json<DispositionCertificate>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let now = unix_now();
    let cert = store.seal_record(
        &req.id,
        subject_hash(&req.subject),
        req.basis,
        req.obligation_basis,
        req.data.as_bytes(),
        (now, now + req.ttl_secs),
    )?;
    store.save(&state.state_path)?;
    Ok(Json(cert))
}

#[derive(Serialize)]
struct DecryptResponse {
    id: String,
    data: String,
}

async fn decrypt_vault(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<DecryptResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let bytes = store.decrypt_record(&id)?;
    Ok(Json(DecryptResponse {
        id,
        data: String::from_utf8_lossy(&bytes).into_owned(),
    }))
}

#[derive(Deserialize)]
struct WithdrawRequest {
    #[serde(default = "default_caller")]
    by: String,
}

fn default_caller() -> String {
    "controller".into()
}

async fn withdraw_vault(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<WithdrawRequest>,
) -> Result<Json<DispositionCertificate>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let caller = if req.by == "controller" {
        store.controller_id()?
    } else {
        subject_hash(&req.by)
    };
    let cert = store.withdraw_and_shred(&id, caller, unix_now())?;
    store.save(&state.state_path)?;
    Ok(Json(cert))
}

#[derive(Deserialize)]
struct DeadlineCheckRequest {
    now: Option<u64>,
}

async fn check_deadlines(
    State(state): State<AppState>,
    Json(req): Json<DeadlineCheckRequest>,
) -> Result<Json<Vec<DispositionCertificate>>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let certs = store.check_deadlines(req.now.unwrap_or_else(unix_now))?;
    store.save(&state.state_path)?;
    Ok(Json(certs))
}

#[derive(Deserialize)]
struct VerifyRequest {
    cert: DispositionCertificate,
    expected_root: Option<String>,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
    leaf_index: u64,
    mmr_root: String,
}

async fn verify_certificate(
    State(state): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let expected_root: [u8; 32] = match req.expected_root {
        Some(r) => hex::decode(r.trim())
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("invalid hex: {e}")))?
            .try_into()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "root must be 32-byte hex".into()))?,
        None => {
            let store = state
                .store
                .lock()
                .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
            store.ledger.root()
        }
    };

    let valid = req.cert.verify(&expected_root);
    Ok(Json(VerifyResponse {
        valid,
        leaf_index: req.cert.position.leaf_index,
        mmr_root: hex::encode(expected_root),
    }))
}

async fn get_certificate(
    State(state): State<AppState>,
    Path(leaf_index): Path<u64>,
) -> Result<Json<DispositionCertificate>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let sk = store.signing_key()?;
    let cert = store
        .ledger
        .issue_signed_certificate(leaf_index, &sk)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("leaf {leaf_index} not found")))?;
    Ok(Json(cert))
}

async fn get_certificate_html(
    State(state): State<AppState>,
    Path(leaf_index): Path<u64>,
) -> Result<Html<String>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let sk = store.signing_key()?;
    let cert = store
        .ledger
        .issue_signed_certificate(leaf_index, &sk)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("leaf {leaf_index} not found")))?;
    Ok(Html(render_certificate_html(&cert)))
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render a printable NIST SP 800-88 / Global Certificate of Disposition.
pub fn render_certificate_html(cert: &DispositionCertificate) -> String {
    let (kind, summary) = match &cert.event {
        DispositionEvent::VaultSealed {
            vault_id,
            lawful_basis,
            sealed_at,
            expires_at,
            ..
        } => (
            "Retention Vault Sealed",
            format!("Vault `{vault_id}` sealed under {lawful_basis:?} (epoch {sealed_at} -> {expires_at})."),
        ),
        DispositionEvent::ShredTriggered {
            vault_id,
            reason,
            triggered_at,
            ..
        } => (
            "Crypto-Shred Triggered",
            format!("Vault `{vault_id}` DEK destroyed ({reason:?}) at epoch {triggered_at}."),
        ),
        DispositionEvent::ErasureAttested {
            attestation_id,
            obligation_basis,
            method,
            verification_code,
            attested_at,
            ..
        } => (
            "Certificate of Media Disposition (NIST SP 800-88 / Global)",
            format!(
                "Attestation `{attestation_id}` verified under {} via {method:?} (code={verification_code}) at epoch {attested_at}.",
                obligation_basis.label()
            ),
        ),
        DispositionEvent::ObligationMissed(neg) => (
            "Negative Proof: Erasure Obligation Lapsed",
            format!(
                "Attestation `{}` ({}) lapsed un-attested past deadline {} (detected {}).",
                neg.attestation_id,
                neg.obligation_basis.label(),
                neg.deadline_epoch,
                neg.detected_at
            ),
        ),
    };

    let pubkey_hex = cert
        .controller_pubkey
        .map(hex::encode)
        .unwrap_or_else(|| "unsigned".into());
    let sig_hex = cert
        .signature
        .as_ref()
        .map(hex::encode)
        .unwrap_or_else(|| "none".into());

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{kind}</title>
<style>
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-width: 780px; margin: 40px auto; padding: 24px; color: #111; border: 2px solid #111; }}
  h1 {{ font-size: 18px; margin-top: 0; border-bottom: 1px solid #ccc; padding-bottom: 8px; }}
  .row {{ margin: 10px 0; }}
  .label {{ font-weight: bold; display: inline-block; width: 170px; }}
  .mono {{ word-break: break-all; background: #f5f5f5; padding: 2px 6px; }}
  @media print {{ body {{ border: none; margin: 0; }} }}
</style>
</head>
<body>
  <h1>{kind}</h1>
  <div class="row"><span class="label">Summary:</span> {summary}</div>
  <div class="row"><span class="label">Leaf Index:</span> {leaf} (MMR size {mmr_size})</div>
  <div class="row"><span class="label">Leaf Hash:</span> <span class="mono">{leaf_hash}</span></div>
  <div class="row"><span class="label">MMR Root:</span> <span class="mono">{mmr_root}</span></div>
  <div class="row"><span class="label">Controller Key:</span> <span class="mono">{pubkey_hex}</span></div>
  <div class="row"><span class="label">Ed25519 Sig:</span> <span class="mono">{sig_hex}</span></div>
</body>
</html>"#,
        kind = escape_html(kind),
        summary = escape_html(&summary),
        leaf = cert.position.leaf_index,
        mmr_size = cert.position.mmr_size,
        leaf_hash = hex::encode(cert.leaf_hash),
        mmr_root = hex::encode(cert.mmr_root),
        pubkey_hex = escape_html(&pubkey_hex),
        sig_hex = escape_html(&sig_hex),
    )
}
