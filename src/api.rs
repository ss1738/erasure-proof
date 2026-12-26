//! Axum HTTP API sidecar with multi-operator Bearer auth, dual-control DSAR
//! binding, HYOK metadata, RFC 3161 anchoring, webhooks, and NIST SP 800-88 Rev. 2
//! printable HTML certificates.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, MethodRouter},
    Extension, Json, Router,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::attestation::ObligationBasis;
use crate::bundle::{build_evidence_bundle, render_bundle_html, AuditorEvidenceBundle};
use crate::crypto_shred::{
    decrypt_with_dek, encrypt_with_new_dek, CryptoShredError, DataEncryptionKey,
};
use zeroize::Zeroize;
use crate::demo::DEMO_HTML;
use crate::kms::{HyokInfo, KekProvider, KekProviderKind};
use crate::ledger::{DispositionCertificate, DispositionEvent, TimestampAnchor};
use crate::operators::{role_names, Operator, Role};
use crate::sqlite_store::{save_sqlite_store, SqlitePaths};
use crate::store::{ErasureStore, SealPolicy, StoreError, StorePaths};
use crate::rekor::anchor_rekor;
use crate::timestamp::{anchor_rfc3161, verify_anchor_imprint};
use crate::vault::LawfulBasis;
use crate::webhook::{dispatch_webhook, WebhookConfig, WebhookPayload};

const MAX_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct AuthenticatedOperator {
    pub name: String,
    pub id_hash: [u8; 32],
    operator: Operator,
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<ErasureStore>>,
    pub paths: StorePaths,
    pub api_token: Option<String>,
    /// Map of `blake3(bearer_token)` -> operator, for enforceable dual-control and roles.
    pub operator_tokens: BTreeMap<[u8; 32], Operator>,
    pub require_dsar_ticket: bool,
    pub hyok_info: HyokInfo,
    pub kek_provider: Option<Arc<KekProvider>>,
    pub tsa_url: Option<String>,
    pub rekor_url: Option<String>,
    pub auto_anchor: bool,
    pub sqlite_paths: Option<SqlitePaths>,
    pub webhook: Option<WebhookConfig>,
}

impl AppState {
    pub fn new(store: ErasureStore, state_path: PathBuf, api_token: Option<String>) -> Self {
        Self::with_paths(store, StorePaths::from_base(&state_path), api_token)
    }

    pub fn with_paths(
        store: ErasureStore,
        paths: StorePaths,
        api_token: Option<String>,
    ) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
            paths,
            api_token,
            operator_tokens: BTreeMap::new(),
            require_dsar_ticket: false,
            hyok_info: HyokInfo::for_provider(KekProviderKind::LocalHyok, None),
            kek_provider: None,
            tsa_url: None,
            rekor_url: None,
            auto_anchor: false,
            sqlite_paths: None,
            webhook: None,
        }
    }
}

fn persist_store(state: &AppState, store: &ErasureStore) -> Result<(), StoreError> {
    if let Some(sqlite) = &state.sqlite_paths {
        save_sqlite_store(store, sqlite)
    } else {
        store.save_to_paths(&state.paths)
    }
}

/// Limit a route to operators holding one of `allowed`.
fn only(allowed: &'static [Role], route: MethodRouter<AppState>) -> MethodRouter<AppState> {
    route.route_layer(middleware::from_fn_with_state(allowed, require_role))
}

async fn require_role(
    State(allowed): State<&'static [Role]>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if let Some(op) = req.extensions().get::<AuthenticatedOperator>() {
        op.ensure_role(allowed)?;
    }
    Ok(next.run(req).await)
}

impl AuthenticatedOperator {
    fn ensure_role(&self, allowed: &[Role]) -> Result<(), ApiError> {
        if self.operator.has_any(allowed) {
            return Ok(());
        }
        Err(ApiError(
            StatusCode::FORBIDDEN,
            format!("operator '{}' needs one of these roles: {}", self.name, role_names(allowed)),
        ))
    }
}

pub fn router(state: AppState) -> Router {
    use Role::*;
    let protected = Router::new()
        // Open to every operator: no record contents, and nothing changes.
        .route("/root", get(get_root))
        .route("/hyok/info", get(get_hyok_info))
        .route("/vaults/{id}", get(get_vault_status))
        .route("/anchors", get(list_anchors))
        .route("/verify", post(verify_certificate))
        .route("/vaults/seal", only(&[App], post(seal_vault)))
        // `decrypt_vault` narrows this further, depending on whether a hold is named.
        .route("/vaults/{id}/decrypt", only(&[App, Holds], get(decrypt_vault)))
        .route("/vaults/{id}/withdraw", only(&[App], post(withdraw_vault)))
        .route("/vaults/{id}/request-shred", only(&[Requester], post(request_shred)))
        .route("/vaults/{id}/approve-shred", only(&[Approver], post(approve_shred)))
        .route("/vaults/{id}/cancel-shred", only(&[Requester, Approver], post(cancel_shred)))
        .route("/vaults/{id}/hold", only(&[Holds], post(place_hold)))
        .route("/vaults/{id}/release-hold", only(&[Holds], post(release_hold)))
        .route("/keystore/reconcile", only(&[Scheduler], post(reconcile_keystore)))
        .route("/deadlines/check", only(&[Scheduler], post(check_deadlines)))
        .route("/anchor", only(&[Scheduler], post(anchor_ledger)))
        .route("/audit/bundle", only(&[Auditor], get(get_audit_bundle)))
        .route("/audit/bundle/html", only(&[Auditor], get(get_audit_bundle_html)))
        .route("/certificates/{leaf_index}", only(&[Auditor], get(get_certificate)))
        .route("/certificates/{leaf_index}/html", only(&[Auditor], get(get_certificate_html)))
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
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    // Multi-operator token mode (enforces distinct cryptographic identities for dual-control).
    if !state.operator_tokens.is_empty() {
        let Some(tok) = provided else {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into()));
        };
        let tok_hash = subject_hash(tok);
        if let Some(operator) = state.operator_tokens.get(&tok_hash) {
            req.extensions_mut().insert(AuthenticatedOperator {
                name: operator.name.clone(),
                id_hash: subject_hash(&operator.name),
                operator: operator.clone(),
            });
            return Ok(next.run(req).await);
        }
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized".into()));
    }

    // Legacy single Bearer token mode.
    let Some(expected) = state.api_token.as_deref() else {
        return Ok(next.run(req).await);
    };
    let tok = provided.unwrap_or("");
    if blake3::hash(tok.as_bytes()) != blake3::hash(expected.as_bytes()) {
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
            StoreError::KeystoreMissing
            | StoreError::RetentionExpired(_)
            | StoreError::ErasurePending(_)
            | StoreError::AlreadyShredded(_) => ApiError(StatusCode::GONE, err.to_string()),
            StoreError::HoldNotFound(..) => ApiError(StatusCode::NOT_FOUND, err.to_string()),
            StoreError::InvalidHoldId => ApiError(StatusCode::BAD_REQUEST, err.to_string()),
            StoreError::VaultIdInUse(_) | StoreError::LedgerConflict => {
                ApiError(StatusCode::CONFLICT, err.to_string())
            }
            StoreError::ResurrectionBlocked(msg) => ApiError(StatusCode::CONFLICT, msg),
            StoreError::DerivedVaultNeedsApproval(_) => {
                ApiError(StatusCode::BAD_REQUEST, err.to_string())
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

fn verify_subject_signature(
    pubkey_hex: &str,
    sig_hex: &str,
    message: &[u8],
) -> Result<[u8; 32], ApiError> {
    let pk_bytes: [u8; 32] = hex::decode(pubkey_hex.trim())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid subject_pubkey hex".into()))?
        .try_into()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "subject_pubkey must be 32 bytes".into()))?;
    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid signature hex".into()))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid Ed25519 public key".into()))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid Ed25519 signature".into()))?;
    vk.verify(message, &sig)
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "subject signature verification failed".into()))?;
    Ok(pk_bytes)
}

fn emit_cert_webhook(state: &AppState, event_type: &str, cert: &DispositionCertificate) {
    let event_type = match cert.event {
        DispositionEvent::ErasureDeferred { .. } => "on_erasure_deferred",
        _ => event_type,
    };
    let dsar_ticket_id = cert.event.dsar_ticket_id().map(str::to_string);
    dispatch_webhook(
        state.webhook.clone(),
        WebhookPayload {
            event_type: event_type.to_string(),
            dsar_ticket_id,
            mmr_root: hex::encode(cert.mmr_root),
            leaf_index: cert.position.leaf_index,
            timestamp: unix_now(),
            certificate: cert.clone(),
        },
    );
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    kek_provider: String,
    instant_shred_capable: bool,
    mmr_root: String,
    events: usize,
    vaults: usize,
    timestamp_anchors: usize,
    resurrections_blocked: usize,
}

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    Ok(Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        kek_provider: state.hyok_info.kek_provider.clone(),
        instant_shred_capable: state.hyok_info.instant_shred_capable,
        mmr_root: hex::encode(store.ledger.root()),
        events: store.ledger.len(),
        vaults: store.vaults.len(),
        timestamp_anchors: store.ledger.timestamp_anchors.len(),
        resurrections_blocked: store.resurrections_blocked.len(),
    }))
}

async fn get_hyok_info(State(state): State<AppState>) -> Json<HyokInfo> {
    Json(state.hyok_info.clone())
}

#[derive(Serialize)]
struct ReconcileResponse {
    scrubbed_count: usize,
    scrubbed_vault_ids: Vec<String>,
    total_resurrections_blocked: usize,
}

async fn reconcile_keystore(
    State(state): State<AppState>,
) -> Result<Json<ReconcileResponse>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let scrubbed = store.reconcile_tombstones();
    if !scrubbed.is_empty() {
        persist_store(&state, &store)?;
    }
    Ok(Json(ReconcileResponse {
        scrubbed_count: scrubbed.len(),
        scrubbed_vault_ids: scrubbed,
        total_resurrections_blocked: store.resurrections_blocked.len(),
    }))
}

#[derive(Serialize)]
struct RootResponse {
    mmr_root: String,
    events: usize,
    anchors: usize,
}

async fn get_root(State(state): State<AppState>) -> Result<Json<RootResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    Ok(Json(RootResponse {
        mmr_root: hex::encode(store.ledger.root()),
        events: store.ledger.len(),
        anchors: store.ledger.timestamp_anchors.len(),
    }))
}

#[derive(Deserialize)]
struct SealRequest {
    id: String,
    subject: Option<String>,
    /// Optional 32-byte Ed25519 subject public key hex (enables cryptographic Art. 17 withdrawal).
    subject_pubkey: Option<String>,
    #[serde(default = "default_basis")]
    basis: LawfulBasis,
    #[serde(default)]
    obligation_basis: ObligationBasis,
    #[serde(default)]
    require_dual_control: bool,
    #[serde(default)]
    require_dsar_ticket: bool,
    #[serde(default)]
    parent_ids: Vec<String>,
    ttl_secs: u64,
    data: String,
}

fn default_basis() -> LawfulBasis {
    LawfulBasis::Consent
}

fn parse_subject_ref(req: &SealRequest) -> Result<[u8; 32], ApiError> {
    if let Some(pk_hex) = &req.subject_pubkey {
        let bytes: [u8; 32] = hex::decode(pk_hex.trim())
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "invalid subject_pubkey hex".into()))?
            .try_into()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "subject_pubkey must be 32 bytes".into()))?;
        return Ok(bytes);
    }
    let subj = req
        .subject
        .as_deref()
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "subject or subject_pubkey required".into()))?;
    Ok(subject_hash(subj))
}

async fn seal_vault(
    State(state): State<AppState>,
    Json(req): Json<SealRequest>,
) -> Result<Json<DispositionCertificate>, ApiError> {
    let now = unix_now();
    let expires_at = now
        .checked_add(req.ttl_secs)
        .ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "ttl_secs is too large".into()))?;
    let subject_ref = parse_subject_ref(&req)?;
    let policy = SealPolicy {
        lawful_basis: req.basis,
        obligation_basis: req.obligation_basis,
        require_dual_control: req.require_dual_control,
        require_dsar_ticket: req.require_dsar_ticket || state.require_dsar_ticket,
    };

    let cert = if let Some(provider) = state
        .kek_provider
        .as_ref()
        .filter(|p| p.kind() != KekProviderKind::LocalHyok)
    {
        let (payload, dek) =
            encrypt_with_new_dek(req.data.as_bytes()).map_err(StoreError::Crypto)?;
        let wrapped_dek = provider
            .wrap(&dek.key)
            .await
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
        dek.shred();

        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let cert = store.seal_record_with_wrapped_dek(
            &req.id,
            subject_ref,
            policy,
            payload,
            wrapped_dek,
            (now, expires_at),
        )?;
        if !req.parent_ids.is_empty() {
            store.set_parent_ids(&req.id, req.parent_ids)?;
        }
        persist_store(&state, &store)?;
        cert
    } else {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let cert = store.seal_record(
            &req.id,
            subject_ref,
            policy,
            req.data.as_bytes(),
            (now, expires_at),
        )?;
        if !req.parent_ids.is_empty() {
            store.set_parent_ids(&req.id, req.parent_ids)?;
        }
        persist_store(&state, &store)?;
        cert
    };
    Ok(Json(cert))
}

#[derive(Serialize)]
struct VaultStatusResponse {
    id: String,
    status: crate::vault::VaultStatus,
    lawful_basis: Option<LawfulBasis>,
    obligation_basis: ObligationBasis,
    require_dual_control: bool,
    require_dsar_ticket: bool,
    parent_ids: Vec<String>,
    pending_shred: Option<crate::vault::PendingShredRequest>,
    sealed_at: Option<u64>,
    expires_at: Option<u64>,
    has_dek: bool,
}

async fn get_vault_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<VaultStatusResponse>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let vault = store
        .vaults
        .get(&id)
        .ok_or_else(|| StoreError::VaultNotFound(id.clone()))?;
    Ok(Json(VaultStatusResponse {
        id: vault.id.clone(),
        status: vault.status(),
        lawful_basis: vault.lawful_basis,
        obligation_basis: vault.obligation_basis,
        require_dual_control: vault.require_dual_control,
        require_dsar_ticket: vault.require_dsar_ticket,
        parent_ids: vault.parent_ids.clone(),
        pending_shred: vault.pending_shred.clone(),
        sealed_at: vault.sealed_at,
        expires_at: vault.expires_at,
        has_dek: store.wrapped_deks.contains_key(&id),
    }))
}

#[derive(Serialize)]
struct DecryptResponse {
    id: String,
    data: String,
}

#[derive(Deserialize)]
struct DecryptQuery {
    /// Read the record under this legal hold. The access is written to the ledger.
    hold_id: Option<String>,
}

#[derive(Deserialize)]
struct HoldRequest {
    hold_id: String,
}

async fn place_hold(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<HoldRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    store.place_hold(&id, &req.hold_id, unix_now())?;
    persist_store(&state, &store)?;
    Ok(Json(serde_json::json!({
        "vault_id": id,
        "active_holds": store.ledger.erasure_state(&id).active_holds,
    })))
}

async fn release_hold(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<HoldRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (certificate, active_holds) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let certificate = store.release_hold(&id, &req.hold_id, unix_now())?;
        persist_store(&state, &store)?;
        (certificate, store.ledger.erasure_state(&id).active_holds)
    };
    if let Some(cert) = &certificate {
        auto_anchor(&state).await;
        emit_cert_webhook(&state, "on_shred_triggered", cert);
    }
    Ok(Json(serde_json::json!({
        "vault_id": id,
        "active_holds": active_holds,
        "certificate": certificate,
    })))
}

/// 200 once the key is destroyed, 202 if a legal hold is delaying it.
fn erasure_response(cert: DispositionCertificate) -> (StatusCode, Json<DispositionCertificate>) {
    let status = match cert.event {
        DispositionEvent::ErasureDeferred { .. } => StatusCode::ACCEPTED,
        _ => StatusCode::OK,
    };
    (status, Json(cert))
}

async fn decrypt_vault(
    State(state): State<AppState>,
    Path(id): Path<String>,
    op: Option<Extension<AuthenticatedOperator>>,
    Query(query): Query<DecryptQuery>,
) -> Result<Json<DecryptResponse>, ApiError> {
    if let Some(Extension(op)) = &op {
        let needed = if query.hold_id.is_some() { Role::Holds } else { Role::App };
        op.ensure_role(&[needed])?;
    }
    let (payload, wrapped_dek) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        if let Some(hold_id) = &query.hold_id {
            store.record_hold_access(&id, hold_id, unix_now())?;
            persist_store(&state, &store)?;
        } else {
            store.ensure_within_retention(&id, unix_now())?;
        }
        store.get_payload_and_wrapped_dek(&id)?
    };
    // Records sealed before an external KMS was enabled are still wrapped locally.
    let wrapped_locally = matches!(wrapped_dek.provider.as_deref(), None | Some("local-hyok"));
    let bytes = if let Some(provider) = state
        .kek_provider
        .as_ref()
        .filter(|p| p.kind() != KekProviderKind::LocalHyok && !wrapped_locally)
    {
        let mut raw = provider
            .unwrap(&wrapped_dek)
            .await
            .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;
        let key: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Crypto(CryptoShredError::DecryptFailed))?;
        raw.zeroize();
        let dek = DataEncryptionKey { key };
        decrypt_with_dek(&payload, &dek).map_err(StoreError::Crypto)?
    } else {
        let store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        store.decrypt_record(&id)?
    };
    Ok(Json(DecryptResponse {
        id,
        data: String::from_utf8_lossy(&bytes).into_owned(),
    }))
}

#[derive(Deserialize)]
struct WithdrawRequest {
    #[serde(default = "default_caller")]
    by: String,
    dsar_ticket_id: Option<String>,
    /// Optional Ed25519 subject-signed withdrawal (`erasure-proof:withdraw:{id}:{ticket}`).
    subject_pubkey: Option<String>,
    signature: Option<String>,
}

fn default_caller() -> String {
    "controller".into()
}

async fn withdraw_vault(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<WithdrawRequest>,
) -> Result<(StatusCode, Json<DispositionCertificate>), ApiError> {
    let verified_subject_pk = match (&req.subject_pubkey, &req.signature) {
        (Some(pk), Some(sig)) => {
            let msg = format!(
                "erasure-proof:withdraw:{id}:{}",
                req.dsar_ticket_id.as_deref().unwrap_or("")
            );
            Some(verify_subject_signature(pk, sig, msg.as_bytes())?)
        }
        (None, None) => None,
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "both subject_pubkey and signature must be provided together".into(),
            ));
        }
    };

    let (cert, cascaded) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let caller = if let Some(pk) = verified_subject_pk {
            pk
        } else if req.by == "controller" {
            store.controller_id()?
        } else {
            subject_hash(&req.by)
        };
        let now = unix_now();
        let cert = store.withdraw_and_shred(&id, caller, req.dsar_ticket_id, now)?;
        let cascaded = store.cascade_from_certificate(&id, &cert, now)?;
        persist_store(&state, &store)?;
        (cert, cascaded)
    };

    auto_anchor(&state).await;
    emit_cert_webhook(&state, "on_shred_triggered", &cert);
    for child_cert in &cascaded {
        emit_cert_webhook(&state, "on_shred_triggered", child_cert);
    }
    Ok(erasure_response(cert))
}

#[derive(Deserialize)]
struct RequestShredPayload {
    requester: Option<String>,
    dsar_ticket_id: Option<String>,
    /// Days to complete the erasure; defaults by the vault's obligation basis.
    due_in_days: Option<u32>,
}

async fn request_shred(
    State(state): State<AppState>,
    Path(id): Path<String>,
    op: Option<Extension<AuthenticatedOperator>>,
    Json(req): Json<RequestShredPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (requester_hash, requester_label) = if let Some(Extension(auth_op)) = op {
        if let Some(body_name) = req.requester.as_deref() {
            if body_name != auth_op.name {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    format!(
                        "requester '{}' does not match authenticated operator '{}'",
                        body_name, auth_op.name
                    ),
                ));
            }
        }
        (auth_op.id_hash, auth_op.name)
    } else {
        let name = req.requester.ok_or_else(|| {
            ApiError(StatusCode::BAD_REQUEST, "requester is required".into())
        })?;
        (subject_hash(&name), name)
    };

    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let due_at = store.request_shred_within(
        &id,
        requester_hash,
        req.dsar_ticket_id.clone(),
        unix_now(),
        req.due_in_days,
    )?;
    persist_store(&state, &store)?;
    Ok(Json(serde_json::json!({
        "status": "pending_approval",
        "vault_id": id,
        "requested_by": requester_label,
        "dsar_ticket_id": req.dsar_ticket_id,
        "due_at": due_at,
    })))
}

async fn cancel_shred(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let cancelled = store.cancel_shred(&id, unix_now())?;
    persist_store(&state, &store)?;
    Ok(Json(serde_json::json!({
        "status": "cancelled",
        "vault_id": id,
        "dsar_ticket_id": cancelled.dsar_ticket_id,
    })))
}

#[derive(Deserialize)]
struct ApproveShredPayload {
    approver: Option<String>,
}

async fn approve_shred(
    State(state): State<AppState>,
    Path(id): Path<String>,
    op: Option<Extension<AuthenticatedOperator>>,
    Json(req): Json<ApproveShredPayload>,
) -> Result<(StatusCode, Json<DispositionCertificate>), ApiError> {
    // Without a token per person, one caller could request and approve under two names.
    let Some(Extension(auth_op)) = op else {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "approval needs a separate token for each operator; set ERASURE_APPROVER_TOKENS".into(),
        ));
    };
    if let Some(body_name) = req.approver.as_deref() {
        if body_name != auth_op.name {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                format!(
                    "approver '{}' does not match authenticated operator '{}'",
                    body_name, auth_op.name
                ),
            ));
        }
    }
    let approver_hash = auth_op.id_hash;

    let (cert, cascaded) = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let now = unix_now();
        let cert = store.approve_shred(&id, approver_hash, now)?;
        let cascaded = store.cascade_from_certificate(&id, &cert, now)?;
        persist_store(&state, &store)?;
        (cert, cascaded)
    };

    auto_anchor(&state).await;
    emit_cert_webhook(&state, "on_shred_triggered", &cert);
    for child_cert in &cascaded {
        emit_cert_webhook(&state, "on_shred_triggered", child_cert);
    }
    Ok(erasure_response(cert))
}

#[derive(Deserialize)]
struct DeadlineCheckRequest {
    now: Option<u64>,
}

async fn check_deadlines(
    State(state): State<AppState>,
    Json(req): Json<DeadlineCheckRequest>,
) -> Result<Json<Vec<DispositionCertificate>>, ApiError> {
    // `now` decides what gets destroyed and is written to the ledger, so a caller
    // may not move it: a later time shreds early, an earlier one hides a late shred.
    let clock = unix_now();
    if req.now.is_some_and(|now| now.abs_diff(clock) > MAX_CLOCK_SKEW_SECS) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "now must match the server clock".into(),
        ));
    }
    let certs = {
        let mut store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let certs = store.check_deadlines(clock)?;
        persist_store(&state, &store)?;
        certs
    };
    for cert in &certs {
        match cert.event {
            DispositionEvent::ObligationMissed(_) => {
                emit_cert_webhook(&state, "on_obligation_missed", cert)
            }
            DispositionEvent::ErasureAttested { .. } | DispositionEvent::ErasureDeferred { .. } => {
                emit_cert_webhook(&state, "on_shred_triggered", cert)
            }
            _ => {}
        }
    }
    Ok(Json(certs))
}

#[derive(Deserialize, Default)]
struct AnchorRequest {
    tsa_url: Option<String>,
    rekor_url: Option<String>,
}

/// Anchor the current root with the service in the request, or else the configured one.
async fn try_anchor_current(
    state: &AppState,
    request: AnchorRequest,
) -> Result<TimestampAnchor, ApiError> {
    let AnchorRequest { mut tsa_url, mut rekor_url } = request;
    if tsa_url.is_none() && rekor_url.is_none() {
        tsa_url = state.tsa_url.clone();
        rekor_url = state.rekor_url.clone();
    }
    let (mmr_root, leaf_count, signing_key) = {
        let store = state
            .store
            .lock()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        if let (None, Some(url)) = (&tsa_url, &rekor_url) {
            if let Some(anchor) = store.ledger.rekor_anchor_for_root(url) {
                return Ok(anchor);
            }
        }
        (store.ledger.root(), store.ledger.len() as u64, store.signing_key()?)
    };
    let now = unix_now();
    let anchor = if let Some(url) = tsa_url {
        anchor_rfc3161(&url, mmr_root, leaf_count, now).await
    } else if let Some(url) = rekor_url {
        anchor_rekor(&url, &signing_key, mmr_root, leaf_count, now).await
    } else {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "no TSA or Rekor endpoint configured (pass tsa_url/rekor_url or set --tsa-url)"
                .into(),
        ));
    }
    .map_err(|e| ApiError(StatusCode::BAD_GATEWAY, e.to_string()))?;

    let mut store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    store.ledger.record_anchor(anchor.clone());
    persist_store(state, &store)?;
    Ok(anchor)
}

/// Anchor after a shred if configured. The shred already stands, so failure is only logged.
async fn auto_anchor(state: &AppState) {
    if !state.auto_anchor {
        return;
    }
    if let Err(ApiError(_, reason)) = try_anchor_current(state, AnchorRequest::default()).await {
        eprintln!("auto-anchor failed: {reason}");
    }
}

async fn anchor_ledger(
    State(state): State<AppState>,
    body: Option<Json<AnchorRequest>>,
) -> Result<Json<TimestampAnchor>, ApiError> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let anchor = try_anchor_current(&state, req).await?;
    Ok(Json(anchor))
}

async fn list_anchors(State(state): State<AppState>) -> Result<Json<Vec<TimestampAnchor>>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    Ok(Json(store.ledger.timestamp_anchors.clone()))
}

#[derive(Deserialize, Default)]
struct BundleQuery {
    dsar_ticket: Option<String>,
}

async fn get_audit_bundle(
    State(state): State<AppState>,
    Query(query): Query<BundleQuery>,
) -> Result<Json<AuditorEvidenceBundle>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let sk = store.signing_key().ok();
    let bundle = build_evidence_bundle(
        &store.ledger,
        sk.as_ref(),
        query.dsar_ticket,
        unix_now(),
    )
    .map_err(StoreError::Json)?;
    Ok(Json(bundle))
}

async fn get_audit_bundle_html(
    State(state): State<AppState>,
    Query(query): Query<BundleQuery>,
) -> Result<Html<String>, ApiError> {
    let store = state
        .store
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
    let sk = store.signing_key().ok();
    let bundle = build_evidence_bundle(
        &store.ledger,
        sk.as_ref(),
        query.dsar_ticket,
        unix_now(),
    )
    .map_err(StoreError::Json)?;
    Ok(Html(render_bundle_html(&bundle)))
}

#[derive(Deserialize)]
struct VerifyRequest {
    cert: DispositionCertificate,
    expected_root: Option<String>,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
    anchor_imprint_valid: Option<bool>,
    leaf_index: u64,
    mmr_root: String,
    tool_version: String,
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
    let anchor_imprint_valid = req.cert.timestamp_anchor.as_ref().map(verify_anchor_imprint);
    Ok(Json(VerifyResponse {
        valid,
        anchor_imprint_valid,
        leaf_index: req.cert.position.leaf_index,
        mmr_root: hex::encode(expected_root),
        tool_version: req.cert.tool_version,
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
        .replace('\'', "&#39;")
}

/// Render a printable NIST SP 800-88 Rev. 2 / Global Certificate of Disposition.
pub fn render_certificate_html(cert: &DispositionCertificate) -> String {
    let mut extra_rows = String::new();
    let (kind, summary) = match &cert.event {
        DispositionEvent::VaultSealed {
            vault_id,
            lawful_basis,
            sealed_at,
            expires_at,
            ..
        } => (
            "Retention Vault Sealed",
            format!(
                "Vault `{vault_id}` sealed under {lawful_basis:?} (epoch {sealed_at} -> {expires_at})."
            ),
        ),
        DispositionEvent::ShredTriggered {
            vault_id,
            dsar_ticket_id,
            requested_by,
            approved_by,
            reason,
            triggered_at,
            ..
        } => {
            if let Some(t) = dsar_ticket_id {
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">DSAR Ticket:</span> <span class=\"mono\">{}</span></div>",
                    escape_html(t)
                ));
            }
            if let Some(r) = requested_by {
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">Requested By:</span> <span class=\"mono\">{}</span></div>",
                    hex::encode(r)
                ));
            }
            if let Some(a) = approved_by {
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">Approved By:</span> <span class=\"mono\">{}</span></div>",
                    hex::encode(a)
                ));
            }
            (
                "Crypto-Shred Triggered",
                format!("Vault `{vault_id}` DEK destroyed ({reason:?}) at epoch {triggered_at}."),
            )
        }
        DispositionEvent::ErasureAttested {
            attestation_id,
            obligation_basis,
            method,
            dsar_ticket_id,
            requested_by,
            approved_by,
            verification_code,
            post_shred_verification,
            attested_at,
            ..
        } => {
            extra_rows.push_str(&format!(
                "<div class=\"row\"><span class=\"label\">DSAR Ticket:</span> <span class=\"mono\">{}</span></div>",
                escape_html(dsar_ticket_id.as_deref().unwrap_or("none"))
            ));
            if let Some(r) = requested_by {
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">Requested By:</span> <span class=\"mono\">{}</span></div>",
                    hex::encode(r)
                ));
            }
            if let Some(a) = approved_by {
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">Approved By:</span> <span class=\"mono\">{}</span></div>",
                    hex::encode(a)
                ));
            }
            if let Some(v) = post_shred_verification {
                let status = if v.passed() { "PASS" } else { "FAIL" };
                extra_rows.push_str(&format!(
                    "<div class=\"row\"><span class=\"label\">Post-Shred Test:</span> <strong>{status}</strong> (ciphertext_intact={}, keystore_absent={}, key_shredded_err={}, random_dek_rejected={})</div>",
                    v.ciphertext_intact,
                    v.keystore_entry_absent,
                    v.decrypt_returned_key_shredded,
                    v.random_dek_rejected
                ));
            }
            (
                "Certificate of Media Disposition (NIST SP 800-88 Rev. 2 / Global)",
                format!(
                    "Attestation `{attestation_id}` verified under {} via {method:?} (code={verification_code}) at epoch {attested_at}.",
                    obligation_basis.label()
                ),
            )
        }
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
        DispositionEvent::ErasureRequested {
            vault_id,
            obligation_basis,
            requested_at,
            due_at,
            ..
        } => (
            "Erasure Requested",
            format!(
                "Erasure of vault `{vault_id}` requested at epoch {requested_at} under {}, due by epoch {due_at}.",
                obligation_basis.label()
            ),
        ),
        DispositionEvent::ErasureRequestCancelled {
            vault_id,
            cancelled_at,
            ..
        } => (
            "Erasure Request Cancelled",
            format!("Request for vault `{vault_id}` cancelled at epoch {cancelled_at}."),
        ),
        DispositionEvent::HoldPlaced {
            vault_id,
            hold_id,
            placed_at,
        } => (
            "Legal Hold Placed",
            format!("Hold `{hold_id}` placed on vault `{vault_id}` at epoch {placed_at}."),
        ),
        DispositionEvent::HoldReleased {
            vault_id,
            hold_id,
            released_at,
        } => (
            "Legal Hold Released",
            format!("Hold `{hold_id}` on vault `{vault_id}` released at epoch {released_at}."),
        ),
        DispositionEvent::HoldAccessed {
            vault_id,
            hold_id,
            accessed_at,
        } => (
            "Held Data Accessed",
            format!("Vault `{vault_id}` read under hold `{hold_id}` at epoch {accessed_at}."),
        ),
        DispositionEvent::ErasureDeferred {
            trigger,
            held_by,
            deferred_at,
        } => (
            "Erasure Deferred by Legal Hold (key NOT destroyed)",
            format!(
                "Erasure of vault `{}` approved at epoch {deferred_at} but waiting for: {}. Ordinary access is blocked.",
                trigger.vault_id,
                held_by.join(", ")
            ),
        ),
    };
    let summary = escape_html(&summary);

    let anchor_html = match &cert.timestamp_anchor {
        Some(a) => format!(
            "{:?} @ {} (gen_time={}, leaf_count={})",
            a.provider,
            escape_html(&a.endpoint),
            a.gen_time_unix
                .map(|t| t.to_string())
                .unwrap_or_else(|| "pending".into()),
            a.anchored_leaf_count
        ),
        None => "Unanchored (local clock only — configure --tsa-url or --rekor-url)".into(),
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
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-width: 820px; margin: 40px auto; padding: 24px; color: #111; border: 2px solid #111; }}
  h1 {{ font-size: 18px; margin-top: 0; border-bottom: 1px solid #ccc; padding-bottom: 8px; }}
  .row {{ margin: 10px 0; }}
  .label {{ font-weight: bold; display: inline-block; width: 180px; }}
  .mono {{ word-break: break-all; background: #f5f5f5; padding: 2px 6px; }}
  @media print {{ body {{ border: none; margin: 0; }} }}
</style>
</head>
<body>
  <h1>{kind}</h1>
  <div class="row"><span class="label">Tool Version:</span> erasure-proof v{tool_version}</div>
  <div class="row"><span class="label">Summary:</span> {summary}</div>
  {extra_rows}
  <div class="row"><span class="label">Timestamp Anchor:</span> {anchor_html}</div>
  <div class="row"><span class="label">Leaf Index:</span> {leaf} (MMR size {mmr_size})</div>
  <div class="row"><span class="label">Leaf Hash:</span> <span class="mono">{leaf_hash}</span></div>
  <div class="row"><span class="label">MMR Root:</span> <span class="mono">{mmr_root}</span></div>
  <div class="row"><span class="label">Controller Key:</span> <span class="mono">{pubkey_hex}</span></div>
  <div class="row"><span class="label">Ed25519 Sig:</span> <span class="mono">{sig_hex}</span></div>
</body>
</html>"#,
        kind = escape_html(kind),
        tool_version = escape_html(&cert.tool_version),
        summary = escape_html(&summary),
        extra_rows = extra_rows,
        anchor_html = anchor_html,
        leaf = cert.position.leaf_index,
        mmr_size = cert.position.mmr_size,
        leaf_hash = hex::encode(cert.leaf_hash),
        mmr_root = hex::encode(cert.mmr_root),
        pubkey_hex = escape_html(&pubkey_hex),
        sig_hex = escape_html(&sig_hex),
    )
}
