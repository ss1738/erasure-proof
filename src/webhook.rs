//! Signed event webhooks (`on_shred_triggered`, `on_obligation_missed`).
//!
//! Dispatches best-effort HTTP POST notifications signed with HMAC-SHA256
//! (`X-Erasure-Signature: sha256=<hex>`) without blocking or corrupting the ledger.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::ledger::DispositionCertificate;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub url: String,
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookPayload {
    pub event_type: String,
    pub dsar_ticket_id: Option<String>,
    pub mmr_root: String,
    pub leaf_index: u64,
    pub timestamp: u64,
    pub certificate: DispositionCertificate,
}

/// Compute `sha256=<hex>` HMAC signature over raw webhook JSON bytes.
pub fn sign_webhook_payload(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Fire-and-forget webhook delivery on the active Tokio runtime.
pub fn dispatch_webhook(config: Option<WebhookConfig>, payload: WebhookPayload) {
    let Some(cfg) = config else {
        return;
    };
    tokio::spawn(async move {
        let Ok(body) = serde_json::to_vec(&payload) else {
            return;
        };
        let Ok(client) = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
        else {
            return;
        };
        let mut req = client
            .post(&cfg.url)
            .header("Content-Type", "application/json")
            .header("X-Erasure-Event", &payload.event_type)
            .body(body.clone());
        if let Some(secret) = &cfg.secret {
            req = req.header("X-Erasure-Signature", sign_webhook_payload(secret, &body));
        }
        if let Err(err) = req.send().await {
            eprintln!("webhook delivery failed ({}): {err}", cfg.url);
        }
    });
}
