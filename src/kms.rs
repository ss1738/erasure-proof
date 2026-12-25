//! HYOK / External Key Manager abstraction with optional Cloud KMS adapters.
//!
//! Why `erasure-proof` bypasses Cloud KMS waiting periods:
//! - AWS KMS enforces a 7–30 day pending deletion window ($1/CMK/mo).
//! - GCP Cloud KMS enforces a 24h min / 30 day default destroy window ($0.06/version/mo).
//! - Azure Key Vault / Managed HSM enforces 7–90 day soft-delete & irreversible purge protection.
//!
//! Wrapping millions of per-record DEKs in Tier 2 (`erasure-proof`'s ephemeral
//! keystore) under a single root KEK — whether local HYOK, HashiCorp Vault
//! Transit, or AWS KMS — enables instant (<1ms) erasure by shredding the DEK
//! locally while keeping HSM-backed KEK custody at ~100x–1,000x lower KMS cost.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto_shred::{unwrap_secret, wrap_secret, CryptoShredError, WrappedSecret};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum KmsError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoShredError),
    #[error("HTTP error contacting KMS: {0}")]
    Http(String),
    #[error("KMS configuration error: {0}")]
    Config(String),
    #[error("KMS response error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KekProviderKind {
    LocalHyok,
    VaultTransit,
    AwsKms,
}

impl KekProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalHyok => "local-hyok",
            Self::VaultTransit => "vault-transit",
            Self::AwsKms => "aws-kms",
        }
    }
}

/// Public HYOK posture metadata exposed via `/hyok/info` and `/health`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HyokInfo {
    pub kek_provider: String,
    pub key_ref: Option<String>,
    pub instant_shred_capable: bool,
    pub bypasses_cloud_soft_delete: bool,
    pub cloud_waiting_windows_avoided: Vec<String>,
    pub model: String,
}

impl HyokInfo {
    pub fn for_provider(kind: KekProviderKind, key_ref: Option<String>) -> Self {
        Self {
            kek_provider: kind.as_str().to_string(),
            key_ref,
            instant_shred_capable: true,
            bypasses_cloud_soft_delete: true,
            cloud_waiting_windows_avoided: vec![
                "AWS KMS: 7-30 days pending deletion".into(),
                "GCP Cloud KMS: 24h min / 30 days default destroy window".into(),
                "Azure Key Vault / Managed HSM: 7-90 days soft-delete & purge protection".into(),
            ],
            model: "Per-record DEK shredded locally in <1ms; optional HSM-backed root KEK wraps Tier-2 keystore".into(),
        }
    }
}

#[derive(Clone)]
pub enum KekProvider {
    Local(LocalKekProvider),
    VaultTransit(VaultTransitProvider),
    AwsKms(AwsKmsProvider),
}

impl KekProvider {
    pub fn kind(&self) -> KekProviderKind {
        match self {
            Self::Local(_) => KekProviderKind::LocalHyok,
            Self::VaultTransit(_) => KekProviderKind::VaultTransit,
            Self::AwsKms(_) => KekProviderKind::AwsKms,
        }
    }

    pub fn key_ref(&self) -> Option<String> {
        match self {
            Self::Local(_) => None,
            Self::VaultTransit(v) => Some(format!("{}/{}", v.mount, v.key_name)),
            Self::AwsKms(a) => Some(a.key_id.clone()),
        }
    }

    pub fn info(&self) -> HyokInfo {
        HyokInfo::for_provider(self.kind(), self.key_ref())
    }

    /// Wrap secret bytes (e.g. a 32-byte DEK) under the configured KEK.
    pub async fn wrap(&self, plaintext: &[u8]) -> Result<WrappedSecret, KmsError> {
        match self {
            Self::Local(p) => Ok(wrap_secret(&p.kek, plaintext)?),
            Self::VaultTransit(p) => p.wrap(plaintext).await,
            Self::AwsKms(p) => p.wrap(plaintext).await,
        }
    }

    /// Unwrap a previously wrapped secret.
    pub async fn unwrap(&self, wrapped: &WrappedSecret) -> Result<Vec<u8>, KmsError> {
        match self {
            Self::Local(p) => Ok(unwrap_secret(&p.kek, wrapped)?),
            Self::VaultTransit(p) => p.unwrap(wrapped).await,
            Self::AwsKms(p) => p.unwrap(wrapped).await,
        }
    }
}

/// Instant local HYOK provider backed by `ERASURE_KEK` (AES-256-GCM).
#[derive(Clone)]
pub struct LocalKekProvider {
    pub kek: [u8; 32],
}

/// HashiCorp Vault / OpenBao Transit Secrets Engine KEK adapter.
#[derive(Clone)]
pub struct VaultTransitProvider {
    pub addr: String,
    pub token: String,
    pub mount: String,
    pub key_name: String,
    client: reqwest::Client,
}

impl VaultTransitProvider {
    pub fn new(
        addr: impl Into<String>,
        token: impl Into<String>,
        mount: impl Into<String>,
        key_name: impl Into<String>,
    ) -> Result<Self, KmsError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| KmsError::Http(e.to_string()))?;
        Ok(Self {
            addr: addr.into().trim_end_matches('/').to_string(),
            token: token.into(),
            mount: mount.into().trim_matches('/').to_string(),
            key_name: key_name.into(),
            client,
        })
    }

    pub fn encrypt_url(&self) -> String {
        format!("{}/v1/{}/encrypt/{}", self.addr, self.mount, self.key_name)
    }

    pub fn decrypt_url(&self) -> String {
        format!("{}/v1/{}/decrypt/{}", self.addr, self.mount, self.key_name)
    }

    pub async fn wrap(&self, plaintext: &[u8]) -> Result<WrappedSecret, KmsError> {
        let body = serde_json::json!({ "plaintext": B64.encode(plaintext) });
        let resp = self
            .client
            .post(self.encrypt_url())
            .header("X-Vault-Token", &self.token)
            .json(&body)
            .send()
            .await
            .map_err(|e| KmsError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(KmsError::Http(format!(
                "vault transit encrypt failed with HTTP {}",
                resp.status()
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| KmsError::Protocol(e.to_string()))?;
        let ct = json["data"]["ciphertext"]
            .as_str()
            .ok_or_else(|| KmsError::Protocol("missing data.ciphertext".into()))?;
        Ok(WrappedSecret {
            ciphertext: ct.as_bytes().to_vec(),
            nonce: [0u8; 12],
            provider: Some(KekProviderKind::VaultTransit.as_str().into()),
            key_ref: Some(format!("{}/{}", self.mount, self.key_name)),
            subject_salt: None,
        })
    }

    pub async fn unwrap(&self, wrapped: &WrappedSecret) -> Result<Vec<u8>, KmsError> {
        let ct = std::str::from_utf8(&wrapped.ciphertext)
            .map_err(|_| KmsError::Protocol("invalid UTF-8 vault ciphertext".into()))?;
        let body = serde_json::json!({ "ciphertext": ct });
        let resp = self
            .client
            .post(self.decrypt_url())
            .header("X-Vault-Token", &self.token)
            .json(&body)
            .send()
            .await
            .map_err(|e| KmsError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(KmsError::Http(format!(
                "vault transit decrypt failed with HTTP {}",
                resp.status()
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| KmsError::Protocol(e.to_string()))?;
        let pt_b64 = json["data"]["plaintext"]
            .as_str()
            .ok_or_else(|| KmsError::Protocol("missing data.plaintext".into()))?;
        B64.decode(pt_b64)
            .map_err(|e| KmsError::Protocol(format!("invalid base64 plaintext: {e}")))
    }
}

/// Minimal AWS KMS JSON-RPC (`TrentService.Encrypt` / `Decrypt`) provider using
/// pure-Rust AWS SigV4 signing — avoids pulling in the heavy `aws-sdk-kms` tree.
#[derive(Clone)]
pub struct AwsKmsProvider {
    pub key_id: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub endpoint_override: Option<String>,
    client: reqwest::Client,
}

impl AwsKmsProvider {
    pub fn new(
        key_id: impl Into<String>,
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
        endpoint_override: Option<String>,
    ) -> Result<Self, KmsError> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| KmsError::Http(e.to_string()))?;
        Ok(Self {
            key_id: key_id.into(),
            region: region.into(),
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token,
            endpoint_override,
            client,
        })
    }

    fn host_and_url(&self) -> (String, String) {
        if let Some(ep) = &self.endpoint_override {
            let trimmed = ep.trim_end_matches('/');
            let host = trimmed
                .strip_prefix("https://")
                .or_else(|| trimmed.strip_prefix("http://"))
                .unwrap_or(trimmed)
                .to_string();
            (host, trimmed.to_string())
        } else {
            let host = format!("kms.{}.amazonaws.com", self.region);
            (host.clone(), format!("https://{host}"))
        }
    }

    async fn call_kms(&self, target: &str, payload: &[u8]) -> Result<serde_json::Value, KmsError> {
        let (host, url) = self.host_and_url();
        let amz_date = format_amz_date(unix_now_secs());
        let date_stamp = &amz_date[..8];
        let auth = sign_aws_sigv4_with_token(
            self.session_token.as_deref(),
            &self.access_key_id,
            &self.secret_access_key,
            &self.region,
            "kms",
            &host,
            target,
            &amz_date,
            date_stamp,
            payload,
        );

        let mut req = self
            .client
            .post(&url)
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Target", target)
            .header("X-Amz-Date", &amz_date)
            .header("Authorization", auth)
            .body(payload.to_vec());
        if let Some(tok) = &self.session_token {
            req = req.header("X-Amz-Security-Token", tok);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| KmsError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(KmsError::Http(format!(
                "AWS KMS {target} failed with HTTP {}",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|e| KmsError::Protocol(e.to_string()))
    }

    pub async fn wrap(&self, plaintext: &[u8]) -> Result<WrappedSecret, KmsError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "KeyId": self.key_id,
            "Plaintext": B64.encode(plaintext),
        }))
        .map_err(|e| KmsError::Protocol(e.to_string()))?;
        let json = self.call_kms("TrentService.Encrypt", &body).await?;
        let blob_b64 = json["CiphertextBlob"]
            .as_str()
            .ok_or_else(|| KmsError::Protocol("missing CiphertextBlob".into()))?;
        let blob = B64
            .decode(blob_b64)
            .map_err(|e| KmsError::Protocol(format!("invalid base64 CiphertextBlob: {e}")))?;
        Ok(WrappedSecret {
            ciphertext: blob,
            nonce: [0u8; 12],
            provider: Some(KekProviderKind::AwsKms.as_str().into()),
            key_ref: Some(self.key_id.clone()),
            subject_salt: None,
        })
    }

    pub async fn unwrap(&self, wrapped: &WrappedSecret) -> Result<Vec<u8>, KmsError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "KeyId": self.key_id,
            "CiphertextBlob": B64.encode(&wrapped.ciphertext),
        }))
        .map_err(|e| KmsError::Protocol(e.to_string()))?;
        let json = self.call_kms("TrentService.Decrypt", &body).await?;
        let pt_b64 = json["Plaintext"]
            .as_str()
            .ok_or_else(|| KmsError::Protocol("missing Plaintext".into()))?;
        B64.decode(pt_b64)
            .map_err(|e| KmsError::Protocol(format!("invalid base64 Plaintext: {e}")))
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Format unix epoch seconds as ISO-8601 basic UTC timestamp `YYYYMMDDTHHMMSSZ`.
pub fn format_amz_date(unix_secs: u64) -> String {
    let secs_per_day = 86_400u64;
    let days = (unix_secs / secs_per_day) as i64;
    let tod = unix_secs % secs_per_day;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}{m:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

/// Compute AWS Signature Version 4 `Authorization` header for KMS JSON-RPC requests.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    host: &str,
    amz_target: &str,
    amz_date: &str,
    date_stamp: &str,
    payload: &[u8],
) -> String {
    sign_aws_sigv4_with_token(
        None, access_key, secret_key, region, service, host, amz_target, amz_date, date_stamp,
        payload,
    )
}

/// As [`sign_aws_sigv4`], also signing `X-Amz-Security-Token` for temporary credentials.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_with_token(
    session_token: Option<&str>,
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    host: &str,
    amz_target: &str,
    amz_date: &str,
    date_stamp: &str,
    payload: &[u8],
) -> String {
    let payload_hash = sha256_hex(payload);
    let (token_header, token_name) = match session_token {
        Some(token) => (
            format!("x-amz-security-token:{token}\n"),
            "x-amz-security-token;",
        ),
        None => (String::new(), ""),
    };
    let canonical_headers = format!(
        "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\n{token_header}x-amz-target:{amz_target}\n"
    );
    let signed_headers = format!("content-type;host;x-amz-date;{token_name}x-amz-target");
    let canonical_request = format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}
