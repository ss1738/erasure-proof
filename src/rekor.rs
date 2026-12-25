//! Anchoring to a Sigstore Rekor transparency log (v1 and v2).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Digest, Sha512, SigningKey};
use serde_json::{json, Value};

use crate::ledger::{TimestampAnchor, TimestampProvider};
use crate::timestamp::TimestampError;

/// DER header of an Ed25519 public key (RFC 8410), followed by the 32 key bytes.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Rekor's public name for Ed25519 over a SHA-512 digest.
const SIGNATURE_TYPE: &str = "PKIX_ED25519_PH";

/// Sign `mmr_root` and record it in the log, trying the v2 API and then v1.
///
/// Rekor sees only a digest, so it needs Ed25519ph, which is defined over SHA-512.
pub async fn anchor_rekor(
    rekor_url: &str,
    signing_key: &SigningKey,
    mmr_root: [u8; 32],
    leaf_count: u64,
    local_now: u64,
) -> Result<TimestampAnchor, TimestampError> {
    let hasher = Sha512::new_with_prefix(mmr_root);
    let digest = hasher.clone().finalize();
    let signature = signing_key
        .sign_prehashed(hasher, None)
        .map_err(|e| TimestampError::InvalidResponse(e.to_string()))?;
    let signature = B64.encode(signature.to_bytes());
    let mut public_key = ED25519_SPKI_PREFIX.to_vec();
    public_key.extend(signing_key.verifying_key().as_bytes());
    let public_key = B64.encode(public_key);

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(http_error)?;
    let base = rekor_url.trim_end_matches('/');
    let v2 = json!({
        "hashedRekordRequestV002": {
            "digest": B64.encode(digest),
            "signature": {
                "content": signature,
                "verifier": {
                    "publicKey": { "rawBytes": public_key },
                    "keyDetails": SIGNATURE_TYPE
                }
            }
        }
    });
    let mut response = post(&client, format!("{base}/api/v2/log/entries"), &v2).await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{public_key}\n-----END PUBLIC KEY-----\n");
        let v1 = json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": { "hash": { "algorithm": "sha512", "value": hex::encode(digest) } },
                "signature": {
                    "content": signature,
                    "publicKey": { "content": B64.encode(pem) }
                }
            }
        });
        response = post(&client, format!("{base}/api/v1/log/entries"), &v1).await?;
        // The same root was logged before: fetch that entry instead.
        if response.status() == reqwest::StatusCode::CONFLICT {
            let uuid = response
                .headers()
                .get("location")
                .and_then(|l| l.to_str().ok())
                .and_then(|l| l.rsplit('/').next())
                .ok_or_else(|| invalid("conflict without a location"))?;
            response = client
                .get(format!("{base}/api/v1/log/entries/{uuid}"))
                .send()
                .await
                .map_err(http_error)?;
        }
    }
    let status = response.status();
    let text = response.text().await.map_err(http_error)?;
    if !status.is_success() {
        let reason: String = text.chars().take(300).collect();
        return Err(TimestampError::Http(format!("Rekor returned HTTP {status}: {reason}")));
    }

    let reply: Value = serde_json::from_str(&text).map_err(|e| invalid(&e.to_string()))?;
    let (uuid, entry) = split_reply(&reply);
    let anchor = TimestampAnchor {
        provider: TimestampProvider::SigstoreRekor,
        endpoint: rekor_url.to_string(),
        anchored_root: mmr_root,
        anchored_leaf_count: leaf_count,
        message_imprint_sha256: None,
        token_der_hex: None,
        rekor_log_index: number(&entry["logIndex"]),
        rekor_uuid: uuid,
        rekor_entry: Some(text),
        // v2 logs do not state a time.
        gen_time_unix: number(&entry["integratedTime"]).filter(|time| *time > 0),
        anchored_at_local: local_now,
    };
    if !rekor_entry_matches(&anchor) {
        return Err(invalid("the logged entry is not for this root"));
    }
    Ok(anchor)
}

/// True if the saved log entry has an index and is for this anchor's root.
///
/// It does not show that the log really holds the entry: look the index up there.
pub(crate) fn rekor_entry_matches(anchor: &TimestampAnchor) -> bool {
    let logged_digest = || {
        let reply: Value = serde_json::from_str(anchor.rekor_entry.as_ref()?).ok()?;
        let (_, entry) = split_reply(&reply);
        if number(&entry["logIndex"])? != anchor.rekor_log_index? {
            return None;
        }
        let body = entry["canonicalizedBody"].as_str().or(entry["body"].as_str())?;
        let body: Value = serde_json::from_slice(&B64.decode(body).ok()?).ok()?;
        let v2 = &body["spec"]["hashedRekordV002"]["data"]["digest"];
        match v2.as_str() {
            Some(digest) => B64.decode(digest).ok(),
            None => hex::decode(body["spec"]["data"]["hash"]["value"].as_str()?).ok(),
        }
    };
    logged_digest().is_some_and(|digest| digest == Sha512::digest(anchor.anchored_root).as_slice())
}

/// v1 wraps the entry in a map keyed by its UUID; v2 returns the entry itself.
fn split_reply(reply: &Value) -> (Option<String>, &Value) {
    match reply.as_object().and_then(|map| map.iter().next()) {
        Some((uuid, entry)) if reply.get("logIndex").is_none() => (Some(uuid.clone()), entry),
        _ => (None, reply),
    }
}

/// v2 follows the protobuf JSON rules, which write 64-bit numbers as strings.
fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

async fn post(
    client: &reqwest::Client,
    url: String,
    body: &Value,
) -> Result<reqwest::Response, TimestampError> {
    client.post(url).json(body).send().await.map_err(http_error)
}

fn http_error(error: reqwest::Error) -> TimestampError {
    TimestampError::Http(error.to_string())
}

fn invalid(reason: &str) -> TimestampError {
    TimestampError::InvalidResponse(format!("Rekor: {reason}"))
}
