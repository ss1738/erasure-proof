//! External verifiable timestamping (RFC 3161 TSA & Sigstore Rekor v2 batch anchor).
//!
//! Prevents server clock-backdating by batch-anchoring the BLAKE3 `mmr_root` to an
//! independent third party. Uses a compact pure-Rust DER encoder/parser for RFC 3161
//! `TimeStampReq` / `TimeStampResp` (SHA-256 `messageImprint` + `GeneralizedTime`).

use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ledger::{TimestampAnchor, TimestampProvider};

/// OID `2.16.840.1.101.3.4.2.1` (id-sha256) in DER.
const OID_SHA256_DER: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];

#[derive(Debug, Error)]
pub enum TimestampError {
    #[error("HTTP error contacting TSA/Rekor: {0}")]
    Http(String),
    #[error("invalid RFC 3161 response: {0}")]
    InvalidResponse(String),
    #[error("TSA rejected request with status code {0}")]
    RejectedStatus(u64),
    #[error("TSA messageImprint does not match SHA-256(mmr_root)")]
    ImprintMismatch,
}

pub fn sha256_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else if len <= 0xFFFF {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + value.len());
    out.push(tag);
    out.extend_from_slice(&der_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// Build an RFC 3161 DER-encoded `TimeStampReq` committing to `SHA-256(mmr_root)`.
pub fn build_rfc3161_request(mmr_root: &[u8; 32], nonce: u64) -> (Vec<u8>, [u8; 32]) {
    let digest = sha256_digest(mmr_root);

    // version INTEGER 1
    let version = der_tlv(0x02, &[0x01]);

    // AlgorithmIdentifier ::= SEQUENCE { sha256 OID, NULL }
    let mut alg_id_body = Vec::with_capacity(OID_SHA256_DER.len() + 2);
    alg_id_body.extend_from_slice(OID_SHA256_DER);
    alg_id_body.extend_from_slice(&[0x05, 0x00]);
    let alg_id = der_tlv(0x30, &alg_id_body);

    // MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage OCTET STRING }
    let mut imprint_body = alg_id;
    imprint_body.extend_from_slice(&der_tlv(0x04, &digest));
    let message_imprint = der_tlv(0x30, &imprint_body);

    // Positive INTEGER nonce (leading 0x00 if MSB set)
    let mut nonce_bytes = nonce.to_be_bytes().to_vec();
    while nonce_bytes.len() > 1 && nonce_bytes[0] == 0 {
        nonce_bytes.remove(0);
    }
    if nonce_bytes[0] & 0x80 != 0 {
        nonce_bytes.insert(0, 0x00);
    }
    let nonce_tlv = der_tlv(0x02, &nonce_bytes);

    // certReq BOOLEAN TRUE
    let cert_req = vec![0x01, 0x01, 0xFF];

    let mut req_body = version;
    req_body.extend_from_slice(&message_imprint);
    req_body.extend_from_slice(&nonce_tlv);
    req_body.extend_from_slice(&cert_req);

    (der_tlv(0x30, &req_body), digest)
}

/// Parsed fields extracted from an RFC 3161 `TimeStampResp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTsaResponse {
    pub status: u64,
    pub message_imprint_sha256: Option<[u8; 32]>,
    pub gen_time_unix: Option<u64>,
}

/// Parse DER tag/length/value at `offset`, returning `(tag, value_slice, next_offset)`.
fn read_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(offset)?;
    let len_byte = *data.get(offset + 1)?;
    let (len, hdr_end) = if len_byte & 0x80 == 0 {
        (len_byte as usize, offset + 2)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | (*data.get(offset + 2 + i)? as usize);
        }
        (len, offset + 2 + count)
    };
    let end = hdr_end.checked_add(len)?;
    let val = data.get(hdr_end..end)?;
    Some((tag, val, end))
}

/// Parse ASN.1 `GeneralizedTime` (`YYYYMMDDHHMMSS[.frac]Z`) into Unix epoch seconds.
pub fn parse_generalized_time(s: &str) -> Option<u64> {
    let trimmed = s.strip_suffix('Z')?;
    let base = trimmed.split('.').next()?;
    if base.len() < 14 || !base.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let y: i64 = base[0..4].parse().ok()?;
    let m: u32 = base[4..6].parse().ok()?;
    let d: u32 = base[6..8].parse().ok()?;
    let hh: u64 = base[8..10].parse().ok()?;
    let mm: u64 = base[10..12].parse().ok()?;
    let ss: u64 = base[12..14].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }

    // Howard Hinnant's days_from_civil algorithm.
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = m as u64 + if m > 2 { 0 } else { 12 };
    let doy = (153 * (m_adj - 3) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Inspect DER bytes for the SHA-256 `messageImprint` and first `GeneralizedTime`.
/// This stays lightweight and independent of full CMS/X.509 certificate chains;
/// full cryptographic chain verification can additionally run via `openssl ts -verify`.
pub fn parse_rfc3161_response(der: &[u8]) -> Result<ParsedTsaResponse, TimestampError> {
    let (tag, body, _) =
        read_tlv(der, 0).ok_or_else(|| TimestampError::InvalidResponse("truncated DER".into()))?;
    if tag != 0x30 {
        return Err(TimestampError::InvalidResponse("expected SEQUENCE".into()));
    }
    let (status_seq_tag, status_seq, _) = read_tlv(body, 0)
        .ok_or_else(|| TimestampError::InvalidResponse("missing PKIStatusInfo".into()))?;
    if status_seq_tag != 0x30 {
        return Err(TimestampError::InvalidResponse(
            "invalid PKIStatusInfo".into(),
        ));
    }
    let (status_int_tag, status_bytes, _) = read_tlv(status_seq, 0)
        .ok_or_else(|| TimestampError::InvalidResponse("missing PKIStatus integer".into()))?;
    if status_int_tag != 0x02 || status_bytes.is_empty() {
        return Err(TimestampError::InvalidResponse("invalid PKIStatus".into()));
    }
    let status = status_bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
    // 0 = granted, 1 = grantedWithMods
    if status > 1 {
        return Err(TimestampError::RejectedStatus(status));
    }

    let message_imprint_sha256 = find_sha256_imprint(der);
    let gen_time_unix = find_generalized_time(der);

    Ok(ParsedTsaResponse {
        status,
        message_imprint_sha256,
        gen_time_unix,
    })
}

fn find_sha256_imprint(data: &[u8]) -> Option<[u8; 32]> {
    for i in 0..data.len().saturating_sub(OID_SHA256_DER.len() + 34) {
        if &data[i..i + OID_SHA256_DER.len()] == OID_SHA256_DER {
            let mut cursor = i + OID_SHA256_DER.len();
            // Optional NULL parameters (0x05 0x00)
            if data.get(cursor..cursor + 2) == Some(&[0x05, 0x00]) {
                cursor += 2;
            }
            // OCTET STRING of length 32 immediately following AlgorithmIdentifier
            if data.get(cursor..cursor + 2) == Some(&[0x04, 0x20]) {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&data[cursor + 2..cursor + 34]);
                return Some(digest);
            }
        }
    }
    None
}

fn find_generalized_time(data: &[u8]) -> Option<u64> {
    if data.len() < 17 {
        return None;
    }
    for i in 0..=(data.len() - 17) {
        if data[i] == 0x18 {
            let len = data[i + 1] as usize;
            if (15..=24).contains(&len) && i + 2 + len <= data.len() {
                if let Ok(s) = std::str::from_utf8(&data[i + 2..i + 2 + len]) {
                    if let Some(ts) = parse_generalized_time(s) {
                        return Some(ts);
                    }
                }
            }
        }
    }
    None
}

/// Verify a raw DER-encoded RFC 3161 `TimeStampResp` hex string against `expected_root`.
pub fn verify_rfc3161_token_digest(
    token_der_hex: &str,
    expected_root: &[u8; 32],
) -> Result<ParsedTsaResponse, TimestampError> {
    let der = hex::decode(token_der_hex.trim())
        .map_err(|e| TimestampError::InvalidResponse(format!("invalid token hex: {e}")))?;
    let parsed = parse_rfc3161_response(&der)?;
    let expected = sha256_digest(expected_root);
    match parsed.message_imprint_sha256 {
        Some(imprint) if imprint == expected => Ok(parsed),
        Some(_) => Err(TimestampError::ImprintMismatch),
        None => Err(TimestampError::InvalidResponse(
            "token missing SHA-256 messageImprint".into(),
        )),
    }
}

/// Verify that a `TimestampAnchor`'s committed digest matches `SHA-256(anchored_root)`.
pub fn verify_anchor_imprint(anchor: &TimestampAnchor) -> bool {
    match anchor.message_imprint_sha256 {
        Some(imprint) => imprint == sha256_digest(&anchor.anchored_root),
        None => anchor.provider == TimestampProvider::LocalClockUnverified,
    }
}

/// Submit a batch RFC 3161 timestamp request for the current BLAKE3 `mmr_root`.
pub async fn anchor_rfc3161(
    tsa_url: &str,
    mmr_root: [u8; 32],
    leaf_count: u64,
    local_now: u64,
) -> Result<TimestampAnchor, TimestampError> {
    let nonce = rand::thread_rng().next_u64();
    let (req_der, expected_digest) = build_rfc3161_request(&mmr_root, nonce);

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| TimestampError::Http(e.to_string()))?;

    let resp = client
        .post(tsa_url)
        .header("Content-Type", "application/timestamp-query")
        .body(req_der)
        .send()
        .await
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(TimestampError::Http(format!(
            "TSA returned HTTP {}",
            resp.status()
        )));
    }
    let resp_der = resp
        .bytes()
        .await
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    let parsed = parse_rfc3161_response(&resp_der)?;
    match parsed.message_imprint_sha256 {
        Some(imprint) if imprint == expected_digest => {}
        Some(_) => return Err(TimestampError::ImprintMismatch),
        None => {
            return Err(TimestampError::InvalidResponse(
                "granted response carries no timestamp token".into(),
            ))
        }
    }

    Ok(TimestampAnchor {
        provider: TimestampProvider::Rfc3161Tsa,
        endpoint: tsa_url.to_string(),
        anchored_root: mmr_root,
        anchored_leaf_count: leaf_count,
        message_imprint_sha256: Some(expected_digest),
        token_der_hex: Some(hex::encode(&resp_der)),
        rekor_log_index: None,
        rekor_uuid: None,
        gen_time_unix: parsed.gen_time_unix,
        anchored_at_local: local_now,
    })
}

/// Submit a signed `mmr_root` digest to Sigstore Rekor v2 (`HashedRekord` v0.0.2,
/// e.g. `https://log2025-1.rekor.sigstore.dev`) with fallback support for v1.
pub async fn anchor_rekor_v2(
    rekor_url: &str,
    mmr_root: [u8; 32],
    leaf_count: u64,
    controller_pubkey_b64: Option<&str>,
    signature_b64: Option<&str>,
    local_now: u64,
) -> Result<TimestampAnchor, TimestampError> {
    let digest = sha256_digest(&mmr_root);
    let url = format!("{}/api/v2/log/entries", rekor_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "hashedRekordRequestV0_0_2": {
            "digest": hex::encode(digest),
            "signature": {
                "content": signature_b64.unwrap_or(""),
                "verifier": {
                    "publicKey": {
                        "rawBytes": controller_pubkey_b64.unwrap_or("")
                    },
                    "keyDetails": "PKIX_ED25519"
                }
            }
        }
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(TimestampError::Http(format!(
            "Rekor v2 returned HTTP {}",
            resp.status()
        )));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| TimestampError::InvalidResponse(e.to_string()))?;
    let log_index = json["logIndex"].as_u64();
    let rekor_uuid = json["uuid"]
        .as_str()
        .or_else(|| json["logId"]["keyId"].as_str())
        .map(ToOwned::to_owned);

    Ok(TimestampAnchor {
        provider: TimestampProvider::SigstoreRekor,
        endpoint: rekor_url.to_string(),
        anchored_root: mmr_root,
        anchored_leaf_count: leaf_count,
        message_imprint_sha256: Some(digest),
        token_der_hex: None,
        rekor_log_index: log_index,
        rekor_uuid,
        gen_time_unix: None,
        anchored_at_local: local_now,
    })
}

/// Submit a signed `mmr_root` digest to Sigstore Rekor (`hashedrekord`).
pub async fn anchor_rekor(
    rekor_url: &str,
    mmr_root: [u8; 32],
    leaf_count: u64,
    controller_pubkey_spki_b64: Option<&str>,
    signature_b64: Option<&str>,
    local_now: u64,
) -> Result<TimestampAnchor, TimestampError> {
    let digest = sha256_digest(&mmr_root);
    let url = format!("{}/api/v1/log/entries", rekor_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": hex::encode(digest)
                }
            },
            "signature": {
                "content": signature_b64.unwrap_or(""),
                "publicKey": {
                    "content": controller_pubkey_spki_b64.unwrap_or("")
                }
            }
        }
    });

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| TimestampError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(TimestampError::Http(format!(
            "Rekor returned HTTP {}",
            resp.status()
        )));
    }
    let json: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| TimestampError::InvalidResponse(e.to_string()))?;
    let (uuid, entry) = json
        .as_object()
        .and_then(|m| m.iter().next())
        .ok_or_else(|| TimestampError::InvalidResponse("empty Rekor entry map".into()))?;
    let log_index = entry["logIndex"].as_u64();
    let gen_time_unix = entry["integratedTime"].as_u64();

    Ok(TimestampAnchor {
        provider: TimestampProvider::SigstoreRekor,
        endpoint: rekor_url.to_string(),
        anchored_root: mmr_root,
        anchored_leaf_count: leaf_count,
        message_imprint_sha256: Some(digest),
        token_der_hex: None,
        rekor_log_index: log_index,
        rekor_uuid: Some(uuid.clone()),
        gen_time_unix,
        anchored_at_local: local_now,
    })
}
