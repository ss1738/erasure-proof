//! One-click zero-PII Auditor Evidence Bundle generator.
//!
//! Exports a self-contained compliance evidence package directly from the
//! immutable audit ledger (works even after the ephemeral keystore is wiped),
//! covering:
//! - GDPR Art. 12/17 (ticket-level tracking per CNIL EXTIA ruling)
//! - NIST SP 800-88 Rev. 2 Final §4.6 (tool version, verification/validation, actors)
//! - California Delete Act / DROP (45-day SLA & 2028 audit readiness)
//! - India DPDP Rules 2025 (1-year minimum erasure-log retention)

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

use crate::erasure_state::ErasureState;
use crate::ledger::{
    DispositionCertificate, DispositionEvent, DispositionLedger, TimestampAnchor, TimestampProvider,
};
use crate::timestamp::{verify_anchor_imprint, verify_rfc3161_token_digest};
use crate::vault::ShredReason;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSummary {
    pub vaults_sealed: usize,
    pub shreds_executed: usize,
    pub attestations_passed: usize,
    pub attestations_failed: usize,
    pub obligations_missed: usize,
    pub dual_control_shreds: usize,
    pub unique_dsar_tickets: Vec<String>,
    pub anchored_roots_count: usize,
    pub valid_anchor_imprints: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorStatusEntry {
    pub anchor: TimestampAnchor,
    pub imprint_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceFrameworkCheck {
    pub framework: String,
    pub requirement: String,
    pub satisfied: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditorEvidenceBundle {
    pub bundle_schema_version: String,
    pub tool_version: String,
    pub generated_at: u64,
    pub dsar_ticket_filter: Option<String>,
    pub controller_pubkey: Option<String>,
    pub mmr_root: String,
    pub total_ledger_events: usize,
    pub summary: BundleSummary,
    pub compliance_checks: Vec<ComplianceFrameworkCheck>,
    pub timestamp_anchors: Vec<AnchorStatusEntry>,
    pub certificates: Vec<DispositionCertificate>,
    /// BLAKE3 digest of the canonical bundle payload (excluding this field and signature).
    pub bundle_hash_blake3: String,
    /// Optional Ed25519 signature over `bundle_hash_blake3` bytes (present when signing key is unlocked).
    pub controller_signature: Option<String>,
}

#[derive(Serialize)]
struct HashableBundleBody<'a> {
    bundle_schema_version: &'a str,
    tool_version: &'a str,
    generated_at: u64,
    dsar_ticket_filter: &'a Option<String>,
    controller_pubkey: &'a Option<String>,
    mmr_root: &'a str,
    total_ledger_events: usize,
    summary: &'a BundleSummary,
    compliance_checks: &'a [ComplianceFrameworkCheck],
    timestamp_anchors: &'a [AnchorStatusEntry],
    certificates: &'a [DispositionCertificate],
}

impl AuditorEvidenceBundle {
    /// Recompute `bundle_hash_blake3` and verify it matches the stored digest.
    pub fn verify_bundle_hash(&self) -> bool {
        let Ok(bytes) = serde_json::to_vec(&HashableBundleBody {
            bundle_schema_version: &self.bundle_schema_version,
            tool_version: &self.tool_version,
            generated_at: self.generated_at,
            dsar_ticket_filter: &self.dsar_ticket_filter,
            controller_pubkey: &self.controller_pubkey,
            mmr_root: &self.mmr_root,
            total_ledger_events: self.total_ledger_events,
            summary: &self.summary,
            compliance_checks: &self.compliance_checks,
            timestamp_anchors: &self.timestamp_anchors,
            certificates: &self.certificates,
        }) else {
            return false;
        };
        hex::encode(blake3::hash(&bytes).as_bytes()) == self.bundle_hash_blake3
    }
}

/// True if the anchor carries third-party evidence for its root, not just our own clock.
fn is_external_anchor(anchor: &TimestampAnchor) -> bool {
    match anchor.provider {
        TimestampProvider::Rfc3161Tsa => anchor.token_der_hex.as_ref().is_some_and(|token| {
            verify_rfc3161_token_digest(token, &anchor.anchored_root).is_ok()
        }),
        TimestampProvider::SigstoreRekor => {
            anchor.rekor_log_index.is_some() && verify_anchor_imprint(anchor)
        }
        TimestampProvider::LocalClockUnverified => false,
    }
}

/// Vaults whose retention ended by `now` with no shred and no legal hold on record.
fn overdue_vaults(
    ledger: &DispositionLedger,
    states: &BTreeMap<String, ErasureState>,
    now: u64,
) -> usize {
    ledger
        .events()
        .iter()
        .filter(|(event, _)| {
            matches!(event, DispositionEvent::VaultSealed { vault_id, expires_at, .. }
                if *expires_at <= now
                    && !states
                        .get(vault_id)
                        .is_some_and(|s| s.shredded || !s.active_holds.is_empty()))
        })
        .count()
}

/// Build an `AuditorEvidenceBundle` directly from a `DispositionLedger` (no keystore required).
/// If `signing_key` is provided, certificates and the bundle digest are Ed25519-signed.
pub fn build_evidence_bundle(
    ledger: &DispositionLedger,
    signing_key: Option<&SigningKey>,
    dsar_ticket_filter: Option<String>,
    generated_at: u64,
) -> Result<AuditorEvidenceBundle, serde_json::Error> {
    let dsar_ticket_filter = dsar_ticket_filter
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let mut unticketed_withdrawals = 0usize;
    let mut vaults_sealed = 0usize;
    let mut shreds_executed = 0usize;
    let mut attestations_passed = 0usize;
    let mut attestations_failed = 0usize;
    let mut obligations_missed = 0usize;
    let mut dual_control_shreds = 0usize;
    let mut unique_tickets = BTreeSet::new();
    let mut certificates = Vec::new();

    for (idx, (event, _)) in ledger.events().iter().enumerate() {
        if let Some(ref ticket) = dsar_ticket_filter {
            if event.dsar_ticket_id() != Some(ticket.as_str()) {
                continue;
            }
        }
        match event {
            DispositionEvent::VaultSealed { .. } => vaults_sealed += 1,
            DispositionEvent::ShredTriggered {
                dsar_ticket_id,
                approved_by,
                reason,
                ..
            } => {
                shreds_executed += 1;
                if dsar_ticket_id.is_none() && *reason == ShredReason::ConsentWithdrawn {
                    unticketed_withdrawals += 1;
                }
                if approved_by.is_some() {
                    dual_control_shreds += 1;
                }
                if let Some(t) = dsar_ticket_id {
                    unique_tickets.insert(t.clone());
                }
            }
            DispositionEvent::ErasureAttested {
                dsar_ticket_id,
                post_shred_verification,
                verification_code,
                ..
            } => {
                if let Some(t) = dsar_ticket_id {
                    unique_tickets.insert(t.clone());
                }
                let ok = post_shred_verification
                    .as_ref()
                    .map(|p| p.passed())
                    .unwrap_or(*verification_code > 0);
                if ok {
                    attestations_passed += 1;
                } else {
                    attestations_failed += 1;
                }
            }
            DispositionEvent::ObligationMissed(_) => obligations_missed += 1,
            _ => {}
        }

        let cert = match signing_key {
            Some(sk) => ledger.issue_signed_certificate(idx as u64, sk),
            None => ledger.issue_certificate(idx as u64),
        };
        if let Some(c) = cert {
            certificates.push(c);
        }
    }

    let timestamp_anchors: Vec<AnchorStatusEntry> = ledger
        .timestamp_anchors
        .iter()
        .cloned()
        .map(|anchor| {
            let imprint_valid = ledger.owns_anchor(&anchor) && is_external_anchor(&anchor);
            AnchorStatusEntry {
                anchor,
                imprint_valid,
            }
        })
        .collect();
    let valid_anchor_imprints = timestamp_anchors
        .iter()
        .filter(|a| a.imprint_valid)
        .count();

    let summary = BundleSummary {
        vaults_sealed,
        shreds_executed,
        attestations_passed,
        attestations_failed,
        obligations_missed,
        dual_control_shreds,
        unique_dsar_tickets: unique_tickets.into_iter().collect(),
        anchored_roots_count: timestamp_anchors.len(),
        valid_anchor_imprints,
    };

    // A ticket that matches nothing is absence of evidence, not a pass.
    let has_evidence = dsar_ticket_filter.is_none() || !certificates.is_empty();
    let states = ledger.erasure_states();
    let overdue = overdue_vaults(ledger, &states, generated_at);
    // Late requests the operator's sweep has not admitted to.
    let unrecorded_misses = states
        .iter()
        .filter(|(id, state)| state.unrecorded_miss(id, generated_at).is_some())
        .count();
    let held = states.values().filter(|s| s.deferred.is_some()).count();

    let compliance_checks = vec![
        ComplianceFrameworkCheck {
            framework: "NIST SP 800-88 Rev. 2 Final §4.6".into(),
            requirement: "Tool version, CryptoShred method, and post-shred verification evidence".into(),
            satisfied: has_evidence
                && attestations_failed == 0
                && attestations_passed == shreds_executed,
            detail: format!(
                "passed={attestations_passed}, failed={attestations_failed}, tool=v{}",
                env!("CARGO_PKG_VERSION")
            ),
        },
        ComplianceFrameworkCheck {
            framework: "GDPR Art. 12 / 17 (CNIL EXTIA-safe)".into(),
            requirement: "Ticket-level DSAR tracking bound into signed erasure certificates".into(),
            satisfied: has_evidence && unticketed_withdrawals == 0,
            detail: format!(
                "{} unique DSAR ticket IDs bound, {unticketed_withdrawals} withdrawals without a ticket",
                summary.unique_dsar_tickets.len()
            ),
        },
        ComplianceFrameworkCheck {
            framework: "External Timestamping (Anti-Backdating)".into(),
            requirement: "At least one valid RFC 3161 TSA or Sigstore Rekor root anchor".into(),
            satisfied: valid_anchor_imprints > 0,
            detail: format!(
                "{valid_anchor_imprints}/{} external anchors match this ledger (TSA signatures not checked here: use `openssl ts -verify`)",
                timestamp_anchors.len()
            ),
        },
        ComplianceFrameworkCheck {
            framework: "CA DROP / India DPDP SLA Visibility".into(),
            requirement: "Append-only zero-PII ledger tracking missed obligations (NegativeProof)".into(),
            satisfied: has_evidence
                && obligations_missed == 0
                && unrecorded_misses == 0
                && overdue == 0,
            detail: format!(
                "{obligations_missed} missed deadlines recorded; whole ledger: {unrecorded_misses} late requests not recorded as missed, {overdue} vaults past retention but not shredded, {held} erasures deferred by legal hold"
            ),
        },
    ];

    let bundle_schema_version = "1.0".to_string();
    let tool_version = env!("CARGO_PKG_VERSION").to_string();
    let controller_pubkey = signing_key
        .map(|sk| hex::encode(sk.verifying_key().to_bytes()))
        .or_else(|| ledger.controller_pubkey.map(hex::encode));
    let mmr_root = hex::encode(ledger.root());
    let total_ledger_events = ledger.len();

    let body_bytes = serde_json::to_vec(&HashableBundleBody {
        bundle_schema_version: &bundle_schema_version,
        tool_version: &tool_version,
        generated_at,
        dsar_ticket_filter: &dsar_ticket_filter,
        controller_pubkey: &controller_pubkey,
        mmr_root: &mmr_root,
        total_ledger_events,
        summary: &summary,
        compliance_checks: &compliance_checks,
        timestamp_anchors: &timestamp_anchors,
        certificates: &certificates,
    })?;
    let hash_bytes = blake3::hash(&body_bytes);
    let bundle_hash_blake3 = hex::encode(hash_bytes.as_bytes());
    let controller_signature =
        signing_key.map(|sk| hex::encode(sk.sign(hash_bytes.as_bytes()).to_bytes()));

    Ok(AuditorEvidenceBundle {
        bundle_schema_version,
        tool_version,
        generated_at,
        dsar_ticket_filter,
        controller_pubkey,
        mmr_root,
        total_ledger_events,
        summary,
        compliance_checks,
        timestamp_anchors,
        certificates,
        bundle_hash_blake3,
        controller_signature,
    })
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Render a printable HTML Auditor Evidence Bundle report.
pub fn render_bundle_html(bundle: &AuditorEvidenceBundle) -> String {
    let mut checks_rows = String::new();
    for c in &bundle.compliance_checks {
        let badge = if c.satisfied { "PASS" } else { "ACTION" };
        let cls = if c.satisfied { "ok" } else { "warn" };
        checks_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class=\"{cls}\"><strong>{badge}</strong></td><td>{}</td></tr>",
            escape_html(&c.framework),
            escape_html(&c.requirement),
            escape_html(&c.detail)
        ));
    }

    let tickets_display = if bundle.summary.unique_dsar_tickets.is_empty() {
        "none".to_string()
    } else {
        escape_html(&bundle.summary.unique_dsar_tickets.join(", "))
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Auditor Evidence Bundle — erasure-proof v{tool_version}</title>
<style>
  body {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; max-width: 960px; margin: 32px auto; padding: 24px; color: #111; border: 2px solid #111; }}
  h1 {{ font-size: 20px; margin-top: 0; border-bottom: 1px solid #ccc; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 16px 0; }}
  th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; font-size: 13px; }}
  .ok {{ color: #0a7a2f; }}
  .warn {{ color: #b54708; }}
  .mono {{ word-break: break-all; background: #f5f5f5; padding: 2px 6px; }}
  @media print {{ body {{ border: none; margin: 0; }} }}
</style>
</head>
<body>
  <h1>Auditor Evidence Bundle (erasure-proof v{tool_version})</h1>
  <p><strong>Generated At:</strong> {generated_at} &nbsp;|&nbsp; <strong>Filter:</strong> {filter}</p>
  <p><strong>MMR Root:</strong> <span class="mono">{mmr_root}</span></p>
  <p><strong>Bundle BLAKE3:</strong> <span class="mono">{bundle_hash}</span></p>
  <p><strong>Controller Pubkey:</strong> <span class="mono">{pubkey}</span></p>
  <h2>Summary</h2>
  <table>
    <tr>
      <th>Sealed</th><th>Shreds</th><th>Dual-Control</th><th>Post-Shred Pass</th><th>Post-Shred Fail</th><th>Obligations Missed</th><th>External Anchors</th>
    </tr>
    <tr>
      <td>{sealed}</td><td>{shreds}</td><td>{dual}</td><td>{pass}</td><td>{fail}</td><td>{missed}</td><td>{valid_anchors}/{total_anchors}</td>
    </tr>
  </table>
  <p><strong>DSAR Tickets Bound:</strong> {tickets_display}</p>
  <h2>Compliance Readiness</h2>
  <table>
    <tr><th>Framework</th><th>Requirement</th><th>Status</th><th>Detail</th></tr>
    {checks_rows}
  </table>
  <p><strong>Certificates Included:</strong> {cert_count} (total ledger events: {total_events})</p>
</body>
</html>"#,
        tool_version = escape_html(&bundle.tool_version),
        generated_at = bundle.generated_at,
        filter = escape_html(bundle.dsar_ticket_filter.as_deref().unwrap_or("all")),
        mmr_root = escape_html(&bundle.mmr_root),
        bundle_hash = escape_html(&bundle.bundle_hash_blake3),
        pubkey = escape_html(bundle.controller_pubkey.as_deref().unwrap_or("none")),
        sealed = bundle.summary.vaults_sealed,
        shreds = bundle.summary.shreds_executed,
        dual = bundle.summary.dual_control_shreds,
        pass = bundle.summary.attestations_passed,
        fail = bundle.summary.attestations_failed,
        missed = bundle.summary.obligations_missed,
        valid_anchors = bundle.summary.valid_anchor_imprints,
        total_anchors = bundle.summary.anchored_roots_count,
        tickets_display = tickets_display,
        checks_rows = checks_rows,
        cert_count = bundle.certificates.len(),
        total_events = bundle.total_ledger_events,
    )
}
