//! Offline verification of an evidence bundle, trusting nothing the operator computed.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::bundle::{build_evidence_bundle, AuditorEvidenceBundle};
use crate::ledger::DispositionLedger;

/// What was established, what is wrong, and what this check cannot establish.
#[derive(Debug, Default)]
pub struct BundleReport {
    pub verified: Vec<String>,
    pub problems: Vec<String>,
    pub not_checked: Vec<String>,
}

impl BundleReport {
    pub fn passed(&self) -> bool {
        self.problems.is_empty()
    }

    fn check(&mut self, ok: bool, verified: &str, problem: &str) {
        if ok {
            self.verified.push(verified.into());
        } else {
            self.problems.push(problem.into());
        }
    }
}

/// Verify `bundle`. `trusted_pubkey` is the controller key obtained some other way;
/// `previous` is an earlier bundle, to show that history was not rewritten since.
pub fn verify_bundle(
    bundle: &AuditorEvidenceBundle,
    trusted_pubkey: Option<&str>,
    previous: Option<&AuditorEvidenceBundle>,
) -> BundleReport {
    let mut report = BundleReport::default();
    report.check(
        bundle.verify_bundle_hash(),
        "contents match the bundle hash",
        "contents do not match the bundle hash",
    );
    check_signature(bundle, trusted_pubkey, &mut report);

    let root = decode32(&bundle.mmr_root);
    let invalid = bundle
        .certificates
        .iter()
        .filter(|cert| !root.is_some_and(|root| cert.verify(&root)))
        .count();
    report.check(
        invalid == 0,
        &format!("{} certificates are under the ledger root", bundle.certificates.len()),
        &format!("{invalid} certificates are not valid under the ledger root"),
    );

    match rebuild_ledger(bundle) {
        Some(ledger) => {
            report.check(
                Some(ledger.root()) == root,
                "the certificates are the complete ledger",
                "the certificates do not rebuild the ledger root",
            );
            check_conclusions(bundle, &ledger, &mut report);
            if let Some(previous) = previous {
                report.check(
                    ledger.root_at(previous.total_ledger_events as u64) == decode32(&previous.mmr_root),
                    "history is unchanged since the previous bundle",
                    "history was rewritten since the previous bundle",
                );
            }
        }
        None if bundle.dsar_ticket_filter.is_some() => {
            report.not_checked.push(
                "totals and checks: a single-ticket bundle does not contain the whole ledger".into(),
            );
            if previous.is_some() {
                report.problems.push("continuity needs a full bundle, not a single-ticket one".into());
            }
        }
        None => report.problems.push("events are missing, reordered or altered".into()),
    }

    report.not_checked.push(
        "timestamp authority signatures: use `openssl ts -verify` with the authority's certificate".into(),
    );
    for entry in &bundle.timestamp_anchors {
        if let Some(index) = entry.anchor.rekor_log_index {
            report.not_checked.push(format!(
                "that {} really holds entry {index}: look it up there",
                entry.anchor.endpoint
            ));
        }
    }
    report.not_checked.push(
        "copies of keys or plaintext made outside this system, which no log can reveal".into(),
    );
    report
}

fn check_signature(
    bundle: &AuditorEvidenceBundle,
    trusted_pubkey: Option<&str>,
    report: &mut BundleReport,
) {
    let stated = bundle.controller_pubkey.as_deref().unwrap_or_default();
    match trusted_pubkey {
        Some(key) => report.check(
            key.trim().eq_ignore_ascii_case(stated),
            "the controller key is the one you supplied",
            "the controller key is not the one you supplied",
        ),
        None => report
            .not_checked
            .push(format!("who holds controller key {stated}: confirm it with them directly")),
    }
    let Some(signature) = &bundle.controller_signature else {
        let missing = "the bundle is not signed".to_string();
        if trusted_pubkey.is_some() {
            report.problems.push(missing);
        } else {
            report.not_checked.push(missing);
        }
        return;
    };
    let valid = (|| {
        let key = VerifyingKey::from_bytes(&decode32(stated)?).ok()?;
        let signature = Signature::from_slice(&hex::decode(signature).ok()?).ok()?;
        key.verify(&decode32(&bundle.bundle_hash_blake3)?, &signature).ok()
    })();
    report.check(
        valid.is_some(),
        "the bundle signature is valid",
        "the bundle signature is not valid",
    );
}

/// Recompute the operator's totals and checks from the events themselves.
fn check_conclusions(
    bundle: &AuditorEvidenceBundle,
    ledger: &DispositionLedger,
    report: &mut BundleReport,
) {
    let Ok(expected) = build_evidence_bundle(ledger, None, None, bundle.generated_at) else {
        report.problems.push("totals could not be recomputed".into());
        return;
    };
    let same_anchors = expected.timestamp_anchors == bundle.timestamp_anchors;
    report.check(
        same_anchors && expected.summary == bundle.summary,
        "totals and timestamp imprints were recomputed and match",
        "stated totals or timestamp results differ from the recomputed ones",
    );
    // Wording may change between versions, so compare results only.
    let outcomes = |b: &AuditorEvidenceBundle| -> Vec<bool> {
        b.compliance_checks.iter().map(|c| c.satisfied).collect()
    };
    report.check(
        outcomes(&expected) == outcomes(bundle),
        "compliance checks were recomputed and match",
        "stated compliance checks differ from the recomputed ones",
    );
}

/// The full ledger, or `None` if the certificates are not every event in order.
fn rebuild_ledger(bundle: &AuditorEvidenceBundle) -> Option<DispositionLedger> {
    if bundle.certificates.len() != bundle.total_ledger_events {
        return None;
    }
    let mut ledger = DispositionLedger::new();
    for cert in &bundle.certificates {
        if !ledger.restore(cert.event.clone(), cert.leaf_hash) {
            return None;
        }
    }
    for entry in &bundle.timestamp_anchors {
        ledger.record_anchor(entry.anchor.clone());
    }
    Some(ledger)
}

fn decode32(text: &str) -> Option<[u8; 32]> {
    hex::decode(text.trim()).ok()?.try_into().ok()
}
