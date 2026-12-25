//! Tamper-evident Disposition Ledger backed by a BLAKE3 MMR and Ed25519 signatures.
//!
//! Records every retention seal, shred trigger, erasure attestation, and
//! negative-proof SLA miss into an append-only MMR and issues verifiable
//! NIST SP 800-88 Rev. 2 / GDPR Art. 17 disposition certificates.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::attestation::{
    NegativeProof, ObligationBasis, PostShredVerification, SanitizationMethod,
};
use crate::mmr::{hash_leaf, MMRPosition, MMRProof, MerkleMountainRange};
use crate::rekor::rekor_entry_matches;
use crate::vault::{LawfulBasis, ShredReason, ShredTrigger};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimestampProvider {
    Rfc3161Tsa,
    SigstoreRekor,
    LocalClockUnverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampAnchor {
    pub provider: TimestampProvider,
    pub endpoint: String,
    pub anchored_root: [u8; 32],
    pub anchored_leaf_count: u64,
    /// SHA-256 digest of `anchored_root` committed inside an RFC 3161 `TimeStampReq`.
    #[serde(default)]
    pub message_imprint_sha256: Option<[u8; 32]>,
    /// Raw DER-encoded RFC 3161 `TimeStampResp` hex (verifiable via `openssl ts -verify`).
    #[serde(default)]
    pub token_der_hex: Option<String>,
    /// Sigstore Rekor transparency log index, if anchored to Rekor.
    #[serde(default)]
    pub rekor_log_index: Option<u64>,
    /// Sigstore Rekor entry UUID, if anchored to Rekor.
    #[serde(default)]
    pub rekor_uuid: Option<String>,
    /// The log's reply, which holds the entry and its inclusion proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_entry: Option<String>,
    /// Third-party attested timestamp parsed from the TSA response, if available.
    #[serde(default)]
    pub gen_time_unix: Option<u64>,
    pub anchored_at_local: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DispositionEvent {
    VaultSealed {
        vault_id: String,
        ct_commitment: [u8; 32],
        subject_ref: [u8; 32],
        lawful_basis: LawfulBasis,
        sealed_at: u64,
        expires_at: u64,
    },
    ShredTriggered {
        vault_id: String,
        ct_commitment: [u8; 32],
        subject_ref: [u8; 32],
        #[serde(default)]
        dsar_ticket_id: Option<String>,
        #[serde(default)]
        requested_by: Option<[u8; 32]>,
        #[serde(default)]
        approved_by: Option<[u8; 32]>,
        reason: ShredReason,
        triggered_at: u64,
    },
    ErasureAttested {
        attestation_id: String,
        data_commitment: [u8; 32],
        subject_ref: [u8; 32],
        obligation_basis: ObligationBasis,
        method: SanitizationMethod,
        #[serde(default)]
        dsar_ticket_id: Option<String>,
        #[serde(default)]
        requested_by: Option<[u8; 32]>,
        #[serde(default)]
        approved_by: Option<[u8; 32]>,
        verification_code: u64,
        #[serde(default)]
        post_shred_verification: Option<PostShredVerification>,
        attested_at: u64,
    },
    ObligationMissed(NegativeProof),
    /// An erasure was asked for. With `due_at` on record, lateness can be seen from
    /// the ledger alone, even if the operator never runs the deadline sweep.
    ErasureRequested {
        vault_id: String,
        ct_commitment: [u8; 32],
        subject_ref: [u8; 32],
        obligation_basis: ObligationBasis,
        dsar_ticket_id: Option<String>,
        requested_at: u64,
        due_at: u64,
    },
    ErasureRequestCancelled {
        vault_id: String,
        dsar_ticket_id: Option<String>,
        cancelled_at: u64,
    },
    /// Legal hold: the vault's key may not be destroyed until every hold is released.
    HoldPlaced {
        vault_id: String,
        hold_id: String,
        placed_at: u64,
    },
    HoldReleased {
        vault_id: String,
        hold_id: String,
        released_at: u64,
    },
    /// Held data was read after its erasure had been requested or its retention ended.
    HoldAccessed {
        vault_id: String,
        hold_id: String,
        accessed_at: u64,
    },
    /// An approved erasure that has to wait for the listed holds.
    ErasureDeferred {
        trigger: ShredTrigger,
        held_by: Vec<String>,
        deferred_at: u64,
    },
}

/// v0.1 event encoding, which lacked the DSAR, operator and verification fields.
#[derive(Serialize)]
enum V01Event<'a> {
    ShredTriggered {
        vault_id: &'a str,
        ct_commitment: &'a [u8; 32],
        subject_ref: &'a [u8; 32],
        reason: ShredReason,
        triggered_at: u64,
    },
    ErasureAttested {
        attestation_id: &'a str,
        data_commitment: &'a [u8; 32],
        subject_ref: &'a [u8; 32],
        obligation_basis: ObligationBasis,
        method: SanitizationMethod,
        verification_code: u64,
        attested_at: u64,
    },
}

impl DispositionEvent {
    /// The vault this event is about. Erasure attestations carry only an attestation ID.
    pub fn vault_id(&self) -> Option<&str> {
        match self {
            Self::VaultSealed { vault_id, .. }
            | Self::ShredTriggered { vault_id, .. }
            | Self::ErasureRequested { vault_id, .. }
            | Self::ErasureRequestCancelled { vault_id, .. }
            | Self::HoldPlaced { vault_id, .. }
            | Self::HoldReleased { vault_id, .. }
            | Self::HoldAccessed { vault_id, .. } => Some(vault_id),
            Self::ErasureDeferred { trigger, .. } => Some(&trigger.vault_id),
            Self::ObligationMissed(proof) => proof.vault_id.as_deref(),
            Self::ErasureAttested { .. } => None,
        }
    }

    pub fn dsar_ticket_id(&self) -> Option<&str> {
        match self {
            Self::ShredTriggered { dsar_ticket_id, .. }
            | Self::ErasureAttested { dsar_ticket_id, .. }
            | Self::ErasureRequested { dsar_ticket_id, .. }
            | Self::ErasureRequestCancelled { dsar_ticket_id, .. } => dsar_ticket_id.as_deref(),
            Self::ErasureDeferred { trigger, .. } => trigger.dsar_ticket_id.as_deref(),
            Self::ObligationMissed(proof) => proof.dsar_ticket_id.as_deref(),
            _ => None,
        }
    }

    /// True if `leaf_hash` commits to this event in the current or the v0.1 encoding.
    fn matches_leaf_hash(&self, leaf_hash: &[u8; 32]) -> bool {
        let matches = |bytes: Result<Vec<u8>, serde_json::Error>| {
            bytes.is_ok_and(|b| hash_leaf(&b) == *leaf_hash)
        };
        matches(serde_json::to_vec(self))
            || self
                .as_v01()
                .is_some_and(|event| matches(serde_json::to_vec(&event)))
    }

    /// The v0.1 form, or `None` if the event uses a field v0.1 could not commit to.
    fn as_v01(&self) -> Option<V01Event<'_>> {
        match self {
            Self::ShredTriggered {
                vault_id,
                ct_commitment,
                subject_ref,
                dsar_ticket_id: None,
                requested_by: None,
                approved_by: None,
                reason,
                triggered_at,
            } => Some(V01Event::ShredTriggered {
                vault_id,
                ct_commitment,
                subject_ref,
                reason: *reason,
                triggered_at: *triggered_at,
            }),
            Self::ErasureAttested {
                attestation_id,
                data_commitment,
                subject_ref,
                obligation_basis,
                method,
                dsar_ticket_id: None,
                requested_by: None,
                approved_by: None,
                verification_code,
                post_shred_verification: None,
                attested_at,
            } => Some(V01Event::ErasureAttested {
                attestation_id,
                data_commitment,
                subject_ref,
                obligation_basis: *obligation_basis,
                method: *method,
                verification_code: *verification_code,
                attested_at: *attested_at,
            }),
            _ => None,
        }
    }
}

fn default_tool_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionCertificate {
    /// Tool/engine version required by NIST SP 800-88 Rev. 2 Final §4.6.
    #[serde(default = "default_tool_version")]
    pub tool_version: String,
    pub event: DispositionEvent,
    pub leaf_hash: [u8; 32],
    pub position: MMRPosition,
    pub mmr_root: [u8; 32],
    pub proof: MMRProof,
    /// Ed25519 public key of the issuing controller, if signed.
    pub controller_pubkey: Option<[u8; 32]>,
    /// Ed25519 signature over `(leaf_hash || mmr_root)`.
    pub signature: Option<Vec<u8>>,
    /// External verifiable timestamp anchor covering this leaf's MMR root, if available.
    #[serde(default)]
    pub timestamp_anchor: Option<TimestampAnchor>,
    /// Proof that this leaf is under `timestamp_anchor.anchored_root`, which differs
    /// from `mmr_root` once later events have been recorded.
    #[serde(default)]
    pub anchor_proof: Option<MMRProof>,
}

impl DispositionCertificate {
    /// True if this event was in the ledger when the attached anchor was made.
    /// The anchor's own evidence (e.g. the TSA token) has to be checked separately.
    pub fn is_covered_by_anchor(&self) -> bool {
        match (&self.timestamp_anchor, &self.anchor_proof) {
            (Some(anchor), Some(proof)) => {
                MerkleMountainRange::verify(proof, &self.leaf_hash, &anchor.anchored_root)
            }
            _ => false,
        }
    }

    fn signing_message(leaf_hash: &[u8; 32], mmr_root: &[u8; 32]) -> [u8; 64] {
        let mut msg = [0u8; 64];
        msg[..32].copy_from_slice(leaf_hash);
        msg[32..].copy_from_slice(mmr_root);
        msg
    }

    /// Independently verify this certificate against `expected_root`:
    /// 1. Recomputes domain-separated `leaf_hash` from `event`
    /// 2. Verifies BLAKE3 MMR inclusion proof against `expected_root`
    /// 3. If signed, verifies the Ed25519 signature over `(leaf_hash || mmr_root)`
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if !self.event.matches_leaf_hash(&self.leaf_hash) {
            return false;
        }
        if !MerkleMountainRange::verify(&self.proof, &self.leaf_hash, expected_root) {
            return false;
        }
        match (&self.controller_pubkey, &self.signature) {
            (Some(pk_bytes), Some(sig_bytes)) => {
                let Ok(vk) = VerifyingKey::from_bytes(pk_bytes) else {
                    return false;
                };
                let Ok(sig) = Signature::from_slice(sig_bytes) else {
                    return false;
                };
                let msg = Self::signing_message(&self.leaf_hash, &self.mmr_root);
                vk.verify(&msg, &sig).is_ok()
            }
            (None, None) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DispositionLedger {
    mmr: MerkleMountainRange,
    events: Vec<(DispositionEvent, [u8; 32])>,
    /// Public key persisted in the WORM ledger so audit verification works even
    /// after the ephemeral keystore is wiped.
    #[serde(default)]
    pub controller_pubkey: Option<[u8; 32]>,
    /// Append-only list of external timestamp anchors (RFC 3161 / Sigstore Rekor).
    #[serde(default)]
    pub timestamp_anchors: Vec<TimestampAnchor>,
}

impl DispositionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn events(&self) -> &[(DispositionEvent, [u8; 32])] {
        &self.events
    }

    pub fn record_anchor(&mut self, anchor: TimestampAnchor) {
        self.timestamp_anchors.push(anchor);
    }

    /// Return the earliest external anchor that covers `leaf_index` (if any).
    pub fn anchor_for_leaf(&self, leaf_index: u64) -> Option<TimestampAnchor> {
        self.timestamp_anchors
            .iter()
            .find(|a| a.anchored_leaf_count > leaf_index)
            .cloned()
    }

    /// Derive the authoritative set of vault IDs that have already been shredded.
    /// Used on load to block backup-restore DEK resurrection.
    pub fn shredded_vault_ids(&self) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for (event, _) in &self.events {
            if let DispositionEvent::ShredTriggered { vault_id, .. } = event {
                ids.insert(vault_id.clone());
            }
        }
        ids
    }

    /// True if `vault_id` was ever sealed. IDs are single-use because a shred
    /// tombstone applies to the ID, not to one particular DEK.
    pub fn contains_vault(&self, id: &str) -> bool {
        self.events.iter().any(
            |(event, _)| matches!(event, DispositionEvent::VaultSealed { vault_id, .. } if vault_id == id),
        )
    }

    pub fn root_at(&self, leaf_count: u64) -> Option<[u8; 32]> {
        self.mmr.root_at(leaf_count)
    }

    /// The anchor already held for the current root in this Rekor log, which refuses repeats.
    pub fn rekor_anchor_for_root(&self, rekor_url: &str) -> Option<TimestampAnchor> {
        let root = self.root();
        self.timestamp_anchors
            .iter()
            .find(|a| a.endpoint == rekor_url && a.anchored_root == root && rekor_entry_matches(a))
            .cloned()
    }

    /// True if the anchor's root is one this ledger really had at that size.
    pub fn owns_anchor(&self, anchor: &TimestampAnchor) -> bool {
        self.mmr.root_at(anchor.anchored_leaf_count) == Some(anchor.anchored_root)
    }

    /// Check every event against its leaf hash and the leaf hashes against the MMR.
    /// This catches edits to stored rows. A full, consistent rewrite of the ledger
    /// is only detectable against a root held elsewhere.
    pub fn verify_integrity(&self) -> bool {
        let mut mmr = MerkleMountainRange::new();
        for (event, leaf_hash) in &self.events {
            if !event.matches_leaf_hash(leaf_hash) {
                return false;
            }
            mmr.append(*leaf_hash);
        }
        mmr == self.mmr
    }

    /// True if `self` contains everything in `earlier`, in the same order.
    pub fn extends(&self, earlier: &Self) -> bool {
        self.events.starts_with(&earlier.events)
            && self.timestamp_anchors.starts_with(&earlier.timestamp_anchors)
    }

    /// Append an event read back from storage, keeping its original leaf hash.
    /// Returns `false` without appending if the hash does not match the event.
    pub(crate) fn restore(&mut self, event: DispositionEvent, leaf_hash: [u8; 32]) -> bool {
        if !event.matches_leaf_hash(&leaf_hash) {
            return false;
        }
        self.mmr.append(leaf_hash);
        self.events.push((event, leaf_hash));
        true
    }

    pub fn record(&mut self, event: DispositionEvent) -> Result<MMRPosition, serde_json::Error> {
        let payload = serde_json::to_vec(&event)?;
        let leaf_hash = hash_leaf(&payload);
        let pos = self.mmr.append(leaf_hash);
        self.events.push((event, leaf_hash));
        Ok(pos)
    }

    pub fn issue_certificate(&self, leaf_index: u64) -> Option<DispositionCertificate> {
        let (event, leaf_hash) = self.events.get(leaf_index as usize)?.clone();
        let proof = self.mmr.prove(leaf_index)?;
        let timestamp_anchor = self.anchor_for_leaf(leaf_index);
        let anchor_proof = timestamp_anchor
            .as_ref()
            .and_then(|a| self.mmr.prove_at(leaf_index, a.anchored_leaf_count));
        Some(DispositionCertificate {
            tool_version: default_tool_version(),
            event,
            leaf_hash,
            position: MMRPosition {
                leaf_index,
                mmr_size: proof.mmr_size,
            },
            mmr_root: self.mmr.root(),
            proof,
            // Only a signature makes a claim about who issued this.
            controller_pubkey: None,
            signature: None,
            timestamp_anchor,
            anchor_proof,
        })
    }

    pub fn issue_signed_certificate(
        &self,
        leaf_index: u64,
        signing_key: &SigningKey,
    ) -> Option<DispositionCertificate> {
        let mut cert = self.issue_certificate(leaf_index)?;
        let msg = DispositionCertificate::signing_message(&cert.leaf_hash, &cert.mmr_root);
        let sig = signing_key.sign(&msg);
        cert.controller_pubkey = Some(signing_key.verifying_key().to_bytes());
        cert.signature = Some(sig.to_bytes().to_vec());
        Some(cert)
    }
}
