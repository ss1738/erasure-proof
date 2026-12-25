//! Tamper-evident Disposition Ledger backed by a BLAKE3 MMR and Ed25519 signatures.
//!
//! Records every retention seal, shred trigger, erasure attestation, and
//! negative-proof SLA miss into an append-only MMR and issues verifiable
//! NIST SP 800-88 / GDPR Art. 17 disposition certificates.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::attestation::{NegativeProof, ObligationBasis, SanitizationMethod};
use crate::mmr::{hash_leaf, MMRPosition, MMRProof, MerkleMountainRange};
use crate::vault::{LawfulBasis, ShredReason};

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
        reason: ShredReason,
        triggered_at: u64,
    },
    ErasureAttested {
        attestation_id: String,
        data_commitment: [u8; 32],
        subject_ref: [u8; 32],
        obligation_basis: ObligationBasis,
        method: SanitizationMethod,
        verification_code: u64,
        attested_at: u64,
    },
    ObligationMissed(NegativeProof),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispositionCertificate {
    pub event: DispositionEvent,
    pub leaf_hash: [u8; 32],
    pub position: MMRPosition,
    pub mmr_root: [u8; 32],
    pub proof: MMRProof,
    /// Ed25519 public key of the issuing controller, if signed.
    pub controller_pubkey: Option<[u8; 32]>,
    /// Ed25519 signature over `(leaf_hash || mmr_root)`.
    pub signature: Option<Vec<u8>>,
}

impl DispositionCertificate {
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
        let Ok(payload) = serde_json::to_vec(&self.event) else {
            return false;
        };
        if hash_leaf(&payload) != self.leaf_hash {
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

    pub fn record(&mut self, event: DispositionEvent) -> MMRPosition {
        let payload = serde_json::to_vec(&event).expect("DispositionEvent serializes");
        let leaf_hash = hash_leaf(&payload);
        let pos = self.mmr.append(leaf_hash);
        self.events.push((event, leaf_hash));
        pos
    }

    pub fn issue_certificate(&self, leaf_index: u64) -> Option<DispositionCertificate> {
        let (event, leaf_hash) = self.events.get(leaf_index as usize)?.clone();
        let proof = self.mmr.prove(leaf_index)?;
        Some(DispositionCertificate {
            event,
            leaf_hash,
            position: MMRPosition {
                leaf_index,
                mmr_size: proof.mmr_size,
            },
            mmr_root: self.mmr.root(),
            proof,
            controller_pubkey: None,
            signature: None,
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
