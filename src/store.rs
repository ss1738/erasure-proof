//! Atomic JSON-backed state store for vaults, attestations, sealed payloads,
//! DEK keystore, and the controller's Ed25519 signing key.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::attestation::{
    AttestationError, ErasureAttestation, NegativeProof, ObligationBasis, SanitizationMethod,
};
use crate::crypto_shred::{
    decrypt_with_dek, encrypt_with_new_dek, CryptoShredError, DataEncryptionKey, SealedPayload,
};
use crate::ledger::{DispositionCertificate, DispositionEvent, DispositionLedger};
use crate::vault::{LawfulBasis, RetentionVault, SealVaultParams, VaultError};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault not found: {0}")]
    VaultNotFound(String),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("attestation error: {0}")]
    Attestation(#[from] AttestationError),
    #[error("crypto-shred error: {0}")]
    Crypto(#[from] CryptoShredError),
}

#[derive(Serialize, Deserialize)]
pub struct ErasureStore {
    pub controller_signing_key: [u8; 32],
    pub ledger: DispositionLedger,
    pub vaults: BTreeMap<String, RetentionVault>,
    pub attestations: BTreeMap<String, ErasureAttestation>,
    pub payloads: BTreeMap<String, SealedPayload>,
    /// Keystore: DEKs are removed and zeroized when crypto-shredded.
    pub deks: BTreeMap<String, DataEncryptionKey>,
}

impl ErasureStore {
    pub fn new_random() -> Self {
        let mut sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk);
        Self {
            controller_signing_key: sk,
            ledger: DispositionLedger::new(),
            vaults: BTreeMap::new(),
            attestations: BTreeMap::new(),
            payloads: BTreeMap::new(),
            deks: BTreeMap::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let bytes = fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        fs::write(&tmp, bytes)?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.controller_signing_key)
    }

    pub fn controller_id(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    /// Encrypt plaintext with a fresh DEK, store ciphertext + DEK, seal vault, and log to MMR.
    pub fn seal_record(
        &mut self,
        vault_id: impl Into<String>,
        subject_ref: [u8; 32],
        lawful_basis: LawfulBasis,
        obligation_basis: ObligationBasis,
        plaintext: &[u8],
        window: (u64, u64),
    ) -> Result<DispositionCertificate, StoreError> {
        let (now, expires_at) = window;
        let vault_id = vault_id.into();
        let controller = self.controller_id();
        let (payload, dek) = encrypt_with_new_dek(plaintext)?;
        let ct_commitment = payload.ct_commitment;

        let mut vault = RetentionVault::new(&vault_id, controller);
        vault.seal(
            controller,
            SealVaultParams {
                ct_commitment,
                subject_ref,
                lawful_basis,
                obligation_basis,
                now,
                expires_at,
            },
        )?;

        let pos = self.ledger.record(DispositionEvent::VaultSealed {
            vault_id: vault_id.clone(),
            ct_commitment,
            subject_ref,
            lawful_basis,
            sealed_at: now,
            expires_at,
        });

        self.vaults.insert(vault_id.clone(), vault);
        self.payloads.insert(vault_id.clone(), payload);
        self.deks.insert(vault_id, dek);

        let sk = self.signing_key();
        Ok(self
            .ledger
            .issue_signed_certificate(pos.leaf_index, &sk)
            .expect("just recorded"))
    }

    /// Decrypt a sealed record if its DEK has not been shredded.
    pub fn decrypt_record(&self, vault_id: &str) -> Result<Vec<u8>, StoreError> {
        let payload = self
            .payloads
            .get(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let dek = self
            .deks
            .get(vault_id)
            .ok_or(CryptoShredError::KeyShredded)?;
        Ok(decrypt_with_dek(payload, dek)?)
    }

    /// Withdraw consent (subject or controller), zeroize & delete DEK, and emit signed NIST 800-88 cert.
    pub fn withdraw_and_shred(
        &mut self,
        vault_id: &str,
        caller: [u8; 32],
        now: u64,
    ) -> Result<DispositionCertificate, StoreError> {
        let vault = self
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| StoreError::VaultNotFound(vault_id.to_string()))?;
        let trigger = vault.withdraw_consent(caller, now)?;

        if let Some(dek) = self.deks.remove(vault_id) {
            dek.shred();
        }

        self.ledger.record(DispositionEvent::ShredTriggered {
            vault_id: trigger.vault_id.clone(),
            ct_commitment: trigger.ct_commitment,
            subject_ref: trigger.subject_ref,
            reason: trigger.reason,
            triggered_at: now,
        });

        let pos = self.ledger.record(DispositionEvent::ErasureAttested {
            attestation_id: format!("shred-{vault_id}"),
            data_commitment: trigger.ct_commitment,
            subject_ref: trigger.subject_ref,
            obligation_basis: trigger.obligation_basis,
            method: SanitizationMethod::CryptoShred,
            verification_code: 1,
            attested_at: now,
        });

        let sk = self.signing_key();
        Ok(self
            .ledger
            .issue_signed_certificate(pos.leaf_index, &sk)
            .expect("just recorded"))
    }

    /// Sweep all vaults and open attestations against `now`:
    /// - Shreds expired vaults and records `ShredTriggered` + `ErasureAttested`
    /// - Emits `NegativeProof` (`ObligationMissed`) for lapsed un-attested obligations
    pub fn check_deadlines(&mut self, now: u64) -> Vec<DispositionCertificate> {
        let mut issued = Vec::new();
        let sk = self.signing_key();

        let vault_ids: Vec<String> = self.vaults.keys().cloned().collect();
        for vid in vault_ids {
            if let Some(trigger) = self.vaults.get_mut(&vid).and_then(|v| v.evaluate_deadline(now)) {
                if let Some(dek) = self.deks.remove(&vid) {
                    dek.shred();
                }
                self.ledger.record(DispositionEvent::ShredTriggered {
                    vault_id: trigger.vault_id,
                    ct_commitment: trigger.ct_commitment,
                    subject_ref: trigger.subject_ref,
                    reason: trigger.reason,
                    triggered_at: now,
                });
                let pos = self.ledger.record(DispositionEvent::ErasureAttested {
                    attestation_id: format!("deadline-{vid}"),
                    data_commitment: trigger.ct_commitment,
                    subject_ref: trigger.subject_ref,
                    obligation_basis: trigger.obligation_basis,
                    method: SanitizationMethod::CryptoShred,
                    verification_code: 1,
                    attested_at: now,
                });
                if let Some(cert) = self.ledger.issue_signed_certificate(pos.leaf_index, &sk) {
                    issued.push(cert);
                }
            }
        }

        let att_ids: Vec<String> = self.attestations.keys().cloned().collect();
        for aid in att_ids {
            if let Some(neg) = self.attestations.get_mut(&aid).and_then(|a| a.check_deadline(now)) {
                let pos = self
                    .ledger
                    .record(DispositionEvent::ObligationMissed(NegativeProof { ..neg }));
                if let Some(cert) = self.ledger.issue_signed_certificate(pos.leaf_index, &sk) {
                    issued.push(cert);
                }
            }
        }

        issued
    }
}
