//! NIST SP 800-88 Certificate of Media Disposition & Negative-Proof SLA.
//!
//! Ported from `contracts/evaporscript/erasure_attestation.es` and
//! `erasure_attestation_pilot.rs`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u64)]
pub enum ObligationBasis {
    GdprArt17 = 1,
    CcpaAb1008 = 2,
    NistProgram = 3,
    DpdpAct = 4,
    LgpdArt16 = 5,
    Hipaa = 6,
    PipedaCanada = 7,
    PdpaSingapore = 8,
    AppiJapan = 9,
    #[default]
    Iso27001 = 10,
}

impl ObligationBasis {
    /// Default number of days to complete an erasure request. A starting point
    /// only: extensions and local rules vary, so callers can pass their own date.
    pub fn response_days(self) -> u64 {
        match self {
            Self::CcpaAb1008 => 45,
            _ => 30,
        }
    }

    /// Human-readable framework & jurisdiction label for disposition certificates.
    pub fn label(self) -> &'static str {
        match self {
            Self::GdprArt17 => "EU / UK — GDPR Article 17",
            Self::CcpaAb1008 => "US (California) — CCPA/CPRA & AB 1008",
            Self::NistProgram => "US / Global — NIST SP 800-88 Rev. 2",
            Self::DpdpAct => "India — DPDP Act 2023 §12",
            Self::LgpdArt16 => "Brazil — LGPD Art. 16 / Art. 18",
            Self::Hipaa => "US — HIPAA 45 CFR §164.530 / §164.310(d)(2)",
            Self::PipedaCanada => "Canada — PIPEDA Principle 4.5",
            Self::PdpaSingapore => "Singapore — PDPA §25",
            Self::AppiJapan => "Japan — APPI Art. 22 / Art. 35",
            Self::Iso27001 => "Global — ISO/IEC 27001 A.8.10 / ISO 27701",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u64)]
pub enum SanitizationMethod {
    CryptoShred = 1,
    Clear = 2,
    Purge = 3,
    Destroy = 4,
    MlUnlearn = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationStatus {
    NotOpened = 0,
    Open = 1,
    Attested = 2,
    LapsedUnattested = 3,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostShredVerification {
    pub verified_at: u64,
    pub ciphertext_intact: bool,
    pub keystore_entry_absent: bool,
    pub decrypt_returned_key_shredded: bool,
    pub random_dek_rejected: bool,
    pub probe_error: String,
}

impl PostShredVerification {
    pub fn passed(&self) -> bool {
        self.ciphertext_intact
            && self.keystore_entry_absent
            && self.decrypt_returned_key_shredded
            && self.random_dek_rejected
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeProof {
    pub attestation_id: String,
    pub data_commitment: [u8; 32],
    pub subject_ref: [u8; 32],
    pub obligation_basis: ObligationBasis,
    pub deadline_epoch: u64,
    pub detected_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsar_ticket_id: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttestationError {
    #[error("only the controller can perform this action")]
    UnauthorizedController,
    #[error("attestation is already opened")]
    AlreadyOpened,
    #[error("attestation is not yet opened")]
    NotOpened,
    #[error("erasure is already attested")]
    AlreadyAttested,
    #[error("obligation window already lapsed un-attested")]
    WindowLapsed,
    #[error("verification code must be positive")]
    InvalidVerificationCode,
    #[error("deadline must be in the future")]
    InvalidDeadline,
}

/// Parameters for opening an erasure obligation window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealAttestationParams {
    pub data_commitment: [u8; 32],
    pub subject_ref: [u8; 32],
    pub obligation_basis: ObligationBasis,
    pub method: SanitizationMethod,
    pub now: u64,
    pub deadline: u64,
}

/// Zero-PII verifiable erasure obligation & disposition certificate state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureAttestation {
    pub id: String,
    pub controller: [u8; 32],
    pub data_commitment: Option<[u8; 32]>,
    pub subject_ref: Option<[u8; 32]>,
    pub obligation_basis: Option<ObligationBasis>,
    pub method: Option<SanitizationMethod>,
    pub sealed_at: Option<u64>,
    pub deadline: Option<u64>,
    pub attested_at: Option<u64>,
    pub verification_code: Option<u64>,
    pub lapsed_unattested: bool,
}

impl ErasureAttestation {
    pub fn new(id: impl Into<String>, controller: [u8; 32]) -> Self {
        Self {
            id: id.into(),
            controller,
            data_commitment: None,
            subject_ref: None,
            obligation_basis: None,
            method: None,
            sealed_at: None,
            deadline: None,
            attested_at: None,
            verification_code: None,
            lapsed_unattested: false,
        }
    }

    pub fn status(&self) -> AttestationStatus {
        if self.lapsed_unattested {
            return AttestationStatus::LapsedUnattested;
        }
        if self.sealed_at.is_none() {
            return AttestationStatus::NotOpened;
        }
        if self.attested_at.is_some() {
            return AttestationStatus::Attested;
        }
        AttestationStatus::Open
    }

    /// Open an erasure obligation window once (controller-only).
    pub fn seal(&mut self, caller: [u8; 32], params: SealAttestationParams) -> Result<(), AttestationError> {
        if caller != self.controller {
            return Err(AttestationError::UnauthorizedController);
        }
        if self.sealed_at.is_some() {
            return Err(AttestationError::AlreadyOpened);
        }
        if params.deadline <= params.now {
            return Err(AttestationError::InvalidDeadline);
        }
        self.data_commitment = Some(params.data_commitment);
        self.subject_ref = Some(params.subject_ref);
        self.obligation_basis = Some(params.obligation_basis);
        self.method = Some(params.method);
        self.sealed_at = Some(params.now);
        self.deadline = Some(params.deadline);
        Ok(())
    }

    /// Record verified completion of off-chain sanitization (controller-only, once).
    pub fn attest_erasure(
        &mut self,
        caller: [u8; 32],
        verification_code: u64,
        now: u64,
    ) -> Result<(), AttestationError> {
        if self.sealed_at.is_none() {
            return Err(AttestationError::NotOpened);
        }
        if self.attested_at.is_some() {
            return Err(AttestationError::AlreadyAttested);
        }
        if self.lapsed_unattested {
            return Err(AttestationError::WindowLapsed);
        }
        if caller != self.controller {
            return Err(AttestationError::UnauthorizedController);
        }
        if verification_code == 0 {
            return Err(AttestationError::InvalidVerificationCode);
        }
        self.attested_at = Some(now);
        self.verification_code = Some(verification_code);
        Ok(())
    }

    /// Evaluate SLA deadline: returns `Some(NegativeProof)` ONLY if un-attested past deadline.
    pub fn check_deadline(&mut self, now: u64) -> Option<NegativeProof> {
        if self.attested_at.is_some() || self.lapsed_unattested {
            return None;
        }
        let deadline = self.deadline?;
        if now < deadline {
            return None;
        }
        self.lapsed_unattested = true;
        Some(NegativeProof {
            attestation_id: self.id.clone(),
            data_commitment: self.data_commitment?,
            subject_ref: self.subject_ref?,
            obligation_basis: self.obligation_basis?,
            deadline_epoch: deadline,
            detected_at: now,
            vault_id: None,
            dsar_ticket_id: None,
        })
    }
}
