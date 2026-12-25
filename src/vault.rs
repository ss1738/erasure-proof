//! GDPR Retention Vault (Model A: crypto-shred).
//!
//! Ported from `contracts/evaporscript/gdpr_vault.es` and `gdpr_vault_pilot.rs`.
//! Holds NO personal data — only a 32-byte ciphertext commitment, subject ref,
//! GDPR Art. 6 lawful-basis code, and retention deadline lifecycle.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::attestation::ObligationBasis;

/// GDPR Article 6 lawful basis for processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u64)]
pub enum LawfulBasis {
    Consent = 1,
    Contract = 2,
    LegalObligation = 3,
    VitalInterests = 4,
    PublicTask = 5,
    LegitimateInterest = 6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultStatus {
    Unsealed = 0,
    ErasureForced = 1,
    Sealed = 2,
    Evaporated = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShredReason {
    ConsentWithdrawn,
    NaturalDeadline,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredTrigger {
    pub vault_id: String,
    pub ct_commitment: [u8; 32],
    pub subject_ref: [u8; 32],
    #[serde(default)]
    pub obligation_basis: ObligationBasis,
    pub reason: ShredReason,
    pub triggered_at: u64,
}

/// Parameters for sealing a retention vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealVaultParams {
    pub ct_commitment: [u8; 32],
    pub subject_ref: [u8; 32],
    pub lawful_basis: LawfulBasis,
    pub obligation_basis: ObligationBasis,
    pub now: u64,
    pub expires_at: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("only the controller can perform this action")]
    UnauthorizedController,
    #[error("only the data subject or controller can withdraw consent")]
    UnauthorizedErasureRequester,
    #[error("vault is already sealed")]
    AlreadySealed,
    #[error("vault is not yet sealed")]
    NotSealed,
    #[error("erasure already requested; retention cannot be extended")]
    ErasureAlreadyForced,
    #[error("vault has already expired")]
    AlreadyEvaporated,
    #[error("deadline must be in the future")]
    InvalidDeadline,
}

/// Zero-PII retention clock and crypto-shred trigger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionVault {
    pub id: String,
    pub controller: [u8; 32],
    pub ct_commitment: Option<[u8; 32]>,
    pub subject_ref: Option<[u8; 32]>,
    pub lawful_basis: Option<LawfulBasis>,
    #[serde(default)]
    pub obligation_basis: ObligationBasis,
    pub sealed_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub expiry_forced: bool,
    pub evaporated: bool,
}

impl RetentionVault {
    pub fn new(id: impl Into<String>, controller: [u8; 32]) -> Self {
        Self {
            id: id.into(),
            controller,
            ct_commitment: None,
            subject_ref: None,
            lawful_basis: None,
            obligation_basis: ObligationBasis::default(),
            sealed_at: None,
            expires_at: None,
            expiry_forced: false,
            evaporated: false,
        }
    }

    pub fn status(&self) -> VaultStatus {
        if self.evaporated {
            return VaultStatus::Evaporated;
        }
        if self.sealed_at.is_none() {
            return VaultStatus::Unsealed;
        }
        if self.expiry_forced {
            return VaultStatus::ErasureForced;
        }
        VaultStatus::Sealed
    }

    /// One-shot controller-only seal binding ciphertext commitment and retention deadline.
    pub fn seal(&mut self, caller: [u8; 32], params: SealVaultParams) -> Result<(), VaultError> {
        if caller != self.controller {
            return Err(VaultError::UnauthorizedController);
        }
        if self.sealed_at.is_some() {
            return Err(VaultError::AlreadySealed);
        }
        if params.expires_at <= params.now {
            return Err(VaultError::InvalidDeadline);
        }
        self.ct_commitment = Some(params.ct_commitment);
        self.subject_ref = Some(params.subject_ref);
        self.lawful_basis = Some(params.lawful_basis);
        self.obligation_basis = params.obligation_basis;
        self.sealed_at = Some(params.now);
        self.expires_at = Some(params.expires_at);
        Ok(())
    }

    /// Art. 17 / Art. 7(3) early erasure — dual-keyed (subject OR controller).
    pub fn withdraw_consent(&mut self, caller: [u8; 32], now: u64) -> Result<ShredTrigger, VaultError> {
        if self.sealed_at.is_none() {
            return Err(VaultError::NotSealed);
        }
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        let subject = self.subject_ref.ok_or(VaultError::NotSealed)?;
        if caller != subject && caller != self.controller {
            return Err(VaultError::UnauthorizedErasureRequester);
        }

        self.expiry_forced = true;
        Ok(ShredTrigger {
            vault_id: self.id.clone(),
            ct_commitment: self.ct_commitment.ok_or(VaultError::NotSealed)?,
            subject_ref: subject,
            obligation_basis: self.obligation_basis,
            reason: ShredReason::ConsentWithdrawn,
            triggered_at: now,
        })
    }

    /// Controller-only retention extension; blocked once consent is withdrawn.
    pub fn extend_retention(&mut self, caller: [u8; 32], new_expires_at: u64) -> Result<(), VaultError> {
        if self.sealed_at.is_none() {
            return Err(VaultError::NotSealed);
        }
        if caller != self.controller {
            return Err(VaultError::UnauthorizedController);
        }
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        let current = self.expires_at.unwrap_or(0);
        if new_expires_at <= current {
            return Err(VaultError::InvalidDeadline);
        }
        self.expires_at = Some(new_expires_at);
        Ok(())
    }

    /// Check whether natural retention has elapsed and emit a shred trigger.
    pub fn evaluate_deadline(&mut self, now: u64) -> Option<ShredTrigger> {
        if self.evaporated {
            return None;
        }
        let expires_at = self.expires_at?;
        if now < expires_at {
            return None;
        }
        self.evaporated = true;
        let reason = if self.expiry_forced {
            ShredReason::ConsentWithdrawn
        } else {
            ShredReason::NaturalDeadline
        };
        Some(ShredTrigger {
            vault_id: self.id.clone(),
            ct_commitment: self.ct_commitment?,
            subject_ref: self.subject_ref?,
            obligation_basis: self.obligation_basis,
            reason,
            triggered_at: now,
        })
    }
}
