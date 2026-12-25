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
pub struct PendingShredRequest {
    pub requested_by: [u8; 32],
    pub dsar_ticket_id: Option<String>,
    pub requested_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredTrigger {
    pub vault_id: String,
    pub ct_commitment: [u8; 32],
    pub subject_ref: [u8; 32],
    #[serde(default)]
    pub obligation_basis: ObligationBasis,
    #[serde(default)]
    pub dsar_ticket_id: Option<String>,
    #[serde(default)]
    pub requested_by: Option<[u8; 32]>,
    #[serde(default)]
    pub approved_by: Option<[u8; 32]>,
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
    pub require_dual_control: bool,
    pub require_dsar_ticket: bool,
    pub now: u64,
    pub expires_at: u64,
}

/// Validate and normalize a DSAR / privacy ticket identifier.
pub fn validate_dsar_ticket_id(
    ticket: Option<String>,
    required: bool,
) -> Result<Option<String>, VaultError> {
    match ticket {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(|c| c.is_control())
            {
                return Err(VaultError::InvalidDsarTicket);
            }
            Ok(Some(trimmed.to_string()))
        }
        None if required => Err(VaultError::DsarTicketRequired),
        None => Ok(None),
    }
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
    #[error("vault requires dual-control approval before shredding")]
    DualControlRequired,
    #[error("a shred request is already pending")]
    ShredRequestAlreadyPending,
    #[error("no pending shred request to approve")]
    NoPendingShredRequest,
    #[error("approver must be different from requester")]
    DualControlSameApprover,
    #[error("a valid dsar_ticket_id is required for this erasure operation")]
    DsarTicketRequired,
    #[error("dsar_ticket_id must be 1..=128 printable characters")]
    InvalidDsarTicket,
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
    #[serde(default)]
    pub require_dual_control: bool,
    #[serde(default)]
    pub require_dsar_ticket: bool,
    /// Optional parent vault IDs for LinEra-style cascading lineage erasure (RAG/agent memory).
    #[serde(default)]
    pub parent_ids: Vec<String>,
    #[serde(default)]
    pub pending_shred: Option<PendingShredRequest>,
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
            require_dual_control: false,
            require_dsar_ticket: false,
            parent_ids: Vec::new(),
            pending_shred: None,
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
        self.require_dual_control = params.require_dual_control;
        self.require_dsar_ticket = params.require_dsar_ticket;
        self.sealed_at = Some(params.now);
        self.expires_at = Some(params.expires_at);
        Ok(())
    }

    /// Art. 17 / Art. 7(3) early erasure (single-step when dual-control is off).
    pub fn withdraw_consent(
        &mut self,
        caller: [u8; 32],
        dsar_ticket_id: Option<String>,
        now: u64,
    ) -> Result<ShredTrigger, VaultError> {
        if self.sealed_at.is_none() {
            return Err(VaultError::NotSealed);
        }
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        if self.require_dual_control {
            return Err(VaultError::DualControlRequired);
        }
        let subject = self.subject_ref.ok_or(VaultError::NotSealed)?;
        if caller != subject && caller != self.controller {
            return Err(VaultError::UnauthorizedErasureRequester);
        }
        let ticket = validate_dsar_ticket_id(dsar_ticket_id, self.require_dsar_ticket)?;

        self.expiry_forced = true;
        Ok(ShredTrigger {
            vault_id: self.id.clone(),
            ct_commitment: self.ct_commitment.ok_or(VaultError::NotSealed)?,
            subject_ref: subject,
            obligation_basis: self.obligation_basis,
            dsar_ticket_id: ticket,
            requested_by: Some(caller),
            approved_by: None,
            reason: ShredReason::ConsentWithdrawn,
            triggered_at: now,
        })
    }

    /// Step 1 of 2-of-N dual-control: submit a shred request bound to a DSAR ticket ID.
    pub fn request_shred(
        &mut self,
        requester: [u8; 32],
        dsar_ticket_id: Option<String>,
        now: u64,
    ) -> Result<(), VaultError> {
        if self.sealed_at.is_none() {
            return Err(VaultError::NotSealed);
        }
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        if self.pending_shred.is_some() {
            return Err(VaultError::ShredRequestAlreadyPending);
        }
        let ticket = validate_dsar_ticket_id(dsar_ticket_id, self.require_dsar_ticket)?;
        self.pending_shred = Some(PendingShredRequest {
            requested_by: requester,
            dsar_ticket_id: ticket,
            requested_at: now,
        });
        Ok(())
    }

    /// Step 2 of 2-of-N dual-control: a distinct approver authorizes key destruction.
    pub fn approve_shred(&mut self, approver: [u8; 32], now: u64) -> Result<ShredTrigger, VaultError> {
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        let req = self.pending_shred.take().ok_or(VaultError::NoPendingShredRequest)?;
        if approver == req.requested_by {
            self.pending_shred = Some(req);
            return Err(VaultError::DualControlSameApprover);
        }
        let subject = self.subject_ref.ok_or(VaultError::NotSealed)?;
        self.expiry_forced = true;
        Ok(ShredTrigger {
            vault_id: self.id.clone(),
            ct_commitment: self.ct_commitment.ok_or(VaultError::NotSealed)?,
            subject_ref: subject,
            obligation_basis: self.obligation_basis,
            dsar_ticket_id: req.dsar_ticket_id,
            requested_by: Some(req.requested_by),
            approved_by: Some(approver),
            reason: ShredReason::ConsentWithdrawn,
            triggered_at: now,
        })
    }

    /// Cancel a pending dual-control shred request (does not affect sealed/shredded state).
    pub fn cancel_shred(&mut self) -> Result<PendingShredRequest, VaultError> {
        if self.evaporated {
            return Err(VaultError::AlreadyEvaporated);
        }
        if self.expiry_forced {
            return Err(VaultError::ErasureAlreadyForced);
        }
        self.pending_shred
            .take()
            .ok_or(VaultError::NoPendingShredRequest)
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
        let pending = self.pending_shred.take();
        let (dsar_ticket_id, requested_by) = match pending {
            Some(req) => (req.dsar_ticket_id, Some(req.requested_by)),
            None => (None, None),
        };
        Some(ShredTrigger {
            vault_id: self.id.clone(),
            ct_commitment: self.ct_commitment?,
            subject_ref: self.subject_ref?,
            obligation_basis: self.obligation_basis,
            dsar_ticket_id,
            requested_by,
            approved_by: None,
            reason,
            triggered_at: now,
        })
    }
}
