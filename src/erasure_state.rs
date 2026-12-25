//! What the ledger says about each vault's erasure: requests, due dates and legal holds.
//!
//! This is derived from the ledger, never from the data file, so restoring an old
//! backup cannot make a hold or an open request disappear.

use std::collections::{BTreeMap, BTreeSet};

use crate::attestation::{NegativeProof, ObligationBasis};
use crate::ledger::{DispositionEvent, DispositionLedger};
use crate::vault::ShredTrigger;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    pub subject_ref: [u8; 32],
    pub ct_commitment: [u8; 32],
    pub obligation_basis: ObligationBasis,
    pub dsar_ticket_id: Option<String>,
    pub due_at: u64,
    pub miss_recorded: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErasureState {
    pub active_holds: BTreeSet<String>,
    /// An approved erasure waiting for the last hold to be released.
    pub deferred: Option<ShredTrigger>,
    pub open_request: Option<OpenRequest>,
    pub shredded: bool,
}

impl ErasureState {
    /// Proof that a request passed its due date, unless already recorded.
    /// An erasure deferred by a legal hold is not a miss.
    pub fn unrecorded_miss(&self, vault_id: &str, now: u64) -> Option<NegativeProof> {
        let request = self.open_request.as_ref()?;
        if request.miss_recorded || self.deferred.is_some() || now < request.due_at {
            return None;
        }
        Some(NegativeProof {
            attestation_id: format!("request-{vault_id}"),
            data_commitment: request.ct_commitment,
            subject_ref: request.subject_ref,
            obligation_basis: request.obligation_basis,
            deadline_epoch: request.due_at,
            detected_at: now,
            vault_id: Some(vault_id.to_string()),
            dsar_ticket_id: request.dsar_ticket_id.clone(),
        })
    }

    fn apply(&mut self, event: &DispositionEvent) {
        match event {
            DispositionEvent::ErasureRequested {
                subject_ref,
                ct_commitment,
                obligation_basis,
                dsar_ticket_id,
                due_at,
                ..
            } => {
                self.open_request = Some(OpenRequest {
                    subject_ref: *subject_ref,
                    ct_commitment: *ct_commitment,
                    obligation_basis: *obligation_basis,
                    dsar_ticket_id: dsar_ticket_id.clone(),
                    due_at: *due_at,
                    miss_recorded: false,
                });
            }
            DispositionEvent::ErasureRequestCancelled { .. } => self.open_request = None,
            DispositionEvent::ObligationMissed(_) => {
                if let Some(request) = &mut self.open_request {
                    request.miss_recorded = true;
                }
            }
            DispositionEvent::HoldPlaced { hold_id, .. } => {
                self.active_holds.insert(hold_id.clone());
            }
            DispositionEvent::HoldReleased { hold_id, .. } => {
                self.active_holds.remove(hold_id);
            }
            DispositionEvent::ErasureDeferred { trigger, .. } => {
                self.deferred = Some(trigger.clone());
            }
            DispositionEvent::ShredTriggered { .. } => {
                self.shredded = true;
                self.deferred = None;
                self.open_request = None;
            }
            DispositionEvent::VaultSealed { .. }
            | DispositionEvent::HoldAccessed { .. }
            | DispositionEvent::ErasureAttested { .. } => {}
        }
    }
}

impl DispositionLedger {
    pub fn erasure_state(&self, vault_id: &str) -> ErasureState {
        let mut state = ErasureState::default();
        for (event, _) in self.events() {
            if event.vault_id() == Some(vault_id) {
                state.apply(event);
            }
        }
        state
    }

    pub fn erasure_states(&self) -> BTreeMap<String, ErasureState> {
        let mut states: BTreeMap<String, ErasureState> = BTreeMap::new();
        for (event, _) in self.events() {
            if let Some(vault_id) = event.vault_id() {
                states.entry(vault_id.to_string()).or_default().apply(event);
            }
        }
        states
    }
}
