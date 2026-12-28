//! Consume-once Radicle patch and COB event replay guard backed by `replay-ledger-core`.

use kiln_domain::{ConsumeOnceReplayLedger, ReplayGuardError};
use replay_ledger_core::{QuarantineReason, ReplayReceipt, ReplayStateClass};

use crate::error::RadicleForgeError;
use crate::ingress::{
    RadicleEventPayload, RadicleIngressEvent, translate_radicle_event, translate_radicle_json,
};

/// Pure consume-once Radicle event-receipt replay guard backed by `replay-ledger-core`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RadicleEventReplayGuard {
    ledger: ConsumeOnceReplayLedger,
    last_receipt: Option<ReplayReceipt>,
}

impl RadicleEventReplayGuard {
    /// Create a fresh, open Radicle event replay guard.
    pub const fn new() -> Self {
        Self {
            ledger: ConsumeOnceReplayLedger::new(),
            last_receipt: None,
        }
    }

    /// Return the number of unique Radicle events admitted so far.
    pub fn consumed_count(&self) -> usize {
        self.ledger.len()
    }

    /// Return `true` when no Radicle events have been admitted.
    pub fn is_empty(&self) -> bool {
        self.ledger.is_empty()
    }

    /// Return the most recent `replay-ledger-core` [`ReplayReceipt`] recorded by this guard.
    pub const fn last_receipt(&self) -> Option<ReplayReceipt> {
        self.last_receipt
    }

    /// Quarantine the underlying replay ledger so all subsequent events fail closed.
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.ledger.quarantine(reason);
    }

    /// Enforce consume-once admission for one event identifier/receipt and payload bytes.
    pub fn admit_event_receipt(
        &mut self,
        rid: &str,
        author_did: &str,
        event_kind: &str,
        event_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, RadicleForgeError> {
        let receipt = self
            .ledger
            .consume_radicle_event(rid, author_did, event_kind, event_id, payload)
            .map_err(|reason| RadicleForgeError::ReplayRejected {
                event_receipt: event_id.to_string(),
                reason,
            })?;
        if receipt.state != ReplayStateClass::Committed {
            return Err(RadicleForgeError::ReplayRejected {
                event_receipt: event_id.to_string(),
                reason: ReplayGuardError::UncertainState,
            });
        }
        self.last_receipt = Some(receipt);
        Ok(receipt)
    }

    /// Enforce consume-once admission for a translated [`RadicleIngressEvent`].
    pub fn admit_event(
        &mut self,
        event: &RadicleIngressEvent,
    ) -> Result<ReplayReceipt, RadicleForgeError> {
        let receipt_hex = event.event_receipt.to_hex();
        self.admit_event_receipt(
            &event.rid,
            &event.author_did,
            event.kind.as_str(),
            &receipt_hex,
            event.event_receipt.as_bytes(),
        )
    }
}

/// Purely translate a structured Radicle patch or COB event and enforce consume-once
/// event-receipt admission via `replay-ledger-core`.
///
/// Duplicate COB/patch events fail closed with [`RadicleForgeError::ReplayRejected`].
pub fn translate_radicle_event_once(
    guard: &mut RadicleEventReplayGuard,
    payload: &RadicleEventPayload,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    let event = translate_radicle_event(payload)?;
    guard.admit_event(&event)?;
    Ok(event)
}

/// Parse, validate, secret-screen, and translate raw Radicle event JSON bytes with consume-once
/// event-receipt replay enforcement via `replay-ledger-core`.
pub fn translate_radicle_json_once(
    guard: &mut RadicleEventReplayGuard,
    payload: &[u8],
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    let event = translate_radicle_json(payload)?;
    guard.admit_event(&event)?;
    Ok(event)
}
