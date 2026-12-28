//! Consume-once Radicle patch and COB event replay guard backed by `replay-ledger-core`.

use kiln_domain::ReplayNamespace;
use replay_ledger_core::ReplayReceipt;

use crate::error::RadicleForgeError;
use crate::ingress::{
    RadicleEventPayload, RadicleIngressEvent, translate_radicle_event, translate_radicle_json,
};

kiln_domain::define_scoped_replay_guard!(
    /// Pure consume-once Radicle event-receipt replay guard backed by `replay-ledger-core`.
    pub struct RadicleEventReplayGuard(RadicleReplayDomain, ReplayNamespace::RadicleCobEvent);
);

impl RadicleEventReplayGuard {
    /// Enforce consume-once admission for one event identifier/receipt and payload bytes.
    pub fn admit_event_receipt(
        &mut self,
        rid: &str,
        author_did: &str,
        event_kind: &str,
        event_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, RadicleForgeError> {
        self.0
            .record(rid, author_did, event_kind, event_id, payload, 1)
            .map_err(|reason| RadicleForgeError::ReplayRejected {
                event_receipt: event_id.to_string(),
                reason,
            })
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
