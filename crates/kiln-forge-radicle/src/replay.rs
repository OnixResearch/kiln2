//! Consume-once Radicle patch/COB replay guard and bounded live frame stream ingestion.

use std::collections::VecDeque;

use kiln_domain::ReplayNamespace;
use replay_ledger_core::ReplayReceipt;

use crate::error::RadicleForgeError;
use crate::ingress::{
    RadicleEventPayload, RadicleIngressEvent, check_raw_payload, translate_radicle_event,
    translate_radicle_json,
};

kiln_domain::define_scoped_replay_guard!(
    pub struct RadicleEventReplayGuard(RadicleReplayDomain, ReplayNamespace::RadicleCobEvent);
);
impl RadicleEventReplayGuard {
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
    pub fn admit_event(
        &mut self,
        ev: &RadicleIngressEvent,
    ) -> Result<ReplayReceipt, RadicleForgeError> {
        let hex = ev.event_receipt.to_hex();
        self.admit_event_receipt(
            &ev.rid,
            &ev.author_did,
            ev.kind.as_str(),
            &hex,
            ev.event_receipt.as_bytes(),
        )
    }
}
fn commit_event(
    guard: &mut RadicleEventReplayGuard,
    ev: RadicleIngressEvent,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    guard.admit_event(&ev)?;
    Ok(ev)
}
pub fn translate_radicle_event_once(
    guard: &mut RadicleEventReplayGuard,
    payload: &RadicleEventPayload,
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    commit_event(guard, translate_radicle_event(payload)?)
}
pub fn translate_radicle_json_once(
    guard: &mut RadicleEventReplayGuard,
    payload: &[u8],
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    commit_event(guard, translate_radicle_json(payload)?)
}
pub fn ingest_radicle_frame_once(
    guard: &mut RadicleEventReplayGuard,
    frame: &[u8],
) -> Result<RadicleIngressEvent, RadicleForgeError> {
    check_raw_payload(frame)?;
    let trimmed = frame.trim_ascii();
    if trimmed.is_empty() {
        return Err(RadicleForgeError::InvalidField {
            field: "frame",
            reason: "Radicle event frame must not be empty",
        });
    }
    translate_radicle_json_once(guard, trimmed)
}
pub trait RadicleStreamTransport {
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, RadicleForgeError>;
}
#[derive(Clone, Debug, Default)]
pub struct BoundedLoopbackRadicleStream(VecDeque<Vec<u8>>);
impl BoundedLoopbackRadicleStream {
    pub fn from_frames<I: IntoIterator<Item = Vec<u8>>>(frames: I) -> Self {
        Self(frames.into_iter().collect())
    }
}
impl RadicleStreamTransport for BoundedLoopbackRadicleStream {
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, RadicleForgeError> {
        Ok(self.0.pop_front())
    }
}
pub fn ingest_radicle_stream_once<T: RadicleStreamTransport>(
    guard: &mut RadicleEventReplayGuard,
    stream: &mut T,
    max_frames: usize,
) -> Result<Vec<RadicleIngressEvent>, RadicleForgeError> {
    let mut events = Vec::new();
    for _ in 0..max_frames {
        let Some(frame) = stream.next_frame()? else {
            break;
        };
        events.push(ingest_radicle_frame_once(guard, &frame)?);
    }
    Ok(events)
}
