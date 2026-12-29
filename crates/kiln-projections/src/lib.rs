#![forbid(unsafe_code)]
//! Stateless pure-core projections over Aspen dataspace snapshots and Lattice workflow streams.
pub mod cockpit;
pub mod mandate;
pub mod views;
pub use cockpit::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    CockpitProjectionStream, CockpitSnapshotEnvelope, CockpitStreamCursor, CockpitStreamDelta,
    CockpitStreamError, CockpitStreamFrame, MAX_WATCH_RING_EVENTS, ReceiptVerdict,
    RisingTideReceiptSummary, StreamResumeMode, VerificationClass, project_cockpit_envelope,
    project_cockpit_stream_frame, verify_cockpit_stream_frame,
};
pub use mandate::{
    EvidenceProvenanceClass, HostEndpointObservation, MandateAuthBinding, MandateAuthBindingMode,
    MandateAuthEvidence, MandateProjectionError, RISING_TIDE_GATE_SCHEMA,
    RISING_TIDE_MANDATE_VIEW_SCHEMA, RisingTideGateVerdict, RisingTideMandateProjection,
    RisingTidePromotionGate, RisingTideViolation, RisingTideViolationCode,
    StageEvidenceObservation, StageExecutionStatus, build_mandate_auth_scope,
    evaluate_rising_tide_promotion_gate, project_rising_tide_mandate,
};
pub use views::{
    ClaimProjectionRow, ClaimsSummaryView, DrainProjectionRow, DrainStatusView, FleetStatusView,
    MergeTrainRow, MergeTrainStatusView, ProjectionError, project_claims, project_drains,
    project_fleet_status, project_merge_train,
};
pub(crate) fn hash_domain(
    domain: &[u8],
    f: impl FnOnce(&mut blake3::Hasher),
) -> kiln_domain::Blake3Hex64 {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    f(&mut h);
    kiln_domain::Blake3Hex64::hash_bytes(h.finalize().as_bytes())
}
pub(crate) fn hash_nul(h: &mut blake3::Hasher, value: &str) {
    hash_tag(h, value.as_bytes(), b"\0");
}
pub(crate) fn hash_tag(h: &mut blake3::Hasher, prefix: &[u8], body: &[u8]) {
    h.update(prefix);
    h.update(body);
}
pub(crate) fn hash_usize(h: &mut blake3::Hasher, n: usize) {
    h.update(&u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes());
}
