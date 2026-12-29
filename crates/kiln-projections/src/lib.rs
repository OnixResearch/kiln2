#![forbid(unsafe_code)]
//! Stateless pure-core projections over Aspen dataspace snapshots and Lattice workflow streams.
pub mod cockpit;
pub mod mandate;
pub mod views;
pub mod world_prolly;
pub use cockpit::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    CockpitProjectionStream, CockpitProllyFrame, CockpitSnapshotEnvelope, CockpitStreamCursor,
    CockpitStreamDelta, CockpitStreamError, CockpitStreamFrame, EPISTEMIC_COCKPIT_FRAME_SCHEMA,
    EpistemicCockpitFrame, MAX_WATCH_RING_EVENTS, ReceiptVerdict, RisingTideReceiptSummary,
    StreamResumeMode, VerificationClass, project_cockpit_envelope, project_cockpit_prolly_frame,
    project_cockpit_stream_frame, project_epistemic_cockpit_frame, verify_cockpit_stream_frame,
    verify_epistemic_cockpit_frame,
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
    CairnWaveInput, CairnWaveState, CairnWaveStatusRow, ClaimProjectionRow, ClaimsSummaryView,
    DrainProjectionRow, DrainStatusView, FACTORY_EPISTEMIC_PROJECTION_SCHEMA,
    FactoryEpistemicInput, FactoryEpistemicProjection, FleetStatusView, LatticeRoundInput,
    LatticeRoundStatusRow, MergeTrainRow, MergeTrainStatusView, MnemeEpistemicInput,
    MnemeEpistemicStatus, ProjectionError, REQUIRED_SHADOW_PARITY_DOMAINS, ShadowParityDiffInput,
    ShadowParityDomain, ShadowParityDomainDiff, TcbApprovalQueueInput, TcbApprovalQueueRow,
    default_factory_epistemic_input, project_claims, project_drains, project_factory_epistemic,
    project_fleet_status, project_merge_train, project_merge_train_prolly_batch,
    project_snapshot_prolly_root, verify_factory_epistemic_projection,
};
pub use world_prolly::{
    CanonicalWorldProllyPort, MERGE_TRAIN_BRANCH_PREFIX, OUROBOROS_BRANCH_PREFIX,
    OUROBOROS_WORLD_CHANNEL_SCHEMA, OuroborosWorldChannelView, PROLLY_DIFF_PROOF_SCHEMA,
    PROLLY_IDENTITY_SCHEME, PROLLY_STATE_ROOT_SCHEMA, ProllyChunkNode, ProllyMerkleDiffProof,
    ProllyStateRoot, WORLD_COMMIT_MERGE_SCHEMA, WORLD_HEAD_CLAIM_SCHEMA,
    WORLD_PROMOTION_RECEIPT_SCHEMA, WitnessSignatureStatus, WorldBranchClass,
    WorldBranchHeadProjection, WorldCommitMergeLink, WorldProllyProjectionError,
    WorldProllyProjectionPort, WorldWitnessPromotionReceipt, admit_world_promotion_projection,
    build_prolly_state_root, build_witness_promotion_receipt, default_world_prolly_non_claims,
    diff_prolly_roots, parse_isolated_branch, project_world_branch_head,
    verify_prolly_merkle_diff_proof, verify_prolly_state_root,
};
macro_rules! mk { ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } }; }
macro_rules! dto { ($($vis:vis $name:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$( #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] $vis struct $name { $($(#[$m])* $fv $f: $t,)* } )*}; }
macro_rules! copy_enum { ($($(#[$m:meta])* $vis:vis $name:ident { $($v:ident),* $(,)? })*) => {$( #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)] $(#[$m])* #[serde(rename_all = "snake_case")] $vis enum $name { $($v,)* } )*}; }
macro_rules! guard_err { ($(($c:expr, $e:expr)),* $(,)?) => { $(if !($c) { return Err($e); })* }; }
macro_rules! def_fns { ($($item:item)*) => { $($item)* }; }
pub(crate) use {copy_enum, def_fns, dto, guard_err, mk};
def_fns! {
    pub(crate) fn hash_domain(domain: &[u8], f: impl FnOnce(&mut blake3::Hasher)) -> kiln_domain::Blake3Hex64 { let mut h = blake3::Hasher::new(); h.update(domain); f(&mut h); kiln_domain::Blake3Hex64::hash_bytes(h.finalize().as_bytes()) }
    pub(crate) fn hash_nul(h: &mut blake3::Hasher, value: &str) { hash_tag(h, value.as_bytes(), b"\0"); }
    pub(crate) fn hash_tag(h: &mut blake3::Hasher, prefix: &[u8], body: &[u8]) { h.update(prefix); h.update(body); }
    pub(crate) fn hash_usize(h: &mut blake3::Hasher, n: usize) { h.update(&u64::try_from(n).unwrap_or(u64::MAX).to_le_bytes()); }
}
