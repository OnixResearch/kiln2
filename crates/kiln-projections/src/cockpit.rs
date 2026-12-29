//! Cockpit GUI DTO contract projection pinned to `contracts/cockpit-gui-dto/schema.json`.
// r[impl kiln2.triad_native.epistemic_cockpit_factory_projection]
use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::Blake3Hex64;
use kiln_lattice_compiler::{CompiledWorkflow, MnemeIncidentSignal};
use serde::{Deserialize, Serialize};

use crate::views::{
    ClaimsSummaryView, DrainStatusView, FactoryEpistemicInput, FactoryEpistemicProjection,
    FleetStatusView, MergeTrainStatusView, ProjectionError, check_clean_text, check_non_claims,
    parse_wire_b3, project_claims, project_drains, project_factory_epistemic, project_fleet_status,
    project_merge_train, project_snapshot_prolly_root, verify_factory_epistemic_projection,
};
use crate::world_prolly::{
    OuroborosWorldChannelView, ProllyMerkleDiffProof, ProllyStateRoot, WorldProllyProjectionError,
    diff_prolly_roots, verify_prolly_merkle_diff_proof,
};
use crate::{def_fns, dto, guard_err, hash_domain, hash_nul, hash_tag, hash_usize, mk};

pub const COCKPIT_DTO_CONTRACT_SCHEMA: &str = "kamacite.cockpit-gui-dto-contract.v1";
pub const COCKPIT_DTO_IDENTITY_SCHEME: &str = "kamacite-preserves-packed-canonical-v2";
pub const COCKPIT_DTO_SCHEMA_BLAKE3: &str =
    "f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0";
pub const EPISTEMIC_COCKPIT_FRAME_SCHEMA: &str = "kiln2.epistemic-cockpit-frame.v1";
pub const MAX_WATCH_RING_EVENTS: usize = 4096;
pub type CockpitStreamError = ProjectionError;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamResumeMode {
    Incremental,
    FullResync,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationClass {
    LoopbackUnit,
    CassetteReplay,
    #[serde(rename = "deterministic_chaoscontrol_vm")]
    DeterministicChaosControlVm,
    FreshPhysicalHost,
    CrossHostLive,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ReceiptVerdict {
    #[serde(rename = "pass")]
    Pass,
    #[serde(rename = "fail")]
    Fail,
    #[serde(rename = "not-applicable")]
    NotApplicable,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RisingTideReceiptSummary {
    pub receipt_blake3: String,
    pub generation_blake3: String,
    pub verification_class: VerificationClass,
    pub verdict: ReceiptVerdict,
    pub non_claims: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspen_uri: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitSnapshotEnvelope {
    pub contract_schema: String,
    pub identity_scheme: String,
    pub schema_blake3: String,
    pub envelope_digest: Blake3Hex64,
    pub fleet: FleetStatusView,
    pub workflow_identities: Vec<String>,
    pub incident_fingerprints: Vec<String>,
    pub rising_tide_receipts: Vec<RisingTideReceiptSummary>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitStreamCursor {
    pub cluster_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub state_digest: Blake3Hex64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CockpitStreamDelta {
    FullSnapshot {
        claims: ClaimsSummaryView,
        merge_train: MergeTrainStatusView,
    },
    Delta {
        events_advanced: u64,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitStreamFrame {
    pub contract_schema: String,
    pub identity_scheme: String,
    pub schema_blake3: String,
    pub sequence: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_state_digest: Option<Blake3Hex64>,
    pub frame_digest: Blake3Hex64,
    pub cursor: CockpitStreamCursor,
    pub envelope: CockpitSnapshotEnvelope,
    pub drains: DrainStatusView,
    pub delta: CockpitStreamDelta,
}
dto! {
    pub CockpitProllyFrame { pub frame: CockpitStreamFrame, pub prolly_root: ProllyStateRoot, #[serde(skip_serializing_if = "Option::is_none")] pub prolly_diff: Option<ProllyMerkleDiffProof>, #[serde(skip_serializing_if = "Option::is_none")] pub world_channel: Option<OuroborosWorldChannelView> }
    pub EpistemicCockpitFrame { pub schema: String, pub contract_schema: String, pub identity_scheme: String, pub schema_blake3: String, pub frame: CockpitStreamFrame, pub factory: FactoryEpistemicProjection, pub epistemic_frame_digest: Blake3Hex64, pub non_claims: Vec<String> }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitProjectionStream {
    cursor: Option<CockpitStreamCursor>,
}
impl CockpitProjectionStream {
    pub const fn new() -> Self {
        Self { cursor: None }
    }
    pub fn resume(cursor: CockpitStreamCursor) -> Result<Self, CockpitStreamError> {
        check_step(None, &cursor, StreamResumeMode::Incremental)?;
        Ok(Self {
            cursor: Some(cursor),
        })
    }
    pub const fn cursor(&self) -> Option<&CockpitStreamCursor> {
        self.cursor.as_ref()
    }
    pub fn advance(
        &mut self,
        mode: StreamResumeMode,
        snap: &SdlcDataspaceSnapshot,
        wfs: &[CompiledWorkflow],
        incs: &[MnemeIncidentSignal],
        rcpts: &[RisingTideReceiptSummary],
    ) -> Result<CockpitStreamFrame, CockpitStreamError> {
        let f = project_cockpit_stream_frame(self.cursor.as_ref(), mode, snap, wfs, incs, rcpts)?;
        self.cursor = Some(f.cursor.clone());
        Ok(f)
    }
    pub fn advance_epistemic(
        &mut self,
        mode: StreamResumeMode,
        snap: &SdlcDataspaceSnapshot,
        wfs: &[CompiledWorkflow],
        incs: &[MnemeIncidentSignal],
        rcpts: &[RisingTideReceiptSummary],
        factory_inp: &FactoryEpistemicInput,
    ) -> Result<EpistemicCockpitFrame, CockpitStreamError> {
        let f = project_epistemic_cockpit_frame(
            self.cursor.as_ref(),
            mode,
            snap,
            wfs,
            incs,
            rcpts,
            factory_inp,
        )?;
        self.cursor = Some(f.frame.cursor.clone());
        Ok(f)
    }
}
def_fns! {
    fn envelope_digest(env: &CockpitSnapshotEnvelope) -> Blake3Hex64 { hash_domain(b"kiln2.cockpit-envelope.v1\0", |h| { hash_nul(h, COCKPIT_DTO_SCHEMA_BLAKE3); h.update(env.fleet.state_digest.as_bytes()); for s in env.workflow_identities.iter().chain(&env.incident_fingerprints) { hash_tag(h, b"\0", s.as_bytes()); } }) }
    fn frame_digest(f: &CockpitStreamFrame) -> Blake3Hex64 { hash_domain(b"kiln2.cockpit-stream-frame.v1\0", |h| { let c = &f.cursor; hash_nul(h, COCKPIT_DTO_SCHEMA_BLAKE3); hash_nul(h, &c.cluster_id); hash_tag(h, &c.epoch.to_le_bytes(), &f.sequence.to_le_bytes()); hash_usize(h, f.drains.drains.len()); h.update(c.state_digest.as_bytes()); h.update(&[u8::from(f.prev_state_digest.is_some())]); if let Some(p) = f.prev_state_digest { h.update(p.as_bytes()); } match f.delta { CockpitStreamDelta::Delta { events_advanced } => hash_tag(h, b"delta", &events_advanced.to_le_bytes()), CockpitStreamDelta::FullSnapshot { .. } => { h.update(b"full"); } } h.update(f.envelope.envelope_digest.as_bytes()); h.update(f.drains.state_digest.as_bytes()); }) }
    fn epistemic_digest(ef: &EpistemicCockpitFrame) -> Blake3Hex64 { hash_domain(b"kiln2.epistemic-cockpit-frame.v1\0", |h| { hash_nul(h, &ef.schema); hash_nul(h, &ef.contract_schema); hash_nul(h, &ef.identity_scheme); hash_nul(h, &ef.schema_blake3); h.update(ef.frame.frame_digest.as_bytes()); h.update(ef.factory.projection_digest.as_bytes()); hash_usize(h, ef.non_claims.len()); for nc in &ef.non_claims { hash_nul(h, nc); } }) }
    fn check_step(prev: Option<&CockpitStreamCursor>, next: &CockpitStreamCursor, mode: StreamResumeMode) -> Result<(Option<Blake3Hex64>, u64), CockpitStreamError> { use ProjectionError as E; guard_err! { (!next.cluster_id.trim().is_empty(), E::EmptyClusterId) }; let Some(c) = prev else { return Ok((None, 0)); }; guard_err! { (c.cluster_id == next.cluster_id, E::ClusterMismatch), (next.epoch >= c.epoch, E::EpochRegression(c.epoch, next.epoch)), (next.sequence > c.sequence, E::NonMonotonicSequence(c.sequence, next.sequence)) }; let (gap, max) = (next.sequence - c.sequence, MAX_WATCH_RING_EVENTS as u64); guard_err! { (mode != StreamResumeMode::Incremental || gap <= max, E::CursorGapExceeded(gap, max)) }; Ok((Some(c.state_digest), gap)) }
    fn check_receipts(rcpts: &[RisingTideReceiptSummary]) -> Result<(), CockpitStreamError> { for r in rcpts { parse_wire_b3(&r.receipt_blake3, "rising_tide.receipt")?; parse_wire_b3(&r.generation_blake3, "rising_tide.generation")?; check_non_claims(&r.non_claims)?; r.host.as_deref().map(|h| check_clean_text(h, "rising_tide.host")).transpose()?; r.aspen_uri.as_deref().map(|u| check_clean_text(u, "rising_tide.aspen_uri")).transpose()?; } Ok(()) }
    pub fn project_cockpit_envelope(snap: &SdlcDataspaceSnapshot, wfs: &[CompiledWorkflow], incs: &[MnemeIncidentSignal], rcpts: &[RisingTideReceiptSummary]) -> CockpitSnapshotEnvelope { let mut wids: Vec<String> = wfs.iter().map(|w| w.request_identity.as_str().to_owned()).collect(); wids.sort(); let mut fps: Vec<String> = incs.iter().map(|i| i.fingerprint.to_wire()).collect(); fps.sort(); let mut env = mk! { CockpitSnapshotEnvelope { contract_schema: COCKPIT_DTO_CONTRACT_SCHEMA.into(), identity_scheme: COCKPIT_DTO_IDENTITY_SCHEME.into(), schema_blake3: COCKPIT_DTO_SCHEMA_BLAKE3.into(), envelope_digest: snap.state_digest, fleet: project_fleet_status(snap, wfs, incs), workflow_identities: wids, incident_fingerprints: fps, rising_tide_receipts: rcpts.to_vec() } }; env.envelope_digest = envelope_digest(&env); env }
    pub fn project_cockpit_stream_frame(prev: Option<&CockpitStreamCursor>, mode: StreamResumeMode, snap: &SdlcDataspaceSnapshot, wfs: &[CompiledWorkflow], incs: &[MnemeIncidentSignal], rcpts: &[RisingTideReceiptSummary]) -> Result<CockpitStreamFrame, CockpitStreamError> { use CockpitStreamDelta as D; let cursor = mk! { CockpitStreamCursor { cluster_id: snap.cluster_id.clone(), epoch: snap.current_fence, sequence: snap.sequence, state_digest: snap.state_digest } }; let (prev_state_digest, gap) = check_step(prev, &cursor, mode)?; let delta = if prev.is_none() || mode == StreamResumeMode::FullResync { D::FullSnapshot { claims: project_claims(snap), merge_train: project_merge_train(snap) } } else { D::Delta { events_advanced: gap } }; let envelope = project_cockpit_envelope(snap, wfs, incs, rcpts); let mut frame = mk! { CockpitStreamFrame { contract_schema: envelope.contract_schema.clone(), identity_scheme: envelope.identity_scheme.clone(), schema_blake3: envelope.schema_blake3.clone(), sequence: snap.sequence, prev_state_digest, frame_digest: snap.state_digest, cursor, envelope, drains: project_drains(snap), delta } }; frame.frame_digest = frame_digest(&frame); Ok(frame) }
    pub fn verify_cockpit_stream_frame(f: &CockpitStreamFrame, prev: Option<&CockpitStreamCursor>) -> Result<(), CockpitStreamError> { use CockpitStreamDelta as D; use ProjectionError as E; use StreamResumeMode as M; guard_err! { (f.contract_schema == COCKPIT_DTO_CONTRACT_SCHEMA && f.identity_scheme == COCKPIT_DTO_IDENTITY_SCHEME && f.schema_blake3 == COCKPIT_DTO_SCHEMA_BLAKE3, E::ContractMetadataMismatch) }; let (mode, adv) = match f.delta { D::FullSnapshot { .. } => (M::FullResync, None), D::Delta { events_advanced: a } => (M::Incremental, Some(a)) }; let (c, env) = (&f.cursor, &f.envelope); let (exp_prev, gap) = check_step(prev, c, mode)?; guard_err! { (f.prev_state_digest == exp_prev && env.fleet.state_digest == c.state_digest && f.drains.state_digest == c.state_digest, E::StateDigestChainMismatch), (!(adv.is_some_and(|a| prev.is_none() || a != gap) || f.sequence != c.sequence || env.fleet.sequence != c.sequence), E::NonMonotonicSequence(prev.map_or(c.sequence, |p| p.sequence), env.fleet.sequence)), (env.fleet.cluster_id == c.cluster_id, E::ClusterMismatch), (env.fleet.current_fence == c.epoch, E::EpochRegression(c.epoch, env.fleet.current_fence)), (env.envelope_digest == envelope_digest(env), E::EnvelopeDigestMismatch), (f.frame_digest == frame_digest(f), E::FrameDigestMismatch) }; Ok(()) }
    pub fn project_cockpit_prolly_frame(prev: Option<&CockpitStreamCursor>, prior_root: Option<&ProllyStateRoot>, mode: StreamResumeMode, snap: &SdlcDataspaceSnapshot, wfs: &[CompiledWorkflow], incs: &[MnemeIncidentSignal], rcpts: &[RisingTideReceiptSummary]) -> Result<CockpitProllyFrame, WorldProllyProjectionError> { let frame = project_cockpit_stream_frame(prev, mode, snap, wfs, incs, rcpts)?; let prolly_root = project_snapshot_prolly_root(snap); let prolly_diff = match prior_root { Some(prior) => { let diff = diff_prolly_roots(prior, &prolly_root, Vec::new())?; verify_prolly_merkle_diff_proof(prior, &prolly_root, &diff)?; Some(diff) } None => None }; Ok(mk! { CockpitProllyFrame { frame, prolly_root, prolly_diff, world_channel: None } }) }
    pub fn project_epistemic_cockpit_frame(prev: Option<&CockpitStreamCursor>, mode: StreamResumeMode, snap: &SdlcDataspaceSnapshot, wfs: &[CompiledWorkflow], incs: &[MnemeIncidentSignal], rcpts: &[RisingTideReceiptSummary], factory_inp: &FactoryEpistemicInput) -> Result<EpistemicCockpitFrame, CockpitStreamError> { check_receipts(rcpts)?; let frame = project_cockpit_stream_frame(prev, mode, snap, wfs, incs, rcpts)?; let factory = project_factory_epistemic(factory_inp)?; let non_claims = factory.non_claims.clone(); let mut out = mk! { EpistemicCockpitFrame { schema: EPISTEMIC_COCKPIT_FRAME_SCHEMA.into(), contract_schema: frame.contract_schema.clone(), identity_scheme: frame.identity_scheme.clone(), schema_blake3: frame.schema_blake3.clone(), frame, factory, epistemic_frame_digest: snap.state_digest, non_claims } }; out.epistemic_frame_digest = epistemic_digest(&out); Ok(out) }
    pub fn verify_epistemic_cockpit_frame(ef: &EpistemicCockpitFrame, prev: Option<&CockpitStreamCursor>) -> Result<(), CockpitStreamError> { if ef.schema != EPISTEMIC_COCKPIT_FRAME_SCHEMA || ef.contract_schema != COCKPIT_DTO_CONTRACT_SCHEMA || ef.identity_scheme != COCKPIT_DTO_IDENTITY_SCHEME || ef.schema_blake3 != COCKPIT_DTO_SCHEMA_BLAKE3 { return Err(ProjectionError::ContractMetadataMismatch); } verify_cockpit_stream_frame(&ef.frame, prev)?; check_receipts(&ef.frame.envelope.rising_tide_receipts)?; verify_factory_epistemic_projection(&ef.factory)?; check_non_claims(&ef.non_claims)?; if ef.epistemic_frame_digest != epistemic_digest(ef) { return Err(ProjectionError::FrameDigestMismatch); } Ok(()) }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;

    use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor};
    use kiln_domain::{
        ClaimRequest, ClaimScope, DrainStage, DrainStageStatus, FleetDisruptionBudget, HolderId,
        HostDrainRequest, MergeTrainEntry, MergeTrainInput, evaluate_merge_gate,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn sample_receipt() -> RisingTideReceiptSummary {
        RisingTideReceiptSummary {
            receipt_blake3: Blake3Hex64::hash_bytes(b"receipt-stream").to_hex(),
            generation_blake3: Blake3Hex64::hash_bytes(b"gen-stream").to_hex(),
            verification_class: VerificationClass::FreshPhysicalHost,
            verdict: ReceiptVerdict::Pass,
            non_claims: vec!["stream frame does not prove external side effects".to_owned()],
            host: Some("aspen1".to_owned()),
            aspen_uri: Some("aspen://aspen1/sdlc".to_owned()),
        }
    }

    fn seed_actor_snapshots() -> Result<Vec<SdlcDataspaceSnapshot>, Box<dyn Error>> {
        let mut actor = SdlcDataspaceActor::new("onix-prod", "kiln2-authority", 11)?;
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-projections".to_owned(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-stream".to_owned(),
                host: "aspen1".to_owned(),
            },
            scopes,
            purpose: "stream cockpit projections".to_owned(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        let s1 = actor.snapshot();

        actor.apply(SdlcCommand::StartDrain(HostDrainRequest {
            host: "aspen1".to_owned(),
            destination_host: "aspen2".to_owned(),
            reason: "planned kernel upgrade".to_owned(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-1".to_owned()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 2_000,
        }))?;
        let s2 = actor.snapshot();

        actor.apply(SdlcCommand::ObserveDrainStage {
            host: "aspen1".to_owned(),
            stage: DrainStage::CordonHost,
            status: DrainStageStatus::Completed,
        })?;
        let verdict = evaluate_merge_gate(&MergeTrainInput {
            entry: MergeTrainEntry {
                change_id: "chg-stream-01".to_owned(),
                repo: "OnixResearch/kiln2".to_owned(),
                head_digest: Blake3Hex64::hash_bytes(b"head-stream-01"),
                priority: 1,
            },
            changed_files: vec!["README.md".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;
        actor.apply(SdlcCommand::RecordMergeVerdict(verdict))?;
        let s3 = actor.snapshot();
        Ok(vec![s1, s2, s3])
    }

    #[test]
    fn stream_initial_attach_and_monotonic_deltas_are_deterministic() -> TestResult {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, s3] = snaps.as_slice() else {
            return Err("expected 3 snapshots".into());
        };
        let receipt = sample_receipt();
        let rcpts = std::slice::from_ref(&receipt);

        let mut stream_a = CockpitProjectionStream::new();
        let mut stream_b = CockpitProjectionStream::new();

        let f1_a = stream_a.advance(StreamResumeMode::Incremental, s1, &[], &[], rcpts)?;
        let f1_b = stream_b.advance(StreamResumeMode::Incremental, s1, &[], &[], rcpts)?;
        assert_eq!(f1_a, f1_b);
        assert_eq!(f1_a.prev_state_digest, None);
        assert!(matches!(
            f1_a.delta,
            CockpitStreamDelta::FullSnapshot { .. }
        ));
        assert_eq!(f1_a.contract_schema, COCKPIT_DTO_CONTRACT_SCHEMA);
        assert_eq!(f1_a.identity_scheme, COCKPIT_DTO_IDENTITY_SCHEME);
        assert_eq!(f1_a.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);
        verify_cockpit_stream_frame(&f1_a, None)?;

        let f2 = stream_a.advance(StreamResumeMode::Incremental, s2, &[], &[], rcpts)?;
        assert_eq!(f2.prev_state_digest, Some(f1_a.cursor.state_digest));
        assert_eq!(f2.delta, CockpitStreamDelta::Delta { events_advanced: 1 });
        assert_eq!(f2.drains.drains.len(), 1);
        assert_eq!(f2.envelope.fleet.active_drain_count, 1);
        verify_cockpit_stream_frame(&f2, Some(&f1_a.cursor))?;

        let f3 = stream_a.advance(StreamResumeMode::Incremental, s3, &[], &[], rcpts)?;
        assert_eq!(f3.prev_state_digest, Some(f2.cursor.state_digest));
        assert_eq!(f3.delta, CockpitStreamDelta::Delta { events_advanced: 2 });
        assert_eq!(f3.envelope.fleet.admitted_merge_count, 1);
        verify_cockpit_stream_frame(&f3, Some(&f2.cursor))?;

        let wire = serde_json::to_string(&f3)?;
        let roundtrip: CockpitStreamFrame = serde_json::from_str(&wire)?;
        assert_eq!(roundtrip, f3);
        verify_cockpit_stream_frame(&roundtrip, Some(&f2.cursor))?;
        Ok(())
    }

    #[test]
    fn stream_cursor_resume_across_reconnects_and_empty_cluster_rejection() -> TestResult {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, ..] = snaps.as_slice() else {
            return Err("expected snapshots".into());
        };

        let mut initial = CockpitProjectionStream::new();
        let f1 = initial.advance(StreamResumeMode::Incremental, s1, &[], &[], &[])?;
        let cursor_json = serde_json::to_string(&f1.cursor)?;
        let restored_cursor: CockpitStreamCursor = serde_json::from_str(&cursor_json)?;

        let mut reconnected = CockpitProjectionStream::resume(restored_cursor.clone())?;
        assert_eq!(reconnected.cursor(), Some(&restored_cursor));
        let f2 = reconnected.advance(StreamResumeMode::Incremental, s2, &[], &[], &[])?;
        verify_cockpit_stream_frame(&f2, Some(&restored_cursor))?;

        let mut bad_cursor = restored_cursor;
        bad_cursor.cluster_id = "   ".to_owned();
        assert_eq!(
            CockpitProjectionStream::resume(bad_cursor),
            Err(ProjectionError::EmptyClusterId)
        );
        let mut bad_snap = s1.clone();
        bad_snap.cluster_id = String::new();
        assert_eq!(
            project_cockpit_stream_frame(
                None,
                StreamResumeMode::Incremental,
                &bad_snap,
                &[],
                &[],
                &[]
            ),
            Err(ProjectionError::EmptyClusterId)
        );
        Ok(())
    }

    #[test]
    fn stream_fails_closed_on_epoch_regression_sequence_replay_and_cluster_mismatch() -> TestResult
    {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, ..] = snaps.as_slice() else {
            return Err("expected snapshots".into());
        };
        let mut stream = CockpitProjectionStream::new();
        let f1 = stream.advance(StreamResumeMode::Incremental, s1, &[], &[], &[])?;
        let saved_cursor = f1.cursor.clone();

        // Sequence replay (equal sequence) must fail closed without advancing cursor.
        assert_eq!(
            stream.advance(StreamResumeMode::Incremental, s1, &[], &[], &[]),
            Err(ProjectionError::NonMonotonicSequence(
                s1.sequence,
                s1.sequence
            ))
        );
        assert_eq!(stream.cursor(), Some(&saved_cursor));

        // Sequence regression must fail closed.
        let mut regressed_seq = s2.clone();
        regressed_seq.sequence = s1.sequence.saturating_sub(1);
        assert_eq!(
            stream.advance(StreamResumeMode::Incremental, &regressed_seq, &[], &[], &[]),
            Err(ProjectionError::NonMonotonicSequence(
                s1.sequence,
                regressed_seq.sequence
            ))
        );

        // Epoch regression must fail closed.
        let mut stale_epoch = s2.clone();
        stale_epoch.current_fence = s1.current_fence.saturating_sub(1);
        assert_eq!(
            stream.advance(StreamResumeMode::Incremental, &stale_epoch, &[], &[], &[]),
            Err(ProjectionError::EpochRegression(
                s1.current_fence,
                stale_epoch.current_fence
            ))
        );

        // Cross-cluster transition must fail closed.
        let mut other_cluster = s2.clone();
        other_cluster.cluster_id = "other-cluster".to_owned();
        assert_eq!(
            stream.advance(StreamResumeMode::Incremental, &other_cluster, &[], &[], &[]),
            Err(ProjectionError::ClusterMismatch)
        );
        assert_eq!(stream.cursor(), Some(&saved_cursor));
        Ok(())
    }

    #[test]
    fn stream_enforces_watch_ring_bound_and_supports_explicit_full_resync() -> TestResult {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, ..] = snaps.as_slice() else {
            return Err("expected snapshots".into());
        };
        let mut stream = CockpitProjectionStream::new();
        let f1 = stream.advance(StreamResumeMode::Incremental, s1, &[], &[], &[])?;

        // Exact boundary (MAX_WATCH_RING_EVENTS = 4096) is accepted incrementally.
        let mut at_bound = s2.clone();
        at_bound.sequence = s1.sequence + MAX_WATCH_RING_EVENTS as u64;
        let bound_frame = project_cockpit_stream_frame(
            Some(&f1.cursor),
            StreamResumeMode::Incremental,
            &at_bound,
            &[],
            &[],
            &[],
        )?;
        assert_eq!(
            bound_frame.delta,
            CockpitStreamDelta::Delta {
                events_advanced: MAX_WATCH_RING_EVENTS as u64
            }
        );
        verify_cockpit_stream_frame(&bound_frame, Some(&f1.cursor))?;

        // Exceeding MAX_WATCH_RING_EVENTS fails closed incrementally.
        let mut over_bound = s2.clone();
        over_bound.sequence = s1.sequence + MAX_WATCH_RING_EVENTS as u64 + 1;
        assert_eq!(
            stream.advance(StreamResumeMode::Incremental, &over_bound, &[], &[], &[]),
            Err(ProjectionError::CursorGapExceeded(
                MAX_WATCH_RING_EVENTS as u64 + 1,
                MAX_WATCH_RING_EVENTS as u64
            ))
        );

        // Explicit FullResync succeeds over the same gap and verifies cleanly.
        let resynced = stream.advance(StreamResumeMode::FullResync, &over_bound, &[], &[], &[])?;
        assert!(matches!(
            resynced.delta,
            CockpitStreamDelta::FullSnapshot { .. }
        ));
        assert_eq!(resynced.prev_state_digest, Some(f1.cursor.state_digest));
        verify_cockpit_stream_frame(&resynced, Some(&f1.cursor))?;
        Ok(())
    }

    #[test]
    fn verify_fails_closed_on_tampered_digests_and_metadata() -> TestResult {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, ..] = snaps.as_slice() else {
            return Err("expected snapshots".into());
        };
        let mut stream = CockpitProjectionStream::new();
        let f1 = stream.advance(StreamResumeMode::Incremental, s1, &[], &[], &[])?;
        let f2 = stream.advance(StreamResumeMode::Incremental, s2, &[], &[], &[])?;
        let tampered_digest = Blake3Hex64::hash_bytes(b"tampered");

        let mut bad_env = f2.clone();
        bad_env.envelope.envelope_digest = tampered_digest;
        assert_eq!(
            verify_cockpit_stream_frame(&bad_env, Some(&f1.cursor)),
            Err(ProjectionError::EnvelopeDigestMismatch)
        );

        let mut bad_frame = f2.clone();
        bad_frame.frame_digest = tampered_digest;
        assert_eq!(
            verify_cockpit_stream_frame(&bad_frame, Some(&f1.cursor)),
            Err(ProjectionError::FrameDigestMismatch)
        );

        let mut bad_chain = f2.clone();
        bad_chain.prev_state_digest = Some(tampered_digest);
        assert_eq!(
            verify_cockpit_stream_frame(&bad_chain, Some(&f1.cursor)),
            Err(ProjectionError::StateDigestChainMismatch)
        );

        let mut bad_drain = f2.clone();
        bad_drain.drains.state_digest = tampered_digest;
        assert_eq!(
            verify_cockpit_stream_frame(&bad_drain, Some(&f1.cursor)),
            Err(ProjectionError::StateDigestChainMismatch)
        );

        let mut bad_schema = f2.clone();
        bad_schema.schema_blake3 = tampered_digest.to_hex();
        assert_eq!(
            verify_cockpit_stream_frame(&bad_schema, Some(&f1.cursor)),
            Err(ProjectionError::ContractMetadataMismatch)
        );

        // Delta frame without prior cursor must fail closed.
        assert!(matches!(
            verify_cockpit_stream_frame(&f2, None),
            Err(ProjectionError::StateDigestChainMismatch)
        ));
        Ok(())
    }

    fn sample_factory_input() -> FactoryEpistemicInput {
        use crate::views::{
            CairnWaveInput, CairnWaveState, LatticeRoundInput, MnemeEpistemicInput,
            REQUIRED_SHADOW_PARITY_DOMAINS, ShadowParityDiffInput, ShadowParityDomain,
            TcbApprovalQueueInput,
        };
        let mut diffs = Vec::new();
        for domain in REQUIRED_SHADOW_PARITY_DOMAINS {
            let d1 = Blake3Hex64::hash_bytes(&[b'p', domain as u8]).to_wire();
            let (d2, keys) = if domain == ShadowParityDomain::MergeTrain {
                (
                    Blake3Hex64::hash_bytes(&[b'q', domain as u8]).to_wire(),
                    vec!["merge/chg-stream-01".to_owned()],
                )
            } else {
                (d1.clone(), Vec::new())
            };
            diffs.push(ShadowParityDiffInput {
                domain,
                primary_host: "britton-desktop".to_owned(),
                secondary_host: "aspen3".to_owned(),
                primary_wire: d1,
                secondary_wire: d2,
                divergent_keys: keys,
            });
        }
        FactoryEpistemicInput {
            cairn_waves: vec![
                CairnWaveInput {
                    wave_id: "wave-11".to_owned(),
                    change_id: "factory-single-pane-epistemic-cockpit".to_owned(),
                    status: CairnWaveState::Active,
                    dependencies_ready: true,
                    receipt_wire: Blake3Hex64::hash_bytes(b"wave-11-rcpt").to_wire(),
                },
                CairnWaveInput {
                    wave_id: "wave-10".to_owned(),
                    change_id: "factory-overnight-subtractive-rsi-and-mneme-guards".to_owned(),
                    status: CairnWaveState::Landed,
                    dependencies_ready: true,
                    receipt_wire: Blake3Hex64::hash_bytes(b"wave-10-rcpt").to_wire(),
                },
            ],
            lattice_rounds: vec![LatticeRoundInput {
                instance_id: "lattice-onix-prod".to_owned(),
                round: 2,
                max_observed_failure_retries: 1,
                budget_spent_units: 3,
                budget_limit_units: 10,
                event_head_wire: Blake3Hex64::hash_bytes(b"round-2-head").to_wire(),
            }],
            tcb_approvals: vec![TcbApprovalQueueInput {
                approval_id: "appr-tcb-1".to_owned(),
                change_id: "tcb-policy-update".to_owned(),
                proposal_wire: Blake3Hex64::hash_bytes(b"tcb-proposal-1").to_wire(),
                attestation_required: "human_with_ban5_negative_deny".to_owned(),
                tcb_paths: vec![
                    "deny.toml".to_owned(),
                    "crates/kiln-conformance/".to_owned(),
                ],
                pending: true,
            }],
            shadow_parity_diffs: diffs,
            mneme: MnemeEpistemicInput {
                scope: "project:kiln2-architecture".to_owned(),
                consistent: true,
                active_compiled_guards: 5,
                diagnostic_count: 0,
                snapshot_wire: Blake3Hex64::hash_bytes(b"mneme-snap-1").to_wire(),
            },
            non_claims: vec![
                "epistemic cockpit projection does not grant ambient write authority".to_owned(),
            ],
        }
    }

    #[test]
    fn epistemic_cockpit_frame_is_cross_host_deterministic_and_cursor_resync_verified() -> TestResult
    {
        let snaps = seed_actor_snapshots()?;
        let [s1, s2, ..] = snaps.as_slice() else {
            return Err("expected snapshots".into());
        };
        let receipt = sample_receipt();
        let rcpts = std::slice::from_ref(&receipt);
        let inp_host_a = sample_factory_input();
        let mut inp_host_b = sample_factory_input();
        inp_host_b.cairn_waves.reverse();
        inp_host_b.shadow_parity_diffs.reverse();

        let mut stream_a = CockpitProjectionStream::new();
        let mut stream_b = CockpitProjectionStream::new();
        let ef1_a = stream_a.advance_epistemic(
            StreamResumeMode::Incremental,
            s1,
            &[],
            &[],
            rcpts,
            &inp_host_a,
        )?;
        let ef1_b = stream_b.advance_epistemic(
            StreamResumeMode::Incremental,
            s1,
            &[],
            &[],
            rcpts,
            &inp_host_b,
        )?;
        assert_eq!(ef1_a, ef1_b);
        assert_eq!(ef1_a.epistemic_frame_digest, ef1_b.epistemic_frame_digest);
        assert_eq!(
            ef1_a.factory.projection_digest,
            ef1_b.factory.projection_digest
        );
        assert_eq!(ef1_a.factory.divergent_domain_count, 1);
        assert_eq!(ef1_a.schema, EPISTEMIC_COCKPIT_FRAME_SCHEMA);
        assert_eq!(ef1_a.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);
        verify_epistemic_cockpit_frame(&ef1_a, None)?;

        let ef2 = stream_a.advance_epistemic(
            StreamResumeMode::Incremental,
            s2,
            &[],
            &[],
            rcpts,
            &inp_host_a,
        )?;
        assert_eq!(
            ef2.frame.delta,
            CockpitStreamDelta::Delta { events_advanced: 1 }
        );
        verify_epistemic_cockpit_frame(&ef2, Some(&ef1_a.frame.cursor))?;

        let mut over = s2.clone();
        over.sequence = s2.sequence + MAX_WATCH_RING_EVENTS as u64 + 1;
        assert!(matches!(
            stream_a.advance_epistemic(
                StreamResumeMode::Incremental,
                &over,
                &[],
                &[],
                rcpts,
                &inp_host_a
            ),
            Err(ProjectionError::CursorGapExceeded(_, _))
        ));
        let resync = stream_a.advance_epistemic(
            StreamResumeMode::FullResync,
            &over,
            &[],
            &[],
            rcpts,
            &inp_host_a,
        )?;
        verify_epistemic_cockpit_frame(&resync, Some(&ef2.frame.cursor))?;

        let wire = serde_json::to_string(&resync)?;
        let decoded: EpistemicCockpitFrame = serde_json::from_str(&wire)?;
        assert_eq!(decoded, resync);
        verify_epistemic_cockpit_frame(&decoded, Some(&ef2.frame.cursor))?;
        Ok(())
    }

    #[test]
    fn negative_deny_epistemic_projection_rejects_placeholders_secrets_masked_parity_and_unknown_fields()
    -> TestResult {
        let snaps = seed_actor_snapshots()?;
        let [s1, ..] = snaps.as_slice() else {
            return Err("expected snapshot".into());
        };
        let placeholder = format!("b3:{}", "a".repeat(64));

        // Placeholder digest in factory wave receipt fails closed.
        let mut ph_wave = sample_factory_input();
        if let Some(w) = ph_wave.cairn_waves.first_mut() {
            w.receipt_wire = placeholder.clone();
        }
        assert!(matches!(
            project_epistemic_cockpit_frame(
                None,
                StreamResumeMode::FullResync,
                s1,
                &[],
                &[],
                &[],
                &ph_wave
            ),
            Err(ProjectionError::InvalidDigest(_))
        ));

        // Placeholder digest in RisingTideReceiptSummary fails closed.
        let mut ph_rcpt = sample_receipt();
        ph_rcpt.receipt_blake3 = placeholder;
        assert!(matches!(
            project_epistemic_cockpit_frame(
                None,
                StreamResumeMode::FullResync,
                s1,
                &[],
                &[],
                &[ph_rcpt],
                &sample_factory_input(),
            ),
            Err(ProjectionError::InvalidDigest(_))
        ));

        // Empty non_claims fails closed.
        let mut no_nc = sample_factory_input();
        no_nc.non_claims.clear();
        assert_eq!(
            project_factory_epistemic(&no_nc),
            Err(ProjectionError::EmptyNonClaims)
        );

        // Secret-bearing text fails closed.
        let mut secret_inp = sample_factory_input();
        secret_inp.mneme.scope = "ghp_1234567890abcdef1234567890abcdef1234".to_owned();
        assert_eq!(
            project_factory_epistemic(&secret_inp),
            Err(ProjectionError::SecretDetected)
        );

        // Masked parity divergence (differing digests with empty divergent_keys) fails closed.
        let mut masked = sample_factory_input();
        for d in &mut masked.shadow_parity_diffs {
            d.divergent_keys.clear();
        }
        assert!(matches!(
            project_factory_epistemic(&masked),
            Err(ProjectionError::MaskedParityDivergence(_))
        ));

        // Missing 5th shadow-parity domain fails closed.
        let mut four_domains = sample_factory_input();
        four_domains.shadow_parity_diffs.pop();
        assert!(matches!(
            project_factory_epistemic(&four_domains),
            Err(ProjectionError::MaskedParityDivergence(_))
        ));

        // Lattice circuit breaker retry > 2 fails closed.
        let mut over_retry = sample_factory_input();
        if let Some(r) = over_retry.lattice_rounds.first_mut() {
            r.max_observed_failure_retries = 3;
        }
        assert!(matches!(
            project_factory_epistemic(&over_retry),
            Err(ProjectionError::InvalidFactoryTelemetry(_))
        ));

        // Unknown wire field rejected by #[serde(deny_unknown_fields)].
        let valid = project_epistemic_cockpit_frame(
            None,
            StreamResumeMode::FullResync,
            s1,
            &[],
            &[],
            &[],
            &sample_factory_input(),
        )?;
        let mut val = serde_json::to_value(&valid)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("rogue_field".to_owned(), serde_json::json!(true));
        }
        assert!(serde_json::from_value::<EpistemicCockpitFrame>(val).is_err());

        // Tampered projection digest fails closed.
        let mut tampered = valid;
        tampered.factory.projection_digest = Blake3Hex64::hash_bytes(b"tampered-factory");
        assert_eq!(
            verify_epistemic_cockpit_frame(&tampered, None),
            Err(ProjectionError::ProjectionDigestMismatch)
        );
        Ok(())
    }
}
