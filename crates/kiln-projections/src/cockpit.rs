//! Cockpit GUI DTO contract projection pinned to `contracts/cockpit-gui-dto/schema.json`.
use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::Blake3Hex64;
use kiln_lattice_compiler::{CompiledWorkflow, MnemeIncidentSignal};
use serde::{Deserialize, Serialize};

use crate::views::{
    ClaimsSummaryView, DrainStatusView, FleetStatusView, MergeTrainStatusView, ProjectionError,
    project_claims, project_drains, project_fleet_status, project_merge_train,
    project_snapshot_prolly_root,
};
use crate::world_prolly::{
    OuroborosWorldChannelView, ProllyMerkleDiffProof, ProllyStateRoot, WorldProllyProjectionError,
    diff_prolly_roots, verify_prolly_merkle_diff_proof,
};
use crate::{hash_domain, hash_nul, hash_tag, hash_usize};

pub const COCKPIT_DTO_CONTRACT_SCHEMA: &str = "kamacite.cockpit-gui-dto-contract.v1";
pub const COCKPIT_DTO_IDENTITY_SCHEME: &str = "kamacite-preserves-packed-canonical-v2";
pub const COCKPIT_DTO_SCHEMA_BLAKE3: &str =
    "f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0";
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
        let s = Self {
            cursor: Some(cursor),
        };
        Ok(s)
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
}
fn envelope_digest(env: &CockpitSnapshotEnvelope) -> Blake3Hex64 {
    hash_domain(b"kiln2.cockpit-envelope.v1\0", |h| {
        hash_nul(h, COCKPIT_DTO_SCHEMA_BLAKE3);
        h.update(env.fleet.state_digest.as_bytes());
        let it = env
            .workflow_identities
            .iter()
            .chain(&env.incident_fingerprints);
        for s in it {
            hash_tag(h, b"\0", s.as_bytes());
        }
    })
}
fn frame_digest(f: &CockpitStreamFrame) -> Blake3Hex64 {
    hash_domain(b"kiln2.cockpit-stream-frame.v1\0", |h| {
        let c = &f.cursor;
        hash_nul(h, COCKPIT_DTO_SCHEMA_BLAKE3);
        hash_nul(h, &c.cluster_id);
        hash_tag(h, &c.epoch.to_le_bytes(), &f.sequence.to_le_bytes());
        hash_usize(h, f.drains.drains.len());
        h.update(c.state_digest.as_bytes());
        h.update(&[u8::from(f.prev_state_digest.is_some())]);
        if let Some(p) = f.prev_state_digest {
            h.update(p.as_bytes());
        }
        if let CockpitStreamDelta::Delta { events_advanced } = f.delta {
            hash_tag(h, b"delta", &events_advanced.to_le_bytes());
        } else {
            h.update(b"full");
        }
        h.update(f.envelope.envelope_digest.as_bytes());
        h.update(f.drains.state_digest.as_bytes());
    })
}
fn check_step(
    prev: Option<&CockpitStreamCursor>,
    next: &CockpitStreamCursor,
    mode: StreamResumeMode,
) -> Result<(Option<Blake3Hex64>, u64), CockpitStreamError> {
    use ProjectionError as E;
    if next.cluster_id.trim().is_empty() {
        return Err(E::EmptyClusterId);
    }
    let Some(c) = prev else { return Ok((None, 0)) };
    if c.cluster_id != next.cluster_id {
        return Err(E::ClusterMismatch);
    }
    if next.epoch < c.epoch {
        return Err(E::EpochRegression(c.epoch, next.epoch));
    }
    if next.sequence <= c.sequence {
        return Err(E::NonMonotonicSequence(c.sequence, next.sequence));
    }
    let (gap, max) = (next.sequence - c.sequence, MAX_WATCH_RING_EVENTS as u64);
    if mode == StreamResumeMode::Incremental && gap > max {
        return Err(E::CursorGapExceeded(gap, max));
    }
    Ok((Some(c.state_digest), gap))
}
pub fn project_cockpit_envelope(
    snap: &SdlcDataspaceSnapshot,
    wfs: &[CompiledWorkflow],
    incs: &[MnemeIncidentSignal],
    rcpts: &[RisingTideReceiptSummary],
) -> CockpitSnapshotEnvelope {
    let mut wids = wfs
        .iter()
        .map(|w| w.request_identity.as_str().to_owned())
        .collect::<Vec<_>>();
    wids.sort();
    let mut fps: Vec<String> = incs.iter().map(|i| i.fingerprint.to_wire()).collect();
    fps.sort();
    let mut env = CockpitSnapshotEnvelope {
        contract_schema: COCKPIT_DTO_CONTRACT_SCHEMA.to_owned(),
        identity_scheme: COCKPIT_DTO_IDENTITY_SCHEME.to_owned(),
        schema_blake3: COCKPIT_DTO_SCHEMA_BLAKE3.to_owned(),
        envelope_digest: snap.state_digest,
        fleet: project_fleet_status(snap, wfs, incs),
        workflow_identities: wids,
        incident_fingerprints: fps,
        rising_tide_receipts: rcpts.to_vec(),
    };
    env.envelope_digest = envelope_digest(&env);
    env
}
pub fn project_cockpit_stream_frame(
    prev: Option<&CockpitStreamCursor>,
    mode: StreamResumeMode,
    snap: &SdlcDataspaceSnapshot,
    wfs: &[CompiledWorkflow],
    incs: &[MnemeIncidentSignal],
    rcpts: &[RisingTideReceiptSummary],
) -> Result<CockpitStreamFrame, CockpitStreamError> {
    use CockpitStreamDelta as D;
    let cursor = CockpitStreamCursor {
        cluster_id: snap.cluster_id.clone(),
        epoch: snap.current_fence,
        sequence: snap.sequence,
        state_digest: snap.state_digest,
    };
    let (prev_state_digest, gap) = check_step(prev, &cursor, mode)?;
    let delta = if prev.is_none() || mode == StreamResumeMode::FullResync {
        D::FullSnapshot {
            claims: project_claims(snap),
            merge_train: project_merge_train(snap),
        }
    } else {
        D::Delta {
            events_advanced: gap,
        }
    };
    let envelope = project_cockpit_envelope(snap, wfs, incs, rcpts);
    let mut frame = CockpitStreamFrame {
        contract_schema: envelope.contract_schema.clone(),
        identity_scheme: envelope.identity_scheme.clone(),
        schema_blake3: envelope.schema_blake3.clone(),
        sequence: snap.sequence,
        prev_state_digest,
        frame_digest: snap.state_digest,
        cursor,
        envelope,
        drains: project_drains(snap),
        delta,
    };
    frame.frame_digest = frame_digest(&frame);
    Ok(frame)
}
pub fn verify_cockpit_stream_frame(
    f: &CockpitStreamFrame,
    prev: Option<&CockpitStreamCursor>,
) -> Result<(), CockpitStreamError> {
    use CockpitStreamDelta as D;
    use ProjectionError as E;
    use StreamResumeMode as M;
    if f.contract_schema != COCKPIT_DTO_CONTRACT_SCHEMA
        || f.identity_scheme != COCKPIT_DTO_IDENTITY_SCHEME
        || f.schema_blake3 != COCKPIT_DTO_SCHEMA_BLAKE3
    {
        return Err(E::ContractMetadataMismatch);
    }
    let (mode, adv) = match f.delta {
        D::FullSnapshot { .. } => (M::FullResync, None),
        D::Delta { events_advanced: a } => (M::Incremental, Some(a)),
    };
    let (c, env) = (&f.cursor, &f.envelope);
    let (exp_prev, gap) = check_step(prev, c, mode)?;
    if f.prev_state_digest != exp_prev
        || env.fleet.state_digest != c.state_digest
        || f.drains.state_digest != c.state_digest
    {
        return Err(E::StateDigestChainMismatch);
    }
    if adv.is_some_and(|a| prev.is_none() || a != gap)
        || f.sequence != c.sequence
        || env.fleet.sequence != c.sequence
    {
        let pseq = prev.map_or(c.sequence, |p| p.sequence);
        return Err(E::NonMonotonicSequence(pseq, env.fleet.sequence));
    }
    if env.fleet.cluster_id != c.cluster_id {
        return Err(E::ClusterMismatch);
    }
    if env.fleet.current_fence != c.epoch {
        return Err(E::EpochRegression(c.epoch, env.fleet.current_fence));
    }
    if env.envelope_digest != envelope_digest(env) {
        return Err(E::EnvelopeDigestMismatch);
    }
    if f.frame_digest != frame_digest(f) {
        return Err(E::FrameDigestMismatch);
    }
    Ok(())
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CockpitProllyFrame {
    pub frame: CockpitStreamFrame,
    pub prolly_root: ProllyStateRoot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prolly_diff: Option<ProllyMerkleDiffProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub world_channel: Option<OuroborosWorldChannelView>,
}
pub fn project_cockpit_prolly_frame(
    prev: Option<&CockpitStreamCursor>,
    prior_root: Option<&ProllyStateRoot>,
    mode: StreamResumeMode,
    snap: &SdlcDataspaceSnapshot,
    wfs: &[CompiledWorkflow],
    incs: &[MnemeIncidentSignal],
    rcpts: &[RisingTideReceiptSummary],
) -> Result<CockpitProllyFrame, WorldProllyProjectionError> {
    let frame = project_cockpit_stream_frame(prev, mode, snap, wfs, incs, rcpts)?;
    let prolly_root = project_snapshot_prolly_root(snap);
    let prolly_diff = match prior_root {
        Some(prior) => {
            let diff = diff_prolly_roots(prior, &prolly_root, Vec::new())?;
            verify_prolly_merkle_diff_proof(prior, &prolly_root, &diff)?;
            Some(diff)
        }
        None => None,
    };
    Ok(CockpitProllyFrame {
        frame,
        prolly_root,
        prolly_diff,
        world_channel: None,
    })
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
}
