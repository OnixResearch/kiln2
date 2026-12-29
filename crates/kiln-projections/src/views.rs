//! Stateless read-only operator projection views over Aspen & Lattice state.
use std::collections::BTreeMap;

use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::{Blake3Hex64, DrainOutcome, DrainStage, DrainStageStatus};
use kiln_lattice_compiler::{CompiledWorkflow, MnemeIncidentSignal};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::world_prolly::{
    ProllyStateRoot, WorldBranchHeadProjection, WorldProllyProjectionError,
    build_prolly_state_root, project_world_branch_head,
};

#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ProjectionError {
    #[error("snapshot cluster_id must not be empty")]
    EmptyClusterId,
    #[error("stream cluster_id mismatch")]
    ClusterMismatch,
    #[error("stream epoch regressed: previous={0}, next={1}")]
    EpochRegression(u64, u64),
    #[error("stream sequence must strictly increase: previous={0}, next={1}")]
    NonMonotonicSequence(u64, u64),
    #[error("stream state_digest chain mismatch")]
    StateDigestChainMismatch,
    #[error("envelope_digest mismatch")]
    EnvelopeDigestMismatch,
    #[error("frame_digest mismatch")]
    FrameDigestMismatch,
    #[error("stream cursor gap {0} exceeds watch-ring bound {1}")]
    CursorGapExceeded(u64, u64),
    #[error("stream contract metadata mismatch")]
    ContractMetadataMismatch,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetStatusView {
    pub schema: String,
    pub cluster_id: String,
    pub actor_id: String,
    pub sequence: u64,
    pub current_fence: u64,
    pub state_digest: Blake3Hex64,
    pub dataspace_snapshot_ref: String,
    pub assertion_count: usize,
    pub active_claim_count: usize,
    pub active_drain_count: usize,
    pub merge_verdict_count: usize,
    pub admitted_merge_count: usize,
    pub rejected_merge_count: usize,
    pub compiled_workflow_count: usize,
    pub incident_count: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimProjectionRow {
    pub claim_id: String,
    pub session_id: String,
    pub host: String,
    pub fence: u64,
    pub renewals: u32,
    pub expires_at_ms: u64,
    pub scopes: Vec<String>,
    pub touched_units: Vec<String>,
    pub purpose: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsSummaryView {
    pub schema: String,
    pub state_digest: Blake3Hex64,
    pub total_active: usize,
    pub by_host_counts: BTreeMap<String, usize>,
    pub claims: Vec<ClaimProjectionRow>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainProjectionRow {
    pub host: String,
    pub destination_host: String,
    pub plan_id: Blake3Hex64,
    pub outcome: DrainOutcome,
    pub ready_for_maintenance: bool,
    pub stage_status: BTreeMap<DrainStage, DrainStageStatus>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainStatusView {
    pub schema: String,
    pub state_digest: Blake3Hex64,
    pub drains: Vec<DrainProjectionRow>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainRow {
    pub change_id: String,
    pub admitted: bool,
    pub gate_digest: Blake3Hex64,
    pub reasons: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainStatusView {
    pub schema: String,
    pub state_digest: Blake3Hex64,
    pub admitted_count: usize,
    pub rejected_count: usize,
    pub verdicts: Vec<MergeTrainRow>,
}
pub fn project_fleet_status(
    s: &SdlcDataspaceSnapshot,
    wfs: &[CompiledWorkflow],
    incs: &[MnemeIncidentSignal],
) -> FleetStatusView {
    let admitted = s.merge_verdicts.values().filter(|v| v.admitted).count();
    FleetStatusView {
        schema: "kiln2.fleet-status.v1".to_owned(),
        cluster_id: s.cluster_id.clone(),
        actor_id: s.actor_id.clone(),
        sequence: s.sequence,
        current_fence: s.current_fence,
        state_digest: s.state_digest,
        dataspace_snapshot_ref: s.dataspace_snapshot_ref.clone(),
        assertion_count: s.assertion_count,
        active_claim_count: s.active_claims.len(),
        active_drain_count: s.host_drains.len(),
        merge_verdict_count: s.merge_verdicts.len(),
        admitted_merge_count: admitted,
        rejected_merge_count: s.merge_verdicts.len().saturating_sub(admitted),
        compiled_workflow_count: wfs.len(),
        incident_count: incs.len(),
    }
}
pub fn project_claims(s: &SdlcDataspaceSnapshot) -> ClaimsSummaryView {
    let mut by_host_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut claims = Vec::with_capacity(s.active_claims.len());
    let fmt = |c: &kiln_domain::ClaimScope| format!("{} {}", c.target, c.unit);
    for l in &s.active_claims {
        let count = by_host_counts.entry(l.holder.host.clone()).or_insert(0);
        *count = count.saturating_add(1);
        claims.push(ClaimProjectionRow {
            claim_id: l.id.0.clone(),
            session_id: l.holder.session_id.clone(),
            host: l.holder.host.clone(),
            fence: l.fence,
            renewals: l.renewals,
            expires_at_ms: l.expires_at_ms,
            scopes: l.scopes.iter().map(fmt).collect(),
            touched_units: l.touched_units.iter().map(fmt).collect(),
            purpose: l.purpose.clone(),
        });
    }
    claims.sort_by(|a, b| a.claim_id.cmp(&b.claim_id));
    ClaimsSummaryView {
        schema: "kiln2.claims-summary.v1".to_owned(),
        state_digest: s.state_digest,
        total_active: claims.len(),
        by_host_counts,
        claims,
    }
}
pub fn project_drains(s: &SdlcDataspaceSnapshot) -> DrainStatusView {
    let mut drains = Vec::with_capacity(s.host_drains.len());
    for d in s.host_drains.values() {
        drains.push(DrainProjectionRow {
            host: d.plan.host.clone(),
            destination_host: d.plan.destination_host.clone(),
            plan_id: d.plan.plan_id,
            outcome: d.outcome,
            ready_for_maintenance: d.ready_for_maintenance(),
            stage_status: d.stage_status.clone(),
        });
    }
    DrainStatusView {
        schema: "kiln2.drain-status.v1".to_owned(),
        state_digest: s.state_digest,
        drains,
    }
}
pub fn project_merge_train(s: &SdlcDataspaceSnapshot) -> MergeTrainStatusView {
    let mut verdicts = Vec::with_capacity(s.merge_verdicts.len());
    for v in s.merge_verdicts.values() {
        verdicts.push(MergeTrainRow {
            change_id: v.change_id.clone(),
            admitted: v.admitted,
            gate_digest: v.gate_digest,
            reasons: v.reasons.clone(),
        });
    }
    let admitted_count = verdicts.iter().filter(|v| v.admitted).count();
    MergeTrainStatusView {
        schema: "kiln2.merge-train-status.v1".to_owned(),
        state_digest: s.state_digest,
        admitted_count,
        rejected_count: verdicts.len().saturating_sub(admitted_count),
        verdicts,
    }
}
pub fn project_snapshot_prolly_root(s: &SdlcDataspaceSnapshot) -> ProllyStateRoot {
    let mut entries = BTreeMap::new();
    for l in &s.active_claims {
        let key = format!("claim/{}", l.id.0);
        let val = format!(
            "{}:{}:{}:{}",
            l.holder.host, l.holder.session_id, l.fence, l.expires_at_ms
        );
        entries.insert(key, val);
    }
    for d in s.host_drains.values() {
        let key = format!("drain/{}", d.plan.host);
        let val = format!(
            "{}:{:?}:{}",
            d.plan.destination_host,
            d.outcome,
            d.ready_for_maintenance()
        );
        entries.insert(key, val);
    }
    for v in s.merge_verdicts.values() {
        let key = format!("merge/{}", v.change_id);
        let val = format!("{}:{}", v.admitted, v.gate_digest);
        entries.insert(key, val);
    }
    build_prolly_state_root(&format!("sdlc/{}", s.cluster_id), &entries)
}
pub fn project_merge_train_prolly_batch(
    s: &SdlcDataspaceSnapshot,
    batch_branch: &str,
    generation: u64,
    proposer_id: &str,
    prior: Option<&WorldBranchHeadProjection>,
) -> Result<WorldBranchHeadProjection, WorldProllyProjectionError> {
    let root = project_snapshot_prolly_root(s);
    let merge_parents: Vec<Blake3Hex64> =
        s.merge_verdicts.values().map(|v| v.gate_digest).collect();
    project_world_branch_head(
        prior,
        batch_branch,
        generation,
        proposer_id,
        &merge_parents,
        root,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;

    use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor};
    use kiln_domain::{
        Blake3Hex64, ClaimRequest, ClaimScope, FleetDisruptionBudget, HolderId, HostDrainRequest,
        MergeTrainEntry, MergeTrainInput, evaluate_merge_gate,
    };

    use super::*;
    use crate::cockpit::{
        COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_SCHEMA_BLAKE3, ReceiptVerdict,
        RisingTideReceiptSummary, VerificationClass, project_cockpit_envelope,
    };

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn projections_are_deterministic_and_reflect_aspen_state() -> TestResult {
        let mut actor = SdlcDataspaceActor::new("onix-prod", "kiln2-authority", 7)?;

        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-projections".to_owned(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-1".to_owned(),
                host: "aspen1".to_owned(),
            },
            scopes,
            purpose: "build projections".to_owned(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;

        actor.apply(SdlcCommand::StartDrain(HostDrainRequest {
            host: "aspen1".to_owned(),
            destination_host: "aspen2".to_owned(),
            reason: "planned maintenance".to_owned(),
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

        let verdict = evaluate_merge_gate(&MergeTrainInput {
            entry: MergeTrainEntry {
                change_id: "chg-01".to_owned(),
                repo: "OnixResearch/kiln2".to_owned(),
                head_digest: Blake3Hex64::hash_bytes(b"head-01"),
                priority: 1,
            },
            changed_files: vec!["README.md".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;
        actor.apply(SdlcCommand::RecordMergeVerdict(verdict))?;

        let snap = actor.snapshot();
        let fleet = project_fleet_status(&snap, &[], &[]);
        assert_eq!(fleet.active_claim_count, 1);
        assert_eq!(fleet.active_drain_count, 1);
        assert_eq!(fleet.admitted_merge_count, 1);
        assert_eq!(fleet.rejected_merge_count, 0);

        let claims = project_claims(&snap);
        assert_eq!(claims.total_active, 1);
        assert_eq!(claims.by_host_counts.get("aspen1"), Some(&1));

        let drains = project_drains(&snap);
        assert_eq!(drains.drains.len(), 1);
        assert!(
            drains
                .drains
                .first()
                .is_some_and(|d| !d.ready_for_maintenance)
        );

        let train = project_merge_train(&snap);
        assert_eq!(train.admitted_count, 1);

        let receipt = RisingTideReceiptSummary {
            receipt_blake3: Blake3Hex64::hash_bytes(b"receipt-1").to_hex(),
            generation_blake3: Blake3Hex64::hash_bytes(b"gen-1").to_hex(),
            verification_class: VerificationClass::FreshPhysicalHost,
            verdict: ReceiptVerdict::Pass,
            non_claims: vec!["observation does not prove external side effects".to_owned()],
            host: Some("aspen2".to_owned()),
            aspen_uri: None,
        };
        let env_a = project_cockpit_envelope(&snap, &[], &[], std::slice::from_ref(&receipt));
        let env_b = project_cockpit_envelope(&snap, &[], &[], &[receipt]);
        assert_eq!(env_a, env_b);
        assert_eq!(env_a.contract_schema, COCKPIT_DTO_CONTRACT_SCHEMA);
        assert_eq!(env_a.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);
        Ok(())
    }
}
