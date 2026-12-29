//! Stateless read-only operator projection views over Aspen & Lattice state.
// r[impl kiln2.triad_native.epistemic_cockpit_factory_projection]
use std::collections::BTreeMap;

use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::{Blake3Hex64, DrainOutcome, DrainStage, DrainStageStatus, contains_secret_token};
use kiln_lattice_compiler::{CompiledWorkflow, MnemeIncidentSignal};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::world_prolly::{
    ProllyStateRoot, WorldBranchHeadProjection, WorldProllyProjectionError,
    build_prolly_state_root, project_world_branch_head,
};
use crate::{copy_enum, def_fns, dto, guard_err, hash_domain, hash_nul, hash_tag, hash_usize, mk};

pub const FACTORY_EPISTEMIC_PROJECTION_SCHEMA: &str = "kiln2.factory-epistemic-projection.v1";
pub const REQUIRED_SHADOW_PARITY_DOMAINS: [ShadowParityDomain; 5] = [
    ShadowParityDomain::Claims,
    ShadowParityDomain::HostDrains,
    ShadowParityDomain::MergeTrain,
    ShadowParityDomain::CockpitGuiDtos,
    ShadowParityDomain::CairnLifecycle,
];
macro_rules! proj_err { ($($v:ident $(($($t:ty),*))? => $m:literal),* $(,)?) => { #[derive(Clone, Debug, Eq, PartialEq, Error)] pub enum ProjectionError { $(#[error($m)] $v $(($($t),*))?,)* } }; }
proj_err! {
    EmptyClusterId => "snapshot cluster_id must not be empty", ClusterMismatch => "stream cluster_id mismatch",
    EpochRegression(u64, u64) => "stream epoch regressed: previous={0}, next={1}", NonMonotonicSequence(u64, u64) => "stream sequence must strictly increase: previous={0}, next={1}",
    StateDigestChainMismatch => "stream state_digest chain mismatch", EnvelopeDigestMismatch => "envelope_digest mismatch", FrameDigestMismatch => "frame_digest mismatch",
    CursorGapExceeded(u64, u64) => "stream cursor gap {0} exceeds watch-ring bound {1}", ContractMetadataMismatch => "stream contract metadata mismatch",
    InvalidDigest(String) => "invalid or placeholder BLAKE3 digest: {0}", EmptyNonClaims => "non_claims must be non-empty and non-blank",
    SecretDetected => "secret-bearing projection payload rejected", MaskedParityDivergence(String) => "masked or incomplete 5-domain shadow-parity divergence: {0}",
    InvalidFactoryTelemetry(String) => "invalid factory epistemic telemetry: {0}", ProjectionDigestMismatch => "factory projection digest mismatch",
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
copy_enum! {
    #[derive(Ord, PartialOrd)] pub CairnWaveState { Pending, Active, Verified, Landed, Blocked }
    #[derive(Ord, PartialOrd)] pub ShadowParityDomain { Claims, HostDrains, MergeTrain, CockpitGuiDtos, CairnLifecycle }
}
dto! {
    pub CairnWaveInput { pub wave_id: String, pub change_id: String, pub status: CairnWaveState, pub dependencies_ready: bool, pub receipt_wire: String }
    pub CairnWaveStatusRow { pub wave_id: String, pub change_id: String, pub status: CairnWaveState, pub dependencies_ready: bool, pub receipt_digest: Blake3Hex64 }
    pub LatticeRoundInput { pub instance_id: String, pub round: u32, pub max_observed_failure_retries: u8, pub budget_spent_units: u64, pub budget_limit_units: u64, pub event_head_wire: String }
    pub LatticeRoundStatusRow { pub instance_id: String, pub round: u32, pub max_observed_failure_retries: u8, pub budget_spent_units: u64, pub budget_limit_units: u64, pub event_head_digest: Blake3Hex64 }
    pub TcbApprovalQueueInput { pub approval_id: String, pub change_id: String, pub proposal_wire: String, pub attestation_required: String, pub tcb_paths: Vec<String>, pub pending: bool }
    pub TcbApprovalQueueRow { pub approval_id: String, pub change_id: String, pub proposal_digest: Blake3Hex64, pub attestation_required: String, pub tcb_paths: Vec<String>, pub pending: bool }
    pub ShadowParityDiffInput { pub domain: ShadowParityDomain, pub primary_host: String, pub secondary_host: String, pub primary_wire: String, pub secondary_wire: String, pub divergent_keys: Vec<String> }
    pub ShadowParityDomainDiff { pub domain: ShadowParityDomain, pub primary_host: String, pub secondary_host: String, pub primary_digest: Blake3Hex64, pub secondary_digest: Blake3Hex64, pub divergent_keys: Vec<String> }
    pub MnemeEpistemicInput { pub scope: String, pub consistent: bool, pub active_compiled_guards: u32, pub diagnostic_count: u32, pub snapshot_wire: String }
    pub MnemeEpistemicStatus { pub scope: String, pub consistent: bool, pub active_compiled_guards: u32, pub diagnostic_count: u32, pub snapshot_digest: Blake3Hex64 }
    pub FactoryEpistemicInput { pub cairn_waves: Vec<CairnWaveInput>, pub lattice_rounds: Vec<LatticeRoundInput>, pub tcb_approvals: Vec<TcbApprovalQueueInput>, pub shadow_parity_diffs: Vec<ShadowParityDiffInput>, pub mneme: MnemeEpistemicInput, pub non_claims: Vec<String> }
    pub FactoryEpistemicProjection { pub schema: String, pub cairn_waves: Vec<CairnWaveStatusRow>, pub lattice_rounds: Vec<LatticeRoundStatusRow>, pub tcb_approvals: Vec<TcbApprovalQueueRow>, pub shadow_parity_diffs: Vec<ShadowParityDomainDiff>, pub divergent_domain_count: usize, pub mneme: MnemeEpistemicStatus, pub non_claims: Vec<String>, pub projection_digest: Blake3Hex64 }
}
def_fns! {
    pub fn project_fleet_status(s: &SdlcDataspaceSnapshot, wfs: &[CompiledWorkflow], incs: &[MnemeIncidentSignal]) -> FleetStatusView { let admitted = s.merge_verdicts.values().filter(|v| v.admitted).count(); mk! { FleetStatusView { schema: "kiln2.fleet-status.v1".into(), cluster_id: s.cluster_id.clone(), actor_id: s.actor_id.clone(), sequence: s.sequence, current_fence: s.current_fence, state_digest: s.state_digest, dataspace_snapshot_ref: s.dataspace_snapshot_ref.clone(), assertion_count: s.assertion_count, active_claim_count: s.active_claims.len(), active_drain_count: s.host_drains.len(), merge_verdict_count: s.merge_verdicts.len(), admitted_merge_count: admitted, rejected_merge_count: s.merge_verdicts.len().saturating_sub(admitted), compiled_workflow_count: wfs.len(), incident_count: incs.len() } } }
    pub fn project_claims(s: &SdlcDataspaceSnapshot) -> ClaimsSummaryView { let (mut by_host_counts, mut claims, fmt) = (BTreeMap::new(), Vec::with_capacity(s.active_claims.len()), |c: &kiln_domain::ClaimScope| format!("{} {}", c.target, c.unit)); for l in &s.active_claims { let c = by_host_counts.entry(l.holder.host.clone()).or_insert(0usize); *c = c.saturating_add(1); claims.push(mk! { ClaimProjectionRow { claim_id: l.id.0.clone(), session_id: l.holder.session_id.clone(), host: l.holder.host.clone(), fence: l.fence, renewals: l.renewals, expires_at_ms: l.expires_at_ms, scopes: l.scopes.iter().map(fmt).collect(), touched_units: l.touched_units.iter().map(fmt).collect(), purpose: l.purpose.clone() } }); } claims.sort_by(|a, b| a.claim_id.cmp(&b.claim_id)); mk! { ClaimsSummaryView { schema: "kiln2.claims-summary.v1".into(), state_digest: s.state_digest, total_active: claims.len(), by_host_counts, claims } } }
    pub fn project_drains(s: &SdlcDataspaceSnapshot) -> DrainStatusView { let drains = s.host_drains.values().map(|d| mk! { DrainProjectionRow { host: d.plan.host.clone(), destination_host: d.plan.destination_host.clone(), plan_id: d.plan.plan_id, outcome: d.outcome, ready_for_maintenance: d.ready_for_maintenance(), stage_status: d.stage_status.clone() } }).collect(); mk! { DrainStatusView { schema: "kiln2.drain-status.v1".into(), state_digest: s.state_digest, drains } } }
    pub fn project_merge_train(s: &SdlcDataspaceSnapshot) -> MergeTrainStatusView { let verdicts: Vec<_> = s.merge_verdicts.values().map(|v| mk! { MergeTrainRow { change_id: v.change_id.clone(), admitted: v.admitted, gate_digest: v.gate_digest, reasons: v.reasons.clone() } }).collect(); let admitted_count = verdicts.iter().filter(|v| v.admitted).count(); mk! { MergeTrainStatusView { schema: "kiln2.merge-train-status.v1".into(), state_digest: s.state_digest, admitted_count, rejected_count: verdicts.len().saturating_sub(admitted_count), verdicts } } }
    pub fn project_snapshot_prolly_root(s: &SdlcDataspaceSnapshot) -> ProllyStateRoot { let mut e = BTreeMap::new(); for l in &s.active_claims { e.insert(format!("claim/{}", l.id.0), format!("{}:{}:{}:{}", l.holder.host, l.holder.session_id, l.fence, l.expires_at_ms)); } for d in s.host_drains.values() { e.insert(format!("drain/{}", d.plan.host), format!("{}:{:?}:{}", d.plan.destination_host, d.outcome, d.ready_for_maintenance())); } for v in s.merge_verdicts.values() { e.insert(format!("merge/{}", v.change_id), format!("{}:{}", v.admitted, v.gate_digest)); } build_prolly_state_root(&format!("sdlc/{}", s.cluster_id), &e) }
    pub fn project_merge_train_prolly_batch(s: &SdlcDataspaceSnapshot, batch_branch: &str, generation: u64, proposer_id: &str, prior: Option<&WorldBranchHeadProjection>) -> Result<WorldBranchHeadProjection, WorldProllyProjectionError> { let mp: Vec<_> = s.merge_verdicts.values().map(|v| v.gate_digest).collect(); project_world_branch_head(prior, batch_branch, generation, proposer_id, &mp, project_snapshot_prolly_root(s)) }
    pub(crate) fn parse_wire_b3(raw: &str, label: &str) -> Result<Blake3Hex64, ProjectionError> { Blake3Hex64::parse_non_placeholder_wire(raw.trim()).map_err(|_| ProjectionError::InvalidDigest(label.into())) }
    pub(crate) fn check_clean_text(s: &str, label: &str) -> Result<String, ProjectionError> { if contains_secret_token(s) { return Err(ProjectionError::SecretDetected); } let t = s.trim(); if t.is_empty() || t.contains(concat!("/", "home", "/")) || t.contains(concat!("/", "Users", "/")) { return Err(ProjectionError::InvalidFactoryTelemetry(label.into())); } Ok(t.into()) }
    pub(crate) fn check_non_claims(nc: &[String]) -> Result<Vec<String>, ProjectionError> { if nc.is_empty() { return Err(ProjectionError::EmptyNonClaims); } let mut out = Vec::with_capacity(nc.len()); for s in nc { if contains_secret_token(s) { return Err(ProjectionError::SecretDetected); } let t = s.trim(); if t.is_empty() { return Err(ProjectionError::EmptyNonClaims); } out.push(t.into()); } Ok(out) }
    fn check_non_ph(d: Blake3Hex64, label: &str) -> Result<(), ProjectionError> { if d.is_repeated_byte_placeholder() { return Err(ProjectionError::InvalidDigest(label.into())); } Ok(()) }
    fn factory_digest(p: &FactoryEpistemicProjection) -> Blake3Hex64 { hash_domain(b"kiln2.factory-epistemic-projection.v1\0", |h| { hash_nul(h, &p.schema); hash_usize(h, p.cairn_waves.len()); for w in &p.cairn_waves { hash_nul(h, &w.wave_id); hash_nul(h, &w.change_id); h.update(&[w.status as u8, u8::from(w.dependencies_ready)]); h.update(w.receipt_digest.as_bytes()); } hash_usize(h, p.lattice_rounds.len()); for r in &p.lattice_rounds { hash_nul(h, &r.instance_id); hash_tag(h, &r.round.to_le_bytes(), &[r.max_observed_failure_retries]); hash_tag(h, &r.budget_spent_units.to_le_bytes(), &r.budget_limit_units.to_le_bytes()); h.update(r.event_head_digest.as_bytes()); } hash_usize(h, p.tcb_approvals.len()); for a in &p.tcb_approvals { hash_nul(h, &a.approval_id); hash_nul(h, &a.change_id); hash_nul(h, &a.attestation_required); h.update(&[u8::from(a.pending)]); h.update(a.proposal_digest.as_bytes()); hash_usize(h, a.tcb_paths.len()); for tp in &a.tcb_paths { hash_nul(h, tp); } } hash_usize(h, p.shadow_parity_diffs.len()); for d in &p.shadow_parity_diffs { h.update(&[d.domain as u8]); hash_nul(h, &d.primary_host); hash_nul(h, &d.secondary_host); h.update(d.primary_digest.as_bytes()); h.update(d.secondary_digest.as_bytes()); hash_usize(h, d.divergent_keys.len()); for k in &d.divergent_keys { hash_nul(h, k); } } hash_nul(h, &p.mneme.scope); h.update(&[u8::from(p.mneme.consistent)]); hash_tag(h, &p.mneme.active_compiled_guards.to_le_bytes(), &p.mneme.diagnostic_count.to_le_bytes()); h.update(p.mneme.snapshot_digest.as_bytes()); hash_usize(h, p.non_claims.len()); for nc in &p.non_claims { hash_nul(h, nc); } }) }
    fn check_parity_rows(diffs: &[ShadowParityDomainDiff]) -> Result<usize, ProjectionError> { guard_err! { (diffs.len() == 5 && diffs.iter().map(|d| d.domain).eq(REQUIRED_SHADOW_PARITY_DOMAINS), ProjectionError::MaskedParityDivergence("exact 5-domain coverage required".into())) }; let mut div_n = 0usize; for d in diffs { check_clean_text(&d.primary_host, "parity.primary_host")?; check_clean_text(&d.secondary_host, "parity.secondary_host")?; guard_err! { (d.primary_host != d.secondary_host, ProjectionError::MaskedParityDivergence("identical primary/secondary host".into())) }; check_non_ph(d.primary_digest, "parity.primary")?; check_non_ph(d.secondary_digest, "parity.secondary")?; for k in &d.divergent_keys { check_clean_text(k, "parity.key")?; } let div = d.primary_digest != d.secondary_digest; guard_err! { (div != d.divergent_keys.is_empty(), ProjectionError::MaskedParityDivergence("unmasked divergence invariant violated".into())) }; div_n = div_n.saturating_add(usize::from(div)); } Ok(div_n) }
    pub fn project_factory_epistemic(inp: &FactoryEpistemicInput) -> Result<FactoryEpistemicProjection, ProjectionError> { let non_claims = check_non_claims(&inp.non_claims)?; let mut cairn_waves = Vec::with_capacity(inp.cairn_waves.len()); for w in &inp.cairn_waves { cairn_waves.push(mk! { CairnWaveStatusRow { wave_id: check_clean_text(&w.wave_id, "wave_id")?, change_id: check_clean_text(&w.change_id, "change_id")?, status: w.status, dependencies_ready: w.dependencies_ready, receipt_digest: parse_wire_b3(&w.receipt_wire, "wave.receipt")? } }); } cairn_waves.sort_by(|a, b| a.wave_id.cmp(&b.wave_id).then_with(|| a.change_id.cmp(&b.change_id))); let mut lattice_rounds = Vec::with_capacity(inp.lattice_rounds.len()); for r in &inp.lattice_rounds { guard_err! { (r.round > 0 && r.max_observed_failure_retries <= 2 && r.budget_limit_units > 0 && r.budget_spent_units <= r.budget_limit_units, ProjectionError::InvalidFactoryTelemetry("lattice round bounds".into())) }; lattice_rounds.push(mk! { LatticeRoundStatusRow { instance_id: check_clean_text(&r.instance_id, "instance_id")?, round: r.round, max_observed_failure_retries: r.max_observed_failure_retries, budget_spent_units: r.budget_spent_units, budget_limit_units: r.budget_limit_units, event_head_digest: parse_wire_b3(&r.event_head_wire, "round.event_head")? } }); } lattice_rounds.sort_by(|a, b| a.instance_id.cmp(&b.instance_id).then_with(|| a.round.cmp(&b.round))); let mut tcb_approvals = Vec::with_capacity(inp.tcb_approvals.len()); for a in &inp.tcb_approvals { guard_err! { (!a.tcb_paths.is_empty(), ProjectionError::InvalidFactoryTelemetry("empty tcb_paths".into())) }; let mut tcb_paths: Vec<String> = a.tcb_paths.iter().map(|p| check_clean_text(p, "tcb_path")).collect::<Result<_, _>>()?; tcb_paths.sort(); tcb_paths.dedup(); tcb_approvals.push(mk! { TcbApprovalQueueRow { approval_id: check_clean_text(&a.approval_id, "approval_id")?, change_id: check_clean_text(&a.change_id, "change_id")?, proposal_digest: parse_wire_b3(&a.proposal_wire, "tcb.proposal")?, attestation_required: check_clean_text(&a.attestation_required, "attestation_required")?, tcb_paths, pending: a.pending } }); } tcb_approvals.sort_by(|a, b| a.approval_id.cmp(&b.approval_id).then_with(|| a.change_id.cmp(&b.change_id))); let mut shadow_parity_diffs = Vec::with_capacity(inp.shadow_parity_diffs.len()); for d in &inp.shadow_parity_diffs { let mut divergent_keys: Vec<String> = d.divergent_keys.iter().map(|k| check_clean_text(k, "parity.key")).collect::<Result<_, _>>()?; divergent_keys.sort(); divergent_keys.dedup(); shadow_parity_diffs.push(mk! { ShadowParityDomainDiff { domain: d.domain, primary_host: check_clean_text(&d.primary_host, "parity.primary_host")?, secondary_host: check_clean_text(&d.secondary_host, "parity.secondary_host")?, primary_digest: parse_wire_b3(&d.primary_wire, "parity.primary")?, secondary_digest: parse_wire_b3(&d.secondary_wire, "parity.secondary")?, divergent_keys } }); } shadow_parity_diffs.sort_by_key(|d| d.domain); let divergent_domain_count = check_parity_rows(&shadow_parity_diffs)?; guard_err! { (inp.mneme.consistent == (inp.mneme.diagnostic_count == 0), ProjectionError::InvalidFactoryTelemetry("mneme consistency/diagnostic mismatch".into())) }; let mneme = mk! { MnemeEpistemicStatus { scope: check_clean_text(&inp.mneme.scope, "mneme.scope")?, consistent: inp.mneme.consistent, active_compiled_guards: inp.mneme.active_compiled_guards, diagnostic_count: inp.mneme.diagnostic_count, snapshot_digest: parse_wire_b3(&inp.mneme.snapshot_wire, "mneme.snapshot")? } }; let mut out = mk! { FactoryEpistemicProjection { schema: FACTORY_EPISTEMIC_PROJECTION_SCHEMA.into(), cairn_waves, lattice_rounds, tcb_approvals, shadow_parity_diffs, divergent_domain_count, mneme, non_claims, projection_digest: Blake3Hex64::hash_bytes(b"pending") } }; out.projection_digest = factory_digest(&out); Ok(out) }
    pub fn verify_factory_epistemic_projection(p: &FactoryEpistemicProjection) -> Result<(), ProjectionError> { guard_err! { (p.schema == FACTORY_EPISTEMIC_PROJECTION_SCHEMA, ProjectionError::ContractMetadataMismatch) }; check_non_claims(&p.non_claims)?; for w in &p.cairn_waves { check_clean_text(&w.wave_id, "wave_id")?; check_clean_text(&w.change_id, "change_id")?; check_non_ph(w.receipt_digest, "wave.receipt")?; } for r in &p.lattice_rounds { check_clean_text(&r.instance_id, "instance_id")?; guard_err! { (r.round > 0 && r.max_observed_failure_retries <= 2 && r.budget_limit_units > 0 && r.budget_spent_units <= r.budget_limit_units, ProjectionError::InvalidFactoryTelemetry("lattice round bounds".into())) }; check_non_ph(r.event_head_digest, "round.event_head")?; } for a in &p.tcb_approvals { check_clean_text(&a.approval_id, "approval_id")?; check_clean_text(&a.change_id, "change_id")?; check_clean_text(&a.attestation_required, "attestation_required")?; check_non_ph(a.proposal_digest, "tcb.proposal")?; guard_err! { (!a.tcb_paths.is_empty(), ProjectionError::InvalidFactoryTelemetry("empty tcb_paths".into())) }; for tp in &a.tcb_paths { check_clean_text(tp, "tcb_path")?; } } let div_n = check_parity_rows(&p.shadow_parity_diffs)?; check_clean_text(&p.mneme.scope, "mneme.scope")?; check_non_ph(p.mneme.snapshot_digest, "mneme.snapshot")?; guard_err! { (div_n == p.divergent_domain_count, ProjectionError::MaskedParityDivergence("divergent_domain_count mismatch".into())), (p.mneme.consistent == (p.mneme.diagnostic_count == 0), ProjectionError::InvalidFactoryTelemetry("mneme consistency/diagnostic mismatch".into())), (p.projection_digest == factory_digest(p), ProjectionError::ProjectionDigestMismatch) }; Ok(()) }
    pub fn default_factory_epistemic_input(s: &SdlcDataspaceSnapshot) -> FactoryEpistemicInput { let w = |tag: &[u8]| hash_domain(tag, |h| { h.update(s.state_digest.as_bytes()); hash_nul(h, &s.cluster_id); }).to_wire(); let shadow_parity_diffs = REQUIRED_SHADOW_PARITY_DOMAINS.into_iter().map(|domain| { let d = hash_domain(b"kiln2.parity-domain.v1\0", |h| { h.update(&[domain as u8]); h.update(s.state_digest.as_bytes()); }).to_wire(); mk! { ShadowParityDiffInput { domain, primary_host: "britton-desktop".into(), secondary_host: "aspen3".into(), primary_wire: d.clone(), secondary_wire: d, divergent_keys: Vec::new() } } }).collect(); mk! { FactoryEpistemicInput { cairn_waves: vec![mk! { CairnWaveInput { wave_id: "wave-11".into(), change_id: "factory-single-pane-epistemic-cockpit".into(), status: CairnWaveState::Active, dependencies_ready: true, receipt_wire: w(b"kiln2.wave-11.v1\0") } }], lattice_rounds: vec![mk! { LatticeRoundInput { instance_id: format!("lattice-{}", s.cluster_id), round: 1, max_observed_failure_retries: 0, budget_spent_units: 1, budget_limit_units: 10, event_head_wire: w(b"kiln2.lattice-round.v1\0") } }], tcb_approvals: Vec::new(), shadow_parity_diffs, mneme: mk! { MnemeEpistemicInput { scope: "project:kiln2-architecture".into(), consistent: true, active_compiled_guards: 5, diagnostic_count: 0, snapshot_wire: w(b"kiln2.mneme.v1\0") } }, non_claims: vec!["single-node factory epistemic projection does not prove remote host liveness or grant write authority".into()] } } }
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
