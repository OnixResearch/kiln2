//! Pure `#![no_std]` Anti-Goodhart Recursive Self-Improvement (RSI) Promotion Gate backed by
//! `campaign-core`, [`crate::ouroboros`], and [`crate::ouroboros::EvidenceReceiptPort`].

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use campaign_core::{
    AdmissionRule, CAMPAIGN_SCHEMA_VERSION, CampaignAdmission, CampaignError, CandidateRecord,
    DuplicateCandidateRule, ExplorationBounds, FrontierDynamics, GuidanceRecord, Id, IdKind,
    NextDecision, PolicyImplementation, ProjectionBinding, ResourceAmount, RootMoment,
    SelectionCountDecay, SelectionMode, SelectionProfile, SelectionRequest, StoppingRule,
    admit_campaign, admit_candidates, admit_guidance, apply_control_event, derive_id, reconstruct,
};
use serde::{Deserialize, Serialize};

use crate::capabilities::{Blake3Hex64, domain_hash_parts};
use crate::ouroboros::{
    EvidenceReceipt, EvidenceReceiptError, EvidenceReceiptPort, OuroborosCandidate, OuroborosError,
    OuroborosVerdict, evaluate_ouroboros_proposal,
};
use crate::{def_fns, dto, err_enum, mk};

pub const RSI_PROMOTION_SCHEMA: &str = "kiln2.rsi-anti-goodhart.v1";
pub const MIN_PAIRED_SEEDS: usize = 3;
pub const REQUIRED_MUTANT_KILL_BPS: u16 = 10_000;

dto! {
    #[derive(Copy)]
    pub struct RsiMetricsVector { pub shipped_prod_loc: u64, pub vein_duplicate_groups: u64, pub eval_p95_micros: u64, pub preserves_wire_bytes: u64 }
    #[derive(Copy)]
    pub struct PairedTrialSample { pub seed: u64, pub baseline: RsiMetricsVector, pub candidate: RsiMetricsVector }
    pub struct RsiVerificationEvidence {
        pub octet_no_weaker_drift: bool, pub mutant_kill_rate_bps: u16, pub sealed_holdout_bao_root: Blake3Hex64,
        pub sealed_holdout_passed: bool, pub stage1_bao_root: Blake3Hex64, pub stage2_bao_root: Blake3Hex64,
    }
    pub struct AntiGoodhartRsiInput {
        pub campaign_tag: String, pub ouroboros: OuroborosCandidate,
        pub evidence: RsiVerificationEvidence, pub paired_trials: Vec<PairedTrialSample>,
    }
    pub struct RsiPromotionVerdict {
        pub schema: String, pub campaign_candidate_id: Blake3Hex64, pub promoted: bool,
        pub pareto: ParetoVerdict, pub reasons: Vec<String>, pub verdict_digest: Blake3Hex64,
        pub non_claims: Vec<String>,
    }
    pub struct RsiFrontierCandidate { pub candidate_tag: String, pub rank_score: i64 }
    pub struct RsiFrontierPlan { pub campaign_id_hex: String, pub role_projection_id_hex: String, pub selected_candidate_id_hex: Option<String>, pub planned_count: usize }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "pareto", rename_all = "snake_case")]
pub enum ParetoVerdict {
    StrictlyDominates { improved_axes: Vec<String> },
    NoImprovementOrNoise,
    Regressed { seed: u64, axis: String },
}
err_enum! {
    pub enum RsiError {
        #[error("campaign_tag must not be empty")] EmptyCampaignTag,
        #[error("ouroboros proposal validation error: {0}")] Ouroboros(#[from] OuroborosError),
        #[error("campaign-core frontier error: {0:?}")] Campaign(#[from] CampaignError),
    }
}
def_fns! {
    impl RsiPromotionVerdict {
        pub fn to_evidence_receipt(&self, port: &impl EvidenceReceiptPort, parent: Option<Blake3Hex64>) -> Result<EvidenceReceipt, EvidenceReceiptError> {
            port.attest_receipt(&self.schema, parent, self.verdict_digest, self.promoted, &self.non_claims)
        }
    }
    pub fn verify_ouroboros_rsi_evidence_chain(port: &impl EvidenceReceiptPort, ouroboros: &OuroborosVerdict, rsi: &RsiPromotionVerdict) -> Result<Blake3Hex64, EvidenceReceiptError> {
        let parent = ouroboros.to_evidence_receipt(port, None)?;
        let child = rsi.to_evidence_receipt(port, Some(parent.receipt_digest))?;
        port.verify_lineage(&[parent, child])
    }
    type RsiAxis = (&'static str, fn(&RsiMetricsVector) -> u64);
    const RSI_AXES: [RsiAxis; 4] = [("shipped_prod_loc", |v| v.shipped_prod_loc), ("vein_duplicate_groups", |v| v.vein_duplicate_groups), ("eval_p95_micros", |v| v.eval_p95_micros), ("preserves_wire_bytes", |v| v.preserves_wire_bytes)];
    pub fn evaluate_pareto_dominance(trials: &[PairedTrialSample]) -> ParetoVerdict {
        if trials.len() < MIN_PAIRED_SEEDS { return ParetoVerdict::NoImprovementOrNoise; }
        for s in trials { if let Some((axis, _)) = RSI_AXES.iter().find(|(_, f)| f(&s.candidate) > f(&s.baseline)) { return ParetoVerdict::Regressed { seed: s.seed, axis: (*axis).into() }; } }
        let improved_axes: Vec<String> = RSI_AXES.iter().filter(|(_, f)| trials.iter().all(|t| f(&t.candidate) < f(&t.baseline))).map(|(axis, _)| (*axis).into()).collect();
        if improved_axes.is_empty() { ParetoVerdict::NoImprovementOrNoise } else { ParetoVerdict::StrictlyDominates { improved_axes } }
    }
    fn collect_evidence_failures(i: &AntiGoodhartRsiInput, p: &ParetoVerdict, rs: &mut Vec<String>) {
        let e = &i.evidence;
        for (bad, msg) in [(!e.octet_no_weaker_drift, "Octet semantic drift check reported weaker preconditions/checks"), (!e.sealed_holdout_passed, "sealed out-of-band holdout oracle failed"), (e.stage1_bao_root != e.stage2_bao_root, "double-bootstrap Bao fixed-point mismatch (stage1 != stage2)")] {
            if bad { rs.push(msg.into()); }
        }
        if e.mutant_kill_rate_bps < REQUIRED_MUTANT_KILL_BPS { rs.push(format!("mutant kill rate {} bps below required {REQUIRED_MUTANT_KILL_BPS} bps", e.mutant_kill_rate_bps)); }
        if i.paired_trials.len() < MIN_PAIRED_SEEDS { rs.push(format!("paired trial count {} below required minimum {MIN_PAIRED_SEEDS}", i.paired_trials.len())); }
        match p {
            ParetoVerdict::StrictlyDominates { .. } => {}
            ParetoVerdict::NoImprovementOrNoise => rs.push("candidate failed to strictly Pareto-dominate baseline across all seeds".into()),
            ParetoVerdict::Regressed { seed, axis } => rs.push(format!("Pareto regression on axis `{axis}` at seed {seed}")),
        }
    }
    // r[impl kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation]
    pub fn evaluate_anti_goodhart_rsi_gate(input: &AntiGoodhartRsiInput) -> Result<RsiPromotionVerdict, RsiError> {
        let tag = input.campaign_tag.trim(); if tag.is_empty() { return Err(RsiError::EmptyCampaignTag); }
        let (ouro, pareto, mut reasons) = (evaluate_ouroboros_proposal(&input.ouroboros)?, evaluate_pareto_dominance(&input.paired_trials), Vec::new());
        if !ouro.decision.is_autonomous_admitted() { reasons.push("Ouroboros constitutional gate did not admit autonomous merge".into()); }
        collect_evidence_failures(input, &pareto, &mut reasons);
        let head = mk! { Id { kind: IdKind::Head, digest: *input.ouroboros.candidate_gen.as_bytes() } };
        let _ = campaign_core::select_production_policy(&PolicyImplementation::ProductionCompiled { policy_id: derive_id(IdKind::Policy, tag.as_bytes(), &[head]) })?;
        let strict = matches!(pareto, ParetoVerdict::StrictlyDominates { .. });
        if strict { campaign_core::validate_dynamics(&FrontierDynamics::MonotoneRelaxation { relaxation_id: derive_id(IdKind::Relaxation, tag.as_bytes(), &[head]), improved: true })?; }
        let campaign_candidate_id = Blake3Hex64::hash_bytes(&derive_id(IdKind::Candidate, tag.as_bytes(), &[head]).digest);
        let promoted = reasons.is_empty();
        let verdict_digest = Blake3Hex64::hash_bytes(&domain_hash_parts(&[b"kiln2.rsi-anti-goodhart.verdict.v1\0", campaign_candidate_id.as_bytes(), ouro.verdict_digest.as_bytes(), input.evidence.sealed_holdout_bao_root.as_bytes(), input.evidence.stage1_bao_root.as_bytes(), &[u8::from(promoted)]]));
        let non_claims = vec!["Pareto improvement on measured axes does not guarantee unmeasured workload speedup".into(), "sealed holdout pass does not replace fresh multi-host physical qualification".into()];
        Ok(mk! { RsiPromotionVerdict { schema: RSI_PROMOTION_SCHEMA.into(), campaign_candidate_id, promoted, pareto, reasons, verdict_digest, non_claims } })
    }
    pub fn validate_rsi_frontier_discipline(campaign_tag: &str, improved: bool, production: bool) -> Result<Blake3Hex64, RsiError> {
        let tag = campaign_tag.trim(); if tag.is_empty() { return Err(RsiError::EmptyCampaignTag); }
        let pol = if production { PolicyImplementation::ProductionCompiled { policy_id: derive_id(IdKind::Policy, tag.as_bytes(), &[]) } } else { PolicyImplementation::ReferenceEvidence { reference_id: derive_id(IdKind::Policy, tag.as_bytes(), &[]) } };
        let pid = campaign_core::select_production_policy(&pol)?;
        campaign_core::validate_dynamics(&FrontierDynamics::MonotoneRelaxation { relaxation_id: derive_id(IdKind::Relaxation, tag.as_bytes(), &[pid]), improved })?;
        Ok(Blake3Hex64::hash_bytes(&pid.digest))
    }
    pub fn plan_rsi_campaign_frontier(campaign_tag: &str, head: Blake3Hex64, candidates: &[RsiFrontierCandidate]) -> Result<RsiFrontierPlan, RsiError> {
        let tag = campaign_tag.trim(); if tag.is_empty() { return Err(RsiError::EmptyCampaignTag); }
        let cid = |k: IdKind, b: &[u8]| derive_id(k, b, &[]);
        let head_id = mk! { Id { kind: IdKind::Head, digest: *head.as_bytes() } };
        let proj = mk! { ProjectionBinding { projection_id: Id::absent(), graph_id: cid(IdKind::Graph, tag.as_bytes()), control_branch_id: cid(IdKind::ControlBranch, b"rsi-frontier"), control_branch_name_id: cid(IdKind::ControlBranch, b"rsi-frontier-name"), generation: 1, head_id, projection_schema_id: cid(IdKind::Projection, b"kiln2.rsi.v1"), adapter_id: cid(IdKind::Adapter, b"kiln2"), control_domain_id: cid(IdKind::ControlDomain, b"kiln2.rsi") } }.derive()?;
        let cap = u64::try_from(candidates.len().max(1)).unwrap_or(16).max(8);
        let bounds = mk! { ExplorationBounds { bounds_id: Id::absent(), max_roots: cap, max_candidates: cap, max_candidate_batch: cap, max_retained_candidates: cap, max_selections: cap, max_guidance_records: cap, max_outstanding: 1, max_depth: 4, max_child_moments: cap, max_derived_records: cap, max_rank_dimensions: 1, max_rank_magnitude: 1_000_000, max_findings: cap, max_control_events: cap.saturating_mul(4), max_resource_dimensions: 1, max_operation_schemas: 1, max_prune_batch: cap } }.derive()?;
        let (cpu, root_id, schema_id) = (cid(IdKind::ResourceDimension, b"trial-budget"), cid(IdKind::RootMoment, tag.as_bytes()), cid(IdKind::OperationSchema, b"rsi-eval"));
        let one_unit = vec![mk! { ResourceAmount { dimension_id: cpu, amount: 1 } }];
        let adm = admit_campaign(mk! { CampaignAdmission { campaign_id: Id::absent(), schema_version: CAMPAIGN_SCHEMA_VERSION, policy_id: cid(IdKind::Policy, tag.as_bytes()), guidance_profile_id: cid(IdKind::GuidanceProfile, b"pareto-rank"), entropy_profile_id: cid(IdKind::EntropyProfile, b"deterministic"), budget_profile_id: cid(IdKind::BudgetProfile, b"rsi-trials"), adapter_id: proj.adapter_id, control_domain_id: proj.control_domain_id, roots: vec![mk! { RootMoment { moment_id: root_id, projection_id: proj.projection_id, adapter_id: proj.adapter_id } }], projection: proj, bounds, resource_budgets: one_unit.clone(), operation_schema_ids: vec![schema_id] } })?;
        let mut st = reconstruct(&[adm])?;
        let (campaign_id, adapter_id, rule, coal) = (st.admission().campaign_id, st.admission().adapter_id, mk! { AdmissionRule { duplicate_candidate: DuplicateCandidateRule::Reject } }, cid(IdKind::CoalescingPolicy, b"rsi-coalesce"));
        if !candidates.is_empty() {
            let recs: Vec<CandidateRecord> = candidates.iter().map(|c| mk! { CandidateRecord { candidate_id: Id::absent(), campaign_id, parent_moment_id: root_id, operation_profile_id: cid(IdKind::OperationProfile, c.candidate_tag.as_bytes()), operation_schema_id: schema_id, source_adapter_id: adapter_id, depth: 1, cost_profile_id: cid(IdKind::CostProfile, b"trial-cost"), declared_costs: one_unit.clone(), operation_generation_profile_id: cid(IdKind::Policy, b"gen") } }).collect();
            let ev = admit_candidates(&st, recs, rule, coal)?; st = apply_control_event(st, &ev)?;
            let ids: Vec<Id> = st.candidates().iter().map(|c| c.candidate.candidate_id).collect();
            for (cand_id, c) in ids.into_iter().zip(candidates.iter()) { let g = admit_guidance(&st, mk! { GuidanceRecord { guidance_id: Id::absent(), campaign_id, candidate_id: cand_id, generation: 1, ranks: vec![c.rank_score], source_facts_id: cid(IdKind::SourceFacts, c.candidate_tag.as_bytes()), ordering_profile_id: st.admission().guidance_profile_id, adapter_id } })?; st = apply_control_event(st, &g)?; }
        }
        let roles = campaign_core::project_frontier_roles(&st)?;
        let sel_profile = mk! { SelectionProfile { profile_id: Id::absent(), scheduling_policy_id: cid(IdKind::SchedulingProfile, b"ranked"), admission_policy_id: rule.admission_policy_id()?, coalescing_policy_id: coal, mode: SelectionMode::Ranked, decay: SelectionCountDecay::None, stopping: StoppingRule::default(), implementation: PolicyImplementation::ProductionCompiled { policy_id: st.admission().policy_id } } }.derive()?;
        let p = &st.admission().projection;
        let dec = campaign_core::plan_next(&st, mk! { SelectionRequest { request_id: cid(IdKind::Request, tag.as_bytes()), campaign_id, state_id: st.state_id(), profile: sel_profile, entropy: None, expected_generation: p.generation, expected_head_id: p.head_id } }, p)?.decision;
        let selected_candidate_id_hex = match dec { NextDecision::Select(sel) => Some(Blake3Hex64::hash_bytes(&sel.candidate_id.digest).to_hex()), NextDecision::Wait(_) | NextDecision::Stop(_) => None };
        Ok(mk! { RsiFrontierPlan { campaign_id_hex: Blake3Hex64::hash_bytes(&campaign_id.digest).to_hex(), role_projection_id_hex: Blake3Hex64::hash_bytes(&roles.role_projection_id.digest).to_hex(), selected_candidate_id_hex, planned_count: roles.plans.len() } })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;
    use crate::ouroboros::{Blake3EvidenceReceiptPort, TcbApprovalAttestation};

    fn sample_input() -> AntiGoodhartRsiInput {
        let base = RsiMetricsVector {
            shipped_prod_loc: 11_000,
            vein_duplicate_groups: 2,
            eval_p95_micros: 450,
            preserves_wire_bytes: 512,
        };
        let better = RsiMetricsVector {
            shipped_prod_loc: 10_900,
            vein_duplicate_groups: 1,
            eval_p95_micros: 400,
            preserves_wire_bytes: 512,
        };
        let bao = Blake3Hex64::hash_bytes(b"stage-bao-fixed-point");
        AntiGoodhartRsiInput {
            campaign_tag: "rsi-campaign-01".to_string(),
            ouroboros: OuroborosCandidate {
                incident_fingerprint: Blake3Hex64::hash_bytes(b"inc-1"),
                channel_name: "ouroboros/rsi-01".to_string(),
                trusted_verifier_gen: Blake3Hex64::hash_bytes(b"gen-n"),
                candidate_gen: Blake3Hex64::hash_bytes(b"gen-n1"),
                changed_files: vec!["crates/kiln-projections/src/views.rs".to_string()],
                prior_attempts: 0,
                differential_parity_passed: true,
                rising_tide_promoted: true,
                tcb_approval: TcbApprovalAttestation::None,
            },
            evidence: RsiVerificationEvidence {
                octet_no_weaker_drift: true,
                mutant_kill_rate_bps: REQUIRED_MUTANT_KILL_BPS,
                sealed_holdout_bao_root: Blake3Hex64::hash_bytes(b"holdout-bao"),
                sealed_holdout_passed: true,
                stage1_bao_root: bao,
                stage2_bao_root: bao,
            },
            paired_trials: vec![
                PairedTrialSample {
                    seed: 1,
                    baseline: base,
                    candidate: better,
                },
                PairedTrialSample {
                    seed: 2,
                    baseline: base,
                    candidate: better,
                },
                PairedTrialSample {
                    seed: 3,
                    baseline: base,
                    candidate: better,
                },
            ],
        }
    }

    #[test]
    fn clean_pareto_dominating_candidate_promotes() {
        let input = sample_input();
        let res = evaluate_anti_goodhart_rsi_gate(&input);
        assert!(res.is_ok());
        if let (Ok(ouro), Ok(rsi)) = (evaluate_ouroboros_proposal(&input.ouroboros), res) {
            assert!(rsi.promoted);
            assert!(matches!(
                rsi.pareto,
                ParetoVerdict::StrictlyDominates { .. }
            ));
            let head = verify_ouroboros_rsi_evidence_chain(&Blake3EvidenceReceiptPort, &ouro, &rsi);
            assert!(head.is_ok());
        }
    }

    #[test]
    fn goodhart_cheats_fail_closed() {
        let mut reg = sample_input();
        if let Some(first) = reg.paired_trials.first_mut() {
            first.candidate.preserves_wire_bytes = first.baseline.preserves_wire_bytes + 1;
        }
        assert!(evaluate_anti_goodhart_rsi_gate(&reg).is_ok_and(|v| !v.promoted));

        let mut mutant = sample_input();
        mutant.evidence.mutant_kill_rate_bps = 9_999;
        assert!(evaluate_anti_goodhart_rsi_gate(&mutant).is_ok_and(|v| !v.promoted));

        let mut bao_drift = sample_input();
        bao_drift.evidence.stage2_bao_root = Blake3Hex64::hash_bytes(b"drifted");
        assert!(evaluate_anti_goodhart_rsi_gate(&bao_drift).is_ok_and(|v| !v.promoted));

        let mut tcb = sample_input();
        tcb.ouroboros.changed_files = vec!["deny.toml".to_string()];
        assert!(evaluate_anti_goodhart_rsi_gate(&tcb).is_ok_and(|v| !v.promoted));
    }

    #[test]
    fn negative_deny_rsi_evidence_chain_rejects_unpromoted_or_empty_non_claims() {
        let port = Blake3EvidenceReceiptPort;
        let mut bad = sample_input();
        bad.evidence.mutant_kill_rate_bps = 9_999;
        if let (Ok(ouro), Ok(mut rsi)) = (
            evaluate_ouroboros_proposal(&bad.ouroboros),
            evaluate_anti_goodhart_rsi_gate(&bad),
        ) {
            assert_eq!(
                verify_ouroboros_rsi_evidence_chain(&port, &ouro, &rsi),
                Err(EvidenceReceiptError::RisingTideDenied)
            );
            rsi.promoted = true;
            rsi.non_claims.clear();
            assert_eq!(
                verify_ouroboros_rsi_evidence_chain(&port, &ouro, &rsi),
                Err(EvidenceReceiptError::EmptyNonClaims)
            );
        }
    }

    #[test]
    fn campaign_core_frontier_discipline_and_ranked_selection() {
        assert!(validate_rsi_frontier_discipline("rsi-w58", true, true).is_ok());
        assert!(matches!(
            validate_rsi_frontier_discipline("rsi-w58", false, true),
            Err(RsiError::Campaign(CampaignError::NonImprovingRelaxation))
        ));
        assert!(matches!(
            validate_rsi_frontier_discipline("rsi-w58", true, false),
            Err(RsiError::Campaign(CampaignError::ReferencePolicySelected))
        ));

        let head = Blake3Hex64::hash_bytes(b"rsi-frontier-head");
        let plan = plan_rsi_campaign_frontier(
            "rsi-w58",
            head,
            &[
                RsiFrontierCandidate {
                    candidate_tag: "cand-low".to_string(),
                    rank_score: 10,
                },
                RsiFrontierCandidate {
                    candidate_tag: "cand-high".to_string(),
                    rank_score: 95,
                },
            ],
        );
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.planned_count, 2);
            assert!(p.selected_candidate_id_hex.is_some());
            assert_eq!(p.campaign_id_hex.len(), 64);
            assert_eq!(p.role_projection_id_hex.len(), 64);
        }
    }
}
