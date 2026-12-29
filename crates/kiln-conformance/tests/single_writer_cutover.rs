#![forbid(unsafe_code)]

//! Wave 5 single-writer production cutover and Phase 4 legacy archival conformance suite.
//!
//! Enforces `r[kiln2.rising_tide.single_writer_cutover_gate]` and
//! `r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]` by composing real
//! Phase 2 [`evaluate_shadow_parity_qualification`] and Wave 4
//! [`evaluate_dual_track_qualification`] outputs directly into
//! [`evaluate_single_writer_cutover`], plus positive and negative-DENY coverage for
//! the post-Wave-5 zero-open-changes Cairn archive invariant.

use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use differential_execution_core::{
    AdmittedObservation, CanonicalValue, CaseDraft, ExecutionCase, Identity, NormalizedObservation,
    ObservationBounds, ObservationProfiles, OptionalOutcome, ResourceOutcome, SemanticEvent,
    admit_case, admit_observation,
};
use kiln_conformance::{
    ChaosControlFaultCategory, ChaosControlFaultRun, CutoverAuthorityEvidence, CutoverPhase,
    DualTrackQualificationInput, DualTrackQualificationReport, MAX_SYSTEM_CLAIM_MINUTES,
    MIN_ARCHIVAL_SOAK_DAYS, MIN_COCKPIT_DTO_TYPES_VERIFIED, MIN_SHADOW_SOAK_HOURS,
    OnixDeployProvenance, REQUIRED_ROLLBACK_DRILL_STEPS, SINGLE_WRITER_CUTOVER_SCHEMA,
    ShadowDomainParityRecord, ShadowParityDomain, ShadowParityQualificationInput,
    ShadowParityQualificationReport, SingleWriterCutoverInput, SingleWriterCutoverReport,
    evaluate_dual_track_qualification, evaluate_shadow_parity_qualification,
    evaluate_single_writer_cutover, verify_cairn_only_self_build,
};
use kiln_domain::{Blake3Hex64, FleetDisruptionBudget, HostDrainPlan, HostDrainRequest};
use kiln_lattice_compiler::{
    CairnVerificationSpec, DEFAULT_WORKFLOW_PLATFORM, HostEndpointObservation,
    MIN_MULTI_HOST_PHYSICAL_HOSTS, MandateProvenanceClass, MandateStageEvidence,
    PhysicalHostObservation, PromotionProfile, StageExecutionStatus,
    VALENCE_EVIDENCE_ENVELOPE_SCHEMA, ValenceEvidenceEnvelope, compile_cairn_verification_workflow,
    validate_drain_host_topology,
};

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_LEGACY: &str = "backend.legacy-kiln-shadow.v1";
const ADAPTER_LEGACY: &str = "adapter.legacy-kiln-shadow.v1";
const BACKEND_KILN2: &str = "backend.kiln2-aspen-projections.v1";
const ADAPTER_KILN2: &str = "adapter.kiln2-aspen-projections.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(b"kiln2.cutover-conformance.tag.v1", &[tag.as_bytes()]).map_err(err_box)
}

fn admit_domain_case(domain: ShadowParityDomain) -> Result<ExecutionCase, Box<dyn Error>> {
    let label = domain.as_str();
    admit_case(CaseDraft {
        program: Some(tag_id(&format!("program.{label}"))?),
        arguments: Some(tag_id(&format!("args.{label}"))?),
        initial_state: Some(tag_id(&format!("init.{label}"))?),
        effects: Some(tag_id("effects.pure-deterministic-sdlc.v1")?),
        backend_cohort: Some(tag_id("cohort.legacy-vs-kiln2.v1")?),
        runtime_cohort: Some(tag_id("runtime.no-io-inproc.v1")?),
        resources: Some(tag_id("resources.bounded-64k.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.shadow-parity.v1")?),
        normalization: Some(tag_id("normalization.canonical-json-events.v1")?),
    })
    .map_err(err_box)
}

fn build_observation(
    case: &ExecutionCase,
    backend_tag: &str,
    adapter_tag: &str,
    domain: ShadowParityDomain,
    payload: &[u8],
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let label = domain.as_str();
    let obs = NormalizedObservation {
        case: case.identity(),
        profiles: ObservationProfiles::from(case.profiles()),
        backend_implementation: tag_id(backend_tag)?,
        adapter_implementation: tag_id(adapter_tag)?,
        value: CanonicalValue {
            schema: tag_id(&format!("schema.{label}.v1"))?,
            bytes: payload.to_vec(),
        },
        events: vec![SemanticEvent {
            class: tag_id("event.shadow")?,
            operation: tag_id(label)?,
            payload: Identity::derive(b"kiln2.cutover-conformance.payload.v1", &[payload])
                .map_err(err_box)?,
        }],
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: Identity::derive(b"kiln2.cutover-conformance.state.v1", &[payload])
            .map_err(err_box)?,
        set_metadata: vec![tag_id(label)?],
    };
    let bounds = ObservationBounds::new(64, 65_536, 32).map_err(err_box)?;
    admit_observation(case, obs, bounds).map_err(err_box)
}

fn valid_shadow_parity_input() -> Result<ShadowParityQualificationInput, Box<dyn Error>> {
    let mut domain_records = Vec::with_capacity(ShadowParityDomain::ALL.len());
    for domain in ShadowParityDomain::ALL {
        let case = admit_domain_case(domain)?;
        let payload = format!(r#"{{"domain":"{}","status":"parity"}}"#, domain.as_str());
        let legacy = build_observation(
            &case,
            BACKEND_LEGACY,
            ADAPTER_LEGACY,
            domain,
            payload.as_bytes(),
        )?;
        let kiln2 = build_observation(
            &case,
            BACKEND_KILN2,
            ADAPTER_KILN2,
            domain,
            payload.as_bytes(),
        )?;
        domain_records.push(ShadowDomainParityRecord {
            domain,
            legacy,
            kiln2,
        });
    }
    Ok(ShadowParityQualificationInput {
        candidate_id: "cand-wave5-cutover-01".to_owned(),
        shadow_namespace: "shadow/wave5-prod-soak".to_owned(),
        soak_hours: MIN_SHADOW_SOAK_HOURS,
        external_write_count: 0,
        cockpit_dto_types_verified: MIN_COCKPIT_DTO_TYPES_VERIFIED,
        domain_records,
        non_claims: vec![
            "shadow parity soak does not grant single-writer authority without cutover gate"
                .to_owned(),
        ],
    })
}

fn valid_shadow_parity_report() -> Result<ShadowParityQualificationReport, Box<dyn Error>> {
    let report = evaluate_shadow_parity_qualification(&valid_shadow_parity_input()?);
    assert!(report.is_admitted());
    Ok(report)
}

fn sample_workflow(
    change_id: &str,
) -> Result<kiln_lattice_compiler::CompiledWorkflow, Box<dyn Error>> {
    Ok(compile_cairn_verification_workflow(
        &CairnVerificationSpec {
            change_id: change_id.to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: format!("pijul:{change_id}"),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: Blake3Hex64::hash_bytes(b"wave5-cutover-policy-v1"),
            pipeline_revision_digest: Blake3Hex64::hash_bytes(b"wave5-cutover-pipeline-v1"),
            attempt: 1,
            run_octet_seams: true,
            run_lean_proof_check: true,
            extra_checks: vec!["chaoscontrol-explore".to_owned(), "fleet-live".to_owned()],
        },
    )?)
}

fn valid_multihost_endpoints() -> Result<Vec<HostEndpointObservation>, Box<dyn Error>> {
    let plan = HostDrainPlan::plan(&HostDrainRequest {
        host: "aspen1".to_owned(),
        destination_host: "aspen2".to_owned(),
        reason: "wave5 cutover qualification".to_owned(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 2,
        movable_guest_ids: vec!["guest-cutover-01".to_owned()],
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: 1_700_000_900_000,
    })?;
    let topology = validate_drain_host_topology(
        &plan,
        &[
            PhysicalHostObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
                topology_revision: 14,
                semantic_status: "running".to_owned(),
                hosted_resource_ids: vec!["guest-cutover-01".to_owned()],
            },
            PhysicalHostObservation {
                physical_host_id: "aspen2".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
                topology_revision: 14,
                semantic_status: "idle".to_owned(),
                hosted_resource_ids: Vec::new(),
            },
        ],
    )?;
    Ok(topology.host_endpoints().to_vec())
}

fn valid_chaoscontrol_stages() -> Vec<MandateStageEvidence> {
    ChaosControlFaultCategory::ALL
        .into_iter()
        .map(|cat| MandateStageEvidence {
            stage_id: format!("chaos-{}", cat.as_str()),
            status: StageExecutionStatus::Passed,
            provenance: MandateProvenanceClass::DeterministicChaosControlVm,
            executable: "chaoscontrol-explore".to_owned(),
            host_endpoints: Vec::new(),
            non_claims: vec![format!(
                "{} VM run does not prove hardware ECC",
                cat.as_str()
            )],
        })
        .collect()
}

fn valid_chaoscontrol_runs() -> Vec<ChaosControlFaultRun> {
    ChaosControlFaultCategory::ALL
        .into_iter()
        .enumerate()
        .map(|(idx, category)| ChaosControlFaultRun {
            category,
            stage_id: format!("chaos-{}", category.as_str()),
            seed: 0x0005_0000_u64.saturating_add(u64::try_from(idx).unwrap_or(0)),
            max_steps: 4_096,
            passed: true,
        })
        .collect()
}

fn valid_dual_track_input() -> Result<DualTrackQualificationInput, Box<dyn Error>> {
    let candidate_id = "cand-wave5-cutover-01";
    let chaos_wf = sample_workflow("chg-wave5-track-a")?;
    let fleet_wf = sample_workflow("chg-wave5-track-b")?;

    Ok(DualTrackQualificationInput {
        candidate_id: candidate_id.to_owned(),
        chaoscontrol_envelope: ValenceEvidenceEnvelope {
            schema: VALENCE_EVIDENCE_ENVELOPE_SCHEMA.to_owned(),
            candidate_id: candidate_id.to_owned(),
            workflow_identity: chaos_wf.request_identity,
            profile: PromotionProfile::ChaosControlVm,
            binding_key: "kiln2:wave5:chaoscontrol".to_owned(),
            binding_revision: 21,
            snapshot_id: "snapshot:wave5:chaoscontrol:21".to_owned(),
            stages: valid_chaoscontrol_stages(),
            non_claims: vec!["deterministic VM exploration does not prove NIC firmware".to_owned()],
            auth_attestation: None,
        },
        chaoscontrol_fault_runs: valid_chaoscontrol_runs(),
        multihost_envelope: ValenceEvidenceEnvelope {
            schema: VALENCE_EVIDENCE_ENVELOPE_SCHEMA.to_owned(),
            candidate_id: candidate_id.to_owned(),
            workflow_identity: fleet_wf.request_identity,
            profile: PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: MIN_MULTI_HOST_PHYSICAL_HOSTS,
            },
            binding_key: "kiln2:wave5:multihost".to_owned(),
            binding_revision: 21,
            snapshot_id: "snapshot:wave5:multihost:21".to_owned(),
            stages: vec![MandateStageEvidence {
                stage_id: "fleet-two-host-cutover".to_owned(),
                status: StageExecutionStatus::Passed,
                provenance: MandateProvenanceClass::FreshPhysicalHost,
                executable: "kiln2".to_owned(),
                host_endpoints: valid_multihost_endpoints()?,
                non_claims: vec!["two-host LAN test does not prove WAN partition heal".to_owned()],
            }],
            non_claims: vec![
                "multi-host verification does not prove upstream GitHub SLA".to_owned(),
            ],
            auth_attestation: None,
        },
        non_claims: vec![
            "dual-track qualification does not authorize dual-writer operation".to_owned(),
        ],
    })
}

fn valid_dual_track_report() -> Result<DualTrackQualificationReport, Box<dyn Error>> {
    let report = evaluate_dual_track_qualification(&valid_dual_track_input()?);
    assert!(report.is_admitted());
    Ok(report)
}

fn valid_cutover_input(phase: CutoverPhase) -> Result<SingleWriterCutoverInput, Box<dyn Error>> {
    let is_archival = phase == CutoverPhase::LegacyArchival;
    Ok(SingleWriterCutoverInput {
        shadow_parity: valid_shadow_parity_report()?,
        dual_track: valid_dual_track_report()?,
        authority: CutoverAuthorityEvidence {
            legacy_writer_revoked: true,
            legacy_forge_tokens_revoked: true,
            legacy_epoch: 41,
            kiln2_epoch: 42,
        },
        rollback_drill_steps: REQUIRED_ROLLBACK_DRILL_STEPS
            .into_iter()
            .map(str::to_owned)
            .collect(),
        deploy: OnixDeployProvenance {
            deploy_tool: "onix-deploy".to_owned(),
            deploy_branch: "main".to_owned(),
            system_claim_minutes: MAX_SYSTEM_CLAIM_MINUTES,
            prev_gen_rollback_enabled: true,
        },
        phase,
        soak_days: if is_archival {
            MIN_ARCHIVAL_SOAK_DAYS
        } else {
            0
        },
        rollback_triggers: 0,
        archive_bao_root: if is_archival {
            Some(Blake3Hex64::hash_bytes(b"legacy-kiln-bao-archive-v1"))
        } else {
            None
        },
        non_claims: vec![
            "single-writer cutover gate does not prove external forge uptime during handoff"
                .to_owned(),
        ],
    })
}

#[test]
fn accepted_phase3_activation_and_phase4_legacy_archival_produce_deterministic_verdicts()
-> TestResult {
    let activation_input = valid_cutover_input(CutoverPhase::SingleWriterActivation)?;
    let act_a = evaluate_single_writer_cutover(&activation_input);
    let act_b = evaluate_single_writer_cutover(&activation_input);
    assert_eq!(act_a, act_b);
    assert!(act_a.is_admitted());
    assert_eq!(act_a.schema, SINGLE_WRITER_CUTOVER_SCHEMA);
    assert_eq!(act_a.phase, CutoverPhase::SingleWriterActivation);
    assert!(act_a.violation_codes.is_empty());

    let act_json = serde_json::to_string(&act_a)?;
    let act_decoded: SingleWriterCutoverReport = serde_json::from_str(&act_json)?;
    assert_eq!(act_decoded, act_a);

    let archival_input = valid_cutover_input(CutoverPhase::LegacyArchival)?;
    let arch_a = evaluate_single_writer_cutover(&archival_input);
    let arch_b = evaluate_single_writer_cutover(&archival_input);
    assert_eq!(arch_a, arch_b);
    assert!(arch_a.is_admitted());
    assert_eq!(arch_a.phase, CutoverPhase::LegacyArchival);
    assert!(arch_a.violation_codes.is_empty());
    assert_ne!(act_a.verdict_digest, arch_a.verdict_digest);

    let arch_json = serde_json::to_string(&arch_a)?;
    let arch_decoded: SingleWriterCutoverReport = serde_json::from_str(&arch_json)?;
    assert_eq!(arch_decoded, arch_a);
    Ok(())
}

#[test]
fn deny_unrevoked_legacy_authority_and_non_monotonic_epoch() -> TestResult {
    let base = valid_cutover_input(CutoverPhase::SingleWriterActivation)?;

    let mut active_writer = base.clone();
    active_writer.authority.legacy_writer_revoked = false;
    let rep_writer = evaluate_single_writer_cutover(&active_writer);
    assert!(!rep_writer.is_admitted());
    assert!(rep_writer.has_violation("E_CUTOVER_LEGACY_WRITER_ACTIVE"));

    let mut active_tokens = base.clone();
    active_tokens.authority.legacy_forge_tokens_revoked = false;
    let rep_tokens = evaluate_single_writer_cutover(&active_tokens);
    assert!(!rep_tokens.is_admitted());
    assert!(rep_tokens.has_violation("E_CUTOVER_LEGACY_FORGE_TOKENS_ACTIVE"));

    let mut equal_epoch = base.clone();
    equal_epoch.authority.kiln2_epoch = equal_epoch.authority.legacy_epoch;
    let rep_eq = evaluate_single_writer_cutover(&equal_epoch);
    assert!(!rep_eq.is_admitted());
    assert!(rep_eq.has_violation("E_CUTOVER_NON_MONOTONIC_EPOCH"));

    let mut lower_epoch = base;
    lower_epoch.authority.kiln2_epoch = lower_epoch.authority.legacy_epoch.saturating_sub(1);
    let rep_lt = evaluate_single_writer_cutover(&lower_epoch);
    assert!(!rep_lt.is_admitted());
    assert!(rep_lt.has_violation("E_CUTOVER_NON_MONOTONIC_EPOCH"));
    Ok(())
}

#[test]
fn deny_rejected_shadow_parity_and_incomplete_dual_track_qualification() -> TestResult {
    let base = valid_cutover_input(CutoverPhase::SingleWriterActivation)?;

    // Rejected Phase 2 shadow parity (insufficient soak window).
    let mut bad_shadow_in = valid_shadow_parity_input()?;
    bad_shadow_in.soak_hours = MIN_SHADOW_SOAK_HOURS.saturating_sub(1);
    let mut with_bad_shadow = base.clone();
    with_bad_shadow.shadow_parity = evaluate_shadow_parity_qualification(&bad_shadow_in);
    assert!(!with_bad_shadow.shadow_parity.is_admitted());
    let rep_shadow = evaluate_single_writer_cutover(&with_bad_shadow);
    assert!(!rep_shadow.is_admitted());
    assert!(rep_shadow.has_violation("E_CUTOVER_SHADOW_PARITY_NOT_ADMITTED"));

    // Missing Track B multi-host physical floor (`fresh_physical_host < 2`).
    let mut bad_host_in = valid_dual_track_input()?;
    if let Some(stage) = bad_host_in.multihost_envelope.stages.first_mut() {
        stage.host_endpoints = vec![
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
        ];
    }
    let mut with_bad_host = base.clone();
    with_bad_host.dual_track = evaluate_dual_track_qualification(&bad_host_in);
    assert!(!with_bad_host.dual_track.is_admitted());
    let rep_host = evaluate_single_writer_cutover(&with_bad_host);
    assert!(!rep_host.is_admitted());
    assert!(rep_host.has_violation("E_CUTOVER_DUAL_TRACK_NOT_ADMITTED"));
    assert!(rep_host.has_violation("E_CUTOVER_MULTIHOST_FLOOR_REQUIRED"));

    // Missing Track A `chaoscontrol-explore` fault category.
    let mut bad_chaos_in = valid_dual_track_input()?;
    bad_chaos_in
        .chaoscontrol_fault_runs
        .retain(|run| run.category != ChaosControlFaultCategory::MidDrainFault);
    let mut with_bad_chaos = base;
    with_bad_chaos.dual_track = evaluate_dual_track_qualification(&bad_chaos_in);
    assert!(!with_bad_chaos.dual_track.is_admitted());
    let rep_chaos = evaluate_single_writer_cutover(&with_bad_chaos);
    assert!(!rep_chaos.is_admitted());
    assert!(rep_chaos.has_violation("E_CUTOVER_DUAL_TRACK_NOT_ADMITTED"));
    assert!(rep_chaos.has_violation("E_CUTOVER_CHAOSCONTROL_REQUIRED"));
    Ok(())
}

#[test]
fn deny_missing_or_out_of_order_rollback_drill() -> TestResult {
    let base = valid_cutover_input(CutoverPhase::SingleWriterActivation)?;

    let bad_sequences: [Vec<&str>; 4] = [
        Vec::new(),
        vec![
            "revoke_kiln2_write_credentials",
            "switch_kiln2_read_only_shadow",
            "reconcile_journal",
        ],
        vec![
            "restore_legacy_kiln_single_writer",
            "revoke_kiln2_write_credentials",
            "switch_kiln2_read_only_shadow",
            "reconcile_journal",
        ],
        vec![
            "revoke_kiln2_write_credentials",
            "switch_kiln2_read_only_shadow",
            "reconcile_journal",
            "restore_legacy_kiln_single_writer",
            "extra_step",
        ],
    ];

    for seq in bad_sequences {
        let mut mutated = base.clone();
        mutated.rollback_drill_steps = seq.into_iter().map(str::to_owned).collect();
        let report = evaluate_single_writer_cutover(&mutated);
        assert!(!report.is_admitted());
        assert!(report.has_violation("E_CUTOVER_ROLLBACK_DRILL_INVALID"));
    }
    Ok(())
}

#[test]
fn deny_non_onix_deploy_provenance_and_missing_non_claims() -> TestResult {
    let base = valid_cutover_input(CutoverPhase::SingleWriterActivation)?;

    let mut ad_hoc = base.clone();
    ad_hoc.deploy.deploy_tool = "switch-to-configuration".to_owned();
    let rep_tool = evaluate_single_writer_cutover(&ad_hoc);
    assert!(!rep_tool.is_admitted());
    assert!(rep_tool.has_violation("E_CUTOVER_DEPLOY_TOOL_FORBIDDEN"));

    let mut feature_branch = base.clone();
    feature_branch.deploy.deploy_branch = "feat/cutover-test".to_owned();
    let rep_branch = evaluate_single_writer_cutover(&feature_branch);
    assert!(!rep_branch.is_admitted());
    assert!(rep_branch.has_violation("E_CUTOVER_DEPLOY_BRANCH_NOT_MAIN"));

    for bad_minutes in [0, MAX_SYSTEM_CLAIM_MINUTES.saturating_add(1)] {
        let mut bad_claim = base.clone();
        bad_claim.deploy.system_claim_minutes = bad_minutes;
        let rep_claim = evaluate_single_writer_cutover(&bad_claim);
        assert!(!rep_claim.is_admitted());
        assert!(rep_claim.has_violation("E_CUTOVER_SYSTEM_CLAIM_EXCEEDS_CAP"));
    }

    let mut no_prev_gen = base.clone();
    no_prev_gen.deploy.prev_gen_rollback_enabled = false;
    let rep_prev = evaluate_single_writer_cutover(&no_prev_gen);
    assert!(!rep_prev.is_admitted());
    assert!(rep_prev.has_violation("E_CUTOVER_PREV_GEN_ROLLBACK_DISABLED"));

    for bad_non_claims in [Vec::new(), vec!["   \t ".to_owned()]] {
        let mut no_nc = base.clone();
        no_nc.non_claims = bad_non_claims;
        let rep_nc = evaluate_single_writer_cutover(&no_nc);
        assert!(!rep_nc.is_admitted());
        assert!(rep_nc.has_violation("E_CUTOVER_MISSING_NON_CLAIMS"));
    }
    Ok(())
}

#[test]
fn deny_premature_legacy_archival_soak_rollbacks_or_missing_bao_root() -> TestResult {
    let base = valid_cutover_input(CutoverPhase::LegacyArchival)?;

    let mut short_soak = base.clone();
    short_soak.soak_days = MIN_ARCHIVAL_SOAK_DAYS.saturating_sub(1);
    let rep_soak = evaluate_single_writer_cutover(&short_soak);
    assert!(!rep_soak.is_admitted());
    assert!(rep_soak.has_violation("E_CUTOVER_ARCHIVAL_SOAK_INCOMPLETE"));

    let mut with_rollback = base.clone();
    with_rollback.rollback_triggers = 1;
    let rep_rb = evaluate_single_writer_cutover(&with_rollback);
    assert!(!rep_rb.is_admitted());
    assert!(rep_rb.has_violation("E_CUTOVER_ARCHIVAL_ROLLBACK_TRIGGERED"));

    let mut no_bao = base;
    no_bao.archive_bao_root = None;
    let rep_bao = evaluate_single_writer_cutover(&no_bao);
    assert!(!rep_bao.is_admitted());
    assert!(rep_bao.has_violation("E_CUTOVER_ARCHIVAL_BAO_ROOT_MISSING"));
    Ok(())
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scaffold_minimal_cairn_self_build_repo(root: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(root.join("scripts"))?;
    fs::create_dir_all(root.join("workflows"))?;
    fs::create_dir_all(root.join(".cairn/changes"))?;
    fs::create_dir_all(root.join(".cairn/archive"))?;

    fs::write(
        root.join("scripts/cairn_self_build.nu"),
        "#!/usr/bin/env nu\n",
    )?;
    fs::write(
        root.join("workflows/cairn-self-build.ncl"),
        "kiln2 cairn-build-gate\n",
    )?;
    fs::write(
        root.join("workflows/pre-commit.ncl"),
        "workflows/cairn-self-build.ncl scripts/cairn_self_build.nu\n",
    )?;
    fs::write(
        root.join("mantle.ncl"),
        "cairn_only_self_build = { enforce_no_cairn_no_land = true, prefix = \"ouroboros/cairn-\" }\n",
    )?;
    fs::write(root.join(".cairn/claim-units.ncl"), "schema_version = 1\n")?;
    Ok(())
}

#[test]
fn post_wave5_cairn_backlog_invariant_accepts_empty_changes_with_archived_footprints() -> TestResult
{
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "kiln2-post-wave5-cairn-check-{}",
        std::process::id()
    )));
    let _ = fs::remove_dir_all(&dir.0);
    scaffold_minimal_cairn_self_build_repo(&dir.0)?;

    // Both `.cairn/changes/` and `.cairn/archive/` empty -> MUST fail closed.
    assert!(verify_cairn_only_self_build(&dir.0).is_err());

    // Landed Wave 5 state: `.cairn/changes/` empty, `.cairn/archive/<cairn>/footprint.json` present -> PASS.
    let archived = dir
        .0
        .join(".cairn/archive/2026-12-29-single-writer-production-cutover");
    fs::create_dir_all(&archived)?;
    fs::write(archived.join("footprint.json"), "{}\n")?;
    verify_cairn_only_self_build(&dir.0)?;
    Ok(())
}
