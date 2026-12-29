#![forbid(unsafe_code)]

//! Dual-track Rising-Tide qualification conformance tests enforcing
//! `r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence]`.
//!
//! Validates both:
//! - Track A: `PromotionProfile::ChaosControlVm` (`deterministic_chaoscontrol_vm`) covering all
//!   four required fault categories (`NetworkPartition`, `LeaderCrash`, `ClockSkew`,
//!   `MidDrainFault`) with replayable seeds and bounded step counts.
//! - Track B: `PromotionProfile::FleetMultiHost` (`fresh_physical_host`, `>= 2` distinct
//!   `physical_host_id` and `routable_address` endpoints bound via `host-control-core` and
//!   `artifact-binding-core`).
//!
//! Pairs positive admission with anti-theater negative-DENY tests covering `cassette_replay`,
//! `loopback_unit`, `hermetic_local_vm`, cross-track substitution, `E_RTM_SAME_HOST_SUBSTITUTION`,
//! `E_RTM_MISSING_NON_CLAIMS`, `E_RTM_SHELL_GLUE_FORBIDDEN`, and missing fault categories.

use std::error::Error;

use kiln_conformance::{
    ChaosControlFaultCategory, ChaosControlFaultRun, DUAL_TRACK_QUALIFICATION_SCHEMA,
    DualTrackQualificationGate, DualTrackQualificationInput, DualTrackQualificationReport,
    evaluate_dual_track_qualification,
};
use kiln_domain::{Blake3Hex64, FleetDisruptionBudget, HostDrainPlan, HostDrainRequest};
use kiln_lattice_compiler::{
    CairnVerificationSpec, DEFAULT_WORKFLOW_PLATFORM, HostEndpointObservation,
    MIN_MULTI_HOST_PHYSICAL_HOSTS, MandateProvenanceClass, MandateStageEvidence,
    MandateViolationCode, PhysicalHostObservation, PromotionProfile, StageExecutionStatus,
    VALENCE_EVIDENCE_ENVELOPE_SCHEMA, ValenceEvidenceEnvelope, compile_cairn_verification_workflow,
    validate_drain_host_topology,
};

type TestResult = Result<(), Box<dyn Error>>;

fn sample_workflow_identity(
    change_id: &str,
) -> Result<kiln_lattice_compiler::CompiledWorkflow, Box<dyn Error>> {
    Ok(compile_cairn_verification_workflow(
        &CairnVerificationSpec {
            change_id: change_id.to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: format!("pijul:{change_id}"),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: Blake3Hex64::hash_bytes(b"dual-track-policy-v1"),
            pipeline_revision_digest: Blake3Hex64::hash_bytes(b"dual-track-pipeline-v1"),
            attempt: 1,
            run_octet_seams: true,
            run_lean_proof_check: true,
            extra_checks: vec!["chaoscontrol-explore".to_owned(), "fleet-live".to_owned()],
        },
    )?)
}

fn valid_chaoscontrol_stages() -> Vec<MandateStageEvidence> {
    let entries = [
        (
            "chaos-network-partition",
            "partition simulation does not prove WAN BGP convergence",
        ),
        (
            "chaos-leader-crash",
            "leader crash simulation does not prove bare-metal PSU failover",
        ),
        (
            "chaos-clock-skew",
            "clock skew simulation does not prove hardware RTC crystal drift bounds",
        ),
        (
            "chaos-mid-drain-fault",
            "mid-drain VM fault does not prove physical NIC DMA error recovery",
        ),
    ];
    entries
        .into_iter()
        .map(|(stage_id, non_claim)| MandateStageEvidence {
            stage_id: stage_id.to_owned(),
            status: StageExecutionStatus::Passed,
            provenance: MandateProvenanceClass::DeterministicChaosControlVm,
            executable: "chaoscontrol-explore".to_owned(),
            host_endpoints: Vec::new(),
            non_claims: vec![non_claim.to_owned()],
        })
        .collect()
}

fn valid_chaoscontrol_fault_runs() -> Vec<ChaosControlFaultRun> {
    vec![
        ChaosControlFaultRun {
            category: ChaosControlFaultCategory::NetworkPartition,
            stage_id: "chaos-network-partition".to_owned(),
            seed: 0x00C0_FFEE_0001,
            max_steps: 4_096,
            passed: true,
        },
        ChaosControlFaultRun {
            category: ChaosControlFaultCategory::LeaderCrash,
            stage_id: "chaos-leader-crash".to_owned(),
            seed: 0x00C0_FFEE_0002,
            max_steps: 4_096,
            passed: true,
        },
        ChaosControlFaultRun {
            category: ChaosControlFaultCategory::ClockSkew,
            stage_id: "chaos-clock-skew".to_owned(),
            seed: 0x00C0_FFEE_0003,
            max_steps: 4_096,
            passed: true,
        },
        ChaosControlFaultRun {
            category: ChaosControlFaultCategory::MidDrainFault,
            stage_id: "chaos-mid-drain-fault".to_owned(),
            seed: 0x00C0_FFEE_0004,
            max_steps: 4_096,
            passed: true,
        },
    ]
}

fn valid_multihost_endpoints() -> Result<Vec<HostEndpointObservation>, Box<dyn Error>> {
    let plan = HostDrainPlan::plan(&HostDrainRequest {
        host: "aspen1".to_owned(),
        destination_host: "aspen2".to_owned(),
        reason: "dual-track fleet qualification".to_owned(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 2,
        movable_guest_ids: vec!["guest-qual-01".to_owned()],
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: 1_700_000_500_000,
    })?;
    let topology = validate_drain_host_topology(
        &plan,
        &[
            PhysicalHostObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
                topology_revision: 9,
                semantic_status: "running".to_owned(),
                hosted_resource_ids: vec!["guest-qual-01".to_owned()],
            },
            PhysicalHostObservation {
                physical_host_id: "aspen2".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
                topology_revision: 9,
                semantic_status: "idle".to_owned(),
                hosted_resource_ids: Vec::new(),
            },
        ],
    )?;
    Ok(topology.host_endpoints().to_vec())
}

fn valid_dual_track_input(
    candidate_id: &str,
) -> Result<DualTrackQualificationInput, Box<dyn Error>> {
    let chaos_wf = sample_workflow_identity("chg-chaoscontrol-track-a")?;
    let fleet_wf = sample_workflow_identity("chg-multihost-track-b")?;
    let host_endpoints = valid_multihost_endpoints()?;

    Ok(DualTrackQualificationInput {
        candidate_id: candidate_id.to_owned(),
        chaoscontrol_envelope: ValenceEvidenceEnvelope {
            schema: VALENCE_EVIDENCE_ENVELOPE_SCHEMA.to_owned(),
            candidate_id: candidate_id.to_owned(),
            workflow_identity: chaos_wf.request_identity,
            profile: PromotionProfile::ChaosControlVm,
            binding_key: "kiln2:qual:chaoscontrol-vm".to_owned(),
            binding_revision: 12,
            snapshot_id: "snapshot:chaoscontrol:rev12".to_owned(),
            stages: valid_chaoscontrol_stages(),
            non_claims: vec![
                "deterministic VM exploration does not prove physical NIC driver stability"
                    .to_owned(),
            ],
            auth_attestation: None,
        },
        chaoscontrol_fault_runs: valid_chaoscontrol_fault_runs(),
        multihost_envelope: ValenceEvidenceEnvelope {
            schema: VALENCE_EVIDENCE_ENVELOPE_SCHEMA.to_owned(),
            candidate_id: candidate_id.to_owned(),
            workflow_identity: fleet_wf.request_identity,
            profile: PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: MIN_MULTI_HOST_PHYSICAL_HOSTS,
            },
            binding_key: "kiln2:qual:fleet-multihost".to_owned(),
            binding_revision: 12,
            snapshot_id: "snapshot:multihost:rev12".to_owned(),
            stages: vec![MandateStageEvidence {
                stage_id: "fleet-two-host-verify".to_owned(),
                status: StageExecutionStatus::Passed,
                provenance: MandateProvenanceClass::FreshPhysicalHost,
                executable: "kiln2".to_owned(),
                host_endpoints,
                non_claims: vec![
                    "two-host LAN qualification does not prove unreported silicon errata absence"
                        .to_owned(),
                ],
            }],
            non_claims: vec![
                "multi-host qualification does not prove third-party upstream forge availability"
                    .to_owned(),
            ],
            auth_attestation: None,
        },
        non_claims: vec![
            "dual-track qualification does not grant single-writer authority without operator cutover"
                .to_owned(),
        ],
    })
}

#[test]
fn clean_dual_track_chaoscontrol_vm_and_multihost_qualification_is_admitted() -> TestResult {
    let input = valid_dual_track_input("cand-phase2-dual-01")?;
    let report_a = evaluate_dual_track_qualification(&input);
    let report_b = DualTrackQualificationGate::new().evaluate(&input);

    assert_eq!(report_a, report_b);
    assert!(report_a.is_admitted());
    assert_eq!(report_a.schema, DUAL_TRACK_QUALIFICATION_SCHEMA);
    assert!(report_a.track_a_chaoscontrol_admitted);
    assert!(report_a.track_b_multihost_admitted);
    assert_eq!(
        report_a.covered_fault_categories,
        ChaosControlFaultCategory::ALL.to_vec()
    );
    assert!(report_a.missing_fault_categories.is_empty());
    assert_eq!(report_a.distinct_physical_host_count, 2);
    assert_eq!(report_a.distinct_routable_address_count, 2);
    assert_eq!(report_a.validated_host_selector_count, 2);
    assert!(report_a.violation_codes.is_empty());
    assert!(report_a.reasons.is_empty());
    assert!(
        report_a
            .chaoscontrol_report
            .evidence_artifact_id
            .starts_with("blake3:")
    );
    assert!(
        report_a
            .multihost_report
            .evidence_artifact_id
            .starts_with("blake3:")
    );

    let encoded = serde_json::to_string(&report_a)?;
    let decoded: DualTrackQualificationReport = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, report_a);
    Ok(())
}

#[test]
fn deny_cassette_replay_loopback_unit_and_hermetic_local_vm_substitution() -> TestResult {
    let base = valid_dual_track_input("cand-deny-provenance")?;

    // 1. cassette_replay in Track A or Track B -> E_RTM_CASSETTE_REPLAY_NOT_FRESH.
    let mut cassette_track_a = base.clone();
    if let Some(stage) = cassette_track_a.chaoscontrol_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::CassetteReplay;
    }
    let rep_cassette_a = evaluate_dual_track_qualification(&cassette_track_a);
    assert!(!rep_cassette_a.is_admitted());
    assert!(!rep_cassette_a.track_a_chaoscontrol_admitted);
    assert!(rep_cassette_a.has_violation(MandateViolationCode::CassetteReplayNotFresh));

    let mut cassette_track_b = base.clone();
    if let Some(stage) = cassette_track_b.multihost_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::CassetteReplay;
    }
    let rep_cassette_b = evaluate_dual_track_qualification(&cassette_track_b);
    assert!(!rep_cassette_b.is_admitted());
    assert!(!rep_cassette_b.track_b_multihost_admitted);
    assert!(rep_cassette_b.has_violation(MandateViolationCode::CassetteReplayNotFresh));

    // 2. loopback_unit in Track A or Track B -> E_RTM_LOOPBACK_UNIT_NOT_FRESH.
    let mut loopback_track_a = base.clone();
    if let Some(stage) = loopback_track_a.chaoscontrol_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::LoopbackUnit;
    }
    let rep_loopback_a = evaluate_dual_track_qualification(&loopback_track_a);
    assert!(!rep_loopback_a.is_admitted());
    assert!(rep_loopback_a.has_violation(MandateViolationCode::LoopbackUnitNotFresh));

    let mut loopback_track_b = base.clone();
    if let Some(stage) = loopback_track_b.multihost_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::LoopbackUnit;
    }
    let rep_loopback_b = evaluate_dual_track_qualification(&loopback_track_b);
    assert!(!rep_loopback_b.is_admitted());
    assert!(rep_loopback_b.has_violation(MandateViolationCode::LoopbackUnitNotFresh));

    // 3. hermetic_local_vm (both stage provenance and profile) -> E_RTM_PROVENANCE_SUBSTITUTION.
    let mut hermetic_stage_b = base.clone();
    if let Some(stage) = hermetic_stage_b.multihost_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::HermeticLocalVm;
    }
    let rep_hermetic_b = evaluate_dual_track_qualification(&hermetic_stage_b);
    assert!(!rep_hermetic_b.is_admitted());
    assert!(rep_hermetic_b.has_violation(MandateViolationCode::ProvenanceSubstitution));

    let mut hermetic_profile_a = base;
    hermetic_profile_a.chaoscontrol_envelope.profile = PromotionProfile::HermeticLocalVm;
    for stage in &mut hermetic_profile_a.chaoscontrol_envelope.stages {
        stage.provenance = MandateProvenanceClass::HermeticLocalVm;
    }
    let rep_hermetic_a = evaluate_dual_track_qualification(&hermetic_profile_a);
    assert!(!rep_hermetic_a.is_admitted());
    assert!(rep_hermetic_a.has_violation(MandateViolationCode::ProvenanceSubstitution));
    Ok(())
}

#[test]
fn deny_cross_track_vm_and_physical_substitution() -> TestResult {
    let base = valid_dual_track_input("cand-deny-cross-track")?;

    // Substituting Track A (ChaosControlVm) envelope into Track B (FleetMultiHost) -> DENY.
    let mut vm_for_physical = base.clone();
    vm_for_physical.multihost_envelope = base.chaoscontrol_envelope.clone();
    let rep_vm_for_phys = evaluate_dual_track_qualification(&vm_for_physical);
    assert!(!rep_vm_for_phys.is_admitted());
    assert!(!rep_vm_for_phys.track_b_multihost_admitted);
    assert!(rep_vm_for_phys.has_violation(MandateViolationCode::ProvenanceSubstitution));

    // Substituting Track B (FleetMultiHost) envelope into Track A (ChaosControlVm) -> DENY.
    let mut physical_for_vm = base.clone();
    physical_for_vm.chaoscontrol_envelope = base.multihost_envelope.clone();
    let rep_phys_for_vm = evaluate_dual_track_qualification(&physical_for_vm);
    assert!(!rep_phys_for_vm.is_admitted());
    assert!(!rep_phys_for_vm.track_a_chaoscontrol_admitted);
    assert!(rep_phys_for_vm.has_violation(MandateViolationCode::ProvenanceSubstitution));

    // Stage-level cross-substitution inside FleetMultiHost (ChaosControlVm stage) -> DENY.
    let mut stage_cross = base;
    if let Some(stage) = stage_cross.multihost_envelope.stages.first_mut() {
        stage.provenance = MandateProvenanceClass::DeterministicChaosControlVm;
    }
    let rep_stage_cross = evaluate_dual_track_qualification(&stage_cross);
    assert!(!rep_stage_cross.is_admitted());
    assert!(rep_stage_cross.has_violation(MandateViolationCode::ProvenanceSubstitution));
    Ok(())
}

#[test]
fn deny_same_host_substitution_and_single_host_floor_downgrade() -> TestResult {
    let base = valid_dual_track_input("cand-deny-same-host")?;

    // Duplicate IP address across two host IDs -> E_RTM_SAME_HOST_SUBSTITUTION.
    let mut dup_ip = base.clone();
    if let Some(stage) = dup_ip.multihost_envelope.stages.first_mut() {
        stage.host_endpoints = vec![
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
            HostEndpointObservation {
                physical_host_id: "aspen2".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
        ];
    }
    let rep_dup_ip = evaluate_dual_track_qualification(&dup_ip);
    assert!(!rep_dup_ip.is_admitted());
    assert!(rep_dup_ip.has_violation(MandateViolationCode::SameHostSubstitution));

    // Duplicate physical_host_id across two IP addresses -> E_RTM_SAME_HOST_SUBSTITUTION.
    let mut dup_host = base.clone();
    if let Some(stage) = dup_host.multihost_envelope.stages.first_mut() {
        stage.host_endpoints = vec![
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            },
            HostEndpointObservation {
                physical_host_id: "aspen1".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
            },
        ];
    }
    let rep_dup_host = evaluate_dual_track_qualification(&dup_host);
    assert!(!rep_dup_host.is_admitted());
    assert!(rep_dup_host.has_violation(MandateViolationCode::SameHostSubstitution));

    // Downgraded profile floor (min_distinct_physical_hosts = 1) -> DENY.
    let mut floor_one = base;
    floor_one.multihost_envelope.profile = PromotionProfile::FleetMultiHost {
        min_distinct_physical_hosts: 1,
    };
    let rep_floor = evaluate_dual_track_qualification(&floor_one);
    assert!(!rep_floor.is_admitted());
    assert!(rep_floor.has_violation(MandateViolationCode::InsufficientMultiHostFloor));
    Ok(())
}

#[test]
fn deny_missing_non_claims_and_shell_glue_executables() -> TestResult {
    let base = valid_dual_track_input("cand-deny-nonclaims-glue")?;

    // Missing top-level non_claims -> E_RTM_MISSING_NON_CLAIMS.
    let mut empty_top = base.clone();
    empty_top.non_claims.clear();
    let rep_top = evaluate_dual_track_qualification(&empty_top);
    assert!(!rep_top.is_admitted());
    assert!(rep_top.has_violation(MandateViolationCode::MissingNonClaims));

    // Blank stage non_claims in Track A -> E_RTM_MISSING_NON_CLAIMS.
    let mut blank_stage_a = base.clone();
    if let Some(stage) = blank_stage_a.chaoscontrol_envelope.stages.first_mut() {
        stage.non_claims = vec!["   \t ".to_owned()];
    }
    let rep_blank_a = evaluate_dual_track_qualification(&blank_stage_a);
    assert!(!rep_blank_a.is_admitted());
    assert!(rep_blank_a.has_violation(MandateViolationCode::MissingNonClaims));

    // Missing envelope non_claims in Track B -> E_RTM_MISSING_NON_CLAIMS.
    let mut empty_env_b = base.clone();
    empty_env_b.multihost_envelope.non_claims.clear();
    let rep_env_b = evaluate_dual_track_qualification(&empty_env_b);
    assert!(!rep_env_b.is_admitted());
    assert!(rep_env_b.has_violation(MandateViolationCode::MissingNonClaims));

    // Shell-glue executables in Track A and Track B -> E_RTM_SHELL_GLUE_FORBIDDEN.
    for bad_exec in ["bash", "sh", "python3", "zsh", "dash", "scripts/run.sh"] {
        let mut glue_a = base.clone();
        if let Some(stage) = glue_a.chaoscontrol_envelope.stages.first_mut() {
            bad_exec.clone_into(&mut stage.executable);
        }
        let rep_glue_a = evaluate_dual_track_qualification(&glue_a);
        assert!(!rep_glue_a.is_admitted());
        assert!(rep_glue_a.has_violation(MandateViolationCode::ShellGlueForbidden));

        let mut glue_b = base.clone();
        if let Some(stage) = glue_b.multihost_envelope.stages.first_mut() {
            bad_exec.clone_into(&mut stage.executable);
        }
        let rep_glue_b = evaluate_dual_track_qualification(&glue_b);
        assert!(!rep_glue_b.is_admitted());
        assert!(rep_glue_b.has_violation(MandateViolationCode::ShellGlueForbidden));
    }
    Ok(())
}

#[test]
fn deny_missing_fault_categories_failed_runs_and_unbound_stages() -> TestResult {
    let base = valid_dual_track_input("cand-deny-fault-coverage")?;

    // Dropping any one of the four required fault categories MUST fail closed.
    for omitted in ChaosControlFaultCategory::ALL {
        let mut partial = base.clone();
        partial
            .chaoscontrol_fault_runs
            .retain(|run| run.category != omitted);
        let report = evaluate_dual_track_qualification(&partial);
        assert!(!report.is_admitted());
        assert!(!report.track_a_chaoscontrol_admitted);
        assert_eq!(report.missing_fault_categories, vec![omitted]);
        assert!(report.has_reason_containing("E_DTQ_MISSING_FAULT_CATEGORY"));
    }

    // Unbounded step count (max_steps = 0) -> DENY.
    let mut zero_steps = base.clone();
    if let Some(run) = zero_steps.chaoscontrol_fault_runs.first_mut() {
        run.max_steps = 0;
    }
    let rep_steps = evaluate_dual_track_qualification(&zero_steps);
    assert!(!rep_steps.is_admitted());
    assert!(rep_steps.has_reason_containing("E_DTQ_INVALID_FAULT_RUN"));

    // Failed fault run -> DENY.
    let mut failed_run = base.clone();
    if let Some(run) = failed_run.chaoscontrol_fault_runs.first_mut() {
        run.passed = false;
    }
    let rep_failed = evaluate_dual_track_qualification(&failed_run);
    assert!(!rep_failed.is_admitted());
    assert!(rep_failed.has_violation(MandateViolationCode::StageFailedNoPromotion));

    // Unbound stage reference -> DENY.
    let mut unbound = base;
    if let Some(run) = unbound.chaoscontrol_fault_runs.first_mut() {
        run.stage_id = "unverified-ghost-stage".to_owned();
    }
    let rep_unbound = evaluate_dual_track_qualification(&unbound);
    assert!(!rep_unbound.is_admitted());
    assert!(rep_unbound.has_reason_containing("E_DTQ_UNBOUND_FAULT_STAGE"));
    Ok(())
}
