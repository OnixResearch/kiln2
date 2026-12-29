//! Phase 2 five-domain differential shadow-parity qualification, dual-track
//! Rising-Tide (`ChaosControlVm` + `FleetMultiHost`) qualification, and Wave 5
//! single-writer production cutover / legacy archival gates.
//!
//! Enforces `r[kiln2.rising_tide.shadow_parity_qualification]`,
//! `r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence]`,
//! `r[kiln2.rising_tide.single_writer_cutover_gate]`, and
//! `r[kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]` fail-closed without
//! touching production crates or adding workspace crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use differential_execution_core::{
    AdmittedObservation, ComparisonVerdict, MismatchPath, MismatchSurface,
    admit_independent_backends, compare_pairwise,
};
use kiln_domain::{
    AntiGoodhartRsiInput, Blake3EvidenceReceiptPort, Blake3Hex64, RsiPromotionVerdict,
    evaluate_anti_goodhart_rsi_gate, evaluate_ouroboros_proposal,
    verify_ouroboros_rsi_evidence_chain,
};
use kiln_lattice_compiler::{
    MIN_MULTI_HOST_PHYSICAL_HOSTS, MandateProvenanceClass, MandateViolationCode, PromotionProfile,
    RisingTideMandateReport, StageExecutionStatus, ValenceEvidenceEnvelope,
    evaluate_rising_tide_mandate,
};
use serde::{Deserialize, Serialize};

use crate::hygiene::MAX_PROD_RUST_LOC;
use crate::manifests::verify_deny_toml_crypto_bans;
use crate::supply_chain::{MAX_WORKSPACE_CRATES, PURE_CORE_CRATES, check_deny_toml_zero_ignores};
use crate::types::{ConformanceError, read_text};
use crate::workflows::{REQUIRED_RSI_CAMPAIGN_WORKFLOW, verify_kamacite_mneme_and_rsi_native};

pub use crate::manifests::{
    INCIDENT_GUARD_EXPORT_SCHEMA, IncidentGuardExport, LatticeSimRegressionFixture,
    MnemeStrictCheckResult, REQUIRED_ARCHITECTURE_MNEME_GUARDS, REQUIRED_RSI_INCIDENT_RUNBOOK,
    VerifiedIncidentGuardReceipt, check_architecture_mneme_rsi_and_incident_guards,
    expected_incident_mneme_guard_id, verify_incident_guard_ingestion,
    verify_tcb_conformance_mutation_gate,
};
pub use crate::workflows::{
    REQUIRED_OUROBOROS_CONTRACTS_FILE, check_lattice_sim_all_branches_output,
    check_ouroboros_contracts_invariants, check_rsi_campaign_workflow_invariants,
};

/// Canonical schema identifier for Phase 2 shadow-parity qualification reports.
pub const SHADOW_PARITY_QUALIFICATION_SCHEMA: &str = "kiln2.shadow-parity-qualification.v1";

/// Minimum isolated `shadow/*` soak duration in hours before single-writer cutover.
pub const MIN_SHADOW_SOAK_HOURS: u64 = 72;

/// Minimum Cockpit GUI DTO exported types verified (matches `contracts/cockpit-gui-dto/schema.json`).
pub const MIN_COCKPIT_DTO_TYPES_VERIFIED: usize = 17;

/// Required Aspen namespace prefix for isolated zero-side-effect shadow execution.
pub const SHADOW_NAMESPACE_PREFIX: &str = "shadow/";

/// Canonical schema identifier for dual-track (`ChaosControlVm` + `FleetMultiHost`) reports.
pub const DUAL_TRACK_QUALIFICATION_SCHEMA: &str = "kiln2.dual-track-qualification.v1";

/// All five Phase 2 shadow-parity domains required before single-writer cutover.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowParityDomain {
    Claims,
    HostDrains,
    MergeTrain,
    CockpitGuiDtos,
    CairnLifecycle,
}

impl ShadowParityDomain {
    /// Complete ordered list of all five required shadow-parity domains.
    pub const ALL: [Self; 5] = [
        Self::Claims,
        Self::HostDrains,
        Self::MergeTrain,
        Self::CockpitGuiDtos,
        Self::CairnLifecycle,
    ];

    /// Canonical snake-case wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::HostDrains => "host_drains",
            Self::MergeTrain => "merge_train",
            Self::CockpitGuiDtos => "cockpit_gui_dtos",
            Self::CairnLifecycle => "cairn_lifecycle",
        }
    }
}

impl fmt::Display for ShadowParityDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pairwise differential observations for a single [`ShadowParityDomain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowDomainParityRecord {
    pub domain: ShadowParityDomain,
    pub legacy: AdmittedObservation,
    pub kiln2: AdmittedObservation,
}

/// Input bundle submitted to [`evaluate_shadow_parity_qualification`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowParityQualificationInput {
    pub candidate_id: String,
    pub shadow_namespace: String,
    pub soak_hours: u64,
    pub external_write_count: u64,
    pub cockpit_dto_types_verified: usize,
    pub domain_records: Vec<ShadowDomainParityRecord>,
    pub non_claims: Vec<String>,
}

/// Evaluated pairwise differential outcome for one [`ShadowParityDomain`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowDomainParityOutcome {
    pub domain: ShadowParityDomain,
    pub independent_backends: bool,
    pub verdict: ComparisonVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch: Option<MismatchPath>,
    pub legacy_case_hex: String,
    pub kiln2_case_hex: String,
}

/// Deterministic, content-addressed Phase 2 shadow-parity qualification receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowParityQualificationReport {
    pub schema: String,
    pub candidate_id: String,
    pub shadow_namespace: String,
    pub soak_hours: u64,
    pub external_write_count: u64,
    pub cockpit_dto_types_verified: usize,
    pub domain_outcomes: Vec<ShadowDomainParityOutcome>,
    pub non_claims: Vec<String>,
    pub admitted: bool,
    pub reasons: Vec<String>,
    pub qualification_digest: Blake3Hex64,
}

impl ShadowParityQualificationReport {
    /// Returns `true` only when all five domains and isolation invariants passed with zero reasons.
    pub fn is_admitted(&self) -> bool {
        self.admitted && self.reasons.is_empty()
    }

    /// Return the recorded [`MismatchPath`] for `domain`, if any divergence occurred.
    pub fn mismatch_for(&self, domain: ShadowParityDomain) -> Option<MismatchPath> {
        self.domain_outcomes
            .iter()
            .find(|outcome| outcome.domain == domain)
            .and_then(|outcome| outcome.mismatch)
    }

    /// Returns `true` when at least one denial reason contains `needle`.
    pub fn has_reason_containing(&self, needle: &str) -> bool {
        self.reasons.iter().any(|reason| reason.contains(needle))
    }
}

/// Fault categories required for Track A (`ChaosControlVm`) deterministic exploration.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChaosControlFaultCategory {
    NetworkPartition,
    LeaderCrash,
    ClockSkew,
    MidDrainFault,
}

impl ChaosControlFaultCategory {
    /// Complete ordered list of all four required `chaoscontrol-explore` fault categories.
    pub const ALL: [Self; 4] = [
        Self::NetworkPartition,
        Self::LeaderCrash,
        Self::ClockSkew,
        Self::MidDrainFault,
    ];

    /// Canonical snake-case wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkPartition => "network_partition",
            Self::LeaderCrash => "leader_crash",
            Self::ClockSkew => "clock_skew",
            Self::MidDrainFault => "mid_drain_fault",
        }
    }
}

impl fmt::Display for ChaosControlFaultCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Replayable deterministic `chaoscontrol-explore` fault-injection run bound to a stage ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChaosControlFaultRun {
    pub category: ChaosControlFaultCategory,
    pub stage_id: String,
    pub seed: u64,
    pub max_steps: u64,
    pub passed: bool,
}

/// Input submitted to [`evaluate_dual_track_qualification`] and [`DualTrackQualificationGate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualTrackQualificationInput {
    pub candidate_id: String,
    pub chaoscontrol_envelope: ValenceEvidenceEnvelope,
    pub chaoscontrol_fault_runs: Vec<ChaosControlFaultRun>,
    pub multihost_envelope: ValenceEvidenceEnvelope,
    pub non_claims: Vec<String>,
}

/// Deterministic, content-addressed dual-track (`ChaosControlVm` + `FleetMultiHost`) receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualTrackQualificationReport {
    pub schema: String,
    pub candidate_id: String,
    pub track_a_chaoscontrol_admitted: bool,
    pub track_b_multihost_admitted: bool,
    pub covered_fault_categories: Vec<ChaosControlFaultCategory>,
    pub missing_fault_categories: Vec<ChaosControlFaultCategory>,
    pub distinct_physical_host_count: u16,
    pub distinct_routable_address_count: u16,
    pub validated_host_selector_count: usize,
    pub chaoscontrol_report: RisingTideMandateReport,
    pub multihost_report: RisingTideMandateReport,
    pub violation_codes: Vec<MandateViolationCode>,
    pub reasons: Vec<String>,
    pub non_claims: Vec<String>,
    pub admitted: bool,
    pub qualification_digest: Blake3Hex64,
}

impl DualTrackQualificationReport {
    /// Returns `true` only when both Track A and Track B passed with zero violations or reasons.
    pub fn is_admitted(&self) -> bool {
        self.admitted && self.reasons.is_empty() && self.violation_codes.is_empty()
    }

    /// Returns `true` when `violation_codes` contains `code`.
    pub fn has_violation(&self, code: MandateViolationCode) -> bool {
        self.violation_codes.contains(&code)
    }

    /// Returns `true` when at least one denial reason contains `needle`.
    pub fn has_reason_containing(&self, needle: &str) -> bool {
        self.reasons.iter().any(|reason| reason.contains(needle))
    }
}

/// Fail-closed gate enforcing both Track A (`ChaosControlVm`) and Track B (`FleetMultiHost`)
/// Rising-Tide qualification without cross-track provenance substitution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DualTrackQualificationGate {
    pub min_distinct_physical_hosts: u16,
}

impl Default for DualTrackQualificationGate {
    fn default() -> Self {
        Self::new()
    }
}

impl DualTrackQualificationGate {
    /// Construct the canonical dual-track gate with `min_distinct_physical_hosts = 2`.
    pub const fn new() -> Self {
        Self {
            min_distinct_physical_hosts: MIN_MULTI_HOST_PHYSICAL_HOSTS,
        }
    }

    /// Evaluate `input` fail-closed against both Rising-Tide qualification tracks.
    pub fn evaluate(&self, input: &DualTrackQualificationInput) -> DualTrackQualificationReport {
        evaluate_dual_track_with_floor(input, self.min_distinct_physical_hosts)
    }
}

/// Evaluate Phase 2 five-domain shadow-parity qualification fail-closed.
pub fn evaluate_shadow_parity_qualification(
    input: &ShadowParityQualificationInput,
) -> ShadowParityQualificationReport {
    let candidate_id = input.candidate_id.trim().to_owned();
    let shadow_namespace = input.shadow_namespace.trim().to_owned();
    let mut reasons = Vec::new();

    validate_shadow_header(input, &candidate_id, &shadow_namespace, &mut reasons);
    let domain_outcomes = evaluate_shadow_domains(&input.domain_records, &mut reasons);
    let admitted = reasons.is_empty();
    let qualification_digest = compute_shadow_digest(
        &candidate_id,
        &shadow_namespace,
        input,
        &domain_outcomes,
        admitted,
        &reasons,
    );

    ShadowParityQualificationReport {
        schema: SHADOW_PARITY_QUALIFICATION_SCHEMA.to_owned(),
        candidate_id,
        shadow_namespace,
        soak_hours: input.soak_hours,
        external_write_count: input.external_write_count,
        cockpit_dto_types_verified: input.cockpit_dto_types_verified,
        domain_outcomes,
        non_claims: input.non_claims.clone(),
        admitted,
        reasons,
        qualification_digest,
    }
}

/// Evaluate dual-track (`ChaosControlVm` + `FleetMultiHost`) qualification fail-closed.
pub fn evaluate_dual_track_qualification(
    input: &DualTrackQualificationInput,
) -> DualTrackQualificationReport {
    DualTrackQualificationGate::new().evaluate(input)
}

fn validate_shadow_header(
    input: &ShadowParityQualificationInput,
    candidate_id: &str,
    shadow_namespace: &str,
    reasons: &mut Vec<String>,
) {
    if candidate_id.is_empty() {
        reasons.push("E_SPQ_EMPTY_CANDIDATE_ID: candidate_id must not be empty".to_owned());
    }
    if input.soak_hours < MIN_SHADOW_SOAK_HOURS {
        reasons.push(format!(
            "E_SPQ_INSUFFICIENT_SOAK_WINDOW: soak_hours {} is below minimum {MIN_SHADOW_SOAK_HOURS}",
            input.soak_hours
        ));
    }
    if !is_valid_shadow_namespace(shadow_namespace) {
        reasons.push(format!(
            "E_SPQ_INVALID_SHADOW_NAMESPACE: shadow_namespace `{shadow_namespace}` must be isolated under `shadow/<name>`"
        ));
    }
    if input.external_write_count != 0 {
        reasons.push(format!(
            "E_SPQ_SHADOW_EXTERNAL_WRITE: shadow namespace recorded {} external write(s); expected 0",
            input.external_write_count
        ));
    }
    if input.cockpit_dto_types_verified < MIN_COCKPIT_DTO_TYPES_VERIFIED {
        reasons.push(format!(
            "E_SPQ_COCKPIT_DTO_COVERAGE: verified {} Cockpit GUI DTO type(s); required >= {MIN_COCKPIT_DTO_TYPES_VERIFIED}",
            input.cockpit_dto_types_verified
        ));
    }
    if !has_non_empty_non_claims(&input.non_claims) {
        reasons.push(
            "E_RTM_MISSING_NON_CLAIMS: shadow parity qualification requires at least one non-empty non-claim"
                .to_owned(),
        );
    }
}

pub(crate) fn is_valid_shadow_namespace(namespace: &str) -> bool {
    let Some(suffix) = namespace.strip_prefix(SHADOW_NAMESPACE_PREFIX) else {
        return false;
    };
    !suffix.is_empty()
        && !suffix.contains("..")
        && !suffix
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
}

fn evaluate_shadow_domains(
    records: &[ShadowDomainParityRecord],
    reasons: &mut Vec<String>,
) -> Vec<ShadowDomainParityOutcome> {
    let mut by_domain: BTreeMap<ShadowParityDomain, ShadowDomainParityOutcome> = BTreeMap::new();
    for record in records {
        let outcome = evaluate_single_shadow_domain(record, reasons);
        if by_domain.insert(record.domain, outcome).is_some() {
            reasons.push(format!(
                "E_SPQ_DUPLICATE_DOMAIN: duplicate shadow parity record for domain `{}`",
                record.domain
            ));
        }
    }
    for required in ShadowParityDomain::ALL {
        if !by_domain.contains_key(&required) {
            reasons.push(format!(
                "E_SPQ_MISSING_DOMAIN: missing required shadow parity domain `{required}`"
            ));
        }
    }
    by_domain.into_values().collect()
}

fn evaluate_single_shadow_domain(
    record: &ShadowDomainParityRecord,
    reasons: &mut Vec<String>,
) -> ShadowDomainParityOutcome {
    let independence = admit_independent_backends(Some(&record.legacy), Some(&record.kiln2));
    let independent_backends = independence.is_ok();
    if let Err(err) = independence {
        reasons.push(format!(
            "E_SPQ_NON_INDEPENDENT_BACKENDS: domain `{}` failed independence gate: {err:?}",
            record.domain
        ));
    }

    let legacy_case = record.legacy.observation().case;
    let kiln2_case = record.kiln2.observation().case;
    if legacy_case != kiln2_case {
        reasons.push(format!(
            "E_SPQ_CASE_MISMATCH: domain `{}` compared observations from distinct execution cases",
            record.domain
        ));
    }

    let report = compare_pairwise(&record.legacy, &record.kiln2);
    if report.verdict != ComparisonVerdict::Agreement || report.mismatch.is_some() {
        reasons.push(format!(
            "E_SPQ_PARITY_DRIFT: domain `{}` diverged ({:?}) at {:?}",
            record.domain, report.verdict, report.mismatch
        ));
    }

    ShadowDomainParityOutcome {
        domain: record.domain,
        independent_backends,
        verdict: report.verdict,
        mismatch: report.mismatch,
        legacy_case_hex: legacy_case.to_hex(),
        kiln2_case_hex: kiln2_case.to_hex(),
    }
}

fn evaluate_dual_track_with_floor(
    input: &DualTrackQualificationInput,
    configured_floor: u16,
) -> DualTrackQualificationReport {
    let candidate_id = input.candidate_id.trim().to_owned();
    let effective_floor = configured_floor.max(MIN_MULTI_HOST_PHYSICAL_HOSTS);
    let mut violations: BTreeSet<MandateViolationCode> = BTreeSet::new();
    let mut reasons = Vec::new();

    validate_dual_track_header(input, &candidate_id, &mut violations, &mut reasons);

    let chaoscontrol_report = evaluate_rising_tide_mandate(&input.chaoscontrol_envelope);
    let (covered_fault_categories, missing_fault_categories, chaoscontrol_ok) =
        evaluate_track_a(input, &chaoscontrol_report, &mut violations, &mut reasons);

    let multihost_report = evaluate_rising_tide_mandate(&input.multihost_envelope);
    let multihost_ok = evaluate_track_b(
        input,
        &multihost_report,
        effective_floor,
        &mut violations,
        &mut reasons,
    );

    let violation_codes: Vec<MandateViolationCode> = violations.into_iter().collect();
    let admitted =
        chaoscontrol_ok && multihost_ok && reasons.is_empty() && violation_codes.is_empty();
    let distinct_physical_host_count = multihost_report
        .lattice_verdict
        .distinct_physical_host_count;
    let distinct_routable_address_count = multihost_report
        .lattice_verdict
        .distinct_routable_address_count;
    let validated_host_selector_count = multihost_report.validated_host_selectors.len();
    let qualification_digest = compute_dual_track_digest(&DualTrackDigestInput {
        candidate_id: &candidate_id,
        chaos_digest: &chaoscontrol_report.report_digest,
        fleet_digest: &multihost_report.report_digest,
        covered: &covered_fault_categories,
        missing: &missing_fault_categories,
        codes: &violation_codes,
        non_claims: &input.non_claims,
        admitted,
        reasons: &reasons,
    });

    DualTrackQualificationReport {
        schema: DUAL_TRACK_QUALIFICATION_SCHEMA.to_owned(),
        candidate_id,
        track_a_chaoscontrol_admitted: chaoscontrol_ok,
        track_b_multihost_admitted: multihost_ok,
        covered_fault_categories,
        missing_fault_categories,
        distinct_physical_host_count,
        distinct_routable_address_count,
        validated_host_selector_count,
        chaoscontrol_report,
        multihost_report,
        violation_codes,
        reasons,
        non_claims: input.non_claims.clone(),
        admitted,
        qualification_digest,
    }
}

fn validate_dual_track_header(
    input: &DualTrackQualificationInput,
    candidate_id: &str,
    violations: &mut BTreeSet<MandateViolationCode>,
    reasons: &mut Vec<String>,
) {
    if candidate_id.is_empty() {
        violations.insert(MandateViolationCode::InvalidField);
        reasons.push("E_RTM_INVALID_FIELD: dual-track candidate_id must not be empty".to_owned());
    }
    if !has_non_empty_non_claims(&input.non_claims) {
        violations.insert(MandateViolationCode::MissingNonClaims);
        reasons.push(
            "E_RTM_MISSING_NON_CLAIMS: dual-track qualification requires non-empty non_claims"
                .to_owned(),
        );
    }
    if input.chaoscontrol_envelope.candidate_id.trim() != candidate_id {
        violations.insert(MandateViolationCode::InvalidField);
        reasons.push(format!(
            "E_DTQ_CANDIDATE_MISMATCH: Track A candidate_id `{}` does not match `{candidate_id}`",
            input.chaoscontrol_envelope.candidate_id.trim()
        ));
    }
    if input.multihost_envelope.candidate_id.trim() != candidate_id {
        violations.insert(MandateViolationCode::InvalidField);
        reasons.push(format!(
            "E_DTQ_CANDIDATE_MISMATCH: Track B candidate_id `{}` does not match `{candidate_id}`",
            input.multihost_envelope.candidate_id.trim()
        ));
    }
}

fn evaluate_track_a(
    input: &DualTrackQualificationInput,
    report: &RisingTideMandateReport,
    violations: &mut BTreeSet<MandateViolationCode>,
    reasons: &mut Vec<String>,
) -> (
    Vec<ChaosControlFaultCategory>,
    Vec<ChaosControlFaultCategory>,
    bool,
) {
    let mut track_ok = report.is_admitted();
    if input.chaoscontrol_envelope.profile != PromotionProfile::ChaosControlVm {
        track_ok = false;
        violations.insert(MandateViolationCode::ProvenanceSubstitution);
        reasons.push(format!(
            "E_RTM_PROVENANCE_SUBSTITUTION: Track A requires PromotionProfile::ChaosControlVm, got {:?}",
            input.chaoscontrol_envelope.profile
        ));
    }
    collect_mandate_violations("track_a", report, violations, reasons);

    let (covered, missing, runs_ok) = evaluate_chaoscontrol_fault_runs(
        &input.chaoscontrol_envelope,
        &input.chaoscontrol_fault_runs,
        violations,
        reasons,
    );
    (covered, missing, track_ok && runs_ok)
}

fn evaluate_chaoscontrol_fault_runs(
    envelope: &ValenceEvidenceEnvelope,
    runs: &[ChaosControlFaultRun],
    violations: &mut BTreeSet<MandateViolationCode>,
    reasons: &mut Vec<String>,
) -> (
    Vec<ChaosControlFaultCategory>,
    Vec<ChaosControlFaultCategory>,
    bool,
) {
    let valid_stage_ids: BTreeSet<&str> = envelope
        .stages
        .iter()
        .filter(|stage| {
            stage.status == StageExecutionStatus::Passed
                && stage.provenance == MandateProvenanceClass::DeterministicChaosControlVm
        })
        .map(|stage| stage.stage_id.as_str())
        .collect();

    let mut covered_set = BTreeSet::new();
    let mut runs_ok = true;
    for run in runs {
        let stage_id = run.stage_id.trim();
        if run.max_steps == 0 {
            runs_ok = false;
            violations.insert(MandateViolationCode::InvalidField);
            reasons.push(format!(
                "E_DTQ_INVALID_FAULT_RUN: fault run `{}` ({stage_id}) must bound max_steps > 0",
                run.category
            ));
            continue;
        }
        if !run.passed {
            runs_ok = false;
            violations.insert(MandateViolationCode::StageFailedNoPromotion);
            reasons.push(format!(
                "E_RTM_STAGE_FAILED_NO_PROMOTION: chaoscontrol fault run `{}` ({stage_id}) did not pass",
                run.category
            ));
            continue;
        }
        if !valid_stage_ids.contains(stage_id) {
            runs_ok = false;
            violations.insert(MandateViolationCode::ProvenanceSubstitution);
            reasons.push(format!(
                "E_DTQ_UNBOUND_FAULT_STAGE: fault run `{}` references stage `{stage_id}` not backed by a passing deterministic_chaoscontrol_vm stage",
                run.category
            ));
            continue;
        }
        covered_set.insert(run.category);
    }

    let missing: Vec<ChaosControlFaultCategory> = ChaosControlFaultCategory::ALL
        .into_iter()
        .filter(|category| !covered_set.contains(category))
        .collect();
    for category in &missing {
        runs_ok = false;
        reasons.push(format!(
            "E_DTQ_MISSING_FAULT_CATEGORY: Track A ChaosControlVm missing required fault category `{category}`"
        ));
    }
    (covered_set.into_iter().collect(), missing, runs_ok)
}

fn evaluate_track_b(
    input: &DualTrackQualificationInput,
    report: &RisingTideMandateReport,
    effective_floor: u16,
    violations: &mut BTreeSet<MandateViolationCode>,
    reasons: &mut Vec<String>,
) -> bool {
    let mut track_ok = report.is_admitted();
    match input.multihost_envelope.profile {
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts,
        } => {
            if min_distinct_physical_hosts < effective_floor {
                track_ok = false;
                violations.insert(MandateViolationCode::InsufficientMultiHostFloor);
                reasons.push(format!(
                    "E_RTM_INSUFFICIENT_MULTI_HOST_FLOOR: Track B requires >= {effective_floor} distinct physical hosts, got {min_distinct_physical_hosts}"
                ));
            }
        }
        other => {
            track_ok = false;
            violations.insert(MandateViolationCode::ProvenanceSubstitution);
            reasons.push(format!(
                "E_RTM_PROVENANCE_SUBSTITUTION: Track B requires PromotionProfile::FleetMultiHost, got {other:?}"
            ));
        }
    }

    collect_mandate_violations("track_b", report, violations, reasons);

    let host_count = report.lattice_verdict.distinct_physical_host_count;
    let addr_count = report.lattice_verdict.distinct_routable_address_count;
    if host_count < effective_floor || addr_count < effective_floor {
        track_ok = false;
        violations.insert(MandateViolationCode::SameHostSubstitution);
        reasons.push(format!(
            "E_RTM_SAME_HOST_SUBSTITUTION: Track B observed {host_count} distinct host(s) and {addr_count} distinct routable address(es); required >= {effective_floor}"
        ));
    }
    if report.validated_host_selectors.len() < usize::from(effective_floor) {
        track_ok = false;
        violations.insert(MandateViolationCode::InvalidHostControlBinding);
        reasons.push(format!(
            "E_RTM_INVALID_HOST_CONTROL_BINDING: Track B validated {} host-control selector(s); required >= {effective_floor}",
            report.validated_host_selectors.len()
        ));
    }
    if !report.evidence_artifact_id.starts_with("blake3:") {
        track_ok = false;
        violations.insert(MandateViolationCode::InvalidArtifactBinding);
        reasons.push(format!(
            "E_RTM_INVALID_ARTIFACT_BINDING: Track B artifact binding `{}` is not BLAKE3 content-addressed",
            report.evidence_artifact_id
        ));
    }
    track_ok
}

fn collect_mandate_violations(
    track_label: &str,
    report: &RisingTideMandateReport,
    violations: &mut BTreeSet<MandateViolationCode>,
    reasons: &mut Vec<String>,
) {
    for violation in &report.violations {
        violations.insert(violation.code);
        reasons.push(format!(
            "{track_label}:{}: {}",
            violation.code.as_code(),
            violation.detail
        ));
    }
}

pub(crate) fn has_non_empty_non_claims(non_claims: &[String]) -> bool {
    !non_claims.is_empty() && non_claims.iter().all(|entry| !entry.trim().is_empty())
}

fn compute_shadow_digest(
    candidate_id: &str,
    shadow_namespace: &str,
    input: &ShadowParityQualificationInput,
    outcomes: &[ShadowDomainParityOutcome],
    admitted: bool,
    reasons: &[String],
) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.shadow-parity-qualification.v1\0");
    buf.push_str(candidate_id);
    buf.push_str(shadow_namespace);
    buf.push_u64(input.soak_hours);
    buf.push_u64(input.external_write_count);
    buf.push_usize(input.cockpit_dto_types_verified);
    buf.push_bool(admitted);
    for outcome in outcomes {
        buf.push_str(outcome.domain.as_str());
        buf.push_bool(outcome.independent_backends);
        buf.push_str(verdict_label(outcome.verdict));
        buf.push_mismatch(outcome.mismatch);
        buf.push_str(&outcome.legacy_case_hex);
        buf.push_str(&outcome.kiln2_case_hex);
    }
    buf.push_sorted_trimmed(&input.non_claims);
    buf.push_strings(reasons);
    buf.finish()
}

struct DualTrackDigestInput<'a> {
    candidate_id: &'a str,
    chaos_digest: &'a Blake3Hex64,
    fleet_digest: &'a Blake3Hex64,
    covered: &'a [ChaosControlFaultCategory],
    missing: &'a [ChaosControlFaultCategory],
    codes: &'a [MandateViolationCode],
    non_claims: &'a [String],
    admitted: bool,
    reasons: &'a [String],
}

fn compute_dual_track_digest(input: &DualTrackDigestInput<'_>) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.dual-track-qualification.v1\0");
    buf.push_str(input.candidate_id);
    buf.push_bytes(input.chaos_digest.as_bytes());
    buf.push_bytes(input.fleet_digest.as_bytes());
    buf.push_bool(input.admitted);
    for cat in input.covered {
        buf.push_str(cat.as_str());
    }
    buf.push_str("missing");
    for cat in input.missing {
        buf.push_str(cat.as_str());
    }
    for code in input.codes {
        buf.push_str(code.as_code());
    }
    buf.push_sorted_trimmed(input.non_claims);
    buf.push_strings(input.reasons);
    buf.finish()
}

const fn verdict_label(verdict: ComparisonVerdict) -> &'static str {
    match verdict {
        ComparisonVerdict::Agreement => "agreement",
        ComparisonVerdict::Divergence => "divergence",
    }
}

const fn surface_label(surface: MismatchSurface) -> &'static str {
    match surface {
        MismatchSurface::ValueSchema => "value_schema",
        MismatchSurface::ValueBytes => "value_bytes",
        MismatchSurface::EventCount => "event_count",
        MismatchSurface::EventClass => "event_class",
        MismatchSurface::EventOperation => "event_operation",
        MismatchSurface::EventPayload => "event_payload",
        MismatchSurface::Trap => "trap",
        MismatchSurface::Interrupt => "interrupt",
        MismatchSurface::Resource => "resource",
        MismatchSurface::FinalState => "final_state",
        MismatchSurface::SetMetadata => "set_metadata",
    }
}

pub(crate) struct DigestBuf(Vec<u8>);

impl DigestBuf {
    pub(crate) fn new(domain: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(domain.len().saturating_add(256));
        bytes.extend_from_slice(domain);
        Self(bytes)
    }

    pub(crate) fn push_bytes(&mut self, data: &[u8]) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(data);
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        self.push_bytes(text.as_bytes());
    }

    pub(crate) fn push_u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn push_usize(&mut self, value: usize) {
        self.push_u64(u64::try_from(value).unwrap_or(u64::MAX));
    }

    pub(crate) fn push_bool(&mut self, value: bool) {
        self.0.push(u8::from(value));
    }

    pub(crate) fn push_mismatch(&mut self, mismatch: Option<MismatchPath>) {
        match mismatch {
            None => self.0.push(0),
            Some(path) => {
                self.0.push(1);
                self.push_str(surface_label(path.surface));
                match path.index {
                    None => self.0.push(0),
                    Some(idx) => {
                        self.0.push(1);
                        self.push_u64(u64::from(idx));
                    }
                }
            }
        }
    }

    pub(crate) fn push_strings(&mut self, items: &[String]) {
        self.push_usize(items.len());
        for item in items {
            self.push_str(item);
        }
    }

    pub(crate) fn push_sorted_trimmed(&mut self, items: &[String]) {
        let mut sorted: Vec<&str> = items.iter().map(|s| s.trim()).collect();
        sorted.sort_unstable();
        self.push_usize(sorted.len());
        for item in sorted {
            self.push_str(item);
        }
    }

    pub(crate) fn finish(self) -> Blake3Hex64 {
        Blake3Hex64::hash_bytes(&self.0)
    }
}

/// Canonical schema identifier for Wave 5 single-writer production cutover gate reports.
pub const SINGLE_WRITER_CUTOVER_SCHEMA: &str = "kiln2.single-writer-cutover.v1";

/// Exact ordered 4-step staging rollback drill required prior to single-writer cutover.
pub const REQUIRED_ROLLBACK_DRILL_STEPS: [&str; 4] = [
    "revoke_kiln2_write_credentials",
    "switch_kiln2_read_only_shadow",
    "reconcile_journal",
    "restore_legacy_kiln_single_writer",
];

/// Minimum clean production soak duration (in days) required before Phase 4 legacy archival.
pub const MIN_ARCHIVAL_SOAK_DAYS: u64 = 7;

/// Maximum `<host> system` claim lease duration (in minutes) allowed for single-trunk `onix-deploy`.
pub const MAX_SYSTEM_CLAIM_MINUTES: u64 = 30;

const REQUIRED_DEPLOY_TOOL: &str = "onix-deploy";
const REQUIRED_DEPLOY_BRANCH: &str = "main";

/// Production cutover phase evaluated by [`evaluate_single_writer_cutover`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutoverPhase {
    SingleWriterActivation,
    LegacyArchival,
}

impl CutoverPhase {
    /// Canonical snake-case wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleWriterActivation => "single_writer_activation",
            Self::LegacyArchival => "legacy_archival",
        }
    }
}

impl fmt::Display for CutoverPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Legacy writer revocation and strictly monotonic epoch fence evidence for single-writer handoff.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutoverAuthorityEvidence {
    pub legacy_writer_revoked: bool,
    pub legacy_forge_tokens_revoked: bool,
    pub legacy_epoch: u64,
    pub kiln2_epoch: u64,
}

/// Single-trunk `onix-deploy` deployment provenance for NixOS host cutover and decommission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnixDeployProvenance {
    pub deploy_tool: String,
    pub deploy_branch: String,
    pub system_claim_minutes: u64,
    pub prev_gen_rollback_enabled: bool,
}

/// Input bundle submitted to [`evaluate_single_writer_cutover`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleWriterCutoverInput {
    pub shadow_parity: ShadowParityQualificationReport,
    pub dual_track: DualTrackQualificationReport,
    pub authority: CutoverAuthorityEvidence,
    pub rollback_drill_steps: Vec<String>,
    pub deploy: OnixDeployProvenance,
    pub phase: CutoverPhase,
    pub soak_days: u64,
    pub rollback_triggers: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_bao_root: Option<Blake3Hex64>,
    pub non_claims: Vec<String>,
}

/// Deterministic, content-addressed Wave 5 single-writer cutover / archival verdict.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SingleWriterCutoverReport {
    pub schema: String,
    pub phase: CutoverPhase,
    pub admitted: bool,
    pub violation_codes: Vec<String>,
    pub verdict_digest: Blake3Hex64,
    pub non_claims: Vec<String>,
}

impl SingleWriterCutoverReport {
    /// Returns `true` only when the verdict is admitted with zero violation codes.
    pub fn is_admitted(&self) -> bool {
        self.admitted && self.violation_codes.is_empty()
    }

    /// Returns `true` when `violation_codes` contains `code`.
    pub fn has_violation(&self, code: &str) -> bool {
        self.violation_codes.iter().any(|entry| entry == code)
    }
}

/// Evaluate Wave 5 single-writer cutover (`SingleWriterActivation`) or Phase 4 legacy archival
/// (`LegacyArchival`) fail-closed across shadow parity, dual-track qualification, monotonic epoch
/// fencing, ordered 4-step rollback drill, single-trunk `onix-deploy` provenance, and soak gates.
pub fn evaluate_single_writer_cutover(
    input: &SingleWriterCutoverInput,
) -> SingleWriterCutoverReport {
    let mut violations: BTreeSet<&'static str> = BTreeSet::new();

    validate_cutover_qualifications(input, &mut violations);
    validate_cutover_authority_and_drill(input, &mut violations);
    validate_cutover_deploy_and_archival(input, &mut violations);

    let violation_codes: Vec<String> = violations.into_iter().map(str::to_owned).collect();
    let admitted = violation_codes.is_empty();
    let verdict_digest = compute_cutover_digest(input, admitted, &violation_codes);

    SingleWriterCutoverReport {
        schema: SINGLE_WRITER_CUTOVER_SCHEMA.to_owned(),
        phase: input.phase,
        admitted,
        violation_codes,
        verdict_digest,
        non_claims: input.non_claims.clone(),
    }
}

fn validate_cutover_qualifications(
    input: &SingleWriterCutoverInput,
    violations: &mut BTreeSet<&'static str>,
) {
    if !input.shadow_parity.is_admitted()
        || input.shadow_parity.schema != SHADOW_PARITY_QUALIFICATION_SCHEMA
        || input.shadow_parity.domain_outcomes.len() != ShadowParityDomain::ALL.len()
    {
        violations.insert("E_CUTOVER_SHADOW_PARITY_NOT_ADMITTED");
    }

    if !input.dual_track.is_admitted() || input.dual_track.schema != DUAL_TRACK_QUALIFICATION_SCHEMA
    {
        violations.insert("E_CUTOVER_DUAL_TRACK_NOT_ADMITTED");
    }
    if !input.dual_track.track_a_chaoscontrol_admitted
        || !input.dual_track.missing_fault_categories.is_empty()
    {
        violations.insert("E_CUTOVER_CHAOSCONTROL_REQUIRED");
    }
    if !input.dual_track.track_b_multihost_admitted
        || input.dual_track.distinct_physical_host_count < MIN_MULTI_HOST_PHYSICAL_HOSTS
    {
        violations.insert("E_CUTOVER_MULTIHOST_FLOOR_REQUIRED");
    }
}

fn validate_cutover_authority_and_drill(
    input: &SingleWriterCutoverInput,
    violations: &mut BTreeSet<&'static str>,
) {
    if !input.authority.legacy_writer_revoked {
        violations.insert("E_CUTOVER_LEGACY_WRITER_ACTIVE");
    }
    if !input.authority.legacy_forge_tokens_revoked {
        violations.insert("E_CUTOVER_LEGACY_FORGE_TOKENS_ACTIVE");
    }
    if input.authority.kiln2_epoch <= input.authority.legacy_epoch {
        violations.insert("E_CUTOVER_NON_MONOTONIC_EPOCH");
    }

    let steps_match = input.rollback_drill_steps.len() == REQUIRED_ROLLBACK_DRILL_STEPS.len()
        && input
            .rollback_drill_steps
            .iter()
            .zip(REQUIRED_ROLLBACK_DRILL_STEPS.iter())
            .all(|(actual, expected)| actual.trim() == *expected);
    if !steps_match {
        violations.insert("E_CUTOVER_ROLLBACK_DRILL_INVALID");
    }
}

fn validate_cutover_deploy_and_archival(
    input: &SingleWriterCutoverInput,
    violations: &mut BTreeSet<&'static str>,
) {
    if input.deploy.deploy_tool.trim() != REQUIRED_DEPLOY_TOOL {
        violations.insert("E_CUTOVER_DEPLOY_TOOL_FORBIDDEN");
    }
    if input.deploy.deploy_branch.trim() != REQUIRED_DEPLOY_BRANCH {
        violations.insert("E_CUTOVER_DEPLOY_BRANCH_NOT_MAIN");
    }
    if input.deploy.system_claim_minutes == 0
        || input.deploy.system_claim_minutes > MAX_SYSTEM_CLAIM_MINUTES
    {
        violations.insert("E_CUTOVER_SYSTEM_CLAIM_EXCEEDS_CAP");
    }
    if !input.deploy.prev_gen_rollback_enabled {
        violations.insert("E_CUTOVER_PREV_GEN_ROLLBACK_DISABLED");
    }
    if !has_non_empty_non_claims(&input.non_claims) {
        violations.insert("E_CUTOVER_MISSING_NON_CLAIMS");
    }

    if input.phase == CutoverPhase::LegacyArchival {
        if input.soak_days < MIN_ARCHIVAL_SOAK_DAYS {
            violations.insert("E_CUTOVER_ARCHIVAL_SOAK_INCOMPLETE");
        }
        if input.rollback_triggers > 0 {
            violations.insert("E_CUTOVER_ARCHIVAL_ROLLBACK_TRIGGERED");
        }
        if input.archive_bao_root.is_none() {
            violations.insert("E_CUTOVER_ARCHIVAL_BAO_ROOT_MISSING");
        }
    }
}

fn compute_cutover_digest(
    input: &SingleWriterCutoverInput,
    admitted: bool,
    violation_codes: &[String],
) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.single-writer-cutover.v1\0");
    buf.push_str(input.phase.as_str());
    buf.push_bytes(input.shadow_parity.qualification_digest.as_bytes());
    buf.push_bytes(input.dual_track.qualification_digest.as_bytes());
    buf.push_bool(input.authority.legacy_writer_revoked);
    buf.push_bool(input.authority.legacy_forge_tokens_revoked);
    buf.push_u64(input.authority.legacy_epoch);
    buf.push_u64(input.authority.kiln2_epoch);
    buf.push_usize(input.rollback_drill_steps.len());
    for step in &input.rollback_drill_steps {
        buf.push_str(step.trim());
    }
    buf.push_str(input.deploy.deploy_tool.trim());
    buf.push_str(input.deploy.deploy_branch.trim());
    buf.push_u64(input.deploy.system_claim_minutes);
    buf.push_bool(input.deploy.prev_gen_rollback_enabled);
    buf.push_u64(input.soak_days);
    buf.push_u64(input.rollback_triggers);
    match &input.archive_bao_root {
        None => buf.push_bool(false),
        Some(root) => {
            buf.push_bool(true);
            buf.push_bytes(root.as_bytes());
        }
    }
    buf.push_bool(admitted);
    buf.push_strings(violation_codes);
    buf.push_sorted_trimmed(&input.non_claims);
    buf.finish()
}

/// Combined Phase 2 shadow-parity qualification + deterministic five-domain World Replay report.
///
/// Replay evidence is strictly tagged `EvidenceProvenanceClass::CassetteReplay` and supplements—
/// never replaces—Track A (`ChaosControlVm`) or Track B (`FleetMultiHost`) Rising-Tide evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowParityReplayQualificationReport {
    pub shadow_parity: ShadowParityQualificationReport,
    pub world_replay: crate::world_playback::FiveDomainReplayReport,
    pub admitted: bool,
    pub combined_digest: Blake3Hex64,
}

impl ShadowParityReplayQualificationReport {
    /// Returns `true` only when both shadow parity and sealed five-domain replay succeeded.
    pub fn is_admitted(&self) -> bool {
        self.admitted && self.shadow_parity.is_admitted() && self.world_replay.is_admitted()
    }
}

/// Evaluate Phase 2 shadow-parity qualification together with a sealed five-domain World Replay journal.
pub fn evaluate_shadow_parity_with_world_replay(
    input: &ShadowParityQualificationInput,
    journal: &crate::world_playback::WorldReplayJournal,
) -> ShadowParityReplayQualificationReport {
    let shadow_parity = evaluate_shadow_parity_qualification(input);
    let world_replay = crate::world_playback::replay_five_domain_world_journal(journal);
    let admitted = shadow_parity.is_admitted() && world_replay.is_admitted();
    let mut buf = DigestBuf::new(b"kiln2.shadow-parity-with-world-replay.v1\0");
    buf.push_bytes(shadow_parity.qualification_digest.as_bytes());
    buf.push_bytes(world_replay.receipt_digest.as_bytes());
    buf.push_bool(admitted);
    let combined_digest = buf.finish();
    ShadowParityReplayQualificationReport {
        shadow_parity,
        world_replay,
        admitted,
        combined_digest,
    }
}

/// Canonical schema identifier for Wave 10 scheduled idle-compute subtractive RSI campaign verdicts.
pub const SUBTRACTIVE_RSI_CAMPAIGN_SCHEMA: &str = "kiln2.subtractive-rsi-campaign.v1";

/// Static-analysis trigger source proposing a subtractive, compile-time-hardening RSI Cairn.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsiFindingSource {
    VeinDuplicateCluster,
    VeinSchemaDrift,
    CargoOctetShiftLeft,
}

impl RsiFindingSource {
    /// Canonical snake-case wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VeinDuplicateCluster => "vein_duplicate_cluster",
            Self::VeinSchemaDrift => "vein_schema_drift",
            Self::CargoOctetShiftLeft => "cargo_octet_shift_left",
        }
    }
}

/// Actionable `vein` or `cargo-octet` finding triggering an overnight subtractive RSI Cairn.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiTriggerFinding {
    pub source: RsiFindingSource,
    pub rule_id: String,
    pub target_path: String,
    pub summary: String,
}

/// Scheduled idle-compute subtractive RSI campaign input validated against
/// `workflows/rsi-campaign.ncl`, `contracts/ouroboros-contracts.ncl`, and
/// [`kiln_domain::evaluate_anti_goodhart_rsi_gate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtractiveRsiCampaignInput {
    pub campaign_workflow_path: String,
    pub ouroboros_contract_verified: bool,
    pub findings: Vec<RsiTriggerFinding>,
    pub rsi_input: AntiGoodhartRsiInput,
    pub expected_holdout_bao_root: Blake3Hex64,
    pub workspace_crate_count: usize,
    pub shipped_prod_loc_after: usize,
    pub pure_core_crates_verified: usize,
    pub cve_count: u32,
    pub octet_findings: u32,
    pub vein_findings: u32,
    pub non_claims: Vec<String>,
}

/// Deterministic, content-addressed verdict emitted by [`evaluate_subtractive_rsi_campaign`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtractiveRsiCampaignReport {
    pub schema: String,
    pub campaign_tag: String,
    pub workflow_path: String,
    pub finding_count: usize,
    pub promoted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_verdict: Option<RsiPromotionVerdict>,
    pub violation_codes: Vec<String>,
    pub reasons: Vec<String>,
    pub non_claims: Vec<String>,
    pub report_digest: Blake3Hex64,
}

impl SubtractiveRsiCampaignReport {
    /// Returns `true` only when the campaign promoted with zero violations and a passing RSI verdict.
    pub fn is_promoted(&self) -> bool {
        self.promoted
            && self.violation_codes.is_empty()
            && self.reasons.is_empty()
            && self.rsi_verdict.as_ref().is_some_and(|v| v.promoted)
    }

    /// Returns `true` when `violation_codes` contains `code`.
    pub fn has_violation(&self, code: &str) -> bool {
        self.violation_codes.iter().any(|entry| entry == code)
    }

    /// Returns `true` when at least one denial reason contains `needle`.
    pub fn has_reason_containing(&self, needle: &str) -> bool {
        self.reasons.iter().any(|reason| reason.contains(needle))
    }
}

/// Evaluate a scheduled overnight subtractive RSI campaign fail-closed across workflow contract
/// binding, `vein`/`cargo-octet` trigger findings, non-placeholder `Blake3Hex64` digests,
/// frozen out-of-band holdout Bao root binding, workspace ceilings, `kiln-domain` Anti-Goodhart
/// RSI gate, evidence receipt lineage, and mandatory non-empty `non_claims`.
// r[impl kiln2.domain_authority.overnight_subtractive_rsi_campaigns]
pub fn evaluate_subtractive_rsi_campaign(
    input: &SubtractiveRsiCampaignInput,
) -> SubtractiveRsiCampaignReport {
    let mut violations: BTreeSet<&'static str> = BTreeSet::new();
    let mut reasons = Vec::new();

    validate_rsi_campaign_header_and_findings(input, &mut violations, &mut reasons);
    validate_rsi_campaign_digests_and_ceilings(input, &mut violations, &mut reasons);
    let rsi_verdict = evaluate_rsi_gate_and_lineage(input, &mut violations, &mut reasons);

    let violation_codes: Vec<String> = violations.into_iter().map(str::to_owned).collect();
    let promoted = violation_codes.is_empty()
        && reasons.is_empty()
        && rsi_verdict.as_ref().is_some_and(|v| v.promoted);
    let report_digest = compute_subtractive_rsi_digest(
        input,
        rsi_verdict.as_ref(),
        promoted,
        &violation_codes,
        &reasons,
    );

    SubtractiveRsiCampaignReport {
        schema: SUBTRACTIVE_RSI_CAMPAIGN_SCHEMA.to_owned(),
        campaign_tag: input.rsi_input.campaign_tag.trim().to_owned(),
        workflow_path: input.campaign_workflow_path.trim().to_owned(),
        finding_count: input.findings.len(),
        promoted,
        rsi_verdict,
        violation_codes,
        reasons,
        non_claims: input.non_claims.clone(),
        report_digest,
    }
}

/// Verify the live repository's `workflows/rsi-campaign.ncl`, `contracts/ouroboros-contracts.ncl`,
/// `docs/architecture.mneme`, `deny.toml` (`ignore = []` + crypto `[bans]`), and evaluate `input`.
// r[impl kiln2.domain_authority.overnight_subtractive_rsi_campaigns]
pub fn evaluate_subtractive_rsi_campaign_with_workflow(
    root: &Path,
    input: &SubtractiveRsiCampaignInput,
) -> Result<SubtractiveRsiCampaignReport, ConformanceError> {
    verify_kamacite_mneme_and_rsi_native(root)?;
    let deny_toml = read_text(&root.join("deny.toml"))?;
    check_deny_toml_zero_ignores(&deny_toml)?;
    verify_deny_toml_crypto_bans(root)?;
    Ok(evaluate_subtractive_rsi_campaign(input))
}

fn validate_rsi_campaign_header_and_findings(
    input: &SubtractiveRsiCampaignInput,
    violations: &mut BTreeSet<&'static str>,
    reasons: &mut Vec<String>,
) {
    if input.campaign_workflow_path.trim() != REQUIRED_RSI_CAMPAIGN_WORKFLOW {
        violations.insert("E_RSI_WORKFLOW_PATH_INVALID");
        reasons.push(format!(
            "campaign_workflow_path `{}` must equal `{REQUIRED_RSI_CAMPAIGN_WORKFLOW}`",
            input.campaign_workflow_path.trim()
        ));
    }
    if !input.ouroboros_contract_verified {
        violations.insert("E_RSI_OUROBOROS_CONTRACT_UNVERIFIED");
        reasons.push(
            "workflows/rsi-campaign.ncl must pass contracts/ouroboros-contracts.ncl OuroborosWorkflow verification"
                .to_owned(),
        );
    }
    if input.findings.is_empty() {
        violations.insert("E_RSI_MISSING_TRIGGER_FINDINGS");
        reasons.push(
            "subtractive RSI campaign requires at least one vein or cargo-octet trigger finding"
                .to_owned(),
        );
    }
    let linux_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    for finding in &input.findings {
        let target = finding.target_path.trim();
        let bad_target = target.is_empty()
            || target.starts_with('/')
            || target.contains("..")
            || target.contains('\\')
            || target.contains(linux_home)
            || target.contains(macos_users);
        if bad_target || finding.rule_id.trim().is_empty() || finding.summary.trim().is_empty() {
            violations.insert("E_RSI_INVALID_TRIGGER_FINDING");
            reasons.push(format!(
                "invalid {} trigger finding targeting `{target}`",
                finding.source.as_str()
            ));
        }
    }
    if !has_non_empty_non_claims(&input.non_claims) {
        violations.insert("E_RSI_MISSING_NON_CLAIMS");
        reasons.push("subtractive RSI campaign requires non-empty non_claims".to_owned());
    }
}

fn validate_rsi_campaign_digests_and_ceilings(
    input: &SubtractiveRsiCampaignInput,
    violations: &mut BTreeSet<&'static str>,
    reasons: &mut Vec<String>,
) {
    let ouro = &input.rsi_input.ouroboros;
    let ev = &input.rsi_input.evidence;
    for (label, digest) in [
        ("incident_fingerprint", ouro.incident_fingerprint),
        ("trusted_verifier_gen", ouro.trusted_verifier_gen),
        ("candidate_gen", ouro.candidate_gen),
        ("sealed_holdout_bao_root", ev.sealed_holdout_bao_root),
        ("expected_holdout_bao_root", input.expected_holdout_bao_root),
        ("stage1_bao_root", ev.stage1_bao_root),
        ("stage2_bao_root", ev.stage2_bao_root),
    ] {
        if let Err(err) = Blake3Hex64::parse_non_placeholder_wire(&digest.to_wire()) {
            violations.insert("E_RSI_PLACEHOLDER_DIGEST");
            reasons.push(format!("digest `{label}` rejected fail-closed: {err}"));
        }
    }
    if ev.sealed_holdout_bao_root != input.expected_holdout_bao_root {
        violations.insert("E_RSI_HOLDOUT_ROOT_MISMATCH");
        reasons.push(
            "sealed_holdout_bao_root does not match frozen out-of-band expected_holdout_bao_root"
                .to_owned(),
        );
    }
    validate_rsi_workspace_ceilings(input, violations, reasons);
}

fn validate_rsi_workspace_ceilings(
    input: &SubtractiveRsiCampaignInput,
    violations: &mut BTreeSet<&'static str>,
    reasons: &mut Vec<String>,
) {
    if input.workspace_crate_count == 0 || input.workspace_crate_count > MAX_WORKSPACE_CRATES {
        violations.insert("E_RSI_CRATE_CEILING_BREACH");
        reasons.push(format!(
            "workspace_crate_count {} outside 1..={MAX_WORKSPACE_CRATES}",
            input.workspace_crate_count
        ));
    }
    let max_loc_u64 = u64::try_from(MAX_PROD_RUST_LOC).unwrap_or(u64::MAX);
    let trial_exceeds_loc = input
        .rsi_input
        .paired_trials
        .iter()
        .any(|trial| trial.candidate.shipped_prod_loc > max_loc_u64);
    if input.shipped_prod_loc_after > MAX_PROD_RUST_LOC || trial_exceeds_loc {
        violations.insert("E_RSI_LOC_CEILING_BREACH");
        reasons.push(format!(
            "shipped_prod_loc {} exceeds hard ceiling {MAX_PROD_RUST_LOC}",
            input.shipped_prod_loc_after
        ));
    }
    if input.pure_core_crates_verified < PURE_CORE_CRATES.len() {
        violations.insert("E_RSI_PURE_CORE_COVERAGE");
        reasons.push(format!(
            "pure_core_crates_verified {} below required {}",
            input.pure_core_crates_verified,
            PURE_CORE_CRATES.len()
        ));
    }
    if input.cve_count != 0 || input.octet_findings != 0 || input.vein_findings != 0 {
        violations.insert("E_RSI_FINDINGS_OR_CVES_NONZERO");
        reasons.push(format!(
            "campaign requires 0 CVEs/Octet/Vein findings (got cves={}, octet={}, vein={})",
            input.cve_count, input.octet_findings, input.vein_findings
        ));
    }
}

fn evaluate_rsi_gate_and_lineage(
    input: &SubtractiveRsiCampaignInput,
    violations: &mut BTreeSet<&'static str>,
    reasons: &mut Vec<String>,
) -> Option<RsiPromotionVerdict> {
    let verdict = match evaluate_anti_goodhart_rsi_gate(&input.rsi_input) {
        Ok(v) => v,
        Err(err) => {
            violations.insert("E_RSI_GATE_INPUT_ERROR");
            reasons.push(format!("evaluate_anti_goodhart_rsi_gate error: {err}"));
            return None;
        }
    };
    if !has_non_empty_non_claims(&verdict.non_claims) {
        violations.insert("E_RSI_MISSING_NON_CLAIMS");
        reasons.push("RsiPromotionVerdict missing mandatory non_claims".to_owned());
    }
    if !verdict.promoted {
        violations.insert("E_RSI_ANTI_GOODHART_DENIED");
        for reason in &verdict.reasons {
            reasons.push(reason.clone());
        }
        return Some(verdict);
    }
    match evaluate_ouroboros_proposal(&input.rsi_input.ouroboros) {
        Ok(ouro) => {
            if let Err(err) =
                verify_ouroboros_rsi_evidence_chain(&Blake3EvidenceReceiptPort, &ouro, &verdict)
            {
                violations.insert("E_RSI_EVIDENCE_LINEAGE_FAILED");
                reasons.push(format!("Ouroboros->RSI evidence lineage failed: {err}"));
            }
        }
        Err(err) => {
            violations.insert("E_RSI_GATE_INPUT_ERROR");
            reasons.push(format!("evaluate_ouroboros_proposal error: {err}"));
        }
    }
    Some(verdict)
}

fn compute_subtractive_rsi_digest(
    input: &SubtractiveRsiCampaignInput,
    verdict: Option<&RsiPromotionVerdict>,
    promoted: bool,
    violation_codes: &[String],
    reasons: &[String],
) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.subtractive-rsi-campaign.v1\0");
    buf.push_str(input.campaign_workflow_path.trim());
    buf.push_bool(input.ouroboros_contract_verified);
    buf.push_str(input.rsi_input.campaign_tag.trim());
    buf.push_bytes(input.expected_holdout_bao_root.as_bytes());
    buf.push_usize(input.findings.len());
    for finding in &input.findings {
        buf.push_str(finding.source.as_str());
        buf.push_str(finding.rule_id.trim());
        buf.push_str(finding.target_path.trim());
    }
    match verdict {
        Some(v) => {
            buf.push_bool(true);
            buf.push_bytes(v.verdict_digest.as_bytes());
        }
        None => buf.push_bool(false),
    }
    buf.push_bool(promoted);
    buf.push_strings(violation_codes);
    buf.push_strings(reasons);
    buf.push_sorted_trimmed(&input.non_claims);
    buf.finish()
}
