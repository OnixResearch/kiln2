//! Phase 2 five-domain differential shadow-parity qualification and dual-track
//! Rising-Tide (`ChaosControlVm` + `FleetMultiHost`) qualification gates.
//!
//! Enforces `r[kiln2.rising_tide.shadow_parity_qualification]` and
//! `r[kiln2.rising_tide.chaoscontrol_vm_and_multihost_evidence]` fail-closed without
//! touching production crates or adding workspace crates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, ComparisonVerdict, MismatchPath, MismatchSurface,
    admit_independent_backends, compare_pairwise,
};
use kiln_domain::Blake3Hex64;
use kiln_lattice_compiler::{
    MIN_MULTI_HOST_PHYSICAL_HOSTS, MandateProvenanceClass, MandateViolationCode, PromotionProfile,
    RisingTideMandateReport, StageExecutionStatus, ValenceEvidenceEnvelope,
    evaluate_rising_tide_mandate,
};
use serde::{Deserialize, Serialize};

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

fn is_valid_shadow_namespace(namespace: &str) -> bool {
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

fn has_non_empty_non_claims(non_claims: &[String]) -> bool {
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

struct DigestBuf(Vec<u8>);

impl DigestBuf {
    fn new(domain: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(domain.len().saturating_add(256));
        bytes.extend_from_slice(domain);
        Self(bytes)
    }

    fn push_bytes(&mut self, data: &[u8]) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(data);
    }

    fn push_str(&mut self, text: &str) {
        self.push_bytes(text.as_bytes());
    }

    fn push_u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn push_usize(&mut self, value: usize) {
        self.push_u64(u64::try_from(value).unwrap_or(u64::MAX));
    }

    fn push_bool(&mut self, value: bool) {
        self.0.push(u8::from(value));
    }

    fn push_mismatch(&mut self, mismatch: Option<MismatchPath>) {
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

    fn push_strings(&mut self, items: &[String]) {
        self.push_usize(items.len());
        for item in items {
            self.push_str(item);
        }
    }

    fn push_sorted_trimmed(&mut self, items: &[String]) {
        let mut sorted: Vec<&str> = items.iter().map(|s| s.trim()).collect();
        sorted.sort_unstable();
        self.push_usize(sorted.len());
        for item in sorted {
            self.push_str(item);
        }
    }

    fn finish(self) -> Blake3Hex64 {
        Blake3Hex64::hash_bytes(&self.0)
    }
}
