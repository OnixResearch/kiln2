//! Non-bypassable Rising-Tide Mandate and Valence Evidence IR envelope.
//!
//! Combines `artifact_auth_core`, `artifact_binding_core`, `host_control_core`,
//! and `lattice_workflow_contract::rising_tide` to enforce:
//! - Strict non-substitutable provenance (`CassetteReplay` and `LoopbackUnit` can never
//!   satisfy `FreshPhysicalHost` or `DeterministicChaosControlVm`).
//! - Mandatory non-empty `non_claims` at both envelope and stage boundaries.
//! - Zero forbidden shell-glue executables (`sh`, `bash`, `zsh`, `dash`, `python`, `python3`, etc.).
//! - Independent multi-host physical qualification (`min_distinct_physical_hosts >= 2`) with
//!   distinct routable addresses and validated `host_control_core` selectors.
//! - Deterministic content-addressed evidence identity via `artifact_binding_core` + `blake3`.

use std::collections::BTreeSet;
use std::fmt;

pub use artifact_auth_core::{
    ALGORITHM_BLAKE3, ALGORITHM_ED25519, ArtifactRef, ArtifactStatement, AuthenticationDecision,
    AuthenticationIssue, AuthenticationPolicy, AuthenticationScope, CryptographicObservation,
    ED25519_PUBLIC_KEY_PROFILE_V1, KeyCurrentness, POLICY_SCHEMA_V1, STATEMENT_SCHEMA_V1,
    SignatureEvidence, TrustedKeyObservation, evaluate_authentication, required_non_claims,
};
use artifact_binding_core::{
    ArtifactId, BindingKey, BindingRevision, ContractId, PinnedRequest, ResolutionLimits,
    ResolutionRequest, SnapshotId, resolve,
};
use host_control_core::validation::{FieldName, normalized_adapter_field};
use host_control_core::wire::SelectorWire;
use host_control_core::{
    HostResourceKind, HostSelector, HostTopologySnapshot, HostTopologySnapshotDraft,
    SelectorLifetime,
};
use kiln_domain::Blake3Hex64;
use lattice_workflow_contract::Identity;
use lattice_workflow_contract::rising_tide::{
    EvidenceProvenanceClass, HostEndpointObservation, RisingTideGateVerdict,
    RisingTidePromotionGate, RisingTideViolationCode, StageEvidenceObservation,
    StageExecutionStatus, evaluate_rising_tide_promotion_gate, is_forbidden_shell_glue_executable,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::promotion::{MIN_MULTI_HOST_PHYSICAL_HOSTS, PromotionProfile};

/// Canonical Valence Evidence IR bundle schema identifier.
pub const VALENCE_EVIDENCE_ENVELOPE_SCHEMA: &str = "valence.evidence-bundle.v1";
/// Canonical Rising-Tide Mandate report schema identifier.
pub const RISING_TIDE_MANDATE_SCHEMA: &str = "kiln2.rising-tide-mandate.v1";

const MANDATE_AUTH_DOMAIN: &str = "kiln2.rising-tide-mandate";
const MANDATE_AUTH_PURPOSE: &str = "promotion-evidence";
const MAX_BINDING_ID_BYTES: usize = 256;
const CANDIDATE_ID_FIELD: FieldName = FieldName::new("candidate_id");
const STAGE_ID_FIELD: FieldName = FieldName::new("stage_id");
const MANDATE_SNAPSHOT_OPERATIONS: [&str; 2] = ["read", "wait"];

/// Strict, non-substitutable provenance class for Valence Evidence IR stages.
///
/// Provenance classes are disjoint categories, never an ordered hierarchy:
/// `CassetteReplay` and `LoopbackUnit` can never satisfy `FreshPhysicalHost`,
/// `DeterministicChaosControlVm`, or `HermeticLocalVm`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MandateProvenanceClass {
    FreshPhysicalHost,
    DeterministicChaosControlVm,
    HermeticLocalVm,
    CassetteReplay,
    LoopbackUnit,
}

impl MandateProvenanceClass {
    /// Returns `true` strictly when `self` matches `required` with zero cross-class substitution.
    pub const fn satisfies(self, required: Self) -> bool {
        self as u8 == required as u8
    }

    /// Canonical snake-case wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FreshPhysicalHost => "fresh_physical_host",
            Self::DeterministicChaosControlVm => "deterministic_chaos_control_vm",
            Self::HermeticLocalVm => "hermetic_local_vm",
            Self::CassetteReplay => "cassette_replay",
            Self::LoopbackUnit => "loopback_unit",
        }
    }

    const fn to_lattice_provenance(self) -> EvidenceProvenanceClass {
        match self {
            Self::FreshPhysicalHost => EvidenceProvenanceClass::FreshPhysicalHost,
            Self::DeterministicChaosControlVm => {
                EvidenceProvenanceClass::DeterministicChaosControlVm
            }
            Self::HermeticLocalVm => EvidenceProvenanceClass::HermeticLocalVm,
            Self::CassetteReplay | Self::LoopbackUnit => EvidenceProvenanceClass::CassetteReplay,
        }
    }

    const fn required_for_profile(profile: PromotionProfile) -> Self {
        match profile {
            PromotionProfile::FleetMultiHost { .. } => Self::FreshPhysicalHost,
            PromotionProfile::ChaosControlVm => Self::DeterministicChaosControlVm,
            PromotionProfile::HermeticLocalVm => Self::HermeticLocalVm,
        }
    }
}

impl fmt::Display for MandateProvenanceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strictly check whether `observed` satisfies `required` without cross-class substitution.
pub const fn mandate_provenance_satisfies_strict(
    observed: MandateProvenanceClass,
    required: MandateProvenanceClass,
) -> bool {
    observed.satisfies(required)
}

/// Stage evidence item carried inside a [`ValenceEvidenceEnvelope`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateStageEvidence {
    pub stage_id: String,
    pub status: StageExecutionStatus,
    pub provenance: MandateProvenanceClass,
    pub executable: String,
    #[serde(default)]
    pub host_endpoints: Vec<HostEndpointObservation>,
    #[serde(default)]
    pub non_claims: Vec<String>,
}

/// Optional cryptographic authentication policy and signature evidence evaluated via
/// `artifact_auth_core::evaluate_authentication`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateAuthAttestation {
    pub policy: AuthenticationPolicy,
    pub evidence: Vec<SignatureEvidence>,
}

/// Canonical Valence Evidence IR envelope (`valence.evidence-bundle.v1`) submitted to the
/// non-bypassable Rising-Tide Mandate gate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValenceEvidenceEnvelope {
    pub schema: String,
    pub candidate_id: String,
    pub workflow_identity: Identity,
    pub profile: PromotionProfile,
    pub binding_key: String,
    pub binding_revision: u64,
    pub snapshot_id: String,
    pub stages: Vec<MandateStageEvidence>,
    #[serde(default)]
    pub non_claims: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_attestation: Option<MandateAuthAttestation>,
}

impl ValenceEvidenceEnvelope {
    /// Compute the deterministic BLAKE3 digest of this envelope's canonical content.
    pub fn content_digest(&self) -> Blake3Hex64 {
        compute_envelope_digest(self)
    }

    /// Build the canonical `artifact_auth_core::AuthenticationScope` bound to this envelope's
    /// content-addressed digest and verifier context.
    pub fn auth_scope(&self) -> AuthenticationScope {
        let evidence_digest = self.content_digest();
        build_auth_scope(self, &evidence_digest)
    }
}

/// Stable wire violation codes emitted when the Rising-Tide Mandate refuses an envelope.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum MandateViolationCode {
    #[serde(rename = "E_RTM_INVALID_SCHEMA")]
    InvalidSchema,
    #[serde(rename = "E_RTM_INVALID_FIELD")]
    InvalidField,
    #[serde(rename = "E_RTM_INSUFFICIENT_MULTI_HOST_FLOOR")]
    InsufficientMultiHostFloor,
    #[serde(rename = "E_RTM_EMPTY_STAGE_SET")]
    EmptyStageSet,
    #[serde(rename = "E_RTM_STAGE_FAILED_NO_PROMOTION")]
    StageFailedNoPromotion,
    #[serde(rename = "E_RTM_PROVENANCE_SUBSTITUTION")]
    ProvenanceSubstitution,
    #[serde(rename = "E_RTM_CASSETTE_REPLAY_NOT_FRESH")]
    CassetteReplayNotFresh,
    #[serde(rename = "E_RTM_LOOPBACK_UNIT_NOT_FRESH")]
    LoopbackUnitNotFresh,
    #[serde(rename = "E_RTM_SAME_HOST_SUBSTITUTION")]
    SameHostSubstitution,
    #[serde(rename = "E_RTM_SHELL_GLUE_FORBIDDEN")]
    ShellGlueForbidden,
    #[serde(rename = "E_RTM_MISSING_NON_CLAIMS")]
    MissingNonClaims,
    #[serde(rename = "E_RTM_INVALID_ARTIFACT_BINDING")]
    InvalidArtifactBinding,
    #[serde(rename = "E_RTM_INVALID_HOST_CONTROL_BINDING")]
    InvalidHostControlBinding,
    #[serde(rename = "E_RTM_AUTHENTICATION_FAILED")]
    AuthenticationFailed,
}

impl MandateViolationCode {
    /// Stable wire error code string.
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::InvalidSchema => "E_RTM_INVALID_SCHEMA",
            Self::InvalidField => "E_RTM_INVALID_FIELD",
            Self::InsufficientMultiHostFloor => "E_RTM_INSUFFICIENT_MULTI_HOST_FLOOR",
            Self::EmptyStageSet => "E_RTM_EMPTY_STAGE_SET",
            Self::StageFailedNoPromotion => "E_RTM_STAGE_FAILED_NO_PROMOTION",
            Self::ProvenanceSubstitution => "E_RTM_PROVENANCE_SUBSTITUTION",
            Self::CassetteReplayNotFresh => "E_RTM_CASSETTE_REPLAY_NOT_FRESH",
            Self::LoopbackUnitNotFresh => "E_RTM_LOOPBACK_UNIT_NOT_FRESH",
            Self::SameHostSubstitution => "E_RTM_SAME_HOST_SUBSTITUTION",
            Self::ShellGlueForbidden => "E_RTM_SHELL_GLUE_FORBIDDEN",
            Self::MissingNonClaims => "E_RTM_MISSING_NON_CLAIMS",
            Self::InvalidArtifactBinding => "E_RTM_INVALID_ARTIFACT_BINDING",
            Self::InvalidHostControlBinding => "E_RTM_INVALID_HOST_CONTROL_BINDING",
            Self::AuthenticationFailed => "E_RTM_AUTHENTICATION_FAILED",
        }
    }
}

impl fmt::Display for MandateViolationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_code())
    }
}

/// One typed Rising-Tide Mandate violation blocking admission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateViolation {
    pub code: MandateViolationCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_id: Option<String>,
    pub detail: String,
}

/// Deterministic, content-addressed report emitted by [`evaluate_rising_tide_mandate`]
/// and [`enforce_rising_tide_mandate`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RisingTideMandateReport {
    pub schema: String,
    pub envelope_schema: String,
    pub candidate_id: String,
    pub workflow_identity: Identity,
    pub profile: PromotionProfile,
    pub admitted: bool,
    pub evidence_artifact_id: String,
    pub evidence_digest: Blake3Hex64,
    pub binding_key: String,
    pub binding_revision: u64,
    pub snapshot_id: String,
    pub subject_ref: ArtifactRef,
    pub auth_scope: AuthenticationScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_decision: Option<AuthenticationDecision>,
    pub auth_non_claims: Vec<String>,
    pub lattice_verdict: RisingTideGateVerdict,
    pub validated_host_selectors: Vec<SelectorWire>,
    pub violations: Vec<MandateViolation>,
    pub report_digest: Blake3Hex64,
}

impl RisingTideMandateReport {
    /// Returns `true` only when the mandate passed with zero violations.
    pub fn is_admitted(&self) -> bool {
        self.admitted && self.violations.is_empty()
    }

    /// Returns `true` when the report contains at least one violation matching `code`.
    pub fn has_violation(&self, code: MandateViolationCode) -> bool {
        self.violations
            .iter()
            .any(|violation| violation.code == code)
    }
}

/// Typed fail-closed error returned by [`enforce_rising_tide_mandate`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RisingTideMandateError {
    #[error(
        "Rising-Tide Mandate denied candidate `{candidate_id}` with {} violation(s)",
        report.violations.len()
    )]
    MandateDenied {
        candidate_id: String,
        report: Box<RisingTideMandateReport>,
    },
}

impl RisingTideMandateError {
    /// Returns `true` when the denial report contains at least one violation with `code`.
    pub fn has_violation(&self, code: MandateViolationCode) -> bool {
        match self {
            Self::MandateDenied { report, .. } => report.has_violation(code),
        }
    }

    /// Borrow the full deterministic [`RisingTideMandateReport`] from the denial error.
    pub fn report(&self) -> &RisingTideMandateReport {
        match self {
            Self::MandateDenied { report, .. } => report,
        }
    }
}

/// Non-bypassable Rising-Tide Mandate enforcement.
///
/// Returns `Ok(RisingTideMandateReport)` strictly when every invariant across
/// `lattice_workflow_contract::rising_tide`, `host_control_core`,
/// `artifact_binding_core`, and `artifact_auth_core` passes with zero violations.
pub fn enforce_rising_tide_mandate(
    envelope: &ValenceEvidenceEnvelope,
) -> Result<RisingTideMandateReport, RisingTideMandateError> {
    let report = evaluate_rising_tide_mandate(envelope);
    if report.is_admitted() {
        Ok(report)
    } else {
        Err(RisingTideMandateError::MandateDenied {
            candidate_id: report.candidate_id.clone(),
            report: Box::new(report),
        })
    }
}

/// Total, deterministic evaluation of a [`ValenceEvidenceEnvelope`] against the Rising-Tide Mandate.
///
/// Collects all violations without short-circuiting so audits and negative-DENY suites see the
/// complete diagnostic set alongside the deterministic content-addressed evidence identity.
pub fn evaluate_rising_tide_mandate(envelope: &ValenceEvidenceEnvelope) -> RisingTideMandateReport {
    let mut violations = Vec::new();
    let candidate_id = validate_envelope_header(envelope, &mut violations);

    let evidence_digest = compute_envelope_digest(envelope);
    let evidence_artifact_id =
        resolve_evidence_binding(envelope, &evidence_digest, &mut violations);

    let required_provenance = MandateProvenanceClass::required_for_profile(envelope.profile);
    let gate = build_mandate_gate(envelope.profile, &mut violations);
    let lattice_stages = collect_and_check_stages(envelope, required_provenance, &mut violations);
    let validated_host_selectors = validate_host_control_endpoints(envelope, &mut violations);

    let lattice_verdict = evaluate_rising_tide_promotion_gate(&gate, &lattice_stages);
    merge_lattice_violations(&lattice_verdict, &mut violations);

    let auth_scope = build_auth_scope(envelope, &evidence_digest);
    let subject_ref = auth_scope.subject.clone();
    let auth_non_claims = required_non_claims();
    let auth_decision = evaluate_optional_auth(envelope, &auth_scope, &mut violations);

    let admitted = violations.is_empty() && lattice_verdict.is_promoted();
    let report_digest = compute_report_digest(
        &candidate_id,
        &envelope.workflow_identity,
        &evidence_digest,
        admitted,
        &violations,
        auth_decision.as_ref(),
    );

    RisingTideMandateReport {
        schema: RISING_TIDE_MANDATE_SCHEMA.to_owned(),
        envelope_schema: envelope.schema.clone(),
        candidate_id,
        workflow_identity: envelope.workflow_identity.clone(),
        profile: envelope.profile,
        admitted,
        evidence_artifact_id,
        evidence_digest,
        binding_key: envelope.binding_key.clone(),
        binding_revision: envelope.binding_revision,
        snapshot_id: envelope.snapshot_id.clone(),
        subject_ref,
        auth_scope,
        auth_decision,
        auth_non_claims,
        lattice_verdict,
        validated_host_selectors,
        violations,
        report_digest,
    }
}

fn push_v(
    v: &mut Vec<MandateViolation>,
    code: MandateViolationCode,
    sid: Option<&str>,
    d: impl Into<String>,
) {
    v.push(MandateViolation {
        code,
        stage_id: sid.map(str::to_owned),
        detail: d.into(),
    });
}

fn validate_envelope_header(
    env: &ValenceEvidenceEnvelope,
    v: &mut Vec<MandateViolation>,
) -> String {
    use MandateViolationCode as C;
    if env.schema != VALENCE_EVIDENCE_ENVELOPE_SCHEMA {
        let msg = format!(
            "expected envelope schema `{VALENCE_EVIDENCE_ENVELOPE_SCHEMA}`, got `{}`",
            env.schema
        );
        push_v(v, C::InvalidSchema, None, msg);
    }
    let cid = match normalized_adapter_field(CANDIDATE_ID_FIELD, &env.candidate_id) {
        Ok(valid) => valid,
        Err(err) => {
            push_v(
                v,
                C::InvalidField,
                None,
                format!("invalid candidate_id: {err}"),
            );
            env.candidate_id.trim().to_owned()
        }
    };
    if !has_non_empty_non_claims(&env.non_claims) {
        let msg = "Valence evidence envelope must declare at least one non-empty non-claim";
        push_v(v, C::MissingNonClaims, None, msg);
    }
    cid
}

fn build_mandate_gate(
    profile: PromotionProfile,
    v: &mut Vec<MandateViolation>,
) -> RisingTidePromotionGate {
    match profile {
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: f,
        } => {
            if f < MIN_MULTI_HOST_PHYSICAL_HOSTS {
                let msg = format!(
                    "FleetMultiHost requires at least {MIN_MULTI_HOST_PHYSICAL_HOSTS} distinct physical hosts, got {f}"
                );
                push_v(
                    v,
                    MandateViolationCode::InsufficientMultiHostFloor,
                    None,
                    msg,
                );
            }
            RisingTidePromotionGate::fresh_multi_host(f.max(MIN_MULTI_HOST_PHYSICAL_HOSTS))
        }
        PromotionProfile::ChaosControlVm => RisingTidePromotionGate::chaos_control_vm(),
        PromotionProfile::HermeticLocalVm => RisingTidePromotionGate::hermetic_local_vm(),
    }
}

fn collect_and_check_stages(
    env: &ValenceEvidenceEnvelope,
    req: MandateProvenanceClass,
    v: &mut Vec<MandateViolation>,
) -> Vec<StageEvidenceObservation> {
    use MandateProvenanceClass as P;
    use MandateViolationCode as C;
    if env.stages.is_empty() {
        let msg = "Valence evidence envelope must contain at least one observed stage";
        push_v(v, C::EmptyStageSet, None, msg);
        return Vec::new();
    }
    env.stages
        .iter()
        .map(|s| {
            let sid = Some(s.stage_id.as_str());
            if let Err(e) = normalized_adapter_field(STAGE_ID_FIELD, &s.stage_id) {
                push_v(v, C::InvalidField, sid, format!("invalid stage_id: {e}"));
            }
            if !s.provenance.satisfies(req) {
                if s.provenance == P::LoopbackUnit {
                    let msg = format!(
                        "loopback_unit evidence cannot satisfy required provenance `{req}`"
                    );
                    push_v(v, C::LoopbackUnitNotFresh, sid, msg);
                } else if s.provenance != P::CassetteReplay {
                    let msg = format!(
                        "observed provenance `{}` cannot satisfy required provenance `{req}`",
                        s.provenance
                    );
                    push_v(v, C::ProvenanceSubstitution, sid, msg);
                }
            }
            if is_forbidden_shell_glue_executable(&s.executable) {
                let msg = format!(
                    "stage executable `{}` is forbidden shell or script glue",
                    s.executable
                );
                push_v(v, C::ShellGlueForbidden, sid, msg);
            }
            StageEvidenceObservation {
                stage_id: s.stage_id.clone(),
                status: s.status,
                provenance: s.provenance.to_lattice_provenance(),
                executable: s.executable.clone(),
                host_endpoints: s.host_endpoints.clone(),
                non_claims: s.non_claims.clone(),
            }
        })
        .collect()
}

fn validate_host_control_endpoints(
    envelope: &ValenceEvidenceEnvelope,
    violations: &mut Vec<MandateViolation>,
) -> Vec<SelectorWire> {
    use MandateViolationCode::InvalidHostControlBinding as BadBinding;
    let mut wires = Vec::new();
    let mut by_host: std::collections::BTreeMap<String, Vec<HostSelector>> =
        std::collections::BTreeMap::new();
    for stage in &envelope.stages {
        for ep in &stage.host_endpoints {
            let wire = SelectorWire {
                host_id: ep.physical_host_id.clone(),
                resource_id: format!("stage:{}", stage.stage_id.trim()),
                kind: HostResourceKind::Workspace.as_str().to_owned(),
                lifetime: SelectorLifetime::Durable.as_str().to_owned(),
                revision: envelope.binding_revision,
            };
            match wire.validate() {
                Ok(sel) => {
                    by_host
                        .entry(sel.host_id().to_owned())
                        .or_default()
                        .push(sel);
                    wires.push(wire);
                }
                Err(e) => {
                    let msg = format!(
                        "host-control selector validation failed for host `{}`: {e:?}",
                        ep.physical_host_id
                    );
                    push_v(violations, BadBinding, Some(&stage.stage_id), msg);
                }
            }
        }
    }
    for (host_id, selectors) in &by_host {
        let draft = HostTopologySnapshotDraft {
            host_id,
            revision: envelope.binding_revision,
            selectors,
            labels: &[host_id.as_str()],
            supported_operations: &MANDATE_SNAPSHOT_OPERATIONS,
        };
        if let Err(e) = HostTopologySnapshot::validate(draft) {
            let msg =
                format!("host-control snapshot validation failed for host `{host_id}`: {e:?}");
            push_v(violations, BadBinding, None, msg);
        }
    }
    wires
}

fn resolve_evidence_binding(
    env: &ValenceEvidenceEnvelope,
    digest: &Blake3Hex64,
    v: &mut Vec<MandateViolation>,
) -> String {
    let wire = format!("blake3:{}", digest.to_hex());
    let mut err = |m: String| push_v(v, MandateViolationCode::InvalidArtifactBinding, None, m);
    let _ = BindingKey::try_new(&env.binding_key, MAX_BINDING_ID_BYTES)
        .inspect_err(|e| err(format!("invalid artifact binding_key: {e}")));
    let _ = ContractId::try_new(RISING_TIDE_MANDATE_SCHEMA, MAX_BINDING_ID_BYTES)
        .inspect_err(|e| err(format!("invalid mandate contract id: {e}")));
    let Ok(target) = ArtifactId::try_new(&wire, MAX_BINDING_ID_BYTES)
        .inspect_err(|e| err(format!("invalid evidence artifact id: {e}")))
    else {
        return wire;
    };
    let Ok(snapshot) = SnapshotId::try_new(&env.snapshot_id, MAX_BINDING_ID_BYTES)
        .inspect_err(|e| err(format!("invalid artifact snapshot_id: {e}")))
    else {
        return wire;
    };
    let rev = BindingRevision::new(env.binding_revision);
    let req = ResolutionRequest::Pinned(PinnedRequest {
        target,
        binding_revision: rev,
        snapshot,
    });
    match resolve(&req, None, ResolutionLimits { max_bindings: 1 }) {
        Ok(r) => r.target.as_str().to_owned(),
        Err(e) => {
            err(format!("pinned artifact binding resolution failed: {e:?}"));
            wire
        }
    }
}

fn merge_lattice_violations(verdict: &RisingTideGateVerdict, v: &mut Vec<MandateViolation>) {
    use MandateViolationCode as M;
    use RisingTideViolationCode as R;
    let mut seen: BTreeSet<(M, Option<String>)> =
        v.iter().map(|i| (i.code, i.stage_id.clone())).collect();
    for lv in &verdict.violations {
        let code = match lv.code {
            R::EmptyStageSet => M::EmptyStageSet,
            R::ProvenanceSubstitution => M::ProvenanceSubstitution,
            R::CassetteReplayNotFresh
                if seen.contains(&(M::LoopbackUnitNotFresh, lv.stage_id.clone())) =>
            {
                continue;
            }
            R::CassetteReplayNotFresh => M::CassetteReplayNotFresh,
            R::SameHostSubstitution => M::SameHostSubstitution,
            R::ShellGlueForbidden => M::ShellGlueForbidden,
            R::MissingNonClaims => M::MissingNonClaims,
            R::StageFailedNoPromotion => M::StageFailedNoPromotion,
        };
        if seen.insert((code, lv.stage_id.clone())) {
            push_v(v, code, lv.stage_id.as_deref(), lv.detail.clone());
        }
    }
}

fn evaluate_optional_auth(
    env: &ValenceEvidenceEnvelope,
    scope: &AuthenticationScope,
    v: &mut Vec<MandateViolation>,
) -> Option<AuthenticationDecision> {
    let att = env.auth_attestation.as_ref()?;
    let dec = evaluate_authentication(&att.policy, scope, &att.evidence);
    if !dec.passed {
        let issues = dec
            .issues
            .iter()
            .map(|i| format!("{}:{}", i.code, i.field))
            .collect::<Vec<_>>()
            .join(", ");
        let msg = format!("artifact-auth-core refused attestation: {issues}");
        push_v(v, MandateViolationCode::AuthenticationFailed, None, msg);
    }
    Some(dec)
}

fn build_auth_scope(env: &ValenceEvidenceEnvelope, digest: &Blake3Hex64) -> AuthenticationScope {
    let hdr = [
        RISING_TIDE_MANDATE_SCHEMA.as_bytes(),
        env.workflow_identity.as_str().as_bytes(),
        env.binding_key.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.rising-tide-mandate.verifier-context.v1\0", &hdr);
    h.update(&env.binding_revision.to_le_bytes());
    h.update(b"\0");
    h.update(env.snapshot_id.as_bytes());
    let verifier_digest = crate::b3_done(&h);
    let mk = |profile: &str, d: &Blake3Hex64| ArtifactRef {
        profile: profile.to_owned(),
        algorithm: ALGORITHM_BLAKE3.to_owned(),
        digest_hex: d.to_hex(),
    };
    AuthenticationScope {
        domain: MANDATE_AUTH_DOMAIN.to_owned(),
        purpose: MANDATE_AUTH_PURPOSE.to_owned(),
        profile_id: RISING_TIDE_MANDATE_SCHEMA.to_owned(),
        subject: mk(VALENCE_EVIDENCE_ENVELOPE_SCHEMA, digest),
        parents: Vec::new(),
        verifier_context: mk(RISING_TIDE_MANDATE_SCHEMA, &verifier_digest),
    }
}

fn has_non_empty_non_claims(non_claims: &[String]) -> bool {
    !non_claims.is_empty() && non_claims.iter().all(|c| !c.trim().is_empty())
}

fn compute_envelope_digest(env: &ValenceEvidenceEnvelope) -> Blake3Hex64 {
    let hdr = [
        env.schema.as_bytes(),
        env.candidate_id.trim().as_bytes(),
        env.workflow_identity.as_str().as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.valence-evidence-envelope.v1\0", &hdr);
    h.update(b"\0");
    match env.profile {
        PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: n,
        } => {
            h.update(b"fleet_multi_host:");
            h.update(&n.to_le_bytes());
        }
        PromotionProfile::ChaosControlVm => {
            h.update(b"chaos_control_vm");
        }
        PromotionProfile::HermeticLocalVm => {
            h.update(b"hermetic_local_vm");
        }
    }
    h.update(b"\0");
    h.update(env.binding_key.as_bytes());
    h.update(&env.binding_revision.to_le_bytes());
    h.update(b"\0");
    h.update(env.snapshot_id.as_bytes());
    h.update(b"\0non_claims:");
    hash_sorted_claims(&mut h, 0x1f, &env.non_claims);
    h.update(b"\0stages:");
    for stage in &env.stages {
        hash_stage_evidence(&mut h, stage);
    }
    crate::b3_done(&h)
}

fn hash_stage_evidence(h: &mut blake3::Hasher, s: &MandateStageEvidence) {
    h.update(b"\x1e");
    let pts = [
        s.stage_id.trim().as_bytes(),
        s.status.as_str().as_bytes(),
        s.provenance.as_str().as_bytes(),
        s.executable.trim().as_bytes(),
    ];
    crate::b3_sep(h, b"|", &pts);
    let mut eps: Vec<(&str, &str)> = s
        .host_endpoints
        .iter()
        .map(|e| (e.physical_host_id.trim(), e.routable_address.trim()))
        .collect();
    eps.sort_unstable();
    for (host, addr) in eps {
        h.update(b"\x1f");
        crate::b3_sep(h, b"@", &[host.as_bytes(), addr.as_bytes()]);
    }
    hash_sorted_claims(h, 0x1d, &s.non_claims);
}

fn hash_sorted_claims(h: &mut blake3::Hasher, sep: u8, claims: &[String]) {
    let mut sorted: Vec<&str> = claims.iter().map(|c| c.trim()).collect();
    sorted.sort_unstable();
    for c in sorted {
        h.update(&[sep]);
        h.update(c.as_bytes());
    }
}

fn compute_report_digest(
    cid: &str,
    wf_id: &Identity,
    ev_digest: &Blake3Hex64,
    admitted: bool,
    violations: &[MandateViolation],
    auth: Option<&AuthenticationDecision>,
) -> Blake3Hex64 {
    let hdr = [
        RISING_TIDE_MANDATE_SCHEMA.as_bytes(),
        cid.as_bytes(),
        wf_id.as_str().as_bytes(),
        ev_digest.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.rising-tide-mandate-report.v1\0", &hdr);
    h.update(&[u8::from(admitted)]);
    if let Some(d) = auth {
        h.update(b"\0auth:");
        h.update(d.decision_blake3.as_bytes());
    }
    for v in violations {
        h.update(b"\x1f");
        h.update(v.code.as_code().as_bytes());
        if let Some(sid) = &v.stage_id {
            h.update(b":");
            h.update(sid.as_bytes());
        }
        h.update(b":");
        h.update(v.detail.as_bytes());
    }
    crate::b3_done(&h)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{FleetDisruptionBudget, HostDrainPlan, HostDrainRequest};

    use super::*;
    use crate::host_topology::{PhysicalHostObservation, validate_drain_host_topology};

    type TestResult = Result<(), Box<dyn Error>>;

    fn sample_identity(seed: &[u8]) -> Result<Identity, Box<dyn Error>> {
        let digest = Blake3Hex64::hash_bytes(seed);
        Identity::new(digest.to_wire()).map_err(|err| format!("{err}").into())
    }

    fn valid_multi_host_envelope() -> Result<ValenceEvidenceEnvelope, Box<dyn Error>> {
        Ok(ValenceEvidenceEnvelope {
            schema: VALENCE_EVIDENCE_ENVELOPE_SCHEMA.to_owned(),
            candidate_id: "cand-rtm-01".to_owned(),
            workflow_identity: sample_identity(b"rtm-workflow-01")?,
            profile: PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: 2,
            },
            binding_key: "kiln2:release:fleet".to_owned(),
            binding_revision: 7,
            snapshot_id: "snapshot:2026-12-28:rev7".to_owned(),
            stages: vec![MandateStageEvidence {
                stage_id: "fleet-live-verify".to_owned(),
                status: StageExecutionStatus::Passed,
                provenance: MandateProvenanceClass::FreshPhysicalHost,
                executable: "kiln-cli".to_owned(),
                host_endpoints: vec![
                    HostEndpointObservation {
                        physical_host_id: "host-alpha".to_owned(),
                        routable_address: "10.0.10.11:7781".to_owned(),
                    },
                    HostEndpointObservation {
                        physical_host_id: "host-beta".to_owned(),
                        routable_address: "10.0.10.12:7781".to_owned(),
                    },
                ],
                non_claims: vec![
                    "does not prove absence of unreported firmware silicon errata".to_owned(),
                ],
            }],
            non_claims: vec![
                "evidence bundle does not prove third-party upstream network uptime".to_owned(),
            ],
            auth_attestation: None,
        })
    }

    fn attach_auth(
        envelope: &mut ValenceEvidenceEnvelope,
        verified: bool,
        currentness: KeyCurrentness,
    ) {
        let scope = envelope.auth_scope();
        let key_hex = Blake3Hex64::hash_bytes(b"ed25519-pub-key-1").to_hex();
        let currentness_hex = Blake3Hex64::hash_bytes(b"key-currentness-obs-1").to_hex();
        let key_identity = ArtifactRef {
            profile: ED25519_PUBLIC_KEY_PROFILE_V1.to_owned(),
            algorithm: ALGORITHM_BLAKE3.to_owned(),
            digest_hex: key_hex,
        };
        let policy = AuthenticationPolicy {
            schema: POLICY_SCHEMA_V1.to_owned(),
            profile_id: RISING_TIDE_MANDATE_SCHEMA.to_owned(),
            threshold: 1,
            trusted_keys: vec![TrustedKeyObservation {
                producer_id: "kiln2-fleet-attestor".to_owned(),
                key_id: "fleet-key-01".to_owned(),
                key_identity: key_identity.clone(),
                allowed_purposes: vec![MANDATE_AUTH_PURPOSE.to_owned()],
                generation: 1,
                currentness,
                currentness_ref: ArtifactRef {
                    profile: "kiln2.key-currentness.v1".to_owned(),
                    algorithm: ALGORITHM_BLAKE3.to_owned(),
                    digest_hex: currentness_hex,
                },
            }],
        };
        let evidence = vec![SignatureEvidence {
            statement: ArtifactStatement {
                schema: STATEMENT_SCHEMA_V1.to_owned(),
                scope,
                producer_id: "kiln2-fleet-attestor".to_owned(),
                key_id: "fleet-key-01".to_owned(),
                key_identity: key_identity.clone(),
            },
            generation: 1,
            cryptographic: CryptographicObservation {
                algorithm: ALGORITHM_ED25519.to_owned(),
                key_identity,
                verified,
                failure_code: if verified {
                    None
                } else {
                    Some("sig.invalid".to_owned())
                },
            },
        }];
        envelope.auth_attestation = Some(MandateAuthAttestation { policy, evidence });
    }

    #[test]
    fn valid_multi_host_and_signed_envelopes_are_admitted_deterministically() -> TestResult {
        let mut envelope = valid_multi_host_envelope()?;
        let report_a = enforce_rising_tide_mandate(&envelope)?;
        let report_b = enforce_rising_tide_mandate(&envelope)?;

        assert_eq!(report_a, report_b);
        assert!(report_a.is_admitted());
        assert_eq!(report_a.schema, RISING_TIDE_MANDATE_SCHEMA);
        assert_eq!(report_a.envelope_schema, VALENCE_EVIDENCE_ENVELOPE_SCHEMA);
        assert!(report_a.evidence_artifact_id.starts_with("blake3:"));
        assert_eq!(report_a.evidence_artifact_id.len(), 71);
        assert_eq!(report_a.validated_host_selectors.len(), 2);
        assert!(!report_a.auth_non_claims.is_empty());

        // Signed envelope backed by artifact_auth_core passes cleanly.
        attach_auth(&mut envelope, true, KeyCurrentness::Current);
        let signed_report = enforce_rising_tide_mandate(&envelope)?;
        assert!(signed_report.is_admitted());
        let decision = signed_report
            .auth_decision
            .as_ref()
            .ok_or("expected authentication decision")?;
        assert!(decision.passed);
        assert_eq!(decision.verified_key_blake3.len(), 1);

        // JSON round-trip succeeds cleanly.
        let encoded = serde_json::to_string(&signed_report)?;
        let decoded: RisingTideMandateReport = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, signed_report);
        Ok(())
    }

    #[test]
    fn envelope_bound_from_host_evacuation_topology_is_admitted() -> TestResult {
        let plan = HostDrainPlan::plan(&HostDrainRequest {
            host: "host-alpha".to_owned(),
            destination_host: "host-beta".to_owned(),
            reason: "fleet maintenance".to_owned(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-01".to_owned()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 1_700_000_200_000,
        })?;
        let topology = validate_drain_host_topology(
            &plan,
            &[
                PhysicalHostObservation {
                    physical_host_id: "host-alpha".to_owned(),
                    routable_address: "10.0.20.11:7781".to_owned(),
                    topology_revision: 5,
                    semantic_status: "running".to_owned(),
                    hosted_resource_ids: vec!["guest-01".to_owned()],
                },
                PhysicalHostObservation {
                    physical_host_id: "host-beta".to_owned(),
                    routable_address: "10.0.20.12:7781".to_owned(),
                    topology_revision: 5,
                    semantic_status: "idle".to_owned(),
                    hosted_resource_ids: Vec::new(),
                },
            ],
        )?;

        let mut envelope = valid_multi_host_envelope()?;
        if let Some(stage) = envelope.stages.first_mut() {
            stage.host_endpoints = topology.host_endpoints().to_vec();
        }
        let report = enforce_rising_tide_mandate(&envelope)?;
        assert!(report.is_admitted());
        assert_eq!(report.lattice_verdict.distinct_physical_host_count, 2);
        Ok(())
    }

    #[test]
    fn deny_cross_class_provenance_substitution_including_cassette_and_loopback() -> TestResult {
        assert!(mandate_provenance_satisfies_strict(
            MandateProvenanceClass::FreshPhysicalHost,
            MandateProvenanceClass::FreshPhysicalHost
        ));
        assert!(!mandate_provenance_satisfies_strict(
            MandateProvenanceClass::LoopbackUnit,
            MandateProvenanceClass::FreshPhysicalHost
        ));
        assert!(!mandate_provenance_satisfies_strict(
            MandateProvenanceClass::LoopbackUnit,
            MandateProvenanceClass::DeterministicChaosControlVm
        ));
        assert!(!mandate_provenance_satisfies_strict(
            MandateProvenanceClass::CassetteReplay,
            MandateProvenanceClass::FreshPhysicalHost
        ));
        assert!(!mandate_provenance_satisfies_strict(
            MandateProvenanceClass::CassetteReplay,
            MandateProvenanceClass::DeterministicChaosControlVm
        ));

        // LoopbackUnit attempting to satisfy FreshPhysicalHost -> DENY.
        let mut loopback_fleet = valid_multi_host_envelope()?;
        if let Some(stage) = loopback_fleet.stages.first_mut() {
            stage.provenance = MandateProvenanceClass::LoopbackUnit;
        }
        let err_loopback_fleet = enforce_rising_tide_mandate(&loopback_fleet);
        assert!(matches!(
            err_loopback_fleet,
            Err(ref denial) if denial.has_violation(MandateViolationCode::LoopbackUnitNotFresh)
        ));

        // CassetteReplay attempting to satisfy FreshPhysicalHost -> DENY.
        let mut cassette_fleet = valid_multi_host_envelope()?;
        if let Some(stage) = cassette_fleet.stages.first_mut() {
            stage.provenance = MandateProvenanceClass::CassetteReplay;
        }
        let err_cassette_fleet = enforce_rising_tide_mandate(&cassette_fleet);
        assert!(matches!(
            err_cassette_fleet,
            Err(ref denial) if denial.has_violation(MandateViolationCode::CassetteReplayNotFresh)
        ));

        // LoopbackUnit attempting to satisfy DeterministicChaosControlVm -> DENY.
        let mut loopback_vm = valid_multi_host_envelope()?;
        loopback_vm.profile = PromotionProfile::ChaosControlVm;
        if let Some(stage) = loopback_vm.stages.first_mut() {
            stage.provenance = MandateProvenanceClass::LoopbackUnit;
            stage.host_endpoints.clear();
        }
        let err_loopback_vm = enforce_rising_tide_mandate(&loopback_vm);
        assert!(matches!(
            err_loopback_vm,
            Err(ref denial) if denial.has_violation(MandateViolationCode::LoopbackUnitNotFresh)
        ));

        // CassetteReplay attempting to satisfy DeterministicChaosControlVm -> DENY.
        let mut cassette_vm = loopback_vm.clone();
        if let Some(stage) = cassette_vm.stages.first_mut() {
            stage.provenance = MandateProvenanceClass::CassetteReplay;
        }
        let err_cassette_vm = enforce_rising_tide_mandate(&cassette_vm);
        assert!(matches!(
            err_cassette_vm,
            Err(ref denial) if denial.has_violation(MandateViolationCode::CassetteReplayNotFresh)
        ));

        // HermeticLocalVm attempting to satisfy DeterministicChaosControlVm -> DENY.
        let mut hermetic_for_chaos = loopback_vm;
        if let Some(stage) = hermetic_for_chaos.stages.first_mut() {
            stage.provenance = MandateProvenanceClass::HermeticLocalVm;
        }
        let err_cross_vm = enforce_rising_tide_mandate(&hermetic_for_chaos);
        assert!(matches!(
            err_cross_vm,
            Err(ref denial) if denial.has_violation(MandateViolationCode::ProvenanceSubstitution)
        ));
        Ok(())
    }

    #[test]
    fn deny_empty_or_whitespace_non_claims() -> TestResult {
        // Empty envelope non_claims -> DENY.
        let mut empty_env_claims = valid_multi_host_envelope()?;
        empty_env_claims.non_claims.clear();
        let err_env = enforce_rising_tide_mandate(&empty_env_claims);
        assert!(matches!(
            err_env,
            Err(ref denial) if denial.has_violation(MandateViolationCode::MissingNonClaims)
        ));

        // Whitespace-only envelope non_claims -> DENY.
        let mut blank_env_claims = valid_multi_host_envelope()?;
        blank_env_claims.non_claims = vec!["   \t ".to_owned()];
        let err_blank = enforce_rising_tide_mandate(&blank_env_claims);
        assert!(matches!(
            err_blank,
            Err(ref denial) if denial.has_violation(MandateViolationCode::MissingNonClaims)
        ));

        // Empty stage non_claims -> DENY.
        let mut empty_stage_claims = valid_multi_host_envelope()?;
        if let Some(stage) = empty_stage_claims.stages.first_mut() {
            stage.non_claims.clear();
        }
        let err_stage = enforce_rising_tide_mandate(&empty_stage_claims);
        assert!(matches!(
            err_stage,
            Err(ref denial) if denial.has_violation(MandateViolationCode::MissingNonClaims)
        ));
        Ok(())
    }

    #[test]
    fn deny_forbidden_shell_glue_executables() -> TestResult {
        let forbidden = [
            "sh",
            "bash",
            "zsh",
            "dash",
            "python",
            "python3",
            "env bash",
            "runner.sh",
        ];
        for exec in forbidden {
            let mut envelope = valid_multi_host_envelope()?;
            if let Some(stage) = envelope.stages.first_mut() {
                stage.executable = exec.to_owned();
            }
            let result = enforce_rising_tide_mandate(&envelope);
            assert!(
                matches!(
                    result,
                    Err(ref denial) if denial.has_violation(MandateViolationCode::ShellGlueForbidden)
                ),
                "expected shell-glue denial for executable `{exec}`"
            );
        }
        Ok(())
    }

    #[test]
    fn deny_single_physical_host_masquerading_as_multi_host() -> TestResult {
        // Attempting to lower FleetMultiHost floor to 1 -> DENY.
        let mut floor_downgrade = valid_multi_host_envelope()?;
        floor_downgrade.profile = PromotionProfile::FleetMultiHost {
            min_distinct_physical_hosts: 1,
        };
        let err_floor = enforce_rising_tide_mandate(&floor_downgrade);
        assert!(matches!(
            err_floor,
            Err(ref denial) if denial.has_violation(MandateViolationCode::InsufficientMultiHostFloor)
        ));

        // Only 1 physical host observed -> DENY.
        let mut single_host = valid_multi_host_envelope()?;
        if let Some(stage) = single_host.stages.first_mut() {
            stage.host_endpoints = vec![HostEndpointObservation {
                physical_host_id: "host-alpha".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
            }];
        }
        let err_single = enforce_rising_tide_mandate(&single_host);
        assert!(matches!(
            err_single,
            Err(ref denial) if denial.has_violation(MandateViolationCode::SameHostSubstitution)
        ));

        // Two distinct host IDs sharing the same RFC1918 IP -> DENY.
        let mut shared_ip = valid_multi_host_envelope()?;
        if let Some(stage) = shared_ip.stages.first_mut() {
            stage.host_endpoints = vec![
                HostEndpointObservation {
                    physical_host_id: "host-alpha".to_owned(),
                    routable_address: "10.0.10.11:7781".to_owned(),
                },
                HostEndpointObservation {
                    physical_host_id: "host-beta".to_owned(),
                    routable_address: "10.0.10.11:7782".to_owned(),
                },
            ];
        }
        let err_shared = enforce_rising_tide_mandate(&shared_ip);
        assert!(matches!(
            err_shared,
            Err(ref denial) if denial.has_violation(MandateViolationCode::SameHostSubstitution)
        ));

        // Loopback address masquerading as second physical host -> DENY.
        let mut loopback_alias = valid_multi_host_envelope()?;
        if let Some(stage) = loopback_alias.stages.first_mut() {
            stage.host_endpoints = vec![
                HostEndpointObservation {
                    physical_host_id: "host-alpha".to_owned(),
                    routable_address: "10.0.10.11:7781".to_owned(),
                },
                HostEndpointObservation {
                    physical_host_id: "host-beta".to_owned(),
                    routable_address: "127.0.0.1:7781".to_owned(),
                },
            ];
        }
        let err_loopback = enforce_rising_tide_mandate(&loopback_alias);
        assert!(matches!(
            err_loopback,
            Err(ref denial) if denial.has_violation(MandateViolationCode::SameHostSubstitution)
        ));
        Ok(())
    }

    #[test]
    fn deny_failed_or_non_passed_stages() -> TestResult {
        let non_passed = [
            StageExecutionStatus::Failed,
            StageExecutionStatus::Skipped,
            StageExecutionStatus::Cancelled,
            StageExecutionStatus::TimedOut,
            StageExecutionStatus::Pending,
        ];
        for status in non_passed {
            let mut envelope = valid_multi_host_envelope()?;
            if let Some(stage) = envelope.stages.first_mut() {
                stage.status = status;
            }
            let result = enforce_rising_tide_mandate(&envelope);
            assert!(
                matches!(
                    result,
                    Err(ref denial) if denial.has_violation(MandateViolationCode::StageFailedNoPromotion)
                ),
                "expected failure denial for status `{status}`"
            );
        }
        Ok(())
    }

    #[test]
    fn deny_forged_auth_attestation_and_invalid_binding_identifiers() -> TestResult {
        // Forged / unverified signature -> DENY.
        let mut forged = valid_multi_host_envelope()?;
        attach_auth(&mut forged, false, KeyCurrentness::Current);
        let err_forged = enforce_rising_tide_mandate(&forged);
        assert!(matches!(
            err_forged,
            Err(ref denial) if denial.has_violation(MandateViolationCode::AuthenticationFailed)
        ));

        // Revoked key -> DENY.
        let mut revoked = valid_multi_host_envelope()?;
        attach_auth(&mut revoked, true, KeyCurrentness::Revoked);
        let err_revoked = enforce_rising_tide_mandate(&revoked);
        assert!(matches!(
            err_revoked,
            Err(ref denial) if denial.has_violation(MandateViolationCode::AuthenticationFailed)
        ));

        // Invalid binding_key (surrounding whitespace) -> DENY.
        let mut bad_binding = valid_multi_host_envelope()?;
        bad_binding.binding_key = " kiln2:spaced ".to_owned();
        let err_binding = enforce_rising_tide_mandate(&bad_binding);
        assert!(matches!(
            err_binding,
            Err(ref denial) if denial.has_violation(MandateViolationCode::InvalidArtifactBinding)
        ));

        // Wrong envelope schema -> DENY.
        let mut bad_schema = valid_multi_host_envelope()?;
        bad_schema.schema = "valence.evidence-bundle.v0".to_owned();
        let err_schema = enforce_rising_tide_mandate(&bad_schema);
        assert!(matches!(
            err_schema,
            Err(ref denial) if denial.has_violation(MandateViolationCode::InvalidSchema)
        ));
        Ok(())
    }
}
