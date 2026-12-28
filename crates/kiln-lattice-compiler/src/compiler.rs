//! Pure SDLC workflow compilers producing content-addressed, contract-validated
//! `lattice_workflow_contract::WorkflowRequest` bundles.
//!
//! Compiles:
//! - Cairn change verification workflows (`compile_cairn_verification_workflow`)
//! - Merge-train batch workflows (`compile_merge_train_workflow`)
//! - Zero-downtime rolling host-drain workflows (`compile_host_drain_workflow`)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use kiln_domain::{Blake3Hex64, DrainStage, HostDrainPlan, MergeGateVerdict, MergeTrainEntry};
use lattice_workflow_contract::{
    CapabilityProfile, ContractLimits, ControlCapabilities, EffectClass, ErrorCode, GRAPH_SCHEMA,
    Identity, KilnLinkage, Label, ObservationPolicy, PROFILE_SCHEMA, REQUEST_SCHEMA,
    REQUIRED_NON_CLAIMS, RequestedControls, SourceContext, SourceValue, WorkflowEdge,
    WorkflowGraph, WorkflowNode, WorkflowRequest, graph_identity, profile_identity,
    request_identity, validate_profile, validate_request,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default target execution platform for compiled SDLC workflows.
pub const DEFAULT_WORKFLOW_PLATFORM: &str = "linux-x86_64";
/// Maximum graph nodes permitted by the canonical SDLC capability profile.
pub const SDLC_MAX_NODES: u32 = 256;
/// Maximum graph edges permitted by the canonical SDLC capability profile.
pub const SDLC_MAX_EDGES: u32 = 1_024;
/// Maximum log references permitted per workflow observation.
pub const SDLC_MAX_LOG_REFERENCES: u32 = 256;
/// Maximum bytes returned by one bounded log read (1 MiB).
pub const SDLC_MAX_LOG_READ_BYTES: u64 = 1_048_576;
/// Maximum aggregate retained log bytes per workflow execution (16 MiB).
pub const SDLC_MAX_TOTAL_LOG_BYTES: u64 = 16_777_216;

const NODE_KINDS: [&str; 7] = [
    "build", "drain", "gate", "publish", "report", "test", "verify",
];
const ADAPTER_KINDS: [&str; 8] = [
    "aspen",
    "cairn",
    "cloud-hypervisor",
    "kamacite",
    "lattice",
    "mantle",
    "octet",
    "pijul",
];

/// Classification of an SDLC workflow compiled into a Lattice contract.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowKind {
    CairnVerification,
    MergeTrain,
    HostDrain,
}

impl WorkflowKind {
    /// Canonical snake-case identifier for this workflow kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CairnVerification => "cairn_verification",
            Self::MergeTrain => "merge_train",
            Self::HostDrain => "host_drain",
        }
    }
}

impl fmt::Display for WorkflowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured, serializable compilation output consumed by `kiln-projections` and `kiln-cli`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledWorkflow {
    pub kind: WorkflowKind,
    pub request: WorkflowRequest,
    pub request_identity: Identity,
    pub capability_profile: CapabilityProfile,
}

/// Input specification for compiling a Cairn change verification workflow.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnVerificationSpec {
    pub change_id: String,
    pub repo: String,
    pub revision: String,
    pub source_provider: String,
    pub platform: String,
    pub policy_digest: Blake3Hex64,
    pub pipeline_revision_digest: Blake3Hex64,
    pub attempt: u32,
    pub run_octet_seams: bool,
    pub run_lean_proof_check: bool,
    pub extra_checks: Vec<String>,
}

/// Input specification for compiling a merge-train batch workflow.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainBatchSpec {
    pub batch_id: String,
    pub repo: String,
    pub base_revision: String,
    pub source_provider: String,
    pub platform: String,
    pub policy_digest: Blake3Hex64,
    pub pipeline_revision_digest: Blake3Hex64,
    pub attempt: u32,
    pub entries: Vec<MergeTrainEntry>,
    pub verdicts: Vec<MergeGateVerdict>,
}

/// Compilation options supplied alongside a `kiln_domain::HostDrainPlan`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDrainCompileOptions {
    pub platform: String,
    pub policy_digest: Blake3Hex64,
    pub pipeline_revision_digest: Blake3Hex64,
    pub attempt: u32,
}

impl HostDrainCompileOptions {
    /// Construct deterministic drain compilation options on [`DEFAULT_WORKFLOW_PLATFORM`].
    pub fn new(
        policy_digest: Blake3Hex64,
        pipeline_revision_digest: Blake3Hex64,
        attempt: u32,
    ) -> Self {
        Self {
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest,
            pipeline_revision_digest,
            attempt,
        }
    }
}

/// Typed fail-closed error returned by SDLC workflow compilers.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum CompilerError {
    #[error("required input field `{0}` must not be empty")]
    EmptyField(&'static str),
    #[error("attempt number must be >= 1, got {0}")]
    InvalidAttempt(u32),
    #[error("invalid Lattice label for `{field}`: `{value}`")]
    InvalidLabel { field: &'static str, value: String },
    #[error("invalid Lattice source value for `{field}`")]
    InvalidSourceValue { field: &'static str },
    #[error("invalid Lattice identity for `{field}`")]
    InvalidIdentity { field: &'static str },
    #[error("duplicate item `{value}` in `{field}`")]
    DuplicateItem { field: &'static str, value: String },
    #[error("merge-train entry `{change_id}` targets repo `{entry_repo}`, expected `{batch_repo}`")]
    MergeTrainRepoMismatch {
        change_id: String,
        entry_repo: String,
        batch_repo: String,
    },
    #[error("merge-train candidate `{change_id}` rejected by gate: {}", reasons.join("; "))]
    MergeTrainRejected {
        change_id: String,
        reasons: Vec<String>,
    },
    #[error("merge-train verdict missing for candidate `{change_id}`")]
    MissingMergeGateVerdict { change_id: String },
    #[error("host drain plan must declare at least one stage")]
    EmptyDrainStages,
    #[error("host drain plan contains duplicate stage `{0:?}`")]
    DuplicateDrainStage(DrainStage),
    #[error("Lattice contract validation failed with {code:?} at `{path}`")]
    ContractValidation { code: ErrorCode, path: &'static str },
}

/// Construct and validate the canonical SDLC `CapabilityProfile` for `platform`.
pub fn sdlc_capability_profile(platform: &str) -> Result<CapabilityProfile, CompilerError> {
    let platform_label = make_label(platform, "platform")?;
    let node_kinds = NODE_KINDS
        .iter()
        .map(|kind| make_label(kind, "node_kind"))
        .collect::<Result<Vec<_>, _>>()?;
    let adapter_kinds = ADAPTER_KINDS
        .iter()
        .map(|adapter| make_label(adapter, "adapter_kind"))
        .collect::<Result<Vec<_>, _>>()?;

    let profile = CapabilityProfile {
        schema: PROFILE_SCHEMA.to_owned(),
        graph_schema: GRAPH_SCHEMA.to_owned(),
        platforms: vec![platform_label],
        node_kinds,
        effect_classes: vec![
            EffectClass::Read,
            EffectClass::Build,
            EffectClass::Test,
            EffectClass::Publish,
            EffectClass::Notify,
            EffectClass::Custom,
        ],
        adapter_kinds,
        controls: ControlCapabilities {
            cancel: true,
            pause: true,
            resume: true,
        },
        limits: ContractLimits {
            maximum_nodes: SDLC_MAX_NODES,
            maximum_edges: SDLC_MAX_EDGES,
            maximum_log_references: SDLC_MAX_LOG_REFERENCES,
            maximum_log_read_bytes: SDLC_MAX_LOG_READ_BYTES,
            maximum_total_log_bytes: SDLC_MAX_TOTAL_LOG_BYTES,
        },
        non_claims: REQUIRED_NON_CLAIMS
            .iter()
            .map(|claim| (*claim).to_owned())
            .collect(),
    };
    validate_profile(&profile).map_err(|err| CompilerError::ContractValidation {
        code: err.code,
        path: err.path,
    })?;
    Ok(profile)
}

/// Compile a Cairn change verification specification into a validated Lattice workflow request.
pub fn compile_cairn_verification_workflow(
    spec: &CairnVerificationSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let change_id = require_non_empty(&spec.change_id, "change_id")?;
    let repo = require_non_empty(&spec.repo, "repo")?;
    let revision = require_non_empty(&spec.revision, "revision")?;
    let attempt = require_attempt(spec.attempt)?;

    let profile = sdlc_capability_profile(&spec.platform)?;
    let platform = make_label(&spec.platform, "platform")?;
    let source = Some(SourceContext {
        provider: make_label(&spec.source_provider, "source_provider")?,
        repository: make_source_value(repo, "repo")?,
        revision: make_source_value(revision, "revision")?,
    });

    let graph = build_cairn_verification_graph(spec, repo, change_id, revision)?;
    let kiln = build_kiln_linkage(
        WorkflowKind::CairnVerification,
        repo,
        change_id,
        revision,
        attempt,
        &spec.pipeline_revision_digest,
        &spec.policy_digest,
    )?;
    let idempotency_key = hash_identity(
        b"kiln2.idempotency.cairn-verification.v1",
        &[
            repo.as_bytes(),
            change_id.as_bytes(),
            revision.as_bytes(),
            &attempt.to_le_bytes(),
            spec.policy_digest.as_bytes(),
        ],
    )?;
    let consumer_ref = make_source_value(&format!("cairn:{change_id}"), "consumer_ref")?;

    finalize_request(RequestBuildInput {
        kind: WorkflowKind::CairnVerification,
        capability_profile: profile,
        platform,
        idempotency_key,
        kiln,
        consumer_ref: Some(consumer_ref),
        source,
        graph,
    })
}

fn build_cairn_verification_graph(
    spec: &CairnVerificationSpec,
    repo: &str,
    change_id: &str,
    revision: &str,
) -> Result<WorkflowGraph, CompilerError> {
    let base_parts = [
        repo.as_bytes(),
        change_id.as_bytes(),
        revision.as_bytes(),
        spec.policy_digest.as_bytes(),
    ];

    let mut nodes = Vec::new();
    let validate_id = push_node(
        &mut nodes,
        "01-cairn-validate",
        "verify",
        EffectClass::Read,
        "cairn",
        hash_fields(b"kiln2.op.cairn-validate.v1", &base_parts),
    )?;
    let test_id = push_node(
        &mut nodes,
        "02-cargo-test",
        "test",
        EffectClass::Test,
        "mantle",
        hash_fields(b"kiln2.op.cairn-cargo-test.v1", &base_parts),
    )?;
    let mut fan_out_ids = vec![test_id];

    if spec.run_octet_seams {
        fan_out_ids.push(push_node(
            &mut nodes,
            "03-octet-seams",
            "verify",
            EffectClass::Test,
            "octet",
            hash_fields(b"kiln2.op.cairn-octet-seams.v1", &base_parts),
        )?);
    }
    if spec.run_lean_proof_check {
        fan_out_ids.push(push_node(
            &mut nodes,
            "04-lean-proof-audit",
            "verify",
            EffectClass::Test,
            "kamacite",
            hash_fields(b"kiln2.op.cairn-lean-audit.v1", &base_parts),
        )?);
    }

    append_extra_cairn_checks(spec, &base_parts, &mut nodes, &mut fan_out_ids)?;
    let verdict_id = push_node(
        &mut nodes,
        "99-emit-verdict",
        "report",
        EffectClass::Notify,
        "aspen",
        hash_fields(b"kiln2.op.cairn-verdict.v1", &base_parts),
    )?;

    let edges = fan_out_edges(&validate_id, &fan_out_ids, &verdict_id);
    finalize_graph(nodes, edges)
}

fn append_extra_cairn_checks(
    spec: &CairnVerificationSpec,
    base_parts: &[&[u8]; 4],
    nodes: &mut Vec<WorkflowNode>,
    fan_out_ids: &mut Vec<Label>,
) -> Result<(), CompilerError> {
    let &[repo_bytes, change_bytes, rev_bytes, policy_bytes] = base_parts;
    let mut seen_checks = BTreeSet::new();
    for raw_check in &spec.extra_checks {
        let check = require_non_empty(raw_check, "extra_checks")?;
        if !seen_checks.insert(check) {
            return Err(CompilerError::DuplicateItem {
                field: "extra_checks",
                value: check.to_owned(),
            });
        }
        let check_node_id = make_label(&format!("05-check-{check}"), "extra_checks")?;
        let parts = [
            repo_bytes,
            change_bytes,
            rev_bytes,
            check.as_bytes(),
            policy_bytes,
        ];
        nodes.push(build_node(
            check_node_id.clone(),
            "verify",
            EffectClass::Test,
            "lattice",
            hash_fields(b"kiln2.op.cairn-extra-check.v1", &parts),
        )?);
        fan_out_ids.push(check_node_id);
    }
    Ok(())
}

/// Compile a merge-train batch specification into a validated Lattice workflow request.
///
/// Fails closed if `entries` is empty, contains duplicate `change_id`s or mismatched repos,
/// or if any supplied `MergeGateVerdict` rejected a candidate (or omitted a candidate when
/// verdicts are provided).
pub fn compile_merge_train_workflow(
    spec: &MergeTrainBatchSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let batch_id = require_non_empty(&spec.batch_id, "batch_id")?;
    let repo = require_non_empty(&spec.repo, "repo")?;
    let base_revision = require_non_empty(&spec.base_revision, "base_revision")?;
    let attempt = require_attempt(spec.attempt)?;

    let ordered_entries = canonicalize_merge_entries(spec, repo)?;
    let batch_digest = compute_merge_batch_digest(repo, batch_id, base_revision, &ordered_entries);

    let profile = sdlc_capability_profile(&spec.platform)?;
    let platform = make_label(&spec.platform, "platform")?;
    let source = Some(SourceContext {
        provider: make_label(&spec.source_provider, "source_provider")?,
        repository: make_source_value(repo, "repo")?,
        revision: make_source_value(base_revision, "base_revision")?,
    });

    let graph = build_merge_train_graph(
        spec,
        repo,
        batch_id,
        base_revision,
        &batch_digest,
        &ordered_entries,
    )?;
    let batch_hex = batch_digest.to_hex();
    let kiln = build_kiln_linkage(
        WorkflowKind::MergeTrain,
        repo,
        batch_id,
        &batch_hex,
        attempt,
        &spec.pipeline_revision_digest,
        &spec.policy_digest,
    )?;
    let idempotency_key = hash_identity(
        b"kiln2.idempotency.merge-train.v1",
        &[
            repo.as_bytes(),
            batch_id.as_bytes(),
            batch_digest.as_bytes(),
            &attempt.to_le_bytes(),
            spec.policy_digest.as_bytes(),
        ],
    )?;
    let consumer_ref = make_source_value(&format!("merge-train:{batch_id}"), "consumer_ref")?;

    finalize_request(RequestBuildInput {
        kind: WorkflowKind::MergeTrain,
        capability_profile: profile,
        platform,
        idempotency_key,
        kiln,
        consumer_ref: Some(consumer_ref),
        source,
        graph,
    })
}

fn canonicalize_merge_entries<'a>(
    spec: &'a MergeTrainBatchSpec,
    repo: &str,
) -> Result<Vec<&'a MergeTrainEntry>, CompilerError> {
    if spec.entries.is_empty() {
        return Err(CompilerError::EmptyField("entries"));
    }
    let mut unique_entries: BTreeMap<String, &MergeTrainEntry> = BTreeMap::new();
    for entry in &spec.entries {
        let change_id = require_non_empty(&entry.change_id, "entries.change_id")?;
        if entry.repo.trim() != repo {
            return Err(CompilerError::MergeTrainRepoMismatch {
                change_id: change_id.to_owned(),
                entry_repo: entry.repo.clone(),
                batch_repo: repo.to_owned(),
            });
        }
        if unique_entries.insert(change_id.to_owned(), entry).is_some() {
            return Err(CompilerError::DuplicateItem {
                field: "entries",
                value: change_id.to_owned(),
            });
        }
    }
    validate_merge_verdicts(&unique_entries, &spec.verdicts)?;

    let mut ordered_entries: Vec<&MergeTrainEntry> = unique_entries.into_values().collect();
    ordered_entries.sort_by(|lhs, rhs| {
        rhs.priority
            .cmp(&lhs.priority)
            .then_with(|| lhs.change_id.cmp(&rhs.change_id))
    });
    Ok(ordered_entries)
}

fn compute_merge_batch_digest(
    repo: &str,
    batch_id: &str,
    base_revision: &str,
    ordered_entries: &[&MergeTrainEntry],
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.merge-train.batch-digest.v1\0");
    hasher.update(repo.as_bytes());
    hasher.update(b"\0");
    hasher.update(batch_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(base_revision.as_bytes());
    for entry in ordered_entries {
        hasher.update(b"\0");
        hasher.update(entry.change_id.as_bytes());
        hasher.update(entry.head_digest.as_bytes());
        hasher.update(&[entry.priority]);
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn build_merge_train_graph(
    spec: &MergeTrainBatchSpec,
    repo: &str,
    batch_id: &str,
    base_revision: &str,
    batch_digest: &Blake3Hex64,
    ordered_entries: &[&MergeTrainEntry],
) -> Result<WorkflowGraph, CompilerError> {
    let mut nodes = Vec::with_capacity(ordered_entries.len().saturating_add(4));
    let merge_parts = [
        repo.as_bytes(),
        batch_id.as_bytes(),
        base_revision.as_bytes(),
        batch_digest.as_bytes(),
    ];
    let merge_id = push_node(
        &mut nodes,
        "01-speculative-merge",
        "build",
        EffectClass::Build,
        "pijul",
        hash_fields(b"kiln2.op.merge-train.speculative-merge.v1", &merge_parts),
    )?;
    let verify_ids =
        build_merge_entry_verifiers(spec, repo, batch_id, ordered_entries, &mut nodes)?;

    let batch_parts = [
        repo.as_bytes(),
        batch_id.as_bytes(),
        batch_digest.as_bytes(),
        spec.policy_digest.as_bytes(),
    ];
    let suite_id = push_node(
        &mut nodes,
        "03-batch-test-suite",
        "test",
        EffectClass::Test,
        "mantle",
        hash_fields(b"kiln2.op.merge-train.test-suite.v1", &batch_parts),
    )?;
    let gate_id = push_node(
        &mut nodes,
        "04-rising-tide-gate",
        "gate",
        EffectClass::Read,
        "lattice",
        hash_fields(b"kiln2.op.merge-train.rising-tide-gate.v1", &batch_parts),
    )?;
    let publish_id = push_node(
        &mut nodes,
        "05-fast-forward-publish",
        "publish",
        EffectClass::Publish,
        "pijul",
        hash_fields(b"kiln2.op.merge-train.publish.v1", &batch_parts),
    )?;

    let mut edges = fan_out_edges(&merge_id, &verify_ids, &suite_id);
    edges.push(WorkflowEdge {
        source: suite_id,
        target: gate_id.clone(),
    });
    edges.push(WorkflowEdge {
        source: gate_id,
        target: publish_id,
    });
    finalize_graph(nodes, edges)
}

fn build_merge_entry_verifiers(
    spec: &MergeTrainBatchSpec,
    repo: &str,
    batch_id: &str,
    ordered_entries: &[&MergeTrainEntry],
    nodes: &mut Vec<WorkflowNode>,
) -> Result<Vec<Label>, CompilerError> {
    let mut verify_ids = Vec::with_capacity(ordered_entries.len());
    for (idx, entry) in ordered_entries.iter().enumerate() {
        let parts = [
            repo.as_bytes(),
            batch_id.as_bytes(),
            entry.change_id.as_bytes(),
            entry.head_digest.as_bytes(),
            spec.policy_digest.as_bytes(),
        ];
        verify_ids.push(push_node(
            nodes,
            &format!("02-verify-{idx:03}"),
            "verify",
            EffectClass::Test,
            "octet",
            hash_fields(b"kiln2.op.merge-train.verify-entry.v1", &parts),
        )?);
    }
    Ok(verify_ids)
}

fn push_node(
    nodes: &mut Vec<WorkflowNode>,
    id: &str,
    kind: &str,
    effect_class: EffectClass,
    adapter_kind: &str,
    operation_digest: Blake3Hex64,
) -> Result<Label, CompilerError> {
    let label = make_label(id, "node_id")?;
    nodes.push(build_node(
        label.clone(),
        kind,
        effect_class,
        adapter_kind,
        operation_digest,
    )?);
    Ok(label)
}

fn fan_out_edges(source: &Label, middle: &[Label], sink: &Label) -> Vec<WorkflowEdge> {
    let mut edges = Vec::with_capacity(middle.len().saturating_mul(2));
    for mid in middle {
        edges.push(WorkflowEdge {
            source: source.clone(),
            target: mid.clone(),
        });
        edges.push(WorkflowEdge {
            source: mid.clone(),
            target: sink.clone(),
        });
    }
    edges
}

/// Compile a `kiln_domain::HostDrainPlan` into a validated, sequential Lattice workflow request.
pub fn compile_host_drain_workflow(
    plan: &HostDrainPlan,
    options: &HostDrainCompileOptions,
) -> Result<CompiledWorkflow, CompilerError> {
    let host = require_non_empty(&plan.host, "plan.host")?;
    let dest = require_non_empty(&plan.destination_host, "plan.destination_host")?;
    let attempt = require_attempt(options.attempt)?;
    let profile = sdlc_capability_profile(&options.platform)?;
    let platform = make_label(&options.platform, "platform")?;
    let graph = build_host_drain_graph(plan, &options.policy_digest)?;

    let plan_hex = plan.plan_id.to_hex();
    let kiln = build_kiln_linkage(
        WorkflowKind::HostDrain,
        host,
        &plan_hex,
        dest,
        attempt,
        &options.pipeline_revision_digest,
        &options.policy_digest,
    )?;
    let idempotency_key = hash_identity(
        b"kiln2.idempotency.host-drain.v1",
        &[
            plan.plan_id.as_bytes(),
            host.as_bytes(),
            dest.as_bytes(),
            &attempt.to_le_bytes(),
            options.policy_digest.as_bytes(),
        ],
    )?;
    let consumer_ref = make_source_value(&format!("host-drain:{host}:{plan_hex}"), "consumer_ref")?;

    finalize_request(RequestBuildInput {
        kind: WorkflowKind::HostDrain,
        capability_profile: profile,
        platform,
        idempotency_key,
        kiln,
        consumer_ref: Some(consumer_ref),
        source: None,
        graph,
    })
}

fn build_host_drain_graph(
    plan: &HostDrainPlan,
    policy_digest: &Blake3Hex64,
) -> Result<WorkflowGraph, CompilerError> {
    if plan.stages.is_empty() {
        return Err(CompilerError::EmptyDrainStages);
    }
    let mut seen_stages = BTreeSet::new();
    let mut stage_node_ids = Vec::with_capacity(plan.stages.len());
    let mut nodes = Vec::with_capacity(plan.stages.len());
    for &stage in &plan.stages {
        if !seen_stages.insert(stage) {
            return Err(CompilerError::DuplicateDrainStage(stage));
        }
        let (label_str, kind, effect_class, adapter) = drain_stage_descriptor(stage);
        let node_id = make_label(label_str, "drain_stage")?;
        let op_digest = hash_drain_stage_operation(plan, stage, policy_digest);
        nodes.push(build_node(
            node_id.clone(),
            kind,
            effect_class,
            adapter,
            op_digest,
        )?);
        stage_node_ids.push(node_id);
    }
    let edges = stage_node_ids
        .iter()
        .zip(stage_node_ids.iter().skip(1))
        .map(|(prev, next)| WorkflowEdge {
            source: prev.clone(),
            target: next.clone(),
        })
        .collect();
    finalize_graph(nodes, edges)
}

fn validate_merge_verdicts(
    entries: &BTreeMap<String, &MergeTrainEntry>,
    verdicts: &[MergeGateVerdict],
) -> Result<(), CompilerError> {
    if verdicts.is_empty() {
        return Ok(());
    }
    let mut verdict_by_change: BTreeMap<&str, &MergeGateVerdict> = BTreeMap::new();
    for verdict in verdicts {
        if !verdict.admitted {
            return Err(CompilerError::MergeTrainRejected {
                change_id: verdict.change_id.clone(),
                reasons: verdict.reasons.clone(),
            });
        }
        verdict_by_change.insert(verdict.change_id.as_str(), verdict);
    }
    for change_id in entries.keys() {
        if !verdict_by_change.contains_key(change_id.as_str()) {
            return Err(CompilerError::MissingMergeGateVerdict {
                change_id: change_id.clone(),
            });
        }
    }
    Ok(())
}

const fn drain_stage_descriptor(
    stage: DrainStage,
) -> (&'static str, &'static str, EffectClass, &'static str) {
    match stage {
        DrainStage::CordonHost => ("01-cordon-host", "drain", EffectClass::Custom, "aspen"),
        DrainStage::TransferRaftLeaders => (
            "02-transfer-raft-leaders",
            "drain",
            EffectClass::Custom,
            "aspen",
        ),
        DrainStage::EvacuateGuests => (
            "03-evacuate-guests",
            "drain",
            EffectClass::Custom,
            "cloud-hypervisor",
        ),
        DrainStage::TransferAgentClaims => (
            "04-transfer-agent-claims",
            "drain",
            EffectClass::Custom,
            "aspen",
        ),
        DrainStage::StopPinnedWorkloads => (
            "05-stop-pinned-workloads",
            "drain",
            EffectClass::Custom,
            "aspen",
        ),
        DrainStage::VerifyEvacuation => {
            ("06-verify-evacuation", "verify", EffectClass::Read, "aspen")
        }
    }
}

fn hash_drain_stage_operation(
    plan: &HostDrainPlan,
    stage: DrainStage,
    policy_digest: &Blake3Hex64,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.op.host-drain-stage.v1\0");
    hasher.update(plan.plan_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.host.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.destination_host.as_bytes());
    hasher.update(b"\0");
    let (label_str, _, _, _) = drain_stage_descriptor(stage);
    hasher.update(label_str.as_bytes());
    hasher.update(b"\0");
    hasher.update(policy_digest.as_bytes());
    let items: &[String] = match stage {
        DrainStage::EvacuateGuests => &plan.movable_guest_ids,
        DrainStage::StopPinnedWorkloads => &plan.pinned_workload_ids,
        DrainStage::CordonHost
        | DrainStage::TransferRaftLeaders
        | DrainStage::TransferAgentClaims
        | DrainStage::VerifyEvacuation => &[],
    };
    for item in items {
        hasher.update(b"\x1f");
        hasher.update(item.as_bytes());
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn build_node(
    id: Label,
    kind: &str,
    effect_class: EffectClass,
    adapter_kind: &str,
    operation_digest: Blake3Hex64,
) -> Result<WorkflowNode, CompilerError> {
    Ok(WorkflowNode {
        id,
        kind: make_label(kind, "node.kind")?,
        effect_class,
        adapter_kind: make_label(adapter_kind, "node.adapter_kind")?,
        operation_identity: identity_from_blake3(&operation_digest, "node.operation_identity")?,
    })
}

fn finalize_graph(
    mut nodes: Vec<WorkflowNode>,
    mut edges: Vec<WorkflowEdge>,
) -> Result<WorkflowGraph, CompilerError> {
    nodes.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    edges.sort();
    let placeholder = identity_from_blake3(
        &Blake3Hex64::hash_bytes(b"kiln2.graph.placeholder"),
        "graph.identity",
    )?;
    let mut graph = WorkflowGraph {
        schema: GRAPH_SCHEMA.to_owned(),
        identity: placeholder,
        nodes,
        edges,
    };
    graph.identity = graph_identity(&graph);
    Ok(graph)
}

struct RequestBuildInput {
    kind: WorkflowKind,
    capability_profile: CapabilityProfile,
    platform: Label,
    idempotency_key: Identity,
    kiln: KilnLinkage,
    consumer_ref: Option<SourceValue>,
    source: Option<SourceContext>,
    graph: WorkflowGraph,
}

fn finalize_request(input: RequestBuildInput) -> Result<CompiledWorkflow, CompilerError> {
    let placeholder = identity_from_blake3(
        &Blake3Hex64::hash_bytes(b"kiln2.request.placeholder"),
        "request.identity",
    )?;
    let mut request = WorkflowRequest {
        schema: REQUEST_SCHEMA.to_owned(),
        identity: placeholder,
        idempotency_key: input.idempotency_key,
        profile_identity: profile_identity(&input.capability_profile),
        platform: input.platform,
        kiln: Some(input.kiln),
        consumer_ref: input.consumer_ref,
        source: input.source,
        graph: input.graph,
        controls: RequestedControls {
            cancel: true,
            pause: true,
            resume: true,
        },
        observation: ObservationPolicy {
            maximum_log_references: input.capability_profile.limits.maximum_log_references,
            maximum_log_read_bytes: input.capability_profile.limits.maximum_log_read_bytes,
            maximum_total_log_bytes: input.capability_profile.limits.maximum_total_log_bytes,
        },
    };
    let computed_identity = request_identity(&request);
    request.identity = computed_identity.clone();

    validate_request(&input.capability_profile, &request).map_err(|err| {
        CompilerError::ContractValidation {
            code: err.code,
            path: err.path,
        }
    })?;

    Ok(CompiledWorkflow {
        kind: input.kind,
        request,
        request_identity: computed_identity,
        capability_profile: input.capability_profile,
    })
}

fn build_kiln_linkage(
    kind: WorkflowKind,
    scope: &str,
    subject_id: &str,
    revision_or_target: &str,
    attempt: u32,
    pipeline_revision_digest: &Blake3Hex64,
    policy_digest: &Blake3Hex64,
) -> Result<KilnLinkage, CompilerError> {
    let kind_bytes = kind.as_str().as_bytes();
    let effect_identity = hash_identity(
        b"kiln2.linkage.effect.v1",
        &[kind_bytes, scope.as_bytes(), subject_id.as_bytes()],
    )?;
    let attempt_identity = hash_identity(
        b"kiln2.linkage.attempt.v1",
        &[
            kind_bytes,
            scope.as_bytes(),
            subject_id.as_bytes(),
            &attempt.to_le_bytes(),
        ],
    )?;
    let candidate_identity = hash_identity(
        b"kiln2.linkage.candidate.v1",
        &[
            kind_bytes,
            scope.as_bytes(),
            subject_id.as_bytes(),
            revision_or_target.as_bytes(),
        ],
    )?;
    let pipeline_revision_identity =
        identity_from_blake3(pipeline_revision_digest, "pipeline_revision_identity")?;
    let workflow_policy_identity = identity_from_blake3(policy_digest, "workflow_policy_identity")?;

    Ok(KilnLinkage {
        effect_identity,
        attempt_identity,
        candidate_identity,
        pipeline_revision_identity,
        workflow_policy_identity,
    })
}

fn require_non_empty<'a>(raw: &'a str, field: &'static str) -> Result<&'a str, CompilerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CompilerError::EmptyField(field));
    }
    Ok(trimmed)
}

const fn require_attempt(attempt: u32) -> Result<u32, CompilerError> {
    if attempt == 0 {
        return Err(CompilerError::InvalidAttempt(0));
    }
    Ok(attempt)
}

fn make_label(raw: &str, field: &'static str) -> Result<Label, CompilerError> {
    Label::new(raw.to_owned()).map_err(|_| CompilerError::InvalidLabel {
        field,
        value: raw.to_owned(),
    })
}

fn make_source_value(raw: &str, field: &'static str) -> Result<SourceValue, CompilerError> {
    SourceValue::new(raw.to_owned()).map_err(|_| CompilerError::InvalidSourceValue { field })
}

fn identity_from_blake3(
    digest: &Blake3Hex64,
    field: &'static str,
) -> Result<Identity, CompilerError> {
    Identity::new(digest.to_wire()).map_err(|_| CompilerError::InvalidIdentity { field })
}

fn hash_fields(domain: &[u8], parts: &[&[u8]]) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    for part in parts {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(part);
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
}

fn hash_identity(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, CompilerError> {
    let digest = hash_fields(domain, parts);
    identity_from_blake3(&digest, "computed_identity")
}
