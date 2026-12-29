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

use EffectClass as E;

/// Construct and validate the canonical SDLC `CapabilityProfile` for `platform`.
pub fn sdlc_capability_profile(platform: &str) -> Result<CapabilityProfile, CompilerError> {
    let labels = |xs: &[&str], f| {
        xs.iter()
            .map(|x| make_label(x, f))
            .collect::<Result<Vec<_>, _>>()
    };
    let profile = CapabilityProfile {
        schema: PROFILE_SCHEMA.to_owned(),
        graph_schema: GRAPH_SCHEMA.to_owned(),
        platforms: vec![make_label(platform, "platform")?],
        node_kinds: labels(&NODE_KINDS, "node_kind")?,
        effect_classes: vec![E::Read, E::Build, E::Test, E::Publish, E::Notify, E::Custom],
        adapter_kinds: labels(&ADAPTER_KINDS, "adapter_kind")?,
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
            .map(|c| (*c).to_owned())
            .collect(),
    };
    validate_profile(&profile).map_err(|e| CompilerError::ContractValidation {
        code: e.code,
        path: e.path,
    })?;
    Ok(profile)
}

type Ns = (&'static str, &'static str, E, &'static str, &'static str);

const C_VAL: Ns = (
    "01-cairn-validate",
    "verify",
    E::Read,
    "cairn",
    "cairn-validate",
);
const C_TEST: Ns = (
    "02-cargo-test",
    "test",
    E::Test,
    "mantle",
    "cairn-cargo-test",
);
const C_OCT: Ns = (
    "03-octet-seams",
    "verify",
    E::Test,
    "octet",
    "cairn-octet-seams",
);
const C_LEAN: Ns = (
    "04-lean-proof-audit",
    "verify",
    E::Test,
    "kamacite",
    "cairn-lean-audit",
);
const C_VER: Ns = (
    "99-emit-verdict",
    "report",
    E::Notify,
    "aspen",
    "cairn-verdict",
);
const M_SPEC: Ns = (
    "01-speculative-merge",
    "build",
    E::Build,
    "pijul",
    "speculative-merge",
);
const M_SUITE: Ns = (
    "03-batch-test-suite",
    "test",
    E::Test,
    "mantle",
    "test-suite",
);
const M_GATE: Ns = (
    "04-rising-tide-gate",
    "gate",
    E::Read,
    "lattice",
    "rising-tide-gate",
);
const M_PUB: Ns = (
    "05-fast-forward-publish",
    "publish",
    E::Publish,
    "pijul",
    "publish",
);

/// Compile a Cairn change verification specification into a validated Lattice workflow request.
pub fn compile_cairn_verification_workflow(
    spec: &CairnVerificationSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let cid = require_non_empty(&spec.change_id, "change_id")?;
    let repo = require_non_empty(&spec.repo, "repo")?;
    let rev = require_non_empty(&spec.revision, "revision")?;
    let att = require_attempt(spec.attempt)?;
    let src = build_source_context(&spec.source_provider, repo, rev, "revision")?;
    let g = build_cairn_verification_graph(spec, repo, cid, rev)?;
    let m = (
        spec.platform.as_str(),
        &spec.pipeline_revision_digest,
        &spec.policy_digest,
        att,
    );
    let idem = [repo.as_bytes(), cid.as_bytes(), rev.as_bytes()];
    compile_request(
        WorkflowKind::CairnVerification,
        m,
        (repo, cid, rev),
        idem,
        &format!("cairn:{cid}"),
        Some(src),
        g,
    )
}

fn build_cairn_verification_graph(
    spec: &CairnVerificationSpec,
    repo: &str,
    cid: &str,
    rev: &str,
) -> Result<WorkflowGraph, CompilerError> {
    let base = [
        repo.as_bytes(),
        cid.as_bytes(),
        rev.as_bytes(),
        spec.policy_digest.as_bytes(),
    ];
    let mut nodes = Vec::new();
    let val_id = add_op(&mut nodes, "", C_VAL, &base)?;
    let mut fan = vec![add_op(&mut nodes, "", C_TEST, &base)?];
    if spec.run_octet_seams {
        fan.push(add_op(&mut nodes, "", C_OCT, &base)?);
    }
    if spec.run_lean_proof_check {
        fan.push(add_op(&mut nodes, "", C_LEAN, &base)?);
    }
    let mut seen = BTreeSet::new();
    for raw in &spec.extra_checks {
        let chk = require_non_empty(raw, "extra_checks")?;
        if !seen.insert(chk) {
            return Err(CompilerError::DuplicateItem {
                field: "extra_checks",
                value: chk.to_owned(),
            });
        }
        let id = make_label(&format!("05-check-{chk}"), "extra_checks")?;
        let pts = [base[0], base[1], base[2], chk.as_bytes(), base[3]];
        let d = hash_fields(b"kiln2.op.cairn-extra-check.v1", &pts);
        nodes.push(build_node(id.clone(), "verify", E::Test, "lattice", d)?);
        fan.push(id);
    }
    let ver_id = add_op(&mut nodes, "", C_VER, &base)?;
    finalize_graph(nodes, fan_out_edges(&val_id, &fan, &ver_id))
}

/// Compile a merge-train batch specification into a validated Lattice workflow request.
pub fn compile_merge_train_workflow(
    spec: &MergeTrainBatchSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let bid = require_non_empty(&spec.batch_id, "batch_id")?;
    let repo = require_non_empty(&spec.repo, "repo")?;
    let rev = require_non_empty(&spec.base_revision, "base_revision")?;
    let att = require_attempt(spec.attempt)?;
    let ord = canonicalize_merge_entries(spec, repo)?;
    let bd = compute_merge_batch_digest(repo, bid, rev, &ord);
    let src = build_source_context(&spec.source_provider, repo, rev, "base_revision")?;
    let g = build_merge_train_graph(spec, repo, bid, rev, &bd, &ord)?;
    let bhex = bd.to_hex();
    let m = (
        spec.platform.as_str(),
        &spec.pipeline_revision_digest,
        &spec.policy_digest,
        att,
    );
    let idem = [repo.as_bytes(), bid.as_bytes(), bd.as_bytes()];
    compile_request(
        WorkflowKind::MergeTrain,
        m,
        (repo, bid, &bhex),
        idem,
        &format!("merge-train:{bid}"),
        Some(src),
        g,
    )
}

fn canonicalize_merge_entries<'a>(
    spec: &'a MergeTrainBatchSpec,
    repo: &str,
) -> Result<Vec<&'a MergeTrainEntry>, CompilerError> {
    if spec.entries.is_empty() {
        return Err(CompilerError::EmptyField("entries"));
    }
    let mut uniq: BTreeMap<String, &MergeTrainEntry> = BTreeMap::new();
    for e in &spec.entries {
        let cid = require_non_empty(&e.change_id, "entries.change_id")?;
        if e.repo.trim() != repo {
            return Err(CompilerError::MergeTrainRepoMismatch {
                change_id: cid.to_owned(),
                entry_repo: e.repo.clone(),
                batch_repo: repo.to_owned(),
            });
        }
        if uniq.insert(cid.to_owned(), e).is_some() {
            return Err(CompilerError::DuplicateItem {
                field: "entries",
                value: cid.to_owned(),
            });
        }
    }
    validate_merge_verdicts(&uniq, &spec.verdicts)?;
    let mut ord: Vec<&MergeTrainEntry> = uniq.into_values().collect();
    ord.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.change_id.cmp(&b.change_id))
    });
    Ok(ord)
}

fn compute_merge_batch_digest(
    repo: &str,
    bid: &str,
    rev: &str,
    entries: &[&MergeTrainEntry],
) -> Blake3Hex64 {
    let hdr = [repo.as_bytes(), bid.as_bytes(), rev.as_bytes()];
    let mut h = crate::b3_init(b"kiln2.merge-train.batch-digest.v1\0", &hdr);
    for e in entries {
        h.update(b"\0");
        h.update(e.change_id.as_bytes());
        h.update(e.head_digest.as_bytes());
        h.update(&[e.priority]);
    }
    crate::b3_done(&h)
}

fn build_merge_train_graph(
    spec: &MergeTrainBatchSpec,
    repo: &str,
    bid: &str,
    rev: &str,
    bd: &Blake3Hex64,
    ord: &[&MergeTrainEntry],
) -> Result<WorkflowGraph, CompilerError> {
    let mut nodes = Vec::with_capacity(ord.len().saturating_add(4));
    let mp = [
        repo.as_bytes(),
        bid.as_bytes(),
        rev.as_bytes(),
        bd.as_bytes(),
    ];
    let merge_id = add_op(&mut nodes, "merge-train.", M_SPEC, &mp)?;
    let ver_ids = ord
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let p = [
                repo.as_bytes(),
                bid.as_bytes(),
                e.change_id.as_bytes(),
                e.head_digest.as_bytes(),
                spec.policy_digest.as_bytes(),
            ];
            let id = make_label(&format!("02-verify-{i:03}"), "node_id")?;
            let d = hash_fields(b"kiln2.op.merge-train.verify-entry.v1", &p);
            nodes.push(build_node(id.clone(), "verify", E::Test, "octet", d)?);
            Ok(id)
        })
        .collect::<Result<Vec<_>, CompilerError>>()?;
    let bp = [
        repo.as_bytes(),
        bid.as_bytes(),
        bd.as_bytes(),
        spec.policy_digest.as_bytes(),
    ];
    let suite_id = add_op(&mut nodes, "merge-train.", M_SUITE, &bp)?;
    let gate_id = add_op(&mut nodes, "merge-train.", M_GATE, &bp)?;
    let pub_id = add_op(&mut nodes, "merge-train.", M_PUB, &bp)?;
    let mut edges = fan_out_edges(&merge_id, &ver_ids, &suite_id);
    edges.push(WorkflowEdge {
        source: suite_id,
        target: gate_id.clone(),
    });
    edges.push(WorkflowEdge {
        source: gate_id,
        target: pub_id,
    });
    finalize_graph(nodes, edges)
}

fn add_op(
    nodes: &mut Vec<WorkflowNode>,
    pfx: &str,
    (id, k, eff, adp, op): Ns,
    pts: &[&[u8]],
) -> Result<Label, CompilerError> {
    let label = make_label(id, "node_id")?;
    let dom = format!("kiln2.op.{pfx}{op}.v1");
    nodes.push(build_node(
        label.clone(),
        k,
        eff,
        adp,
        hash_fields(dom.as_bytes(), pts),
    )?);
    Ok(label)
}

fn fan_out_edges(src: &Label, mid: &[Label], sink: &Label) -> Vec<WorkflowEdge> {
    let edge = |s: &Label, t: &Label| WorkflowEdge {
        source: s.clone(),
        target: t.clone(),
    };
    mid.iter()
        .flat_map(|m| [edge(src, m), edge(m, sink)])
        .collect()
}

/// Compile a `kiln_domain::HostDrainPlan` into a validated, sequential Lattice workflow request.
pub fn compile_host_drain_workflow(
    plan: &HostDrainPlan,
    opt: &HostDrainCompileOptions,
) -> Result<CompiledWorkflow, CompilerError> {
    let host = require_non_empty(&plan.host, "plan.host")?;
    let dest = require_non_empty(&plan.destination_host, "plan.destination_host")?;
    let att = require_attempt(opt.attempt)?;
    let g = build_host_drain_graph(plan, &opt.policy_digest)?;
    let phex = plan.plan_id.to_hex();
    let m = (
        opt.platform.as_str(),
        &opt.pipeline_revision_digest,
        &opt.policy_digest,
        att,
    );
    let idem = [plan.plan_id.as_bytes(), host.as_bytes(), dest.as_bytes()];
    compile_request(
        WorkflowKind::HostDrain,
        m,
        (host, &phex, dest),
        idem,
        &format!("host-drain:{host}:{phex}"),
        None,
        g,
    )
}

fn build_host_drain_graph(
    plan: &HostDrainPlan,
    policy_digest: &Blake3Hex64,
) -> Result<WorkflowGraph, CompilerError> {
    if plan.stages.is_empty() {
        return Err(CompilerError::EmptyDrainStages);
    }
    let mut seen = BTreeSet::new();
    let mut ids = Vec::with_capacity(plan.stages.len());
    let mut nodes = Vec::with_capacity(plan.stages.len());
    for &stage in &plan.stages {
        if !seen.insert(stage) {
            return Err(CompilerError::DuplicateDrainStage(stage));
        }
        let (label_str, kind, effect, adapter) = drain_stage_descriptor(stage);
        let node_id = make_label(label_str, "drain_stage")?;
        nodes.push(build_node(
            node_id.clone(),
            kind,
            effect,
            adapter,
            hash_drain_stage_operation(plan, stage, policy_digest),
        )?);
        ids.push(node_id);
    }
    let edges = ids
        .iter()
        .zip(ids.iter().skip(1))
        .map(|(s, t)| WorkflowEdge {
            source: s.clone(),
            target: t.clone(),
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
    let mut by_change = BTreeSet::new();
    for v in verdicts {
        if !v.admitted {
            return Err(CompilerError::MergeTrainRejected {
                change_id: v.change_id.clone(),
                reasons: v.reasons.clone(),
            });
        }
        by_change.insert(v.change_id.as_str());
    }
    for change_id in entries.keys() {
        if !by_change.contains(change_id.as_str()) {
            return Err(CompilerError::MissingMergeGateVerdict {
                change_id: change_id.clone(),
            });
        }
    }
    Ok(())
}

const fn drain_stage_descriptor(
    stage: DrainStage,
) -> (&'static str, &'static str, E, &'static str) {
    use DrainStage as D;
    match stage {
        D::CordonHost => ("01-cordon-host", "drain", E::Custom, "aspen"),
        D::TransferRaftLeaders => ("02-transfer-raft-leaders", "drain", E::Custom, "aspen"),
        D::EvacuateGuests => ("03-evacuate-guests", "drain", E::Custom, "cloud-hypervisor"),
        D::TransferAgentClaims => ("04-transfer-agent-claims", "drain", E::Custom, "aspen"),
        D::StopPinnedWorkloads => ("05-stop-pinned-workloads", "drain", E::Custom, "aspen"),
        D::VerifyEvacuation => ("06-verify-evacuation", "verify", E::Read, "aspen"),
    }
}

fn hash_drain_stage_operation(
    plan: &HostDrainPlan,
    stage: DrainStage,
    policy_digest: &Blake3Hex64,
) -> Blake3Hex64 {
    let (label, _, _, _) = drain_stage_descriptor(stage);
    let hdr = [
        plan.plan_id.as_bytes(),
        plan.host.as_bytes(),
        plan.destination_host.as_bytes(),
        label.as_bytes(),
        policy_digest.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.op.host-drain-stage.v1\0", &hdr);
    let items: &[String] = match stage {
        DrainStage::EvacuateGuests => &plan.movable_guest_ids,
        DrainStage::StopPinnedWorkloads => &plan.pinned_workload_ids,
        _ => &[],
    };
    for item in items {
        h.update(b"\x1f");
        h.update(item.as_bytes());
    }
    crate::b3_done(&h)
}

fn build_source_context(
    provider: &str,
    repo: &str,
    revision: &str,
    rev_field: &'static str,
) -> Result<SourceContext, CompilerError> {
    Ok(SourceContext {
        provider: make_label(provider, "source_provider")?,
        repository: make_source_value(repo, "repo")?,
        revision: make_source_value(revision, rev_field)?,
    })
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
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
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

fn build_kiln_linkage(
    kind: WorkflowKind,
    (scope, sub, rev): (&str, &str, &str),
    (pipe, pol, att): (&Blake3Hex64, &Blake3Hex64, u32),
) -> Result<KilnLinkage, CompilerError> {
    let (k, sc, sb) = (kind.as_str().as_bytes(), scope.as_bytes(), sub.as_bytes());
    Ok(KilnLinkage {
        effect_identity: hash_identity(b"kiln2.linkage.effect.v1", &[k, sc, sb])?,
        attempt_identity: hash_identity(
            b"kiln2.linkage.attempt.v1",
            &[k, sc, sb, &att.to_le_bytes()],
        )?,
        candidate_identity: hash_identity(
            b"kiln2.linkage.candidate.v1",
            &[k, sc, sb, rev.as_bytes()],
        )?,
        pipeline_revision_identity: identity_from_blake3(pipe, "pipeline_revision_identity")?,
        workflow_policy_identity: identity_from_blake3(pol, "workflow_policy_identity")?,
    })
}

fn compile_request(
    kind: WorkflowKind,
    (plat, pipe, pol, att): (&str, &Blake3Hex64, &Blake3Hex64, u32),
    linkage: (&str, &str, &str),
    idem_prefix: [&[u8]; 3],
    consumer_ref: &str,
    source: Option<SourceContext>,
    graph: WorkflowGraph,
) -> Result<CompiledWorkflow, CompilerError> {
    let capability_profile = sdlc_capability_profile(plat)?;
    let kiln = build_kiln_linkage(kind, linkage, (pipe, pol, att))?;
    let idem_domain: &[u8] = match kind {
        WorkflowKind::CairnVerification => b"kiln2.idempotency.cairn-verification.v1",
        WorkflowKind::MergeTrain => b"kiln2.idempotency.merge-train.v1",
        WorkflowKind::HostDrain => b"kiln2.idempotency.host-drain.v1",
    };
    let att_le = att.to_le_bytes();
    let idempotency_key = hash_identity(
        idem_domain,
        &[
            idem_prefix[0],
            idem_prefix[1],
            idem_prefix[2],
            &att_le,
            pol.as_bytes(),
        ],
    )?;
    let lim = &capability_profile.limits;
    let placeholder = identity_from_blake3(
        &Blake3Hex64::hash_bytes(b"kiln2.request.placeholder"),
        "request.identity",
    )?;
    let mut request = WorkflowRequest {
        schema: REQUEST_SCHEMA.to_owned(),
        identity: placeholder,
        idempotency_key,
        profile_identity: profile_identity(&capability_profile),
        platform: make_label(plat, "platform")?,
        kiln: Some(kiln),
        consumer_ref: Some(make_source_value(consumer_ref, "consumer_ref")?),
        source,
        graph,
        controls: RequestedControls {
            cancel: true,
            pause: true,
            resume: true,
        },
        observation: ObservationPolicy {
            maximum_log_references: lim.maximum_log_references,
            maximum_log_read_bytes: lim.maximum_log_read_bytes,
            maximum_total_log_bytes: lim.maximum_total_log_bytes,
        },
    };
    let request_identity = request_identity(&request);
    request.identity = request_identity.clone();
    validate_request(&capability_profile, &request).map_err(|err| {
        CompilerError::ContractValidation {
            code: err.code,
            path: err.path,
        }
    })?;
    Ok(CompiledWorkflow {
        kind,
        request,
        request_identity,
        capability_profile,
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
