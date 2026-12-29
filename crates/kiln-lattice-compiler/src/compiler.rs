//! Pure SDLC workflow compilers producing validated `lattice_workflow_contract::WorkflowRequest` bundles.

use std::collections::{BTreeMap, BTreeSet};

use kiln_domain::{Blake3Hex64, DrainStage, HostDrainPlan, MergeGateVerdict, MergeTrainEntry};
use lattice_workflow_contract::{
    CapabilityProfile, ContractLimits, ControlCapabilities, EffectClass, ErrorCode, GRAPH_SCHEMA,
    Identity, KilnLinkage, Label, ObservationPolicy, PROFILE_SCHEMA, REQUEST_SCHEMA,
    REQUIRED_NON_CLAIMS, RequestedControls, SourceContext, SourceValue, WorkflowEdge,
    WorkflowGraph, WorkflowNode, WorkflowRequest, graph_identity, profile_identity,
    request_identity, validate_profile, validate_request,
};

use crate::{bail_if, dto, err_enum, h_put, mk, wire_enum};

pub const DEFAULT_WORKFLOW_PLATFORM: &str = "linux-x86_64";
pub const SDLC_MAX_NODES: u32 = 256;
pub const SDLC_MAX_EDGES: u32 = 1_024;
pub const SDLC_MAX_LOG_REFERENCES: u32 = 256;
pub const SDLC_MAX_LOG_READ_BYTES: u64 = 1_048_576;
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

wire_enum! {
    pub enum WorkflowKind(as_str) { CairnVerification => "cairn_verification", MergeTrain => "merge_train", HostDrain => "host_drain" }
}
dto! {
    pub struct CompiledWorkflow { pub kind: WorkflowKind, pub request: WorkflowRequest, pub request_identity: Identity, pub capability_profile: CapabilityProfile }
    pub struct CairnVerificationSpec {
        pub change_id: String, pub repo: String, pub revision: String, pub source_provider: String,
        pub platform: String, pub policy_digest: Blake3Hex64, pub pipeline_revision_digest: Blake3Hex64,
        pub attempt: u32, pub run_octet_seams: bool, pub run_lean_proof_check: bool, pub extra_checks: Vec<String>,
    }
    pub struct MergeTrainBatchSpec {
        pub batch_id: String, pub repo: String, pub base_revision: String, pub source_provider: String,
        pub platform: String, pub policy_digest: Blake3Hex64, pub pipeline_revision_digest: Blake3Hex64,
        pub attempt: u32, pub entries: Vec<MergeTrainEntry>, pub verdicts: Vec<MergeGateVerdict>,
    }
    pub struct HostDrainCompileOptions { pub platform: String, pub policy_digest: Blake3Hex64, pub pipeline_revision_digest: Blake3Hex64, pub attempt: u32 }
}
impl HostDrainCompileOptions {
    pub fn new(
        policy_digest: Blake3Hex64,
        pipeline_revision_digest: Blake3Hex64,
        attempt: u32,
    ) -> Self {
        mk! { Self { platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(), policy_digest, pipeline_revision_digest, attempt } }
    }
}
err_enum! {
    pub enum CompilerError {
        #[error("required input field `{0}` must not be empty")] EmptyField(&'static str),
        #[error("attempt number must be >= 1, got {0}")] InvalidAttempt(u32),
        #[error("invalid Lattice label for `{field}`: `{value}`")] InvalidLabel { field: &'static str, value: String },
        #[error("invalid Lattice source value for `{field}`")] InvalidSourceValue { field: &'static str },
        #[error("invalid Lattice identity for `{field}`")] InvalidIdentity { field: &'static str },
        #[error("duplicate item `{value}` in `{field}`")] DuplicateItem { field: &'static str, value: String },
        #[error("merge-train entry `{change_id}` targets repo `{entry_repo}`, expected `{batch_repo}`")] MergeTrainRepoMismatch { change_id: String, entry_repo: String, batch_repo: String },
        #[error("merge-train candidate `{change_id}` rejected by gate: {}", reasons.join("; "))] MergeTrainRejected { change_id: String, reasons: Vec<String> },
        #[error("merge-train verdict missing for candidate `{change_id}`")] MissingMergeGateVerdict { change_id: String },
        #[error("host drain plan must declare at least one stage")] EmptyDrainStages,
        #[error("host drain plan contains duplicate stage `{0:?}`")] DuplicateDrainStage(DrainStage),
        #[error("Lattice contract validation failed with {code:?} at `{path}`")] ContractValidation { code: ErrorCode, path: &'static str },
    }
}

use EffectClass as E;

pub fn sdlc_capability_profile(platform: &str) -> Result<CapabilityProfile, CompilerError> {
    let labels = |xs: &[&str], f| {
        xs.iter()
            .map(|x| make_label(x, f))
            .collect::<Result<Vec<_>, _>>()
    };
    let profile = mk! { CapabilityProfile {
        schema: PROFILE_SCHEMA.to_owned(), graph_schema: GRAPH_SCHEMA.to_owned(),
        platforms: vec![make_label(platform, "platform")?], node_kinds: labels(&NODE_KINDS, "node_kind")?,
        effect_classes: vec![E::Read, E::Build, E::Test, E::Publish, E::Notify, E::Custom],
        adapter_kinds: labels(&ADAPTER_KINDS, "adapter_kind")?,
        controls: mk! { ControlCapabilities { cancel: true, pause: true, resume: true } },
        limits: mk! { ContractLimits { maximum_nodes: SDLC_MAX_NODES, maximum_edges: SDLC_MAX_EDGES, maximum_log_references: SDLC_MAX_LOG_REFERENCES, maximum_log_read_bytes: SDLC_MAX_LOG_READ_BYTES, maximum_total_log_bytes: SDLC_MAX_TOTAL_LOG_BYTES } },
        non_claims: REQUIRED_NON_CLAIMS.iter().map(|c| (*c).to_owned()).collect(),
    } };
    validate_profile(&profile)
        .map_err(|e| mk! { CompilerError::ContractValidation { code: e.code, path: e.path } })?;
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

pub fn compile_cairn_verification_workflow(
    s: &CairnVerificationSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let cid = req_ne(&s.change_id, "change_id")?;
    let repo = req_ne(&s.repo, "repo")?;
    let rev = req_ne(&s.revision, "revision")?;
    let att = req_att(s.attempt)?;
    let src = build_source_context(&s.source_provider, repo, rev, "revision")?;
    let g = build_cairn_verification_graph(s, repo, cid, rev)?;
    let m = (
        s.platform.as_str(),
        &s.pipeline_revision_digest,
        &s.policy_digest,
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
    s: &CairnVerificationSpec,
    repo: &str,
    cid: &str,
    rev: &str,
) -> Result<WorkflowGraph, CompilerError> {
    let base = [
        repo.as_bytes(),
        cid.as_bytes(),
        rev.as_bytes(),
        s.policy_digest.as_bytes(),
    ];
    let mut nodes = Vec::new();
    let val_id = add_op(&mut nodes, "", C_VAL, &base)?;
    let mut fan = vec![add_op(&mut nodes, "", C_TEST, &base)?];
    if s.run_octet_seams {
        fan.push(add_op(&mut nodes, "", C_OCT, &base)?);
    }
    if s.run_lean_proof_check {
        fan.push(add_op(&mut nodes, "", C_LEAN, &base)?);
    }
    let mut seen = BTreeSet::new();
    for raw in &s.extra_checks {
        let chk = req_ne(raw, "extra_checks")?;
        bail_if! { !seen.insert(chk), mk! { CompilerError::DuplicateItem { field: "extra_checks", value: chk.to_owned() } } };
        let id = make_label(&format!("05-check-{chk}"), "extra_checks")?;
        let pts = [base[0], base[1], base[2], chk.as_bytes(), base[3]];
        let d = crate::b3_done(&crate::b3_init(b"kiln2.op.cairn-extra-check.v1", &pts));
        nodes.push(build_node(id.clone(), "verify", E::Test, "lattice", d)?);
        fan.push(id);
    }
    let ver_id = add_op(&mut nodes, "", C_VER, &base)?;
    finalize_graph(nodes, fan_out_edges(&val_id, &fan, &ver_id))
}

pub fn compile_merge_train_workflow(
    s: &MergeTrainBatchSpec,
) -> Result<CompiledWorkflow, CompilerError> {
    let bid = req_ne(&s.batch_id, "batch_id")?;
    let repo = req_ne(&s.repo, "repo")?;
    let rev = req_ne(&s.base_revision, "base_revision")?;
    let att = req_att(s.attempt)?;
    let ord = canonicalize_merge_entries(s, repo)?;
    let bd = compute_merge_batch_digest(repo, bid, rev, &ord);
    let src = build_source_context(&s.source_provider, repo, rev, "base_revision")?;
    let g = build_merge_train_graph(s, repo, bid, rev, &bd, &ord)?;
    let bhex = bd.to_hex();
    let m = (
        s.platform.as_str(),
        &s.pipeline_revision_digest,
        &s.policy_digest,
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
    bail_if! { spec.entries.is_empty(), CompilerError::EmptyField("entries") };
    let mut uniq: BTreeMap<String, &MergeTrainEntry> = BTreeMap::new();
    for e in &spec.entries {
        let cid = req_ne(&e.change_id, "entries.change_id")?;
        bail_if! { e.repo.trim() != repo, mk! { CompilerError::MergeTrainRepoMismatch { change_id: cid.to_owned(), entry_repo: e.repo.clone(), batch_repo: repo.to_owned() } } };
        bail_if! { uniq.insert(cid.to_owned(), e).is_some(), mk! { CompilerError::DuplicateItem { field: "entries", value: cid.to_owned() } } };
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
    let mut h = crate::b3_init(
        b"kiln2.merge-train.batch-digest.v1\0",
        &[repo.as_bytes(), bid.as_bytes(), rev.as_bytes()],
    );
    for e in entries {
        h_put! { h, b"\0", e.change_id.as_bytes(), e.head_digest.as_bytes(), &[e.priority] };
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
    let mut ver_ids = Vec::with_capacity(ord.len());
    for (i, e) in ord.iter().enumerate() {
        let p = [
            repo.as_bytes(),
            bid.as_bytes(),
            e.change_id.as_bytes(),
            e.head_digest.as_bytes(),
            spec.policy_digest.as_bytes(),
        ];
        let id = make_label(&format!("02-verify-{i:03}"), "node_id")?;
        let d = crate::b3_done(&crate::b3_init(b"kiln2.op.merge-train.verify-entry.v1", &p));
        nodes.push(build_node(id.clone(), "verify", E::Test, "octet", d)?);
        ver_ids.push(id);
    }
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
    edges.push(mk! { WorkflowEdge { source: suite_id, target: gate_id.clone() } });
    edges.push(mk! { WorkflowEdge { source: gate_id, target: pub_id } });
    finalize_graph(nodes, edges)
}

fn add_op(
    nodes: &mut Vec<WorkflowNode>,
    pfx: &str,
    (id, k, eff, adp, op): Ns,
    pts: &[&[u8]],
) -> Result<Label, CompilerError> {
    let label = make_label(id, "node_id")?;
    let d = crate::b3_done(&crate::b3_init(
        format!("kiln2.op.{pfx}{op}.v1").as_bytes(),
        pts,
    ));
    nodes.push(build_node(label.clone(), k, eff, adp, d)?);
    Ok(label)
}
fn fan_out_edges(src: &Label, mid: &[Label], sink: &Label) -> Vec<WorkflowEdge> {
    let edge = |s: &Label, t: &Label| mk! { WorkflowEdge { source: s.clone(), target: t.clone() } };
    mid.iter()
        .flat_map(|m| [edge(src, m), edge(m, sink)])
        .collect()
}

pub fn compile_host_drain_workflow(
    plan: &HostDrainPlan,
    opt: &HostDrainCompileOptions,
) -> Result<CompiledWorkflow, CompilerError> {
    let host = req_ne(&plan.host, "plan.host")?;
    let dest = req_ne(&plan.destination_host, "plan.destination_host")?;
    let att = req_att(opt.attempt)?;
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
    policy: &Blake3Hex64,
) -> Result<WorkflowGraph, CompilerError> {
    bail_if! { plan.stages.is_empty(), CompilerError::EmptyDrainStages };
    let (mut seen, mut ids, mut nodes) = (
        BTreeSet::new(),
        Vec::with_capacity(plan.stages.len()),
        Vec::with_capacity(plan.stages.len()),
    );
    for &stage in &plan.stages {
        bail_if! { !seen.insert(stage), CompilerError::DuplicateDrainStage(stage) };
        let (label_str, kind, effect, adapter) = drain_stage_descriptor(stage);
        let node_id = make_label(label_str, "drain_stage")?;
        nodes.push(build_node(
            node_id.clone(),
            kind,
            effect,
            adapter,
            hash_drain_stage_operation(plan, stage, policy),
        )?);
        ids.push(node_id);
    }
    let edges = ids
        .iter()
        .zip(ids.iter().skip(1))
        .map(|(s, t)| mk! { WorkflowEdge { source: s.clone(), target: t.clone() } })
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
        bail_if! { !v.admitted, mk! { CompilerError::MergeTrainRejected { change_id: v.change_id.clone(), reasons: v.reasons.clone() } } };
        by_change.insert(v.change_id.as_str());
    }
    for change_id in entries.keys() {
        bail_if! { !by_change.contains(change_id.as_str()), mk! { CompilerError::MissingMergeGateVerdict { change_id: change_id.clone() } } };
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
    policy: &Blake3Hex64,
) -> Blake3Hex64 {
    let (label, _, _, _) = drain_stage_descriptor(stage);
    let hdr = [
        plan.plan_id.as_bytes(),
        plan.host.as_bytes(),
        plan.destination_host.as_bytes(),
        label.as_bytes(),
        policy.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.op.host-drain-stage.v1\0", &hdr);
    let items: &[String] = match stage {
        DrainStage::EvacuateGuests => &plan.movable_guest_ids,
        DrainStage::StopPinnedWorkloads => &plan.pinned_workload_ids,
        _ => &[],
    };
    for item in items {
        h_put! { h, b"\x1f", item.as_bytes() };
    }
    crate::b3_done(&h)
}

fn build_source_context(
    provider: &str,
    repo: &str,
    revision: &str,
    rev_field: &'static str,
) -> Result<SourceContext, CompilerError> {
    Ok(
        mk! { SourceContext { provider: make_label(provider, "source_provider")?, repository: make_source_value(repo, "repo")?, revision: make_source_value(revision, rev_field)? } },
    )
}
fn build_node(
    id: Label,
    kind: &str,
    effect_class: EffectClass,
    adapter_kind: &str,
    op: Blake3Hex64,
) -> Result<WorkflowNode, CompilerError> {
    Ok(
        mk! { WorkflowNode { id, kind: make_label(kind, "node.kind")?, effect_class, adapter_kind: make_label(adapter_kind, "node.adapter_kind")?, operation_identity: id_b3(&op, "node.operation_identity")? } },
    )
}
fn finalize_graph(
    mut nodes: Vec<WorkflowNode>,
    mut edges: Vec<WorkflowEdge>,
) -> Result<WorkflowGraph, CompilerError> {
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort();
    let placeholder = id_b3(
        &Blake3Hex64::hash_bytes(b"kiln2.graph.placeholder"),
        "graph.identity",
    )?;
    let mut graph = mk! { WorkflowGraph { schema: GRAPH_SCHEMA.to_owned(), identity: placeholder, nodes, edges } };
    graph.identity = graph_identity(&graph);
    Ok(graph)
}
fn build_kiln_linkage(
    kind: WorkflowKind,
    (scope, sub, rev): (&str, &str, &str),
    (pipe, pol, att): (&Blake3Hex64, &Blake3Hex64, u32),
) -> Result<KilnLinkage, CompilerError> {
    let (k, sc, sb) = (kind.as_str().as_bytes(), scope.as_bytes(), sub.as_bytes());
    Ok(mk! { KilnLinkage {
        effect_identity: hash_id(b"kiln2.linkage.effect.v1", &[k, sc, sb])?,
        attempt_identity: hash_id(b"kiln2.linkage.attempt.v1", &[k, sc, sb, &att.to_le_bytes()])?,
        candidate_identity: hash_id(b"kiln2.linkage.candidate.v1", &[k, sc, sb, rev.as_bytes()])?,
        pipeline_revision_identity: id_b3(pipe, "pipeline_revision_identity")?,
        workflow_policy_identity: id_b3(pol, "workflow_policy_identity")?,
    } })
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
    let idempotency_key = hash_id(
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
    let placeholder = id_b3(
        &Blake3Hex64::hash_bytes(b"kiln2.request.placeholder"),
        "request.identity",
    )?;
    let mut request = mk! { WorkflowRequest {
        schema: REQUEST_SCHEMA.to_owned(), identity: placeholder, idempotency_key,
        profile_identity: profile_identity(&capability_profile), platform: make_label(plat, "platform")?,
        kiln: Some(kiln), consumer_ref: Some(make_source_value(consumer_ref, "consumer_ref")?), source, graph,
        controls: mk! { RequestedControls { cancel: true, pause: true, resume: true } },
        observation: mk! { ObservationPolicy { maximum_log_references: lim.maximum_log_references, maximum_log_read_bytes: lim.maximum_log_read_bytes, maximum_total_log_bytes: lim.maximum_total_log_bytes } },
    } };
    let request_identity = request_identity(&request);
    request.identity = request_identity.clone();
    validate_request(&capability_profile, &request)
        .map_err(|e| mk! { CompilerError::ContractValidation { code: e.code, path: e.path } })?;
    Ok(mk! { CompiledWorkflow { kind, request, request_identity, capability_profile } })
}

fn req_ne<'a>(raw: &'a str, field: &'static str) -> Result<&'a str, CompilerError> {
    let t = raw.trim();
    (!t.is_empty())
        .then_some(t)
        .ok_or(CompilerError::EmptyField(field))
}
const fn req_att(attempt: u32) -> Result<u32, CompilerError> {
    if attempt == 0 {
        Err(CompilerError::InvalidAttempt(0))
    } else {
        Ok(attempt)
    }
}
fn make_label(raw: &str, field: &'static str) -> Result<Label, CompilerError> {
    Label::new(raw.to_owned())
        .map_err(|_| mk! { CompilerError::InvalidLabel { field, value: raw.to_owned() } })
}
fn make_source_value(raw: &str, field: &'static str) -> Result<SourceValue, CompilerError> {
    SourceValue::new(raw.to_owned()).map_err(|_| CompilerError::InvalidSourceValue { field })
}
fn id_b3(digest: &Blake3Hex64, field: &'static str) -> Result<Identity, CompilerError> {
    Identity::new(digest.to_wire()).map_err(|_| CompilerError::InvalidIdentity { field })
}
fn hash_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, CompilerError> {
    id_b3(
        &crate::b3_done(&crate::b3_init(domain, parts)),
        "computed_identity",
    )
}
