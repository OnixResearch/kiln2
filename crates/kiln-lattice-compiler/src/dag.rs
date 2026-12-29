//! Deterministic SDLC execution DAG admission, topological ordering, readiness,
//! and resumable lifecycle planning backed directly by `execution_graph_core`.

use std::collections::BTreeMap;

pub use execution_graph_core::admission::{
    Diagnostic as GraphDiagnostic, DiagnosticCode as GraphDiagnosticCode, admit_graph,
    validate as validate_graph_topology,
};
pub use execution_graph_core::aggregate::{
    Plan as ExecutionGraphPlan, ResumeDecision, ready_nodes, resume_decision,
};
pub use execution_graph_core::lifecycle::{
    StepAction, StepState, StepTransitionError, is_terminal_state, transition_step_state,
};
pub use execution_graph_core::queries::{
    direct_dependencies, direct_dependents, would_create_cycle,
};
pub use execution_graph_core::structure::{
    Bottleneck, Edge as ExecutionGraphEdge, Group as ExecutionGroup, Node as ExecutionGraphNode,
    Topology as ExecutionGraphTopology,
};
use kiln_domain::{Blake3Hex64, HostDrainPlan};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::compiler::{
    CairnVerificationSpec, CompiledWorkflow, CompilerError, HostDrainCompileOptions,
    MergeTrainBatchSpec, WorkflowKind, compile_cairn_verification_workflow,
    compile_host_drain_workflow, compile_merge_train_workflow,
};

/// Canonical wire schema identifier for serializable SDLC execution DAG summaries.
pub const SDLC_EXECUTION_DAG_SCHEMA: &str = "kiln2.sdlc-execution-dag.v1";
/// Canonical wire schema identifier for Lattice Cairn DAG submission envelopes.
pub const CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA: &str = "kiln2.cairn-dag-submission-envelope.v1";
/// Canonical `aspen.ncl` partition name hosting Cairn change lifecycles.
pub const CAIRN_CHANGES_PARTITION_NAME: &str = "cairn-changes";

/// Alias for an admitted [`SdlcExecutionDag`] returned by `compile_cairn_execution_dag`.
pub type AdmittedSdlcDag = SdlcExecutionDag;

/// Typed fail-closed error returned by SDLC execution DAG admission and lifecycle planning.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum DagError {
    #[error("DAG subject_id must not be empty")]
    EmptySubjectId,
    #[error("execution DAG must contain at least one node")]
    EmptyGraph,
    #[error("SDLC workflow compilation failed: {0}")]
    Compiler(#[from] CompilerError),
    #[error("execution graph admission failed with {} diagnostic(s)", diagnostics.len())]
    AdmissionFailed { diagnostics: Vec<GraphDiagnostic> },
    #[error("unknown execution DAG node `{node_id}`")]
    UnknownNode { node_id: String },
    #[error("invalid step lifecycle transition on node `{node_id}`: {error:?}")]
    StepTransition {
        node_id: String,
        error: StepTransitionError,
    },
    #[error("submission envelope requires workflow kind `{expected}`, got `{actual}`")]
    InvalidWorkflowKind {
        expected: WorkflowKind,
        actual: WorkflowKind,
    },
    #[error("aspen.ncl group_binding_ref must not be empty")]
    EmptyGroupBindingRef,
    #[error("invalid aspen.ncl group_binding_ref `{value}`")]
    InvalidGroupBindingRef { value: String },
    #[error("aspen.ncl partition generation must be >= 1, got {0}")]
    InvalidPartitionGeneration(u64),
    #[error("submission envelope `{field}` mismatch: expected `{expected}`, got `{actual}`")]
    InvalidEnvelopeBinding {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("submission envelope digest mismatch: expected `{expected}`, got `{actual}`")]
    EnvelopeDigestMismatch {
        expected: Blake3Hex64,
        actual: Blake3Hex64,
    },
}

impl DagError {
    /// Returns `true` when admission failed with a diagnostic matching `code`.
    pub fn has_diagnostic_code(&self, code: GraphDiagnosticCode) -> bool {
        matches!(self, Self::AdmissionFailed { diagnostics } if diagnostics.iter().any(|d| d.code == code))
    }
}

/// Content-addressed Lattice submission envelope binding a compiled Cairn execution DAG
/// to its `aspen.ncl` `cairn-changes` Multi-Raft partition binding.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnDagSubmissionEnvelope {
    pub schema: String,
    pub partition: String,
    pub group_binding_ref: String,
    pub generation: u64,
    pub change_id: String,
    pub dag_summary: SdlcExecutionDagSummary,
    pub envelope_digest: Blake3Hex64,
}

/// Deterministic, serializable summary of an admitted SDLC execution DAG.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SdlcExecutionDagSummary {
    pub schema: String,
    pub workflow_kind: WorkflowKind,
    pub subject_id: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub topological_order: Vec<String>,
    pub parallel_groups: Vec<ExecutionGroup>,
    pub critical_path: Vec<String>,
    pub bottlenecks: Vec<Bottleneck>,
    pub dag_digest: Blake3Hex64,
}

/// Admitted SDLC execution DAG pairing an `execution_graph_core::aggregate::Plan`
/// with its content-addressed [`SdlcExecutionDagSummary`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcExecutionDag {
    pub plan: ExecutionGraphPlan,
    pub summary: SdlcExecutionDagSummary,
}

impl SdlcExecutionDag {
    /// Compute the deterministic list of ready nodes given observed per-step states.
    pub fn ready_nodes(&self, states: &BTreeMap<String, StepState>) -> Vec<String> {
        ready_nodes(&self.plan, states)
    }

    /// Evaluate the resumable execution decision for `node_id` against observed step states.
    pub fn resume_decision(
        &self,
        states: &BTreeMap<String, StepState>,
        node_id: &str,
    ) -> ResumeDecision {
        resume_decision(&self.plan, states, node_id)
    }

    /// Check whether inserting a directed edge `source -> target` would introduce a cycle.
    pub fn would_create_cycle(&self, source: &str, target: &str) -> bool {
        would_create_cycle(self.plan.graph(), source, target)
    }

    /// Return the direct upstream dependencies of `node_id`.
    pub fn dependencies(&self, node_id: &str) -> Vec<String> {
        self.plan.dependencies(node_id)
    }

    /// Return the direct downstream dependents of `node_id`.
    pub fn dependents(&self, node_id: &str) -> Vec<String> {
        self.plan.dependents(node_id)
    }

    /// Advance a node's lifecycle state via `execution_graph_core::lifecycle::transition_step_state`.
    pub fn advance_step(
        &self,
        states: &mut BTreeMap<String, StepState>,
        node_id: &str,
        action: StepAction,
    ) -> Result<StepState, DagError> {
        if !self
            .summary
            .topological_order
            .iter()
            .any(|candidate| candidate == node_id)
        {
            return Err(DagError::UnknownNode {
                node_id: node_id.to_owned(),
            });
        }
        let current = states.get(node_id).copied().unwrap_or(StepState::Pending);
        let next =
            transition_step_state(current, action).map_err(|error| DagError::StepTransition {
                node_id: node_id.to_owned(),
                error,
            })?;
        states.insert(node_id.to_owned(), next);
        Ok(next)
    }
}

/// Admit an arbitrary [`ExecutionGraphTopology`] for an SDLC workflow kind,
/// enforcing acyclicity, valid node/edge structure, deterministic topological ordering,
/// and content-addressed BLAKE3 summarization.
pub fn admit_sdlc_dag(
    workflow_kind: WorkflowKind,
    subject_id: &str,
    topology: &ExecutionGraphTopology,
) -> Result<SdlcExecutionDag, DagError> {
    let normalized_subject = subject_id.trim();
    if normalized_subject.is_empty() {
        return Err(DagError::EmptySubjectId);
    }
    if topology.nodes.is_empty() {
        return Err(DagError::EmptyGraph);
    }

    let plan =
        admit_graph(topology).map_err(|diagnostics| DagError::AdmissionFailed { diagnostics })?;

    let parallel_groups = plan.parallel_groups();
    let critical_path = plan.critical_path();
    let bottlenecks = plan.bottlenecks();
    let dag_digest = compute_dag_digest(
        workflow_kind,
        normalized_subject,
        &plan.topological_order,
        &topology.edges,
    );

    let summary = SdlcExecutionDagSummary {
        schema: SDLC_EXECUTION_DAG_SCHEMA.to_owned(),
        workflow_kind,
        subject_id: normalized_subject.to_owned(),
        node_count: plan.graph().nodes.len(),
        edge_count: plan.graph().edges.len(),
        topological_order: plan.topological_order.clone(),
        parallel_groups,
        critical_path,
        bottlenecks,
        dag_digest,
    };

    Ok(SdlcExecutionDag { plan, summary })
}

/// Admit a compiled [`CompiledWorkflow`] into a deterministic [`SdlcExecutionDag`].
pub fn compile_workflow_execution_dag(
    compiled: &CompiledWorkflow,
) -> Result<SdlcExecutionDag, DagError> {
    admit_compiled(compiled.kind, compiled.request_identity.as_str(), compiled)
}

/// Compile a [`HostDrainPlan`] into a validated, sequential [`SdlcExecutionDag`]
/// backed by `execution_graph_core`.
pub fn compile_drain_execution_dag(
    plan: &HostDrainPlan,
    options: &HostDrainCompileOptions,
) -> Result<SdlcExecutionDag, DagError> {
    let compiled = compile_host_drain_workflow(plan, options)?;
    admit_compiled(WorkflowKind::HostDrain, &plan.plan_id.to_hex(), &compiled)
}

/// Compile a [`MergeTrainBatchSpec`] into a validated, deterministic [`SdlcExecutionDag`]
/// backed by `execution_graph_core`.
pub fn compile_merge_batch_dag(spec: &MergeTrainBatchSpec) -> Result<SdlcExecutionDag, DagError> {
    let compiled = compile_merge_train_workflow(spec)?;
    admit_compiled(WorkflowKind::MergeTrain, spec.batch_id.trim(), &compiled)
}

/// Compile a [`CairnVerificationSpec`] into a validated, deterministic [`SdlcExecutionDag`]
/// backed by `execution_graph_core`.
pub fn compile_cairn_execution_dag(
    spec: &CairnVerificationSpec,
) -> Result<SdlcExecutionDag, DagError> {
    let compiled = compile_cairn_verification_workflow(spec)?;
    admit_compiled(
        WorkflowKind::CairnVerification,
        spec.change_id.trim(),
        &compiled,
    )
}

/// Bind an admitted Cairn verification DAG to an `aspen.ncl` `cairn-changes` partition
/// binding and compute its deterministic BLAKE3 submission `envelope_digest`.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn build_cairn_submission_envelope(
    dag: &AdmittedSdlcDag,
    group_binding_ref: &str,
    generation: u64,
) -> Result<CairnDagSubmissionEnvelope, DagError> {
    let s = &dag.summary;
    if s.workflow_kind != WorkflowKind::CairnVerification {
        return Err(DagError::InvalidWorkflowKind {
            expected: WorkflowKind::CairnVerification,
            actual: s.workflow_kind,
        });
    }
    let cid = s.subject_id.trim();
    if cid.is_empty() {
        return Err(DagError::EmptySubjectId);
    }
    if s.node_count == 0 || s.topological_order.is_empty() {
        return Err(DagError::EmptyGraph);
    }
    let bref = validate_aspen_group_binding_ref(group_binding_ref)?;
    if generation == 0 {
        return Err(DagError::InvalidPartitionGeneration(0));
    }
    let mut env = CairnDagSubmissionEnvelope {
        schema: CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA.to_owned(),
        partition: CAIRN_CHANGES_PARTITION_NAME.to_owned(),
        group_binding_ref: bref.to_owned(),
        generation,
        change_id: cid.to_owned(),
        dag_summary: s.clone(),
        envelope_digest: Blake3Hex64::hash_bytes(&[]),
    };
    env.envelope_digest = compute_submission_envelope_digest(&env);
    Ok(env)
}

/// Validate a [`CairnDagSubmissionEnvelope`] fail-closed against expected `aspen.ncl`
/// `cairn-changes` partition binding (`expected_group_binding_ref`, `expected_generation`)
/// and recomputed deterministic BLAKE3 `envelope_digest`.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn validate_cairn_submission_envelope(
    env: &CairnDagSubmissionEnvelope,
    expected_group_binding_ref: &str,
    expected_generation: u64,
) -> Result<(), DagError> {
    require_eq("schema", CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA, &env.schema)?;
    require_eq("partition", CAIRN_CHANGES_PARTITION_NAME, &env.partition)?;
    if env.dag_summary.workflow_kind != WorkflowKind::CairnVerification {
        return Err(DagError::InvalidWorkflowKind {
            expected: WorkflowKind::CairnVerification,
            actual: env.dag_summary.workflow_kind,
        });
    }
    if env.change_id.trim().is_empty() {
        return Err(DagError::EmptySubjectId);
    }
    require_eq("change_id", &env.dag_summary.subject_id, &env.change_id)?;
    if env.dag_summary.node_count == 0 || env.dag_summary.topological_order.is_empty() {
        return Err(DagError::EmptyGraph);
    }
    let exp_ref = validate_aspen_group_binding_ref(expected_group_binding_ref)?;
    let act_ref = validate_aspen_group_binding_ref(&env.group_binding_ref)?;
    if expected_generation == 0 || env.generation == 0 {
        return Err(DagError::InvalidPartitionGeneration(0));
    }
    require_eq(
        "generation",
        &expected_generation.to_string(),
        &env.generation.to_string(),
    )?;
    require_eq("group_binding_ref", exp_ref, act_ref)?;
    let expected = compute_submission_envelope_digest(env);
    if env.envelope_digest != expected {
        return Err(DagError::EnvelopeDigestMismatch {
            expected,
            actual: env.envelope_digest,
        });
    }
    Ok(())
}

fn require_eq(field: &'static str, expected: &str, actual: &str) -> Result<(), DagError> {
    if actual == expected {
        Ok(())
    } else {
        Err(DagError::InvalidEnvelopeBinding {
            field,
            expected: expected.to_owned(),
            actual: actual.to_owned(),
        })
    }
}

fn validate_aspen_group_binding_ref(binding_ref: &str) -> Result<&str, DagError> {
    let trimmed = binding_ref.trim();
    if trimmed.is_empty() {
        return Err(DagError::EmptyGroupBindingRef);
    }
    let invalid = || DagError::InvalidGroupBindingRef {
        value: trimmed.to_owned(),
    };
    let hex = trimmed.strip_prefix("blake3:").ok_or_else(invalid)?;
    Blake3Hex64::parse(hex).map_err(|_| invalid())?;
    Ok(trimmed)
}

fn compute_submission_envelope_digest(env: &CairnDagSubmissionEnvelope) -> Blake3Hex64 {
    let s = &env.dag_summary;
    let pts = [
        env.schema.as_bytes(),
        env.partition.as_bytes(),
        env.group_binding_ref.trim().as_bytes(),
        env.change_id.as_bytes(),
        s.dag_digest.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.cairn-dag-submission-envelope.v1\0", &pts);
    for v in [
        env.generation,
        u64::try_from(s.node_count).unwrap_or(u64::MAX),
        u64::try_from(s.edge_count).unwrap_or(u64::MAX),
    ] {
        h.update(&v.to_le_bytes());
    }
    crate::b3_done(&h)
}

fn admit_compiled(
    kind: WorkflowKind,
    subject_id: &str,
    compiled: &CompiledWorkflow,
) -> Result<SdlcExecutionDag, DagError> {
    let g = &compiled.request.graph;
    let nodes = g
        .nodes
        .iter()
        .map(|n| ExecutionGraphNode::new(n.id.as_str()))
        .collect();
    let edges = g
        .edges
        .iter()
        .map(|e| ExecutionGraphEdge::new(e.source.as_str(), e.target.as_str()))
        .collect();
    admit_sdlc_dag(kind, subject_id, &ExecutionGraphTopology::new(nodes, edges))
}

fn compute_dag_digest(
    kind: WorkflowKind,
    subject_id: &str,
    topo: &[String],
    edges: &[ExecutionGraphEdge],
) -> Blake3Hex64 {
    let mut canonical_edges = edges.to_vec();
    canonical_edges.sort();
    let hdr = [
        SDLC_EXECUTION_DAG_SCHEMA.as_bytes(),
        kind.as_str().as_bytes(),
        subject_id.as_bytes(),
    ];
    let mut h = crate::b3_init(b"kiln2.sdlc-execution-dag.v1\0", &hdr);
    h.update(b"\0nodes:");
    for id in topo {
        h.update(b"\x1f");
        h.update(id.as_bytes());
    }
    h.update(b"\0edges:");
    for e in &canonical_edges {
        h.update(b"\x1f");
        crate::b3_sep(&mut h, b"->", &[e.source.as_bytes(), e.target.as_bytes()]);
    }
    crate::b3_done(&h)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::error::Error;

    use kiln_domain::{
        Blake3Hex64, FleetDisruptionBudget, HostDrainPlan, HostDrainRequest, MergeTrainEntry,
        MergeTrainInput, evaluate_merge_gate,
    };

    use super::*;
    use crate::compiler::DEFAULT_WORKFLOW_PLATFORM;

    type TestResult = Result<(), Box<dyn Error>>;

    fn digest(seed: &[u8]) -> Blake3Hex64 {
        Blake3Hex64::hash_bytes(seed)
    }

    fn sample_drain_plan() -> Result<HostDrainPlan, Box<dyn Error>> {
        let req = HostDrainRequest {
            host: "host-alpha".to_owned(),
            destination_host: "host-beta".to_owned(),
            reason: "rolling kernel update".to_owned(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-01".to_owned()],
            pinned_workload_ids: vec!["gpu-01".to_owned()],
            allow_pinned_stop: true,
            now_ms: 1_700_000_000_000,
        };
        Ok(HostDrainPlan::plan(&req)?)
    }

    #[test]
    fn drain_execution_dag_orders_stages_and_tracks_resumable_lifecycle() -> TestResult {
        let plan = sample_drain_plan()?;
        let options = HostDrainCompileOptions::new(digest(b"p1"), digest(b"p2"), 1);
        let dag = compile_drain_execution_dag(&plan, &options)?;

        assert_eq!(dag.summary.schema, SDLC_EXECUTION_DAG_SCHEMA);
        assert_eq!(dag.summary.workflow_kind, WorkflowKind::HostDrain);
        assert_eq!(dag.summary.node_count, 6);
        assert_eq!(dag.summary.edge_count, 5);
        assert_eq!(
            dag.summary.topological_order,
            vec![
                "01-cordon-host",
                "02-transfer-raft-leaders",
                "03-evacuate-guests",
                "04-transfer-agent-claims",
                "05-stop-pinned-workloads",
                "06-verify-evacuation",
            ]
        );
        assert_eq!(dag.summary.critical_path, dag.summary.topological_order);

        let mut states = BTreeMap::new();
        assert_eq!(dag.ready_nodes(&states), vec!["01-cordon-host"]);
        assert_eq!(
            dag.resume_decision(&states, "02-transfer-raft-leaders"),
            ResumeDecision::AwaitDependencies
        );

        let ready = dag.advance_step(&mut states, "01-cordon-host", StepAction::MarkReady)?;
        assert_eq!(ready, StepState::Ready);
        let running = dag.advance_step(&mut states, "01-cordon-host", StepAction::Start)?;
        assert_eq!(running, StepState::Running);
        let done = dag.advance_step(&mut states, "01-cordon-host", StepAction::Complete)?;
        assert_eq!(done, StepState::Completed);
        assert!(is_terminal_state(done));

        assert_eq!(dag.ready_nodes(&states), vec!["02-transfer-raft-leaders"]);
        assert_eq!(
            dag.resume_decision(&states, "01-cordon-host"),
            ResumeDecision::SkipCompleted
        );
        assert_eq!(
            dag.resume_decision(&states, "02-transfer-raft-leaders"),
            ResumeDecision::Execute
        );

        // Failed upstream blocks downstream dependents.
        let _ = dag.advance_step(
            &mut states,
            "02-transfer-raft-leaders",
            StepAction::MarkReady,
        )?;
        let _ = dag.advance_step(&mut states, "02-transfer-raft-leaders", StepAction::Start)?;
        let failed = dag.advance_step(&mut states, "02-transfer-raft-leaders", StepAction::Fail)?;
        assert_eq!(failed, StepState::Failed);
        assert_eq!(
            dag.resume_decision(&states, "03-evacuate-guests"),
            ResumeDecision::BlockedByFailedDependency
        );

        // Terminal mutation fails closed.
        assert!(matches!(
            dag.advance_step(&mut states, "01-cordon-host", StepAction::Cancel),
            Err(DagError::StepTransition { .. })
        ));

        // JSON summary round-trips cleanly.
        let encoded = serde_json::to_string(&dag.summary)?;
        let decoded: SdlcExecutionDagSummary = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, dag.summary);
        Ok(())
    }

    #[test]
    fn merge_batch_dag_has_deterministic_order_and_parallel_verification_group() -> TestResult {
        let entry_a = MergeTrainEntry {
            change_id: "chg-alpha".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: digest(b"head-alpha"),
            priority: 10,
        };
        let entry_b = MergeTrainEntry {
            change_id: "chg-beta".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: digest(b"head-beta"),
            priority: 20,
        };
        let verdict_a = evaluate_merge_gate(&MergeTrainInput {
            entry: entry_a.clone(),
            changed_files: vec!["crates/kiln-lattice-compiler/src/dag.rs".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;
        let verdict_b = evaluate_merge_gate(&MergeTrainInput {
            entry: entry_b.clone(),
            changed_files: vec!["crates/kiln-lattice-compiler/src/lib.rs".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;

        let spec_ab = MergeTrainBatchSpec {
            batch_id: "batch-det-1".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            base_revision: "rev-1".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: digest(b"pol"),
            pipeline_revision_digest: digest(b"pipe"),
            attempt: 1,
            entries: vec![entry_a.clone(), entry_b.clone()],
            verdicts: vec![verdict_a.clone(), verdict_b.clone()],
        };
        let spec_ba = MergeTrainBatchSpec {
            entries: vec![entry_b, entry_a],
            verdicts: vec![verdict_b, verdict_a],
            ..spec_ab.clone()
        };

        let dag_ab = compile_merge_batch_dag(&spec_ab)?;
        let dag_ba = compile_merge_batch_dag(&spec_ba)?;

        assert_eq!(dag_ab.summary, dag_ba.summary);
        assert_eq!(
            dag_ab.summary.topological_order,
            vec![
                "01-speculative-merge",
                "02-verify-000",
                "02-verify-001",
                "03-batch-test-suite",
                "04-rising-tide-gate",
                "05-fast-forward-publish",
            ]
        );
        let parallel_verify_group = dag_ab
            .summary
            .parallel_groups
            .iter()
            .find(|group| group.can_parallelize);
        assert_eq!(
            parallel_verify_group.map(|group| group.node_ids.as_slice()),
            Some(["02-verify-000".to_owned(), "02-verify-001".to_owned()].as_slice())
        );
        assert!(dag_ab.would_create_cycle("05-fast-forward-publish", "01-speculative-merge"));
        assert!(!dag_ab.would_create_cycle("01-speculative-merge", "05-fast-forward-publish"));
        Ok(())
    }

    #[test]
    fn dag_admission_rejects_cycles_self_loops_and_preserves_order_invariance() -> TestResult {
        // 3-node cycle must fail closed with CycleDetected.
        let cyclic = ExecutionGraphTopology::new(
            vec![
                ExecutionGraphNode::new("step-a"),
                ExecutionGraphNode::new("step-b"),
                ExecutionGraphNode::new("step-c"),
            ],
            vec![
                ExecutionGraphEdge::new("step-a", "step-b"),
                ExecutionGraphEdge::new("step-b", "step-c"),
                ExecutionGraphEdge::new("step-c", "step-a"),
            ],
        );
        let err = admit_sdlc_dag(WorkflowKind::CairnVerification, "chg-cycle", &cyclic);
        assert!(
            matches!(err, Err(ref dag_err) if dag_err.has_diagnostic_code(GraphDiagnosticCode::CycleDetected))
        );

        // Self-loop must fail closed with SelfLoop.
        let self_loop = ExecutionGraphTopology::new(
            vec![ExecutionGraphNode::new("step-a")],
            vec![ExecutionGraphEdge::new("step-a", "step-a")],
        );
        let loop_err = admit_sdlc_dag(WorkflowKind::HostDrain, "plan-loop", &self_loop);
        assert!(
            matches!(loop_err, Err(ref dag_err) if dag_err.has_diagnostic_code(GraphDiagnosticCode::SelfLoop))
        );

        // Reversed input order on a diamond topology yields identical topological order and digest.
        let forward = ExecutionGraphTopology::new(
            vec![
                ExecutionGraphNode::new("n1"),
                ExecutionGraphNode::new("n2"),
                ExecutionGraphNode::new("n3"),
                ExecutionGraphNode::new("n4"),
            ],
            vec![
                ExecutionGraphEdge::new("n1", "n2"),
                ExecutionGraphEdge::new("n1", "n3"),
                ExecutionGraphEdge::new("n2", "n4"),
                ExecutionGraphEdge::new("n3", "n4"),
            ],
        );
        let reversed = ExecutionGraphTopology::new(
            vec![
                ExecutionGraphNode::new("n4"),
                ExecutionGraphNode::new("n3"),
                ExecutionGraphNode::new("n2"),
                ExecutionGraphNode::new("n1"),
            ],
            vec![
                ExecutionGraphEdge::new("n3", "n4"),
                ExecutionGraphEdge::new("n2", "n4"),
                ExecutionGraphEdge::new("n1", "n3"),
                ExecutionGraphEdge::new("n1", "n2"),
            ],
        );
        let dag_fwd = admit_sdlc_dag(WorkflowKind::CairnVerification, "diamond", &forward)?;
        let dag_rev = admit_sdlc_dag(WorkflowKind::CairnVerification, "diamond", &reversed)?;
        assert_eq!(
            dag_fwd.summary.topological_order,
            dag_rev.summary.topological_order
        );
        assert_eq!(dag_fwd.summary.dag_digest, dag_rev.summary.dag_digest);
        Ok(())
    }

    fn sample_cairn_dag() -> Result<AdmittedSdlcDag, Box<dyn Error>> {
        let spec = CairnVerificationSpec {
            change_id: "wire-live-aspen-raft-transport".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: "pijul:rev-wave2".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: digest(b"policy-wave2"),
            pipeline_revision_digest: digest(b"pipeline-wave2"),
            attempt: 1,
            run_octet_seams: true,
            run_lean_proof_check: true,
            extra_checks: vec!["no-std".to_owned()],
        };
        Ok(compile_cairn_execution_dag(&spec)?)
    }

    #[test]
    fn cairn_submission_envelope_builds_validates_and_round_trips_deterministically() -> TestResult
    {
        let dag = sample_cairn_dag()?;
        let binding_ref = format!("blake3:{}", digest(b"cairn-changes-g2").to_hex());

        let env_a = build_cairn_submission_envelope(&dag, &binding_ref, 2)?;
        let env_b = build_cairn_submission_envelope(&dag, &binding_ref, 2)?;
        assert_eq!(env_a, env_b);
        assert_eq!(env_a.schema, CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA);
        assert_eq!(env_a.partition, CAIRN_CHANGES_PARTITION_NAME);
        assert_eq!(env_a.generation, 2);
        assert_eq!(env_a.change_id, "wire-live-aspen-raft-transport");
        validate_cairn_submission_envelope(&env_a, &binding_ref, 2)?;

        let json = serde_json::to_string(&env_a)?;
        let decoded: CairnDagSubmissionEnvelope = serde_json::from_str(&json)?;
        assert_eq!(decoded, env_a);
        validate_cairn_submission_envelope(&decoded, &binding_ref, 2)?;
        Ok(())
    }

    #[test]
    fn cairn_submission_envelope_rejects_empty_mismatched_and_tampered_bindings() -> TestResult {
        let dag = sample_cairn_dag()?;
        let binding_ref = format!("blake3:{}", digest(b"cairn-changes-g3").to_hex());
        let other_ref = format!("blake3:{}", digest(b"claims-g3").to_hex());

        // Non-Cairn DAG fails closed.
        let plan = sample_drain_plan()?;
        let drain_dag = compile_drain_execution_dag(
            &plan,
            &HostDrainCompileOptions::new(digest(b"p1"), digest(b"p2"), 1),
        )?;
        assert!(matches!(
            build_cairn_submission_envelope(&drain_dag, &binding_ref, 3),
            Err(DagError::InvalidWorkflowKind { .. })
        ));

        // Empty or malformed binding ref or zero generation fails closed.
        assert_eq!(
            build_cairn_submission_envelope(&dag, "   ", 3),
            Err(DagError::EmptyGroupBindingRef)
        );
        assert!(matches!(
            build_cairn_submission_envelope(&dag, "not-a-blake3-ref", 3),
            Err(DagError::InvalidGroupBindingRef { .. })
        ));
        assert_eq!(
            build_cairn_submission_envelope(&dag, &binding_ref, 0),
            Err(DagError::InvalidPartitionGeneration(0))
        );

        let envelope = build_cairn_submission_envelope(&dag, &binding_ref, 3)?;

        // Mismatched group binding ref fails closed.
        assert!(matches!(
            validate_cairn_submission_envelope(&envelope, &other_ref, 3),
            Err(DagError::InvalidEnvelopeBinding {
                field: "group_binding_ref",
                ..
            })
        ));

        // Stale / mismatched generation fails closed.
        assert!(matches!(
            validate_cairn_submission_envelope(&envelope, &binding_ref, 4),
            Err(DagError::InvalidEnvelopeBinding {
                field: "generation",
                ..
            })
        ));

        // Wrong partition fails closed.
        let mut wrong_partition = envelope.clone();
        wrong_partition.partition = "claims".to_owned();
        assert!(matches!(
            validate_cairn_submission_envelope(&wrong_partition, &binding_ref, 3),
            Err(DagError::InvalidEnvelopeBinding {
                field: "partition",
                ..
            })
        ));

        // Wrong schema fails closed.
        let mut wrong_schema = envelope.clone();
        wrong_schema.schema = "kiln2.cairn-dag-submission-envelope.v0".to_owned();
        assert!(matches!(
            validate_cairn_submission_envelope(&wrong_schema, &binding_ref, 3),
            Err(DagError::InvalidEnvelopeBinding {
                field: "schema",
                ..
            })
        ));

        // Tampered DAG summary or digest fails closed.
        let mut tampered_summary = envelope.clone();
        tampered_summary.dag_summary.node_count = 999;
        assert!(matches!(
            validate_cairn_submission_envelope(&tampered_summary, &binding_ref, 3),
            Err(DagError::EnvelopeDigestMismatch { .. })
        ));

        let mut tampered_digest = envelope;
        tampered_digest.envelope_digest = digest(b"forged-envelope-digest");
        assert!(matches!(
            validate_cairn_submission_envelope(&tampered_digest, &binding_ref, 3),
            Err(DagError::EnvelopeDigestMismatch { .. })
        ));
        Ok(())
    }
}
