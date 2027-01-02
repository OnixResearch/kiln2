//! Deterministic SDLC execution DAG admission, scheduling, and resumable lifecycle planning.
use std::collections::BTreeMap;

use crate::compiler::{
    CairnVerificationSpec, CompiledWorkflow, CompilerError, HostDrainCompileOptions,
    MergeTrainBatchSpec, WorkflowKind, compile_cairn_verification_workflow,
    compile_host_drain_workflow, compile_merge_train_workflow,
};
use crate::promotion::is_forbidden_shell_glue_executable;
use crate::{bail_if, def_fns, dto, err_enum, h_put, mk};
pub use execution_graph_core::{
    admission::{
        Diagnostic as GraphDiagnostic, DiagnosticCode as GraphDiagnosticCode, admit_graph,
        validate as validate_graph_topology,
    },
    aggregate::{Plan as ExecutionGraphPlan, ResumeDecision, ready_nodes, resume_decision},
    lifecycle::{
        StepAction, StepState, StepTransitionError, is_terminal_state, transition_step_state,
    },
    queries::{direct_dependencies, direct_dependents, would_create_cycle},
    structure::{
        Bottleneck, Edge as ExecutionGraphEdge, Group as ExecutionGroup,
        Node as ExecutionGraphNode, Topology as ExecutionGraphTopology,
    },
};
use kiln_domain::{Blake3Hex64, HostDrainPlan};
pub use molten_job_dag_core::{
    denial::JobDagError,
    fencing::{
        FencedJobClaim, FencedJobOwnershipRegistry, JOB_FENCED_CLAIM_SCHEMA, JobClaimRequest,
        JobFenceError, JobFenceToken, JobOwnershipPhase,
    },
    graph::{
        AmbientTokenOrder, DagValueInput, EdgeValueInput, JobDag, JobEdge, JobNode, LegacyOnly,
        NodeValueInput, builtin_stage_operation_value, job_dag_value, job_edge_value,
        job_node_value, parse_job_dag_value, validate_node_id, validate_stage_operation,
    },
    intake::{
        JobOutputRequest, OutputRequestValueInput, job_output_request_value,
        parse_job_output_request_value, validate_request_materialization,
    },
    limits::{MAX_JOB_EDGES, MAX_JOB_NODES, ensure_count_at_most},
    ordering::{
        DependencyOracle, ExecutionPlan as MoltenExecutionPlan, dependencies_ready, execution_plan,
    },
};

pub const SDLC_EXECUTION_DAG_SCHEMA: &str = "kiln2.sdlc-execution-dag.v1";
pub const CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA: &str = "kiln2.cairn-dag-submission-envelope.v1";
pub const CAIRN_CHANGES_PARTITION_NAME: &str = "cairn-changes";
const AMBIENT_JOB_TOKENS: &[&str] = &[
    "mobile-code",
    "raw-closure",
    "closure",
    "host-path",
    "source-path",
    "source-registry",
    "process-command",
    "command",
    "env",
    "environment",
    "source-text",
];
pub type MoltenPackedValue = <JobNode as JobNodeValue>::Value;
pub type AdmittedSdlcDag = SdlcExecutionDag;
err_enum! {
    pub enum DagError {
        #[error("DAG subject_id must not be empty")] EmptySubjectId,
        #[error("execution DAG must contain at least one node")] EmptyGraph,
        #[error("SDLC workflow compilation failed: {0}")] Compiler(#[from] CompilerError),
        #[error("execution graph admission failed with {} diagnostic(s)", diagnostics.len())] AdmissionFailed { diagnostics: Vec<GraphDiagnostic> },
        #[error("molten job DAG kernel rejected workflow: {0}")] JobDag(#[from] JobDagError),
        #[error("unknown execution DAG node `{node_id}`")] UnknownNode { node_id: String },
        #[error("invalid step lifecycle transition on node `{node_id}`: {error:?}")] StepTransition { node_id: String, error: StepTransitionError },
        #[error("submission envelope requires workflow kind `{expected}`, got `{actual}`")] InvalidWorkflowKind { expected: WorkflowKind, actual: WorkflowKind },
        #[error("aspen.ncl group_binding_ref must not be empty")] EmptyGroupBindingRef,
        #[error("invalid aspen.ncl group_binding_ref `{value}`")] InvalidGroupBindingRef { value: String },
        #[error("aspen.ncl partition generation must be >= 1, got {0}")] InvalidPartitionGeneration(u64),
        #[error("submission envelope `{field}` mismatch: expected `{expected}`, got `{actual}`")] InvalidEnvelopeBinding { field: &'static str, expected: String, actual: String },
        #[error("submission envelope digest mismatch: expected `{expected}`, got `{actual}`")] EnvelopeDigestMismatch { expected: Blake3Hex64, actual: Blake3Hex64 },
    }
}
dto! {
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    pub struct CairnDagSubmissionEnvelope { pub schema: String, pub partition: String, pub group_binding_ref: String, pub generation: u64, pub change_id: String, pub dag_summary: SdlcExecutionDagSummary, pub non_claims: Vec<String>, pub envelope_digest: Blake3Hex64 }
    pub struct SdlcExecutionDagSummary { pub schema: String, pub workflow_kind: WorkflowKind, pub subject_id: String, pub node_count: usize, pub edge_count: usize, pub topological_order: Vec<String>, pub parallel_groups: Vec<ExecutionGroup>, pub critical_path: Vec<String>, pub bottlenecks: Vec<Bottleneck>, pub dag_digest: Blake3Hex64 }
}
def_fns! {
    pub trait JobNodeValue { type Value; }
    impl<V> JobNodeValue for JobNode<V> { type Value = V; }
    impl DagError { pub fn has_diagnostic_code(&self, code: GraphDiagnosticCode) -> bool { matches!(self, Self::AdmissionFailed { diagnostics } if diagnostics.iter().any(|d| d.code == code)) } }
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    #[derive(Clone, Copy, Debug, Default)] pub struct SdlcDependencyOracle;
    impl DependencyOracle for SdlcDependencyOracle {
        fn topological_order(&self, edges: &[(u64, u64)], node_count: u64) -> Option<Vec<u64>> {
            let nodes = (0..node_count).map(|i| ExecutionGraphNode::new(format!("{i:08}"))).collect();
            let es = edges.iter().map(|&(u, v)| ExecutionGraphEdge::new(format!("{u:08}"), format!("{v:08}"))).collect();
            admit_graph(&ExecutionGraphTopology::new(nodes, es)).ok()?.topological_order.iter().map(|s| s.parse::<u64>().ok()).collect()
        }
        fn is_topological_order(&self, edges: &[(u64, u64)], node_count: u64, order: &[u64]) -> bool {
            let pos: BTreeMap<u64, usize> = order.iter().enumerate().map(|(i, &id)| (id, i)).collect();
            usize::try_from(node_count) == Ok(order.len()) && pos.len() == order.len() && order.iter().all(|&id| id < node_count) && edges.iter().all(|(u, v)| matches!((pos.get(u), pos.get(v)), (Some(a), Some(b)) if a < b))
        }
        fn deps_satisfied(&self, deps: &[u64], completed: &[u64]) -> bool { deps.iter().all(|d| completed.contains(d)) }
        fn unsatisfied_count(&self, deps: &[u64], completed: &[u64]) -> u64 { u64::try_from(deps.iter().filter(|d| !completed.contains(d)).count()).unwrap_or(u64::MAX) }
    }
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    #[derive(Clone, Copy, Debug, Default)] pub struct SdlcAmbientTokenOrder;
    impl AmbientTokenOrder for SdlcAmbientTokenOrder {
        fn first_ambient_token(&self, value: &MoltenPackedValue) -> molten_job_dag_core::denial::Result<Option<String>> {
            let rendered = format!("{value:?}");
            Ok(AMBIENT_JOB_TOKENS.iter().find(|tok| rendered.contains(**tok)).map(|tok| (*tok).to_owned()).or_else(|| Some("ambient-token".to_owned())))
        }
    }
    #[derive(Clone, Debug, Eq, PartialEq)] pub struct SdlcExecutionDag { pub plan: ExecutionGraphPlan, pub summary: SdlcExecutionDagSummary }
    impl SdlcExecutionDag {
        pub fn ready_nodes(&self, states: &BTreeMap<String, StepState>) -> Vec<String> { ready_nodes(&self.plan, states) }
        pub fn resume_decision(&self, states: &BTreeMap<String, StepState>, node_id: &str) -> ResumeDecision { resume_decision(&self.plan, states, node_id) }
        pub fn would_create_cycle(&self, source: &str, target: &str) -> bool { would_create_cycle(self.plan.graph(), source, target) }
        pub fn dependencies(&self, node_id: &str) -> Vec<String> { self.plan.dependencies(node_id) }
        pub fn dependents(&self, node_id: &str) -> Vec<String> { self.plan.dependents(node_id) }
        pub fn advance_step(&self, states: &mut BTreeMap<String, StepState>, node_id: &str, action: StepAction) -> Result<StepState, DagError> {
            bail_if! { !self.summary.topological_order.iter().any(|c| c == node_id), mk! { DagError::UnknownNode { node_id: node_id.to_owned() } } };
            let next = transition_step_state(states.get(node_id).copied().unwrap_or(StepState::Pending), action).map_err(|error| mk! { DagError::StepTransition { node_id: node_id.to_owned(), error } })?;
            states.insert(node_id.to_owned(), next); Ok(next)
        }
    }
    pub fn admit_molten_node(id: &str, kind: &str, config: MoltenPackedValue, order: &impl AmbientTokenOrder) -> Result<MoltenPackedValue, DagError> {
        scan_stage_tokens(id, &[id, kind])?;
        Ok(job_node_value(mk! { NodeValueInput { id, kind, stage_artifact_ref: None, input_ports: &[], output_ports: &[], config, effect_manifest_refs: &[], policy_refs: &[], evidence_refs: &[] } }, order)?)
    }
    pub fn schedule_molten_topology<V>(nodes: &[JobNode<V>], edges: &[JobEdge]) -> Result<MoltenExecutionPlan, DagError> { Ok(execution_plan(nodes, edges, &SdlcDependencyOracle)?) }
    fn scan_stage_tokens(stage_id: &str, tokens: &[&str]) -> Result<(), DagError> {
        validate_node_id(stage_id)?;
        for &raw in tokens {
            bail_if! { is_forbidden_shell_glue_executable(raw), JobDagError::rejected(format!("shell-glue `{raw}` on `{stage_id}`")).into() };
            let lower = raw.trim().to_ascii_lowercase();
            bail_if! { AMBIENT_JOB_TOKENS.contains(&lower.as_str()), JobDagError::rejected(format!("ambient token `{lower}` on `{stage_id}`")).into() };
        }
        Ok(())
    }
    fn require_non_empty_non_claims(non_claims: &[String], subject: &str) -> Result<(), DagError> { bail_if! { non_claims.is_empty() || non_claims.iter().any(|c| c.trim().is_empty()), JobDagError::rejected(format!("{subject} requires non-empty non_claims")).into() }; Ok(()) }
    fn schedule_via_molten(topology: &ExecutionGraphTopology, order: &impl AmbientTokenOrder) -> Result<(JobDag, MoltenExecutionPlan), DagError> {
        let mut node_ids: Vec<&str> = topology.nodes.iter().map(|n| n.id.as_str()).collect();
        let mut edge_pairs: Vec<(&str, &str)> = topology.edges.iter().map(|e| (e.source.as_str(), e.target.as_str())).collect();
        node_ids.sort_unstable(); edge_pairs.sort_unstable();
        let nodes = node_ids.iter().map(|id| admit_molten_node(id, "map", builtin_stage_operation_value("identity")?, order)).collect::<Result<Vec<_>, _>>()?;
        let edges = edge_pairs.iter().map(|&(from_node, to_node)| job_edge_value(mk! { EdgeValueInput { from_node, from_port: "out", to_node, to_port: "in", schema_ref: None, partitioning: "single", materialization: "typed-ref" } })).collect::<Result<Vec<_>, _>>()?;
        let raw = job_dag_value(mk! { DagValueInput { nodes, edges, output_roots: &[], schema_refs: &[], effect_manifest_refs: &[], policy_refs: &[], evidence_refs: &[] } })?;
        let dag = parse_job_dag_value(&raw, &SdlcDependencyOracle, &LegacyOnly, order)?;
        let plan = execution_plan(&dag.nodes, &dag.edges, &SdlcDependencyOracle)?;
        let mut done = Vec::with_capacity(plan.order_ids.len());
        for id in &plan.order_ids {
            bail_if! { !dependencies_ready(&plan, id, &done, &SdlcDependencyOracle), JobDagError::rejected(format!("stage `{id}` deps not ready")).into() };
            if let Some(&idx) = plan.node_index.get(id) { done.push(idx); }
        }
        Ok((dag, plan))
    }
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    pub fn admit_sdlc_dag(workflow_kind: WorkflowKind, subject_id: &str, topology: &ExecutionGraphTopology) -> Result<SdlcExecutionDag, DagError> {
        let subj = subject_id.trim();
        bail_if! { subj.is_empty(), DagError::EmptySubjectId }; bail_if! { topology.nodes.is_empty(), DagError::EmptyGraph };
        molten_job_dag_core::limits::ensure_count_at_most(topology.nodes.len(), MAX_JOB_NODES, "sdlc-dag-nodes")?;
        molten_job_dag_core::limits::ensure_count_at_most(topology.edges.len(), MAX_JOB_EDGES, "sdlc-dag-edges")?;
        let plan = admit_graph(topology).map_err(|diagnostics| mk! { DagError::AdmissionFailed { diagnostics } })?;
        let (molten_dag, molten_plan) = schedule_via_molten(topology, &SdlcAmbientTokenOrder)?;
        let mut h = blake3::Hasher::new();
        h_put! { h, b"kiln2.sdlc-execution-dag.v1\0", SDLC_EXECUTION_DAG_SCHEMA.as_bytes(), b"\0", workflow_kind.as_str().as_bytes(), b"\0", subj.as_bytes(), b"\0", molten_dag.job_ref.as_bytes() };
        let summary = mk! { SdlcExecutionDagSummary { schema: SDLC_EXECUTION_DAG_SCHEMA.to_owned(), workflow_kind, subject_id: subj.to_owned(), node_count: molten_dag.nodes.len(), edge_count: molten_dag.edges.len(), topological_order: molten_plan.order_ids, parallel_groups: plan.parallel_groups(), critical_path: plan.critical_path(), bottlenecks: plan.bottlenecks(), dag_digest: crate::b3_done(&h) } };
        Ok(mk! { SdlcExecutionDag { plan, summary } })
    }
    pub fn compile_workflow_execution_dag(compiled: &CompiledWorkflow) -> Result<SdlcExecutionDag, DagError> { admit_compiled(compiled.kind, compiled.request_identity.as_str(), compiled) }
    pub fn compile_drain_execution_dag(plan: &HostDrainPlan, options: &HostDrainCompileOptions) -> Result<SdlcExecutionDag, DagError> { admit_compiled(WorkflowKind::HostDrain, &plan.plan_id.to_hex(), &compile_host_drain_workflow(plan, options)?) }
    pub fn compile_merge_batch_dag(spec: &MergeTrainBatchSpec) -> Result<SdlcExecutionDag, DagError> { admit_compiled(WorkflowKind::MergeTrain, spec.batch_id.trim(), &compile_merge_train_workflow(spec)?) }
    pub fn compile_cairn_execution_dag(spec: &CairnVerificationSpec) -> Result<SdlcExecutionDag, DagError> { admit_compiled(WorkflowKind::CairnVerification, spec.change_id.trim(), &compile_cairn_verification_workflow(spec)?) }
    fn validate_cairn_summary(s: &SdlcExecutionDagSummary) -> Result<&str, DagError> {
        bail_if! { s.workflow_kind != WorkflowKind::CairnVerification, mk! { DagError::InvalidWorkflowKind { expected: WorkflowKind::CairnVerification, actual: s.workflow_kind } } };
        let cid = s.subject_id.trim();
        bail_if! { cid.is_empty(), DagError::EmptySubjectId }; bail_if! { s.node_count == 0 || s.topological_order.is_empty(), DagError::EmptyGraph }; Ok(cid)
    }
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    pub fn build_cairn_submission_envelope(dag: &AdmittedSdlcDag, group_binding_ref: &str, generation: u64) -> Result<CairnDagSubmissionEnvelope, DagError> {
        let (cid, bref) = (validate_cairn_summary(&dag.summary)?, validate_aspen_group_binding_ref(group_binding_ref)?);
        bail_if! { generation == 0, DagError::InvalidPartitionGeneration(0) };
        let non_claims = crate::rising_tide_mandate::required_non_claims();
        require_non_empty_non_claims(&non_claims, "submission envelope")?;
        let mut env = mk! { CairnDagSubmissionEnvelope { schema: CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA.to_owned(), partition: CAIRN_CHANGES_PARTITION_NAME.to_owned(), group_binding_ref: bref.to_owned(), generation, change_id: cid.to_owned(), dag_summary: dag.summary.clone(), non_claims, envelope_digest: Blake3Hex64::hash_bytes(&[]) } };
        env.envelope_digest = compute_submission_envelope_digest(&env); Ok(env)
    }
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    // r[impl kiln2.triad_native.aspen_job_dag_compiler_delegation]
    pub fn validate_cairn_submission_envelope(env: &CairnDagSubmissionEnvelope, expected_group_binding_ref: &str, expected_generation: u64) -> Result<(), DagError> {
        require_eq("schema", CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA, &env.schema)?;
        require_eq("partition", CAIRN_CHANGES_PARTITION_NAME, &env.partition)?;
        let cid = validate_cairn_summary(&env.dag_summary)?;
        bail_if! { env.change_id.trim().is_empty(), DagError::EmptySubjectId };
        require_eq("change_id", cid, &env.change_id)?;
        require_non_empty_non_claims(&env.non_claims, "submission envelope")?;
        let (exp_ref, act_ref) = (validate_aspen_group_binding_ref(expected_group_binding_ref)?, validate_aspen_group_binding_ref(&env.group_binding_ref)?);
        bail_if! { expected_generation == 0 || env.generation == 0, DagError::InvalidPartitionGeneration(0) };
        require_eq("generation", &expected_generation.to_string(), &env.generation.to_string())?;
        require_eq("group_binding_ref", exp_ref, act_ref)?;
        let expected = compute_submission_envelope_digest(env);
        bail_if! { env.envelope_digest != expected, mk! { DagError::EnvelopeDigestMismatch { expected, actual: env.envelope_digest } } }; Ok(())
    }
    fn require_eq(field: &'static str, expected: &str, actual: &str) -> Result<(), DagError> { bail_if! { actual != expected, mk! { DagError::InvalidEnvelopeBinding { field, expected: expected.to_owned(), actual: actual.to_owned() } } }; Ok(()) }
    fn validate_aspen_group_binding_ref(binding_ref: &str) -> Result<&str, DagError> { let t = binding_ref.trim(); bail_if! { t.is_empty(), DagError::EmptyGroupBindingRef }; let bad = || mk! { DagError::InvalidGroupBindingRef { value: t.to_owned() } }; Blake3Hex64::parse(t.strip_prefix("blake3:").ok_or_else(bad)?).map_err(|_| bad())?; Ok(t) }
    fn compute_submission_envelope_digest(env: &CairnDagSubmissionEnvelope) -> Blake3Hex64 {
        let (s, mut h) = (&env.dag_summary, blake3::Hasher::new());
        h_put! { h, b"kiln2.cairn-dag-submission-envelope.v1\0", env.schema.as_bytes(), b"\0", env.partition.as_bytes(), b"\0", env.group_binding_ref.trim().as_bytes(), b"\0", env.change_id.as_bytes(), b"\0", s.dag_digest.as_bytes(), &env.generation.to_le_bytes(), &u64::try_from(s.node_count).unwrap_or(u64::MAX).to_le_bytes(), &u64::try_from(s.edge_count).unwrap_or(u64::MAX).to_le_bytes() };
        for nc in &env.non_claims { h_put! { h, b"\x1f", nc.as_bytes() }; }
        crate::b3_done(&h)
    }
    fn admit_compiled(kind: WorkflowKind, subject_id: &str, compiled: &CompiledWorkflow) -> Result<SdlcExecutionDag, DagError> {
        require_non_empty_non_claims(&compiled.capability_profile.non_claims, "compiled workflow")?;
        let g = &compiled.request.graph;
        for n in &g.nodes { scan_stage_tokens(n.id.as_str(), &[n.id.as_str(), n.kind.as_str(), n.adapter_kind.as_str()])?; }
        let nodes = g.nodes.iter().map(|n| ExecutionGraphNode::new(n.id.as_str())).collect();
        let edges = g.edges.iter().map(|e| ExecutionGraphEdge::new(e.source.as_str(), e.target.as_str())).collect();
        admit_sdlc_dag(kind, subject_id, &ExecutionGraphTopology::new(nodes, edges))
    }
    pub fn admit_cairn_job_output_request(dag: &AdmittedSdlcDag, materialization: &str, policy_refs: &[String]) -> Result<JobOutputRequest, DagError> {
        molten_job_dag_core::intake::validate_request_materialization(materialization)?;
        let dag_ref = format!("blake3:{}", dag.summary.dag_digest.to_hex());
        let raw = molten_job_dag_core::intake::job_output_request_value(mk! { OutputRequestValueInput { dag_ref: &dag_ref, roots: &dag.summary.topological_order, materialization, policy_refs, handler_profile_ref: None, seed_config_ref: None } })?;
        Ok(molten_job_dag_core::intake::parse_job_output_request_value(&raw, &dag_ref)?)
    }
    #[derive(Clone, Debug, Default, Eq, PartialEq)] pub struct SdlcFencedJobCoordinator { registry: molten_job_dag_core::fencing::FencedJobOwnershipRegistry }
    impl SdlcFencedJobCoordinator {
        pub fn new() -> Self { Self { registry: FencedJobOwnershipRegistry::new() } }
        pub fn register_dag(&mut self, dag: &AdmittedSdlcDag) -> Result<String, JobFenceError> { let job_ref = format!("blake3:{}", dag.summary.dag_digest.to_hex()); self.registry.register_job(&job_ref)?; Ok(job_ref) }
        pub fn claim_dag(&mut self, req: JobClaimRequest<'_>) -> Result<&FencedJobClaim, JobFenceError> { self.registry.claim_job(req) }
        pub fn start_dag(&mut self, job_ref: &str, owner: &str, fence: JobFenceToken, now_tick: u64) -> Result<&FencedJobClaim, JobFenceError> { self.registry.start_job(job_ref, owner, fence, now_tick) }
        pub fn complete_dag(&mut self, job_ref: &str, owner: &str, fence: JobFenceToken, receipt_ref: &str, now_tick: u64) -> Result<&FencedJobClaim, JobFenceError> { self.registry.complete_job(job_ref, owner, fence, receipt_ref, now_tick) }
        pub fn fail_dag(&mut self, job_ref: &str, owner: &str, fence: JobFenceToken, diag: &str, now_tick: u64) -> Result<&FencedJobClaim, JobFenceError> { self.registry.fail_job(job_ref, owner, fence, diag, now_tick) }
        pub fn reclaim_expired(&mut self, now_tick: u64) -> Result<Vec<String>, JobFenceError> { self.registry.reclaim_expired(now_tick) }
        pub fn job(&self, job_ref: &str) -> Option<&FencedJobClaim> { self.registry.job(job_ref) }
    }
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

    #[test]
    // r[verify kiln2.triad_native.aspen_job_dag_compiler_delegation.accepted]
    // r[verify kiln2.triad_native.aspen_job_dag_compiler_delegation.rejected]
    fn molten_job_dag_scheduling_and_envelope_non_claims_enforced() -> TestResult {
        let dag = sample_cairn_dag()?;
        let binding_ref = format!("blake3:{}", digest(b"cairn-changes-g4").to_hex());
        let env = build_cairn_submission_envelope(&dag, &binding_ref, 4)?;
        assert!(!env.non_claims.is_empty());
        validate_cairn_submission_envelope(&env, &binding_ref, 4)?;

        let mut empty_nc = env.clone();
        empty_nc.non_claims.clear();
        assert!(matches!(
            validate_cairn_submission_envelope(&empty_nc, &binding_ref, 4),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));
        let mut blank_nc = env;
        blank_nc.non_claims = vec!["   ".to_owned()];
        assert!(matches!(
            validate_cairn_submission_envelope(&blank_nc, &binding_ref, 4),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));

        let mk_node = |id: &str| JobNode {
            id: id.to_owned(),
            kind: "map".to_owned(),
            stage_artifact_ref: None,
            input_ports: Vec::new(),
            output_ports: Vec::new(),
            config: (),
            effect_manifest_refs: Vec::new(),
            policy_refs: Vec::new(),
            evidence_refs: Vec::new(),
            checks: Vec::new(),
        };
        let mk_edge = |from: &str, to: &str| JobEdge {
            from_node: from.to_owned(),
            from_port: "out".to_owned(),
            to_node: to.to_owned(),
            to_port: "in".to_owned(),
            schema_ref: None,
            partitioning: "single".to_owned(),
            materialization: "typed-ref".to_owned(),
        };
        let acyclic =
            schedule_molten_topology(&[mk_node("a"), mk_node("b")], &[mk_edge("a", "b")])?;
        assert_eq!(acyclic.order_ids, vec!["a", "b"]);
        assert!(dependencies_ready(
            &acyclic,
            "a",
            &[],
            &SdlcDependencyOracle
        ));
        assert!(!dependencies_ready(
            &acyclic,
            "b",
            &[],
            &SdlcDependencyOracle
        ));
        assert!(dependencies_ready(
            &acyclic,
            "b",
            &[0],
            &SdlcDependencyOracle
        ));
        assert!(matches!(
            schedule_molten_topology(
                &[mk_node("a"), mk_node("b")],
                &[mk_edge("a", "b"), mk_edge("b", "a")]
            ),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));
        assert!(matches!(
            schedule_molten_topology(&[mk_node("a")], &[mk_edge("a", "missing")]),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));
        Ok(())
    }

    #[test]
    // r[verify kiln2.triad_native.aspen_job_dag_compiler_delegation.rejected]
    fn molten_job_dag_refuses_ambient_tokens_shell_glue_and_invalid_node_ids() -> TestResult {
        for bad_stage in [
            "host-path",
            "closure",
            "env",
            "command",
            "sh",
            "bash",
            "python3",
        ] {
            let topo =
                ExecutionGraphTopology::new(vec![ExecutionGraphNode::new(bad_stage)], Vec::new());
            assert!(
                matches!(
                    admit_sdlc_dag(WorkflowKind::CairnVerification, "chg-deny", &topo),
                    Err(DagError::JobDag(JobDagError::Rejected(_)))
                ),
                "expected refusal for stage `{bad_stage}`"
            );
        }

        let spec = CairnVerificationSpec {
            change_id: "chg-no-claims".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: "pijul:rev-nc".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: digest(b"pol-nc"),
            pipeline_revision_digest: digest(b"pipe-nc"),
            attempt: 1,
            run_octet_seams: false,
            run_lean_proof_check: false,
            extra_checks: Vec::new(),
        };
        let mut compiled = compile_cairn_verification_workflow(&spec)?;
        compiled.capability_profile.non_claims.clear();
        assert!(matches!(
            compile_workflow_execution_dag(&compiled),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));

        let clean_cfg = builtin_stage_operation_value("identity")?;
        assert!(admit_molten_node("stage-clean", "map", clean_cfg, &SdlcAmbientTokenOrder).is_ok());

        let bad_cfg = builtin_stage_operation_value("identity")?;
        assert!(matches!(
            admit_molten_node("bad/node/id", "map", bad_cfg, &SdlcAmbientTokenOrder),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));
        Ok(())
    }

    #[test]
    fn molten_job_dag_intake_fencing_and_limits_enforce_monotonic_ownership() -> TestResult {
        let topo = ExecutionGraphTopology::new(
            vec![
                ExecutionGraphNode::new("lint"),
                ExecutionGraphNode::new("test"),
            ],
            vec![ExecutionGraphEdge::new("lint", "test")],
        );
        let dag = admit_sdlc_dag(WorkflowKind::CairnVerification, "chg-w58-fence", &topo)?;
        let pol = format!("blake3:{}", digest(b"cairn-pol").to_hex());
        let out_req = admit_cairn_job_output_request(&dag, "typed-storage", &[pol])?;
        assert_eq!(out_req.roots.len(), 2);
        assert!(out_req.request_ref.starts_with("blake3:"));
        assert!(admit_cairn_job_output_request(&dag, "invalid-mode", &[]).is_err());

        let mut coord = SdlcFencedJobCoordinator::new();
        let job_ref = coord.register_dag(&dag)?;
        let f1 = JobFenceToken {
            term: 1,
            log_index: 10,
            sequence: 1,
        };
        let claimed = coord.claim_dag(JobClaimRequest {
            job_ref: &job_ref,
            owner_node: "aspen1",
            worker_session: "sess-1",
            fence: f1,
            lease_ticks: 100,
            now_tick: 10,
        })?;
        assert_eq!(claimed.phase, JobOwnershipPhase::Claimed);
        let running = coord.start_dag(&job_ref, "aspen1", f1, 15)?;
        assert_eq!(running.phase, JobOwnershipPhase::Running);

        // Stale fence completion MUST fail closed.
        let stale = JobFenceToken {
            term: 1,
            log_index: 9,
            sequence: 1,
        };
        assert!(
            coord
                .complete_dag(&job_ref, "aspen1", stale, "blake3:rcpt", 20)
                .is_err()
        );

        let rcpt_ref = format!("blake3:{}", digest(b"done-rcpt").to_hex());
        let done = coord.complete_dag(&job_ref, "aspen1", f1, &rcpt_ref, 25)?;
        assert_eq!(done.phase, JobOwnershipPhase::Completed);
        assert_eq!(done.last_receipt_ref.as_deref(), Some(rcpt_ref.as_str()));

        // Oversized node count fails closed via molten_job_dag_core::limits.
        let too_many_nodes: Vec<ExecutionGraphNode> = (0..=usize::try_from(MAX_JOB_NODES)?)
            .map(|i| ExecutionGraphNode::new(format!("n-{i}")))
            .collect();
        let huge = ExecutionGraphTopology::new(too_many_nodes, Vec::new());
        assert!(matches!(
            admit_sdlc_dag(WorkflowKind::CairnVerification, "chg-huge", &huge),
            Err(DagError::JobDag(JobDagError::Rejected(_)))
        ));
        Ok(())
    }
}
