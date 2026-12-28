//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.

use kiln_aspen_actors::SdlcDataspaceActor;
use kiln_domain::{
    Blake3Hex64, FleetDisruptionBudget, HostDrainPlan, HostDrainRequest, MergeTrainEntry,
    MergeTrainInput, evaluate_merge_gate,
};
use kiln_lattice_compiler::{
    CompiledWorkflow, DEFAULT_WORKFLOW_PLATFORM, HostDrainCompileOptions, MergeTrainBatchSpec,
    compile_host_drain_workflow, compile_merge_train_workflow,
};
use kiln_projections::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    ClaimsSummaryView, CockpitSnapshotEnvelope, FleetStatusView, project_claims,
    project_cockpit_envelope, project_fleet_status,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Typed CLI execution error.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("Aspen actor error: {0}")]
    Actor(#[from] kiln_aspen_actors::ActorError),
    #[error("drain planning error: {0}")]
    Drain(#[from] kiln_domain::DrainError),
    #[error("merge-train error: {0}")]
    MergeTrain(#[from] kiln_domain::MergeTrainError),
    #[error("Lattice compiler error: {0}")]
    Compiler(#[from] kiln_lattice_compiler::CompilerError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Output payload for `kiln2 drain plan`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainPlanBundle {
    pub schema: String,
    pub plan: HostDrainPlan,
    pub lattice_workflow_identity: String,
    pub lattice_workflow: CompiledWorkflow,
}

/// Output payload for `kiln2 train compile`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainCompileBundle {
    pub schema: String,
    pub lattice_workflow_identity: String,
    pub lattice_workflow: CompiledWorkflow,
}

/// One read-only MCP tool descriptor advertised by `kiln2 mcp-describe`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolDescriptor {
    pub name: String,
    pub read_only: bool,
    pub backed_by: String,
    pub description: String,
}

/// Descriptor payload for `kiln2 mcp-describe`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSurfaceDescriptor {
    pub schema: String,
    pub tools: Vec<McpToolDescriptor>,
}

/// Build a clean baseline Aspen dataspace actor for local inspection/projection commands.
pub fn baseline_actor(cluster_id: &str) -> Result<SdlcDataspaceActor, CliError> {
    Ok(SdlcDataspaceActor::new(cluster_id, "kiln2-cli", 1)?)
}

/// Compute fleet status projection for `kiln2 status`.
pub fn run_status(cluster_id: &str) -> Result<FleetStatusView, CliError> {
    let actor = baseline_actor(cluster_id)?;
    let snapshot = actor.snapshot();
    Ok(project_fleet_status(&snapshot, &[], &[]))
}

/// Compute claims projection for `kiln2 claims`.
pub fn run_claims(cluster_id: &str) -> Result<ClaimsSummaryView, CliError> {
    let actor = baseline_actor(cluster_id)?;
    let snapshot = actor.snapshot();
    Ok(project_claims(&snapshot))
}

/// Parameters for [`run_drain_plan`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DrainPlanArgs {
    pub host: String,
    pub destination_host: String,
    pub reason: String,
    pub total_hosts: u16,
    pub raft_voters_total: u16,
    pub movable_guest_ids: Vec<String>,
    pub now_ms: u64,
}

/// Plan a zero-downtime host drain and compile its Lattice workflow.
pub fn run_drain_plan(args: DrainPlanArgs) -> Result<DrainPlanBundle, CliError> {
    let min_available = args.total_hosts.saturating_sub(1);
    let raft_voters_healthy_after_drain = args.raft_voters_total.saturating_sub(1);
    let req = HostDrainRequest {
        host: args.host,
        destination_host: args.destination_host,
        reason: args.reason,
        budget: FleetDisruptionBudget {
            total_hosts: args.total_hosts,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available,
        },
        raft_voters_total: args.raft_voters_total,
        raft_voters_healthy_after_drain,
        movable_guest_ids: args.movable_guest_ids,
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: args.now_ms,
    };
    let plan = HostDrainPlan::plan(&req)?;
    let opts = HostDrainCompileOptions {
        platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: Blake3Hex64::hash_bytes(b"kiln2.drain-policy.v1"),
        pipeline_revision_digest: Blake3Hex64::hash_bytes(b"kiln2.drain-pipeline.v1"),
        attempt: 1,
    };
    let compiled = compile_host_drain_workflow(&plan, &opts)?;
    let wf_id = compiled.request_identity.as_str().to_owned();
    Ok(DrainPlanBundle {
        schema: "kiln2.drain-plan-bundle.v1".to_owned(),
        plan,
        lattice_workflow_identity: wf_id,
        lattice_workflow: compiled,
    })
}

/// Evaluate a merge-train item and compile its Lattice batch workflow.
pub fn run_train_compile(
    batch_id: String,
    repo: String,
    change_id: String,
    revision: String,
) -> Result<MergeTrainCompileBundle, CliError> {
    let entry = MergeTrainEntry {
        change_id,
        repo: repo.clone(),
        head_digest: Blake3Hex64::hash_bytes(revision.as_bytes()),
        priority: 1,
    };
    let verdict = evaluate_merge_gate(&MergeTrainInput {
        entry: entry.clone(),
        changed_files: Vec::new(),
        octet_seams_passed: true,
        drift_findings: Vec::new(),
        proof_receipts: Vec::new(),
        negative_deny_receipts: Vec::new(),
    })?;
    let spec = MergeTrainBatchSpec {
        batch_id,
        repo,
        base_revision: revision,
        source_provider: "pijul".to_owned(),
        platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: Blake3Hex64::hash_bytes(b"kiln2.merge-policy.v1"),
        pipeline_revision_digest: Blake3Hex64::hash_bytes(b"kiln2.merge-pipeline.v1"),
        attempt: 1,
        entries: vec![entry],
        verdicts: vec![verdict],
    };
    let compiled = compile_merge_train_workflow(&spec)?;
    let wf_id = compiled.request_identity.as_str().to_owned();
    Ok(MergeTrainCompileBundle {
        schema: "kiln2.merge-train-compile-bundle.v1".to_owned(),
        lattice_workflow_identity: wf_id,
        lattice_workflow: compiled,
    })
}

/// Emit the pinned Cockpit GUI DTO projection envelope.
pub fn run_cockpit_envelope(cluster_id: &str) -> Result<CockpitSnapshotEnvelope, CliError> {
    let actor = baseline_actor(cluster_id)?;
    let snapshot = actor.snapshot();
    Ok(project_cockpit_envelope(&snapshot, &[], &[], &[]))
}

/// Return the canonical read-only MCP tool descriptor surface for `kiln2`.
pub fn describe_mcp_surface() -> McpSurfaceDescriptor {
    McpSurfaceDescriptor {
        schema: "kiln2.mcp-surface.v1".to_owned(),
        tools: vec![
            McpToolDescriptor {
                name: "kiln2_status".to_owned(),
                read_only: true,
                backed_by: "kiln-projections::project_fleet_status".to_owned(),
                description: "Project authoritative Aspen dataspace status and Lattice counts"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_claims".to_owned(),
                read_only: true,
                backed_by: "kiln-projections::project_claims".to_owned(),
                description: "Project active exclusive claims grouped deterministically by host"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_drain_plan".to_owned(),
                read_only: true,
                backed_by: "kiln-lattice-compiler::compile_host_drain_workflow".to_owned(),
                description: "Validate FDB/Raft quorum and compile a zero-downtime host drain DAG"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_train_compile".to_owned(),
                read_only: true,
                backed_by: "kiln-lattice-compiler::compile_merge_train_workflow".to_owned(),
                description: "Evaluate Vein/Octet/Ban-5 merge gate and compile Lattice batch DAG"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_cockpit_envelope".to_owned(),
                read_only: true,
                backed_by: format!(
                    "{COCKPIT_DTO_CONTRACT_SCHEMA} ({COCKPIT_DTO_IDENTITY_SCHEME}, {COCKPIT_DTO_SCHEMA_BLAKE3})"
                ),
                description: "Emit pinned Cockpit GUI DTO snapshot envelope".to_owned(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    #[test]
    fn cli_commands_produce_valid_projections_and_workflows() -> TestResult {
        let status = run_status("onix-prod")?;
        assert_eq!(status.cluster_id, "onix-prod");
        assert_eq!(status.active_claim_count, 0);

        let claims = run_claims("onix-prod")?;
        assert_eq!(claims.total_active, 0);

        let drain = run_drain_plan(DrainPlanArgs {
            host: "aspen1".to_owned(),
            destination_host: "aspen2".to_owned(),
            reason: "maintenance".to_owned(),
            total_hosts: 3,
            raft_voters_total: 3,
            movable_guest_ids: vec!["guest-1".to_owned()],
            now_ms: 10_000,
        })?;
        assert_eq!(drain.plan.host, "aspen1");
        assert!(drain.lattice_workflow_identity.starts_with("b3:"));

        let train = run_train_compile(
            "batch-1".to_owned(),
            "OnixResearch/kiln2".to_owned(),
            "chg-1".to_owned(),
            "rev-1".to_owned(),
        )?;
        assert!(train.lattice_workflow_identity.starts_with("b3:"));

        let cockpit = run_cockpit_envelope("onix-prod")?;
        assert_eq!(cockpit.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);

        let mcp = describe_mcp_surface();
        assert_eq!(mcp.tools.len(), 5);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        Ok(())
    }
}
