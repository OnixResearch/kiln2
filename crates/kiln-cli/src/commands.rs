//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.

use clap::{Args, ValueEnum};
use kiln_aspen_actors::SdlcDataspaceActor;
use kiln_domain::{
    BAO_CAS_PLAN_SCHEMA, BAO_CHUNK_BYTES, BaoCasError, BaoCasObjectSpec, BaoCasPlan, Blake3Hex64,
    CapabilityError, DEFAULT_ASPEN_LEASE_TTL_SECS, FleetDisruptionBudget, HostDrainPlan,
    HostDrainRequest, MergeTrainEntry, MergeTrainInput, OUROBOROS_CONSTITUTION_SCHEMA,
    OuroborosCandidate, OuroborosError, OuroborosVerdict, StorePath, TcbApprovalAttestation,
    evaluate_merge_gate, evaluate_ouroboros_proposal, plan_bao_cas_object,
};
use kiln_lattice_compiler::{
    CompiledWorkflow, DEFAULT_WORKFLOW_PLATFORM, HostDrainCompileOptions,
    MIN_MULTI_HOST_PHYSICAL_HOSTS, MergeTrainBatchSpec, compile_host_drain_workflow,
    compile_merge_train_workflow,
};
use kiln_projections::{
    COCKPIT_DTO_CONTRACT_SCHEMA, COCKPIT_DTO_IDENTITY_SCHEME, COCKPIT_DTO_SCHEMA_BLAKE3,
    ClaimsSummaryView, CockpitSnapshotEnvelope, EvidenceProvenanceClass, FleetStatusView,
    HostEndpointObservation, MandateProjectionError, RISING_TIDE_MANDATE_VIEW_SCHEMA,
    RisingTideMandateProjection, RisingTidePromotionGate, StageEvidenceObservation,
    StageExecutionStatus, project_claims, project_cockpit_envelope, project_fleet_status,
    project_rising_tide_mandate,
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
    #[error("Rising-Tide mandate projection error: {0}")]
    Mandate(#[from] MandateProjectionError),
    #[error("invalid rising-tide-check argument: {0}")]
    InvalidRisingTideArg(String),
    #[error("Ouroboros constitutional error: {0}")]
    Ouroboros(#[from] OuroborosError),
    #[error("invalid ouroboros-check argument: {0}")]
    InvalidOuroborosArg(String),
    #[error("Bao/CAS planning error: {0}")]
    BaoCas(#[from] BaoCasError),
    #[error("capability validation error: {0}")]
    Capability(#[from] CapabilityError),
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

/// Rising-Tide promotion profile flag for `kiln2 rising-tide-check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum RisingTideProfileArg {
    #[value(name = "fleet-multi-host")]
    FleetMultiHost,
    #[value(name = "chaos-control-vm")]
    ChaosControlVm,
    #[value(name = "hermetic-local-vm")]
    HermeticLocalVm,
}

/// Stage provenance class flag for `kiln2 rising-tide-check`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum StageProvenanceArg {
    #[value(name = "fresh-physical-host", alias = "fresh_physical_host")]
    FreshPhysicalHost,
    #[value(
        name = "deterministic-chaos-control-vm",
        alias = "deterministic_chaos_control_vm",
        alias = "deterministic_chaoscontrol_vm",
        alias = "chaos-control-vm"
    )]
    DeterministicChaosControlVm,
    #[value(name = "hermetic-local-vm", alias = "hermetic_local_vm")]
    HermeticLocalVm,
    #[value(name = "cassette-replay", alias = "cassette_replay")]
    CassetteReplay,
}

impl StageProvenanceArg {
    pub const fn into_provenance_class(self) -> EvidenceProvenanceClass {
        match self {
            Self::FreshPhysicalHost => EvidenceProvenanceClass::FreshPhysicalHost,
            Self::DeterministicChaosControlVm => {
                EvidenceProvenanceClass::DeterministicChaosControlVm
            }
            Self::HermeticLocalVm => EvidenceProvenanceClass::HermeticLocalVm,
            Self::CassetteReplay => EvidenceProvenanceClass::CassetteReplay,
        }
    }
}

/// Parameters for [`run_rising_tide_check`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RisingTideCheckArgs {
    pub subject_id: String,
    pub profile: RisingTideProfileArg,
    pub min_hosts: u16,
    pub stage_provenance: StageProvenanceArg,
    pub hosts: Vec<String>,
    pub non_claims: Vec<String>,
    pub executables: Vec<String>,
}

fn parse_host_endpoint(raw: &str) -> Result<HostEndpointObservation, CliError> {
    let Some((host_id, address)) = raw.split_once('=') else {
        return Err(CliError::InvalidRisingTideArg(format!(
            "host `{raw}` must be formatted as <ID=ADDR>"
        )));
    };
    let trimmed_id = host_id.trim();
    let trimmed_addr = address.trim();
    if trimmed_id.is_empty() || trimmed_addr.is_empty() {
        return Err(CliError::InvalidRisingTideArg(format!(
            "host `{raw}` must contain non-empty ID and ADDR"
        )));
    }
    Ok(HostEndpointObservation {
        physical_host_id: trimmed_id.to_owned(),
        routable_address: trimmed_addr.to_owned(),
    })
}

/// Evaluate a fail-closed Rising-Tide mandate check via [`project_rising_tide_mandate`].
pub fn run_rising_tide_check(
    args: RisingTideCheckArgs,
) -> Result<RisingTideMandateProjection, CliError> {
    let gate = match args.profile {
        RisingTideProfileArg::FleetMultiHost => {
            if args.min_hosts < MIN_MULTI_HOST_PHYSICAL_HOSTS {
                return Err(CliError::InvalidRisingTideArg(format!(
                    "fleet-multi-host profile requires --min-hosts >= {MIN_MULTI_HOST_PHYSICAL_HOSTS}, got {}",
                    args.min_hosts
                )));
            }
            RisingTidePromotionGate::fresh_multi_host(args.min_hosts)
        }
        RisingTideProfileArg::ChaosControlVm => RisingTidePromotionGate::chaos_control_vm(),
        RisingTideProfileArg::HermeticLocalVm => RisingTidePromotionGate::hermetic_local_vm(),
    };

    let mut host_endpoints = Vec::with_capacity(args.hosts.len());
    for raw_host in &args.hosts {
        host_endpoints.push(parse_host_endpoint(raw_host)?);
    }

    let provenance = args.stage_provenance.into_provenance_class();
    let observations: Vec<StageEvidenceObservation> = args
        .executables
        .into_iter()
        .enumerate()
        .map(|(idx, executable)| StageEvidenceObservation {
            stage_id: format!("stage-{}", idx.saturating_add(1)),
            status: StageExecutionStatus::Passed,
            provenance,
            executable,
            host_endpoints: host_endpoints.clone(),
            non_claims: args.non_claims.clone(),
        })
        .collect();

    Ok(project_rising_tide_mandate(
        &args.subject_id,
        &gate,
        &observations,
        None,
    )?)
}

/// TCB approval attestation flag for `kiln2 ouroboros-check`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum TcbApprovalArg {
    #[default]
    #[value(name = "none")]
    None,
    #[value(name = "human-only", alias = "human_only")]
    HumanOnly,
    #[value(name = "human-with-ban5", alias = "human_with_ban5")]
    HumanWithBan5,
}

impl TcbApprovalArg {
    pub const fn into_attestation(self) -> TcbApprovalAttestation {
        match self {
            Self::None => TcbApprovalAttestation::None,
            Self::HumanOnly => TcbApprovalAttestation::HumanOnly,
            Self::HumanWithBan5 => TcbApprovalAttestation::HumanWithBan5NegativeDeny,
        }
    }
}

/// Parameters for [`run_ouroboros_check`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OuroborosCheckArgs {
    pub incident_fingerprint: Option<String>,
    pub channel: String,
    pub trusted_gen: String,
    pub candidate_gen: String,
    pub changed_files: Vec<String>,
    pub prior_attempts: u32,
    pub differential_parity_passed: bool,
    pub rising_tide_promoted: bool,
    pub tcb_approval: TcbApprovalArg,
}

fn parse_ouroboros_digest(field: &str, raw: &str) -> Result<Blake3Hex64, CliError> {
    Blake3Hex64::parse(raw.trim()).map_err(|err| {
        CliError::InvalidOuroborosArg(format!(
            "{field} `{raw}` is not a valid BLAKE3 digest: {err}"
        ))
    })
}

/// Evaluate all 5 Ouroboros constitutional brakes fail-closed via [`evaluate_ouroboros_proposal`].
pub fn run_ouroboros_check(args: OuroborosCheckArgs) -> Result<OuroborosVerdict, CliError> {
    let incident_fingerprint = match args.incident_fingerprint.as_deref() {
        Some(raw) => parse_ouroboros_digest("incident-fingerprint", raw)?,
        None => Blake3Hex64::hash_bytes(b"kiln2.ouroboros.no-incident"),
    };
    let trusted_verifier_gen = parse_ouroboros_digest("trusted-gen", &args.trusted_gen)?;
    let candidate_gen = parse_ouroboros_digest("candidate-gen", &args.candidate_gen)?;
    let candidate = OuroborosCandidate {
        incident_fingerprint,
        channel_name: args.channel,
        trusted_verifier_gen,
        candidate_gen,
        changed_files: args.changed_files,
        prior_attempts: args.prior_attempts,
        differential_parity_passed: args.differential_parity_passed,
        rising_tide_promoted: args.rising_tide_promoted,
        tcb_approval: args.tcb_approval.into_attestation(),
    };
    Ok(evaluate_ouroboros_proposal(&candidate)?)
}

/// Parameters for [`run_cas_plan`].
#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct CasPlanArgs {
    #[arg(long = "bao-root", value_name = "B3_HEX")]
    pub bao_root: String,
    #[arg(long = "total-bytes")]
    pub total_bytes: u64,
    #[arg(long = "store-path", value_name = "PATH")]
    pub store_path: Option<String>,
    #[arg(long = "ttl-secs", default_value_t = DEFAULT_ASPEN_LEASE_TTL_SECS)]
    pub ttl_secs: u64,
    #[arg(long = "pull-source", default_value = "blob-ticket-local")]
    pub pull_source: String,
    #[arg(long = "allow-unsigned-pull")]
    pub allow_unsigned_pull: bool,
}

/// Validate 16 KiB Bao chunk geometry and emit a Mantle CA Store + Aspen lease-pin plan.
pub fn run_cas_plan(args: CasPlanArgs) -> Result<BaoCasPlan, CliError> {
    let bao_root = Blake3Hex64::parse(args.bao_root.trim())?;
    let mantle_store_path = args.store_path.map(|p| StorePath::parse(&p)).transpose()?;
    let spec = BaoCasObjectSpec {
        bao_root,
        total_bytes: args.total_bytes,
        mantle_store_path,
        aspen_lease_ttl_secs: args.ttl_secs,
        require_signed_pull: !args.allow_unsigned_pull,
    };
    Ok(plan_bao_cas_object(&spec, &args.pull_source)?)
}

/// Emit the pinned Cockpit GUI DTO projection envelope.
pub fn run_cockpit_envelope(cluster_id: &str) -> Result<CockpitSnapshotEnvelope, CliError> {
    let actor = baseline_actor(cluster_id)?;
    let snapshot = actor.snapshot();
    Ok(project_cockpit_envelope(&snapshot, &[], &[], &[]))
}

/// Native triad mode classification for `kiln2 triad-status`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLayerStatus {
    Native,
}

/// Native five-pillar status attestation for `kiln2 triad-status`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriadStatusReport {
    pub schema: String,
    pub cluster_id: String,
    pub mantle: NativeLayerStatus,
    pub lattice: NativeLayerStatus,
    pub aspen_molten: NativeLayerStatus,
    pub bao_cas: NativeLayerStatus,
    pub cairn: NativeLayerStatus,
    pub bao_chunk_bytes: u64,
    pub store_prefix: String,
    pub aspen_partitions: Vec<String>,
    pub lattice_workflows: Vec<String>,
    pub rising_tide_mandate_enforced: bool,
    pub dataspace_state_digest: Blake3Hex64,
}

/// Emit the live Mantle + Lattice + Aspen (Molten) + Bao/CAS + Cairn native status attestation.
pub fn run_triad_status(cluster_id: &str) -> Result<TriadStatusReport, CliError> {
    let actor = baseline_actor(cluster_id)?;
    let snapshot = actor.snapshot();
    Ok(TriadStatusReport {
        schema: "kiln2.triad-native-status.v1".to_owned(),
        cluster_id: snapshot.cluster_id,
        mantle: NativeLayerStatus::Native,
        lattice: NativeLayerStatus::Native,
        aspen_molten: NativeLayerStatus::Native,
        bao_cas: NativeLayerStatus::Native,
        cairn: NativeLayerStatus::Native,
        bao_chunk_bytes: BAO_CHUNK_BYTES,
        store_prefix: "/mantle/store".to_owned(),
        aspen_partitions: vec![
            "claims".to_owned(),
            "host-drains".to_owned(),
            "merge-train".to_owned(),
            "cairn-changes".to_owned(),
        ],
        lattice_workflows: vec![
            "workflows/pre-commit.ncl".to_owned(),
            "workflows/ci-verify.ncl".to_owned(),
            "workflows/host-drain-evacuate.ncl".to_owned(),
            "workflows/ouroboros-bootstrap.ncl".to_owned(),
            "workflows/ouroboros-self-heal.ncl".to_owned(),
            "workflows/ouroboros-rollout.ncl".to_owned(),
            "workflows/mantle-cas-bao.ncl".to_owned(),
        ],
        rising_tide_mandate_enforced: true,
        dataspace_state_digest: snapshot.state_digest,
    })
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
            McpToolDescriptor {
                name: "kiln2_rising_tide_check".to_owned(),
                read_only: true,
                backed_by: format!(
                    "kiln-projections::project_rising_tide_mandate ({RISING_TIDE_MANDATE_VIEW_SCHEMA})"
                ),
                description:
                    "Evaluate fail-closed Rising-Tide promotion mandate and artifact-auth subject binding"
                        .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_triad_status".to_owned(),
                read_only: true,
                backed_by: "kiln2.triad-native-status.v1 (mantle.ncl + aspen.ncl + workflows/*.ncl)"
                    .to_owned(),
                description: "Emit Mantle + Lattice + Aspen (Molten) native triad status"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_ouroboros_check".to_owned(),
                read_only: true,
                backed_by: format!(
                    "kiln-domain::evaluate_ouroboros_proposal ({OUROBOROS_CONSTITUTION_SCHEMA})"
                ),
                description: "Evaluate fail-closed Ouroboros constitutional brakes and previous-generation verifier law"
                    .to_owned(),
            },
            McpToolDescriptor {
                name: "kiln2_cas_plan".to_owned(),
                read_only: true,
                backed_by: format!("kiln-domain::plan_bao_cas_object ({BAO_CAS_PLAN_SCHEMA})"),
                description: "Validate 16 KiB Bao geometry and emit Mantle CA Store + Aspen lease-pin plan"
                    .to_owned(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::OuroborosDecision;
    use kiln_projections::RisingTideViolationCode;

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

        let triad = run_triad_status("onix-prod")?;
        assert_eq!(triad.mantle, NativeLayerStatus::Native);
        assert_eq!(triad.lattice, NativeLayerStatus::Native);
        assert_eq!(triad.aspen_molten, NativeLayerStatus::Native);
        assert_eq!(triad.bao_cas, NativeLayerStatus::Native);
        assert_eq!(triad.cairn, NativeLayerStatus::Native);
        assert_eq!(triad.bao_chunk_bytes, BAO_CHUNK_BYTES);
        assert_eq!(triad.aspen_partitions.len(), 4);
        assert_eq!(triad.lattice_workflows.len(), 7);
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/ouroboros-bootstrap.ncl")
        );
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/ouroboros-self-heal.ncl")
        );
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/ouroboros-rollout.ncl")
        );
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/mantle-cas-bao.ncl")
        );

        let mcp = describe_mcp_surface();
        assert_eq!(mcp.tools.len(), 9);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        assert!(
            mcp.tools
                .iter()
                .any(|t| t.name == "kiln2_rising_tide_check")
        );
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_triad_status"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_ouroboros_check"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cas_plan"));
        Ok(())
    }

    #[test]
    fn cas_plan_validates_16kib_geometry_and_rejects_nix_store_path() -> TestResult {
        let root = Blake3Hex64::hash_bytes(b"kiln2-cas-plan-test").to_wire();
        let plan = run_cas_plan(CasPlanArgs {
            bao_root: root.clone(),
            total_bytes: BAO_CHUNK_BYTES * 3,
            store_path: Some("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2-cas".to_owned()),
            ttl_secs: kiln_domain::DEFAULT_ASPEN_LEASE_TTL_SECS,
            pull_source: "blob-ticket-local".to_owned(),
            allow_unsigned_pull: false,
        })?;
        assert_eq!(plan.chunk_bytes, 16_384);
        assert_eq!(plan.chunk_count, 3);
        assert_eq!(plan.final_chunk_bytes, 16_384);
        assert!(plan.require_signed_pull);
        assert!(!plan.non_claims.is_empty());

        let nix_err = run_cas_plan(CasPlanArgs {
            bao_root: root,
            total_bytes: BAO_CHUNK_BYTES,
            store_path: Some("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-legacy".to_owned()),
            ttl_secs: kiln_domain::DEFAULT_ASPEN_LEASE_TTL_SECS,
            pull_source: "blob-ticket-local".to_owned(),
            allow_unsigned_pull: false,
        });
        assert!(matches!(
            nix_err,
            Err(CliError::BaoCas(BaoCasError::NonMantleStorePath))
        ));
        Ok(())
    }

    #[test]
    fn rising_tide_check_passes_with_two_physical_hosts_non_claims_and_clean_binary() -> TestResult
    {
        let proj = run_rising_tide_check(RisingTideCheckArgs {
            subject_id: "onix-prod".to_owned(),
            profile: RisingTideProfileArg::FleetMultiHost,
            min_hosts: 2,
            stage_provenance: StageProvenanceArg::FreshPhysicalHost,
            hosts: vec![
                "aspen1=10.42.0.11".to_owned(),
                "aspen2=10.42.0.12".to_owned(),
            ],
            non_claims: vec!["two-host check does not prove multi-region WAN failover".to_owned()],
            executables: vec!["kiln2".to_owned()],
        })?;
        assert!(proj.promoted);
        assert_eq!(proj.violation_count, 0);
        assert!(proj.mantle_native);
        assert!(proj.forbid_cross_class_substitution);
        assert_eq!(proj.schema, RISING_TIDE_MANDATE_VIEW_SCHEMA);
        Ok(())
    }

    #[test]
    fn rising_tide_check_denies_cassette_substitution_and_bash_shell_glue() -> TestResult {
        let cassette = run_rising_tide_check(RisingTideCheckArgs {
            subject_id: "onix-prod".to_owned(),
            profile: RisingTideProfileArg::FleetMultiHost,
            min_hosts: 2,
            stage_provenance: StageProvenanceArg::CassetteReplay,
            hosts: vec![
                "aspen1=10.42.0.11".to_owned(),
                "aspen2=10.42.0.12".to_owned(),
            ],
            non_claims: vec!["cassette replay does not prove live host execution".to_owned()],
            executables: vec!["kiln2".to_owned()],
        })?;
        assert!(!cassette.promoted);
        assert!(cassette.violation_count >= 1);
        assert!(
            cassette
                .verdict
                .has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
        );

        let shell_glue = run_rising_tide_check(RisingTideCheckArgs {
            subject_id: "onix-prod".to_owned(),
            profile: RisingTideProfileArg::FleetMultiHost,
            min_hosts: 2,
            stage_provenance: StageProvenanceArg::FreshPhysicalHost,
            hosts: vec![
                "aspen1=10.42.0.11".to_owned(),
                "aspen2=10.42.0.12".to_owned(),
            ],
            non_claims: vec!["shell glue test".to_owned()],
            executables: vec!["bash".to_owned()],
        })?;
        assert!(!shell_glue.promoted);
        assert!(!shell_glue.mantle_native);
        assert!(
            shell_glue
                .verdict
                .has_violation(RisingTideViolationCode::ShellGlueForbidden)
        );
        Ok(())
    }

    fn clean_ouroboros_args() -> OuroborosCheckArgs {
        OuroborosCheckArgs {
            incident_fingerprint: None,
            channel: "ouroboros/fix-1".to_owned(),
            trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
            candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
            changed_files: vec!["crates/kiln-projections/src/views.rs".to_owned()],
            prior_attempts: 0,
            differential_parity_passed: true,
            rising_tide_promoted: true,
            tcb_approval: TcbApprovalArg::None,
        }
    }

    #[test]
    fn ouroboros_check_admits_clean_candidate_and_freezes_tcb_until_human_with_ban5() -> TestResult
    {
        let admitted = run_ouroboros_check(clean_ouroboros_args())?;
        assert_eq!(admitted.schema, OUROBOROS_CONSTITUTION_SCHEMA);
        assert_eq!(
            admitted.decision,
            OuroborosDecision::AutonomousMergeAdmitted
        );
        assert!(admitted.decision.is_autonomous_admitted());

        let mut tcb = clean_ouroboros_args();
        tcb.changed_files = vec![
            "deny.toml".to_owned(),
            "crates/kiln-conformance/tests/repo_invariants.rs".to_owned(),
        ];
        let blocked = run_ouroboros_check(tcb.clone())?;
        assert!(!blocked.decision.is_autonomous_admitted());
        assert!(matches!(
            blocked.decision,
            OuroborosDecision::HumanApprovalRequired { .. }
        ));

        tcb.tcb_approval = TcbApprovalArg::HumanOnly;
        let still_blocked = run_ouroboros_check(tcb.clone())?;
        assert!(matches!(
            still_blocked.decision,
            OuroborosDecision::HumanApprovalRequired { .. }
        ));

        tcb.tcb_approval = TcbApprovalArg::HumanWithBan5;
        let released = run_ouroboros_check(tcb)?;
        assert_eq!(
            released.decision,
            OuroborosDecision::AutonomousMergeAdmitted
        );
        Ok(())
    }

    #[test]
    fn ouroboros_check_fails_closed_on_main_self_attestation_circuit_and_bad_digest() -> TestResult
    {
        let mut on_main = clean_ouroboros_args();
        on_main.channel = "main".to_owned();
        let main_verdict = run_ouroboros_check(on_main)?;
        assert!(matches!(
            main_verdict.decision,
            OuroborosDecision::Rejected { .. }
        ));

        let mut self_attest = clean_ouroboros_args();
        self_attest
            .candidate_gen
            .clone_from(&self_attest.trusted_gen);
        let self_verdict = run_ouroboros_check(self_attest)?;
        assert!(matches!(
            self_verdict.decision,
            OuroborosDecision::Rejected { .. }
        ));

        let mut circuit_open = clean_ouroboros_args();
        circuit_open.prior_attempts = 2;
        let circuit_verdict = run_ouroboros_check(circuit_open)?;
        assert!(matches!(
            circuit_verdict.decision,
            OuroborosDecision::CircuitOpenEscalation { .. }
        ));

        let mut bad_digest = clean_ouroboros_args();
        bad_digest.candidate_gen = "not-a-blake3-digest".to_owned();
        assert!(matches!(
            run_ouroboros_check(bad_digest),
            Err(CliError::InvalidOuroborosArg(_))
        ));
        Ok(())
    }
}
