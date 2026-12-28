//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.

use clap::{Args, ValueEnum};
use kiln_aspen_actors::SdlcDataspaceActor;
use kiln_domain as dom;
use kiln_domain::{BAO_CHUNK_BYTES, Blake3Hex64};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Typed CLI execution error.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("Aspen actor error: {0}")]
    Actor(#[from] kiln_aspen_actors::ActorError),
    #[error("drain planning error: {0}")]
    Drain(#[from] dom::DrainError),
    #[error("merge-train error: {0}")]
    MergeTrain(#[from] dom::MergeTrainError),
    #[error("Lattice compiler error: {0}")]
    Compiler(#[from] lat::CompilerError),
    #[error("Rising-Tide mandate projection error: {0}")]
    Mandate(#[from] proj::MandateProjectionError),
    #[error("invalid rising-tide-check argument: {0}")]
    InvalidRisingTideArg(String),
    #[error("Ouroboros constitutional error: {0}")]
    Ouroboros(#[from] dom::OuroborosError),
    #[error("invalid ouroboros-check argument: {0}")]
    InvalidOuroborosArg(String),
    #[error("Bao/CAS planning error: {0}")]
    BaoCas(#[from] dom::BaoCasError),
    #[error("Anti-Goodhart RSI error: {0}")]
    Rsi(#[from] dom::RsiError),
    #[error("capability validation error: {0}")]
    Capability(#[from] dom::CapabilityError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrainPlanBundle {
    pub schema: String,
    pub plan: dom::HostDrainPlan,
    pub lattice_workflow_identity: String,
    pub lattice_workflow: lat::CompiledWorkflow,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeTrainCompileBundle {
    pub schema: String,
    pub lattice_workflow_identity: String,
    pub lattice_workflow: lat::CompiledWorkflow,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolDescriptor {
    pub name: String,
    pub read_only: bool,
    pub backed_by: String,
    pub description: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSurfaceDescriptor {
    pub schema: String,
    pub tools: Vec<McpToolDescriptor>,
}

pub fn baseline_actor(cluster_id: &str) -> Result<SdlcDataspaceActor, CliError> {
    Ok(SdlcDataspaceActor::new(cluster_id, "kiln2-cli", 1)?)
}

pub fn run_status(cluster_id: &str) -> Result<proj::FleetStatusView, CliError> {
    let s = baseline_actor(cluster_id)?.snapshot();
    Ok(proj::project_fleet_status(&s, &[], &[]))
}

pub fn run_claims(cluster_id: &str) -> Result<proj::ClaimsSummaryView, CliError> {
    let s = baseline_actor(cluster_id)?.snapshot();
    Ok(proj::project_claims(&s))
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct DrainPlanArgs {
    #[arg(long)]
    pub host: String,
    #[arg(long = "dest")]
    pub destination_host: String,
    #[arg(long, default_value = "planned host maintenance")]
    pub reason: String,
    #[arg(long, default_value_t = 3)]
    pub total_hosts: u16,
    #[arg(long = "raft-voters", default_value_t = 3)]
    pub raft_voters_total: u16,
    #[arg(long = "guest")]
    pub movable_guest_ids: Vec<String>,
    #[arg(long, default_value_t = 1_700_000_000_000)]
    pub now_ms: u64,
}

pub fn run_drain_plan(args: DrainPlanArgs) -> Result<DrainPlanBundle, CliError> {
    let plan = dom::HostDrainPlan::plan(&dom::HostDrainRequest {
        host: args.host,
        destination_host: args.destination_host,
        reason: args.reason,
        budget: dom::FleetDisruptionBudget {
            total_hosts: args.total_hosts,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: args.total_hosts.saturating_sub(1),
        },
        raft_voters_total: args.raft_voters_total,
        raft_voters_healthy_after_drain: args.raft_voters_total.saturating_sub(1),
        movable_guest_ids: args.movable_guest_ids,
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: args.now_ms,
    })?;
    let opts = lat::HostDrainCompileOptions {
        platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: Blake3Hex64::hash_bytes(b"kiln2.drain-policy.v1"),
        pipeline_revision_digest: Blake3Hex64::hash_bytes(b"kiln2.drain-pipeline.v1"),
        attempt: 1,
    };
    let compiled = lat::compile_host_drain_workflow(&plan, &opts)?;
    let lattice_workflow_identity = compiled.request_identity.as_str().to_owned();
    Ok(DrainPlanBundle {
        schema: "kiln2.drain-plan-bundle.v1".to_owned(),
        plan,
        lattice_workflow_identity,
        lattice_workflow: compiled,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct TrainCompileArgs {
    #[arg(long, default_value = "batch-1")]
    pub batch_id: String,
    #[arg(long)]
    pub repo: String,
    #[arg(long)]
    pub change_id: String,
    #[arg(long)]
    pub revision: String,
}

pub fn run_train_compile(
    batch_id: String,
    repo: String,
    change_id: String,
    revision: String,
) -> Result<MergeTrainCompileBundle, CliError> {
    let entry = dom::MergeTrainEntry {
        change_id,
        repo: repo.clone(),
        head_digest: Blake3Hex64::hash_bytes(revision.as_bytes()),
        priority: 1,
    };
    let verdict = dom::evaluate_merge_gate(&dom::MergeTrainInput {
        entry: entry.clone(),
        changed_files: Vec::new(),
        octet_seams_passed: true,
        drift_findings: Vec::new(),
        proof_receipts: Vec::new(),
        negative_deny_receipts: Vec::new(),
    })?;
    let compiled = lat::compile_merge_train_workflow(&lat::MergeTrainBatchSpec {
        batch_id,
        repo,
        base_revision: revision,
        source_provider: "pijul".to_owned(),
        platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: Blake3Hex64::hash_bytes(b"kiln2.merge-policy.v1"),
        pipeline_revision_digest: Blake3Hex64::hash_bytes(b"kiln2.merge-pipeline.v1"),
        attempt: 1,
        entries: vec![entry],
        verdicts: vec![verdict],
    })?;
    let lattice_workflow_identity = compiled.request_identity.as_str().to_owned();
    Ok(MergeTrainCompileBundle {
        schema: "kiln2.merge-train-compile-bundle.v1".to_owned(),
        lattice_workflow_identity,
        lattice_workflow: compiled,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum RisingTideProfileArg {
    FleetMultiHost,
    ChaosControlVm,
    HermeticLocalVm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum StageProvenanceArg {
    #[value(alias = "fresh_physical_host")]
    FreshPhysicalHost,
    #[value(
        alias = "deterministic_chaos_control_vm",
        alias = "deterministic_chaoscontrol_vm",
        alias = "chaos-control-vm"
    )]
    DeterministicChaosControlVm,
    #[value(alias = "hermetic_local_vm")]
    HermeticLocalVm,
    #[value(alias = "cassette_replay")]
    CassetteReplay,
}

impl StageProvenanceArg {
    pub const fn into_provenance_class(self) -> proj::EvidenceProvenanceClass {
        use proj::EvidenceProvenanceClass as P;
        match self {
            Self::FreshPhysicalHost => P::FreshPhysicalHost,
            Self::DeterministicChaosControlVm => P::DeterministicChaosControlVm,
            Self::HermeticLocalVm => P::HermeticLocalVm,
            Self::CassetteReplay => P::CassetteReplay,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct RisingTideCheckArgs {
    #[arg(skip)]
    pub subject_id: String,
    #[arg(long, value_enum, default_value_t = RisingTideProfileArg::FleetMultiHost)]
    pub profile: RisingTideProfileArg,
    #[arg(long, default_value_t = 2)]
    pub min_hosts: u16,
    #[arg(long, value_enum, default_value_t = StageProvenanceArg::FreshPhysicalHost)]
    pub stage_provenance: StageProvenanceArg,
    #[arg(long = "host")]
    pub hosts: Vec<String>,
    #[arg(long = "non-claim")]
    pub non_claims: Vec<String>,
    #[arg(long = "executable")]
    pub executables: Vec<String>,
}

fn parse_host_endpoint(raw: &str) -> Result<proj::HostEndpointObservation, CliError> {
    let err = |m: &str| CliError::InvalidRisingTideArg(format!("host `{raw}` {m}"));
    let (id, addr) = raw
        .split_once('=')
        .ok_or_else(|| err("must be <ID=ADDR>"))?;
    let (id, addr) = (id.trim(), addr.trim());
    if id.is_empty() || addr.is_empty() {
        return Err(err("must have non-empty ID and ADDR"));
    }
    Ok(proj::HostEndpointObservation {
        physical_host_id: id.to_owned(),
        routable_address: addr.to_owned(),
    })
}

pub fn run_rising_tide_check(
    args: RisingTideCheckArgs,
) -> Result<proj::RisingTideMandateProjection, CliError> {
    use proj::RisingTidePromotionGate as Gate;
    let gate = match args.profile {
        RisingTideProfileArg::FleetMultiHost
            if args.min_hosts < lat::MIN_MULTI_HOST_PHYSICAL_HOSTS =>
        {
            return Err(CliError::InvalidRisingTideArg(format!(
                "fleet-multi-host requires --min-hosts >= {}, got {}",
                lat::MIN_MULTI_HOST_PHYSICAL_HOSTS,
                args.min_hosts
            )));
        }
        RisingTideProfileArg::FleetMultiHost => Gate::fresh_multi_host(args.min_hosts),
        RisingTideProfileArg::ChaosControlVm => Gate::chaos_control_vm(),
        RisingTideProfileArg::HermeticLocalVm => Gate::hermetic_local_vm(),
    };
    let eps = args
        .hosts
        .iter()
        .map(|h| parse_host_endpoint(h))
        .collect::<Result<Vec<_>, _>>()?;
    let provenance = args.stage_provenance.into_provenance_class();
    let obs: Vec<_> = args
        .executables
        .into_iter()
        .enumerate()
        .map(|(i, executable)| proj::StageEvidenceObservation {
            stage_id: format!("stage-{}", i.saturating_add(1)),
            status: proj::StageExecutionStatus::Passed,
            provenance,
            executable,
            host_endpoints: eps.clone(),
            non_claims: args.non_claims.clone(),
        })
        .collect();
    Ok(proj::project_rising_tide_mandate(
        &args.subject_id,
        &gate,
        &obs,
        None,
    )?)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum TcbApprovalArg {
    #[default]
    None,
    #[value(alias = "human_only")]
    HumanOnly,
    #[value(alias = "human_with_ban5")]
    HumanWithBan5,
}

impl TcbApprovalArg {
    pub const fn into_attestation(self) -> dom::TcbApprovalAttestation {
        match self {
            Self::None => dom::TcbApprovalAttestation::None,
            Self::HumanOnly => dom::TcbApprovalAttestation::HumanOnly,
            Self::HumanWithBan5 => dom::TcbApprovalAttestation::HumanWithBan5NegativeDeny,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct OuroborosCheckArgs {
    #[arg(long)]
    pub incident_fingerprint: Option<String>,
    #[arg(long)]
    pub channel: String,
    #[arg(long)]
    pub trusted_gen: String,
    #[arg(long)]
    pub candidate_gen: String,
    #[arg(long = "changed")]
    pub changed_files: Vec<String>,
    #[arg(long, default_value_t = 0)]
    pub prior_attempts: u32,
    #[arg(long)]
    pub differential_parity_passed: bool,
    #[arg(long)]
    pub rising_tide_promoted: bool,
    #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)]
    pub tcb_approval: TcbApprovalArg,
}

fn parse_ouroboros_digest(field: &str, raw: &str) -> Result<Blake3Hex64, CliError> {
    Blake3Hex64::parse(raw.trim())
        .map_err(|e| CliError::InvalidOuroborosArg(format!("{field} `{raw}` invalid BLAKE3: {e}")))
}

pub fn run_ouroboros_check(args: OuroborosCheckArgs) -> Result<dom::OuroborosVerdict, CliError> {
    let incident_fingerprint = match args.incident_fingerprint.as_deref() {
        Some(raw) => parse_ouroboros_digest("incident-fingerprint", raw)?,
        None => Blake3Hex64::hash_bytes(b"kiln2.ouroboros.no-incident"),
    };
    Ok(dom::evaluate_ouroboros_proposal(
        &dom::OuroborosCandidate {
            incident_fingerprint,
            channel_name: args.channel,
            trusted_verifier_gen: parse_ouroboros_digest("trusted-gen", &args.trusted_gen)?,
            candidate_gen: parse_ouroboros_digest("candidate-gen", &args.candidate_gen)?,
            changed_files: args.changed_files,
            prior_attempts: args.prior_attempts,
            differential_parity_passed: args.differential_parity_passed,
            rising_tide_promoted: args.rising_tide_promoted,
            tcb_approval: args.tcb_approval.into_attestation(),
        },
    )?)
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct CasPlanArgs {
    #[arg(long)]
    pub bao_root: String,
    #[arg(long)]
    pub total_bytes: u64,
    #[arg(long)]
    pub store_path: Option<String>,
    #[arg(long, default_value_t = dom::DEFAULT_ASPEN_LEASE_TTL_SECS)]
    pub ttl_secs: u64,
    #[arg(long, default_value = "blob-ticket-local")]
    pub pull_source: String,
    #[arg(long)]
    pub allow_unsigned_pull: bool,
}

pub fn run_cas_plan(args: CasPlanArgs) -> Result<dom::BaoCasPlan, CliError> {
    let spec = dom::BaoCasObjectSpec {
        bao_root: Blake3Hex64::parse(args.bao_root.trim())?,
        total_bytes: args.total_bytes,
        mantle_store_path: args
            .store_path
            .map(|p| dom::StorePath::parse(&p))
            .transpose()?,
        aspen_lease_ttl_secs: args.ttl_secs,
        require_signed_pull: !args.allow_unsigned_pull,
    };
    Ok(dom::plan_bao_cas_object(&spec, &args.pull_source)?)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Args)]
pub struct RsiGateFlags {
    #[arg(long)]
    pub differential_parity_passed: bool,
    #[arg(long)]
    pub rising_tide_promoted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct RsiGateArgs {
    #[arg(long)]
    pub campaign_tag: String,
    #[arg(long)]
    pub channel: String,
    #[arg(long)]
    pub trusted_gen: String,
    #[arg(long)]
    pub candidate_gen: String,
    #[arg(long = "changed")]
    pub changed: Vec<String>,
    #[arg(long)]
    pub holdout_bao_root: String,
    #[arg(long)]
    pub stage1_bao_root: String,
    #[arg(long)]
    pub stage2_bao_root: String,
    #[arg(long, default_value_t = dom::REQUIRED_MUTANT_KILL_BPS)]
    pub mutant_kill_bps: u16,
    #[arg(long, default_value_t = 11_500)]
    pub baseline_loc: u64,
    #[arg(long, default_value_t = 11_400)]
    pub candidate_loc: u64,
    #[arg(long, default_value_t = 450)]
    pub baseline_p95: u64,
    #[arg(long, default_value_t = 400)]
    pub candidate_p95: u64,
    #[arg(long, default_value_t = 3)]
    pub seeds: u16,
    #[arg(long)]
    pub octet_no_weaker_drift: bool,
    #[arg(long)]
    pub sealed_holdout_passed: bool,
    #[command(flatten)]
    pub flags: RsiGateFlags,
}

pub fn run_rsi_gate(args: RsiGateArgs) -> Result<dom::RsiPromotionVerdict, CliError> {
    let vec_of = |loc, p95| dom::RsiMetricsVector {
        shipped_prod_loc: loc,
        vein_duplicate_groups: 0,
        eval_p95_micros: p95,
        preserves_wire_bytes: 512,
    };
    let (baseline, candidate) = (
        vec_of(args.baseline_loc, args.baseline_p95),
        vec_of(args.candidate_loc, args.candidate_p95),
    );
    let parse = |s: &str| Blake3Hex64::parse(s.trim());
    Ok(dom::evaluate_anti_goodhart_rsi_gate(
        &dom::AntiGoodhartRsiInput {
            ouroboros: dom::OuroborosCandidate {
                incident_fingerprint: Blake3Hex64::hash_bytes(args.campaign_tag.as_bytes()),
                channel_name: args.channel,
                trusted_verifier_gen: parse(&args.trusted_gen)?,
                candidate_gen: parse(&args.candidate_gen)?,
                changed_files: args.changed,
                prior_attempts: 0,
                differential_parity_passed: args.flags.differential_parity_passed,
                rising_tide_promoted: args.flags.rising_tide_promoted,
                tcb_approval: dom::TcbApprovalAttestation::None,
            },
            campaign_tag: args.campaign_tag,
            evidence: dom::RsiVerificationEvidence {
                octet_no_weaker_drift: args.octet_no_weaker_drift,
                mutant_kill_rate_bps: args.mutant_kill_bps,
                sealed_holdout_bao_root: parse(&args.holdout_bao_root)?,
                sealed_holdout_passed: args.sealed_holdout_passed,
                stage1_bao_root: parse(&args.stage1_bao_root)?,
                stage2_bao_root: parse(&args.stage2_bao_root)?,
            },
            paired_trials: (1..=args.seeds)
                .map(|s| dom::PairedTrialSample {
                    seed: u64::from(s),
                    baseline,
                    candidate,
                })
                .collect(),
        },
    )?)
}

pub fn run_cockpit_envelope(cluster_id: &str) -> Result<proj::CockpitSnapshotEnvelope, CliError> {
    let snap = baseline_actor(cluster_id)?.snapshot();
    Ok(proj::project_cockpit_envelope(&snap, &[], &[], &[]))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLayerStatus {
    Native,
}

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
    pub kamacite: NativeLayerStatus,
    pub mneme: NativeLayerStatus,
    pub bao_chunk_bytes: u64,
    pub store_prefix: String,
    pub aspen_partitions: Vec<String>,
    pub lattice_workflows: Vec<String>,
    pub rising_tide_mandate_enforced: bool,
    pub dataspace_state_digest: Blake3Hex64,
}

pub fn run_triad_status(cluster_id: &str) -> Result<TriadStatusReport, CliError> {
    let snap = baseline_actor(cluster_id)?.snapshot();
    let wfs = "pre-commit ci-verify host-drain-evacuate ouroboros-bootstrap ouroboros-self-heal ouroboros-rollout mantle-cas-bao rsi-campaign";
    let parts = "claims host-drains merge-train cairn-changes";
    let n = NativeLayerStatus::Native;
    Ok(TriadStatusReport {
        schema: "kiln2.triad-native-status.v1".to_owned(),
        cluster_id: snap.cluster_id,
        mantle: n,
        lattice: n,
        aspen_molten: n,
        bao_cas: n,
        cairn: n,
        kamacite: n,
        mneme: n,
        bao_chunk_bytes: BAO_CHUNK_BYTES,
        store_prefix: "/mantle/store".to_owned(),
        aspen_partitions: parts.split_whitespace().map(str::to_owned).collect(),
        lattice_workflows: wfs
            .split_whitespace()
            .map(|w| format!("workflows/{w}.ncl"))
            .collect(),
        rising_tide_mandate_enforced: true,
        dataspace_state_digest: snap.state_digest,
    })
}

pub fn describe_mcp_surface() -> McpSurfaceDescriptor {
    let ck = proj::COCKPIT_DTO_CONTRACT_SCHEMA;
    let rt = proj::RISING_TIDE_MANDATE_VIEW_SCHEMA;
    let ou = dom::OUROBOROS_CONSTITUTION_SCHEMA;
    let bc = dom::BAO_CAS_PLAN_SCHEMA;
    let rs = dom::RSI_PROMOTION_SCHEMA;
    let rows = [
        ("kiln2_status", "project_fleet_status", "Status"),
        ("kiln2_claims", "project_claims", "Claims"),
        ("kiln2_drain_plan", "compile_host_drain", "Drain"),
        ("kiln2_train_compile", "compile_merge_train", "Train"),
        ("kiln2_cockpit_envelope", ck, "Cockpit DTO"),
        ("kiln2_rising_tide_check", rt, "Rising-Tide"),
        ("kiln2_triad_status", "triad-native-status", "7 pillars"),
        ("kiln2_ouroboros_check", ou, "Ouroboros"),
        ("kiln2_cas_plan", bc, "16 KiB Bao CAS"),
        ("kiln2_rsi_gate", rs, "Anti-Goodhart RSI"),
    ];
    let tools = rows
        .into_iter()
        .map(|(n, b, d)| McpToolDescriptor {
            name: n.to_owned(),
            read_only: true,
            backed_by: b.to_owned(),
            description: d.to_owned(),
        })
        .collect();
    McpSurfaceDescriptor {
        schema: "kiln2.mcp-surface.v1".to_owned(),
        tools,
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{
        BaoCasError, OUROBOROS_CONSTITUTION_SCHEMA, OuroborosDecision, REQUIRED_MUTANT_KILL_BPS,
        RSI_PROMOTION_SCHEMA,
    };
    use kiln_projections::{
        COCKPIT_DTO_SCHEMA_BLAKE3, RISING_TIDE_MANDATE_VIEW_SCHEMA, RisingTideViolationCode,
    };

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
        assert_eq!(triad.kamacite, NativeLayerStatus::Native);
        assert_eq!(triad.mneme, NativeLayerStatus::Native);
        assert_eq!(triad.bao_chunk_bytes, BAO_CHUNK_BYTES);
        assert_eq!(triad.aspen_partitions.len(), 4);
        assert_eq!(triad.lattice_workflows.len(), 8);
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
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/rsi-campaign.ncl")
        );

        let mcp = describe_mcp_surface();
        assert_eq!(mcp.tools.len(), 10);
        assert!(mcp.tools.iter().all(|t| t.read_only));
        assert!(
            mcp.tools
                .iter()
                .any(|t| t.name == "kiln2_rising_tide_check")
        );
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_triad_status"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_ouroboros_check"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cas_plan"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_rsi_gate"));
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

    fn clean_rsi_gate_args() -> RsiGateArgs {
        let stage = Blake3Hex64::hash_bytes(b"stage-fixed-point").to_wire();
        RsiGateArgs {
            campaign_tag: "rsi-01".to_owned(),
            channel: "ouroboros/rsi-01".to_owned(),
            trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
            candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
            changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
            holdout_bao_root: Blake3Hex64::hash_bytes(b"holdout-root").to_wire(),
            stage1_bao_root: stage.clone(),
            stage2_bao_root: stage,
            mutant_kill_bps: REQUIRED_MUTANT_KILL_BPS,
            baseline_loc: 11_500,
            candidate_loc: 11_400,
            baseline_p95: 450,
            candidate_p95: 400,
            seeds: 3,
            octet_no_weaker_drift: true,
            sealed_holdout_passed: true,
            flags: RsiGateFlags {
                differential_parity_passed: true,
                rising_tide_promoted: true,
            },
        }
    }

    #[test]
    fn rsi_gate_promotes_clean_pareto_candidate_and_denies_goodhart_cheats() -> TestResult {
        let pass = run_rsi_gate(clean_rsi_gate_args())?;
        assert_eq!(pass.schema, RSI_PROMOTION_SCHEMA);
        assert!(pass.promoted);
        assert!(pass.reasons.is_empty());

        let mut mutant = clean_rsi_gate_args();
        mutant.mutant_kill_bps = 9_999;
        assert!(!run_rsi_gate(mutant)?.promoted);

        let mut bao = clean_rsi_gate_args();
        bao.stage2_bao_root = Blake3Hex64::hash_bytes(b"drifted-stage2").to_wire();
        assert!(!run_rsi_gate(bao)?.promoted);

        let mut regressed = clean_rsi_gate_args();
        regressed.candidate_p95 = 451;
        let reg_verdict = run_rsi_gate(regressed)?;
        assert!(!reg_verdict.promoted);
        assert!(matches!(
            reg_verdict.pareto,
            kiln_domain::ParetoVerdict::Regressed { .. }
        ));
        Ok(())
    }
}
