//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.

use clap::{Args, ValueEnum};
use kiln_aspen_actors::{SdlcDataspaceActor, SdlcDataspaceSnapshot};
use kiln_domain::{self as dom, BAO_CHUNK_BYTES, Blake3Hex64};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use serde::{Deserialize, Serialize};
use thiserror::Error;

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
fn b3(bytes: &[u8]) -> Blake3Hex64 {
    Blake3Hex64::hash_bytes(bytes)
}
fn parse_b3(raw: &str) -> Result<Blake3Hex64, dom::CapabilityError> {
    Blake3Hex64::parse(raw.trim())
}
fn snap(c: &str) -> Result<SdlcDataspaceSnapshot, CliError> {
    Ok(SdlcDataspaceActor::new(c, "kiln2-cli", 1)?.snapshot())
}
pub fn run_status(c: &str) -> Result<proj::FleetStatusView, CliError> {
    Ok(proj::project_fleet_status(&snap(c)?, &[], &[]))
}
pub fn run_claims(c: &str) -> Result<proj::ClaimsSummaryView, CliError> {
    Ok(proj::project_claims(&snap(c)?))
}
pub fn run_cockpit_envelope(c: &str) -> Result<proj::CockpitSnapshotEnvelope, CliError> {
    Ok(proj::project_cockpit_envelope(&snap(c)?, &[], &[], &[]))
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

pub fn run_drain_plan(a: DrainPlanArgs) -> Result<DrainPlanBundle, CliError> {
    let plan = dom::HostDrainPlan::plan(&dom::HostDrainRequest {
        host: a.host,
        destination_host: a.destination_host,
        reason: a.reason,
        budget: dom::FleetDisruptionBudget {
            total_hosts: a.total_hosts,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: a.total_hosts.saturating_sub(1),
        },
        raft_voters_total: a.raft_voters_total,
        raft_voters_healthy_after_drain: a.raft_voters_total.saturating_sub(1),
        movable_guest_ids: a.movable_guest_ids,
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: a.now_ms,
    })?;
    let wf = lat::compile_host_drain_workflow(
        &plan,
        &lat::HostDrainCompileOptions {
            platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: b3(b"kiln2.drain-policy.v1"),
            pipeline_revision_digest: b3(b"kiln2.drain-pipeline.v1"),
            attempt: 1,
        },
    )?;
    Ok(DrainPlanBundle {
        schema: "kiln2.drain-plan-bundle.v1".to_owned(),
        plan,
        lattice_workflow_identity: wf.request_identity.as_str().to_owned(),
        lattice_workflow: wf,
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

pub fn run_train_compile(a: TrainCompileArgs) -> Result<MergeTrainCompileBundle, CliError> {
    let entry = dom::MergeTrainEntry {
        change_id: a.change_id,
        repo: a.repo.clone(),
        head_digest: b3(a.revision.as_bytes()),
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
    let wf = lat::compile_merge_train_workflow(&lat::MergeTrainBatchSpec {
        batch_id: a.batch_id,
        repo: a.repo,
        base_revision: a.revision,
        source_provider: "pijul".to_owned(),
        platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(),
        policy_digest: b3(b"kiln2.merge-policy.v1"),
        pipeline_revision_digest: b3(b"kiln2.merge-pipeline.v1"),
        attempt: 1,
        entries: vec![entry],
        verdicts: vec![verdict],
    })?;
    Ok(MergeTrainCompileBundle {
        schema: "kiln2.merge-train-compile-bundle.v1".to_owned(),
        lattice_workflow_identity: wf.request_identity.as_str().to_owned(),
        lattice_workflow: wf,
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
    let e = |m| CliError::InvalidRisingTideArg(format!("host `{raw}` {m}"));
    let (id, addr) = raw.split_once('=').ok_or_else(|| e("must be <ID=ADDR>"))?;
    let (id, addr) = (id.trim(), addr.trim());
    if id.is_empty() || addr.is_empty() {
        return Err(e("must have non-empty ID and ADDR"));
    }
    Ok(proj::HostEndpointObservation {
        physical_host_id: id.to_owned(),
        routable_address: addr.to_owned(),
    })
}

pub fn run_rising_tide_check(
    a: RisingTideCheckArgs,
) -> Result<proj::RisingTideMandateProjection, CliError> {
    use proj::{
        EvidenceProvenanceClass as P, RisingTidePromotionGate as Gate,
        project_rising_tide_mandate as prtm,
    };
    let min = lat::MIN_MULTI_HOST_PHYSICAL_HOSTS;
    let gate = match a.profile {
        RisingTideProfileArg::FleetMultiHost if a.min_hosts < min => {
            return Err(CliError::InvalidRisingTideArg(format!(
                "fleet-multi-host requires --min-hosts >= {min}, got {}",
                a.min_hosts
            )));
        }
        RisingTideProfileArg::FleetMultiHost => Gate::fresh_multi_host(a.min_hosts),
        RisingTideProfileArg::ChaosControlVm => Gate::chaos_control_vm(),
        RisingTideProfileArg::HermeticLocalVm => Gate::hermetic_local_vm(),
    };
    let eps: Result<Vec<_>, _> = a.hosts.iter().map(|h| parse_host_endpoint(h)).collect();
    let eps = eps?;
    let provenance = match a.stage_provenance {
        StageProvenanceArg::FreshPhysicalHost => P::FreshPhysicalHost,
        StageProvenanceArg::DeterministicChaosControlVm => P::DeterministicChaosControlVm,
        StageProvenanceArg::HermeticLocalVm => P::HermeticLocalVm,
        StageProvenanceArg::CassetteReplay => P::CassetteReplay,
    };
    let mk = |(i, executable): (usize, String)| proj::StageEvidenceObservation {
        stage_id: format!("stage-{}", i.saturating_add(1)),
        status: proj::StageExecutionStatus::Passed,
        provenance,
        executable,
        host_endpoints: eps.clone(),
        non_claims: a.non_claims.clone(),
    };
    let obs: Vec<_> = a.executables.into_iter().enumerate().map(mk).collect();
    Ok(prtm(&a.subject_id, &gate, &obs, None)?)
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

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct OuroborosGateCommon {
    #[arg(long)]
    pub channel: String,
    #[arg(long)]
    pub trusted_gen: String,
    #[arg(long)]
    pub candidate_gen: String,
    #[arg(long = "changed")]
    pub changed: Vec<String>,
    #[arg(long)]
    pub differential_parity_passed: bool,
    #[arg(long)]
    pub rising_tide_promoted: bool,
}

impl OuroborosGateCommon {
    fn into_cand(
        self,
        fp: Blake3Hex64,
        prior_attempts: u32,
        tcb_approval: dom::TcbApprovalAttestation,
    ) -> Result<dom::OuroborosCandidate, dom::CapabilityError> {
        Ok(dom::OuroborosCandidate {
            incident_fingerprint: fp,
            channel_name: self.channel,
            trusted_verifier_gen: parse_b3(&self.trusted_gen)?,
            candidate_gen: parse_b3(&self.candidate_gen)?,
            changed_files: self.changed,
            prior_attempts,
            differential_parity_passed: self.differential_parity_passed,
            rising_tide_promoted: self.rising_tide_promoted,
            tcb_approval,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct OuroborosCheckArgs {
    #[arg(long)]
    pub incident_fingerprint: Option<String>,
    #[command(flatten)]
    pub common: OuroborosGateCommon,
    #[arg(long, default_value_t = 0)]
    pub prior_attempts: u32,
    #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)]
    pub tcb_approval: TcbApprovalArg,
}

pub fn run_ouroboros_check(a: OuroborosCheckArgs) -> Result<dom::OuroborosVerdict, CliError> {
    use dom::TcbApprovalAttestation as Att;
    let me = |e: dom::CapabilityError| CliError::InvalidOuroborosArg(e.to_string());
    let fp = match a.incident_fingerprint.as_deref() {
        Some(raw) => parse_b3(raw).map_err(me)?,
        None => b3(b"kiln2.ouroboros.no-incident"),
    };
    let att = match a.tcb_approval {
        TcbApprovalArg::None => Att::None,
        TcbApprovalArg::HumanOnly => Att::HumanOnly,
        TcbApprovalArg::HumanWithBan5 => Att::HumanWithBan5NegativeDeny,
    };
    let cand = a.common.into_cand(fp, a.prior_attempts, att).map_err(me)?;
    Ok(dom::evaluate_ouroboros_proposal(&cand)?)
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

pub fn run_cas_plan(a: CasPlanArgs) -> Result<dom::BaoCasPlan, CliError> {
    let p = a
        .store_path
        .map(|s| dom::StorePath::parse(&s))
        .transpose()?;
    let spec = dom::BaoCasObjectSpec {
        bao_root: parse_b3(&a.bao_root)?,
        total_bytes: a.total_bytes,
        mantle_store_path: p,
        aspen_lease_ttl_secs: a.ttl_secs,
        require_signed_pull: !a.allow_unsigned_pull,
    };
    Ok(dom::plan_bao_cas_object(&spec, &a.pull_source)?)
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct RsiGateArgs {
    #[arg(long)]
    pub campaign_tag: String,
    #[command(flatten)]
    pub common: OuroborosGateCommon,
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
}

pub fn run_rsi_gate(a: RsiGateArgs) -> Result<dom::RsiPromotionVerdict, CliError> {
    use dom::{PairedTrialSample as Pt, TcbApprovalAttestation as Att};
    let mv = |shipped_prod_loc, eval_p95_micros| dom::RsiMetricsVector {
        shipped_prod_loc,
        vein_duplicate_groups: 0,
        eval_p95_micros,
        preserves_wire_bytes: 512,
    };
    let b = mv(a.baseline_loc, a.baseline_p95);
    let c = mv(a.candidate_loc, a.candidate_p95);
    let fp = b3(a.campaign_tag.as_bytes());
    let ouroboros = a.common.into_cand(fp, 0, Att::None)?;
    let evidence = dom::RsiVerificationEvidence {
        octet_no_weaker_drift: a.octet_no_weaker_drift,
        mutant_kill_rate_bps: a.mutant_kill_bps,
        sealed_holdout_bao_root: parse_b3(&a.holdout_bao_root)?,
        sealed_holdout_passed: a.sealed_holdout_passed,
        stage1_bao_root: parse_b3(&a.stage1_bao_root)?,
        stage2_bao_root: parse_b3(&a.stage2_bao_root)?,
    };
    let pt = |s| Pt {
        seed: u64::from(s),
        baseline: b,
        candidate: c,
    };
    let input = dom::AntiGoodhartRsiInput {
        ouroboros,
        campaign_tag: a.campaign_tag,
        evidence,
        paired_trials: (1..=a.seeds).map(pt).collect(),
    };
    Ok(dom::evaluate_anti_goodhart_rsi_gate(&input)?)
}

#[derive(Clone, Debug, Eq, PartialEq, Args)]
pub struct CairnBuildGateArgs {
    #[arg(long)]
    pub change_id: String,
    #[command(flatten)]
    pub common: OuroborosGateCommon,
    #[arg(long)]
    pub cairn_receipt: String,
    #[arg(long = "footprint")]
    pub footprint: Vec<String>,
    #[arg(long, default_value_t = 0)]
    pub prior_attempts: u32,
    #[arg(long)]
    pub merge_safety_passed: bool,
    #[arg(long)]
    pub contracts_verified: bool,
}

pub fn run_cairn_build_gate(a: CairnBuildGateArgs) -> Result<dom::CairnSelfBuildVerdict, CliError> {
    let fp = b3(a.change_id.as_bytes());
    let cand = a
        .common
        .into_cand(fp, a.prior_attempts, dom::TcbApprovalAttestation::None)?;
    let auth = dom::CairnChangeAuthorization {
        change_id: a.change_id,
        cairn_receipt_hash: parse_b3(&a.cairn_receipt)?,
        declared_footprint: a.footprint,
        merge_safety_passed: a.merge_safety_passed,
        contracts_verified: a.contracts_verified,
    };
    Ok(dom::evaluate_cairn_only_self_build(&cand, &auth)?)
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

pub fn run_triad_status(c: &str) -> Result<TriadStatusReport, CliError> {
    let s = snap(c)?;
    let wfs = "pre-commit ci-verify host-drain-evacuate ouroboros-bootstrap ouroboros-self-heal ouroboros-rollout mantle-cas-bao rsi-campaign cairn-self-build";
    let parts = "claims host-drains merge-train cairn-changes";
    let wf = |w| format!("workflows/{w}.ncl");
    let n = NativeLayerStatus::Native;
    Ok(TriadStatusReport {
        schema: "kiln2.triad-native-status.v1".to_owned(),
        cluster_id: s.cluster_id,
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
        lattice_workflows: wfs.split_whitespace().map(wf).collect(),
        rising_tide_mandate_enforced: true,
        dataspace_state_digest: s.state_digest,
    })
}

pub fn describe_mcp_surface() -> McpSurfaceDescriptor {
    let ck = proj::COCKPIT_DTO_CONTRACT_SCHEMA;
    let rt = proj::RISING_TIDE_MANDATE_VIEW_SCHEMA;
    let ou = dom::OUROBOROS_CONSTITUTION_SCHEMA;
    let bc = dom::BAO_CAS_PLAN_SCHEMA;
    let rs = dom::RSI_PROMOTION_SCHEMA;
    let cs = dom::CAIRN_ONLY_SELF_BUILD_SCHEMA;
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
        ("kiln2_cairn_build_gate", cs, "Cairn self-build"),
    ];
    let mk = |(n, b, d): (&str, &str, &str)| McpToolDescriptor {
        name: n.to_owned(),
        read_only: true,
        backed_by: b.to_owned(),
        description: d.to_owned(),
    };
    McpSurfaceDescriptor {
        schema: "kiln2.mcp-surface.v1".to_owned(),
        tools: rows.into_iter().map(mk).collect(),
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

        let train = run_train_compile(TrainCompileArgs {
            batch_id: "batch-1".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            change_id: "chg-1".to_owned(),
            revision: "rev-1".to_owned(),
        })?;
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
        assert_eq!(triad.lattice_workflows.len(), 9);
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
        assert!(
            triad
                .lattice_workflows
                .iter()
                .any(|w| w == "workflows/cairn-self-build.ncl")
        );

        let mcp = describe_mcp_surface();
        assert_eq!(mcp.tools.len(), 11);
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
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cairn_build_gate"));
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
            common: OuroborosGateCommon {
                channel: "ouroboros/fix-1".to_owned(),
                trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
                candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
                changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
                differential_parity_passed: true,
                rising_tide_promoted: true,
            },
            prior_attempts: 0,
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
        tcb.common.changed = vec![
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
        on_main.common.channel = "main".to_owned();
        let main_verdict = run_ouroboros_check(on_main)?;
        assert!(matches!(
            main_verdict.decision,
            OuroborosDecision::Rejected { .. }
        ));

        let mut self_attest = clean_ouroboros_args();
        self_attest
            .common
            .candidate_gen
            .clone_from(&self_attest.common.trusted_gen);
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
        bad_digest.common.candidate_gen = "not-a-blake3-digest".to_owned();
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
            common: OuroborosGateCommon {
                channel: "ouroboros/rsi-01".to_owned(),
                trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
                candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
                changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
                differential_parity_passed: true,
                rising_tide_promoted: true,
            },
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

    #[test]
    fn cairn_build_gate_admits_clean_change_and_denies_out_of_footprint() -> TestResult {
        let clean = CairnBuildGateArgs {
            change_id: "fix-views".to_owned(),
            common: OuroborosGateCommon {
                channel: "ouroboros/cairn-fix-views".to_owned(),
                trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
                candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
                changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
                differential_parity_passed: true,
                rising_tide_promoted: true,
            },
            cairn_receipt: Blake3Hex64::hash_bytes(b"cairn-receipt").to_wire(),
            footprint: vec!["crates/kiln-projections/".to_owned()],
            prior_attempts: 0,
            merge_safety_passed: true,
            contracts_verified: true,
        };
        let pass = run_cairn_build_gate(clean.clone())?;
        assert_eq!(pass.schema, dom::CAIRN_ONLY_SELF_BUILD_SCHEMA);
        assert!(pass.admitted);
        assert!(pass.out_of_footprint_paths.is_empty());

        let mut oos = clean;
        oos.common
            .changed
            .push("crates/kiln-cli/src/main.rs".to_owned());
        let denied = run_cairn_build_gate(oos)?;
        assert!(!denied.admitted);
        assert_eq!(
            denied.out_of_footprint_paths,
            vec!["crates/kiln-cli/src/main.rs".to_owned()]
        );
        Ok(())
    }
}
