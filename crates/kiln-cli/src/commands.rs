//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.
use clap::{Args, ValueEnum};
use kiln_aspen_actors::{SdlcDataspaceActor, SdlcDataspaceSnapshot};
use kiln_domain::{self as dom, BAO_CHUNK_BYTES, Blake3Hex64};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use serde::{Deserialize, Serialize};
use thiserror::Error;
macro_rules! cli_err {
    ($($v:ident ($($t:tt)*) => $msg:literal),* $(,)?) => {
        #[derive(Debug, Error)]
        pub enum CliError { $(#[error($msg)] $v($($t)*),)* }
    };
}
cli_err! {
    Actor(#[from] kiln_aspen_actors::ActorError) => "Aspen actor error: {0}", Partition(#[from] kiln_aspen_actors::PartitionError) => "Aspen partition error: {0}",
    Projection(#[from] proj::ProjectionError) => "Cockpit projection error: {0}", Drain(#[from] dom::DrainError) => "drain planning error: {0}",
    MergeTrain(#[from] dom::MergeTrainError) => "merge-train error: {0}", Compiler(#[from] lat::CompilerError) => "Lattice compiler error: {0}",
    Mandate(#[from] proj::MandateProjectionError) => "Rising-Tide mandate error: {0}", InvalidRisingTideArg(String) => "invalid rising-tide-check argument: {0}",
    Ouroboros(#[from] dom::OuroborosError) => "Ouroboros constitutional error: {0}", InvalidOuroborosArg(String) => "invalid ouroboros-check argument: {0}",
    BaoCas(#[from] dom::BaoCasError) => "Bao/CAS planning error: {0}", Rsi(#[from] dom::RsiError) => "Anti-Goodhart RSI error: {0}",
    Capability(#[from] dom::CapabilityError) => "capability validation error: {0}", Json(#[from] serde_json::Error) => "JSON serialization error: {0}",
    Transport(String) => "live fleet transport error: {0}",
}
macro_rules! mk {
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } };
}
macro_rules! dto {
    ($($vis:vis $name:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        $vis struct $name { $($(#[$m])* $fv $f: $t,)* }
    )*};
}
macro_rules! cli_args {
    ($($name:ident { $($(#[$m:meta])* $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Default, Eq, PartialEq, Args, Deserialize)]
        #[serde(default, deny_unknown_fields)]
        pub struct $name { $($(#[$m])* pub $f: $t,)* }
    )*};
}
pub(crate) use {cli_args, dto, mk};
macro_rules! val_enum {
    ($($name:ident { $($(#[$m:meta])* $v:ident),* $(,)? })*) => {$(
        #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($(#[$m])* $v,)* }
    )*};
}
pub const SINGLE_WRITER_CUTOVER_SCHEMA: &str = "kiln2.single-writer-cutover.v1";
pub const REQUIRED_ROLLBACK_DRILL_STEPS: [&str; 4] = [
    "revoke_kiln2_write_credentials",
    "switch_kiln2_read_only_shadow",
    "reconcile_journal",
    "restore_legacy_kiln_single_writer",
];
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLayerStatus {
    Native,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutoverPhase {
    SingleWriterActivation,
    LegacyArchival,
}
dto! {
    pub DrainPlanBundle { pub schema: String, pub plan: dom::HostDrainPlan, pub lattice_workflow_identity: String, pub lattice_workflow: lat::CompiledWorkflow }
    pub MergeTrainCompileBundle { pub schema: String, pub lattice_workflow_identity: String, pub lattice_workflow: lat::CompiledWorkflow }
    pub McpToolDescriptor { pub name: String, pub read_only: bool, pub backed_by: String, pub description: String }
    pub McpSurfaceDescriptor { pub schema: String, pub tools: Vec<McpToolDescriptor> }
    pub TriadStatusReport { pub schema: String, pub cluster_id: String, pub mantle: NativeLayerStatus, pub lattice: NativeLayerStatus, pub aspen_molten: NativeLayerStatus, pub bao_cas: NativeLayerStatus, pub cairn: NativeLayerStatus, pub kamacite: NativeLayerStatus, pub mneme: NativeLayerStatus, pub bao_chunk_bytes: u64, pub store_prefix: String, pub aspen_partitions: Vec<String>, pub lattice_workflows: Vec<String>, pub rising_tide_mandate_enforced: bool, pub dataspace_state_digest: Blake3Hex64 }
    pub SingleWriterCutoverVerdict { pub schema: String, pub phase: CutoverPhase, pub admitted: bool, pub legacy_epoch: u64, pub kiln2_epoch: u64, #[serde(skip_serializing_if = "Option::is_none")] pub shadow_parity_digest: Option<Blake3Hex64>, #[serde(skip_serializing_if = "Option::is_none")] pub archive_bao_root: Option<Blake3Hex64>, pub violation_codes: Vec<String>, pub non_claims: Vec<String>, pub verdict_digest: Blake3Hex64 }
}
val_enum! {
    RisingTideProfileArg { #[default] FleetMultiHost, ChaosControlVm, HermeticLocalVm }
    StageProvenanceArg { #[default] #[value(alias = "fresh_physical_host")] FreshPhysicalHost, #[value(alias = "deterministic_chaos_control_vm", alias = "deterministic_chaoscontrol_vm", alias = "chaos-control-vm")] DeterministicChaosControlVm, #[value(alias = "hermetic_local_vm")] HermeticLocalVm, #[value(alias = "cassette_replay")] CassetteReplay }
    TcbApprovalArg { #[default] None, #[value(alias = "human_only")] HumanOnly, #[value(alias = "human_with_ban5")] HumanWithBan5 }
}
cli_args! {
    DrainPlanArgs { #[arg(long)] host: String, #[arg(long = "dest")] destination_host: String, #[arg(long, default_value = "planned host maintenance")] reason: String, #[arg(long, default_value_t = 3)] total_hosts: u16, #[arg(long = "raft-voters", default_value_t = 3)] raft_voters_total: u16, #[arg(long = "guest")] movable_guest_ids: Vec<String>, #[arg(long, default_value_t = 1_700_000_000_000)] now_ms: u64 }
    TrainCompileArgs { #[arg(long, default_value = "batch-1")] batch_id: String, #[arg(long)] repo: String, #[arg(long)] change_id: String, #[arg(long)] revision: String }
    RisingTideCheckArgs { #[arg(skip)] subject_id: String, #[arg(long, value_enum, default_value_t = RisingTideProfileArg::FleetMultiHost)] profile: RisingTideProfileArg, #[arg(long, default_value_t = 2)] min_hosts: u16, #[arg(long, value_enum, default_value_t = StageProvenanceArg::FreshPhysicalHost)] stage_provenance: StageProvenanceArg, #[arg(long = "host")] hosts: Vec<String>, #[arg(long = "non-claim")] non_claims: Vec<String>, #[arg(long = "executable")] executables: Vec<String> }
    OuroborosGateCommon { #[arg(long)] channel: String, #[arg(long)] trusted_gen: String, #[arg(long)] candidate_gen: String, #[arg(long = "changed")] changed: Vec<String>, #[arg(long)] differential_parity_passed: bool, #[arg(long)] rising_tide_promoted: bool }
    OuroborosCheckArgs { #[arg(long)] incident_fingerprint: Option<String>, #[command(flatten)] common: OuroborosGateCommon, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)] tcb_approval: TcbApprovalArg }
    CasPlanArgs { #[arg(long)] bao_root: String, #[arg(long)] total_bytes: u64, #[arg(long)] store_path: Option<String>, #[arg(long, default_value_t = dom::DEFAULT_ASPEN_LEASE_TTL_SECS)] ttl_secs: u64, #[arg(long, default_value = "blob-ticket-local")] pull_source: String, #[arg(long)] allow_unsigned_pull: bool }
    RsiGateArgs { #[arg(long)] campaign_tag: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] holdout_bao_root: String, #[arg(long)] stage1_bao_root: String, #[arg(long)] stage2_bao_root: String, #[arg(long, default_value_t = dom::REQUIRED_MUTANT_KILL_BPS)] mutant_kill_bps: u16, #[arg(long, default_value_t = 11_500)] baseline_loc: u64, #[arg(long, default_value_t = 11_400)] candidate_loc: u64, #[arg(long, default_value_t = 450)] baseline_p95: u64, #[arg(long, default_value_t = 400)] candidate_p95: u64, #[arg(long, default_value_t = 3)] seeds: u16, #[arg(long)] octet_no_weaker_drift: bool, #[arg(long)] sealed_holdout_passed: bool }
    CairnBuildGateArgs { #[arg(long)] change_id: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] cairn_receipt: String, #[arg(long = "footprint")] footprint: Vec<String>, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long)] merge_safety_passed: bool, #[arg(long)] contracts_verified: bool }
    CutoverQualificationArgs { #[arg(long, default_value = "")] shadow_parity_digest: String, #[arg(long)] shadow_parity_admitted: bool, #[arg(long, default_value_t = 0)] fresh_physical_hosts: u16, #[arg(long)] chaoscontrol_vm_passed: bool }
    CutoverAuthorityArgs { #[arg(long)] legacy_writer_revoked: bool, #[arg(long)] legacy_forge_tokens_revoked: bool, #[arg(long, default_value_t = 0)] legacy_epoch: u64, #[arg(long, default_value_t = 0)] kiln2_epoch: u64 }
    CutoverDeployArgs { #[arg(long, default_value = "")] deploy_tool: String, #[arg(long, default_value = "")] deploy_branch: String, #[arg(long, default_value_t = 0)] system_claim_minutes: u64, #[arg(long)] prev_gen_rollback_enabled: bool }
    CutoverArchivalArgs { #[arg(long)] archival_requested: bool, #[arg(long, default_value_t = 0)] soak_days: u64, #[arg(long, default_value_t = 0)] rollback_triggers: u64, #[arg(long)] archive_bao_root: Option<String> }
    CutoverGateArgs { #[command(flatten)] qual: CutoverQualificationArgs, #[command(flatten)] auth: CutoverAuthorityArgs, #[command(flatten)] deploy: CutoverDeployArgs, #[command(flatten)] archival: CutoverArchivalArgs, #[arg(long = "rollback-step")] rollback_drill_steps: Vec<String>, #[arg(long = "non-claim")] non_claims: Vec<String> }
}
pub(crate) fn b3(bytes: &[u8]) -> Blake3Hex64 {
    Blake3Hex64::hash_bytes(bytes)
}
pub(crate) fn parse_b3(raw: &str) -> Result<Blake3Hex64, dom::CapabilityError> {
    Blake3Hex64::parse_non_placeholder_wire(raw.trim())
}
pub(crate) const fn map_tcb(t: TcbApprovalArg) -> dom::TcbApprovalAttestation {
    match t {
        TcbApprovalArg::None => dom::TcbApprovalAttestation::None,
        TcbApprovalArg::HumanOnly => dom::TcbApprovalAttestation::HumanOnly,
        TcbApprovalArg::HumanWithBan5 => dom::TcbApprovalAttestation::HumanWithBan5NegativeDeny,
    }
}
pub fn offline_snap(c: &str) -> Result<SdlcDataspaceSnapshot, CliError> {
    Ok(SdlcDataspaceActor::new(c, "kiln2-cli", 1)?.snapshot())
}
impl OuroborosGateCommon {
    pub(crate) fn into_cand(
        self,
        fp: Blake3Hex64,
        prior: u32,
        att: dom::TcbApprovalAttestation,
    ) -> Result<dom::OuroborosCandidate, dom::CapabilityError> {
        Ok(mk! { dom::OuroborosCandidate {
            incident_fingerprint: fp, channel_name: self.channel,
            trusted_verifier_gen: parse_b3(&self.trusted_gen)?, candidate_gen: parse_b3(&self.candidate_gen)?,
            changed_files: self.changed, prior_attempts: prior, differential_parity_passed: self.differential_parity_passed,
            rising_tide_promoted: self.rising_tide_promoted, tcb_approval: att
        } })
    }
}
pub fn run_drain_plan(a: DrainPlanArgs) -> Result<DrainPlanBundle, CliError> {
    let budget = mk! { dom::FleetDisruptionBudget { total_hosts: a.total_hosts, currently_unavailable: 0, max_unavailable: 1, min_available: a.total_hosts.saturating_sub(1) } };
    let plan = dom::HostDrainPlan::plan(&mk! { dom::HostDrainRequest {
        host: a.host, destination_host: a.destination_host, reason: a.reason, budget,
        raft_voters_total: a.raft_voters_total, raft_voters_healthy_after_drain: a.raft_voters_total.saturating_sub(1),
        movable_guest_ids: a.movable_guest_ids, pinned_workload_ids: Vec::new(), allow_pinned_stop: false, now_ms: a.now_ms
    } })?;
    let opts = mk! { lat::HostDrainCompileOptions { platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(), policy_digest: b3(b"kiln2.drain-policy.v1"), pipeline_revision_digest: b3(b"kiln2.drain-pipeline.v1"), attempt: 1 } };
    let wf = lat::compile_host_drain_workflow(&plan, &opts)?;
    let id = wf.request_identity.as_str().to_owned();
    let res = mk! { DrainPlanBundle { schema: "kiln2.drain-plan-bundle.v1".to_owned(), plan, lattice_workflow_identity: id, lattice_workflow: wf } };
    Ok(res)
}
pub fn run_train_compile(a: TrainCompileArgs) -> Result<MergeTrainCompileBundle, CliError> {
    let entry = mk! { dom::MergeTrainEntry { change_id: a.change_id, repo: a.repo.clone(), head_digest: b3(a.revision.as_bytes()), priority: 1 } };
    let verdict = dom::evaluate_merge_gate(&mk! { dom::MergeTrainInput {
        entry: entry.clone(), changed_files: Vec::new(), octet_seams_passed: true,
        drift_findings: Vec::new(), proof_receipts: Vec::new(), negative_deny_receipts: Vec::new()
    } })?;
    let wf = lat::compile_merge_train_workflow(&mk! { lat::MergeTrainBatchSpec {
        batch_id: a.batch_id, repo: a.repo, base_revision: a.revision, source_provider: "pijul".to_owned(),
        platform: lat::DEFAULT_WORKFLOW_PLATFORM.to_owned(), policy_digest: b3(b"kiln2.merge-policy.v1"),
        pipeline_revision_digest: b3(b"kiln2.merge-pipeline.v1"), attempt: 1, entries: vec![entry], verdicts: vec![verdict]
    } })?;
    let id = wf.request_identity.as_str().to_owned();
    let res = mk! { MergeTrainCompileBundle { schema: "kiln2.merge-train-compile-bundle.v1".to_owned(), lattice_workflow_identity: id, lattice_workflow: wf } };
    Ok(res)
}
pub fn run_rising_tide_check(
    a: RisingTideCheckArgs,
) -> Result<proj::RisingTideMandateProjection, CliError> {
    use proj::{EvidenceProvenanceClass as P, RisingTidePromotionGate as G};
    let min = lat::MIN_MULTI_HOST_PHYSICAL_HOSTS;
    let gate = match a.profile {
        RisingTideProfileArg::FleetMultiHost if a.min_hosts < min => {
            return Err(CliError::InvalidRisingTideArg(format!("min-hosts < {min}")));
        }
        RisingTideProfileArg::FleetMultiHost => G::fresh_multi_host(a.min_hosts),
        RisingTideProfileArg::ChaosControlVm => G::chaos_control_vm(),
        RisingTideProfileArg::HermeticLocalVm => G::hermetic_local_vm(),
    };
    let mut eps = Vec::with_capacity(a.hosts.len());
    for raw in &a.hosts {
        let e = |m| CliError::InvalidRisingTideArg(format!("host `{raw}` {m}"));
        let (id, addr) = raw.split_once('=').ok_or_else(|| e("must be <ID=ADDR>"))?;
        let (id, addr) = (id.trim(), addr.trim());
        if id.is_empty() || addr.is_empty() {
            return Err(e("empty ID or ADDR"));
        }
        eps.push(mk! { proj::HostEndpointObservation { physical_host_id: id.to_owned(), routable_address: addr.to_owned() } });
    }
    let provenance = match a.stage_provenance {
        StageProvenanceArg::FreshPhysicalHost => P::FreshPhysicalHost,
        StageProvenanceArg::DeterministicChaosControlVm => P::DeterministicChaosControlVm,
        StageProvenanceArg::HermeticLocalVm => P::HermeticLocalVm,
        StageProvenanceArg::CassetteReplay => P::CassetteReplay,
    };
    let mk_o = |(i, executable)| mk! { proj::StageEvidenceObservation { stage_id: format!("stage-{}", i + 1), status: proj::StageExecutionStatus::Passed, provenance, executable, host_endpoints: eps.clone(), non_claims: a.non_claims.clone() } };
    let obs: Vec<_> = a.executables.into_iter().enumerate().map(mk_o).collect();
    let res = proj::project_rising_tide_mandate(&a.subject_id, &gate, &obs, None)?;
    Ok(res)
}
pub fn run_ouroboros_check(a: OuroborosCheckArgs) -> Result<dom::OuroborosVerdict, CliError> {
    let me = |e: dom::CapabilityError| CliError::InvalidOuroborosArg(e.to_string());
    let df = || Ok(b3(b"kiln2.ouroboros.no-incident"));
    let raw = a.incident_fingerprint.as_deref();
    let fp = raw.map_or_else(df, |r| parse_b3(r).map_err(me))?;
    let att = map_tcb(a.tcb_approval);
    let cand = a.common.into_cand(fp, a.prior_attempts, att).map_err(me)?;
    Ok(dom::evaluate_ouroboros_proposal(&cand)?)
}
pub fn run_cas_plan(a: CasPlanArgs) -> Result<dom::BaoCasPlan, CliError> {
    let sp = a.store_path;
    let p = sp.map(|s| dom::StorePath::parse(&s)).transpose()?;
    let spec = mk! { dom::BaoCasObjectSpec { bao_root: parse_b3(&a.bao_root)?, total_bytes: a.total_bytes, mantle_store_path: p, aspen_lease_ttl_secs: a.ttl_secs, require_signed_pull: !a.allow_unsigned_pull } };
    Ok(dom::plan_bao_cas_object(&spec, &a.pull_source)?)
}
pub fn run_rsi_gate(a: RsiGateArgs) -> Result<dom::RsiPromotionVerdict, CliError> {
    let mv = |shipped_prod_loc, eval_p95_micros| mk! { dom::RsiMetricsVector { shipped_prod_loc, vein_duplicate_groups: 0, eval_p95_micros, preserves_wire_bytes: 512 } };
    let (b, c) = (
        mv(a.baseline_loc, a.baseline_p95),
        mv(a.candidate_loc, a.candidate_p95),
    );
    let fp = b3(a.campaign_tag.as_bytes());
    let ouroboros = a
        .common
        .into_cand(fp, 0, dom::TcbApprovalAttestation::None)?;
    let evidence = mk! { dom::RsiVerificationEvidence {
        octet_no_weaker_drift: a.octet_no_weaker_drift, mutant_kill_rate_bps: a.mutant_kill_bps,
        sealed_holdout_bao_root: parse_b3(&a.holdout_bao_root)?, sealed_holdout_passed: a.sealed_holdout_passed,
        stage1_bao_root: parse_b3(&a.stage1_bao_root)?, stage2_bao_root: parse_b3(&a.stage2_bao_root)?
    } };
    let pt = |s| mk! { dom::PairedTrialSample { seed: u64::from(s), baseline: b, candidate: c } };
    let input = mk! { dom::AntiGoodhartRsiInput { ouroboros, campaign_tag: a.campaign_tag, evidence, paired_trials: (1..=a.seeds).map(pt).collect() } };
    Ok(dom::evaluate_anti_goodhart_rsi_gate(&input)?)
}
pub fn run_cairn_build_gate(a: CairnBuildGateArgs) -> Result<dom::CairnSelfBuildVerdict, CliError> {
    let fp = b3(a.change_id.as_bytes());
    let cand = a
        .common
        .into_cand(fp, a.prior_attempts, dom::TcbApprovalAttestation::None)?;
    let auth = mk! { dom::CairnChangeAuthorization { change_id: a.change_id, cairn_receipt_hash: parse_b3(&a.cairn_receipt)?, declared_footprint: a.footprint, merge_safety_passed: a.merge_safety_passed, contracts_verified: a.contracts_verified } };
    Ok(dom::evaluate_cairn_only_self_build(&cand, &auth)?)
}
macro_rules! mcp_rows {
    ($($e:expr),* $(,)?) => { [$($e),*] };
}
fn cutover_verdict_digest(
    a: &CutoverGateArgs,
    phase: CutoverPhase,
    shadow: Option<Blake3Hex64>,
    archive: Option<Blake3Hex64>,
    v: &[String],
) -> Blake3Hex64 {
    let (q, au, d, ar) = (&a.qual, &a.auth, &a.deploy, &a.archival);
    let payload = (
        SINGLE_WRITER_CUTOVER_SCHEMA,
        phase,
        v.is_empty(),
        (
            shadow,
            q.shadow_parity_admitted,
            q.fresh_physical_hosts,
            q.chaoscontrol_vm_passed,
        ),
        (
            au.legacy_writer_revoked,
            au.legacy_forge_tokens_revoked,
            au.legacy_epoch,
            au.kiln2_epoch,
        ),
        (
            &d.deploy_tool,
            &d.deploy_branch,
            d.system_claim_minutes,
            d.prev_gen_rollback_enabled,
        ),
        (
            ar.archival_requested,
            ar.soak_days,
            ar.rollback_triggers,
            archive,
        ),
        (&a.rollback_drill_steps, v, &a.non_claims),
    );
    b3(&serde_json::to_vec(&payload).unwrap_or_default())
}
// r[impl kiln2.rising_tide.single_writer_cutover_gate]
// r[impl kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]
pub fn run_cutover_gate(a: CutoverGateArgs) -> SingleWriterCutoverVerdict {
    let (q, au, d, ar) = (&a.qual, &a.auth, &a.deploy, &a.archival);
    let shadow = parse_b3(&q.shadow_parity_digest).ok();
    let raw_bao = ar.archive_bao_root.as_deref();
    let archive = raw_bao.and_then(|s| parse_b3(s).ok());
    let drill = a.rollback_drill_steps.len() == REQUIRED_ROLLBACK_DRILL_STEPS.len()
        && a.rollback_drill_steps
            .iter()
            .zip(REQUIRED_ROLLBACK_DRILL_STEPS)
            .all(|(got, want)| got == want);
    let claim = (1..=30).contains(&d.system_claim_minutes);
    let nc = !a.non_claims.is_empty() && a.non_claims.iter().all(|s| !s.trim().is_empty());
    let req = ar.archival_requested;
    let checks = mcp_rows! {
        (shadow.is_some(), "shadow_parity_digest_invalid"), (q.shadow_parity_admitted, "shadow_parity_not_admitted"),
        (q.fresh_physical_hosts >= 2, "fresh_physical_hosts_below_minimum"), (q.chaoscontrol_vm_passed, "chaoscontrol_vm_not_passed"),
        (au.legacy_writer_revoked, "legacy_writer_not_revoked"), (au.legacy_forge_tokens_revoked, "legacy_forge_tokens_not_revoked"),
        (au.kiln2_epoch > au.legacy_epoch, "kiln2_epoch_not_strictly_greater"), (drill, "rollback_drill_sequence_invalid"),
        (d.deploy_tool == "onix-deploy", "deploy_tool_not_onix_deploy"), (d.deploy_branch == "main", "deploy_branch_not_main"),
        (claim, "system_claim_minutes_out_of_range"), (d.prev_gen_rollback_enabled, "prev_gen_rollback_disabled"),
        (!req || ar.soak_days >= 7, "archival_soak_days_below_minimum"), (!req || ar.rollback_triggers == 0, "archival_rollback_triggers_nonzero"),
        (!req || archive.is_some(), "archival_bao_root_missing_or_invalid"), (nc, "non_claims_missing_or_blank"),
    };
    let violation_codes: Vec<String> = checks
        .into_iter()
        .filter(|(ok, _)| !ok)
        .map(|(_, code)| code.to_owned())
        .collect();
    let phase = if req {
        CutoverPhase::LegacyArchival
    } else {
        CutoverPhase::SingleWriterActivation
    };
    let verdict_digest = cutover_verdict_digest(&a, phase, shadow, archive, &violation_codes);
    mk! { SingleWriterCutoverVerdict {
        schema: SINGLE_WRITER_CUTOVER_SCHEMA.to_owned(), phase, admitted: violation_codes.is_empty(),
        legacy_epoch: a.auth.legacy_epoch, kiln2_epoch: a.auth.kiln2_epoch,
        shadow_parity_digest: shadow, archive_bao_root: archive,
        violation_codes, non_claims: a.non_claims, verdict_digest
    } }
}
pub fn triad_status_from_snap(s: &SdlcDataspaceSnapshot) -> TriadStatusReport {
    let wfs = "pre-commit ci-verify host-drain-evacuate ouroboros-bootstrap ouroboros-self-heal ouroboros-rollout mantle-cas-bao rsi-campaign cairn-self-build";
    let n = NativeLayerStatus::Native;
    let p = "claims host-drains merge-train cairn-changes";
    mk! { TriadStatusReport {
        schema: "kiln2.triad-native-status.v1".to_owned(), cluster_id: s.cluster_id.clone(),
        mantle: n, lattice: n, aspen_molten: n, bao_cas: n, cairn: n, kamacite: n, mneme: n,
        bao_chunk_bytes: BAO_CHUNK_BYTES, store_prefix: "/mantle/store".to_owned(),
        aspen_partitions: p.split_whitespace().map(str::to_owned).collect(),
        lattice_workflows: wfs.split_whitespace().map(|w| format!("workflows/{w}.ncl")).collect(),
        rising_tide_mandate_enforced: true, dataspace_state_digest: s.state_digest
    } }
}
pub fn describe_mcp_surface() -> McpSurfaceDescriptor {
    let rows = mcp_rows! {
        ("kiln2_status", "project_fleet_status", "Status"), ("kiln2_claims", "project_claims", "Claims"),
        ("kiln2_drain_plan", "compile_host_drain", "Drain"), ("kiln2_train_compile", "compile_merge_train", "Train"),
        ("kiln2_cockpit_envelope", proj::COCKPIT_DTO_CONTRACT_SCHEMA, "Cockpit DTO"), ("kiln2_rising_tide_check", proj::RISING_TIDE_MANDATE_VIEW_SCHEMA, "Rising-Tide"),
        ("kiln2_triad_status", "triad-native-status", "7 pillars"), ("kiln2_ouroboros_check", dom::OUROBOROS_CONSTITUTION_SCHEMA, "Ouroboros"),
        ("kiln2_cas_plan", dom::BAO_CAS_PLAN_SCHEMA, "16 KiB Bao CAS"), ("kiln2_rsi_gate", dom::RSI_PROMOTION_SCHEMA, "Anti-Goodhart RSI"),
        ("kiln2_cairn_build_gate", dom::CAIRN_ONLY_SELF_BUILD_SCHEMA, "Cairn self-build"),
        ("kiln2_ouroboros_daemon", crate::ouroboros_daemon::OUROBOROS_DAEMON_CYCLE_SCHEMA, "Ouroboros daemon"),
        ("kiln2_cutover_gate", SINGLE_WRITER_CUTOVER_SCHEMA, "Single-writer cutover"),
    };
    let t = |(n, b, d): (&str, &str, &str)| mk! { McpToolDescriptor { name: n.to_owned(), read_only: true, backed_by: b.to_owned(), description: d.to_owned() } };
    mk! { McpSurfaceDescriptor { schema: "kiln2.mcp-surface.v1".to_owned(), tools: rows.into_iter().map(t).collect() } }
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

    fn run_status(c: &str) -> Result<proj::FleetStatusView, CliError> {
        Ok(proj::project_fleet_status(&offline_snap(c)?, &[], &[]))
    }
    fn run_claims(c: &str) -> Result<proj::ClaimsSummaryView, CliError> {
        Ok(proj::project_claims(&offline_snap(c)?))
    }
    fn run_cockpit_envelope(c: &str) -> Result<proj::CockpitSnapshotEnvelope, CliError> {
        Ok(proj::project_cockpit_envelope(
            &offline_snap(c)?,
            &[],
            &[],
            &[],
        ))
    }
    fn run_triad_status(c: &str) -> Result<TriadStatusReport, CliError> {
        Ok(triad_status_from_snap(&offline_snap(c)?))
    }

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
        assert_eq!(mcp.tools.len(), 13);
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
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_ouroboros_daemon"));
        assert!(mcp.tools.iter().any(|t| t.name == "kiln2_cutover_gate"));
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

    fn clean_cutover_args() -> CutoverGateArgs {
        CutoverGateArgs {
            qual: CutoverQualificationArgs {
                shadow_parity_digest: Blake3Hex64::hash_bytes(b"shadow-parity-phase2").to_wire(),
                shadow_parity_admitted: true,
                fresh_physical_hosts: 2,
                chaoscontrol_vm_passed: true,
            },
            auth: CutoverAuthorityArgs {
                legacy_writer_revoked: true,
                legacy_forge_tokens_revoked: true,
                legacy_epoch: 10,
                kiln2_epoch: 11,
            },
            deploy: CutoverDeployArgs {
                deploy_tool: "onix-deploy".to_owned(),
                deploy_branch: "main".to_owned(),
                system_claim_minutes: 25,
                prev_gen_rollback_enabled: true,
            },
            archival: CutoverArchivalArgs {
                archival_requested: false,
                soak_days: 0,
                rollback_triggers: 0,
                archive_bao_root: None,
            },
            rollback_drill_steps: REQUIRED_ROLLBACK_DRILL_STEPS
                .into_iter()
                .map(str::to_owned)
                .collect(),
            non_claims: vec![
                "cutover gate verifies attested receipts and does not probe live host kernels"
                    .to_owned(),
            ],
        }
    }

    #[test]
    fn cutover_gate_admits_clean_activation_and_archival_deterministically() {
        let first = run_cutover_gate(clean_cutover_args());
        let second = run_cutover_gate(clean_cutover_args());
        assert_eq!(first, second);
        assert_eq!(first.schema, SINGLE_WRITER_CUTOVER_SCHEMA);
        assert_eq!(first.phase, CutoverPhase::SingleWriterActivation);
        assert!(first.admitted);
        assert!(first.violation_codes.is_empty());
        assert!(first.shadow_parity_digest.is_some());

        let mut archival = clean_cutover_args();
        archival.archival.archival_requested = true;
        archival.archival.soak_days = 7;
        archival.archival.rollback_triggers = 0;
        archival.archival.archive_bao_root =
            Some(Blake3Hex64::hash_bytes(b"legacy-kiln-archive-16kib-bao").to_wire());
        let arch_verdict = run_cutover_gate(archival);
        assert!(arch_verdict.admitted);
        assert_eq!(arch_verdict.phase, CutoverPhase::LegacyArchival);
        assert!(arch_verdict.violation_codes.is_empty());
        assert!(arch_verdict.archive_bao_root.is_some());
        assert_ne!(first.verdict_digest, arch_verdict.verdict_digest);
    }

    fn assert_cutover_denied(mutate: fn(&mut CutoverGateArgs), code: &str) {
        let mut args = clean_cutover_args();
        mutate(&mut args);
        let v = run_cutover_gate(args);
        assert!(!v.admitted, "expected denial for {code}");
        assert!(
            v.violation_codes.iter().any(|c| c == code),
            "expected {code} in {:?}",
            v.violation_codes
        );
    }

    #[test]
    fn cutover_gate_denies_qualification_and_exclusivity_violations() {
        assert_cutover_denied(
            |a| a.qual.shadow_parity_digest = "not-a-digest".to_owned(),
            "shadow_parity_digest_invalid",
        );
        assert_cutover_denied(
            |a| a.qual.shadow_parity_admitted = false,
            "shadow_parity_not_admitted",
        );
        assert_cutover_denied(
            |a| a.qual.fresh_physical_hosts = 1,
            "fresh_physical_hosts_below_minimum",
        );
        assert_cutover_denied(
            |a| a.qual.chaoscontrol_vm_passed = false,
            "chaoscontrol_vm_not_passed",
        );
        assert_cutover_denied(
            |a| a.auth.legacy_writer_revoked = false,
            "legacy_writer_not_revoked",
        );
        assert_cutover_denied(
            |a| a.auth.legacy_forge_tokens_revoked = false,
            "legacy_forge_tokens_not_revoked",
        );
        assert_cutover_denied(
            |a| a.auth.kiln2_epoch = a.auth.legacy_epoch,
            "kiln2_epoch_not_strictly_greater",
        );
        assert_cutover_denied(
            |a| a.auth.kiln2_epoch = a.auth.legacy_epoch - 1,
            "kiln2_epoch_not_strictly_greater",
        );
    }

    #[test]
    fn cutover_gate_denies_rollback_and_deploy_violations() {
        assert_cutover_denied(
            |a| a.rollback_drill_steps.clear(),
            "rollback_drill_sequence_invalid",
        );
        assert_cutover_denied(
            |a| {
                a.rollback_drill_steps.pop();
            },
            "rollback_drill_sequence_invalid",
        );
        assert_cutover_denied(
            |a| a.rollback_drill_steps.push("extra_step".to_owned()),
            "rollback_drill_sequence_invalid",
        );
        assert_cutover_denied(
            |a| a.rollback_drill_steps.reverse(),
            "rollback_drill_sequence_invalid",
        );
        assert_cutover_denied(
            |a| a.deploy.deploy_tool = "switch-to-configuration".to_owned(),
            "deploy_tool_not_onix_deploy",
        );
        assert_cutover_denied(
            |a| a.deploy.deploy_branch = "feat/cutover".to_owned(),
            "deploy_branch_not_main",
        );
        assert_cutover_denied(
            |a| a.deploy.system_claim_minutes = 0,
            "system_claim_minutes_out_of_range",
        );
        assert_cutover_denied(
            |a| a.deploy.system_claim_minutes = 31,
            "system_claim_minutes_out_of_range",
        );
        assert_cutover_denied(
            |a| a.deploy.prev_gen_rollback_enabled = false,
            "prev_gen_rollback_disabled",
        );
    }

    #[test]
    fn cutover_gate_denies_archival_and_non_claim_violations() {
        assert_cutover_denied(
            |a| {
                a.archival.archival_requested = true;
                a.archival.soak_days = 6;
                a.archival.archive_bao_root = Some(Blake3Hex64::hash_bytes(b"bao-root").to_wire());
            },
            "archival_soak_days_below_minimum",
        );
        assert_cutover_denied(
            |a| {
                a.archival.archival_requested = true;
                a.archival.soak_days = 7;
                a.archival.rollback_triggers = 1;
                a.archival.archive_bao_root = Some(Blake3Hex64::hash_bytes(b"bao-root").to_wire());
            },
            "archival_rollback_triggers_nonzero",
        );
        assert_cutover_denied(
            |a| {
                a.archival.archival_requested = true;
                a.archival.soak_days = 7;
                a.archival.archive_bao_root = None;
            },
            "archival_bao_root_missing_or_invalid",
        );
        assert_cutover_denied(
            |a| {
                a.archival.archival_requested = true;
                a.archival.soak_days = 7;
                a.archival.archive_bao_root = Some("bad-bao".to_owned());
            },
            "archival_bao_root_missing_or_invalid",
        );
        assert_cutover_denied(|a| a.non_claims.clear(), "non_claims_missing_or_blank");
        assert_cutover_denied(
            |a| a.non_claims = vec!["   ".to_owned()],
            "non_claims_missing_or_blank",
        );
    }
}
