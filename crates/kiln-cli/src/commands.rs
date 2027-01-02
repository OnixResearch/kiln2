//! Pure command handlers for the thin `kiln2` operator CLI and MCP bridge.
use std::fs;

use clap::{Args, ValueEnum};
use kiln_aspen_actors::SdlcDataspaceSnapshot;
use kiln_domain::{self as dom, BAO_CHUNK_BYTES, Blake3Hex64};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::vault;
type Res<T> = Result<T, CliError>;
macro_rules! cli_err { ($($v:ident ($($t:tt)*) => $msg:literal),* $(,)?) => { #[derive(Debug, Error)] pub enum CliError { $(#[error($msg)] $v($($t)*),)* } }; }
cli_err! {
    Actor(#[from] kiln_aspen_actors::ActorError) => "Aspen actor error: {0}", Partition(#[from] kiln_aspen_actors::PartitionError) => "Aspen partition error: {0}",
    Projection(#[from] proj::ProjectionError) => "Cockpit projection error: {0}", Drain(#[from] dom::DrainError) => "drain planning error: {0}",
    MergeTrain(#[from] dom::MergeTrainError) => "merge-train error: {0}", Compiler(#[from] lat::CompilerError) => "Lattice compiler error: {0}",
    Mandate(#[from] proj::MandateProjectionError) => "Rising-Tide mandate error: {0}", InvalidRisingTideArg(String) => "invalid rising-tide-check argument: {0}",
    Ouroboros(#[from] dom::OuroborosError) => "Ouroboros constitutional error: {0}", InvalidOuroborosArg(String) => "invalid ouroboros-check argument: {0}",
    BaoCas(#[from] dom::BaoCasError) => "Bao/CAS planning error: {0}", Rsi(#[from] dom::RsiError) => "Anti-Goodhart RSI error: {0}",
    Capability(#[from] dom::CapabilityError) => "capability validation error: {0}", Json(#[from] serde_json::Error) => "JSON serialization error: {0}",
    Transport(String) => "live fleet transport error: {0}", Vault(#[from] vault::VaultError) => "aspen-vault error: {0}", Hotpath(#[from] dom::HotpathError) => "hotpath error: {0}",
}
macro_rules! mk { ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } }; }
macro_rules! dto { ($($vis:vis $name:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$( #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] $vis struct $name { $($(#[$m])* $fv $f: $t,)* } )*}; }
macro_rules! plain_struct { ($($vis:vis $name:ident { $($fv:vis $f:ident : $t:ty),* $(,)? })*) => {$( #[derive(Clone, Debug)] $vis struct $name { $($fv $f: $t,)* } )*}; }
macro_rules! cli_args { ($($name:ident { $($(#[$m:meta])* $f:ident : $t:ty),* $(,)? })*) => {$( #[derive(Clone, Debug, Default, Eq, PartialEq, Args, Deserialize)] #[serde(default, deny_unknown_fields)] pub struct $name { $($(#[$m])* pub $f: $t,)* } )*}; }
macro_rules! copy_enum { ($($vis:vis $name:ident { $($v:ident),* $(,)? })*) => {$( #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] $vis enum $name { $($v,)* } )*}; }
macro_rules! err_enum { ($vis:vis $name:ident { $($v:ident $( ( $($t:tt)* ) )? $( { $($ft:tt)* } )? => $msg:literal),* $(,)? }) => { #[derive(Clone, Debug, Eq, PartialEq, Error)] $vis enum $name { $(#[error($msg)] $v $( ( $($t)* ) )? $( { $($ft)* } )?,)* } }; }
macro_rules! map_match { ($val:expr => { $($p:pat $(if $g:expr)? => $r:expr),* $(,)? }) => { match $val { $($p $(if $g)? => $r,)* } }; }
macro_rules! guard_all { ($err:expr; $(($c:expr, $m:expr)),* $(,)?) => { $(if !($c) { return Err(($err)($m)); })* }; }
macro_rules! mcp_rows { ($($e:expr),* $(,)?) => { [$($e),*] }; }
macro_rules! val_enum { ($($name:ident { $($(#[$m:meta])* $v:ident),* $(,)? })*) => {$( #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Deserialize)] #[serde(rename_all = "snake_case")] pub enum $name { $($(#[$m])* $v,)* } )*}; }
macro_rules! getters { ($($vis:vis fn $n:ident(&$s:ident) -> $r:ty { $b:expr })*) => { $($vis fn $n(&$s) -> $r { $b })* }; }
macro_rules! cgetters { ($($vis:vis fn $n:ident(&$s:ident) -> $r:ty { $b:expr })*) => { $($vis const fn $n(&$s) -> $r { $b })* }; }
macro_rules! consts { ($($v:vis $n:ident : $t:ty = $e:expr),* $(,)?) => { $($v const $n: $t = $e;)* }; }
macro_rules! aliases { ($($n:ident = $t:ty),* $(,)?) => { $(type $n = $t;)* }; }
macro_rules! def_fns { ($($item:item)*) => { $($item)* }; }
pub(crate) use {
    aliases, cgetters, cli_args, consts, copy_enum, def_fns, dto, err_enum, getters, guard_all,
    map_match, mcp_rows, mk, plain_struct,
};
consts! { pub SINGLE_WRITER_CUTOVER_SCHEMA: &str = "kiln2.single-writer-cutover.v1", pub REQUIRED_ROLLBACK_DRILL_STEPS: [&str; 4] = ["revoke_kiln2_write_credentials", "switch_kiln2_read_only_shadow", "reconcile_journal", "restore_legacy_kiln_single_writer"] }
copy_enum! {
    pub NativeLayerStatus { Native }
    pub CutoverPhase { SingleWriterActivation, LegacyArchival }
}
dto! {
    pub DrainPlanBundle { pub schema: String, pub plan: dom::HostDrainPlan, pub lattice_workflow_identity: String, pub lattice_workflow: lat::CompiledWorkflow }
    pub MergeTrainCompileBundle { pub schema: String, pub lattice_workflow_identity: String, pub lattice_workflow: lat::CompiledWorkflow }
    pub McpToolDescriptor { pub name: String, pub read_only: bool, pub backed_by: String, pub description: String }
    pub McpSurfaceDescriptor { pub schema: String, pub tools: Vec<McpToolDescriptor> }
    pub TriadStatusReport { pub schema: String, pub cluster_id: String, pub mantle: NativeLayerStatus, pub lattice: NativeLayerStatus, pub aspen_molten: NativeLayerStatus, pub bao_cas: NativeLayerStatus, pub cairn: NativeLayerStatus, pub kamacite: NativeLayerStatus, pub mneme: NativeLayerStatus, pub bao_chunk_bytes: u64, pub store_prefix: String, pub aspen_partitions: Vec<String>, pub lattice_workflows: Vec<String>, pub rising_tide_mandate_enforced: bool, pub dataspace_state_digest: Blake3Hex64 }
    pub SingleWriterCutoverVerdict { pub schema: String, pub phase: CutoverPhase, pub admitted: bool, pub legacy_epoch: u64, pub kiln2_epoch: u64, #[serde(skip_serializing_if = "Option::is_none")] pub shadow_parity_digest: Option<Blake3Hex64>, #[serde(skip_serializing_if = "Option::is_none")] pub revocation_receipt_digest: Option<Blake3Hex64>, #[serde(skip_serializing_if = "Option::is_none")] pub archive_bao_root: Option<Blake3Hex64>, pub violation_codes: Vec<String>, pub non_claims: Vec<String>, pub verdict_digest: Blake3Hex64 }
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
    OuroborosCheckArgs { #[arg(long)] incident_fingerprint: Option<String>, #[command(flatten)] common: OuroborosGateCommon, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long, value_enum, default_value_t = TcbApprovalArg::None)] tcb_approval: TcbApprovalArg, #[arg(long)] oracle_receipt: Option<String> }
    OracleReceiptArgs { #[arg(long)] suite: String, #[arg(long)] seeds: u32, #[arg(long)] ops: u64, #[arg(long)] dst_passed: bool, #[arg(long)] turns: u64 }
    CasPlanArgs { #[arg(long)] bao_root: String, #[arg(long)] total_bytes: u64, #[arg(long)] store_path: Option<String>, #[arg(long, default_value_t = dom::DEFAULT_ASPEN_LEASE_TTL_SECS)] ttl_secs: u64, #[arg(long, default_value = "blob-ticket-local")] pull_source: String, #[arg(long)] allow_unsigned_pull: bool }
    RsiGateArgs { #[arg(long)] campaign_tag: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] holdout_bao_root: String, #[arg(long)] stage1_bao_root: String, #[arg(long)] stage2_bao_root: String, #[arg(long, default_value_t = dom::REQUIRED_MUTANT_KILL_BPS)] mutant_kill_bps: u16, #[arg(long, default_value_t = 11_500)] baseline_loc: u64, #[arg(long, default_value_t = 11_400)] candidate_loc: u64, #[arg(long, default_value_t = 450)] baseline_p95: u64, #[arg(long, default_value_t = 400)] candidate_p95: u64, #[arg(long, default_value_t = 3)] seeds: u16, #[arg(long)] octet_no_weaker_drift: bool, #[arg(long)] sealed_holdout_passed: bool }
    CairnBuildGateArgs { #[arg(long)] change_id: String, #[command(flatten)] common: OuroborosGateCommon, #[arg(long)] cairn_receipt: String, #[arg(long = "footprint")] footprint: Vec<String>, #[arg(long, default_value_t = 0)] prior_attempts: u32, #[arg(long)] merge_safety_passed: bool, #[arg(long)] contracts_verified: bool }
    CutoverQualificationArgs { #[arg(long, default_value = "")] shadow_parity_digest: String, #[arg(long)] shadow_parity_admitted: bool, #[arg(long, default_value_t = 0)] fresh_physical_hosts: u16, #[arg(long)] chaoscontrol_vm_passed: bool }
    CutoverAuthorityArgs { #[arg(long)] legacy_writer_revoked: bool, #[arg(long)] legacy_forge_tokens_revoked: bool, #[arg(long, default_value_t = 0)] legacy_epoch: u64, #[arg(long, default_value_t = 0)] kiln2_epoch: u64, #[arg(long)] revocation_receipt_json: Option<String>, #[arg(long)] revocation_receipt_path: Option<String>, #[arg(long)] vault_pubkey: Option<String>, #[arg(long)] vault_endpoint: Option<String> }
    CutoverDeployArgs { #[arg(long, default_value = "")] deploy_tool: String, #[arg(long, default_value = "")] deploy_branch: String, #[arg(long, default_value_t = 0)] system_claim_minutes: u64, #[arg(long)] prev_gen_rollback_enabled: bool }
    CutoverArchivalArgs { #[arg(long)] archival_requested: bool, #[arg(long, default_value_t = 0)] soak_days: u64, #[arg(long, default_value_t = 0)] rollback_triggers: u64, #[arg(long)] archive_bao_root: Option<String> }
    CutoverGateArgs { #[command(flatten)] qual: CutoverQualificationArgs, #[command(flatten)] auth: CutoverAuthorityArgs, #[command(flatten)] deploy: CutoverDeployArgs, #[command(flatten)] archival: CutoverArchivalArgs, #[arg(long = "rollback-step")] rollback_drill_steps: Vec<String>, #[arg(long = "non-claim")] non_claims: Vec<String> }
    EpistemicCockpitArgs { #[arg(long)] factory_json: Option<String>, #[arg(long)] factory_path: Option<String> }
    CockpitSteerArgs { #[arg(long)] request_json: Option<String>, #[arg(long)] request_path: Option<String>, #[arg(long)] shadow_readonly: bool, #[arg(long)] dev_domain: bool, #[arg(long, default_value_t = 1)] now_secs: u64 }
    CairnBudgetArgs { #[arg(long)] tasks: usize, #[arg(long)] crates: usize, #[arg(long)] est_secs: u64 }
    DeployCapMintArgs { #[arg(long)] signing_key_file: String, #[arg(long)] action: String, #[arg(long)] store_dir: String, #[arg(long)] target_blake3: Option<String>, #[arg(long, default_value_t = 300)] ttl_secs: u64 }
}
def_fns! {
    pub(crate) fn b3(bytes: &[u8]) -> Blake3Hex64 { Blake3Hex64::hash_bytes(bytes) }
    pub(crate) fn parse_b3(raw: &str) -> Result<Blake3Hex64, dom::CapabilityError> { Blake3Hex64::parse_non_placeholder_wire(raw.trim()) }
    pub(crate) const fn map_tcb(t: TcbApprovalArg) -> dom::TcbApprovalAttestation { map_match! { t => { TcbApprovalArg::None => dom::TcbApprovalAttestation::None, TcbApprovalArg::HumanOnly => dom::TcbApprovalAttestation::HumanOnly, TcbApprovalArg::HumanWithBan5 => dom::TcbApprovalAttestation::HumanWithBan5NegativeDeny } } }
    impl OuroborosGateCommon {
        pub(crate) fn into_cand(self, fp: Blake3Hex64, p: u32, a: dom::TcbApprovalAttestation) -> Result<dom::OuroborosCandidate, dom::CapabilityError> { Ok(mk! { dom::OuroborosCandidate { incident_fingerprint: fp, channel_name: self.channel, trusted_verifier_gen: parse_b3(&self.trusted_gen)?, candidate_gen: parse_b3(&self.candidate_gen)?, changed_files: self.changed, prior_attempts: p, differential_parity_passed: self.differential_parity_passed, rising_tide_promoted: self.rising_tide_promoted, tcb_approval: a } }) }
    }
    pub fn run_drain_plan(a: DrainPlanArgs) -> Res<DrainPlanBundle> {
        let budget = mk! { dom::FleetDisruptionBudget { total_hosts: a.total_hosts, currently_unavailable: 0, max_unavailable: 1, min_available: a.total_hosts.saturating_sub(1) } };
        let req = mk! { dom::HostDrainRequest { host: a.host, destination_host: a.destination_host, reason: a.reason, budget, raft_voters_total: a.raft_voters_total, raft_voters_healthy_after_drain: a.raft_voters_total.saturating_sub(1), movable_guest_ids: a.movable_guest_ids, pinned_workload_ids: Vec::new(), allow_pinned_stop: false, now_ms: a.now_ms } };
        let plan = dom::HostDrainPlan::plan(&req)?;
        let opt = mk! { lat::HostDrainCompileOptions { platform: lat::DEFAULT_WORKFLOW_PLATFORM.into(), policy_digest: b3(b"kiln2.drain-policy.v1"), pipeline_revision_digest: b3(b"kiln2.drain-pipeline.v1"), attempt: 1 } };
        let wf = lat::compile_host_drain_workflow(&plan, &opt)?;
        Ok(mk! { DrainPlanBundle { schema: "kiln2.drain-plan-bundle.v1".into(), plan, lattice_workflow_identity: wf.request_identity.as_str().into(), lattice_workflow: wf } })
    }
    pub fn run_train_compile(a: TrainCompileArgs) -> Res<MergeTrainCompileBundle> {
        let entry = mk! { dom::MergeTrainEntry { change_id: a.change_id, repo: a.repo.clone(), head_digest: b3(a.revision.as_bytes()), priority: 1 } };
        let verdict = dom::evaluate_merge_gate(&mk! { dom::MergeTrainInput { entry: entry.clone(), changed_files: Vec::new(), octet_seams_passed: true, drift_findings: Vec::new(), proof_receipts: Vec::new(), negative_deny_receipts: Vec::new() } })?;
        let wf = lat::compile_merge_train_workflow(&mk! { lat::MergeTrainBatchSpec { batch_id: a.batch_id, repo: a.repo, base_revision: a.revision, source_provider: "pijul".into(), platform: lat::DEFAULT_WORKFLOW_PLATFORM.into(), policy_digest: b3(b"kiln2.merge-policy.v1"), pipeline_revision_digest: b3(b"kiln2.merge-pipeline.v1"), attempt: 1, entries: vec![entry], verdicts: vec![verdict] } })?;
        Ok(mk! { MergeTrainCompileBundle { schema: "kiln2.merge-train-compile-bundle.v1".into(), lattice_workflow_identity: wf.request_identity.as_str().into(), lattice_workflow: wf } })
    }
    pub fn run_rising_tide_check(a: RisingTideCheckArgs) -> Res<proj::RisingTideMandateProjection> {
        use proj::{EvidenceProvenanceClass as P, RisingTidePromotionGate as G};
        let min = lat::MIN_MULTI_HOST_PHYSICAL_HOSTS;
        let gate = map_match! { a.profile => { RisingTideProfileArg::FleetMultiHost if a.min_hosts < min => return Err(CliError::InvalidRisingTideArg(format!("min-hosts < {min}"))), RisingTideProfileArg::FleetMultiHost => G::fresh_multi_host(a.min_hosts), RisingTideProfileArg::ChaosControlVm => G::chaos_control_vm(), RisingTideProfileArg::HermeticLocalVm => G::hermetic_local_vm() } };
        let mut eps = Vec::with_capacity(a.hosts.len());
        for raw in &a.hosts {
            let e = |m| CliError::InvalidRisingTideArg(format!("host `{raw}` {m}"));
            let (id, addr) = raw.split_once('=').ok_or_else(|| e("must be <ID=ADDR>"))?;
            let (id, addr) = (id.trim(), addr.trim());
            guard_all! { e; (!id.is_empty() && !addr.is_empty(), "empty ID or ADDR") };
            eps.push(mk! { proj::HostEndpointObservation { physical_host_id: id.into(), routable_address: addr.into() } });
        }
        let provenance = map_match! { a.stage_provenance => { StageProvenanceArg::FreshPhysicalHost => P::FreshPhysicalHost, StageProvenanceArg::DeterministicChaosControlVm => P::DeterministicChaosControlVm, StageProvenanceArg::HermeticLocalVm => P::HermeticLocalVm, StageProvenanceArg::CassetteReplay => P::CassetteReplay } };
        let obs: Vec<_> = a.executables.into_iter().enumerate().map(|(i, executable)| mk! { proj::StageEvidenceObservation { stage_id: format!("stage-{}", i + 1), status: proj::StageExecutionStatus::Passed, provenance, executable, host_endpoints: eps.clone(), non_claims: a.non_claims.clone() } }).collect();
        Ok(proj::project_rising_tide_mandate(&a.subject_id, &gate, &obs, None)?)
    }
    pub fn run_ouroboros_check(a: OuroborosCheckArgs) -> Res<dom::OuroborosVerdict> { let me = |e: dom::CapabilityError| CliError::InvalidOuroborosArg(e.to_string()); let def = || Ok(b3(b"kiln2.ouroboros.no-incident")); let fp = a.incident_fingerprint.as_deref().map_or_else(def, |r| parse_b3(r).map_err(me))?; let cand = a.common.into_cand(fp, a.prior_attempts, map_tcb(a.tcb_approval)).map_err(me)?; Ok(if let Some(raw) = a.oracle_receipt { let rcpt: dom::ouroboros::DifferentialOracleReceipt = serde_json::from_slice(&crate::server::read_json_arg(&raw)?)?; dom::ouroboros::evaluate_ouroboros_proposal_with_oracle(&cand, &rcpt)? } else { dom::evaluate_ouroboros_proposal(&cand)? }) }
    pub fn run_oracle_receipt(a: OracleReceiptArgs) -> dom::ouroboros::DifferentialOracleReceipt { dom::ouroboros::DifferentialOracleReceipt::seal(a.suite, a.seeds, a.ops, a.dst_passed, a.turns) }
    pub fn run_cas_plan(a: CasPlanArgs) -> Res<dom::BaoCasPlan> { let p = a.store_path.map(|s| dom::StorePath::parse(&s)).transpose()?; let spec = mk! { dom::BaoCasObjectSpec { bao_root: parse_b3(&a.bao_root)?, total_bytes: a.total_bytes, mantle_store_path: p, aspen_lease_ttl_secs: a.ttl_secs, require_signed_pull: !a.allow_unsigned_pull } }; Ok(dom::plan_bao_cas_object(&spec, &a.pull_source)?) }
    pub fn run_cairn_build_gate(a: CairnBuildGateArgs) -> Res<dom::CairnSelfBuildVerdict> { let cand = a.common.into_cand(b3(a.change_id.as_bytes()), a.prior_attempts, dom::TcbApprovalAttestation::None)?; let auth = mk! { dom::CairnChangeAuthorization { change_id: a.change_id, cairn_receipt_hash: parse_b3(&a.cairn_receipt)?, declared_footprint: a.footprint, merge_safety_passed: a.merge_safety_passed, contracts_verified: a.contracts_verified } }; Ok(dom::evaluate_cairn_only_self_build(&cand, &auth)?) }
    #[derive(Clone, Debug, Eq, PartialEq, Serialize)] pub struct CairnBudgetReport { pub schema: &'static str, pub unchecked_tasks: usize, pub crate_count: usize, pub est_compile_secs: u64, pub single_worker_ready: bool, pub verdict: lat::speculative_dispatch::CairnBudgetVerdict }
    pub fn run_cairn_budget(a: &CairnBudgetArgs) -> CairnBudgetReport { let verdict = lat::speculative_dispatch::classify_cairn_budget(a.tasks, a.crates, a.est_secs); mk! { CairnBudgetReport { schema: "kiln2.cairn-budget.v1", unchecked_tasks: a.tasks, crate_count: a.crates, est_compile_secs: a.est_secs, single_worker_ready: matches!(verdict, lat::speculative_dispatch::CairnBudgetVerdict::SingleWorkerReady), verdict } } }
    pub fn run_deploy_cap_mint(a: &DeployCapMintArgs) -> Res<crate::iroh_transport::DeployCapabilityToken> {
        let sk = crate::iroh_transport::load_signing_key_bytes(&a.signing_key_file)?;
        let now_ms = u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis())).unwrap_or(u64::MAX);
        let exp_ms = now_ms.saturating_add(a.ttl_secs.clamp(1, 3_600).saturating_mul(1_000));
        crate::iroh_transport::mint_deploy_capability(&sk, a.action.trim(), a.store_dir.trim(), a.target_blake3.as_deref(), exp_ms).map_err(CliError::Transport)
    }
    pub fn triad_status_from_snap(s: &SdlcDataspaceSnapshot) -> TriadStatusReport { let (n, p, wfs) = (NativeLayerStatus::Native, "claims host-drains merge-train cairn-changes", "pre-commit ci-verify host-drain-evacuate ouroboros-bootstrap ouroboros-self-heal ouroboros-rollout mantle-cas-bao rsi-campaign cairn-self-build"); mk! { TriadStatusReport { schema: "kiln2.triad-native-status.v1".into(), cluster_id: s.cluster_id.clone(), mantle: n, lattice: n, aspen_molten: n, bao_cas: n, cairn: n, kamacite: n, mneme: n, bao_chunk_bytes: BAO_CHUNK_BYTES, store_prefix: "/mantle/store".into(), aspen_partitions: p.split_whitespace().map(str::to_owned).collect(), lattice_workflows: wfs.split_whitespace().map(|w| format!("workflows/{w}.ncl")).collect(), rising_tide_mandate_enforced: true, dataspace_state_digest: s.state_digest } } }
    pub fn run_epistemic_cockpit(s: &SdlcDataspaceSnapshot, a: &EpistemicCockpitArgs) -> Res<proj::EpistemicCockpitFrame> { let inp = map_match! { (a.factory_json.as_deref(), a.factory_path.as_deref()) => { (Some(j), _) => serde_json::from_str::<proj::FactoryEpistemicInput>(j)?, (_, Some(p)) => serde_json::from_str::<proj::FactoryEpistemicInput>(&fs::read_to_string(p).map_err(|e| CliError::Transport(e.to_string()))?)?, _ => proj::default_factory_epistemic_input(s) } }; let ef = proj::project_epistemic_cockpit_frame(None, proj::StreamResumeMode::FullResync, s, &[], &[], &[], &inp)?; proj::verify_epistemic_cockpit_frame(&ef, None)?; Ok(ef) }
    pub fn run_cockpit_steer(cluster: &str, a: &CockpitSteerArgs) -> Res<crate::server::OperatorSteeringDecision> { let raw = map_match! { (a.request_json.as_deref(), a.request_path.as_deref()) => { (Some(j), _) => j.to_owned(), (_, Some(p)) => fs::read_to_string(p).map_err(|e| CliError::Transport(e.to_string()))?, _ => return Err(CliError::Transport("--request-json or --request-path required".into())) } }; let req: crate::server::OperatorSteeringRequest = serde_json::from_str(&raw)?; let dom = map_match! { a.dev_domain => { true => crate::mcp::McpTrustDomain::DevEphemeral, false => crate::mcp::McpTrustDomain::Production } }; crate::server::evaluate_operator_steering(a.shadow_readonly, cluster, dom, a.now_secs, &req) }
    pub fn run_rsi_gate(a: RsiGateArgs) -> Res<dom::RsiPromotionVerdict> {
        let mv = |shipped_prod_loc, eval_p95_micros| mk! { dom::RsiMetricsVector { shipped_prod_loc, vein_duplicate_groups: 0, eval_p95_micros, preserves_wire_bytes: 512 } };
        let (b, c) = (mv(a.baseline_loc, a.baseline_p95), mv(a.candidate_loc, a.candidate_p95));
        let ouroboros = a.common.into_cand(b3(a.campaign_tag.as_bytes()), 0, dom::TcbApprovalAttestation::None)?;
        let evidence = mk! { dom::RsiVerificationEvidence { octet_no_weaker_drift: a.octet_no_weaker_drift, mutant_kill_rate_bps: a.mutant_kill_bps, sealed_holdout_bao_root: parse_b3(&a.holdout_bao_root)?, sealed_holdout_passed: a.sealed_holdout_passed, stage1_bao_root: parse_b3(&a.stage1_bao_root)?, stage2_bao_root: parse_b3(&a.stage2_bao_root)? } };
        let inp = mk! { dom::AntiGoodhartRsiInput { ouroboros, campaign_tag: a.campaign_tag, evidence, paired_trials: (1..=a.seeds).map(|s| mk! { dom::PairedTrialSample { seed: u64::from(s), baseline: b, candidate: c } }).collect() } };
        Ok(dom::evaluate_anti_goodhart_rsi_gate(&inp)?)
    }
    fn verify_rev(au: &CutoverAuthorityArgs) -> (Option<vault::VerifiedRevocationReceipt>, Vec<&'static str>) {
        let fs = mcp_rows! { &au.revocation_receipt_json, &au.revocation_receipt_path, &au.vault_pubkey, &au.vault_endpoint };
        if fs.into_iter().flatten().any(|s| vault::screen_no_secret(s).is_err()) { return (None, vec!["secret_screen_violation", "revocation_receipt_unverified"]); }
        let unv = || vec!["revocation_receipt_unverified"];
        let Some(pk) = au.vault_pubkey.as_deref() else { return (None, unv()); };
        let ep = au.vault_endpoint.as_deref().unwrap_or(vault::DEFAULT_VAULT_ENDPOINT);
        let client = match vault::AspenVaultClient::new(ep, pk) { Ok(c) => c, Err(e) => return (None, vec![e.violation_code(), "revocation_receipt_unverified"]) };
        let _ = client.authority_guard().list_metadata();
        let raw = map_match! { (au.revocation_receipt_json.as_deref(), au.revocation_receipt_path.as_deref(), au.vault_endpoint.is_some()) => { (Some(j), _, _) => serde_json::from_str::<vault::VaultRevocationReceipt>(j).map_err(|_| unv()), (_, Some(p), _) => fs::read_to_string(p).map_err(|_| vec!["vault_unavailable", "revocation_receipt_unverified"]).and_then(|s| serde_json::from_str(&s).map_err(|_| unv())), (_, _, true) => client.fetch_receipt(au.legacy_epoch).map_err(|x| vec![x.violation_code(), "revocation_receipt_unverified"]), _ => Err(unv()) } };
        let rcpt = match raw { Ok(r) => r, Err(errs) => return (None, errs) };
        map_match! { client.verify_receipt(&rcpt, au.legacy_epoch, 1) => { Ok(v) => (Some(v), Vec::new()), Err(e) => (None, vec![e.violation_code()]) } }
    }
    // r[impl kiln2.rising_tide.single_writer_cutover_gate]
    // r[impl kiln2.rising_tide.onix_deploy_rollout_and_rollback_drill]
    // r[impl kiln2.triad_native.live_aspen_vault_secret_authority]
    pub fn run_cutover_gate(a: CutoverGateArgs) -> SingleWriterCutoverVerdict {
        let (q, au, d, ar) = (&a.qual, &a.auth, &a.deploy, &a.archival);
        let (shadow, archive) = (parse_b3(&q.shadow_parity_digest).ok(), ar.archive_bao_root.as_deref().and_then(|s| parse_b3(s).ok()));
        let drill = a.rollback_drill_steps.len() == 4 && a.rollback_drill_steps.iter().zip(REQUIRED_ROLLBACK_DRILL_STEPS).all(|(g, w)| g == w);
        let nc = !a.non_claims.is_empty() && a.non_claims.iter().all(|s| !s.trim().is_empty() && vault::screen_no_secret(s).is_ok());
        let (ver, v_errs) = verify_rev(au);
        let (w_ok, f_ok) = (ver.as_ref().is_some_and(vault::VerifiedRevocationReceipt::covers_legacy_writer), ver.as_ref().is_some_and(vault::VerifiedRevocationReceipt::covers_legacy_forge_tokens));
        let req = ar.archival_requested;
        let checks = mcp_rows! {
            (shadow.is_some(), "shadow_parity_digest_invalid"), (q.shadow_parity_admitted, "shadow_parity_not_admitted"),
            (q.fresh_physical_hosts >= 2, "fresh_physical_hosts_below_minimum"), (q.chaoscontrol_vm_passed, "chaoscontrol_vm_not_passed"),
            (w_ok, "legacy_writer_not_revoked"), (f_ok, "legacy_forge_tokens_not_revoked"),
            (au.kiln2_epoch > au.legacy_epoch, "kiln2_epoch_not_strictly_greater"), (drill, "rollback_drill_sequence_invalid"),
            (d.deploy_tool == "onix-deploy", "deploy_tool_not_onix_deploy"), (d.deploy_branch == "main", "deploy_branch_not_main"),
            ((1..=30).contains(&d.system_claim_minutes), "system_claim_minutes_out_of_range"), (d.prev_gen_rollback_enabled, "prev_gen_rollback_disabled"),
            (!req || ar.soak_days >= 7, "archival_soak_days_below_minimum"), (!req || ar.rollback_triggers == 0, "archival_rollback_triggers_nonzero"),
            (!req || archive.is_some(), "archival_bao_root_missing_or_invalid"), (nc, "non_claims_missing_or_blank"),
        };
        let mut violation_codes: Vec<String> = checks.into_iter().filter(|(o, _)| !o).map(|(_, c)| c.into()).collect();
        for c in v_errs { if !violation_codes.iter().any(|x| x == c) { violation_codes.push(c.into()); } }
        let (phase, rev_dig) = (map_match! { req => { true => CutoverPhase::LegacyArchival, false => CutoverPhase::SingleWriterActivation } }, ver.as_ref().map(|r| r.receipt_digest));
        let p = mcp_rows! { serde_json::json!([SINGLE_WRITER_CUTOVER_SCHEMA, phase, violation_codes.is_empty(), shadow, q.shadow_parity_admitted, q.fresh_physical_hosts, q.chaoscontrol_vm_passed, rev_dig, au.legacy_epoch, au.kiln2_epoch, &d.deploy_tool, &d.deploy_branch, d.system_claim_minutes, d.prev_gen_rollback_enabled, req, ar.soak_days, ar.rollback_triggers, archive, &a.rollback_drill_steps, &violation_codes, &a.non_claims]) };
        mk! { SingleWriterCutoverVerdict { schema: SINGLE_WRITER_CUTOVER_SCHEMA.into(), phase, admitted: violation_codes.is_empty(), legacy_epoch: a.auth.legacy_epoch, kiln2_epoch: a.auth.kiln2_epoch, shadow_parity_digest: shadow, revocation_receipt_digest: rev_dig, archive_bao_root: archive, violation_codes, non_claims: a.non_claims, verdict_digest: b3(&serde_json::to_vec(&p).unwrap_or_default()) } }
    }
    pub fn describe_mcp_surface() -> McpSurfaceDescriptor {
        let rows = mcp_rows! {
            ("kiln2_status", "project_fleet_status", "Status"), ("kiln2_claims", "project_claims", "Claims"),
            ("kiln2_drain_plan", "compile_host_drain", "Drain"), ("kiln2_train_compile", "compile_merge_train", "Train"),
            ("kiln2_cockpit_envelope", proj::COCKPIT_DTO_CONTRACT_SCHEMA, "Cockpit DTO"), ("kiln2_epistemic_cockpit", proj::EPISTEMIC_COCKPIT_FRAME_SCHEMA, "Factory epistemic cockpit"), ("kiln2_rising_tide_check", proj::RISING_TIDE_MANDATE_VIEW_SCHEMA, "Rising-Tide"),
            ("kiln2_triad_status", "triad-native-status", "7 pillars"), ("kiln2_ouroboros_check", dom::OUROBOROS_CONSTITUTION_SCHEMA, "Ouroboros"),
            ("kiln2_cas_plan", dom::BAO_CAS_PLAN_SCHEMA, "16 KiB Bao CAS"), ("kiln2_rsi_gate", dom::RSI_PROMOTION_SCHEMA, "Anti-Goodhart RSI"),
            ("kiln2_cairn_build_gate", dom::CAIRN_ONLY_SELF_BUILD_SCHEMA, "Cairn self-build"), ("kiln2_ouroboros_daemon", crate::ouroboros_daemon::OUROBOROS_DAEMON_CYCLE_SCHEMA, "Ouroboros daemon"),
            ("kiln2_review_inversion_gate", crate::ouroboros_daemon::REVIEW_INVERSION_SCHEMA, "Review inversion"), ("kiln2_cutover_gate", SINGLE_WRITER_CUTOVER_SCHEMA, "Single-writer cutover"),
        };
        mk! { McpSurfaceDescriptor { schema: "kiln2.mcp-surface.v1".into(), tools: rows.into_iter().map(|(n, b, d)| mk! { McpToolDescriptor { name: n.into(), read_only: true, backed_by: b.into(), description: d.into() } }).collect() } }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_aspen_actors::SdlcDataspaceActor;
    use kiln_domain::{
        BaoCasError, OUROBOROS_CONSTITUTION_SCHEMA, OuroborosDecision, REQUIRED_MUTANT_KILL_BPS,
        RSI_PROMOTION_SCHEMA,
    };
    use kiln_projections::{
        COCKPIT_DTO_SCHEMA_BLAKE3, RISING_TIDE_MANDATE_VIEW_SCHEMA, RisingTideViolationCode,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn test_snap(c: &str) -> Result<SdlcDataspaceSnapshot, CliError> {
        Ok(SdlcDataspaceActor::new(c, "kiln2-cli-test", 1)?.snapshot())
    }
    fn run_status(c: &str) -> Result<proj::FleetStatusView, CliError> {
        Ok(proj::project_fleet_status(&test_snap(c)?, &[], &[]))
    }
    fn run_claims(c: &str) -> Result<proj::ClaimsSummaryView, CliError> {
        Ok(proj::project_claims(&test_snap(c)?))
    }
    fn run_cockpit_envelope(c: &str) -> Result<proj::CockpitSnapshotEnvelope, CliError> {
        Ok(proj::project_cockpit_envelope(
            &test_snap(c)?,
            &[],
            &[],
            &[],
        ))
    }
    fn run_triad_status(c: &str) -> Result<TriadStatusReport, CliError> {
        Ok(triad_status_from_snap(&test_snap(c)?))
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
        assert_eq!(triad.bao_chunk_bytes, BAO_CHUNK_BYTES);
        assert_eq!(triad.aspen_partitions.len(), 4);
        assert_eq!(triad.lattice_workflows.len(), 9);
        let mcp = describe_mcp_surface();
        assert_eq!(mcp.tools.len(), 15);
        assert!(mcp.tools.iter().all(|t| t.read_only));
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
        assert!(plan.require_signed_pull);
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
    fn rising_tide_check_passes_and_denies_cassette_and_bash() -> TestResult {
        let proj = run_rising_tide_check(RisingTideCheckArgs {
            subject_id: "onix-prod".to_owned(),
            profile: RisingTideProfileArg::FleetMultiHost,
            min_hosts: 2,
            stage_provenance: StageProvenanceArg::FreshPhysicalHost,
            hosts: vec![
                "aspen1=10.42.0.11".to_owned(),
                "aspen2=10.42.0.12".to_owned(),
            ],
            non_claims: vec!["two-host check does not prove WAN failover".to_owned()],
            executables: vec!["kiln2".to_owned()],
        })?;
        assert!(proj.promoted);
        assert_eq!(proj.schema, RISING_TIDE_MANDATE_VIEW_SCHEMA);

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
        assert!(
            cassette
                .verdict
                .has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
        );
        Ok(())
    }

    #[test]
    fn ouroboros_rsi_and_cairn_gates_admit_clean_and_deny_violations() -> TestResult {
        let common = OuroborosGateCommon {
            channel: "ouroboros/cairn-fix-views".to_owned(),
            trusted_gen: Blake3Hex64::hash_bytes(b"gen-1").to_wire(),
            candidate_gen: Blake3Hex64::hash_bytes(b"gen-2").to_wire(),
            changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
            differential_parity_passed: true,
            rising_tide_promoted: true,
        };
        let ov = run_ouroboros_check(OuroborosCheckArgs {
            incident_fingerprint: None,
            common: common.clone(),
            prior_attempts: 0,
            tcb_approval: TcbApprovalArg::None,
            oracle_receipt: None,
        })?;
        assert_eq!(ov.schema, OUROBOROS_CONSTITUTION_SCHEMA);
        assert_eq!(ov.decision, OuroborosDecision::AutonomousMergeAdmitted);

        let stage = Blake3Hex64::hash_bytes(b"stage-fixed-point").to_wire();
        let rv = run_rsi_gate(RsiGateArgs {
            campaign_tag: "rsi-01".to_owned(),
            common: common.clone(),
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
        })?;
        assert_eq!(rv.schema, RSI_PROMOTION_SCHEMA);
        assert!(rv.promoted);

        let cv = run_cairn_build_gate(CairnBuildGateArgs {
            change_id: "fix-views".to_owned(),
            common,
            cairn_receipt: Blake3Hex64::hash_bytes(b"cairn-receipt").to_wire(),
            footprint: vec!["crates/kiln-projections/".to_owned()],
            prior_attempts: 0,
            merge_safety_passed: true,
            contracts_verified: true,
        })?;
        assert!(cv.admitted);
        Ok(())
    }

    fn clean_cutover_args() -> Result<CutoverGateArgs, Box<dyn Error>> {
        let rcpt = vault::tests::valid_test_revocation_receipt();
        Ok(CutoverGateArgs {
            qual: CutoverQualificationArgs {
                shadow_parity_digest: Blake3Hex64::hash_bytes(b"shadow-parity-phase2").to_wire(),
                shadow_parity_admitted: true,
                fresh_physical_hosts: 2,
                chaoscontrol_vm_passed: true,
            },
            auth: CutoverAuthorityArgs {
                legacy_writer_revoked: false,
                legacy_forge_tokens_revoked: false,
                legacy_epoch: 10,
                kiln2_epoch: 11,
                revocation_receipt_json: Some(serde_json::to_string(&rcpt)?),
                revocation_receipt_path: None,
                vault_pubkey: Some(vault::tests::TEST_VAULT_PUBKEY_HEX.to_owned()),
                vault_endpoint: None,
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
                "cutover gate verifies signed aspen-vault receipts and does not probe host kernels"
                    .to_owned(),
            ],
        })
    }

    #[test]
    fn cutover_gate_admits_verified_vault_receipt_and_archival_deterministically() -> TestResult {
        let first = run_cutover_gate(clean_cutover_args()?);
        let second = run_cutover_gate(clean_cutover_args()?);
        assert_eq!(first, second);
        assert_eq!(first.schema, SINGLE_WRITER_CUTOVER_SCHEMA);
        assert_eq!(first.phase, CutoverPhase::SingleWriterActivation);
        assert!(
            first.admitted,
            "unexpected violations: {:?}",
            first.violation_codes
        );
        assert!(first.revocation_receipt_digest.is_some());

        let mut archival = clean_cutover_args()?;
        archival.archival.archival_requested = true;
        archival.archival.soak_days = 7;
        archival.archival.rollback_triggers = 0;
        archival.archival.archive_bao_root =
            Some(Blake3Hex64::hash_bytes(b"legacy-kiln-archive-16kib-bao").to_wire());
        let arch_verdict = run_cutover_gate(archival);
        assert!(arch_verdict.admitted);
        assert_eq!(arch_verdict.phase, CutoverPhase::LegacyArchival);
        assert_ne!(first.verdict_digest, arch_verdict.verdict_digest);
        Ok(())
    }

    fn assert_cutover_denied(mutate: fn(&mut CutoverGateArgs), code: &str) -> TestResult {
        let mut args = clean_cutover_args()?;
        mutate(&mut args);
        let v = run_cutover_gate(args);
        assert!(!v.admitted, "expected denial for {code}");
        assert!(
            v.violation_codes.iter().any(|c| c == code),
            "expected {code} in {:?}",
            v.violation_codes
        );
        Ok(())
    }

    #[test]
    fn negative_deny_cutover_gate_rejects_raw_booleans_unverified_receipt_epoch_mismatch_and_vault_unavailable()
    -> TestResult {
        assert_cutover_denied(
            |a| {
                a.auth.legacy_writer_revoked = true;
                a.auth.legacy_forge_tokens_revoked = true;
                a.auth.revocation_receipt_json = None;
                a.auth.vault_pubkey = None;
            },
            "revocation_receipt_unverified",
        )?;
        assert_cutover_denied(
            |a| {
                a.auth.revocation_receipt_json = None;
                a.auth.vault_endpoint = Some("https://127.0.0.1:1".to_owned());
            },
            "vault_unavailable",
        )?;
        assert_cutover_denied(|a| a.auth.legacy_epoch = 9, "revocation_epoch_mismatch")?;
        assert_cutover_denied(
            |a| {
                a.auth.vault_pubkey = Some(Blake3Hex64::hash_bytes(b"wrong-vault-key").to_hex());
            },
            "revocation_receipt_unverified",
        )?;
        assert_cutover_denied(
            |a| {
                a.auth.vault_pubkey = Some("ghp_1234567890abcdef1234567890abcdef1234".to_owned());
            },
            "secret_screen_violation",
        )?;
        assert_cutover_denied(
            |a| a.auth.kiln2_epoch = a.auth.legacy_epoch,
            "kiln2_epoch_not_strictly_greater",
        )?;
        assert_cutover_denied(
            |a| a.deploy.deploy_tool = "switch-to-configuration".to_owned(),
            "deploy_tool_not_onix_deploy",
        )?;
        assert_cutover_denied(
            |a| a.rollback_drill_steps.reverse(),
            "rollback_drill_sequence_invalid",
        )?;
        assert_cutover_denied(|a| a.non_claims.clear(), "non_claims_missing_or_blank")?;
        Ok(())
    }

    #[test]
    fn cairn_budget_classifies_ready_and_split_recommended() -> TestResult {
        let ready = run_cairn_budget(&CairnBudgetArgs {
            tasks: 6,
            crates: 4,
            est_secs: 240,
        });
        assert_eq!(ready.schema, "kiln2.cairn-budget.v1");
        assert!(ready.single_worker_ready);
        assert_eq!(
            ready.verdict,
            lat::speculative_dispatch::CairnBudgetVerdict::SingleWorkerReady
        );
        let ready_json: serde_json::Value = serde_json::to_value(&ready)?;
        assert_eq!(ready_json["verdict"], "single_worker_ready");

        let split = run_cairn_budget(&CairnBudgetArgs {
            tasks: 14,
            crates: 8,
            est_secs: 600,
        });
        assert_eq!(split.schema, "kiln2.cairn-budget.v1");
        assert!(!split.single_worker_ready);
        assert_eq!(
            split.verdict,
            lat::speculative_dispatch::CairnBudgetVerdict::SplitRecommended {
                suggested_slices: 4,
                reason: "unchecked_tasks_exceeds_budget",
            }
        );
        let split_json: serde_json::Value = serde_json::to_value(&split)?;
        assert_eq!(
            split_json["verdict"]["split_recommended"]["suggested_slices"],
            4
        );
        Ok(())
    }

    #[test]
    fn oracle_receipt_seals_for_ouroboros_check_and_rejects_any_tampered_field() -> TestResult {
        let common = OuroborosGateCommon {
            channel: "ouroboros/cairn-oracle-wire".to_owned(),
            trusted_gen: Blake3Hex64::hash_bytes(b"oracle-gen-1").to_wire(),
            candidate_gen: Blake3Hex64::hash_bytes(b"oracle-gen-2").to_wire(),
            changed: vec!["crates/kiln-projections/src/views.rs".to_owned()],
            differential_parity_passed: true,
            rising_tide_promoted: true,
        };
        let sealed = run_oracle_receipt(OracleReceiptArgs {
            suite: "kiln2.flight-replay-gate.v1".to_owned(),
            seeds: 5,
            ops: 4200,
            dst_passed: true,
            turns: 72,
        });
        let sealed_json = serde_json::to_string(&sealed)?;
        let check_with = |receipt_arg: String| {
            run_ouroboros_check(OuroborosCheckArgs {
                incident_fingerprint: None,
                common: common.clone(),
                prior_attempts: 0,
                tcb_approval: TcbApprovalArg::None,
                oracle_receipt: Some(receipt_arg),
            })
        };

        let admitted = check_with(sealed_json)?;
        assert_eq!(
            admitted.decision,
            OuroborosDecision::AutonomousMergeAdmitted
        );

        let mut tampered_cases = Vec::new();
        let mut t1 = sealed.clone();
        t1.oracle_suite_id.push_str("-tampered");
        tampered_cases.push(("oracle_suite_id", t1));
        let mut t2 = sealed.clone();
        t2.seeds_executed += 1;
        tampered_cases.push(("seeds_executed", t2));
        let mut t3 = sealed.clone();
        t3.ops_verified += 1;
        tampered_cases.push(("ops_verified", t3));
        let mut t4 = sealed.clone();
        t4.multiraft_dst_passed = false;
        tampered_cases.push(("multiraft_dst_passed", t4));
        let mut t5 = sealed.clone();
        t5.replay_turns_verified += 1;
        tampered_cases.push(("replay_turns_verified", t5));
        let mut t6 = sealed;
        t6.receipt_digest = Blake3Hex64::hash_bytes(b"forged-oracle-digest");
        tampered_cases.push(("receipt_digest", t6));

        for (field, tampered) in tampered_cases {
            let res = check_with(serde_json::to_string(&tampered)?);
            assert!(
                matches!(
                    res,
                    Err(CliError::Ouroboros(
                        dom::OuroborosError::InvalidOracleReceipt(_)
                    ))
                ),
                "expected tampered `{field}` to be rejected fail-closed, got {res:?}"
            );
        }
        Ok(())
    }
}
