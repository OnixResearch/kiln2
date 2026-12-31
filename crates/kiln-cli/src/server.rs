//! Durable Aspen Multi-Raft (`molten-raft-runtime`) & mutual-authenticated Iroh QUIC (`molten-fabric-transport`) edge.
// r[impl kiln2.triad_native.live_fleet_cli_transport]
// r[impl kiln2.triad_native.live_molten_raft_and_fabric_edge]
// r[impl kiln2.triad_native.epistemic_cockpit_factory_projection]
// r[impl kiln2.triad_native.single_operator_tcb_steering_surface]
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Component, Path};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bounded_http_core as http;
use clap::{Args, ValueEnum};
use kiln_aspen_actors as asp;
use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRequest, ClaimScope, DirectLanIrohUri,
    HolderId, MAX_WHOLE_REPO_LEASE_MS, MergeGateVerdict, MergeTrainEntry, MergeTrainInput,
    NegativeDenyReceipt, PinnedTrustRoot, ProofCertReceipt, VeinDriftFinding,
    claims::MAX_NARROW_LEASE_MS, evaluate_merge_gate, has_forbidden_control_byte,
};
use kiln_forge_github::{validate_repo_name, verify_webhook_signature};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, TableError,
};
use serde::{Deserialize, Serialize};

use crate::commands::{
    CliError, aliases, cgetters, cli_args, consts, copy_enum, def_fns, dto, getters, guard_all,
    map_match, mk, parse_b3, plain_struct,
};
use crate::iroh_transport::{
    self as iroh_tx, InboundIrohCall, IrohAlpn, IrohRaftRequest, IrohRaftResponse,
    IrohRuntimeHandle,
};
use crate::mcp::{McpTrustDomain, has_secret, verify_scoped_cap_token};

type Res<T> = Result<T, CliError>;
aliases! { Snap = asp::SdlcDataspaceSnapshot, Env = RedbRaftSnapshotEnvelope, Rtr = asp::SdlcPartitionRouter, PFrame = asp::PartitionTransportFrame, Stream = proj::CockpitProjectionStream, SFrame = proj::CockpitStreamFrame, Cfg = FleetServerConfig, Eps = LiveEndpoints, HttpReq = Result<ParsedReq, (u16, String)> }
consts! {
    pub MAX_FLEET_HTTP_BYTES: u64 = 262_144, MAX_STATIC_ASSET_BYTES: u64 = 33_554_432,
    pub MOLTEN_RAFT_RUNTIME_SCHEMA: &str = "molten-raft-runtime.edge.v1",
    pub MOLTEN_FABRIC_TRANSPORT_SCHEMA: &str = "molten-fabric-transport.iroh-quic.v1",
    pub OPERATOR_STEERING_SCHEMA: &str = "kiln2.operator-steering-receipt.v1",
    pub PRESERVES_ASSERTION_EVENT_SCHEMA: &str = "kiln2.preserves-assertion-event.v1",
    pub FLIGHT_RECORDER_CAPSULE_SCHEMA: &str = "kiln2.flight-recorder-capsule.v1",
    pub FLIGHT_RECORDER_REPLAY_SCHEMA: &str = "kiln2.flight-recorder-replay.v1",
    pub CAS_ROOTS_SCHEMA: &str = "kiln2.cas-roots.v1",
    pub SCOPE_LATTICE_APPROVALS: &str = "steering:lattice_approvals_decide",
    pub SCOPE_LATTICE_ORCH: &str = "steering:lattice_orchestration_approve",
    pub SCOPE_MANTLE_ROLLBACK: &str = "steering:mantle_generation_rollback",
    RUNTIME_NC: &str = "verified Redb Multi-Raft projection does not grant write authority",
    REDB_HARD_STATE_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_hard_state"),
    REDB_RAFT_LOG_TABLE: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("kiln2_raft_log"),
    REDB_PROJECTS_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_projects"),
    REDB_TRACE_LOG_TABLE: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("kiln2_trace_log"),
    REDB_CAS_BLOCKS_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_cas_blocks"),
}
copy_enum! {
    pub RaftStorageBackend { Redb, Sqlite, InMemoryEphemeral }
    pub QuorumStatus { Healthy, Lost }
    pub PeerTransportProtocol { IrohQuicMutualAuth, RawTcp, Unauthenticated }
    pub ApprovalDecision { Approve, Reject }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    #[default]
    Leader,
    Follower,
    Witness,
}
cli_args! {
    LiveEndpoints { #[arg(long, global = true)] aspen_endpoint: Option<String>, #[arg(long, global = true)] lattice_endpoint: Option<String>, #[arg(long, global = true)] fabric_peer: Option<String>, #[arg(long, global = true)] authority_response_path: Option<String> }
    FleetServerConfig { #[arg(long, default_value = "127.0.0.1:0")] bind: String, #[arg(long, default_value_t = 1)] generation: u64, #[arg(long, default_value_t = 1)] max_requests: usize, #[arg(long)] shadow_readonly: bool, #[arg(long)] redb_snapshot_path: Option<String>, #[arg(long)] redb_db_path: Option<String>, #[arg(long)] peer_trust_root: Option<String>, #[arg(long)] local_node_id: Option<String>, #[arg(long)] leadership_transfer_path: Option<String>, #[arg(long = "replication-peer")] replication_peers: Vec<String>, #[arg(long)] replication_bind: Option<String>, #[arg(long)] github_webhook_secret_path: Option<String>, #[arg(long, value_enum, default_value_t = NodeRole::Leader)] role: NodeRole, #[arg(long)] cockpit_web_dir: Option<String>, #[arg(long)] cas_dir: Option<String>, #[arg(long, default_value_t = 0)] auto_elect_timeout_ms: u64, #[arg(long)] iroh_secret_key_file: Option<String>, #[arg(long)] iroh_bind: Option<String>, #[arg(long = "iroh-peer")] iroh_peers: Vec<String>, #[arg(long, value_enum, default_value_t = iroh_tx::IrohTlsKexPolicyArg::HybridPqPreferred)] iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg, #[arg(long)] local_write_token_file: Option<String> }
}
impl LiveEndpoints {
    cgetters! { pub fn is_live(&self) -> bool { self.aspen_endpoint.is_some() || self.lattice_endpoint.is_some() || self.fabric_peer.is_some() } }
}
dto! {
    pub RedbHardState { pub term: u64, #[serde(default, skip_serializing_if = "Option::is_none")] pub voted_for: Option<String>, pub commit_index: u64, pub applied_index: u64, pub prevote_enabled: bool, pub transfer_leadership_supported: bool, pub storage_backend: RaftStorageBackend, pub quorum: QuorumStatus, #[serde(default = "default_term_one")] pub current_term: u64, #[serde(default, skip_serializing_if = "Option::is_none")] pub leader_id: Option<String>, #[serde(default)] pub leader_lease_until_ms: u64 }
    pub EnrolledProject { pub repo: String, pub vcs: String, pub default_branch: String, #[serde(default)] pub claim_units: Vec<String>, #[serde(default)] pub cairn_enabled: bool, #[serde(default)] pub vein_octet_enabled: bool, #[serde(default)] pub mneme_enabled: bool, #[serde(default)] pub mantle_native: bool, #[serde(default, skip_serializing_if = "Option::is_none")] pub tier: Option<String> }
    pub VerifiedForgeEvent { pub delivery_id: String, pub event: String, pub repo: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub action: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub pr_number: Option<u64>, #[serde(default, skip_serializing_if = "Option::is_none")] pub head_sha: Option<String>, pub payload_blake3: Blake3Hex64 }
    pub RedbRaftSnapshotEnvelope { pub schema: String, pub cluster_id: String, pub generation: u64, pub leader_node_id: String, pub hard_state: RedbHardState, pub log_digest: Blake3Hex64, pub snapshot_blake3: Blake3Hex64, pub snapshot: Snap, pub non_claims: Vec<String>, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub projects: BTreeMap<String, EnrolledProject>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub forge_events: Vec<VerifiedForgeEvent>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub compiled_workflows: Vec<lat::CompiledWorkflow>, #[serde(default)] pub ext_sequence: u64, #[serde(default)] pub max_claim_id_issued: u64, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub state_roots: BTreeMap<String, String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub last_trace_turn: Option<TraceTurnRecord> }
    pub MergeVerdictRequest { pub entry: MergeTrainEntry, #[serde(default)] pub changed_files: Vec<String>, pub octet_seams_passed: bool, #[serde(default)] pub drift_findings: Vec<VeinDriftFinding>, #[serde(default)] pub proof_receipts: Vec<ProofCertReceipt>, #[serde(default)] pub negative_deny_receipts: Vec<NegativeDenyReceipt>, pub non_claims: Vec<String> }
    pub TransferLeadershipReceipt { pub from_leader: String, pub to_leader: String, pub term: u64, pub commit_index: u64, pub generation: u64, pub non_claims: Vec<String> }
    pub MoltenFabricPeerConfig { pub protocol: PeerTransportProtocol, pub peer_uri: String, pub peer_trust_root_hex: String, pub local_node_id_hex: String }
    pub VerifiedRuntimeReceipt { pub schema: String, pub cluster_id: String, pub generation: u64, pub term: u64, pub commit_index: u64, pub leader_node_id: String, pub state_digest: Blake3Hex64, pub snapshot_blake3: Blake3Hex64, pub schema_blake3: String, pub non_claims: Vec<String> }
    pub LiveAuthorityResponse { pub generation: u64, pub schema_blake3: String, pub snapshot: Snap, pub frame: proj::CockpitStreamFrame, pub non_claims: Vec<String> }
    pub OperatorSteeringRequest { pub capability_token: String, pub capability_scope: String, pub target_cluster: String, pub action: OperatorSteeringAction, #[serde(default)] pub ambient_write_requested: bool, #[serde(default, skip_serializing_if = "Option::is_none")] pub requested_executable: Option<String>, pub non_claims: Vec<String> }
    pub OperatorSteeringDecision { pub schema: String, pub admitted: bool, pub cluster_id: String, pub trust_domain: McpTrustDomain, pub capability_scope: String, pub bound_digest: Blake3Hex64, pub command_argv: Vec<String>, pub nix_invocations: u8, pub external_write_count: u8, pub receipt_digest: Blake3Hex64, pub non_claims: Vec<String> }
    pub ClaimAcquireRequest { pub holder: HolderInput, pub scopes: Vec<ClaimScope>, pub lease_secs: u64, pub purpose: String, #[serde(default)] pub now_secs: Option<u64>, #[serde(default)] pub force_whole: bool, #[serde(default)] pub whole_reason: Option<String> }
    pub ClaimTouchRequest { pub claim_id: String, pub paths: Vec<String>, #[serde(default)] pub fence: Option<u64>, #[serde(default)] pub target: Option<String> }
    pub ClaimRenewRequest { pub claim_id: String, pub extra_secs: u64, #[serde(default)] pub now_secs: Option<u64>, #[serde(default)] pub fence: Option<u64> }
    pub ClaimReleaseRequest { pub claim_id: String, pub fence: u64, #[serde(default)] pub holder: Option<HolderInput> }
    pub ClaimResizeRequest { pub claim_id: String, pub scopes: Vec<ClaimScope>, #[serde(default)] pub fence: Option<u64>, #[serde(default)] pub force_whole: bool, #[serde(default)] pub whole_reason: Option<String> }
    pub ClaimMutationResponse { pub lease: ClaimLease, pub state_digest: Blake3Hex64, pub sequence: u64, pub current_fence: u64, #[serde(default)] pub redb_durable: bool, #[serde(default)] pub replicated_peers_ok: usize, #[serde(default)] pub replication_peer_count: usize }
    pub RaftVoteRequest { pub term: u64, pub candidate_id: String, pub last_log_index: u64 }
    pub RaftAppendRequest { pub term: u64, pub leader_id: String, #[serde(default)] pub prev_log_index: u64, #[serde(default)] pub entries: Vec<RedbRaftSnapshotEnvelope> }
    pub RaftSyncRootRequest { pub term: u64, pub leader_id: String, pub commit_index: u64, pub state_root: String, #[serde(default)] pub block_hashes: Vec<String>, #[serde(default)] pub blocks: Option<BTreeMap<String, Vec<u8>>> }
    pub CasStateRootManifest { pub commit_index: u64, pub term: u64, pub sequence: u64, pub projects_root: String, pub claims_root: String, pub forge_root: String, pub trace_head_hash: String, pub state_digest: Blake3Hex64 }
    pub TraceTurnRecord { pub turn_index: u64, pub commit_index: u64, pub term: u64, pub kind: String, pub pre_state_digest: Blake3Hex64, pub post_state_digest: Blake3Hex64, pub timestamp_ms: u64, pub payload_json: serde_json::Value, #[serde(default, skip_serializing_if = "String::is_empty")] pub prev_turn_hash: String, #[serde(default, skip_serializing_if = "String::is_empty")] pub turn_hash: String }
    pub FlightRecorderCapsule { pub schema: String, pub cluster: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub actor_id: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub base_envelope: Option<Env>, pub turn_count: u64, pub final_state_digest: Blake3Hex64, #[serde(default)] pub capsule_digest: String, pub turns: Vec<TraceTurnRecord> }
}
plain_struct! {
    pub MoltenRaftRuntimeEdge { cluster_id: String, min_generation: u64, last_term: u64, last_commit_index: u64, leader_node_id: Option<String>, fabric_peers: Vec<DirectLanIrohUri> }
    pub FleetTransportClient { endpoints: LiveEndpoints, min_generation: u64, last_cursor: Option<proj::CockpitStreamCursor> }
}
def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
    pub enum OperatorSteeringAction {
        LatticeApprovalDecide { approval_id: String, #[serde(alias = "proposal_blake3")] proposal_wire: String, #[serde(alias = "expected_proposal_blake3")] expected_proposal_wire: String, decision: ApprovalDecision },
        LatticeOrchestrationApprove { instance_id: String, round: u32, #[serde(alias = "event_head_blake3")] event_head_wire: String, #[serde(alias = "expected_event_head_blake3")] expected_event_head_wire: String },
        MantleGenerationRollback { host: String, #[serde(alias = "previous_generation_blake3")] previous_generation_wire: String, #[serde(alias = "expected_generation_blake3")] expected_generation_wire: String },
    }
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(untagged)] pub enum HolderInput { Structured(HolderId), Label(String) }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct EnrollBatch { #[serde(default)] schema_version: Option<String>, projects: Vec<EnrolledProject> }
    #[derive(Clone, Debug, Deserialize)] #[serde(untagged)] enum EnrollRequest { Batch(EnrollBatch), Single(EnrolledProject) }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct CompiledWfReq { workflow: lat::CompiledWorkflow, non_claims: Vec<String> } #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct CairnWfReq { cairn: lat::CairnVerificationSpec, non_claims: Vec<String> } #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct MergeWfReq { merge_train: lat::MergeTrainBatchSpec, non_claims: Vec<String> } #[derive(Clone, Debug, Deserialize)] #[serde(untagged)] enum WorkflowSubmitRequest { Compiled(Box<CompiledWfReq>), Cairn(CairnWfReq), MergeTrain(MergeWfReq) }
    impl NodeRole { pub const fn as_str(self) -> &'static str { map_match! { self => { Self::Leader => "leader", Self::Follower => "follower", Self::Witness => "witness" } } } }
    const fn default_term_one() -> u64 { 1 }
    fn sync_hard_state(env: &mut Env) {
        let t = env.hard_state.term.max(env.hard_state.current_term).max(1);
        (env.hard_state.term, env.hard_state.current_term) = (t, t);
        if env.hard_state.leader_id.is_none() && !env.leader_node_id.trim().is_empty() { env.hard_state.leader_id = Some(env.leader_node_id.clone()); }
    }
    #[derive(Clone, Debug, Deserialize)] struct RaftVoteResp { term: u64, vote_granted: bool }
    #[derive(Clone, Debug, Deserialize)] struct RaftAppendErrResp { #[serde(default)] term: u64 }
    #[derive(Clone, Debug, Deserialize)] struct RaftLogPage { entries: Vec<Env> }
    struct ParsedReq { method: String, path: String, query: String, headers: BTreeMap<String, String>, body: Vec<u8>, iroh_verified: bool }
    impl ParsedReq { fn hdr(&self, name: &str) -> Option<&str> { self.headers.get(name).map(String::as_str) } }
    struct ServeState { env: Env, actor: asp::SdlcDataspaceActor, stream: Stream, last_now_ms: u64, db: Option<Database>, replicated_peers_ok: usize, seen_deliveries: BTreeSet<String>, role: NodeRole, leader_hint: Option<String>, trace_turns: Vec<TraceTurnRecord>, cas_mem: BTreeMap<String, Vec<u8>>, last_leader_contact: Instant, iroh: Option<IrohRuntimeHandle> }
    fn te(m: &str) -> CliError { CliError::Transport(m.into()) }
    fn td<E: std::fmt::Debug>(e: E) -> CliError { CliError::Transport(format!("bounded-http: {e:?}")) }
    fn opt<'a>(v: Option<&'a str>, m: &str) -> Res<&'a str> { v.ok_or_else(|| te(m)) }
    fn check_nc(nc: &[String]) -> Res<()> { guard_all! { te; (!nc.is_empty() && nc.iter().all(|s| !s.trim().is_empty() && !has_secret(s)), "non_claims missing or secret-bearing") }; Ok(()) }
    pub fn compute_redb_snapshot_blake3(snap: &Snap) -> Res<Blake3Hex64> { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(snap)?)) }
    fn projects_digest(projects: &BTreeMap<String, EnrolledProject>) -> Res<Blake3Hex64> { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(projects)?)) }
    fn effective_digest_for(actor: &asp::SdlcDataspaceActor, projects: &BTreeMap<String, EnrolledProject>, forge_events: &[VerifiedForgeEvent], workflows: &[lat::CompiledWorkflow]) -> Res<Blake3Hex64> {
        let base = actor.snapshot().state_digest;
        if projects.is_empty() && forge_events.is_empty() && workflows.is_empty() { Ok(base) } else if workflows.is_empty() { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&base, projects, forge_events))?)) } else { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&base, projects, forge_events, workflows))?)) }
    }
    fn effective_snap(actor: &asp::SdlcDataspaceActor, env: &Env) -> Res<Snap> {
        let mut s = actor.snapshot();
        s.sequence = s.sequence.saturating_add(env.ext_sequence);
        s.state_digest = effective_digest_for(actor, &env.projects, &env.forge_events, &env.compiled_workflows)?;
        Ok(s)
    }
    fn http_tok(h: &str) -> Option<&str> { h.lines().next()?.split_whitespace().nth(1) }
    fn has_forbidden_cmd(s: &str) -> bool { let l = s.to_ascii_lowercase(); matches!(l.trim(), "nix" | "sh" | "bash" | "python" | "python3") || ["nix-env", "nix-build", "nixos-rebuild", "switch-to-configuration", "/nix/store", "sqlite", "rusqlite", "libsqlite", "/bin/sh", "bash", "python3"].iter().any(|p| l.contains(p)) }
    fn check_steer_field(s: &str, m: &str) -> Res<String> { guard_all! { te; (!has_secret(s), "secret-bearing steering input rejected"), (!has_forbidden_cmd(s), "forbidden Nix, SQLite, or shell command rejected"), (!s.trim().is_empty(), m) }; Ok(s.trim().into()) }
    pub fn evaluate_operator_steering(shadow_readonly: bool, cluster_id: &str, trust_domain: McpTrustDomain, now_secs: u64, req: &OperatorSteeringRequest) -> Res<OperatorSteeringDecision> {
        guard_all! { te; (!shadow_readonly, "shadow_readonly forbids operator steering mutations"), (!req.ambient_write_requested, "ambient write authority forbidden"), (!has_secret(&req.capability_token) && !has_secret(&req.capability_scope) && !has_secret(&req.target_cluster), "secret-bearing steering input rejected") };
        if let Some(ex) = req.requested_executable.as_deref() { check_steer_field(ex, "empty requested_executable")?; }
        check_nc(&req.non_claims)?;
        guard_all! { te; (!cluster_id.trim().is_empty() && req.target_cluster == cluster_id, "steering target_cluster mismatch") };
        let (need_scope, need_exe, bound_digest, command_argv) = map_match! { &req.action => {
            OperatorSteeringAction::LatticeApprovalDecide { approval_id, proposal_wire, expected_proposal_wire, decision } => { let id = check_steer_field(approval_id, "empty approval_id")?; let (a, b) = (parse_b3(proposal_wire)?, parse_b3(expected_proposal_wire)?); guard_all! { te; (a == b, "proposal digest mismatch") }; let dec_s = map_match! { decision => { ApprovalDecision::Approve => "approve", ApprovalDecision::Reject => "reject" } }; (SCOPE_LATTICE_APPROVALS, "lattice", a, vec!["lattice".into(), "approvals".into(), "decide".into(), "--approval-id".into(), id, "--proposal-blake3".into(), a.to_wire(), "--decision".into(), dec_s.into()]) },
            OperatorSteeringAction::LatticeOrchestrationApprove { instance_id, round, event_head_wire, expected_event_head_wire } => { let id = check_steer_field(instance_id, "empty instance_id")?; guard_all! { te; (*round >= 1, "orchestration round must be >= 1") }; let (a, b) = (parse_b3(event_head_wire)?, parse_b3(expected_event_head_wire)?); guard_all! { te; (a == b, "event_head digest mismatch") }; (SCOPE_LATTICE_ORCH, "lattice", a, vec!["lattice".into(), "orchestration".into(), "approve".into(), "--instance-id".into(), id, "--round".into(), round.to_string(), "--event-head".into(), a.to_wire()]) },
            OperatorSteeringAction::MantleGenerationRollback { host, previous_generation_wire, expected_generation_wire } => { let h = check_steer_field(host, "empty rollback host")?; let (a, b) = (parse_b3(previous_generation_wire)?, parse_b3(expected_generation_wire)?); guard_all! { te; (a == b, "rollback generation digest mismatch") }; (SCOPE_MANTLE_ROLLBACK, "onix", a, vec!["onix".into(), "activate".into(), "--rollback".into(), "--host".into(), h, "--generation-blake3".into(), a.to_wire()]) },
        } };
        guard_all! { te; (req.requested_executable.as_deref().is_none_or(|e| e == need_exe), "forbidden or non-canonical steering executable"), (req.capability_scope == need_scope, "capability_scope does not match steering action") };
        verify_scoped_cap_token(&req.capability_token, trust_domain, cluster_id, now_secs, need_scope)?;
        let receipt_digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&serde_json::json!([OPERATOR_STEERING_SCHEMA, cluster_id, trust_domain, need_scope, bound_digest, &command_argv, &req.non_claims]))?);
        Ok(mk! { OperatorSteeringDecision { schema: OPERATOR_STEERING_SCHEMA.into(), admitted: true, cluster_id: cluster_id.into(), trust_domain, capability_scope: need_scope.into(), bound_digest, command_argv, nix_invocations: 0, external_write_count: 0, receipt_digest, non_claims: req.non_claims.clone() } })
    }
    pub fn run_fleet_steering_request(shadow_readonly: bool, cluster_id: &str, trust_domain: McpTrustDomain, now_secs: u64, raw_body: &[u8]) -> Res<(u16, String)> {
        guard_all! { te; (!shadow_readonly, "shadow_readonly forbids operator steering mutations"), (u64::try_from(raw_body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering request exceeds MAX_FLEET_HTTP_BYTES") };
        let body = serde_json::to_string(&evaluate_operator_steering(shadow_readonly, cluster_id, trust_domain, now_secs, &serde_json::from_slice(raw_body)?)?)?;
        guard_all! { te; (u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering response exceeds MAX_FLEET_HTTP_BYTES") };
        Ok((200, body))
    }
    impl MoltenRaftRuntimeEdge {
        pub fn new(cluster_id: &str, min_generation: u64) -> Res<Self> { guard_all! { te; (!cluster_id.trim().is_empty() && min_generation >= 1, "cluster_id and generation >= 1 required") }; Ok(mk! { Self { cluster_id: cluster_id.into(), min_generation, last_term: 0, last_commit_index: 0, leader_node_id: None, fabric_peers: Vec::new() } }) }
        pub fn admit_fabric_peer(&mut self, c: &MoltenFabricPeerConfig) -> Res<DirectLanIrohUri> {
            guard_all! { te; (c.protocol == PeerTransportProtocol::IrohQuicMutualAuth, "raw TCP or unauthenticated peer transport forbidden"), (!has_secret(&c.peer_uri) && !has_secret(&c.peer_trust_root_hex) && !has_secret(&c.local_node_id_hex), "fabric peer failed secret screen") };
            let uri = DirectLanIrohUri::parse(&c.peer_uri).map_err(|_| te("invalid Iroh QUIC URI"))?;
            PinnedTrustRoot::from_pinned_hex(&c.peer_trust_root_hex).map_err(|_| te("bad peer root"))?;
            PinnedTrustRoot::from_pinned_hex(&c.local_node_id_hex).map_err(|_| te("bad local root"))?;
            self.fabric_peers.push(uri.clone()); Ok(uri)
        }
        pub fn replay_verified_redb_snapshot(&mut self, e: &Env) -> Res<VerifiedRuntimeReceipt> {
            let hs = &e.hard_state;
            guard_all! { te; (e.schema == MOLTEN_RAFT_RUNTIME_SCHEMA, "molten-raft-runtime schema mismatch"), (hs.storage_backend == RaftStorageBackend::Redb, "only Redb durable backend permitted; SQLite/ephemeral forbidden"), (hs.prevote_enabled && hs.transfer_leadership_supported, "Raft 9.6 Pre-Vote and 3.10 TransferLeadership required"), (hs.quorum == QuorumStatus::Healthy, "Raft quorum lost"), (hs.term >= self.last_term && hs.term >= 1 && hs.commit_index >= hs.applied_index && hs.commit_index >= self.last_commit_index, "Raft hard-state regressed"), (e.generation >= self.min_generation && e.cluster_id == self.cluster_id && e.snapshot.cluster_id == self.cluster_id, "generation or cluster mismatch"), (!e.leader_node_id.trim().is_empty() && !has_secret(&e.leader_node_id), "leader_node_id invalid"), (!e.log_digest.is_repeated_byte_placeholder() && !e.snapshot_blake3.is_repeated_byte_placeholder(), "placeholder digest forbidden") };
            check_nc(&e.non_claims)?;
            guard_all! { te; (compute_redb_snapshot_blake3(&e.snapshot)? == e.snapshot_blake3, "Redb snapshot BLAKE3 verification failed") };
            (self.min_generation, self.last_term, self.last_commit_index) = (e.generation, hs.term, hs.commit_index);
            self.leader_node_id = Some(e.leader_node_id.clone());
            Ok(mk! { VerifiedRuntimeReceipt { schema: MOLTEN_RAFT_RUNTIME_SCHEMA.into(), cluster_id: e.cluster_id.clone(), generation: e.generation, term: hs.term, commit_index: hs.commit_index, leader_node_id: e.leader_node_id.clone(), state_digest: e.snapshot.state_digest, snapshot_blake3: e.snapshot_blake3, schema_blake3: proj::COCKPIT_DTO_SCHEMA_BLAKE3.into(), non_claims: e.non_claims.clone() } })
        }
        pub fn apply_leadership_transfer(&mut self, tx: &TransferLeadershipReceipt) -> Res<()> {
            check_nc(&tx.non_claims)?;
            guard_all! { te; (self.leader_node_id.as_deref() == Some(tx.from_leader.as_str()), "from_leader mismatch"), (!tx.to_leader.trim().is_empty() && tx.to_leader != tx.from_leader, "target leader invalid"), (tx.term >= self.last_term && tx.commit_index >= self.last_commit_index && tx.generation >= self.min_generation, "TransferLeadership regressed") };
            (self.last_term, self.last_commit_index, self.min_generation) = (tx.term, tx.commit_index, tx.generation);
            self.leader_node_id = Some(tx.to_leader.clone()); Ok(())
        }
        getters! { pub fn fabric_peers(&self) -> &[DirectLanIrohUri] { &self.fabric_peers } pub fn leader_node_id(&self) -> Option<&str> { self.leader_node_id.as_deref() } }
    }
    fn admit_https_url(raw: &str) -> Res<(http::CanonicalUrl, http::DestinationProfile)> {
        guard_all! { te; (!has_secret(raw), "endpoint URL failed secret screen") };
        let url = http::CanonicalUrl::parse_https(raw).map_err(td)?; let h = url.host();
        guard_all! { te; (!h.eq_ignore_ascii_case("localhost") && !h.ends_with(".localhost"), "disallowed localhost"), (!h.parse::<IpAddr>().is_ok_and(|i| http::classify_address(i) != http::AddressClass::Global), "disallowed non-global IP") };
        let d = http::DestinationProfile::new("kiln2-fleet", vec![http::HostPattern::exact(h).map_err(td)?], vec![url.port()], http::AddressPolicy::public_only()).map_err(td)?;
        http::admit_url(&url, &d).map_err(td)?; Ok((url, d))
    }
    fn profiles(destination: http::DestinationProfile) -> Res<http::RequestProfiles> {
        let n = MAX_FLEET_HTTP_BYTES;
        let dl = mk! { http::DeadlineProfile { resolve_ms: 1_000, connect_ms: 2_000, tls_ms: 2_000, first_byte_ms: 3_000, idle_ms: 3_000, body_ms: 5_000, total_ms: 8_000 } };
        let rs = mk! { http::ResourceLimits { request_body_bytes: n, wire_response_bytes: n, decoded_response_bytes: n, retained_prefix_bytes: 4_096, header_bytes: 16_384, header_count: 32, chunk_bytes: 16_384, decompression_ratio: 4, resolver_candidates: 4, connections: 2 } };
        Ok(mk! { http::RequestProfiles { destination, tls: http::TlsProfile::new("kiln2-fleet-tls13", http::TlsVersion::Tls13).map_err(td)?, redirect: http::RedirectProfile::deny().validate().map_err(td)?, deadlines: dl.validate().map_err(td)?, retry: mk! { http::RetryProfile { max_attempts: 1, delay_ms: 0 } }.validate().map_err(td)?, resources: rs.validate().map_err(td)? } })
    }
    impl FleetTransportClient {
        pub fn new(endpoints: LiveEndpoints, min_generation: u64) -> Res<Self> {
            guard_all! { te; (endpoints.is_live() && min_generation > 0, "live endpoints & generation >= 1") };
            [&endpoints.aspen_endpoint, &endpoints.lattice_endpoint].into_iter().flatten().try_for_each(|u| admit_https_url(u).map(|_| ()))?;
            if let Some(p) = &endpoints.fabric_peer { DirectLanIrohUri::parse(p).map_err(|_| te("invalid Iroh QUIC peer"))?; }
            Ok(mk! { Self { endpoints, min_generation, last_cursor: None } })
        }
        pub fn frame_request(ep: &str, path: &str, m: http::HttpMethod, op: &str, body: Vec<u8>) -> Res<http::CanonicalRequest> {
            let (url, dest) = admit_https_url(&format!("{}{path}", ep.trim_end_matches('/')))?;
            let hdr = http::PublicHeader::new("accept", "application/json").map_err(td)?;
            http::CanonicalRequest::admit(mk! { http::RequestDraft { method: m, url, public_headers: vec![hdr], secret_headers: Vec::new(), body, operation: http::OperationId::new(op).map_err(td)?, idempotency: None, profiles: profiles(dest)? } }).map_err(td)
        }
        pub fn verify_response(&mut self, cl: &str, r: &LiveAuthorityResponse) -> Res<()> {
            let p = proj::COCKPIT_DTO_SCHEMA_BLAKE3;
            guard_all! { te; (r.schema_blake3 == p && r.frame.schema_blake3 == p, "COCKPIT_DTO_SCHEMA_BLAKE3 mismatch"), (r.generation >= self.min_generation, "stale Aspen generation"), (r.snapshot.cluster_id == cl, "cluster mismatch") };
            check_nc(&r.non_claims)?; proj::verify_cockpit_stream_frame(&r.frame, self.last_cursor.as_ref())?;
            guard_all! { te; (r.snapshot.state_digest == r.frame.cursor.state_digest, "state_digest mismatch") };
            self.min_generation = r.generation; self.last_cursor = Some(r.frame.cursor.clone()); Ok(())
        }
        pub fn fetch_snapshot(&mut self, cl: &str) -> Res<Snap> {
            let ep = opt(self.endpoints.aspen_endpoint.as_deref(), "--aspen-endpoint required")?;
            let _ = Self::frame_request(ep, "/v1/snapshot", http::HttpMethod::Get, "kiln2.aspen.snapshot", vec![])?;
            if let Some(p) = self.endpoints.authority_response_path.as_deref() {
                let r: LiveAuthorityResponse = serde_json::from_str(&fs::read_to_string(p).map_err(|e| te(&e.to_string()))?)?;
                self.verify_response(cl, &r)?; return Ok(r.snapshot);
            }
            Err(te(&format!("live Iroh QUIC unavailable for `{cl}`; raw TCP/offline_snap forbidden")))
        }
    }
    pub fn validate_aspen_frame_and_project(r: &Rtr, f: &PFrame, mg: u64, snap: &Snap, wfs: &[lat::CompiledWorkflow], st: &mut Stream, md: proj::StreamResumeMode) -> Res<SFrame> {
        guard_all! { te; (f.generation >= mg.max(1), "stale Aspen generation") };
        asp::validate_partition_transport_frame(r, f)?;
        let prev = st.cursor().cloned(); let out = st.advance(md, snap, wfs, &[], &[])?;
        proj::verify_cockpit_stream_frame(&out, prev.as_ref())?; Ok(out)
    }
    pub fn run_fleet_serve_request(path: &str, r: &Rtr, f: &PFrame, mg: u64, snap: &Snap, wfs: &[lat::CompiledWorkflow], st: &mut Stream) -> Res<(u16, String)> {
        let same = st.cursor().is_some_and(|c| c.sequence == snap.sequence && c.state_digest == snap.state_digest);
        let gap_ok = st.cursor().is_some_and(|c| snap.sequence > c.sequence && snap.sequence - c.sequence <= proj::MAX_WATCH_RING_EVENTS as u64);
        let mut fresh = Stream::new();
        let (stream, md) = map_match! { (path == "/v1/cockpit/stream", same, gap_ok) => { (false, _, _) | (true, true, _) => (&mut fresh, proj::StreamResumeMode::FullResync), (true, false, true) => (st, proj::StreamResumeMode::Incremental), (true, false, false) => (st, proj::StreamResumeMode::FullResync) } };
        let prev_cur = stream.cursor().cloned();
        let pf = validate_aspen_frame_and_project(r, f, mg, snap, wfs, stream, md)?;
        let (sch, nc) = (proj::COCKPIT_DTO_SCHEMA_BLAKE3.to_owned(), vec![RUNTIME_NC.to_owned()]);
        let body = map_match! { path => {
            "/v1/health" => serde_json::to_string(&serde_json::json!({ "status": "ok", "mode": "read_only_shadow", "runtime": MOLTEN_RAFT_RUNTIME_SCHEMA, "transport": MOLTEN_FABRIC_TRANSPORT_SCHEMA, "cluster": snap.cluster_id, "schema_blake3": sch, "sequence": snap.sequence, "current_fence": snap.current_fence, "active_claim_count": snap.active_claims.len(), "merge_verdict_count": snap.merge_verdicts.len(), "compiled_workflow_count": wfs.len(), "non_claims": nc }))?,
            "/v1/snapshot" => serde_json::to_string(&mk! { LiveAuthorityResponse { generation: f.generation, schema_blake3: sch, snapshot: snap.clone(), frame: pf, non_claims: nc } })?,
            "/v1/status" => serde_json::to_string(&pf.envelope.fleet)?, "/v1/cockpit/stream" => serde_json::to_string(&pf)?, "/v1/cockpit/contract" => serde_json::to_string(&pf.envelope)?,
            "/v1/cockpit/factory" => { let inp = proj::default_factory_epistemic_input(snap); let ef = proj::project_epistemic_cockpit_frame(prev_cur.as_ref(), md, snap, wfs, &[], &[], &inp)?; proj::verify_epistemic_cockpit_frame(&ef, prev_cur.as_ref())?; serde_json::to_string(&ef)? },
            "/v1/claims" => serde_json::to_string(&proj::project_claims(snap))?,
            _ => return Err(te("unknown fleet-serve route"))
        } };
        guard_all! { te; (u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "fleet-serve response exceeds MAX_FLEET_HTTP_BYTES") };
        Ok((200, body))
    }
    fn load_verified_redb_envelope(cfg: &Cfg, eps: &Eps, cl: &str) -> Res<(Env, VerifiedRuntimeReceipt, Option<Database>)> {
        guard_all! { te; (!cfg.shadow_readonly || cl.starts_with("shadow-"), "shadow-readonly requires shadow-*"), (cfg.iroh_secret_key_file.is_some() || (cfg.iroh_bind.is_none() && cfg.iroh_peers.is_empty()), "--iroh-bind and --iroh-peer require --iroh-secret-key-file") };
        let mut edge = MoltenRaftRuntimeEdge::new(cl, cfg.generation)?;
        if let Some(peer_uri) = eps.fabric_peer.as_deref() {
            let (pt, ln) = (opt(cfg.peer_trust_root.as_deref(), "--peer-trust-root required")?, opt(cfg.local_node_id.as_deref(), "--local-node-id required")?);
            let first_pt = pt.split(',').next().unwrap_or(pt).trim();
            edge.admit_fabric_peer(&mk! { MoltenFabricPeerConfig { protocol: PeerTransportProtocol::IrohQuicMutualAuth, peer_uri: peer_uri.into(), peer_trust_root_hex: first_pt.into(), local_node_id_hex: ln.into() } })?;
        }
        let has_iroh_peers = if let Some(key_path) = cfg.iroh_secret_key_file.as_deref() {
            let _ = iroh_tx::load_secret_key_file(key_path)?;
            for raw in &cfg.iroh_peers { let _ = iroh_tx::parse_iroh_peer(raw)?; }
            !cfg.iroh_peers.is_empty()
        } else { false };
        guard_all! { te; (cfg.shadow_readonly || !edge.fabric_peers().is_empty() || has_iroh_peers, "live fleet-serve requires mutual-auth --fabric-peer or --iroh-peer Iroh QUIC URI") };
        let db = cfg.redb_db_path.as_deref().map(redb_open_or_create).transpose()?;
        let seeded = match db.as_ref().map(redb_read_current).transpose()? { Some(Some(b)) => Some(serde_json::from_slice::<Env>(&b)?), _ => None };
        let (mut env, from_db) = if let Some(e) = seeded { (e, true) } else {
            let path = opt(cfg.redb_snapshot_path.as_deref(), "durable Redb snapshot required; offline_snap forbidden")?;
            (serde_json::from_str(&fs::read_to_string(path).map_err(|e| te(&format!("Redb read failed: {e}")))?)?, false)
        };
        sync_hard_state(&mut env);
        let mut rcpt = edge.replay_verified_redb_snapshot(&env)?;
        if let Some(tp) = cfg.leadership_transfer_path.as_deref() {
            let tx: TransferLeadershipReceipt = serde_json::from_str(&fs::read_to_string(tp).map_err(|e| te(&e.to_string()))?)?;
            edge.apply_leadership_transfer(&tx)?;
            if let Some(ld) = edge.leader_node_id() { rcpt.leader_node_id = ld.into(); env.leader_node_id = ld.into(); env.hard_state.leader_id = Some(ld.into()); }
        }
        if !from_db && let Some(d) = db.as_ref() { redb_commit_envelope(d, &env, &serde_json::to_vec(&env)?)?; }
        Ok((env, rcpt, db))
    }
    fn claim_num(id: &str) -> Option<u64> { id.strip_prefix("claim-")?.parse().ok() }
    fn alt_host(real: &str, i: u8) -> &'static str { map_match! { (i, real) => { (0, "hydrate-h1") => "hydrate-h3", (0, _) => "hydrate-h1", (_, "hydrate-h2") => "hydrate-h4", _ => "hydrate-h2" } } }
    fn scope_covers(outer: &ClaimScope, inner: &ClaimScope) -> bool { outer.target == inner.target && (outer.is_whole_target() || outer.unit == inner.unit || inner.unit.strip_prefix(outer.unit.as_str()).is_some_and(|r| r.starts_with('/'))) }
    fn status_reason(code: u16) -> &'static str { map_match! { code => { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 409 => "Conflict", 413 => "Payload Too Large", 500 => "Internal Server Error", 503 => "Service Unavailable", _ => "Error" } } }
    fn ct_eq(a: &str, b: &str) -> bool { let (ab, bb) = (a.as_bytes(), b.as_bytes()); ab.len() == bb.len() && ab.iter().zip(bb).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }
    fn peer_id_matches(expected_csv: &str, got: &str) -> bool { expected_csv.split(',').map(str::trim).filter(|s| !s.is_empty()).any(|p| ct_eq(got, p)) }
    fn require_peer_auth(cfg: &Cfg, req: &ParsedReq, unset_code: u16, bad_code: u16) -> Result<(), (u16, String)> {
        if req.iroh_verified { return Ok(()); }
        let Some(expected) = cfg.peer_trust_root.as_deref().filter(|s| !s.trim().is_empty()) else { return Err(http_err(unset_code, "peer_trust_root unconfigured")); };
        if !req.hdr("x-kiln2-peer-id").is_some_and(|got| peer_id_matches(expected, got)) { return Err(http_err(bad_code, "missing or invalid X-Kiln2-Peer-Id")); }
        Ok(())
    }
    fn require_local_write_auth(cfg: &Cfg, req: &ParsedReq) -> Result<(), (u16, String)> {
        let Some(path) = cfg.local_write_token_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) else { return Ok(()); };
        let raw = fs::read_to_string(path).map_err(|_| http_err(503, "local write token file unavailable"))?;
        let exp = raw.trim(); if exp.is_empty() { return Err(http_err(503, "local write token file empty")); }
        let got = req.hdr("authorization").and_then(|v| v.split_once(' ')).filter(|(s, _)| s.eq_ignore_ascii_case("bearer")).map(|(_, t)| t.trim());
        if got.is_some_and(|t| ct_eq(exp, t)) { Ok(()) } else { Err(http_err(401, "missing or invalid Authorization Bearer token")) }
    }
    fn total_replication_peers(cfg: &Cfg, st: &ServeState) -> usize {
        if let Some(iroh) = st.iroh.as_ref() && !iroh.peers().is_empty() { iroh.peers().len() } else { cfg.replication_peers.len() }
    }
    fn not_leader_err(st: &ServeState) -> (u16, String) {
        let lid = st.env.hard_state.leader_id.as_deref().or_else(|| (!st.env.leader_node_id.trim().is_empty()).then_some(st.env.leader_node_id.as_str()));
        (503, serde_json::json!({ "error": "not_leader", "role": st.role.as_str(), "current_term": st.env.hard_state.current_term, "leader_id": lid, "leader_hint": st.leader_hint.as_deref().or(lid) }).to_string())
    }
    fn parse_strict_hex64(raw: &str) -> Result<String, (u16, String)> { if raw.len() == 64 && Blake3Hex64::parse(raw).is_ok() { Ok(raw.to_owned()) } else { Err(http_err(400, "invalid 64-hex BLAKE3 digest")) } }
    fn cas_dir_write_atomic(cas_dir: &str, hex: &str, bytes: &[u8]) -> Res<()> {
        let dir = Path::new(cas_dir);
        fs::create_dir_all(dir).map_err(|e| te(&format!("cas_dir mkdir failed: {e}")))?;
        let target = dir.join(hex);
        if target.exists() { return Ok(()); }
        let tmp = dir.join(format!(".{hex}.tmp.{}", std::process::id()));
        fs::write(&tmp, bytes).map_err(|e| te(&format!("cas_dir temp write failed: {e}")))?;
        if let Ok(m) = fs::metadata(&tmp) { let mut p = m.permissions(); p.set_readonly(true); let _ = fs::set_permissions(&tmp, p); }
        fs::rename(&tmp, &target).map_err(|e| { let _ = fs::remove_file(&tmp); te(&format!("cas_dir atomic rename failed: {e}")) })
    }
    fn cas_put_bytes(db: Option<&Database>, cas_dir: Option<&str>, bytes: &[u8]) -> Res<(String, bool)> {
        let (hex, mut already) = (Blake3Hex64::hash_bytes(bytes).to_hex(), false);
        if let Some(d) = db {
            let present = d.begin_read().ok().and_then(|r| r.open_table(REDB_CAS_BLOCKS_TABLE).ok()).and_then(|t| t.get(hex.as_str()).ok()).flatten().is_some();
            if present { already = true; } else {
                let wtx = d.begin_write().map_err(|e| te(&format!("redb cas write tx: {e}")))?;
                { wtx.open_table(REDB_CAS_BLOCKS_TABLE).map_err(|e| te(&format!("redb cas table: {e}")))?.insert(hex.as_str(), bytes).map_err(|e| te(&format!("redb cas put: {e}")))?; }
                wtx.commit().map_err(|e| te(&format!("redb cas commit: {e}")))?;
            }
        }
        if let Some(dir) = cas_dir.map(str::trim).filter(|s| !s.is_empty()) {
            if db.is_none() && Path::new(dir).join(&hex).is_file() { already = true; }
            cas_dir_write_atomic(dir, &hex, bytes)?;
        }
        Ok((hex, already))
    }
    fn cas_get_bytes(db: Option<&Database>, cas_dir: Option<&str>, hex64: &str) -> Res<Option<Vec<u8>>> {
        guard_all! { te; (hex64.len() == 64 && Blake3Hex64::parse(hex64).is_ok(), "invalid 64-hex BLAKE3 digest") };
        let mut found = None;
        if let Some(d) = db {
            let rtx = d.begin_read().map_err(|e| te(&format!("redb cas read tx: {e}")))?;
            match rtx.open_table(REDB_CAS_BLOCKS_TABLE) {
                Ok(t) => { found = t.get(hex64).map_err(|e| te(&format!("redb cas get: {e}")))?.map(|g| g.value().to_vec()); }
                Err(TableError::TableDoesNotExist(_)) => {}
                Err(e) => return Err(te(&format!("redb cas table: {e}"))),
            }
        }
        if found.is_none() && let Some(dir) = cas_dir.map(str::trim).filter(|s| !s.is_empty()) {
            let p = Path::new(dir).join(hex64);
            if p.is_file() { found = Some(fs::read(&p).map_err(|e| te(&format!("cas_dir read failed: {e}")))?); }
        }
        if let Some(bytes) = found {
            guard_all! { te; (Blake3Hex64::hash_bytes(&bytes).to_hex() == hex64, "CAS block BLAKE3 verification failed") };
            return Ok(Some(bytes));
        }
        Ok(None)
    }
    fn cas_put_state(db: Option<&Database>, cas_mem: &mut BTreeMap<String, Vec<u8>>, cas_dir: Option<&str>, bytes: &[u8]) -> Res<(String, bool)> {
        let (hex, mut already) = cas_put_bytes(db, cas_dir, bytes)?;
        if db.is_none() { already = cas_mem.insert(hex.clone(), bytes.to_vec()).is_some() || already; }
        Ok((hex, already))
    }
    fn cas_get_state(st: &ServeState, cas_dir: Option<&str>, hex64: &str) -> Res<Option<Vec<u8>>> {
        if let Some(bytes) = cas_get_bytes(st.db.as_ref(), cas_dir, hex64)? { return Ok(Some(bytes)); }
        if let Some(bytes) = st.cas_mem.get(hex64) {
            guard_all! { te; (Blake3Hex64::hash_bytes(bytes).to_hex() == hex64, "CAS block BLAKE3 verification failed") };
            return Ok(Some(bytes.clone()));
        }
        Ok(None)
    }
    fn cas_block_count(st: &ServeState) -> u64 {
        st.db.as_ref().map_or_else(|| u64::try_from(st.cas_mem.len()).unwrap_or(u64::MAX), |d| d.begin_read().ok().and_then(|r| r.open_table(REDB_CAS_BLOCKS_TABLE).ok()).and_then(|t| t.len().ok()).unwrap_or(0))
    }
    fn current_trace_head<'a>(turns: &'a [TraceTurnRecord], env: &'a Env) -> &'a str {
        turns.last().map(|t| t.turn_hash.as_str()).filter(|s| !s.is_empty()).or_else(|| env.state_roots.get("trace_head_hash").map(String::as_str).filter(|s| !s.is_empty())).unwrap_or("genesis")
    }
    fn persist_state_cas_blocks(db: Option<&Database>, cas_mem: &mut BTreeMap<String, Vec<u8>>, cas_dir: Option<&str>, env: &mut Env, snap: &Snap, trace_head: &str) -> Res<()> {
        let (projects_root, _) = cas_put_state(db, cas_mem, cas_dir, &serde_json::to_vec(&env.projects)?)?;
        let (claims_root, _) = cas_put_state(db, cas_mem, cas_dir, &serde_json::to_vec(&snap.active_claims)?)?;
        let (forge_root, _) = cas_put_state(db, cas_mem, cas_dir, &serde_json::to_vec(&env.forge_events)?)?;
        let manifest = mk! { CasStateRootManifest { commit_index: env.hard_state.commit_index, term: env.hard_state.current_term.max(env.hard_state.term), sequence: snap.sequence, projects_root: projects_root.clone(), claims_root: claims_root.clone(), forge_root: forge_root.clone(), trace_head_hash: trace_head.to_owned(), state_digest: snap.state_digest } };
        let (state_root, _) = cas_put_state(db, cas_mem, cas_dir, &serde_json::to_vec(&manifest)?)?;
        for (k, v) in [("projects_root", projects_root), ("claims_root", claims_root), ("forge_root", forge_root), ("state_root", state_root), ("trace_head_hash", trace_head.to_owned())] { env.state_roots.insert(k.into(), v); }
        Ok(())
    }
    fn canonical_turn_bytes(rec: &TraceTurnRecord) -> Res<Vec<u8>> { let mut c = rec.clone(); c.turn_hash.clear(); Ok(serde_json::to_vec(&c)?) }
    fn redb_read_traces(db: Option<&Database>) -> Res<Vec<TraceTurnRecord>> {
        let Some(d) = db else { return Ok(Vec::new()); };
        let rtx = d.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?;
        let t = match rtx.open_table(REDB_TRACE_LOG_TABLE) { Ok(t) => t, Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()), Err(e) => return Err(te(&format!("redb trace_log: {e}"))) };
        let mut out = Vec::new();
        for item in t.iter().map_err(|e| te(&format!("redb trace iter: {e}")))? { let (_, v) = item.map_err(|e| te(&format!("redb trace entry: {e}")))?; out.push(serde_json::from_slice::<TraceTurnRecord>(v.value())?); }
        out.sort_by_key(|r| r.turn_index); Ok(out)
    }
    fn redb_append_trace(db: Option<&Database>, rec: &TraceTurnRecord) -> Res<()> {
        let Some(d) = db else { return Ok(()); };
        let bytes = serde_json::to_vec(rec)?;
        let wtx = d.begin_write().map_err(|e| te(&format!("redb write tx: {e}")))?;
        { wtx.open_table(REDB_TRACE_LOG_TABLE).map_err(|e| te(&format!("redb trace_log: {e}")))?.insert(rec.turn_index, bytes.as_slice()).map_err(|e| te(&format!("redb trace put: {e}")))?; }
        wtx.commit().map_err(|e| te(&format!("redb trace commit: {e}")))
    }
    fn record_trace_turn(st: &mut ServeState, cas_dir: Option<&str>, kind: &str, pre_post: (Blake3Hex64, Blake3Hex64), timestamp_ms: u64, payload_json: serde_json::Value) -> Result<(), (u16, String)> {
        let turn_index = u64::try_from(st.trace_turns.len()).unwrap_or(u64::MAX).saturating_add(1);
        let prev_turn_hash = st.trace_turns.last().map(|t| t.turn_hash.as_str()).filter(|s| !s.is_empty()).unwrap_or("genesis").to_owned();
        let mut rec = mk! { TraceTurnRecord { turn_index, commit_index: st.env.hard_state.commit_index.saturating_add(1), term: st.env.hard_state.current_term, kind: kind.into(), pre_state_digest: pre_post.0, post_state_digest: pre_post.1, timestamp_ms, payload_json, prev_turn_hash, turn_hash: String::new() } };
        let canon = canonical_turn_bytes(&rec).map_err(|e| http_err(500, &e.to_string()))?;
        let (hex, _) = cas_put_state(st.db.as_ref(), &mut st.cas_mem, cas_dir, &canon).map_err(|e| http_err(500, &e.to_string()))?;
        rec.turn_hash = format!("b3:{hex}");
        redb_append_trace(st.db.as_ref(), &rec).map_err(|e| http_err(500, &e.to_string()))?;
        st.trace_turns.push(rec); Ok(())
    }
    fn redb_open_or_create(path: &str) -> Res<Database> { if let Some(p) = Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| te(&format!("redb mkdir failed: {e}")))?; } Database::create(path).map_err(|e| te(&format!("redb open failed: {e}"))) }
    fn redb_read_current(db: &Database) -> Res<Option<Vec<u8>>> { let rtx = db.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?; match rtx.open_table(REDB_HARD_STATE_TABLE) { Ok(t) => Ok(t.get("current").map_err(|e| te(&format!("redb get: {e}")))?.map(|g| g.value().to_vec())), Err(TableError::TableDoesNotExist(_)) => Ok(None), Err(e) => Err(te(&format!("redb table: {e}"))) } }
    fn redb_commit_envelope(db: &Database, env: &Env, bytes: &[u8]) -> Res<()> {
        let wtx = db.begin_write().map_err(|e| te(&format!("redb write tx: {e}")))?;
        {
            wtx.open_table(REDB_HARD_STATE_TABLE).map_err(|e| te(&format!("redb hard_state: {e}")))?.insert("current", bytes).map_err(|e| te(&format!("redb insert current: {e}")))?;
            wtx.open_table(REDB_RAFT_LOG_TABLE).map_err(|e| te(&format!("redb raft_log: {e}")))?.insert(env.hard_state.commit_index, bytes).map_err(|e| te(&format!("redb insert log: {e}")))?;
            let mut pt = wtx.open_table(REDB_PROJECTS_TABLE).map_err(|e| te(&format!("redb projects: {e}")))?;
            let mut stale = Vec::new();
            for item in pt.iter().map_err(|e| te(&format!("redb projects iter: {e}")))? { let (k, _) = item.map_err(|e| te(&format!("redb projects entry: {e}")))?; if !env.projects.contains_key(k.value()) { stale.push(k.value().to_owned()); } }
            for k in stale { let _ = pt.remove(k.as_str()).map_err(|e| te(&format!("redb projects rm: {e}")))?; }
            for (repo, proj) in &env.projects { let pb = serde_json::to_vec(proj)?; pt.insert(repo.as_str(), pb.as_slice()).map_err(|e| te(&format!("redb projects put: {e}")))?; }
        }
        wtx.commit().map_err(|e| te(&format!("redb commit: {e}")))
    }
    fn redb_read_log_since(db: Option<&Database>, cur: &Env, since: u64) -> Res<Vec<Env>> {
        let Some(d) = db else { return Ok(if cur.hard_state.commit_index > since { vec![cur.clone()] } else { Vec::new() }); };
        if since == u64::MAX { return Ok(Vec::new()); }
        let rtx = d.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?;
        let t = match rtx.open_table(REDB_RAFT_LOG_TABLE) { Ok(t) => t, Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()), Err(e) => return Err(te(&format!("redb raft_log: {e}"))) };
        let mut out = Vec::new();
        for item in t.range(since.saturating_add(1)..).map_err(|e| te(&format!("redb range: {e}")))? {
            let (_, v) = item.map_err(|e| te(&format!("redb range entry: {e}")))?;
            out.push(serde_json::from_slice::<Env>(v.value())?);
        }
        out.sort_by_key(|e| e.hard_state.commit_index);
        Ok(out)
    }
    fn redb_log_entries(db: Option<&Database>) -> u64 { db.and_then(|d| d.begin_read().ok()).and_then(|r| r.open_table(REDB_RAFT_LOG_TABLE).ok()).and_then(|t| t.len().ok()).unwrap_or(0) }
    fn http_err(code: u16, msg: &str) -> (u16, String) { (code, serde_json::json!({ "error": if has_secret(msg) { "redacted error" } else { msg } }).to_string()) }
    fn conflict_err(c: &ClaimLease, scope: &ClaimScope) -> (u16, String) { (409, serde_json::json!({ "error": format!("scope conflict with claim {} held by {}@{} on {} {}", c.id.0, c.holder.session_id, c.holder.host, scope.target, scope.unit), "conflict": { "claim_id": c.id.0, "holder": c.holder, "scope": scope } }).to_string()) }
    fn is_claim_write_route(p: &str) -> bool { matches!(p, "/v1/claims/acquire" | "/v1/claims/touch" | "/v1/claims/renew" | "/v1/claims/release" | "/v1/claims/widen" | "/v1/claims/narrow") }
    fn check_clean(s: &str, m: &str) -> Result<String, (u16, String)> { if has_secret(s) { return Err(http_err(400, "secret-bearing input rejected")); } let t = s.trim(); if t.is_empty() || has_forbidden_control_byte(t.as_bytes()) { return Err(http_err(400, m)); } Ok(t.to_owned()) }
    fn validate_repo_slug(raw: &str) -> Result<String, (u16, String)> {
        let s = check_clean(raw, "invalid repo slug")?;
        if s.chars().any(char::is_whitespace) || s.contains("..") || s.contains('\\') { return Err(http_err(400, "invalid repo slug")); }
        let Some((org, name)) = s.split_once('/') else { return Err(http_err(400, "repo must match org/name")); };
        if org.is_empty() || name.is_empty() || name.contains('/') || matches!(org, "." | "..") || matches!(name, "." | "..") || validate_repo_name(&s).is_err() { return Err(http_err(400, "invalid repo org/name")); }
        Ok(s)
    }
    fn parse_holder(h: HolderInput) -> Result<HolderId, (u16, String)> { map_match! { h => { HolderInput::Structured(id) => Ok(mk! { HolderId { session_id: check_clean(&id.session_id, "invalid holder session_id")?, host: check_clean(&id.host, "invalid holder host")? } }), HolderInput::Label(raw) => { let t = check_clean(&raw, "invalid holder")?; let (s, host) = t.split_once('@').map_or((t.as_str(), "local"), |(a, b)| (a.trim(), b.trim())); Ok(mk! { HolderId { session_id: check_clean(s, "invalid holder session_id")?, host: check_clean(host, "invalid holder host")? } }) } } } }
    fn check_scopes(scopes: Vec<ClaimScope>) -> Result<BTreeSet<ClaimScope>, (u16, String)> { if scopes.is_empty() { return Err(http_err(400, "scopes must not be empty")); } scopes.into_iter().map(|s| Ok(mk! { ClaimScope { target: check_clean(&s.target, "invalid scope target")?, unit: check_clean(&s.unit, "invalid scope unit")? } })).collect() }
    fn wall_now_ms(last_now_ms: &mut u64, now_secs: Option<u64>) -> u64 { let ms = now_secs.map_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok()).unwrap_or(1_000).max(*last_now_ms), |s| s.saturating_mul(1_000)); *last_now_ms = (*last_now_ms).max(ms); ms }
    fn find_claim(actor: &asp::SdlcDataspaceActor, cid: &ClaimId) -> Option<ClaimLease> { actor.claims().active_claims().find(|l| l.id == *cid).cloned() }
    fn claim_resp(actor: &asp::SdlcDataspaceActor, lease: ClaimLease) -> ClaimMutationResponse { let snap = actor.snapshot(); mk! { ClaimMutationResponse { lease, state_digest: snap.state_digest, sequence: snap.sequence, current_fence: snap.current_fence, redb_durable: false, replicated_peers_ok: 0, replication_peer_count: 0 } } }
    fn map_actor_err(actor: &asp::SdlcDataspaceActor, req_scopes: Option<&BTreeSet<ClaimScope>>, e: asp::ActorError) -> (u16, String) {
        map_match! { e => {
            asp::ActorError::Claim(ClaimError::NotFound(id)) => http_err(404, &format!("claim not found: {id}")),
            asp::ActorError::Claim(ClaimError::StaleFence { expected, got }) => http_err(409, &format!("stale fence token: expected {expected}, got {got}")),
            asp::ActorError::Claim(ClaimError::ScopeConflict { holder_claim, holder_session }) => actor.claims().active_claims().find(|l| l.id.0 == holder_claim).map_or_else(|| http_err(409, &format!("scope conflict with claim {holder_claim} held by {holder_session}")), |c| { let sc = req_scopes.and_then(|rs| c.scopes.iter().find(|h| rs.iter().any(|w| h.overlaps(w)))).or_else(|| c.scopes.iter().next()).cloned().unwrap_or(mk! { ClaimScope { target: "unknown".into(), unit: "unknown".into() } }); conflict_err(c, &sc) }),
            other => http_err(400, &other.to_string()),
        } }
    }
    fn transfer_fence_to(actor: &mut asp::SdlcDataspaceActor, id: &ClaimId, cur_host: &str, real_host: &str, mut f: u64, target_f: u64) -> Res<()> {
        let (h1, h2, mut host, mut rem) = (alt_host(real_host, 0), alt_host(real_host, 1), cur_host.to_owned(), target_f.saturating_sub(f));
        while rem > 0 {
            let next = if rem == 1 && host != real_host { real_host } else if rem == 2 && host == real_host { h1 } else if host == h1 { h2 } else { h1 };
            actor.apply(asp::SdlcCommand::TransferClaimHost { claim_id: id.clone(), expected_fence: f, destination_host: next.to_owned() })?;
            f = f.saturating_add(1); next.clone_into(&mut host); rem = rem.saturating_sub(1);
        }
        if host != real_host { actor.apply(asp::SdlcCommand::TransferClaimHost { claim_id: id.clone(), expected_fence: f, destination_host: real_host.to_owned() })?; }
        Ok(())
    }
    fn slot_unit(k: u64) -> BTreeSet<ClaimScope> { let mut s = BTreeSet::new(); s.insert(mk! { ClaimScope { target: "hydrate-slot".into(), unit: format!("s-{k}") } }); s }
    fn lease_cap(scopes: &BTreeSet<ClaimScope>) -> (bool, u64) { let w = scopes.iter().any(ClaimScope::is_whole_target); (w, if w { MAX_WHOLE_REPO_LEASE_MS } else { MAX_NARROW_LEASE_MS }) }
    pub fn hydrate_actor_from_snapshot(snap: &Snap) -> Res<asp::SdlcDataspaceActor> { hydrate_actor_from_snapshot_min(snap, 0) }
    fn hydrate_actor_from_snapshot_min(snap: &Snap, min_emitted: u64) -> Res<asp::SdlcDataspaceActor> {
        let mut actor = asp::SdlcDataspaceActor::new(&snap.cluster_id, if snap.actor_id.trim().is_empty() { "kiln2-fleet-serve" } else { snap.actor_id.as_str() }, 1)?;
        let mut claims = snap.active_claims.clone();
        claims.sort_by(|a, b| (claim_num(&a.id.0).unwrap_or(u64::MAX), a.created_at_ms, &a.id.0).cmp(&(claim_num(&b.id.0).unwrap_or(u64::MAX), b.created_at_ms, &b.id.0)));
        let (max_created, mut emitted_id, mut cur_ms) = (claims.iter().map(|c| c.created_at_ms).max().unwrap_or(0), 0u64, 0u64);
        for c in &claims {
            if let Some(want) = claim_num(&c.id.0) {
                for _ in 0..want.saturating_sub(emitted_id.saturating_add(1)).min(1_024) {
                    let r = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder: mk! { HolderId { session_id: "hydrate-slot".into(), host: "hydrate-h1".into() } }, scopes: slot_unit(emitted_id.saturating_add(1)), purpose: "hydrate slot".into(), lease_ms: 60_000, now_ms: cur_ms, force_whole: false, whole_reason: None } }))?;
                    if let asp::SdlcTransitionOutcome::ClaimAcquired(l) = r.outcome { actor.apply(asp::SdlcCommand::ReleaseClaim { claim_id: l.id, expected_fence: l.fence })?; }
                    emitted_id = emitted_id.saturating_add(1);
                }
            }
            cur_ms = c.created_at_ms.max(cur_ms);
            let (is_whole, cap) = lease_cap(&c.scopes);
            let dur = c.expires_at_ms.saturating_sub(cur_ms);
            let lease_ms = if c.renewals > 0 { dur.max(max_created.saturating_sub(cur_ms).saturating_add(1_000)).clamp(1, cap) } else { dur.clamp(1, cap) };
            let next_f = actor.claims().current_fence().saturating_add(1);
            let init_host = if c.renewals == 0 && c.fence == next_f.saturating_add(1) { alt_host(&c.holder.host, 0).to_owned() } else { c.holder.host.clone() };
            let acq = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder: mk! { HolderId { session_id: c.holder.session_id.clone(), host: init_host.clone() } }, scopes: c.scopes.clone(), purpose: c.purpose.clone(), lease_ms, now_ms: cur_ms, force_whole: is_whole, whole_reason: is_whole.then(|| "hydrated whole-repo lease".into()) } }))?;
            emitted_id = emitted_id.saturating_add(1);
            if c.renewals == 0 && let asp::SdlcTransitionOutcome::ClaimAcquired(l) = acq.outcome && (l.fence < c.fence || init_host != c.holder.host) { transfer_fence_to(&mut actor, &l.id, &init_host, &c.holder.host, l.fence, c.fence)?; }
        }
        for c in &claims { if !c.touched_units.is_empty() && let Some(cur) = find_claim(&actor, &c.id) { actor.apply(asp::SdlcCommand::RecordTouched { claim_id: cur.id, expected_fence: cur.fence, units: c.touched_units.clone() })?; } }
        let mut renewed: Vec<&ClaimLease> = claims.iter().filter(|c| c.renewals > 0).collect();
        renewed.sort_by_key(|c| c.fence);
        for c in renewed {
            let (_, cap) = lease_cap(&c.scopes);
            for r in 0..c.renewals {
                if let Some(cur) = find_claim(&actor, &c.id) {
                    let extend_ms = if r + 1 == c.renewals { cur_ms = c.expires_at_ms.saturating_sub(cap).max(cur_ms); c.expires_at_ms.saturating_sub(cur_ms).clamp(1, cap) } else { cap };
                    actor.apply(asp::SdlcCommand::RenewClaim { claim_id: cur.id, expected_fence: cur.fence, extend_ms, now_ms: cur_ms })?;
                }
            }
            if let Some(cur) = find_claim(&actor, &c.id) && cur.fence < c.fence { transfer_fence_to(&mut actor, &cur.id, &cur.holder.host, &c.holder.host, cur.fence, c.fence)?; }
        }
        for v in snap.merge_verdicts.values() { actor.apply(asp::SdlcCommand::RecordMergeVerdict(v.clone()))?; }
        let needs_pad = actor.claims().current_fence() < snap.current_fence || actor.sequence() < snap.sequence;
        let target_before_pad = if needs_pad { min_emitted.saturating_sub(1) } else { min_emitted };
        for _ in 0..target_before_pad.saturating_sub(emitted_id).min(1_024) {
            let r = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder: mk! { HolderId { session_id: "hydrate-slot".into(), host: "hydrate-h1".into() } }, scopes: slot_unit(emitted_id.saturating_add(1)), purpose: "hydrate slot".into(), lease_ms: 60_000, now_ms: cur_ms, force_whole: false, whole_reason: None } }))?;
            if let asp::SdlcTransitionOutcome::ClaimAcquired(l) = r.outcome { actor.apply(asp::SdlcCommand::ReleaseClaim { claim_id: l.id, expected_fence: l.fence })?; }
            emitted_id = emitted_id.saturating_add(1);
        }
        if actor.claims().current_fence() < snap.current_fence || actor.sequence() < snap.sequence {
            let pad = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder: mk! { HolderId { session_id: "hydrate-pad".into(), host: "hydrate-h1".into() } }, scopes: slot_unit(0), purpose: "hydrate seq".into(), lease_ms: 60_000, now_ms: cur_ms, force_whole: false, whole_reason: None } }))?;
            if let asp::SdlcTransitionOutcome::ClaimAcquired(mut l) = pad.outcome {
                let mut tog = false;
                while actor.claims().current_fence() < snap.current_fence { let h = if tog { "hydrate-h1" } else { "hydrate-h2" }; tog = !tog; actor.apply(asp::SdlcCommand::TransferClaimHost { claim_id: l.id.clone(), expected_fence: l.fence, destination_host: h.into() })?; l.fence = l.fence.saturating_add(1); }
                while actor.sequence().saturating_add(1) < snap.sequence { actor.apply(asp::SdlcCommand::RecordTouched { claim_id: l.id.clone(), expected_fence: l.fence, units: slot_unit(actor.sequence()) })?; }
                actor.apply(asp::SdlcCommand::ReleaseClaim { claim_id: l.id, expected_fence: l.fence })?;
            }
        }
        Ok(actor)
    }
    fn hydrate_actor_from_envelope(env: &Env) -> Res<asp::SdlcDataspaceActor> { let mut base = env.snapshot.clone(); base.sequence = base.sequence.saturating_sub(env.ext_sequence); hydrate_actor_from_snapshot_min(&base, env.max_claim_id_issued) }
    fn persist_durable(db: Option<&Database>, snap_path: Option<&str>, env: &Env) -> Res<()> {
        let bytes = serde_json::to_vec(env)?;
        if let Some(d) = db { redb_commit_envelope(d, env, &bytes)?; }
        if let Some(path) = snap_path {
            let target = Path::new(path);
            let tmp = target.parent().unwrap_or_else(|| Path::new(".")).join(format!(".{}.tmp.{}.{}", target.file_name().and_then(|n| n.to_str()).unwrap_or("redb-snapshot"), std::process::id(), env.hard_state.commit_index));
            fs::write(&tmp, &bytes).map_err(|e| te(&format!("Redb temp write failed: {e}")))?;
            fs::rename(&tmp, target).map_err(|e| { let _ = fs::remove_file(&tmp); te(&format!("Redb atomic rename failed: {e}")) })?;
        }
        Ok(())
    }
    fn prepare_redb_envelope(env: &mut Env, snap: Snap) -> Res<()> {
        let sb3 = compute_redb_snapshot_blake3(&snap)?;
        env.hard_state.commit_index = env.hard_state.commit_index.saturating_add(1); env.hard_state.applied_index = env.hard_state.commit_index;
        env.log_digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&env.log_digest, &sb3, env.hard_state.commit_index))?);
        env.snapshot_blake3 = sb3; env.snapshot = snap; Ok(())
    }
    fn commit_and_replicate(cfg: &Cfg, st: &mut ServeState) -> Result<Snap, (u16, String)> {
        let prev_commit = st.env.hard_state.commit_index;
        sync_hard_state(&mut st.env);
        let snap = effective_snap(&st.actor, &st.env).map_err(|e| http_err(500, &e.to_string()))?;
        prepare_redb_envelope(&mut st.env, snap.clone()).map_err(|e| http_err(500, &e.to_string()))?;
        st.env.last_trace_turn = st.trace_turns.last().cloned();
        let th = current_trace_head(&st.trace_turns, &st.env).to_owned();
        persist_state_cas_blocks(st.db.as_ref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &mut st.env, &snap, &th).map_err(|e| http_err(500, &e.to_string()))?;
        persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env).map_err(|e| http_err(500, &e.to_string()))?;
        let (ok_n, higher_term) = push_envelope_to_peers(st.iroh.as_ref(), &cfg.replication_peers, cfg.local_node_id.as_deref(), prev_commit, &st.env);
        st.replicated_peers_ok = ok_n;
        if higher_term > st.env.hard_state.current_term {
            (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (higher_term, higher_term, None, 0);
            if st.role == NodeRole::Leader { st.role = NodeRole::Follower; }
            let _ = persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env);
        }
        Ok(snap)
    }
    fn commit_with_trace(cfg: &Cfg, st: &mut ServeState, kind: &str, pre_digest: Blake3Hex64, ts: u64, payload_json: serde_json::Value) -> Result<Snap, (u16, String)> {
        sync_hard_state(&mut st.env);
        let post_digest = effective_snap(&st.actor, &st.env).map_err(|e| http_err(500, &e.to_string()))?.state_digest;
        record_trace_turn(st, cfg.cas_dir.as_deref(), kind, (pre_digest, post_digest), ts, payload_json)?;
        commit_and_replicate(cfg, st)
    }
    fn apply_claim_acquire_at(actor: &mut asp::SdlcDataspaceActor, now_ms: u64, req: ClaimAcquireRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let (holder, scopes, purpose, whole_reason) = (parse_holder(req.holder)?, check_scopes(req.scopes)?, check_clean(&req.purpose, "invalid claim purpose")?, req.whole_reason.map(|r| check_clean(&r, "invalid whole_reason")).transpose()?);
        let rcpt = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder, scopes: scopes.clone(), purpose, lease_ms: req.lease_secs.saturating_mul(1_000), now_ms, force_whole: req.force_whole, whole_reason } })).map_err(|e| map_actor_err(actor, Some(&scopes), e))?;
        let asp::SdlcTransitionOutcome::ClaimAcquired(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim acquire outcome")); };
        Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_acquire(actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, req: ClaimAcquireRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let now_ms = wall_now_ms(last_now_ms, req.now_secs);
        apply_claim_acquire_at(actor, now_ms, req)
    }
    pub(crate) fn apply_claim_touch(actor: &mut asp::SdlcDataspaceActor, req: ClaimTouchRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?);
        if req.paths.is_empty() { return Err(http_err(400, "paths must not be empty")); }
        let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        let def_tgt = req.target.map(|t| check_clean(&t, "invalid target")).transpose()?.or_else(|| cur.scopes.iter().next().map(|s| s.target.clone())).unwrap_or_else(|| "default".into());
        let units: BTreeSet<ClaimScope> = req.paths.into_iter().map(|raw| { let p = check_clean(&raw, "invalid touched path")?; let (t, u) = p.split_once(char::is_whitespace).map_or_else(|| (def_tgt.clone(), p.clone()), |(a, b)| (a.trim().to_owned(), b.trim().to_owned())); Ok(mk! { ClaimScope { target: check_clean(&t, "invalid target")?, unit: check_clean(&u, "invalid unit")? } }) }).collect::<Result<_, (u16, String)>>()?;
        let rcpt = actor.apply(asp::SdlcCommand::RecordTouched { claim_id: cid, expected_fence: req.fence.unwrap_or(cur.fence), units }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimTouched(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim touch outcome")); };
        Ok(claim_resp(actor, lease))
    }
    fn apply_claim_renew_at(actor: &mut asp::SdlcDataspaceActor, now_ms: u64, req: &ClaimRenewRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?);
        let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        let rcpt = actor.apply(asp::SdlcCommand::RenewClaim { claim_id: cid, expected_fence: req.fence.unwrap_or(cur.fence), extend_ms: req.extra_secs.saturating_mul(1_000), now_ms }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimRenewed(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim renew outcome")); };
        Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_renew(actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, req: &ClaimRenewRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let now_ms = wall_now_ms(last_now_ms, req.now_secs);
        apply_claim_renew_at(actor, now_ms, req)
    }
    pub(crate) fn apply_claim_release(actor: &mut asp::SdlcDataspaceActor, req: ClaimReleaseRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?);
        if let Some(h_in) = req.holder { let want = parse_holder(h_in)?; let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?; if cur.holder.session_id != want.session_id { return Err(http_err(403, "claim holder mismatch")); } }
        let rcpt = actor.apply(asp::SdlcCommand::ReleaseClaim { claim_id: cid, expected_fence: req.fence }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimReleased(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim release outcome")); };
        Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_resize(actor: &mut asp::SdlcDataspaceActor, req: ClaimResizeRequest, is_widen: bool) -> Result<ClaimMutationResponse, (u16, String)> {
        let (cid, scopes) = (ClaimId(check_clean(&req.claim_id, "invalid claim_id")?), check_scopes(req.scopes)?);
        let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        if let Some(f) = req.fence && f != cur.fence { return Err(http_err(409, &format!("stale fence token: expected {}, got {f}", cur.fence))); }
        let new_scopes: BTreeSet<ClaimScope> = if is_widen {
            if scopes.iter().any(ClaimScope::is_whole_target) && !cur.scopes.iter().any(ClaimScope::is_whole_target) && (!req.force_whole || req.whole_reason.as_deref().is_none_or(|r| check_clean(r, "whole_reason").is_err())) { return Err(http_err(400, "widening to whole-repo '.' requires force_whole=true and non-empty whole_reason")); }
            for other in actor.claims().active_claims().filter(|c| c.id != cid && c.holder.session_id != cur.holder.session_id) { if let Some(h) = other.scopes.iter().find(|h| scopes.iter().any(|w| h.overlaps(w))) { return Err(conflict_err(other, h)); } }
            cur.scopes.union(&scopes).cloned().collect()
        } else {
            if !scopes.iter().all(|s| cur.scopes.iter().any(|e| scope_covers(e, s))) { return Err(http_err(400, "narrow scopes must be covered by existing claim scopes")); }
            scopes
        };
        if new_scopes == cur.scopes { return Ok(claim_resp(actor, cur)); }
        let mut next_snap = actor.snapshot(); next_snap.current_fence = next_snap.current_fence.saturating_add(1); next_snap.sequence = next_snap.sequence.saturating_add(1);
        if let Some(slot) = next_snap.active_claims.iter_mut().find(|l| l.id == cid) { slot.scopes = new_scopes; slot.fence = next_snap.current_fence; }
        *actor = hydrate_actor_from_snapshot(&next_snap).map_err(|e| http_err(400, &e.to_string()))?;
        Ok(claim_resp(actor, find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?))
    }
    fn run_claim_write_resp(path: &str, shadow_readonly: bool, actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, raw_body: &[u8]) -> Result<(ClaimMutationResponse, &'static str, u64), (u16, String)> {
        if shadow_readonly { return Err(http_err(403, "shadow_readonly forbids claim mutations")); }
        if u64::try_from(raw_body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return Err(http_err(413, "claim request exceeds MAX_FLEET_HTTP_BYTES")); }
        let pe = |e: serde_json::Error| http_err(400, &format!("invalid claim request: {e}"));
        map_match! { path => {
            "/v1/claims/acquire" => { let r: ClaimAcquireRequest = serde_json::from_slice(raw_body).map_err(pe)?; let ts = wall_now_ms(last_now_ms, r.now_secs); Ok((apply_claim_acquire_at(actor, ts, r)?, "claim_acquire", ts)) },
            "/v1/claims/touch" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_touch(actor, serde_json::from_slice(raw_body).map_err(pe)?)?, "claim_touch", ts)) },
            "/v1/claims/renew" => { let r: ClaimRenewRequest = serde_json::from_slice(raw_body).map_err(pe)?; let ts = wall_now_ms(last_now_ms, r.now_secs); Ok((apply_claim_renew_at(actor, ts, &r)?, "claim_renew", ts)) },
            "/v1/claims/release" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_release(actor, serde_json::from_slice(raw_body).map_err(pe)?)?, "claim_release", ts)) },
            "/v1/claims/widen" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_resize(actor, serde_json::from_slice(raw_body).map_err(pe)?, true)?, "claim_widen", ts)) },
            "/v1/claims/narrow" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_resize(actor, serde_json::from_slice(raw_body).map_err(pe)?, false)?, "claim_narrow", ts)) },
            _ => Err(http_err(404, "unknown claim mutation route")),
        } }
    }
    pub(crate) fn peer_http(raw: &str, method: &str, path: &str, peer_id: &str, body: Option<&[u8]>, max_resp: u64) -> Option<(u16, String)> {
        let hp = raw.trim().strip_prefix("http://").unwrap_or(raw.trim()).trim_end_matches('/');
        let tmo = Duration::from_secs(2);
        let mut sock = TcpStream::connect_timeout(&hp.to_socket_addrs().ok()?.next()?, tmo).ok()?;
        let _ = (sock.set_read_timeout(Some(tmo)), sock.set_write_timeout(Some(tmo)));
        let cl = body.map_or_else(String::new, |b| format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
        sock.write_all(format!("{method} {path} HTTP/1.1\r\nHost: {hp}\r\nX-Kiln2-Peer-Id: {peer_id}\r\n{cl}Connection: close\r\n\r\n").as_bytes()).ok()?;
        if let Some(b) = body { sock.write_all(b).ok()?; }
        let mut resp = Vec::new(); sock.take(max_resp).read_to_end(&mut resp).ok()?;
        let text = String::from_utf8(resp).ok()?; let (head, rbody) = text.split_once("\r\n\r\n")?;
        Some((http_tok(head)?.parse::<u16>().ok()?, rbody.to_owned()))
    }
    fn push_envelope_to_peers(iroh: Option<&IrohRuntimeHandle>, peers: &[String], local_node_id: Option<&str>, prev_commit: u64, env: &Env) -> (usize, u64) {
        let use_iroh = iroh.is_some_and(|h| !h.peers().is_empty());
        if !use_iroh && peers.is_empty() { return (0, 0); }
        let pid = local_node_id.unwrap_or("");
        let append_req = mk! { RaftAppendRequest { term: env.hard_state.current_term.max(env.hard_state.term), leader_id: env.hard_state.leader_id.clone().unwrap_or_else(|| env.leader_node_id.clone()), prev_log_index: prev_commit, entries: vec![env.clone()] } };
        let Ok(append_body) = serde_json::to_vec(&append_req) else { return (0, 0); };
        let (mut ok, mut higher_term) = (0usize, 0u64);
        if let Some(h) = iroh && !h.peers().is_empty() {
            for peer in h.peers() {
                match h.raft_rpc(peer, "POST", "/v1/raft/append", "", append_body.clone(), iroh_tx::RAFT_RPC_TIMEOUT) {
                    Some((200, _)) => ok = ok.saturating_add(1),
                    Some((409, body)) => { if let Ok(r) = serde_json::from_str::<RaftAppendErrResp>(&body) { higher_term = higher_term.max(r.term); } }
                    Some((404 | 405, _)) => { if let Ok(legacy) = serde_json::to_vec(env) && h.raft_rpc(peer, "POST", "/v1/raft/replicate", "", legacy, iroh_tx::RAFT_RPC_TIMEOUT).is_some_and(|(c, _)| c == 200) { ok = ok.saturating_add(1); } }
                    _ => {}
                }
            }
            return (ok, higher_term);
        }
        for raw in peers {
            match peer_http(raw, "POST", "/v1/raft/append", pid, Some(&append_body), MAX_FLEET_HTTP_BYTES) {
                Some((200, _)) => ok = ok.saturating_add(1),
                Some((409, body)) => { if let Ok(r) = serde_json::from_str::<RaftAppendErrResp>(&body) { higher_term = higher_term.max(r.term); } }
                Some((404 | 405, _)) => { if let Ok(legacy) = serde_json::to_vec(env) && peer_http(raw, "POST", "/v1/raft/replicate", pid, Some(&legacy), MAX_FLEET_HTTP_BYTES).is_some_and(|(c, _)| c == 200) { ok = ok.saturating_add(1); } }
                _ => {}
            }
        }
        (ok, higher_term)
    }
    fn apply_incoming_envelope(cfg: &Cfg, cl: &str, st: &mut ServeState, mut incoming: Env, strict: bool) -> Result<Snap, (u16, String)> {
        sync_hard_state(&mut incoming);
        let mut edge = MoltenRaftRuntimeEdge::new(cl, st.env.generation.max(cfg.generation)).map_err(|e| http_err(400, &e.to_string()))?;
        (edge.last_term, edge.last_commit_index) = (st.env.hard_state.term, st.env.hard_state.commit_index);
        edge.replay_verified_redb_snapshot(&incoming).map_err(|e| http_err(400, &e.to_string()))?;
        let cur = effective_snap(&st.actor, &st.env).map_err(|e| http_err(500, &e.to_string()))?;
        if strict && (incoming.hard_state.commit_index <= st.env.hard_state.commit_index || incoming.snapshot.sequence <= cur.sequence) { return Err(http_err(400, "catch-up entry commit_index or sequence not strictly monotonic")); }
        if !strict && incoming.snapshot.sequence < cur.sequence { return Err(http_err(400, "replicated snapshot sequence regressed")); }
        let next_actor = hydrate_actor_from_envelope(&incoming).map_err(|e| http_err(400, &e.to_string()))?;
        let next_snap = effective_snap(&next_actor, &incoming).map_err(|e| http_err(400, &e.to_string()))?;
        if next_snap.state_digest != incoming.snapshot.state_digest { return Err(http_err(400, "replicated state_digest verification failed")); }
        if let Some(turn) = incoming.last_trace_turn.clone() && !st.trace_turns.iter().any(|t| t.turn_index == turn.turn_index) {
            if let Ok(canon) = canonical_turn_bytes(&turn) { let _ = cas_put_state(st.db.as_ref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &canon); }
            let _ = redb_append_trace(st.db.as_ref(), &turn);
            st.trace_turns.push(turn);
            st.trace_turns.sort_by_key(|t| t.turn_index);
        }
        let th = incoming.state_roots.get("trace_head_hash").map(String::as_str).filter(|s| !s.is_empty()).unwrap_or_else(|| current_trace_head(&st.trace_turns, &st.env)).to_owned();
        persist_state_cas_blocks(st.db.as_ref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &mut incoming, &next_snap, &th).map_err(|e| http_err(500, &e.to_string()))?;
        persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &incoming).map_err(|e| http_err(500, &e.to_string()))?;
        st.last_now_ms = st.last_now_ms.max(incoming.snapshot.active_claims.iter().map(|c| c.created_at_ms).max().unwrap_or(0));
        for ev in &incoming.forge_events { st.seen_deliveries.insert(ev.delivery_id.clone()); }
        st.last_leader_contact = Instant::now();
        (st.actor, st.env) = (next_actor, incoming); Ok(next_snap)
    }
    fn handle_raft_replicate(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for replication"); }
        if let Err(e) = require_peer_auth(cfg, req, 403, 403) { return e; }
        if u64::try_from(req.body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "replication payload exceeds MAX_FLEET_HTTP_BYTES"); }
        let incoming: Env = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid replication envelope: {e}")) };
        match apply_incoming_envelope(cfg, cl, st, incoming, false) { Ok(snap) => (200, serde_json::json!({ "replicated": true, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some() }).to_string()), Err(e) => e }
    }
    fn handle_raft_vote(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft vote"); }
        if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let vr: RaftVoteRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft vote request: {e}")) };
        let cid = match check_clean(&vr.candidate_id, "invalid candidate_id") { Ok(v) => v, Err(e) => return e };
        let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term);
        if vr.term < cur_term { return (200, serde_json::json!({ "ok": true, "term": cur_term, "vote_granted": false, "reason": "stale_term", "role": st.role.as_str() }).to_string()); }
        let mut changed = false;
        if vr.term > cur_term {
            (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (vr.term, vr.term, None, 0);
            if st.role == NodeRole::Leader { st.role = NodeRole::Follower; }
            changed = true;
        }
        let vote_granted = st.env.hard_state.voted_for.as_deref().is_none_or(|v| v == cid) && vr.last_log_index >= st.env.hard_state.commit_index;
        if vote_granted { st.env.hard_state.voted_for = Some(cid); st.last_leader_contact = Instant::now(); changed = true; }
        if changed && let Err(e) = persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env) { return http_err(500, &e.to_string()); }
        (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "vote_granted": vote_granted, "voted_for": st.env.hard_state.voted_for, "role": st.role.as_str() }).to_string())
    }
    fn run_raft_elect(cfg: &Cfg, st: &mut ServeState) -> Result<serde_json::Value, (u16, String)> {
        let cid = cfg.local_node_id.as_deref().filter(|s| !s.trim().is_empty()).or_else(|| st.iroh.as_ref().map(IrohRuntimeHandle::endpoint_id_hex)).or_else(|| (!st.env.leader_node_id.trim().is_empty()).then_some(st.env.leader_node_id.as_str())).unwrap_or("kiln2-local").to_owned();
        let new_term = st.env.hard_state.current_term.max(st.env.hard_state.term).saturating_add(1);
        (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (new_term, new_term, Some(cid.clone()), 0);
        persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env).map_err(|e| http_err(500, &e.to_string()))?;
        let peer_total = total_replication_peers(cfg, st);
        let (quorum_needed, mut votes_granted) = (peer_total.saturating_add(1) / 2 + 1, 1usize);
        let vote_body = serde_json::to_vec(&mk! { RaftVoteRequest { term: new_term, candidate_id: cid.clone(), last_log_index: st.env.hard_state.commit_index } }).map_err(|e| http_err(500, &e.to_string()))?;
        let vote_resps: Vec<String> = if let Some(h) = st.iroh.as_ref() && !h.peers().is_empty() {
            h.peers().iter().filter_map(|p| h.raft_rpc(p, "POST", "/v1/raft/vote", "", vote_body.clone(), iroh_tx::RAFT_RPC_TIMEOUT).filter(|(c, _)| *c == 200).map(|(_, b)| b)).collect()
        } else {
            cfg.replication_peers.iter().filter_map(|p| peer_http(p, "POST", "/v1/raft/vote", &cid, Some(&vote_body), MAX_FLEET_HTTP_BYTES).filter(|(c, _)| *c == 200).map(|(_, b)| b)).collect()
        };
        for body in vote_resps {
            let Ok(vr) = serde_json::from_str::<RaftVoteResp>(&body) else { continue; };
            if vr.term > st.env.hard_state.current_term {
                (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for) = (vr.term, vr.term, None);
                if st.role == NodeRole::Leader { st.role = NodeRole::Follower; }
                let _ = persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env);
                break;
            }
            if vr.vote_granted { votes_granted = votes_granted.saturating_add(1); }
        }
        let elected = st.env.hard_state.current_term == new_term && votes_granted >= quorum_needed;
        if elected {
            st.role = NodeRole::Leader; st.env.leader_node_id.clone_from(&cid); st.env.hard_state.leader_id = Some(cid.clone());
            st.env.hard_state.leader_lease_until_ms = wall_now_ms(&mut st.last_now_ms, None).saturating_add(30_000);
            persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env).map_err(|e| http_err(500, &e.to_string()))?;
            if let Ok(hb) = serde_json::to_vec(&mk! { RaftAppendRequest { term: new_term, leader_id: cid.clone(), prev_log_index: st.env.hard_state.commit_index, entries: Vec::new() } }) {
                if let Some(h) = st.iroh.as_ref() && !h.peers().is_empty() {
                    for p in h.peers() { let _ = h.raft_rpc(p, "POST", "/v1/raft/append", "", hb.clone(), iroh_tx::RAFT_RPC_TIMEOUT); }
                } else {
                    for peer in &cfg.replication_peers { let _ = peer_http(peer, "POST", "/v1/raft/append", &cid, Some(&hb), MAX_FLEET_HTTP_BYTES); }
                }
            }
        }
        Ok(serde_json::json!({ "ok": true, "elected": elected, "term": st.env.hard_state.current_term, "votes_granted": votes_granted, "quorum_needed": quorum_needed, "role": st.role.as_str(), "leader_id": st.env.hard_state.leader_id }))
    }
    fn handle_raft_elect(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft elect"); }
        if cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids leader election"); }
        run_raft_elect(cfg, st).map_or_else(|e| e, |v| (200, v.to_string()))
    }
    fn handle_raft_append(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft append"); }
        if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let mut ar: RaftAppendRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft append request: {e}")) };
        let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term);
        if ar.term < cur_term { return (409, serde_json::json!({ "ok": false, "term": cur_term, "reason": "stale_term" }).to_string()); }
        let leader_id = match check_clean(&ar.leader_id, "invalid leader_id") { Ok(v) => v, Err(e) => return e };
        ar.entries.sort_by_key(|e| e.hard_state.commit_index);
        let mut applied = 0usize;
        for entry in ar.entries {
            if entry.hard_state.commit_index > st.env.hard_state.commit_index {
                if let Err(e) = apply_incoming_envelope(cfg, cl, st, entry, false) { return e; }
                applied = applied.saturating_add(1);
            }
        }
        if ar.term > cur_term { st.env.hard_state.voted_for = None; }
        (st.env.hard_state.current_term, st.env.hard_state.term) = (ar.term, ar.term);
        (st.env.hard_state.leader_id, st.env.leader_node_id) = (Some(leader_id.clone()), leader_id.clone());
        if st.role == NodeRole::Leader && cfg.local_node_id.as_deref() != Some(leader_id.as_str()) { st.role = NodeRole::Follower; }
        st.last_leader_contact = Instant::now();
        if let Err(e) = persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env) { return http_err(500, &e.to_string()); }
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "applied": applied, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string())
    }
    fn parse_since(q: &str) -> Result<u64, (u16, String)> { for p in q.split('&').filter(|p| !p.is_empty()) { if let Some(("since", v)) = p.split_once('=') { return v.parse::<u64>().map_err(|_| http_err(400, "invalid since query parameter")); } } Ok(0) }
    fn handle_raft_log(cfg: &Cfg, req: &ParsedReq, st: &ServeState) -> (u16, String) {
        if req.method != "GET" { return http_err(405, "GET required for raft log"); }
        if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let since = match parse_since(&req.query) { Ok(v) => v, Err(e) => return e };
        let entries = match redb_read_log_since(st.db.as_ref(), &st.env, since) { Ok(v) => v, Err(e) => return http_err(500, &e.to_string()) };
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        (200, serde_json::json!({ "peer_id": cfg.local_node_id.as_deref().unwrap_or(&st.env.leader_node_id), "current_commit_index": st.env.hard_state.commit_index, "current_sequence": snap.sequence, "entries": entries }).to_string())
    }
    fn run_raft_catchup(cfg: &Cfg, cl: &str, st: &mut ServeState) -> (usize, usize, usize) {
        let (pid, mut ok_peers, mut applied) = (cfg.local_node_id.as_deref().unwrap_or(""), 0usize, 0usize);
        let since_q = format!("since={}", st.env.hard_state.commit_index);
        let (queried, responses): (usize, Vec<String>) = if let Some(h) = st.iroh.as_ref() && !h.peers().is_empty() {
            (h.peers().len(), h.peers().iter().filter_map(|p| h.raft_rpc(p, "GET", "/v1/raft/log", &since_q, Vec::new(), iroh_tx::RAFT_RPC_TIMEOUT).filter(|(c, _)| *c == 200).map(|(_, b)| b)).collect())
        } else {
            (cfg.replication_peers.len(), cfg.replication_peers.iter().filter_map(|raw| peer_http(raw, "GET", &format!("/v1/raft/log?{since_q}"), pid, None, MAX_FLEET_HTTP_BYTES.saturating_mul(8)).filter(|(c, _)| *c == 200).map(|(_, b)| b)).collect())
        };
        for body in responses {
            let Ok(mut page) = serde_json::from_str::<RaftLogPage>(&body) else { continue; };
            ok_peers = ok_peers.saturating_add(1); page.entries.sort_by_key(|e| e.hard_state.commit_index);
            for entry in page.entries { if entry.hard_state.commit_index > st.env.hard_state.commit_index { if apply_incoming_envelope(cfg, cl, st, entry, true).is_ok() { applied = applied.saturating_add(1); } else { break; } } }
        }
        (queried, ok_peers, applied)
    }
    fn handle_raft_catchup(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft catchup"); }
        let (peers_queried, ok_peers, entries_applied) = run_raft_catchup(cfg, cl, st);
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        (200, serde_json::json!({ "ok": true, "caught_up": ok_peers > 0, "entries_applied": entries_applied, "peers_queried": peers_queried, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string())
    }
    fn handle_trace_export(req: &ParsedReq, st: &ServeState) -> (u16, String) {
        if req.method != "GET" { return http_err(405, "GET required for trace export"); }
        let since = match parse_since(&req.query) { Ok(v) => v, Err(e) => return e };
        let turns: Vec<TraceTurnRecord> = st.trace_turns.iter().filter(|t| t.turn_index > since).cloned().collect();
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        let turn_count = u64::try_from(turns.len()).unwrap_or(u64::MAX);
        let actor_id = Some(snap.actor_id.clone());
        let base_envelope = turns.first().and_then(|first| {
            let empty_matches = asp::SdlcDataspaceActor::new(&snap.cluster_id, &snap.actor_id, 1).ok().is_some_and(|e| e.snapshot().state_digest == first.pre_state_digest);
            if empty_matches { None } else { redb_read_log_since(st.db.as_ref(), &st.env, 0).ok().and_then(|entries| entries.into_iter().rfind(|e| e.hard_state.commit_index < first.commit_index)) }
        });
        let capsule_digest = match serde_json::to_vec(&(FLIGHT_RECORDER_CAPSULE_SCHEMA, &snap.cluster_id, &actor_id, &base_envelope, turn_count, &snap.state_digest, &turns)) { Ok(b) => Blake3Hex64::hash_bytes(&b).to_wire(), Err(e) => return http_err(500, &e.to_string()) };
        let cap = mk! { FlightRecorderCapsule { schema: FLIGHT_RECORDER_CAPSULE_SCHEMA.into(), cluster: snap.cluster_id, actor_id, base_envelope, turn_count, final_state_digest: snap.state_digest, capsule_digest, turns } };
        serde_json::to_string(&cap).map_or_else(|e| http_err(500, &e.to_string()), |b| (200, b))
    }
    fn upsert_workflow(workflows: &mut Vec<lat::CompiledWorkflow>, wf: lat::CompiledWorkflow) { if let Some(slot) = workflows.iter_mut().find(|x| x.request_identity == wf.request_identity) { *slot = wf; } else { if workflows.len() >= 256 { workflows.remove(0); } workflows.push(wf); } }
    fn replay_one_turn(actor: &mut asp::SdlcDataspaceActor, projects: &mut BTreeMap<String, EnrolledProject>, forge_events: &mut Vec<VerifiedForgeEvent>, workflows: &mut Vec<lat::CompiledWorkflow>, turn: &TraceTurnRecord) -> Result<(), ()> {
        let p = turn.payload_json.clone();
        match turn.kind.as_str() {
            "claim_acquire" => apply_claim_acquire_at(actor, turn.timestamp_ms, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            "claim_touch" => apply_claim_touch(actor, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            "claim_renew" => apply_claim_renew_at(actor, turn.timestamp_ms, &serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            "claim_release" => apply_claim_release(actor, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            "claim_widen" => apply_claim_resize(actor, serde_json::from_value(p).map_err(|_| ())?, true).map(|_| ()).map_err(|_| ()),
            "claim_narrow" => apply_claim_resize(actor, serde_json::from_value(p).map_err(|_| ())?, false).map(|_| ()).map_err(|_| ()),
            "project_enroll" => { for raw in serde_json::from_value::<Vec<EnrolledProject>>(p).map_err(|_| ())? { let v = validate_project(raw).map_err(|_| ())?; projects.insert(v.repo.clone(), v); } Ok(()) }
            "github_webhook" => { let ev: VerifiedForgeEvent = serde_json::from_value(p).map_err(|_| ())?; if forge_events.len() >= 256 { forge_events.remove(0); } forge_events.push(ev); Ok(()) }
            "merge_verdict" => actor.apply(asp::SdlcCommand::RecordMergeVerdict(serde_json::from_value::<MergeGateVerdict>(p).map_err(|_| ())?)).map(|_| ()).map_err(|_| ()),
            "workflow_admit" => { upsert_workflow(workflows, serde_json::from_value::<lat::CompiledWorkflow>(p).map_err(|_| ())?); Ok(()) }
            _ => Err(()),
        }
    }
    fn handle_cas_roots(cfg: &Cfg, req: &ParsedReq, st: &ServeState) -> (u16, String) {
        if req.method != "GET" { return http_err(405, "GET required for cas roots"); }
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        let root = |k: &str| st.env.state_roots.get(k).cloned().unwrap_or_default();
        (200, serde_json::json!({ "schema": CAS_ROOTS_SCHEMA, "cluster": snap.cluster_id, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "current_term": st.env.hard_state.current_term, "state_root": root("state_root"), "projects_root": root("projects_root"), "claims_root": root("claims_root"), "forge_root": root("forge_root"), "trace_head_hash": current_trace_head(&st.trace_turns, &st.env), "block_count": cas_block_count(st), "cas_dir_enabled": cfg.cas_dir.as_deref().is_some_and(|s| !s.trim().is_empty()) }).to_string())
    }
    fn handle_cas_block(cfg: &Cfg, req: &ParsedReq, st: &ServeState, raw_hex: &str, require_turn: bool) -> (u16, &'static str, Option<String>, Vec<u8>) {
        let jr = |(c, b): (u16, String)| (c, "application/json", None, b.into_bytes());
        if req.method != "GET" { return jr(http_err(405, "GET required for CAS block")); }
        let hex = match parse_strict_hex64(raw_hex) { Ok(h) => h, Err(e) => return jr(e) };
        match cas_get_state(st, cfg.cas_dir.as_deref(), &hex) {
            Ok(Some(bytes)) if require_turn && serde_json::from_slice::<TraceTurnRecord>(&bytes).is_err() => jr(http_err(404, "trace turn not found")),
            Ok(Some(bytes)) => (200, if require_turn { "application/json" } else { "application/octet-stream" }, Some(format!("X-Kiln2-Blake3: b3:{hex}\r\n")), bytes),
            Ok(None) => jr(http_err(404, if require_turn { "trace turn not found" } else { "CAS block not found" })),
            Err(e) => jr(http_err(500, &e.to_string())),
        }
    }
    fn handle_cas_put(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for CAS put"); }
        if cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids CAS writes"); }
        if u64::try_from(req.body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "CAS block exceeds MAX_FLEET_HTTP_BYTES"); }
        match cas_put_state(st.db.as_ref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &req.body) {
            Ok((hex, already_present)) => (200, serde_json::json!({ "ok": true, "hash": format!("b3:{hex}"), "hex": hex, "bytes": req.body.len(), "already_present": already_present }).to_string()),
            Err(e) => http_err(500, &e.to_string()),
        }
    }
    fn handle_raft_sync_root(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft sync-root"); }
        if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let sr: RaftSyncRootRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft sync-root request: {e}")) };
        if let Err(e) = check_clean(&sr.leader_id, "invalid leader_id") { return e; }
        if Blake3Hex64::parse(&sr.state_root).is_err() { return http_err(400, "invalid state_root digest"); }
        let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term);
        if sr.term < cur_term { return (409, serde_json::json!({ "ok": false, "term": cur_term, "reason": "stale_term" }).to_string()); }
        if let Some(blocks) = sr.blocks {
            for (k, bytes) in blocks {
                let Ok(expected) = Blake3Hex64::parse(&k) else { return http_err(400, "invalid supplied block hash key"); };
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "supplied CAS block exceeds MAX_FLEET_HTTP_BYTES"); }
                if Blake3Hex64::hash_bytes(&bytes) != expected { return http_err(400, "CAS block BLAKE3 hash mismatch"); }
                if let Err(e) = cas_put_state(st.db.as_ref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &bytes) { return http_err(500, &e.to_string()); }
            }
        }
        let (mut seen, mut present_count, mut missing_hashes) = (BTreeSet::new(), 0usize, Vec::new());
        for raw in &sr.block_hashes {
            let Ok(parsed) = Blake3Hex64::parse(raw) else { return http_err(400, "invalid block_hashes entry"); };
            let hex = parsed.to_hex();
            if !seen.insert(hex.clone()) { continue; }
            match cas_get_state(st, cfg.cas_dir.as_deref(), &hex) {
                Ok(Some(_)) => present_count = present_count.saturating_add(1),
                Ok(None) => missing_hashes.push(hex),
                Err(e) => return http_err(500, &e.to_string()),
            }
        }
        if sr.term > cur_term {
            (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for) = (sr.term, sr.term, None);
            if st.role == NodeRole::Leader && cfg.local_node_id.as_deref() != Some(sr.leader_id.as_str()) { st.role = NodeRole::Follower; }
            let _ = persist_durable(st.db.as_ref(), cfg.redb_snapshot_path.as_deref(), &st.env);
        }
        (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "have_all": missing_hashes.is_empty(), "present_count": present_count, "missing_hashes": missing_hashes }).to_string())
    }
    fn handle_trace_replay(req: &ParsedReq) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for trace replay"); }
        let cap: FlightRecorderCapsule = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid flight-recorder capsule: {e}")) };
        if cap.schema != FLIGHT_RECORDER_CAPSULE_SCHEMA { return http_err(400, "invalid flight-recorder capsule schema"); }
        let aid = cap.actor_id.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("kiln2-fleet-serve");
        let (mut actor, mut projects, mut forge_events, mut workflows) = match cap.base_envelope.as_ref() {
            Some(base) => match hydrate_actor_from_envelope(base) { Ok(a) => (a, base.projects.clone(), base.forge_events.clone(), base.compiled_workflows.clone()), Err(e) => return http_err(400, &e.to_string()) },
            None => match asp::SdlcDataspaceActor::new(&cap.cluster, aid, 1) { Ok(a) => (a, BTreeMap::new(), Vec::new(), Vec::new()), Err(e) => return http_err(400, &e.to_string()) },
        };
        let (mut replayed, mut first_div, mut merkle_ok, mut prev_hash, mut saw_hashed): (u64, Option<u64>, bool, Option<&str>, bool) = (0, None, true, None, false);
        for (idx, turn) in cap.turns.iter().enumerate() {
            let chain_ok = if turn.turn_hash.is_empty() { !saw_hashed } else {
                saw_hashed = true;
                let link_ok = match prev_hash {
                    Some(ph) => turn.prev_turn_hash == ph,
                    None if idx == 0 && turn.turn_index > 1 => turn.prev_turn_hash == "genesis" || (turn.prev_turn_hash.starts_with("b3:") && Blake3Hex64::parse(&turn.prev_turn_hash).is_ok()),
                    None => turn.prev_turn_hash == "genesis",
                };
                link_ok && canonical_turn_bytes(turn).is_ok_and(|b| Blake3Hex64::hash_bytes(&b).to_wire() == turn.turn_hash)
            };
            if !chain_ok { merkle_ok = false; first_div = Some(turn.turn_index); break; }
            if !turn.turn_hash.is_empty() { prev_hash = Some(turn.turn_hash.as_str()); }
            let pre_ok = effective_digest_for(&actor, &projects, &forge_events, &workflows).is_ok_and(|d| d == turn.pre_state_digest);
            let step_ok = pre_ok && replay_one_turn(&mut actor, &mut projects, &mut forge_events, &mut workflows, turn).is_ok();
            let post_ok = step_ok && effective_digest_for(&actor, &projects, &forge_events, &workflows).is_ok_and(|d| d == turn.post_state_digest);
            if !post_ok { first_div = Some(turn.turn_index); break; }
            replayed = replayed.saturating_add(1);
        }
        let final_digest = match effective_digest_for(&actor, &projects, &forge_events, &workflows) { Ok(d) => d, Err(e) => return http_err(500, &e.to_string()) };
        let ok = merkle_ok && first_div.is_none() && final_digest == cap.final_state_digest && replayed == u64::try_from(cap.turns.len()).unwrap_or(u64::MAX);
        (200, serde_json::json!({ "schema": FLIGHT_RECORDER_REPLAY_SCHEMA, "ok": ok, "deterministic": ok, "merkle_chain_valid": merkle_ok, "replayed_turns": replayed, "first_divergence_turn": first_div, "final_state_digest": final_digest, "expected_final_state_digest": cap.final_state_digest }).to_string())
    }
    fn static_content_type(path: &Path) -> Option<&'static str> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("html") => Some("text/html; charset=utf-8"), Some("js") => Some("application/javascript; charset=utf-8"),
            Some("wasm") => Some("application/wasm"), Some("css") => Some("text/css; charset=utf-8"),
            Some("svg") => Some("image/svg+xml"), Some("json") => Some("application/json"),
            _ => None,
        }
    }
    fn handle_static_asset(web_dir: &str, req: &ParsedReq) -> (u16, &'static str, Vec<u8>) {
        let j = |(c, b): (u16, String)| (c, "application/json", b.into_bytes());
        if req.method != "GET" { return j(http_err(405, "GET required for static cockpit asset")); }
        let raw = req.path.as_str();
        if raw.contains('\0') || raw.contains('\\') || raw.contains("..") || raw.contains('%') { return j(http_err(404, "asset not found")); }
        let rel = if raw == "/" || raw.is_empty() { "index.html" } else { raw.trim_start_matches('/') };
        let rel_path = Path::new(rel);
        if rel.is_empty() || !rel_path.components().all(|c| matches!(c, Component::Normal(_))) { return j(http_err(404, "asset not found")); }
        let Some(ctype) = static_content_type(rel_path) else { return j(http_err(404, "unsupported static asset type")); };
        let (Ok(root), Ok(target)) = (fs::canonicalize(web_dir), fs::canonicalize(Path::new(web_dir).join(rel_path))) else { return j(http_err(404, "asset not found")); };
        if !target.starts_with(&root) || !target.is_file() { return j(http_err(404, "asset not found")); }
        let Ok(meta) = fs::metadata(&target) else { return j(http_err(404, "asset not found")); };
        if meta.len() > MAX_STATIC_ASSET_BYTES { return j(http_err(413, "static asset exceeds size bound")); }
        match fs::read(&target) { Ok(bytes) => (200, ctype, bytes), Err(_) => j(http_err(404, "asset not found")) }
    }
    fn handle_github_webhook(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for github webhook"); }
        if cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids github webhook ingress"); }
        if st.role != NodeRole::Leader { return not_leader_err(st); }
        let Some(sp) = cfg.github_webhook_secret_path.as_deref().filter(|s| !s.trim().is_empty()) else { return http_err(503, "github webhook secret unconfigured"); };
        let Ok(raw_sec) = fs::read_to_string(sp) else { return http_err(503, "github webhook secret unreadable"); };
        let secret = raw_sec.trim_end_matches(['\r', '\n']);
        if secret.is_empty() { return http_err(503, "github webhook secret empty"); }
        let Some(sig) = req.hdr("x-hub-signature-256") else { return http_err(401, "missing X-Hub-Signature-256"); };
        if verify_webhook_signature(secret.as_bytes(), &req.body, sig).is_err() { return http_err(401, "invalid X-Hub-Signature-256"); }
        let event = match req.hdr("x-github-event").ok_or_else(|| http_err(400, "missing X-GitHub-Event")).and_then(|v| check_clean(v, "invalid X-GitHub-Event")) { Ok(v) => v, Err(e) => return e };
        let delivery_id = match req.hdr("x-github-delivery").ok_or_else(|| http_err(400, "missing X-GitHub-Delivery")).and_then(|v| check_clean(v, "invalid X-GitHub-Delivery")) { Ok(v) => v, Err(e) => return e };
        if event == "ping" { return (200, serde_json::json!({ "ok": true, "status": "pong", "event": "ping", "delivery_id": delivery_id }).to_string()); }
        if st.seen_deliveries.contains(&delivery_id) { return (200, serde_json::json!({ "ok": true, "status": "duplicate", "delivery_id": delivery_id }).to_string()); }
        let payload: serde_json::Value = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(_) => return http_err(400, "invalid webhook JSON payload") };
        let repo = match payload.pointer("/repository/full_name").and_then(serde_json::Value::as_str).ok_or_else(|| http_err(400, "missing repository.full_name")).and_then(validate_repo_slug) { Ok(v) => v, Err(e) => return e };
        let (action, pr_number) = (payload.get("action").and_then(serde_json::Value::as_str).and_then(|s| check_clean(s, "action").ok()), payload.pointer("/pull_request/number").or_else(|| payload.get("number")).and_then(serde_json::Value::as_u64));
        let head_sha = payload.pointer("/pull_request/head/sha").or_else(|| payload.pointer("/check_run/head_sha")).or_else(|| payload.pointer("/check_suite/head_sha")).or_else(|| payload.get("after")).and_then(serde_json::Value::as_str).and_then(|s| check_clean(s, "head_sha").ok());
        let pre_digest = match effective_snap(&st.actor, &st.env) { Ok(s) => s.state_digest, Err(e) => return http_err(500, &e.to_string()) };
        let ev = mk! { VerifiedForgeEvent { delivery_id: delivery_id.clone(), event: event.clone(), repo: repo.clone(), action, pr_number, head_sha, payload_blake3: Blake3Hex64::hash_bytes(&req.body) } };
        let ev_val = match serde_json::to_value(&ev) { Ok(v) => v, Err(e) => return http_err(500, &e.to_string()) };
        st.seen_deliveries.insert(delivery_id.clone());
        if st.env.forge_events.len() >= 256 { st.env.forge_events.remove(0); }
        st.env.forge_events.push(ev);
        st.env.ext_sequence = st.env.ext_sequence.saturating_add(1);
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let snap = match commit_with_trace(cfg, st, "github_webhook", pre_digest, ts, ev_val) { Ok(s) => s, Err(e) => return e };
        (200, serde_json::json!({ "ok": true, "status": "admitted", "event": event, "repo": repo, "delivery_id": delivery_id, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "replicated_peers_ok": st.replicated_peers_ok }).to_string())
    }
    fn validate_project(mut p: EnrolledProject) -> Result<EnrolledProject, (u16, String)> {
        p.repo = validate_repo_slug(&p.repo)?; p.vcs = check_clean(&p.vcs, "invalid vcs")?;
        if !matches!(p.vcs.as_str(), "git" | "pijul" | "pijul+git" | "jj") { return Err(http_err(400, "vcs must be git, pijul, pijul+git, or jj")); }
        p.default_branch = check_clean(&p.default_branch, "invalid default_branch")?;
        if p.default_branch.chars().any(char::is_whitespace) || p.default_branch.contains("..") { return Err(http_err(400, "invalid default_branch")); }
        for u in &mut p.claim_units { *u = check_clean(u, "invalid claim_unit")?; if u.chars().any(char::is_whitespace) || u.starts_with('/') || u.contains("..") { return Err(http_err(400, "invalid claim_unit")); } }
        p.tier = p.tier.map(|t| check_clean(&t, "invalid tier")).transpose()?; Ok(p)
    }
    fn handle_projects_list(req: &ParsedReq, st: &ServeState) -> (u16, String) {
        if req.method != "GET" { return http_err(405, "GET required for projects"); }
        let (pd, snap) = match (projects_digest(&st.env.projects), effective_snap(&st.actor, &st.env)) { (Ok(d), Ok(s)) => (d, s), (Err(e), _) | (_, Err(e)) => return http_err(500, &e.to_string()) };
        let projects: Vec<&EnrolledProject> = st.env.projects.values().collect();
        (200, serde_json::json!({ "count": projects.len(), "projects": projects, "projects_digest": pd, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence }).to_string())
    }
    fn handle_projects_enroll(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids project enrollment"); }
        if req.method != "POST" { return http_err(405, "POST required for project enrollment"); }
        if st.role != NodeRole::Leader { return not_leader_err(st); }
        let raw_list = match serde_json::from_slice::<EnrollRequest>(&req.body) {
            Ok(EnrollRequest::Batch(b)) => { if let Some(sv) = b.schema_version.as_deref() && sv != "kiln2.projects.v1" { return http_err(400, "unsupported projects schema_version"); } b.projects }
            Ok(EnrollRequest::Single(p)) => vec![p],
            Err(e) => return http_err(400, &format!("invalid project enrollment payload: {e}")),
        };
        if raw_list.is_empty() { return http_err(400, "projects must not be empty"); }
        let validated: Vec<EnrolledProject> = match raw_list.into_iter().map(validate_project).collect() { Ok(v) => v, Err(e) => return e };
        let pre_digest = match effective_snap(&st.actor, &st.env) { Ok(s) => s.state_digest, Err(e) => return http_err(500, &e.to_string()) };
        let payload_val = match serde_json::to_value(&validated) { Ok(v) => v, Err(e) => return http_err(500, &e.to_string()) };
        let enrolled_count = validated.len();
        for p in validated { st.env.projects.insert(p.repo.clone(), p); }
        st.env.ext_sequence = st.env.ext_sequence.saturating_add(1);
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let snap = match commit_with_trace(cfg, st, "project_enroll", pre_digest, ts, payload_val) { Ok(s) => s, Err(e) => return e };
        let pd = match projects_digest(&st.env.projects) { Ok(d) => d, Err(e) => return http_err(500, &e.to_string()) };
        (200, serde_json::json!({ "ok": true, "enrolled_count": enrolled_count, "total_projects": st.env.projects.len(), "projects_digest": pd, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "replicated_peers_ok": st.replicated_peers_ok }).to_string())
    }
    fn check_leader_post(cfg: &Cfg, req: &ParsedReq, st: &ServeState, label: &str) -> Result<(), (u16, String)> { if req.method != "POST" { Err(http_err(405, &format!("GET or POST required for {label}"))) } else if cfg.shadow_readonly { Err(http_err(403, &format!("shadow_readonly forbids {label} mutations"))) } else if st.role != NodeRole::Leader { Err(not_leader_err(st)) } else { Ok(()) } }
    fn handle_merge_verdicts(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method == "GET" { return effective_snap(&st.actor, &st.env).and_then(|s| Ok(serde_json::to_string(&proj::project_merge_train(&s))?)).map_or_else(|e| http_err(500, &e.to_string()), |b| (200, b)); }
        if let Err(e) = check_leader_post(cfg, req, st, "merge verdicts") { return e; }
        let mut mr: MergeVerdictRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid merge verdict request: {e}")) };
        if let Err(e) = check_nc(&mr.non_claims) { return http_err(400, &e.to_string()); }
        mr.entry.repo = match validate_repo_slug(&mr.entry.repo) { Ok(v) => v, Err(e) => return e }; mr.entry.change_id = match check_clean(&mr.entry.change_id, "invalid change_id") { Ok(v) => v, Err(e) => return e };
        if mr.entry.head_digest.is_repeated_byte_placeholder() { return http_err(400, "placeholder head_digest forbidden"); }
        for f in &mut mr.changed_files { *f = match check_clean(f, "invalid changed_file") { Ok(v) => v, Err(e) => return e }; }
        let verdict = match evaluate_merge_gate(&mk! { MergeTrainInput { entry: mr.entry, changed_files: mr.changed_files, octet_seams_passed: mr.octet_seams_passed, drift_findings: mr.drift_findings, proof_receipts: mr.proof_receipts, negative_deny_receipts: mr.negative_deny_receipts } }) { Ok(v) => v, Err(e) => return http_err(400, &e.to_string()) };
        let (pre_digest, payload_val) = match (effective_snap(&st.actor, &st.env), serde_json::to_value(&verdict)) { (Ok(s), Ok(v)) => (s.state_digest, v), (Err(e), _) => return http_err(500, &e.to_string()), (_, Err(e)) => return http_err(500, &e.to_string()) };
        if let Err(e) = st.actor.apply(asp::SdlcCommand::RecordMergeVerdict(verdict.clone())) { return map_actor_err(&st.actor, None, e); }
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let snap = match commit_with_trace(cfg, st, "merge_verdict", pre_digest, ts, payload_val) { Ok(s) => s, Err(e) => return e };
        let admitted = snap.merge_verdicts.values().filter(|v| v.admitted).count();
        (200, serde_json::json!({ "ok": true, "verdict": verdict, "merge_verdict_count": snap.merge_verdicts.len(), "admitted_merge_count": admitted, "rejected_merge_count": snap.merge_verdicts.len().saturating_sub(admitted), "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": st.replicated_peers_ok, "replication_peer_count": total_replication_peers(cfg, st), "non_claims": mr.non_claims }).to_string())
    }
    fn handle_workflows(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method == "GET" { let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) }; let ids: Vec<&str> = st.env.compiled_workflows.iter().map(|w| w.request_identity.as_str()).collect(); return (200, serde_json::json!({ "count": ids.len(), "compiled_workflow_count": ids.len(), "workflow_identities": ids, "workflows": st.env.compiled_workflows, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string()); }
        if let Err(e) = check_leader_post(cfg, req, st, "workflows") { return e; }
        let (wf, non_claims) = match serde_json::from_slice::<WorkflowSubmitRequest>(&req.body) {
            Ok(WorkflowSubmitRequest::Compiled(r)) => { let r = *r; (r.workflow, r.non_claims) }
            Ok(WorkflowSubmitRequest::Cairn(r)) => match lat::compile_cairn_verification_workflow(&r.cairn) { Ok(w) => (w, r.non_claims), Err(e) => return http_err(400, &e.to_string()) },
            Ok(WorkflowSubmitRequest::MergeTrain(r)) => match lat::compile_merge_train_workflow(&r.merge_train) { Ok(w) => (w, r.non_claims), Err(e) => return http_err(400, &e.to_string()) },
            Err(e) => return http_err(400, &format!("invalid workflow request: {e}")),
        };
        if let Err(e) = check_nc(&non_claims) { return http_err(400, &e.to_string()); }
        if wf.request_identity != wf.request.identity || parse_b3(wf.request_identity.as_str()).is_err() || wf.request.consumer_ref.as_ref().is_some_and(|c| has_secret(c.as_str())) { return http_err(400, "invalid or placeholder workflow identity"); }
        let dag = match lat::compile_workflow_execution_dag(&wf) { Ok(d) => d, Err(e) => return http_err(400, &e.to_string()) };
        let (pre_digest, payload_val) = match (effective_snap(&st.actor, &st.env), serde_json::to_value(&wf)) { (Ok(s), Ok(v)) => (s.state_digest, v), (Err(e), _) => return http_err(500, &e.to_string()), (_, Err(e)) => return http_err(500, &e.to_string()) };
        let (req_id, kind) = (wf.request_identity.as_str().to_owned(), wf.kind);
        upsert_workflow(&mut st.env.compiled_workflows, wf); st.env.ext_sequence = st.env.ext_sequence.saturating_add(1);
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let snap = match commit_with_trace(cfg, st, "workflow_admit", pre_digest, ts, payload_val) { Ok(s) => s, Err(e) => return e };
        (200, serde_json::json!({ "ok": true, "request_identity": req_id, "kind": kind, "dag_digest": dag.summary.dag_digest, "compiled_workflow_count": st.env.compiled_workflows.len(), "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": st.replicated_peers_ok, "replication_peer_count": total_replication_peers(cfg, st), "non_claims": non_claims }).to_string())
    }
    fn build_cockpit_sse(st: &ServeState) -> Result<String, (u16, String)> {
        let snap = effective_snap(&st.actor, &st.env).map_err(|e| http_err(500, &e.to_string()))?;
        let ef = proj::project_epistemic_cockpit_frame(None, proj::StreamResumeMode::FullResync, &snap, &st.env.compiled_workflows, &[], &[], &proj::default_factory_epistemic_input(&snap)).map_err(|e| http_err(400, &e.to_string()))?;
        proj::verify_epistemic_cockpit_frame(&ef, None).map_err(|e| http_err(400, &e.to_string()))?;
        let ef_json = serde_json::to_string(&ef).map_err(|e| http_err(500, &e.to_string()))?;
        let pa_json = serde_json::json!({ "schema": PRESERVES_ASSERTION_EVENT_SCHEMA, "cluster": snap.cluster_id, "sequence": snap.sequence, "current_fence": snap.current_fence, "dataspace_snapshot_ref": snap.dataspace_snapshot_ref, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": st.replicated_peers_ok }).to_string();
        let sse = format!("event: epistemic_cockpit_frame\nid: {}\ndata: {ef_json}\n\nevent: preserves_assertion\nid: {}\ndata: {pa_json}\n\n", snap.sequence, snap.sequence);
        if u64::try_from(sse.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return Err(http_err(500, "cockpit SSE frame exceeds MAX_FLEET_HTTP_BYTES")); }
        Ok(sse)
    }
    fn read_http_request(sock: &mut TcpStream) -> HttpReq {
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let (max, mut buf, mut chunk) = (usize::try_from(MAX_FLEET_HTTP_BYTES).unwrap_or(262_144), Vec::with_capacity(4_096), [0u8; 4_096]);
        let hdr_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; }
            if buf.len() >= max { return Err(http_err(413, "HTTP request exceeds MAX_FLEET_HTTP_BYTES")); }
            let n = sock.read(&mut chunk).map_err(|e| http_err(400, &e.to_string()))?;
            if n == 0 { break buf.len(); }
            buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        };
        let head = std::str::from_utf8(buf.get(..hdr_end).unwrap_or(&[])).map_err(|_| http_err(400, "non-UTF8 HTTP headers"))?;
        let (method, raw_path) = (head.lines().next().and_then(|l| l.split_whitespace().next()).unwrap_or("").to_owned(), http_tok(head).unwrap_or(""));
        let (path, query) = raw_path.split_once('?').map_or((raw_path.to_owned(), String::new()), |(p, q)| (p.to_owned(), q.to_owned()));
        let (mut content_len, mut expect_100, mut headers) = (0usize, false, BTreeMap::new());
        for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) {
            let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim());
            if kl == "content-length" { content_len = vt.parse::<usize>().map_err(|_| http_err(400, "invalid Content-Length"))?; }
            else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") { expect_100 = true; }
            headers.insert(kl, vt.to_owned());
        }
        if content_len > max { return Err(http_err(413, "HTTP body exceeds MAX_FLEET_HTTP_BYTES")); }
        if expect_100 && buf.len().saturating_sub(hdr_end) < content_len { let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"); }
        while buf.len().saturating_sub(hdr_end) < content_len { let n = sock.read(&mut chunk).map_err(|e| http_err(400, &e.to_string()))?; if n == 0 { break; } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); }
        Ok(mk! { ParsedReq { method, path, query, headers, body: buf.get(hdr_end..hdr_end.saturating_add(content_len).min(buf.len())).unwrap_or(&[]).to_vec(), iroh_verified: false } })
    }
    fn dispatch_fleet_http(cfg: &Cfg, cl: &str, st: &mut ServeState, req: HttpReq) -> (u16, &'static str, Option<String>, Vec<u8>) {
        let jr = |(c, b): (u16, String)| (c, "application/json", None, b.into_bytes());
        let req = match req { Ok(v) => v, Err(e) => return jr(e) };
        if (is_claim_write_route(&req.path) || matches!(req.path.as_str(), "/v1/projects/enroll" | "/v1/cas/put" | "/v1/raft/elect" | "/v1/cockpit/steer") || (req.method == "POST" && matches!(req.path.as_str(), "/v1/merge-verdicts" | "/v1/workflows"))) && let Err(e) = require_local_write_auth(cfg, &req) { return jr(e); }
        match req.path.as_str() {
            "/v1/raft/replicate" => return jr(handle_raft_replicate(cfg, cl, &req, st)), "/v1/raft/log" => return jr(handle_raft_log(cfg, &req, st)),
            "/v1/raft/catchup" => return jr(handle_raft_catchup(cfg, cl, &req, st)), "/v1/raft/vote" => return jr(handle_raft_vote(cfg, &req, st)),
            "/v1/raft/elect" => return jr(handle_raft_elect(cfg, &req, st)), "/v1/raft/append" => return jr(handle_raft_append(cfg, cl, &req, st)),
            "/v1/raft/sync-root" => return jr(handle_raft_sync_root(cfg, &req, st)),
            "/v1/cas/roots" => return jr(handle_cas_roots(cfg, &req, st)), "/v1/cas/put" => return jr(handle_cas_put(cfg, &req, st)),
            "/v1/cas/block" | "/v1/cas/block/" => return jr(http_err(400, "invalid 64-hex BLAKE3 digest")),
            p if p.starts_with("/v1/cas/block/") => return handle_cas_block(cfg, &req, st, p.strip_prefix("/v1/cas/block/").unwrap_or(""), false),
            "/v1/trace/export" => return jr(handle_trace_export(&req, st)), "/v1/trace/replay" => return jr(handle_trace_replay(&req)),
            "/v1/trace/turn" | "/v1/trace/turn/" => return jr(http_err(400, "invalid 64-hex BLAKE3 digest")),
            p if p.starts_with("/v1/trace/turn/") => return handle_cas_block(cfg, &req, st, p.strip_prefix("/v1/trace/turn/").unwrap_or(""), true),
            "/v1/forge/github/webhook" => return jr(handle_github_webhook(cfg, &req, st)),
            "/v1/iroh/status" => return if req.method == "GET" { jr((200, st.iroh.as_ref().map_or_else(iroh_tx::disabled_iroh_status_json, IrohRuntimeHandle::status_json).to_string())) } else { jr(http_err(405, "GET required for iroh status")) },
            "/v1/iroh/offers" => return if req.method == "GET" { jr((200, serde_json::json!({ "schema": iroh_tx::IROH_OFFERS_SCHEMA, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "local": iroh_tx::read_local_compute_offer(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH), "peers": st.iroh.as_ref().map_or_else(Vec::new, IrohRuntimeHandle::fetch_peer_offers) }).to_string())) } else { jr(http_err(405, "GET required for iroh offers")) },
            "/v1/projects" => return jr(handle_projects_list(&req, st)), "/v1/projects/enroll" => return jr(handle_projects_enroll(cfg, &req, st)),
            "/v1/merge-verdicts" => return jr(handle_merge_verdicts(cfg, &req, st)), "/v1/workflows" => return jr(handle_workflows(cfg, &req, st)),
            "/v1/cockpit/events" => return if req.method == "GET" { build_cockpit_sse(st).map_or_else(jr, |b| (200, "text/event-stream", None, b.into_bytes())) } else { jr(http_err(405, "GET required for cockpit events")) },
            "/v1/cockpit/steer" => return jr(run_fleet_steering_request(cfg.shadow_readonly, cl, McpTrustDomain::Production, cfg.generation, &req.body).unwrap_or_else(|e| http_err(403, &e.to_string()))),
            p if is_claim_write_route(p) => {
                if cfg.shadow_readonly { return jr(http_err(403, "shadow_readonly forbids claim mutations")); }
                if req.method != "POST" { return jr(http_err(405, "POST required for claim mutations")); }
                if st.role != NodeRole::Leader { return jr(not_leader_err(st)); }
                let pre_digest = match effective_snap(&st.actor, &st.env) { Ok(s) => s.state_digest, Err(e) => return jr(http_err(500, &e.to_string())) };
                let payload_val: serde_json::Value = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return jr(http_err(400, &format!("invalid claim request: {e}"))) };
                let (mut resp, kind, ts) = match run_claim_write_resp(p, cfg.shadow_readonly, &mut st.actor, &mut st.last_now_ms, &req.body) { Ok(v) => v, Err(e) => return jr(e) };
                if let Some(n) = claim_num(&resp.lease.id.0) { st.env.max_claim_id_issued = st.env.max_claim_id_issued.max(n); }
                let snap = match commit_with_trace(cfg, st, kind, pre_digest, ts, payload_val) { Ok(s) => s, Err(e) => return jr(e) };
                (resp.sequence, resp.state_digest, resp.redb_durable, resp.replicated_peers_ok, resp.replication_peer_count) = (snap.sequence, snap.state_digest, st.db.is_some(), st.replicated_peers_ok, total_replication_peers(cfg, st));
                return serde_json::to_string(&resp).map_or_else(|e| jr(http_err(500, &e.to_string())), |b| (200, "application/json", None, b.into_bytes()));
            }
            "/v1/health" => return jr(build_health_json(cfg, st)),
            p if !p.starts_with("/v1/") => { if let Some(web_dir) = cfg.cockpit_web_dir.as_deref().filter(|s| !s.trim().is_empty()) { let (c, ct, b) = handle_static_asset(web_dir, &req); return (c, ct, None, b); } }
            _ => {}
        }
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return jr(http_err(500, &e.to_string())) };
        let rt = st.actor.partitions();
        jr(asp::encode_partition_transport_frame(rt, asp::SdlcPartition::Claims, snap.state_digest.as_bytes()).map_err(CliError::from).and_then(|f| run_fleet_serve_request(&req.path, rt, &f, cfg.generation, &snap, &st.env.compiled_workflows, &mut st.stream)).unwrap_or_else(|e| http_err(400, &e.to_string())))
    }
    fn build_health_json(cfg: &Cfg, st: &ServeState) -> (u16, String) {
        let snap = match effective_snap(&st.actor, &st.env) { Ok(s) => s, Err(e) => return http_err(500, &e.to_string()) };
        let lid = st.env.hard_state.leader_id.as_deref().unwrap_or(st.env.leader_node_id.as_str());
        let sr = st.env.state_roots.get("state_root").cloned().unwrap_or_default();
        (200, serde_json::json!({ "status": "ok", "mode": if cfg.shadow_readonly { "read_only_shadow" } else { "live_read_write" }, "role": st.role.as_str(), "current_term": st.env.hard_state.current_term, "leader_id": lid, "trace_turn_count": st.trace_turns.len(), "state_root": sr, "cas_block_count": cas_block_count(st), "runtime": MOLTEN_RAFT_RUNTIME_SCHEMA, "transport": MOLTEN_FABRIC_TRANSPORT_SCHEMA, "cluster": snap.cluster_id, "schema_blake3": proj::COCKPIT_DTO_SCHEMA_BLAKE3, "sequence": snap.sequence, "current_fence": snap.current_fence, "commit_index": st.env.hard_state.commit_index, "active_claim_count": snap.active_claims.len(), "merge_verdict_count": snap.merge_verdicts.len(), "compiled_workflow_count": st.env.compiled_workflows.len(), "enrolled_project_count": st.env.projects.len(), "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "redb_log_entries": redb_log_entries(st.db.as_ref()), "replicated_peers_ok": st.replicated_peers_ok, "replication_peer_count": total_replication_peers(cfg, st), "iroh_enabled": st.iroh.is_some(), "iroh_endpoint_id": st.iroh.as_ref().map(IrohRuntimeHandle::endpoint_id_hex), "non_claims": [RUNTIME_NC] }).to_string())
    }
    fn handle_inbound_iroh_call(cfg: &Cfg, cl: &str, st: &mut ServeState, call: InboundIrohCall) {
        let resp_bytes = match call.alpn {
            IrohAlpn::Raft => {
                let (status, body) = match serde_json::from_slice::<IrohRaftRequest>(&call.payload) {
                    Ok(rr) => {
                        let mut headers = BTreeMap::new();
                        headers.insert("x-kiln2-peer-id".into(), call.remote_endpoint_id);
                        let req = mk! { ParsedReq { method: rr.method, path: rr.path, query: rr.query, headers, body: rr.body, iroh_verified: true } };
                        match req.path.as_str() {
                            "/v1/raft/replicate" => handle_raft_replicate(cfg, cl, &req, st), "/v1/raft/append" => handle_raft_append(cfg, cl, &req, st),
                            "/v1/raft/vote" => handle_raft_vote(cfg, &req, st), "/v1/raft/log" => handle_raft_log(cfg, &req, st),
                            "/v1/raft/sync-root" => handle_raft_sync_root(cfg, &req, st), _ => http_err(404, "unknown iroh raft route"),
                        }
                    }
                    Err(e) => http_err(400, &format!("invalid iroh raft frame: {e}")),
                };
                serde_json::to_vec(&mk! { IrohRaftResponse { status, body } }).unwrap_or_default()
            }
            IrohAlpn::Ctrl => {
                let req_val = serde_json::from_slice::<serde_json::Value>(&call.payload).unwrap_or(serde_json::Value::Null);
                let action = req_val.get("action").and_then(serde_json::Value::as_str).unwrap_or("");
                let get_req = |p: &str| mk! { ParsedReq { method: "GET".into(), path: p.into(), query: String::new(), headers: BTreeMap::new(), body: Vec::new(), iroh_verified: true } };
                let out = match action {
                    "health" => build_health_json(cfg, st).1,
                    "cas-roots" => handle_cas_roots(cfg, &get_req("/v1/cas/roots"), st).1,
                    "compute-offer" => iroh_tx::read_local_compute_offer(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH).to_string(),
                    "drift-snapshot" => {
                        let health_val: serde_json::Value = serde_json::from_str(&build_health_json(cfg, st).1).unwrap_or(serde_json::Value::Null);
                        let (pd, snap_res) = (projects_digest(&st.env.projects).ok(), effective_snap(&st.actor, &st.env).ok());
                        let (bin_path, bin_b3, services) = iroh_tx::collect_local_drift_metadata();
                        serde_json::json!({ "schema": iroh_tx::IROH_DRIFT_SNAPSHOT_SCHEMA, "ok": true, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "kiln2_binary_path": bin_path, "kiln2_binary_blake3": bin_b3, "health": health_val, "projects": { "count": st.env.projects.len(), "projects_digest": pd, "commit_index": st.env.hard_state.commit_index, "sequence": snap_res.map_or(0, |s| s.sequence) }, "compute_offer": iroh_tx::read_local_compute_offer(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH), "services": services }).to_string()
                    }
                    "pull-cas" => match serde_json::from_value::<iroh_tx::PullCasRequest>(req_val) {
                        Ok(pr) => iroh_tx::execute_local_pull_cas(&pr).to_string(),
                        Err(e) => serde_json::json!({ "schema": iroh_tx::IROH_PULL_CAS_SCHEMA, "ok": false, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": format!("invalid pull-cas request: {e}") }).to_string(),
                    },
                    _ => serde_json::json!({ "ok": false, "error": "unknown iroh-ctrl action" }).to_string(),
                };
                out.into_bytes()
            }
        };
        let _ = call.reply.send(resp_bytes);
    }
    fn accept_next(cfg: &Cfg, cl: &str, st: &mut ServeState, ln: &TcpListener, rep: Option<&TcpListener>, iroh_rx: Option<&std_mpsc::Receiver<InboundIrohCall>>) -> Result<(TcpStream, bool), std::io::Error> {
        let watchdog = cfg.auto_elect_timeout_ms > 0 && !cfg.shadow_readonly && total_replication_peers(cfg, st) > 0;
        if rep.is_none() && !watchdog && iroh_rx.is_none() { return ln.accept().map(|(s, _)| (s, false)); }
        loop {
            if let Some(rx) = iroh_rx { while let Ok(call) = rx.try_recv() { handle_inbound_iroh_call(cfg, cl, st, call); } }
            if let Some(r) = rep { match r.accept() { Ok((s, _)) => { let _ = s.set_nonblocking(false); return Ok((s, true)); } Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {} Err(e) => return Err(e) } }
            match ln.accept() { Ok((s, _)) => { let _ = s.set_nonblocking(false); return Ok((s, false)); } Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {} Err(e) => return Err(e) }
            if watchdog && st.role == NodeRole::Follower && st.last_leader_contact.elapsed() >= Duration::from_millis(cfg.auto_elect_timeout_ms) {
                let _ = run_raft_elect(cfg, st);
                st.last_leader_contact = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    pub fn serve_fleet_http(cfg: &Cfg, eps: &Eps, cl: &str) -> Res<serde_json::Value> {
        let ioe = |e: std::io::Error| CliError::Transport(e.to_string());
        let (env, rcpt, db) = load_verified_redb_envelope(cfg, eps, cl)?;
        let (iroh_handle, iroh_rx) = if let Some(key_file) = cfg.iroh_secret_key_file.as_deref() {
            let (h, rx) = IrohRuntimeHandle::start(key_file, cfg.iroh_bind.as_deref(), &cfg.iroh_peers, cfg.iroh_tls_kex_policy.into_domain())?;
            (Some(h), Some(rx))
        } else { (None, None) };
        let (actor, last_now_ms, seen_deliveries) = (hydrate_actor_from_envelope(&env)?, env.snapshot.active_claims.iter().map(|c| c.created_at_ms).max().unwrap_or(0), env.forge_events.iter().map(|e| e.delivery_id.clone()).collect());
        let (trace_turns, leader_hint) = (redb_read_traces(db.as_ref())?, cfg.replication_peers.first().cloned().or_else(|| cfg.iroh_peers.first().cloned()));
        let mut state = mk! { ServeState { env, actor, stream: Stream::new(), last_now_ms, db, replicated_peers_ok: 0, seen_deliveries, role: cfg.role, leader_hint, trace_turns, cas_mem: BTreeMap::new(), last_leader_contact: Instant::now(), iroh: iroh_handle } };
        if (state.iroh.as_ref().is_some_and(|h| !h.peers().is_empty()) && state.role != NodeRole::Leader) || (!cfg.replication_peers.is_empty() && cfg.peer_trust_root.as_deref().is_some_and(|s| !s.trim().is_empty())) { let _ = run_raft_catchup(cfg, cl, &mut state); }
        let (init_snap, init_th) = (effective_snap(&state.actor, &state.env)?, current_trace_head(&state.trace_turns, &state.env).to_owned());
        persist_state_cas_blocks(state.db.as_ref(), &mut state.cas_mem, cfg.cas_dir.as_deref(), &mut state.env, &init_snap, &init_th)?;
        let ln = TcpListener::bind(&cfg.bind).map_err(ioe)?; let bound = ln.local_addr().map_err(ioe)?.to_string();
        let rep_ln = if let Some(rb) = cfg.replication_bind.as_deref().filter(|s| !s.trim().is_empty() && *s != cfg.bind.as_str()) {
            let r = TcpListener::bind(rb).map_err(ioe)?; ln.set_nonblocking(true).map_err(ioe)?; r.set_nonblocking(true).map_err(ioe)?; Some(r)
        } else {
            if cfg.auto_elect_timeout_ms > 0 || iroh_rx.is_some() { ln.set_nonblocking(true).map_err(ioe)?; } None
        };
        let (mut served, limit) = (0usize, map_match! { cfg.max_requests => { 0 => usize::MAX, n => n } });
        while served < limit {
            let (mut sock, from_rep) = accept_next(cfg, cl, &mut state, &ln, rep_ln.as_ref(), iroh_rx.as_ref()).map_err(ioe)?;
            let req = read_http_request(&mut sock);
            let log_probe = from_rep && req.as_ref().is_ok_and(|r| r.method == "GET" && r.path == "/v1/raft/log");
            let (code, ctype, extra_hdr, body) = dispatch_fleet_http(cfg, cl, &mut state, req);
            let cache = if ctype == "text/event-stream" { "Cache-Control: no-cache\r\n" } else { "" };
            let extra = extra_hdr.as_deref().unwrap_or("");
            let _ = sock.write_all(format!("HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\n{cache}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n", status_reason(code), body.len()).as_bytes());
            let _ = sock.write_all(&body);
            if !(log_probe && code == 200 && std::str::from_utf8(&body).is_ok_and(|s| s.contains("\"entries\":[]"))) { served = served.saturating_add(1); }
        }
        Ok(serde_json::json!({ "bound": bound, "cluster": cl, "served": cfg.max_requests, "role": state.role.as_str(), "current_term": state.env.hard_state.current_term, "redb_durable": state.db.is_some(), "replicated_peers_ok": state.replicated_peers_ok, "runtime_receipt": rcpt, "non_claims": rcpt.non_claims }))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    use bounded_http_core::{HttpMethod, RedirectProfile, TlsVersion};
    use kiln_aspen_actors::{PartitionTransportFrame, SdlcCommand, SdlcDataspaceActor};
    use kiln_domain::{Blake3Hex64, ClaimRequest, ClaimScope, HolderId};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn seeded_actor_and_frame(
        cluster: &str,
    ) -> Result<(SdlcDataspaceActor, PartitionTransportFrame), Box<dyn Error>> {
        let mut actor = SdlcDataspaceActor::new(cluster, "aspen-live", 1)?;
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-cli".to_owned(),
        });
        let receipt = actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-live-1".to_owned(),
                host: "aspen1".to_owned(),
            },
            scopes,
            purpose: "live fleet projection test".to_owned(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        let frame = actor.encode_receipt_transport_frame(&receipt)?;
        Ok((actor, frame))
    }

    fn valid_redb_envelope(
        cluster: &str,
        generation: u64,
        term: u64,
        commit_index: u64,
        leader: &str,
    ) -> Result<RedbRaftSnapshotEnvelope, Box<dyn Error>> {
        let (actor, _) = seeded_actor_and_frame(cluster)?;
        let snapshot = actor.snapshot();
        let snapshot_blake3 = compute_redb_snapshot_blake3(&snapshot)?;
        Ok(RedbRaftSnapshotEnvelope {
            schema: MOLTEN_RAFT_RUNTIME_SCHEMA.to_owned(),
            cluster_id: cluster.to_owned(),
            generation,
            leader_node_id: leader.to_owned(),
            hard_state: RedbHardState {
                term,
                voted_for: Some(leader.to_owned()),
                commit_index,
                applied_index: commit_index,
                prevote_enabled: true,
                transfer_leadership_supported: true,
                storage_backend: RaftStorageBackend::Redb,
                quorum: QuorumStatus::Healthy,
                current_term: term,
                leader_id: Some(leader.to_owned()),
                leader_lease_until_ms: 0,
            },
            log_digest: Blake3Hex64::hash_bytes(b"redb-raft-log-v1"),
            snapshot_blake3,
            snapshot,
            non_claims: vec![
                "verified Redb Multi-Raft snapshot does not prove WAN partition tolerance"
                    .to_owned(),
            ],
            projects: BTreeMap::new(),
            forge_events: Vec::new(),
            compiled_workflows: Vec::new(),
            ext_sequence: 0,
            max_claim_id_issued: 0,
            state_roots: BTreeMap::new(),
            last_trace_turn: None,
        })
    }

    fn valid_fabric_peer_cfg() -> MoltenFabricPeerConfig {
        let peer_id = Blake3Hex64::hash_bytes(b"aspen3-iroh-node-id").to_hex();
        let local_id = Blake3Hex64::hash_bytes(b"britton-desktop-iroh-node-id").to_hex();
        MoltenFabricPeerConfig {
            protocol: PeerTransportProtocol::IrohQuicMutualAuth,
            peer_uri: format!("iroh://{peer_id}@10.42.0.12:7781"),
            peer_trust_root_hex: peer_id,
            local_node_id_hex: local_id,
        }
    }

    #[test]
    fn molten_raft_edge_replays_redb_snapshot_transfers_leadership_and_admits_iroh_peer()
    -> TestResult {
        let mut edge = MoltenRaftRuntimeEdge::new("shadow-onix-prod", 1)?;
        let peer_cfg = valid_fabric_peer_cfg();
        let uri = edge.admit_fabric_peer(&peer_cfg)?;
        assert_eq!(uri.port(), 7781);
        assert_eq!(edge.fabric_peers().len(), 1);

        let env1 = valid_redb_envelope("shadow-onix-prod", 1, 3, 12, "britton-desktop")?;
        let rcpt1 = edge.replay_verified_redb_snapshot(&env1)?;
        assert_eq!(rcpt1.schema_blake3, proj::COCKPIT_DTO_SCHEMA_BLAKE3);
        assert_eq!(rcpt1.leader_node_id, "britton-desktop");
        assert!(!rcpt1.non_claims.is_empty());

        edge.apply_leadership_transfer(&TransferLeadershipReceipt {
            from_leader: "britton-desktop".to_owned(),
            to_leader: "aspen3".to_owned(),
            term: 4,
            commit_index: 15,
            generation: 2,
            non_claims: vec!["leadership transfer does not prove WAN latency bounds".to_owned()],
        })?;
        assert_eq!(edge.leader_node_id(), Some("aspen3"));

        let env2 = valid_redb_envelope("shadow-onix-prod", 2, 4, 16, "aspen3")?;
        let rcpt2 = edge.replay_verified_redb_snapshot(&env2)?;
        assert_eq!(rcpt2.generation, 2);
        assert_eq!(rcpt2.leader_node_id, "aspen3");
        Ok(())
    }

    #[test]
    fn negative_deny_molten_raft_edge_rejects_corrupt_blake3_sqlite_quorum_loss_and_raw_tcp()
    -> TestResult {
        let mut edge = MoltenRaftRuntimeEdge::new("shadow-onix-prod", 2)?;
        let base = valid_redb_envelope("shadow-onix-prod", 2, 5, 20, "britton-desktop")?;

        let mut bad_b3 = base.clone();
        bad_b3.snapshot_blake3 = Blake3Hex64::hash_bytes(b"corrupted-redb-snapshot");
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&bad_b3),
            Err(CliError::Transport(_))
        ));

        let mut sqlite = base.clone();
        sqlite.hard_state.storage_backend = RaftStorageBackend::Sqlite;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&sqlite),
            Err(CliError::Transport(_))
        ));

        let mut eph = base.clone();
        eph.hard_state.storage_backend = RaftStorageBackend::InMemoryEphemeral;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&eph),
            Err(CliError::Transport(_))
        ));

        let mut no_prevote = base.clone();
        no_prevote.hard_state.prevote_enabled = false;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&no_prevote),
            Err(CliError::Transport(_))
        ));

        let mut no_xfer = base.clone();
        no_xfer.hard_state.transfer_leadership_supported = false;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&no_xfer),
            Err(CliError::Transport(_))
        ));

        let mut quorum_lost = base.clone();
        quorum_lost.hard_state.quorum = QuorumStatus::Lost;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&quorum_lost),
            Err(CliError::Transport(_))
        ));

        let mut stale_gen = base.clone();
        stale_gen.generation = 1;
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&stale_gen),
            Err(CliError::Transport(_))
        ));

        let mut no_nc = base;
        no_nc.non_claims.clear();
        assert!(matches!(
            edge.replay_verified_redb_snapshot(&no_nc),
            Err(CliError::Transport(_))
        ));

        let mut raw_tcp = valid_fabric_peer_cfg();
        raw_tcp.protocol = PeerTransportProtocol::RawTcp;
        assert!(matches!(
            edge.admit_fabric_peer(&raw_tcp),
            Err(CliError::Transport(_))
        ));

        let mut unauth = valid_fabric_peer_cfg();
        unauth.protocol = PeerTransportProtocol::Unauthenticated;
        assert!(matches!(
            edge.admit_fabric_peer(&unauth),
            Err(CliError::Transport(_))
        ));

        let mut bad_uri = valid_fabric_peer_cfg();
        bad_uri.peer_uri = "tcp://10.42.0.12:7781".to_owned();
        assert!(matches!(
            edge.admit_fabric_peer(&bad_uri),
            Err(CliError::Transport(_))
        ));
        Ok(())
    }

    #[test]
    fn fleet_client_enforces_https_and_frames_bounded_requests() -> TestResult {
        let ok_eps = LiveEndpoints {
            aspen_endpoint: Some("https://aspen.onix.example:8443".to_owned()),
            lattice_endpoint: Some("https://lattice.onix.example:8443".to_owned()),
            fabric_peer: None,
            authority_response_path: None,
        };
        let _client = FleetTransportClient::new(ok_eps, 1)?;
        let req = FleetTransportClient::frame_request(
            "https://aspen.onix.example:8443",
            "/v1/snapshot",
            HttpMethod::Get,
            "kiln2.aspen.snapshot",
            Vec::new(),
        )?;
        assert_eq!(
            req.url().as_str(),
            "https://aspen.onix.example:8443/v1/snapshot"
        );
        assert_eq!(req.profiles().tls.minimum_version(), TlsVersion::Tls13);
        assert_eq!(req.profiles().redirect, RedirectProfile::deny());

        for bad_ep in ["http://aspen.onix.example:8443", "https://127.0.0.1:8443"] {
            assert!(matches!(
                FleetTransportClient::new(
                    LiveEndpoints {
                        aspen_endpoint: Some(bad_ep.to_owned()),
                        ..LiveEndpoints::default()
                    },
                    1
                ),
                Err(CliError::Transport(_))
            ));
        }
        assert!(matches!(
            FleetTransportClient::new(LiveEndpoints::default(), 1),
            Err(CliError::Transport(_))
        ));
        Ok(())
    }

    #[test]
    fn validate_aspen_frame_and_fleet_serve_request_pin_schema_and_generation() -> TestResult {
        let (actor, frame) = seeded_actor_and_frame("onix-prod")?;
        let snap = actor.snapshot();
        let mut stream = proj::CockpitProjectionStream::new();

        let (code, body) = run_fleet_serve_request(
            "/v1/snapshot",
            actor.partitions(),
            &frame,
            1,
            &snap,
            &[],
            &mut stream,
        )?;
        assert_eq!(code, 200);
        let resp: LiveAuthorityResponse = serde_json::from_str(&body)?;
        assert_eq!(resp.schema_blake3, proj::COCKPIT_DTO_SCHEMA_BLAKE3);
        assert_eq!(resp.snapshot.active_claims.len(), 1);
        assert!(!resp.non_claims.is_empty());

        let mut client = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("https://aspen.onix.example:8443".to_owned()),
                ..LiveEndpoints::default()
            },
            1,
        )?;
        client.verify_response("onix-prod", &resp)?;

        let mut stale = resp.clone();
        stale.generation = 0;
        assert!(matches!(
            client.verify_response("onix-prod", &stale),
            Err(CliError::Transport(_))
        ));

        let mut bad_schema = resp;
        bad_schema.schema_blake3 = Blake3Hex64::hash_bytes(b"wrong-schema").to_hex();
        assert!(matches!(
            client.verify_response("onix-prod", &bad_schema),
            Err(CliError::Transport(_))
        ));
        Ok(())
    }

    #[test]
    fn live_mode_fails_closed_without_raw_tcp_or_offline_snap_fallback() -> TestResult {
        let mut client = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("https://aspen.invalid:8443".to_owned()),
                ..LiveEndpoints::default()
            },
            1,
        )?;
        assert!(matches!(
            client.fetch_snapshot("onix-prod"),
            Err(CliError::Transport(_))
        ));

        let no_snap_cfg = FleetServerConfig {
            bind: "127.0.0.1:0".to_owned(),
            generation: 1,
            max_requests: 1,
            shadow_readonly: true,
            ..FleetServerConfig::default()
        };
        assert!(matches!(
            serve_fleet_http(&no_snap_cfg, &LiveEndpoints::default(), "shadow-onix-prod"),
            Err(CliError::Transport(_))
        ));
        Ok(())
    }

    fn loopback_http_get(addr: SocketAddr, path: &str) -> Result<(u16, String), Box<dyn Error>> {
        let mut last_err = None;
        let mut sock = None;
        for _ in 0..200 {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(stream) => {
                    sock = Some(stream);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        let Some(mut sock) = sock else {
            return Err(last_err.map_or_else(|| te("loopback connect failed").into(), Into::into));
        };
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock.set_write_timeout(Some(Duration::from_secs(3)))?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        sock.write_all(req.as_bytes())?;
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw)?;
        let text = String::from_utf8(raw)?;
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| te("malformed loopback HTTP response"))?;
        let code = http_tok(head)
            .and_then(|v| v.parse::<u16>().ok())
            .ok_or_else(|| te("malformed loopback HTTP status"))?;
        Ok((code, body.to_owned()))
    }

    #[test]
    fn shadow_readonly_serves_verified_redb_snapshot_over_loopback() -> TestResult {
        let env = valid_redb_envelope("shadow-onix-prod", 1, 2, 7, "britton-desktop")?;
        let snap_path =
            std::env::temp_dir().join(format!("kiln2-redb-snap-test-{}.json", std::process::id()));
        fs::write(&snap_path, serde_json::to_vec(&env)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let peer_cfg = valid_fabric_peer_cfg();
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 4,
            shadow_readonly: true,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let handle = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "shadow-onix-prod"));

        let (health_code, health_body) = loopback_http_get(addr, "/v1/health")?;
        assert_eq!(health_code, 200);
        let health: serde_json::Value = serde_json::from_str(&health_body)?;
        assert_eq!(
            health.get("runtime").and_then(serde_json::Value::as_str),
            Some(MOLTEN_RAFT_RUNTIME_SCHEMA)
        );
        assert_eq!(
            health.get("transport").and_then(serde_json::Value::as_str),
            Some(MOLTEN_FABRIC_TRANSPORT_SCHEMA)
        );
        assert!(
            health
                .get("non_claims")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|a| !a.is_empty())
        );

        let (status_code, status_body) = loopback_http_get(addr, "/v1/status")?;
        assert_eq!(status_code, 200);
        let fleet: proj::FleetStatusView = serde_json::from_str(&status_body)?;
        assert_eq!(fleet.cluster_id, "shadow-onix-prod");
        assert_eq!(fleet.active_claim_count, 1);

        let (factory_code, factory_body) = loopback_http_get(addr, "/v1/cockpit/factory")?;
        assert_eq!(factory_code, 200);
        let ef: proj::EpistemicCockpitFrame = serde_json::from_str(&factory_body)?;
        proj::verify_epistemic_cockpit_frame(&ef, None)?;
        assert_eq!(ef.factory.shadow_parity_diffs.len(), 5);

        let (steer_code, steer_body) = loopback_http_get(addr, "/v1/cockpit/steer")?;
        assert_eq!(steer_code, 403);
        assert!(steer_body.contains("shadow_readonly"));

        let summary = handle
            .join()
            .map_err(|_| te("shadow-readonly loopback server thread panicked"))??;
        let _ = fs::remove_file(&snap_path);
        assert_eq!(
            summary.get("served").and_then(serde_json::Value::as_u64),
            Some(4)
        );
        assert!(
            summary
                .get("non_claims")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|a| !a.is_empty())
        );
        Ok(())
    }

    fn steer_token(prefix: &str, cluster: &str, exp: u64, scope: &str) -> String {
        let r1 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"fleet-steer-n1").to_hex()
        );
        let r2 = format!(
            "blake3:{}",
            Blake3Hex64::hash_bytes(b"fleet-steer-d2").to_hex()
        );
        format!("{prefix}{cluster}|{exp}|{r1}|{r2}|{scope}")
    }

    #[test]
    fn fleet_serve_factory_route_and_all_three_steering_actions_succeed() -> TestResult {
        let (actor, frame) = seeded_actor_and_frame("onix-prod")?;
        let snap = actor.snapshot();
        let mut stream = proj::CockpitProjectionStream::new();

        let (code, body) = run_fleet_serve_request(
            "/v1/cockpit/factory",
            actor.partitions(),
            &frame,
            1,
            &snap,
            &[],
            &mut stream,
        )?;
        assert_eq!(code, 200);
        assert!(u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES);
        let ef: proj::EpistemicCockpitFrame = serde_json::from_str(&body)?;
        proj::verify_epistemic_cockpit_frame(&ef, None)?;
        assert_eq!(ef.factory.shadow_parity_diffs.len(), 5);
        assert_eq!(ef.schema_blake3, proj::COCKPIT_DTO_SCHEMA_BLAKE3);

        let d1 = Blake3Hex64::hash_bytes(b"approval-prop-1").to_wire();
        let d2 = Blake3Hex64::hash_bytes(b"orch-head-2").to_wire();
        let d3 = Blake3Hex64::hash_bytes(b"mantle-gen-3").to_wire();
        let cases = [
            (
                SCOPE_LATTICE_APPROVALS,
                OperatorSteeringAction::LatticeApprovalDecide {
                    approval_id: "appr-1".to_owned(),
                    proposal_wire: d1.clone(),
                    expected_proposal_wire: d1,
                    decision: ApprovalDecision::Approve,
                },
                "lattice",
            ),
            (
                SCOPE_LATTICE_ORCH,
                OperatorSteeringAction::LatticeOrchestrationApprove {
                    instance_id: "orch-1".to_owned(),
                    round: 3,
                    event_head_wire: d2.clone(),
                    expected_event_head_wire: d2,
                },
                "lattice",
            ),
            (
                SCOPE_MANTLE_ROLLBACK,
                OperatorSteeringAction::MantleGenerationRollback {
                    host: "aspen3".to_owned(),
                    previous_generation_wire: d3.clone(),
                    expected_generation_wire: d3,
                },
                "onix",
            ),
        ];
        for (scope, action, expected_bin) in cases {
            let req = OperatorSteeringRequest {
                capability_token: steer_token(
                    "aspen.trust.production.v1:",
                    "onix-prod",
                    5_000,
                    scope,
                ),
                capability_scope: scope.to_owned(),
                target_cluster: "onix-prod".to_owned(),
                action,
                ambient_write_requested: false,
                requested_executable: Some(expected_bin.to_owned()),
                non_claims: vec![
                    "steering decision verifies capability & digest binding only".to_owned(),
                ],
            };
            let raw = serde_json::to_vec(&req)?;
            let (sc, resp_body) = run_fleet_steering_request(
                false,
                "onix-prod",
                McpTrustDomain::Production,
                1_000,
                &raw,
            )?;
            assert_eq!(sc, 200);
            let dec: OperatorSteeringDecision = serde_json::from_str(&resp_body)?;
            assert!(dec.admitted);
            assert_eq!(dec.nix_invocations, 0);
            assert_eq!(dec.external_write_count, 0);
            assert_eq!(
                dec.command_argv.first().map(String::as_str),
                Some(expected_bin)
            );
            assert!(!dec.non_claims.is_empty());
            // Deterministic receipt digest check.
            let dec2 = evaluate_operator_steering(
                false,
                "onix-prod",
                McpTrustDomain::Production,
                1_000,
                &req,
            )?;
            assert_eq!(dec.receipt_digest, dec2.receipt_digest);
        }
        Ok(())
    }

    fn sample_rollback_steering_req() -> OperatorSteeringRequest {
        let dig = Blake3Hex64::hash_bytes(b"rollback-gen-prev").to_wire();
        OperatorSteeringRequest {
            capability_token: steer_token(
                "aspen.trust.production.v1:",
                "onix-prod",
                5_000,
                SCOPE_MANTLE_ROLLBACK,
            ),
            capability_scope: SCOPE_MANTLE_ROLLBACK.to_owned(),
            target_cluster: "onix-prod".to_owned(),
            action: OperatorSteeringAction::MantleGenerationRollback {
                host: "aspen3".to_owned(),
                previous_generation_wire: dig.clone(),
                expected_generation_wire: dig,
            },
            ambient_write_requested: false,
            requested_executable: None,
            non_claims: vec!["operator steering does not run Nix or SQLite".to_owned()],
        }
    }

    #[test]
    fn negative_deny_fleet_steering_rejects_shadow_ambient_oversized_secrets_and_forbidden_cmds()
    -> TestResult {
        let base = sample_rollback_steering_req();
        let eval = |shadow: bool, r: &OperatorSteeringRequest| {
            evaluate_operator_steering(shadow, "onix-prod", McpTrustDomain::Production, 1_000, r)
        };
        assert!(eval(true, &base).is_err());
        let raw_valid = serde_json::to_vec(&base)?;
        assert!(
            run_fleet_steering_request(
                true,
                "onix-prod",
                McpTrustDomain::Production,
                1_000,
                &raw_valid,
            )
            .is_err()
        );
        let oversized = vec![b' '; usize::try_from(MAX_FLEET_HTTP_BYTES).unwrap_or(262_144) + 1];
        assert!(
            run_fleet_steering_request(
                false,
                "onix-prod",
                McpTrustDomain::Production,
                1_000,
                &oversized,
            )
            .is_err()
        );

        let mut ambient = base.clone();
        ambient.ambient_write_requested = true;
        assert!(eval(false, &ambient).is_err());

        let mut secret = base.clone();
        secret.non_claims = vec!["ghp_1234567890abcdef1234567890abcdef1234".to_owned()];
        assert!(eval(false, &secret).is_err());

        let mut no_nc = base.clone();
        no_nc.non_claims.clear();
        assert!(eval(false, &no_nc).is_err());

        for bad_exe in [
            "nix",
            "nixos-rebuild",
            "switch-to-configuration",
            "sqlite3",
            "bash",
        ] {
            let mut bad = base.clone();
            bad.requested_executable = Some(bad_exe.to_owned());
            assert!(eval(false, &bad).is_err(), "expected denial for {bad_exe}");
        }
        let ph = format!("b3:{}", "a".repeat(64));
        let mut bad_ph = base;
        bad_ph.action = OperatorSteeringAction::MantleGenerationRollback {
            host: "aspen3".to_owned(),
            previous_generation_wire: ph.clone(),
            expected_generation_wire: ph,
        };
        assert!(eval(false, &bad_ph).is_err());
        Ok(())
    }

    #[test]
    fn redb_database_tables_store_current_hard_state_and_raft_log_entries() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-redb-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let db_path = dir.join("state.redb");
        let db_str = db_path.to_string_lossy().into_owned();
        let db = redb_open_or_create(&db_str)?;
        let mut env = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        redb_commit_envelope(&db, &env, &serde_json::to_vec(&env)?)?;
        assert_eq!(redb_log_entries(Some(&db)), 1);

        let mut actor = hydrate_actor_from_snapshot(&env.snapshot)?;
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-projections".to_owned(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-redb-unit".to_owned(),
                host: "aspen3".to_owned(),
            },
            scopes,
            purpose: "verify redb raft log append".to_owned(),
            lease_ms: 120_000,
            now_ms: 2_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        prepare_redb_envelope(&mut env, actor.snapshot())?;
        persist_durable(Some(&db), None, &env)?;
        drop(db);

        let reopened = Database::open(&db_path)?;
        let rtx = reopened.begin_read()?;
        let hs = rtx.open_table(REDB_HARD_STATE_TABLE)?;
        let cur_bytes = hs
            .get("current")?
            .ok_or_else(|| te("missing current in kiln2_hard_state"))?
            .value()
            .to_vec();
        let reloaded: RedbRaftSnapshotEnvelope = serde_json::from_slice(&cur_bytes)?;
        assert_eq!(reloaded.hard_state.commit_index, 8);
        assert_eq!(reloaded.snapshot.active_claims.len(), 2);
        assert_eq!(
            compute_redb_snapshot_blake3(&reloaded.snapshot)?,
            reloaded.snapshot_blake3
        );
        let lg = rtx.open_table(REDB_RAFT_LOG_TABLE)?;
        assert_eq!(lg.len()?, 2);
        assert!(lg.get(7)?.is_some());
        assert!(lg.get(8)?.is_some());
        drop(rtx);
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    fn loopback_http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        auth_bearer: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, String), Box<dyn Error>> {
        let mut last_err = None;
        let mut sock = None;
        for _ in 0..200 {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                Ok(stream) => {
                    sock = Some(stream);
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        let mut sock = sock.ok_or_else(|| {
            te(&format!(
                "connect {addr} failed: {}",
                last_err.map_or_else(|| "timeout".to_owned(), |e| e.to_string())
            ))
        })?;
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let auth = auth_bearer
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let cl = body
            .map(|b| {
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    b.len()
                )
            })
            .unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}{cl}Connection: close\r\n\r\n"
        );
        sock.write_all(req.as_bytes())?;
        if let Some(b) = body {
            sock.write_all(b)?;
        }
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw)?;
        let text = String::from_utf8(raw)?;
        let (head, rbody) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| te("malformed HTTP response"))?;
        let code = http_tok(head)
            .ok_or_else(|| te("missing HTTP status code"))?
            .parse::<u16>()?;
        Ok((code, rbody.to_owned()))
    }

    #[test]
    fn workflows_and_merge_verdicts_persist_replicate_and_reject_invalid_payloads() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-wf-verdict-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let snap_path = dir.join("leader-snap.json");
        let db_path = dir.join("leader.redb");
        let follower_snap = dir.join("follower-snap.json");
        let follower_db = dir.join("follower.redb");
        let token_path = dir.join("write.token");
        let tok = "wave26-local-write-capability";
        fs::write(&token_path, tok)?;

        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        let seed_bytes = serde_json::to_vec(&seed)?;
        fs::write(&snap_path, &seed_bytes)?;
        fs::write(&follower_snap, &seed_bytes)?;

        let p_leader = TcpListener::bind("127.0.0.1:0")?;
        let leader_addr = p_leader.local_addr()?;
        drop(p_leader);
        let p_follower = TcpListener::bind("127.0.0.1:0")?;
        let follower_addr = p_follower.local_addr()?;
        drop(p_follower);

        let peer_cfg = valid_fabric_peer_cfg();
        let follower_cfg = FleetServerConfig {
            bind: follower_addr.to_string(),
            generation: 1,
            max_requests: 7,
            shadow_readonly: false,
            redb_snapshot_path: Some(follower_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(follower_db.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.local_node_id_hex.clone()),
            local_node_id: Some(peer_cfg.peer_trust_root_hex.clone()),
            role: NodeRole::Follower,
            ..FleetServerConfig::default()
        };
        let follower_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri.clone()),
            ..LiveEndpoints::default()
        };
        let f_handle =
            std::thread::spawn(move || serve_fleet_http(&follower_cfg, &follower_eps, "onix-prod"));
        // Wait until follower is listening so leader boot catchup is deterministic.
        assert_eq!(
            loopback_http_req(follower_addr, "GET", "/v1/health", None, None)?.0,
            200
        );

        let leader_cfg = FleetServerConfig {
            bind: leader_addr.to_string(),
            generation: 1,
            max_requests: 13,
            shadow_readonly: false,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex.clone()),
            local_node_id: Some(peer_cfg.local_node_id_hex.clone()),
            replication_peers: vec![format!("http://{follower_addr}")],
            role: NodeRole::Leader,
            local_write_token_file: Some(token_path.to_string_lossy().into_owned()),
            ..FleetServerConfig::default()
        };
        let leader_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri.clone()),
            ..LiveEndpoints::default()
        };
        let l_handle =
            std::thread::spawn(move || serve_fleet_http(&leader_cfg, &leader_eps, "onix-prod"));

        let compiled = crate::commands::run_train_compile(crate::commands::TrainCompileArgs {
            batch_id: "wave26-kiln2-aa67365".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            change_id: "wave26-live-wf".to_owned(),
            revision: "aa67365".to_owned(),
        })?;
        let wf_req = serde_json::to_vec(&serde_json::json!({
            "workflow": compiled.lattice_workflow,
            "non_claims": ["compiled workflow admission verifies DAG and identity only"]
        }))?;
        let head_digest = Blake3Hex64::hash_bytes(b"aa67365-real-commit").to_wire();
        let verdict_req = serde_json::to_vec(&serde_json::json!({
            "entry": {
                "change_id": "wave26-live-wf",
                "repo": "OnixResearch/kiln2",
                "head_digest": head_digest,
                "priority": 1
            },
            "changed_files": ["deploy/projects.ncl"],
            "octet_seams_passed": true,
            "non_claims": ["merge verdict reflects deterministic gate evaluation only"]
        }))?;

        // 1-2: Unauthenticated POSTs fail closed with 401.
        assert_eq!(
            loopback_http_req(leader_addr, "POST", "/v1/workflows", None, Some(&wf_req))?.0,
            401
        );
        assert_eq!(
            loopback_http_req(
                leader_addr,
                "POST",
                "/v1/merge-verdicts",
                None,
                Some(&verdict_req)
            )?
            .0,
            401
        );

        // 3-5: Malformed / placeholder / missing non_claims payloads fail closed with 400.
        assert_eq!(
            loopback_http_req(
                leader_addr,
                "POST",
                "/v1/workflows",
                Some(tok),
                Some(b"{bad")
            )?
            .0,
            400
        );
        let bad_placeholder = serde_json::to_vec(&serde_json::json!({
            "entry": { "change_id": "bad-ph", "repo": "OnixResearch/kiln2", "head_digest": format!("b3:{}", "a".repeat(64)), "priority": 1 },
            "octet_seams_passed": true,
            "non_claims": ["placeholder must be rejected"]
        }))?;
        assert_eq!(
            loopback_http_req(
                leader_addr,
                "POST",
                "/v1/merge-verdicts",
                Some(tok),
                Some(&bad_placeholder)
            )?
            .0,
            400
        );
        let bad_nc = serde_json::to_vec(&serde_json::json!({
            "entry": { "change_id": "no-nc", "repo": "OnixResearch/kiln2", "head_digest": head_digest, "priority": 1 },
            "octet_seams_passed": true,
            "non_claims": []
        }))?;
        assert_eq!(
            loopback_http_req(
                leader_addr,
                "POST",
                "/v1/merge-verdicts",
                Some(tok),
                Some(&bad_nc)
            )?
            .0,
            400
        );

        // 6-7: Valid POST /v1/workflows + POST /v1/merge-verdicts succeed & replicate to follower.
        let (wf_code, wf_body) = loopback_http_req(
            leader_addr,
            "POST",
            "/v1/workflows",
            Some(tok),
            Some(&wf_req),
        )?;
        assert_eq!(wf_code, 200, "workflow admit failed: {wf_body}");
        let wf_json: serde_json::Value = serde_json::from_str(&wf_body)?;
        assert_eq!(
            wf_json
                .get("compiled_workflow_count")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            wf_json
                .get("replicated_peers_ok")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );

        let (mv_code, mv_body) = loopback_http_req(
            leader_addr,
            "POST",
            "/v1/merge-verdicts",
            Some(tok),
            Some(&verdict_req),
        )?;
        assert_eq!(mv_code, 200, "merge verdict failed: {mv_body}");
        let mv_json: serde_json::Value = serde_json::from_str(&mv_body)?;
        assert_eq!(
            mv_json
                .get("merge_verdict_count")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            mv_json
                .get("admitted_merge_count")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            mv_json
                .get("replicated_peers_ok")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );

        // 8-11: Verify GET /v1/status, /v1/cockpit/contract, /v1/cockpit/events, /v1/workflows, /v1/merge-verdicts.
        let (st_code, st_body) = loopback_http_req(leader_addr, "GET", "/v1/status", None, None)?;
        assert_eq!(st_code, 200);
        let fleet: proj::FleetStatusView = serde_json::from_str(&st_body)?;
        assert_eq!(fleet.compiled_workflow_count, 1);
        assert_eq!(fleet.merge_verdict_count, 1);
        assert_eq!(fleet.admitted_merge_count, 1);
        assert_eq!(fleet.rejected_merge_count, 0);

        let (cc_code, cc_body) =
            loopback_http_req(leader_addr, "GET", "/v1/cockpit/contract", None, None)?;
        assert_eq!(cc_code, 200);
        let contract: proj::CockpitSnapshotEnvelope = serde_json::from_str(&cc_body)?;
        assert_eq!(
            contract.workflow_identities,
            vec![compiled.lattice_workflow_identity.clone()]
        );

        let (sse_code, sse_body) =
            loopback_http_req(leader_addr, "GET", "/v1/cockpit/events", None, None)?;
        assert_eq!(sse_code, 200);
        assert!(sse_body.contains("\"compiled_workflow_count\":1"));
        assert!(sse_body.contains("\"merge_verdict_count\":1"));

        let (lw_code, lw_body) =
            loopback_http_req(leader_addr, "GET", "/v1/workflows", None, None)?;
        assert_eq!(lw_code, 200);
        assert!(lw_body.contains(&compiled.lattice_workflow_identity));

        // 12-13: Flight-recorder export + deterministic replay verifies workflow_admit + merge_verdict turns.
        let (ex_code, ex_body) =
            loopback_http_req(leader_addr, "GET", "/v1/trace/export", None, None)?;
        assert_eq!(ex_code, 200);
        let (rp_code, rp_body) = loopback_http_req(
            leader_addr,
            "POST",
            "/v1/trace/replay",
            None,
            Some(ex_body.as_bytes()),
        )?;
        assert_eq!(rp_code, 200);
        let rp_json: serde_json::Value = serde_json::from_str(&rp_body)?;
        assert_eq!(
            rp_json.get("ok").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            rp_json
                .get("deterministic")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            rp_json
                .get("replayed_turns")
                .and_then(serde_json::Value::as_u64),
            Some(2)
        );

        // Follower received replicated state + rejects direct follower writes with 503 not_leader.
        let (fs_code, fs_body) = loopback_http_req(follower_addr, "GET", "/v1/status", None, None)?;
        assert_eq!(fs_code, 200);
        let follower_fleet: proj::FleetStatusView = serde_json::from_str(&fs_body)?;
        assert_eq!(follower_fleet.compiled_workflow_count, 1);
        assert_eq!(follower_fleet.merge_verdict_count, 1);
        assert_eq!(follower_fleet.state_digest, fleet.state_digest);
        assert_eq!(
            loopback_http_req(follower_addr, "POST", "/v1/workflows", None, Some(&wf_req))?.0,
            503
        );
        assert_eq!(
            loopback_http_req(
                follower_addr,
                "POST",
                "/v1/merge-verdicts",
                None,
                Some(&verdict_req)
            )?
            .0,
            503
        );

        l_handle
            .join()
            .map_err(|_| te("leader thread panicked"))??;
        f_handle
            .join()
            .map_err(|_| te("follower thread panicked"))??;

        // Fresh Redb reload survives restart with identical counts and state_digest.
        let p_reload = TcpListener::bind("127.0.0.1:0")?;
        let reload_addr = p_reload.local_addr()?;
        drop(p_reload);
        let reload_cfg = FleetServerConfig {
            bind: reload_addr.to_string(),
            generation: 1,
            max_requests: 2,
            shadow_readonly: false,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let reload_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let r_handle =
            std::thread::spawn(move || serve_fleet_http(&reload_cfg, &reload_eps, "onix-prod"));
        let (rs_code, rs_body) = loopback_http_req(reload_addr, "GET", "/v1/status", None, None)?;
        assert_eq!(rs_code, 200);
        let reloaded_fleet: proj::FleetStatusView = serde_json::from_str(&rs_body)?;
        assert_eq!(reloaded_fleet.compiled_workflow_count, 1);
        assert_eq!(reloaded_fleet.merge_verdict_count, 1);
        assert_eq!(reloaded_fleet.admitted_merge_count, 1);
        assert_eq!(reloaded_fleet.state_digest, fleet.state_digest);

        let (rm_code, rm_body) =
            loopback_http_req(reload_addr, "GET", "/v1/merge-verdicts", None, None)?;
        assert_eq!(rm_code, 200);
        assert!(rm_body.contains("wave26-live-wf"));
        r_handle
            .join()
            .map_err(|_| te("reload thread panicked"))??;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
