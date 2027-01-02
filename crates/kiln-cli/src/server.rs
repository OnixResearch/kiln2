//! Durable Aspen Multi-Raft (`molten-raft-runtime`) & mutual-authenticated Iroh QUIC (`molten-fabric-transport`) edge.
// r[impl kiln2.triad_native.live_fleet_cli_transport]
// r[impl kiln2.triad_native.live_molten_raft_and_fabric_edge]
// r[impl kiln2.triad_native.epistemic_cockpit_factory_projection]
// r[impl kiln2.triad_native.single_operator_tcb_steering_surface]
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bounded_http_core as http;
use clap::{Args, ValueEnum};
use kiln_aspen_actors as asp;
use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRequest, ClaimScope, DirectLanIrohUri,
    HolderId, MergeGateVerdict, MergeTrainEntry, MergeTrainInput, NegativeDenyReceipt,
    PinnedTrustRoot, ProofCertReceipt, VeinDriftFinding, evaluate_merge_gate,
    has_forbidden_control_byte,
};
use kiln_forge_github::{validate_repo_name, verify_webhook_signature};
use kiln_lattice_compiler as lat;
use kiln_projections as proj;
use molten_core::compute_capacity as cap_core;
use molten_raft_runtime::multiraft::{MultiRaftGroupConfig, MultiRaftNodeHost, ScopedWireFrame};
use molten_raft_runtime::store::MultiRaftRedbStore;
use molten_raft_runtime::wire::{ClusterKey, RuntimeFrame, decode_frame, encode_frame};
use redb::{
    Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, TableError,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener as AsyncTcpListener, TcpStream as AsyncTcpStream, UnixListener};
use tokio::sync::{
    Notify, OwnedSemaphorePermit, RwLock as AsyncRwLock, Semaphore, broadcast, mpsc as tokio_mpsc,
    oneshot, watch,
};

use crate::commands::{
    CliError, aliases, cgetters, cli_args, consts, copy_enum, def_fns, dto, getters, guard_all,
    map_match, mk, parse_b3, plain_struct,
};
use crate::iroh_transport::{
    self as iroh_tx, InboundIrohCall, IrohAlpn, IrohRaftResponse, IrohRuntimeHandle,
};
use crate::mcp::{McpTrustDomain, has_secret, verify_scoped_cap_token};
use crate::vault;

type Res<T> = Result<T, CliError>;
aliases! { Snap = asp::SdlcDataspaceSnapshot, Env = RedbRaftSnapshotEnvelope, Rtr = asp::SdlcPartitionRouter, PFrame = asp::PartitionTransportFrame, Stream = proj::CockpitProjectionStream, SFrame = proj::CockpitStreamFrame, Cfg = FleetServerConfig, Eps = LiveEndpoints, HttpReq = Result<ParsedReq, (u16, String)> }
consts! {
    pub MAX_FLEET_HTTP_BYTES: u64 = 262_144, MAX_STATIC_ASSET_BYTES: u64 = 33_554_432,
    MAX_CONCURRENT_CONNS: usize = 256, MAX_LIVE_SSE_CONNS: usize = 64, SSE_BROADCAST_CAP: usize = 256, DEFAULT_SNAPSHOT_INTERVAL: u64 = 32,
    MAX_REDB_RAFT_LOG_WINDOW: u64 = 256, MAX_KEEPALIVE_REQS: usize = 1_000, HTTP_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(15), MAX_WRITE_BATCH: usize = 32,
    MAX_IMMUTABLE_CAS_ENTRIES: usize = 64, MAX_IMMUTABLE_CAS_ENTRY_BYTES: usize = 65_536, MRAFT_PUMP_CAP: usize = 32,
    pub METRICS_SCHEMA: &str = "kiln2.runtime-metrics.v1",
    pub MOLTEN_RAFT_RUNTIME_SCHEMA: &str = "molten-raft-runtime.edge.v1",
    pub MOLTEN_FABRIC_TRANSPORT_SCHEMA: &str = "molten-fabric-transport.iroh-quic.v1",
    pub OPERATOR_STEERING_SCHEMA: &str = "kiln2.operator-steering-receipt.v1",
    pub PRESERVES_ASSERTION_EVENT_SCHEMA: &str = "kiln2.preserves-assertion-event.v1",
    pub FLIGHT_RECORDER_CAPSULE_SCHEMA: &str = "kiln2.flight-recorder-capsule.v1",
    pub FLIGHT_RECORDER_REPLAY_SCHEMA: &str = "kiln2.flight-recorder-replay.v1",
    pub CAS_ROOTS_SCHEMA: &str = "kiln2.cas-roots.v1", pub ZERO_TRUST_LINEAGE_SCHEMA: &str = "kiln2.zero-trust-lineage.v1",
    pub SCOPE_LATTICE_APPROVALS: &str = "steering:lattice_approvals_decide",
    pub SCOPE_LATTICE_ORCH: &str = "steering:lattice_orchestration_approve",
    pub SCOPE_MANTLE_ROLLBACK: &str = "steering:mantle_generation_rollback",
    RUNTIME_NC: &str = "verified Redb Multi-Raft projection does not grant write authority",
    REDB_HARD_STATE_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_hard_state"),
    REDB_RAFT_LOG_TABLE: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("kiln2_raft_log"),
    REDB_PROJECTS_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_projects"),
    REDB_TRACE_LOG_TABLE: TableDefinition<'_, u64, &[u8]> = TableDefinition::new("kiln2_trace_log"),
    REDB_CAS_BLOCKS_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_cas_blocks"),
    REDB_COMPUTE_RES_TABLE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("kiln2_compute_reservations"),
}
copy_enum! {
    pub RaftStorageBackend { Redb, Sqlite, InMemoryEphemeral }
    pub QuorumStatus { Healthy, Lost }
    pub PeerTransportProtocol { IrohQuicMutualAuth, RawTcp, Unauthenticated }
    pub ApprovalDecision { Approve, Reject }
    pub WriteAuthPolicy { UdsPeerCredAndCapabilityOnly, AllowLegacyBearerFallback }
    pub ChangeRequestStatus { Open, ApprovedBan5, Landed, Rejected } pub ChangeDecision { ApproveBan5, Reject, MarkLanded }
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
    FleetServerConfig { #[arg(long, default_value = "127.0.0.1:0")] bind: String, #[arg(long, default_value_t = 1)] generation: u64, #[arg(long, default_value_t = 1)] max_requests: usize, #[arg(long)] shadow_readonly: bool, #[arg(long)] redb_snapshot_path: Option<String>, #[arg(long)] redb_db_path: Option<String>, #[arg(long)] peer_trust_root: Option<String>, #[arg(long)] local_node_id: Option<String>, #[arg(long)] leadership_transfer_path: Option<String>, #[arg(long = "replication-peer")] replication_peers: Vec<String>, #[arg(long)] replication_bind: Option<String>, #[arg(long)] github_webhook_secret_path: Option<String>, #[arg(long, value_enum, default_value_t = NodeRole::Leader)] role: NodeRole, #[arg(long)] cockpit_web_dir: Option<String>, #[arg(long)] cas_dir: Option<String>, #[arg(long)] mantle_cas_url: Option<String>, #[arg(long, default_value_t = 0)] auto_elect_timeout_ms: u64, #[arg(long)] iroh_secret_key_file: Option<String>, #[arg(long)] iroh_bind: Option<String>, #[arg(long = "iroh-peer")] iroh_peers: Vec<String>, #[arg(long, value_enum, default_value_t = iroh_tx::IrohTlsKexPolicyArg::HybridPqPreferred)] iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg, #[arg(long)] local_write_token_file: Option<String>, #[arg(long, default_value_t = 32)] snapshot_interval: u64, #[arg(long)] unix_bind: Option<String>, #[arg(long = "uds-allow-uid")] uds_allow_uids: Vec<u32>, #[arg(long)] vault_url: Option<String>, #[arg(long)] vault_socket: Option<String>, #[arg(long)] molten_bin: Option<String>, #[arg(long)] capability_pubkey_file: Option<String>, #[arg(long)] fabric_ticket_path: Option<String>, #[arg(long)] actor_wasm_path: Option<String>, #[arg(long)] compute_state_root: Option<String>, #[arg(long)] compute_offer_path: Option<String>, #[arg(long)] strict_uds_cap_auth: bool }
}
impl LiveEndpoints {
    cgetters! { pub fn is_live(&self) -> bool { self.aspen_endpoint.is_some() || self.lattice_endpoint.is_some() || self.fabric_peer.is_some() } }
}
dto! {
    pub RedbHardState { pub term: u64, #[serde(default, skip_serializing_if = "Option::is_none")] pub voted_for: Option<String>, pub commit_index: u64, pub applied_index: u64, pub prevote_enabled: bool, pub transfer_leadership_supported: bool, pub storage_backend: RaftStorageBackend, pub quorum: QuorumStatus, #[serde(default = "default_term_one")] pub current_term: u64, #[serde(default, skip_serializing_if = "Option::is_none")] pub leader_id: Option<String>, #[serde(default)] pub leader_lease_until_ms: u64 }
    pub EnrolledProject { pub repo: String, pub vcs: String, pub default_branch: String, #[serde(default)] pub claim_units: Vec<String>, #[serde(default)] pub cairn_enabled: bool, #[serde(default)] pub vein_octet_enabled: bool, #[serde(default)] pub mneme_enabled: bool, #[serde(default)] pub mantle_native: bool, #[serde(default, skip_serializing_if = "Option::is_none")] pub tier: Option<String> }
    pub VerifiedForgeEvent { pub delivery_id: String, pub event: String, pub repo: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub action: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub pr_number: Option<u64>, #[serde(default, skip_serializing_if = "Option::is_none")] pub head_sha: Option<String>, pub payload_blake3: Blake3Hex64 }
    pub RedbRaftSnapshotEnvelope { pub schema: String, pub cluster_id: String, pub generation: u64, pub leader_node_id: String, pub hard_state: RedbHardState, pub log_digest: Blake3Hex64, pub snapshot_blake3: Blake3Hex64, pub snapshot: Snap, pub non_claims: Vec<String>, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub projects: BTreeMap<String, EnrolledProject>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub forge_events: Vec<VerifiedForgeEvent>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub compiled_workflows: Vec<lat::CompiledWorkflow>, #[serde(default)] pub ext_sequence: u64, #[serde(default)] pub max_claim_id_issued: u64, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub state_roots: BTreeMap<String, String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub last_trace_turn: Option<TraceTurnRecord>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub compute_reservations: Vec<serde_json::Value>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub change_requests: Vec<ChangeRequestRecord> }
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
    pub RaftAppendRequest { pub term: u64, pub leader_id: String, #[serde(default)] pub prev_log_index: u64, #[serde(default)] pub entries: Vec<RedbRaftSnapshotEnvelope>, #[serde(default, skip_serializing_if = "Option::is_none")] pub projects_omitted_root: Option<String> }
    pub RaftSyncRootRequest { pub term: u64, pub leader_id: String, pub commit_index: u64, pub state_root: String, #[serde(default)] pub block_hashes: Vec<String>, #[serde(default)] pub blocks: Option<BTreeMap<String, Vec<u8>>> }
    pub CasStateRootManifest { pub commit_index: u64, pub term: u64, pub sequence: u64, pub projects_root: String, pub claims_root: String, pub forge_root: String, pub trace_head_hash: String, pub state_digest: Blake3Hex64 }
    pub TraceTurnRecord { pub turn_index: u64, pub commit_index: u64, pub term: u64, pub kind: TraceTurnKind, pub pre_state_digest: Blake3Hex64, pub post_state_digest: Blake3Hex64, pub timestamp_ms: u64, pub payload_json: serde_json::Value, #[serde(default, skip_serializing_if = "String::is_empty")] pub prev_turn_hash: String, #[serde(default, skip_serializing_if = "String::is_empty")] pub turn_hash: String }
    pub FlightRecorderCapsule { pub schema: String, pub cluster: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub actor_id: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub base_envelope: Option<Env>, pub turn_count: u64, pub final_state_digest: Blake3Hex64, #[serde(default)] pub capsule_digest: String, #[serde(default, skip_serializing_if = "String::is_empty")] pub evidence_schema: String, #[serde(default, skip_serializing_if = "String::is_empty")] pub preserves_evidence_digest: String, pub turns: Vec<TraceTurnRecord> }
    pub ComputeReserveRequest { pub view: String, pub pools: Vec<String>, #[serde(default)] pub consumer: Option<String>, #[serde(default)] pub ttl_secs: Option<u64>, #[serde(default)] pub state_root: Option<String> }
    pub ChangeRequestRecord { pub change_id: String, pub repo: String, pub tier: ChangeTier, pub base_branch: String, pub head_sha: String, pub head_digest: Blake3Hex64, pub route_kind: ChangeRouteKind, pub gate_digest: String, pub cas_bundle_hash: String, #[serde(default)] pub changed_files: Vec<String>, #[serde(default = "default_cr_open")] pub status: ChangeRequestStatus, #[serde(default, skip_serializing_if = "Option::is_none")] pub decided_by: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub decision_note: Option<String>, #[serde(default)] pub updated_at_ms: u64 }
    pub ChangeDecideRequest { pub change_id: String, pub decision: ChangeDecision, pub operator_id: String, pub expected_head_digest: Blake3Hex64, #[serde(default, skip_serializing_if = "Option::is_none")] pub note: Option<String> }
}
plain_struct! {
    pub MoltenRaftRuntimeEdge { cluster_id: String, min_generation: u64, last_term: u64, last_commit_index: u64, leader_node_id: Option<String>, fabric_peers: Vec<DirectLanIrohUri> }
    pub FleetTransportClient { endpoints: LiveEndpoints, min_generation: u64, last_cursor: Option<proj::CockpitStreamCursor> }
}
def_fns! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)] #[repr(usize)] pub enum CachePartition { Claims, Projects, Changes, ImmutableCas, Global }
    impl CachePartition { pub const ALL: [Self; 5] = [Self::Claims, Self::Projects, Self::Changes, Self::ImmutableCas, Self::Global]; pub const fn index(self) -> usize { self as usize } pub const fn as_str(self) -> &'static str { map_match! { self => { Self::Claims => "claims", Self::Projects => "projects", Self::Changes => "changes", Self::ImmutableCas => "immutable_cas", Self::Global => "global" } } } }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] pub enum ChangeTier { #[serde(rename = "core-infra", alias = "core_infra", alias = "ban5")] CoreInfra, #[serde(rename = "kernel")] Kernel, #[serde(rename = "factory")] Factory, #[serde(rename = "lab-app", alias = "lab_app")] LabApp, #[serde(rename = "ui")] Ui, #[serde(rename = "tier-1", alias = "tier1")] Tier1, #[serde(rename = "tier-2", alias = "tier2")] Tier2, #[serde(rename = "tier-3", alias = "tier3")] Tier3 }
    impl ChangeTier { pub const fn as_str(self) -> &'static str { map_match! { self => { Self::CoreInfra => "core-infra", Self::Kernel => "kernel", Self::Factory => "factory", Self::LabApp => "lab-app", Self::Ui => "ui", Self::Tier1 => "tier-1", Self::Tier2 => "tier-2", Self::Tier3 => "tier-3" } } } }
    impl std::fmt::Display for ChangeTier { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) } }
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum ChangeRouteKind { AutoMergeReady, #[serde(alias = "ban5")] HumanBan5ApprovalRequired, HumanApprovalRequired, SpeculativeMerge, Rejected }
    impl ChangeRouteKind { pub const fn as_str(self) -> &'static str { map_match! { self => { Self::AutoMergeReady => "auto_merge_ready", Self::HumanBan5ApprovalRequired => "human_ban5_approval_required", Self::HumanApprovalRequired => "human_approval_required", Self::SpeculativeMerge => "speculative_merge", Self::Rejected => "rejected" } } } }
    impl std::fmt::Display for ChangeRouteKind { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.as_str()) } }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)] #[serde(rename_all = "snake_case")] pub enum TraceTurnKind { ClaimAcquire, ClaimTouch, ClaimRenew, ClaimWiden, ClaimNarrow, ClaimRelease, ProjectEnroll, GithubWebhook, MergeVerdict, #[serde(alias = "workflow_upsert")] WorkflowAdmit, #[serde(alias = "change_upsert")] ChangeSubmit, ChangeDecide, ComputeReserve }
    impl TraceTurnKind { #[cfg(test)] pub const ALL: [Self; 13] = [Self::ClaimAcquire, Self::ClaimTouch, Self::ClaimRenew, Self::ClaimWiden, Self::ClaimNarrow, Self::ClaimRelease, Self::ProjectEnroll, Self::GithubWebhook, Self::MergeVerdict, Self::WorkflowAdmit, Self::ChangeSubmit, Self::ChangeDecide, Self::ComputeReserve]; pub const fn as_str(self) -> &'static str { map_match! { self => { Self::ClaimAcquire => "claim_acquire", Self::ClaimTouch => "claim_touch", Self::ClaimRenew => "claim_renew", Self::ClaimWiden => "claim_widen", Self::ClaimNarrow => "claim_narrow", Self::ClaimRelease => "claim_release", Self::ProjectEnroll => "project_enroll", Self::GithubWebhook => "github_webhook", Self::MergeVerdict => "merge_verdict", Self::WorkflowAdmit => "workflow_admit", Self::ChangeSubmit => "change_submit", Self::ChangeDecide => "change_decide", Self::ComputeReserve => "compute_reserve" } } } pub const fn is_ext_dirty(self) -> bool { matches!(self, Self::ProjectEnroll | Self::GithubWebhook | Self::WorkflowAdmit | Self::ChangeSubmit | Self::ChangeDecide) } }
    #[derive(Clone, Debug, Eq, PartialEq)] pub enum WriteAuthorityMode { ShadowReadOnly, FollowerReadOnly { leader_hint: Option<String> }, LeaderReadWrite }
    impl WriteAuthorityMode { pub fn resolve(shadow_readonly: bool, role: NodeRole, leader_hint: Option<&str>, leader_id: Option<&str>) -> Self { if shadow_readonly { Self::ShadowReadOnly } else { map_match! { role => { NodeRole::Leader => Self::LeaderReadWrite, NodeRole::Follower | NodeRole::Witness => Self::FollowerReadOnly { leader_hint: leader_hint.or(leader_id).map(str::to_owned) } } } } } pub fn admit(&self, role: NodeRole, current_term: u64, leader_id: Option<&str>, shadow_msg: &str) -> Result<(), (u16, String)> { map_match! { self => { Self::LeaderReadWrite => Ok(()), Self::ShadowReadOnly => Err(http_err(403, shadow_msg)), Self::FollowerReadOnly { leader_hint } => Err((503, serde_json::json!({ "error": "not_leader", "role": role.as_str(), "current_term": current_term, "leader_id": leader_id, "leader_hint": leader_hint.as_deref().or(leader_id) }).to_string())) } } } }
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
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct TrainDispatchReq { batch: lat::SpeculativeTrainBatch, #[serde(default)] policy: Option<lat::DispatchAdmissionPolicy> }
    #[derive(Clone, Debug, Deserialize)] #[serde(deny_unknown_fields)] struct ComputePlaceReq { hosts: Vec<kiln_domain::HostSiliconSnapshot>, request: kiln_domain::PlacementRequest }
    pub fn read_json_arg(input: &str) -> Result<Vec<u8>, CliError> { if let Some(p) = input.strip_prefix('@') { fs::read(p).map_err(|e| CliError::Transport(e.to_string())) } else { Ok(input.as_bytes().to_vec()) } }
    pub fn eval_train_dispatch_json(body: &[u8]) -> (u16, String) { let r: TrainDispatchReq = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid train dispatch request: {e}")) }; let policy = r.policy.unwrap_or_else(lat::DispatchAdmissionPolicy::strict_default); let route = lat::evaluate_speculative_dispatch(&r.batch, &policy); let digest = lat::speculative_dispatch_digest(&r.batch, &route); let ok = !matches!(route, lat::DispatchRoute::Rejected(_)); (if ok { 200 } else { 422 }, serde_json::json!({ "ok": ok, "schema": lat::SPECULATIVE_DISPATCH_SCHEMA, "batch_id": r.batch.batch_id, "item_count": r.batch.items.len(), "route_kind": route.as_str(), "route": route, "dispatch_digest": digest, "policy": policy, "non_claims": r.batch.non_claims }).to_string()) }
    pub fn eval_compute_place_json(body: &[u8]) -> (u16, String) { let r: ComputePlaceReq = match serde_json::from_slice(body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid compute place request: {e}")) }; let decision = kiln_domain::plan_fleet_placement(&r.hosts, &r.request); let ok = matches!(decision, kiln_domain::PlacementDecision::Admit { .. }); let payload = serde_json::json!({ "ok": ok, "schema": "kiln2.silicon-placement.v1", "workload_id": r.request.workload_id, "priority": r.request.priority, "host_count": r.hosts.len(), "min_vram_headroom_bytes": kiln_domain::MIN_VRAM_HEADROOM_BYTES, "decision": decision }); let digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&payload).unwrap_or_default()).to_wire(); let mut obj = payload; if let Some(m) = obj.as_object_mut() { m.insert("placement_digest".into(), serde_json::Value::String(digest)); } (if ok { 200 } else { 409 }, obj.to_string()) }
    impl NodeRole { pub const fn as_str(self) -> &'static str { map_match! { self => { Self::Leader => "leader", Self::Follower => "follower", Self::Witness => "witness" } } } }
    impl WriteAuthPolicy { pub const fn from_strict(strict: bool) -> Self { if strict { Self::UdsPeerCredAndCapabilityOnly } else { Self::AllowLegacyBearerFallback } } }
    const fn default_term_one() -> u64 { 1 } const fn default_cr_open() -> ChangeRequestStatus { ChangeRequestStatus::Open }
    fn sync_hard_state(env: &mut Env) { let t = env.hard_state.term.max(env.hard_state.current_term).max(1); (env.hard_state.term, env.hard_state.current_term) = (t, t); if env.hard_state.leader_id.is_none() && !env.leader_node_id.trim().is_empty() { env.hard_state.leader_id = Some(env.leader_node_id.clone()); } }
    #[derive(Clone, Debug, Deserialize)] struct RaftVoteResp { term: u64, vote_granted: bool } #[derive(Clone, Debug, Deserialize)] struct RaftAppendErrResp { #[serde(default)] term: u64, #[serde(default)] reason: String } #[derive(Clone, Debug, Deserialize)] struct RaftAppendOkResp { #[serde(default)] follower_redb_us: u64 } #[derive(Clone, Debug, Deserialize)] struct RaftLogPage { entries: Vec<Env> }
    struct ParsedReq { method: String, path: String, query: String, headers: BTreeMap<String, String>, body: Vec<u8>, iroh_verified: bool, uds_peer_uid: Option<u32> } impl ParsedReq { fn hdr(&self, name: &str) -> Option<&str> { self.headers.get(name).map(String::as_str) } }
    #[derive(Clone, Default)] struct ReadCacheSnapshot { epoch: u64, entries: BTreeMap<String, (u16, &'static str, Arc<Vec<u8>>)> }
    struct LatencyRing { count: AtomicUsize, slots: [AtomicU64; 64] } impl Default for LatencyRing { fn default() -> Self { mk! { Self { count: AtomicUsize::new(0), slots: std::array::from_fn(|_| AtomicU64::new(0)) } } } }
    impl LatencyRing { fn record(&self, us: u64) { let i = self.count.fetch_add(1, Ordering::Relaxed) & 63; if let Some(s) = self.slots.get(i) { s.store(us.max(1), Ordering::Relaxed); } } fn summary(&self) -> (u64, u64, u64, u64, usize) { let n = self.count.load(Ordering::Relaxed).min(64); if n == 0 { return (0, 0, 0, 0, 0); } let mut v: Vec<u64> = self.slots.iter().take(n).map(|s| s.load(Ordering::Relaxed)).filter(|&x| x > 0).collect(); if v.is_empty() { return (0, 0, 0, 0, 0); } v.sort_unstable(); let pct = |p: usize| v.get((v.len().saturating_sub(1).saturating_mul(p)) / 100).copied().unwrap_or(0); (pct(50), pct(95), pct(99), v.last().copied().unwrap_or(0), v.len()) } }
    struct FederatedAssertionBus(watch::Sender<Arc<asp::FederatedAssertionRing>>);
    impl Default for FederatedAssertionBus { fn default() -> Self { Self(watch::channel(Arc::new(asp::FederatedAssertionRing::new("kiln2-local"))).0) } }
    impl FederatedAssertionBus { fn emit<F: FnOnce(&mut asp::FederatedAssertionRing)>(&self, f: F) { self.0.send_modify(|arc| f(Arc::make_mut(arc))); } fn snapshot(&self) -> Arc<asp::FederatedAssertionRing> { Arc::clone(&self.0.borrow()) } fn set_origin(&self, node: &str) { let _ = self.0.send_replace(Arc::new(asp::FederatedAssertionRing::new(node))); } }
    #[derive(Default)] struct ServeMetrics { http_reqs: AtomicU64, cache_hits: AtomicU64, cache_misses: AtomicU64, part_hits: [AtomicU64; 5], part_misses: [AtomicU64; 5], write_commits: AtomicU64, write_batches: AtomicU64, write_batch_max: AtomicU64, repl_ok: AtomicU64, repl_err: AtomicU64, last_write_us: AtomicU64, last_repl_us: AtomicU64, projects_elided: AtomicU64, projects_bytes_saved: AtomicU64, log_pruned: AtomicU64, redb_compactions: AtomicU64, active_sse: AtomicU64, keepalive_reused: AtomicU64, write_lat: LatencyRing, repl_lat: LatencyRing, federated: FederatedAssertionBus }
    struct QueuedClaimWrite { path: String, body: Vec<u8>, started: Instant, reply: oneshot::Sender<(u16, String)> } enum WriteActorCmd { Claim(QueuedClaimWrite), Exclusive(oneshot::Sender<oneshot::Sender<()>>) }
    struct ServeState { env: Env, actor: asp::SdlcDataspaceActor, multiraft: MultiRaftNodeHost, multiraft_ops: u64, mraft_outbox: Vec<ScopedWireFrame>, prolly_root: String, prolly_block_hashes: Vec<String>, compute_state: cap_core::CapacityState, persisted_reservations: Vec<serde_json::Value>, actor_wasm_audit: Option<serde_json::Value>, stream: Stream, last_now_ms: u64, db: Option<Arc<Database>>, replicated_peers_ok: usize, seen_deliveries: BTreeSet<String>, role: NodeRole, leader_hint: Option<String>, trace_turns: Vec<TraceTurnRecord>, cas_mem: BTreeMap<String, Vec<u8>>, last_leader_contact: Instant, snap_dirty: bool, cached_projects_root: String, cached_forge_root: String, cached_projects_bytes: u64, ext_digest_tail: Vec<u8>, cached_projects_digest: Blake3Hex64, pruned_since_compact: u64 }
    type ImmutableCasMap = BTreeMap<String, Arc<Vec<u8>>>; type PartitionCaches = ([AtomicU64; 5], [watch::Sender<Arc<ReadCacheSnapshot>>; 5], [watch::Receiver<Arc<ReadCacheSnapshot>>; 5], watch::Sender<Arc<ImmutableCasMap>>, watch::Receiver<Arc<ImmutableCasMap>>);
    fn new_partition_caches() -> PartitionCaches { let mut txs = Vec::with_capacity(5); let mut rxs = Vec::with_capacity(5); for _ in 0..5 { let (tx, rx) = watch::channel(Arc::new(mk! { ReadCacheSnapshot { epoch: 1, entries: BTreeMap::new() } })); txs.push(tx); rxs.push(rx); } let (cas_tx, cas_rx) = watch::channel(Arc::new(BTreeMap::new())); let [t0, t1, t2, t3, t4]: [_; 5] = txs.try_into().unwrap_or_else(|_| std::array::from_fn(|_| watch::channel(Arc::new(ReadCacheSnapshot::default())).0)); let [r0, r1, r2, r3, r4]: [_; 5] = rxs.try_into().unwrap_or_else(|_| std::array::from_fn(|_| watch::channel(Arc::new(ReadCacheSnapshot::default())).1)); (std::array::from_fn(|_| AtomicU64::new(1)), [t0, t1, t2, t3, t4], [r0, r1, r2, r3, r4], cas_tx, cas_rx) }
    struct ServeCtx { cfg: Cfg, cl: String, cap_pubkeys: Vec<[u8; 32]>, iroh: Option<Arc<IrohRuntimeHandle>>, state: AsyncRwLock<ServeState>, write_tx: tokio_mpsc::Sender<WriteActorCmd>, mraft_pump_tx: tokio_mpsc::Sender<Vec<ScopedWireFrame>>, sse_tx: broadcast::Sender<String>, sse_sem: Arc<Semaphore>, cache_epochs: [AtomicU64; 5], read_cache_txs: [watch::Sender<Arc<ReadCacheSnapshot>>; 5], read_cache_rxs: [watch::Receiver<Arc<ReadCacheSnapshot>>; 5], cas_cache_tx: watch::Sender<Arc<ImmutableCasMap>>, cas_cache_rx: watch::Receiver<Arc<ImmutableCasMap>>, metrics: ServeMetrics, telemetry: crate::telemetry::TelemetryRegistry, served: AtomicUsize, in_flight: AtomicUsize, drained: Notify, limit: usize, shutdown_tx: watch::Sender<bool> }
    impl ServeCtx { fn record_cache_hit(&self, part: CachePartition) { self.metrics.cache_hits.fetch_add(1, Ordering::Relaxed); if let Some(c) = self.metrics.part_hits.get(part.index()) { c.fetch_add(1, Ordering::Relaxed); } } fn record_cache_miss(&self, part: CachePartition) { self.metrics.cache_misses.fetch_add(1, Ordering::Relaxed); if let Some(c) = self.metrics.part_misses.get(part.index()) { c.fetch_add(1, Ordering::Relaxed); } } fn bump_cache_partition(&self, part: CachePartition) { if part == CachePartition::ImmutableCas { return; } let idx = part.index(); if let (Some(ep), Some(tx)) = (self.cache_epochs.get(idx), self.read_cache_txs.get(idx)) { let next = ep.fetch_add(1, Ordering::AcqRel).saturating_add(1); tx.send_if_modified(|cur| if cur.epoch < next { *cur = Arc::new(mk! { ReadCacheSnapshot { epoch: next, entries: BTreeMap::new() } }); true } else { false }); } } fn bump_write_partition(&self, part: CachePartition) { self.bump_cache_partition(part); if part != CachePartition::Global { self.bump_cache_partition(CachePartition::Global); } } fn bump_cache_all(&self) { for p in [CachePartition::Claims, CachePartition::Projects, CachePartition::Changes, CachePartition::Global] { self.bump_cache_partition(p); } } fn insert_cas_cache(&self, hex: &str, bytes: Arc<Vec<u8>>) { if bytes.len() > MAX_IMMUTABLE_CAS_ENTRY_BYTES { return; } self.cas_cache_tx.send_if_modified(|cur| { if cur.contains_key(hex) { return false; } let mut next = (**cur).clone(); while next.len() >= MAX_IMMUTABLE_CAS_ENTRIES { if let Some(k) = next.keys().next().cloned() { next.remove(&k); } else { break; } } next.insert(hex.to_owned(), bytes); *cur = Arc::new(next); true }); } fn emit_federated<F: FnOnce(&mut asp::FederatedAssertionRing)>(&self, f: F) { self.metrics.federated.emit(f); } async fn acquire_write_turn(&self) -> Option<oneshot::Sender<()>> { let (tx, rx) = oneshot::channel(); self.write_tx.send(WriteActorCmd::Exclusive(tx)).await.ok()?; rx.await.ok() } }
    struct PersistOwnedItem { env: Env, rec: TraceTurnRecord, cas_blocks: Vec<(String, Vec<u8>)> }
    struct PendingCommit { prev_commit: u64, projects_dirty: bool, started: Instant, entries: Vec<Env>, cached_projects_bytes: u64, prolly_us: u64, persist_items: Vec<PersistOwnedItem>, db: Option<Arc<Database>> }
    fn te(m: &str) -> CliError { CliError::Transport(m.into()) } fn td<E: std::fmt::Debug>(e: E) -> CliError { CliError::Transport(format!("bounded-http: {e:?}")) } fn opt<'a>(v: Option<&'a str>, m: &str) -> Res<&'a str> { v.ok_or_else(|| te(m)) } fn check_nc(nc: &[String]) -> Res<()> { guard_all! { te; (!nc.is_empty() && nc.iter().all(|s| !s.trim().is_empty() && !has_secret(s)), "non_claims missing or secret-bearing") }; Ok(()) }
    pub fn compute_redb_snapshot_blake3(snap: &Snap) -> Res<Blake3Hex64> { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(snap)?)) } fn projects_digest(projects: &BTreeMap<String, EnrolledProject>) -> Res<Blake3Hex64> { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(projects)?)) }
    fn build_ext_digest_tail(projects: &BTreeMap<String, EnrolledProject>, forge_events: &[VerifiedForgeEvent], workflows: &[lat::CompiledWorkflow], changes: &[ChangeRequestRecord]) -> Res<Vec<u8>> {
        if projects.is_empty() && forge_events.is_empty() && workflows.is_empty() && changes.is_empty() { return Ok(Vec::new()); }
        let (pj, fj) = (serde_json::to_vec(projects)?, serde_json::to_vec(forge_events)?); let mut out = Vec::with_capacity(pj.len() + fj.len() + 64); out.push(b','); out.extend_from_slice(&pj); out.push(b','); out.extend_from_slice(&fj); if !workflows.is_empty() { out.push(b','); out.extend_from_slice(&serde_json::to_vec(workflows)?); }
        if !changes.is_empty() { out.extend_from_slice(b",\"cr\","); out.extend_from_slice(&serde_json::to_vec(changes)?); } out.push(b']'); Ok(out)
    }
    fn effective_digest_with_tail(base: Blake3Hex64, ext_tail: &[u8]) -> Blake3Hex64 { if ext_tail.is_empty() { base } else { let w = base.to_wire(); Blake3Hex64::hash_slices(&[b"[\"", w.as_bytes(), b"\"", ext_tail]) } }
    fn refresh_ext_cache(st: &mut ServeState) -> Res<()> { st.ext_digest_tail = build_ext_digest_tail(&st.env.projects, &st.env.forge_events, &st.env.compiled_workflows, &st.env.change_requests)?; st.cached_projects_digest = projects_digest(&st.env.projects)?; Ok(()) }
    fn effective_digest_for(actor: &asp::SdlcDataspaceActor, projects: &BTreeMap<String, EnrolledProject>, forge_events: &[VerifiedForgeEvent], workflows: &[lat::CompiledWorkflow], changes: &[ChangeRequestRecord]) -> Res<Blake3Hex64> { Ok(effective_digest_with_tail(actor.snapshot().state_digest, &build_ext_digest_tail(projects, forge_events, workflows, changes)?)) }
    fn effective_snap_state(st: &ServeState) -> Snap { let mut s = st.actor.snapshot(); s.sequence = s.sequence.saturating_add(st.env.ext_sequence); s.state_digest = effective_digest_with_tail(s.state_digest, &st.ext_digest_tail); s }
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
    pub fn run_fleet_steering_request(shadow_readonly: bool, cluster_id: &str, trust_domain: McpTrustDomain, now_secs: u64, raw_body: &[u8]) -> Res<(u16, String)> { guard_all! { te; (!shadow_readonly, "shadow_readonly forbids operator steering mutations"), (u64::try_from(raw_body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering request exceeds MAX_FLEET_HTTP_BYTES") }; let body = serde_json::to_string(&evaluate_operator_steering(shadow_readonly, cluster_id, trust_domain, now_secs, &serde_json::from_slice(raw_body)?)?)?; guard_all! { te; (u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering response exceeds MAX_FLEET_HTTP_BYTES") }; Ok((200, body)) }
    impl MoltenRaftRuntimeEdge {
        pub fn new(cluster_id: &str, min_generation: u64) -> Res<Self> { guard_all! { te; (!cluster_id.trim().is_empty() && min_generation >= 1, "cluster_id and generation >= 1 required") }; Ok(mk! { Self { cluster_id: cluster_id.into(), min_generation, last_term: 0, last_commit_index: 0, leader_node_id: None, fabric_peers: Vec::new() } }) }
        pub fn admit_fabric_peer(&mut self, c: &MoltenFabricPeerConfig) -> Res<DirectLanIrohUri> { guard_all! { te; (c.protocol == PeerTransportProtocol::IrohQuicMutualAuth, "raw TCP or unauthenticated peer transport forbidden"), (!has_secret(&c.peer_uri) && !has_secret(&c.peer_trust_root_hex) && !has_secret(&c.local_node_id_hex), "fabric peer failed secret screen") }; let uri = DirectLanIrohUri::parse(&c.peer_uri).map_err(|_| te("invalid Iroh QUIC URI"))?; PinnedTrustRoot::from_pinned_hex(&c.peer_trust_root_hex).map_err(|_| te("bad peer root"))?; PinnedTrustRoot::from_pinned_hex(&c.local_node_id_hex).map_err(|_| te("bad local root"))?; self.fabric_peers.push(uri.clone()); Ok(uri) }
        pub fn replay_verified_redb_snapshot(&mut self, e: &Env) -> Res<VerifiedRuntimeReceipt> { let hs = &e.hard_state; guard_all! { te; (e.schema == MOLTEN_RAFT_RUNTIME_SCHEMA, "molten-raft-runtime schema mismatch"), (hs.storage_backend == RaftStorageBackend::Redb, "only Redb durable backend permitted; SQLite/ephemeral forbidden"), (hs.prevote_enabled && hs.transfer_leadership_supported, "Raft 9.6 Pre-Vote and 3.10 TransferLeadership required"), (hs.quorum == QuorumStatus::Healthy, "Raft quorum lost"), (hs.term >= self.last_term && hs.term >= 1 && hs.commit_index >= hs.applied_index && hs.commit_index >= self.last_commit_index, "Raft hard-state regressed"), (e.generation >= self.min_generation && e.cluster_id == self.cluster_id && e.snapshot.cluster_id == self.cluster_id, "generation or cluster mismatch"), (!e.leader_node_id.trim().is_empty() && !has_secret(&e.leader_node_id), "leader_node_id invalid"), (!e.log_digest.is_repeated_byte_placeholder() && !e.snapshot_blake3.is_repeated_byte_placeholder(), "placeholder digest forbidden") }; check_nc(&e.non_claims)?; guard_all! { te; (compute_redb_snapshot_blake3(&e.snapshot)? == e.snapshot_blake3, "Redb snapshot BLAKE3 verification failed") }; (self.min_generation, self.last_term, self.last_commit_index) = (e.generation, hs.term, hs.commit_index); self.leader_node_id = Some(e.leader_node_id.clone()); Ok(mk! { VerifiedRuntimeReceipt { schema: MOLTEN_RAFT_RUNTIME_SCHEMA.into(), cluster_id: e.cluster_id.clone(), generation: e.generation, term: hs.term, commit_index: hs.commit_index, leader_node_id: e.leader_node_id.clone(), state_digest: e.snapshot.state_digest, snapshot_blake3: e.snapshot_blake3, schema_blake3: proj::COCKPIT_DTO_SCHEMA_BLAKE3.into(), non_claims: e.non_claims.clone() } }) }
        pub fn apply_leadership_transfer(&mut self, tx: &TransferLeadershipReceipt) -> Res<()> { check_nc(&tx.non_claims)?; guard_all! { te; (self.leader_node_id.as_deref() == Some(tx.from_leader.as_str()), "from_leader mismatch"), (!tx.to_leader.trim().is_empty() && tx.to_leader != tx.from_leader, "target leader invalid"), (tx.term >= self.last_term && tx.commit_index >= self.last_commit_index && tx.generation >= self.min_generation, "TransferLeadership regressed") }; (self.last_term, self.last_commit_index, self.min_generation) = (tx.term, tx.commit_index, tx.generation); self.leader_node_id = Some(tx.to_leader.clone()); Ok(()) }
        getters! { pub fn fabric_peers(&self) -> &[DirectLanIrohUri] { &self.fabric_peers } pub fn leader_node_id(&self) -> Option<&str> { self.leader_node_id.as_deref() } }
    }
    fn admit_https_url(raw: &str) -> Res<(http::CanonicalUrl, http::DestinationProfile)> { guard_all! { te; (!has_secret(raw), "endpoint URL failed secret screen") }; let url = http::CanonicalUrl::parse_https(raw).map_err(td)?; let h = url.host(); guard_all! { te; (!h.eq_ignore_ascii_case("localhost") && !h.ends_with(".localhost"), "disallowed localhost"), (!h.parse::<IpAddr>().is_ok_and(|i| http::classify_address(i) != http::AddressClass::Global), "disallowed non-global IP") }; let d = http::DestinationProfile::new("kiln2-fleet", vec![http::HostPattern::exact(h).map_err(td)?], vec![url.port()], http::AddressPolicy::public_only()).map_err(td)?; http::admit_url(&url, &d).map_err(td)?; Ok((url, d)) }
    fn profiles(destination: http::DestinationProfile) -> Res<http::RequestProfiles> { let n = MAX_FLEET_HTTP_BYTES; let dl = mk! { http::DeadlineProfile { resolve_ms: 1_000, connect_ms: 2_000, tls_ms: 2_000, first_byte_ms: 3_000, idle_ms: 3_000, body_ms: 5_000, total_ms: 8_000 } }; let rs = mk! { http::ResourceLimits { request_body_bytes: n, wire_response_bytes: n, decoded_response_bytes: n, retained_prefix_bytes: 4_096, header_bytes: 16_384, header_count: 32, chunk_bytes: 16_384, decompression_ratio: 4, resolver_candidates: 4, connections: 2 } }; Ok(mk! { http::RequestProfiles { destination, tls: http::TlsProfile::new("kiln2-fleet-tls13", http::TlsVersion::Tls13).map_err(td)?, redirect: http::RedirectProfile::deny().validate().map_err(td)?, deadlines: dl.validate().map_err(td)?, retry: mk! { http::RetryProfile { max_attempts: 1, delay_ms: 0 } }.validate().map_err(td)?, resources: rs.validate().map_err(td)? } }) }
    impl FleetTransportClient {
        pub fn new(endpoints: LiveEndpoints, min_generation: u64) -> Res<Self> { guard_all! { te; (endpoints.is_live() && min_generation > 0, "live endpoints & generation >= 1") }; [&endpoints.aspen_endpoint, &endpoints.lattice_endpoint].into_iter().flatten().try_for_each(|u| admit_https_url(u).map(|_| ()))?; if let Some(p) = &endpoints.fabric_peer { DirectLanIrohUri::parse(p).map_err(|_| te("invalid Iroh QUIC peer"))?; } Ok(mk! { Self { endpoints, min_generation, last_cursor: None } }) }
        pub fn frame_request(ep: &str, path: &str, m: http::HttpMethod, op: &str, body: Vec<u8>) -> Res<http::CanonicalRequest> { let (url, dest) = admit_https_url(&format!("{}{path}", ep.trim_end_matches('/')))?; let hdr = http::PublicHeader::new("accept", "application/json").map_err(td)?; http::CanonicalRequest::admit(mk! { http::RequestDraft { method: m, url, public_headers: vec![hdr], secret_headers: Vec::new(), body, operation: http::OperationId::new(op).map_err(td)?, idempotency: None, profiles: profiles(dest)? } }).map_err(td) }
        pub fn verify_response(&mut self, cl: &str, r: &LiveAuthorityResponse) -> Res<()> { let p = proj::COCKPIT_DTO_SCHEMA_BLAKE3; guard_all! { te; (r.schema_blake3 == p && r.frame.schema_blake3 == p, "COCKPIT_DTO_SCHEMA_BLAKE3 mismatch"), (r.generation >= self.min_generation, "stale Aspen generation"), (r.snapshot.cluster_id == cl, "cluster mismatch") }; check_nc(&r.non_claims)?; proj::verify_cockpit_stream_frame(&r.frame, self.last_cursor.as_ref())?; guard_all! { te; (r.snapshot.state_digest == r.frame.cursor.state_digest, "state_digest mismatch") }; self.min_generation = r.generation; self.last_cursor = Some(r.frame.cursor.clone()); Ok(()) }
        pub fn fetch_snapshot(&mut self, cl: &str) -> Res<Snap> { let ep = opt(self.endpoints.aspen_endpoint.as_deref(), "--aspen-endpoint required")?; let _ = Self::frame_request(ep, "/v1/snapshot", http::HttpMethod::Get, "kiln2.aspen.snapshot", vec![])?; if let Some(p) = self.endpoints.authority_response_path.as_deref() { let r: LiveAuthorityResponse = serde_json::from_str(&fs::read_to_string(p).map_err(|e| te(&e.to_string()))?)?; self.verify_response(cl, &r)?; return Ok(r.snapshot); } Err(te(&format!("live Iroh QUIC unavailable for `{cl}`; raw TCP/offline_snap forbidden"))) }
    }
    pub fn validate_aspen_frame_and_project(r: &Rtr, f: &PFrame, mg: u64, snap: &Snap, wfs: &[lat::CompiledWorkflow], st: &mut Stream, md: proj::StreamResumeMode) -> Res<SFrame> { guard_all! { te; (f.generation >= mg.max(1), "stale Aspen generation") }; asp::validate_partition_transport_frame(r, f)?; let prev = st.cursor().cloned(); let out = st.advance(md, snap, wfs, &[], &[])?; proj::verify_cockpit_stream_frame(&out, prev.as_ref())?; Ok(out) }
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
    fn load_verified_redb_envelope(cfg: &Cfg, eps: &Eps, cl: &str) -> Res<(Env, VerifiedRuntimeReceipt, Option<Arc<Database>>)> {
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
        let db = cfg.redb_db_path.as_deref().map(redb_open_or_create).transpose()?.map(Arc::new);
        let seeded = match db.as_deref().map(redb_read_current).transpose()? { Some(Some(b)) => Some(serde_json::from_slice::<Env>(&b)?), _ => None };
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
        if !from_db && let Some(d) = db.as_deref() { let _ = persist_commit_atomic(Some(d), &mut BTreeMap::new(), &Cfg::default(), mk! { PersistBatch { force_snap: false, projects_dirty: true, trace_rec: None, cas_blocks: &[] } }, &mut env)?; }
        Ok((env, rcpt, db))
    }
    fn claim_num(id: &str) -> Option<u64> { id.strip_prefix("claim-")?.parse().ok() }
    fn scope_covers(outer: &ClaimScope, inner: &ClaimScope) -> bool { outer.target == inner.target && (outer.is_whole_target() || outer.unit == inner.unit || inner.unit.strip_prefix(outer.unit.as_str()).is_some_and(|r| r.starts_with('/'))) }
    fn status_reason(code: u16) -> &'static str { map_match! { code => { 200 => "OK", 400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed", 409 => "Conflict", 413 => "Payload Too Large", 500 => "Internal Server Error", 501 => "Not Implemented", 503 => "Service Unavailable", _ => "Error" } } }
    fn ct_eq(a: &str, b: &str) -> bool { let (ab, bb) = (a.as_bytes(), b.as_bytes()); ab.len() == bb.len() && ab.iter().zip(bb).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }
    fn peer_id_matches(expected_csv: &str, got: &str) -> bool { expected_csv.split(',').map(str::trim).filter(|s| !s.is_empty()).any(|p| ct_eq(got, p)) }
    fn require_peer_auth(cfg: &Cfg, req: &ParsedReq, unset_code: u16, bad_code: u16) -> Result<(), (u16, String)> { if req.iroh_verified { return Ok(()); } let Some(expected) = cfg.peer_trust_root.as_deref().filter(|s| !s.trim().is_empty()) else { return Err(http_err(unset_code, "peer_trust_root unconfigured")); }; if !req.hdr("x-kiln2-peer-id").is_some_and(|got| peer_id_matches(expected, got)) { return Err(http_err(bad_code, "missing or invalid X-Kiln2-Peer-Id")); } Ok(()) }
    type SecretFileCache = watch::Sender<Arc<BTreeMap<String, (Option<SystemTime>, u64, String)>>>;
    fn cached_read_secret_file(path: &str) -> Result<String, std::io::Error> { static CACHE: OnceLock<SecretFileCache> = OnceLock::new(); let meta = fs::metadata(path)?; let sig = (meta.modified().ok(), meta.len()); let tx = CACHE.get_or_init(|| watch::channel(Arc::new(BTreeMap::new())).0); if let Some((m, l, v)) = tx.borrow().get(path) && *m == sig.0 && *l == sig.1 { return Ok(v.clone()); } let raw = fs::read_to_string(path)?; tx.send_modify(|cur| { let mut next = (**cur).clone(); next.insert(path.to_owned(), (sig.0, sig.1, raw.clone())); *cur = Arc::new(next); }); Ok(raw) }
    fn resolve_secret_spec(cfg: &Cfg, spec: &str) -> Result<String, (u16, String)> { if let Some(sid) = spec.strip_prefix("vault:").map(str::trim).filter(|s| !s.is_empty()) { if let Some(v) = vault::cached_vault_secret(sid) { return Ok(v); } let host = fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "britton-desktop".into()); return vault::fetch_secret_from_vault_http(cfg.vault_url.as_deref().unwrap_or("http://127.0.0.1:8443"), sid, "kiln2.service", &host).map_err(|_| http_err(503, "aspen-vault secret unavailable")); } cached_read_secret_file(spec).map_err(|_| http_err(503, "secret file unavailable")) }
    fn require_local_write_auth(cfg: &Cfg, cl: &str, pubkeys: &[[u8; 32]], req: &ParsedReq) -> Result<(), (u16, String)> {
        let policy = WriteAuthPolicy::from_strict(cfg.strict_uds_cap_auth);
        if let Some(cap) = req.hdr("authorization").and_then(|v| v.split_once(' ')).filter(|(s, _)| s.eq_ignore_ascii_case("capability")).map(|(_, t)| t.trim()) { let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| d.as_secs().max(1)); return if cap.starts_with("aspen.cap.v1:") { vault::verify_aspen_signed_capability(cap, cl, now_secs, "kiln2:write", pubkeys).map(|_| ()).map_err(|e| http_err(401, &e.to_string())) } else if policy == WriteAuthPolicy::UdsPeerCredAndCapabilityOnly { Err(http_err(401, "strict_uds_cap_auth requires Ed25519 aspen.cap.v1 capability")) } else { verify_scoped_cap_token(cap, McpTrustDomain::Production, cl, now_secs, "kiln2:write").map_err(|e| http_err(401, &e.to_string())) }; }
        if let Some(uid) = req.uds_peer_uid && (uid == 0 || cfg.uds_allow_uids.contains(&uid)) { return Ok(()); }
        map_match! { policy => {
            WriteAuthPolicy::UdsPeerCredAndCapabilityOnly => Err(http_err(401, "strict_uds_cap_auth rejects Bearer or unauthenticated TCP writes; use SO_PEERCRED UDS or aspen.cap.v1")),
            WriteAuthPolicy::AllowLegacyBearerFallback => { let Some(path) = cfg.local_write_token_file.as_deref().map(str::trim).filter(|s| !s.is_empty()) else { return Ok(()); }; let raw = resolve_secret_spec(cfg, path)?; let exp = raw.trim(); if exp.is_empty() { Err(http_err(503, "local write token empty")) } else if req.hdr("authorization").and_then(|v| v.split_once(' ')).filter(|(s, _)| s.eq_ignore_ascii_case("bearer")).map(|(_, t)| t.trim()).is_some_and(|t| ct_eq(exp, t)) { Ok(()) } else { Err(http_err(401, "missing or invalid Authorization Bearer or Capability token")) } }
        } }
    }
    fn partition_for_kind(kind: &str) -> asp::SdlcPartition { match kind { "merge_verdict" => asp::SdlcPartition::MergeTrain, "workflow_admit" | "project_enroll" | "github_webhook" | "change_submit" | "change_decide" => asp::SdlcPartition::CairnChanges, k if k.contains("drain") => asp::SdlcPartition::HostDrains, _ => asp::SdlcPartition::Claims } }
    fn multiraft_cluster_key(cl: &str) -> Res<ClusterKey> { ClusterKey::from_secret(Blake3Hex64::hash_bytes(format!("kiln2-mraft-v1:{cl}").as_bytes()).as_bytes()).map_err(|e| te(&format!("multiraft key: {e}"))) }
    fn parse_group_label(lbl: &str) -> Option<molten_raft_core::multiraft::MultiRaftGroupId> { match lbl { "kiln-fleet" => Some(molten_raft_core::multiraft::MultiRaftGroupId::KilnFleet), s => s.strip_prefix("custom:").and_then(|n| n.parse::<u64>().ok()).map(molten_raft_core::multiraft::MultiRaftGroupId::Custom) } }
    fn encode_scoped_frame(key: &ClusterKey, f: &ScopedWireFrame) -> Option<serde_json::Value> { let rf = mk! { RuntimeFrame { envelope: f.envelope.clone(), command_payloads: f.command_payloads.clone(), snapshot_bytes: f.snapshot_bytes.clone(), sender_seeded: false, bootstrap_seed: false, genesis_seed: None } }; let wire = encode_frame(key, &rf).ok()?; Some(serde_json::json!({ "group": f.routing_key.group_id.as_label(), "gen": f.routing_key.generation, "wire_b64": vault::encode_b64_standard(&wire) })) }
    fn decode_scoped_frame(key: &ClusterKey, v: &serde_json::Value) -> Option<ScopedWireFrame> { let gid = parse_group_label(v.get("group")?.as_str()?)?; let gen_n = v.get("gen")?.as_u64()?; let raw = vault::decode_b64_standard(v.get("wire_b64")?.as_str()?)?; let rf = decode_frame(key, &raw).ok()?; let rk = molten_raft_core::multiraft::MultiRaftRoutingKey::new(gid, molten_raft_core::model::RaftEngineProfile::Dynamic, gen_n).ok()?; Some(mk! { ScopedWireFrame { routing_key: rk, envelope: rf.envelope, command_payloads: rf.command_payloads, config_entries: Vec::new(), snapshot_config: None, snapshot_bytes: rf.snapshot_bytes } }) }
    fn multiraft_visible_sig(st: &ServeState) -> (u64, u64, usize) { asp::SdlcPartition::ALL.into_iter().fold((0u64, 0u64, 0usize), |(c, t, l), p| st.multiraft.group_state(p.group_id()).map_or((c, t, l), |gs| (c.saturating_add(gs.commit_index), t.saturating_add(gs.current_term), l.saturating_add(usize::from(gs.role == molten_raft_core::model::ReplicaRole::Leader))))) }
    fn propose_multiraft_op(st: &mut ServeState, kind: &str, seq: u64, payload: &[u8]) { if let Ok(rep) = st.multiraft.propose_command(partition_for_kind(kind).group_id(), format!("blake3:{}", Blake3Hex64::hash_slices(&[kind.as_bytes(), &seq.to_le_bytes(), payload]).to_hex()), payload.to_vec()) { st.mraft_outbox.extend(rep.outbound_frames); } st.multiraft_ops = st.multiraft_ops.saturating_add(1); }
    fn handle_multiraft_frame(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState) -> (u16, String) { if req.method != "POST" { return http_err(405, "POST required for multiraft frame"); } else if let Err(e) = require_peer_auth(cfg, req, 403, 403) { return e; } let Ok(key) = multiraft_cluster_key(cl) else { return http_err(500, "multiraft key error"); }; let Ok(val) = serde_json::from_slice::<serde_json::Value>(&req.body) else { return http_err(400, "invalid multiraft frame JSON"); }; let Some(arr) = val.get("frames").and_then(serde_json::Value::as_array) else { return http_err(400, "missing frames array"); }; let (local_id, mut delivered, mut replies) = (cfg.local_node_id.as_deref().unwrap_or(&st.env.leader_node_id).to_owned(), 0usize, Vec::new()); for item in arr.iter().take(64) { if let Some(frame) = decode_scoped_frame(&key, item) && frame.envelope.to == local_id && let Ok(rep) = st.multiraft.deliver_scoped_frame(frame) { delivered = delivered.saturating_add(1); for out in &rep.outbound_frames { if let Some(enc) = encode_scoped_frame(&key, out) { replies.push(enc); } } } } (200, serde_json::json!({ "ok": true, "delivered": delivered, "replies": replies }).to_string()) }
    fn redb_read_compute_res(db: Option<&Database>) -> Vec<serde_json::Value> { let Some(d) = db else { return Vec::new(); }; let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |x| x.as_secs()); let Ok(rtx) = d.begin_read() else { return Vec::new(); }; let Ok(tbl) = rtx.open_table(REDB_COMPUTE_RES_TABLE) else { return Vec::new(); }; let Ok(iter) = tbl.iter() else { return Vec::new(); }; iter.flatten().filter_map(|(_, v)| serde_json::from_slice::<serde_json::Value>(v.value()).ok()).filter(|v| v.get("valid_until").and_then(serde_json::Value::as_u64).is_none_or(|e| e >= now)).collect() }
    fn redb_put_compute_res(db: Option<&Database>, id: &str, val: &serde_json::Value) { if let Some(d) = db && let Ok(bytes) = serde_json::to_vec(val) && let Ok(wtx) = d.begin_write() { if let Ok(mut tbl) = wtx.open_table(REDB_COMPUTE_RES_TABLE) { let _ = tbl.insert(id, bytes.as_slice()); } let _ = wtx.commit(); } }
    fn refresh_prolly_state(st_root: &mut String, st_hashes: &mut Vec<String>, env: &mut Env, snap: &Snap, cas_blocks: &mut Vec<(String, Vec<u8>)>) { if let Ok(pr) = asp::build_prolly_preserves_snapshot(snap, &[("projects/root", env.state_roots.get("projects_root").map_or("", String::as_str).as_bytes())]) { st_root.clone_from(&pr.root_ref); *st_hashes = pr.blocks.iter().map(|(h, _)| h.clone()).collect(); env.state_roots.insert("prolly_root".into(), pr.root_ref); cas_blocks.extend(pr.blocks); } }
    fn init_multiraft_host(cfg: &Cfg, local_id: &str) -> Res<MultiRaftNodeHost> {
        let store = if let Some(p) = cfg.redb_db_path.as_deref().filter(|s| !s.trim().is_empty()) { MultiRaftRedbStore::open(Path::new(&format!("{p}.multiraft"))).map_err(|e| te(&format!("multiraft store: {e}")))? } else { MultiRaftRedbStore::in_memory().map_err(|e| te(&format!("multiraft mem: {e}")))? };
        let (mut host, nid) = (MultiRaftNodeHost::new(store), if local_id.trim().is_empty() { "kiln2-local" } else { local_id.trim() });
        let mut voters = BTreeSet::from([nid.to_owned()]);
        if let Some(csv) = cfg.peer_trust_root.as_deref() { for p in csv.split(',').map(str::trim).filter(|s| !s.is_empty() && *s != nid) { voters.insert(p.to_owned()); } }
        for fb in ["aspen-voter-2", "aspen-voter-3"] { if voters.len() < 3 { voters.insert(fb.into()); } }
        for part in asp::SdlcPartition::ALL { let rk = molten_raft_core::multiraft::MultiRaftRoutingKey::new(part.group_id(), molten_raft_core::model::RaftEngineProfile::Dynamic, cfg.generation.max(1)).map_err(|e| te(&format!("multiraft key: {e}")))?; let _ = host.register_group(mk! { MultiRaftGroupConfig { routing_key: rk, node_id: nid.to_owned(), group_name: format!("kiln2-{}", part.as_str()), command_schema: format!("kiln2.aspen.{}.v1", part.as_str()), initial_voters: voters.clone(), initial_learners: BTreeSet::new(), min_safe_voters: 3, snapshot_threshold: 128, fencing_epoch: 1 } }).map_err(|e| te(&format!("multiraft {}: {e}", part.as_str())))?; }
        Ok(host)
    }
    fn total_replication_peers(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>) -> usize { if let Some(h) = iroh && !h.peers().is_empty() { h.peers().len() } else { cfg.replication_peers.len() } }
    fn require_write_authority(cfg: &Cfg, st: &ServeState, shadow_msg: &str) -> Result<(), (u16, String)> { let lid = st.env.hard_state.leader_id.as_deref().or_else(|| (!st.env.leader_node_id.trim().is_empty()).then_some(st.env.leader_node_id.as_str())); WriteAuthorityMode::resolve(cfg.shadow_readonly, st.role, st.leader_hint.as_deref(), lid).admit(st.role, st.env.hard_state.current_term, lid, shadow_msg) }
    fn parse_strict_hex64(raw: &str) -> Result<String, (u16, String)> { if raw.len() == 64 && Blake3Hex64::parse(raw).is_ok() { Ok(raw.to_owned()) } else { Err(http_err(400, "invalid 64-hex BLAKE3 digest")) } }
    fn cas_write_file_atomic(dir: &Path, hex: &str, bytes: &[u8]) -> Res<()> { static CAS_TMP_NONCE: AtomicU64 = AtomicU64::new(0); let target = dir.join(hex); if target.exists() { return Ok(()); } let tmp = dir.join(format!(".{hex}.tmp.{}.{}", std::process::id(), CAS_TMP_NONCE.fetch_add(1, Ordering::Relaxed))); fs::write(&tmp, bytes).map_err(|e| { let _ = fs::remove_file(&tmp); te(&format!("cas_dir temp write failed: {e}")) })?; if let Ok(m) = fs::metadata(&tmp) { let mut p = m.permissions(); p.set_readonly(true); let _ = fs::set_permissions(&tmp, p); } fs::rename(&tmp, &target).map_err(|e| { let _ = fs::remove_file(&tmp); te(&format!("cas_dir atomic rename failed: {e}")) }) }
    fn cas_dir_write_atomic(cas_dir: &str, hex: &str, bytes: &[u8]) -> Res<()> { let (dir, shard_dir) = (Path::new(cas_dir), Path::new(cas_dir).join("objects").join(hex.get(..2).unwrap_or("00"))); fs::create_dir_all(&shard_dir).map_err(|e| te(&format!("cas_dir mkdir failed: {e}")))?; cas_write_file_atomic(&shard_dir, hex, bytes)?; let flat = dir.join(hex); if !flat.exists() && fs::hard_link(shard_dir.join(hex), &flat).is_err() { cas_write_file_atomic(dir, hex, bytes)?; } Ok(()) }
    fn cas_put_bytes(db: Option<&Database>, cas_dir: Option<&str>, bytes: &[u8]) -> Res<(String, bool)> {
        let (hex, mut already) = (Blake3Hex64::hash_bytes(bytes).to_hex(), false);
        if let Some(d) = db { if d.begin_read().ok().and_then(|r| r.open_table(REDB_CAS_BLOCKS_TABLE).ok()).and_then(|t| t.get(hex.as_str()).ok()).flatten().is_some() { already = true; } else { let wtx = d.begin_write().map_err(|e| te(&format!("redb cas write tx: {e}")))?; { wtx.open_table(REDB_CAS_BLOCKS_TABLE).map_err(|e| te(&format!("redb cas table: {e}")))?.insert(hex.as_str(), bytes).map_err(|e| te(&format!("redb cas put: {e}")))?; } wtx.commit().map_err(|e| te(&format!("redb cas commit: {e}")))?; } }
        if let Some(dir) = cas_dir.map(str::trim).filter(|s| !s.is_empty()) { let (d, sh) = (Path::new(dir), hex.get(..2).unwrap_or("00")); if db.is_none() && (d.join("objects").join(sh).join(&hex).is_file() || d.join(&hex).is_file()) { already = true; } cas_dir_write_atomic(dir, &hex, bytes)?; }
        Ok((hex, already))
    }
    fn cas_get_bytes(db: Option<&Database>, cas_dir: Option<&str>, hex64: &str) -> Res<Option<Vec<u8>>> {
        guard_all! { te; (hex64.len() == 64 && Blake3Hex64::parse(hex64).is_ok(), "invalid 64-hex BLAKE3 digest") }; let mut found = None;
        if let Some(d) = db { let rtx = d.begin_read().map_err(|e| te(&format!("redb cas read tx: {e}")))?; match rtx.open_table(REDB_CAS_BLOCKS_TABLE) { Ok(t) => { found = t.get(hex64).map_err(|e| te(&format!("redb cas get: {e}")))?.map(|g| g.value().to_vec()); } Err(TableError::TableDoesNotExist(_)) => {} Err(e) => return Err(te(&format!("redb cas table: {e}"))), } }
        if found.is_none() && let Some(dir) = cas_dir.map(str::trim).filter(|s| !s.is_empty()) { let (sh, fl) = (Path::new(dir).join("objects").join(hex64.get(..2).unwrap_or("00")).join(hex64), Path::new(dir).join(hex64)); let p = if sh.is_file() { Some(sh) } else if fl.is_file() { Some(fl) } else { None }; if let Some(p) = p { found = Some(fs::read(&p).map_err(|e| te(&format!("cas_dir read failed: {e}")))?); } }
        if let Some(bytes) = found { guard_all! { te; (Blake3Hex64::hash_bytes(&bytes).to_hex() == hex64, "CAS block BLAKE3 verification failed") }; return Ok(Some(bytes)); }
        Ok(None)
    }
    fn cas_put_state(db: Option<&Database>, cas_mem: &mut BTreeMap<String, Vec<u8>>, cas_dir: Option<&str>, bytes: &[u8]) -> Res<(String, bool)> { let (hex, mut already) = cas_put_bytes(db, cas_dir, bytes)?; if db.is_none() { already = cas_mem.insert(hex.clone(), bytes.to_vec()).is_some() || already; } Ok((hex, already)) }
    fn cas_get_state(st: &ServeState, cas_dir: Option<&str>, hex64: &str) -> Res<Option<Vec<u8>>> { if let Some(bytes) = st.cas_mem.get(hex64) { guard_all! { te; (Blake3Hex64::hash_bytes(bytes).to_hex() == hex64, "CAS block BLAKE3 verification failed") }; return Ok(Some(bytes.clone())); } cas_get_bytes(st.db.as_deref(), cas_dir, hex64) }
    fn cas_block_count(st: &ServeState) -> u64 { st.db.as_deref().map_or_else(|| u64::try_from(st.cas_mem.len()).unwrap_or(u64::MAX), |d| d.begin_read().ok().and_then(|r| r.open_table(REDB_CAS_BLOCKS_TABLE).ok()).and_then(|t| t.len().ok()).unwrap_or(0)) }
    fn current_trace_head<'a>(turns: &'a [TraceTurnRecord], env: &'a Env) -> &'a str { turns.last().map(|t| t.turn_hash.as_str()).filter(|s| !s.is_empty()).or_else(|| env.state_roots.get("trace_head_hash").map(String::as_str).filter(|s| !s.is_empty())).unwrap_or("genesis") }
    fn collect_state_cas_blocks(env: &mut Env, snap: &Snap, trace_head: &str, cached: (&mut String, &mut String, &mut u64), dirty: (bool, bool)) -> Res<Vec<(String, Vec<u8>)>> { let ((cached_proj, cached_forge, cached_proj_bytes), (proj_dirty, forge_dirty), mut blks) = (cached, dirty, Vec::with_capacity(4)); let projects_root = if !proj_dirty && !cached_proj.is_empty() && (*cached_proj_bytes > 0 || env.projects.is_empty()) { cached_proj.clone() } else { let pb = serde_json::to_vec(&env.projects)?; *cached_proj_bytes = u64::try_from(pb.len()).unwrap_or(u64::MAX); let h = Blake3Hex64::hash_bytes(&pb).to_hex(); cached_proj.clone_from(&h); blks.push((h.clone(), pb)); h }; let cb = serde_json::to_vec(&snap.active_claims)?; let claims_root = Blake3Hex64::hash_bytes(&cb).to_hex(); blks.push((claims_root.clone(), cb)); let forge_root = if !forge_dirty && !cached_forge.is_empty() { cached_forge.clone() } else { let fb = serde_json::to_vec(&env.forge_events)?; let h = Blake3Hex64::hash_bytes(&fb).to_hex(); cached_forge.clone_from(&h); blks.push((h.clone(), fb)); h }; let mb = serde_json::to_vec(&mk! { CasStateRootManifest { commit_index: env.hard_state.commit_index, term: env.hard_state.current_term.max(env.hard_state.term), sequence: snap.sequence, projects_root: projects_root.clone(), claims_root: claims_root.clone(), forge_root: forge_root.clone(), trace_head_hash: trace_head.to_owned(), state_digest: snap.state_digest } })?; let state_root = Blake3Hex64::hash_bytes(&mb).to_hex(); blks.push((state_root.clone(), mb)); for (k, v) in [("projects_root", projects_root), ("claims_root", claims_root), ("forge_root", forge_root), ("state_root", state_root), ("trace_head_hash", trace_head.to_owned())] { env.state_roots.insert(k.into(), v); } Ok(blks) }
    fn canonical_turn_bytes(rec: &TraceTurnRecord) -> Res<Vec<u8>> { let mut c = rec.clone(); c.turn_hash.clear(); Ok(serde_json::to_vec(&c)?) }
    fn redb_read_traces(db: Option<&Database>) -> Res<Vec<TraceTurnRecord>> { let Some(d) = db else { return Ok(Vec::new()); }; let rtx = d.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?; let t = match rtx.open_table(REDB_TRACE_LOG_TABLE) { Ok(t) => t, Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()), Err(e) => return Err(te(&format!("redb trace_log: {e}"))) }; let mut out = Vec::new(); for item in t.iter().map_err(|e| te(&format!("redb trace iter: {e}")))? { let (_, v) = item.map_err(|e| te(&format!("redb trace entry: {e}")))?; out.push(serde_json::from_slice::<TraceTurnRecord>(v.value())?); } out.sort_by_key(|r| r.turn_index); Ok(out) }
    fn build_trace_turn(st: &ServeState, kind: TraceTurnKind, pre_post: (Blake3Hex64, Blake3Hex64), timestamp_ms: u64, payload_json: serde_json::Value) -> Res<(TraceTurnRecord, (String, Vec<u8>))> { let (turn_index, prev_turn_hash) = (u64::try_from(st.trace_turns.len()).unwrap_or(u64::MAX).saturating_add(1), st.trace_turns.last().map(|t| t.turn_hash.as_str()).filter(|s| !s.is_empty()).unwrap_or("genesis").to_owned()); let mut rec = mk! { TraceTurnRecord { turn_index, commit_index: st.env.hard_state.commit_index.saturating_add(1), term: st.env.hard_state.current_term, kind, pre_state_digest: pre_post.0, post_state_digest: pre_post.1, timestamp_ms, payload_json, prev_turn_hash, turn_hash: String::new() } }; let canon = canonical_turn_bytes(&rec)?; let hex = Blake3Hex64::hash_bytes(&canon).to_hex(); rec.turn_hash = format!("b3:{hex}"); Ok((rec, (hex, canon))) }
    fn redb_open_or_create(path: &str) -> Res<Database> { if let Some(p) = Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(p).map_err(|e| te(&format!("redb mkdir failed: {e}")))?; } Database::create(path).map_err(|e| te(&format!("redb open failed: {e}"))) }
    fn redb_read_current(db: &Database) -> Res<Option<Vec<u8>>> { let rtx = db.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?; match rtx.open_table(REDB_HARD_STATE_TABLE) { Ok(t) => Ok(t.get("current").map_err(|e| te(&format!("redb get: {e}")))?.map(|g| g.value().to_vec())), Err(TableError::TableDoesNotExist(_)) => Ok(None), Err(e) => Err(te(&format!("redb table: {e}"))) } }
    fn write_snap_file(path: &str, commit_index: u64, bytes: &[u8]) -> Res<()> {
        let target = Path::new(path);
        let tmp = target.parent().unwrap_or_else(|| Path::new(".")).join(format!(".{}.tmp.{}.{}", target.file_name().and_then(|n| n.to_str()).unwrap_or("redb-snapshot"), std::process::id(), commit_index));
        fs::write(&tmp, bytes).map_err(|e| te(&format!("Redb temp write failed: {e}")))?;
        fs::rename(&tmp, target).map_err(|e| { let _ = fs::remove_file(&tmp); te(&format!("Redb atomic rename failed: {e}")) })
    }
    fn should_compact_snap(has_db: bool, interval: u64, commit_index: u64, force: bool) -> bool { !has_db || force || commit_index.is_multiple_of(if interval == 0 { DEFAULT_SNAPSHOT_INTERVAL } else { interval }) }
    #[derive(Clone, Copy)] struct PersistBatch<'a> { force_snap: bool, projects_dirty: bool, trace_rec: Option<&'a TraceTurnRecord>, cas_blocks: &'a [(String, Vec<u8>)] }
    struct BatchItem<'a> { env: &'a mut Env, trace_rec: Option<&'a TraceTurnRecord>, cas_blocks: &'a [(String, Vec<u8>)], projects_dirty: bool }
    fn serialize_log_entry(env: &mut Env, projects_dirty: bool, full_opt: Option<&[u8]>) -> Res<Vec<u8>> { if !projects_dirty && !env.projects.is_empty() && env.state_roots.contains_key("projects_root") { let saved = std::mem::take(&mut env.projects); let res = serde_json::to_vec(env); env.projects = saved; if let Ok(v) = res { return Ok(v); } } Ok(match full_opt { Some(b) => b.to_vec(), None => serde_json::to_vec(env)? }) }
    fn persist_batch_atomic(db: Option<&Database>, cas_mem: &mut BTreeMap<String, Vec<u8>>, cfg: &Cfg, force_snap: bool, items: &mut [BatchItem<'_>]) -> Res<(bool, u64)> {
        let Some(last_idx) = items.len().checked_sub(1) else { return Ok((false, 0)); };
        let last_bytes = serde_json::to_vec(items.get(last_idx).map(|i| &*i.env).ok_or_else(|| te("empty batch"))?)?;
        let (mut log_rows, mut pruned, mut any_snap_due, mut any_proj_dirty) = (Vec::with_capacity(items.len()), 0u64, force_snap, false);
        for (idx, it) in items.iter_mut().enumerate() { let ci = it.env.hard_state.commit_index; any_snap_due |= should_compact_snap(db.is_some(), cfg.snapshot_interval, ci, force_snap); any_proj_dirty |= it.projects_dirty; if db.is_some() { log_rows.push((ci, serialize_log_entry(it.env, it.projects_dirty, (idx == last_idx).then_some(last_bytes.as_slice()))?)); } }
        let last_ci = items.get(last_idx).map_or(0, |i| i.env.hard_state.commit_index);
        if let Some(d) = db {
            let wtx = d.begin_write().map_err(|e| te(&format!("redb write tx: {e}")))?;
            {
                if items.iter().any(|i| !i.cas_blocks.is_empty()) { let mut ct = wtx.open_table(REDB_CAS_BLOCKS_TABLE).map_err(|e| te(&format!("redb cas table: {e}")))?; for it in items.iter() { for (hex, blk) in it.cas_blocks { ct.insert(hex.as_str(), blk.as_slice()).map_err(|e| te(&format!("redb cas put: {e}")))?; } } }
                if items.iter().any(|i| i.trace_rec.is_some()) { let mut tt = wtx.open_table(REDB_TRACE_LOG_TABLE).map_err(|e| te(&format!("redb trace_log: {e}")))?; for rec in items.iter().filter_map(|i| i.trace_rec) { let tb = serde_json::to_vec(rec)?; tt.insert(rec.turn_index, tb.as_slice()).map_err(|e| te(&format!("redb trace put: {e}")))?; } }
                wtx.open_table(REDB_HARD_STATE_TABLE).map_err(|e| te(&format!("redb hard_state: {e}")))?.insert("current", last_bytes.as_slice()).map_err(|e| te(&format!("redb insert current: {e}")))?;
                { let mut lt = wtx.open_table(REDB_RAFT_LOG_TABLE).map_err(|e| te(&format!("redb raft_log: {e}")))?; for (ci, lb) in &log_rows { lt.insert(*ci, lb.as_slice()).map_err(|e| te(&format!("redb insert log: {e}")))?; } let cutoff = last_ci.saturating_sub(MAX_REDB_RAFT_LOG_WINDOW); if cutoff > 0 { let old: Vec<u64> = lt.range(..=cutoff).map_err(|e| te(&format!("redb prune range: {e}")))?.filter_map(|i| i.ok().map(|(k, _)| k.value())).collect(); for k in old { if lt.remove(k).map_err(|e| te(&format!("redb prune rm: {e}")))?.is_some() { pruned = pruned.saturating_add(1); } } } }
                if any_proj_dirty && let Some(last) = items.get(last_idx) { let mut pt = wtx.open_table(REDB_PROJECTS_TABLE).map_err(|e| te(&format!("redb projects: {e}")))?; let stale: Vec<String> = pt.iter().map_err(|e| te(&format!("redb projects iter: {e}")))?.filter_map(|i| i.ok().map(|(k, _)| k.value().to_owned())).filter(|k| !last.env.projects.contains_key(k)).collect(); for k in stale { let _ = pt.remove(k.as_str()).map_err(|e| te(&format!("redb projects rm: {e}")))?; } for (repo, proj) in &last.env.projects { let pb = serde_json::to_vec(proj)?; pt.insert(repo.as_str(), pb.as_slice()).map_err(|e| te(&format!("redb projects put: {e}")))?; } }
            }
            wtx.commit().map_err(|e| te(&format!("redb commit: {e}")))?;
        } else { for it in items.iter() { for (hex, blk) in it.cas_blocks { cas_mem.insert(hex.clone(), blk.clone()); } } }
        if let Some(dir) = cfg.cas_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) { for it in items.iter() { for (hex, blk) in it.cas_blocks { cas_dir_write_atomic(dir, hex, blk)?; } } }
        let wrote = if let Some(path) = cfg.redb_snapshot_path.as_deref() && any_snap_due { write_snap_file(path, last_ci, &last_bytes)?; true } else { false };
        Ok((wrote, pruned))
    }
    fn persist_commit_atomic(db: Option<&Database>, cas_mem: &mut BTreeMap<String, Vec<u8>>, cfg: &Cfg, batch: PersistBatch<'_>, env: &mut Env) -> Res<(bool, u64)> { persist_batch_atomic(db, cas_mem, cfg, batch.force_snap, &mut [mk! { BatchItem { env, trace_rec: batch.trace_rec, cas_blocks: batch.cas_blocks, projects_dirty: batch.projects_dirty } }]) }
    fn persist_hard_state_only(cfg: &Cfg, st: &mut ServeState, force_snap: bool) -> Res<u64> { let (w, p) = persist_commit_atomic(st.db.as_deref(), &mut st.cas_mem, cfg, mk! { PersistBatch { force_snap, projects_dirty: false, trace_rec: None, cas_blocks: &[] } }, &mut st.env)?; st.snap_dirty = !w; st.pruned_since_compact = st.pruned_since_compact.saturating_add(p); Ok(p) }
    fn compact_redb_if_needed(st: &mut ServeState, force: bool) -> bool { if !(force || st.pruned_since_compact >= 16) { return false; } let Some(db) = st.db.as_mut().and_then(Arc::get_mut) else { return false; }; let ok = db.compact().unwrap_or(false); st.pruned_since_compact = 0; ok }
    fn redb_slim_and_prune_on_boot(db: &Database, cur: &Env) -> Res<(u64, u64)> {
        let (cur_proot, cutoff, mut pruned, mut slimmed) = (cur.state_roots.get("projects_root").map(String::as_str), cur.hard_state.commit_index.saturating_sub(MAX_REDB_RAFT_LOG_WINDOW), 0u64, 0u64);
        let wtx = db.begin_write().map_err(|e| te(&format!("redb boot tx: {e}")))?;
        {
            let mut lt = wtx.open_table(REDB_RAFT_LOG_TABLE).map_err(|e| te(&format!("redb raft_log: {e}")))?;
            if cutoff > 0 { let old: Vec<u64> = lt.range(..=cutoff).map_err(|e| te(&format!("redb boot prune: {e}")))?.filter_map(|i| i.ok().map(|(k, _)| k.value())).collect(); for k in old { if lt.remove(k).map_err(|e| te(&format!("redb boot rm: {e}")))?.is_some() { pruned = pruned.saturating_add(1); } } }
            if let Some(proot) = cur_proot && !cur.projects.is_empty() {
                let mut updates: Vec<(u64, Vec<u8>)> = Vec::new();
                for item in lt.iter().map_err(|e| te(&format!("redb boot iter: {e}")))? { let (k, v) = item.map_err(|e| te(&format!("redb boot entry: {e}")))?; let raw = v.value(); if raw.len() > 8_192 && let Ok(mut e) = serde_json::from_slice::<Env>(raw) && !e.projects.is_empty() && e.state_roots.get("projects_root").map(String::as_str) == Some(proot) { e.projects.clear(); if let Ok(sb) = serde_json::to_vec(&e) && sb.len() < raw.len() { updates.push((k.value(), sb)); } } }
                for (k, sb) in updates { lt.insert(k, sb.as_slice()).map_err(|e| te(&format!("redb boot slim: {e}")))?; slimmed = slimmed.saturating_add(1); }
            }
        }
        wtx.commit().map_err(|e| te(&format!("redb boot commit: {e}")))?; Ok((pruned, slimmed))
    }
    fn redb_read_log_since(db: Option<&Database>, cur: &Env, since: u64) -> Res<Vec<Env>> {
        let Some(d) = db else { return Ok(if cur.hard_state.commit_index > since { vec![cur.clone()] } else { Vec::new() }); };
        if since == u64::MAX || since >= cur.hard_state.commit_index { return Ok(Vec::new()); }
        let rtx = d.begin_read().map_err(|e| te(&format!("redb read tx: {e}")))?;
        let t = match rtx.open_table(REDB_RAFT_LOG_TABLE) { Ok(t) => t, Err(TableError::TableDoesNotExist(_)) => return Ok(vec![cur.clone()]), Err(e) => return Err(te(&format!("redb raft_log: {e}"))) };
        if let Some(min_k) = t.first().map_err(|e| te(&format!("redb first: {e}")))?.map(|(k, _)| k.value()) && since > 0 && min_k > since.saturating_add(1) { return Ok(vec![cur.clone()]); }
        let (cur_proot, empty_proot, cas_t, mut out) = (cur.state_roots.get("projects_root").map(String::as_str), Blake3Hex64::hash_bytes(b"{}").to_hex(), rtx.open_table(REDB_CAS_BLOCKS_TABLE).ok(), Vec::new());
        for item in t.range(since.saturating_add(1)..).map_err(|e| te(&format!("redb range: {e}")))? { let (_, v) = item.map_err(|e| te(&format!("redb range entry: {e}")))?; let mut e = serde_json::from_slice::<Env>(v.value())?; if e.projects.is_empty() && let Some(pr) = e.state_roots.get("projects_root").map(String::as_str) && pr != empty_proot { if cur_proot == Some(pr) && !cur.projects.is_empty() { e.projects.clone_from(&cur.projects); } else if let Some(raw_p) = cas_t.as_ref().and_then(|ct| ct.get(pr).ok().flatten()) && let Ok(pm) = serde_json::from_slice::<BTreeMap<String, EnrolledProject>>(raw_p.value()) { e.projects = pm; } else { return Ok(vec![cur.clone()]); } } out.push(e); }
        out.sort_by_key(|e| e.hard_state.commit_index); if out.is_empty() && cur.hard_state.commit_index > since { out.push(cur.clone()); } Ok(out)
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
    #[cfg(test)] pub fn hydrate_actor_from_snapshot(snap: &Snap) -> Res<asp::SdlcDataspaceActor> { Ok(asp::SdlcDataspaceActor::from_snapshot(snap, 0)?) }
    fn hydrate_actor_from_envelope(env: &Env) -> Res<asp::SdlcDataspaceActor> { let mut base = env.snapshot.clone(); base.sequence = base.sequence.saturating_sub(env.ext_sequence); Ok(asp::SdlcDataspaceActor::from_snapshot(&base, env.max_claim_id_issued)?) }
    fn prepare_redb_envelope(env: &mut Env, snap: Snap) -> Res<()> { let sb3 = compute_redb_snapshot_blake3(&snap)?; env.hard_state.commit_index = env.hard_state.commit_index.saturating_add(1); env.hard_state.applied_index = env.hard_state.commit_index; env.log_digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&env.log_digest, &sb3, env.hard_state.commit_index))?); env.snapshot_blake3 = sb3; env.snapshot = snap; Ok(()) }
    fn commit_local_with_trace(st: &mut ServeState, kind: TraceTurnKind, pre_digest: Blake3Hex64, ts: u64, payload_json: serde_json::Value, projects_dirty: bool) -> Result<(Snap, PendingCommit), (u16, String)> {
        let (started, prev_commit, forge_dirty) = (Instant::now(), st.env.hard_state.commit_index, kind == TraceTurnKind::GithubWebhook);
        if projects_dirty || kind.is_ext_dirty() { refresh_ext_cache(st).map_err(|e| http_err(500, &e.to_string()))?; }
        sync_hard_state(&mut st.env); let snap = effective_snap_state(st);
        let (rec, trace_blk) = build_trace_turn(st, kind, (pre_digest, snap.state_digest), ts, payload_json).map_err(|e| http_err(500, &e.to_string()))?;
        prepare_redb_envelope(&mut st.env, snap.clone()).map_err(|e| http_err(500, &e.to_string()))?; st.env.last_trace_turn = Some(rec.clone());
        let mut cas_blocks = collect_state_cas_blocks(&mut st.env, &snap, &rec.turn_hash, (&mut st.cached_projects_root, &mut st.cached_forge_root, &mut st.cached_projects_bytes), (projects_dirty, forge_dirty)).map_err(|e| http_err(500, &e.to_string()))?; cas_blocks.push(trace_blk);
        let prolly_t0 = Instant::now(); refresh_prolly_state(&mut st.prolly_root, &mut st.prolly_block_hashes, &mut st.env, &snap, &mut cas_blocks); let prolly_us = u64::try_from(prolly_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        propose_multiraft_op(st, kind.as_str(), snap.sequence, rec.turn_hash.as_bytes());
        st.trace_turns.push(rec.clone()); let env_c = st.env.clone();
        Ok((snap, mk! { PendingCommit { prev_commit, projects_dirty, started, entries: vec![env_c.clone()], cached_projects_bytes: st.cached_projects_bytes, prolly_us, persist_items: vec![mk! { PersistOwnedItem { env: env_c, rec, cas_blocks } }], db: st.db.clone() } }))
    }
    fn apply_claim_acquire_at(actor: &mut asp::SdlcDataspaceActor, now_ms: u64, req: ClaimAcquireRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let (holder, scopes, purpose, whole_reason) = (parse_holder(req.holder)?, check_scopes(req.scopes)?, check_clean(&req.purpose, "invalid claim purpose")?, req.whole_reason.map(|r| check_clean(&r, "invalid whole_reason")).transpose()?);
        let rcpt = actor.apply(asp::SdlcCommand::AcquireClaim(mk! { ClaimRequest { holder, scopes: scopes.clone(), purpose, lease_ms: req.lease_secs.saturating_mul(1_000), now_ms, force_whole: req.force_whole, whole_reason } })).map_err(|e| map_actor_err(actor, Some(&scopes), e))?;
        let asp::SdlcTransitionOutcome::ClaimAcquired(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim acquire outcome")); }; Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_acquire(actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, req: ClaimAcquireRequest) -> Result<ClaimMutationResponse, (u16, String)> { let now_ms = wall_now_ms(last_now_ms, req.now_secs); apply_claim_acquire_at(actor, now_ms, req) }
    pub(crate) fn apply_claim_touch(actor: &mut asp::SdlcDataspaceActor, req: ClaimTouchRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?); if req.paths.is_empty() { return Err(http_err(400, "paths must not be empty")); }
        let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        let def_tgt = req.target.map(|t| check_clean(&t, "invalid target")).transpose()?.or_else(|| cur.scopes.iter().next().map(|s| s.target.clone())).unwrap_or_else(|| "default".into());
        let units: BTreeSet<ClaimScope> = req.paths.into_iter().map(|raw| { let p = check_clean(&raw, "invalid touched path")?; let (t, u) = p.split_once(char::is_whitespace).map_or_else(|| (def_tgt.clone(), p.clone()), |(a, b)| (a.trim().to_owned(), b.trim().to_owned())); Ok(mk! { ClaimScope { target: check_clean(&t, "invalid target")?, unit: check_clean(&u, "invalid unit")? } }) }).collect::<Result<_, (u16, String)>>()?;
        let rcpt = actor.apply(asp::SdlcCommand::RecordTouched { claim_id: cid, expected_fence: req.fence.unwrap_or(cur.fence), units }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimTouched(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim touch outcome")); }; Ok(claim_resp(actor, lease))
    }
    fn apply_claim_renew_at(actor: &mut asp::SdlcDataspaceActor, now_ms: u64, req: &ClaimRenewRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?); let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        let rcpt = actor.apply(asp::SdlcCommand::RenewClaim { claim_id: cid, expected_fence: req.fence.unwrap_or(cur.fence), extend_ms: req.extra_secs.saturating_mul(1_000), now_ms }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimRenewed(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim renew outcome")); }; Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_renew(actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, req: &ClaimRenewRequest) -> Result<ClaimMutationResponse, (u16, String)> { let now_ms = wall_now_ms(last_now_ms, req.now_secs); apply_claim_renew_at(actor, now_ms, req) }
    pub(crate) fn apply_claim_release(actor: &mut asp::SdlcDataspaceActor, req: ClaimReleaseRequest) -> Result<ClaimMutationResponse, (u16, String)> {
        let cid = ClaimId(check_clean(&req.claim_id, "invalid claim_id")?);
        if let Some(h_in) = req.holder { let want = parse_holder(h_in)?; let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?; if cur.holder.session_id != want.session_id { return Err(http_err(403, "claim holder mismatch")); } }
        let rcpt = actor.apply(asp::SdlcCommand::ReleaseClaim { claim_id: cid, expected_fence: req.fence }).map_err(|e| map_actor_err(actor, None, e))?;
        let asp::SdlcTransitionOutcome::ClaimReleased(lease) = rcpt.outcome else { return Err(http_err(400, "unexpected claim release outcome")); }; Ok(claim_resp(actor, lease))
    }
    pub(crate) fn apply_claim_resize(actor: &mut asp::SdlcDataspaceActor, req: ClaimResizeRequest, is_widen: bool) -> Result<ClaimMutationResponse, (u16, String)> {
        let (cid, scopes) = (ClaimId(check_clean(&req.claim_id, "invalid claim_id")?), check_scopes(req.scopes)?);
        let cur = find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?;
        if let Some(f) = req.fence && f != cur.fence { return Err(http_err(409, &format!("stale fence token: expected {}, got {f}", cur.fence))); }
        let new_scopes: BTreeSet<ClaimScope> = if is_widen {
            if scopes.iter().any(ClaimScope::is_whole_target) && !cur.scopes.iter().any(ClaimScope::is_whole_target) && (!req.force_whole || req.whole_reason.as_deref().is_none_or(|r| check_clean(r, "whole_reason").is_err())) { return Err(http_err(400, "widening to whole-repo '.' requires force_whole=true and non-empty whole_reason")); }
            for other in actor.claims().active_claims().filter(|c| c.id != cid && c.holder.session_id != cur.holder.session_id) { if let Some(h) = other.scopes.iter().find(|h| scopes.iter().any(|w| h.overlaps(w))) { return Err(conflict_err(other, h)); } }
            cur.scopes.union(&scopes).cloned().collect()
        } else { if !scopes.iter().all(|s| cur.scopes.iter().any(|e| scope_covers(e, s))) { return Err(http_err(400, "narrow scopes must be covered by existing claim scopes")); } scopes };
        if new_scopes == cur.scopes { return Ok(claim_resp(actor, cur)); }
        let (prev_seq, mut next_snap) = (actor.claims().next_seq(), actor.snapshot()); next_snap.current_fence = next_snap.current_fence.saturating_add(1); next_snap.sequence = next_snap.sequence.saturating_add(1);
        if let Some(slot) = next_snap.active_claims.iter_mut().find(|l| l.id == cid) { slot.scopes = new_scopes; slot.fence = next_snap.current_fence; }
        *actor = asp::SdlcDataspaceActor::from_snapshot(&next_snap, prev_seq).map_err(|e| http_err(400, &e.to_string()))?;
        Ok(claim_resp(actor, find_claim(actor, &cid).ok_or_else(|| http_err(404, &format!("claim not found: {}", cid.0)))?))
    }
    fn run_claim_write_resp(path: &str, shadow_readonly: bool, actor: &mut asp::SdlcDataspaceActor, last_now_ms: &mut u64, raw_body: &[u8]) -> Result<(ClaimMutationResponse, TraceTurnKind, u64), (u16, String)> {
        if shadow_readonly { return Err(http_err(403, "shadow_readonly forbids claim mutations")); }
        if u64::try_from(raw_body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return Err(http_err(413, "claim request exceeds MAX_FLEET_HTTP_BYTES")); }
        let pe = |e: serde_json::Error| http_err(400, &format!("invalid claim request: {e}"));
        map_match! { path => {
            "/v1/claims/acquire" => { let r: ClaimAcquireRequest = serde_json::from_slice(raw_body).map_err(pe)?; let ts = wall_now_ms(last_now_ms, r.now_secs); Ok((apply_claim_acquire_at(actor, ts, r)?, TraceTurnKind::ClaimAcquire, ts)) },
            "/v1/claims/touch" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_touch(actor, serde_json::from_slice(raw_body).map_err(pe)?)?, TraceTurnKind::ClaimTouch, ts)) },
            "/v1/claims/renew" => { let r: ClaimRenewRequest = serde_json::from_slice(raw_body).map_err(pe)?; let ts = wall_now_ms(last_now_ms, r.now_secs); Ok((apply_claim_renew_at(actor, ts, &r)?, TraceTurnKind::ClaimRenew, ts)) },
            "/v1/claims/release" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_release(actor, serde_json::from_slice(raw_body).map_err(pe)?)?, TraceTurnKind::ClaimRelease, ts)) },
            "/v1/claims/widen" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_resize(actor, serde_json::from_slice(raw_body).map_err(pe)?, true)?, TraceTurnKind::ClaimWiden, ts)) },
            "/v1/claims/narrow" => { let ts = wall_now_ms(last_now_ms, None); Ok((apply_claim_resize(actor, serde_json::from_slice(raw_body).map_err(pe)?, false)?, TraceTurnKind::ClaimNarrow, ts)) },
            _ => Err(http_err(404, "unknown claim mutation route")),
        } }
    }
    fn is_loopback_host_port(hp: &str) -> bool {
        let authority = hp.trim().split('/').next().unwrap_or("").trim().to_ascii_lowercase();
        let host = if let Some(rest) = authority.strip_prefix('[') { rest.split_once(']').map_or("", |(h, _)| h) } else { authority.rsplit_once(':').map_or(authority.as_str(), |(h, _)| h) };
        host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
    fn local_write_auth_header(hp: &str) -> Option<String> {
        if !is_loopback_host_port(hp) { return None; }
        if let Ok(v) = std::env::var("KILN2_CAPABILITY_TOKEN") && !v.trim().is_empty() { return Some(format!("Authorization: Capability {}\r\n", v.trim())); }
        if let Ok(v) = std::env::var("KILN2_WRITE_TOKEN") && !v.trim().is_empty() { return Some(format!("Authorization: Bearer {}\r\n", v.trim())); }
        let path = std::env::var("KILN2_WRITE_TOKEN_FILE").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "/etc/kiln2/local-write.token".into());
        cached_read_secret_file(&path).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).map(|t| format!("Authorization: Bearer {t}\r\n"))
    }
    fn http_exchange_once(sock: &mut TcpStream, req_hdr: &[u8], body: Option<&[u8]>, max_resp: u64) -> Option<(u16, Vec<u8>, bool)> {
        sock.write_all(req_hdr).ok()?; if let Some(b) = body { sock.write_all(b).ok()?; }
        let (max, mut buf, mut chunk) = (usize::try_from(max_resp).unwrap_or(262_144), Vec::with_capacity(4_096), [0u8; 4_096]);
        let hdr_end = loop { if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; } else if buf.len() >= max { return None; } let n = sock.read(&mut chunk).ok()?; if n == 0 { return None; } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); };
        let head = std::str::from_utf8(buf.get(..hdr_end).unwrap_or(&[])).ok()?; let code = http_tok(head)?.parse::<u16>().ok()?;
        let (mut cl, mut srv_close) = (None, false);
        for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) { let kl = k.trim().to_ascii_lowercase(); if kl == "content-length" { cl = v.trim().parse::<usize>().ok(); } else if kl == "connection" && v.trim().eq_ignore_ascii_case("close") { srv_close = true; } }
        if let Some(need) = cl { if need > max { return None; } while buf.len().saturating_sub(hdr_end) < need { let n = sock.read(&mut chunk).ok()?; if n == 0 { return None; } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); } Some((code, buf.get(hdr_end..hdr_end.saturating_add(need))?.to_vec(), !srv_close)) } else { let mut rest = Vec::new(); let _ = sock.take(max_resp).read_to_end(&mut rest); let mut all = buf.get(hdr_end..).unwrap_or(&[]).to_vec(); all.extend_from_slice(&rest); Some((code, all, false)) }
    }
    fn local_http_deadlines() -> http::DeadlineProfile { mk! { http::DeadlineProfile { resolve_ms: 1_000, connect_ms: 2_000, tls_ms: 2_000, first_byte_ms: 3_000, idle_ms: 3_000, body_ms: 5_000, total_ms: 5_000 } } }
    fn parse_local_http_authority(raw: &str, require_http_prefix: bool) -> Option<String> {
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) { return None; }
        let rest = if require_http_prefix { raw.strip_prefix("http://")? } else { raw.strip_prefix("http://").unwrap_or(raw) };
        let hp = rest.strip_suffix('/').unwrap_or(rest);
        if hp.contains('/') || hp.contains('?') { return None; }
        let (_, port_s) = hp.rsplit_once(':')?;
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) { return None; }
        let url = bounded_http_core::CanonicalUrl::parse_https(&format!("https://{hp}")).ok()?;
        let h = url.host();
        if url.target() != "/" || h.starts_with('-') || h.ends_with('-') { return None; }
        Some(if h.contains(':') { format!("[{h}]:{}", url.port()) } else { format!("{h}:{}", url.port()) })
    }
    fn parse_mantle_cas_host_port(base: &str) -> Option<String> { parse_local_http_authority(base, true) }
    async fn mantle_cas_http_once(hp: &str, method: &str, hex64: &str, body: Option<&[u8]>, max_resp: u64, dl: http::DeadlineProfile) -> Result<(u16, Vec<u8>), http::AttemptFailure> {
        let tmo = Duration::from_millis(bounded_http_core::stage_limit(http::DeadlineStage::FirstByte, dl));
        tokio::time::timeout(tmo, async {
            let mut sock = AsyncTcpStream::connect(&hp).await.map_err(|_| http::AttemptFailure::Connect)?; let _ = sock.set_nodelay(true); let cl = body.map_or_else(String::new, |b| format!("Content-Type: application/octet-stream\r\nContent-Length: {}\r\n", b.len())); sock.write_all(format!("{method} /v1/cas/objects/{hex64} HTTP/1.1\r\nHost: {hp}\r\n{cl}Connection: close\r\n\r\n").as_bytes()).await.map_err(|_| http::AttemptFailure::Connect)?; if let Some(b) = body { sock.write_all(b).await.map_err(|_| http::AttemptFailure::Connect)?; }
            let (max, hdr_cap, mut buf, mut chunk) = (usize::try_from(max_resp).unwrap_or(262_144), 16_384usize, Vec::with_capacity(4_096), [0u8; 4_096]); let hdr_end = loop { if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; } else if buf.len() >= hdr_cap { return Err(http::AttemptFailure::ResourceLimit); } let n = sock.read(&mut chunk).await.map_err(|_| http::AttemptFailure::Timeout)?; if n == 0 { return Err(http::AttemptFailure::MalformedResponse); } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); };
            let head = std::str::from_utf8(buf.get(..hdr_end).unwrap_or(&[])).map_err(|_| http::AttemptFailure::MalformedResponse)?; let code = http_tok(head).and_then(|c| c.parse::<u16>().ok()).ok_or(http::AttemptFailure::MalformedResponse)?; let mut resp_cl: Option<usize> = None; for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) { if k.trim().eq_ignore_ascii_case("content-length") { let p = v.trim().parse::<usize>().map_err(|_| http::AttemptFailure::MalformedResponse)?; if resp_cl.is_some_and(|prev| prev != p) { return Err(http::AttemptFailure::MalformedResponse); } resp_cl = Some(p); } }
            if let Some(need) = resp_cl { if need > max { return Err(http::AttemptFailure::ResourceLimit); } while buf.len().saturating_sub(hdr_end) < need { let n = sock.read(&mut chunk).await.map_err(|_| http::AttemptFailure::Timeout)?; if n == 0 { return Err(http::AttemptFailure::MalformedResponse); } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); } Ok((code, buf.get(hdr_end..hdr_end.saturating_add(need)).ok_or(http::AttemptFailure::MalformedResponse)?.to_vec())) } else { let mut all = buf.get(hdr_end..).unwrap_or(&[]).to_vec(); if all.len() > max { return Err(http::AttemptFailure::ResourceLimit); } let rem = u64::try_from(max.saturating_sub(all.len()).saturating_add(1)).unwrap_or(0); sock.take(rem).read_to_end(&mut all).await.map_err(|_| http::AttemptFailure::Timeout)?; if all.len() > max { return Err(http::AttemptFailure::ResourceLimit); } Ok((code, all)) }
        }).await.unwrap_or(Err(http::AttemptFailure::Timeout))
    }
    async fn mantle_cas_http_async(base: &str, method: &str, hex64: &str, body: Option<&[u8]>, max_resp: u64) -> Option<(u16, Vec<u8>)> {
        let http_method = match method { "GET" => http::HttpMethod::Get, "PUT" => http::HttpMethod::Put, _ => return None };
        if parse_strict_hex64(hex64).is_err() { return None; }
        let (hp, dl, retry, started, mut attempt) = (parse_mantle_cas_host_port(base)?, local_http_deadlines(), mk! { http::RetryProfile { max_attempts: 2, delay_ms: 20 } }, Instant::now(), 1u32);
        loop {
            match mantle_cas_http_once(&hp, method, hex64, body, max_resp, dl).await {
                Ok((code, data)) if !(500..600).contains(&code) => return Some((code, data)),
                Ok((code, data)) => match bounded_http_core::plan_retry(mk! { http::RetryInput { method: http_method, idempotency: None, progress: http::TransmissionProgress::BodyComplete, failure: http::AttemptFailure::Status(code), attempt, elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), retry, deadlines: dl } }) {
                    http::RetryDecision::Retry { delay_ms, next_attempt } => { tokio::time::sleep(Duration::from_millis(delay_ms)).await; attempt = next_attempt; }
                    http::RetryDecision::Stop | http::RetryDecision::Uncertain => return Some((code, data)),
                },
                Err(failure) => match bounded_http_core::plan_retry(mk! { http::RetryInput { method: http_method, idempotency: None, progress: http::TransmissionProgress::None, failure, attempt, elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), retry, deadlines: dl } }) {
                    http::RetryDecision::Retry { delay_ms, next_attempt } => { tokio::time::sleep(Duration::from_millis(delay_ms)).await; attempt = next_attempt; }
                    http::RetryDecision::Stop | http::RetryDecision::Uncertain => return None,
                },
            }
        }
    }
    pub(crate) fn peer_http(raw: &str, method: &str, path: &str, peer_id: &str, body: Option<&[u8]>, max_resp: u64) -> Option<(u16, String)> { let (hp, tmo) = (parse_local_http_authority(raw.trim(), false)?, Duration::from_millis(http::stage_limit(http::DeadlineStage::Total, local_http_deadlines()))); let auth = if peer_id.is_empty() && method == "POST" { local_write_auth_header(&hp).unwrap_or_default() } else { String::new() }; let cl = body.map_or_else(String::new, |b| format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len())); let req_hdr = format!("{method} {path} HTTP/1.1\r\nHost: {hp}\r\nX-Kiln2-Peer-Id: {peer_id}\r\n{auth}{cl}Connection: close\r\n\r\n"); let mut sock = TcpStream::connect_timeout(&hp.to_socket_addrs().ok()?.next()?, tmo).ok()?; let _ = (sock.set_nodelay(true), sock.set_read_timeout(Some(tmo)), sock.set_write_timeout(Some(tmo))); let (code, rbody, _) = http_exchange_once(&mut sock, req_hdr.as_bytes(), body, max_resp)?; Some((code, String::from_utf8(rbody).ok()?)) }
    async fn peer_http_async(raw: &str, method: &str, path: &str, peer_id: &str, body: Option<&[u8]>, max_resp: u64) -> Option<(u16, String)> {
        let (hp, tmo) = (parse_local_http_authority(raw.trim(), false)?, Duration::from_millis(http::stage_limit(http::DeadlineStage::Total, local_http_deadlines())));
        tokio::time::timeout(tmo, async {
            let mut sock = AsyncTcpStream::connect(&hp).await.ok()?;
            let _ = sock.set_nodelay(true);
            let cl = body.map_or_else(String::new, |b| format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
            sock.write_all(format!("{method} {path} HTTP/1.1\r\nHost: {hp}\r\nX-Kiln2-Peer-Id: {peer_id}\r\n{cl}Connection: close\r\n\r\n").as_bytes()).await.ok()?;
            if let Some(b) = body { sock.write_all(b).await.ok()?; }
            let mut resp = Vec::new(); sock.take(max_resp).read_to_end(&mut resp).await.ok()?;
            let text = String::from_utf8(resp).ok()?; let (head, rbody) = text.split_once("\r\n\r\n")?;
            Some((http_tok(head)?.parse::<u16>().ok()?, rbody.to_owned()))
        }).await.ok()?
    }
    fn parse_follower_redb_us(body: &str) -> u64 { serde_json::from_str::<RaftAppendOkResp>(body).map_or(0, |r| r.follower_redb_us) }
    async fn push_envelope_to_peers_async(ctx: &ServeCtx, job: &PendingCommit) -> (usize, u64, u64) {
        let (iroh, peers, local_node_id) = (ctx.iroh.as_ref(), &ctx.cfg.replication_peers, ctx.cfg.local_node_id.as_deref());
        let Some(last_env) = job.entries.last() else { return (0, 0, 0); };
        if iroh.is_none_or(|h| h.peers().is_empty()) && peers.is_empty() { return (0, 0, 0); }
        let (pid, term, leader_id) = (local_node_id.unwrap_or(""), last_env.hard_state.current_term.max(last_env.hard_state.term), last_env.hard_state.leader_id.clone().unwrap_or_else(|| last_env.leader_node_id.clone()));
        let can_slim = !job.projects_dirty && job.prev_commit > 0 && !last_env.projects.is_empty() && last_env.state_roots.contains_key("projects_root");
        let (primary_body, is_slim) = if can_slim && let Some(proot) = last_env.state_roots.get("projects_root").cloned() {
            let slim_entries: Vec<Env> = job.entries.iter().map(|e| { let mut c = e.clone(); c.projects.clear(); c }).collect();
            let est_proj_bytes = job.cached_projects_bytes.saturating_mul(u64::try_from(job.entries.len()).unwrap_or(1));
            if let Ok(sb) = serde_json::to_vec(&mk! { RaftAppendRequest { term, leader_id: leader_id.clone(), prev_log_index: job.prev_commit, entries: slim_entries, projects_omitted_root: Some(proot) } }) { ctx.metrics.projects_elided.fetch_add(u64::try_from(job.entries.len()).unwrap_or(1), Ordering::Relaxed); ctx.metrics.projects_bytes_saved.fetch_add(est_proj_bytes, Ordering::Relaxed); if let Some(h) = iroh { h.record_wire_bytes_saved(est_proj_bytes); } (sb, true) } else { return (0, 0, 0); }
        } else if let Ok(fb) = serde_json::to_vec(&mk! { RaftAppendRequest { term, leader_id: leader_id.clone(), prev_log_index: job.prev_commit, entries: job.entries.clone(), projects_omitted_root: None } }) { (fb, false) } else { return (0, 0, 0); };
        let (mut ok, mut higher_term, mut follower_redb_us) = (0usize, 0u64, 0u64);
        if let Some(h) = iroh && !h.peers().is_empty() {
            let mut set = tokio::task::JoinSet::new();
            for peer in h.peers() {
                let (hc, pc, pb, entries_c, lid_c, prev_ci) = (Arc::clone(h), peer.clone(), primary_body.clone(), job.entries.clone(), leader_id.clone(), job.prev_commit);
                set.spawn(async move {
                    let res = hc.raft_rpc_async(&pc, "POST", "/v1/raft/append", "", pb, iroh_tx::RAFT_RPC_TIMEOUT).await;
                    let need_full = matches!(&res, Some((409, b)) if is_slim && serde_json::from_str::<RaftAppendErrResp>(b).is_ok_and(|r| r.reason == "need_full_projects")) || matches!(&res, Some((400, _)) if is_slim);
                    if need_full { let (mut all_ok, mut fr) = (true, 0u64); for e in &entries_c { if let Ok(fb) = serde_json::to_vec(&mk! { RaftAppendRequest { term, leader_id: lid_c.clone(), prev_log_index: prev_ci, entries: vec![e.clone()], projects_omitted_root: None } }) && let Some((200, b)) = hc.raft_rpc_async(&pc, "POST", "/v1/raft/append", "", fb, iroh_tx::RAFT_RPC_TIMEOUT).await { fr = fr.max(parse_follower_redb_us(&b)); continue; } all_ok = false; break; } return (usize::from(all_ok), 0u64, fr); }
                    match res { Some((200, b)) => (1usize, 0u64, parse_follower_redb_us(&b)), Some((409, b)) => (0, serde_json::from_str::<RaftAppendErrResp>(&b).map_or(0, |r| r.term), 0), Some((404 | 405, _)) => { let mut all_ok = true; for e in &entries_c { if let Ok(leg) = serde_json::to_vec(e) && hc.raft_rpc_async(&pc, "POST", "/v1/raft/replicate", "", leg, iroh_tx::RAFT_RPC_TIMEOUT).await.is_some_and(|(c, _)| c == 200) { continue; } all_ok = false; break; } (usize::from(all_ok), 0, 0) } _ => (0, 0, 0) }
                });
            }
            while let Some(res) = set.join_next().await { if let Ok((o, ht, fr)) = res { ok = ok.saturating_add(o); higher_term = higher_term.max(ht); follower_redb_us = follower_redb_us.max(fr); } }
            return (ok, higher_term, follower_redb_us);
        }
        let mut set = tokio::task::JoinSet::new();
        for raw in peers {
            let (rc, pid_c, pb, entries_c, lid_c, prev_ci) = (raw.clone(), pid.to_owned(), primary_body.clone(), job.entries.clone(), leader_id.clone(), job.prev_commit);
            set.spawn(async move {
                let res = peer_http_async(&rc, "POST", "/v1/raft/append", &pid_c, Some(&pb), MAX_FLEET_HTTP_BYTES).await;
                let need_full = matches!(&res, Some((409, b)) if is_slim && serde_json::from_str::<RaftAppendErrResp>(b).is_ok_and(|r| r.reason == "need_full_projects")) || matches!(&res, Some((400, _)) if is_slim);
                if need_full { let (mut all_ok, mut fr) = (true, 0u64); for e in &entries_c { if let Ok(fb) = serde_json::to_vec(&mk! { RaftAppendRequest { term, leader_id: lid_c.clone(), prev_log_index: prev_ci, entries: vec![e.clone()], projects_omitted_root: None } }) && let Some((200, b)) = peer_http_async(&rc, "POST", "/v1/raft/append", &pid_c, Some(&fb), MAX_FLEET_HTTP_BYTES).await { fr = fr.max(parse_follower_redb_us(&b)); continue; } all_ok = false; break; } return (usize::from(all_ok), 0u64, fr); }
                match res { Some((200, b)) => (1usize, 0u64, parse_follower_redb_us(&b)), Some((409, b)) => (0, serde_json::from_str::<RaftAppendErrResp>(&b).map_or(0, |r| r.term), 0), Some((404 | 405, _)) => { let mut all_ok = true; for e in &entries_c { if let Ok(leg) = serde_json::to_vec(e) && peer_http_async(&rc, "POST", "/v1/raft/replicate", &pid_c, Some(&leg), MAX_FLEET_HTTP_BYTES).await.is_some_and(|(c, _)| c == 200) { continue; } all_ok = false; break; } (usize::from(all_ok), 0, 0) } _ => (0, 0, 0) }
            });
        }
        while let Some(res) = set.join_next().await { if let Ok((o, ht, fr)) = res { ok = ok.saturating_add(o); higher_term = higher_term.max(ht); follower_redb_us = follower_redb_us.max(fr); } }
        (ok, higher_term, follower_redb_us)
    }
    async fn fanout_peers_async(ctx: &ServeCtx, method: &'static str, path: &'static str, query: &str, peer_id: &str, body: Option<Vec<u8>>, max_resp: u64) -> (usize, Vec<String>) {
        let mut set = tokio::task::JoinSet::new();
        let queried = if let Some(h) = ctx.iroh.as_ref() && !h.peers().is_empty() {
            let q = query.to_owned();
            for peer in h.peers() { let (hc, pc, qc, bc) = (Arc::clone(h), peer.clone(), q.clone(), body.clone().unwrap_or_default()); set.spawn(async move { hc.raft_rpc_async(&pc, method, path, &qc, bc, iroh_tx::RAFT_RPC_TIMEOUT).await }); }
            h.peers().len()
        } else {
            let full_path = if query.is_empty() { path.to_owned() } else { format!("{path}?{query}") };
            for raw in &ctx.cfg.replication_peers { let (rc, pc, idc, bc) = (raw.clone(), full_path.clone(), peer_id.to_owned(), body.clone()); set.spawn(async move { peer_http_async(&rc, method, &pc, &idc, bc.as_deref(), max_resp).await }); }
            ctx.cfg.replication_peers.len()
        };
        let mut out = Vec::with_capacity(queried);
        while let Some(res) = set.join_next().await { if let Ok(Some((200, b))) = res { out.push(b); } }
        (queried, out)
    }
    async fn pump_multiraft_frames(ctx: &ServeCtx, initial: Vec<ScopedWireFrame>) -> usize {
        let Ok(key) = multiraft_cluster_key(&ctx.cl) else { return 0; }; let (mut pending, mut delivered, pid) = (initial, 0usize, ctx.cfg.local_node_id.clone().unwrap_or_default()); for _ in 0..8 { let encoded: Vec<serde_json::Value> = pending.drain(..).filter(|f| !f.envelope.to.starts_with("aspen-voter-")).filter_map(|f| encode_scoped_frame(&key, &f)).take(64).collect(); if encoded.is_empty() { break; } let Ok(body) = serde_json::to_vec(&serde_json::json!({ "frames": encoded })) else { break; }; let (_, resps) = fanout_peers_async(ctx, "POST", "/v1/multiraft/frame", "", &pid, Some(body), MAX_FLEET_HTTP_BYTES).await; let mut reply_vals = Vec::new(); for b in resps { if let Ok(v) = serde_json::from_str::<serde_json::Value>(&b) && let Some(arr) = v.get("replies").and_then(serde_json::Value::as_array) { reply_vals.extend(arr.iter().cloned()); } }
            if reply_vals.is_empty() { break; } let mut st = ctx.state.write().await; let lid = ctx.cfg.local_node_id.as_deref().unwrap_or(&st.env.leader_node_id).to_owned(); for rv in &reply_vals { if let Some(frame) = decode_scoped_frame(&key, rv) && frame.envelope.to == lid && let Ok(rep) = st.multiraft.deliver_scoped_frame(frame) { delivered = delivered.saturating_add(1); pending.extend(rep.outbound_frames); } } } delivered
    }
    async fn multiraft_pump_actor_loop(ctx: Arc<ServeCtx>, mut rx: tokio_mpsc::Receiver<Vec<ScopedWireFrame>>) {
        while let Some(mut frames) = rx.recv().await {
            while frames.len() < 256 && let Ok(more) = rx.try_recv() { frames.extend(more); }
            if !frames.is_empty() { let before = { let st = ctx.state.read().await; multiraft_visible_sig(&st) }; if pump_multiraft_frames(&ctx, frames).await > 0 { let hb: Vec<ScopedWireFrame> = { let mut st = ctx.state.write().await; asp::SdlcPartition::ALL.into_iter().filter_map(|p| st.multiraft.step_group(p.group_id(), molten_raft_core::model::ReplicaEvent::HeartbeatTimeout).ok().map(|r| r.outbound_frames)).flatten().collect() }; let _ = pump_multiraft_frames(&ctx, hb).await; let after = { let st = ctx.state.read().await; multiraft_visible_sig(&st) }; if after != before { ctx.bump_cache_partition(CachePartition::Global); } } }
        }
    }
    async fn tick_multiraft_leader_async(ctx: &ServeCtx) -> usize {
        if total_replication_peers(&ctx.cfg, ctx.iroh.as_deref()) == 0 { return 0; } let (before, out, had_non_leader) = { let mut st = ctx.state.write().await; if st.role != NodeRole::Leader { return 0; } let (before, mut out, mut non_leader) = (multiraft_visible_sig(&st), std::mem::take(&mut st.mraft_outbox), false); for part in asp::SdlcPartition::ALL { let gid = part.group_id(); let Some(gs) = st.multiraft.group_state(gid) else { continue; }; let ev = if gs.role == molten_raft_core::model::ReplicaRole::Leader { molten_raft_core::model::ReplicaEvent::HeartbeatTimeout } else { non_leader = true; molten_raft_core::model::ReplicaEvent::ElectionTimeout { timer_ref: gs.active_election_timer_ref.clone() } }; if let Ok(rep) = st.multiraft.step_group(gid, ev) { out.extend(rep.outbound_frames); } } (before, out, non_leader) }; let mut n = pump_multiraft_frames(ctx, out).await; if had_non_leader { let hb: Vec<ScopedWireFrame> = { let mut st = ctx.state.write().await; asp::SdlcPartition::ALL.into_iter().filter_map(|p| st.multiraft.step_group(p.group_id(), molten_raft_core::model::ReplicaEvent::HeartbeatTimeout).ok().map(|r| r.outbound_frames)).flatten().collect() }; n = n.saturating_add(pump_multiraft_frames(ctx, hb).await); }
        let after = { let st = ctx.state.read().await; multiraft_visible_sig(&st) }; if after != before { ctx.bump_cache_partition(CachePartition::Global); } n
    }
    fn emit_sse_if_subscribed(ctx: &ServeCtx, st: &ServeState) { if ctx.sse_tx.receiver_count() > 0 && let Ok(frame) = build_cockpit_sse(st) { let _ = ctx.sse_tx.send(frame); } }
    struct PostCommitReport { batch_n: u64, pruned: u64, wrote: bool, cas_mem_delta: BTreeMap<String, Vec<u8>>, ok_n: usize, higher_term: u64, write_us: u64, redb_us: u64, repl_us: u64, follower_redb_us: u64, write_partition: CachePartition }
    async fn finalize_post_commit(ctx: &ServeCtx, r: PostCommitReport) -> usize {
        if r.pruned > 0 { ctx.metrics.log_pruned.fetch_add(r.pruned, Ordering::Relaxed); }
        ctx.metrics.write_commits.fetch_add(r.batch_n, Ordering::Relaxed); ctx.metrics.write_batches.fetch_add(1, Ordering::Relaxed); ctx.metrics.write_batch_max.fetch_max(r.batch_n, Ordering::Relaxed); ctx.metrics.last_write_us.store(r.write_us, Ordering::Relaxed); ctx.metrics.last_repl_us.store(r.repl_us, Ordering::Relaxed); ctx.metrics.write_lat.record(r.write_us); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::RedbCommit, r.redb_us);
        if total_replication_peers(&ctx.cfg, ctx.iroh.as_deref()) > 0 { ctx.metrics.repl_lat.record(r.repl_us); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::IrohReplicate, r.repl_us); if r.ok_n > 0 { ctx.metrics.repl_ok.fetch_add(r.batch_n, Ordering::Relaxed); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::FollowerRedbCommit, r.follower_redb_us); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::QuicRtt, r.repl_us.saturating_sub(r.follower_redb_us)); } else { ctx.metrics.repl_err.fetch_add(r.batch_n, Ordering::Relaxed); } }
        let mraft_frames = { let mut st = ctx.state.write().await; st.snap_dirty = !r.wrote; st.pruned_since_compact = st.pruned_since_compact.saturating_add(r.pruned);
            if !r.cas_mem_delta.is_empty() { st.cas_mem.extend(r.cas_mem_delta); }
            st.replicated_peers_ok = r.ok_n; if r.higher_term > st.env.hard_state.current_term { (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (r.higher_term, r.higher_term, None, 0); if st.role == NodeRole::Leader { st.role = NodeRole::Follower; } let _ = persist_hard_state_only(&ctx.cfg, &mut st, false); } ctx.bump_write_partition(r.write_partition); emit_sse_if_subscribed(ctx, &st); std::mem::take(&mut st.mraft_outbox) };
        if !mraft_frames.is_empty() { let _ = ctx.mraft_pump_tx.try_send(mraft_frames); }
        r.ok_n
    }
    async fn finish_replication(ctx: &ServeCtx, mut job: PendingCommit, write_partition: CachePartition) -> Result<usize, (u16, String)> {
        ctx.telemetry.record_stage(crate::telemetry::ComponentStage::ProllySync, job.prolly_us);
        let (mut persist_items, db_opt, projects_dirty, cfg_c, batch_n, started) = (std::mem::take(&mut job.persist_items), job.db.take(), job.projects_dirty, ctx.cfg.clone(), u64::try_from(job.entries.len()).unwrap_or(1), job.started);
        let redb_fut = async move { let t0 = Instant::now(); let r = tokio::task::spawn_blocking(move || { let mut cm = BTreeMap::new(); let mut bi: Vec<BatchItem<'_>> = persist_items.iter_mut().map(|p| mk! { BatchItem { env: &mut p.env, trace_rec: Some(&p.rec), cas_blocks: &p.cas_blocks, projects_dirty } }).collect(); persist_batch_atomic(db_opt.as_deref(), &mut cm, &cfg_c, false, &mut bi).map(|(w, pr)| (w, pr, cm)) }).await; (r, u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX)) };
        let repl_fut = async { let t0 = Instant::now(); let r = push_envelope_to_peers_async(ctx, &job).await; (r, u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX)) };
        let ((persist_join, redb_us), ((ok_n, higher_term, follower_redb_us), repl_us)) = tokio::join!(redb_fut, repl_fut);
        match persist_join {
            Ok(Ok((wrote, pruned, cas_mem_delta))) => { let write_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX); Ok(finalize_post_commit(ctx, mk! { PostCommitReport { batch_n, pruned, wrote, cas_mem_delta, ok_n, higher_term, write_us, redb_us, repl_us, follower_redb_us, write_partition } }).await) }
            Ok(Err(e)) => Err(http_err(500, &e.to_string())),
            Err(e) => Err(http_err(500, &format!("redb persist task failed: {e}"))),
        }
    }
    fn handle_raft_replicate(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState, metrics: &ServeMetrics) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for replication"); } else if let Err(e) = require_peer_auth(cfg, req, 403, 403) { return e; } else if u64::try_from(req.body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "replication payload exceeds MAX_FLEET_HTTP_BYTES"); }
        let incoming: Env = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid replication envelope: {e}")) };
        match apply_incoming_batch(cfg, cl, st, vec![incoming], BatchMode::Replicate) { Ok((_, snap_opt, p)) => { if p > 0 { metrics.log_pruned.fetch_add(p, Ordering::Relaxed); } let snap = snap_opt.unwrap_or_else(|| effective_snap_state(st)); (200, serde_json::json!({ "replicated": true, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some() }).to_string()) } Err(e) => e }
    }
    fn handle_raft_vote(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft vote"); } else if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let vr: RaftVoteRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft vote request: {e}")) };
        let cid = match check_clean(&vr.candidate_id, "invalid candidate_id") { Ok(v) => v, Err(e) => return e };
        let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term);
        if vr.term < cur_term { return (200, serde_json::json!({ "ok": true, "term": cur_term, "vote_granted": false, "reason": "stale_term", "role": st.role.as_str() }).to_string()); }
        let mut changed = false;
        if vr.term > cur_term { (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (vr.term, vr.term, None, 0); if st.role == NodeRole::Leader { st.role = NodeRole::Follower; } changed = true; }
        let vote_granted = st.env.hard_state.voted_for.as_deref().is_none_or(|v| v == cid) && vr.last_log_index >= st.env.hard_state.commit_index;
        if vote_granted { st.env.hard_state.voted_for = Some(cid); st.last_leader_contact = Instant::now(); changed = true; }
        if changed && let Err(e) = persist_hard_state_only(cfg, st, false) { return http_err(500, &e.to_string()); }
        (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "vote_granted": vote_granted, "voted_for": st.env.hard_state.voted_for, "role": st.role.as_str() }).to_string())
    }
    async fn run_raft_elect_async(ctx: &ServeCtx) -> Result<serde_json::Value, (u16, String)> {
        let (cid, new_term, commit_idx, peer_total) = { let mut st = ctx.state.write().await; let cid = ctx.cfg.local_node_id.as_deref().filter(|s| !s.trim().is_empty()).or_else(|| ctx.iroh.as_deref().map(IrohRuntimeHandle::endpoint_id_hex)).or_else(|| (!st.env.leader_node_id.trim().is_empty()).then_some(st.env.leader_node_id.as_str())).unwrap_or("kiln2-local").to_owned(); let nt = st.env.hard_state.current_term.max(st.env.hard_state.term).saturating_add(1); (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for, st.env.hard_state.leader_lease_until_ms) = (nt, nt, Some(cid.clone()), 0); persist_hard_state_only(&ctx.cfg, &mut st, false).map_err(|e| http_err(500, &e.to_string()))?; ctx.bump_cache_partition(CachePartition::Global); (cid, nt, st.env.hard_state.commit_index, total_replication_peers(&ctx.cfg, ctx.iroh.as_deref())) };
        let ((quorum_needed, mut votes_granted), vote_body) = ((peer_total.saturating_add(1) / 2 + 1, 1usize), serde_json::to_vec(&mk! { RaftVoteRequest { term: new_term, candidate_id: cid.clone(), last_log_index: commit_idx } }).map_err(|e| http_err(500, &e.to_string()))?);
        let (_, vote_resps) = fanout_peers_async(ctx, "POST", "/v1/raft/vote", "", &cid, Some(vote_body), MAX_FLEET_HTTP_BYTES).await;
        let (elected, hb_opt, out) = {
            let mut st = ctx.state.write().await;
            for body in vote_resps { let Ok(vr) = serde_json::from_str::<RaftVoteResp>(&body) else { continue; }; if vr.term > st.env.hard_state.current_term { (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for) = (vr.term, vr.term, None); if st.role == NodeRole::Leader { st.role = NodeRole::Follower; } let _ = persist_hard_state_only(&ctx.cfg, &mut st, false); break; } else if vr.vote_granted { votes_granted = votes_granted.saturating_add(1); } }
            let elected = st.env.hard_state.current_term == new_term && votes_granted >= quorum_needed;
            let hb_opt = if elected { st.role = NodeRole::Leader; st.env.leader_node_id.clone_from(&cid); st.env.hard_state.leader_id = Some(cid.clone()); st.env.hard_state.leader_lease_until_ms = wall_now_ms(&mut st.last_now_ms, None).saturating_add(30_000); persist_hard_state_only(&ctx.cfg, &mut st, false).map_err(|e| http_err(500, &e.to_string()))?; serde_json::to_vec(&mk! { RaftAppendRequest { term: new_term, leader_id: cid.clone(), prev_log_index: st.env.hard_state.commit_index, entries: Vec::new(), projects_omitted_root: None } }).ok() } else { None };
            ctx.bump_cache_partition(CachePartition::Global);
            (elected, hb_opt, serde_json::json!({ "ok": true, "elected": elected, "term": st.env.hard_state.current_term, "votes_granted": votes_granted, "quorum_needed": quorum_needed, "role": st.role.as_str(), "leader_id": st.env.hard_state.leader_id }))
        };
        if elected && let Some(hb) = hb_opt { let _ = fanout_peers_async(ctx, "POST", "/v1/raft/append", "", &cid, Some(hb), MAX_FLEET_HTTP_BYTES).await; }
        Ok(out)
    }
    #[derive(Clone, Copy)] enum BatchMode { Append(bool), Replicate, Catchup }
    struct PreparedIncoming { env: Env, actor: asp::SdlcDataspaceActor, snap: Snap, new_turn: Option<TraceTurnRecord>, cas_blocks: Vec<(String, Vec<u8>)>, proj_dirty: bool, ext_dirty: bool }
    fn apply_incoming_batch(cfg: &Cfg, cl: &str, st: &mut ServeState, entries: Vec<Env>, mode: BatchMode) -> Result<(usize, Option<Snap>, u64), (u16, String)> {
        let (projects_elided, skip_old, strict) = match mode { BatchMode::Append(e) => (e, true, false), BatchMode::Replicate => (false, false, false), BatchMode::Catchup => (false, true, true) };
        let (mut prepared, mut seen_turns, mut last_th) = (Vec::with_capacity(entries.len()), st.trace_turns.iter().map(|t| t.turn_index).collect::<BTreeSet<u64>>(), current_trace_head(&st.trace_turns, &st.env).to_owned());
        let (mut prev_term, mut prev_ci, mut prev_seq, mut prev_gen) = (st.env.hard_state.term, st.env.hard_state.commit_index, st.env.snapshot.sequence, st.env.generation.max(cfg.generation));
        let (mut proot, mut froot, mut pbytes, mut ext_tail) = (st.cached_projects_root.clone(), st.cached_forge_root.clone(), st.cached_projects_bytes, st.ext_digest_tail.clone());
        for mut incoming in entries {
            if skip_old && incoming.hard_state.commit_index <= prev_ci { continue; }
            sync_hard_state(&mut incoming);
            let mut edge = MoltenRaftRuntimeEdge::new(cl, prev_gen).map_err(|e| http_err(400, &e.to_string()))?; (edge.last_term, edge.last_commit_index) = (prev_term, prev_ci);
            edge.replay_verified_redb_snapshot(&incoming).map_err(|e| http_err(400, &e.to_string()))?;
            if strict && incoming.snapshot.sequence <= prev_seq { return Err(http_err(400, "catch-up entry commit_index or sequence not strictly monotonic")); } else if !strict && incoming.snapshot.sequence < prev_seq { return Err(http_err(400, "replicated snapshot sequence regressed")); }
            let (next_actor, prev_env_ref) = (hydrate_actor_from_envelope(&incoming).map_err(|e| http_err(400, &e.to_string()))?, prepared.last().map_or(&st.env, |p: &PreparedIncoming| &p.env));
            let (proj_dirty, forge_dirty, wf_dirty, cr_dirty) = (!projects_elided && incoming.projects != prev_env_ref.projects, incoming.forge_events != prev_env_ref.forge_events, incoming.compiled_workflows != prev_env_ref.compiled_workflows, incoming.change_requests != prev_env_ref.change_requests);
            let ext_dirty = proj_dirty || forge_dirty || wf_dirty || cr_dirty;
            if ext_dirty { ext_tail = build_ext_digest_tail(&incoming.projects, &incoming.forge_events, &incoming.compiled_workflows, &incoming.change_requests).map_err(|e| http_err(400, &e.to_string()))?; }
            let mut next_snap = next_actor.snapshot(); next_snap.sequence = next_snap.sequence.saturating_add(incoming.ext_sequence); next_snap.state_digest = effective_digest_with_tail(next_snap.state_digest, &ext_tail);
            if next_snap.state_digest != incoming.snapshot.state_digest { return Err(http_err(400, "replicated state_digest verification failed")); }
            let (mut new_turn, mut extra_blk) = (None, None);
            if let Some(turn) = incoming.last_trace_turn.clone() && seen_turns.insert(turn.turn_index) { if let Ok(c) = canonical_turn_bytes(&turn) { extra_blk = Some((Blake3Hex64::hash_bytes(&c).to_hex(), c)); } new_turn = Some(turn); }
            let th = incoming.state_roots.get("trace_head_hash").map(String::as_str).filter(|s| !s.is_empty()).or_else(|| new_turn.as_ref().map(|t| t.turn_hash.as_str()).filter(|s| !s.is_empty())).unwrap_or(&last_th).to_owned();
            let mut cas_blocks = collect_state_cas_blocks(&mut incoming, &next_snap, &th, (&mut proot, &mut froot, &mut pbytes), (proj_dirty, forge_dirty)).map_err(|e| http_err(500, &e.to_string()))?;
            if let Some(b) = extra_blk { cas_blocks.push(b); }
            refresh_prolly_state(&mut st.prolly_root, &mut st.prolly_block_hashes, &mut incoming, &next_snap, &mut cas_blocks);
            (prev_term, prev_ci, prev_seq, prev_gen, last_th) = (incoming.hard_state.term, incoming.hard_state.commit_index, incoming.snapshot.sequence, incoming.generation.max(prev_gen), th);
            prepared.push(mk! { PreparedIncoming { env: incoming, actor: next_actor, snap: next_snap, new_turn, cas_blocks, proj_dirty, ext_dirty } });
        }
        if prepared.is_empty() { return Ok((0, None, 0)); }
        let (wrote, pruned) = { let mut batch: Vec<BatchItem<'_>> = prepared.iter_mut().map(|p| mk! { BatchItem { env: &mut p.env, trace_rec: p.new_turn.as_ref(), cas_blocks: &p.cas_blocks, projects_dirty: p.proj_dirty } }).collect(); persist_batch_atomic(st.db.as_deref(), &mut st.cas_mem, cfg, false, &mut batch).map_err(|e| http_err(500, &e.to_string()))? };
        let (applied, any_ext_dirty, mut last_snap) = (prepared.len(), prepared.iter().any(|p| p.ext_dirty), None);
        for p in prepared { let mr_kind = p.new_turn.as_ref().map_or("replicate", |t| t.kind.as_str()).to_owned(); let mr_seq = p.snap.sequence; let mr_dig = p.snap.state_digest.to_wire(); if let Some(t) = p.new_turn { st.trace_turns.push(t); } st.last_now_ms = st.last_now_ms.max(p.env.snapshot.active_claims.iter().map(|c| c.created_at_ms).max().unwrap_or(0)); for ev in &p.env.forge_events { st.seen_deliveries.insert(ev.delivery_id.clone()); } if !p.env.compute_reservations.is_empty() { for cr in &p.env.compute_reservations { if let Some(aid) = cr.get("allocation_id").and_then(serde_json::Value::as_str) { redb_put_compute_res(st.db.as_deref(), aid, cr); } } st.persisted_reservations.clone_from(&p.env.compute_reservations); } (st.actor, st.env, last_snap) = (p.actor, p.env, Some(p.snap)); propose_multiraft_op(st, &mr_kind, mr_seq, mr_dig.as_bytes()); }
        st.trace_turns.sort_by_key(|x| x.turn_index); (st.cached_projects_root, st.cached_forge_root, st.cached_projects_bytes, st.snap_dirty, st.last_leader_contact) = (proot, froot, pbytes, !wrote, Instant::now()); st.pruned_since_compact = st.pruned_since_compact.saturating_add(pruned);
        if any_ext_dirty { let _ = refresh_ext_cache(st); }
        Ok((applied, last_snap, pruned))
    }
    fn handle_raft_append(cfg: &Cfg, cl: &str, req: &ParsedReq, st: &mut ServeState, metrics: &ServeMetrics, telemetry: &crate::telemetry::TelemetryRegistry) -> (u16, String) {
        if req.method != "POST" { return http_err(405, "POST required for raft append"); } else if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; }
        let mut ar: RaftAppendRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft append request: {e}")) };
        let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term);
        if ar.term < cur_term { return (409, serde_json::json!({ "ok": false, "term": cur_term, "reason": "stale_term" }).to_string()); }
        let leader_id = match check_clean(&ar.leader_id, "invalid leader_id") { Ok(v) => v, Err(e) => return e };
        let elided = if let Some(expected_proot) = ar.projects_omitted_root.as_deref() { if st.env.state_roots.get("projects_root").map(String::as_str) != Some(expected_proot) || st.env.projects.is_empty() { return (409, serde_json::json!({ "ok": false, "term": cur_term, "reason": "need_full_projects" }).to_string()); } for entry in &mut ar.entries { if entry.projects.is_empty() { entry.projects.clone_from(&st.env.projects); } } true } else { false };
        ar.entries.sort_by_key(|e| e.hard_state.commit_index);
        let redb_t0 = Instant::now();
        let (applied, last_snap, pruned) = match apply_incoming_batch(cfg, cl, st, ar.entries, BatchMode::Append(elided)) { Ok(v) => v, Err(e) => return e };
        let follower_redb_us = u64::try_from(redb_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        if applied > 0 { telemetry.record_stage(crate::telemetry::ComponentStage::RedbCommit, follower_redb_us); }
        if pruned > 0 { metrics.log_pruned.fetch_add(pruned, Ordering::Relaxed); }
        if applied > 0 { let n = u64::try_from(applied).unwrap_or(1); metrics.write_batches.fetch_add(1, Ordering::Relaxed); metrics.write_batch_max.fetch_max(n, Ordering::Relaxed); }
        let meta_changed = ar.term > cur_term || st.env.hard_state.current_term != ar.term || st.env.hard_state.leader_id.as_deref() != Some(leader_id.as_str()) || st.env.leader_node_id != leader_id || (st.role == NodeRole::Leader && cfg.local_node_id.as_deref() != Some(leader_id.as_str()));
        if ar.term > cur_term { st.env.hard_state.voted_for = None; }
        (st.env.hard_state.current_term, st.env.hard_state.term) = (ar.term, ar.term); (st.env.hard_state.leader_id, st.env.leader_node_id) = (Some(leader_id.clone()), leader_id.clone());
        if st.role == NodeRole::Leader && cfg.local_node_id.as_deref() != Some(leader_id.as_str()) { st.role = NodeRole::Follower; }
        st.last_leader_contact = Instant::now();
        if (applied == 0 || meta_changed) && let Err(e) = persist_hard_state_only(cfg, st, false) { return http_err(500, &e.to_string()); }
        let snap = last_snap.unwrap_or_else(|| effective_snap_state(st));
        (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "applied": applied, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest, "follower_redb_us": follower_redb_us }).to_string())
    }
    fn parse_since(q: &str) -> Result<u64, (u16, String)> { for p in q.split('&').filter(|p| !p.is_empty()) { if let Some(("since", v)) = p.split_once('=') { return v.parse::<u64>().map_err(|_| http_err(400, "invalid since query parameter")); } } Ok(0) }
    fn handle_raft_log(cfg: &Cfg, req: &ParsedReq, st: &ServeState) -> (u16, String) { if req.method != "GET" { return http_err(405, "GET required for raft log"); } else if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; } let since = match parse_since(&req.query) { Ok(v) => v, Err(e) => return e }; let entries = match redb_read_log_since(st.db.as_deref(), &st.env, since) { Ok(e) => e, Err(e) => return http_err(500, &e.to_string()) }; let snap = effective_snap_state(st); (200, serde_json::json!({ "peer_id": cfg.local_node_id.as_deref().unwrap_or(&st.env.leader_node_id), "current_commit_index": st.env.hard_state.commit_index, "current_sequence": snap.sequence, "entries": entries }).to_string()) }
    async fn run_raft_catchup_async(ctx: &ServeCtx) -> (usize, usize, usize) { let (pid, since_q) = { let st = ctx.state.read().await; (ctx.cfg.local_node_id.as_deref().unwrap_or("").to_owned(), format!("since={}", st.env.hard_state.commit_index)) }; let (mut ok_peers, mut applied) = (0usize, 0usize); let (queried, responses) = fanout_peers_async(ctx, "GET", "/v1/raft/log", &since_q, &pid, None, MAX_FLEET_HTTP_BYTES.saturating_mul(8)).await; let mut st = ctx.state.write().await; for body in responses { let Ok(mut page) = serde_json::from_str::<RaftLogPage>(&body) else { continue; }; ok_peers = ok_peers.saturating_add(1); page.entries.sort_by_key(|e| e.hard_state.commit_index); if let Ok((n, _, p)) = apply_incoming_batch(&ctx.cfg, &ctx.cl, &mut st, page.entries, BatchMode::Catchup) { if p > 0 { ctx.metrics.log_pruned.fetch_add(p, Ordering::Relaxed); } applied = applied.saturating_add(n); } } if applied > 0 { ctx.bump_cache_all(); emit_sse_if_subscribed(ctx, &st); } (queried, ok_peers, applied) }
    fn handle_trace_export(req: &ParsedReq, st: &ServeState) -> (u16, String) { if req.method != "GET" { return http_err(405, "GET required for trace export"); } let since = match parse_since(&req.query) { Ok(v) => v, Err(e) => return e }; let turns: Vec<TraceTurnRecord> = st.trace_turns.iter().filter(|t| t.turn_index > since).cloned().collect(); let snap = effective_snap_state(st); let (turn_count, actor_id) = (u64::try_from(turns.len()).unwrap_or(u64::MAX), Some(snap.actor_id.clone())); let base_envelope = turns.first().and_then(|first| { let empty_matches = asp::SdlcDataspaceActor::new(&snap.cluster_id, &snap.actor_id, 1).ok().is_some_and(|e| e.snapshot().state_digest == first.pre_state_digest); if empty_matches { None } else { redb_read_log_since(st.db.as_deref(), &st.env, 0).ok().and_then(|entries| entries.into_iter().rfind(|e| e.hard_state.commit_index < first.commit_index)) } }); let capsule_digest = match serde_json::to_vec(&(FLIGHT_RECORDER_CAPSULE_SCHEMA, &snap.cluster_id, &actor_id, &base_envelope, turn_count, &snap.state_digest, &turns)) { Ok(b) => Blake3Hex64::hash_bytes(&b).to_wire(), Err(e) => return http_err(500, &e.to_string()) }; let ths: Vec<&str> = turns.iter().map(|t| t.turn_hash.as_str()).collect(); let (preserves_evidence_digest, _) = asp::encode_flight_recorder_preserves_evidence(&snap.cluster_id, &snap.state_digest.to_wire(), turn_count, &ths); let cap = mk! { FlightRecorderCapsule { schema: FLIGHT_RECORDER_CAPSULE_SCHEMA.into(), cluster: snap.cluster_id, actor_id, base_envelope, turn_count, final_state_digest: snap.state_digest, capsule_digest, evidence_schema: asp::ASPEN_EVIDENCE_SCHEMA.into(), preserves_evidence_digest, turns } }; serde_json::to_string(&cap).map_or_else(|e| http_err(500, &e.to_string()), |b| (200, b)) }
    fn upsert_workflow(workflows: &mut Vec<lat::CompiledWorkflow>, wf: lat::CompiledWorkflow) { if let Some(slot) = workflows.iter_mut().find(|x| x.request_identity == wf.request_identity) { *slot = wf; } else { if workflows.len() >= 256 { workflows.remove(0); } workflows.push(wf); } }
    fn upsert_change(changes: &mut Vec<ChangeRequestRecord>, cr: ChangeRequestRecord) { if let Some(slot) = changes.iter_mut().find(|x| x.change_id == cr.change_id) { *slot = cr; } else { if changes.len() >= 256 { changes.remove(0); } changes.push(cr); } }
    fn apply_change_decide(changes: &mut [ChangeRequestRecord], dr: &ChangeDecideRequest, ts: u64) -> Result<ChangeRequestRecord, (u16, String)> { let (cid, op, note) = (check_clean(&dr.change_id, "invalid change_id")?, check_clean(&dr.operator_id, "invalid operator_id")?, dr.note.as_deref().map(|n| check_clean(n, "invalid decision note")).transpose()?); let Some(slot) = changes.iter_mut().find(|c| c.change_id == cid) else { return Err(http_err(404, &format!("change_id not found: {cid}"))); }; if slot.head_digest != dr.expected_head_digest { return Err(http_err(409, "expected_head_digest mismatch")); } slot.status = map_match! { dr.decision => { ChangeDecision::ApproveBan5 => ChangeRequestStatus::ApprovedBan5, ChangeDecision::Reject => ChangeRequestStatus::Rejected, ChangeDecision::MarkLanded => ChangeRequestStatus::Landed } }; (slot.decided_by, slot.decision_note, slot.updated_at_ms) = (Some(op), note, ts); Ok(slot.clone()) }
    fn replay_one_turn(actor: &mut asp::SdlcDataspaceActor, projects: &mut BTreeMap<String, EnrolledProject>, forge_events: &mut Vec<VerifiedForgeEvent>, workflows: &mut Vec<lat::CompiledWorkflow>, changes: &mut Vec<ChangeRequestRecord>, turn: &TraceTurnRecord) -> Result<(), ()> {
        let p = turn.payload_json.clone();
        match turn.kind {
            TraceTurnKind::ClaimAcquire => apply_claim_acquire_at(actor, turn.timestamp_ms, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ClaimTouch => apply_claim_touch(actor, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ClaimRenew => apply_claim_renew_at(actor, turn.timestamp_ms, &serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ClaimRelease => apply_claim_release(actor, serde_json::from_value(p).map_err(|_| ())?).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ClaimWiden => apply_claim_resize(actor, serde_json::from_value(p).map_err(|_| ())?, true).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ClaimNarrow => apply_claim_resize(actor, serde_json::from_value(p).map_err(|_| ())?, false).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ProjectEnroll => { for raw in serde_json::from_value::<Vec<EnrolledProject>>(p).map_err(|_| ())? { let v = validate_project(raw).map_err(|_| ())?; projects.insert(v.repo.clone(), v); } Ok(()) }
            TraceTurnKind::GithubWebhook => { let ev: VerifiedForgeEvent = serde_json::from_value(p).map_err(|_| ())?; if forge_events.len() >= 256 { forge_events.remove(0); } forge_events.push(ev); Ok(()) }
            TraceTurnKind::MergeVerdict => actor.apply(asp::SdlcCommand::RecordMergeVerdict(serde_json::from_value::<MergeGateVerdict>(p).map_err(|_| ())?)).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::WorkflowAdmit => { upsert_workflow(workflows, serde_json::from_value::<lat::CompiledWorkflow>(p).map_err(|_| ())?); Ok(()) }
            TraceTurnKind::ChangeSubmit => { upsert_change(changes, serde_json::from_value::<ChangeRequestRecord>(p).map_err(|_| ())?); Ok(()) }
            TraceTurnKind::ChangeDecide => apply_change_decide(changes, &serde_json::from_value::<ChangeDecideRequest>(p).map_err(|_| ())?, turn.timestamp_ms).map(|_| ()).map_err(|_| ()),
            TraceTurnKind::ComputeReserve => Ok(()), // "compute_reserve"
        }
    }
    fn handle_cas_roots(cfg: &Cfg, req: &ParsedReq, st: &ServeState) -> (u16, String) { if req.method != "GET" { return http_err(405, "GET required for cas roots"); } let snap = effective_snap_state(st); let root = |k: &str| st.env.state_roots.get(k).cloned().unwrap_or_default(); let prolly_root = asp::build_prolly_preserves_snapshot(&snap, &[("projects/root", root("projects_root").as_bytes())]).map_or_else(|_| st.prolly_root.clone(), |p| p.root_ref); (200, serde_json::json!({ "schema": CAS_ROOTS_SCHEMA, "cluster": snap.cluster_id, "dataspace_encoding": asp::PROLLY_PRESERVES_ENCODING, "prolly_root": prolly_root, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "current_term": st.env.hard_state.current_term, "state_root": root("state_root"), "projects_root": root("projects_root"), "claims_root": root("claims_root"), "forge_root": root("forge_root"), "trace_head_hash": current_trace_head(&st.trace_turns, &st.env), "block_count": cas_block_count(st), "cas_dir_enabled": cfg.cas_dir.as_deref().is_some_and(|s| !s.trim().is_empty()) }).to_string()) }
    async fn handle_cas_block_async(ctx: &ServeCtx, req: &ParsedReq, raw_hex: &str, require_turn: bool) -> (u16, &'static str, Option<String>, Arc<Vec<u8>>) { let jr = |(c, b): (u16, String)| (c, "application/json", None, Arc::new(b.into_bytes())); if req.method != "GET" { return jr(http_err(405, "GET required for CAS block")); } let hex = match parse_strict_hex64(raw_hex) { Ok(h) => h, Err(e) => return jr(e) }; if let Some(cached) = ctx.cas_cache_rx.borrow().get(&hex).cloned() { ctx.record_cache_hit(CachePartition::ImmutableCas); return if require_turn && serde_json::from_slice::<TraceTurnRecord>(cached.as_slice()).is_err() { jr(http_err(404, "trace turn not found")) } else { (200, if require_turn { "application/json" } else { "application/octet-stream" }, Some(format!("X-Kiln2-Blake3: b3:{hex}\r\n")), cached) }; } ctx.record_cache_miss(CachePartition::ImmutableCas); let cas_t0 = Instant::now(); let local = { let st = ctx.state.read().await; cas_get_state(&st, ctx.cfg.cas_dir.as_deref(), &hex) }; ctx.telemetry.record_stage(crate::telemetry::ComponentStage::CasLocalIo, u64::try_from(cas_t0.elapsed().as_micros()).unwrap_or(u64::MAX)); let mut found = match local { Ok(v) => v, Err(e) => return jr(http_err(500, &e.to_string())) }; if found.is_none() && let Some(url) = ctx.cfg.mantle_cas_url.as_deref().filter(|s| !s.is_empty()) { let mt0 = Instant::now(); let fetched = mantle_cas_http_async(url, "GET", &hex, None, MAX_FLEET_HTTP_BYTES).await; ctx.telemetry.record_stage(crate::telemetry::ComponentStage::MantleCasHttp, u64::try_from(mt0.elapsed().as_micros()).unwrap_or(u64::MAX)); if let Some((200, bytes)) = fetched { if Blake3Hex64::hash_bytes(&bytes).to_hex() != hex { return jr(http_err(500, "CAS block BLAKE3 verification failed")); } else if let Some(dir) = ctx.cfg.cas_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned) { let (hx, bf, wt0) = (hex.clone(), bytes.clone(), Instant::now()); let _ = tokio::task::spawn_blocking(move || cas_dir_write_atomic(&dir, &hx, &bf)).await; ctx.telemetry.record_stage(crate::telemetry::ComponentStage::CasLocalIo, u64::try_from(wt0.elapsed().as_micros()).unwrap_or(u64::MAX)); } found = Some(bytes); } } match found { Some(bytes) => { let arc_bytes = Arc::new(bytes); ctx.insert_cas_cache(&hex, Arc::clone(&arc_bytes)); if require_turn && serde_json::from_slice::<TraceTurnRecord>(arc_bytes.as_slice()).is_err() { jr(http_err(404, "trace turn not found")) } else { (200, if require_turn { "application/json" } else { "application/octet-stream" }, Some(format!("X-Kiln2-Blake3: b3:{hex}\r\n")), arc_bytes) } } None => jr(http_err(404, if require_turn { "trace turn not found" } else { "CAS block not found" })) } }
    async fn handle_cas_put_async(ctx: &ServeCtx, req: &ParsedReq) -> (u16, String) { if req.method != "POST" { return http_err(405, "POST required for CAS put"); } else if ctx.cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids CAS writes"); } else if u64::try_from(req.body.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "CAS block exceeds MAX_FLEET_HTTP_BYTES"); } let (hex, already_present) = { let Some(wg) = ctx.acquire_write_turn().await else { return http_err(503, "write actor unavailable"); }; let mut st_guard = ctx.state.write().await; let st = &mut *st_guard; let cas_t0 = Instant::now(); let r = cas_put_state(st.db.as_deref(), &mut st.cas_mem, ctx.cfg.cas_dir.as_deref(), &req.body); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::CasLocalIo, u64::try_from(cas_t0.elapsed().as_micros()).unwrap_or(u64::MAX)); drop(st_guard); drop(wg); match r { Ok(v) => v, Err(e) => return http_err(500, &e.to_string()) } }; ctx.bump_cache_partition(CachePartition::Global); let sharded_rel_path = format!("objects/{}/{hex}", hex.get(..2).unwrap_or("00")); let mantle_cas_mirrored = match ctx.cfg.mantle_cas_url.as_deref().filter(|s| !s.is_empty()) { Some(u) => { let mt0 = Instant::now(); let ok = mantle_cas_http_async(u, "PUT", &hex, Some(&req.body), 4_096).await.is_some_and(|(c, _)| (200..300).contains(&c)); ctx.telemetry.record_stage(crate::telemetry::ComponentStage::MantleCasHttp, u64::try_from(mt0.elapsed().as_micros()).unwrap_or(u64::MAX)); ok } None => false }; (200, serde_json::json!({ "ok": true, "hash": format!("b3:{hex}"), "hex": hex, "bytes": req.body.len(), "already_present": already_present, "sharded_rel_path": sharded_rel_path, "mantle_cas_mirrored": mantle_cas_mirrored }).to_string()) }
    fn handle_raft_sync_root(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> (u16, String) { if req.method != "POST" { return http_err(405, "POST required for raft sync-root"); } else if let Err(e) = require_peer_auth(cfg, req, 503, 401) { return e; } let sr: RaftSyncRootRequest = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid raft sync-root request: {e}")) }; if let Err(e) = check_clean(&sr.leader_id, "invalid leader_id") { return e; } else if Blake3Hex64::parse(&sr.state_root).is_err() { return http_err(400, "invalid state_root digest"); } let cur_term = st.env.hard_state.current_term.max(st.env.hard_state.term); if sr.term < cur_term { return (409, serde_json::json!({ "ok": false, "term": cur_term, "reason": "stale_term" }).to_string()); } else if let Some(blocks) = sr.blocks { for (k, bytes) in blocks { let Ok(expected) = Blake3Hex64::parse(&k) else { return http_err(400, "invalid supplied block hash key"); }; if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return http_err(413, "supplied CAS block exceeds MAX_FLEET_HTTP_BYTES"); } else if Blake3Hex64::hash_bytes(&bytes) != expected { return http_err(400, "CAS block BLAKE3 hash mismatch"); } else if let Err(e) = cas_put_state(st.db.as_deref(), &mut st.cas_mem, cfg.cas_dir.as_deref(), &bytes) { return http_err(500, &e.to_string()); } } } let (mut seen, mut present_count, mut missing_hashes) = (BTreeSet::new(), 0usize, Vec::new()); for raw in &sr.block_hashes { let Ok(parsed) = Blake3Hex64::parse(raw) else { return http_err(400, "invalid block_hashes entry"); }; let hex = parsed.to_hex(); if !seen.insert(hex.clone()) { continue; } match cas_get_state(st, cfg.cas_dir.as_deref(), &hex) { Ok(Some(_)) => present_count = present_count.saturating_add(1), Ok(None) => missing_hashes.push(hex), Err(e) => return http_err(500, &e.to_string()) } } if sr.term > cur_term { (st.env.hard_state.current_term, st.env.hard_state.term, st.env.hard_state.voted_for) = (sr.term, sr.term, None); if st.role == NodeRole::Leader && cfg.local_node_id.as_deref() != Some(sr.leader_id.as_str()) { st.role = NodeRole::Follower; } let _ = persist_hard_state_only(cfg, st, false); } (200, serde_json::json!({ "ok": true, "term": st.env.hard_state.current_term, "have_all": missing_hashes.is_empty(), "present_count": present_count, "missing_hashes": missing_hashes }).to_string()) }
    fn handle_trace_replay(req: &ParsedReq) -> (u16, String) { if req.method != "POST" { return http_err(405, "POST required for trace replay"); } let cap: FlightRecorderCapsule = match serde_json::from_slice(&req.body) { Ok(v) => v, Err(e) => return http_err(400, &format!("invalid flight-recorder capsule: {e}")) }; if cap.schema != FLIGHT_RECORDER_CAPSULE_SCHEMA { return http_err(400, "invalid flight-recorder capsule schema"); } let aid = cap.actor_id.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or("kiln2-fleet-serve"); let (mut actor, mut projects, mut forge_events, mut workflows, mut changes) = match cap.base_envelope.as_ref() { Some(base) => match hydrate_actor_from_envelope(base) { Ok(a) => (a, base.projects.clone(), base.forge_events.clone(), base.compiled_workflows.clone(), base.change_requests.clone()), Err(e) => return http_err(400, &e.to_string()) }, None => match asp::SdlcDataspaceActor::new(&cap.cluster, aid, 1) { Ok(a) => (a, BTreeMap::new(), Vec::new(), Vec::new(), Vec::new()), Err(e) => return http_err(400, &e.to_string()) } }; let (mut replayed, mut first_div, mut merkle_ok, mut prev_hash, mut saw_hashed): (u64, Option<u64>, bool, Option<&str>, bool) = (0, None, true, None, false); for (idx, turn) in cap.turns.iter().enumerate() { let chain_ok = if turn.turn_hash.is_empty() { !saw_hashed } else { saw_hashed = true; let link_ok = match prev_hash { Some(ph) => turn.prev_turn_hash == ph, None if idx == 0 && turn.turn_index > 1 => turn.prev_turn_hash == "genesis" || (turn.prev_turn_hash.starts_with("b3:") && Blake3Hex64::parse(&turn.prev_turn_hash).is_ok()), None => turn.prev_turn_hash == "genesis" }; link_ok && canonical_turn_bytes(turn).is_ok_and(|b| Blake3Hex64::hash_bytes(&b).to_wire() == turn.turn_hash) }; if !chain_ok { merkle_ok = false; first_div = Some(turn.turn_index); break; } else if !turn.turn_hash.is_empty() { prev_hash = Some(turn.turn_hash.as_str()); } let ok_step = effective_digest_for(&actor, &projects, &forge_events, &workflows, &changes).is_ok_and(|d| d == turn.pre_state_digest) && replay_one_turn(&mut actor, &mut projects, &mut forge_events, &mut workflows, &mut changes, turn).is_ok() && effective_digest_for(&actor, &projects, &forge_events, &workflows, &changes).is_ok_and(|d| d == turn.post_state_digest); if !ok_step { first_div = Some(turn.turn_index); break; } replayed = replayed.saturating_add(1); } let final_digest = match effective_digest_for(&actor, &projects, &forge_events, &workflows, &changes) { Ok(d) => d, Err(e) => return http_err(500, &e.to_string()) }; let ths: Vec<&str> = cap.turns.iter().map(|t| t.turn_hash.as_str()).collect(); let (exp_ev, _) = asp::encode_flight_recorder_preserves_evidence(&cap.cluster, &final_digest.to_wire(), replayed, &ths); let ev_ok = cap.preserves_evidence_digest.is_empty() || !saw_hashed || cap.preserves_evidence_digest == exp_ev; let ok = merkle_ok && ev_ok && first_div.is_none() && final_digest == cap.final_state_digest && replayed == u64::try_from(cap.turns.len()).unwrap_or(u64::MAX); (200, serde_json::json!({ "schema": FLIGHT_RECORDER_REPLAY_SCHEMA, "evidence_schema": asp::ASPEN_EVIDENCE_SCHEMA, "preserves_evidence_digest": exp_ev, "preserves_evidence_valid": ev_ok, "ok": ok, "deterministic": ok, "merkle_chain_valid": merkle_ok, "replayed_turns": replayed, "first_divergence_turn": first_div, "final_state_digest": final_digest, "expected_final_state_digest": cap.final_state_digest }).to_string()) }
    fn static_content_type(path: &Path) -> Option<&'static str> { match path.extension().and_then(|e| e.to_str()) { Some("html") => Some("text/html; charset=utf-8"), Some("js") => Some("application/javascript; charset=utf-8"), Some("wasm") => Some("application/wasm"), Some("css") => Some("text/css; charset=utf-8"), Some("svg") => Some("image/svg+xml"), Some("json") => Some("application/json"), _ => None } }
    fn handle_static_asset(web_dir: &str, req: &ParsedReq) -> (u16, &'static str, Vec<u8>) { let j = |(c, b): (u16, String)| (c, "application/json", b.into_bytes()); if req.method != "GET" { return j(http_err(405, "GET required for static cockpit asset")); } let raw = req.path.as_str(); let rel = if raw == "/" || raw.is_empty() { "index.html" } else { raw.trim_start_matches('/') }; let rel_path = Path::new(rel); if raw.contains('\0') || raw.contains('\\') || raw.contains("..") || raw.contains('%') || rel.is_empty() || !rel_path.components().all(|c| matches!(c, Component::Normal(_))) { return j(http_err(404, "asset not found")); } let Some(ctype) = static_content_type(rel_path) else { return j(http_err(404, "unsupported static asset type")); }; let (Ok(root), Ok(target)) = (fs::canonicalize(web_dir), fs::canonicalize(Path::new(web_dir).join(rel_path))) else { return j(http_err(404, "asset not found")); }; if !target.starts_with(&root) || !target.is_file() { return j(http_err(404, "asset not found")); } else if fs::metadata(&target).map_or(true, |m| m.len() > MAX_STATIC_ASSET_BYTES) { return j(http_err(413, "static asset exceeds size bound")); } fs::read(&target).map_or_else(|_| j(http_err(404, "asset not found")), |bytes| (200, ctype, bytes)) }
    fn handle_github_webhook(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, Option<PendingCommit>), (u16, String)> {
        if req.method != "POST" { return Err(http_err(405, "POST required for github webhook")); } require_write_authority(cfg, st, "shadow_readonly forbids github webhook ingress")?;
        let Some(sp) = cfg.github_webhook_secret_path.as_deref().filter(|s| !s.trim().is_empty()) else { return Err(http_err(503, "github webhook secret unconfigured")); };
        let Ok(raw_sec) = resolve_secret_spec(cfg, sp) else { return Err(http_err(503, "github webhook secret unreadable")); };
        let secret = raw_sec.trim_end_matches(['\r', '\n']); if secret.is_empty() { return Err(http_err(503, "github webhook secret empty")); }
        let Some(sig) = req.hdr("x-hub-signature-256") else { return Err(http_err(401, "missing X-Hub-Signature-256")); };
        if verify_webhook_signature(secret.as_bytes(), &req.body, sig).is_err() { return Err(http_err(401, "invalid X-Hub-Signature-256")); }
        let (event, delivery_id) = (req.hdr("x-github-event").ok_or_else(|| http_err(400, "missing X-GitHub-Event")).and_then(|v| check_clean(v, "invalid X-GitHub-Event"))?, req.hdr("x-github-delivery").ok_or_else(|| http_err(400, "missing X-GitHub-Delivery")).and_then(|v| check_clean(v, "invalid X-GitHub-Delivery"))?);
        if event == "ping" { return Ok((serde_json::json!({ "ok": true, "status": "pong", "event": "ping", "delivery_id": delivery_id }), None)); } else if st.seen_deliveries.contains(&delivery_id) { return Ok((serde_json::json!({ "ok": true, "status": "duplicate", "delivery_id": delivery_id }), None)); }
        let payload: serde_json::Value = serde_json::from_slice(&req.body).map_err(|_| http_err(400, "invalid webhook JSON payload"))?;
        let repo = payload.pointer("/repository/full_name").and_then(serde_json::Value::as_str).ok_or_else(|| http_err(400, "missing repository.full_name")).and_then(validate_repo_slug)?;
        let (action, pr_number) = (payload.get("action").and_then(serde_json::Value::as_str).and_then(|s| check_clean(s, "action").ok()), payload.pointer("/pull_request/number").or_else(|| payload.get("number")).and_then(serde_json::Value::as_u64));
        let head_sha = payload.pointer("/pull_request/head/sha").or_else(|| payload.pointer("/check_run/head_sha")).or_else(|| payload.pointer("/check_suite/head_sha")).or_else(|| payload.get("after")).and_then(serde_json::Value::as_str).and_then(|s| check_clean(s, "head_sha").ok());
        let pre_digest = effective_snap_state(st).state_digest;
        let ev = mk! { VerifiedForgeEvent { delivery_id: delivery_id.clone(), event: event.clone(), repo: repo.clone(), action, pr_number, head_sha, payload_blake3: Blake3Hex64::hash_bytes(&req.body) } };
        let ev_val = serde_json::to_value(&ev).map_err(|e| http_err(500, &e.to_string()))?;
        st.seen_deliveries.insert(delivery_id.clone()); if st.env.forge_events.len() >= 256 { st.env.forge_events.remove(0); } st.env.forge_events.push(ev); st.env.ext_sequence = st.env.ext_sequence.saturating_add(1);
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let (snap, job) = commit_local_with_trace(st, TraceTurnKind::GithubWebhook, pre_digest, ts, ev_val, false)?;
        Ok((serde_json::json!({ "ok": true, "status": "admitted", "event": event, "repo": repo, "delivery_id": delivery_id, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "replicated_peers_ok": 0 }), Some(job)))
    }
    fn validate_project(mut p: EnrolledProject) -> Result<EnrolledProject, (u16, String)> { p.repo = validate_repo_slug(&p.repo)?; p.vcs = check_clean(&p.vcs, "invalid vcs")?; if !matches!(p.vcs.as_str(), "git" | "pijul" | "pijul+git" | "jj") { return Err(http_err(400, "vcs must be git, pijul, pijul+git, or jj")); } p.default_branch = check_clean(&p.default_branch, "invalid default_branch")?; if p.default_branch.chars().any(char::is_whitespace) || p.default_branch.contains("..") { return Err(http_err(400, "invalid default_branch")); } for u in &mut p.claim_units { *u = check_clean(u, "invalid claim_unit")?; if u.chars().any(char::is_whitespace) || u.starts_with('/') || u.contains("..") { return Err(http_err(400, "invalid claim_unit")); } } p.tier = p.tier.map(|t| check_clean(&t, "invalid tier")).transpose()?; Ok(p) }
    fn handle_projects_list(req: &ParsedReq, st: &ServeState) -> (u16, String) { if req.method != "GET" { return http_err(405, "GET required for projects"); } let (pd, snap) = (st.cached_projects_digest, effective_snap_state(st)); let projects: Vec<&EnrolledProject> = st.env.projects.values().collect(); (200, serde_json::json!({ "count": projects.len(), "projects": projects, "projects_digest": pd, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence }).to_string()) }
    fn handle_projects_enroll(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, PendingCommit), (u16, String)> { if req.method != "POST" { return Err(http_err(405, "POST required for project enrollment")); } require_write_authority(cfg, st, "shadow_readonly forbids project enrollment")?; let raw_list = match serde_json::from_slice::<EnrollRequest>(&req.body) { Ok(EnrollRequest::Batch(b)) => { if let Some(sv) = b.schema_version.as_deref() && sv != "kiln2.projects.v1" { return Err(http_err(400, "unsupported projects schema_version")); } b.projects } Ok(EnrollRequest::Single(p)) => vec![p], Err(e) => return Err(http_err(400, &format!("invalid project enrollment payload: {e}"))) }; if raw_list.is_empty() { return Err(http_err(400, "projects must not be empty")); } let validated: Vec<EnrolledProject> = raw_list.into_iter().map(validate_project).collect::<Result<_, _>>()?; let (pre_digest, payload_val, enrolled_count) = (effective_snap_state(st).state_digest, serde_json::to_value(&validated).map_err(|e| http_err(500, &e.to_string()))?, validated.len()); for p in validated { st.env.projects.insert(p.repo.clone(), p); } st.env.ext_sequence = st.env.ext_sequence.saturating_add(1); let ts = wall_now_ms(&mut st.last_now_ms, None); let (snap, job) = commit_local_with_trace(st, TraceTurnKind::ProjectEnroll, pre_digest, ts, payload_val, true)?; Ok((serde_json::json!({ "ok": true, "enrolled_count": enrolled_count, "total_projects": st.env.projects.len(), "projects_digest": st.cached_projects_digest, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "replicated_peers_ok": 0 }), job)) }
    fn check_leader_post(cfg: &Cfg, req: &ParsedReq, st: &ServeState, label: &str) -> Result<(), (u16, String)> { if req.method == "POST" { require_write_authority(cfg, st, &format!("shadow_readonly forbids {label} mutations")) } else { Err(http_err(405, &format!("GET or POST required for {label}"))) } }
    fn handle_merge_verdicts_post(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, PendingCommit), (u16, String)> {
        check_leader_post(cfg, req, st, "merge verdicts")?;
        let mut mr: MergeVerdictRequest = serde_json::from_slice(&req.body).map_err(|e| http_err(400, &format!("invalid merge verdict request: {e}")))?;
        check_nc(&mr.non_claims).map_err(|e| http_err(400, &e.to_string()))?;
        mr.entry.repo = validate_repo_slug(&mr.entry.repo)?; mr.entry.change_id = check_clean(&mr.entry.change_id, "invalid change_id")?;
        if mr.entry.head_digest.is_repeated_byte_placeholder() { return Err(http_err(400, "placeholder head_digest forbidden")); }
        for f in &mut mr.changed_files { *f = check_clean(f, "invalid changed_file")?; }
        let verdict = evaluate_merge_gate(&mk! { MergeTrainInput { entry: mr.entry, changed_files: mr.changed_files, octet_seams_passed: mr.octet_seams_passed, drift_findings: mr.drift_findings, proof_receipts: mr.proof_receipts, negative_deny_receipts: mr.negative_deny_receipts } }).map_err(|e| http_err(400, &e.to_string()))?;
        let (pre_digest, payload_val) = (effective_snap_state(st).state_digest, serde_json::to_value(&verdict).map_err(|e| http_err(500, &e.to_string()))?);
        st.actor.apply(asp::SdlcCommand::RecordMergeVerdict(verdict.clone())).map_err(|e| map_actor_err(&st.actor, None, e))?;
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let (snap, job) = commit_local_with_trace(st, TraceTurnKind::MergeVerdict, pre_digest, ts, payload_val, false)?;
        let admitted = snap.merge_verdicts.values().filter(|v| v.admitted).count();
        Ok((serde_json::json!({ "ok": true, "verdict": verdict, "merge_verdict_count": snap.merge_verdicts.len(), "admitted_merge_count": admitted, "rejected_merge_count": snap.merge_verdicts.len().saturating_sub(admitted), "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": 0, "replication_peer_count": total_replication_peers(cfg, iroh), "non_claims": mr.non_claims }), job))
    }
    fn handle_workflows_post(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, PendingCommit), (u16, String)> {
        check_leader_post(cfg, req, st, "workflows")?;
        let (wf, non_claims) = match serde_json::from_slice::<WorkflowSubmitRequest>(&req.body) { Ok(WorkflowSubmitRequest::Compiled(r)) => { let r = *r; (r.workflow, r.non_claims) } Ok(WorkflowSubmitRequest::Cairn(r)) => (lat::compile_cairn_verification_workflow(&r.cairn).map_err(|e| http_err(400, &e.to_string()))?, r.non_claims), Ok(WorkflowSubmitRequest::MergeTrain(r)) => (lat::compile_merge_train_workflow(&r.merge_train).map_err(|e| http_err(400, &e.to_string()))?, r.non_claims), Err(e) => return Err(http_err(400, &format!("invalid workflow request: {e}"))) };
        check_nc(&non_claims).map_err(|e| http_err(400, &e.to_string()))?;
        if wf.request_identity != wf.request.identity || parse_b3(wf.request_identity.as_str()).is_err() || wf.request.consumer_ref.as_ref().is_some_and(|c| has_secret(c.as_str())) { return Err(http_err(400, "invalid or placeholder workflow identity")); }
        let dag = lat::compile_workflow_execution_dag(&wf).map_err(|e| http_err(400, &e.to_string()))?;
        let (pre_digest, payload_val, req_id, kind) = (effective_snap_state(st).state_digest, serde_json::to_value(&wf).map_err(|e| http_err(500, &e.to_string()))?, wf.request_identity.as_str().to_owned(), wf.kind);
        upsert_workflow(&mut st.env.compiled_workflows, wf); st.env.ext_sequence = st.env.ext_sequence.saturating_add(1);
        let ts = wall_now_ms(&mut st.last_now_ms, None);
        let (snap, job) = commit_local_with_trace(st, TraceTurnKind::WorkflowAdmit, pre_digest, ts, payload_val, false)?;
        Ok((serde_json::json!({ "ok": true, "request_identity": req_id, "kind": kind, "dag_digest": dag.summary.dag_digest, "compiled_workflow_count": st.env.compiled_workflows.len(), "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": 0, "replication_peer_count": total_replication_peers(cfg, iroh), "non_claims": non_claims }), job))
    }
    fn handle_changes_list(st: &ServeState) -> (u16, String) { let (snap, cs) = (effective_snap_state(st), &st.env.change_requests); let cnt = |s| cs.iter().filter(|c| c.status == s).count(); (200, serde_json::json!({ "schema": "kiln2.change-requests.v1", "count": cs.len(), "open_count": cnt(ChangeRequestStatus::Open), "approved_count": cnt(ChangeRequestStatus::ApprovedBan5), "landed_count": cnt(ChangeRequestStatus::Landed), "rejected_count": cnt(ChangeRequestStatus::Rejected), "changes": cs, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string()) }
    fn handle_changes_post(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, PendingCommit), (u16, String)> { check_leader_post(cfg, req, st, "change requests")?; let mut cr: ChangeRequestRecord = serde_json::from_slice(&req.body).map_err(|e| http_err(400, &format!("invalid change request: {e}")))?; cr.change_id = check_clean(&cr.change_id, "invalid change_id")?; cr.repo = validate_repo_slug(&cr.repo)?; cr.base_branch = check_clean(&cr.base_branch, "invalid base_branch")?; cr.head_sha = check_clean(&cr.head_sha, "invalid head_sha")?; if cr.head_digest.is_repeated_byte_placeholder() { return Err(http_err(400, "placeholder head_digest forbidden")); } cr.gate_digest = check_clean(&cr.gate_digest, "invalid gate_digest")?; cr.cas_bundle_hash = check_clean(&cr.cas_bundle_hash, "invalid cas_bundle_hash")?; if cr.changed_files.len() > 256 { return Err(http_err(400, "too many changed_files")); } for f in &mut cr.changed_files { *f = check_clean(f, "invalid changed_file")?; } if let Some(existing) = st.env.change_requests.iter().find(|x| x.change_id == cr.change_id && x.repo != cr.repo) { return Err(http_err(409, &format!("change_id '{}' already belongs to repo '{}'", cr.change_id, existing.repo))); } let (pre_digest, ts) = (effective_snap_state(st).state_digest, wall_now_ms(&mut st.last_now_ms, None)); (cr.status, cr.decided_by, cr.decision_note, cr.updated_at_ms) = (ChangeRequestStatus::Open, None, None, ts); let payload_val = serde_json::to_value(&cr).map_err(|e| http_err(500, &e.to_string()))?; upsert_change(&mut st.env.change_requests, cr.clone()); st.env.ext_sequence = st.env.ext_sequence.saturating_add(1); let (snap, job) = commit_local_with_trace(st, TraceTurnKind::ChangeSubmit, pre_digest, ts, payload_val, false)?; Ok((serde_json::json!({ "ok": true, "change": cr, "count": st.env.change_requests.len(), "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": 0, "replication_peer_count": total_replication_peers(cfg, iroh) }), job)) }
    fn handle_changes_decide(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, req: &ParsedReq, st: &mut ServeState, fed: &FederatedAssertionBus) -> Result<(serde_json::Value, PendingCommit), (u16, String)> { check_leader_post(cfg, req, st, "change decisions")?; let dr: ChangeDecideRequest = serde_json::from_slice(&req.body).map_err(|e| http_err(400, &format!("invalid change decision: {e}")))?; let (pre_digest, ts, payload_val) = (effective_snap_state(st).state_digest, wall_now_ms(&mut st.last_now_ms, None), serde_json::to_value(&dr).map_err(|e| http_err(500, &e.to_string()))?); let updated = apply_change_decide(&mut st.env.change_requests, &dr, ts)?; if updated.status == ChangeRequestStatus::ApprovedBan5 { let (cid, repo, op, hd) = (updated.change_id.clone(), updated.repo.clone(), updated.decided_by.clone().unwrap_or_else(|| "operator".into()), updated.head_digest); fed.emit(|r| { let _ = r.emit_ban5_approval(&cid, &repo, &op, &hd, ts); }); } st.env.ext_sequence = st.env.ext_sequence.saturating_add(1); let (snap, job) = commit_local_with_trace(st, TraceTurnKind::ChangeDecide, pre_digest, ts, payload_val, false)?; Ok((serde_json::json!({ "ok": true, "change": updated, "sequence": snap.sequence, "commit_index": st.env.hard_state.commit_index, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": 0, "replication_peer_count": total_replication_peers(cfg, iroh) }), job)) }
    fn build_cockpit_sse(st: &ServeState) -> Result<String, (u16, String)> { let snap = effective_snap_state(st); let ef = proj::project_epistemic_cockpit_frame(None, proj::StreamResumeMode::FullResync, &snap, &st.env.compiled_workflows, &[], &[], &proj::default_factory_epistemic_input(&snap)).map_err(|e| http_err(400, &e.to_string()))?; proj::verify_epistemic_cockpit_frame(&ef, None).map_err(|e| http_err(400, &e.to_string()))?; let (ef_json, pa_json) = (serde_json::to_string(&ef).map_err(|e| http_err(500, &e.to_string()))?, serde_json::json!({ "schema": PRESERVES_ASSERTION_EVENT_SCHEMA, "cluster": snap.cluster_id, "sequence": snap.sequence, "current_fence": snap.current_fence, "dataspace_snapshot_ref": snap.dataspace_snapshot_ref, "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "replicated_peers_ok": st.replicated_peers_ok }).to_string()); let sse = format!("event: epistemic_cockpit_frame\nid: {}\ndata: {ef_json}\n\nevent: preserves_assertion\nid: {}\ndata: {pa_json}\n\n", snap.sequence, snap.sequence); if u64::try_from(sse.len()).unwrap_or(u64::MAX) > MAX_FLEET_HTTP_BYTES { return Err(http_err(500, "cockpit SSE frame exceeds MAX_FLEET_HTTP_BYTES")); } Ok(sse) }
    async fn read_http_request_async<S: AsyncRead + AsyncWrite + Unpin>(sock: &mut S, buf: &mut Vec<u8>, timeout: Duration, uds_peer_uid: Option<u32>) -> Option<(HttpReq, u64)> {
        let mut parse_t0: Option<Instant> = (!buf.is_empty()).then(Instant::now);
        let res = tokio::time::timeout(timeout, async {
            let (max, mut chunk) = (usize::try_from(MAX_FLEET_HTTP_BYTES).unwrap_or(262_144), [0u8; 4_096]);
            let hdr_end = loop { if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos + 4; } else if buf.len() >= max { return Some(Err(http_err(413, "HTTP request exceeds MAX_FLEET_HTTP_BYTES"))); } let n = match sock.read(&mut chunk).await { Ok(n) => n, Err(e) => return Some(Err(http_err(400, &e.to_string()))) }; if n == 0 { return if buf.is_empty() { None } else { Some(Err(http_err(400, "truncated HTTP headers"))) }; } parse_t0.get_or_insert_with(Instant::now); buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); };
            let Ok(head) = std::str::from_utf8(buf.get(..hdr_end).unwrap_or(&[])) else { return Some(Err(http_err(400, "non-UTF8 HTTP headers"))) };
            let (method, raw_path) = (head.lines().next().and_then(|l| l.split_whitespace().next()).unwrap_or("").to_owned(), http_tok(head).unwrap_or(""));
            let (path, query) = raw_path.split_once('?').map_or((raw_path.to_owned(), String::new()), |(p, q)| (p.to_owned(), q.to_owned()));
            let (mut content_len, mut expect_100, mut headers): (Option<usize>, bool, BTreeMap<String, String>) = (None, false, BTreeMap::new());
            for (k, v) in head.lines().skip(1).filter_map(|l| l.split_once(':')) { let (kl, vt) = (k.trim().to_ascii_lowercase(), v.trim()); if kl == "transfer-encoding" { return Some(Err(http_err(501, "Transfer-Encoding unsupported"))); } else if kl == "content-length" { let Ok(parsed) = vt.parse::<usize>() else { return Some(Err(http_err(400, "invalid Content-Length"))) }; if content_len.is_some_and(|prev| prev != parsed) { return Some(Err(http_err(400, "conflicting Content-Length headers"))); } content_len = Some(parsed); } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") { expect_100 = true; } headers.insert(kl, vt.to_owned()); }
            let content_len = content_len.unwrap_or(0);
            let body_max = if matches!(path.as_str(), "/v1/trace/replay" | "/v1/raft/append") { max.saturating_mul(16) } else { max };
            if content_len > body_max { return Some(Err(http_err(413, "HTTP body exceeds MAX_FLEET_HTTP_BYTES"))); }
            if expect_100 && buf.len().saturating_sub(hdr_end) < content_len { let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await; }
            while buf.len().saturating_sub(hdr_end) < content_len { let n = match sock.read(&mut chunk).await { Ok(n) => n, Err(e) => return Some(Err(http_err(400, &e.to_string()))) }; if n == 0 { return Some(Err(http_err(400, "truncated HTTP body"))); } buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])); }
            let total = hdr_end.saturating_add(content_len); let body = buf.get(hdr_end..total).unwrap_or(&[]).to_vec(); buf.drain(..total);
            Some(Ok(mk! { ParsedReq { method, path, query, headers, body, iroh_verified: false, uds_peer_uid } }))
        }).await.unwrap_or_else(|_| if buf.is_empty() { None } else { Some(Err(http_err(400, "HTTP request read timed out"))) });
        res.map(|r| (r, parse_t0.map_or(0, |t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))))
    }
    fn is_live_sse(req: &ParsedReq) -> bool { req.method == "GET" && (req.path == "/v1/events/stream" || (req.path == "/v1/cockpit/events" && req.query.split('&').any(|p| matches!(p, "live=1" | "stream=1")))) }
    fn cacheable_get_partition(req: &ParsedReq) -> Option<CachePartition> { if req.method != "GET" || !req.query.is_empty() { return None; } match req.path.as_str() { "/v1/claims" => Some(CachePartition::Claims), "/v1/projects" | "/v1/cockpit/contract" => Some(CachePartition::Projects), "/v1/changes" | "/v1/workflows" | "/v1/merge-verdicts" => Some(CachePartition::Changes), "/v1/health" | "/v1/status" | "/v1/cockpit/factory" | "/v1/cas/roots" | "/v1/multiraft/status" | "/v1/fabric/descriptor" | "/v1/lineage/verify" | "/v1/cockpit/events" => Some(CachePartition::Global), _ => None } }
    fn is_read_only_req(req: &ParsedReq) -> bool { let p = req.path.as_str(); matches!(p, "/v1/health" | "/v1/metrics" | "/v1/otel/spans" | "/v1/dataspace/assertions" | "/v1/status" | "/v1/claims" | "/v1/projects" | "/v1/iroh/status" | "/v1/iroh/offers" | "/v1/compute/offers" | "/v1/cas/roots" | "/v1/lineage/verify" | "/v1/state/preserves" | "/v1/prolly/diff" | "/v1/multiraft/status" | "/v1/fabric/descriptor" | "/v1/fabric/assertions" | "/v1/vault/status" | "/v1/trace/export" | "/v1/trace/replay" | "/v1/raft/log" | "/v1/cockpit/contract" | "/v1/cockpit/factory" | "/v1/cockpit/events" | "/v1/cockpit/steer" | "/v1/snapshot") || (req.method == "GET" && matches!(p, "/v1/workflows" | "/v1/merge-verdicts" | "/v1/changes")) || p.starts_with("/v1/cas/block") || p.starts_with("/v1/trace/turn") || !p.starts_with("/v1/") }
    fn build_metrics_response(ctx: &ServeCtx, req: &ParsedReq) -> (u16, &'static str, Option<String>, Arc<Vec<u8>>) {
        if req.method != "GET" { return (405, "application/json", None, Arc::new(http_err(405, "GET required for metrics").1.into_bytes())); }
        let m = &ctx.metrics;
        let (reqs, hits, misses, commits, batches, bmax, rok, rerr, lw, lr, pe, pbs, lp, rc, sse, ka) = (m.http_reqs.load(Ordering::Relaxed), m.cache_hits.load(Ordering::Relaxed), m.cache_misses.load(Ordering::Relaxed), m.write_commits.load(Ordering::Relaxed), m.write_batches.load(Ordering::Relaxed), m.write_batch_max.load(Ordering::Relaxed), m.repl_ok.load(Ordering::Relaxed), m.repl_err.load(Ordering::Relaxed), m.last_write_us.load(Ordering::Relaxed), m.last_repl_us.load(Ordering::Relaxed), m.projects_elided.load(Ordering::Relaxed), m.projects_bytes_saved.load(Ordering::Relaxed), m.log_pruned.load(Ordering::Relaxed), m.redb_compactions.load(Ordering::Relaxed), m.active_sse.load(Ordering::Relaxed), m.keepalive_reused.load(Ordering::Relaxed));
        let (ps, hit_bps, (wp50, wp95, wp99, wmax, wn), (rp50, rp95, rp99, rmax, rn)) = (ctx.iroh.as_deref().map_or_else(iroh_tx::IrohPoolStatsSnapshot::default, IrohRuntimeHandle::pool_stats), hits.saturating_mul(10_000).checked_div(hits.saturating_add(misses)).unwrap_or(0), m.write_lat.summary(), m.repl_lat.summary());
        if req.query.split('&').any(|p| p == "format=prometheus") || req.hdr("accept").is_some_and(|a| a.contains("text/plain")) {
            let txt = format!("kiln2_http_requests_total {reqs}\nkiln2_read_cache_hits_total {hits}\nkiln2_read_cache_misses_total {misses}\nkiln2_read_cache_hit_bps {hit_bps}\nkiln2_keepalive_reused_total {ka}\nkiln2_write_commits_total {commits}\nkiln2_write_batches_total {batches}\nkiln2_write_batch_max {bmax}\nkiln2_replicated_writes_ok_total {rok}\nkiln2_replicated_writes_err_total {rerr}\nkiln2_last_write_microseconds {lw}\nkiln2_last_replication_microseconds {lr}\nkiln2_write_latency_p50_microseconds {wp50}\nkiln2_write_latency_p99_microseconds {wp99}\nkiln2_repl_latency_p50_microseconds {rp50}\nkiln2_repl_latency_p99_microseconds {rp99}\nkiln2_projects_elided_writes_total {pe}\nkiln2_projects_elided_bytes_saved_total {pbs}\nkiln2_quic_pool_hits_total {}\nkiln2_quic_pool_connects_total {}\nkiln2_quic_pool_reconnects_total {}\nkiln2_quic_wire_bytes_saved_total {}\nkiln2_redb_log_pruned_total {lp}\nkiln2_redb_compactions_total {rc}\nkiln2_active_sse_conns {sse}\n", ps.pool_hits, ps.pool_connects, ps.pool_reconnects, ps.wire_bytes_saved);
            return (200, "text/plain; version=0.0.4; charset=utf-8", None, Arc::new(txt.into_bytes()));
        }
        let mut part_map = serde_json::Map::new();
        for part in CachePartition::ALL { let i = part.index(); let (ph, pm, pe) = (m.part_hits.get(i).map_or(0, |a| a.load(Ordering::Relaxed)), m.part_misses.get(i).map_or(0, |a| a.load(Ordering::Relaxed)), ctx.cache_epochs.get(i).map_or(0, |a| a.load(Ordering::Relaxed))); let part_bps = ph.saturating_mul(10_000).checked_div(ph.saturating_add(pm)).unwrap_or(0); part_map.insert(part.as_str().into(), serde_json::json!({ "hits": ph, "misses": pm, "hit_bps": part_bps, "epoch": pe })); }
        let body = serde_json::json!({ "schema": METRICS_SCHEMA, "cluster": ctx.cl, "http_requests_total": reqs, "read_cache_hits": hits, "read_cache_misses": misses, "read_cache_hit_bps": hit_bps, "read_cache_partitions": part_map, "keepalive_reused_reqs": ka, "write_commits_total": commits, "write_batches_total": batches, "write_batch_max": bmax, "replicated_writes_ok": rok, "replicated_writes_err": rerr, "last_write_us": lw, "last_repl_us": lr, "write_latency_us": { "p50": wp50, "p95": wp95, "p99": wp99, "max": wmax, "samples": wn }, "repl_latency_us": { "p50": rp50, "p95": rp95, "p99": rp99, "max": rmax, "samples": rn }, "telemetry": ctx.telemetry.snapshot_json(), "projects_elided_writes": pe, "projects_elided_bytes_saved": pbs, "quic_pool": ps, "redb_log_pruned_total": lp, "redb_compactions_total": rc, "active_sse_conns": sse, "max_raft_log_window": MAX_REDB_RAFT_LOG_WINDOW }).to_string();
        (200, "application/json", None, Arc::new(body.into_bytes()))
    }
    fn extract_preserves_tag<'a>(text: &'a str, tag: &str) -> Option<&'a str> { let pat = format!("<{tag} \""); let rest = text.split_once(&pat)?.1; rest.split_once('"').map(|(v, _)| v) }
    fn inspect_fabric_ticket(cfg: &Cfg) -> Option<serde_json::Value> { let path = cfg.fabric_ticket_path.as_deref().filter(|s| !s.trim().is_empty())?; let bytes = fs::read(path).ok()?; let text = std::str::from_utf8(&bytes).unwrap_or(""); Some(serde_json::json!({ "path": path, "live": true, "bytes": bytes.len(), "blake3": Blake3Hex64::hash_bytes(&bytes).to_wire(), "endpoint_id": extract_preserves_tag(text, "endpoint-id"), "topic": extract_preserves_tag(text, "topic") })) }
    fn inspect_actor_wasm(cfg: &Cfg) -> Option<serde_json::Value> { let path = cfg.actor_wasm_path.as_deref().filter(|s| !s.trim().is_empty())?; let bytes = fs::read(path).ok()?; let a = asp::verify_wasm_actor_component(&bytes).ok()?; Some(serde_json::json!({ "path": path, "bytes": a.bytes_len, "blake3": format!("b3:{}", a.blake3_hex), "import_count": a.import_count, "export_count": a.export_count, "wasi_imports": a.wasi_imports, "zero_wasi_verified": true })) }
    fn build_health_json(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, st: &ServeState) -> (u16, String) {
        let (snap, lid, sr, sums, vault_backed) = (effective_snap_state(st), st.env.hard_state.leader_id.as_deref().unwrap_or(st.env.leader_node_id.as_str()), st.env.state_roots.get("state_root").cloned().unwrap_or_default(), st.multiraft.summaries(), cfg.local_write_token_file.as_deref().is_some_and(|s| s.starts_with("vault:")));
        let (mr_groups, mr_leaders, mr_commits): (usize, usize, u64) = (sums.len(), sums.values().filter(|g| g.role == molten_raft_core::model::ReplicaRole::Leader).count(), sums.values().map(|g| g.commit_index).sum());
        let mut obj = serde_json::json!({ "status": "ok", "mode": if cfg.shadow_readonly { "read_only_shadow" } else { "live_read_write" }, "async_runtime": "tokio-rwlock-wal", "role": st.role.as_str(), "current_term": st.env.hard_state.current_term, "leader_id": lid, "trace_turn_count": st.trace_turns.len(), "state_root": sr, "prolly_root": st.prolly_root, "prolly_block_count": st.prolly_block_hashes.len(), "dataspace_encoding": asp::PROLLY_PRESERVES_ENCODING, "multiraft_runtime": "molten-raft-runtime", "multiraft_groups": mr_groups, "multiraft_leader_groups": mr_leaders, "multiraft_commit_total": mr_commits, "multiraft_proposed_ops": st.multiraft_ops, "multiraft_pq_kex": true, "fabric_component": aspen_sdk::WIT_PACKAGE, "fabric_ticket_live": inspect_fabric_ticket(cfg).is_some(), "actor_wasm_verified": st.actor_wasm_audit.is_some(), "compute_engine": "molten-core::compute_capacity", "persisted_compute_reservations": st.persisted_reservations.len(), "vault_secrets_backed": vault_backed, "unix_bind": cfg.unix_bind, "vault_url": cfg.vault_url });
        if let Some(m) = obj.as_object_mut() && let Some(e) = serde_json::json!({ "cas_block_count": cas_block_count(st), "runtime": MOLTEN_RAFT_RUNTIME_SCHEMA, "transport": MOLTEN_FABRIC_TRANSPORT_SCHEMA, "cluster": snap.cluster_id, "schema_blake3": proj::COCKPIT_DTO_SCHEMA_BLAKE3, "sequence": snap.sequence, "current_fence": snap.current_fence, "commit_index": st.env.hard_state.commit_index, "active_claim_count": snap.active_claims.len(), "merge_verdict_count": snap.merge_verdicts.len(), "compiled_workflow_count": st.env.compiled_workflows.len(), "enrolled_project_count": st.env.projects.len(), "state_digest": snap.state_digest, "redb_durable": st.db.is_some(), "redb_log_entries": redb_log_entries(st.db.as_deref()), "replicated_peers_ok": st.replicated_peers_ok, "replication_peer_count": total_replication_peers(cfg, iroh), "iroh_enabled": iroh.is_some(), "iroh_endpoint_id": iroh.map(IrohRuntimeHandle::endpoint_id_hex), "non_claims": [RUNTIME_NC] }).as_object() { for (k, v) in e { m.insert(k.clone(), v.clone()); } }
        (200, obj.to_string())
    }
    fn build_multiraft_status_json(st: &ServeState) -> (u16, String) { let groups: Vec<serde_json::Value> = st.multiraft.summaries().into_values().map(|g| serde_json::json!({ "group_id": g.group_id.as_label(), "node_id": g.node_id, "role": format!("{:?}", g.role).to_ascii_lowercase(), "current_term": g.current_term, "commit_index": g.commit_index, "last_log_index": g.last_log_index, "config_epoch": g.config_epoch, "group_binding_ref": g.group_binding_ref })).collect(); (200, serde_json::json!({ "schema": "kiln2.multiraft-status.v1", "runtime": "molten-raft-runtime", "pq_kex_enforced": true, "proposed_ops": st.multiraft_ops, "group_count": groups.len(), "groups": groups }).to_string()) }
    fn handle_prolly_diff(req: &ParsedReq, st: &ServeState) -> (u16, String) { let (since, snap, pr_root) = (req.query.split('&').find_map(|p| p.strip_prefix("since=")).unwrap_or(""), effective_snap_state(st), st.env.state_roots.get("projects_root").map_or("", String::as_str)); let Ok(pr) = asp::build_prolly_preserves_snapshot(&snap, &[("projects/root", pr_root.as_bytes())]) else { return http_err(500, "prolly diff failed"); }; let (hashes, unchanged): (Vec<&str>, bool) = (pr.blocks.iter().map(|(h, _)| h.as_str()).collect(), !since.is_empty() && since == pr.root_ref); (200, serde_json::json!({ "schema": "kiln2.prolly-diff.v1", "dataspace_encoding": asp::PROLLY_PRESERVES_ENCODING, "prolly_root": pr.root_ref, "top_node_ref": pr.top_node_ref, "since": since, "unchanged": unchanged, "height": pr.height, "entry_count": pr.entry_count, "block_count": hashes.len(), "block_hashes": if unchanged { Vec::<&str>::new() } else { hashes } }).to_string()) }
    fn build_fabric_descriptor_json(cfg: &Cfg, st: &ServeState) -> (u16, String) { let d = asp::KilnFabricComponent::DESCRIPTOR; let ifaces: Vec<&str> = d.required_interfaces.iter().map(|i| i.wit_import()).collect(); let assert_bytes = asp::build_dataspace_assertions_preserves(&effective_snap_state(st)); (200, serde_json::json!({ "name": d.name, "kind": d.kind.as_str(), "wit_package": d.wit_package, "wit_world": d.wit_world, "profile": aspen_sdk::FABRIC_PROFILE_ID, "wasi_forbidden": true, "wasm32_target": "wasm32-unknown-unknown", "dataspace_encoding": asp::PROLLY_PRESERVES_ENCODING, "dataspace_assertions_bytes": assert_bytes.len(), "dataspace_assertions_digest": Blake3Hex64::hash_bytes(&assert_bytes).to_wire(), "live_fabric_ticket": inspect_fabric_ticket(cfg), "actor_wasm": st.actor_wasm_audit, "required_interfaces": ifaces }).to_string()) }
    fn build_lineage_verify_json(cfg: &Cfg, req: &ParsedReq, st: &ServeState) -> (u16, String) {
        if req.method != "GET" { return http_err(405, "GET required for lineage verify"); }
        let (snap, th, kex, auth) = (effective_snap_state(st), current_trace_head(&st.trace_turns, &st.env), cfg.iroh_tls_kex_policy.into_domain().as_str(), WriteAuthPolicy::from_strict(cfg.strict_uds_cap_auth));
        let mut obj = serde_json::json!({ "schema": ZERO_TRUST_LINEAGE_SCHEMA, "cluster": snap.cluster_id, "role": st.role.as_str(), "sequence": snap.sequence, "current_fence": snap.current_fence, "state_digest": snap.state_digest, "prolly_root": st.prolly_root, "trace_head_hash": th, "actor_wasm": st.actor_wasm_audit, "iroh_tls_kex_policy": kex, "write_auth_policy": auth, "vault_socket": cfg.vault_socket, "unix_bind": cfg.unix_bind, "compiled_workflow_count": st.env.compiled_workflows.len(), "merge_verdict_count": snap.merge_verdicts.len(), "persisted_compute_reservations": st.persisted_reservations.len(), "non_claims": [RUNTIME_NC] });
        let digest = match serde_json::to_vec(&obj) { Ok(b) => Blake3Hex64::hash_bytes(&b).to_wire(), Err(e) => return http_err(500, &e.to_string()) };
        if let Some(m) = obj.as_object_mut() { m.insert("lineage_digest".into(), serde_json::Value::String(digest)); } (200, obj.to_string())
    }
    fn handle_fabric_invoke_locked(st: &ServeState, req: &ParsedReq) -> (u16, &'static str, Option<String>, Vec<u8>) { let jr = |(c, b): (u16, String)| (c, "application/json", None, b.into_bytes()); if req.method != "POST" { return jr(http_err(405, "POST required for fabric invoke")); } let (mut comp, mut host) = (asp::KilnFabricComponent::new(st.actor.clone()), aspen_sdk::mock::InMemoryFabricHost::new(&st.env.snapshot.actor_id, st.last_now_ms.max(1))); let mut actx = aspen_sdk::ActorContext::new(&mut host); match aspen_sdk::dispatch_invoke(&mut comp, &mut actx, &req.body) { Ok(reply) => (200, "application/vnd.preserves.packed", Some(format!("X-Kiln2-Fabric-World: {}\r\n", aspen_sdk::WIT_PACKAGE)), reply), Err(e) => jr(http_err(400, &e)) } }
    fn build_live_compute_offer(cfg: &Cfg, now_secs: u64, host_id: &str, charge_cursor: u64, rev: u64) -> cap_core::Offer {
        let mi = fs::read_to_string("/proc/meminfo").unwrap_or_default(); let parse_kb = |k: &str| mi.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).map(|kb| kb.saturating_mul(1_024)); let (mem_total, auth) = (parse_kb("MemTotal:").unwrap_or(17_179_869_184), format!("authority:{host_id}")); let mem_avail = parse_kb("MemAvailable:").unwrap_or(mem_total / 2).min(mem_total); let (mut pools, mut views) = (vec![mk! { cap_core::Pool { id: "pool:host-ram".into(), kind: cap_core::PoolKind::UnifiedMemoryBytes, authority_id: auth.clone(), total: mem_total, allocatable: mem_total, observed_used: Some(mem_total.saturating_sub(mem_avail)), observed_free: Some(mem_avail), is_observation_debited: true } }], vec![mk! { cap_core::View { id: "view:host-cpu-ram".into(), device_id: format!("host:{host_id}"), partition_id: None, granularity: cap_core::Granularity::Partition, backing_pools: vec!["pool:host-ram".into()], is_grouping_enforced: true } }]); let offer_path = cfg.compute_offer_path.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH); if let Ok(raw) = fs::read_to_string(offer_path) && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) && let Some(accs) = v.get("accelerators").and_then(serde_json::Value::as_array) { let mut tt_pools = Vec::new(); for (idx, acc) in accs.iter().enumerate() { let kind = acc.get("backend").or_else(|| acc.get("kind")).and_then(serde_json::Value::as_str).unwrap_or("accel"); let dev = acc.get("device_id").or_else(|| acc.get("id")).and_then(serde_json::Value::as_str).map_or_else(|| format!("{kind}-{idx}"), str::to_owned); let vram_tot = acc.get("vram_bytes").and_then(serde_json::Value::as_u64).or_else(|| acc.get("vram_total_mib").and_then(serde_json::Value::as_u64).map(|m| m.saturating_mul(1_048_576))).unwrap_or(8_589_934_592); let vram_used = acc.get("vram_used_mib").and_then(serde_json::Value::as_u64).map_or(0, |m| m.saturating_mul(1_048_576)).min(vram_tot); let (pid, vid, tot, used, pk) = if kind.contains("tenstorrent") { (format!("pool:{dev}"), format!("view:{dev}"), 1u64, 0u64, cap_core::PoolKind::Chips) } else { (format!("pool:{dev}-memory"), format!("view:{dev}"), vram_tot, vram_used, cap_core::PoolKind::DedicatedMemoryBytes) }; if !pools.iter().any(|p| p.id == pid) { pools.push(mk! { cap_core::Pool { id: pid.clone(), kind: pk, authority_id: auth.clone(), total: tot, allocatable: tot, observed_used: Some(used), observed_free: Some(tot.saturating_sub(used)), is_observation_debited: true } }); }
            if !views.iter().any(|vw| vw.id == vid) { views.push(mk! { cap_core::View { id: vid, device_id: dev, partition_id: None, granularity: cap_core::Granularity::Chip, backing_pools: vec![pid.clone()], is_grouping_enforced: true } }); }
            if kind.contains("tenstorrent") { tt_pools.push(pid); } } if tt_pools.len() >= 2 { views.push(mk! { cap_core::View { id: "view:tenstorrent-mesh".into(), device_id: "tenstorrent-mesh".into(), partition_id: None, granularity: cap_core::Granularity::Mesh, backing_pools: tt_pools, is_grouping_enforced: true } }); } } let qual_ref = format!("blake3:{}", Blake3Hex64::hash_bytes(format!("kiln2.compute-qual.v1:{host_id}:{mem_total}:{mem_avail}").as_bytes()).to_hex()); mk! { cap_core::Offer { schema: cap_core::OFFER_SCHEMA.into(), host_id: host_id.into(), host_incarnation: format!("inc:{host_id}"), device_incarnation: format!("dev:{host_id}"), provider_profile_ref: "blake3:1111111111111111111111111111111111111111111111111111111111111111".into(), source_profile_ref: "blake3:2222222222222222222222222222222222222222222222222222222222222222".into(), revision: rev.max(1), topology_generation: 1, observed_at: now_secs.max(1), observation_charge_cursor: Some(charge_cursor), expires_at: now_secs.saturating_add(300), health: cap_core::Health::Healthy, label_authority: molten_core::fabric_membership::LabelAuthority::Authoritative, compatibility: mk! { cap_core::Compatibility { backend: Some("aspen-in-process".into()), runtime: Some("kiln2".into()), architecture: Some("x86_64-linux".into()), topology: Some("host".into()), qualification_refs: vec![qual_ref] } }, pools, views } }
    }
    fn handle_compute_offers(cfg: &Cfg, st: &ServeState) -> (u16, String) { let (now_secs, host_id) = (SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| d.as_secs().max(1)), fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "britton-desktop".into())); let offer = build_live_compute_offer(cfg, now_secs, &host_id, st.compute_state.charge_cursor, now_secs); let pools: Vec<serde_json::Value> = offer.pools.iter().map(|p| serde_json::json!({ "id": p.id, "total": p.total, "observed_used": p.observed_used, "observed_free": p.observed_free })).collect(); let views: Vec<serde_json::Value> = offer.views.iter().map(|v| serde_json::json!({ "id": v.id, "device_id": v.device_id, "backing_pools": v.backing_pools })).collect(); (200, serde_json::json!({ "schema": "kiln2.compute-offers.v1", "compute_engine": "molten-core::compute_capacity", "host_id": host_id, "offer_path": cfg.compute_offer_path.as_deref().unwrap_or(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH), "pools": pools, "views": views, "persisted_reservations": st.persisted_reservations }).to_string()) }
    fn handle_compute_reserve_in_process(cfg: &Cfg, req: &ParsedReq, st: &mut ServeState) -> Result<(serde_json::Value, PendingCommit), (u16, String)> { if req.method != "POST" { return Err(http_err(405, "POST required for compute reserve")); } require_write_authority(cfg, st, "shadow_readonly forbids compute reservations")?; let cr: ComputeReserveRequest = serde_json::from_slice(&req.body).map_err(|e| http_err(400, &format!("invalid compute reserve request: {e}")))?; let view_id = check_clean(&cr.view, "invalid compute view")?; if view_id.len() > cap_core::MAX_TEXT || cr.pools.is_empty() || cr.pools.len() > cap_core::MAX_ITEMS { return Err(http_err(400, "compute reservation view or pool bounds violated")); } let consumer = cr.consumer.as_deref().map_or(Ok("kiln2-operator".to_owned()), |c| check_clean(c, "invalid consumer"))?; let (ttl, mut claims) = (cr.ttl_secs.unwrap_or(60).clamp(1, 86_400), Vec::with_capacity(cr.pools.len())); for p in &cr.pools { let clean = check_clean(p, "invalid pool spec")?; let Some((pid, qstr)) = clean.split_once('=') else { return Err(http_err(400, "pool must be POOL_ID=QUANTITY")); }; let Ok(qty) = qstr.trim().parse::<u64>() else { return Err(http_err(400, "pool quantity must be positive integer")); }; if pid.trim().is_empty() || qty == 0 || clean.len() > cap_core::MAX_TEXT { return Err(http_err(400, "pool must be POOL_ID=QUANTITY")); } claims.push(mk! { cap_core::Claim { pool_id: pid.trim().to_owned(), quantity: qty } }); } let (now_secs, host_id) = (SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| d.as_secs().max(1)), fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "britton-desktop".into())); let offer = build_live_compute_offer(cfg, now_secs, &host_id, st.compute_state.charge_cursor, st.compute_state.offers.get(&host_id).map_or(now_secs.max(1), |prev| prev.revision.saturating_add(1).max(now_secs))); let Some(view) = offer.views.iter().find(|v| v.id == view_id).cloned() else { return Err(http_err(409, &format!("molten-core compute reserve denied: unknown compute view {view_id}"))); }; st.compute_state = cap_core::observe(&st.compute_state, offer.clone()).map_err(|issue| http_err(409, &format!("molten-core compute observe denied: {issue:?}")))?; let op_id = format!("op-{consumer}-{now_secs}-{}", st.compute_state.allocations.len().saturating_add(1)); let grant_ref = format!("blake3:{}", Blake3Hex64::hash_bytes(format!("{host_id}:{consumer}:{op_id}").as_bytes()).to_hex()); let tr = cap_core::reserve(&st.compute_state, &mk! { cap_core::ReservationInput { host_id: offer.host_id.clone(), host_incarnation: offer.host_incarnation.clone(), device_incarnation: offer.device_incarnation.clone(), offer_revision: offer.revision, topology_generation: offer.topology_generation, now: now_secs, view_id: view.id.clone(), granularity: view.granularity, compatibility: mk! { cap_core::RequiredCompatibility { backend: None, runtime: None, architecture: None, topology: None } }, minimum_label_authority: molten_core::fabric_membership::LabelAuthority::Authoritative, consumer_id: consumer.clone(), operation_id: op_id, attempt_id: "attempt-1".into(), owner_generation: 1, grant_ref: grant_ref.clone(), grant: mk! { cap_core::GrantFacts { grant_ref, consumer_id: consumer, is_valid: true, is_revoked: false, expires_at: now_secs.saturating_add(ttl) } }, claims, serving_allocation_id: None, kind: cap_core::AllocationKind::Execution } }); match tr.decision { cap_core::ReservationOutcome::Reserved { allocation, .. } | cap_core::ReservationOutcome::Existing { allocation } => { st.compute_state = tr.state; let (mem_max, cg_hash) = (allocation.claims.iter().find(|c| c.pool_id == "pool:host-ram").map(|c| c.quantity), Blake3Hex64::hash_bytes(allocation.id.as_bytes()).to_hex()); let cg_name = format!("aspen-{}-{}", allocation.id, cg_hash.get(..16).unwrap_or("0")); let res_val = serde_json::json!({ "schema": cap_core::RESERVATION_SCHEMA, "allocation_id": allocation.id, "host_id": allocation.host_id, "view_id": allocation.view_id, "consumer_id": allocation.consumer_id, "valid_until": allocation.valid_until, "is_active": true, "isolation_plan": { "allocation_id": allocation.id, "host_id": allocation.host_id, "view_id": allocation.view_id, "cgroup_name": cg_name, "cgroup_memory_max_bytes": mem_max, "valid_until": allocation.valid_until } }); redb_put_compute_res(st.db.as_deref(), &allocation.id, &res_val); st.persisted_reservations.retain(|v| v.get("valid_until").and_then(serde_json::Value::as_u64).is_none_or(|e| e >= now_secs) && v.get("allocation_id").and_then(serde_json::Value::as_str) != Some(allocation.id.as_str())); st.persisted_reservations.push(res_val.clone()); st.env.compute_reservations.clone_from(&st.persisted_reservations); st.env.ext_sequence = st.env.ext_sequence.saturating_add(1); let (pre_digest, ts) = (effective_snap_state(st).state_digest, wall_now_ms(&mut st.last_now_ms, None)); let (_snap, job) = commit_local_with_trace(st, TraceTurnKind::ComputeReserve, pre_digest, ts, res_val.clone(), false)?; Ok((serde_json::json!({ "ok": true, "schema": cap_core::RESERVATION_SCHEMA, "compute_engine": "molten-core::compute_capacity", "subprocess_invocations": 0, "redb_durable": st.db.is_some(), "replicated_peers_ok": 0, "state_root": cfg.compute_state_root.as_deref().or(cr.state_root.as_deref()), "reservation": res_val }), job)) } cap_core::ReservationOutcome::Rejected(issue) => Err(http_err(409, &format!("molten-core compute reserve denied: {issue:?}"))), } }
    fn dispatch_read_locked(cfg: &Cfg, iroh: Option<&IrohRuntimeHandle>, st: &ServeState, req: &ParsedReq) -> (u16, &'static str, Option<String>, Vec<u8>) {
        let jr = |(c, b): (u16, String)| (c, "application/json", None, b.into_bytes());
        match req.path.as_str() {
            "/v1/raft/log" => return jr(handle_raft_log(cfg, req, st)), "/v1/cas/roots" => return jr(handle_cas_roots(cfg, req, st)),
            "/v1/state/preserves" => { let snap = effective_snap_state(st); let pr = st.env.state_roots.get("projects_root").map_or("", String::as_str); return asp::build_prolly_preserves_snapshot(&snap, &[("projects/root", pr.as_bytes())]).map_or_else(|e| jr(http_err(500, &e.to_string())), |p| (200, "application/vnd.preserves.packed", Some(format!("X-Kiln2-Prolly-Root: {}\r\n", p.root_ref)), p.canonical_preserves)); }
            "/v1/prolly/diff" => return jr(handle_prolly_diff(req, st)),
            "/v1/multiraft/status" => return jr(build_multiraft_status_json(st)),
            "/v1/compute/offers" => return jr(handle_compute_offers(cfg, st)),
            "/v1/claims" if req.query.split('&').any(|p| p == "format=preserves") => { let snap = effective_snap_state(st); return asp::build_prolly_preserves_snapshot(&snap, &[]).map_or_else(|e| jr(http_err(500, &e.to_string())), |p| (200, "application/vnd.preserves.packed", Some(format!("X-Kiln2-Prolly-Root: {}\r\n", p.root_ref)), p.canonical_preserves)); }
            "/v1/fabric/descriptor" => return jr(build_fabric_descriptor_json(cfg, st)), "/v1/lineage/verify" => return jr(build_lineage_verify_json(cfg, req, st)),
            "/v1/fabric/assertions" => { let snap = effective_snap_state(st); return (200, "application/vnd.preserves.packed", Some(format!("X-Kiln2-Prolly-Root: {}\r\n", st.prolly_root)), asp::build_dataspace_assertions_preserves(&snap)); }
            "/v1/trace/export" => return jr(handle_trace_export(req, st)), "/v1/projects" => return jr(handle_projects_list(req, st)),
            "/v1/merge-verdicts" => return jr(serde_json::to_string(&proj::project_merge_train(&effective_snap_state(st))).map_or_else(|e| http_err(500, &e.to_string()), |b| (200, b))), "/v1/changes" => return jr(handle_changes_list(st)),
            "/v1/workflows" => { let snap = effective_snap_state(st); let ids: Vec<&str> = st.env.compiled_workflows.iter().map(|w| w.request_identity.as_str()).collect(); return jr((200, serde_json::json!({ "count": ids.len(), "compiled_workflow_count": ids.len(), "workflow_identities": ids, "workflows": st.env.compiled_workflows, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string())); }
            "/v1/cockpit/events" => return if req.method == "GET" { build_cockpit_sse(st).map_or_else(jr, |b| (200, "text/event-stream", None, b.into_bytes())) } else { jr(http_err(405, "GET required for cockpit events")) },
            "/v1/health" => return jr(build_health_json(cfg, iroh, st)),
            p if !p.starts_with("/v1/") => { if let Some(web_dir) = cfg.cockpit_web_dir.as_deref().filter(|s| !s.trim().is_empty()) { let (c, ct, b) = handle_static_asset(web_dir, req); return (c, ct, None, b); } }
            _ => {}
        }
        let snap = effective_snap_state(st);
        let (rt, mut scratch) = (st.actor.partitions(), Stream::new());
        jr(asp::encode_partition_transport_frame(rt, asp::SdlcPartition::Claims, snap.state_digest.as_bytes()).map_err(CliError::from).and_then(|f| run_fleet_serve_request(&req.path, rt, &f, cfg.generation, &snap, &st.env.compiled_workflows, &mut scratch)).unwrap_or_else(|e| http_err(400, &e.to_string())))
    }
    struct BatchReadyItem { val: serde_json::Value, reply: oneshot::Sender<(u16, String)> }
    async fn claim_write_actor_loop(ctx: Arc<ServeCtx>, mut write_rx: tokio_mpsc::Receiver<WriteActorCmd>) {
        while let Some(first) = write_rx.recv().await {
            let (mut queued, mut pending_excl) = (Vec::with_capacity(MAX_WRITE_BATCH), None);
            match first { WriteActorCmd::Exclusive(ack) => { let (dtx, drx) = oneshot::channel(); if ack.send(dtx).is_ok() { let _ = drx.await; } continue; } WriteActorCmd::Claim(c) => queued.push(c) }
            while queued.len() < MAX_WRITE_BATCH && let Ok(next) = write_rx.try_recv() { match next { WriteActorCmd::Claim(c) => queued.push(c), WriteActorCmd::Exclusive(ack) => { pending_excl = Some(ack); break; } } }
            let batch_started = queued.first().map_or_else(Instant::now, |q| q.started);
            ctx.telemetry.record_stage(crate::telemetry::ComponentStage::ActorQueue, u64::try_from(batch_started.elapsed().as_micros()).unwrap_or(u64::MAX));
            let (ready, persist_items, prev_commit, db_opt, cached_projects_bytes, apply_us, prolly_us) = {
                let mut st_guard = ctx.state.write().await; let (st, apply_t0, mut prolly_us) = (&mut *st_guard, Instant::now(), 0u64);
                let (base_ci, peer_cnt, db_ok, mut items, mut p_items) = (st.env.hard_state.commit_index, total_replication_peers(&ctx.cfg, ctx.iroh.as_deref()), st.db.is_some(), Vec::with_capacity(queued.len()), Vec::with_capacity(queued.len()));
                for item in queued {
                    if let Err(e) = require_write_authority(&ctx.cfg, st, "shadow_readonly forbids claim mutations") { let _ = item.reply.send(e); continue; }
                    let pre_digest = effective_snap_state(st).state_digest;
                    let Ok(payload_val) = serde_json::from_slice::<serde_json::Value>(&item.body) else { let _ = item.reply.send(http_err(400, "invalid claim request JSON")); continue; };
                    let (mut resp, kind, ts) = match run_claim_write_resp(&item.path, ctx.cfg.shadow_readonly, &mut st.actor, &mut st.last_now_ms, &item.body) { Ok(v) => v, Err(e) => { let _ = item.reply.send(e); continue; } };
                    if let Some(n) = claim_num(&resp.lease.id.0) { st.env.max_claim_id_issued = st.env.max_claim_id_issued.max(n); }
                    sync_hard_state(&mut st.env); let snap = effective_snap_state(st);
                    let Ok((rec, trace_blk)) = build_trace_turn(st, kind, (pre_digest, snap.state_digest), ts, payload_val) else { let _ = item.reply.send(http_err(500, "trace turn build failed")); continue; };
                    if let Err(e) = prepare_redb_envelope(&mut st.env, snap.clone()) { let _ = item.reply.send(http_err(500, &e.to_string())); continue; }
                    st.env.last_trace_turn = Some(rec.clone());
                    let Ok(mut cas_blocks) = collect_state_cas_blocks(&mut st.env, &snap, &rec.turn_hash, (&mut st.cached_projects_root, &mut st.cached_forge_root, &mut st.cached_projects_bytes), (false, false)) else { let _ = item.reply.send(http_err(500, "CAS root build failed")); continue; };
                    cas_blocks.push(trace_blk); let pt0 = Instant::now(); refresh_prolly_state(&mut st.prolly_root, &mut st.prolly_block_hashes, &mut st.env, &snap, &mut cas_blocks); prolly_us = prolly_us.saturating_add(u64::try_from(pt0.elapsed().as_micros()).unwrap_or(u64::MAX)); propose_multiraft_op(st, kind.as_str(), snap.sequence, rec.turn_hash.as_bytes()); st.trace_turns.push(rec.clone());
                    (resp.sequence, resp.state_digest, resp.redb_durable, resp.replicated_peers_ok, resp.replication_peer_count) = (snap.sequence, snap.state_digest, db_ok, 0, peer_cnt);
                    match serde_json::to_value(&resp) { Ok(val) => { items.push(mk! { BatchReadyItem { val, reply: item.reply } }); p_items.push(mk! { PersistOwnedItem { env: st.env.clone(), rec, cas_blocks } }); } Err(e) => { let _ = item.reply.send(http_err(500, &e.to_string())); } }
                }
                let out = (items, p_items, base_ci, st.db.clone(), st.cached_projects_bytes, u64::try_from(apply_t0.elapsed().as_micros()).unwrap_or(u64::MAX), prolly_us); drop(st_guard); out
            };
            if !ready.is_empty() {
                ctx.telemetry.record_stage(crate::telemetry::ComponentStage::StateApply, apply_us.saturating_sub(prolly_us));
                let entries = persist_items.iter().map(|it| it.env.clone()).collect();
                let job = mk! { PendingCommit { prev_commit, projects_dirty: false, started: batch_started, entries, cached_projects_bytes, prolly_us, persist_items, db: db_opt } };
                match finish_replication(&ctx, job, CachePartition::Claims).await {
                    Ok(ok_final) => { for mut it in ready { if let Some(obj) = it.val.as_object_mut() { obj.insert("replicated_peers_ok".into(), serde_json::json!(ok_final)); } let _ = it.reply.send((200, it.val.to_string())); } }
                    Err(err) => { for it in ready { let _ = it.reply.send(err.clone()); } }
                }
            }
            if let Some(ack) = pending_excl { let (dtx, drx) = oneshot::channel(); if ack.send(dtx).is_ok() { let _ = drx.await; } }
        }
    }
    async fn enqueue_claim_write_async(ctx: &ServeCtx, req: ParsedReq) -> (u16, String) {
        if ctx.cfg.shadow_readonly { return http_err(403, "shadow_readonly forbids claim mutations"); } else if req.method != "POST" { return http_err(405, "POST required for claim mutations"); }
        let (tx, rx) = oneshot::channel();
        if ctx.write_tx.send(WriteActorCmd::Claim(mk! { QueuedClaimWrite { path: req.path, body: req.body, started: Instant::now(), reply: tx } })).await.is_err() { return http_err(503, "claim batch writer unavailable"); }
        rx.await.unwrap_or_else(|_| http_err(500, "claim batch writer cancelled"))
    }
    async fn dispatch_fleet_http_async(ctx: &Arc<ServeCtx>, req: HttpReq) -> (u16, &'static str, Option<String>, Arc<Vec<u8>>) {
        let t0 = Instant::now();
        let (path_log, tp_hdr) = match &req { Ok(v) => (v.path.clone(), v.hdr("traceparent").map(str::to_owned)), Err(_) => ("<parse_err>".into(), None) };
        let (code, ct, extra, body) = dispatch_fleet_http_inner(ctx, req).await;
        let dur_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        ctx.telemetry.record_stage(crate::telemetry::ComponentStage::TotalRequest, dur_us);
        let (tid, sid, pid, tp_out) = ctx.telemetry.parse_or_new_traceparent(tp_hdr.as_deref());
        let start_ns = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos()).unwrap_or(u64::MAX);
        ctx.telemetry.record_span(crate::telemetry::OtelSpan { trace_id: tid, span_id: sid, parent_span_id: pid, name: path_log.clone(), stage: crate::telemetry::ComponentStage::TotalRequest, start_unix_ns: start_ns, duration_us: dur_us, status_code: if code < 400 { "OK".into() } else { format!("ERR_{code}") }, attributes: serde_json::json!({"http.route": path_log, "http.status_code": code}) });
        let timing_cls = bounded_http_core::classify_stage_timing(mk! { http::StageTiming { stage: http::DeadlineStage::Total, started_ms: 0, finished_ms: dur_us / 1_000 } }, local_http_deadlines());
        if code >= 500 || matches!(timing_cls, http::TimeoutClass::Expired(_)) { let kind = if code >= 500 { "http_error_span" } else { "http_stage_deadline_expired" }; ctx.emit_federated(|r| { let _ = r.emit_otel_anomaly(&path_log, code, dur_us, kind, start_ns / 1_000_000); }); }
        let merged_extra = Some(match extra { Some(ex) => format!("{ex}traceparent: {tp_out}\r\n"), None => format!("traceparent: {tp_out}\r\n") });
        (code, ct, merged_extra, body)
    }
    async fn dispatch_fleet_http_inner(ctx: &Arc<ServeCtx>, req: HttpReq) -> (u16, &'static str, Option<String>, Arc<Vec<u8>>) {
        let jr = |(c, b): (u16, String)| (c, "application/json", None, Arc::new(b.into_bytes()));
        let req = match req { Ok(v) => v, Err(e) => return jr(e) };
        ctx.metrics.http_reqs.fetch_add(1, Ordering::Relaxed);
        let auth_t0 = Instant::now();
        if (is_claim_write_route(&req.path) || matches!(req.path.as_str(), "/v1/projects/enroll" | "/v1/cas/put" | "/v1/raft/elect" | "/v1/multiraft/tick" | "/v1/cockpit/steer" | "/v1/fabric/invoke" | "/v1/compute/reserve" | "/v1/changes/decide") || (req.method == "POST" && matches!(req.path.as_str(), "/v1/merge-verdicts" | "/v1/workflows" | "/v1/changes"))) && let Err(e) = require_local_write_auth(&ctx.cfg, &ctx.cl, &ctx.cap_pubkeys, &req) { ctx.telemetry.record_stage(crate::telemetry::ComponentStage::AuthCheck, u64::try_from(auth_t0.elapsed().as_micros()).unwrap_or(u64::MAX)); return jr(e); }
        ctx.telemetry.record_stage(crate::telemetry::ComponentStage::AuthCheck, u64::try_from(auth_t0.elapsed().as_micros()).unwrap_or(u64::MAX));
        match req.path.as_str() {
            "/v1/metrics" => return build_metrics_response(ctx, &req),
            "/v1/otel/spans" => return if req.method == "GET" { jr((200, ctx.telemetry.otel_spans_json().to_string())) } else { jr(http_err(405, "GET required for otel spans")) },
            "/v1/dataspace/assertions" => return if req.method == "GET" { let ring = ctx.metrics.federated.snapshot(); jr((200, serde_json::json!({ "schema": asp::FEDERATED_ASSERTIONS_SCHEMA, "count": ring.envelopes().len(), "capacity": asp::MAX_FEDERATED_ASSERTION_RING, "live_federated_assertions": ring.live_assertion_count(), "anti_entropy_digest": ring.anti_entropy_digest_ref(), "assertions": ring.envelopes() }).to_string())) } else { jr(http_err(405, "GET required for dataspace assertions")) },
            "/v1/trace/replay" => return jr(handle_trace_replay(&req)),
            "/v1/train/dispatch-plan" => return jr(if req.method == "POST" { eval_train_dispatch_json(&req.body) } else { http_err(405, "POST required for train dispatch-plan") }),
            "/v1/compute/place" => return jr(if req.method == "POST" { eval_compute_place_json(&req.body) } else { http_err(405, "POST required for compute place") }),
            "/v1/multiraft/tick" => { if req.method != "POST" { return jr(http_err(405, "POST required for multiraft tick")); } let delivered = tick_multiraft_leader_async(ctx).await; let st = ctx.state.read().await; let (_, status_str) = build_multiraft_status_json(&st); return jr((200, serde_json::json!({ "ok": true, "delivered": delivered, "status": serde_json::from_str::<serde_json::Value>(&status_str).unwrap_or(serde_json::Value::Null) }).to_string())); }
            "/v1/vault/status" => { let vu = ctx.cfg.vault_url.clone().unwrap_or_else(|| "http://127.0.0.1:8443".into()); let vs = ctx.cfg.vault_socket.clone(); let ub = ctx.cfg.unix_bind.clone(); let vb = ctx.cfg.local_write_token_file.as_deref().is_some_and(|s| s.starts_with("vault:")); let cap_keys = ctx.cap_pubkeys.len(); let probed = tokio::task::spawn_blocking(move || vault::probe_live_vault_health(&vu)).await.ok().and_then(Result::ok); return jr((200, serde_json::json!({ "ok": probed.is_some(), "vault_url": ctx.cfg.vault_url.as_deref().unwrap_or("http://127.0.0.1:8443"), "vault_socket": vs, "unix_bind": ub, "vault_secrets_backed": vb, "capability_authority": "molten-capability-authority-core", "capability_pubkeys_loaded": cap_keys, "vault_health": probed }).to_string())); }
            "/v1/fabric/invoke" => { let st = ctx.state.read().await; let (c, ct, ex, b) = handle_fabric_invoke_locked(&st, &req); return (c, ct, ex, Arc::new(b)); }
            "/v1/cockpit/steer" => return jr(run_fleet_steering_request(ctx.cfg.shadow_readonly, &ctx.cl, McpTrustDomain::Production, ctx.cfg.generation, &req.body).unwrap_or_else(|e| http_err(403, &e.to_string()))),
            "/v1/iroh/status" => return if req.method == "GET" { jr((200, ctx.iroh.as_deref().map_or_else(iroh_tx::disabled_iroh_status_json, IrohRuntimeHandle::status_json).to_string())) } else { jr(http_err(405, "GET required for iroh status")) },
            "/v1/iroh/offers" => return if req.method == "GET" { let fresh = req.query.split('&').any(|p| matches!(p, "fresh=1" | "nocache=1")); let (local_res, peers) = tokio::join!(tokio::task::spawn_blocking(move || iroh_tx::read_local_compute_offer_cached(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH, fresh)), async { match ctx.iroh.as_deref() { Some(h) => h.fetch_peer_offers_async(fresh).await, None => Vec::new() } }); let local = local_res.unwrap_or(serde_json::Value::Null); jr((200, serde_json::json!({ "schema": iroh_tx::IROH_OFFERS_SCHEMA, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "local": local, "peers": peers }).to_string())) } else { jr(http_err(405, "GET required for iroh offers")) },
            "/v1/cas/block" | "/v1/cas/block/" | "/v1/trace/turn" | "/v1/trace/turn/" => return jr(http_err(400, "invalid 64-hex BLAKE3 digest")),
            p if p.starts_with("/v1/cas/block/") => return handle_cas_block_async(ctx, &req, p.strip_prefix("/v1/cas/block/").unwrap_or(""), false).await,
            p if p.starts_with("/v1/trace/turn/") => return handle_cas_block_async(ctx, &req, p.strip_prefix("/v1/trace/turn/").unwrap_or(""), true).await,
            "/v1/cas/put" => return jr(handle_cas_put_async(ctx, &req).await),
            p if is_claim_write_route(p) => return jr(enqueue_claim_write_async(ctx, req).await),
            _ if let Some(part) = cacheable_get_partition(&req) => {
                let idx = part.index();
                let epoch = ctx.cache_epochs.get(idx).map_or(0, |a| a.load(Ordering::Acquire));
                if let Some(rx) = ctx.read_cache_rxs.get(idx) { let snap = Arc::clone(&rx.borrow()); if snap.epoch == epoch && let Some((c, ct, b)) = snap.entries.get(&req.path) { ctx.record_cache_hit(part); return (*c, *ct, None, Arc::clone(b)); } }
                ctx.record_cache_miss(part);
                let (c, ct, ex, body) = { let st = ctx.state.read().await; dispatch_read_locked(&ctx.cfg, ctx.iroh.as_deref(), &st, &req) };
                let body_arc = Arc::new(body);
                if c == 200 && ex.is_none() && ctx.cache_epochs.get(idx).is_some_and(|a| a.load(Ordering::Acquire) == epoch) && let Some(tx) = ctx.read_cache_txs.get(idx) { let (path, ba) = (req.path, Arc::clone(&body_arc)); tx.send_if_modified(|cur| { if cur.epoch > epoch || ctx.cache_epochs.get(idx).is_none_or(|a| a.load(Ordering::Acquire) != epoch) { return false; } let mut next = if cur.epoch == epoch { (**cur).clone() } else { mk! { ReadCacheSnapshot { epoch, entries: BTreeMap::new() } } }; next.entries.insert(path, (c, ct, ba)); *cur = Arc::new(next); true }); }
                return (c, ct, ex, body_arc);
            }
            _ if is_read_only_req(&req) => { let st = ctx.state.read().await; let (c, ct, ex, b) = dispatch_read_locked(&ctx.cfg, ctx.iroh.as_deref(), &st, &req); return (c, ct, ex, Arc::new(b)); }
            _ => {}
        }
        let Some(_wg) = ctx.acquire_write_turn().await else { return jr(http_err(503, "write actor unavailable")); };
        if req.path == "/v1/raft/elect" { return if req.method != "POST" { jr(http_err(405, "POST required for raft elect")) } else if ctx.cfg.shadow_readonly { jr(http_err(403, "shadow_readonly forbids leader election")) } else { jr(run_raft_elect_async(ctx).await.map_or_else(|e| e, |v| (200, v.to_string()))) }; }
        if req.path == "/v1/raft/catchup" { if req.method != "POST" { return jr(http_err(405, "POST required for raft catchup")); } let (pq, okp, ea) = run_raft_catchup_async(ctx).await; let st = ctx.state.read().await; let snap = effective_snap_state(&st); return jr((200, serde_json::json!({ "ok": true, "caught_up": okp > 0, "entries_applied": ea, "peers_queried": pq, "commit_index": st.env.hard_state.commit_index, "sequence": snap.sequence, "state_digest": snap.state_digest }).to_string())); }
        let (apply_t0, write_part) = (Instant::now(), match req.path.as_str() { "/v1/projects/enroll" => CachePartition::Projects, "/v1/merge-verdicts" | "/v1/workflows" | "/v1/changes" | "/v1/changes/decide" => CachePartition::Changes, _ => CachePartition::Global });
        let pending: Result<(serde_json::Value, Option<PendingCommit>), (u16, String)> = {
            let mut st_guard = ctx.state.write().await; let st = &mut *st_guard;
            match req.path.as_str() {
                "/v1/raft/replicate" => { let r = handle_raft_replicate(&ctx.cfg, &ctx.cl, &req, st, &ctx.metrics); if r.0 == 200 { ctx.bump_cache_all(); emit_sse_if_subscribed(ctx, st); } return jr(r); }
                "/v1/raft/append" => { let r = handle_raft_append(&ctx.cfg, &ctx.cl, &req, st, &ctx.metrics, &ctx.telemetry); if r.0 == 200 { ctx.bump_cache_all(); emit_sse_if_subscribed(ctx, st); } return jr(r); }
                "/v1/raft/vote" => { let r = handle_raft_vote(&ctx.cfg, &req, st); if r.0 == 200 { ctx.bump_cache_partition(CachePartition::Global); } return jr(r); }
                "/v1/raft/sync-root" => { let r = handle_raft_sync_root(&ctx.cfg, &req, st); if r.0 == 200 { ctx.bump_cache_partition(CachePartition::Global); } return jr(r); }
                "/v1/multiraft/frame" => { let before = multiraft_visible_sig(st); let r = handle_multiraft_frame(&ctx.cfg, &ctx.cl, &req, st); if r.0 == 200 && multiraft_visible_sig(st) != before { ctx.bump_cache_partition(CachePartition::Global); } return jr(r); }
                "/v1/forge/github/webhook" => handle_github_webhook(&ctx.cfg, &req, st),
                "/v1/projects/enroll" => handle_projects_enroll(&ctx.cfg, &req, st).map(|(v, j)| (v, Some(j))),
                "/v1/merge-verdicts" => handle_merge_verdicts_post(&ctx.cfg, ctx.iroh.as_deref(), &req, st).map(|(v, j)| (v, Some(j))),
                "/v1/workflows" => handle_workflows_post(&ctx.cfg, ctx.iroh.as_deref(), &req, st).map(|(v, j)| (v, Some(j))),
                "/v1/compute/reserve" => handle_compute_reserve_in_process(&ctx.cfg, &req, st).map(|(v, j)| (v, Some(j))),
                "/v1/changes" => handle_changes_post(&ctx.cfg, ctx.iroh.as_deref(), &req, st).map(|(v, j)| (v, Some(j))),
                "/v1/changes/decide" => handle_changes_decide(&ctx.cfg, ctx.iroh.as_deref(), &req, st, &ctx.metrics.federated).map(|(v, j)| (v, Some(j))),
                _ => { let snap = effective_snap_state(st); let rt = st.actor.partitions(); return jr(asp::encode_partition_transport_frame(rt, asp::SdlcPartition::Claims, snap.state_digest.as_bytes()).map_err(CliError::from).and_then(|f| run_fleet_serve_request(&req.path, rt, &f, ctx.cfg.generation, &snap, &st.env.compiled_workflows, &mut st.stream)).unwrap_or_else(|e| http_err(400, &e.to_string()))); }
            }
        };
        let apply_us = u64::try_from(apply_t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        let (mut val, job_opt) = match pending { Ok(v) => v, Err(e) => { ctx.telemetry.record_stage(crate::telemetry::ComponentStage::StateApply, apply_us); return jr(e); } };
        ctx.telemetry.record_stage(crate::telemetry::ComponentStage::StateApply, apply_us.saturating_sub(job_opt.as_ref().map_or(0, |j| j.prolly_us)));
        if let Some(job) = job_opt { match finish_replication(ctx, job, write_part).await { Ok(ok_n) => { if let Some(obj) = val.as_object_mut() { obj.insert("replicated_peers_ok".into(), serde_json::json!(ok_n)); } } Err(e) => return jr(e) } }
        jr((200, val.to_string()))
    }
    async fn serve_live_sse<S: AsyncRead + AsyncWrite + Unpin>(ctx: &ServeCtx, sock: &mut S, shutdown_rx: watch::Receiver<bool>) {
        ctx.metrics.active_sse.fetch_add(1, Ordering::Relaxed);
        let mut rx = ctx.sse_tx.subscribe();
        let Ok(first) = ({ let st = ctx.state.read().await; build_cockpit_sse(&st) }) else { let _ = sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await; ctx.metrics.active_sse.fetch_sub(1, Ordering::Relaxed); return; };
        if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n").await.is_err() || sock.write_all(first.as_bytes()).await.is_err() { ctx.metrics.active_sse.fetch_sub(1, Ordering::Relaxed); return; }
        let mut idle_ticks = 0u8;
        while !*shutdown_rx.borrow() { match tokio::time::timeout(Duration::from_millis(250), rx.recv()).await { Ok(Ok(frame)) => { idle_ticks = 0; if sock.write_all(frame.as_bytes()).await.is_err() { break; } } Ok(Err(broadcast::error::RecvError::Lagged(_))) => { idle_ticks = 0; let resync = { let st = ctx.state.read().await; build_cockpit_sse(&st) }; if let Ok(frame) = resync && sock.write_all(frame.as_bytes()).await.is_err() { break; } } Ok(Err(broadcast::error::RecvError::Closed)) => break, Err(_) => { idle_ticks = idle_ticks.saturating_add(1); if idle_ticks >= 60 { idle_ticks = 0; if sock.write_all(b": keepalive\n\n").await.is_err() { break; } } } } }
        ctx.metrics.active_sse.fetch_sub(1, Ordering::Relaxed);
    }
    async fn handle_inbound_iroh_call_async(ctx: &ServeCtx, call: InboundIrohCall) {
        let resp_bytes = match call.alpn {
            IrohAlpn::Raft => {
                let (status, body) = match iroh_tx::decode_raft_wire_req(&call.payload) {
                    Ok(rr) => { let mut headers = BTreeMap::new(); headers.insert("x-kiln2-peer-id".into(), call.remote_endpoint_id); let req = mk! { ParsedReq { method: rr.method, path: rr.path, query: rr.query, headers, body: rr.body, iroh_verified: true, uds_peer_uid: None } }; if req.path == "/v1/raft/log" { let st = ctx.state.read().await; handle_raft_log(&ctx.cfg, &req, &st) } else if let Some(_wg) = ctx.acquire_write_turn().await { let mut st = ctx.state.write().await; let mr_before = (req.path == "/v1/multiraft/frame").then(|| multiraft_visible_sig(&st)); let res = match req.path.as_str() { "/v1/raft/replicate" => handle_raft_replicate(&ctx.cfg, &ctx.cl, &req, &mut st, &ctx.metrics), "/v1/raft/append" => handle_raft_append(&ctx.cfg, &ctx.cl, &req, &mut st, &ctx.metrics, &ctx.telemetry), "/v1/raft/vote" => handle_raft_vote(&ctx.cfg, &req, &mut st), "/v1/raft/sync-root" => handle_raft_sync_root(&ctx.cfg, &req, &mut st), "/v1/multiraft/frame" => handle_multiraft_frame(&ctx.cfg, &ctx.cl, &req, &mut st), _ => http_err(404, "unknown iroh raft route") }; if res.0 == 200 { if matches!(req.path.as_str(), "/v1/raft/replicate" | "/v1/raft/append") { ctx.bump_cache_all(); emit_sse_if_subscribed(ctx, &st); } else if mr_before.is_none_or(|b| multiraft_visible_sig(&st) != b) { ctx.bump_cache_partition(CachePartition::Global); } } res } else { http_err(503, "write actor unavailable") } }
                    Err(e) => http_err(400, &format!("invalid iroh raft frame: {e}")),
                };
                serde_json::to_vec(&mk! { IrohRaftResponse { status, body } }).unwrap_or_default()
            }
            IrohAlpn::Ctrl => {
                let req_val = serde_json::from_slice::<serde_json::Value>(&call.payload).unwrap_or(serde_json::Value::Null);
                let (action, get_req) = (req_val.get("action").and_then(serde_json::Value::as_str).unwrap_or(""), |p: &str| mk! { ParsedReq { method: "GET".into(), path: p.into(), query: String::new(), headers: BTreeMap::new(), body: Vec::new(), iroh_verified: true, uds_peer_uid: None } });
                let out = match action {
                    "health" => { let st = ctx.state.read().await; build_health_json(&ctx.cfg, ctx.iroh.as_deref(), &st).1 }
                    "cas-roots" => { let st = ctx.state.read().await; handle_cas_roots(&ctx.cfg, &get_req("/v1/cas/roots"), &st).1 }
                    "compute-offer" => tokio::task::spawn_blocking(|| iroh_tx::read_local_compute_offer_cached(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH, false)).await.unwrap_or(serde_json::Value::Null).to_string(),
                    "drift-snapshot" => { let ((health_val, proj_cnt, pd, cidx, seq), drift_res, offer_res) = tokio::join!(async { let st = ctx.state.read().await; (serde_json::from_str(&build_health_json(&ctx.cfg, ctx.iroh.as_deref(), &st).1).unwrap_or(serde_json::Value::Null), st.env.projects.len(), Some(st.cached_projects_digest), st.env.hard_state.commit_index, effective_snap_state(&st).sequence) }, tokio::task::spawn_blocking(iroh_tx::collect_local_drift_metadata), tokio::task::spawn_blocking(|| iroh_tx::read_local_compute_offer_cached(iroh_tx::DEFAULT_COMPUTE_OFFER_PATH, false))); let ((bin_path, bin_b3, services), offer) = (drift_res.unwrap_or_default(), offer_res.unwrap_or(serde_json::Value::Null)); serde_json::json!({ "schema": iroh_tx::IROH_DRIFT_SNAPSHOT_SCHEMA, "ok": true, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "kiln2_binary_path": bin_path, "kiln2_binary_blake3": bin_b3, "health": health_val, "projects": { "count": proj_cnt, "projects_digest": pd, "commit_index": cidx, "sequence": seq }, "compute_offer": offer, "services": services }).to_string() }
                    "pull-cas" => match serde_json::from_value::<iroh_tx::PullCasRequest>(req_val) { Ok(pr) => tokio::task::spawn_blocking(move || iroh_tx::execute_local_pull_cas(&pr)).await.unwrap_or(serde_json::Value::Null).to_string(), Err(e) => serde_json::json!({ "schema": iroh_tx::IROH_PULL_CAS_SCHEMA, "ok": false, "transport": iroh_tx::IROH_TRANSPORT_TAG, "ssh_invocations": 0, "error": format!("invalid pull-cas request: {e}") }).to_string() },
                    _ => serde_json::json!({ "ok": false, "error": "unknown iroh-ctrl action" }).to_string(),
                };
                out.into_bytes()
            }
        };
        let _ = call.reply.send(resp_bytes);
    }
    async fn handle_http_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(ctx: Arc<ServeCtx>, mut sock: S, from_rep: bool, uds_peer_uid: Option<u32>, shutdown_rx: watch::Receiver<bool>, mut http_permit: Option<OwnedSemaphorePermit>) {
        let mut buf = Vec::with_capacity(4_096);
        for req_idx in 0..MAX_KEEPALIVE_REQS {
            if *shutdown_rx.borrow() { break; }
            let Some((req, parse_us)) = read_http_request_async(&mut sock, &mut buf, if req_idx == 0 { Duration::from_secs(5) } else { HTTP_KEEPALIVE_TIMEOUT }, uds_peer_uid).await else { break; };
            ctx.telemetry.record_stage(crate::telemetry::ComponentStage::HttpParse, parse_us);
            if req_idx > 0 { ctx.metrics.keepalive_reused.fetch_add(1, Ordering::Relaxed); }
            if let Ok(ref parsed) = req && is_live_sse(parsed) { drop(http_permit.take()); if let Ok(_sse_permit) = Arc::clone(&ctx.sse_sem).try_acquire_owned() { serve_live_sse(&ctx, &mut sock, shutdown_rx).await; } else { let body = http_err(503, "SSE subscriber limit reached").1; let hdr = format!("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()); let _ = tokio::time::timeout(Duration::from_secs(2), async { let _ = sock.write_all(hdr.as_bytes()).await; let _ = sock.write_all(body.as_bytes()).await; let _ = sock.shutdown().await; }).await; } break; }
            let (client_close, explicit_ka, will_hit_limit) = (req.as_ref().is_err() || req.as_ref().is_ok_and(|r| r.hdr("connection").is_some_and(|c| c.eq_ignore_ascii_case("close"))), req.as_ref().is_ok_and(|r| r.hdr("connection").is_some_and(|c| c.eq_ignore_ascii_case("keep-alive"))), ctx.served.load(Ordering::Acquire).saturating_add(1) >= ctx.limit);
            let (keep_alive, log_probe) = (!client_close && !will_hit_limit && (ctx.cfg.max_requests == 0 || explicit_ka) && req_idx + 1 < MAX_KEEPALIVE_REQS, from_rep && req.as_ref().is_ok_and(|r| r.method == "GET" && r.path == "/v1/raft/log"));
            let (code, ctype, extra_hdr, body) = dispatch_fleet_http_async(&ctx, req).await;
            let (cache, extra, conn_hdr) = (if ctype == "text/event-stream" { "Cache-Control: no-cache\r\n" } else { "" }, extra_hdr.as_deref().unwrap_or(""), if keep_alive { "Connection: keep-alive\r\nKeep-Alive: timeout=15, max=1000\r\n" } else { "Connection: close\r\n" });
            let hdr = format!("HTTP/1.1 {code} {}\r\nContent-Type: {ctype}\r\n{cache}{extra}Content-Length: {}\r\n{conn_hdr}\r\n", status_reason(code), body.len());
            let write_ok = matches!(tokio::time::timeout(Duration::from_secs(5), async { sock.write_all(hdr.as_bytes()).await?; sock.write_all(&body).await?; if !keep_alive { let _ = sock.shutdown().await; } Ok::<(), std::io::Error>(()) }).await, Ok(Ok(())));
            if !(log_probe && code == 200 && std::str::from_utf8(&body).is_ok_and(|s| s.contains("\"entries\":[]"))) && ctx.served.fetch_add(1, Ordering::AcqRel).saturating_add(1) >= ctx.limit { let _ = ctx.shutdown_tx.send(true); }
            if !keep_alive || !write_ok { break; }
        }
        drop(sock); drop(http_permit); if ctx.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 { ctx.drained.notify_waiters(); }
    }
    async fn accept_loop(ctx: Arc<ServeCtx>, ln: AsyncTcpListener, from_rep: bool, sem: Arc<Semaphore>) { while let Ok((sock, _)) = ln.accept().await { let _ = sock.set_nodelay(true); let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { break; }; let (cctx, srx) = (Arc::clone(&ctx), ctx.shutdown_tx.subscribe()); cctx.in_flight.fetch_add(1, Ordering::AcqRel); tokio::spawn(async move { handle_http_conn(cctx, sock, from_rep, None, srx, Some(permit)).await; }); } }
    async fn unix_accept_loop(ctx: Arc<ServeCtx>, ln: UnixListener, sem: Arc<Semaphore>) { while let Ok((sock, _)) = ln.accept().await { let peer_uid = sock.peer_cred().ok().map(|c| c.uid()); let Ok(permit) = Arc::clone(&sem).acquire_owned().await else { break; }; let (cctx, srx) = (Arc::clone(&ctx), ctx.shutdown_tx.subscribe()); cctx.in_flight.fetch_add(1, Ordering::AcqRel); tokio::spawn(async move { handle_http_conn(cctx, sock, false, peer_uid, srx, Some(permit)).await; }); } }
    pub fn serve_fleet_http(cfg: &Cfg, eps: &Eps, cl: &str) -> Res<serde_json::Value> {
        let (ioe, (env, rcpt, db)) = (|e: std::io::Error| CliError::Transport(e.to_string()), load_verified_redb_envelope(cfg, eps, cl)?);
        let (iroh_handle, iroh_rx): (Option<Arc<IrohRuntimeHandle>>, Option<tokio_mpsc::UnboundedReceiver<InboundIrohCall>>) = if let Some(key_file) = cfg.iroh_secret_key_file.as_deref() { let (h, rx) = IrohRuntimeHandle::start(key_file, cfg.iroh_bind.as_deref(), &cfg.iroh_peers, cfg.iroh_tls_kex_policy.into_domain())?; (Some(Arc::new(h)), Some(rx)) } else { (None, None) };
        let (actor, last_now_ms, seen_deliveries) = (hydrate_actor_from_envelope(&env)?, env.snapshot.active_claims.iter().map(|c| c.created_at_ms).max().unwrap_or(0), env.forge_events.iter().map(|e| e.delivery_id.clone()).collect());
        let (trace_turns, leader_hint, ext_digest_tail, cached_projects_digest) = (redb_read_traces(db.as_deref())?, cfg.replication_peers.first().cloned().or_else(|| cfg.iroh_peers.first().cloned()), build_ext_digest_tail(&env.projects, &env.forge_events, &env.compiled_workflows, &env.change_requests)?, projects_digest(&env.projects)?);
        let (multiraft, cap_pubkeys, persisted_reservations, actor_wasm_audit) = (init_multiraft_host(cfg, cfg.local_node_id.as_deref().unwrap_or(&env.leader_node_id))?, cfg.capability_pubkey_file.as_deref().map(vault::load_capability_pubkeys).unwrap_or_default(), redb_read_compute_res(db.as_deref()), inspect_actor_wasm(cfg));
        let mut init_state = mk! { ServeState { env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(), compute_state: cap_core::CapacityState::default(), persisted_reservations, actor_wasm_audit, stream: Stream::new(), last_now_ms, db, replicated_peers_ok: 0, seen_deliveries, role: cfg.role, leader_hint, trace_turns, cas_mem: BTreeMap::new(), last_leader_contact: Instant::now(), snap_dirty: false, cached_projects_root: String::new(), cached_forge_root: String::new(), cached_projects_bytes: 0, ext_digest_tail, cached_projects_digest, pruned_since_compact: 0 } };
        let (init_snap, init_th) = (effective_snap_state(&init_state), current_trace_head(&init_state.trace_turns, &init_state.env).to_owned());
        let mut init_blks = collect_state_cas_blocks(&mut init_state.env, &init_snap, &init_th, (&mut init_state.cached_projects_root, &mut init_state.cached_forge_root, &mut init_state.cached_projects_bytes), (true, true))?;
        refresh_prolly_state(&mut init_state.prolly_root, &mut init_state.prolly_block_hashes, &mut init_state.env, &init_snap, &mut init_blks);
        for (_, blk) in init_blks { let _ = cas_put_state(init_state.db.as_deref(), &mut init_state.cas_mem, cfg.cas_dir.as_deref(), &blk)?; }
        let (boot_pruned, boot_slimmed) = if cfg.max_requests == 0 && let Some(d) = init_state.db.as_deref() { redb_slim_and_prune_on_boot(d, &init_state.env).unwrap_or((0, 0)) } else { (0, 0) };
        let boot_compacted = if boot_pruned > 0 || boot_slimmed > 0 { compact_redb_if_needed(&mut init_state, true) } else { false };
        let origin_node = cfg.local_node_id.clone().unwrap_or_else(|| init_state.env.leader_node_id.clone());
        let ((sse_tx, _), (shutdown_tx, mut shutdown_rx), (cache_epochs, rc_senders, rc_readers, cas_cache_tx, cas_cache_rx), (write_tx, write_rx), (mraft_pump_tx, mraft_pump_rx), limit) = (broadcast::channel(SSE_BROADCAST_CAP), watch::channel(false), new_partition_caches(), tokio_mpsc::channel(512), tokio_mpsc::channel(MRAFT_PUMP_CAP), map_match! { cfg.max_requests => { 0 => usize::MAX, n => n } });
        let ctx = Arc::new(mk! { ServeCtx { cfg: cfg.clone(), cl: cl.to_owned(), cap_pubkeys, iroh: iroh_handle, state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx, sse_sem: Arc::new(Semaphore::new(MAX_LIVE_SSE_CONNS)), cache_epochs, read_cache_txs: rc_senders, read_cache_rxs: rc_readers, cas_cache_tx, cas_cache_rx, metrics: ServeMetrics::default(), telemetry: crate::telemetry::TelemetryRegistry::default(), served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0), drained: Notify::new(), limit, shutdown_tx } });
        ctx.metrics.federated.set_origin(&origin_node);
        if boot_pruned > 0 { ctx.metrics.log_pruned.fetch_add(boot_pruned, Ordering::Relaxed); }
        if boot_compacted { ctx.metrics.redb_compactions.fetch_add(1, Ordering::Relaxed); }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().thread_name("kiln2-http").build().map_err(|e| te(&format!("tokio runtime init failed: {e}")))?;
        let out = rt.block_on(async {
            let _ = ctx.telemetry.spawn_span_actor();
            if (ctx.iroh.as_deref().is_some_and(|h| !h.peers().is_empty()) && ctx.cfg.role != NodeRole::Leader) || (!ctx.cfg.replication_peers.is_empty() && ctx.cfg.peer_trust_root.as_deref().is_some_and(|s| !s.trim().is_empty())) { let _ = run_raft_catchup_async(&ctx).await; }
            let ln = AsyncTcpListener::bind(&ctx.cfg.bind).await.map_err(ioe)?; let bound = ln.local_addr().map_err(ioe)?.to_string();
            let (rep_ln, sem) = (if let Some(rb) = ctx.cfg.replication_bind.as_deref().filter(|s| !s.trim().is_empty() && *s != ctx.cfg.bind.as_str()) { Some(AsyncTcpListener::bind(rb).await.map_err(ioe)?) } else { None }, Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)));
            let writer_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));
            let mut bg = vec![tokio::spawn(accept_loop(Arc::clone(&ctx), ln, false, Arc::clone(&sem))), tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&ctx), mraft_pump_rx))]; if let Some(r) = rep_ln { bg.push(tokio::spawn(accept_loop(Arc::clone(&ctx), r, true, Arc::clone(&sem)))); }
            if let Some(up) = ctx.cfg.unix_bind.as_deref().filter(|s| !s.trim().is_empty()) { let p = Path::new(up); if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) { fs::create_dir_all(parent).map_err(ioe)?; } let _ = fs::remove_file(p); let uln = UnixListener::bind(p).map_err(ioe)?; bg.push(tokio::spawn(unix_accept_loop(Arc::clone(&ctx), uln, Arc::clone(&sem)))); }
            let host_slug = fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "britton-desktop".into());
            let mut vault_fetches = tokio::task::JoinSet::new();
            for sid in [ctx.cfg.local_write_token_file.as_deref(), ctx.cfg.github_webhook_secret_path.as_deref()].into_iter().flatten().filter_map(|s| s.strip_prefix("vault:").map(str::trim)).filter(|s| !s.is_empty()) { let (sid, vs, vu, hs) = (sid.to_owned(), ctx.cfg.vault_socket.clone(), ctx.cfg.vault_url.clone(), host_slug.clone()); vault_fetches.spawn(async move { let uds_ok = if let Some(s) = vs.as_deref().filter(|s| !s.trim().is_empty()) { vault::fetch_secret_from_vault_uds(s, &sid, "kiln2.service", &hs).await.is_ok() } else { false }; if !uds_ok && let Some(u) = vu.filter(|s| !s.trim().is_empty()) { let _ = tokio::task::spawn_blocking(move || vault::fetch_secret_from_vault_http(&u, &sid, "kiln2.service", &hs)).await; } }); }
            while vault_fetches.join_next().await.is_some() {}
            if let Some(mut rx) = iroh_rx { let ictx = Arc::clone(&ctx); bg.push(tokio::spawn(async move { while let Some(call) = rx.recv().await { let c = Arc::clone(&ictx); tokio::spawn(async move { handle_inbound_iroh_call_async(&c, call).await; }); } })); }
            if ctx.cfg.max_requests == 0 && !ctx.cfg.shadow_readonly && total_replication_peers(&ctx.cfg, ctx.iroh.as_deref()) > 0 { let mctx = Arc::clone(&ctx); bg.push(tokio::spawn(async move { tokio::time::sleep(Duration::from_millis(500)).await; let mut tick = tokio::time::interval(Duration::from_secs(3)); loop { tick.tick().await; let _ = tick_multiraft_leader_async(&mctx).await; } })); }
            if ctx.cfg.auto_elect_timeout_ms > 0 && !ctx.cfg.shadow_readonly && total_replication_peers(&ctx.cfg, ctx.iroh.as_deref()) > 0 { let wctx = Arc::clone(&ctx); bg.push(tokio::spawn(async move { let mut tick = tokio::time::interval(Duration::from_millis(20)); loop { tick.tick().await; let due = { let st = wctx.state.read().await; st.role == NodeRole::Follower && st.last_leader_contact.elapsed() >= Duration::from_millis(wctx.cfg.auto_elect_timeout_ms) }; if due && let Some(_wg) = wctx.acquire_write_turn().await { let _ = run_raft_elect_async(&wctx).await; wctx.state.write().await.last_leader_contact = Instant::now(); } } })); }
            if ctx.cfg.max_requests == 0 && (ctx.cfg.redb_snapshot_path.is_some() || ctx.cfg.redb_db_path.is_some()) { let sctx = Arc::clone(&ctx); bg.push(tokio::spawn(async move { let mut tick = tokio::time::interval(Duration::from_mins(1)); tick.tick().await; loop { tick.tick().await; let (dirty, need_compact) = { let st = sctx.state.read().await; (st.snap_dirty && sctx.cfg.redb_snapshot_path.is_some(), st.pruned_since_compact >= 16) }; if (dirty || need_compact) && let Some(_wg) = sctx.acquire_write_turn().await { let mut st = sctx.state.write().await; if st.snap_dirty && sctx.cfg.redb_snapshot_path.is_some() && let Ok(p) = persist_hard_state_only(&sctx.cfg, &mut st, true) && p > 0 { sctx.metrics.log_pruned.fetch_add(p, Ordering::Relaxed); }
                if compact_redb_if_needed(&mut st, false) { sctx.metrics.redb_compactions.fetch_add(1, Ordering::Relaxed); } } } })); }
            while !*shutdown_rx.borrow() { if shutdown_rx.changed().await.is_err() { break; } }
            for h in bg { h.abort(); } while ctx.in_flight.load(Ordering::Acquire) > 0 { let _ = tokio::time::timeout(Duration::from_millis(100), ctx.drained.notified()).await; } writer_h.abort();
            let mut st = ctx.state.write().await; if st.snap_dirty && ctx.cfg.redb_snapshot_path.is_some() { let _ = persist_hard_state_only(&ctx.cfg, &mut st, true); }
            Ok::<serde_json::Value, CliError>(serde_json::json!({ "bound": bound, "cluster": &ctx.cl, "served": ctx.cfg.max_requests, "role": st.role.as_str(), "current_term": st.env.hard_state.current_term, "redb_durable": st.db.is_some(), "replicated_peers_ok": st.replicated_peers_ok, "runtime_receipt": rcpt, "non_claims": rcpt.non_claims }))
        });
        rt.shutdown_background(); out
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::Mutex as StdMutex;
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
            compute_reservations: Vec::new(),
            change_requests: Vec::new(),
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
        persist_commit_atomic(
            Some(&db),
            &mut BTreeMap::new(),
            &Cfg::default(),
            PersistBatch {
                force_snap: false,
                projects_dirty: true,
                trace_rec: None,
                cas_blocks: &[],
            },
            &mut env,
        )?;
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
        persist_commit_atomic(
            Some(&db),
            &mut BTreeMap::new(),
            &Cfg::default(),
            PersistBatch {
                force_snap: false,
                projects_dirty: false,
                trace_rec: None,
                cas_blocks: &[],
            },
            &mut env,
        )?;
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

    #[test]
    fn wave28_concurrent_burst_rwlock_and_batched_redb_throughput() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-w28-burst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let (snap_path, db_path) = (dir.join("seed.json"), dir.join("state.redb"));
        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        fs::write(&snap_path, serde_json::to_vec(&seed)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let peer_cfg = valid_fabric_peer_cfg();
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 41,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            role: NodeRole::Leader,
            snapshot_interval: 32,
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "onix-prod"));

        // Warmup request (1 of 41) ensures listener is ready.
        let (wc, wb) = loopback_http_req(addr, "GET", "/v1/health", None, None)?;
        assert_eq!(wc, 200);
        assert!(wb.contains("\"async_runtime\":\"tokio-rwlock-wal\""));

        let t0 = Instant::now();
        let mut workers = Vec::new();
        for i in 0..8usize {
            workers.push(std::thread::spawn(move || -> Result<u16, String> {
                let body = serde_json::to_vec(&serde_json::json!({
                    "holder": format!("w28-writer-{i}@britton-desktop"),
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": format!("unit-{i}") }],
                    "lease_secs": 300,
                    "purpose": format!("wave28 concurrent burst claim {i}")
                }))
                .map_err(|e| e.to_string())?;
                loopback_http_req(addr, "POST", "/v1/claims/acquire", None, Some(&body))
                    .map(|(c, _)| c)
                    .map_err(|e| e.to_string())
            }));
        }
        for _ in 0..32usize {
            workers.push(std::thread::spawn(move || -> Result<u16, String> {
                loopback_http_req(addr, "GET", "/v1/claims", None, None)
                    .map(|(c, _)| c)
                    .map_err(|e| e.to_string())
            }));
        }
        for h in workers {
            let code = h.join().map_err(|_| te("burst worker panicked"))??;
            assert_eq!(code, 200);
        }
        let elapsed_ms = t0.elapsed().as_millis();
        srv.join().map_err(|_| te("burst server panicked"))??;
        assert!(
            elapsed_ms < 10_000,
            "40 concurrent requests took {elapsed_ms}ms"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave28_redb_wal_recovery_and_renewed_claim_hydration_zero_fence_drift() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-w28-wal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let (l_snap, l_db) = (dir.join("l-snap.json"), dir.join("l.redb"));
        let (f_snap, f_db) = (dir.join("f-snap.json"), dir.join("f.redb"));
        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        let seed_bytes = serde_json::to_vec(&seed)?;
        fs::write(&l_snap, &seed_bytes)?;
        fs::write(&f_snap, &seed_bytes)?;

        let p1 = TcpListener::bind("127.0.0.1:0")?;
        let l_addr = p1.local_addr()?;
        drop(p1);
        let p2 = TcpListener::bind("127.0.0.1:0")?;
        let f_addr = p2.local_addr()?;
        drop(p2);

        let peer_cfg = valid_fabric_peer_cfg();
        let f_cfg = FleetServerConfig {
            bind: f_addr.to_string(),
            generation: 1,
            max_requests: 8,
            redb_snapshot_path: Some(f_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(f_db.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.local_node_id_hex.clone()),
            local_node_id: Some(peer_cfg.peer_trust_root_hex.clone()),
            role: NodeRole::Follower,
            snapshot_interval: 32,
            ..FleetServerConfig::default()
        };
        let f_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri.clone()),
            ..LiveEndpoints::default()
        };
        let fh = std::thread::spawn(move || serve_fleet_http(&f_cfg, &f_eps, "onix-prod"));
        assert_eq!(
            loopback_http_req(f_addr, "GET", "/v1/health", None, None)?.0,
            200
        );

        let l_cfg = FleetServerConfig {
            bind: l_addr.to_string(),
            generation: 1,
            max_requests: 6,
            redb_snapshot_path: Some(l_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(l_db.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex.clone()),
            local_node_id: Some(peer_cfg.local_node_id_hex.clone()),
            replication_peers: vec![format!("http://{f_addr}")],
            role: NodeRole::Leader,
            snapshot_interval: 32,
            ..FleetServerConfig::default()
        };
        let l_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri.clone()),
            ..LiveEndpoints::default()
        };
        let lh = std::thread::spawn(move || serve_fleet_http(&l_cfg, &l_eps, "onix-prod"));

        // 1. Acquire claim A.
        let (c1, b1) = loopback_http_req(
            l_addr,
            "POST",
            "/v1/claims/acquire",
            None,
            Some(&serde_json::to_vec(&serde_json::json!({
                "holder": "sess-a@britton-desktop",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "unit-a" }],
                "lease_secs": 300, "purpose": "claim a", "now_secs": 100
            }))?),
        )?;
        assert_eq!(c1, 200, "{b1}");
        let r1: ClaimMutationResponse = serde_json::from_str(&b1)?;
        assert_eq!(r1.replicated_peers_ok, 1);

        // 2. Acquire claim B, then release it (creates ID gap + higher max_claim_id_issued).
        let (c2, b2) = loopback_http_req(
            l_addr,
            "POST",
            "/v1/claims/acquire",
            None,
            Some(&serde_json::to_vec(&serde_json::json!({
                "holder": "sess-b@britton-desktop",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "unit-b" }],
                "lease_secs": 300, "purpose": "claim b", "now_secs": 101
            }))?),
        )?;
        assert_eq!(c2, 200, "{b2}");
        let r2: ClaimMutationResponse = serde_json::from_str(&b2)?;
        assert_eq!(r2.replicated_peers_ok, 1);

        let (c3, b3) = loopback_http_req(
            l_addr,
            "POST",
            "/v1/claims/release",
            None,
            Some(&serde_json::to_vec(&serde_json::json!({
                "claim_id": r2.lease.id.0, "fence": r2.lease.fence
            }))?),
        )?;
        assert_eq!(c3, 200, "{b3}");

        // 3. Renew claim A (bumps fence AFTER claim B was issued).
        let (c4, b4) = loopback_http_req(
            l_addr,
            "POST",
            "/v1/claims/renew",
            None,
            Some(&serde_json::to_vec(&serde_json::json!({
                "claim_id": r1.lease.id.0, "fence": r1.lease.fence, "extra_secs": 300, "now_secs": 105
            }))?),
        )?;
        assert_eq!(c4, 200, "{b4}");
        let r4: ClaimMutationResponse = serde_json::from_str(&b4)?;
        assert_eq!(r4.replicated_peers_ok, 1);

        // 4. Acquire claim C AFTER renewed claim A: previously triggered follower hydration fence drift!
        let (c5, b5) = loopback_http_req(
            l_addr,
            "POST",
            "/v1/claims/acquire",
            None,
            Some(&serde_json::to_vec(&serde_json::json!({
                "holder": "sess-c@britton-desktop",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "unit-c" }],
                "lease_secs": 300, "purpose": "claim c after renewal", "now_secs": 110
            }))?),
        )?;
        assert_eq!(c5, 200, "{b5}");
        let r5: ClaimMutationResponse = serde_json::from_str(&b5)?;
        assert_eq!(
            r5.replicated_peers_ok, 1,
            "follower must accept post-renewal claim without fence drift"
        );

        // 5. Verify WAL-first compaction: before shutdown, l-snap.json is still at seed commit_index 7!
        let mid_snap: RedbRaftSnapshotEnvelope =
            serde_json::from_str(&fs::read_to_string(&l_snap)?)?;
        assert_eq!(
            mid_snap.hard_state.commit_index, 7,
            "WAL-first mode should skip per-write JSON snapshot rewrite before interval 32"
        );

        // 6. Verify leader and follower health match bit-for-bit (exact current_fence & state_digest).
        let (lh_c, lh_b) = loopback_http_req(l_addr, "GET", "/v1/health", None, None)?;
        let (fh_c, fh_b) = loopback_http_req(f_addr, "GET", "/v1/health", None, None)?;
        assert_eq!((lh_c, fh_c), (200, 200));
        let (lj, fj): (serde_json::Value, serde_json::Value) =
            (serde_json::from_str(&lh_b)?, serde_json::from_str(&fh_b)?);
        assert_eq!(lj.get("current_fence"), fj.get("current_fence"));
        assert_eq!(lj.get("state_digest"), fj.get("state_digest"));
        assert_eq!(lj.get("commit_index"), fj.get("commit_index"));

        lh.join().map_err(|_| te("leader panicked"))??;
        fh.join().map_err(|_| te("follower panicked"))??;

        // Simulate crash with stale JSON snapshot overwritten back to seed while Redb WAL has commit 12.
        fs::write(&l_snap, &seed_bytes)?;
        let p3 = TcpListener::bind("127.0.0.1:0")?;
        let r_addr = p3.local_addr()?;
        drop(p3);
        let r_cfg = FleetServerConfig {
            bind: r_addr.to_string(),
            generation: 1,
            max_requests: 1,
            redb_snapshot_path: Some(l_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(l_db.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let r_eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let rh = std::thread::spawn(move || serve_fleet_http(&r_cfg, &r_eps, "onix-prod"));
        let (rc, rb) = loopback_http_req(r_addr, "GET", "/v1/health", None, None)?;
        assert_eq!(rc, 200);
        let rj: serde_json::Value = serde_json::from_str(&rb)?;
        assert_eq!(rj.get("commit_index"), lj.get("commit_index"));
        assert_eq!(rj.get("current_fence"), lj.get("current_fence"));
        assert_eq!(rj.get("state_digest"), lj.get("state_digest"));
        rh.join().map_err(|_| te("reload panicked"))??;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave28_live_push_sse_broadcasts_mutations_without_polling() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-w28-sse-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let (snap_path, db_path) = (dir.join("seed.json"), dir.join("state.redb"));
        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        fs::write(&snap_path, serde_json::to_vec(&seed)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let peer_cfg = valid_fabric_peer_cfg();
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 1,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "onix-prod"));

        // Connect live streaming SSE subscriber.
        let mut sse_sock = None;
        for _ in 0..200 {
            if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                sse_sock = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut sse_sock = sse_sock.ok_or_else(|| te("failed to connect live SSE"))?;
        let _ = sse_sock.set_read_timeout(Some(Duration::from_secs(3)));
        sse_sock.write_all(
            format!("GET /v1/cockpit/events?live=1 HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
        )?;

        // Read initial snapshot SSE frame.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4_096];
        while !String::from_utf8_lossy(&buf).contains("event: preserves_assertion") {
            let n = sse_sock.read(&mut chunk)?;
            assert!(n > 0, "SSE stream closed before initial frame");
            buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
        assert!(String::from_utf8_lossy(&buf).contains("id: 1\n"));

        // Trigger mutation on another socket; streaming subscriber must receive pushed id: 2 frame!
        let acq = serde_json::to_vec(&serde_json::json!({
            "holder": "sse-push@britton-desktop",
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
            "lease_secs": 300,
            "purpose": "verify broadcast SSE push"
        }))?;
        let (code, body) = loopback_http_req(addr, "POST", "/v1/claims/acquire", None, Some(&acq))?;
        assert_eq!(code, 200, "{body}");

        while !String::from_utf8_lossy(&buf).contains("id: 2\n") {
            let n = sse_sock.read(&mut chunk)?;
            assert!(n > 0, "SSE stream closed before pushed mutation frame");
            buf.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
        }
        let stream_txt = String::from_utf8_lossy(&buf);
        assert!(
            stream_txt.contains("content-type: text/event-stream")
                || stream_txt.contains("Content-Type: text/event-stream")
        );
        assert!(stream_txt.contains("id: 2\n"));
        drop(sse_sock);

        srv.join().map_err(|_| te("sse server panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave28_1_loopback_auth_guard_sse_isolation_and_drain_fsm_hydration() -> TestResult {
        // 1. Loopback host check allows loopback and rejects off-host / spoofed domains.
        for ok in [
            "127.0.0.1:8096",
            "localhost:8096",
            "[::1]:8096",
            "127.0.0.2:8096",
        ] {
            assert!(is_loopback_host_port(ok), "{ok} should be loopback");
        }
        for bad in [
            "10.0.0.5:8096",
            "100.108.13.4:8096",
            "evil.example:8096",
            "127.0.0.1.evil.example:8096",
            "localhost.evil.example:8096",
            "",
        ] {
            assert!(!is_loopback_host_port(bad), "{bad} must not be loopback");
        }

        // 2. SdlcDataspaceActor::from_snapshot replays halted host_drain supervision state.
        let mut actor = SdlcDataspaceActor::new("onix-prod", "kiln2-drain", 1)?;
        actor.apply(SdlcCommand::StartDrain(kiln_domain::HostDrainRequest {
            host: "aspen3".to_owned(),
            destination_host: "britton-desktop".to_owned(),
            reason: "wave28.1-audit-drain".to_owned(),
            budget: kiln_domain::FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["vm-1".to_owned()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 1_000,
        }))?;
        actor.apply(SdlcCommand::ObserveDrainStage {
            host: "aspen3".to_owned(),
            stage: kiln_domain::DrainStage::CordonHost,
            status: kiln_domain::DrainStageStatus::Uncertain,
        })?;
        let drain_snap = actor.snapshot();
        let hydrated = SdlcDataspaceActor::from_snapshot(&drain_snap, 0)?;
        assert_eq!(hydrated.snapshot().state_digest, drain_snap.state_digest);
        let rcpt = hydrated
            .last_drain_fsm_receipt("aspen3")
            .ok_or_else(|| te("missing hydrated drain FSM receipt"))?;
        assert_eq!(rcpt.decision, "deny");

        // 3. Dedicated SSE semaphore caps live streams at MAX_LIVE_SSE_CONNS (64) while
        //    leaving /v1/health completely unstarved.
        let dir = std::env::temp_dir().join(format!("kiln2-w281-sse-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let (snap_path, db_path) = (dir.join("seed.json"), dir.join("state.redb"));
        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, "britton-desktop")?;
        fs::write(&snap_path, serde_json::to_vec(&seed)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let peer_cfg = valid_fabric_peer_cfg();
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 1,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "onix-prod"));

        // Open MAX_LIVE_SSE_CONNS (64) live SSE streams and read each header so permit is held.
        let mut held = Vec::with_capacity(MAX_LIVE_SSE_CONNS);
        for idx in 0..MAX_LIVE_SSE_CONNS {
            let mut s = None;
            for _ in 0..200 {
                if let Ok(conn) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
                    s = Some(conn);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let mut sock = s.ok_or_else(|| te("failed to connect SSE slot"))?;
            let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
            sock.write_all(
                format!("GET /v1/events/stream HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
            )?;
            let mut hdr = [0u8; 64];
            let n = sock.read(&mut hdr)?;
            assert!(
                String::from_utf8_lossy(hdr.get(..n).unwrap_or(&[])).starts_with("HTTP/1.1 200"),
                "SSE slot {idx} expected 200"
            );
            held.push(sock);
        }

        // 65th SSE stream fails closed with 503 Service Unavailable.
        let (sse_over_code, sse_over_body) =
            loopback_http_req(addr, "GET", "/v1/events/stream", None, None)?;
        assert_eq!(sse_over_code, 503, "{sse_over_body}");
        assert!(sse_over_body.contains("SSE subscriber limit reached"));

        // Normal HTTP /v1/health still returns 200 (also triggers max_requests=1 clean exit).
        let (hc, hb) = loopback_http_req(addr, "GET", "/v1/health", None, None)?;
        assert_eq!(hc, 200, "{hb}");
        drop(held);

        srv.join().map_err(|_| te("sse-cap server panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave29_pooled_quic_k2r2_projects_elision_keepalive_cache_and_metrics() -> TestResult {
        // 1. Verify K2R2 binary wire framing & legacy JSON fallback decode identically.
        let sample_body = br#"{"term":2,"leader_id":"leader-1","entries":[]}"#;
        let k2r2 = iroh_tx::encode_raft_wire_req("POST", "/v1/raft/append", "since=1", sample_body)
            .map_err(|e| te(&e))?;
        assert!(k2r2.starts_with(iroh_tx::RAFT_WIRE_V2_MAGIC));
        let dec = iroh_tx::decode_raft_wire_req(&k2r2).map_err(|e| te(&e))?;
        assert_eq!(dec.method, "POST");
        assert_eq!(dec.path, "/v1/raft/append");
        assert_eq!(dec.query, "since=1");
        assert_eq!(dec.body, sample_body);
        let legacy = serde_json::to_vec(&iroh_tx::IrohRaftRequest {
            method: "GET".into(),
            path: "/v1/raft/log".into(),
            query: "since=0".into(),
            body: Vec::new(),
        })?;
        let dec_leg = iroh_tx::decode_raft_wire_req(&legacy).map_err(|e| te(&e))?;
        assert_eq!(dec_leg.path, "/v1/raft/log");

        // 2. Spin up a real 2-node Iroh QUIC leader + follower with enrolled projects.
        let dir = std::env::temp_dir().join(format!("kiln2-w29-suite-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let (l_key, f_key) = (dir.join("leader.key"), dir.join("follower.key"));
        let l_sk = iroh_base::SecretKey::from_bytes(&[0x31u8; 32]);
        let f_sk = iroh_base::SecretKey::from_bytes(&[0x42u8; 32]);
        fs::write(&l_key, l_sk.to_bytes())?;
        fs::write(&f_key, f_sk.to_bytes())?;
        let (l_id, f_id) = (l_sk.public().to_string(), f_sk.public().to_string());

        let (l_snap, f_snap) = (dir.join("l-snap.json"), dir.join("f-snap.json"));
        let (l_db, f_db) = (dir.join("l.redb"), dir.join("f.redb"));
        let seed = valid_redb_envelope("onix-prod", 1, 2, 7, &l_id)?;
        fs::write(&l_snap, serde_json::to_vec(&seed)?)?;
        fs::write(&f_snap, serde_json::to_vec(&seed)?)?;

        let pick_tcp = || -> Result<SocketAddr, Box<dyn Error>> {
            let p = TcpListener::bind("127.0.0.1:0")?;
            let a = p.local_addr()?;
            drop(p);
            Ok(a)
        };
        let pick_udp = || -> Result<SocketAddr, Box<dyn Error>> {
            let p = std::net::UdpSocket::bind("127.0.0.1:0")?;
            let a = p.local_addr()?;
            drop(p);
            Ok(a)
        };
        let (l_http, f_http, l_quic, f_quic) = (pick_tcp()?, pick_tcp()?, pick_udp()?, pick_udp()?);

        let f_cfg = FleetServerConfig {
            bind: f_http.to_string(),
            generation: 1,
            max_requests: 2,
            role: NodeRole::Follower,
            redb_snapshot_path: Some(f_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(f_db.to_string_lossy().into_owned()),
            local_node_id: Some(f_id.clone()),
            peer_trust_root: Some(l_id.clone()),
            iroh_secret_key_file: Some(f_key.to_string_lossy().into_owned()),
            iroh_bind: Some(f_quic.to_string()),
            iroh_peers: vec![format!("{l_id}@{l_quic}")],
            iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg::StrictPqOnly,
            ..FleetServerConfig::default()
        };
        let l_cfg = FleetServerConfig {
            bind: l_http.to_string(),
            generation: 1,
            max_requests: 13,
            role: NodeRole::Leader,
            redb_snapshot_path: Some(l_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(l_db.to_string_lossy().into_owned()),
            local_node_id: Some(l_id.clone()),
            peer_trust_root: Some(f_id.clone()),
            iroh_secret_key_file: Some(l_key.to_string_lossy().into_owned()),
            iroh_bind: Some(l_quic.to_string()),
            iroh_peers: vec![format!("{f_id}@{f_quic}")],
            iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg::StrictPqOnly,
            ..FleetServerConfig::default()
        };
        let f_eps = LiveEndpoints::default();
        let l_eps = LiveEndpoints::default();
        let f_srv = std::thread::spawn(move || serve_fleet_http(&f_cfg, &f_eps, "onix-prod"));
        let l_srv = std::thread::spawn(move || serve_fleet_http(&l_cfg, &l_eps, "onix-prod"));

        // Wait for both servers to accept TCP.
        for target in [f_http, l_http] {
            let mut ready = false;
            for _ in 0..200 {
                if TcpStream::connect_timeout(&target, Duration::from_millis(100)).is_ok() {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(ready, "server {target} failed to listen");
        }

        // Request 1 on leader: enroll 3 projects (replicated with full projects).
        let enroll = serde_json::json!({
            "schema_version": "kiln2.projects.v1",
            "projects": [
                { "repo": "OnixResearch/kiln2", "vcs": "pijul+git", "default_branch": "main", "claim_units": ["crates/kiln-cli"] },
                { "repo": "OnixResearch/aspen", "vcs": "git", "default_branch": "molten", "claim_units": ["crates/molten-core"] },
                { "repo": "OnixResearch/lattice", "vcs": "git", "default_branch": "main", "claim_units": ["crates/lattice-core"] }
            ]
        })
        .to_string();
        let (ec, eb) = loopback_http_req(
            l_http,
            "POST",
            "/v1/projects/enroll",
            None,
            Some(enroll.as_bytes()),
        )?;
        assert_eq!(ec, 200, "{eb}");
        let ev: serde_json::Value = serde_json::from_str(&eb)?;
        assert_eq!(ev["replicated_peers_ok"].as_u64(), Some(1));

        // Requests 2..=6 on leader: 5 replicated claim acquires (must reuse pooled QUIC conn + elide unchanged projects!).
        for i in 1..=5 {
            let acq = serde_json::json!({
                "holder": { "session_id": format!("w29-s-{i}"), "host": "local" },
                "purpose": format!("Wave 29 pooled QUIC and projects elision test {i}"),
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": format!("unit-{i}") }],
                "lease_secs": 120
            })
            .to_string();
            let (ac, ab) = loopback_http_req(
                l_http,
                "POST",
                "/v1/claims/acquire",
                None,
                Some(acq.as_bytes()),
            )?;
            assert_eq!(ac, 200, "{ab}");
            let av: serde_json::Value = serde_json::from_str(&ab)?;
            assert_eq!(av["replicated_peers_ok"].as_u64(), Some(1));
        }

        // Requests 7..=11 on leader over ONE single HTTP/1.1 Keep-Alive TCP socket!
        let mut ka_sock = TcpStream::connect_timeout(&l_http, Duration::from_secs(2))?;
        let _ = ka_sock.set_read_timeout(Some(Duration::from_secs(3)));
        let ka_paths = [
            "/v1/health",
            "/v1/health",
            "/v1/projects",
            "/v1/projects",
            "/v1/claims",
        ];
        let mut leader_digest = String::new();
        for (idx, path) in ka_paths.iter().enumerate() {
            let conn_hdr = if idx + 1 == ka_paths.len() {
                "close"
            } else {
                "keep-alive"
            };
            ka_sock.write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {l_http}\r\nConnection: {conn_hdr}\r\n\r\n")
                    .as_bytes(),
            )?;
            let mut raw = Vec::new();
            let mut ch = [0u8; 4096];
            let hdr_end = loop {
                if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
                let n = ka_sock.read(&mut ch)?;
                assert!(n > 0, "unexpected EOF on keep-alive req {idx}");
                raw.extend_from_slice(ch.get(..n).unwrap_or(&[]));
            };
            let head = std::str::from_utf8(raw.get(..hdr_end).unwrap_or(&[]))?;
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
            let clen: usize = head
                .lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse().ok())
                })
                .ok_or_else(|| te("missing Content-Length"))?;
            while raw.len().saturating_sub(hdr_end) < clen {
                let n = ka_sock.read(&mut ch)?;
                assert!(n > 0);
                raw.extend_from_slice(ch.get(..n).unwrap_or(&[]));
            }
            if idx == 0 {
                let hv: serde_json::Value =
                    serde_json::from_slice(raw.get(hdr_end..hdr_end + clen).unwrap_or(&[]))?;
                leader_digest = hv["state_digest"].as_str().unwrap_or("").to_owned();
            }
        }
        drop(ka_sock);

        // Request 12: JSON /v1/metrics verifies QUIC pooling, K2R2 wire savings, projects elision, keep-alive, and ReadViewCache!
        let (mc, mb) = loopback_http_req(l_http, "GET", "/v1/metrics", None, None)?;
        assert_eq!(mc, 200, "{mb}");
        let mv: serde_json::Value = serde_json::from_str(&mb)?;
        assert_eq!(mv["schema"].as_str(), Some(METRICS_SCHEMA));
        assert!(mv["quic_pool"]["pool_connects"].as_u64().unwrap_or(0) >= 1);
        assert!(
            mv["quic_pool"]["pool_hits"].as_u64().unwrap_or(0) >= 5,
            "expected pooled QUIC reuse: {mb}"
        );
        assert!(mv["quic_pool"]["wire_bytes_saved"].as_u64().unwrap_or(0) > 0);
        assert!(
            mv["projects_elided_writes"].as_u64().unwrap_or(0) >= 5,
            "expected projects elision: {mb}"
        );
        assert!(mv["projects_elided_bytes_saved"].as_u64().unwrap_or(0) > 0);
        assert!(
            mv["read_cache_hits"].as_u64().unwrap_or(0) >= 2,
            "expected ReadViewCache hits: {mb}"
        );
        assert!(
            mv["keepalive_reused_reqs"].as_u64().unwrap_or(0) >= 4,
            "expected HTTP keep-alive reuse: {mb}"
        );

        // Request 13: Prometheus text /v1/metrics?format=prometheus (triggers leader clean exit).
        let (pc, pb) =
            loopback_http_req(l_http, "GET", "/v1/metrics?format=prometheus", None, None)?;
        assert_eq!(pc, 200, "{pb}");
        assert!(pb.contains("kiln2_quic_pool_hits_total "));
        assert!(pb.contains("kiln2_projects_elided_writes_total "));

        // Follower requests 1 & 2: verify exact state_digest parity & enrolled_project_count == 3 (projects spliced!).
        let (fhc, fhb) = loopback_http_req(f_http, "GET", "/v1/health", None, None)?;
        assert_eq!(fhc, 200, "{fhb}");
        let fhv: serde_json::Value = serde_json::from_str(&fhb)?;
        assert_eq!(fhv["state_digest"].as_str(), Some(leader_digest.as_str()));
        assert_eq!(fhv["enrolled_project_count"].as_u64(), Some(3));
        assert_eq!(fhv["active_claim_count"].as_u64(), Some(5));
        let (fpc, fpb) = loopback_http_req(f_http, "GET", "/v1/projects", None, None)?;
        assert_eq!(fpc, 200, "{fpb}");
        let fpv: serde_json::Value = serde_json::from_str(&fpb)?;
        assert_eq!(fpv["count"].as_u64(), Some(3));

        l_srv.join().map_err(|_| te("leader panicked"))??;
        f_srv.join().map_err(|_| te("follower panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave31_ext_digest_cache_slim_redb_log_and_http_parser_hardening() -> TestResult {
        // 1. Verify zero-alloc streaming Blake3Hex64::hash_slices matches exact serde_json tuple hashing
        //    across empty, projects-only, projects+forge, and projects+forge+workflows states.
        let (actor, _) = seeded_actor_and_frame("onix-w31")?;
        let base = actor.snapshot().state_digest;
        let mut projects = BTreeMap::new();
        for i in 0..12 {
            let repo = format!("OnixResearch/w31-repo-{i}");
            projects.insert(
                repo.clone(),
                EnrolledProject {
                    repo,
                    vcs: "pijul+git".into(),
                    default_branch: "main".into(),
                    claim_units: vec!["crates/a".into(), "crates/b".into()],
                    cairn_enabled: true,
                    vein_octet_enabled: true,
                    mneme_enabled: true,
                    mantle_native: true,
                    tier: Some("tier-1".into()),
                },
            );
        }
        let forge = vec![VerifiedForgeEvent {
            delivery_id: "deliv-w31-1".into(),
            event: "push".into(),
            repo: "OnixResearch/w31-repo-0".into(),
            action: None,
            pr_number: None,
            head_sha: Some("a".repeat(40)),
            payload_blake3: Blake3Hex64::hash_bytes(b"w31-forge"),
        }];
        let wf = crate::commands::run_train_compile(crate::commands::TrainCompileArgs {
            batch_id: "wave31-batch".into(),
            repo: "OnixResearch/w31-repo-0".into(),
            change_id: "chg-w31".into(),
            revision: "w31rev1".into(),
        })?
        .lattice_workflow;
        let empty_p = BTreeMap::new();
        let tail0 = build_ext_digest_tail(&empty_p, &[], &[], &[])?;
        assert!(tail0.is_empty());
        assert_eq!(effective_digest_with_tail(base, &tail0), base);

        let tail1 = build_ext_digest_tail(&projects, &[], &[], &[])?;
        let exp1 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&(
            &base,
            &projects,
            &Vec::<VerifiedForgeEvent>::new(),
        ))?);
        assert_eq!(effective_digest_with_tail(base, &tail1), exp1);

        let tail2 = build_ext_digest_tail(&projects, &forge, &[], &[])?;
        let exp2 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&base, &projects, &forge))?);
        assert_eq!(effective_digest_with_tail(base, &tail2), exp2);

        let wfs = vec![wf];
        let tail3 = build_ext_digest_tail(&projects, &forge, &wfs, &[])?;
        let exp3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&(&base, &projects, &forge, &wfs))?);
        assert_eq!(effective_digest_with_tail(base, &tail3), exp3);

        // 2. Verify slim REDB_RAFT_LOG_TABLE persistence, rehydration, and boot slimming.
        let dir = std::env::temp_dir().join(format!("kiln2-w31-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let db_path = dir.join("state.redb");
        let db = redb_open_or_create(&db_path.to_string_lossy())?;
        let mut env = valid_redb_envelope("onix-w31", 1, 2, 10, "leader-w31")?;
        env.projects = projects.clone();
        let proot = Blake3Hex64::hash_bytes(&serde_json::to_vec(&env.projects)?).to_hex();
        env.state_roots.insert("projects_root".into(), proot);
        let full_bytes = serde_json::to_vec(&env)?;
        let mut cas_mem = BTreeMap::new();
        // Commit 10 with projects_dirty=true stores full entry; commit 11 with projects_dirty=false stores slim entry!
        let _ = persist_commit_atomic(
            Some(&db),
            &mut cas_mem,
            &Cfg::default(),
            PersistBatch {
                force_snap: false,
                projects_dirty: true,
                trace_rec: None,
                cas_blocks: &[],
            },
            &mut env,
        )?;
        env.hard_state.commit_index = 11;
        env.hard_state.applied_index = 11;
        let _ = persist_commit_atomic(
            Some(&db),
            &mut cas_mem,
            &Cfg::default(),
            PersistBatch {
                force_snap: false,
                projects_dirty: false,
                trace_rec: None,
                cas_blocks: &[],
            },
            &mut env,
        )?;
        let (len10, len11) = {
            let rtx = db.begin_read()?;
            let lt = rtx.open_table(REDB_RAFT_LOG_TABLE)?;
            (
                lt.get(10)?.map_or(0, |g| g.value().len()),
                lt.get(11)?.map_or(0, |g| g.value().len()),
            )
        };
        assert_eq!(len10, full_bytes.len());
        assert!(
            len11 * 2 < full_bytes.len(),
            "expected slim log entry: {len11} vs {}",
            full_bytes.len()
        );
        let rehydrated = redb_read_log_since(Some(&db), &env, 10)?;
        assert_eq!(rehydrated.len(), 1);
        assert_eq!(rehydrated.first().map(|e| &e.projects), Some(&projects));
        let (_p, _s) = redb_slim_and_prune_on_boot(&db, &env)?;

        // 3. Verify HTTP parser rejects Transfer-Encoding (501), conflicting Content-Length (400), and truncated body (400).
        let ln = TcpListener::bind("127.0.0.1:0")?;
        let addr = ln.local_addr()?;
        drop(ln);
        let snap_path = dir.join("snap.json");
        let s_env = valid_redb_envelope("shadow-w31", 1, 2, 10, "leader-w31")?;
        fs::write(&snap_path, serde_json::to_vec(&s_env)?)?;
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 3,
            shadow_readonly: true,
            redb_snapshot_path: Some(snap_path.to_string_lossy().into_owned()),
            ..FleetServerConfig::default()
        };
        let srv = std::thread::spawn(move || {
            serve_fleet_http(&cfg, &LiveEndpoints::default(), "shadow-w31")
        });
        let raw_exchange = |payload: &[u8]| -> Result<String, Box<dyn Error>> {
            for _ in 0..100 {
                if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
                    s.set_read_timeout(Some(Duration::from_secs(2)))?;
                    s.write_all(payload)?;
                    let _ = s.shutdown(std::net::Shutdown::Write);
                    let mut out = String::new();
                    s.read_to_string(&mut out)?;
                    return Ok(out);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(te("connect failed").into())
        };
        let r_te = raw_exchange(b"POST /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")?;
        assert!(r_te.starts_with("HTTP/1.1 501"), "expected 501: {r_te}");
        let r_cl = raw_exchange(b"POST /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{}")?;
        assert!(
            r_cl.starts_with("HTTP/1.1 400"),
            "expected 400 conflicting CL: {r_cl}"
        );
        let r_trunc = raw_exchange(b"POST /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{\"a\":1}")?;
        assert!(
            r_trunc.starts_with("HTTP/1.1 400"),
            "expected 400 truncated body: {r_trunc}"
        );
        srv.join().map_err(|_| te("server panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave32_group_commit_batch_replication_keepalive_client_and_latency_histograms() -> TestResult
    {
        let dir = std::env::temp_dir().join(format!("kiln2-w32-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let (lk_path, fk_path) = (dir.join("leader.key"), dir.join("follower.key"));
        let (lk_bytes, fk_bytes) = ([0x31u8; 32], [0x32u8; 32]);
        fs::write(&lk_path, lk_bytes)?;
        fs::write(&fk_path, fk_bytes)?;
        let l_ep = iroh_base::SecretKey::from_bytes(&lk_bytes)
            .public()
            .to_string();
        let f_ep = iroh_base::SecretKey::from_bytes(&fk_bytes)
            .public()
            .to_string();

        let (l_udp, f_udp) = (
            std::net::UdpSocket::bind("127.0.0.1:0")?,
            std::net::UdpSocket::bind("127.0.0.1:0")?,
        );
        let (l_iroh_addr, f_iroh_addr) = (l_udp.local_addr()?, f_udp.local_addr()?);
        drop((l_udp, f_udp));

        let (l_ln, f_ln) = (
            TcpListener::bind("127.0.0.1:0")?,
            TcpListener::bind("127.0.0.1:0")?,
        );
        let (l_http, f_http) = (l_ln.local_addr()?, f_ln.local_addr()?);
        drop((l_ln, f_ln));

        let (l_snap, f_snap) = (dir.join("leader.json"), dir.join("follower.json"));
        let (l_db, f_db) = (dir.join("leader.redb"), dir.join("follower.redb"));
        let mut seed = valid_redb_envelope("onix-w32", 1, 2, 1, &l_ep)?;
        for i in 0..3 {
            let repo = format!("OnixResearch/w32-p{i}");
            seed.projects.insert(
                repo.clone(),
                EnrolledProject {
                    repo,
                    vcs: "pijul+git".into(),
                    default_branch: "main".into(),
                    claim_units: vec!["crates/a".into()],
                    cairn_enabled: true,
                    vein_octet_enabled: true,
                    mneme_enabled: true,
                    mantle_native: true,
                    tier: None,
                },
            );
        }
        let seed_actor = hydrate_actor_from_envelope(&seed)?;
        let mut seed_eff = seed_actor.snapshot();
        seed_eff.sequence = seed_eff.sequence.saturating_add(seed.ext_sequence);
        seed_eff.state_digest = effective_digest_for(
            &seed_actor,
            &seed.projects,
            &seed.forge_events,
            &seed.compiled_workflows,
            &seed.change_requests,
        )?;
        seed.snapshot = seed_eff;
        seed.snapshot_blake3 = compute_redb_snapshot_blake3(&seed.snapshot)?;
        let sb = serde_json::to_vec(&seed)?;
        fs::write(&l_snap, &sb)?;
        fs::write(&f_snap, &sb)?;

        let f_cfg = FleetServerConfig {
            bind: f_http.to_string(),
            generation: 1,
            max_requests: 2,
            shadow_readonly: false,
            redb_snapshot_path: Some(f_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(f_db.to_string_lossy().into_owned()),
            local_node_id: Some(f_ep.clone()),
            role: NodeRole::Follower,
            iroh_secret_key_file: Some(fk_path.to_string_lossy().into_owned()),
            iroh_bind: Some(f_iroh_addr.to_string()),
            iroh_peers: vec![format!("{l_ep}@{l_iroh_addr}")],
            iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg::StrictPqOnly,
            ..FleetServerConfig::default()
        };
        let f_srv = std::thread::spawn(move || {
            serve_fleet_http(&f_cfg, &LiveEndpoints::default(), "onix-w32")
        });

        std::thread::sleep(Duration::from_millis(120));

        let l_cfg = FleetServerConfig {
            bind: l_http.to_string(),
            generation: 1,
            max_requests: 17,
            shadow_readonly: false,
            redb_snapshot_path: Some(l_snap.to_string_lossy().into_owned()),
            redb_db_path: Some(l_db.to_string_lossy().into_owned()),
            local_node_id: Some(l_ep.clone()),
            role: NodeRole::Leader,
            iroh_secret_key_file: Some(lk_path.to_string_lossy().into_owned()),
            iroh_bind: Some(l_iroh_addr.to_string()),
            iroh_peers: vec![format!("{f_ep}@{f_iroh_addr}")],
            iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg::StrictPqOnly,
            ..FleetServerConfig::default()
        };
        let l_srv = std::thread::spawn(move || {
            serve_fleet_http(&l_cfg, &LiveEndpoints::default(), "onix-w32")
        });

        for _ in 0..100 {
            if TcpStream::connect_timeout(&l_http, Duration::from_millis(20)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let barrier = Arc::new(std::sync::Barrier::new(9));
        let mut threads = Vec::with_capacity(9);
        for i in 0..9usize {
            let b = Arc::clone(&barrier);
            let unit = if i == 8 {
                "crates/w32-u0".to_owned()
            } else {
                format!("crates/w32-u{i}")
            };
            threads.push(std::thread::spawn(move || {
                b.wait();
                let payload = serde_json::to_vec(&serde_json::json!({
                    "holder": { "session_id": format!("w32-s{i}"), "host": "britton-desktop" },
                    "scopes": [{ "target": "OnixResearch/w32-p0", "unit": unit }],
                    "purpose": "wave32 concurrent group commit test",
                    "lease_secs": 300
                }))
                .unwrap_or_default();
                loopback_http_req(l_http, "POST", "/v1/claims/acquire", None, Some(&payload))
                    .map_err(|e| e.to_string())
            }));
        }
        let (mut ok_cnt, mut conflict_cnt) = (0usize, 0usize);
        for th in threads {
            let (code, body) = th.join().map_err(|_| te("worker panicked"))??;
            if code == 200 {
                let v: serde_json::Value = serde_json::from_str(&body)?;
                assert_eq!(v["replicated_peers_ok"].as_u64(), Some(1), "{body}");
                assert_eq!(v["redb_durable"].as_bool(), Some(true), "{body}");
                ok_cnt += 1;
            } else if code == 409 {
                conflict_cnt += 1;
            } else {
                return Err(te(&format!("unexpected status {code}: {body}")).into());
            }
        }
        assert_eq!(ok_cnt, 8, "expected 8 valid writes in concurrent burst");
        assert_eq!(conflict_cnt, 1, "expected 1 conflict in concurrent burst");

        let ep_url = format!("http://{l_http}");
        let mut leader_digest = String::new();
        let (hc0, hb0) = peer_http(&ep_url, "GET", "/v1/health", "", None, MAX_FLEET_HTTP_BYTES)
            .ok_or_else(|| te("peer_http GET failed"))?;
        assert_eq!(hc0, 200, "{hb0}");
        let mut ka_sock = TcpStream::connect(l_http)?;
        ka_sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        let ka_req =
            format!("GET /v1/health HTTP/1.1\r\nHost: {l_http}\r\nConnection: keep-alive\r\n\r\n");
        for _ in 0..5 {
            let (hc, hb_raw, keep) =
                http_exchange_once(&mut ka_sock, ka_req.as_bytes(), None, MAX_FLEET_HTTP_BYTES)
                    .ok_or_else(|| te("keep-alive GET failed"))?;
            assert_eq!(hc, 200);
            assert!(keep, "expected server keep-alive response");
            let hb = String::from_utf8(hb_raw)?;
            let hv: serde_json::Value = serde_json::from_str(&hb)?;
            leader_digest = hv["state_digest"].as_str().unwrap_or("").to_owned();
            assert_eq!(hv["active_claim_count"].as_u64(), Some(8));
        }
        drop(ka_sock);

        let (mc, mb) = loopback_http_req(l_http, "GET", "/v1/metrics", None, None)?;
        assert_eq!(mc, 200, "{mb}");
        let mv: serde_json::Value = serde_json::from_str(&mb)?;
        assert_eq!(mv["write_commits_total"].as_u64(), Some(8), "{mb}");
        assert!(
            mv["write_batch_max"].as_u64().unwrap_or(0) >= 2,
            "expected group-commit batching >= 2: {mb}"
        );
        assert!(
            mv["write_batches_total"].as_u64().unwrap_or(99) < 8,
            "expected fewer batches than 8 writes: {mb}"
        );
        assert!(
            mv["write_latency_us"]["samples"].as_u64().unwrap_or(0) >= 1,
            "{mb}"
        );
        assert!(
            mv["repl_latency_us"]["samples"].as_u64().unwrap_or(0) >= 1,
            "{mb}"
        );
        assert!(
            mv["keepalive_reused_reqs"].as_u64().unwrap_or(0) >= 4,
            "expected peer_http keep-alive reuse: {mb}"
        );

        let (pc, pb) =
            loopback_http_req(l_http, "GET", "/v1/metrics?format=prometheus", None, None)?;
        assert_eq!(pc, 200, "{pb}");
        assert!(pb.contains("kiln2_write_batches_total "));
        assert!(pb.contains("kiln2_write_batch_max "));
        assert!(pb.contains("kiln2_write_latency_p50_microseconds "));

        let (fhc, fhb) = loopback_http_req(f_http, "GET", "/v1/health", None, None)?;
        assert_eq!(fhc, 200, "{fhb}");
        let fhv: serde_json::Value = serde_json::from_str(&fhb)?;
        assert_eq!(fhv["state_digest"].as_str(), Some(leader_digest.as_str()));
        assert_eq!(fhv["active_claim_count"].as_u64(), Some(8));
        let (fmc, fmb) = loopback_http_req(f_http, "GET", "/v1/metrics", None, None)?;
        assert_eq!(fmc, 200, "{fmb}");
        let fmv: serde_json::Value = serde_json::from_str(&fmb)?;
        assert!(
            fmv["write_batch_max"].as_u64().unwrap_or(0) >= 2,
            "expected follower single-tx batch apply >= 2: {fmb}"
        );

        l_srv.join().map_err(|_| te("leader panicked"))??;
        f_srv.join().map_err(|_| te("follower panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave33_aspen_native_multiraft_prolly_fabric_vault_uds_and_evidence() -> TestResult {
        use aspen_sdk::{DEFAULT_DECODE_LIMITS, PreservesCodec, decode_canonical_bytes};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = std::env::temp_dir().join(format!(
            "kiln2-w33-aspen-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        let snap = dir.join("seed.json");
        let db = dir.join("state.redb");
        let uds = dir.join("kiln2.sock");
        let seed = valid_redb_envelope("onix-prod", 1, 1, 7, "node-a")?;
        fs::write(&snap, serde_json::to_vec(&seed)?)?;
        let http_addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let peer_cfg = valid_fabric_peer_cfg();
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };

        let cfg = FleetServerConfig {
            bind: http_addr.to_string(),
            generation: 1,
            max_requests: 10,
            redb_snapshot_path: Some(snap.to_string_lossy().into_owned()),
            redb_db_path: Some(db.to_string_lossy().into_owned()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            unix_bind: Some(uds.to_string_lossy().into_owned()),
            vault_url: Some("http://127.0.0.1:1".to_owned()),
            ..FleetServerConfig::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "onix-prod"));

        // 1. /v1/health exposes MultiRaftNodeHost (4 groups), Prolly root, Preserves encoding, Fabric world.
        let mut health = serde_json::Value::Null;
        for _ in 0..100 {
            if let Ok((200, b)) = loopback_http_req(http_addr, "GET", "/v1/health", None, None) {
                health = serde_json::from_str(&b)?;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            health["multiraft_runtime"].as_str(),
            Some("molten-raft-runtime")
        );
        assert_eq!(health["multiraft_groups"].as_u64(), Some(4));
        assert_eq!(health["multiraft_pq_kex"].as_bool(), Some(true));
        assert_eq!(
            health["dataspace_encoding"].as_str(),
            Some("preserves-packed-canonical-v1")
        );
        assert_eq!(
            health["fabric_component"].as_str(),
            Some("aspen:fabric@1.0.0")
        );
        assert!(
            health["prolly_root"]
                .as_str()
                .unwrap_or("")
                .starts_with("blake3:")
        );

        // 2. /v1/state/preserves returns valid canonical packed Preserves bytes + X-Kiln2-Prolly-Root.
        let mut s = TcpStream::connect(http_addr)?;
        s.write_all(
            b"GET /v1/state/preserves HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw)?;
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| te("bad http"))?;
        let head = std::str::from_utf8(raw.get(..sep).unwrap_or(&[]))?;
        assert!(
            head.contains("200 OK")
                && head.contains("application/vnd.preserves.packed")
                && head.contains("X-Kiln2-Prolly-Root: blake3:")
        );
        let body = raw.get(sep + 4..).unwrap_or(&[]);
        let decoded =
            decode_canonical_bytes(body, &DEFAULT_DECODE_LIMITS).map_err(|e| te(&e.to_string()))?;
        assert!(matches!(decoded, aspen_sdk::PackedValue::Record(_)));

        // 3. /v1/fabric/descriptor + /v1/fabric/invoke via canonical packed Preserves.
        let (dc, db_str) =
            loopback_http_req(http_addr, "GET", "/v1/fabric/descriptor", None, None)?;
        assert_eq!(dc, 200, "{db_str}");
        let dv: serde_json::Value = serde_json::from_str(&db_str)?;
        assert_eq!(dv["wit_package"].as_str(), Some("aspen:fabric@1.0.0"));
        assert_eq!(dv["wasi_forbidden"].as_bool(), Some(true));

        let freq = asp::KilnFabricRequest::Status.to_canonical_bytes();
        let mut s2 = TcpStream::connect(http_addr)?;
        s2.write_all(format!("POST /v1/fabric/invoke HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/vnd.preserves.packed\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", freq.len()).as_bytes())?;
        s2.write_all(&freq)?;
        let mut raw2 = Vec::new();
        s2.read_to_end(&mut raw2)?;
        let sep2 = raw2
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| te("bad http2"))?;
        let reply = asp::KilnFabricReply::from_canonical_bytes(raw2.get(sep2 + 4..).unwrap_or(&[]))
            .map_err(|e| te(&e.to_string()))?;
        assert_eq!(reply.kind, "status");
        assert!(reply.prolly_root.starts_with("blake3:"));

        // 4. Unix domain socket listener serves HTTP cleanly (zero std::os::unix!).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let uds_resp: String = rt.block_on(async {
            let mut us = tokio::net::UnixStream::connect(&uds).await?;
            us.write_all(
                b"GET /v1/vault/status HTTP/1.1\r\nHost: kiln2\r\nConnection: close\r\n\r\n",
            )
            .await?;
            let mut out = Vec::new();
            us.read_to_end(&mut out).await?;
            Ok::<String, std::io::Error>(String::from_utf8_lossy(&out).into_owned())
        })?;
        assert!(uds_resp.contains("200 OK") && uds_resp.contains("\"unix_bind\""));

        // 5. /v1/compute/reserve fails closed on invalid pool format.
        let (cc, cb) = loopback_http_req(
            http_addr,
            "POST",
            "/v1/compute/reserve",
            None,
            Some(br#"{"view":"view:host-cpu-ram","pools":["badpool"]}"#),
        )?;
        assert_eq!(cc, 400, "{cb}");

        // 6. Real claim write -> Flight Recorder exports & verifies Aspen canonical packed-Preserves evidence digest.
        let (ac, ab) = loopback_http_req(
            http_addr,
            "POST",
            "/v1/claims/acquire",
            None,
            Some(br#"{"holder":{"session_id":"w33-test","host":"britton-desktop"},"scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}],"lease_secs":300,"purpose":"wave 33 flight recorder turn"}"#),
        )?;
        assert_eq!(ac, 200, "{ab}");
        let (tc, tb) = loopback_http_req(http_addr, "GET", "/v1/trace/export", None, None)?;
        assert_eq!(tc, 200, "{tb}");
        let mut cap: serde_json::Value = serde_json::from_str(&tb)?;
        assert_eq!(
            cap["evidence_schema"].as_str(),
            Some(asp::ASPEN_EVIDENCE_SCHEMA)
        );
        assert!(
            cap["preserves_evidence_digest"]
                .as_str()
                .unwrap_or("")
                .starts_with("b3:")
        );
        let (rc, rb) = loopback_http_req(
            http_addr,
            "POST",
            "/v1/trace/replay",
            None,
            Some(tb.as_bytes()),
        )?;
        assert_eq!(rc, 200, "{rb}");
        let rv: serde_json::Value = serde_json::from_str(&rb)?;
        assert_eq!(rv["preserves_evidence_valid"].as_bool(), Some(true));
        assert_eq!(rv["ok"].as_bool(), Some(true));
        // Tampered preserves_evidence_digest must fail closed.
        cap["preserves_evidence_digest"] = serde_json::json!(
            "b3:0000000000000000000000000000000000000000000000000000000000000000"
        );
        let tampered = cap.to_string();
        let (rc2, rb2) = loopback_http_req(
            http_addr,
            "POST",
            "/v1/trace/replay",
            None,
            Some(tampered.as_bytes()),
        )?;
        assert_eq!(rc2, 200, "{rb2}");
        let rv2: serde_json::Value = serde_json::from_str(&rb2)?;
        assert_eq!(rv2["preserves_evidence_valid"].as_bool(), Some(false));
        assert_eq!(rv2["ok"].as_bool(), Some(false));

        srv.join().map_err(|_| te("w33 server panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave34_native_multiraft_prolly_sync_wasm_audit_signed_cap_and_inprocess_compute()
    -> TestResult {
        use ed25519_dalek::{Signer as _, SigningKey};
        let dir = std::env::temp_dir().join(format!(
            "kiln2-w34-aspen-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir)?;
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let pk_hex: String = sk
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pk_file = dir.join("cap-pubkeys.json");
        fs::write(&pk_file, serde_json::json!([pk_hex]).to_string())?;
        let ticket_file = dir.join("live-ticket.preserves");
        fs::write(
            &ticket_file,
            b"<live-ticket \"iroh://test-node@127.0.0.1:9444\">",
        )?;

        let snap_path = dir.join("seed-snap.json");
        let seed_actor = SdlcDataspaceActor::new("onix-w34", "w34-leader", 1)?;
        let seed_snap = seed_actor.snapshot();
        let seed_env = RedbRaftSnapshotEnvelope {
            schema: MOLTEN_RAFT_RUNTIME_SCHEMA.to_owned(),
            cluster_id: "onix-w34".to_owned(),
            generation: 1,
            leader_node_id: "w34-leader".to_owned(),
            hard_state: RedbHardState {
                term: 1,
                voted_for: None,
                commit_index: 1,
                applied_index: 1,
                prevote_enabled: true,
                transfer_leadership_supported: true,
                storage_backend: RaftStorageBackend::Redb,
                quorum: QuorumStatus::Healthy,
                current_term: 1,
                leader_id: Some("w34-leader".to_owned()),
                leader_lease_until_ms: 0,
            },
            log_digest: Blake3Hex64::hash_bytes(b"w34-seed-log"),
            snapshot_blake3: compute_redb_snapshot_blake3(&seed_snap)?,
            snapshot: seed_snap,
            non_claims: vec![RUNTIME_NC.to_owned()],
            projects: BTreeMap::new(),
            forge_events: Vec::new(),
            compiled_workflows: Vec::new(),
            ext_sequence: 0,
            max_claim_id_issued: 0,
            state_roots: BTreeMap::new(),
            last_trace_turn: None,
            compute_reservations: Vec::new(),
            change_requests: Vec::new(),
        };
        fs::write(&snap_path, serde_json::to_vec(&seed_env)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let http_addr = probe.local_addr()?;
        drop(probe);
        let peer_cfg = valid_fabric_peer_cfg();
        let cfg = FleetServerConfig {
            bind: http_addr.to_string(),
            generation: 1,
            max_requests: 11,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            redb_db_path: Some(dir.join("state.redb").display().to_string()),
            peer_trust_root: Some(peer_cfg.peer_trust_root_hex),
            local_node_id: Some(peer_cfg.local_node_id_hex),
            local_write_token_file: Some(dir.join("missing.tok").display().to_string()),
            capability_pubkey_file: Some(pk_file.display().to_string()),
            fabric_ticket_path: Some(ticket_file.display().to_string()),
            compute_state_root: Some(dir.join("compute").display().to_string()),
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints {
            fabric_peer: Some(peer_cfg.peer_uri),
            ..LiveEndpoints::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "onix-w34"));
        for _ in 0..80 {
            if TcpStream::connect_timeout(&http_addr, Duration::from_millis(50)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        // Helper to build standard base64 for test payload
        fn enc_b64(bytes: &[u8]) -> String {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for ch in bytes.chunks(3) {
                let b0 = ch.first().copied().unwrap_or(0);
                let b1 = ch.get(1).copied().unwrap_or(0);
                let b2 = ch.get(2).copied().unwrap_or(0);
                let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
                out.push(char::from(T[((n >> 18) & 63) as usize]));
                out.push(char::from(T[((n >> 12) & 63) as usize]));
                out.push(if ch.len() > 1 {
                    char::from(T[((n >> 6) & 63) as usize])
                } else {
                    '='
                });
                out.push(if ch.len() > 2 {
                    char::from(T[(n & 63) as usize])
                } else {
                    '='
                });
            }
            out
        }
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let payload = format!("onix-w34|agent-w34|kiln2:write|{}|nonce-1", now_secs + 600);
        let sig = sk.sign(payload.as_bytes());
        let sig_hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        let good_cap = format!("aspen.cap.v1:{}.{sig_hex}", enc_b64(payload.as_bytes()));
        let bad_cap = format!(
            "aspen.cap.v1:{}.{}",
            enc_b64(payload.as_bytes()),
            "00".repeat(64)
        );

        // 1. Forged Ed25519 capability fails closed with 401.
        let mut s_bad = TcpStream::connect(http_addr)?;
        let req_bad = format!(
            "POST /v1/claims/acquire HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {bad_cap}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        s_bad.write_all(req_bad.as_bytes())?;
        let mut rb = String::new();
        s_bad.read_to_string(&mut rb)?;
        assert!(rb.starts_with("HTTP/1.1 401"), "{rb}");

        // 2. Signed Ed25519 + molten-capability-authority-core capability succeeds!
        let claim_body = br#"{"holder":{"session_id":"w34-cap","host":"britton-desktop"},"scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}],"lease_secs":300,"purpose":"wave 34 signed capability test"}"#;
        let mut s_ok = TcpStream::connect(http_addr)?;
        let req_ok = format!(
            "POST /v1/claims/acquire HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {good_cap}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            claim_body.len()
        );
        s_ok.write_all(req_ok.as_bytes())?;
        s_ok.write_all(claim_body)?;
        let mut ro = String::new();
        s_ok.read_to_string(&mut ro)?;
        assert!(ro.starts_with("HTTP/1.1 200"), "{ro}");

        // 3. Atomic prolly_root parity across /v1/health, /v1/cas/roots, and /v1/prolly/diff AFTER write!
        let (hc, hb) = loopback_http_req(http_addr, "GET", "/v1/health", None, None)?;
        assert_eq!(hc, 200);
        let hv: serde_json::Value = serde_json::from_str(&hb)?;
        let (cc, cb) = loopback_http_req(http_addr, "GET", "/v1/cas/roots", None, None)?;
        assert_eq!(cc, 200);
        let cv: serde_json::Value = serde_json::from_str(&cb)?;
        assert_eq!(hv["prolly_root"], cv["prolly_root"]);
        assert_eq!(hv["fabric_ticket_live"].as_bool(), Some(true));
        assert_eq!(
            hv["compute_engine"].as_str(),
            Some("molten-core::compute_capacity")
        );
        assert!(hv["multiraft_proposed_ops"].as_u64().unwrap_or(0) >= 1);

        let cur_pr = hv["prolly_root"].as_str().unwrap_or("");
        let (dc, db) = loopback_http_req(
            http_addr,
            "GET",
            &format!("/v1/prolly/diff?since={cur_pr}"),
            None,
            None,
        )?;
        assert_eq!(dc, 200);
        let dv: serde_json::Value = serde_json::from_str(&db)?;
        assert_eq!(dv["unchanged"].as_bool(), Some(true));
        assert_eq!(dv["block_hashes"].as_array().map(Vec::len), Some(0));

        // 4. /v1/multiraft/status reports 4 groups + proposed_ops >= 1.
        let (mc, mb) = loopback_http_req(http_addr, "GET", "/v1/multiraft/status", None, None)?;
        assert_eq!(mc, 200);
        let mv: serde_json::Value = serde_json::from_str(&mb)?;
        assert_eq!(mv["group_count"].as_u64(), Some(4));
        assert!(mv["proposed_ops"].as_u64().unwrap_or(0) >= 1);

        // 5. /v1/fabric/assertions returns packed Preserves + /v1/fabric/descriptor exposes live_fabric_ticket.
        let (fc, fb) = loopback_http_req(http_addr, "GET", "/v1/fabric/descriptor", None, None)?;
        assert_eq!(fc, 200);
        let fv: serde_json::Value = serde_json::from_str(&fb)?;
        assert_eq!(fv["live_fabric_ticket"]["live"].as_bool(), Some(true));
        let mut s_asrt = TcpStream::connect(http_addr)?;
        s_asrt.write_all(
            b"GET /v1/fabric/assertions HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )?;
        let mut raw_asrt = Vec::new();
        s_asrt.read_to_end(&mut raw_asrt)?;
        assert!(raw_asrt.starts_with(b"HTTP/1.1 200 OK"));
        assert!(
            raw_asrt
                .windows(35)
                .any(|w| w == b"kiln2.aspen.dataspace-assertions.v1")
        );

        // 6. In-process molten-core::compute_capacity reservation (0 subprocesses!) via signed capability.
        let res_body = br#"{"view":"view:host-cpu-ram","pools":["pool:host-ram=1048576"],"consumer":"w34-inproc","ttl_secs":15}"#;
        let mut s_res = TcpStream::connect(http_addr)?;
        let req_res = format!(
            "POST /v1/compute/reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {good_cap}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            res_body.len()
        );
        s_res.write_all(req_res.as_bytes())?;
        s_res.write_all(res_body)?;
        let mut rr = String::new();
        s_res.read_to_string(&mut rr)?;
        assert!(rr.starts_with("HTTP/1.1 200"), "{rr}");
        assert!(
            rr.contains("\"subprocess_invocations\":0")
                && rr.contains("molten-core::compute_capacity")
        );

        // 7. Unknown pool fails closed with 409 in-process.
        let bad_res_body = br#"{"view":"view:host-cpu-ram","pools":["pool:nonexistent=1"],"consumer":"w34-inproc","ttl_secs":15}"#;
        let mut s_res2 = TcpStream::connect(http_addr)?;
        let req_res2 = format!(
            "POST /v1/compute/reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {good_cap}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            bad_res_body.len()
        );
        s_res2.write_all(req_res2.as_bytes())?;
        s_res2.write_all(bad_res_body)?;
        let mut rr2 = String::new();
        s_res2.read_to_string(&mut rr2)?;
        assert!(rr2.starts_with("HTTP/1.1 409"), "{rr2}");

        // 8. Zero-WASI WASM binary verifier accepts clean wasm32 module & rejects wasi_snapshot_preview1.
        let clean_wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let audit = asp::verify_wasm_zero_wasi(&clean_wasm).map_err(te)?;
        assert_eq!(audit.wasi_imports, 0);
        let wasi_wasm = [
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
            0x02, 0x1e, 0x01, // import section, len 30, count 1
            0x16, b'w', b'a', b's', b'i', b'_', b's', b'n', b'a', b'p', b's', b'h', b'o', b't',
            b'_', b'p', b'r', b'e', b'v', b'i', b'e', b'w', b'1', 0x03, b'f', b'o', b'o', 0x00,
            0x00,
        ];
        assert!(asp::verify_wasm_zero_wasi(&wasi_wasm).is_err());

        // Drain final 1 request so server exits cleanly (max_requests=10)
        let _ = loopback_http_req(http_addr, "GET", "/v1/vault/status", None, None)?;
        srv.join().map_err(|_| te("w34 server panicked"))??;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave35_live_multiraft_election_commit_cap_mint_actor_wasm_and_live_offers() -> TestResult {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let dir = std::env::temp_dir().join(format!(
            "kiln2-w35-e2e-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir)?;

        // Prepare Ed25519 signing seed, pubkeys file, clean zero-WASI wasm, live ticket, and compute offer.
        let seed_path = dir.join("cap-signer.key");
        let seed = [0x42u8; 32];
        fs::write(&seed_path, seed)?;
        let minted = vault::run_cap_mint(
            &vault::CapMintArgs {
                signing_key_file: seed_path.display().to_string(),
                holder: "w35-agent".into(),
                scope: "kiln2:write".into(),
                ttl_secs: 300,
                nonce: Some("w35-nonce-1".into()),
            },
            "w35-cluster",
        )?;
        let cap_tok = minted["token"]
            .as_str()
            .ok_or_else(|| te("missing minted token"))?
            .to_owned();
        let pk_hex = minted["verifying_key_hex"]
            .as_str()
            .ok_or_else(|| te("missing pk"))?;
        let pubkeys_file = dir.join("pubkeys.json");
        fs::write(
            &pubkeys_file,
            format!(r#"{{"ed25519_public_keys":["{pk_hex}"]}}"#),
        )?;

        // Reject empty 8-byte stub; stage valid >=128-byte, >=2-export zero-WASI module.
        assert!(
            asp::verify_wasm_actor_component(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])
                .is_err()
        );
        let mut valid_wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // wasm header
            7, 13, 2, 3, b'm', b'e', b'm', 2, 0, 3, b'r', b'u', b'n', 0, 0, // 2 exports
            0, 120, 4, b'k', b'i', b'l', b'n', // custom section
        ];
        valid_wasm.resize(8 + 15 + 2 + 120, 0u8);
        let wasm_file = dir.join("kiln_aspen_actors.wasm");
        fs::write(&wasm_file, &valid_wasm)?;

        let my_uid = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (a, _b) = tokio::net::UnixStream::pair()?;
                Ok::<u32, std::io::Error>(a.peer_cred()?.uid())
            })?;
        let leader_uds = dir.join("leader.sock");

        let ticket_file = dir.join("live-ticket.preserves");
        fs::write(
            &ticket_file,
            r#"<node-control-live-ticket-v1 <live <endpoint-id "iroh:aaaa1111"> <topic "node-control">>>"#,
        )?;

        let offer_file = dir.join("compute-offer.v1.json");
        fs::write(
            &offer_file,
            r#"{"schema":"molten.compute.offer.v1","host_id":"w35-host","revision":1,"topology_generation":1,"observed_at_ms":1000,"accelerators":[{"device_id":"amd-gpu-0","kind":"amd_rocm_gpu","vram_total_mib":33004,"vram_used_mib":29}]}"#,
        )?;

        let tok_file = dir.join("write.token");
        fs::write(&tok_file, "w35-fallback-token-0123456789")?;

        let (node_a, node_b) = (
            Blake3Hex64::hash_bytes(b"w35-node-a").to_hex(),
            Blake3Hex64::hash_bytes(b"w35-node-b").to_hex(),
        );
        let snap_leader = dir.join("leader.snap.json");
        let snap_follower = dir.join("follower.snap.json");
        let env = valid_redb_envelope("w35-cluster", 1, 1, 1, &node_a)?;
        fs::write(&snap_leader, serde_json::to_vec(&env)?)?;
        fs::write(&snap_follower, serde_json::to_vec(&env)?)?;

        let reserve_port = || -> Result<SocketAddr, Box<dyn Error>> {
            let l = TcpListener::bind("127.0.0.1:0")?;
            let a = l.local_addr()?;
            drop(l);
            Ok(a)
        };
        let leader_addr = reserve_port()?;
        let follower_addr = reserve_port()?;

        let eps_f = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_a}@192.168.1.10:9444")),
            authority_response_path: None,
        };
        let eps_l = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_b}@192.168.1.11:9444")),
            authority_response_path: None,
        };

        let follower_cfg = FleetServerConfig {
            bind: follower_addr.to_string(),
            generation: 1,
            max_requests: 0,
            redb_snapshot_path: Some(snap_follower.display().to_string()),
            redb_db_path: Some(dir.join("follower.redb").display().to_string()),
            peer_trust_root: Some(node_a.clone()),
            local_node_id: Some(node_b.clone()),
            role: NodeRole::Follower,
            ..FleetServerConfig::default()
        };
        let leader_cfg = FleetServerConfig {
            bind: leader_addr.to_string(),
            generation: 1,
            max_requests: 0,
            redb_snapshot_path: Some(snap_leader.display().to_string()),
            redb_db_path: Some(dir.join("leader.redb").display().to_string()),
            peer_trust_root: Some(node_b),
            local_node_id: Some(node_a),
            replication_peers: vec![format!("http://{follower_addr}")],
            local_write_token_file: Some(tok_file.display().to_string()),
            capability_pubkey_file: Some(pubkeys_file.display().to_string()),
            fabric_ticket_path: Some(ticket_file.display().to_string()),
            actor_wasm_path: Some(wasm_file.display().to_string()),
            compute_offer_path: Some(offer_file.display().to_string()),
            unix_bind: Some(leader_uds.display().to_string()),
            uds_allow_uids: vec![my_uid],
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };

        let f_srv =
            std::thread::spawn(move || serve_fleet_http(&follower_cfg, &eps_f, "w35-cluster"));
        let l_srv =
            std::thread::spawn(move || serve_fleet_http(&leader_cfg, &eps_l, "w35-cluster"));
        for addr in [follower_addr, leader_addr] {
            let mut ready = false;
            for _ in 0..80 {
                if TcpStream::connect(addr).is_ok() {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            if !ready {
                if f_srv.is_finished() {
                    let r = f_srv.join();
                    return Err(te(&format!("follower exited early: {r:?}")).into());
                }
                if l_srv.is_finished() {
                    let r = l_srv.join();
                    return Err(te(&format!("leader exited early: {r:?}")).into());
                }
                return Err(te(&format!("server {addr} failed to start")).into());
            }
        }

        // 1. Trigger Multi-Raft election & heartbeat commit across leader <-> follower.
        let mut s_tick = TcpStream::connect(leader_addr)?;
        s_tick.write_all(
            format!(
                "POST /v1/multiraft/tick HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {cap_tok}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )?;
        let mut tick_raw = String::new();
        s_tick.read_to_string(&mut tick_raw)?;
        assert!(tick_raw.starts_with("HTTP/1.1 200"), "{tick_raw}");
        let tick_json: serde_json::Value =
            serde_json::from_str(tick_raw.split_once("\r\n\r\n").ok_or_else(|| te("hdr"))?.1)?;
        let groups = tick_json["status"]["groups"]
            .as_array()
            .ok_or_else(|| te("groups"))?;
        assert_eq!(groups.len(), 4);
        assert!(
            groups.iter().all(|g| g["role"] == "leader"
                && g["current_term"].as_u64().unwrap_or(0) >= 1
                && g["commit_index"].as_u64().unwrap_or(0) >= 1),
            "all 4 Multi-Raft partitions must elect leader and commit: {tick_json}"
        );

        // Follower Multi-Raft status must also show term >= 1 and commit_index >= 1!
        let (fc, fb) = loopback_http_req(follower_addr, "GET", "/v1/multiraft/status", None, None)?;
        assert_eq!(fc, 200);
        let fj: serde_json::Value = serde_json::from_str(&fb)?;
        let fgroups = fj["groups"].as_array().ok_or_else(|| te("fgroups"))?;
        assert!(
            fgroups
                .iter()
                .all(|g| g["current_term"].as_u64().unwrap_or(0) >= 1
                    && g["commit_index"].as_u64().unwrap_or(0) >= 1),
            "follower Multi-Raft groups must commit: {fj}"
        );

        // 2. Verify parsed live fabric ticket + verified zero-WASI actor wasm on /v1/fabric/descriptor.
        let (dc, db) = loopback_http_req(leader_addr, "GET", "/v1/fabric/descriptor", None, None)?;
        assert_eq!(dc, 200);
        let dj: serde_json::Value = serde_json::from_str(&db)?;
        assert_eq!(dj["live_fabric_ticket"]["endpoint_id"], "iroh:aaaa1111");
        assert_eq!(dj["live_fabric_ticket"]["topic"], "node-control");
        assert_eq!(dj["actor_wasm"]["zero_wasi_verified"], true);
        assert_eq!(dj["actor_wasm"]["wasi_imports"], 0);

        // 3. Verify live compute offer vram_total_mib parsing (33004 MiB) + durable reservation in redb.
        let (oc, ob) = loopback_http_req(leader_addr, "GET", "/v1/compute/offers", None, None)?;
        assert_eq!(oc, 200);
        let oj: serde_json::Value = serde_json::from_str(&ob)?;
        let amd_pool = oj["pools"]
            .as_array()
            .and_then(|arr| arr.iter().find(|p| p["id"] == "pool:amd-gpu-0-memory"))
            .ok_or_else(|| te("missing amd-gpu-0 pool"))?;
        assert_eq!(amd_pool["total"], 33_004u64 * 1_048_576);

        let res_body = br#"{"view":"view:amd-gpu-0","pools":["pool:amd-gpu-0-memory=1048576"],"consumer":"w35-gpu","ttl_secs":120}"#;
        let mut s_res = TcpStream::connect(leader_addr)?;
        s_res.write_all(
            format!(
                "POST /v1/compute/reserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Capability {cap_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                res_body.len()
            )
            .as_bytes(),
        )?;
        s_res.write_all(res_body)?;
        let mut rr = String::new();
        s_res.read_to_string(&mut rr)?;
        assert!(rr.starts_with("HTTP/1.1 200"), "{rr}");
        let rj: serde_json::Value =
            serde_json::from_str(rr.split_once("\r\n\r\n").ok_or_else(|| te("hdr"))?.1)?;
        assert_eq!(rj["redb_durable"], true);
        assert_eq!(rj["subprocess_invocations"], 0);
        assert_eq!(rj["replicated_peers_ok"], 1);

        let (oc2, ob2) = loopback_http_req(leader_addr, "GET", "/v1/compute/offers", None, None)?;
        assert_eq!(oc2, 200);
        let oj2: serde_json::Value = serde_json::from_str(&ob2)?;
        assert_eq!(
            oj2["persisted_reservations"].as_array().map_or(0, Vec::len),
            1
        );

        // Follower must receive the replicated compute reservation in its offers & health!
        let (foc, fob) = loopback_http_req(follower_addr, "GET", "/v1/compute/offers", None, None)?;
        assert_eq!(foc, 200);
        let foj: serde_json::Value = serde_json::from_str(&fob)?;
        assert_eq!(
            foj["persisted_reservations"].as_array().map_or(0, Vec::len),
            1,
            "follower must replicate persisted compute reservations: {foj}"
        );

        // 4. Verify `kiln2 uds-req` works over SO_PEERCRED UDS with ZERO Bearer/Capability token!
        let uds_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: leader_uds.display().to_string(),
            method: "POST".into(),
            path: "/v1/claims/acquire".into(),
            body: Some(
                r#"{"holder":{"session_id":"uds-agent","host":"w36"},"scopes":[{"target":"OnixResearch/kiln2","unit":"scripts"}],"purpose":"wave36 uds peercred test","lease_secs":60}"#
                    .into(),
            ),
        })?;
        assert_eq!(
            uds_res["status"], 200,
            "UDS SO_PEERCRED claim must succeed: {uds_res}"
        );
        assert!(
            uds_res["body"]["lease"]["id"].is_string(),
            "UDS claim response must include lease.id: {uds_res}"
        );

        // 5. Verify MCP stdio proxy uses UDS SO_PEERCRED for live claim writes (zero Bearer token).
        let mut mcp_st = crate::mcp::McpServerState::new(
            "w35-cluster",
            crate::mcp::McpTrustDomain::DevEphemeral,
            1,
        )?;
        mcp_st.live_endpoint = Some(format!("http://{leader_addr}"));
        mcp_st.live_uds_socket = Some(leader_uds.display().to_string());
        let mcp_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kiln2_claim_acquire","arguments":{"holder":{"session_id":"mcp-uds-agent","host":"w37"},"scopes":[{"target":"OnixResearch/kiln2","unit":"docs"}],"purpose":"wave37 mcp uds peercred proof","lease_secs":60}}}"#;
        let mut mcp_out = Vec::new();
        let handled = crate::mcp::run_mcp_stdio_loop(
            std::io::Cursor::new(format!("{mcp_req}\n")),
            &mut mcp_out,
            &mut mcp_st,
        )?;
        assert_eq!(handled, 1);
        let mcp_val: serde_json::Value = serde_json::from_slice(&mcp_out)?;
        assert!(
            mcp_val["error"].is_null() && mcp_val["result"]["lease"]["id"].is_string(),
            "MCP kiln2_claim_acquire via UDS SO_PEERCRED must succeed: {mcp_val}"
        );

        // 6. Verify full trace/export -> trace/replay succeeds deterministically including compute_reserve!
        let (tc, tb) = loopback_http_req(leader_addr, "GET", "/v1/trace/export", None, None)?;
        assert_eq!(tc, 200);
        let (rc, rb) = loopback_http_req(
            leader_addr,
            "POST",
            "/v1/trace/replay",
            None,
            Some(tb.as_bytes()),
        )?;
        assert_eq!(rc, 200, "trace/replay failed: {rb}");
        let rpj: serde_json::Value = serde_json::from_str(&rb)?;
        assert_eq!(rpj["ok"], true, "trace/replay must succeed: {rpj}");
        assert_eq!(rpj["deterministic"], true);
        assert_eq!(rpj["merkle_chain_valid"], true);
        assert_eq!(rpj["preserves_evidence_valid"], true);
        assert!(rpj["first_divergence_turn"].is_null());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave39_strict_uds_cap_auth_and_zero_trust_lineage_verify() -> TestResult {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let dir = std::env::temp_dir().join(format!(
            "kiln2-w39-lineage-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir)?;

        let seed_path = dir.join("cap-signer.key");
        fs::write(&seed_path, [0x5au8; 32])?;
        let minted = vault::run_cap_mint(
            &vault::CapMintArgs {
                signing_key_file: seed_path.display().to_string(),
                holder: "w39-agent".into(),
                scope: "kiln2:write".into(),
                ttl_secs: 300,
                nonce: Some("w39-nonce-1".into()),
            },
            "w39-lineage-cluster",
        )?;
        let cap_tok = minted["token"]
            .as_str()
            .ok_or_else(|| te("missing minted token"))?
            .to_owned();
        let pk_hex = minted["verifying_key_hex"]
            .as_str()
            .ok_or_else(|| te("missing pk"))?;
        let pubkeys_file = dir.join("pubkeys.json");
        fs::write(
            &pubkeys_file,
            format!(r#"{{"ed25519_public_keys":["{pk_hex}"]}}"#),
        )?;

        let mut valid_wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 7, 13, 2, 3, b'm', b'e', b'm', 2, 0, 3,
            b'r', b'u', b'n', 0, 0, 0, 120, 4, b'k', b'i', b'l', b'n',
        ];
        valid_wasm.resize(8 + 15 + 2 + 120, 0u8);
        let wasm_file = dir.join("kiln_aspen_actors.wasm");
        fs::write(&wasm_file, &valid_wasm)?;

        let my_uid = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (a, _b) = tokio::net::UnixStream::pair()?;
                Ok::<u32, std::io::Error>(a.peer_cred()?.uid())
            })?;
        let uds_path = dir.join("lineage.sock");
        let tok_file = dir.join("write.token");
        let bearer_secret = "w39-legacy-bearer-secret-9876543210";
        fs::write(&tok_file, bearer_secret)?;

        let (node_a, node_b) = (
            Blake3Hex64::hash_bytes(b"w39-node-a").to_hex(),
            Blake3Hex64::hash_bytes(b"w39-node-b").to_hex(),
        );
        let snap_path = dir.join("leader.snap.json");
        let env = valid_redb_envelope("w39-lineage-cluster", 1, 1, 1, &node_a)?;
        fs::write(&snap_path, serde_json::to_vec(&env)?)?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);

        let eps = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_b}@192.168.1.12:9444")),
            authority_response_path: None,
        };
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 0,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            redb_db_path: Some(dir.join("leader.redb").display().to_string()),
            peer_trust_root: Some(node_b),
            local_node_id: Some(node_a),
            iroh_tls_kex_policy: iroh_tx::IrohTlsKexPolicyArg::StrictPqOnly,
            local_write_token_file: Some(tok_file.display().to_string()),
            capability_pubkey_file: Some(pubkeys_file.display().to_string()),
            actor_wasm_path: Some(wasm_file.display().to_string()),
            unix_bind: Some(uds_path.display().to_string()),
            uds_allow_uids: vec![my_uid],
            vault_socket: Some("/run/aspen-vault/vault.sock".into()),
            strict_uds_cap_auth: true,
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };

        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "w39-lineage-cluster"));
        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(addr).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if !ready {
            if srv.is_finished() {
                let r = srv.join();
                return Err(te(&format!("w39 server exited early: {r:?}")).into());
            }
            return Err(te("w39 server failed to start").into());
        }

        let claim_body = br#"{"holder":{"session_id":"w39-bearer","host":"local"},"scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}],"purpose":"wave39 strict auth test","lease_secs":60}"#;
        let send_tcp = |method: &str,
                        path: &str,
                        auth_hdr: Option<&str>,
                        body: &[u8]|
         -> Result<(u16, String), Box<dyn Error>> {
            let mut s = TcpStream::connect(addr)?;
            let auth = auth_hdr.map_or_else(String::new, |h| format!("Authorization: {h}\r\n"));
            s.write_all(
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )?;
            s.write_all(body)?;
            let mut raw = String::new();
            s.read_to_string(&mut raw)?;
            let code = raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| te(&format!("bad HTTP response: {raw}")))?;
            let resp_body = raw
                .split_once("\r\n\r\n")
                .map_or_else(String::new, |(_, b)| b.to_owned());
            Ok((code, resp_body))
        };

        // (a1) Static Bearer token MUST be rejected with 401 when strict_uds_cap_auth is enabled.
        let (bc, bb) = send_tcp(
            "POST",
            "/v1/claims/acquire",
            Some(&format!("Bearer {bearer_secret}")),
            claim_body,
        )?;
        assert_eq!(
            bc, 401,
            "strict_uds_cap_auth must reject Bearer token: {bb}"
        );

        // (a2) Unauthenticated TCP write MUST be rejected with 401.
        let (uc, ub) = send_tcp("POST", "/v1/claims/acquire", None, claim_body)?;
        assert_eq!(
            uc, 401,
            "strict_uds_cap_auth must reject unauthenticated TCP: {ub}"
        );

        // (a3) Signed Ed25519 aspen.cap.v1 capability MUST be admitted (200).
        let (cc, cb) = send_tcp(
            "POST",
            "/v1/claims/acquire",
            Some(&format!("Capability {cap_tok}")),
            claim_body,
        )?;
        assert_eq!(cc, 200, "aspen.cap.v1 capability must be admitted: {cb}");

        // (a4) Kernel UDS SO_PEERCRED write with zero token MUST be admitted (200).
        let uds_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/claims/acquire".into(),
            body: Some(
                r#"{"holder":{"session_id":"w39-uds","host":"local"},"scopes":[{"target":"OnixResearch/kiln2","unit":"scripts/kiln2_pid_lineage.nu"}],"purpose":"wave39 uds peercred test","lease_secs":60}"#
                    .into(),
            ),
        })?;
        assert_eq!(
            uds_res["status"], 200,
            "UDS SO_PEERCRED write must succeed under strict_uds_cap_auth: {uds_res}"
        );

        // (b) GET /v1/lineage/verify returns 200 with canonical cryptographically bound receipt & non-placeholder BLAKE3 lineage_digest.
        let (lc, lb) = loopback_http_req(addr, "GET", "/v1/lineage/verify", None, None)?;
        assert_eq!(lc, 200, "GET /v1/lineage/verify failed: {lb}");
        let mut lj: serde_json::Value = serde_json::from_str(&lb)?;
        assert_eq!(lj["schema"], ZERO_TRUST_LINEAGE_SCHEMA);
        assert_eq!(lj["cluster"], "w39-lineage-cluster");
        assert_eq!(lj["role"], "leader");
        assert!(lj["sequence"].as_u64().unwrap_or(0) >= 2);
        assert!(lj["current_fence"].as_u64().unwrap_or(0) >= 2);
        assert_eq!(lj["iroh_tls_kex_policy"], "strict-pq-only");
        assert_eq!(lj["write_auth_policy"], "uds_peer_cred_and_capability_only");
        assert_eq!(lj["vault_socket"], "/run/aspen-vault/vault.sock");
        assert_eq!(lj["unix_bind"], uds_path.display().to_string());
        assert_eq!(lj["actor_wasm"]["zero_wasi_verified"], true);
        assert_eq!(lj["actor_wasm"]["wasi_imports"], 0);
        assert_eq!(lj["actor_wasm"]["export_count"], 2);
        assert!(lj["actor_wasm"]["bytes"].as_u64().unwrap_or(0) >= 128);
        assert!(
            lj["actor_wasm"]["blake3"]
                .as_str()
                .is_some_and(|s| s.starts_with("b3:"))
        );
        assert_eq!(lj["compiled_workflow_count"], 0);
        assert_eq!(lj["merge_verdict_count"], 0);
        assert_eq!(lj["persisted_compute_reservations"], 0);
        assert!(!lj["prolly_root"].as_str().unwrap_or("").is_empty());
        assert!(!lj["trace_head_hash"].as_str().unwrap_or("").is_empty());

        let got_digest = lj["lineage_digest"]
            .as_str()
            .ok_or_else(|| te("missing lineage_digest"))?
            .to_owned();
        let parsed_digest = parse_b3(&got_digest)?;
        assert!(
            !parsed_digest.is_repeated_byte_placeholder(),
            "lineage_digest must not be placeholder: {got_digest}"
        );
        if let Some(m) = lj.as_object_mut() {
            m.remove("lineage_digest");
        }
        let expected_digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&lj)?).to_wire();
        assert_eq!(
            got_digest, expected_digest,
            "lineage_digest must match canonical payload"
        );

        // POST /v1/lineage/verify must be rejected as read-only (405).
        let (pc, _) = send_tcp("POST", "/v1/lineage/verify", None, b"")?;
        assert_eq!(pc, 405);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave40_live_train_dispatch_and_compute_place_endpoints() -> TestResult {
        let dir = std::env::temp_dir().join(format!("kiln2-w40-wire-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let db_path = dir.join("state.redb");
        let (node_a, node_b) = (
            Blake3Hex64::hash_bytes(b"w40-node-a").to_hex(),
            Blake3Hex64::hash_bytes(b"w40-node-b").to_hex(),
        );
        let snap_path = dir.join("leader.snap.json");
        let env = valid_redb_envelope("w40-wire-cluster", 1, 1, 1, &node_a)?;
        fs::write(&snap_path, serde_json::to_vec(&env)?)?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);

        let eps = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_b}@192.168.1.12:9444")),
            authority_response_path: None,
        };
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 0,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            redb_db_path: Some(db_path.display().to_string()),
            peer_trust_root: Some(node_b),
            local_node_id: Some(node_a),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "w40-wire-cluster"));
        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(addr).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if !ready {
            if srv.is_finished() {
                return Err(te(&format!("w40 server exited early: {:?}", srv.join())).into());
            }
            return Err(te("w40 server failed to start").into());
        }

        // (1) POST /v1/train/dispatch-plan: clean non-TCB -> 200 auto_merge_ready
        let pol_b3 = Blake3Hex64::hash_bytes(b"w40-policy").to_wire();
        let head_b3 = Blake3Hex64::hash_bytes(b"w40-head").to_wire();
        let proof_b3 = Blake3Hex64::hash_bytes(b"w40-proof").to_wire();
        let ok_batch = serde_json::json!({
            "batch": {
                "batch_id": "batch-w40-ok",
                "policy_digest": pol_b3,
                "items": [{
                    "change_id": "feat-ui-polish",
                    "repo": "OnixResearch/kiln-cockpit-gui",
                    "tier": "ui",
                    "head_digest": head_b3,
                    "footprint_units": ["src/views"],
                    "proof_receipts": [{ "receipt_id": "r1", "verifier": "lattice-pre-commit", "digest": proof_b3 }]
                }],
                "non_claims": ["speculative batch does not prove remote host boot"]
            }
        })
        .to_string();
        let (c1, b1) = loopback_http_req(
            addr,
            "POST",
            "/v1/train/dispatch-plan",
            None,
            Some(ok_batch.as_bytes()),
        )?;
        assert_eq!(c1, 200, "clean non-TCB batch must return 200: {b1}");
        let j1: serde_json::Value = serde_json::from_str(&b1)?;
        assert_eq!(j1["ok"], true);
        assert_eq!(j1["route_kind"], "auto_merge_ready");
        assert!(
            j1["dispatch_digest"]
                .as_str()
                .is_some_and(|s| s.starts_with("b3:"))
        );

        // (2) POST /v1/train/dispatch-plan: core-infra TCB -> 200 human_ban5_approval_required
        let tcb_batch = serde_json::json!({
            "batch": {
                "batch_id": "batch-w40-tcb",
                "policy_digest": pol_b3,
                "items": [{
                    "change_id": "tcb-policy-edit",
                    "repo": "OnixResearch/kiln2",
                    "tier": "core-infra",
                    "head_digest": head_b3,
                    "footprint_units": ["crates/kiln-conformance"],
                    "proof_receipts": [{ "receipt_id": "r1", "verifier": "cargo-test", "digest": proof_b3 }]
                }],
                "non_claims": ["TCB change requires Ban-5 human signoff"]
            }
        })
        .to_string();
        let (c2, b2) = loopback_http_req(
            addr,
            "POST",
            "/v1/train/dispatch-plan",
            None,
            Some(tcb_batch.as_bytes()),
        )?;
        assert_eq!(c2, 200, "TCB batch must return 200 with ban5 route: {b2}");
        let j2: serde_json::Value = serde_json::from_str(&b2)?;
        assert_eq!(j2["route_kind"], "human_ban5_approval_required");

        // (3) POST /v1/train/dispatch-plan: whole-repo '.' scope -> 422 fail-closed
        let bad_batch = serde_json::json!({
            "batch": {
                "batch_id": "batch-w40-bad",
                "policy_digest": pol_b3,
                "items": [{
                    "change_id": "bad-whole-repo",
                    "repo": "OnixResearch/kiln-cockpit-gui",
                    "tier": "ui",
                    "head_digest": head_b3,
                    "footprint_units": ["."],
                    "proof_receipts": [{ "receipt_id": "r1", "verifier": "cargo-test", "digest": proof_b3 }]
                }],
                "non_claims": ["negative deny test"]
            }
        })
        .to_string();
        let (c3, b3) = loopback_http_req(
            addr,
            "POST",
            "/v1/train/dispatch-plan",
            None,
            Some(bad_batch.as_bytes()),
        )?;
        assert_eq!(c3, 422, "whole-repo '.' must be rejected 422: {b3}");
        let j3: serde_json::Value = serde_json::from_str(&b3)?;
        assert_eq!(j3["ok"], false);
        assert_eq!(j3["route_kind"], "rejected");

        // GET /v1/train/dispatch-plan -> 405
        let (c4, _) = loopback_http_req(addr, "GET", "/v1/train/dispatch-plan", None, None)?;
        assert_eq!(c4, 405);

        // (4) POST /v1/compute/place: selects aspen3 with larger free VRAM -> 200 admit
        let gib: u64 = 1024 * 1024 * 1024;
        let place_ok = serde_json::json!({
            "hosts": [
                { "host_id": "britton-desktop", "view_id": "view:nvidia-gpu-0", "total_vram_bytes": 32 * gib, "free_vram_bytes": 28 * gib, "total_ram_bytes": 64 * gib, "free_ram_bytes": 24 * gib, "active_allocations": [] },
                { "host_id": "aspen3", "view_id": "view:amd-gpu-0", "total_vram_bytes": 64 * gib, "free_vram_bytes": 60 * gib, "total_ram_bytes": 128 * gib, "free_ram_bytes": 64 * gib, "active_allocations": [] }
            ],
            "request": { "workload_id": "infer-w40", "priority": "inference", "required_vram_bytes": 40 * gib, "required_ram_bytes": 8 * gib }
        })
        .to_string();
        let (c5, b5) = loopback_http_req(
            addr,
            "POST",
            "/v1/compute/place",
            None,
            Some(place_ok.as_bytes()),
        )?;
        assert_eq!(c5, 200, "compute place must admit aspen3: {b5}");
        let j5: serde_json::Value = serde_json::from_str(&b5)?;
        assert_eq!(j5["ok"], true);
        assert_eq!(j5["decision"]["admit"]["host_id"], "aspen3");
        assert!(
            j5["placement_digest"]
                .as_str()
                .is_some_and(|s| s.starts_with("b3:"))
        );

        // (5) POST /v1/compute/place: inference preempts background_sweep -> 200 admit with victim
        let place_preempt = serde_json::json!({
            "hosts": [
                {
                    "host_id": "britton-desktop", "view_id": "view:nvidia-gpu-0",
                    "total_vram_bytes": 32 * gib, "free_vram_bytes": 4 * gib,
                    "total_ram_bytes": 64 * gib, "free_ram_bytes": 24 * gib,
                    "active_allocations": [{ "allocation_id": "bg-sweep-1", "view_id": "view:nvidia-gpu-0", "priority": "background_sweep", "vram_bytes": 20 * gib, "ram_bytes": 4 * gib }]
                }
            ],
            "request": { "workload_id": "infer-urgent", "priority": "inference", "required_vram_bytes": 16 * gib, "required_ram_bytes": 4 * gib }
        })
        .to_string();
        let (c6, b6) = loopback_http_req(
            addr,
            "POST",
            "/v1/compute/place",
            None,
            Some(place_preempt.as_bytes()),
        )?;
        assert_eq!(c6, 200, "inference must preempt background_sweep: {b6}");
        let j6: serde_json::Value = serde_json::from_str(&b6)?;
        assert_eq!(
            j6["decision"]["admit"]["preempt_allocation_ids"],
            serde_json::json!(["bg-sweep-1"])
        );

        // (6) POST /v1/compute/place: build CANNOT preempt background_sweep -> 409 deny
        let place_deny = serde_json::json!({
            "hosts": [
                {
                    "host_id": "britton-desktop", "view_id": "view:nvidia-gpu-0",
                    "total_vram_bytes": 32 * gib, "free_vram_bytes": 4 * gib,
                    "total_ram_bytes": 64 * gib, "free_ram_bytes": 24 * gib,
                    "active_allocations": [{ "allocation_id": "bg-sweep-1", "view_id": "view:nvidia-gpu-0", "priority": "background_sweep", "vram_bytes": 20 * gib, "ram_bytes": 4 * gib }]
                }
            ],
            "request": { "workload_id": "build-w40", "priority": "build", "required_vram_bytes": 16 * gib, "required_ram_bytes": 4 * gib }
        })
        .to_string();
        let (c7, b7) = loopback_http_req(
            addr,
            "POST",
            "/v1/compute/place",
            None,
            Some(place_deny.as_bytes()),
        )?;
        assert_eq!(c7, 409, "build must be denied preemption with 409: {b7}");
        let j7: serde_json::Value = serde_json::from_str(&b7)?;
        assert_eq!(j7["ok"], false);
        assert_eq!(j7["decision"]["deny"], "preemption_not_permitted");

        // GET /v1/compute/place -> 405
        let (c8, _) = loopback_http_req(addr, "GET", "/v1/compute/place", None, None)?;
        assert_eq!(c8, 405);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave41_sovereign_change_requests_lifecycle_and_ban5_decision() -> TestResult {
        use std::io::{Read, Write};

        let dir = std::env::temp_dir().join(format!(
            "kiln2-w41-changes-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir)?;

        let seed_path = dir.join("cap-signer.key");
        fs::write(&seed_path, [0x41u8; 32])?;
        let minted = vault::run_cap_mint(
            &vault::CapMintArgs {
                signing_key_file: seed_path.display().to_string(),
                holder: "w41-operator".into(),
                scope: "kiln2:write".into(),
                ttl_secs: 300,
                nonce: Some("w41-nonce-1".into()),
            },
            "w41-changes-cluster",
        )?;
        let cap_tok = minted["token"]
            .as_str()
            .ok_or_else(|| te("missing minted token"))?
            .to_owned();
        let pk_hex = minted["verifying_key_hex"]
            .as_str()
            .ok_or_else(|| te("missing pk"))?;
        let pubkeys_file = dir.join("pubkeys.json");
        fs::write(
            &pubkeys_file,
            format!(r#"{{"ed25519_public_keys":["{pk_hex}"]}}"#),
        )?;

        let my_uid = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (a, _b) = tokio::net::UnixStream::pair()?;
                Ok::<u32, std::io::Error>(a.peer_cred()?.uid())
            })?;
        let uds_path = dir.join("changes.sock");
        let tok_file = dir.join("write.token");
        fs::write(&tok_file, "w41-legacy-bearer-secret-0123456789")?;

        let (node_a, node_b) = (
            Blake3Hex64::hash_bytes(b"w41-node-a").to_hex(),
            Blake3Hex64::hash_bytes(b"w41-node-b").to_hex(),
        );
        let snap_path = dir.join("leader.snap.json");
        let env = valid_redb_envelope("w41-changes-cluster", 1, 1, 1, &node_a)?;
        // Backward compatibility: envelope without change_requests serializes cleanly without the field and deserializes empty.
        let env_json = serde_json::to_string(&env)?;
        assert!(!env_json.contains("change_requests"));
        let decoded_legacy: RedbRaftSnapshotEnvelope = serde_json::from_str(&env_json)?;
        assert!(decoded_legacy.change_requests.is_empty());
        fs::write(&snap_path, env_json)?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);

        let eps = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_b}@192.168.1.12:9444")),
            authority_response_path: None,
        };
        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 0,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            redb_db_path: Some(dir.join("leader.redb").display().to_string()),
            peer_trust_root: Some(node_b),
            local_node_id: Some(node_a),
            local_write_token_file: Some(tok_file.display().to_string()),
            capability_pubkey_file: Some(pubkeys_file.display().to_string()),
            unix_bind: Some(uds_path.display().to_string()),
            uds_allow_uids: vec![my_uid],
            strict_uds_cap_auth: true,
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };

        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "w41-changes-cluster"));
        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(addr).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if !ready {
            if srv.is_finished() {
                return Err(te(&format!("w41 server exited early: {:?}", srv.join())).into());
            }
            return Err(te("w41 server failed to start").into());
        }

        let send_tcp = |method: &str,
                        path: &str,
                        auth_hdr: Option<&str>,
                        body: &[u8]|
         -> Result<(u16, String), Box<dyn Error>> {
            let mut s = TcpStream::connect(addr)?;
            let auth = auth_hdr.map_or_else(String::new, |h| format!("Authorization: {h}\r\n"));
            s.write_all(
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )?;
            s.write_all(body)?;
            let mut raw = String::new();
            s.read_to_string(&mut raw)?;
            let code = raw
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| te(&format!("bad HTTP response: {raw}")))?;
            let resp_body = raw
                .split_once("\r\n\r\n")
                .map_or_else(String::new, |(_, b)| b.to_owned());
            Ok((code, resp_body))
        };

        let head_b3 = Blake3Hex64::hash_bytes(b"w41-cr-head-v1").to_wire();
        let wrong_b3 = Blake3Hex64::hash_bytes(b"w41-cr-head-wrong").to_wire();
        let gate_b3 = Blake3Hex64::hash_bytes(b"w41-cr-gate-v1").to_wire();
        let cas_b3 = Blake3Hex64::hash_bytes(b"w41-cr-cas-bundle-v1").to_wire();
        let submit_body = serde_json::json!({
            "change_id": "cr-w41-tcb",
            "repo": "OnixResearch/kiln2",
            "tier": "core-infra",
            "base_branch": "main",
            "head_sha": "deadbeef1234567890",
            "head_digest": head_b3,
            "route_kind": "human_ban5_approval_required",
            "gate_digest": gate_b3,
            "cas_bundle_hash": cas_b3,
            "changed_files": ["crates/kiln-cli/src/server.rs", "crates/kiln-cli/src/main.rs"]
        })
        .to_string();

        // (1) Negative-deny: unauthenticated TCP POST /v1/changes and /v1/changes/decide MUST return 401 under strict_uds_cap_auth.
        let (u1, b_u1) = send_tcp("POST", "/v1/changes", None, submit_body.as_bytes())?;
        assert_eq!(
            u1, 401,
            "unauthenticated TCP POST /v1/changes must be 401: {b_u1}"
        );
        let decide_wrong = serde_json::json!({
            "change_id": "cr-w41-tcb",
            "decision": "approve_ban5",
            "operator_id": "brittonr",
            "expected_head_digest": wrong_b3,
            "note": "TOCTOU mismatch test"
        })
        .to_string();
        let (u2, b_u2) = send_tcp("POST", "/v1/changes/decide", None, decide_wrong.as_bytes())?;
        assert_eq!(
            u2, 401,
            "unauthenticated TCP POST /v1/changes/decide must be 401: {b_u2}"
        );

        // (2) Negative-deny: placeholder head_digest via UDS MUST fail closed 400.
        let bad_placeholder = serde_json::json!({
            "change_id": "cr-w41-bad",
            "repo": "OnixResearch/kiln2",
            "tier": "core-infra",
            "base_branch": "main",
            "head_sha": "deadbeef",
            "head_digest": format!("b3:{}", "1".repeat(64)),
            "route_kind": "human_ban5_approval_required",
            "gate_digest": gate_b3,
            "cas_bundle_hash": cas_b3,
            "changed_files": []
        })
        .to_string();
        let ph_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/changes".into(),
            body: Some(bad_placeholder),
        })?;
        assert_eq!(
            ph_res["status"], 400,
            "placeholder head_digest must be 400: {ph_res}"
        );

        // (3) Submit change request via UDS SO_PEERCRED -> 200 Open.
        let sub_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/changes".into(),
            body: Some(submit_body),
        })?;
        assert_eq!(
            sub_res["status"], 200,
            "UDS POST /v1/changes failed: {sub_res}"
        );
        assert_eq!(sub_res["body"]["ok"], true);
        assert_eq!(sub_res["body"]["change"]["change_id"], "cr-w41-tcb");
        assert_eq!(sub_res["body"]["change"]["status"], "open");
        assert_eq!(sub_res["body"]["replicated_peers_ok"], 0);

        // (4) GET /v1/changes (read-only cacheable) -> count=1, open_count=1.
        let (gc1, gb1) = loopback_http_req(addr, "GET", "/v1/changes", None, None)?;
        assert_eq!(gc1, 200, "GET /v1/changes failed: {gb1}");
        let gj1: serde_json::Value = serde_json::from_str(&gb1)?;
        assert_eq!(gj1["schema"], "kiln2.change-requests.v1");
        assert_eq!(gj1["count"], 1);
        assert_eq!(gj1["open_count"], 1);
        assert_eq!(gj1["approved_count"], 0);
        assert_eq!(gj1["landed_count"], 0);
        assert_eq!(gj1["changes"][0]["change_id"], "cr-w41-tcb");

        // (5) Negative-deny: unknown change_id -> 404; wrong expected_head_digest -> 409 (TOCTOU guard).
        let missing_body = serde_json::json!({
            "change_id": "cr-does-not-exist",
            "decision": "approve_ban5",
            "operator_id": "brittonr",
            "expected_head_digest": head_b3
        })
        .to_string();
        let miss_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/changes/decide".into(),
            body: Some(missing_body),
        })?;
        assert_eq!(
            miss_res["status"], 404,
            "unknown change_id must be 404: {miss_res}"
        );

        let wrong_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/changes/decide".into(),
            body: Some(decide_wrong),
        })?;
        assert_eq!(
            wrong_res["status"], 409,
            "wrong expected_head_digest must be 409: {wrong_res}"
        );

        // (6) Ban-5 Approve via Ed25519 aspen.cap.v1 capability over TCP -> 200 approved_ban5.
        let approve_body = serde_json::json!({
            "change_id": "cr-w41-tcb",
            "decision": "approve_ban5",
            "operator_id": "brittonr",
            "expected_head_digest": head_b3,
            "note": "Ban-5 negative-deny verified"
        })
        .to_string();
        let (ac, ab) = send_tcp(
            "POST",
            "/v1/changes/decide",
            Some(&format!("Capability {cap_tok}")),
            approve_body.as_bytes(),
        )?;
        assert_eq!(ac, 200, "Capability approve_ban5 failed: {ab}");
        let aj: serde_json::Value = serde_json::from_str(&ab)?;
        assert_eq!(aj["ok"], true);
        assert_eq!(aj["change"]["status"], "approved_ban5");
        assert_eq!(aj["change"]["decided_by"], "brittonr");
        assert_eq!(
            aj["change"]["decision_note"],
            "Ban-5 negative-deny verified"
        );

        let (gc2, gb2) = loopback_http_req(addr, "GET", "/v1/changes", None, None)?;
        assert_eq!(gc2, 200);
        let gj2: serde_json::Value = serde_json::from_str(&gb2)?;
        assert_eq!(gj2["open_count"], 0);
        assert_eq!(gj2["approved_count"], 1);
        assert_eq!(gj2["landed_count"], 0);

        // (7) Mark Landed via UDS -> 200 landed, GET counts updated.
        let land_body = serde_json::json!({
            "change_id": "cr-w41-tcb",
            "decision": "mark_landed",
            "operator_id": "merge-train",
            "expected_head_digest": head_b3,
            "note": "landed on main"
        })
        .to_string();
        let land_res = vault::run_uds_req(&vault::UdsReqArgs {
            socket: uds_path.display().to_string(),
            method: "POST".into(),
            path: "/v1/changes/decide".into(),
            body: Some(land_body),
        })?;
        assert_eq!(land_res["status"], 200, "mark_landed failed: {land_res}");
        assert_eq!(land_res["body"]["change"]["status"], "landed");

        let (gc3, gb3) = loopback_http_req(addr, "GET", "/v1/changes", None, None)?;
        assert_eq!(gc3, 200);
        let gj3: serde_json::Value = serde_json::from_str(&gb3)?;
        assert_eq!(gj3["count"], 1);
        assert_eq!(gj3["open_count"], 0);
        assert_eq!(gj3["approved_count"], 0);
        assert_eq!(gj3["landed_count"], 1);

        // (8) Flight-Recorder trace export + deterministic replay must succeed for change_submit & change_decide!
        let (tc, tb) = loopback_http_req(addr, "GET", "/v1/trace/export", None, None)?;
        assert_eq!(tc, 200, "GET /v1/trace/export failed: {tb}");
        let (rc, rb) =
            loopback_http_req(addr, "POST", "/v1/trace/replay", None, Some(tb.as_bytes()))?;
        assert_eq!(rc, 200, "POST /v1/trace/replay failed: {rb}");
        let rj: serde_json::Value = serde_json::from_str(&rb)?;
        assert_eq!(rj["ok"], true, "change request trace replay diverged: {rb}");
        assert_eq!(rj["deterministic"], true);
        assert_eq!(rj["merkle_chain_valid"], true);
        assert_eq!(rj["replayed_turns"], 3);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave42_lockfree_watch_read_cache_concurrent_reads_across_epoch_bumps() -> TestResult {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let epoch_ctr = Arc::new(AtomicU64::new(1));
            let (tx, rx) = watch::channel(Arc::new(mk! {
                ReadCacheSnapshot { epoch: 1, entries: BTreeMap::new() }
            }));
            let tx = Arc::new(tx);
            let start_barrier = Arc::new(tokio::sync::Barrier::new(17));
            let mut readers = tokio::task::JoinSet::new();
            for _ in 0..16 {
                let (ec, rxc, bar) = (
                    Arc::clone(&epoch_ctr),
                    rx.clone(),
                    Arc::clone(&start_barrier),
                );
                readers.spawn(async move {
                    bar.wait().await;
                    let mut hits = 0usize;
                    for _ in 0..300 {
                        let e = ec.load(Ordering::Acquire);
                        let snap = Arc::clone(&rxc.borrow());
                        if snap.epoch == e
                            && let Some((code, _, body)) = snap.entries.get("/v1/health")
                        {
                            assert_eq!(*code, 200);
                            assert_eq!(body.as_slice(), format!("epoch-{e}").as_bytes());
                            hits = hits.saturating_add(1);
                        }
                        tokio::task::yield_now().await;
                    }
                    hits
                });
            }
            start_barrier.wait().await;
            for step in 1..=40u64 {
                let cur_e = epoch_ctr.load(Ordering::Acquire);
                let payload = Arc::new(format!("epoch-{cur_e}").into_bytes());
                tx.send_if_modified(|cur| {
                    if cur.epoch > cur_e || epoch_ctr.load(Ordering::Acquire) != cur_e {
                        return false;
                    }
                    let mut next = if cur.epoch == cur_e {
                        (**cur).clone()
                    } else {
                        mk! { ReadCacheSnapshot { epoch: cur_e, entries: BTreeMap::new() } }
                    };
                    next.entries
                        .insert("/v1/health".into(), (200, "application/json", payload));
                    *cur = Arc::new(next);
                    true
                });
                tokio::task::yield_now().await;
                if step < 40 {
                    let next_e = epoch_ctr.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                    tx.send_if_modified(|cur| {
                        if cur.epoch < next_e {
                            *cur = Arc::new(mk! {
                                ReadCacheSnapshot { epoch: next_e, entries: BTreeMap::new() }
                            });
                            true
                        } else {
                            false
                        }
                    });
                }
            }
            let mut total_hits = 0usize;
            while let Some(res) = readers.join_next().await {
                total_hits = total_hits.saturating_add(res?);
            }
            assert_eq!(epoch_ctr.load(Ordering::Acquire), 40);
            let final_snap = Arc::clone(&rx.borrow());
            assert_eq!(final_snap.epoch, 40);
            assert_eq!(
                final_snap
                    .entries
                    .get("/v1/health")
                    .map(|(_, _, b)| b.as_slice()),
                Some(b"epoch-40".as_slice())
            );
            assert!(total_hits > 0, "expected concurrent lock-free cache hits");
            Ok::<(), Box<dyn Error>>(())
        })?;
        Ok(())
    }

    #[test]
    fn wave42_joinset_peer_fanout_executes_peers_concurrently() -> TestResult {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let mut peer_addrs = Vec::new();
            let mut servers = Vec::new();
            for idx in 0..4usize {
                let ln = AsyncTcpListener::bind("127.0.0.1:0").await?;
                let addr = ln.local_addr()?;
                peer_addrs.push(format!("http://{addr}"));
                servers.push(tokio::spawn(async move {
                    if let Ok((mut sock, _)) = ln.accept().await {
                        let mut buf = [0u8; 512];
                        let _ = sock.read(&mut buf).await;
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let body = format!(r#"{{"peer":{idx}}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    }
                }));
            }
            let cfg = FleetServerConfig {
                replication_peers: peer_addrs,
                ..FleetServerConfig::default()
            };
            let env = valid_redb_envelope("wave42-fanout", 1, 1, 1, "leader-test")?;
            let actor = hydrate_actor_from_envelope(&env)?;
            let multiraft = init_multiraft_host(&cfg, "leader-test")?;
            let init_state = mk! { ServeState {
                env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
                prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, _write_rx),
                (mraft_pump_tx, _mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(512),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = mk! { ServeCtx {
                cfg, cl: "wave42-fanout".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state),
                write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 1, shutdown_tx
            } };
            let t0 = Instant::now();
            let (queried, resps) = fanout_peers_async(
                &ctx,
                "GET",
                "/v1/raft/log",
                "since=0",
                "leader-test",
                None,
                MAX_FLEET_HTTP_BYTES,
            )
            .await;
            let elapsed = t0.elapsed();
            for s in servers {
                let _ = s.await;
            }
            assert_eq!(queried, 4);
            assert_eq!(resps.len(), 4);
            for idx in 0..4usize {
                assert!(
                    resps.iter().any(|b| b == &format!(r#"{{"peer":{idx}}}"#)),
                    "missing peer {idx} in {resps:?}"
                );
            }
            assert!(
                elapsed < Duration::from_millis(450),
                "expected concurrent JoinSet fanout (<450ms for 4x150ms peers), got {elapsed:?}"
            );
            Ok::<(), Box<dyn Error>>(())
        })?;
        Ok(())
    }

    #[test]
    fn wave42_otel_spans_and_traceparent_header_over_http() -> TestResult {
        let dir = std::env::temp_dir().join(format!(
            "kiln2-w42-otel-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&dir)?;
        let (node_a, node_b) = (
            Blake3Hex64::hash_bytes(b"w42-otel-node-a").to_hex(),
            Blake3Hex64::hash_bytes(b"w42-otel-node-b").to_hex(),
        );
        let snap_path = dir.join("otel.snap.json");
        let env = valid_redb_envelope("wave42-otel", 1, 1, 1, &node_a)?;
        fs::write(&snap_path, serde_json::to_string(&env)?)?;

        let probe_ln = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe_ln.local_addr()?.to_string();
        drop(probe_ln);
        let eps = LiveEndpoints {
            aspen_endpoint: None,
            lattice_endpoint: None,
            fabric_peer: Some(format!("iroh://{node_b}@192.168.1.12:9444")),
            authority_response_path: None,
        };
        let cfg = FleetServerConfig {
            bind: addr.clone(),
            generation: 1,
            max_requests: 4,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            peer_trust_root: Some(node_b),
            local_node_id: Some(node_a),
            role: NodeRole::Leader,
            ..FleetServerConfig::default()
        };
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "wave42-otel"));
        let mut ready = false;
        for _ in 0..80 {
            if TcpStream::connect(&addr).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(ready, "server failed to bind {addr}");

        let send_raw = |raw: &str| -> Result<String, Box<dyn Error>> {
            let mut s = TcpStream::connect(&addr)?;
            s.set_read_timeout(Some(Duration::from_secs(3)))?;
            s.write_all(raw.as_bytes())?;
            let mut buf = String::new();
            s.read_to_string(&mut buf)?;
            Ok(buf)
        };

        let trace_id = "0123456789abcdef0123456789abcdef";
        let parent_span = "fedcba9876543210";
        let r1 = send_raw(&format!(
            "GET /v1/health HTTP/1.1\r\nHost: localhost\r\ntraceparent: 00-{trace_id}-{parent_span}-01\r\nConnection: close\r\n\r\n"
        ))?;
        assert!(r1.starts_with("HTTP/1.1 200"), "r1={r1}");
        assert!(
            r1.to_ascii_lowercase()
                .contains(&format!("traceparent: 00-{trace_id}-")),
            "response must propagate traceparent header, got:\n{r1}"
        );

        let r2 = send_raw(
            "POST /v1/otel/spans HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        assert!(
            r2.starts_with("HTTP/1.1 405"),
            "POST /v1/otel/spans must be 405, got:\n{r2}"
        );

        let r3 = send_raw(
            "GET /v1/otel/spans HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        assert!(r3.starts_with("HTTP/1.1 200"), "r3={r3}");
        let body3 = r3.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let spans_val: serde_json::Value = serde_json::from_str(body3)?;
        assert_eq!(spans_val["schema"], "kiln2.otel.spans.v1");
        let spans_arr = spans_val["spans"].as_array().ok_or("spans array missing")?;
        assert!(
            spans_arr.iter().any(|sp| sp["trace_id"] == trace_id
                && sp["parent_span_id"] == parent_span
                && sp["name"] == "/v1/health"),
            "recorded spans must contain propagated /v1/health span: {spans_val}"
        );

        let r4 =
            send_raw("GET /v1/metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        assert!(r4.starts_with("HTTP/1.1 200"), "r4={r4}");
        let body4 = r4.split_once("\r\n\r\n").map_or("", |(_, b)| b);
        let metrics_val: serde_json::Value = serde_json::from_str(body4)?;
        assert!(
            metrics_val["telemetry"]["stages"]["total_request"]["count"]
                .as_u64()
                .unwrap_or(0)
                >= 3,
            "expected >=3 total_request samples in {metrics_val}"
        );
        assert!(
            metrics_val["telemetry"]["stages"]["http_parse"]["count"]
                .as_u64()
                .unwrap_or(0)
                >= 4,
            "expected >=4 http_parse samples in {metrics_val}"
        );

        let _ = srv.join();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave42_real_multiraft_node_host_dst_partitions_and_convergence() -> TestResult {
        use molten_raft_core::model::{ReplicaEvent, ReplicaRole};
        use molten_raft_runtime::multiraft::ScopedWireFrame;

        let voters = BTreeSet::from([
            "node-a".to_owned(),
            "node-b".to_owned(),
            "node-c".to_owned(),
        ]);
        let gid = asp::SdlcPartition::Claims.group_id();
        let make_host = |nid: &str| -> Result<MultiRaftNodeHost, Box<dyn Error>> {
            let store = MultiRaftRedbStore::in_memory()?;
            let mut host = MultiRaftNodeHost::new(store);
            let rk = molten_raft_core::multiraft::MultiRaftRoutingKey::new(
                gid,
                molten_raft_core::model::RaftEngineProfile::Dynamic,
                1,
            )?;
            host.register_group(mk! { MultiRaftGroupConfig {
                routing_key: rk,
                node_id: nid.to_owned(),
                group_name: "kiln2-claims-dst".into(),
                command_schema: "kiln2.aspen.claims.v1".into(),
                initial_voters: voters.clone(),
                initial_learners: BTreeSet::new(),
                min_safe_voters: 3,
                snapshot_threshold: 64,
                fencing_epoch: 1
            } })?;
            Ok(host)
        };
        let mut hosts = [
            make_host("node-a")?,
            make_host("node-b")?,
            make_host("node-c")?,
        ];
        let mut rng = 0x5eed_cafe_1234_5678u64;
        let mut next_rand = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut in_flight: Vec<(usize, ScopedWireFrame)> = Vec::new();
        let node_idx = |id: &str| match id {
            "node-a" => Some(0usize),
            "node-b" => Some(1usize),
            "node-c" => Some(2usize),
            _ => None,
        };

        let timer_ref = hosts[0]
            .group_state(gid)
            .ok_or("missing claims group")?
            .active_election_timer_ref
            .clone();
        let r0 = hosts[0].step_group(gid, ReplicaEvent::ElectionTimeout { timer_ref })?;
        for f in r0.outbound_frames {
            if let Some(dst) = node_idx(&f.envelope.to) {
                in_flight.push((dst, f));
            }
        }

        let mut proposed = 0u64;
        for tick in 0..45u32 {
            let isolated_c = (10..22).contains(&tick);
            if in_flight.len() > 1 {
                let len = in_flight.len();
                let a = usize::try_from(next_rand()).unwrap_or(0) % len;
                let b = usize::try_from(next_rand()).unwrap_or(0) % len;
                in_flight.swap(a, b);
            }
            let batch = std::mem::take(&mut in_flight);
            for (dst, frame) in batch {
                let src_is_c = frame.envelope.from == "node-c";
                if isolated_c && (dst == 2 || src_is_c) {
                    continue;
                }
                if (5..25).contains(&tick) && (next_rand() % 100) < 15 {
                    continue;
                }
                if let Ok(rep) = hosts[dst].deliver_scoped_frame(frame) {
                    for out in rep.outbound_frames {
                        if let Some(ndst) = node_idx(&out.envelope.to) {
                            in_flight.push((ndst, out));
                        }
                    }
                }
            }

            let mut leader_by_term: BTreeMap<u64, usize> = BTreeMap::new();
            let mut current_leader: Option<usize> = None;
            for (i, h) in hosts.iter().enumerate() {
                if let Some(gs) = h.group_state(gid)
                    && gs.role == ReplicaRole::Leader
                {
                    if let Some(prev) = leader_by_term.insert(gs.current_term, i) {
                        panic!(
                            "split-brain: nodes {prev} and {i} both Leader in term {} at tick {tick}",
                            gs.current_term
                        );
                    }
                    current_leader = Some(i);
                }
            }

            if let Some(li) = current_leader {
                if proposed < 6 && tick % 3 == 0 {
                    proposed += 1;
                    let payload = format!("cmd-{proposed}").into_bytes();
                    let cmd_ref = format!("blake3:{}", Blake3Hex64::hash_bytes(&payload).to_hex());
                    if let Ok(rep) = hosts[li].propose_command(gid, cmd_ref, payload) {
                        for out in rep.outbound_frames {
                            if let Some(ndst) = node_idx(&out.envelope.to) {
                                in_flight.push((ndst, out));
                            }
                        }
                    }
                }
                if let Ok(rep) = hosts[li].step_group(gid, ReplicaEvent::HeartbeatTimeout) {
                    for out in rep.outbound_frames {
                        if let Some(ndst) = node_idx(&out.envelope.to) {
                            in_flight.push((ndst, out));
                        }
                    }
                }
            } else if tick % 4 == 0 {
                let cand = usize::try_from(tick % 2).unwrap_or(0);
                if let Some(gs) = hosts[cand].group_state(gid) {
                    let tref = gs.active_election_timer_ref.clone();
                    if let Ok(rep) = hosts[cand]
                        .step_group(gid, ReplicaEvent::ElectionTimeout { timer_ref: tref })
                    {
                        for out in rep.outbound_frames {
                            if let Some(ndst) = node_idx(&out.envelope.to) {
                                in_flight.push((ndst, out));
                            }
                        }
                    }
                }
            }
        }

        let commits: Vec<u64> = hosts
            .iter()
            .filter_map(|h| h.group_state(gid).map(|gs| gs.commit_index))
            .collect();
        assert_eq!(commits.len(), 3);
        assert!(
            commits[0] >= 3 && commits[1] >= 3 && commits[2] >= 3,
            "all 3 real MultiRaftNodeHosts must converge after partition heal, got commits={commits:?}"
        );
        assert_eq!(
            commits[0], commits[1],
            "quorum commits must match: {commits:?}"
        );
        assert_eq!(
            commits[1], commits[2],
            "partitioned node-c must catch up to leader commit_index after heal: {commits:?}"
        );
        Ok(())
    }

    #[test]
    fn wave43_lockfree_mpsc_claim_write_actor_batches_concurrent_enqueues() -> TestResult {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let cfg = FleetServerConfig::default();
            let env = valid_redb_envelope("wave43-mpsc-actor", 1, 1, 1, "leader-test")?;
            let actor = hydrate_actor_from_envelope(&env)?;
            let multiraft = init_multiraft_host(&cfg, "leader-test")?;
            let init_state = mk! { ServeState {
                env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
                prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, _mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(512),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg, cl: "wave43-mpsc-actor".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state),
                write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx
            } });

            let make_req = |idx: usize| -> Result<ParsedReq, Box<dyn Error>> {
                let body = serde_json::to_vec(&serde_json::json!({
                    "holder": format!("w43-actor-{idx}@britton-desktop"),
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": format!("actor-unit-{idx}") }],
                    "lease_secs": 300,
                    "purpose": format!("wave43 lockfree mpsc actor batch {idx}")
                }))?;
                Ok(mk! { ParsedReq {
                    method: "POST".into(),
                    path: "/v1/claims/acquire".into(),
                    query: String::new(),
                    headers: BTreeMap::new(),
                    body,
                    iroh_verified: false,
                    uds_peer_uid: None
                } })
            };

            let mut burst = tokio::task::JoinSet::new();
            for idx in 0..8usize {
                let c = Arc::clone(&ctx);
                let req = make_req(idx)?;
                burst.spawn(async move { enqueue_claim_write_async(&c, req).await });
            }
            while ctx.write_tx.capacity() > 512 - 8 {
                tokio::task::yield_now().await;
            }
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));

            let mut fences = Vec::with_capacity(12);
            let mut seqs = Vec::with_capacity(12);
            while let Some(res) = burst.join_next().await {
                let (code, body) = res?;
                assert_eq!(code, 200, "burst enqueue failed: {body}");
                let parsed: ClaimMutationResponse = serde_json::from_str(&body)?;
                fences.push(parsed.current_fence);
                seqs.push(parsed.sequence);
            }
            assert_eq!(ctx.metrics.write_commits.load(Ordering::Relaxed), 8);
            assert_eq!(
                ctx.metrics.write_batches.load(Ordering::Relaxed),
                1,
                "pre-queued 8 concurrent writes should drain in a single actor batch"
            );
            assert_eq!(ctx.metrics.write_batch_max.load(Ordering::Relaxed), 8);

            let mut live_wave = tokio::task::JoinSet::new();
            for idx in 8..12usize {
                let c = Arc::clone(&ctx);
                let req = make_req(idx)?;
                live_wave.spawn(async move { enqueue_claim_write_async(&c, req).await });
            }
            while let Some(res) = live_wave.join_next().await {
                let (code, body) = res?;
                assert_eq!(code, 200, "live enqueue failed: {body}");
                let parsed: ClaimMutationResponse = serde_json::from_str(&body)?;
                fences.push(parsed.current_fence);
                seqs.push(parsed.sequence);
            }

            fences.sort_unstable();
            seqs.sort_unstable();
            assert_eq!(fences.len(), 12);
            for w in fences.windows(2) {
                assert!(w[1] > w[0], "fences must be strictly monotonic: {fences:?}");
            }
            for w in seqs.windows(2) {
                assert!(w[1] > w[0], "sequences must be strictly monotonic: {seqs:?}");
            }
            assert_eq!(ctx.metrics.write_commits.load(Ordering::Relaxed), 12);
            let excl_guard = ctx
                .acquire_write_turn()
                .await
                .ok_or("exclusive turn should succeed while actor is alive")?;
            drop(excl_guard);
            actor_h.abort();
            let _ = actor_h.await;
            assert!(
                ctx.acquire_write_turn().await.is_none(),
                "closed write actor must return None without panicking"
            );
            Ok::<(), Box<dyn Error>>(())
        })?;
        Ok(())
    }

    #[test]
    fn wave44_changes_post_rejects_cross_repo_change_id_collision() -> TestResult {
        let cfg = FleetServerConfig::default();
        let env = valid_redb_envelope("wave44-cr-guard", 1, 1, 1, "leader-test")?;
        let actor = hydrate_actor_from_envelope(&env)?;
        let multiraft = init_multiraft_host(&cfg, "leader-test")?;
        let mut st = mk! { ServeState {
            env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
            prolly_root: String::new(), prolly_block_hashes: Vec::new(),
            compute_state: cap_core::CapacityState::default(),
            persisted_reservations: Vec::new(), actor_wasm_audit: None,
            stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
            seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
            trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
            last_leader_contact: Instant::now(), snap_dirty: false,
            cached_projects_root: String::new(), cached_forge_root: String::new(),
            cached_projects_bytes: 0,
            ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
            pruned_since_compact: 0
        } };
        let make_req = |repo: &str, head_sha: &str| -> Result<ParsedReq, Box<dyn Error>> {
            let body = serde_json::to_vec(&serde_json::json!({
                "change_id": "shared-slug",
                "repo": repo,
                "tier": "ban5",
                "base_branch": "main",
                "head_sha": head_sha,
                "head_digest": Blake3Hex64::hash_bytes(head_sha.as_bytes()),
                "route_kind": "ban5",
                "gate_digest": "gate-ok",
                "cas_bundle_hash": "bundle-ok",
                "changed_files": ["crates/kiln-cli/src/server.rs"]
            }))?;
            Ok(mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/changes".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body,
                iroh_verified: false,
                uds_peer_uid: None
            } })
        };

        let (v1, _) = handle_changes_post(
            &cfg,
            None,
            &make_req("OnixResearch/repo-a", "sha-a1")?,
            &mut st,
        )
        .map_err(|(c, b)| format!("initial repo-a submit failed ({c}): {b}"))?;
        assert_eq!(v1["ok"], serde_json::json!(true));
        assert_eq!(st.env.change_requests.len(), 1);
        assert_eq!(st.env.change_requests[0].repo, "OnixResearch/repo-a");

        let err = handle_changes_post(
            &cfg,
            None,
            &make_req("OnixResearch/repo-b", "sha-b1")?,
            &mut st,
        )
        .err()
        .ok_or("expected 409 conflict on cross-repo change_id collision")?;
        assert_eq!(err.0, 409, "expected 409 Conflict, got: {err:?}");
        assert!(
            err.1
                .contains("change_id 'shared-slug' already belongs to repo 'OnixResearch/repo-a'"),
            "unexpected conflict body: {}",
            err.1
        );
        assert_eq!(st.env.change_requests.len(), 1);
        assert_eq!(st.env.change_requests[0].repo, "OnixResearch/repo-a");
        assert_eq!(st.env.change_requests[0].head_sha, "sha-a1");

        let (v2, _) = handle_changes_post(
            &cfg,
            None,
            &make_req("OnixResearch/repo-a", "sha-a2")?,
            &mut st,
        )
        .map_err(|(c, b)| format!("same-repo update failed ({c}): {b}"))?;
        assert_eq!(v2["ok"], serde_json::json!(true));
        assert_eq!(st.env.change_requests.len(), 1);
        assert_eq!(st.env.change_requests[0].repo, "OnixResearch/repo-a");
        assert_eq!(st.env.change_requests[0].head_sha, "sha-a2");
        Ok(())
    }

    #[test]
    fn wave47_cas_dir_write_atomic_creates_sharded_and_flat_links() -> TestResult {
        let base = std::env::temp_dir().join(format!(
            "kiln2-w47-cas-sharded-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cas_dir_str = base.to_string_lossy().into_owned();
        let payload = b"\x00\xfe\xffwave47-sharded-cas-payload";
        let hex = Blake3Hex64::hash_bytes(payload).to_hex();
        let shard = hex.get(..2).ok_or("missing hex prefix")?;

        cas_dir_write_atomic(&cas_dir_str, &hex, payload)?;
        cas_dir_write_atomic(&cas_dir_str, &hex, payload)?;

        let sharded = base.join("objects").join(shard).join(&hex);
        let flat = base.join(&hex);
        assert!(
            sharded.is_file(),
            "expected sharded file at {}",
            sharded.display()
        );
        assert!(
            flat.is_file(),
            "expected flat hard-linked file at {}",
            flat.display()
        );
        assert_eq!(fs::read(&sharded)?, payload);
        assert_eq!(fs::read(&flat)?, payload);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn wave47_mantle_cas_http_read_through_tamper_reject_and_put_mirror() -> TestResult {
        let base = std::env::temp_dir().join(format!(
            "kiln2-w47-mantle-cas-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cas_dir_str = base.to_string_lossy().into_owned();

        let good_bytes = b"\x00\xffmantle-cas-readthrough-binary-blob".to_vec();
        let good_hex = Blake3Hex64::hash_bytes(&good_bytes).to_hex();
        let bad_hex = Blake3Hex64::hash_bytes(b"expected-honest-bytes").to_hex();
        let put_bytes = b"\x01\x02\xfe\xffmantle-cas-put-mirror-blob".to_vec();
        let put_hex = Blake3Hex64::hash_bytes(&put_bytes).to_hex();

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mock_addr = listener.local_addr()?;
        let put_store: Arc<StdMutex<BTreeMap<String, Vec<u8>>>> =
            Arc::new(StdMutex::new(BTreeMap::new()));
        let put_store_srv = Arc::clone(&put_store);
        let good_hex_srv = good_hex.clone();
        let good_bytes_srv = good_bytes.clone();
        let bad_hex_srv = bad_hex.clone();
        let (get_entered_tx, get_entered_rx) = std::sync::mpsc::channel::<()>();
        let (get_release_tx, get_release_rx) = std::sync::mpsc::channel::<()>();
        let (put_entered_tx, put_entered_rx) = std::sync::mpsc::channel::<()>();
        let (put_release_tx, put_release_rx) = std::sync::mpsc::channel::<()>();

        let srv_handle = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept() else {
                    break;
                };
                let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::with_capacity(4_096);
                let mut chunk = [0u8; 4_096];
                let hdr_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match sock.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                    }
                };
                let head = String::from_utf8_lossy(buf.get(..hdr_end).unwrap_or(&[])).into_owned();
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let method = first.next().unwrap_or("");
                let path = first.next().unwrap_or("");
                let cl: usize = head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len().saturating_sub(hdr_end) < cl {
                    match sock.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                    }
                }
                let body = buf
                    .get(hdr_end..hdr_end.saturating_add(cl))
                    .unwrap_or(&[])
                    .to_vec();
                let (status, resp_body): (&str, Vec<u8>) =
                    if method == "GET" && path == format!("/v1/cas/objects/{good_hex_srv}") {
                        let _ = get_entered_tx.send(());
                        let _ = get_release_rx.recv_timeout(Duration::from_secs(2));
                        ("200 OK", good_bytes_srv.clone())
                    } else if method == "GET" && path == format!("/v1/cas/objects/{bad_hex_srv}") {
                        ("200 OK", b"tampered-corrupted-payload".to_vec())
                    } else if method == "PUT"
                        && let Some(h) = path.strip_prefix("/v1/cas/objects/")
                    {
                        let _ = put_entered_tx.send(());
                        let _ = put_release_rx.recv_timeout(Duration::from_secs(2));
                        if let Ok(mut g) = put_store_srv.lock() {
                            g.insert(h.to_owned(), body);
                        }
                        ("201 Created", b"{\"ok\":true}".to_vec())
                    } else {
                        ("404 Not Found", b"not found".to_vec())
                    };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(hdr.as_bytes());
                let _ = sock.write_all(&resp_body);
            }
        });

        let cfg = FleetServerConfig {
            cas_dir: Some(cas_dir_str),
            mantle_cas_url: Some(format!("http://{mock_addr}")),
            ..FleetServerConfig::default()
        };
        let env = valid_redb_envelope("wave47-cas-test", 1, 1, 1, "leader-test")?;
        let actor = hydrate_actor_from_envelope(&env)?;
        let multiraft = init_multiraft_host(&cfg, "leader-test")?;
        let init_state = mk! { ServeState {
            env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
            prolly_root: String::new(), prolly_block_hashes: Vec::new(),
            compute_state: cap_core::CapacityState::default(),
            persisted_reservations: Vec::new(), actor_wasm_audit: None,
            stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
            seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
            trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
            last_leader_contact: Instant::now(), snap_dirty: false,
            cached_projects_root: String::new(), cached_forge_root: String::new(),
            cached_projects_bytes: 0,
            ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
            pruned_since_compact: 0
        } };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let res: TestResult = rt.block_on(async {
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, _mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg, cl: "wave47-cas-test".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx
            } });
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));

            // 1. Live async read-through GET /v1/cas/block/<good_hex>:
            //    state read lock MUST be dropped before Mantle HTTP I/O!
            let get_good_req = mk! { ParsedReq {
                method: "GET".into(),
                path: format!("/v1/cas/block/{good_hex}"),
                query: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let ctx_get = Arc::clone(&ctx);
            let get_jh =
                tokio::spawn(
                    async move { dispatch_fleet_http_async(&ctx_get, Ok(get_good_req)).await },
                );
            get_entered_rx
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| "mock Mantle GET was never reached")?;
            assert!(
                ctx.state.try_write().is_ok(),
                "ctx.state read lock was still held during async Mantle GET!"
            );
            let _ = get_release_tx.send(());
            let (code, _, _, resp_bytes) = get_jh.await?;
            assert_eq!(code, 200, "expected 200 on Mantle CAS read-through");
            assert_eq!(resp_bytes.as_slice(), good_bytes.as_slice());
            let good_shard = good_hex.get(..2).ok_or("missing hex prefix")?;
            assert_eq!(
                fs::read(base.join("objects").join(good_shard).join(&good_hex))?,
                good_bytes
            );
            assert_eq!(fs::read(base.join(&good_hex))?, good_bytes);

            // 2. Tampered bytes from mantle-cas-http rejected fail-closed (500 + BLAKE3 error, not persisted).
            let get_bad_req = mk! { ParsedReq {
                method: "GET".into(),
                path: format!("/v1/cas/block/{bad_hex}"),
                query: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (bad_code, _, _, bad_body) = dispatch_fleet_http_async(&ctx, Ok(get_bad_req)).await;
            assert_eq!(bad_code, 500, "expected 500 on tampered Mantle CAS blob");
            let bad_body_str = String::from_utf8_lossy(bad_body.as_slice());
            assert!(
                bad_body_str.contains("BLAKE3"),
                "expected BLAKE3 verification error, got: {bad_body_str}"
            );
            let bad_shard = bad_hex.get(..2).ok_or("missing hex prefix")?;
            assert!(!base.join("objects").join(bad_shard).join(&bad_hex).exists());
            assert!(!base.join(&bad_hex).exists());

            // 3. Live async POST /v1/cas/put commits locally, DROPS write lock + write turn
            //    BEFORE mirroring PUT /v1/cas/objects/<put_hex>, and returns sharded_rel_path + mantle_cas_mirrored: true.
            let put_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/cas/put".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: put_bytes.clone(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let ctx_put = Arc::clone(&ctx);
            let put_jh =
                tokio::spawn(async move { dispatch_fleet_http_async(&ctx_put, Ok(put_req)).await });
            put_entered_rx
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| "mock Mantle PUT was never reached")?;
            assert!(
                ctx.state.try_write().is_ok(),
                "ctx.state write lock was still held during async Mantle PUT mirror!"
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(250), ctx.acquire_write_turn())
                    .await
                    .is_ok_and(|g| g.is_some()),
                "write actor exclusive turn was still held during async Mantle PUT mirror!"
            );
            let _ = put_release_tx.send(());
            let (put_code, _, _, put_resp_bytes) = put_jh.await?;
            let put_resp_str = String::from_utf8_lossy(put_resp_bytes.as_slice());
            assert_eq!(put_code, 200, "POST /v1/cas/put failed: {put_resp_str}");
            let put_json: serde_json::Value = serde_json::from_str(&put_resp_str)?;
            let expected_rel = format!("objects/{}/{put_hex}", put_hex.get(..2).unwrap_or("00"));
            assert_eq!(put_json["mantle_cas_mirrored"], serde_json::json!(true));
            assert_eq!(
                put_json["sharded_rel_path"],
                serde_json::json!(expected_rel)
            );
            let mirrored = put_store
                .lock()
                .map_err(|_| "put_store lock poisoned")?
                .get(&put_hex)
                .cloned();
            assert_eq!(mirrored, Some(put_bytes));

            actor_h.abort();
            Ok(())
        });

        let _ = srv_handle.join();
        let _ = fs::remove_dir_all(&base);
        res
    }

    #[test]
    fn wave48_cas_dir_write_atomic_concurrent_threads_no_collision() -> TestResult {
        let base = std::env::temp_dir().join(format!(
            "kiln2-w48-cas-concurrent-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cas_dir_str = base.to_string_lossy().into_owned();

        for round in 0..8usize {
            let payload = format!("wave48-concurrent-atomic-payload-round-{round}").into_bytes();
            let hex = Blake3Hex64::hash_bytes(&payload).to_hex();
            let shard = hex.get(..2).ok_or("missing hex prefix")?.to_owned();
            let threads = 16usize;
            let barrier = Arc::new(std::sync::Barrier::new(threads));
            let mut handles = Vec::with_capacity(threads);

            for _ in 0..threads {
                let b = Arc::clone(&barrier);
                let dir = cas_dir_str.clone();
                let hx = hex.clone();
                let bytes = payload.clone();
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    cas_dir_write_atomic(&dir, &hx, &bytes)
                }));
            }

            for h in handles {
                let write_res = h.join().map_err(|_| "worker thread panicked")?;
                assert!(
                    write_res.is_ok(),
                    "concurrent cas_dir_write_atomic failed on round {round}: {write_res:?}"
                );
            }

            let shard_dir = base.join("objects").join(&shard);
            assert_eq!(fs::read(shard_dir.join(&hex))?, payload);
            assert_eq!(fs::read(base.join(&hex))?, payload);
            for dir_to_check in [&shard_dir, &base] {
                for entry in fs::read_dir(dir_to_check)? {
                    let name = entry?.file_name();
                    let s = name.to_string_lossy();
                    assert!(
                        !s.contains(".tmp."),
                        "stale temp file left behind after concurrent writes: {s}"
                    );
                }
            }
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn wave48_mantle_cas_url_validation_rejects_malformed_and_injection() -> TestResult {
        for (raw, expected) in [
            ("http://127.0.0.1:8080", "127.0.0.1:8080"),
            ("http://127.0.0.1:8080/", "127.0.0.1:8080"),
            ("http://[::1]:8080", "[::1]:8080"),
            (
                "http://mantle-cas.internal:9000",
                "mantle-cas.internal:9000",
            ),
        ] {
            assert_eq!(
                parse_mantle_cas_host_port(raw).as_deref(),
                Some(expected),
                "expected valid mantle-cas-url to parse: {raw:?}"
            );
        }

        let bad_urls = [
            "",
            "https://127.0.0.1:8080",
            "ftp://127.0.0.1:8080",
            "127.0.0.1:8080",
            "http://127.0.0.1:8080\r\nX-Injected: 1",
            "http://127.0.0.1:8080\n",
            "http://127.0.0.1:8080\0",
            "http://127.0.0.1:8080 extra",
            " http://127.0.0.1:8080",
            "http://127.0.0.1:8080/v1/evil",
            "http://127.0.0.1:8080/../secret",
            "http://127.0.0.1:8080//",
            "http://127.0.0.1:8080?q=1",
            "http://127.0.0.1:8080#frag",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:+80",
            "http://..:8080",
            "http://a..b:8080",
            "http://[notv6]:8080",
        ];
        for raw in bad_urls {
            assert_eq!(
                parse_mantle_cas_host_port(raw),
                None,
                "expected invalid mantle-cas-url to be rejected fail-closed: {raw:?}"
            );
        }

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mock_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let probe_hex = Blake3Hex64::hash_bytes(b"url-validation-probe").to_hex();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            for bad in [
                format!("https://{mock_addr}"),
                format!("http://{mock_addr}/injected"),
                format!("http://{mock_addr}\r\nX-Evil: 1"),
                format!("http://{mock_addr}/../etc/passwd"),
            ] {
                assert_eq!(
                    mantle_cas_http_async(&bad, "GET", &probe_hex, None, MAX_FLEET_HTTP_BYTES)
                        .await,
                    None,
                    "mantle_cas_http_async must fail-closed without connecting for {bad:?}"
                );
            }
        });
        assert!(
            matches!(
                listener.accept(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "rejected mantle-cas-url must never open a TCP connection"
        );
        Ok(())
    }

    #[test]
    fn wave49_trace_turn_kind_serde_roundtrip_and_exhaustive_replay() -> TestResult {
        let expected_wires = [
            (TraceTurnKind::ClaimAcquire, "claim_acquire"),
            (TraceTurnKind::ClaimTouch, "claim_touch"),
            (TraceTurnKind::ClaimRenew, "claim_renew"),
            (TraceTurnKind::ClaimWiden, "claim_widen"),
            (TraceTurnKind::ClaimNarrow, "claim_narrow"),
            (TraceTurnKind::ClaimRelease, "claim_release"),
            (TraceTurnKind::ProjectEnroll, "project_enroll"),
            (TraceTurnKind::GithubWebhook, "github_webhook"),
            (TraceTurnKind::MergeVerdict, "merge_verdict"),
            (TraceTurnKind::WorkflowAdmit, "workflow_admit"),
            (TraceTurnKind::ChangeSubmit, "change_submit"),
            (TraceTurnKind::ChangeDecide, "change_decide"),
            (TraceTurnKind::ComputeReserve, "compute_reserve"),
        ];
        assert_eq!(TraceTurnKind::ALL.len(), expected_wires.len());
        for (kind, wire) in expected_wires {
            assert_eq!(kind.as_str(), wire);
            let encoded = serde_json::to_string(&kind)?;
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: TraceTurnKind = serde_json::from_str(&encoded)?;
            assert_eq!(decoded, kind);
        }
        assert_eq!(
            serde_json::from_str::<TraceTurnKind>("\"workflow_upsert\"")?,
            TraceTurnKind::WorkflowAdmit
        );
        assert_eq!(
            serde_json::from_str::<TraceTurnKind>("\"change_upsert\"")?,
            TraceTurnKind::ChangeSubmit
        );
        assert!(serde_json::from_str::<TraceTurnKind>("\"unknown_turn_kind\"").is_err());

        let mut actor = SdlcDataspaceActor::new("wave49-replay", "actor-1", 1)?;
        let mut projects = BTreeMap::new();
        let mut forge_events = Vec::new();
        let mut workflows = Vec::new();
        let mut changes = Vec::new();
        let pre = actor.snapshot().state_digest;

        let acq_turn = mk! { TraceTurnRecord {
            turn_index: 1,
            commit_index: 2,
            term: 1,
            kind: TraceTurnKind::ClaimAcquire,
            pre_state_digest: pre,
            post_state_digest: pre,
            timestamp_ms: 1_700_000_000_000,
            payload_json: serde_json::json!({
                "holder": { "session_id": "w49-replay", "host": "local" },
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli/src/server.rs" }],
                "lease_secs": 300,
                "purpose": "exhaustive typed replay check"
            }),
            prev_turn_hash: "genesis".into(),
            turn_hash: String::new()
        } };
        assert!(
            replay_one_turn(
                &mut actor,
                &mut projects,
                &mut forge_events,
                &mut workflows,
                &mut changes,
                &acq_turn
            )
            .is_ok()
        );
        assert_eq!(actor.snapshot().active_claims.len(), 1);

        let cr_turn = mk! { TraceTurnRecord {
            turn_index: 2,
            commit_index: 3,
            term: 1,
            kind: TraceTurnKind::ComputeReserve,
            pre_state_digest: actor.snapshot().state_digest,
            post_state_digest: actor.snapshot().state_digest,
            timestamp_ms: 1_700_000_001_000,
            payload_json: serde_json::json!({ "allocation_id": "alloc-1" }),
            prev_turn_hash: "genesis".into(),
            turn_hash: String::new()
        } };
        assert!(
            replay_one_turn(
                &mut actor,
                &mut projects,
                &mut forge_events,
                &mut workflows,
                &mut changes,
                &cr_turn
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn wave49_write_authority_mode_exhaustive_admission() -> TestResult {
        for role in [NodeRole::Leader, NodeRole::Follower, NodeRole::Witness] {
            let mode =
                WriteAuthorityMode::resolve(true, role, Some("leader-1:8096"), Some("node-1"));
            assert_eq!(mode, WriteAuthorityMode::ShadowReadOnly);
            let err = mode.admit(role, 7, Some("node-1"), "shadow_readonly forbids test");
            assert!(matches!(err, Err((403, ref b)) if b.contains("shadow_readonly forbids test")));
        }
        for role in [NodeRole::Follower, NodeRole::Witness] {
            let mode = WriteAuthorityMode::resolve(
                false,
                role,
                Some("http://leader-hint:8096"),
                Some("node-1"),
            );
            assert_eq!(
                mode,
                WriteAuthorityMode::FollowerReadOnly {
                    leader_hint: Some("http://leader-hint:8096".into())
                }
            );
            let err = mode.admit(role, 9, Some("node-1"), "shadow forbidden");
            let Err((code, body)) = err else {
                return Err("expected 503 not_leader for follower/witness".into());
            };
            assert_eq!(code, 503);
            let v: serde_json::Value = serde_json::from_str(&body)?;
            assert_eq!(v["error"], serde_json::json!("not_leader"));
            assert_eq!(v["role"], serde_json::json!(role.as_str()));
            assert_eq!(v["current_term"], serde_json::json!(9));
            assert_eq!(
                v["leader_hint"],
                serde_json::json!("http://leader-hint:8096")
            );
        }
        let leader = WriteAuthorityMode::resolve(false, NodeRole::Leader, None, Some("node-1"));
        assert_eq!(leader, WriteAuthorityMode::LeaderReadWrite);
        assert!(
            leader
                .admit(NodeRole::Leader, 9, Some("node-1"), "shadow forbidden")
                .is_ok()
        );
        Ok(())
    }

    #[test]
    fn wave49_pipelined_join_claim_commit_and_otel_stages() -> TestResult {
        let base = std::env::temp_dir().join(format!(
            "kiln2-w49-join-otel-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cas_dir = base.join("cas");
        let db_path = base.join("state.redb");
        fs::create_dir_all(&cas_dir)?;

        // Helper to drain a complete HTTP/1.1 request (headers + Content-Length body) so dropping the socket never sends TCP RST.
        fn drain_http_req(s: &mut std::net::TcpStream) -> String {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = Vec::with_capacity(4_096);
            let mut chunk = [0u8; 4_096];
            let hdr_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => return String::from_utf8_lossy(&buf).into_owned(),
                    Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                }
            };
            let head = String::from_utf8_lossy(buf.get(..hdr_end).unwrap_or(&[])).into_owned();
            let cl: usize = head
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len().saturating_sub(hdr_end) < cl {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                }
            }
            head
        }

        // Mock Raft peer returning 200 OK on /v1/raft/append (verifies concurrent push_envelope_to_peers_async).
        let peer_ln = TcpListener::bind("127.0.0.1:0")?;
        let peer_addr = peer_ln.local_addr()?;
        let peer_h = std::thread::spawn(move || {
            if let Ok((mut s, _)) = peer_ln.accept() {
                let _ = drain_http_req(&mut s);
                let body = r#"{"ok":true,"term":1,"applied":1}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });

        // Mock Mantle CAS HTTP server handling 1 PUT + 1 GET.
        let mantle_ln = TcpListener::bind("127.0.0.1:0")?;
        let mantle_addr = mantle_ln.local_addr()?;
        let remote_blob = b"wave49-remote-mantle-blob".to_vec();
        let remote_hex = Blake3Hex64::hash_bytes(&remote_blob).to_hex();
        let remote_blob_srv = remote_blob.clone();
        let mantle_h = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut s, _)) = mantle_ln.accept() else {
                    break;
                };
                let head = drain_http_req(&mut s);
                if head.starts_with("PUT ") {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        remote_blob_srv.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(&remote_blob_srv);
                }
                let _ = s.flush();
            }
        });

        let cfg = FleetServerConfig {
            redb_db_path: Some(db_path.to_string_lossy().into_owned()),
            cas_dir: Some(cas_dir.to_string_lossy().into_owned()),
            mantle_cas_url: Some(format!("http://{mantle_addr}")),
            replication_peers: vec![format!("http://{peer_addr}")],
            local_node_id: Some("leader-w49".into()),
            ..FleetServerConfig::default()
        };
        let db = Arc::new(redb_open_or_create(&db_path.to_string_lossy())?);
        let mut env = valid_redb_envelope("wave49-join-otel", 1, 1, 1, "leader-w49")?;
        env.projects.insert(
            "OnixResearch/kiln2".into(),
            mk! { EnrolledProject {
                repo: "OnixResearch/kiln2".into(),
                vcs: "jj".into(),
                default_branch: "main".into(),
                claim_units: vec!["crates/kiln-cli/src/server.rs".into()],
                cairn_enabled: true,
                vein_octet_enabled: true,
                mneme_enabled: true,
                mantle_native: true,
                tier: Some("tier1".into())
            } },
        );
        let actor = hydrate_actor_from_envelope(&env)?;
        let multiraft = init_multiraft_host(&cfg, "leader-w49")?;
        let mut init_state = mk! { ServeState {
            env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
            prolly_root: String::new(), prolly_block_hashes: Vec::new(),
            compute_state: cap_core::CapacityState::default(),
            persisted_reservations: Vec::new(), actor_wasm_audit: None,
            stream: Stream::new(), last_now_ms: 0, db: Some(db), replicated_peers_ok: 0,
            seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
            trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
            last_leader_contact: Instant::now(), snap_dirty: false,
            cached_projects_root: String::new(), cached_forge_root: String::new(),
            cached_projects_bytes: 0,
            ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
            pruned_since_compact: 0
        } };
        let init_snap = effective_snap_state(&init_state);
        let _ = collect_state_cas_blocks(
            &mut init_state.env,
            &init_snap,
            "genesis",
            (
                &mut init_state.cached_projects_root,
                &mut init_state.cached_forge_root,
                &mut init_state.cached_projects_bytes,
            ),
            (true, true),
        )?;
        assert!(
            init_state.cached_projects_bytes > 0,
            "cached_projects_bytes must be populated from projects serialization"
        );

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let res: TestResult = rt.block_on(async {
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, _mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg: cfg.clone(), cl: "wave49-join-otel".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx
            } });
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));

            // 1. Pipelined tokio::join! claim acquire (Redb spawn_blocking + peer replication).
            let acq_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/claims/acquire".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "holder": { "session_id": "w49-join", "host": "local" },
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli/src/server.rs" }],
                    "lease_secs": 300,
                    "purpose": "pipelined join commit test"
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (acq_code, _, _, acq_body) = dispatch_fleet_http_async(&ctx, Ok(acq_req)).await;
            let acq_str = String::from_utf8_lossy(acq_body.as_slice());
            assert_eq!(acq_code, 200, "claim acquire failed: {acq_str}");
            let acq_json: serde_json::Value = serde_json::from_str(&acq_str)?;
            assert_eq!(acq_json["redb_durable"], serde_json::json!(true));
            assert_eq!(acq_json["replicated_peers_ok"], serde_json::json!(1));
            assert!(ctx.metrics.projects_bytes_saved.load(Ordering::Relaxed) > 0);

            // 2. CAS put + remote Mantle CAS fallback GET -> records CasLocalIo + MantleCasHttp.
            let put_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/cas/put".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: b"wave49-local-cas-put".to_vec(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (put_code, _, _, _) = dispatch_fleet_http_async(&ctx, Ok(put_req)).await;
            assert_eq!(put_code, 200);

            let get_req = mk! { ParsedReq {
                method: "GET".into(),
                path: format!("/v1/cas/block/{remote_hex}"),
                query: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (get_code, _, _, get_body) = dispatch_fleet_http_async(&ctx, Ok(get_req)).await;
            assert_eq!(get_code, 200);
            assert_eq!(get_body.as_slice(), remote_blob.as_slice());

            // 3. Verify all OTel stages recorded + bottleneck_summary present.
            let snap = ctx.telemetry.snapshot_json();
            for stage in [
                "auth_check",
                "actor_queue",
                "state_apply",
                "prolly_sync",
                "redb_commit",
                "iroh_replicate",
                "cas_local_io",
                "mantle_cas_http",
                "total_request",
            ] {
                let cnt = snap["stages"][stage]["count"].as_u64().unwrap_or(0);
                assert!(cnt > 0, "expected OTel stage {stage} count > 0, got {snap}");
            }
            assert!(
                snap["bottleneck_summary"]["top_stage"].as_str().is_some(),
                "expected non-null bottleneck_summary.top_stage: {snap}"
            );

            // 4. Fail-closed durability check: broken cas_dir (regular file instead of dir) => 500, NEVER 200.
            let bad_cas_file = base.join("not-a-dir");
            fs::write(&bad_cas_file, b"file-blocks-mkdir")?;
            let fail_cfg = FleetServerConfig {
                cas_dir: Some(bad_cas_file.to_string_lossy().into_owned()),
                ..FleetServerConfig::default()
            };
            let fail_env = valid_redb_envelope("wave49-fail-closed", 1, 1, 1, "leader-w49")?;
            let fail_actor = hydrate_actor_from_envelope(&fail_env)?;
            let fail_mr = init_multiraft_host(&fail_cfg, "leader-w49")?;
            let fail_state = mk! { ServeState {
                env: fail_env, actor: fail_actor, multiraft: fail_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (fsse, _),
                (fsh, _),
                (fce, frct, frcr, fcas_t, fcas_r),
                (fwtx, fwrx),
                (fmtx, _fmrx),
            ) = (
                broadcast::channel(4),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(8),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let fail_ctx = Arc::new(mk! { ServeCtx {
                cfg: fail_cfg, cl: "wave49-fail-closed".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(fail_state), write_tx: fwtx, mraft_pump_tx: fmtx, sse_tx: fsse,
                sse_sem: Arc::new(Semaphore::new(2)), cache_epochs: fce,
                read_cache_txs: frct, read_cache_rxs: frcr, cas_cache_tx: fcas_t, cas_cache_rx: fcas_r, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 4, shutdown_tx: fsh
            } });
            let fail_actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&fail_ctx), fwrx));
            let fail_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/claims/acquire".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "holder": { "session_id": "w49-fail", "host": "local" },
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli/src/server.rs" }],
                    "lease_secs": 300,
                    "purpose": "fail closed durability check"
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (fail_code, _, _, _) = dispatch_fleet_http_async(&fail_ctx, Ok(fail_req)).await;
            assert_eq!(fail_code, 500, "failed local persistence MUST fail-closed with 500");

            actor_h.abort();
            fail_actor_h.abort();
            Ok(())
        });

        let _ = peer_h.join();
        let _ = mantle_h.join();
        let _ = fs::remove_dir_all(&base);
        res
    }

    #[test]
    fn wave50_per_partition_cache_isolation_and_immutable_cas_hit_rate() -> TestResult {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let cfg = FleetServerConfig::default();
            let env = valid_redb_envelope("wave50-part-cache", 1, 1, 1, "leader-w50")?;
            let actor = hydrate_actor_from_envelope(&env)?;
            let multiraft = init_multiraft_host(&cfg, "leader-w50")?;
            let init_state = mk! { ServeState {
                env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
                prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, _mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(64),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg, cl: "wave50-part-cache".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx,
                metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 100, shutdown_tx
            } });
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));

            let make_req = |method: &str, path: &str, body: Vec<u8>| {
                mk! { ParsedReq {
                    method: method.into(),
                    path: path.into(),
                    query: String::new(),
                    headers: BTreeMap::new(),
                    body,
                    iroh_verified: false,
                    uds_peer_uid: None
                } }
            };

            let enroll_body = serde_json::to_vec(&serde_json::json!({
                "repo": "OnixResearch/kiln2",
                "vcs": "jj",
                "default_branch": "main",
                "claim_units": ["crates/kiln-cli/src/server.rs"],
                "tier": "core-infra"
            }))?;
            let (ec, _, _, _) = dispatch_fleet_http_async(
                &ctx,
                Ok(make_req("POST", "/v1/projects/enroll", enroll_body)),
            )
            .await;
            assert_eq!(ec, 200);

            let change_body = serde_json::to_vec(&serde_json::json!({
                "change_id": "w50-part-cr",
                "repo": "OnixResearch/kiln2",
                "tier": "core-infra",
                "base_branch": "main",
                "head_sha": "abc12345",
                "head_digest": Blake3Hex64::hash_bytes(b"w50-part-cr-head"),
                "route_kind": "human_ban5_approval_required",
                "gate_digest": "b3:gate",
                "cas_bundle_hash": "b3:bundle",
                "changed_files": ["crates/kiln-cli/src/server.rs"]
            }))?;
            let (cc, _, _, _) =
                dispatch_fleet_http_async(&ctx, Ok(make_req("POST", "/v1/changes", change_body)))
                    .await;
            assert_eq!(cc, 200);

            let cas_blob = b"wave50-immutable-cas-payload".to_vec();
            let cas_hex = Blake3Hex64::hash_bytes(&cas_blob).to_hex();
            let (pc, _, _, _) = dispatch_fleet_http_async(
                &ctx,
                Ok(make_req("POST", "/v1/cas/put", cas_blob.clone())),
            )
            .await;
            assert_eq!(pc, 200);

            let proj_epoch_before =
                ctx.cache_epochs[CachePartition::Projects.index()].load(Ordering::Acquire);
            let changes_epoch_before =
                ctx.cache_epochs[CachePartition::Changes.index()].load(Ordering::Acquire);
            let claims_epoch_before =
                ctx.cache_epochs[CachePartition::Claims.index()].load(Ordering::Acquire);

            // Warm 1x + interleaved claim writes + 20x reads across Projects, Changes, and ImmutableCas.
            for i in 0..20usize {
                if i % 4 == 0 {
                    let acq_body = serde_json::to_vec(&serde_json::json!({
                        "holder": format!("w50-cache-{i}@local"),
                        "scopes": [{ "target": "OnixResearch/kiln2", "unit": format!("unit-{i}") }],
                        "lease_secs": 300,
                        "purpose": format!("w50 partition isolation write {i}")
                    }))?;
                    let (ac, _, _, _) = dispatch_fleet_http_async(
                        &ctx,
                        Ok(make_req("POST", "/v1/claims/acquire", acq_body)),
                    )
                    .await;
                    assert_eq!(ac, 200);
                }
                let (p_code, _, _, _) = dispatch_fleet_http_async(
                    &ctx,
                    Ok(make_req("GET", "/v1/projects", Vec::new())),
                )
                .await;
                assert_eq!(p_code, 200);
                let (c_code, _, _, _) =
                    dispatch_fleet_http_async(&ctx, Ok(make_req("GET", "/v1/changes", Vec::new())))
                        .await;
                assert_eq!(c_code, 200);
                let (b_code, _, _, b_bytes) = dispatch_fleet_http_async(
                    &ctx,
                    Ok(make_req(
                        "GET",
                        &format!("/v1/cas/block/{cas_hex}"),
                        Vec::new(),
                    )),
                )
                .await;
                assert_eq!(b_code, 200);
                assert_eq!(b_bytes.as_slice(), cas_blob.as_slice());
            }

            assert_eq!(
                ctx.cache_epochs[CachePartition::Projects.index()].load(Ordering::Acquire),
                proj_epoch_before,
                "claim writes MUST NOT bump Projects cache epoch"
            );
            assert_eq!(
                ctx.cache_epochs[CachePartition::Changes.index()].load(Ordering::Acquire),
                changes_epoch_before,
                "claim writes MUST NOT bump Changes cache epoch"
            );
            assert!(
                ctx.cache_epochs[CachePartition::Claims.index()].load(Ordering::Acquire)
                    > claims_epoch_before,
                "claim writes MUST bump Claims cache epoch"
            );

            let (mc, _, _, mb) =
                dispatch_fleet_http_async(&ctx, Ok(make_req("GET", "/v1/metrics", Vec::new())))
                    .await;
            assert_eq!(mc, 200);
            let mv: serde_json::Value = serde_json::from_slice(&mb)?;
            let hit_bps = mv["read_cache_hit_bps"].as_u64().unwrap_or(0);
            assert!(
                hit_bps >= 9_000,
                "expected read_cache_hit_bps >= 9000 (>90%), got {hit_bps}: {mv}"
            );
            let parts = &mv["read_cache_partitions"];
            assert_eq!(parts["projects"]["hits"].as_u64(), Some(19));
            assert_eq!(parts["changes"]["hits"].as_u64(), Some(19));
            assert_eq!(parts["immutable_cas"]["hits"].as_u64(), Some(19));
            assert_eq!(parts["immutable_cas"]["epoch"].as_u64(), Some(1));
            for name in ["claims", "projects", "changes", "immutable_cas", "global"] {
                assert!(
                    parts.get(name).is_some(),
                    "missing partition {name} in read_cache_partitions: {mv}"
                );
            }

            actor_h.abort();
            Ok::<(), Box<dyn Error>>(())
        })?;
        Ok(())
    }

    #[test]
    fn wave50_http_parse_excludes_keepalive_idle_sleep() -> TestResult {
        let dir = std::env::temp_dir().join(format!(
            "kiln2-w50-ka-parse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        let snap_path = dir.join("snap.json");
        let env = valid_redb_envelope("shadow-w50-ka", 1, 1, 1, "leader-w50")?;
        fs::write(&snap_path, serde_json::to_vec(&env)?)?;

        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 3,
            shadow_readonly: true,
            redb_snapshot_path: Some(snap_path.display().to_string()),
            ..FleetServerConfig::default()
        };
        let eps = LiveEndpoints::default();
        let srv = std::thread::spawn(move || serve_fleet_http(&cfg, &eps, "shadow-w50-ka"));
        for _ in 0..50 {
            if TcpStream::connect(addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let mut sock = TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        let ka_req =
            format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\n\r\n");
        let (c1, _, keep1) =
            http_exchange_once(&mut sock, ka_req.as_bytes(), None, MAX_FLEET_HTTP_BYTES)
                .ok_or_else(|| te("first keep-alive GET failed"))?;
        assert_eq!(c1, 200);
        assert!(keep1);

        // Sleep 150ms idle on the open keep-alive socket before sending request #2.
        std::thread::sleep(Duration::from_millis(150));

        let (c2, _, keep2) =
            http_exchange_once(&mut sock, ka_req.as_bytes(), None, MAX_FLEET_HTTP_BYTES)
                .ok_or_else(|| te("second keep-alive GET failed"))?;
        assert_eq!(c2, 200);
        assert!(keep2);

        let m_req =
            format!("GET /v1/metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let (mc, mb_raw, _) =
            http_exchange_once(&mut sock, m_req.as_bytes(), None, MAX_FLEET_HTTP_BYTES)
                .ok_or_else(|| te("metrics GET failed"))?;
        assert_eq!(mc, 200);
        let mv: serde_json::Value = serde_json::from_slice(&mb_raw)?;
        assert!(
            mv["keepalive_reused_reqs"].as_u64().unwrap_or(0) >= 2,
            "expected keepalive reuse >= 2: {mv}"
        );
        let hp = &mv["telemetry"]["stages"]["http_parse"];
        assert!(
            hp["count"].as_u64().unwrap_or(0) >= 2,
            "expected http_parse count >= 2: {mv}"
        );
        let max_us = hp["max_us"].as_u64().unwrap_or(u64::MAX);
        assert!(
            max_us < 100_000,
            "150ms keep-alive idle wait MUST NOT inflate http_parse max_us (got {max_us}): {mv}"
        );

        let _ = srv.join();
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn wave50_follower_redb_vs_quic_rtt_split_and_nonblocking_mraft_pump() -> TestResult {
        let mraft_hits = Arc::new(AtomicUsize::new(0));
        let mraft_hits_srv = Arc::clone(&mraft_hits);
        let peer_ln = TcpListener::bind("127.0.0.1:0")?;
        let peer_addr = peer_ln.local_addr()?;
        let peer_h = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut s, _)) = peer_ln.accept() else {
                    break;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::with_capacity(4_096);
                let mut chunk = [0u8; 4_096];
                let hdr_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                    }
                };
                let head = String::from_utf8_lossy(buf.get(..hdr_end).unwrap_or(&[])).into_owned();
                let cl: usize = head
                    .lines()
                    .skip(1)
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                while buf.len().saturating_sub(hdr_end) < cl {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                    }
                }
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let body = if path == "/v1/multiraft/frame" {
                    mraft_hits_srv.fetch_add(1, Ordering::AcqRel);
                    std::thread::sleep(Duration::from_millis(250));
                    r#"{"ok":true,"delivered":1,"replies":[]}"#
                } else {
                    std::thread::sleep(Duration::from_millis(12));
                    r#"{"ok":true,"term":1,"applied":1,"follower_redb_us":4200}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
                if path == "/v1/multiraft/frame" {
                    break;
                }
            }
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let res: TestResult = rt.block_on(async {
            let cfg = FleetServerConfig {
                replication_peers: vec![format!("http://{peer_addr}")],
                local_node_id: Some("leader-w50".into()),
                peer_trust_root: Some("peer-w50".into()),
                ..FleetServerConfig::default()
            };
            let env = valid_redb_envelope("wave50-mraft-rtt", 1, 1, 1, "leader-w50")?;
            let actor = hydrate_actor_from_envelope(&env)?;
            let mut multiraft = init_multiraft_host(&cfg, "leader-w50")?;
            let mut seed_frames = Vec::new();
            let gid = asp::SdlcPartition::Claims.group_id();
            if let Some(gs) = multiraft.group_state(gid)
                && let Ok(rep) = multiraft.step_group(
                    gid,
                    molten_raft_core::model::ReplicaEvent::ElectionTimeout {
                        timer_ref: gs.active_election_timer_ref.clone(),
                    },
                )
            {
                seed_frames.extend(rep.outbound_frames);
            }
            assert!(
                !seed_frames.is_empty(),
                "expected seeded outbound Multi-Raft frames for pump actor test"
            );
            let init_state = mk! { ServeState {
                env, actor, multiraft, multiraft_ops: 0, mraft_outbox: seed_frames,
                prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg: cfg.clone(), cl: "wave50-mraft-rtt".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx,
                metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx
            } });
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));
            let pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&ctx), mraft_pump_rx));

            let req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/claims/acquire".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "holder": "w50-rtt@local",
                    "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli/src/server.rs" }],
                    "lease_secs": 300,
                    "purpose": "w50 nonblocking pump and rtt split"
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let t0 = Instant::now();
            let (code, _, _, _) = dispatch_fleet_http_async(&ctx, Ok(req)).await;
            let req_elapsed = t0.elapsed();
            assert_eq!(code, 200);
            assert!(
                req_elapsed < Duration::from_millis(180),
                "client HTTP write blocked on Multi-Raft pump ({req_elapsed:?} >= 180ms)"
            );

            // Wait for background Multi-Raft pump actor to deliver to the mock peer.
            for _ in 0..40 {
                if mraft_hits.load(Ordering::Acquire) > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                mraft_hits.load(Ordering::Acquire) >= 1,
                "expected background Multi-Raft pump actor to deliver frames"
            );

            let snap = ctx.telemetry.snapshot_json();
            assert_eq!(
                snap["stages"]["follower_redb_commit"]["count"].as_u64(),
                Some(1),
                "{snap}"
            );
            assert_eq!(
                snap["stages"]["follower_redb_commit"]["max_us"].as_u64(),
                Some(4200),
                "{snap}"
            );
            assert_eq!(
                snap["stages"]["quic_rtt"]["count"].as_u64(),
                Some(1),
                "{snap}"
            );
            assert!(
                snap["stages"]["quic_rtt"]["max_us"].as_u64().unwrap_or(0) > 0,
                "expected quic_rtt > 0 when repl_us > follower_redb_us: {snap}"
            );

            // Verify follower-side handle_raft_append records RedbCommit and returns follower_redb_us.
            let f_cfg = FleetServerConfig {
                peer_trust_root: Some("leader-w50".into()),
                local_node_id: Some("follower-w50".into()),
                role: NodeRole::Follower,
                ..FleetServerConfig::default()
            };
            let f_env = valid_redb_envelope("wave50-mraft-rtt", 1, 1, 1, "leader-w50")?;
            let f_actor = hydrate_actor_from_envelope(&f_env)?;
            let f_mr = init_multiraft_host(&f_cfg, "follower-w50")?;
            let mut f_state = mk! { ServeState {
                env: f_env, actor: f_actor, multiraft: f_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Follower, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let leader_env = ctx.state.read().await.env.clone();
            let append_body = serde_json::to_vec(&mk! { RaftAppendRequest {
                term: leader_env.hard_state.current_term,
                leader_id: "leader-w50".into(),
                prev_log_index: 1,
                entries: vec![leader_env],
                projects_omitted_root: None
            } })?;
            let mut hdrs = BTreeMap::new();
            hdrs.insert("x-kiln2-peer-id".into(), "leader-w50".into());
            let f_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/raft/append".into(),
                query: String::new(),
                headers: hdrs,
                body: append_body,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let f_metrics = ServeMetrics::default();
            let f_telemetry = crate::telemetry::TelemetryRegistry::default();
            let (fc, fb) = handle_raft_append(
                &f_cfg,
                "wave50-mraft-rtt",
                &f_req,
                &mut f_state,
                &f_metrics,
                &f_telemetry,
            );
            assert_eq!(fc, 200, "follower append failed: {fb}");
            let fv: serde_json::Value = serde_json::from_str(&fb)?;
            assert_eq!(fv["applied"].as_u64(), Some(1), "{fb}");
            assert!(
                fv["follower_redb_us"].is_u64(),
                "expected follower_redb_us in append response: {fb}"
            );
            assert_eq!(
                f_telemetry.snapshot_json()["stages"]["redb_commit"]["count"].as_u64(),
                Some(1),
                "follower telemetry must record RedbCommit"
            );

            actor_h.abort();
            pump_h.abort();
            Ok(())
        });

        let _ = peer_h.join();
        res
    }

    #[test]
    fn wave50_change_tier_and_route_kind_serde_roundtrip() -> TestResult {
        let tiers = [
            (
                ChangeTier::CoreInfra,
                "core-infra",
                &["core-infra", "core_infra", "ban5"][..],
            ),
            (ChangeTier::Kernel, "kernel", &["kernel"][..]),
            (ChangeTier::Factory, "factory", &["factory"][..]),
            (ChangeTier::LabApp, "lab-app", &["lab-app", "lab_app"][..]),
            (ChangeTier::Ui, "ui", &["ui"][..]),
            (ChangeTier::Tier1, "tier-1", &["tier-1", "tier1"][..]),
            (ChangeTier::Tier2, "tier-2", &["tier-2", "tier2"][..]),
            (ChangeTier::Tier3, "tier-3", &["tier-3", "tier3"][..]),
        ];
        for (variant, canonical, aliases) in tiers {
            assert_eq!(variant.as_str(), canonical);
            assert_eq!(serde_json::to_value(variant)?, serde_json::json!(canonical));
            for wire in aliases {
                let parsed: ChangeTier = serde_json::from_value(serde_json::json!(wire))?;
                assert_eq!(parsed, variant);
            }
        }
        assert!(serde_json::from_value::<ChangeTier>(serde_json::json!("unknown-tier")).is_err());

        let routes = [
            (
                ChangeRouteKind::AutoMergeReady,
                "auto_merge_ready",
                &["auto_merge_ready"][..],
            ),
            (
                ChangeRouteKind::HumanBan5ApprovalRequired,
                "human_ban5_approval_required",
                &["human_ban5_approval_required", "ban5"][..],
            ),
            (
                ChangeRouteKind::HumanApprovalRequired,
                "human_approval_required",
                &["human_approval_required"][..],
            ),
            (
                ChangeRouteKind::SpeculativeMerge,
                "speculative_merge",
                &["speculative_merge"][..],
            ),
            (ChangeRouteKind::Rejected, "rejected", &["rejected"][..]),
        ];
        for (variant, canonical, aliases) in routes {
            assert_eq!(variant.as_str(), canonical);
            assert_eq!(serde_json::to_value(variant)?, serde_json::json!(canonical));
            for wire in aliases {
                let parsed: ChangeRouteKind = serde_json::from_value(serde_json::json!(wire))?;
                assert_eq!(parsed, variant);
            }
        }
        assert!(serde_json::from_value::<ChangeRouteKind>(serde_json::json!("wild_card")).is_err());
        Ok(())
    }

    #[test]
    fn wave51_noop_multiraft_heartbeat_does_not_bump_global_cache_epoch() -> TestResult {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        rt.block_on(async {
            let follower_ln = AsyncTcpListener::bind("127.0.0.1:0").await?;
            let follower_addr = follower_ln.local_addr()?;

            let f_cfg = FleetServerConfig {
                local_node_id: Some("node-b".into()),
                peer_trust_root: Some("node-a,node-c".into()),
                role: NodeRole::Follower,
                ..FleetServerConfig::default()
            };
            let f_env = valid_redb_envelope("wave51-mraft-cache", 1, 1, 1, "node-a")?;
            let f_actor = hydrate_actor_from_envelope(&f_env)?;
            let f_mr = init_multiraft_host(&f_cfg, "node-b")?;
            let f_state = mk! { ServeState {
                env: f_env, actor: f_actor, multiraft: f_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Follower, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (f_sse_tx, _),
                (f_shutdown_tx, _),
                (f_epochs, f_rc_tx, f_rc_rx, f_cas_tx, f_cas_rx),
                (f_write_tx, f_write_rx),
                (f_pump_tx, f_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let f_ctx = Arc::new(mk! { ServeCtx {
                cfg: f_cfg, cl: "wave51-mraft-cache".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(f_state), write_tx: f_write_tx, mraft_pump_tx: f_pump_tx,
                sse_tx: f_sse_tx, sse_sem: Arc::new(Semaphore::new(4)), cache_epochs: f_epochs,
                read_cache_txs: f_rc_tx, read_cache_rxs: f_rc_rx, cas_cache_tx: f_cas_tx,
                cas_cache_rx: f_cas_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 1024, shutdown_tx: f_shutdown_tx
            } });
            let f_actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&f_ctx), f_write_rx));
            let f_pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&f_ctx), f_pump_rx));
            let f_accept_h = tokio::spawn(accept_loop(
                Arc::clone(&f_ctx),
                follower_ln,
                true,
                Arc::new(Semaphore::new(32)),
            ));

            let l_cfg = FleetServerConfig {
                replication_peers: vec![format!("http://{follower_addr}")],
                local_node_id: Some("node-a".into()),
                peer_trust_root: Some("node-b,node-c".into()),
                role: NodeRole::Leader,
                ..FleetServerConfig::default()
            };
            let l_env = valid_redb_envelope("wave51-mraft-cache", 1, 1, 1, "node-a")?;
            let l_actor = hydrate_actor_from_envelope(&l_env)?;
            let l_mr = init_multiraft_host(&l_cfg, "node-a")?;
            let l_state = mk! { ServeState {
                env: l_env, actor: l_actor, multiraft: l_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (l_sse_tx, _),
                (l_shutdown_tx, _),
                (l_epochs, l_rc_tx, l_rc_rx, l_cas_tx, l_cas_rx),
                (l_write_tx, l_write_rx),
                (l_pump_tx, l_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let l_ctx = Arc::new(mk! { ServeCtx {
                cfg: l_cfg, cl: "wave51-mraft-cache".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(l_state), write_tx: l_write_tx, mraft_pump_tx: l_pump_tx,
                sse_tx: l_sse_tx, sse_sem: Arc::new(Semaphore::new(4)), cache_epochs: l_epochs,
                read_cache_txs: l_rc_tx, read_cache_rxs: l_rc_rx, cas_cache_tx: l_cas_tx,
                cas_cache_rx: l_cas_rx, metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 1024, shutdown_tx: l_shutdown_tx
            } });
            let l_actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&l_ctx), l_write_rx));
            let l_pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&l_ctx), l_pump_rx));

            let gidx = CachePartition::Global.index();
            let l_ep0 = l_ctx.cache_epochs[gidx].load(Ordering::Acquire);
            let f_ep0 = f_ctx.cache_epochs[gidx].load(Ordering::Acquire);

            // First tick elects node-a leader on all 4 partitions (visible sig changes).
            let elected_delivered = tick_multiraft_leader_async(&l_ctx).await;
            assert!(elected_delivered > 0, "expected leader election replies");
            let sig_elected = multiraft_visible_sig(&*l_ctx.state.read().await);
            assert_eq!(sig_elected.2, asp::SdlcPartition::ALL.len());
            let l_ep1 = l_ctx.cache_epochs[gidx].load(Ordering::Acquire);
            let f_ep1 = f_ctx.cache_epochs[gidx].load(Ordering::Acquire);
            assert!(
                l_ep1 > l_ep0,
                "leader Global epoch must bump when Multi-Raft leadership changes"
            );
            assert!(
                f_ep1 > f_ep0,
                "follower Global epoch must bump when Multi-Raft term/commit changes"
            );

            // Stabilize any post-election commit propagation, then record steady-state epochs.
            let _ = tick_multiraft_leader_async(&l_ctx).await;
            let sig_steady = multiraft_visible_sig(&*l_ctx.state.read().await);
            let l_ep_steady = l_ctx.cache_epochs[gidx].load(Ordering::Acquire);
            let f_ep_steady = f_ctx.cache_epochs[gidx].load(Ordering::Acquire);

            // Repeated no-op heartbeats exchange frames but must NOT bump Global cache epoch.
            for _ in 0..2 {
                let hb_delivered = tick_multiraft_leader_async(&l_ctx).await;
                assert!(hb_delivered > 0, "expected heartbeat reply frames");
                assert_eq!(
                    multiraft_visible_sig(&*l_ctx.state.read().await),
                    sig_steady,
                    "no-op heartbeat must not alter visible Multi-Raft signature"
                );
                assert_eq!(
                    l_ctx.cache_epochs[gidx].load(Ordering::Acquire),
                    l_ep_steady,
                    "no-op heartbeat must not bump leader Global cache epoch"
                );
                assert_eq!(
                    f_ctx.cache_epochs[gidx].load(Ordering::Acquire),
                    f_ep_steady,
                    "no-op heartbeat must not bump follower Global cache epoch"
                );
            }

            // Sending no-op heartbeat frames via multiraft_pump_actor_loop must also NOT bump Global.
            let noop_frames: Vec<ScopedWireFrame> = {
                let mut st = l_ctx.state.write().await;
                asp::SdlcPartition::ALL
                    .into_iter()
                    .filter_map(|p| {
                        st.multiraft
                            .step_group(
                                p.group_id(),
                                molten_raft_core::model::ReplicaEvent::HeartbeatTimeout,
                            )
                            .ok()
                            .map(|r| r.outbound_frames)
                    })
                    .flatten()
                    .collect()
            };
            assert!(!noop_frames.is_empty());
            let _ = l_ctx.mraft_pump_tx.send(noop_frames).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                l_ctx.cache_epochs[gidx].load(Ordering::Acquire),
                l_ep_steady,
                "no-op pump actor heartbeat must not bump Global cache epoch"
            );

            // Proposing a new Multi-Raft op advances commit_total -> pump actor MUST bump Global.
            let op_frames = {
                let mut st = l_ctx.state.write().await;
                propose_multiraft_op(&mut st, "claim_acquire", 42, b"wave51-commit-advance");
                std::mem::take(&mut st.mraft_outbox)
            };
            assert!(!op_frames.is_empty());
            let _ = l_ctx.mraft_pump_tx.send(op_frames).await;
            for _ in 0..40 {
                if l_ctx.cache_epochs[gidx].load(Ordering::Acquire) > l_ep_steady {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let sig_after_op = multiraft_visible_sig(&*l_ctx.state.read().await);
            assert!(
                sig_after_op.0 > sig_steady.0,
                "expected commit_total to advance after Multi-Raft proposal: before={sig_steady:?}, after={sig_after_op:?}"
            );
            assert!(
                l_ctx.cache_epochs[gidx].load(Ordering::Acquire) > l_ep_steady,
                "Global cache epoch must bump when Multi-Raft commit_total advances"
            );

            l_actor_h.abort();
            l_pump_h.abort();
            f_actor_h.abort();
            f_pump_h.abort();
            f_accept_h.abort();
            Ok(())
        })
    }

    #[test]
    fn wave51_non_claim_write_commits_off_lock_via_tokio_join() -> TestResult {
        let base = std::env::temp_dir().join(format!(
            "kiln2-w51-nonclaim-join-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base)?;
        let db_path = base.join("state.redb");
        let db = Arc::new(redb_open_or_create(
            db_path.to_str().ok_or("utf8 db path")?,
        )?);

        let peer_in_flight = Arc::new(AtomicUsize::new(0));
        let peer_in_flight_srv = Arc::clone(&peer_in_flight);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let res: TestResult = rt.block_on(async {
            let peer_ln = AsyncTcpListener::bind("127.0.0.1:0").await?;
            let peer_addr = peer_ln.local_addr()?;
            let peer_h = tokio::spawn(async move {
                while let Ok((mut s, _)) = peer_ln.accept().await {
                    let inflight = Arc::clone(&peer_in_flight_srv);
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4_096);
                        let mut chunk = [0u8; 4_096];
                        let hdr_end = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                            }
                        };
                        let head =
                            String::from_utf8_lossy(buf.get(..hdr_end).unwrap_or(&[])).into_owned();
                        let cl: usize = head
                            .lines()
                            .skip(1)
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse().ok())
                            .unwrap_or(0);
                        while buf.len().saturating_sub(hdr_end) < cl {
                            match s.read(&mut chunk).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                            }
                        }
                        let path = head
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let body = if path == "/v1/raft/append" {
                            inflight.fetch_add(1, Ordering::AcqRel);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            inflight.fetch_sub(1, Ordering::AcqRel);
                            r#"{"ok":true,"term":1,"applied":1,"follower_redb_us":1500}"#
                        } else {
                            r#"{"ok":true,"delivered":0,"replies":[]}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.shutdown().await;
                    });
                }
            });
            let cfg = FleetServerConfig {
                redb_db_path: Some(db_path.to_string_lossy().into_owned()),
                replication_peers: vec![format!("http://{peer_addr}")],
                local_node_id: Some("leader-w51".into()),
                peer_trust_root: Some("peer-w51".into()),
                ..FleetServerConfig::default()
            };
            let env = valid_redb_envelope("wave51-nonclaim-join", 1, 1, 1, "leader-w51")?;
            let actor = hydrate_actor_from_envelope(&env)?;
            let multiraft = init_multiraft_host(&cfg, "leader-w51")?;
            let init_state = mk! { ServeState {
                env, actor, multiraft, multiraft_ops: 0, mraft_outbox: Vec::new(),
                prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: Some(Arc::clone(&db)),
                replicated_peers_ok: 0, seen_deliveries: BTreeSet::new(),
                role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (sse_tx, _),
                (shutdown_tx, _),
                (cache_epochs, read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx),
                (write_tx, write_rx),
                (mraft_pump_tx, mraft_pump_rx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(32),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let ctx = Arc::new(mk! { ServeCtx {
                cfg: cfg.clone(), cl: "wave51-nonclaim-join".into(), cap_pubkeys: Vec::new(),
                iroh: None, state: AsyncRwLock::new(init_state), write_tx, mraft_pump_tx, sse_tx,
                sse_sem: Arc::new(Semaphore::new(4)), cache_epochs,
                read_cache_txs, read_cache_rxs, cas_cache_tx, cas_cache_rx,
                metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 64, shutdown_tx
            } });
            let actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&ctx), write_rx));
            let pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&ctx), mraft_pump_rx));

            // 1. POST /v1/projects/enroll while a concurrent probe confirms ctx.state is unlocked during persist/repl.
            let probe_ctx = Arc::clone(&ctx);
            let probe_flag = Arc::clone(&peer_in_flight);
            let probe_h = tokio::spawn(async move {
                let mut unlocked_while_inflight = false;
                for _ in 0..80 {
                    if probe_flag.load(Ordering::Acquire) > 0 {
                        if probe_ctx.state.try_read().is_ok() {
                            unlocked_while_inflight = true;
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                unlocked_while_inflight
            });

            let enroll_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/projects/enroll".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": "OnixResearch/kiln2",
                    "vcs": "jj",
                    "default_branch": "main",
                    "claim_units": ["crates/kiln-cli"]
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (code1, _, _, body1) = dispatch_fleet_http_async(&ctx, Ok(enroll_req)).await;
            assert_eq!(code1, 200, "projects/enroll failed: {}", String::from_utf8_lossy(&body1));
            let v1: serde_json::Value = serde_json::from_slice(&body1)?;
            assert_eq!(v1["enrolled_count"].as_u64(), Some(1), "{v1}");
            assert_eq!(v1["replicated_peers_ok"].as_u64(), Some(1), "{v1}");
            assert!(
                probe_h.await?,
                "expected ctx.state write lock to be released during off-lock persist/replication"
            );

            // 2. POST /v1/changes commits durably via the same tokio::join! pipeline.
            let change_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/changes".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "change_id": "cr-w51-join-1",
                    "repo": "OnixResearch/kiln2",
                    "tier": "core-infra",
                    "base_branch": "main",
                    "head_sha": "abc123def456",
                    "head_digest": Blake3Hex64::hash_bytes(b"w51-head").to_wire(),
                    "route_kind": "auto_merge_ready",
                    "gate_digest": Blake3Hex64::hash_bytes(b"w51-gate").to_wire(),
                    "cas_bundle_hash": Blake3Hex64::hash_bytes(b"w51-cas").to_wire(),
                    "changed_files": ["crates/kiln-cli/src/server.rs"]
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (code2, _, _, body2) = dispatch_fleet_http_async(&ctx, Ok(change_req)).await;
            assert_eq!(code2, 200, "POST /v1/changes failed: {}", String::from_utf8_lossy(&body2));
            let v2: serde_json::Value = serde_json::from_slice(&body2)?;
            assert_eq!(v2["count"].as_u64(), Some(1), "{v2}");
            assert_eq!(v2["redb_durable"].as_bool(), Some(true), "{v2}");
            assert_eq!(v2["replicated_peers_ok"].as_u64(), Some(1), "{v2}");

            // 3. Verify durable Redb commit contents and trace turns.
            let raw_cur = redb_read_current(&db)?.ok_or("missing current envelope in redb")?;
            let persisted: Env = serde_json::from_slice(&raw_cur)?;
            assert!(
                persisted.projects.contains_key("OnixResearch/kiln2"),
                "enrolled project missing from durable Redb state"
            );
            assert!(
                persisted
                    .change_requests
                    .iter()
                    .any(|c| c.change_id == "cr-w51-join-1"),
                "change request missing from durable Redb state"
            );
            let traces = redb_read_traces(Some(&db))?;
            assert_eq!(traces.len(), 2, "expected 2 durable trace turns");
            assert_eq!(traces[0].kind, TraceTurnKind::ProjectEnroll);
            assert_eq!(traces[1].kind, TraceTurnKind::ChangeSubmit);

            // 4. Verify RedbCommit + ProllySync + IrohReplicate telemetry recorded for both writes.
            let tsnap = ctx.telemetry.snapshot_json();
            assert_eq!(
                tsnap["stages"]["redb_commit"]["count"].as_u64(),
                Some(2),
                "{tsnap}"
            );
            assert_eq!(
                tsnap["stages"]["prolly_sync"]["count"].as_u64(),
                Some(2),
                "{tsnap}"
            );
            assert_eq!(
                tsnap["stages"]["iroh_replicate"]["count"].as_u64(),
                Some(2),
                "{tsnap}"
            );

            // 5. Verify memory-only mode (db=None) populates cas_mem cleanly via finalize_post_commit,
            //    and local persist failure fails closed with 500 (never 200 OK).
            let mem_cfg = FleetServerConfig {
                local_node_id: Some("leader-mem".into()),
                ..FleetServerConfig::default()
            };
            let mem_env = valid_redb_envelope("wave51-mem", 1, 1, 1, "leader-mem")?;
            let mem_actor = hydrate_actor_from_envelope(&mem_env)?;
            let mem_mr = init_multiraft_host(&mem_cfg, "leader-mem")?;
            let mem_state = mk! { ServeState {
                env: mem_env, actor: mem_actor, multiraft: mem_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (msse, _),
                (msh, _),
                (mep, mtx, mrx, mctx, mcrx),
                (mwtx, mwrx),
                (mptx, mprx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(16),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let mem_ctx = Arc::new(mk! { ServeCtx {
                cfg: mem_cfg, cl: "wave51-mem".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(mem_state), write_tx: mwtx, mraft_pump_tx: mptx,
                sse_tx: msse, sse_sem: Arc::new(Semaphore::new(4)), cache_epochs: mep,
                read_cache_txs: mtx, read_cache_rxs: mrx, cas_cache_tx: mctx, cas_cache_rx: mcrx,
                metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx: msh
            } });
            let mem_actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&mem_ctx), mwrx));
            let mem_pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&mem_ctx), mprx));
            let mem_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/projects/enroll".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": "OnixResearch/kiln2",
                    "vcs": "jj",
                    "default_branch": "main"
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (mc, _, _, _) = dispatch_fleet_http_async(&mem_ctx, Ok(mem_req)).await;
            assert_eq!(mc, 200);
            assert!(
                !mem_ctx.state.read().await.cas_mem.is_empty(),
                "memory-only non-claim write must apply cas_mem delta in finalize_post_commit"
            );

            let fail_cfg = FleetServerConfig {
                local_node_id: Some("leader-fail".into()),
                redb_snapshot_path: Some("/proc/nonexistent-kiln2-w51-dir/snap.json".into()),
                ..FleetServerConfig::default()
            };
            let fail_env = valid_redb_envelope("wave51-fail", 1, 1, 1, "leader-fail")?;
            let fail_actor = hydrate_actor_from_envelope(&fail_env)?;
            let fail_mr = init_multiraft_host(&fail_cfg, "leader-fail")?;
            let fail_state = mk! { ServeState {
                env: fail_env, actor: fail_actor, multiraft: fail_mr, multiraft_ops: 0,
                mraft_outbox: Vec::new(), prolly_root: String::new(), prolly_block_hashes: Vec::new(),
                compute_state: cap_core::CapacityState::default(),
                persisted_reservations: Vec::new(), actor_wasm_audit: None,
                stream: Stream::new(), last_now_ms: 0, db: None, replicated_peers_ok: 0,
                seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
                trace_turns: Vec::new(), cas_mem: BTreeMap::new(),
                last_leader_contact: Instant::now(), snap_dirty: false,
                cached_projects_root: String::new(), cached_forge_root: String::new(),
                cached_projects_bytes: 0,
                ext_digest_tail: Vec::new(), cached_projects_digest: Blake3Hex64::hash_bytes(b"{}"),
                pruned_since_compact: 0
            } };
            let (
                (fsse, _),
                (fsh, _),
                (fep, ftx, frx, fctx, fcrx),
                (fwtx, fwrx),
                (fptx, fprx),
            ) = (
                broadcast::channel(8),
                watch::channel(false),
                new_partition_caches(),
                tokio_mpsc::channel(16),
                tokio_mpsc::channel(MRAFT_PUMP_CAP),
            );
            let fail_ctx = Arc::new(mk! { ServeCtx {
                cfg: fail_cfg, cl: "wave51-fail".into(), cap_pubkeys: Vec::new(), iroh: None,
                state: AsyncRwLock::new(fail_state), write_tx: fwtx, mraft_pump_tx: fptx,
                sse_tx: fsse, sse_sem: Arc::new(Semaphore::new(4)), cache_epochs: fep,
                read_cache_txs: ftx, read_cache_rxs: frx, cas_cache_tx: fctx, cas_cache_rx: fcrx,
                metrics: ServeMetrics::default(),
                telemetry: crate::telemetry::TelemetryRegistry::default(),
                served: AtomicUsize::new(0), in_flight: AtomicUsize::new(0),
                drained: Notify::new(), limit: 16, shutdown_tx: fsh
            } });
            let fail_actor_h = tokio::spawn(claim_write_actor_loop(Arc::clone(&fail_ctx), fwrx));
            let fail_pump_h = tokio::spawn(multiraft_pump_actor_loop(Arc::clone(&fail_ctx), fprx));
            let fail_req = mk! { ParsedReq {
                method: "POST".into(),
                path: "/v1/projects/enroll".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "repo": "OnixResearch/kiln2",
                    "vcs": "jj",
                    "default_branch": "main"
                }))?,
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (fc, _, _, _) = dispatch_fleet_http_async(&fail_ctx, Ok(fail_req)).await;
            assert_eq!(fc, 500, "failed local persist must fail closed with 500");

            // Wave 58: 500 error span emitted a federated OTel anomaly assertion queryable via /v1/dataspace/assertions.
            let fed_req = mk! { ParsedReq {
                method: "GET".into(),
                path: "/v1/dataspace/assertions".into(),
                query: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
                iroh_verified: false,
                uds_peer_uid: None
            } };
            let (dc, _, _, db_bytes) = dispatch_fleet_http_async(&fail_ctx, Ok(fed_req)).await;
            assert_eq!(dc, 200);
            let fed_doc: serde_json::Value = serde_json::from_slice(&db_bytes)?;
            assert_eq!(fed_doc["schema"], asp::FEDERATED_ASSERTIONS_SCHEMA);
            assert!(
                fed_doc["assertions"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x["kind"] == "otel_anomaly")),
                "expected otel_anomaly federated assertion in {fed_doc}"
            );

            actor_h.abort();
            pump_h.abort();
            mem_actor_h.abort();
            mem_pump_h.abort();
            fail_actor_h.abort();
            fail_pump_h.abort();
            peer_h.abort();
            Ok(())
        });

        drop(db);
        let _ = fs::remove_dir_all(&base);
        res
    }

    #[test]
    fn wave58_federated_ban5_assertion_and_bounded_http_retry_and_timing() -> TestResult {
        // 1. bounded-http-core local URL authority + retry + stage timing classification.
        assert_eq!(
            parse_local_http_authority("http://127.0.0.1:8096/", false).as_deref(),
            Some("127.0.0.1:8096")
        );
        assert_eq!(
            parse_local_http_authority("127.0.0.1:8096", false).as_deref(),
            Some("127.0.0.1:8096")
        );
        assert_eq!(
            parse_local_http_authority("http://[::1]:8096", true).as_deref(),
            Some("[::1]:8096")
        );
        assert!(parse_local_http_authority("http://user@127.0.0.1:8096", true).is_none());
        assert!(parse_local_http_authority("http://127.0.0.1:0", true).is_none());

        let dl = local_http_deadlines();
        assert_eq!(
            http::classify_stage_timing(
                http::StageTiming {
                    stage: http::DeadlineStage::Total,
                    started_ms: 0,
                    finished_ms: 100,
                },
                dl
            ),
            http::TimeoutClass::WithinLimit
        );
        assert_eq!(
            http::classify_stage_timing(
                http::StageTiming {
                    stage: http::DeadlineStage::Total,
                    started_ms: 0,
                    finished_ms: dl.total_ms + 1,
                },
                dl
            ),
            http::TimeoutClass::Expired(http::DeadlineStage::Total)
        );
        let retry_dec = http::plan_retry(http::RetryInput {
            method: http::HttpMethod::Get,
            idempotency: None,
            progress: http::TransmissionProgress::BodyComplete,
            failure: http::AttemptFailure::Status(503),
            attempt: 1,
            elapsed_ms: 10,
            retry: http::RetryProfile {
                max_attempts: 2,
                delay_ms: 20,
            },
            deadlines: dl,
        });
        assert_eq!(
            retry_dec,
            http::RetryDecision::Retry {
                delay_ms: 20,
                next_attempt: 2,
            }
        );

        // 2. approve_ban5 emits a typed molten-dataspace-core federated assertion envelope.
        let bus = FederatedAssertionBus::default();
        bus.set_origin("britton-desktop");
        let head = Blake3Hex64::hash_bytes(b"w58-ban5-head");
        let cr = ChangeRequestRecord {
            change_id: "cr-w58-fed".into(),
            repo: "OnixResearch/kiln2".into(),
            tier: ChangeTier::CoreInfra,
            base_branch: "main".into(),
            head_sha: "abc1234".into(),
            head_digest: head,
            route_kind: ChangeRouteKind::HumanBan5ApprovalRequired,
            gate_digest: Blake3Hex64::hash_bytes(b"w58-gate").to_wire(),
            cas_bundle_hash: Blake3Hex64::hash_bytes(b"w58-cas").to_wire(),
            changed_files: vec!["crates/kiln-cli/src/server.rs".into()],
            status: ChangeRequestStatus::Open,
            decided_by: None,
            decision_note: None,
            updated_at_ms: 1_700_000_000_000,
        };
        let actor = asp::SdlcDataspaceActor::new("w58-fed", "leader-1", 1)?;
        let snap = actor.snapshot();
        let env = mk! { Env {
            schema: MOLTEN_RAFT_RUNTIME_SCHEMA.into(),
            cluster_id: "w58-fed".into(),
            generation: 1,
            leader_node_id: "leader-1".into(),
            hard_state: mk! { RedbHardState {
                term: 1, current_term: 1, voted_for: Some("leader-1".into()),
                leader_id: Some("leader-1".into()), commit_index: 1, applied_index: 1,
                leader_lease_until_ms: 0,
                storage_backend: RaftStorageBackend::Redb, prevote_enabled: true,
                transfer_leadership_supported: true, quorum: QuorumStatus::Healthy,
            } },
            log_digest: Blake3Hex64::hash_bytes(b"w58-log"),
            snapshot_blake3: compute_redb_snapshot_blake3(&snap)?,
            snapshot: snap,
            projects: BTreeMap::new(),
            forge_events: Vec::new(),
            compiled_workflows: Vec::new(),
            ext_sequence: 0,
            max_claim_id_issued: 0,
            last_trace_turn: None,
            state_roots: BTreeMap::new(),
            change_requests: vec![cr],
            compute_reservations: Vec::new(),
            non_claims: vec![RUNTIME_NC.into()],
        } };
        let mut st = mk! { ServeState {
            env, actor, multiraft: init_multiraft_host(&Cfg::default(), "leader-1")?,
            multiraft_ops: 0, mraft_outbox: Vec::new(), prolly_root: String::new(),
            prolly_block_hashes: Vec::new(), compute_state: cap_core::CapacityState::default(),
            persisted_reservations: Vec::new(), actor_wasm_audit: None, stream: Stream::new(),
            last_now_ms: 1_700_000_000_000, db: None, replicated_peers_ok: 0,
            seen_deliveries: BTreeSet::new(), role: NodeRole::Leader, leader_hint: None,
            trace_turns: Vec::new(), cas_mem: BTreeMap::new(), last_leader_contact: Instant::now(),
            snap_dirty: false, cached_projects_root: String::new(), cached_forge_root: String::new(),
            cached_projects_bytes: 0, ext_digest_tail: Vec::new(),
            cached_projects_digest: Blake3Hex64::hash_bytes(&[]), pruned_since_compact: 0,
        } };
        let req = mk! { ParsedReq {
            method: "POST".into(),
            path: "/v1/changes/decide".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&serde_json::json!({
                "change_id": "cr-w58-fed",
                "decision": "approve_ban5",
                "operator_id": "brittonr",
                "expected_head_digest": head.to_wire(),
                "note": "w58 federated assertion check"
            }))?,
            iroh_verified: false,
            uds_peer_uid: Some(1000),
        } };
        let res = handle_changes_decide(&Cfg::default(), None, &req, &mut st, &bus);
        assert!(res.is_ok(), "approve_ban5 decide failed");
        let snap_ring = bus.snapshot();
        assert_eq!(snap_ring.envelopes().len(), 1);
        assert_eq!(snap_ring.live_assertion_count(), 1);
        assert_eq!(snap_ring.envelopes()[0].kind, "approve_ban5");
        assert_eq!(snap_ring.envelopes()[0].facet_id, "ban5:cr-w58-fed");
        assert_eq!(snap_ring.envelopes()[0].origin_node, "britton-desktop");
        assert!(snap_ring.anti_entropy_digest_ref().starts_with("blake3:"));
        Ok(())
    }
}
