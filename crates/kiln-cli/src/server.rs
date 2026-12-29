//! Durable Aspen Multi-Raft (`molten-raft-runtime`) & mutual-authenticated Iroh QUIC (`molten-fabric-transport`) edge.
// r[impl kiln2.triad_native.live_fleet_cli_transport]
// r[impl kiln2.triad_native.live_molten_raft_and_fabric_edge]
// r[impl kiln2.triad_native.epistemic_cockpit_factory_projection]
// r[impl kiln2.triad_native.single_operator_tcb_steering_surface]
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};

use bounded_http_core as http;
use clap::Args;
use kiln_aspen_actors as asp;
use kiln_domain::{Blake3Hex64, DirectLanIrohUri, PinnedTrustRoot};
use kiln_projections as proj;
use serde::{Deserialize, Serialize};

use crate::commands::{
    CliError, aliases, cgetters, cli_args, consts, copy_enum, def_fns, dto, getters, guard_all,
    map_match, mk, parse_b3, plain_struct,
};
use crate::mcp::{McpTrustDomain, has_secret, verify_scoped_cap_token};

type Res<T> = Result<T, CliError>;
aliases! { Snap = asp::SdlcDataspaceSnapshot, Env = RedbRaftSnapshotEnvelope, Rtr = asp::SdlcPartitionRouter, PFrame = asp::PartitionTransportFrame, Stream = proj::CockpitProjectionStream, SFrame = proj::CockpitStreamFrame, Cfg = FleetServerConfig, Eps = LiveEndpoints }
consts! {
    pub MAX_FLEET_HTTP_BYTES: u64 = 262_144, pub MOLTEN_RAFT_RUNTIME_SCHEMA: &str = "molten-raft-runtime.edge.v1",
    pub MOLTEN_FABRIC_TRANSPORT_SCHEMA: &str = "molten-fabric-transport.iroh-quic.v1",
    pub OPERATOR_STEERING_SCHEMA: &str = "kiln2.operator-steering-receipt.v1",
    pub SCOPE_LATTICE_APPROVALS: &str = "steering:lattice_approvals_decide",
    pub SCOPE_LATTICE_ORCH: &str = "steering:lattice_orchestration_approve",
    pub SCOPE_MANTLE_ROLLBACK: &str = "steering:mantle_generation_rollback",
    RUNTIME_NC: &str = "verified Redb Multi-Raft projection does not grant write authority",
}
copy_enum! {
    pub RaftStorageBackend { Redb, Sqlite, InMemoryEphemeral }
    pub QuorumStatus { Healthy, Lost }
    pub PeerTransportProtocol { IrohQuicMutualAuth, RawTcp, Unauthenticated }
    pub ApprovalDecision { Approve, Reject }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperatorSteeringAction {
    LatticeApprovalDecide {
        approval_id: String,
        #[serde(alias = "proposal_blake3")]
        proposal_wire: String,
        #[serde(alias = "expected_proposal_blake3")]
        expected_proposal_wire: String,
        decision: ApprovalDecision,
    },
    LatticeOrchestrationApprove {
        instance_id: String,
        round: u32,
        #[serde(alias = "event_head_blake3")]
        event_head_wire: String,
        #[serde(alias = "expected_event_head_blake3")]
        expected_event_head_wire: String,
    },
    MantleGenerationRollback {
        host: String,
        #[serde(alias = "previous_generation_blake3")]
        previous_generation_wire: String,
        #[serde(alias = "expected_generation_blake3")]
        expected_generation_wire: String,
    },
}
cli_args! {
    LiveEndpoints { #[arg(long, global = true)] aspen_endpoint: Option<String>, #[arg(long, global = true)] lattice_endpoint: Option<String>, #[arg(long, global = true)] fabric_peer: Option<String>, #[arg(long, global = true)] authority_response_path: Option<String> }
    FleetServerConfig { #[arg(long, default_value = "127.0.0.1:0")] bind: String, #[arg(long, default_value_t = 1)] generation: u64, #[arg(long, default_value_t = 1)] max_requests: usize, #[arg(long)] shadow_readonly: bool, #[arg(long)] redb_snapshot_path: Option<String>, #[arg(long)] peer_trust_root: Option<String>, #[arg(long)] local_node_id: Option<String>, #[arg(long)] leadership_transfer_path: Option<String> }
}
impl LiveEndpoints {
    cgetters! { pub fn is_live(&self) -> bool { self.aspen_endpoint.is_some() || self.lattice_endpoint.is_some() || self.fabric_peer.is_some() } }
}
dto! {
    pub RedbHardState { pub term: u64, #[serde(skip_serializing_if = "Option::is_none")] pub voted_for: Option<String>, pub commit_index: u64, pub applied_index: u64, pub prevote_enabled: bool, pub transfer_leadership_supported: bool, pub storage_backend: RaftStorageBackend, pub quorum: QuorumStatus }
    pub RedbRaftSnapshotEnvelope { pub schema: String, pub cluster_id: String, pub generation: u64, pub leader_node_id: String, pub hard_state: RedbHardState, pub log_digest: Blake3Hex64, pub snapshot_blake3: Blake3Hex64, pub snapshot: Snap, pub non_claims: Vec<String> }
    pub TransferLeadershipReceipt { pub from_leader: String, pub to_leader: String, pub term: u64, pub commit_index: u64, pub generation: u64, pub non_claims: Vec<String> }
    pub MoltenFabricPeerConfig { pub protocol: PeerTransportProtocol, pub peer_uri: String, pub peer_trust_root_hex: String, pub local_node_id_hex: String }
    pub VerifiedRuntimeReceipt { pub schema: String, pub cluster_id: String, pub generation: u64, pub term: u64, pub commit_index: u64, pub leader_node_id: String, pub state_digest: Blake3Hex64, pub snapshot_blake3: Blake3Hex64, pub schema_blake3: String, pub non_claims: Vec<String> }
    pub LiveAuthorityResponse { pub generation: u64, pub schema_blake3: String, pub snapshot: Snap, pub frame: proj::CockpitStreamFrame, pub non_claims: Vec<String> }
    pub OperatorSteeringRequest { pub capability_token: String, pub capability_scope: String, pub target_cluster: String, pub action: OperatorSteeringAction, #[serde(default)] pub ambient_write_requested: bool, #[serde(default, skip_serializing_if = "Option::is_none")] pub requested_executable: Option<String>, pub non_claims: Vec<String> }
    pub OperatorSteeringDecision { pub schema: String, pub admitted: bool, pub cluster_id: String, pub trust_domain: McpTrustDomain, pub capability_scope: String, pub bound_digest: Blake3Hex64, pub command_argv: Vec<String>, pub nix_invocations: u8, pub external_write_count: u8, pub receipt_digest: Blake3Hex64, pub non_claims: Vec<String> }
}
plain_struct! {
    pub MoltenRaftRuntimeEdge { cluster_id: String, min_generation: u64, last_term: u64, last_commit_index: u64, leader_node_id: Option<String>, fabric_peers: Vec<DirectLanIrohUri> }
    pub FleetTransportClient { endpoints: LiveEndpoints, min_generation: u64, last_cursor: Option<proj::CockpitStreamCursor> }
}
def_fns! {
    fn te(m: &str) -> CliError { CliError::Transport(m.into()) }
    fn td<E: std::fmt::Debug>(e: E) -> CliError { CliError::Transport(format!("bounded-http: {e:?}")) }
    fn opt<'a>(v: Option<&'a str>, m: &str) -> Res<&'a str> { v.ok_or_else(|| te(m)) }
    fn check_nc(nc: &[String]) -> Res<()> { guard_all! { te; (!nc.is_empty() && nc.iter().all(|s| !s.trim().is_empty() && !has_secret(s)), "non_claims missing or secret-bearing") }; Ok(()) }
    pub fn compute_redb_snapshot_blake3(snap: &Snap) -> Res<Blake3Hex64> { Ok(Blake3Hex64::hash_bytes(&serde_json::to_vec(snap)?)) }
    fn http_tok(h: &str) -> Option<&str> { h.lines().next()?.split_whitespace().nth(1) }
    fn has_forbidden_cmd(s: &str) -> bool { let l = s.to_ascii_lowercase(); matches!(l.trim(), "nix" | "sh" | "bash" | "python" | "python3") || ["nix-env", "nix-build", "nixos-rebuild", "switch-to-configuration", "/nix/store", "sqlite", "rusqlite", "libsqlite", "/bin/sh", "bash", "python3"].iter().any(|p| l.contains(p)) }
    fn check_steer_field(s: &str, m: &str) -> Res<String> { guard_all! { te; (!has_secret(s), "secret-bearing steering input rejected"), (!has_forbidden_cmd(s), "forbidden Nix, SQLite, or shell command rejected"), (!s.trim().is_empty(), m) }; Ok(s.trim().into()) }
    pub fn evaluate_operator_steering(shadow_readonly: bool, cluster_id: &str, trust_domain: McpTrustDomain, now_secs: u64, req: &OperatorSteeringRequest) -> Res<OperatorSteeringDecision> {
        guard_all! { te; (!shadow_readonly, "shadow_readonly forbids operator steering mutations"), (!req.ambient_write_requested, "ambient write authority forbidden") };
        guard_all! { te; (!has_secret(&req.capability_token) && !has_secret(&req.capability_scope) && !has_secret(&req.target_cluster), "secret-bearing steering input rejected") };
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
        let payload = serde_json::json!([OPERATOR_STEERING_SCHEMA, cluster_id, trust_domain, need_scope, bound_digest, &command_argv, &req.non_claims]);
        let receipt_digest = Blake3Hex64::hash_bytes(&serde_json::to_vec(&payload)?);
        Ok(mk! { OperatorSteeringDecision { schema: OPERATOR_STEERING_SCHEMA.into(), admitted: true, cluster_id: cluster_id.into(), trust_domain, capability_scope: need_scope.into(), bound_digest, command_argv, nix_invocations: 0, external_write_count: 0, receipt_digest, non_claims: req.non_claims.clone() } })
    }
    pub fn run_fleet_steering_request(shadow_readonly: bool, cluster_id: &str, trust_domain: McpTrustDomain, now_secs: u64, raw_body: &[u8]) -> Res<(u16, String)> {
        guard_all! { te; (!shadow_readonly, "shadow_readonly forbids operator steering mutations"), (u64::try_from(raw_body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering request exceeds MAX_FLEET_HTTP_BYTES") };
        let req: OperatorSteeringRequest = serde_json::from_slice(raw_body)?;
        let dec = evaluate_operator_steering(shadow_readonly, cluster_id, trust_domain, now_secs, &req)?;
        let body = serde_json::to_string(&dec)?;
        guard_all! { te; (u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "steering response exceeds MAX_FLEET_HTTP_BYTES") };
        Ok((200, body))
    }
}
impl MoltenRaftRuntimeEdge {
    pub fn new(cluster_id: &str, min_generation: u64) -> Res<Self> {
        guard_all! { te; (!cluster_id.trim().is_empty() && min_generation >= 1, "cluster_id and generation >= 1 required") };
        let s = mk! { Self { cluster_id: cluster_id.into(), min_generation, last_term: 0, last_commit_index: 0, leader_node_id: None, fabric_peers: Vec::new() } };
        Ok(s)
    }
    pub fn admit_fabric_peer(&mut self, c: &MoltenFabricPeerConfig) -> Res<DirectLanIrohUri> {
        guard_all! { te; (c.protocol == PeerTransportProtocol::IrohQuicMutualAuth, "raw TCP or unauthenticated peer transport forbidden"), (!has_secret(&c.peer_uri) && !has_secret(&c.peer_trust_root_hex) && !has_secret(&c.local_node_id_hex), "fabric peer failed secret screen") };
        let uri = DirectLanIrohUri::parse(&c.peer_uri).map_err(|_| te("invalid Iroh QUIC URI"))?;
        PinnedTrustRoot::from_pinned_hex(&c.peer_trust_root_hex)
            .map_err(|_| te("bad peer root"))?;
        PinnedTrustRoot::from_pinned_hex(&c.local_node_id_hex).map_err(|_| te("bad local root"))?;
        self.fabric_peers.push(uri.clone());
        Ok(uri)
    }
    pub fn replay_verified_redb_snapshot(&mut self, e: &Env) -> Res<VerifiedRuntimeReceipt> {
        let hs = &e.hard_state;
        guard_all! { te; (e.schema == MOLTEN_RAFT_RUNTIME_SCHEMA, "molten-raft-runtime schema mismatch"), (hs.storage_backend == RaftStorageBackend::Redb, "only Redb durable backend permitted; SQLite/ephemeral forbidden"), (hs.prevote_enabled && hs.transfer_leadership_supported, "Raft 9.6 Pre-Vote and 3.10 TransferLeadership required"), (hs.quorum == QuorumStatus::Healthy, "Raft quorum lost"), (hs.term >= self.last_term && hs.term >= 1 && hs.commit_index >= hs.applied_index && hs.commit_index >= self.last_commit_index, "Raft hard-state regressed"), (e.generation >= self.min_generation && e.cluster_id == self.cluster_id && e.snapshot.cluster_id == self.cluster_id, "generation or cluster mismatch"), (!e.leader_node_id.trim().is_empty() && !has_secret(&e.leader_node_id), "leader_node_id invalid"), (!e.log_digest.is_repeated_byte_placeholder() && !e.snapshot_blake3.is_repeated_byte_placeholder(), "placeholder digest forbidden") };
        check_nc(&e.non_claims)?;
        let actual = compute_redb_snapshot_blake3(&e.snapshot)?;
        guard_all! { te; (actual == e.snapshot_blake3, "Redb snapshot BLAKE3 verification failed") };
        (self.min_generation, self.last_term, self.last_commit_index) =
            (e.generation, hs.term, hs.commit_index);
        self.leader_node_id = Some(e.leader_node_id.clone());
        let r = mk! { VerifiedRuntimeReceipt { schema: MOLTEN_RAFT_RUNTIME_SCHEMA.into(), cluster_id: e.cluster_id.clone(), generation: e.generation, term: hs.term, commit_index: hs.commit_index, leader_node_id: e.leader_node_id.clone(), state_digest: e.snapshot.state_digest, snapshot_blake3: e.snapshot_blake3, schema_blake3: proj::COCKPIT_DTO_SCHEMA_BLAKE3.into(), non_claims: e.non_claims.clone() } };
        Ok(r)
    }
    pub fn apply_leadership_transfer(&mut self, tx: &TransferLeadershipReceipt) -> Res<()> {
        check_nc(&tx.non_claims)?;
        guard_all! { te; (self.leader_node_id.as_deref() == Some(tx.from_leader.as_str()), "from_leader mismatch"), (!tx.to_leader.trim().is_empty() && tx.to_leader != tx.from_leader, "target leader invalid"), (tx.term >= self.last_term && tx.commit_index >= self.last_commit_index && tx.generation >= self.min_generation, "TransferLeadership regressed") };
        (self.last_term, self.last_commit_index, self.min_generation) =
            (tx.term, tx.commit_index, tx.generation);
        self.leader_node_id = Some(tx.to_leader.clone());
        Ok(())
    }
    getters! { pub fn fabric_peers(&self) -> &[DirectLanIrohUri] { &self.fabric_peers } pub fn leader_node_id(&self) -> Option<&str> { self.leader_node_id.as_deref() } }
}
fn admit_https_url(raw: &str) -> Res<(http::CanonicalUrl, http::DestinationProfile)> {
    guard_all! { te; (!has_secret(raw), "endpoint URL failed secret screen") };
    let url = http::CanonicalUrl::parse_https(raw).map_err(td)?;
    let h = url.host();
    guard_all! { te; (!h.eq_ignore_ascii_case("localhost") && !h.ends_with(".localhost"), "disallowed localhost"), (!h.parse::<IpAddr>().is_ok_and(|i| http::classify_address(i) != http::AddressClass::Global), "disallowed non-global IP") };
    let pat = http::HostPattern::exact(h).map_err(td)?;
    let pol = http::AddressPolicy::public_only();
    let d = http::DestinationProfile::new("kiln2-fleet", vec![pat], vec![url.port()], pol)
        .map_err(td)?;
    http::admit_url(&url, &d).map_err(td)?;
    Ok((url, d))
}
fn profiles(destination: http::DestinationProfile) -> Res<http::RequestProfiles> {
    let n = MAX_FLEET_HTTP_BYTES;
    let dl = mk! { http::DeadlineProfile { resolve_ms: 1_000, connect_ms: 2_000, tls_ms: 2_000, first_byte_ms: 3_000, idle_ms: 3_000, body_ms: 5_000, total_ms: 8_000 } };
    let rs = mk! { http::ResourceLimits { request_body_bytes: n, wire_response_bytes: n, decoded_response_bytes: n, retained_prefix_bytes: 4_096, header_bytes: 16_384, header_count: 32, chunk_bytes: 16_384, decompression_ratio: 4, resolver_candidates: 4, connections: 2 } };
    let p = mk! { http::RequestProfiles { destination, tls: http::TlsProfile::new("kiln2-fleet-tls13", http::TlsVersion::Tls13).map_err(td)?, redirect: http::RedirectProfile::deny().validate().map_err(td)?, deadlines: dl.validate().map_err(td)?, retry: mk! { http::RetryProfile { max_attempts: 1, delay_ms: 0 } }.validate().map_err(td)?, resources: rs.validate().map_err(td)? } };
    Ok(p)
}
impl FleetTransportClient {
    pub fn new(endpoints: LiveEndpoints, min_generation: u64) -> Res<Self> {
        guard_all! { te; (endpoints.is_live() && min_generation > 0, "live endpoints & generation >= 1") };
        let eps = [&endpoints.aspen_endpoint, &endpoints.lattice_endpoint];
        eps.into_iter()
            .flatten()
            .try_for_each(|u| admit_https_url(u).map(|_| ()))?;
        if let Some(p) = &endpoints.fabric_peer {
            DirectLanIrohUri::parse(p).map_err(|_| te("invalid Iroh QUIC peer"))?;
        }
        Ok(mk! { Self { endpoints, min_generation, last_cursor: None } })
    }
    pub fn frame_request(
        ep: &str,
        path: &str,
        m: http::HttpMethod,
        op: &str,
        body: Vec<u8>,
    ) -> Res<http::CanonicalRequest> {
        let (url, dest) = admit_https_url(&format!("{}{path}", ep.trim_end_matches('/')))?;
        let hdr = http::PublicHeader::new("accept", "application/json").map_err(td)?;
        let draft = mk! { http::RequestDraft { method: m, url, public_headers: vec![hdr], secret_headers: Vec::new(), body, operation: http::OperationId::new(op).map_err(td)?, idempotency: None, profiles: profiles(dest)? } };
        http::CanonicalRequest::admit(draft).map_err(td)
    }
    pub fn verify_response(&mut self, cl: &str, r: &LiveAuthorityResponse) -> Res<()> {
        let p = proj::COCKPIT_DTO_SCHEMA_BLAKE3;
        guard_all! { te; (r.schema_blake3 == p && r.frame.schema_blake3 == p, "COCKPIT_DTO_SCHEMA_BLAKE3 mismatch"), (r.generation >= self.min_generation, "stale Aspen generation"), (r.snapshot.cluster_id == cl, "cluster mismatch") };
        check_nc(&r.non_claims)?;
        proj::verify_cockpit_stream_frame(&r.frame, self.last_cursor.as_ref())?;
        guard_all! { te; (r.snapshot.state_digest == r.frame.cursor.state_digest, "state_digest mismatch") };
        self.min_generation = r.generation;
        self.last_cursor = Some(r.frame.cursor.clone());
        Ok(())
    }
    pub fn fetch_snapshot(&mut self, cl: &str) -> Res<Snap> {
        let ep = opt(
            self.endpoints.aspen_endpoint.as_deref(),
            "--aspen-endpoint required",
        )?;
        let get = http::HttpMethod::Get;
        let _ = Self::frame_request(ep, "/v1/snapshot", get, "kiln2.aspen.snapshot", vec![])?;
        if let Some(p) = self.endpoints.authority_response_path.as_deref() {
            let r: LiveAuthorityResponse =
                serde_json::from_str(&fs::read_to_string(p).map_err(|e| te(&e.to_string()))?)?;
            self.verify_response(cl, &r)?;
            return Ok(r.snapshot);
        }
        Err(te(&format!(
            "live Iroh QUIC unavailable for `{cl}`; raw TCP/offline_snap forbidden"
        )))
    }
}
pub fn validate_aspen_frame_and_project(
    r: &Rtr,
    f: &PFrame,
    mg: u64,
    snap: &Snap,
    st: &mut Stream,
    md: proj::StreamResumeMode,
) -> Res<SFrame> {
    guard_all! { te; (f.generation >= mg.max(1), "stale Aspen generation") };
    asp::validate_partition_transport_frame(r, f)?;
    let prev = st.cursor().cloned();
    let out = st.advance(md, snap, &[], &[], &[])?;
    proj::verify_cockpit_stream_frame(&out, prev.as_ref())?;
    Ok(out)
}
pub fn run_fleet_serve_request(
    path: &str,
    r: &Rtr,
    f: &PFrame,
    mg: u64,
    snap: &Snap,
    st: &mut Stream,
) -> Res<(u16, String)> {
    let same = st
        .cursor()
        .is_some_and(|c| c.sequence == snap.sequence && c.state_digest == snap.state_digest);
    let mut fresh = Stream::new();
    let (stream, md) = map_match! { (same, st.cursor().is_some()) => { (true, _) => (&mut fresh, proj::StreamResumeMode::FullResync), (false, true) => (st, proj::StreamResumeMode::Incremental), (false, false) => (st, proj::StreamResumeMode::FullResync) } };
    let prev_cur = stream.cursor().cloned();
    let pf = validate_aspen_frame_and_project(r, f, mg, snap, stream, md)?;
    let (sch, nc) = (
        proj::COCKPIT_DTO_SCHEMA_BLAKE3.to_owned(),
        vec![RUNTIME_NC.to_owned()],
    );
    let body = map_match! { path => {
        "/v1/health" => serde_json::to_string(&serde_json::json!({ "status": "ok", "mode": "read_only_shadow", "runtime": MOLTEN_RAFT_RUNTIME_SCHEMA, "transport": MOLTEN_FABRIC_TRANSPORT_SCHEMA, "cluster": snap.cluster_id, "schema_blake3": sch, "non_claims": nc }))?,
        "/v1/snapshot" => serde_json::to_string(&mk! { LiveAuthorityResponse { generation: f.generation, schema_blake3: sch, snapshot: snap.clone(), frame: pf, non_claims: nc } })?,
        "/v1/status" => serde_json::to_string(&pf.envelope.fleet)?, "/v1/cockpit/stream" => serde_json::to_string(&pf)?,
        "/v1/cockpit/contract" => serde_json::to_string(&pf.envelope)?,
        "/v1/cockpit/factory" => { let inp = proj::default_factory_epistemic_input(snap); let ef = proj::project_epistemic_cockpit_frame(prev_cur.as_ref(), md, snap, &[], &[], &[], &inp)?; proj::verify_epistemic_cockpit_frame(&ef, prev_cur.as_ref())?; serde_json::to_string(&ef)? },
        "/v1/claims" => serde_json::to_string(&proj::project_claims(snap))?,
        _ => return Err(te("unknown fleet-serve route"))
    } };
    guard_all! { te; (u64::try_from(body.len()).unwrap_or(u64::MAX) <= MAX_FLEET_HTTP_BYTES, "fleet-serve response exceeds MAX_FLEET_HTTP_BYTES") };
    Ok((200, body))
}
pub fn load_verified_redb_snapshot(
    cfg: &Cfg,
    eps: &Eps,
    cl: &str,
) -> Res<(Snap, VerifiedRuntimeReceipt)> {
    guard_all! { te; (!cfg.shadow_readonly || cl.starts_with("shadow-"), "shadow-readonly requires shadow-*") };
    let path = opt(
        cfg.redb_snapshot_path.as_deref(),
        "durable Redb snapshot required; offline_snap forbidden",
    )?;
    let mut edge = MoltenRaftRuntimeEdge::new(cl, cfg.generation)?;
    if let Some(peer_uri) = eps.fabric_peer.as_deref() {
        let pt = opt(cfg.peer_trust_root.as_deref(), "--peer-trust-root required")?;
        let ln = opt(cfg.local_node_id.as_deref(), "--local-node-id required")?;
        edge.admit_fabric_peer(&mk! { MoltenFabricPeerConfig { protocol: PeerTransportProtocol::IrohQuicMutualAuth, peer_uri: peer_uri.into(), peer_trust_root_hex: pt.into(), local_node_id_hex: ln.into() } })?;
    }
    guard_all! { te; (cfg.shadow_readonly || !edge.fabric_peers().is_empty(), "live fleet-serve requires mutual-auth --fabric-peer Iroh QUIC URI") };
    let raw = fs::read_to_string(path).map_err(|e| te(&format!("Redb read failed: {e}")))?;
    let env: Env = serde_json::from_str(&raw)?;
    let mut rcpt = edge.replay_verified_redb_snapshot(&env)?;
    if let Some(tp) = cfg.leadership_transfer_path.as_deref() {
        let tx: TransferLeadershipReceipt =
            serde_json::from_str(&fs::read_to_string(tp).map_err(|e| te(&e.to_string()))?)?;
        edge.apply_leadership_transfer(&tx)?;
        if let Some(ld) = edge.leader_node_id() {
            rcpt.leader_node_id = ld.into();
        }
    }
    Ok((env.snapshot, rcpt))
}
pub fn serve_fleet_http(cfg: &Cfg, eps: &Eps, cl: &str) -> Res<serde_json::Value> {
    let ioe = |e: std::io::Error| CliError::Transport(e.to_string());
    let (snap, rcpt) = load_verified_redb_snapshot(cfg, eps, cl)?;
    let ln = TcpListener::bind(&cfg.bind).map_err(ioe)?;
    let bound = ln.local_addr().map_err(ioe)?.to_string();
    let actor = asp::SdlcDataspaceActor::new(cl, "kiln2-fleet-serve", 1)?;
    let rt = actor.partitions();
    let dg = snap.state_digest;
    let fr = asp::encode_partition_transport_frame(rt, asp::SdlcPartition::Claims, dg.as_bytes())?;
    let cap = map_match! { cfg.max_requests => { 0 => usize::MAX, n => n } };
    let mut st = Stream::new();
    for conn in ln.incoming().take(cap) {
        let (mut sock, mut buf) = (conn.map_err(ioe)?, [0u8; 4_096]);
        let rd = sock.read(&mut buf).map_err(ioe)?;
        let hd = std::str::from_utf8(buf.get(..rd).unwrap_or(&[])).unwrap_or("");
        let path = http_tok(hd).unwrap_or("");
        let res = if path == "/v1/cockpit/steer" {
            let req_body = hd
                .split_once("\r\n\r\n")
                .map_or(&b""[..], |(_, b)| b.as_bytes());
            run_fleet_steering_request(
                cfg.shadow_readonly,
                cl,
                McpTrustDomain::Production,
                cfg.generation,
                req_body,
            )
        } else {
            run_fleet_serve_request(path, rt, &fr, cfg.generation, &snap, &mut st)
        };
        let (code, body) = res.unwrap_or_else(|e| {
            let status = if path == "/v1/cockpit/steer" {
                403
            } else {
                400
            };
            let msg = if has_secret(&e.to_string()) {
                "redacted error".to_owned()
            } else {
                e.to_string()
            };
            (status, format!(r#"{{"error":"{msg}"}}"#))
        });
        let (len, ct) = (body.len(), "Content-Type: application/json");
        let resp = format!("HTTP/1.1 {code} OK\r\n{ct}\r\nContent-Length: {len}\r\n\r\n{body}");
        sock.write_all(resp.as_bytes()).map_err(ioe)?;
    }
    let out = serde_json::json!({ "bound": bound, "cluster": cl, "served": cfg.max_requests, "runtime_receipt": rcpt, "non_claims": rcpt.non_claims });
    Ok(out)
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
            },
            log_digest: Blake3Hex64::hash_bytes(b"redb-raft-log-v1"),
            snapshot_blake3,
            snapshot,
            non_claims: vec![
                "verified Redb Multi-Raft snapshot does not prove WAN partition tolerance"
                    .to_owned(),
            ],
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
            leadership_transfer_path: None,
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
}
