#![forbid(unsafe_code)]

//! End-to-end conformance suite for Wave 15:
//! 1. True term-fenced Raft leader election (`--role leader|follower|witness`, fail-closed `503 not_leader`,
//!    `POST /v1/raft/vote`, `POST /v1/raft/elect`, stale-term `409` denial on `POST /v1/raft/append`,
//!    and incremental delta replication).
//! 2. Real live turn-by-turn Flight-Recorder trace capture (`kiln2_trace_log`, `GET /v1/trace/export`)
//!    and deterministic offline empty-root replay (`POST /v1/trace/replay`) with negative tamper tests.
//! 3. Same-origin static cockpit web asset serving (`--cockpit-web-dir`) with exact `Content-Type`
//!    headers, binary `.wasm` fidelity, `/v1/*` coexistence, and path-traversal rejection.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kiln_aspen_actors::SdlcDataspaceActor;
use kiln_conformance::discover_workspace_root;
use kiln_domain::Blake3Hex64;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn err_msg(msg: impl Into<String>) -> Box<dyn Error> {
    msg.into().into()
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn Error>> {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("kiln2-w15-conf-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    const fn new(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    Ok(discover_workspace_root(Path::new(env!(
        "CARGO_MANIFEST_DIR"
    )))?)
}

fn kiln2_binary() -> Result<PathBuf, Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    let deps_dir = exe.parent().ok_or_else(|| err_msg("missing exe parent"))?;
    let profile_dir = deps_dir
        .parent()
        .ok_or_else(|| err_msg("missing profile dir"))?;
    let bin = profile_dir.join("kiln2");
    if bin.is_file() {
        return Ok(bin);
    }
    let root = workspace_root()?;
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(["build", "--bin", "kiln2", "--locked"])
        .status()?;
    if !status.success() || !bin.is_file() {
        return Err(err_msg(format!(
            "failed to locate or build kiln2 binary at {}",
            bin.display()
        )));
    }
    Ok(bin)
}

fn reserve_loopback_addr() -> Result<SocketAddr, Box<dyn Error>> {
    let ln = TcpListener::bind("127.0.0.1:0")?;
    Ok(ln.local_addr()?)
}

fn build_empty_envelope(
    cluster: &str,
    term: u64,
    commit_index: u64,
    leader: &str,
) -> Result<Value, Box<dyn Error>> {
    let actor = SdlcDataspaceActor::new(cluster, "kiln2-fleet-serve", 1)?;
    let snap = actor.snapshot();
    let snap_b3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&snap)?);
    Ok(json!({
        "schema": "molten-raft-runtime.edge.v1",
        "cluster_id": cluster,
        "generation": 1,
        "leader_node_id": leader,
        "hard_state": {
            "term": term,
            "current_term": term,
            "leader_id": leader,
            "voted_for": leader,
            "commit_index": commit_index,
            "applied_index": commit_index,
            "prevote_enabled": true,
            "transfer_leadership_supported": true,
            "storage_backend": "redb",
            "quorum": "healthy",
            "leader_lease_until_ms": 0
        },
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-wave15-raft-log-v1"),
        "snapshot_blake3": snap_b3,
        "snapshot": snap,
        "non_claims": [
            "verified Redb snapshot does not prove WAN partition tolerance"
        ]
    }))
}

struct NodeSpec<'a> {
    cluster: &'a str,
    bind: SocketAddr,
    role: &'a str,
    db_path: &'a Path,
    snap_path: &'a Path,
    fabric_peer_id: &'a str,
    peer_trust_root: &'a str,
    local_node_id: &'a str,
    replication_peers: &'a [SocketAddr],
    cockpit_web_dir: Option<&'a Path>,
}

fn spawn_node(bin: &Path, spec: &NodeSpec<'_>) -> Result<ChildGuard, Box<dyn Error>> {
    let peer_uri = format!("iroh://{}@10.42.0.12:7781", spec.fabric_peer_id);
    let mut cmd = Command::new(bin);
    cmd.arg("--cluster")
        .arg(spec.cluster)
        .arg("--fabric-peer")
        .arg(peer_uri)
        .arg("fleet-serve")
        .arg("--bind")
        .arg(spec.bind.to_string())
        .arg("--generation")
        .arg("1")
        .arg("--max-requests")
        .arg("0")
        .arg("--role")
        .arg(spec.role)
        .arg("--redb-db-path")
        .arg(spec.db_path)
        .arg("--redb-snapshot-path")
        .arg(spec.snap_path)
        .arg("--peer-trust-root")
        .arg(spec.peer_trust_root)
        .arg("--local-node-id")
        .arg(spec.local_node_id);
    for peer in spec.replication_peers {
        cmd.arg("--replication-peer").arg(peer.to_string());
    }
    if let Some(dir) = spec.cockpit_web_dir {
        cmd.arg("--cockpit-web-dir").arg(dir);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(ChildGuard::new(cmd.spawn()?))
}

fn raw_http_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>), Box<dyn Error>> {
    let mut last_err = None;
    let mut sock = None;
    for _ in 0..300 {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    let Some(mut sock) = sock else {
        return Err(last_err.map_or_else(|| err_msg("loopback connect failed"), Into::into));
    };
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (k, v) in headers {
        let _ = write!(req, "{k}: {v}\r\n");
    }
    if let Some(b) = body {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        );
    }
    req.push_str("Connection: close\r\n\r\n");
    sock.write_all(req.as_bytes())?;
    if let Some(b) = body {
        sock.write_all(b)?;
    }

    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| err_msg("malformed HTTP response"))?;
    let head = String::from_utf8(raw.get(..split).unwrap_or(&[]).to_vec())?;
    let resp_body = raw.get(split + 4..).unwrap_or(&[]).to_vec();
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| err_msg("missing HTTP status code"))?;
    Ok((code, head, resp_body))
}

fn json_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<(u16, Value), Box<dyn Error>> {
    let bytes = body.map(serde_json::to_vec).transpose()?;
    let (code, _, resp) = raw_http_bytes(addr, method, path, headers, bytes.as_deref())?;
    let parsed: Value = serde_json::from_slice(&resp)?;
    Ok((code, parsed))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn assert_not_leader_503(addr: SocketAddr, expected_role: &str) -> TestResult {
    let acquire = json!({
        "holder": { "session_id": "sess-denied", "host": "aspen3" },
        "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
        "lease_secs": 300,
        "purpose": "follower/witness write must fail closed",
        "now_secs": 100
    });
    let (code, body) = json_http(addr, "POST", "/v1/claims/acquire", &[], Some(&acquire))?;
    assert_eq!(code, 503, "expected 503 not_leader on acquire: {body}");
    assert_eq!(body.get("error"), Some(&json!("not_leader")));
    assert_eq!(body.get("role"), Some(&json!(expected_role)));
    assert!(body.get("leader_hint").is_some_and(|v| !v.is_null()));

    let enroll = json!({
        "repo": "OnixResearch/kiln2",
        "vcs": "pijul+git",
        "default_branch": "main"
    });
    let (code, body) = json_http(addr, "POST", "/v1/projects/enroll", &[], Some(&enroll))?;
    assert_eq!(code, 503, "expected 503 not_leader on enroll: {body}");
    assert_eq!(body.get("error"), Some(&json!("not_leader")));

    let (code, body) = json_http(
        addr,
        "POST",
        "/v1/forge/github/webhook",
        &[],
        Some(&json!({})),
    )?;
    assert_eq!(code, 503, "expected 503 not_leader on webhook: {body}");
    assert_eq!(body.get("error"), Some(&json!("not_leader")));
    Ok(())
}

fn assert_cluster_converged(
    leader: SocketAddr,
    follower: SocketAddr,
    witness: SocketAddr,
) -> TestResult {
    let (_, leader_h) = json_http(leader, "GET", "/v1/health", &[], None)?;
    let (_, follower_h) = json_http(follower, "GET", "/v1/health", &[], None)?;
    let (_, witness_h) = json_http(witness, "GET", "/v1/health", &[], None)?;
    assert_eq!(follower_h.get("commit_index"), leader_h.get("commit_index"));
    assert_eq!(witness_h.get("commit_index"), leader_h.get("commit_index"));
    assert_eq!(follower_h.get("state_digest"), leader_h.get("state_digest"));
    assert_eq!(witness_h.get("state_digest"), leader_h.get("state_digest"));
    Ok(())
}

fn verify_peer_auth_and_term2_delta(
    leader_addr: SocketAddr,
    follower_addr: SocketAddr,
    witness_addr: SocketAddr,
    leader_id: &str,
    follower_id: &str,
    rogue_id: &str,
) -> TestResult {
    let vote_body = json!({ "term": 2, "candidate_id": follower_id, "last_log_index": 1 });
    let (code, _) = json_http(witness_addr, "POST", "/v1/raft/vote", &[], Some(&vote_body))?;
    assert_eq!(code, 401, "missing peer header on /v1/raft/vote must 401");
    let (code, _) = json_http(
        witness_addr,
        "POST",
        "/v1/raft/vote",
        &[("X-Kiln2-Peer-Id", rogue_id)],
        Some(&vote_body),
    )?;
    assert_eq!(code, 401, "rogue peer header on /v1/raft/vote must 401");
    let (code, _) = json_http(
        witness_addr,
        "POST",
        "/v1/raft/append",
        &[("X-Kiln2-Peer-Id", rogue_id)],
        Some(&json!({ "term": 2, "leader_id": leader_id, "prev_log_index": 1, "entries": [] })),
    )?;
    assert_eq!(code, 401, "rogue peer header on /v1/raft/append must 401");

    let (code, acq1) = json_http(
        leader_addr,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-term2", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-domain" }],
            "lease_secs": 600,
            "purpose": "term 2 leader delta replication",
            "now_secs": 100
        })),
    )?;
    assert_eq!(code, 200, "leader A acquire failed: {acq1}");
    assert_eq!(acq1.get("replicated_peers_ok"), Some(&json!(2)));
    assert_cluster_converged(leader_addr, follower_addr, witness_addr)
}

fn verify_election_and_stale_term_fencing(
    old_leader: SocketAddr,
    candidate: SocketAddr,
    witness: SocketAddr,
    old_leader_id: &str,
    candidate_id: &str,
) -> TestResult {
    let (code, elect) = json_http(candidate, "POST", "/v1/raft/elect", &[], Some(&json!({})))?;
    assert_eq!(code, 200, "raft elect failed: {elect}");
    assert_eq!(elect.get("ok"), Some(&json!(true)));
    assert_eq!(elect.get("elected"), Some(&json!(true)));
    assert_eq!(elect.get("term"), Some(&json!(3)));
    assert_eq!(elect.get("quorum_needed"), Some(&json!(2)));
    assert!(
        elect
            .get("votes_granted")
            .and_then(Value::as_u64)
            .is_some_and(|v| v >= 2)
    );
    assert_eq!(elect.get("role"), Some(&json!("leader")));
    assert_eq!(elect.get("leader_id"), Some(&json!(candidate_id)));

    let (_, stepped_down) = json_http(old_leader, "GET", "/v1/health", &[], None)?;
    assert_eq!(stepped_down.get("role"), Some(&json!("follower")));
    assert_eq!(stepped_down.get("current_term"), Some(&json!(3)));
    assert_not_leader_503(old_leader, "follower")?;

    let (code, stale_append) = json_http(
        witness,
        "POST",
        "/v1/raft/append",
        &[("X-Kiln2-Peer-Id", old_leader_id)],
        Some(&json!({
            "term": 2,
            "leader_id": old_leader_id,
            "prev_log_index": 2,
            "entries": []
        })),
    )?;
    assert_eq!(
        code, 409,
        "stale-term append must return 409: {stale_append}"
    );
    assert_eq!(stale_append.get("ok"), Some(&json!(false)));
    assert_eq!(stale_append.get("term"), Some(&json!(3)));
    assert_eq!(stale_append.get("reason"), Some(&json!("stale_term")));

    let (code, stale_vote) = json_http(
        witness,
        "POST",
        "/v1/raft/vote",
        &[("X-Kiln2-Peer-Id", old_leader_id)],
        Some(&json!({ "term": 2, "candidate_id": old_leader_id, "last_log_index": 2 })),
    )?;
    assert_eq!(code, 200);
    assert_eq!(stale_vote.get("vote_granted"), Some(&json!(false)));

    let (code, acq2) = json_http(
        candidate,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-term3", "host": "aspen3" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-projections" }],
            "lease_secs": 600,
            "purpose": "term 3 new leader write",
            "now_secs": 200
        })),
    )?;
    assert_eq!(code, 200, "new leader B acquire failed: {acq2}");
    assert_eq!(acq2.get("replicated_peers_ok"), Some(&json!(2)));
    assert_cluster_converged(candidate, old_leader, witness)
}

#[test]
fn raft_role_guards_request_vote_election_term_fencing_and_incremental_delta_sync() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("raft-election")?;

    let id_a = Blake3Hex64::hash_bytes(b"w15-node-a-desktop").to_hex();
    let id_b = Blake3Hex64::hash_bytes(b"w15-node-b-aspen3").to_hex();
    let id_c = Blake3Hex64::hash_bytes(b"w15-node-c-witness").to_hex();
    let rogue_id = Blake3Hex64::hash_bytes(b"w15-rogue-peer").to_hex();
    let (trust_a, trust_b, trust_c) = (
        format!("{id_b},{id_c}"),
        format!("{id_a},{id_c}"),
        format!("{id_a},{id_b}"),
    );

    let seed = serde_json::to_vec(&build_empty_envelope("onix-prod", 2, 1, &id_a)?)?;
    let (seed_a, seed_b, seed_c) = (
        dir.path().join("seed-a.json"),
        dir.path().join("seed-b.json"),
        dir.path().join("seed-c.json"),
    );
    fs::write(&seed_a, &seed)?;
    fs::write(&seed_b, &seed)?;
    fs::write(&seed_c, &seed)?;

    let (db_a, db_b, db_c) = (
        dir.path().join("a.redb"),
        dir.path().join("b.redb"),
        dir.path().join("c.redb"),
    );
    let (bind_a, bind_b, bind_c) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );

    let _node_a = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind: bind_a,
            role: "leader",
            db_path: &db_a,
            snap_path: &seed_a,
            fabric_peer_id: &id_b,
            peer_trust_root: &trust_a,
            local_node_id: &id_a,
            replication_peers: &[bind_b, bind_c],
            cockpit_web_dir: None,
        },
    )?;
    let _node_b = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind: bind_b,
            role: "follower",
            db_path: &db_b,
            snap_path: &seed_b,
            fabric_peer_id: &id_a,
            peer_trust_root: &trust_b,
            local_node_id: &id_b,
            replication_peers: &[bind_a, bind_c],
            cockpit_web_dir: None,
        },
    )?;
    let _node_c = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind: bind_c,
            role: "witness",
            db_path: &db_c,
            snap_path: &seed_c,
            fabric_peer_id: &id_a,
            peer_trust_root: &trust_c,
            local_node_id: &id_c,
            replication_peers: &[bind_a, bind_b],
            cockpit_web_dir: None,
        },
    )?;

    let (c_a, leader_init) = json_http(bind_a, "GET", "/v1/health", &[], None)?;
    let (c_b, follower_init) = json_http(bind_b, "GET", "/v1/health", &[], None)?;
    let (c_c, witness_init) = json_http(bind_c, "GET", "/v1/health", &[], None)?;
    assert_eq!((c_a, c_b, c_c), (200, 200, 200));
    assert_eq!(leader_init.get("role"), Some(&json!("leader")));
    assert_eq!(follower_init.get("role"), Some(&json!("follower")));
    assert_eq!(witness_init.get("role"), Some(&json!("witness")));
    assert_eq!(leader_init.get("current_term"), Some(&json!(2)));

    assert_not_leader_503(bind_b, "follower")?;
    assert_not_leader_503(bind_c, "witness")?;
    verify_peer_auth_and_term2_delta(bind_a, bind_b, bind_c, &id_a, &id_b, &rogue_id)?;
    verify_election_and_stale_term_fencing(bind_a, bind_b, bind_c, &id_a, &id_b)
}

fn drive_four_flight_recorder_turns(bind: SocketAddr) -> TestResult {
    let (code, acq) = json_http(
        bind,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-trace-1", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
            "lease_secs": 900,
            "purpose": "flight recorder trace capture",
            "now_secs": 500
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");
    let claim_id = acq
        .pointer("/lease/id")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing lease.id"))?
        .to_owned();
    let fence1 = acq
        .pointer("/lease/fence")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing lease.fence"))?;

    let (code, touched) = json_http(
        bind,
        "POST",
        "/v1/claims/touch",
        &[],
        Some(&json!({
            "claim_id": claim_id,
            "fence": fence1,
            "paths": ["crates/kiln-cli/src/server.rs"]
        })),
    )?;
    assert_eq!(code, 200, "touch failed: {touched}");
    let fence2 = touched
        .pointer("/lease/fence")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing touched fence"))?;

    let (code, enroll) = json_http(
        bind,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&json!({
            "repo": "OnixResearch/kiln2",
            "vcs": "pijul+git",
            "default_branch": "main",
            "claim_units": ["crates/kiln-cli", "crates/kiln-domain"],
            "cairn_enabled": true,
            "vein_octet_enabled": true,
            "mneme_enabled": true,
            "mantle_native": true,
            "tier": "core-infra"
        })),
    )?;
    assert_eq!(code, 200, "enroll failed: {enroll}");

    let (code, released) = json_http(
        bind,
        "POST",
        "/v1/claims/release",
        &[],
        Some(&json!({ "claim_id": claim_id, "fence": fence2 })),
    )?;
    assert_eq!(code, 200, "release failed: {released}");
    Ok(())
}

fn assert_replay_and_tamper_detection(bind: SocketAddr, capsule: &Value) -> TestResult {
    let (code, replay_ok) = json_http(bind, "POST", "/v1/trace/replay", &[], Some(capsule))?;
    assert_eq!(code, 200, "trace replay failed: {replay_ok}");
    assert_eq!(
        replay_ok.get("schema"),
        Some(&json!("kiln2.flight-recorder-replay.v1"))
    );
    assert_eq!(replay_ok.get("ok"), Some(&json!(true)));
    assert_eq!(replay_ok.get("deterministic"), Some(&json!(true)));
    assert_eq!(replay_ok.get("replayed_turns"), Some(&json!(4)));
    assert_eq!(replay_ok.get("first_divergence_turn"), Some(&Value::Null));
    assert_eq!(
        replay_ok.get("final_state_digest"),
        replay_ok.get("expected_final_state_digest")
    );

    let mut tampered_digest = capsule.clone();
    let bogus = Blake3Hex64::hash_bytes(b"tampered-post-state-digest").to_hex();
    if let Some(turn2) = tampered_digest
        .get_mut("turns")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.get_mut(1))
        .and_then(Value::as_object_mut)
    {
        turn2.insert("post_state_digest".to_owned(), json!(bogus));
    }
    let (code, replay_bad_digest) = json_http(
        bind,
        "POST",
        "/v1/trace/replay",
        &[],
        Some(&tampered_digest),
    )?;
    assert_eq!(code, 200);
    assert_eq!(replay_bad_digest.get("ok"), Some(&json!(false)));
    assert_eq!(replay_bad_digest.get("deterministic"), Some(&json!(false)));
    assert_eq!(
        replay_bad_digest.get("first_divergence_turn"),
        Some(&json!(2))
    );

    let mut tampered_payload = capsule.clone();
    if let Some(turn3_proj) = tampered_payload
        .pointer_mut("/turns/2/payload_json/0")
        .and_then(Value::as_object_mut)
    {
        turn3_proj.insert("tier".to_owned(), json!("tampered-tier"));
    }
    let (code, replay_bad_payload) = json_http(
        bind,
        "POST",
        "/v1/trace/replay",
        &[],
        Some(&tampered_payload),
    )?;
    assert_eq!(code, 200);
    assert_eq!(replay_bad_payload.get("ok"), Some(&json!(false)));
    assert_eq!(replay_bad_payload.get("deterministic"), Some(&json!(false)));
    assert_eq!(
        replay_bad_payload.get("first_divergence_turn"),
        Some(&json!(3))
    );
    Ok(())
}

#[test]
fn flight_recorder_live_trace_capture_deterministic_empty_root_replay_and_tamper_detection()
-> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("flight-recorder")?;
    let id_a = Blake3Hex64::hash_bytes(b"w15-trace-node-a").to_hex();
    let id_peer = Blake3Hex64::hash_bytes(b"w15-trace-peer").to_hex();
    let (seed_path, db_path) = (
        dir.path().join("empty-seed.json"),
        dir.path().join("trace.redb"),
    );
    fs::write(
        &seed_path,
        serde_json::to_vec(&build_empty_envelope("onix-prod", 1, 1, &id_a)?)?,
    )?;
    let bind = reserve_loopback_addr()?;
    let _node = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind,
            role: "leader",
            db_path: &db_path,
            snap_path: &seed_path,
            fabric_peer_id: &id_peer,
            peer_trust_root: &id_peer,
            local_node_id: &id_a,
            replication_peers: &[],
            cockpit_web_dir: None,
        },
    )?;

    drive_four_flight_recorder_turns(bind)?;
    let (code, health) = json_http(bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(health.get("trace_turn_count"), Some(&json!(4)));

    let (code, capsule) = json_http(bind, "GET", "/v1/trace/export", &[], None)?;
    assert_eq!(code, 200, "trace export failed: {capsule}");
    assert_eq!(
        capsule.get("schema"),
        Some(&json!("kiln2.flight-recorder-capsule.v1"))
    );
    assert_eq!(capsule.get("turn_count"), Some(&json!(4)));
    assert!(
        capsule
            .get("capsule_digest")
            .and_then(Value::as_str)
            .is_some_and(|d| d.starts_with("b3:"))
    );
    assert_replay_and_tamper_detection(bind, &capsule)
}

#[test]
fn same_origin_cockpit_web_dir_serves_static_assets_and_rejects_path_traversal() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("cockpit-static")?;
    let web_dir = dir.path().join("web");
    fs::create_dir_all(&web_dir)?;

    let html_bytes = b"<!doctype html><html><script type=\"module\" src=\"/kiln_cockpit_gui.js\"></script></html>";
    let js_bytes = b"export default async function init() { return 42; }\n";
    let wasm_bytes = b"\x00asm\x01\x00\x00\x00\x00\x08\x04name";
    let css_bytes = b"body { background: #111; }\n";

    fs::write(web_dir.join("index.html"), html_bytes)?;
    fs::write(web_dir.join("kiln_cockpit_gui.js"), js_bytes)?;
    fs::write(web_dir.join("kiln_cockpit_gui_bg.wasm"), wasm_bytes)?;
    fs::write(web_dir.join("styles.css"), css_bytes)?;
    fs::write(dir.path().join("outside-secret.json"), b"{\"secret\":true}")?;

    let id_a = Blake3Hex64::hash_bytes(b"w15-static-node-a").to_hex();
    let id_peer = Blake3Hex64::hash_bytes(b"w15-static-peer").to_hex();
    let seed_path = dir.path().join("static-seed.json");
    let db_path = dir.path().join("static.redb");
    fs::write(
        &seed_path,
        serde_json::to_vec(&build_empty_envelope("onix-prod", 1, 1, &id_a)?)?,
    )?;
    let bind = reserve_loopback_addr()?;

    let _node = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind,
            role: "leader",
            db_path: &db_path,
            snap_path: &seed_path,
            fabric_peer_id: &id_peer,
            peer_trust_root: &id_peer,
            local_node_id: &id_a,
            replication_peers: &[],
            cockpit_web_dir: Some(&web_dir),
        },
    )?;

    let (code, head, body) = raw_http_bytes(bind, "GET", "/", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(body, html_bytes);

    let (code, head, body) = raw_http_bytes(bind, "GET", "/kiln_cockpit_gui.js", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(body, js_bytes);

    let (code, head, body) = raw_http_bytes(bind, "GET", "/kiln_cockpit_gui_bg.wasm", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("application/wasm")
    );
    assert_eq!(body, wasm_bytes);

    let (code, head, body) = raw_http_bytes(bind, "GET", "/styles.css", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(body, css_bytes);

    let (code, health) = json_http(bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(health.get("status"), Some(&json!("ok")));

    for bad_path in [
        "/../etc/passwd",
        "/../outside-secret.json",
        "/%2e%2e/outside-secret.json",
        "/subdir/../../etc/passwd",
    ] {
        let (code, _, _) = raw_http_bytes(bind, "GET", bad_path, &[], None)?;
        assert!(
            matches!(code, 400 | 404),
            "path traversal {bad_path} must be denied with 400/404, got {code}"
        );
    }

    let (code, _, _) = raw_http_bytes(bind, "POST", "/index.html", &[], Some(b"x"))?;
    assert_eq!(code, 405, "non-GET static asset request must return 405");
    Ok(())
}
