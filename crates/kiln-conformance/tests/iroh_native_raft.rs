#![forbid(unsafe_code)]

//! End-to-end conformance suite for Wave 20 (Phases #1 & #3):
//! Real Iroh (`noq` + `iroh-base`, RFC 7250 mutual-Ed25519 RPK TLS 1.3 QUIC) Raft replication
//! (`/onix/kiln2-raft/1`) and zero-SSH control-plane RPC (`/onix/kiln2-ctrl/1`).

use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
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
            std::env::temp_dir().join(format!("kiln2-w20-iroh-{tag}-{}-{id}", std::process::id()));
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

fn reserve_tcp_addr() -> Result<SocketAddr, Box<dyn Error>> {
    let ln = TcpListener::bind("127.0.0.1:0")?;
    Ok(ln.local_addr()?)
}

fn reserve_udp_addr() -> Result<SocketAddr, Box<dyn Error>> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    Ok(sock.local_addr()?)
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
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-wave20-iroh-raft-log-v1"),
        "snapshot_blake3": snap_b3,
        "snapshot": snap,
        "non_claims": [
            "verified Redb snapshot does not prove WAN partition tolerance"
        ]
    }))
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String), Box<dyn Error>> {
    let mut sock = None;
    let mut last_err = None;
    for _ in 0..200 {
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
        return Err(last_err.map_or_else(|| err_msg("loopback TCP connect failed"), Into::into));
    };
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    sock.set_write_timeout(Some(Duration::from_secs(10)))?;
    let cl = body.map_or_else(String::new, |b| {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        )
    });
    let head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{cl}Connection: close\r\n\r\n");
    sock.write_all(head.as_bytes())?;
    if let Some(b) = body {
        sock.write_all(b)?;
    }
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)?;
    let text = String::from_utf8(raw)?;
    let (resp_head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| err_msg("malformed HTTP response"))?;
    let status = resp_head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| err_msg("malformed HTTP status line"))?;
    Ok((status, resp_body.to_owned()))
}

fn wait_ready(addr: SocketAddr) -> Result<Value, Box<dyn Error>> {
    for _ in 0..80 {
        if let Ok(mut sock) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
            let req =
                format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if sock.write_all(req.as_bytes()).is_ok() {
                let mut raw = Vec::new();
                if sock.read_to_end(&mut raw).is_ok()
                    && let Ok(text) = String::from_utf8(raw)
                    && let Some((_, body)) = text.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<Value>(body)
                {
                    return Ok(val);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(err_msg(format!(
        "kiln2 fleet-serve at {addr} did not become ready"
    )))
}

fn discover_endpoint_id(bin: &Path, dir: &Path, key_file: &Path) -> Result<String, Box<dyn Error>> {
    let snap_path = dir.join(format!(
        "probe-snap-{}.json",
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let env = build_empty_envelope("shadow-probe", 1, 1, "probe-node")?;
    fs::write(&snap_path, serde_json::to_vec(&env)?)?;
    let http_addr = reserve_tcp_addr()?;
    let child = Command::new(bin)
        .args([
            "--cluster",
            "shadow-probe",
            "fleet-serve",
            "--shadow-readonly",
            "--bind",
            &http_addr.to_string(),
            "--max-requests",
            "1",
            "--redb-snapshot-path",
            &snap_path.to_string_lossy(),
            "--iroh-secret-key-file",
            &key_file.to_string_lossy(),
            "--iroh-bind",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let _guard = ChildGuard::new(child);
    let (code, body) = http_request(http_addr, "GET", "/v1/iroh/status", None)?;
    assert_eq!(code, 200);
    let parsed: Value = serde_json::from_str(&body)?;
    assert_eq!(parsed.get("enabled").and_then(Value::as_bool), Some(true));
    let ep_id = parsed
        .get("endpoint_id")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing endpoint_id in /v1/iroh/status"))?
        .to_owned();
    assert_eq!(ep_id.len(), 64);
    Ok(ep_id)
}

struct SpawnIrohNode<'a> {
    bin: &'a Path,
    cluster: &'a str,
    role: &'a str,
    http_addr: SocketAddr,
    iroh_bind: SocketAddr,
    key_file: &'a Path,
    peer_arg: &'a str,
    db_path: &'a Path,
    snap_path: &'a Path,
    node_id: &'a str,
}

fn spawn_iroh_node(spec: &SpawnIrohNode<'_>) -> Result<ChildGuard, Box<dyn Error>> {
    let child = Command::new(spec.bin)
        .args([
            "--cluster",
            spec.cluster,
            "fleet-serve",
            "--role",
            spec.role,
            "--bind",
            &spec.http_addr.to_string(),
            "--max-requests",
            "0",
            "--redb-db-path",
            &spec.db_path.to_string_lossy(),
            "--redb-snapshot-path",
            &spec.snap_path.to_string_lossy(),
            "--local-node-id",
            spec.node_id,
            "--iroh-secret-key-file",
            &spec.key_file.to_string_lossy(),
            "--iroh-bind",
            &spec.iroh_bind.to_string(),
            "--iroh-peer",
            spec.peer_arg,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(ChildGuard::new(child))
}

fn run_iroh_rpc_with_policy(
    bin: &Path,
    peer: &str,
    action: &str,
    key_file: &Path,
    policy: Option<&str>,
    timeout_ms: &str,
) -> Result<std::process::Output, Box<dyn Error>> {
    let mut cmd = Command::new(bin);
    cmd.args([
        "iroh-rpc",
        "--peer",
        peer,
        "--action",
        action,
        "--secret-key-file",
        &key_file.to_string_lossy(),
        "--timeout-ms",
        timeout_ms,
    ]);
    if let Some(pol) = policy {
        cmd.args(["--tls-kex-policy", pol]);
    }
    Ok(cmd.output()?)
}

fn verify_iroh_raft_claim_roundtrip(
    leader_http: SocketAddr,
    follower_http: SocketAddr,
) -> Result<Value, Box<dyn Error>> {
    let acq_body = serde_json::to_vec(&json!({
        "holder": "w20-iroh-test@loopback",
        "scopes": [{"target": "OnixResearch/kiln2", "unit": "crates/kiln-cli"}],
        "lease_secs": 300,
        "purpose": "verify pure iroh quic raft replication"
    }))?;
    let (acq_code, acq_resp_str) =
        http_request(leader_http, "POST", "/v1/claims/acquire", Some(&acq_body))?;
    assert_eq!(acq_code, 200, "acquire failed: {acq_resp_str}");
    let acq_resp: Value = serde_json::from_str(&acq_resp_str)?;
    assert_eq!(
        acq_resp.get("replicated_peers_ok").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        acq_resp
            .get("replication_peer_count")
            .and_then(Value::as_u64),
        Some(1)
    );
    let claim_id = acq_resp
        .pointer("/lease/id")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing lease.id"))?
        .to_owned();
    let fence = acq_resp
        .pointer("/lease/fence")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing lease.fence"))?;

    let (lh1_code, lh1_body) = http_request(leader_http, "GET", "/v1/health", None)?;
    let (fh1_code, fh1_body) = http_request(follower_http, "GET", "/v1/health", None)?;
    assert_eq!((lh1_code, fh1_code), (200, 200));
    let lh1: Value = serde_json::from_str(&lh1_body)?;
    let fh1: Value = serde_json::from_str(&fh1_body)?;
    assert_eq!(lh1.get("commit_index"), fh1.get("commit_index"));
    assert_eq!(lh1.get("state_digest"), fh1.get("state_digest"));
    assert_eq!(
        fh1.get("active_claim_count").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(fh1.get("trace_turn_count").and_then(Value::as_u64), Some(1));

    let rel_body = serde_json::to_vec(&json!({
        "claim_id": claim_id,
        "fence": fence,
        "holder": "w20-iroh-test@loopback"
    }))?;
    let (rel_code, rel_resp_str) =
        http_request(leader_http, "POST", "/v1/claims/release", Some(&rel_body))?;
    assert_eq!(rel_code, 200, "release failed: {rel_resp_str}");
    let rel_resp: Value = serde_json::from_str(&rel_resp_str)?;
    assert_eq!(
        rel_resp.get("replicated_peers_ok").and_then(Value::as_u64),
        Some(1)
    );

    let (_, lh2_body) = http_request(leader_http, "GET", "/v1/health", None)?;
    let (_, fh2_body) = http_request(follower_http, "GET", "/v1/health", None)?;
    let lh2: Value = serde_json::from_str(&lh2_body)?;
    let fh2: Value = serde_json::from_str(&fh2_body)?;
    assert_eq!(lh2.get("commit_index"), fh2.get("commit_index"));
    assert_eq!(lh2.get("state_digest"), fh2.get("state_digest"));
    assert_eq!(
        fh2.get("active_claim_count").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(fh2.get("trace_turn_count").and_then(Value::as_u64), Some(2));

    let (tr_code, tr_body) = http_request(follower_http, "GET", "/v1/trace/export", None)?;
    assert_eq!(tr_code, 200);
    let tr_val: Value = serde_json::from_str(&tr_body)?;
    assert_eq!(tr_val.get("turn_count").and_then(Value::as_u64), Some(2));
    let (replay_code, replay_body) = http_request(
        follower_http,
        "POST",
        "/v1/trace/replay",
        Some(tr_body.as_bytes()),
    )?;
    assert_eq!(replay_code, 200);
    let replay_val: Value = serde_json::from_str(&replay_body)?;
    assert_eq!(replay_val.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        replay_val
            .get("merkle_chain_valid")
            .and_then(Value::as_bool),
        Some(true)
    );
    Ok(lh2)
}

struct IrohKeyIdentity {
    key_file: PathBuf,
    endpoint_id: String,
}

fn make_key_identity(
    bin: &Path,
    dir: &Path,
    name: &str,
    seed: &[u8],
) -> Result<IrohKeyIdentity, Box<dyn Error>> {
    let key_file = dir.join(name);
    fs::write(&key_file, Blake3Hex64::hash_bytes(seed).as_bytes())?;
    let endpoint_id = discover_endpoint_id(bin, dir, &key_file)?;
    Ok(IrohKeyIdentity {
        key_file,
        endpoint_id,
    })
}

fn verify_iroh_ctrl_actions_and_negative_auth(
    bin: &Path,
    leader_id: &IrohKeyIdentity,
    leader_iroh: SocketAddr,
    follower_id: &IrohKeyIdentity,
    rogue_id: &IrohKeyIdentity,
    lh2: &Value,
) -> TestResult {
    let follower_peer_str = format!("{}@{leader_iroh}", leader_id.endpoint_id);
    for action in ["health", "cas-roots", "drift-snapshot"] {
        let out = run_iroh_rpc_with_policy(
            bin,
            &follower_peer_str,
            action,
            &follower_id.key_file,
            None,
            "15000",
        )?;
        assert!(
            out.status.success(),
            "iroh-rpc --action {action} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        match action {
            "health" => {
                assert_eq!(parsed.get("status").and_then(Value::as_str), Some("ok"));
                assert_eq!(parsed.get("commit_index"), lh2.get("commit_index"));
                assert_eq!(parsed.get("state_digest"), lh2.get("state_digest"));
            }
            "cas-roots" => {
                assert_eq!(
                    parsed.get("schema").and_then(Value::as_str),
                    Some("kiln2.cas-roots.v1")
                );
                assert_eq!(parsed.get("commit_index"), lh2.get("commit_index"));
            }
            "drift-snapshot" => {
                assert_eq!(parsed.get("ok").and_then(Value::as_bool), Some(true));
                assert_eq!(
                    parsed.get("ssh_invocations").and_then(Value::as_u64),
                    Some(0)
                );
                assert!(
                    parsed
                        .get("kiln2_binary_blake3")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.starts_with("b3:"))
                );
            }
            _ => {}
        }
    }

    let bad_pull = Command::new(bin)
        .args([
            "iroh-rpc",
            "--peer",
            &follower_peer_str,
            "--action",
            "pull-cas",
            "--secret-key-file",
            &follower_id.key_file.to_string_lossy(),
            "--payload-json",
            &json!({
                "source_addr": "127.0.0.1:9455",
                "source_endpoint_id": leader_id.endpoint_id,
                "target_blake3": Blake3Hex64::hash_bytes(b"bad-dest-test").to_hex(),
                "dest_path": "/etc/passwd"
            })
            .to_string(),
        ])
        .output()?;
    assert!(!bad_pull.status.success());
    let bad_pull_json: Value = serde_json::from_slice(&bad_pull.stdout)?;
    assert_eq!(
        bad_pull_json.get("ok").and_then(Value::as_bool),
        Some(false)
    );

    let unauth_ctrl = run_iroh_rpc_with_policy(
        bin,
        &follower_peer_str,
        "health",
        &rogue_id.key_file,
        None,
        "2000",
    )?;
    assert!(!unauth_ctrl.status.success());

    let wrong_server_peer = format!("{}@{leader_iroh}", rogue_id.endpoint_id);
    let wrong_server_ctrl = run_iroh_rpc_with_policy(
        bin,
        &wrong_server_peer,
        "health",
        &follower_id.key_file,
        None,
        "2000",
    )?;
    assert!(!wrong_server_ctrl.status.success());
    Ok(())
}

fn verify_rogue_raft_peer_rejected(
    bin: &Path,
    tmp: &TempDirGuard,
    cluster: &str,
    rogue_id: &IrohKeyIdentity,
    leader_peer_str: &str,
    follower_http: SocketAddr,
    lh2: &Value,
) -> TestResult {
    let rogue_http = reserve_tcp_addr()?;
    let rogue_iroh = reserve_udp_addr()?;
    let rogue_snap = tmp.path().join("rogue-seed.json");
    let rogue_seed = build_empty_envelope(cluster, 9, 10, &rogue_id.endpoint_id)?;
    fs::write(&rogue_snap, serde_json::to_vec(&rogue_seed)?)?;
    let rogue_db = tmp.path().join("rogue.redb");
    let _rogue = spawn_iroh_node(&SpawnIrohNode {
        bin,
        cluster,
        role: "leader",
        http_addr: rogue_http,
        iroh_bind: rogue_iroh,
        key_file: &rogue_id.key_file,
        peer_arg: leader_peer_str,
        db_path: &rogue_db,
        snap_path: &rogue_snap,
        node_id: &rogue_id.endpoint_id,
    })?;
    let _ = wait_ready(rogue_http)?;

    let rogue_acq_body = serde_json::to_vec(&json!({
        "holder": "rogue-attacker@untrusted",
        "scopes": [{"target": "OnixResearch/kiln2", "unit": "crates/kiln-domain"}],
        "lease_secs": 300,
        "purpose": "rogue raft push must be rejected"
    }))?;
    let (rogue_code, rogue_str) = http_request(
        rogue_http,
        "POST",
        "/v1/claims/acquire",
        Some(&rogue_acq_body),
    )?;
    assert_eq!(rogue_code, 200);
    let rogue_val: Value = serde_json::from_str(&rogue_str)?;
    assert_eq!(
        rogue_val.get("replicated_peers_ok").and_then(Value::as_u64),
        Some(0)
    );

    let (_, fh_after_body) = http_request(follower_http, "GET", "/v1/health", None)?;
    let fh_after: Value = serde_json::from_str(&fh_after_body)?;
    assert_eq!(fh_after.get("commit_index"), lh2.get("commit_index"));
    assert_eq!(fh_after.get("state_digest"), lh2.get("state_digest"));
    assert_eq!(
        fh_after.get("active_claim_count").and_then(Value::as_u64),
        Some(0)
    );
    Ok(())
}

#[test]
fn iroh_native_raft_replication_ctrl_rpc_and_negative_auth_enforcement() -> TestResult {
    let bin = kiln2_binary()?;
    let tmp = TempDirGuard::new("native-raft")?;
    let cluster = "onix-iroh-test";

    let leader = make_key_identity(&bin, tmp.path(), "leader.key", b"w20-leader-key-seed")?;
    let follower = make_key_identity(&bin, tmp.path(), "follower.key", b"w20-follower-key-seed")?;
    let rogue = make_key_identity(&bin, tmp.path(), "rogue.key", b"w20-rogue-key-seed")?;
    assert_ne!(leader.endpoint_id, follower.endpoint_id);
    assert_ne!(rogue.endpoint_id, leader.endpoint_id);

    let (leader_http, follower_http) = (reserve_tcp_addr()?, reserve_tcp_addr()?);
    let (leader_iroh, follower_iroh) = (reserve_udp_addr()?, reserve_udp_addr()?);
    let seed = serde_json::to_vec(&build_empty_envelope(cluster, 1, 1, &leader.endpoint_id)?)?;
    let (leader_snap, follower_snap) = (
        tmp.path().join("leader-seed.json"),
        tmp.path().join("follower-seed.json"),
    );
    fs::write(&leader_snap, &seed)?;
    fs::write(&follower_snap, &seed)?;

    let leader_peer_str = format!("{}@{follower_iroh}", follower.endpoint_id);
    let follower_peer_str = format!("{}@{leader_iroh}", leader.endpoint_id);
    let (follower_db, leader_db) = (
        tmp.path().join("follower.redb"),
        tmp.path().join("leader.redb"),
    );
    let _follower = spawn_iroh_node(&SpawnIrohNode {
        bin: &bin,
        cluster,
        role: "follower",
        http_addr: follower_http,
        iroh_bind: follower_iroh,
        key_file: &follower.key_file,
        peer_arg: &follower_peer_str,
        db_path: &follower_db,
        snap_path: &follower_snap,
        node_id: &follower.endpoint_id,
    })?;
    let _leader = spawn_iroh_node(&SpawnIrohNode {
        bin: &bin,
        cluster,
        role: "leader",
        http_addr: leader_http,
        iroh_bind: leader_iroh,
        key_file: &leader.key_file,
        peer_arg: &leader_peer_str,
        db_path: &leader_db,
        snap_path: &leader_snap,
        node_id: &leader.endpoint_id,
    })?;

    assert_eq!(
        wait_ready(follower_http)?
            .get("iroh_enabled")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        wait_ready(leader_http)?
            .get("iroh_endpoint_id")
            .and_then(Value::as_str),
        Some(leader.endpoint_id.as_str())
    );
    let (st_code, st_body) = http_request(leader_http, "GET", "/v1/iroh/status", None)?;
    assert_eq!(st_code, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&st_body)?
            .get("transport")
            .and_then(Value::as_str),
        Some("iroh-1.5-quic")
    );
    let (of_code, of_body) = http_request(leader_http, "GET", "/v1/iroh/offers", None)?;
    assert_eq!(of_code, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&of_body)?
            .get("ssh_invocations")
            .and_then(Value::as_u64),
        Some(0)
    );

    let lh2 = verify_iroh_raft_claim_roundtrip(leader_http, follower_http)?;
    verify_iroh_ctrl_actions_and_negative_auth(
        &bin,
        &leader,
        leader_iroh,
        &follower,
        &rogue,
        &lh2,
    )?;
    verify_rogue_raft_peer_rejected(
        &bin,
        &tmp,
        cluster,
        &rogue,
        &leader_peer_str,
        follower_http,
        &lh2,
    )
}

fn spawn_strict_pq_server(
    bin: &Path,
    cluster: &str,
    http_addr: SocketAddr,
    iroh_bind: SocketAddr,
    server: &IrohKeyIdentity,
    client_peer_arg: &str,
    dir: &Path,
) -> Result<ChildGuard, Box<dyn Error>> {
    let (snap_path, db_path) = (dir.join("pq-seed.json"), dir.join("pq.redb"));
    fs::write(
        &snap_path,
        serde_json::to_vec(&build_empty_envelope(cluster, 1, 1, &server.endpoint_id)?)?,
    )?;
    let child = Command::new(bin)
        .args([
            "--cluster",
            cluster,
            "fleet-serve",
            "--role",
            "leader",
            "--bind",
            &http_addr.to_string(),
            "--max-requests",
            "0",
            "--redb-db-path",
            &db_path.to_string_lossy(),
            "--redb-snapshot-path",
            &snap_path.to_string_lossy(),
            "--local-node-id",
            &server.endpoint_id,
            "--iroh-secret-key-file",
            &server.key_file.to_string_lossy(),
            "--iroh-bind",
            &iroh_bind.to_string(),
            "--iroh-peer",
            client_peer_arg,
            "--iroh-tls-kex-policy",
            "strict-pq-only",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(ChildGuard::new(child))
}

#[test]
fn iroh_strict_pq_kex_enforces_x25519mlkem768_and_mlkem1024_and_rejects_classical_downgrade()
-> TestResult {
    let bin = kiln2_binary()?;
    let tmp = TempDirGuard::new("strict-pq-kex")?;
    let cluster = "onix-pq-kex-test";
    let server = make_key_identity(&bin, tmp.path(), "pq-server.key", b"w23-pq-server-key-seed")?;
    let client = make_key_identity(&bin, tmp.path(), "pq-client.key", b"w23-pq-client-key-seed")?;
    let (http_addr, iroh_bind) = (reserve_tcp_addr()?, reserve_udp_addr()?);
    let client_peer_arg = format!("{}@127.0.0.1:9", client.endpoint_id);
    let server_peer_arg = format!("{}@{iroh_bind}", server.endpoint_id);

    let _server = spawn_strict_pq_server(
        &bin,
        cluster,
        http_addr,
        iroh_bind,
        &server,
        &client_peer_arg,
        tmp.path(),
    )?;
    let _ = wait_ready(http_addr)?;

    let (st_code, st_body) = http_request(http_addr, "GET", "/v1/iroh/status", None)?;
    assert_eq!(st_code, 200);
    let st: Value = serde_json::from_str(&st_body)?;
    assert_eq!(
        st.get("tls_provider").and_then(Value::as_str),
        Some("aws-lc-rs")
    );
    assert_eq!(
        st.get("tls_kex_policy").and_then(Value::as_str),
        Some("strict-pq-only")
    );
    assert_eq!(
        st.get("pq_kex_enabled").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(st.get("strict_pq_kex").and_then(Value::as_bool), Some(true));
    assert_eq!(
        st.get("offered_kx_groups"),
        Some(&json!(["X25519MLKEM768", "MLKEM1024"]))
    );
    assert!(
        st.get("non_claims")
            .and_then(Value::as_array)
            .is_some_and(|nc| !nc.is_empty())
    );

    for (pol, want_ok) in [
        ("strict-pq-only", true),
        ("cnsa20-mlkem1024-only", true),
        ("classical-x25519-only", false),
    ] {
        let out = run_iroh_rpc_with_policy(
            &bin,
            &server_peer_arg,
            "health",
            &client.key_file,
            Some(pol),
            if want_ok { "5000" } else { "2000" },
        )?;
        assert_eq!(
            out.status.success(),
            want_ok,
            "unexpected result for policy {pol}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}
