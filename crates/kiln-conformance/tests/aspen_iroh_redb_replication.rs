#![forbid(unsafe_code)]

//! End-to-end conformance suite for Track A (Upgrades #1, #2, #5):
//! - Real `redb 4.1.0` ACID database creation (`state.redb`), log entry growth, and full reload
//!   survival after server restart without touching `redb-snapshot.json`
//! - Live 2-node leader -> follower replication over loopback TCP (`POST /v1/raft/replicate`
//!   with dedicated `--replication-bind` and `--replication-peer`)
//! - Fail-closed `403 Forbidden` on missing/mismatched `X-Kiln2-Peer-Id` or unset peer trust root,
//!   and fail-closed `400 Bad Request` on tampered `snapshot_blake3`, non-Redb backend, or quorum loss
//! - Live reactive Server-Sent Events push (`GET /v1/cockpit/events`) with
//!   `Content-Type: text/event-stream`, valid `EpistemicCockpitFrame`, and matching
//!   `preserves_assertion` `state_digest`.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor};
use kiln_conformance::discover_workspace_root;
use kiln_domain::{Blake3Hex64, ClaimRequest, ClaimScope, HolderId};
use kiln_projections::{
    COCKPIT_DTO_SCHEMA_BLAKE3, ClaimsSummaryView, EpistemicCockpitFrame,
    verify_epistemic_cockpit_frame,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];

fn err_msg(msg: impl Into<String>) -> Box<dyn Error> {
    msg.into().into()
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

fn unique_temp_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("kiln2-redb-rep-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn reserve_loopback_addr() -> Result<SocketAddr, Box<dyn Error>> {
    let ln = TcpListener::bind("127.0.0.1:0")?;
    Ok(ln.local_addr()?)
}

fn build_seeded_envelope(
    cluster: &str,
    commit_index: u64,
    extra_claim: bool,
) -> Result<Value, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new(cluster, "aspen-live", 1)?;
    let mut scopes = BTreeSet::new();
    scopes.insert(ClaimScope {
        target: "OnixResearch/kiln2".to_owned(),
        unit: "crates/kiln-domain".to_owned(),
    });
    actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-seed".to_owned(),
            host: "britton-desktop".to_owned(),
        },
        scopes,
        purpose: "seeded baseline claim".to_owned(),
        lease_ms: 3_600_000,
        now_ms: 1_000,
        force_whole: false,
        whole_reason: None,
    }))?;
    if extra_claim {
        let mut s2 = BTreeSet::new();
        s2.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-cli".to_owned(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-repl".to_owned(),
                host: "aspen3".to_owned(),
            },
            scopes: s2,
            purpose: "replicated claim".to_owned(),
            lease_ms: 600_000,
            now_ms: 2_000,
            force_whole: false,
            whole_reason: None,
        }))?;
    }
    let snap = actor.snapshot();
    let snap_b3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&snap)?);
    Ok(json!({
        "schema": "molten-raft-runtime.edge.v1",
        "cluster_id": cluster,
        "generation": 1,
        "leader_node_id": "britton-desktop",
        "hard_state": {
            "term": 2,
            "voted_for": "britton-desktop",
            "commit_index": commit_index,
            "applied_index": commit_index,
            "prevote_enabled": true,
            "transfer_leadership_supported": true,
            "storage_backend": "redb",
            "quorum": "healthy"
        },
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-redb-raft-log-v1"),
        "snapshot_blake3": snap_b3,
        "snapshot": snap,
        "non_claims": [
            "verified Redb snapshot does not prove WAN partition tolerance"
        ]
    }))
}

struct ServerArgs<'a> {
    cluster: &'a str,
    bind: SocketAddr,
    redb_db_path: Option<&'a Path>,
    snapshot_path: Option<&'a Path>,
    peer_trust_root: Option<&'a str>,
    local_node_id: Option<&'a str>,
    replication_peer: Option<SocketAddr>,
    replication_bind: Option<SocketAddr>,
    max_requests: usize,
    shadow_readonly: bool,
}

fn spawn_server(bin: &Path, args: &ServerArgs<'_>) -> Result<Child, Box<dyn Error>> {
    let mut cmd = Command::new(bin);
    cmd.arg("--cluster").arg(args.cluster);
    if let (Some(peer_root), Some(local_id)) = (args.peer_trust_root, args.local_node_id) {
        let peer_uri = format!("iroh://{peer_root}@10.42.0.12:7781");
        cmd.arg("--fabric-peer")
            .arg(peer_uri)
            .arg("fleet-serve")
            .arg("--peer-trust-root")
            .arg(peer_root)
            .arg("--local-node-id")
            .arg(local_id);
    } else {
        cmd.arg("fleet-serve");
    }
    cmd.arg("--bind")
        .arg(args.bind.to_string())
        .arg("--generation")
        .arg("1")
        .arg("--max-requests")
        .arg(args.max_requests.to_string());
    if let Some(db) = args.redb_db_path {
        cmd.arg("--redb-db-path").arg(db);
    }
    if let Some(snap) = args.snapshot_path {
        cmd.arg("--redb-snapshot-path").arg(snap);
    }
    if let Some(peer) = args.replication_peer {
        cmd.arg("--replication-peer").arg(peer.to_string());
    }
    if let Some(rep_bind) = args.replication_bind {
        cmd.arg("--replication-bind").arg(rep_bind.to_string());
    }
    if args.shadow_readonly {
        cmd.arg("--shadow-readonly");
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(cmd.spawn()?)
}

fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, String, String), Box<dyn Error>> {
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
    for (k, v) in extra_headers {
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
    let text = String::from_utf8(raw)?;
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| err_msg("malformed HTTP response"))?;
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| err_msg("missing HTTP status code"))?;
    Ok((code, head.to_owned(), resp_body.to_owned()))
}

fn json_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> Result<(u16, Value), Box<dyn Error>> {
    let bytes = body.map(serde_json::to_vec).transpose()?;
    let (code, _, resp_body) = raw_http_request(addr, method, path, headers, bytes.as_deref())?;
    Ok((code, serde_json::from_str(&resp_body)?))
}

fn check_server_exit(child: Child) -> Result<(), Box<dyn Error>> {
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(err_msg(format!(
            "kiln2 fleet-serve exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

fn field_u64(v: &Value, key: &str) -> Result<u64, Box<dyn Error>> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg(format!("missing u64 field {key}")))
}

fn field_str(v: &Value, pointer: &str) -> Result<String, Box<dyn Error>> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| err_msg(format!("missing string field {pointer}")))
}

fn parse_sse_block(blk: &str) -> Result<(String, String, String), Box<dyn Error>> {
    let (mut ev, mut id, mut data) = (None, None, None);
    for line in blk.lines() {
        if let Some(v) = line.strip_prefix("event: ") {
            ev = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("id: ") {
            id = Some(v.to_owned());
        } else if let Some(v) = line.strip_prefix("data: ") {
            data = Some(v.to_owned());
        }
    }
    Ok((
        ev.ok_or_else(|| err_msg("missing SSE event:"))?,
        id.ok_or_else(|| err_msg("missing SSE id:"))?,
        data.ok_or_else(|| err_msg("missing SSE data:"))?,
    ))
}

fn run_acid_mutations_and_snapshot_state(
    addr: SocketAddr,
) -> Result<(String, u64, u64, String), Box<dyn Error>> {
    let (code, acq) = json_http(
        addr,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-acid-2", "host": "aspen3" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
            "lease_secs": 900,
            "purpose": "redb acid durability test",
            "now_secs": 20
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");
    assert_eq!(acq.get("redb_durable"), Some(&json!(true)));
    let claim_id = field_str(&acq, "/lease/id")?;

    let (code, touch) = json_http(
        addr,
        "POST",
        "/v1/claims/touch",
        &[],
        Some(&json!({
            "claim_id": claim_id,
            "paths": ["crates/kiln-cli/src/server.rs"]
        })),
    )?;
    assert_eq!(code, 200, "touch failed: {touch}");
    assert_eq!(touch.get("redb_durable"), Some(&json!(true)));

    let (code, h2) = json_http(addr, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(h2.get("redb_durable"), Some(&json!(true)));
    assert_eq!(h2.get("redb_log_entries"), Some(&json!(3)));
    assert_eq!(h2.get("commit_index"), Some(&json!(9)));
    assert_eq!(h2.get("active_claim_count"), Some(&json!(2)));
    Ok((
        claim_id,
        field_u64(&h2, "sequence")?,
        field_u64(&h2, "current_fence")?,
        field_str(&h2, "/state_digest")?,
    ))
}

#[test]
fn redb_acid_persistence_log_growth_and_restart_survival_without_snapshot_json() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = unique_temp_dir("acid-reload")?;
    let (seed_path, db_path) = (dir.join("redb-snapshot.json"), dir.join("state.redb"));
    fs::write(
        &seed_path,
        serde_json::to_vec(&build_seeded_envelope("onix-prod", 7, false)?)?,
    )?;
    let seed_bytes_before = fs::read(&seed_path)?;
    let peer_root = Blake3Hex64::hash_bytes(b"aspen3-acid-peer").to_hex();
    let local_id = Blake3Hex64::hash_bytes(b"desktop-acid-local").to_hex();

    // Boot #1: seed state.redb from initial snapshot JSON and verify real redb magic header.
    let addr1 = reserve_loopback_addr()?;
    let s1 = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: addr1,
            redb_db_path: Some(&db_path),
            snapshot_path: Some(&seed_path),
            peer_trust_root: Some(&peer_root),
            local_node_id: Some(&local_id),
            replication_peer: None,
            replication_bind: None,
            max_requests: 1,
            shadow_readonly: false,
        },
    )?;
    let (code, h1) = json_http(addr1, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(h1.get("redb_durable"), Some(&json!(true)));
    assert_eq!(h1.get("redb_log_entries"), Some(&json!(1)));
    check_server_exit(s1)?;
    assert!(
        fs::read(&db_path)?.starts_with(&REDB_MAGIC),
        "state.redb must be a real redb 4.1.0 database file"
    );

    // Boot #2: run ONLY against state.redb (no --redb-snapshot-path) and mutate live claims.
    let addr2 = reserve_loopback_addr()?;
    let s2 = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: addr2,
            redb_db_path: Some(&db_path),
            snapshot_path: None,
            peer_trust_root: Some(&peer_root),
            local_node_id: Some(&local_id),
            replication_peer: None,
            replication_bind: None,
            max_requests: 3,
            shadow_readonly: false,
        },
    )?;
    let (claim_id, expected_seq, expected_fence, expected_digest) =
        run_acid_mutations_and_snapshot_state(addr2)?;
    check_server_exit(s2)?;
    assert_eq!(
        fs::read(&seed_path)?,
        seed_bytes_before,
        "redb-snapshot.json must remain untouched"
    );

    // Boot #3: restart purely from state.redb even after deleting redb-snapshot.json.
    fs::remove_file(&seed_path)?;
    let addr3 = reserve_loopback_addr()?;
    let s3 = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: addr3,
            redb_db_path: Some(&db_path),
            snapshot_path: None,
            peer_trust_root: Some(&peer_root),
            local_node_id: Some(&local_id),
            replication_peer: None,
            replication_bind: None,
            max_requests: 2,
            shadow_readonly: false,
        },
    )?;
    let (code, h3) = json_http(addr3, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(h3.get("redb_log_entries"), Some(&json!(3)));
    assert_eq!(h3.get("commit_index"), Some(&json!(9)));
    assert_eq!(h3.get("sequence"), Some(&json!(expected_seq)));
    assert_eq!(h3.get("current_fence"), Some(&json!(expected_fence)));
    assert_eq!(h3.get("state_digest"), Some(&json!(expected_digest)));

    let (code, claims_val) = json_http(addr3, "GET", "/v1/claims", &[], None)?;
    assert_eq!(code, 200);
    let claims: ClaimsSummaryView = serde_json::from_value(claims_val)?;
    assert_eq!(claims.total_active, 2);
    assert_eq!(claims.state_digest.to_wire(), expected_digest);
    assert!(claims.claims.iter().any(|c| c.claim_id == claim_id));
    check_server_exit(s3)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn assert_follower_matches_leader(
    leader_bind: SocketAddr,
    follower_bind: SocketAddr,
    new_claim_id: &str,
    leader_seq: u64,
    leader_fence: u64,
    leader_digest: &str,
) -> TestResult {
    let (code, lc_val) = json_http(leader_bind, "GET", "/v1/claims", &[], None)?;
    assert_eq!(code, 200);
    let leader_claims: ClaimsSummaryView = serde_json::from_value(lc_val)?;

    let (code, fc_val) = json_http(follower_bind, "GET", "/v1/claims", &[], None)?;
    assert_eq!(code, 200);
    let follower_claims: ClaimsSummaryView = serde_json::from_value(fc_val)?;
    assert_eq!(follower_claims, leader_claims);
    assert_eq!(follower_claims.total_active, 2);
    assert_eq!(follower_claims.state_digest.to_wire(), leader_digest);
    let row = follower_claims
        .claims
        .iter()
        .find(|c| c.claim_id == new_claim_id)
        .ok_or_else(|| err_msg("follower missing replicated claim"))?;
    assert_eq!(row.session_id, "sess-live-repl");
    assert_eq!(row.fence, leader_fence);

    let (code, fh1) = json_http(follower_bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(fh1.get("sequence"), Some(&json!(leader_seq)));
    assert_eq!(fh1.get("current_fence"), Some(&json!(leader_fence)));
    assert_eq!(fh1.get("state_digest"), Some(&json!(leader_digest)));
    assert_eq!(fh1.get("redb_durable"), Some(&json!(true)));
    assert_eq!(fh1.get("redb_log_entries"), Some(&json!(2)));
    Ok(())
}

#[test]
fn live_two_node_leader_to_follower_replication_over_loopback_tcp() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = unique_temp_dir("two-node-repl")?;
    let (leader_seed, follower_seed) =
        (dir.join("leader-seed.json"), dir.join("follower-seed.json"));
    let (leader_db, follower_db) = (dir.join("leader.redb"), dir.join("follower.redb"));
    let env_bytes = serde_json::to_vec(&build_seeded_envelope("onix-prod", 7, false)?)?;
    fs::write(&leader_seed, &env_bytes)?;
    fs::write(&follower_seed, &env_bytes)?;

    let leader_id = Blake3Hex64::hash_bytes(b"aspen-leader-britton-desktop").to_hex();
    let follower_id = Blake3Hex64::hash_bytes(b"aspen-follower-aspen3").to_hex();
    let (follower_bind, follower_rep_bind, leader_bind) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );

    let follower = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: follower_bind,
            redb_db_path: Some(&follower_db),
            snapshot_path: Some(&follower_seed),
            peer_trust_root: Some(&leader_id),
            local_node_id: Some(&follower_id),
            replication_peer: None,
            replication_bind: Some(follower_rep_bind),
            max_requests: 4,
            shadow_readonly: false,
        },
    )?;
    let (code, fh0) = json_http(follower_bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(fh0.get("active_claim_count"), Some(&json!(1)));

    let leader = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: leader_bind,
            redb_db_path: Some(&leader_db),
            snapshot_path: Some(&leader_seed),
            peer_trust_root: Some(&follower_id),
            local_node_id: Some(&leader_id),
            replication_peer: Some(follower_rep_bind),
            replication_bind: None,
            max_requests: 3,
            shadow_readonly: false,
        },
    )?;

    let (code, acq) = json_http(
        leader_bind,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-live-repl", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-projections" }],
            "lease_secs": 1200,
            "purpose": "cross-host replication verification",
            "now_secs": 42
        })),
    )?;
    assert_eq!(code, 200, "leader acquire failed: {acq}");
    assert_eq!(acq.get("redb_durable"), Some(&json!(true)));
    assert_eq!(acq.get("replicated_peers_ok"), Some(&json!(1)));
    assert_eq!(acq.get("replication_peer_count"), Some(&json!(1)));

    let (code, lh) = json_http(leader_bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(lh.get("replicated_peers_ok"), Some(&json!(1)));
    assert_eq!(lh.get("replication_peer_count"), Some(&json!(1)));

    assert_follower_matches_leader(
        leader_bind,
        follower_bind,
        &field_str(&acq, "/lease/id")?,
        field_u64(&acq, "sequence")?,
        field_u64(&acq, "current_fence")?,
        &field_str(&acq, "/state_digest")?,
    )?;
    check_server_exit(leader)?;
    check_server_exit(follower)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn assert_replication_rejections(
    addr: SocketAddr,
    trusted_peer: &str,
    wrong_peer: &str,
    valid_adv: &Value,
) -> TestResult {
    let (code, _) = json_http(addr, "POST", "/v1/raft/replicate", &[], Some(valid_adv))?;
    assert_eq!(code, 403, "missing peer header must fail closed with 403");

    let (code, _) = json_http(
        addr,
        "POST",
        "/v1/raft/replicate",
        &[("X-Kiln2-Peer-Id", wrong_peer)],
        Some(valid_adv),
    )?;
    assert_eq!(code, 403, "wrong peer id must fail closed with 403");

    let mut tampered = valid_adv.clone();
    if let Some(obj) = tampered.as_object_mut() {
        obj.insert(
            "snapshot_blake3".to_owned(),
            json!(Blake3Hex64::hash_bytes(b"tampered-snapshot-digest").to_hex()),
        );
    }
    let (code, _) = json_http(
        addr,
        "POST",
        "/v1/raft/replicate",
        &[("X-Kiln2-Peer-Id", trusted_peer)],
        Some(&tampered),
    )?;
    assert_eq!(code, 400, "tampered blake3 must fail closed with 400");

    let mut sqlite_env = valid_adv.clone();
    if let Some(hs) = sqlite_env
        .get_mut("hard_state")
        .and_then(Value::as_object_mut)
    {
        hs.insert("storage_backend".to_owned(), json!("sqlite"));
    }
    let (code, _) = json_http(
        addr,
        "POST",
        "/v1/raft/replicate",
        &[("X-Kiln2-Peer-Id", trusted_peer)],
        Some(&sqlite_env),
    )?;
    assert_eq!(code, 400, "sqlite backend must fail closed with 400");

    let mut lost_q = valid_adv.clone();
    if let Some(hs) = lost_q.get_mut("hard_state").and_then(Value::as_object_mut) {
        hs.insert("quorum".to_owned(), json!("lost"));
    }
    let (code, _) = json_http(
        addr,
        "POST",
        "/v1/raft/replicate",
        &[("X-Kiln2-Peer-Id", trusted_peer)],
        Some(&lost_q),
    )?;
    assert_eq!(code, 400, "lost quorum must fail closed with 400");
    Ok(())
}

#[test]
fn negative_deny_replication_rejects_unauthenticated_wrong_peer_and_tampered_blake3() -> TestResult
{
    let bin = kiln2_binary()?;
    let dir = unique_temp_dir("neg-repl")?;
    let (seed_path, db_path) = (dir.join("seed.json"), dir.join("state.redb"));
    fs::write(
        &seed_path,
        serde_json::to_vec(&build_seeded_envelope("onix-prod", 7, false)?)?,
    )?;

    let trusted_peer = Blake3Hex64::hash_bytes(b"trusted-leader-id").to_hex();
    let wrong_peer = Blake3Hex64::hash_bytes(b"evil-imposter-id").to_hex();
    let local_id = Blake3Hex64::hash_bytes(b"follower-node-id").to_hex();
    let addr = reserve_loopback_addr()?;
    let server = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: addr,
            redb_db_path: Some(&db_path),
            snapshot_path: Some(&seed_path),
            peer_trust_root: Some(&trusted_peer),
            local_node_id: Some(&local_id),
            replication_peer: None,
            replication_bind: None,
            max_requests: 6,
            shadow_readonly: false,
        },
    )?;

    let valid_adv = build_seeded_envelope("onix-prod", 8, true)?;
    assert_replication_rejections(addr, &trusted_peer, &wrong_peer, &valid_adv)?;

    let (code, health) = json_http(addr, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(health.get("active_claim_count"), Some(&json!(1)));
    assert_eq!(health.get("commit_index"), Some(&json!(7)));
    assert_eq!(health.get("redb_log_entries"), Some(&json!(1)));
    check_server_exit(server)?;

    // Unset peer_trust_root -> fail-closed 403 even when header is provided.
    let shadow_seed = dir.join("shadow-seed.json");
    fs::write(
        &shadow_seed,
        serde_json::to_vec(&build_seeded_envelope("shadow-onix-prod", 7, false)?)?,
    )?;
    let shadow_addr = reserve_loopback_addr()?;
    let shadow_srv = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "shadow-onix-prod",
            bind: shadow_addr,
            redb_db_path: None,
            snapshot_path: Some(&shadow_seed),
            peer_trust_root: None,
            local_node_id: None,
            replication_peer: None,
            replication_bind: None,
            max_requests: 1,
            shadow_readonly: true,
        },
    )?;
    let (code, _) = json_http(
        shadow_addr,
        "POST",
        "/v1/raft/replicate",
        &[("X-Kiln2-Peer-Id", &trusted_peer)],
        Some(&valid_adv),
    )?;
    assert_eq!(code, 403, "unset peer_trust_root must fail closed with 403");
    check_server_exit(shadow_srv)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn live_cockpit_sse_events_emit_valid_epistemic_frame_and_matching_preserves_assertion()
-> TestResult {
    let bin = kiln2_binary()?;
    let dir = unique_temp_dir("cockpit-sse")?;
    let (seed_path, db_path) = (dir.join("seed.json"), dir.join("state.redb"));
    fs::write(
        &seed_path,
        serde_json::to_vec(&build_seeded_envelope("onix-prod", 7, false)?)?,
    )?;

    let peer_root = Blake3Hex64::hash_bytes(b"aspen3-sse-peer").to_hex();
    let local_id = Blake3Hex64::hash_bytes(b"desktop-sse-local").to_hex();
    let addr = reserve_loopback_addr()?;
    let server = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: addr,
            redb_db_path: Some(&db_path),
            snapshot_path: Some(&seed_path),
            peer_trust_root: Some(&peer_root),
            local_node_id: Some(&local_id),
            replication_peer: None,
            replication_bind: None,
            max_requests: 3,
            shadow_readonly: false,
        },
    )?;

    let (code, acq) = json_http(
        addr,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": "sess-sse@britton-desktop",
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-projections" }],
            "lease_secs": 600,
            "purpose": "verify live sse cockpit push",
            "now_secs": 50
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");

    let (code, head, sse_body) = raw_http_request(addr, "GET", "/v1/cockpit/events", &[], None)?;
    assert_eq!(code, 200);
    let head_lower = head.to_ascii_lowercase();
    assert!(head_lower.contains("content-type: text/event-stream"));
    assert!(head_lower.contains("cache-control: no-cache"));

    let blocks: Vec<&str> = sse_body
        .split("\n\n")
        .filter(|b| !b.trim().is_empty())
        .collect();
    assert_eq!(blocks.len(), 2, "expected 2 SSE blocks, got:\n{sse_body}");

    let (ev1, id1, data1) = parse_sse_block(blocks.first().copied().unwrap_or(""))?;
    assert_eq!(
        (ev1.as_str(), id1.as_str()),
        ("epistemic_cockpit_frame", "2")
    );
    let ef: EpistemicCockpitFrame = serde_json::from_str(&data1)?;
    verify_epistemic_cockpit_frame(&ef, None)?;
    assert_eq!(ef.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);
    assert_eq!(ef.frame.cursor.sequence, 2);
    assert_eq!(ef.factory.shadow_parity_diffs.len(), 5);

    let (ev2, id2, data2) = parse_sse_block(blocks.get(1).copied().unwrap_or(""))?;
    assert_eq!((ev2.as_str(), id2.as_str()), ("preserves_assertion", "2"));
    let pa: Value = serde_json::from_str(&data2)?;
    assert_eq!(
        pa.get("schema"),
        Some(&json!("kiln2.preserves-assertion-event.v1"))
    );
    assert_eq!(pa.get("cluster"), Some(&json!("onix-prod")));
    assert_eq!(pa.get("sequence"), Some(&json!(2)));
    assert_eq!(pa.get("current_fence"), Some(&json!(2)));
    assert!(
        pa.get("dataspace_snapshot_ref")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(
        pa.get("state_digest").and_then(Value::as_str),
        Some(ef.frame.cursor.state_digest.to_wire().as_str())
    );
    assert_eq!(pa.get("redb_durable"), Some(&json!(true)));
    assert_eq!(pa.get("replicated_peers_ok"), Some(&json!(0)));

    let (code, _) = json_http(addr, "POST", "/v1/cockpit/events", &[], Some(&json!({})))?;
    assert_eq!(code, 405);
    check_server_exit(server)?;
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
