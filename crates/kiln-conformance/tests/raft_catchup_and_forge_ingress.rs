#![forbid(unsafe_code)]

//! End-to-end conformance suite for Wave 14:
//! 1. Follower Redb Raft log catch-up (`GET /v1/raft/log`, `POST /v1/raft/catchup`, and automatic
//!    startup reconciliation when an offline follower rejoins).
//! 2. Live GitHub webhook HMAC-SHA256 ingress (`POST /v1/forge/github/webhook`) with constant-time
//!    signature verification, delivery replay deduplication, replication, and fail-closed gates.
//! 3. Multi-repo enrollment registry (`GET /v1/projects`, `POST /v1/projects/enroll`) backed by
//!    Redb (`kiln2_projects`), surviving restarts, replicating to peers, and failing closed on
//!    invalid input or `--shadow-readonly`.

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
use kiln_forge_github::compute_webhook_signature;
use kiln_projections::ClaimsSummaryView;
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
            std::env::temp_dir().join(format!("kiln2-w14-conf-{tag}-{}-{id}", std::process::id()));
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

    fn wait_success(mut self) -> Result<(), Box<dyn Error>> {
        if let Some(child) = self.0.take() {
            let out = child.wait_with_output()?;
            if !out.status.success() {
                return Err(err_msg(format!(
                    "kiln2 fleet-serve exited {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
        }
        Ok(())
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

fn build_seeded_envelope(cluster: &str, commit_index: u64) -> Result<Value, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new(cluster, "aspen-live", 1)?;
    let mut scopes = BTreeSet::new();
    scopes.insert(ClaimScope {
        target: "OnixResearch/kiln2".to_owned(),
        unit: "crates/kiln-domain".to_owned(),
    });
    actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-w14-seed".to_owned(),
            host: "britton-desktop".to_owned(),
        },
        scopes,
        purpose: "wave 14 seeded baseline claim".to_owned(),
        lease_ms: 3_600_000,
        now_ms: 1_000,
        force_whole: false,
        whole_reason: None,
    }))?;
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
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-wave14-raft-log-v1"),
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
    github_webhook_secret_path: Option<&'a Path>,
    max_requests: usize,
    shadow_readonly: bool,
}

fn spawn_server(bin: &Path, args: &ServerArgs<'_>) -> Result<ChildGuard, Box<dyn Error>> {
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
    if let Some(secret_path) = args.github_webhook_secret_path {
        cmd.arg("--github-webhook-secret-path").arg(secret_path);
    }
    if args.shadow_readonly {
        cmd.arg("--shadow-readonly");
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(ChildGuard::new(cmd.spawn()?))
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

fn field_u64(v: &Value, key: &str) -> Result<u64, Box<dyn Error>> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg(format!("missing u64 field {key} in {v}")))
}

fn field_str(v: &Value, pointer: &str) -> Result<String, Box<dyn Error>> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| err_msg(format!("missing string field {pointer} in {v}")))
}

fn sample_three_projects() -> Value {
    json!({
        "schema_version": "kiln2.projects.v1",
        "projects": [
            {
                "repo": "OnixResearch/kiln2",
                "vcs": "pijul+git",
                "default_branch": "main",
                "claim_units": ["crates/kiln-cli", "crates/kiln-domain"],
                "cairn_enabled": true,
                "vein_octet_enabled": true,
                "mneme_enabled": true,
                "mantle_native": true,
                "tier": "core-infra"
            },
            {
                "repo": "OnixResearch/aspen",
                "vcs": "git",
                "default_branch": "molten",
                "claim_units": ["crates/molten-core", "crates/molten-raft-core"],
                "cairn_enabled": true,
                "vein_octet_enabled": true,
                "mneme_enabled": false,
                "mantle_native": false,
                "tier": "core-infra"
            },
            {
                "repo": "OnixResearch/lattice",
                "vcs": "jj",
                "default_branch": "main",
                "claim_units": ["crates/lattice-core", "workflows"],
                "cairn_enabled": true,
                "vein_octet_enabled": true,
                "mneme_enabled": true,
                "mantle_native": false,
                "tier": "factory"
            }
        ]
    })
}

fn advance_leader_and_verify_raft_log(
    bind_a: SocketAddr,
    follower_id: &str,
    wrong_id: &str,
) -> Result<(Value, ClaimsSummaryView, Value), Box<dyn Error>> {
    let (code, acq) = json_http(
        bind_a,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-offline-a", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
            "lease_secs": 900,
            "purpose": "advance state while follower is offline",
            "now_secs": 50
        })),
    )?;
    assert_eq!(code, 200, "claim acquire on Node A failed: {acq}");

    let (code, enroll) = json_http(
        bind_a,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&sample_three_projects()),
    )?;
    assert_eq!(code, 200, "project enroll on Node A failed: {enroll}");
    assert_eq!(enroll.get("enrolled_count"), Some(&json!(3)));
    assert_eq!(enroll.get("total_projects"), Some(&json!(3)));

    let (code, _) = json_http(bind_a, "GET", "/v1/raft/log?since=7", &[], None)?;
    assert_eq!(code, 401, "missing X-Kiln2-Peer-Id must return 401");

    let (code, _) = json_http(
        bind_a,
        "GET",
        "/v1/raft/log?since=7",
        &[("X-Kiln2-Peer-Id", wrong_id)],
        None,
    )?;
    assert_eq!(code, 401, "bad X-Kiln2-Peer-Id must return 401");

    let (code, log_page) = json_http(
        bind_a,
        "GET",
        "/v1/raft/log?since=7",
        &[("X-Kiln2-Peer-Id", follower_id)],
        None,
    )?;
    assert_eq!(code, 200, "valid raft log fetch failed: {log_page}");
    assert_eq!(log_page.get("current_commit_index"), Some(&json!(9)));
    let entries = log_page
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("missing entries array"))?;
    assert_eq!(entries.len(), 2);

    let (code, health_a) = json_http(bind_a, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    let (code, leader_claims_val) = json_http(bind_a, "GET", "/v1/claims", &[], None)?;
    assert_eq!(code, 200);
    let leader_claims: ClaimsSummaryView = serde_json::from_value(leader_claims_val)?;
    let (code, projs_a) = json_http(bind_a, "GET", "/v1/projects", &[], None)?;
    assert_eq!(code, 200);
    Ok((health_a, leader_claims, projs_a))
}

#[test]
fn offline_follower_auto_catchup_on_boot_and_raft_log_auth() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("raft-catchup")?;
    let (seed_a, seed_b) = (
        dir.path().join("node-a-seed.json"),
        dir.path().join("node-b-seed.json"),
    );
    let (db_a, db_b) = (
        dir.path().join("node-a.redb"),
        dir.path().join("node-b.redb"),
    );
    let env_bytes = serde_json::to_vec(&build_seeded_envelope("onix-prod", 7)?)?;
    fs::write(&seed_a, &env_bytes)?;
    fs::write(&seed_b, &env_bytes)?;

    let leader_id = Blake3Hex64::hash_bytes(b"wave14-node-a-desktop").to_hex();
    let follower_id = Blake3Hex64::hash_bytes(b"wave14-node-b-aspen3").to_hex();
    let wrong_id = Blake3Hex64::hash_bytes(b"wave14-untrusted-peer").to_hex();
    let (bind_a, bind_b, dead_peer) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );

    let node_a = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_a,
            redb_db_path: Some(&db_a),
            snapshot_path: Some(&seed_a),
            peer_trust_root: Some(&follower_id),
            local_node_id: Some(&leader_id),
            replication_peer: Some(dead_peer),
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 0,
            shadow_readonly: false,
        },
    )?;

    let (health_a, leader_claims, projs_a) =
        advance_leader_and_verify_raft_log(bind_a, &follower_id, &wrong_id)?;

    let node_b = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_b,
            redb_db_path: Some(&db_b),
            snapshot_path: Some(&seed_b),
            peer_trust_root: Some(&leader_id),
            local_node_id: Some(&follower_id),
            replication_peer: Some(bind_a),
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 4,
            shadow_readonly: false,
        },
    )?;

    let (code, health_b) = json_http(bind_b, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(
        field_u64(&health_b, "sequence")?,
        field_u64(&health_a, "sequence")?
    );
    assert_eq!(
        field_u64(&health_b, "commit_index")?,
        field_u64(&health_a, "commit_index")?
    );
    assert_eq!(
        field_str(&health_b, "/state_digest")?,
        field_str(&health_a, "/state_digest")?
    );
    assert_eq!(health_b.get("active_claim_count"), Some(&json!(2)));
    assert_eq!(health_b.get("enrolled_project_count"), Some(&json!(3)));

    let (code, follower_claims_val) = json_http(bind_b, "GET", "/v1/claims", &[], None)?;
    assert_eq!(code, 200);
    let follower_claims: ClaimsSummaryView = serde_json::from_value(follower_claims_val)?;
    assert_eq!(follower_claims, leader_claims);

    let (code, projs_b) = json_http(bind_b, "GET", "/v1/projects", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(projs_b, projs_a);

    let (code, catchup_res) = json_http(bind_b, "POST", "/v1/raft/catchup", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(catchup_res.get("ok"), Some(&json!(true)));
    assert_eq!(catchup_res.get("caught_up"), Some(&json!(true)));
    assert_eq!(catchup_res.get("entries_applied"), Some(&json!(0)));
    assert_eq!(catchup_res.get("peers_queried"), Some(&json!(1)));
    assert_eq!(
        field_str(&catchup_res, "/state_digest")?,
        field_str(&health_a, "/state_digest")?
    );

    node_b.wait_success()?;
    drop(node_a);
    Ok(())
}

fn assert_webhook_bad_sigs_rejected(
    bind_a: SocketAddr,
    pr_body: &[u8],
    pr_sig: &str,
) -> TestResult {
    let tampered_sig = format!(
        "{}{}",
        pr_sig
            .get(..pr_sig.len().saturating_sub(1))
            .unwrap_or(pr_sig),
        if pr_sig.ends_with('0') { '1' } else { '0' }
    );
    let (code, _, _) = raw_http_request(
        bind_a,
        "POST",
        "/v1/forge/github/webhook",
        &[
            ("X-GitHub-Event", "pull_request"),
            ("X-GitHub-Delivery", "deliv-tamper-1"),
            ("X-Hub-Signature-256", &tampered_sig),
        ],
        Some(pr_body),
    )?;
    assert_eq!(code, 401, "tampered HMAC must fail closed with 401");

    let (code, _, _) = raw_http_request(
        bind_a,
        "POST",
        "/v1/forge/github/webhook",
        &[
            ("X-GitHub-Event", "pull_request"),
            ("X-GitHub-Delivery", "deliv-missing-sig-1"),
        ],
        Some(pr_body),
    )?;
    assert_eq!(code, 401, "missing HMAC must fail closed with 401");
    Ok(())
}

fn exercise_webhook_ingress_and_auth(
    bind_a: SocketAddr,
    bind_b: SocketAddr,
    secret: &str,
) -> Result<(Vec<u8>, String), Box<dyn Error>> {
    let (code, h0) = json_http(bind_a, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    let (seq0, digest0) = (
        field_u64(&h0, "sequence")?,
        field_str(&h0, "/state_digest")?,
    );

    let ping_body = br#"{"zen":"Deterministic proofs beat hope.","hook_id":42}"#.to_vec();
    let ping_sig = compute_webhook_signature(secret.as_bytes(), &ping_body)?;
    let (code, _, raw_ping) = raw_http_request(
        bind_a,
        "POST",
        "/v1/forge/github/webhook",
        &[
            ("X-GitHub-Event", "ping"),
            ("X-GitHub-Delivery", "deliv-ping-1"),
            ("X-Hub-Signature-256", &ping_sig),
        ],
        Some(&ping_body),
    )?;
    assert_eq!(code, 200, "ping failed: {raw_ping}");
    assert_eq!(
        serde_json::from_str::<Value>(&raw_ping)?.get("status"),
        Some(&json!("pong"))
    );
    let (code, h_ping) = json_http(bind_a, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(field_u64(&h_ping, "sequence")?, seq0);
    assert_eq!(field_str(&h_ping, "/state_digest")?, digest0);

    let head_sha = Blake3Hex64::hash_bytes(b"pr-head-commit-wave14").to_hex();
    let pr_body = serde_json::to_vec(&json!({
        "action": "synchronize",
        "number": 14,
        "repository": { "full_name": "OnixResearch/kiln2" },
        "pull_request": { "number": 14, "head": { "sha": head_sha } }
    }))?;
    let pr_sig = compute_webhook_signature(secret.as_bytes(), &pr_body)?;
    let pr_hdrs = [
        ("X-GitHub-Event", "pull_request"),
        ("X-GitHub-Delivery", "deliv-pr-14"),
        ("X-Hub-Signature-256", &pr_sig),
    ];
    let (code, _, raw_pr) = raw_http_request(
        bind_a,
        "POST",
        "/v1/forge/github/webhook",
        &pr_hdrs,
        Some(&pr_body),
    )?;
    assert_eq!(code, 200, "pull_request failed: {raw_pr}");
    let pr_json: Value = serde_json::from_str(&raw_pr)?;
    assert_eq!(pr_json.get("status"), Some(&json!("admitted")));
    assert_eq!(pr_json.get("repo"), Some(&json!("OnixResearch/kiln2")));
    assert_eq!(pr_json.get("replicated_peers_ok"), Some(&json!(1)));
    assert_eq!(field_u64(&pr_json, "sequence")?, seq0 + 1);
    assert_ne!(field_str(&pr_json, "/state_digest")?, digest0);

    let (code, hf) = json_http(bind_b, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(field_u64(&hf, "sequence")?, seq0 + 1);
    assert_eq!(
        field_str(&hf, "/state_digest")?,
        field_str(&pr_json, "/state_digest")?
    );

    let (code, _, raw_dup) = raw_http_request(
        bind_a,
        "POST",
        "/v1/forge/github/webhook",
        &pr_hdrs,
        Some(&pr_body),
    )?;
    assert_eq!(code, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&raw_dup)?.get("status"),
        Some(&json!("duplicate"))
    );

    assert_webhook_bad_sigs_rejected(bind_a, &pr_body, &pr_sig)?;
    Ok((ping_body, ping_sig))
}

fn verify_webhook_unconfigured_and_shadow_gates(
    bin: &Path,
    seed_a: &Path,
    shadow_seed: &Path,
    secret_path: &Path,
    ids: (&str, &str),
    ping: (&[u8], &str),
) -> TestResult {
    let (id_a, id_b) = ids;
    let (ping_body, ping_sig) = ping;
    let (bind_nosec, bind_shadow) = (reserve_loopback_addr()?, reserve_loopback_addr()?);

    let nosec = spawn_server(
        bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_nosec,
            redb_db_path: None,
            snapshot_path: Some(seed_a),
            peer_trust_root: Some(id_b),
            local_node_id: Some(id_a),
            replication_peer: None,
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 1,
            shadow_readonly: false,
        },
    )?;
    let (code, _, _) = raw_http_request(
        bind_nosec,
        "POST",
        "/v1/forge/github/webhook",
        &[
            ("X-GitHub-Event", "ping"),
            ("X-GitHub-Delivery", "deliv-nosec-1"),
            ("X-Hub-Signature-256", ping_sig),
        ],
        Some(ping_body),
    )?;
    assert_eq!(code, 503, "unconfigured webhook secret must return 503");
    nosec.wait_success()?;

    let shadow = spawn_server(
        bin,
        &ServerArgs {
            cluster: "shadow-onix-prod",
            bind: bind_shadow,
            redb_db_path: None,
            snapshot_path: Some(shadow_seed),
            peer_trust_root: None,
            local_node_id: None,
            replication_peer: None,
            replication_bind: None,
            github_webhook_secret_path: Some(secret_path),
            max_requests: 2,
            shadow_readonly: true,
        },
    )?;
    let (code, _, _) = raw_http_request(
        bind_shadow,
        "POST",
        "/v1/forge/github/webhook",
        &[
            ("X-GitHub-Event", "ping"),
            ("X-GitHub-Delivery", "deliv-shadow-1"),
            ("X-Hub-Signature-256", ping_sig),
        ],
        Some(ping_body),
    )?;
    assert_eq!(code, 403, "shadow-readonly must deny webhook with 403");
    let (code, _) = json_http(bind_shadow, "GET", "/v1/raft/log", &[], None)?;
    assert_eq!(code, 503, "unconfigured peer_trust_root must return 503");
    shadow.wait_success()?;
    Ok(())
}

#[test]
fn live_github_webhook_hmac_dedup_replication_and_fail_closed_gates() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("gh-webhook")?;
    let (seed_a, seed_b, shadow_seed) = (
        dir.path().join("wh-a-seed.json"),
        dir.path().join("wh-b-seed.json"),
        dir.path().join("wh-shadow-seed.json"),
    );
    let (db_a, db_b) = (dir.path().join("wh-a.redb"), dir.path().join("wh-b.redb"));
    let secret_path = dir.path().join("github-webhook.secret");
    let secret = "kiln2-wave14-hmac-test-secret-0192837465";
    fs::write(&secret_path, format!("{secret}\r\n"))?;

    let env_bytes = serde_json::to_vec(&build_seeded_envelope("onix-prod", 7)?)?;
    fs::write(&seed_a, &env_bytes)?;
    fs::write(&seed_b, &env_bytes)?;
    fs::write(
        &shadow_seed,
        serde_json::to_vec(&build_seeded_envelope("shadow-onix-prod", 7)?)?,
    )?;

    let id_a = Blake3Hex64::hash_bytes(b"wh-leader-a").to_hex();
    let id_b = Blake3Hex64::hash_bytes(b"wh-follower-b").to_hex();
    let (bind_a, bind_b, rep_b) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );

    let follower = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_b,
            redb_db_path: Some(&db_b),
            snapshot_path: Some(&seed_b),
            peer_trust_root: Some(&id_a),
            local_node_id: Some(&id_b),
            replication_peer: None,
            replication_bind: Some(rep_b),
            github_webhook_secret_path: Some(&secret_path),
            max_requests: 0,
            shadow_readonly: false,
        },
    )?;
    let (code, _) = json_http(bind_b, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);

    let leader = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_a,
            redb_db_path: Some(&db_a),
            snapshot_path: Some(&seed_a),
            peer_trust_root: Some(&id_b),
            local_node_id: Some(&id_a),
            replication_peer: Some(rep_b),
            replication_bind: None,
            github_webhook_secret_path: Some(&secret_path),
            max_requests: 0,
            shadow_readonly: false,
        },
    )?;

    let (ping_body, ping_sig) = exercise_webhook_ingress_and_auth(bind_a, bind_b, secret)?;
    drop(leader);
    drop(follower);

    verify_webhook_unconfigured_and_shadow_gates(
        &bin,
        &seed_a,
        &shadow_seed,
        &secret_path,
        (&id_a, &id_b),
        (&ping_body, &ping_sig),
    )
}

fn enroll_and_verify_primary_and_peer(
    bind_a: SocketAddr,
    bind_b: SocketAddr,
) -> Result<Value, Box<dyn Error>> {
    for bad in [
        json!({ "repo": "no-slash", "vcs": "git", "default_branch": "main" }),
        json!({ "repo": "../escape/repo", "vcs": "git", "default_branch": "main" }),
        json!({ "repo": "OnixResearch/has space", "vcs": "git", "default_branch": "main" }),
        json!({ "repo": "OnixResearch/kiln2", "vcs": "svn", "default_branch": "main" }),
    ] {
        let (code, _) = json_http(bind_a, "POST", "/v1/projects/enroll", &[], Some(&bad))?;
        assert_eq!(code, 400, "invalid project payload must return 400: {bad}");
    }

    let (code, res) = json_http(
        bind_a,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&sample_three_projects()),
    )?;
    assert_eq!(code, 200, "batch enroll failed: {res}");
    assert_eq!(res.get("enrolled_count"), Some(&json!(3)));
    assert_eq!(res.get("replicated_peers_ok"), Some(&json!(1)));
    let digest_after_3 = field_str(&res, "/projects_digest")?;
    assert!(digest_after_3.starts_with("b3:"));

    let (code, single) = json_http(
        bind_a,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&json!({
            "repo": "OnixResearch/mantle",
            "vcs": "git",
            "default_branch": "main",
            "claim_units": ["crates/mantle-client"],
            "mantle_native": true,
            "tier": "core-infra"
        })),
    )?;
    assert_eq!(code, 200, "single enroll failed: {single}");
    assert_eq!(single.get("total_projects"), Some(&json!(4)));
    let expected_digest = field_str(&single, "/projects_digest")?;
    assert_ne!(expected_digest, digest_after_3);

    let (code, list_a) = json_http(bind_a, "GET", "/v1/projects", &[], None)?;
    assert_eq!(code, 200);
    let (code, list_b) = json_http(bind_b, "GET", "/v1/projects", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(list_a, list_b);
    assert_eq!(list_a.get("count"), Some(&json!(4)));
    assert_eq!(field_str(&list_a, "/projects_digest")?, expected_digest);
    Ok(list_a)
}

fn verify_projects_restart_and_shadow_readonly(
    bin: &Path,
    db_a: &Path,
    shadow_seed: &Path,
    ids: (&str, &str),
    expected_list: &Value,
) -> TestResult {
    let (id_a, id_b) = ids;
    let (bind_restart, bind_shadow) = (reserve_loopback_addr()?, reserve_loopback_addr()?);

    let restarted = spawn_server(
        bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_restart,
            redb_db_path: Some(db_a),
            snapshot_path: None,
            peer_trust_root: Some(id_b),
            local_node_id: Some(id_a),
            replication_peer: None,
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 1,
            shadow_readonly: false,
        },
    )?;
    let (code, list_restarted) = json_http(bind_restart, "GET", "/v1/projects", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(&list_restarted, expected_list);
    restarted.wait_success()?;

    let shadow = spawn_server(
        bin,
        &ServerArgs {
            cluster: "shadow-onix-prod",
            bind: bind_shadow,
            redb_db_path: None,
            snapshot_path: Some(shadow_seed),
            peer_trust_root: None,
            local_node_id: None,
            replication_peer: None,
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 1,
            shadow_readonly: true,
        },
    )?;
    let (code, _) = json_http(
        bind_shadow,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&sample_three_projects()),
    )?;
    assert_eq!(
        code, 403,
        "shadow-readonly must deny project enroll with 403"
    );
    shadow.wait_success()?;
    Ok(())
}

#[test]
fn multi_repo_enrollment_redb_persistence_replication_and_validation() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("projects-enroll")?;
    let (seed_a, seed_b, shadow_seed) = (
        dir.path().join("proj-a-seed.json"),
        dir.path().join("proj-b-seed.json"),
        dir.path().join("proj-shadow-seed.json"),
    );
    let (db_a, db_b) = (
        dir.path().join("proj-a.redb"),
        dir.path().join("proj-b.redb"),
    );
    let env_bytes = serde_json::to_vec(&build_seeded_envelope("onix-prod", 7)?)?;
    fs::write(&seed_a, &env_bytes)?;
    fs::write(&seed_b, &env_bytes)?;
    fs::write(
        &shadow_seed,
        serde_json::to_vec(&build_seeded_envelope("shadow-onix-prod", 7)?)?,
    )?;

    let id_a = Blake3Hex64::hash_bytes(b"proj-leader-a").to_hex();
    let id_b = Blake3Hex64::hash_bytes(b"proj-follower-b").to_hex();
    let (bind_a, bind_b, rep_b) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );

    let follower = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_b,
            redb_db_path: Some(&db_b),
            snapshot_path: Some(&seed_b),
            peer_trust_root: Some(&id_a),
            local_node_id: Some(&id_b),
            replication_peer: None,
            replication_bind: Some(rep_b),
            github_webhook_secret_path: None,
            max_requests: 0,
            shadow_readonly: false,
        },
    )?;
    let (code, _) = json_http(bind_b, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);

    let leader = spawn_server(
        &bin,
        &ServerArgs {
            cluster: "onix-prod",
            bind: bind_a,
            redb_db_path: Some(&db_a),
            snapshot_path: Some(&seed_a),
            peer_trust_root: Some(&id_b),
            local_node_id: Some(&id_a),
            replication_peer: Some(rep_b),
            replication_bind: None,
            github_webhook_secret_path: None,
            max_requests: 0,
            shadow_readonly: false,
        },
    )?;

    let list_a = enroll_and_verify_primary_and_peer(bind_a, bind_b)?;
    drop(leader);
    drop(follower);

    verify_projects_restart_and_shadow_readonly(&bin, &db_a, &shadow_seed, (&id_a, &id_b), &list_a)
}
