#![forbid(unsafe_code)]

//! Conformance suite for `--local-write-token-file` loopback write-auth hardening.

use std::error::Error;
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
            std::env::temp_dir().join(format!("kiln2-w21-auth-{tag}-{}-{id}", std::process::id()));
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
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn kiln2_binary() -> Result<PathBuf, Box<dyn Error>> {
    let exe = std::env::current_exe()?;
    let bin = exe
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(|| err_msg("missing profile dir"))?
        .join("kiln2");
    if bin.is_file() {
        return Ok(bin);
    }
    let root = discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let status = Command::new("cargo")
        .current_dir(&root)
        .args(["build", "--bin", "kiln2", "--locked"])
        .status()?;
    if !status.success() || !bin.is_file() {
        return Err(err_msg("failed to locate or build kiln2 binary"));
    }
    Ok(bin)
}

fn reserve_loopback() -> Result<SocketAddr, Box<dyn Error>> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?)
}

fn build_empty_envelope(cluster: &str, leader: &str) -> Result<Value, Box<dyn Error>> {
    let actor = SdlcDataspaceActor::new(cluster, "kiln2-fleet-serve", 1)?;
    let snap = actor.snapshot();
    let snap_b3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&snap)?);
    Ok(json!({
        "schema": "molten-raft-runtime.edge.v1",
        "cluster_id": cluster,
        "generation": 1,
        "leader_node_id": leader,
        "hard_state": {
            "term": 1, "current_term": 1, "leader_id": leader, "voted_for": leader,
            "commit_index": 1, "applied_index": 1, "prevote_enabled": true,
            "transfer_leadership_supported": true, "storage_backend": "redb",
            "quorum": "healthy", "leader_lease_until_ms": 0
        },
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-w21-auth-log"),
        "snapshot_blake3": snap_b3,
        "snapshot": snap,
        "non_claims": ["local write auth conformance envelope does not prove WAN quorum"]
    }))
}

fn spawn_leader(
    bin: &Path,
    bind: SocketAddr,
    dir: &Path,
    token_file: Option<&Path>,
) -> Result<ChildGuard, Box<dyn Error>> {
    let peer_id = Blake3Hex64::hash_bytes(b"w21-auth-peer").to_hex();
    let node_id = Blake3Hex64::hash_bytes(b"w21-auth-leader").to_hex();
    let snap_path = dir.join("snap.json");
    let db_path = dir.join("state.redb");
    fs::write(
        &snap_path,
        serde_json::to_vec(&build_empty_envelope("onix-w21-auth", &node_id)?)?,
    )?;
    let mut cmd = Command::new(bin);
    cmd.args(["--cluster", "onix-w21-auth", "--fabric-peer"])
        .arg(format!("iroh://{peer_id}@10.42.0.12:7781"))
        .args(["fleet-serve", "--bind"])
        .arg(bind.to_string())
        .args([
            "--max-requests",
            "0",
            "--role",
            "leader",
            "--redb-snapshot-path",
        ])
        .arg(&snap_path)
        .arg("--redb-db-path")
        .arg(&db_path)
        .args(["--peer-trust-root", &peer_id, "--local-node-id", &node_id]);
    if let Some(tf) = token_file {
        cmd.arg("--local-write-token-file").arg(tf);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let guard = ChildGuard(Some(cmd.spawn()?));
    for _ in 0..50 {
        if raw_http(bind, "GET", "/v1/health", None, None).is_ok_and(|(c, _)| c == 200) {
            return Ok(guard);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(err_msg("kiln2 fleet-serve did not become healthy in time"))
}

fn raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, String), Box<dyn Error>> {
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let auth = bearer.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
    let cl = body.map_or_else(String::new, |b| {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        )
    });
    let req =
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}{cl}Connection: close\r\n\r\n");
    sock.write_all(req.as_bytes())?;
    if let Some(b) = body {
        sock.write_all(b)?;
    }
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp)?;
    let text = String::from_utf8(resp)?;
    let (head, rbody) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| err_msg("malformed HTTP response"))?;
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or_else(|| err_msg("missing HTTP status code"))?
        .parse::<u16>()?;
    Ok((code, rbody.to_owned()))
}

#[test]
fn local_write_token_enforces_401_and_allows_valid_bearer_and_readonly_routes() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("enforced")?;
    let token_path = dir.path().join("write.token");
    let token = "kiln2-w21-test-token-9b3f8c2a";
    fs::write(&token_path, format!("{token}\n"))?;

    let addr = reserve_loopback()?;
    let _node = spawn_leader(&bin, addr, dir.path(), Some(&token_path))?;

    // Read-only routes remain 200 without token.
    for path in [
        "/v1/health",
        "/v1/claims",
        "/v1/projects",
        "/v1/iroh/status",
        "/v1/cockpit/events",
    ] {
        let (code, _) = raw_http(addr, "GET", path, None, None)?;
        assert_eq!(
            code, 200,
            "read-only route {path} must allow unauthenticated GET"
        );
    }

    let acquire_body = serde_json::to_vec(&json!({
        "holder": "w21-test@britton-desktop",
        "scopes": [{"target": "OnixResearch/kiln2", "unit": "crates/kiln-cli"}],
        "lease_secs": 120,
        "purpose": "local write auth test"
    }))?;

    // Write routes return 401 without token or with wrong token.
    for (path, body) in [
        ("/v1/claims/acquire", acquire_body.as_slice()),
        ("/v1/cas/put", b"cas-payload".as_slice()),
        ("/v1/projects/enroll", b"{}".as_slice()),
        ("/v1/raft/elect", b"{}".as_slice()),
        ("/v1/cockpit/steer", b"{}".as_slice()),
    ] {
        let (no_tok, _) = raw_http(addr, "POST", path, None, Some(body))?;
        assert_eq!(no_tok, 401, "{path} without token must return 401");
        let (bad_tok, _) = raw_http(addr, "POST", path, Some("wrong-token"), Some(body))?;
        assert_eq!(bad_tok, 401, "{path} with wrong token must return 401");
    }

    // Valid Bearer token succeeds with 200.
    let (acq_code, acq_resp) = raw_http(
        addr,
        "POST",
        "/v1/claims/acquire",
        Some(token),
        Some(&acquire_body),
    )?;
    assert_eq!(
        acq_code, 200,
        "valid Bearer token must allow claim acquire: {acq_resp}"
    );
    let (cas_code, _) = raw_http(
        addr,
        "POST",
        "/v1/cas/put",
        Some(token),
        Some(b"cas-payload"),
    )?;
    assert_eq!(cas_code, 200, "valid Bearer token must allow CAS put");
    Ok(())
}

#[test]
fn unset_local_write_token_preserves_backward_compatibility() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("unset")?;
    let addr = reserve_loopback()?;
    let _node = spawn_leader(&bin, addr, dir.path(), None)?;

    let (health_code, _) = raw_http(addr, "GET", "/v1/health", None, None)?;
    assert_eq!(health_code, 200);
    let (cas_code, _) = raw_http(addr, "POST", "/v1/cas/put", None, Some(b"compat-payload"))?;
    assert_eq!(
        cas_code, 200,
        "unset --local-write-token-file must remain backward compatible"
    );
    Ok(())
}
