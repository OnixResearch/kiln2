#![forbid(unsafe_code)]

//! End-to-end conformance suite for Wave 18 (Leaps #1 & #5):
//! 1. Content-Addressed BLAKE3 Block Store (`kiln2_cas_blocks` + `--cas-dir`),
//!    `GET /v1/cas/roots`, `GET /v1/cas/block/<64-hex>`, `POST /v1/cas/put` dedup,
//!    atomic file materialization, `--shadow-readonly` `403`, and `400`/`404` bounds.
//! 2. Two-node `POST /v1/raft/sync-root` 32-byte root delta negotiation proving
//!    unchanged `projects_root` is short-circuited (0 bytes re-sent), plus `401`
//!    bad peer auth, `409` stale term, and `400` tampered block hash denial.
//! 3. Merkle-chained Flight-Recorder turns (`prev_turn_hash`, `turn_hash`,
//!    `GET /v1/trace/turn/<64-hex>`, `POST /v1/trace/replay` `merkle_chain_valid`)
//!    with tamper detection and pre-Wave-18 legacy capsule backward compatibility.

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
            std::env::temp_dir().join(format!("kiln2-w18-conf-{tag}-{}-{id}", std::process::id()));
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
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-wave18-raft-log-v1"),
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
    shadow_readonly: bool,
    db_path: Option<&'a Path>,
    snap_path: &'a Path,
    cas_dir: Option<&'a Path>,
    fabric_peer_id: &'a str,
    peer_trust_root: &'a str,
    local_node_id: &'a str,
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
        .arg("--redb-snapshot-path")
        .arg(spec.snap_path)
        .arg("--peer-trust-root")
        .arg(spec.peer_trust_root)
        .arg("--local-node-id")
        .arg(spec.local_node_id);
    if spec.shadow_readonly {
        cmd.arg("--shadow-readonly");
    }
    if let Some(db) = spec.db_path {
        cmd.arg("--redb-db-path").arg(db);
    }
    if let Some(cas) = spec.cas_dir {
        cmd.arg("--cas-dir").arg(cas);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    Ok(ChildGuard::new(cmd.spawn()?))
}

fn raw_http_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    content_type: &str,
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
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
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
    let (code, _, resp) = raw_http_bytes(
        addr,
        method,
        path,
        headers,
        "application/json",
        bytes.as_deref(),
    )?;
    let parsed: Value = serde_json::from_slice(&resp)?;
    Ok((code, parsed))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn req_str<'a>(val: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    val.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg(format!("missing string field `{key}` in {val}")))
}

#[test]
fn cas_block_store_roots_put_dedup_cas_dir_materialization_and_bounds() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("cas-store")?;
    let id_a = Blake3Hex64::hash_bytes(b"w18-cas-node-a").to_hex();
    let id_peer = Blake3Hex64::hash_bytes(b"w18-cas-peer").to_hex();
    let (seed_path, db_path, cas_dir) = (
        dir.path().join("seed.json"),
        dir.path().join("state.redb"),
        dir.path().join("cas-blocks"),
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
            shadow_readonly: false,
            db_path: Some(&db_path),
            snap_path: &seed_path,
            cas_dir: Some(&cas_dir),
            fabric_peer_id: &id_peer,
            peer_trust_root: &id_peer,
            local_node_id: &id_a,
        },
    )?;

    let (code, health) = json_http(bind, "GET", "/v1/health", &[], None)?;
    assert_eq!(code, 200);
    let health_root = req_str(&health, "state_root")?;
    assert_eq!(health_root.len(), 64);
    assert!(
        health
            .get("cas_block_count")
            .and_then(Value::as_u64)
            .is_some_and(|n| n >= 3)
    );

    let (code, roots) = json_http(bind, "GET", "/v1/cas/roots", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(roots.get("schema"), Some(&json!("kiln2.cas-roots.v1")));
    assert_eq!(roots.get("cluster"), Some(&json!("onix-prod")));
    assert_eq!(roots.get("commit_index"), Some(&json!(1)));
    assert_eq!(roots.get("current_term"), Some(&json!(1)));
    assert_eq!(roots.get("trace_head_hash"), Some(&json!("genesis")));
    assert_eq!(roots.get("cas_dir_enabled"), Some(&json!(true)));
    let state_root = req_str(&roots, "state_root")?;
    assert_eq!(state_root, health_root);
    let projects_root = req_str(&roots, "projects_root")?;
    let claims_root = req_str(&roots, "claims_root")?;
    let forge_root = req_str(&roots, "forge_root")?;
    for h in [state_root, projects_root, claims_root, forge_root] {
        assert_eq!(h.len(), 64);
        assert!(Blake3Hex64::parse(h).is_ok());
    }

    let (code, head, manifest_bytes) = raw_http_bytes(
        bind,
        "GET",
        &format!("/v1/cas/block/{state_root}"),
        &[],
        "application/octet-stream",
        None,
    )?;
    assert_eq!(code, 200);
    assert_eq!(
        header_value(&head, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header_value(&head, "x-kiln2-blake3"),
        Some(format!("b3:{state_root}").as_str())
    );
    assert_eq!(
        Blake3Hex64::hash_bytes(&manifest_bytes).to_hex(),
        state_root
    );
    let manifest_file = fs::read(cas_dir.join(state_root))?;
    assert_eq!(manifest_file, manifest_bytes);
    let manifest_json: Value = serde_json::from_slice(&manifest_bytes)?;
    assert_eq!(
        manifest_json.get("projects_root"),
        Some(&json!(projects_root))
    );
    assert_eq!(manifest_json.get("claims_root"), Some(&json!(claims_root)));
    assert_eq!(manifest_json.get("forge_root"), Some(&json!(forge_root)));
    assert_eq!(
        manifest_json.get("trace_head_hash"),
        Some(&json!("genesis"))
    );

    let payload = b"kiln2-wave18-content-addressed-block-payload\x00\x01\xff";
    let expected_hex = Blake3Hex64::hash_bytes(payload).to_hex();
    let (code, _, put1_raw) = raw_http_bytes(
        bind,
        "POST",
        "/v1/cas/put",
        &[],
        "application/octet-stream",
        Some(payload),
    )?;
    assert_eq!(code, 200);
    let put1: Value = serde_json::from_slice(&put1_raw)?;
    assert_eq!(put1.get("ok"), Some(&json!(true)));
    assert_eq!(put1.get("hex"), Some(&json!(expected_hex)));
    assert_eq!(put1.get("hash"), Some(&json!(format!("b3:{expected_hex}"))));
    assert_eq!(put1.get("bytes"), Some(&json!(payload.len())));
    assert_eq!(put1.get("already_present"), Some(&json!(false)));

    let materialized = fs::read(cas_dir.join(&expected_hex))?;
    assert_eq!(materialized, payload);
    assert_eq!(
        Blake3Hex64::hash_bytes(&materialized).to_hex(),
        expected_hex
    );

    let (code, _, put2_raw) = raw_http_bytes(
        bind,
        "POST",
        "/v1/cas/put",
        &[],
        "application/octet-stream",
        Some(payload),
    )?;
    assert_eq!(code, 200);
    let put2: Value = serde_json::from_slice(&put2_raw)?;
    assert_eq!(put2.get("already_present"), Some(&json!(true)));

    let (code, head, fetched) = raw_http_bytes(
        bind,
        "GET",
        &format!("/v1/cas/block/{expected_hex}"),
        &[],
        "application/octet-stream",
        None,
    )?;
    assert_eq!(code, 200);
    assert_eq!(fetched, payload);
    assert_eq!(
        header_value(&head, "x-kiln2-blake3"),
        Some(format!("b3:{expected_hex}").as_str())
    );

    // Malformed hashes fail closed with 400; valid absent hash returns 404.
    for bad in [
        "/v1/cas/block/not-a-hex",
        &format!("/v1/cas/block/b3:{expected_hex}"),
        &format!("/v1/cas/block/{}", expected_hex.to_ascii_uppercase()),
        "/v1/cas/block/../../etc/passwd",
        "/v1/cas/block/",
    ] {
        let (c, _) = json_http(bind, "GET", bad, &[], None)?;
        assert_eq!(c, 400, "expected 400 for malformed CAS path {bad}");
    }
    let absent_hex = Blake3Hex64::hash_bytes(b"definitely-absent-cas-block").to_hex();
    let (code, _) = json_http(
        bind,
        "GET",
        &format!("/v1/cas/block/{absent_hex}"),
        &[],
        None,
    )?;
    assert_eq!(code, 404);

    // Shadow read-only mode MUST fail closed 403 on POST /v1/cas/put.
    let shadow_seed = dir.path().join("shadow-seed.json");
    fs::write(
        &shadow_seed,
        serde_json::to_vec(&build_empty_envelope("shadow-onix-prod", 1, 1, &id_a)?)?,
    )?;
    let shadow_bind = reserve_loopback_addr()?;
    let _shadow = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "shadow-onix-prod",
            bind: shadow_bind,
            role: "leader",
            shadow_readonly: true,
            db_path: None,
            snap_path: &shadow_seed,
            cas_dir: None,
            fabric_peer_id: &id_peer,
            peer_trust_root: &id_peer,
            local_node_id: &id_a,
        },
    )?;
    let (code, _, _) = raw_http_bytes(
        shadow_bind,
        "POST",
        "/v1/cas/put",
        &[],
        "application/octet-stream",
        Some(payload),
    )?;
    assert_eq!(code, 403);
    Ok(())
}

#[test]
fn two_node_raft_sync_root_delta_negotiation_short_circuits_unchanged_projects() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("sync-root")?;
    let id_a = Blake3Hex64::hash_bytes(b"w18-sync-node-a").to_hex();
    let id_b = Blake3Hex64::hash_bytes(b"w18-sync-node-b").to_hex();
    let rogue_id = Blake3Hex64::hash_bytes(b"w18-sync-rogue").to_hex();

    let (seed_a, seed_b) = (
        dir.path().join("seed-a.json"),
        dir.path().join("seed-b.json"),
    );
    let seed_bytes = serde_json::to_vec(&build_empty_envelope("onix-prod", 2, 1, &id_a)?)?;
    fs::write(&seed_a, &seed_bytes)?;
    fs::write(&seed_b, &seed_bytes)?;
    let (db_a, db_b) = (dir.path().join("a.redb"), dir.path().join("b.redb"));
    let (bind_a, bind_b) = (reserve_loopback_addr()?, reserve_loopback_addr()?);

    let _node_a = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind: bind_a,
            role: "leader",
            shadow_readonly: false,
            db_path: Some(&db_a),
            snap_path: &seed_a,
            cas_dir: None,
            fabric_peer_id: &id_b,
            peer_trust_root: &id_b,
            local_node_id: &id_a,
        },
    )?;
    let _node_b = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "onix-prod",
            bind: bind_b,
            role: "follower",
            shadow_readonly: false,
            db_path: Some(&db_b),
            snap_path: &seed_b,
            cas_dir: None,
            fabric_peer_id: &id_a,
            peer_trust_root: &id_a,
            local_node_id: &id_b,
        },
    )?;

    // Step 1: Enroll 5 projects on Node A.
    let five_projects: Vec<Value> = (1..=5)
        .map(|i| {
            json!({
                "repo": format!("OnixResearch/proj-{i}"),
                "vcs": "pijul+git",
                "default_branch": "main",
                "claim_units": ["crates/core"],
                "cairn_enabled": true,
                "vein_octet_enabled": true,
                "mneme_enabled": true,
                "mantle_native": true,
                "tier": "core-infra"
            })
        })
        .collect();
    let (code, enrolled) = json_http(
        bind_a,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&json!({
            "schema_version": "kiln2.projects.v1",
            "projects": five_projects
        })),
    )?;
    assert_eq!(code, 200, "enroll 5 projects failed: {enrolled}");
    assert_eq!(enrolled.get("total_projects"), Some(&json!(5)));

    let (code, roots1) = json_http(bind_a, "GET", "/v1/cas/roots", &[], None)?;
    assert_eq!(code, 200);
    let p_root1 = req_str(&roots1, "projects_root")?.to_owned();
    let c_root1 = req_str(&roots1, "claims_root")?.to_owned();
    let f_root1 = req_str(&roots1, "forge_root")?.to_owned();
    let s_root1 = req_str(&roots1, "state_root")?.to_owned();
    let ci1 = roots1
        .get("commit_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing commit_index"))?;

    // Sync initial 5-project roots to Node B.
    let peer_hdr = [("X-Kiln2-Peer-Id", id_a.as_str())];
    let (code, probe1) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 2,
            "leader_id": id_a,
            "commit_index": ci1,
            "state_root": s_root1,
            "block_hashes": [p_root1, c_root1, f_root1, s_root1]
        })),
    )?;
    assert_eq!(code, 200, "sync-root probe1 failed: {probe1}");
    assert_eq!(probe1.get("have_all"), Some(&json!(false)));
    let missing1: Vec<String> = serde_json::from_value(
        probe1
            .get("missing_hashes")
            .cloned()
            .unwrap_or_else(|| json!([])),
    )?;
    assert!(missing1.contains(&p_root1));
    assert!(missing1.contains(&s_root1));

    let mut deliver1 = serde_json::Map::new();
    for h in &missing1 {
        let (c, _, bytes) = raw_http_bytes(
            bind_a,
            "GET",
            &format!("/v1/cas/block/{h}"),
            &[],
            "application/octet-stream",
            None,
        )?;
        assert_eq!(c, 200);
        deliver1.insert(h.clone(), json!(bytes));
    }
    let (code, synced1) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 2,
            "leader_id": id_a,
            "commit_index": ci1,
            "state_root": s_root1,
            "block_hashes": [p_root1, c_root1, f_root1, s_root1],
            "blocks": deliver1
        })),
    )?;
    assert_eq!(code, 200, "sync-root deliver1 failed: {synced1}");
    assert_eq!(synced1.get("have_all"), Some(&json!(true)));
    assert_eq!(synced1.get("missing_hashes"), Some(&json!([])));

    // Step 2: Acquire a claim on Node A — projects_root and forge_root stay UNCHANGED!
    let (code, acq) = json_http(
        bind_a,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-delta-1", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/proj-1", "unit": "crates/core" }],
            "lease_secs": 900,
            "purpose": "verify 32-byte root delta short-circuit",
            "now_secs": 1000
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");

    let (code, roots2) = json_http(bind_a, "GET", "/v1/cas/roots", &[], None)?;
    assert_eq!(code, 200);
    let p_root2 = req_str(&roots2, "projects_root")?.to_owned();
    let c_root2 = req_str(&roots2, "claims_root")?.to_owned();
    let f_root2 = req_str(&roots2, "forge_root")?.to_owned();
    let s_root2 = req_str(&roots2, "state_root")?.to_owned();
    let ci2 = roots2
        .get("commit_index")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing commit_index 2"))?;

    assert_eq!(p_root2, p_root1, "projects_root must be unchanged");
    assert_eq!(f_root2, f_root1, "forge_root must be unchanged");
    assert_ne!(c_root2, c_root1, "claims_root must advance");
    assert_ne!(s_root2, s_root1, "state_root must advance");

    // Step 3: Negotiate delta with Node B — projects_root & forge_root are ALREADY PRESENT!
    let (code, probe2) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 2,
            "leader_id": id_a,
            "commit_index": ci2,
            "state_root": s_root2,
            "block_hashes": [p_root2, c_root2, f_root2, s_root2]
        })),
    )?;
    assert_eq!(code, 200, "sync-root probe2 failed: {probe2}");
    assert_eq!(probe2.get("have_all"), Some(&json!(false)));
    assert_eq!(probe2.get("present_count"), Some(&json!(2)));
    assert_eq!(
        probe2.get("missing_hashes"),
        Some(&json!([c_root2, s_root2]))
    );

    // Deliver ONLY the 2 missing blocks (0 bytes re-sent for unchanged projects!).
    let mut deliver2 = serde_json::Map::new();
    for h in [&c_root2, &s_root2] {
        let (c, _, bytes) = raw_http_bytes(
            bind_a,
            "GET",
            &format!("/v1/cas/block/{h}"),
            &[],
            "application/octet-stream",
            None,
        )?;
        assert_eq!(c, 200);
        deliver2.insert(h.clone(), json!(bytes));
    }
    let (code, synced2) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 2,
            "leader_id": id_a,
            "commit_index": ci2,
            "state_root": s_root2,
            "block_hashes": [p_root2, c_root2, f_root2, s_root2],
            "blocks": deliver2
        })),
    )?;
    assert_eq!(code, 200, "sync-root deliver2 failed: {synced2}");
    assert_eq!(synced2.get("have_all"), Some(&json!(true)));
    assert_eq!(synced2.get("present_count"), Some(&json!(4)));
    assert_eq!(synced2.get("missing_hashes"), Some(&json!([])));

    // Step 4: Negative auth (401), stale term (409), and tampered block hash (400).
    let sample_sync = json!({
        "term": 2,
        "leader_id": id_a,
        "commit_index": ci2,
        "state_root": s_root2,
        "block_hashes": [s_root2]
    });
    let (code, _) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &[],
        Some(&sample_sync),
    )?;
    assert_eq!(code, 401, "missing peer ID must fail closed 401");
    let (code, _) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &[("X-Kiln2-Peer-Id", rogue_id.as_str())],
        Some(&sample_sync),
    )?;
    assert_eq!(code, 401, "rogue peer ID must fail closed 401");

    let (code, stale) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 1,
            "leader_id": id_a,
            "commit_index": ci2,
            "state_root": s_root2,
            "block_hashes": [s_root2]
        })),
    )?;
    assert_eq!(code, 409, "stale term must fail closed 409: {stale}");
    assert_eq!(stale.get("reason"), Some(&json!("stale_term")));

    let (code, tampered) = json_http(
        bind_b,
        "POST",
        "/v1/raft/sync-root",
        &peer_hdr,
        Some(&json!({
            "term": 2,
            "leader_id": id_a,
            "commit_index": ci2,
            "state_root": s_root2,
            "block_hashes": [c_root2],
            "blocks": {
                c_root2.clone(): b"tampered-corrupt-block-payload".to_vec()
            }
        })),
    )?;
    assert_eq!(
        code, 400,
        "tampered block hash must fail closed 400: {tampered}"
    );
    Ok(())
}

#[test]
fn merkle_chained_flight_recorder_turns_cas_fetch_replay_and_tamper_denial() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("merkle-trace")?;
    let id_a = Blake3Hex64::hash_bytes(b"w18-trace-node-a").to_hex();
    let id_peer = Blake3Hex64::hash_bytes(b"w18-trace-peer").to_hex();
    let (seed_path, db_path, cas_dir) = (
        dir.path().join("seed.json"),
        dir.path().join("trace.redb"),
        dir.path().join("cas"),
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
            shadow_readonly: false,
            db_path: Some(&db_path),
            snap_path: &seed_path,
            cas_dir: Some(&cas_dir),
            fabric_peer_id: &id_peer,
            peer_trust_root: &id_peer,
            local_node_id: &id_a,
        },
    )?;

    // Drive 3 turns: acquire -> touch -> enroll.
    let (code, acq) = json_http(
        bind,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": { "session_id": "sess-merkle-1", "host": "britton-desktop" },
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
            "lease_secs": 900,
            "purpose": "merkle chain trace turn 1",
            "now_secs": 700
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");
    let cid = acq
        .pointer("/lease/id")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing lease.id"))?
        .to_owned();
    let fence1 = acq
        .pointer("/lease/fence")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing lease.fence"))?;

    let (code, _) = json_http(
        bind,
        "POST",
        "/v1/claims/touch",
        &[],
        Some(&json!({
            "claim_id": cid,
            "fence": fence1,
            "paths": ["crates/kiln-cli/src/server.rs"]
        })),
    )?;
    assert_eq!(code, 200);

    let (code, _) = json_http(
        bind,
        "POST",
        "/v1/projects/enroll",
        &[],
        Some(&json!({
            "repo": "OnixResearch/kiln2",
            "vcs": "pijul+git",
            "default_branch": "main",
            "claim_units": ["crates/kiln-cli"],
            "tier": "core-infra"
        })),
    )?;
    assert_eq!(code, 200);

    let (code, capsule) = json_http(bind, "GET", "/v1/trace/export", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(capsule.get("turn_count"), Some(&json!(3)));
    let turns = capsule
        .get("turns")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("missing turns array"))?;
    assert_eq!(turns.len(), 3);

    let mut prev_expected = "genesis".to_owned();
    for (idx, turn) in turns.iter().enumerate() {
        let pth = req_str(turn, "prev_turn_hash")?;
        let th = req_str(turn, "turn_hash")?;
        assert_eq!(
            pth,
            prev_expected,
            "turn {} prev_turn_hash mismatch",
            idx + 1
        );
        let hex = th
            .strip_prefix("b3:")
            .ok_or_else(|| err_msg("turn_hash must have b3: prefix"))?;
        assert_eq!(hex.len(), 64);

        let (c, head, turn_bytes) = raw_http_bytes(
            bind,
            "GET",
            &format!("/v1/trace/turn/{hex}"),
            &[],
            "application/json",
            None,
        )?;
        assert_eq!(c, 200, "GET /v1/trace/turn/{hex} failed");
        assert_eq!(
            header_value(&head, "x-kiln2-blake3"),
            Some(format!("b3:{hex}").as_str())
        );
        assert_eq!(Blake3Hex64::hash_bytes(&turn_bytes).to_hex(), hex);
        let fetched: Value = serde_json::from_slice(&turn_bytes)?;
        assert_eq!(fetched.get("turn_index"), turn.get("turn_index"));
        assert_eq!(fetched.get("kind"), turn.get("kind"));
        assert_eq!(fetched.get("prev_turn_hash"), Some(&json!(prev_expected)));
        prev_expected = th.to_owned();
    }

    let (code, roots) = json_http(bind, "GET", "/v1/cas/roots", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(roots.get("trace_head_hash"), Some(&json!(prev_expected)));

    // Bounds checks on /v1/trace/turn/<hex>: 400 invalid, 404 absent, 404 non-turn block.
    let (code, _) = json_http(bind, "GET", "/v1/trace/turn/bad-hex", &[], None)?;
    assert_eq!(code, 400);
    let absent = Blake3Hex64::hash_bytes(b"absent-trace-turn").to_hex();
    let (code, _) = json_http(bind, "GET", &format!("/v1/trace/turn/{absent}"), &[], None)?;
    assert_eq!(code, 404);
    let proj_root = req_str(&roots, "projects_root")?;
    let (code, _) = json_http(
        bind,
        "GET",
        &format!("/v1/trace/turn/{proj_root}"),
        &[],
        None,
    )?;
    assert_eq!(code, 404);

    // Valid Merkle-chained replay succeeds.
    let (code, replay_ok) = json_http(bind, "POST", "/v1/trace/replay", &[], Some(&capsule))?;
    assert_eq!(code, 200);
    assert_eq!(replay_ok.get("ok"), Some(&json!(true)));
    assert_eq!(replay_ok.get("deterministic"), Some(&json!(true)));
    assert_eq!(replay_ok.get("merkle_chain_valid"), Some(&json!(true)));
    assert_eq!(replay_ok.get("replayed_turns"), Some(&json!(3)));
    assert_eq!(replay_ok.get("first_divergence_turn"), Some(&Value::Null));

    // Tampering turn_hash MUST fail closed (ok: false, merkle_chain_valid: false).
    let mut bad_turn_hash = capsule.clone();
    if let Some(t2) = bad_turn_hash
        .pointer_mut("/turns/1")
        .and_then(Value::as_object_mut)
    {
        t2.insert(
            "turn_hash".to_owned(),
            json!(Blake3Hex64::hash_bytes(b"tampered-turn-2-hash").to_wire()),
        );
    }
    let (code, resp_bad_hash) =
        json_http(bind, "POST", "/v1/trace/replay", &[], Some(&bad_turn_hash))?;
    assert_eq!(code, 200);
    assert_eq!(resp_bad_hash.get("ok"), Some(&json!(false)));
    assert_eq!(resp_bad_hash.get("merkle_chain_valid"), Some(&json!(false)));
    assert_eq!(resp_bad_hash.get("first_divergence_turn"), Some(&json!(2)));

    // Tampering prev_turn_hash MUST fail closed (ok: false, merkle_chain_valid: false).
    let mut bad_prev_hash = capsule.clone();
    if let Some(t2) = bad_prev_hash
        .pointer_mut("/turns/1")
        .and_then(Value::as_object_mut)
    {
        t2.insert("prev_turn_hash".to_owned(), json!("genesis"));
    }
    let (code, resp_bad_prev) =
        json_http(bind, "POST", "/v1/trace/replay", &[], Some(&bad_prev_hash))?;
    assert_eq!(code, 200);
    assert_eq!(resp_bad_prev.get("ok"), Some(&json!(false)));
    assert_eq!(resp_bad_prev.get("merkle_chain_valid"), Some(&json!(false)));
    assert_eq!(resp_bad_prev.get("first_divergence_turn"), Some(&json!(2)));

    // Pre-Wave-18 legacy capsule without turn_hash / prev_turn_hash remains 100% compatible.
    let mut legacy = capsule;
    if let Some(arr) = legacy.get_mut("turns").and_then(Value::as_array_mut) {
        for t in arr {
            if let Some(obj) = t.as_object_mut() {
                obj.remove("prev_turn_hash");
                obj.remove("turn_hash");
            }
        }
    }
    let (code, legacy_ok) = json_http(bind, "POST", "/v1/trace/replay", &[], Some(&legacy))?;
    assert_eq!(code, 200);
    assert_eq!(legacy_ok.get("ok"), Some(&json!(true)));
    assert_eq!(legacy_ok.get("deterministic"), Some(&json!(true)));
    assert_eq!(legacy_ok.get("merkle_chain_valid"), Some(&json!(true)));
    Ok(())
}

#[test]
fn wave19_follower_replicates_merkle_trace_turns_and_auto_elect_watchdog_promotes() -> TestResult {
    let bin = kiln2_binary()?;
    let dir = TempDirGuard::new("w19-trace-and-elect")?;
    let id_leader = Blake3Hex64::hash_bytes(b"w19-leader").to_hex();
    let id_follower = Blake3Hex64::hash_bytes(b"w19-follower").to_hex();
    let id_witness = Blake3Hex64::hash_bytes(b"w19-witness").to_hex();
    let (leader_bind, follower_bind, witness_bind) = (
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
        reserve_loopback_addr()?,
    );
    let seed = build_empty_envelope("wave19-cluster", 1, 0, &id_leader)?;
    let (l_snap, f_snap, w_snap) = (
        dir.path().join("l-seed.json"),
        dir.path().join("f-seed.json"),
        dir.path().join("w-seed.json"),
    );
    for p in [&l_snap, &f_snap, &w_snap] {
        fs::write(p, serde_json::to_vec_pretty(&seed)?)?;
    }
    let (l_db, f_db, w_db, f_cas) = (
        dir.path().join("l.redb"),
        dir.path().join("f.redb"),
        dir.path().join("w.redb"),
        dir.path().join("f-cas"),
    );

    // Part A: Leader replicates Merkle trace turns to follower (both Redb trace log + CAS block + --cas-dir).
    let _follower = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "wave19-cluster",
            bind: follower_bind,
            role: "follower",
            shadow_readonly: false,
            db_path: Some(&f_db),
            snap_path: &f_snap,
            cas_dir: Some(&f_cas),
            fabric_peer_id: &id_leader,
            peer_trust_root: &id_leader,
            local_node_id: &id_follower,
        },
    )?;
    assert_eq!(
        json_http(follower_bind, "GET", "/v1/health", &[], None)?.0,
        200
    );

    let mut l_cmd = Command::new(&bin);
    l_cmd
        .args(["--cluster", "wave19-cluster", "--fabric-peer"])
        .arg(format!("iroh://{id_follower}@10.42.0.12:7781"))
        .args(["fleet-serve", "--bind"])
        .arg(leader_bind.to_string())
        .args([
            "--generation",
            "1",
            "--max-requests",
            "0",
            "--role",
            "leader",
        ])
        .args(["--redb-snapshot-path"])
        .arg(&l_snap)
        .args(["--redb-db-path"])
        .arg(&l_db)
        .args([
            "--peer-trust-root",
            &id_follower,
            "--local-node-id",
            &id_leader,
        ])
        .args(["--replication-peer"])
        .arg(format!("http://{follower_bind}"));
    l_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let _leader = ChildGuard::new(l_cmd.spawn()?);
    assert_eq!(
        json_http(leader_bind, "GET", "/v1/health", &[], None)?.0,
        200
    );

    let (code, acq) = json_http(
        leader_bind,
        "POST",
        "/v1/claims/acquire",
        &[],
        Some(&json!({
            "holder": {"session_id": "w19-test", "host": "test-host"},
            "scopes": [{"target": "OnixResearch/kiln2", "unit": "crates/kiln-cli"}],
            "purpose": "wave19 follower trace replication test",
            "lease_secs": 60
        })),
    )?;
    assert_eq!(code, 200, "acquire failed: {acq}");
    assert_eq!(acq.get("replicated_peers_ok"), Some(&json!(1)));

    let (code, l_trace) = json_http(leader_bind, "GET", "/v1/trace/export", &[], None)?;
    assert_eq!(code, 200);
    let (code, f_trace) = json_http(follower_bind, "GET", "/v1/trace/export", &[], None)?;
    assert_eq!(code, 200);
    assert_eq!(l_trace.get("turn_count"), Some(&json!(1)));
    assert_eq!(f_trace.get("turn_count"), Some(&json!(1)));
    let th = f_trace
        .pointer("/turns/0/turn_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing follower turn_hash"))?;
    assert_eq!(
        l_trace
            .pointer("/turns/0/turn_hash")
            .and_then(Value::as_str),
        Some(th)
    );
    let hex = th
        .strip_prefix("b3:")
        .ok_or_else(|| err_msg("missing b3: prefix"))?;
    let (c, head, body) = raw_http_bytes(
        follower_bind,
        "GET",
        &format!("/v1/trace/turn/{hex}"),
        &[],
        "application/json",
        None,
    )?;
    assert_eq!(c, 200, "follower GET /v1/trace/turn/{hex} must return 200");
    assert_eq!(
        header_value(&head, "x-kiln2-blake3"),
        Some(format!("b3:{hex}").as_str())
    );
    assert_eq!(Blake3Hex64::hash_bytes(&body).to_hex(), hex);

    let (code, replay) = json_http(
        follower_bind,
        "POST",
        "/v1/trace/replay",
        &[],
        Some(&f_trace),
    )?;
    assert_eq!(code, 200);
    assert_eq!(replay.get("ok"), Some(&json!(true)));
    assert_eq!(replay.get("merkle_chain_valid"), Some(&json!(true)));

    // Part B: Automatic Raft failover watchdog (`--auto-elect-timeout-ms 150`) promotes follower with witness quorum.
    let _witness = spawn_node(
        &bin,
        &NodeSpec {
            cluster: "wave19-cluster",
            bind: witness_bind,
            role: "witness",
            shadow_readonly: false,
            db_path: Some(&w_db),
            snap_path: &w_snap,
            cas_dir: None,
            fabric_peer_id: &id_follower,
            peer_trust_root: &id_follower,
            local_node_id: &id_witness,
        },
    )?;
    assert_eq!(
        json_http(witness_bind, "GET", "/v1/health", &[], None)?.0,
        200
    );

    let auto_bind = reserve_loopback_addr()?;
    let auto_snap = dir.path().join("a-seed.json");
    let auto_db = dir.path().join("a.redb");
    fs::write(&auto_snap, serde_json::to_vec_pretty(&seed)?)?;
    let mut a_cmd = Command::new(&bin);
    a_cmd
        .args(["--cluster", "wave19-cluster", "--fabric-peer"])
        .arg(format!("iroh://{id_witness}@10.42.0.12:7781"))
        .args(["fleet-serve", "--bind"])
        .arg(auto_bind.to_string())
        .args([
            "--generation",
            "1",
            "--max-requests",
            "0",
            "--role",
            "follower",
        ])
        .args(["--auto-elect-timeout-ms", "150"])
        .args(["--redb-snapshot-path"])
        .arg(&auto_snap)
        .args(["--redb-db-path"])
        .arg(&auto_db)
        .args([
            "--peer-trust-root",
            &id_witness,
            "--local-node-id",
            &id_follower,
        ])
        .args(["--replication-peer"])
        .arg(format!("http://{witness_bind}"));
    a_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let _auto = ChildGuard::new(a_cmd.spawn()?);

    let mut promoted = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(75));
        if let Ok((200, h)) = json_http(auto_bind, "GET", "/v1/health", &[], None)
            && h.get("role") == Some(&json!("leader"))
            && h.get("current_term").and_then(Value::as_u64).unwrap_or(0) >= 2
        {
            promoted = true;
            break;
        }
    }
    assert!(
        promoted,
        "follower with --auto-elect-timeout-ms 150 must auto-promote to leader"
    );
    Ok(())
}
