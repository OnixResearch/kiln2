#![forbid(unsafe_code)]

//! Live Aspen-backed claim-write HTTP & MCP cutover conformance suite.
//!
//! Exercises the real `kiln2` binary over loopback HTTP (`fleet-serve`), JSON-RPC 2.0 stdio
//! (`mcp-serve`), and the pure-Nushell `scripts/kiln2_claim_hook.nu` hook:
//! - Full `acquire -> touch -> widen -> narrow -> renew -> release` lifecycle
//! - `409 Conflict` overlap rejection naming conflicting holder and scope
//! - `403 Forbidden` denial on all 6 claim-write routes under `--shadow-readonly`
//! - Atomic `RedbRaftSnapshotEnvelope` persistence across server reload
//! - Monotonic `CockpitStreamCursor` sequence and `state_digest` advancement
//! - MCP write-domain tool gating (`shadow_readonly` denial, 15 read-only tools preserved)

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor, SdlcDataspaceSnapshot};
use kiln_conformance::discover_workspace_root;
use kiln_domain::{Blake3Hex64, ClaimLease, ClaimRequest, ClaimScope, HolderId};
use kiln_projections::{
    COCKPIT_DTO_SCHEMA_BLAKE3, ClaimsSummaryView, CockpitSnapshotEnvelope, CockpitStreamFrame,
    EpistemicCockpitFrame, FleetStatusView, verify_cockpit_stream_frame,
    verify_epistemic_cockpit_frame,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
    let dir = std::env::temp_dir().join(format!("kiln2-cutover-{tag}-{}-{id}", std::process::id()));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn reserve_loopback_addr() -> Result<SocketAddr, Box<dyn Error>> {
    let ln = TcpListener::bind("127.0.0.1:0")?;
    Ok(ln.local_addr()?)
}

fn write_seeded_redb_envelope(path: &Path, cluster: &str) -> Result<Value, Box<dyn Error>> {
    let mut actor = SdlcDataspaceActor::new(cluster, "aspen-live", 1)?;
    let mut scopes = BTreeSet::new();
    scopes.insert(ClaimScope {
        target: "OnixResearch/kiln2".to_owned(),
        unit: "crates/kiln-domain".to_owned(),
    });
    actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-seed".to_owned(),
            host: "aspen1".to_owned(),
        },
        scopes,
        purpose: "seeded baseline claim".to_owned(),
        lease_ms: 3_600_000,
        now_ms: 1_000,
        force_whole: false,
        whole_reason: None,
    }))?;
    let snap = actor.snapshot();
    let snap_b3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&snap)?);
    let env = json!({
        "schema": "molten-raft-runtime.edge.v1",
        "cluster_id": cluster,
        "generation": 1,
        "leader_node_id": "britton-desktop",
        "hard_state": {
            "term": 2,
            "voted_for": "britton-desktop",
            "commit_index": 7,
            "applied_index": 7,
            "prevote_enabled": true,
            "transfer_leadership_supported": true,
            "storage_backend": "redb",
            "quorum": "healthy"
        },
        "log_digest": Blake3Hex64::hash_bytes(b"kiln2-cutover-redb-log-v1"),
        "snapshot_blake3": snap_b3,
        "snapshot": snap,
        "non_claims": [
            "verified Redb snapshot does not prove WAN partition tolerance"
        ]
    });
    fs::write(path, serde_json::to_vec(&env)?)?;
    Ok(env)
}

fn spawn_fleet_server(
    bin: &Path,
    cluster: &str,
    addr: SocketAddr,
    snap_path: &Path,
    max_requests: usize,
    shadow_readonly: bool,
) -> Result<Child, Box<dyn Error>> {
    let peer_id = Blake3Hex64::hash_bytes(b"aspen3-cutover-peer").to_hex();
    let local_id = Blake3Hex64::hash_bytes(b"desktop-cutover-local").to_hex();
    let peer_uri = format!("iroh://{peer_id}@10.42.0.12:7781");
    let mut cmd = Command::new(bin);
    cmd.arg("--cluster")
        .arg(cluster)
        .arg("--fabric-peer")
        .arg(&peer_uri)
        .arg("fleet-serve")
        .arg("--bind")
        .arg(addr.to_string())
        .arg("--generation")
        .arg("1")
        .arg("--max-requests")
        .arg(max_requests.to_string())
        .arg("--redb-snapshot-path")
        .arg(snap_path)
        .arg("--peer-trust-root")
        .arg(&peer_id)
        .arg("--local-node-id")
        .arg(&local_id)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if shadow_readonly {
        cmd.arg("--shadow-readonly");
    }
    Ok(cmd.spawn()?)
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value), Box<dyn Error>> {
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
    let body_str = body.map(Value::to_string).unwrap_or_default();
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
            body_str.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    };
    sock.write_all(req.as_bytes())?;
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
    let parsed: Value = serde_json::from_str(resp_body)?;
    Ok((code, parsed))
}

fn parse_lease(val: &Value) -> Result<ClaimLease, Box<dyn Error>> {
    let lease_val = val
        .get("lease")
        .ok_or_else(|| err_msg("missing lease field in response"))?;
    Ok(serde_json::from_value(lease_val.clone())?)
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

#[test]
fn live_http_full_claim_lifecycle_conflict_stream_monotonicity_and_reload_persistence() -> TestResult
{
    let bin = kiln2_binary()?;
    let tmp_dir = unique_temp_dir("live-lifecycle")?;
    let snap_path = tmp_dir.join("redb-snapshot.json");
    write_seeded_redb_envelope(&snap_path, "onix-prod")?;

    let addr1 = reserve_loopback_addr()?;
    let server1 = spawn_fleet_server(&bin, "onix-prod", addr1, &snap_path, 16, false)?;

    // 1. Health reflects live read-write mode and hydrated baseline claim.
    let (code, health) = http_request(addr1, "GET", "/v1/health", None)?;
    assert_eq!(code, 200);
    assert_eq!(health.get("mode"), Some(&json!("live_read_write")));
    assert_eq!(health.get("active_claim_count"), Some(&json!(1)));

    // 2. Initial cockpit stream cursor.
    let (code, s0_val) = http_request(addr1, "GET", "/v1/cockpit/stream", None)?;
    assert_eq!(code, 200);
    let f0: CockpitStreamFrame = serde_json::from_value(s0_val)?;
    verify_cockpit_stream_frame(&f0, None)?;
    assert_eq!(f0.schema_blake3, COCKPIT_DTO_SCHEMA_BLAKE3);
    assert_eq!(f0.cursor.sequence, 1);

    // 3. Acquire new claim over live HTTP.
    let acq_req = json!({
        "holder": { "session_id": "sess-cutover", "host": "aspen2" },
        "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
        "lease_secs": 600,
        "purpose": "live claim cutover verification",
        "now_secs": 10
    });
    let (code, acq_val) = http_request(addr1, "POST", "/v1/claims/acquire", Some(&acq_req))?;
    assert_eq!(code, 200, "acquire failed: {acq_val}");
    let acq_lease = parse_lease(&acq_val)?;
    assert_eq!(acq_lease.id.0, "claim-000002");
    assert_eq!(acq_lease.holder.session_id, "sess-cutover");
    let acq_digest = acq_val
        .get("state_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing state_digest"))?
        .to_owned();
    assert_ne!(acq_digest, f0.cursor.state_digest.to_hex());

    // 4. Overlapping acquire from rival holder MUST return 409 naming conflicting holder & scope.
    let conflict_req = json!({
        "holder": "sess-rival@aspen3",
        "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli/src/server.rs" }],
        "lease_secs": 300,
        "purpose": "conflicting edit attempt",
        "now_secs": 11
    });
    let (code, conflict_val) =
        http_request(addr1, "POST", "/v1/claims/acquire", Some(&conflict_req))?;
    assert_eq!(code, 409, "expected 409 conflict, got: {conflict_val}");
    let err_str = conflict_val
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        err_str.contains("sess-cutover") && err_str.contains("crates/kiln-cli"),
        "409 error must name conflicting holder and scope: {err_str}"
    );
    assert_eq!(
        conflict_val
            .pointer("/conflict/holder/session_id")
            .and_then(Value::as_str),
        Some("sess-cutover")
    );
    assert_eq!(
        conflict_val
            .pointer("/conflict/scope/unit")
            .and_then(Value::as_str),
        Some("crates/kiln-cli")
    );

    // 5. Cockpit stream advances monotonically after acquire.
    let (code, s1_val) = http_request(addr1, "GET", "/v1/cockpit/stream", None)?;
    assert_eq!(code, 200);
    let f1: CockpitStreamFrame = serde_json::from_value(s1_val)?;
    verify_cockpit_stream_frame(&f1, Some(&f0.cursor))?;
    assert!(f1.cursor.sequence > f0.cursor.sequence);
    assert_ne!(f1.cursor.state_digest, f0.cursor.state_digest);

    // 6. Touch paths on acquired claim.
    let (code, touch_val) = http_request(
        addr1,
        "POST",
        "/v1/claims/touch",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "paths": ["crates/kiln-cli/src/server.rs", "crates/kiln-cli/src/mcp.rs"]
        })),
    )?;
    assert_eq!(code, 200, "touch failed: {touch_val}");
    let touched_lease = parse_lease(&touch_val)?;
    assert_eq!(touched_lease.touched_units.len(), 2);

    // 7. Widen claim scopes.
    let (code, widen_val) = http_request(
        addr1,
        "POST",
        "/v1/claims/widen",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-conformance" }]
        })),
    )?;
    assert_eq!(code, 200, "widen failed: {widen_val}");
    let widened_lease = parse_lease(&widen_val)?;
    assert_eq!(widened_lease.scopes.len(), 2);
    assert!(widened_lease.fence > acq_lease.fence);

    // 8. Idempotent repeat widen succeeds with identical scopes.
    let (code, widen_idem) = http_request(
        addr1,
        "POST",
        "/v1/claims/widen",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-conformance" }]
        })),
    )?;
    assert_eq!(code, 200);
    assert_eq!(parse_lease(&widen_idem)?.scopes, widened_lease.scopes);

    // 9. Widen overlapping baseline claim-000001 (sess-seed) MUST return 409.
    let (code, widen_conflict) = http_request(
        addr1,
        "POST",
        "/v1/claims/widen",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-domain" }]
        })),
    )?;
    assert_eq!(code, 409, "expected 409 on widen overlap: {widen_conflict}");
    assert_eq!(
        widen_conflict
            .pointer("/conflict/holder/session_id")
            .and_then(Value::as_str),
        Some("sess-seed")
    );

    // 10. Narrow claim scopes back down to crates/kiln-cli (and verify idempotence).
    let (code, narrow_val) = http_request(
        addr1,
        "POST",
        "/v1/claims/narrow",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }]
        })),
    )?;
    assert_eq!(code, 200, "narrow failed: {narrow_val}");
    let narrowed_lease = parse_lease(&narrow_val)?;
    assert_eq!(narrowed_lease.scopes.len(), 1);
    assert!(narrowed_lease.fence > widened_lease.fence);

    // 11. Renew claim lease.
    let (code, renew_val) = http_request(
        addr1,
        "POST",
        "/v1/claims/renew",
        Some(&json!({
            "claim_id": acq_lease.id.0,
            "extra_secs": 1200,
            "now_secs": 20
        })),
    )?;
    assert_eq!(code, 200, "renew failed: {renew_val}");
    let renewed_lease = parse_lease(&renew_val)?;
    assert_eq!(renewed_lease.renewals, 1);
    assert!(renewed_lease.fence > narrowed_lease.fence);
    assert!(renewed_lease.expires_at_ms > acq_lease.expires_at_ms);

    // 12-16. Verify all GET projection routes reflect live actor state monotonically.
    let (code, claims_val) = http_request(addr1, "GET", "/v1/claims", None)?;
    assert_eq!(code, 200);
    let claims_view: ClaimsSummaryView = serde_json::from_value(claims_val)?;
    assert_eq!(claims_view.total_active, 2);

    let (code, status_val) = http_request(addr1, "GET", "/v1/status", None)?;
    assert_eq!(code, 200);
    let fleet_view: FleetStatusView = serde_json::from_value(status_val)?;
    assert_eq!(fleet_view.active_claim_count, 2);

    let (code, contract_val) = http_request(addr1, "GET", "/v1/cockpit/contract", None)?;
    assert_eq!(code, 200);
    let contract: CockpitSnapshotEnvelope = serde_json::from_value(contract_val)?;
    assert_eq!(contract.fleet.active_claim_count, 2);

    let (code, stream2_val) = http_request(addr1, "GET", "/v1/cockpit/stream", None)?;
    assert_eq!(code, 200);
    let f2: CockpitStreamFrame = serde_json::from_value(stream2_val)?;
    verify_cockpit_stream_frame(&f2, Some(&f1.cursor))?;
    assert!(f2.cursor.sequence > f1.cursor.sequence);

    let (code, factory_val) = http_request(addr1, "GET", "/v1/cockpit/factory", None)?;
    assert_eq!(code, 200);
    let ef: EpistemicCockpitFrame = serde_json::from_value(factory_val)?;
    verify_epistemic_cockpit_frame(&ef, None)?;
    assert_eq!(ef.frame.cursor.sequence, f2.cursor.sequence);

    check_server_exit(server1)?;

    // Verify persisted Redb snapshot envelope integrity and zero leftover tmp files.
    let persisted_raw = fs::read_to_string(&snap_path)?;
    let persisted: Value = serde_json::from_str(&persisted_raw)?;
    let commit_idx = persisted
        .pointer("/hard_state/commit_index")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let applied_idx = persisted
        .pointer("/hard_state/applied_index")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    assert!(commit_idx > 7, "commit_index must advance on writes");
    assert_eq!(commit_idx, applied_idx);
    let persisted_snap: SdlcDataspaceSnapshot =
        serde_json::from_value(persisted.get("snapshot").cloned().unwrap_or(Value::Null))?;
    let expected_b3 = Blake3Hex64::hash_bytes(&serde_json::to_vec(&persisted_snap)?).to_wire();
    assert_eq!(
        persisted.get("snapshot_blake3").and_then(Value::as_str),
        Some(expected_b3.as_str())
    );
    let entries: Vec<String> = fs::read_dir(&tmp_dir)?
        .filter_map(|e| e.ok().and_then(|x| x.file_name().into_string().ok()))
        .collect();
    assert_eq!(
        entries,
        vec!["redb-snapshot.json".to_owned()],
        "atomic rename must leave zero temp files behind"
    );

    // Reload server #2 from persisted Redb snapshot and verify full claim continuity + release.
    let addr2 = reserve_loopback_addr()?;
    let server2 = spawn_fleet_server(&bin, "onix-prod", addr2, &snap_path, 5, false)?;

    let (code, snap_resp) = http_request(addr2, "GET", "/v1/snapshot", None)?;
    assert_eq!(code, 200);
    let reloaded_snap: SdlcDataspaceSnapshot =
        serde_json::from_value(snap_resp.get("snapshot").cloned().unwrap_or(Value::Null))?;
    assert_eq!(reloaded_snap.active_claims.len(), 2);
    let reloaded_claim = reloaded_snap
        .active_claims
        .iter()
        .find(|c| c.id == renewed_lease.id)
        .ok_or_else(|| err_msg("persisted claim missing after server reload"))?;
    assert_eq!(reloaded_claim.fence, renewed_lease.fence);
    assert_eq!(reloaded_claim.scopes, renewed_lease.scopes);
    assert_eq!(reloaded_claim.touched_units, renewed_lease.touched_units);
    assert_eq!(reloaded_claim.renewals, renewed_lease.renewals);

    // Stale fence release fails with 409.
    let (code, stale_rel) = http_request(
        addr2,
        "POST",
        "/v1/claims/release",
        Some(&json!({
            "claim_id": renewed_lease.id.0,
            "fence": renewed_lease.fence.saturating_sub(1),
            "holder": "sess-cutover"
        })),
    )?;
    assert_eq!(code, 409, "stale fence must return 409: {stale_rel}");

    // Exact fence release succeeds.
    let (code, rel_val) = http_request(
        addr2,
        "POST",
        "/v1/claims/release",
        Some(&json!({
            "claim_id": renewed_lease.id.0,
            "fence": renewed_lease.fence,
            "holder": "sess-cutover"
        })),
    )?;
    assert_eq!(code, 200, "release failed: {rel_val}");

    let (code, post_claims) = http_request(addr2, "GET", "/v1/claims", None)?;
    assert_eq!(code, 200);
    let post_view: ClaimsSummaryView = serde_json::from_value(post_claims)?;
    assert_eq!(post_view.total_active, 1);

    let (code, stream3_val) = http_request(addr2, "GET", "/v1/cockpit/stream", None)?;
    assert_eq!(code, 200);
    let f3: CockpitStreamFrame = serde_json::from_value(stream3_val)?;
    assert!(f3.cursor.sequence > f2.cursor.sequence);

    check_server_exit(server2)?;
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

#[test]
fn shadow_readonly_denies_all_six_claim_write_routes_with_403_and_zero_mutation() -> TestResult {
    let bin = kiln2_binary()?;
    let tmp_dir = unique_temp_dir("shadow-deny")?;
    let snap_path = tmp_dir.join("shadow-redb-snapshot.json");
    write_seeded_redb_envelope(&snap_path, "shadow-onix-prod")?;
    let before_bytes = fs::read(&snap_path)?;

    let addr = reserve_loopback_addr()?;
    let server = spawn_fleet_server(&bin, "shadow-onix-prod", addr, &snap_path, 8, true)?;

    let (code, health) = http_request(addr, "GET", "/v1/health", None)?;
    assert_eq!(code, 200);
    assert_eq!(health.get("mode"), Some(&json!("read_only_shadow")));

    let routes = [
        (
            "/v1/claims/acquire",
            json!({
                "holder": "sess-shadow@aspen1",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }],
                "lease_secs": 300,
                "purpose": "must fail in shadow_readonly"
            }),
        ),
        (
            "/v1/claims/touch",
            json!({ "claim_id": "claim-000001", "paths": ["crates/kiln-domain/src/lib.rs"] }),
        ),
        (
            "/v1/claims/renew",
            json!({ "claim_id": "claim-000001", "extra_secs": 600 }),
        ),
        (
            "/v1/claims/release",
            json!({ "claim_id": "claim-000001", "fence": 1 }),
        ),
        (
            "/v1/claims/widen",
            json!({
                "claim_id": "claim-000001",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-cli" }]
            }),
        ),
        (
            "/v1/claims/narrow",
            json!({
                "claim_id": "claim-000001",
                "scopes": [{ "target": "OnixResearch/kiln2", "unit": "crates/kiln-domain/src" }]
            }),
        ),
    ];

    for (route, payload) in &routes {
        let (sc, resp) = http_request(addr, "POST", route, Some(payload))?;
        assert_eq!(sc, 403, "route {route} must deny with 403: {resp}");
        assert!(
            resp.get("error")
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("shadow_readonly forbids claim mutations")),
            "route {route} error message mismatch: {resp}"
        );
    }

    let (code, claims) = http_request(addr, "GET", "/v1/claims", None)?;
    assert_eq!(code, 200);
    let view: ClaimsSummaryView = serde_json::from_value(claims)?;
    assert_eq!(view.total_active, 1);

    check_server_exit(server)?;
    assert_eq!(
        fs::read(&snap_path)?,
        before_bytes,
        "shadow_readonly MUST NOT mutate persisted snapshot file"
    );
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

fn run_mcp_session(
    bin: &Path,
    shadow_readonly: bool,
    lines: &[Value],
) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut cmd = Command::new(bin);
    cmd.arg("--cluster")
        .arg("onix-prod")
        .arg("mcp-serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if shadow_readonly {
        cmd.arg("--shadow-readonly");
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for line in lines {
            writeln!(stdin, "{line}")?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(err_msg(format!(
            "kiln2 mcp-serve failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let stdout = String::from_utf8(out.stdout)?;
    let mut parsed = Vec::new();
    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && v.get("jsonrpc").is_some()
        {
            parsed.push(v);
        }
    }
    Ok(parsed)
}

#[test]
fn mcp_stdio_claim_tools_live_lifecycle_and_shadow_readonly_gating() -> TestResult {
    let bin = kiln2_binary()?;

    // Live read-write MCP session exercises tools/list + full claim lifecycle.
    let live_reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({
            "jsonrpc":"2.0","id":3,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_acquire",
                "arguments":{
                    "holder":{"session_id":"mcp-agent-1","host":"aspen1"},
                    "scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}],
                    "lease_secs":600,
                    "purpose":"mcp live acquire",
                    "now_secs":10
                }
            }
        }),
        json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_acquire",
                "arguments":{
                    "holder":"mcp-agent-2@aspen2",
                    "scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli/src/mcp.rs"}],
                    "lease_secs":300,
                    "purpose":"mcp conflict test",
                    "now_secs":11
                }
            }
        }),
        json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_touch",
                "arguments":{"claim_id":"claim-000001","paths":["crates/kiln-cli/src/mcp.rs"]}
            }
        }),
        json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_widen",
                "arguments":{
                    "claim_id":"claim-000001",
                    "scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-conformance"}]
                }
            }
        }),
        json!({
            "jsonrpc":"2.0","id":7,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_narrow",
                "arguments":{
                    "claim_id":"claim-000001",
                    "scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}]
                }
            }
        }),
        json!({
            "jsonrpc":"2.0","id":8,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_renew",
                "arguments":{"claim_id":"claim-000001","extra_secs":900,"now_secs":20}
            }
        }),
        json!({
            "jsonrpc":"2.0","id":9,"method":"tools/call",
            "params":{
                "name":"kiln2_claim_release",
                "arguments":{"claim_id":"claim-000001","fence":4,"holder":"mcp-agent-1"}
            }
        }),
        json!({
            "jsonrpc":"2.0","id":10,"method":"tools/call",
            "params":{"name":"kiln2_claims","arguments":{}}
        }),
    ];
    let live_resps = run_mcp_session(&bin, false, &live_reqs)?;
    assert_eq!(live_resps.len(), live_reqs.len());

    let tools = live_resps
        .get(1)
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("missing tools/list result"))?;
    let ro_count = tools
        .iter()
        .filter(|t| t.get("read_only") == Some(&json!(true)))
        .count();
    assert_eq!(ro_count, 15, "all 15 read-only MCP tools must be preserved");

    // Acquire succeeded.
    assert!(live_resps.get(2).is_some_and(|v| v.get("error").is_none()));
    // Overlap conflict denied with -32009.
    assert_eq!(
        live_resps.get(3).and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32009))
    );
    // Touch, widen, narrow, renew, release all succeeded.
    for idx in 4..=8 {
        assert!(
            live_resps
                .get(idx)
                .is_some_and(|v| v.get("error").is_none()),
            "live MCP step {idx} failed: {:?}",
            live_resps.get(idx)
        );
    }
    // Final active_count == 0 after release.
    assert_eq!(
        live_resps
            .get(9)
            .and_then(|v| v.pointer("/result/total_active")),
        Some(&json!(0))
    );

    // Shadow-readonly MCP session MUST deny all 6 claim write tools with -32001.
    let shadow_reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kiln2_status","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kiln2_claim_acquire","arguments":{"holder":"a@h","scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}],"lease_secs":300,"purpose":"denied"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kiln2_claim_touch","arguments":{"claim_id":"claim-000001","paths":["a"]}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kiln2_claim_renew","arguments":{"claim_id":"claim-000001","extra_secs":300}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kiln2_claim_release","arguments":{"claim_id":"claim-000001","fence":1}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kiln2_claim_widen","arguments":{"claim_id":"claim-000001","scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}]}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"kiln2_claim_narrow","arguments":{"claim_id":"claim-000001","scopes":[{"target":"OnixResearch/kiln2","unit":"crates/kiln-cli"}]}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"kiln2_status","arguments":{}}}),
    ];
    let shadow_resps = run_mcp_session(&bin, true, &shadow_reqs)?;
    assert_eq!(shadow_resps.len(), shadow_reqs.len());
    for idx in 1..=6 {
        assert_eq!(
            shadow_resps.get(idx).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32001)),
            "shadow MCP write tool {idx} must fail with -32001: {:?}",
            shadow_resps.get(idx)
        );
    }
    assert_eq!(
        shadow_resps
            .first()
            .and_then(|v| v.pointer("/result/state_digest")),
        shadow_resps
            .get(7)
            .and_then(|v| v.pointer("/result/state_digest")),
        "shadow_readonly MCP denials must leave state_digest untouched"
    );
    Ok(())
}

#[test]
fn nushell_claim_hook_exercises_full_live_http_lifecycle() -> TestResult {
    let bin = kiln2_binary()?;
    let root = workspace_root()?;
    let hook = root.join("scripts/kiln2_claim_hook.nu");
    let tmp_dir = unique_temp_dir("nu-hook")?;
    let snap_path = tmp_dir.join("hook-redb-snapshot.json");
    write_seeded_redb_envelope(&snap_path, "onix-prod")?;

    let addr = reserve_loopback_addr()?;
    // health(1) + status(3) + claim(1) + guard ok(1) + guard conflict(1) + touched(1) + widen(1) + narrow(1) + renew(1) + release(1) = 12
    let server = spawn_fleet_server(&bin, "onix-prod", addr, &snap_path, 12, false)?;
    let url = format!("http://{addr}");

    let run_nu = |args: &[&str]| -> Result<(i32, String, String), Box<dyn Error>> {
        let out = Command::new("nu")
            .arg(&hook)
            .args(args)
            .env("KILN2_URL", &url)
            .output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8(out.stdout)?,
            String::from_utf8(out.stderr)?,
        ))
    };

    let (ready_code, _) = http_request(addr, "GET", "/v1/health", None)?;
    assert_eq!(ready_code, 200, "kiln2 loopback listener failed to start");

    let (code, status_out, err) = run_nu(&["status"])?;
    assert_eq!(code, 0, "hook status failed: {status_out} / {err}");

    let (code, claim_out, err) = run_nu(&[
        "claim",
        "--holder",
        "nu-agent",
        "--host",
        "aspen2",
        "--lease-secs",
        "600",
        "--purpose",
        "nushell hook e2e",
        "--now-secs",
        "10",
        "OnixResearch/kiln2 crates/kiln-cli",
    ])?;
    assert_eq!(code, 0, "hook claim failed: {claim_out} / {err}");
    let acq: Value = serde_json::from_str(&claim_out)?;
    let claim_id = acq
        .pointer("/lease/id")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("missing lease.id"))?
        .to_owned();

    let (code, guard_ok, err) = run_nu(&[
        "guard",
        "--holder",
        "nu-agent",
        "OnixResearch/kiln2 crates/kiln-cli/src/server.rs",
    ])?;
    assert_eq!(code, 0, "hook guard for owner failed: {guard_ok} / {err}");

    let (code, guard_conflict, err) = run_nu(&[
        "guard",
        "--holder",
        "other-agent",
        "OnixResearch/kiln2 crates/kiln-cli/src/server.rs",
    ])?;
    assert_eq!(
        code, 2,
        "hook guard must deny rival holder with exit 2: {guard_conflict} / {err}"
    );

    let (code, _, err) = run_nu(&[
        "touched",
        "--claim",
        &claim_id,
        "crates/kiln-cli/src/server.rs",
    ])?;
    assert_eq!(code, 0, "touched failed: {err}");

    let (code, _, err) = run_nu(&[
        "widen",
        "--claim",
        &claim_id,
        "OnixResearch/kiln2 crates/kiln-conformance",
    ])?;
    assert_eq!(code, 0, "widen failed: {err}");

    let (code, _, err) = run_nu(&[
        "narrow",
        "--claim",
        &claim_id,
        "OnixResearch/kiln2 crates/kiln-cli",
    ])?;
    assert_eq!(code, 0, "narrow failed: {err}");

    let (code, renew_out, err) = run_nu(&[
        "renew",
        "--claim",
        &claim_id,
        "--extra-secs",
        "900",
        "--now-secs",
        "20",
    ])?;
    assert_eq!(code, 0, "hook renew failed: {renew_out} / {err}");
    let renewed: Value = serde_json::from_str(&renew_out)?;
    let fence = renewed
        .pointer("/lease/fence")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("missing renewed fence"))?
        .to_string();

    let (code, _, err) = run_nu(&[
        "release", "--claim", &claim_id, "--fence", &fence, "--holder", "nu-agent",
    ])?;
    assert_eq!(code, 0, "release failed: {err}");

    check_server_exit(server)?;
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}
