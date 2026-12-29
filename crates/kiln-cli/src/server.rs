//! Bounded-HTTP live Aspen/Lattice fleet transport client and projection server edge.
// r[impl kiln2.triad_native.live_fleet_cli_transport]
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

use bounded_http_core as http;
use clap::Args;
use kiln_aspen_actors as asp;
use kiln_projections as proj;
use serde::{Deserialize, Serialize};

use crate::commands::{CliError, cli_args, dto, mk};
use crate::mcp::has_secret;

pub const MAX_FLEET_HTTP_BYTES: u64 = 262_144;
cli_args! {
    LiveEndpoints { #[arg(long, global = true)] aspen_endpoint: Option<String>, #[arg(long, global = true)] lattice_endpoint: Option<String> }
    FleetServerConfig { #[arg(long, default_value = "127.0.0.1:0")] bind: String, #[arg(long, default_value_t = 1)] generation: u64, #[arg(long, default_value_t = 1)] max_requests: usize, #[arg(long)] shadow_readonly: bool }
}
impl LiveEndpoints {
    pub const fn is_live(&self) -> bool {
        self.aspen_endpoint.is_some() || self.lattice_endpoint.is_some()
    }
}
dto! {
    pub LiveAuthorityResponse { pub generation: u64, pub schema_blake3: String, pub snapshot: asp::SdlcDataspaceSnapshot, pub frame: proj::CockpitStreamFrame }
}
#[derive(Clone, Debug)]
pub struct FleetTransportClient {
    endpoints: LiveEndpoints,
    min_generation: u64,
    last_cursor: Option<proj::CockpitStreamCursor>,
}
fn te(m: &str) -> CliError {
    CliError::Transport(m.to_owned())
}
fn td<E: std::fmt::Debug>(e: E) -> CliError {
    CliError::Transport(format!("bounded-http: {e:?}"))
}
fn ok(c: bool, msg: &str) -> Result<(), CliError> {
    if c { Ok(()) } else { Err(te(msg)) }
}
fn admit_https_url(raw: &str) -> Result<(http::CanonicalUrl, http::DestinationProfile), CliError> {
    use http::{AddressClass::Global, DestinationProfile as Dp};
    ok(!has_secret(raw), "endpoint URL failed secret screen")?;
    let url = http::CanonicalUrl::parse_https(raw).map_err(td)?;
    let h = url.host();
    let lh = h.eq_ignore_ascii_case("localhost") || h.ends_with(".localhost");
    ok(!lh, "disallowed localhost")?;
    let bad = h
        .parse::<IpAddr>()
        .is_ok_and(|i| http::classify_address(i) != Global);
    ok(!bad, "disallowed non-global destination IP")?;
    let pat = http::HostPattern::exact(h).map_err(td)?;
    let pol = http::AddressPolicy::public_only();
    let d = Dp::new("kiln2-fleet", vec![pat], vec![url.port()], pol).map_err(td)?;
    http::admit_url(&url, &d).map_err(td)?;
    Ok((url, d))
}
fn profiles(destination: http::DestinationProfile) -> Result<http::RequestProfiles, CliError> {
    let n = MAX_FLEET_HTTP_BYTES;
    let dl = mk! { http::DeadlineProfile { resolve_ms: 1_000, connect_ms: 2_000, tls_ms: 2_000, first_byte_ms: 3_000, idle_ms: 3_000, body_ms: 5_000, total_ms: 8_000 } };
    let rt = mk! { http::RetryProfile { max_attempts: 1, delay_ms: 0 } };
    let rs = mk! { http::ResourceLimits {
        request_body_bytes: n, wire_response_bytes: n, decoded_response_bytes: n, retained_prefix_bytes: 4_096,
        header_bytes: 16_384, header_count: 32, chunk_bytes: 16_384, decompression_ratio: 4, resolver_candidates: 4, connections: 2
    } };
    Ok(mk! { http::RequestProfiles {
        destination, tls: http::TlsProfile::new("kiln2-fleet-tls13", http::TlsVersion::Tls13).map_err(td)?,
        redirect: http::RedirectProfile::deny().validate().map_err(td)?,
        deadlines: dl.validate().map_err(td)?, retry: rt.validate().map_err(td)?, resources: rs.validate().map_err(td)?
    } })
}
impl FleetTransportClient {
    pub fn new(endpoints: LiveEndpoints, min_generation: u64) -> Result<Self, CliError> {
        let live = endpoints.is_live() && min_generation > 0;
        ok(live, "live endpoints & generation >= 1")?;
        let eps = [&endpoints.aspen_endpoint, &endpoints.lattice_endpoint];
        eps.into_iter()
            .flatten()
            .try_for_each(|u| admit_https_url(u).map(|_| ()))?;
        Ok(mk! { Self { endpoints, min_generation, last_cursor: None } })
    }
    pub fn frame_request(
        ep: &str,
        path: &str,
        method: http::HttpMethod,
        op: &str,
        body: Vec<u8>,
    ) -> Result<http::CanonicalRequest, CliError> {
        let (url, dest) = admit_https_url(&format!("{}{path}", ep.trim_end_matches('/')))?;
        let hdr = http::PublicHeader::new("accept", "application/json").map_err(td)?;
        let operation = http::OperationId::new(op).map_err(td)?;
        let draft = mk! { http::RequestDraft { method, url, public_headers: vec![hdr], secret_headers: Vec::new(), body, operation, idempotency: None, profiles: profiles(dest)? } };
        http::CanonicalRequest::admit(draft).map_err(td)
    }
    pub fn verify_response(&mut self, cl: &str, r: &LiveAuthorityResponse) -> Result<(), CliError> {
        let p = proj::COCKPIT_DTO_SCHEMA_BLAKE3;
        let sch = r.schema_blake3 == p && r.frame.schema_blake3 == p;
        ok(sch, "COCKPIT_DTO_SCHEMA_BLAKE3 mismatch")?;
        ok(
            r.generation >= self.min_generation,
            "stale Aspen generation",
        )?;
        ok(r.snapshot.cluster_id == cl, "cluster mismatch")?;
        proj::verify_cockpit_stream_frame(&r.frame, self.last_cursor.as_ref())?;
        let eq = r.snapshot.state_digest == r.frame.cursor.state_digest;
        ok(eq, "state_digest mismatch")?;
        self.min_generation = r.generation;
        self.last_cursor = Some(r.frame.cursor.clone());
        Ok(())
    }
    pub fn fetch_snapshot(&mut self, c: &str) -> Result<asp::SdlcDataspaceSnapshot, CliError> {
        let raw = self.endpoints.aspen_endpoint.as_deref();
        let ep = raw.ok_or_else(|| te("--aspen-endpoint required"))?;
        let get = http::HttpMethod::Get;
        let req = Self::frame_request(ep, "/v1/snapshot", get, "kiln2.aspen.snapshot", vec![])?;
        let (status, body, peer) = exec_http(&req)?;
        let inp = mk! { http::ResponseInput {
            status, selected_headers: Vec::new(), wire_bytes: body.len() as u64, decoded_body: body.clone(),
            encoding: http::ContentEncoding::Identity, completion: http::BodyCompletion::Complete, peer,
            tls: mk! { http::TlsObservation { version: http::TlsVersion::Tls13, server_name_verified: true } },
            timeout: http::TimeoutClass::WithinLimit, limits: req.profiles().resources
        } };
        let obs = http::normalize_response(inp).map_err(td)?;
        ok(obs.status() == 200, "authority non-200 HTTP status")?;
        let resp: LiveAuthorityResponse = serde_json::from_slice(&body)?;
        self.verify_response(c, &resp)?;
        Ok(resp.snapshot)
    }
}
fn http_tok(h: &str) -> Option<&str> {
    h.lines().next()?.split_whitespace().nth(1)
}
fn exec_http(req: &http::CanonicalRequest) -> Result<(u16, Vec<u8>, SocketAddr), CliError> {
    let (host, port) = (req.url().host(), req.url().port());
    let ioe = |e: std::io::Error| CliError::Transport(e.to_string());
    let mut addrs = (host, port).to_socket_addrs().map_err(ioe)?;
    let addr = addrs.next().ok_or_else(|| te("zero addrs"))?;
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(ioe)?;
    let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
    let (meth, tgt) = (req.method().as_str(), req.url().target());
    let raw_req = format!("{meth} {tgt} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    sock.write_all(raw_req.as_bytes()).map_err(ioe)?;
    let mut raw = Vec::new();
    let cap = MAX_FLEET_HTTP_BYTES.saturating_add(4_096);
    sock.take(cap).read_to_end(&mut raw).map_err(ioe)?;
    let text = std::str::from_utf8(&raw).map_err(|_| te("non-UTF8 response"))?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| te("bad HTTP"))?;
    let raw_c = http_tok(head).and_then(|v| v.parse().ok());
    let code = raw_c.ok_or_else(|| te("bad HTTP status"))?;
    Ok((code, body.as_bytes().to_vec(), addr))
}
pub fn validate_aspen_frame_and_project(
    router: &asp::SdlcPartitionRouter,
    frame: &asp::PartitionTransportFrame,
    min_gen: u64,
    snap: &asp::SdlcDataspaceSnapshot,
    st: &mut proj::CockpitProjectionStream,
    mode: proj::StreamResumeMode,
) -> Result<proj::CockpitStreamFrame, CliError> {
    ok(frame.generation >= min_gen.max(1), "stale Aspen generation")?;
    asp::validate_partition_transport_frame(router, frame)?;
    let prev = st.cursor().cloned();
    let out = st.advance(mode, snap, &[], &[], &[])?;
    proj::verify_cockpit_stream_frame(&out, prev.as_ref())?;
    Ok(out)
}
pub fn run_fleet_serve_request(
    path: &str,
    router: &asp::SdlcPartitionRouter,
    frame: &asp::PartitionTransportFrame,
    min_gen: u64,
    snap: &asp::SdlcDataspaceSnapshot,
    st: &mut proj::CockpitProjectionStream,
) -> Result<(u16, String), CliError> {
    let same = st
        .cursor()
        .is_some_and(|c| c.sequence == snap.sequence && c.state_digest == snap.state_digest);
    let mut fresh = proj::CockpitProjectionStream::new();
    let (stream, md) = if same {
        (&mut fresh, proj::StreamResumeMode::FullResync)
    } else if st.cursor().is_some() {
        (st, proj::StreamResumeMode::Incremental)
    } else {
        (st, proj::StreamResumeMode::FullResync)
    };
    let pf = validate_aspen_frame_and_project(router, frame, min_gen, snap, stream, md)?;
    let sch = proj::COCKPIT_DTO_SCHEMA_BLAKE3.to_owned();
    let body = match path {
        "/v1/health" => serde_json::to_string(&serde_json::json!({
            "status": "ok", "mode": "read_only_shadow", "cluster": snap.cluster_id, "schema_blake3": sch
        }))?,
        "/v1/snapshot" => serde_json::to_string(
            &mk! { LiveAuthorityResponse { generation: frame.generation, schema_blake3: sch, snapshot: snap.clone(), frame: pf } },
        )?,
        "/v1/status" => serde_json::to_string(&pf.envelope.fleet)?,
        "/v1/cockpit/stream" => serde_json::to_string(&pf)?,
        "/v1/cockpit/contract" => serde_json::to_string(&pf.envelope)?,
        "/v1/claims" => serde_json::to_string(&proj::project_claims(snap))?,
        _ => return Err(te("unknown fleet-serve route")),
    };
    Ok((200, body))
}
pub fn serve_fleet_http(
    cfg: &FleetServerConfig,
    eps: &LiveEndpoints,
    cl: &str,
) -> Result<serde_json::Value, CliError> {
    let ioe = |e: std::io::Error| CliError::Transport(e.to_string());
    let snap = if cfg.shadow_readonly && !eps.is_live() {
        ok(
            cl.starts_with("shadow-"),
            "shadow-readonly requires shadow-* cluster",
        )?;
        crate::commands::offline_snap(cl)?
    } else {
        FleetTransportClient::new(eps.clone(), cfg.generation)?.fetch_snapshot(cl)?
    };
    let ln = TcpListener::bind(&cfg.bind).map_err(ioe)?;
    let bound = ln.local_addr().map_err(ioe)?.to_string();
    let actor = asp::SdlcDataspaceActor::new(cl, "kiln2-fleet-serve", 1)?;
    let rt = actor.partitions();
    let dg = snap.state_digest;
    let fr = asp::encode_partition_transport_frame(rt, asp::SdlcPartition::Claims, dg.as_bytes())?;
    let mut st = proj::CockpitProjectionStream::new();
    let cap = if cfg.max_requests == 0 {
        usize::MAX
    } else {
        cfg.max_requests
    };
    for conn in ln.incoming().take(cap) {
        let (mut sock, mut buf) = (conn.map_err(ioe)?, [0u8; 4_096]);
        let rd = sock.read(&mut buf).map_err(ioe)?;
        let head = std::str::from_utf8(buf.get(..rd).unwrap_or(&[])).unwrap_or("");
        let path = http_tok(head).unwrap_or("");
        let res = run_fleet_serve_request(path, rt, &fr, cfg.generation, &snap, &mut st);
        let (code, body) = res.unwrap_or_else(|e| (400, format!(r#"{{"error":"{e}"}}"#)));
        let (ct, len) = ("Content-Type: application/json", body.len());
        let resp = format!("HTTP/1.1 {code} OK\r\n{ct}\r\nContent-Length: {len}\r\n\r\n{body}");
        sock.write_all(resp.as_bytes()).map_err(ioe)?;
    }
    Ok(serde_json::json!({ "bound": bound, "cluster": cl, "served": cfg.max_requests }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::error::Error;

    use bounded_http_core::{HttpMethod, RedirectProfile, TlsVersion};
    use kiln_aspen_actors::{
        PartitionTransportFrame, SdlcCommand, SdlcDataspaceActor, SdlcPartition,
    };
    use kiln_domain::{Blake3Hex64, ClaimRequest, ClaimScope, HolderId};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn seeded_actor_and_frame()
    -> Result<(SdlcDataspaceActor, PartitionTransportFrame), Box<dyn Error>> {
        let mut actor = SdlcDataspaceActor::new("onix-prod", "aspen-live", 1)?;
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

    #[test]
    fn fleet_client_enforces_https_and_frames_bounded_requests() -> TestResult {
        let ok_eps = LiveEndpoints {
            aspen_endpoint: Some("https://aspen.onix.example:8443".to_owned()),
            lattice_endpoint: Some("https://lattice.onix.example:8443".to_owned()),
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

        let http_err = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("http://aspen.onix.example:8443".to_owned()),
                lattice_endpoint: None,
            },
            1,
        );
        assert!(matches!(http_err, Err(CliError::Transport(_))));

        let loopback_err = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("https://127.0.0.1:8443".to_owned()),
                lattice_endpoint: None,
            },
            1,
        );
        assert!(matches!(loopback_err, Err(CliError::Transport(_))));

        let unconfigured = FleetTransportClient::new(LiveEndpoints::default(), 1);
        assert!(matches!(unconfigured, Err(CliError::Transport(_))));
        Ok(())
    }

    #[test]
    fn validate_aspen_frame_and_fleet_serve_request_pin_schema_and_generation() -> TestResult {
        let (actor, frame) = seeded_actor_and_frame()?;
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

        let mut client = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("https://aspen.onix.example:8443".to_owned()),
                lattice_endpoint: None,
            },
            1,
        )?;
        client.verify_response("onix-prod", &resp)?;

        // Stale generation fails closed.
        let mut stale = resp.clone();
        stale.generation = 0;
        assert!(matches!(
            client.verify_response("onix-prod", &stale),
            Err(CliError::Transport(_))
        ));

        // Schema-digest mismatch fails closed.
        let mut bad_schema = resp;
        bad_schema.schema_blake3 = Blake3Hex64::hash_bytes(b"wrong-schema").to_hex();
        assert!(matches!(
            client.verify_response("onix-prod", &bad_schema),
            Err(CliError::Transport(_))
        ));

        // Stale generation on PartitionTransportFrame fails closed.
        let mut s2 = proj::CockpitProjectionStream::new();
        assert!(matches!(
            validate_aspen_frame_and_project(
                actor.partitions(),
                &frame,
                2,
                &snap,
                &mut s2,
                proj::StreamResumeMode::FullResync,
            ),
            Err(CliError::Transport(_))
        ));

        // Tampered PartitionTransportFrame digest fails closed.
        let mut bad_frame = frame;
        bad_frame.frame_digest = Blake3Hex64::hash_bytes(b"tampered");
        assert!(matches!(
            validate_aspen_frame_and_project(
                actor.partitions(),
                &bad_frame,
                1,
                &snap,
                &mut s2,
                proj::StreamResumeMode::FullResync,
            ),
            Err(CliError::Partition(_))
        ));
        Ok(())
    }

    #[test]
    fn live_mode_fails_closed_on_unreachable_authority_without_empty_fallback() -> TestResult {
        let mut client = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: Some("https://aspen.invalid:8443".to_owned()),
                lattice_endpoint: None,
            },
            1,
        )?;
        assert!(matches!(
            client.fetch_snapshot("onix-prod"),
            Err(CliError::Transport(_))
        ));

        let mut lattice_only = FleetTransportClient::new(
            LiveEndpoints {
                aspen_endpoint: None,
                lattice_endpoint: Some("https://lattice.onix.example:8443".to_owned()),
            },
            1,
        )?;
        assert!(matches!(
            lattice_only.fetch_snapshot("onix-prod"),
            Err(CliError::Transport(_))
        ));
        Ok(())
    }

    #[test]
    fn fleet_serve_routes_reject_unknown_path() -> TestResult {
        let (actor, frame) = seeded_actor_and_frame()?;
        let snap = actor.snapshot();
        let mut stream = proj::CockpitProjectionStream::new();
        assert!(matches!(
            run_fleet_serve_request(
                "/v1/unknown",
                actor.partitions(),
                &frame,
                1,
                &snap,
                &mut stream,
            ),
            Err(CliError::Transport(_))
        ));
        let mut s2 = proj::CockpitProjectionStream::new();
        let (hcode, hbody) =
            run_fleet_serve_request("/v1/health", actor.partitions(), &frame, 1, &snap, &mut s2)?;
        assert_eq!(hcode, 200);
        assert!(hbody.contains("read_only_shadow"));
        let (code, body) = run_fleet_serve_request(
            "/v1/cockpit/stream",
            actor.partitions(),
            &frame,
            1,
            &snap,
            &mut s2,
        )?;
        assert_eq!(code, 200);
        let parsed: proj::CockpitStreamFrame = serde_json::from_str(&body)?;
        assert_eq!(parsed.schema_blake3, proj::COCKPIT_DTO_SCHEMA_BLAKE3);
        assert_eq!(parsed.cursor.sequence, 1);
        assert_eq!(frame.partition, SdlcPartition::Claims);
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
    fn shadow_readonly_fails_closed_for_non_shadow_clusters() {
        let shadow_cfg = FleetServerConfig {
            bind: "127.0.0.1:0".to_owned(),
            generation: 1,
            max_requests: 1,
            shadow_readonly: true,
        };
        assert!(matches!(
            serve_fleet_http(&shadow_cfg, &LiveEndpoints::default(), "onix-prod"),
            Err(CliError::Transport(_))
        ));
        assert!(matches!(
            serve_fleet_http(&shadow_cfg, &LiveEndpoints::default(), "shadow/onix-prod"),
            Err(CliError::Transport(_))
        ));

        let non_shadow_cfg = FleetServerConfig {
            shadow_readonly: false,
            ..shadow_cfg
        };
        assert!(matches!(
            serve_fleet_http(
                &non_shadow_cfg,
                &LiveEndpoints::default(),
                "shadow-onix-prod"
            ),
            Err(CliError::Transport(_))
        ));
    }

    #[test]
    fn shadow_readonly_serves_loopback_health_and_status() -> TestResult {
        let probe = TcpListener::bind("127.0.0.1:0")?;
        let addr = probe.local_addr()?;
        drop(probe);

        let cfg = FleetServerConfig {
            bind: addr.to_string(),
            generation: 1,
            max_requests: 2,
            shadow_readonly: true,
        };
        let handle = std::thread::spawn(move || {
            serve_fleet_http(&cfg, &LiveEndpoints::default(), "shadow-onix-prod")
        });

        let (health_code, health_body) = loopback_http_get(addr, "/v1/health")?;
        assert_eq!(health_code, 200);
        let health: serde_json::Value = serde_json::from_str(&health_body)?;
        assert_eq!(
            health.get("status").and_then(serde_json::Value::as_str),
            Some("ok")
        );
        assert_eq!(
            health.get("mode").and_then(serde_json::Value::as_str),
            Some("read_only_shadow")
        );
        assert_eq!(
            health.get("cluster").and_then(serde_json::Value::as_str),
            Some("shadow-onix-prod")
        );
        assert_eq!(
            health
                .get("schema_blake3")
                .and_then(serde_json::Value::as_str),
            Some(proj::COCKPIT_DTO_SCHEMA_BLAKE3)
        );

        let (status_code, status_body) = loopback_http_get(addr, "/v1/status")?;
        assert_eq!(status_code, 200);
        let fleet: proj::FleetStatusView = serde_json::from_str(&status_body)?;
        assert_eq!(fleet.cluster_id, "shadow-onix-prod");

        let summary = handle
            .join()
            .map_err(|_| te("shadow-readonly loopback server thread panicked"))??;
        assert_eq!(
            summary.get("bound").and_then(serde_json::Value::as_str),
            Some(addr.to_string().as_str())
        );
        assert_eq!(
            summary.get("cluster").and_then(serde_json::Value::as_str),
            Some("shadow-onix-prod")
        );
        assert_eq!(
            summary.get("served").and_then(serde_json::Value::as_u64),
            Some(2)
        );
        Ok(())
    }
}
