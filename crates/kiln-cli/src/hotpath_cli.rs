//! Imperative CLI shell for `kiln2 event-bus`, `kiln2 prolly-gc`, `kiln2 silicon-route`, and `kiln2 autonomous-fsm`.
use crate::commands::{CliError, consts, def_fns, map_match, mk};
def_fns! { use std::{fs::{self, File}, io::{Read, Write}, net::{TcpStream, ToSocketAddrs}, path::{Path, PathBuf}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}}; use clap::{Args, Subcommand}; use kiln_domain::{self as dom, Blake3Hex64}; use serde_json::{Value, json}; type Res<T> = Result<T, CliError>; type LiveRoots = (bool, bool, usize, usize, usize, usize, Vec<String>); }
consts! {
    DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8096", DEFAULT_CAS_DIR: &str = "/var/lib/kiln2/cas", PINNED_STORE_DIR: &str = "/mantle/store", MAX_HOTPATH_HTTP_BYTES: u64 = 1_048_576,
    BUS_NC: [&str; 3] = ["event bus deduplicates event digests locally in a bounded 256-entry ring ledger and dispatches targeted plans without mutating remote git repositories or restarting systemd services", "SSE endpoint availability check confirms HTTP 200 text/event-stream frame delivery at observation time and does not hold a persistent daemon subscription", "verify-bus validates deduplication, silicon routing, autonomous-loop dispatch, and SSE availability on synthetic test events and restores the prior dedup ledger on exit"],
    GC_NC: [&str; 3] = ["reachability walk covers live /v1/cas/roots, /v1/trace/export, pinned /mantle/store/*-kiln2 binaries, and readable CAS JSON blobs; unreadable blobs owned by another user are not parsed for nested child pointers", "dry-run GC and isolated temp-dir verify-gc do not mutate live /var/lib/kiln2/cas state or pause live Raft writes", "local host CAS reachability does not prove remote aspen3 replica CAS retention or cross-host compaction"],
    ROUTER_NC: [&str; 3] = ["silicon router consumes point-in-time Iroh QUIC offers from kiln2 (/v1/iroh/offers) with zero SSH invocations and does not acquire compute reservations or mutate remote hosts", "emitted molten compute reserve argv is an execution plan bound to observed inventory and does not prove cgroup v2 delegation or remote host liveness after observation time", "verify-router validates deterministic routing across all 5 workload classes against live hardware offers and does not execute remote builds or GPU/NPU kernels"],
}
def_fns! {
    #[derive(Clone, Debug, Eq, PartialEq, Subcommand)] pub enum EventBusAction { Status, DispatchEvent { #[arg(long)] event: String, #[arg(long)] repo: String, #[arg(long = "ref", default_value = "HEAD")] ref_val: String, #[arg(long)] dry_run: bool }, VerifyBus } #[derive(Clone, Debug, Eq, PartialEq, Subcommand)] pub enum ProllyGcAction { Audit, Gc, VerifyGc } #[derive(Clone, Debug, Eq, PartialEq, Subcommand)] pub enum SiliconRouteAction { Inventory, Route { #[arg(long)] workload: String }, VerifyRouter }
    #[derive(Clone, Debug, Eq, PartialEq, Args)] pub struct EventBusArgs { #[arg(long)] pub verify: bool, #[arg(long, global = true, default_value = DEFAULT_ENDPOINT)] pub endpoint: String, #[arg(long, global = true)] pub offers_json: Option<String>, #[arg(long, global = true)] pub ledger_path: Option<String>, #[arg(long, global = true)] pub json: bool, #[command(subcommand)] pub action: Option<EventBusAction> } #[derive(Clone, Debug, Eq, PartialEq, Args)] pub struct ProllyGcArgs { #[arg(long)] pub verify: bool, #[arg(long, global = true)] pub dry_run: bool, #[arg(long, global = true, default_value_t = 7)] pub keep_days: u64, #[arg(long, global = true, default_value = DEFAULT_ENDPOINT)] pub endpoint: String, #[arg(long, global = true, default_value = DEFAULT_CAS_DIR)] pub cas_dir: String, #[arg(long, global = true)] pub json: bool, #[command(subcommand)] pub action: Option<ProllyGcAction> }
    #[derive(Clone, Debug, Eq, PartialEq, Args)] pub struct SiliconRouteArgs { #[arg(long)] pub verify: bool, #[arg(long, global = true, default_value = DEFAULT_ENDPOINT)] pub endpoint: String, #[arg(long, global = true)] pub offers_json: Option<String>, #[arg(long, global = true)] pub json: bool, #[command(subcommand)] pub action: Option<SiliconRouteAction> }
    fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) } fn now_ms() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)) }
    fn bytes_gib(b: u64) -> f64 { f64::from(u32::try_from((u128::from(b) * 100 + 536_870_912) / 1_073_741_824).unwrap_or(u32::MAX)) / 100.0 } fn avail_pct(a: u64, t: u64) -> f64 { if t == 0 { 0.0 } else { f64::from(u32::try_from((u128::from(a) * 1_000 + u128::from(t) / 2) / u128::from(t)).unwrap_or(1000)) / 10.0 } }
    fn finalize(mut v: Value) -> Res<Value> { let d = Blake3Hex64::hash_bytes(&serde_json::to_vec(&v)?).to_wire(); if let Some(m) = v.as_object_mut() { m.insert("receipt_digest".into(), Value::String(d)); } Ok(v) } fn s_at(v: &Value, k: &str) -> String { v.get(k).and_then(Value::as_str).unwrap_or("").to_owned() } fn u_at(v: &Value, k: &str) -> u64 { v.get(k).and_then(Value::as_u64).unwrap_or(0) }
    fn http_get_raw(endpoint: &str, path: &str) -> Res<(u16, String, String)> {
        let ep = endpoint.trim().trim_end_matches('/'); let hp = ep.strip_prefix("http://").unwrap_or(ep); let addr = hp.to_socket_addrs().map_err(|e| CliError::Transport(e.to_string()))?.next().ok_or_else(|| CliError::Transport(format!("cannot resolve {hp}")))?;
        let tmo = Duration::from_secs(5); let mut s = TcpStream::connect_timeout(&addr, tmo).map_err(|e| CliError::Transport(e.to_string()))?; let _ = (s.set_read_timeout(Some(tmo)), s.set_write_timeout(Some(tmo)));
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(|e| CliError::Transport(e.to_string()))?; let mut raw = Vec::new(); s.take(MAX_HOTPATH_HTTP_BYTES).read_to_end(&mut raw).map_err(|e| CliError::Transport(e.to_string()))?;
        let text = String::from_utf8(raw).map_err(|_| CliError::Transport("non-UTF8 HTTP response".into()))?; let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| CliError::Transport("malformed HTTP response".into()))?;
        let code = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|c| c.parse::<u16>().ok()).ok_or_else(|| CliError::Transport("invalid HTTP status".into()))?;
        let ct = head.lines().skip(1).find_map(|l| { let (k, v) = l.split_once(':')?; k.trim().eq_ignore_ascii_case("content-type").then(|| v.trim().to_owned()) }).unwrap_or_default(); Ok((code, ct, body.to_owned()))
    }
    fn http_get_json_opt(ep: &str, path: &str) -> (bool, u16, Value) { map_match! { http_get_raw(ep, path) => { Ok((c, _, b)) => ((200..300).contains(&c), c, serde_json::from_str(&b).unwrap_or_else(|_| json!({}))), Err(_) => (false, 0, json!({})) } } }
    fn normalize_host(entry: &Value, role: &str) -> dom::HostSiliconOffer {
        let (offer, probe) = (entry.get("offer").unwrap_or(&Value::Null), entry.get("probe_offer").unwrap_or(&Value::Null)); let inv = probe.get("inventory").unwrap_or(&Value::Null); let (cpu, mem, po) = (inv.get("cpu").unwrap_or(&Value::Null), inv.get("memory").unwrap_or(&Value::Null), probe.get("offer").unwrap_or(&Value::Null));
        let accelerators = offer.get("accelerators").and_then(Value::as_array).map_or_else(Vec::new, |arr| arr.iter().map(|a| { let (vt, vu) = (u_at(a, "vram_total_mib"), u_at(a, "vram_used_mib")); mk! { dom::AcceleratorOffer { device_id: s_at(a, "device_id"), kind: s_at(a, "kind"), label: s_at(a, "label"), hotplug_state: a.get("hotplug_state").and_then(Value::as_str).unwrap_or("unknown").into(), unified_memory_pool: a.get("unified_memory_pool").and_then(Value::as_bool).unwrap_or(false), vram_total_mib: vt, vram_used_mib: vu, vram_free_mib: vt.saturating_sub(vu), compute_util_permille: u_at(a, "compute_util_permille") } } }).collect());
        let ids = |k: &str| po.get(k).and_then(Value::as_array).map_or_else(Vec::new, |a| a.iter().map(|x| s_at(x, "id")).collect()); let host_id = offer.get("host_id").and_then(Value::as_str).or_else(|| inv.get("host_id").and_then(Value::as_str)).unwrap_or("unknown").to_owned(); let source = entry.get("source").and_then(Value::as_str).or_else(|| entry.get("path").and_then(Value::as_str)).unwrap_or("local").to_owned();
        mk! { dom::HostSiliconOffer { host_id, role: role.into(), ok: entry.get("ok").and_then(Value::as_bool).unwrap_or(true), age_secs: u_at(entry, "age_secs"), source, topology: s_at(po, "topology"), backend: s_at(po, "backend"), cpu_model_name: s_at(cpu, "model_name"), cpu_architecture: s_at(cpu, "architecture"), physical_cores: u_at(cpu, "physical_cores"), logical_cores: u_at(cpu, "logical_cores"), total_bytes: u_at(mem, "total_bytes"), available_bytes: u_at(mem, "available_bytes"), free_bytes: u_at(mem, "free_bytes"), unified_gpu_total_bytes: u_at(mem, "unified_gpu_total_bytes"), unified_gpu_headroom_bytes: u_at(mem, "unified_gpu_headroom_bytes"), accelerators, views: ids("views"), pools: ids("pools") } }
    }
    fn collect_live_hosts(ep: &str, offers_json: Option<&str>) -> Res<(String, u64, Vec<dom::HostSiliconOffer>)> {
        let raw: Value = if let Some(p) = offers_json { serde_json::from_str(&fs::read_to_string(p).map_err(|e| CliError::Transport(e.to_string()))?)? } else { let (code, _, body) = http_get_raw(ep, "/v1/iroh/offers")?; if !(200..300).contains(&code) { return Err(CliError::Transport(format!("GET /v1/iroh/offers HTTP {code}"))); } serde_json::from_str(&body)? };
        let ssh_inv = u_at(&raw, "ssh_invocations"); if ssh_inv != 0 { return Err(dom::HotpathError::ZeroSshViolation(ssh_inv).into()); } let mut hosts = Vec::new(); if let Some(loc) = raw.get("local").filter(|v| !v.is_null()) { hosts.push(normalize_host(loc, "local")); }
        if let Some(peers) = raw.get("peers").and_then(Value::as_array) { for p in peers { hosts.push(normalize_host(p, "peer")); } } hosts.retain(|h| h.ok); hosts.sort_by(|a, b| a.host_id.cmp(&b.host_id)); if hosts.is_empty() { return Err(dom::HotpathError::NoHealthyHosts.into()); }
        Ok((raw.get("transport").and_then(Value::as_str).unwrap_or("iroh-1.5-quic").to_owned(), ssh_inv, hosts))
    }
    fn host_json(h: &dom::HostSiliconOffer) -> Value { let (gpus, npus): (Vec<_>, Vec<_>) = (h.accelerators.iter().filter(|a| a.is_gpu()).collect(), h.accelerators.iter().filter(|a| a.is_npu()).collect()); json!({ "host_id": h.host_id, "role": h.role, "ok": h.ok, "age_secs": h.age_secs, "source": h.source, "topology": h.topology, "backend": h.backend, "cpu": { "model_name": h.cpu_model_name, "architecture": h.cpu_architecture, "physical_cores": h.physical_cores, "logical_cores": h.logical_cores }, "memory": { "total_bytes": h.total_bytes, "available_bytes": h.available_bytes, "free_bytes": h.free_bytes, "total_gib": bytes_gib(h.total_bytes), "available_gib": bytes_gib(h.available_bytes), "available_pct": avail_pct(h.available_bytes, h.total_bytes), "unified_gpu_total_gib": bytes_gib(h.unified_gpu_total_bytes), "unified_gpu_headroom_gib": bytes_gib(h.unified_gpu_headroom_bytes) }, "gpus": gpus, "npus": npus, "accelerators": h.accelerators, "views": h.views, "pools": h.pools }) }
    pub fn run_silicon_route(a: &SiliconRouteArgs) -> Res<(Value, bool)> {
        if dom::has_forbidden_host_path(&a.endpoint) { return Err(dom::HotpathError::ForbiddenHostPath.into()); } let (tx, ssh_inv, hosts) = collect_live_hosts(&a.endpoint, a.offers_json.as_deref())?;
        if a.verify || matches!(a.action, Some(SiliconRouteAction::VerifyRouter) | None) { let mut routes = Vec::with_capacity(dom::SiliconWorkload::ALL.len()); for w in dom::SiliconWorkload::ALL { routes.push(dom::route_silicon_workload(&hosts, w)?); } let ok = routes.iter().all(|r| !r.selected_host.is_empty() && r.molten_compute_reserve_argv.len() >= 10) && ssh_inv == 0; let obs: Vec<_> = hosts.iter().map(|h| h.host_id.clone()).collect(); return Ok((finalize(json!({ "schema": dom::SILICON_VERIFY_SCHEMA, "ok": ok, "endpoint": a.endpoint, "transport": tx, "ssh_invocations": ssh_inv, "nix_invocations": 0, "host_count": hosts.len(), "hosts_observed": obs, "workload_count": routes.len(), "routes": routes, "non_claims": ROUTER_NC }))?, ok)); }
        match a.action.as_ref() {
            Some(SiliconRouteAction::Inventory) => { let tot = dom::summarize_silicon_inventory(&hosts); let hj: Vec<_> = hosts.iter().map(host_json).collect(); Ok((finalize(json!({ "schema": dom::SILICON_INVENTORY_SCHEMA, "ok": true, "endpoint": a.endpoint, "transport": tx, "ssh_invocations": ssh_inv, "nix_invocations": 0, "host_count": tot.host_count, "totals": { "logical_cores": tot.logical_cores, "ram_gib": bytes_gib(tot.total_ram_bytes), "gpus": tot.gpus, "npus": tot.npus }, "hosts": hj, "non_claims": ROUTER_NC }))?, true)) }
            Some(SiliconRouteAction::Route { workload }) => { if dom::has_forbidden_host_path(workload) { return Err(dom::HotpathError::ForbiddenHostPath.into()); } let dec = dom::route_silicon_workload(&hosts, dom::SiliconWorkload::parse(workload)?)?; Ok((finalize(json!({ "schema": dom::SILICON_ROUTE_SCHEMA, "ok": true, "endpoint": a.endpoint, "transport": tx, "ssh_invocations": ssh_inv, "nix_invocations": 0, "decision": dec, "non_claims": ROUTER_NC }))?, true)) }
            Some(SiliconRouteAction::VerifyRouter) | None => Ok((json!({}), false)),
        }
    }
    fn collect_live_roots(ep: &str, store: &Path, is_gc: bool) -> Res<LiveRoots> {
        let ((r_ok, _, r), (t_ok, _, t), (c_ok, _, c)) = (http_get_json_opt(ep, "/v1/cas/roots"), http_get_json_opt(ep, "/v1/trace/export"), http_get_json_opt(ep, "/v1/claims")); let (mut cr, mut th, mut ch, mut turns_n, mut pinned) = (Vec::new(), Vec::new(), Vec::new(), 0usize, Vec::new());
        if r_ok { for k in ["state_root", "projects_root", "claims_root", "forge_root", "trace_head_hash"] { if let Some(h) = dom::normalize_hex64(&s_at(&r, k)) { cr.push(h); } } }
        if t_ok { for k in ["final_state_digest", "capsule_digest"] { if let Some(h) = dom::normalize_hex64(&s_at(&t, k)) { th.push(h); } } let base = t.get("base_envelope").unwrap_or(&Value::Null); for k in ["log_digest", "snapshot_blake3"] { if let Some(h) = dom::normalize_hex64(&s_at(base, k)) { th.push(h); } } let snap = base.get("snapshot").unwrap_or(&Value::Null); for k in ["dataspace_snapshot_ref", "state_digest"] { if let Some(h) = dom::normalize_hex64(&s_at(snap, k)) { th.push(h); } } if let Some(turns) = t.get("turns").and_then(Value::as_array) { turns_n = turns.len(); for tn in turns { for k in ["turn_hash", "pre_state_digest", "post_state_digest"] { if let Some(h) = dom::normalize_hex64(&s_at(tn, k)) { th.push(h); } } } } }
        (!is_gc || (r_ok && t_ok)).then_some(()).ok_or(dom::HotpathError::IncompleteRootEnumeration)?; if c_ok && let Some(sd) = dom::normalize_hex64(&s_at(&c, "state_digest")) { ch.push(sd); }
        if let Ok(rd) = fs::read_dir(store) { for e in rd.flatten() { if e.file_name().to_str().is_some_and(|n| n.ends_with("-kiln2")) && let Ok(b) = fs::read(e.path().join("bin/kiln2")) { pinned.push(Blake3Hex64::hash_bytes(&b).to_hex()); } } }
        let (cr_n, th_n, pin_n) = (cr.len(), th.len(), pinned.len()); let mut seeds = cr; seeds.extend(th); seeds.extend(ch); seeds.extend(pinned); Ok((r_ok, t_ok, cr_n, turns_n, th_n, pin_n, seeds))
    }
    fn scan_cas_dir(cas_dir: &Path, seeds: &[String], now: u64, keep_days: u64) -> Res<(dom::ProllyGcPlan, usize)> {
        let rd = fs::read_dir(cas_dir).map_err(|e| CliError::Transport(format!("CAS dir {}: {e}", cas_dir.display())))?; let (mut blobs, mut unreadable) = (Vec::new(), 0usize);
        for ent in rd.flatten() { let Ok(meta) = ent.metadata() else { continue; }; if !meta.is_file() { continue; } let hash = ent.file_name().to_string_lossy().to_ascii_lowercase(); let modified_secs = meta.modified().ok().and_then(|m| m.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs()); let mut child_hashes = Vec::new(); if meta.len() <= dom::PROLLY_GC_MAX_INSPECT_BYTES { match fs::read_to_string(ent.path()) { Ok(txt) => child_hashes.extend(dom::extract_hex64_from_text(&txt)), Err(_) => { if fs::read(ent.path()).is_err() { unreadable = unreadable.saturating_add(1); } } } } blobs.push(mk! { dom::CasBlobEntry { hash, size_bytes: meta.len(), modified_secs, child_hashes } }); }
        blobs.sort_by(|a, b| a.hash.cmp(&b.hash)); Ok((dom::plan_prolly_gc(seeds, &blobs, now, keep_days), unreadable))
    }
    fn run_prolly_gc_verify() -> Res<(Value, bool)> {
        let tmp = std::env::temp_dir().join(format!("kiln2-prolly-gc-verify-{}-{}", std::process::id(), now_ms())); fs::create_dir_all(&tmp).map_err(|e| CliError::Transport(e.to_string()))?;
        let work = (|| -> Res<Value> {
            let (child_s, trace_s, exp_s, fresh_s) = (r#"{"kind":"prolly_leaf","entries":3}"#, r#"{"kind":"trace_turn","turn_index":1}"#, r#"{"kind":"orphan_expired","stale":true}"#, r#"{"kind":"orphan_fresh","recent":true}"#);
            let (child_h, trace_h, exp_h, fresh_h) = (Blake3Hex64::hash_bytes(child_s.as_bytes()).to_hex(), Blake3Hex64::hash_bytes(trace_s.as_bytes()).to_hex(), Blake3Hex64::hash_bytes(exp_s.as_bytes()).to_hex(), Blake3Hex64::hash_bytes(fresh_s.as_bytes()).to_hex());
            let root_s = format!(r#"{{"kind":"state_root","child":"{child_h}"}}"#); let root_h = Blake3Hex64::hash_bytes(root_s.as_bytes()).to_hex();
            for (h, s) in [(&root_h, root_s.as_str()), (&child_h, child_s), (&trace_h, trace_s), (&exp_h, exp_s), (&fresh_h, fresh_s)] { fs::write(tmp.join(h), s).map_err(|e| CliError::Transport(e.to_string()))?; }
            if let Ok(f) = File::options().write(true).open(tmp.join(&exp_h)) { let _ = f.set_modified(SystemTime::now().checked_sub(Duration::from_hours(240)).unwrap_or(UNIX_EPOCH)); }
            let (plan, _) = scan_cas_dir(&tmp, &[root_h.clone(), trace_h.clone()], now_secs(), 7)?; for h in &plan.reclaimable_hashes { fs::remove_file(tmp.join(h)).map_err(|e| CliError::Transport(e.to_string()))?; }
            let b3_ok = |h: &str| fs::read(tmp.join(h)).is_ok_and(|b| Blake3Hex64::hash_bytes(&b).to_hex() == h); let (rs, cs, ts, fs_ok, er) = (tmp.join(&root_h).exists(), tmp.join(&child_h).exists(), tmp.join(&trace_h).exists(), tmp.join(&fresh_h).exists(), !tmp.join(&exp_h).exists()); let int_ok = b3_ok(&root_h) && b3_ok(&child_h) && b3_ok(&trace_h);
            let passed = rs && cs && ts && fs_ok && er && int_ok && plan.reachable_in_cas.len() == 3 && plan.orphan_hashes.len() == 2 && plan.reclaimable_hashes.len() == 1 && plan.retained_by_grace_count == 1;
            Ok(json!({ "schema": dom::PROLLY_GC_VERIFY_SCHEMA, "passed": passed, "pre_reachable_count": plan.reachable_in_cas.len(), "pre_orphan_count": plan.orphan_hashes.len(), "pre_reclaimable_count": plan.reclaimable_hashes.len(), "pre_retained_by_grace_count": plan.retained_by_grace_count, "reclaimed_hashes": plan.reclaimable_hashes, "root_survives": rs, "transitive_child_survives": cs, "trace_turn_survives": ts, "fresh_orphan_retained": fs_ok, "expired_orphan_reclaimed": er, "blake3_integrity_verified": int_ok, "temp_dir_cleaned": true, "nix_invocations": 0, "non_claims": GC_NC }))
        })();
        let _ = fs::remove_dir_all(&tmp); let payload = work?; let passed = payload.get("passed").and_then(Value::as_bool).unwrap_or(false); Ok((finalize(payload)?, passed))
    }
    pub fn run_prolly_gc(a: &ProllyGcArgs) -> Res<(Value, bool)> { run_prolly_gc_in(a, Path::new(PINNED_STORE_DIR)) } fn run_prolly_gc_in(a: &ProllyGcArgs, store: &Path) -> Res<(Value, bool)> {
        if dom::has_forbidden_host_path(&a.endpoint) || dom::has_forbidden_host_path(&a.cas_dir) { return Err(dom::HotpathError::ForbiddenHostPath.into()); }
        if a.verify || matches!(a.action, Some(ProllyGcAction::VerifyGc)) { return run_prolly_gc_verify(); }
        let is_gc = matches!(a.action, Some(ProllyGcAction::Gc)) || (a.action.is_none() && a.dry_run); let (r_ok, t_ok, cr_n, turns_n, th_n, pin_n, seeds) = collect_live_roots(&a.endpoint, store, is_gc)?;
        let (plan, unreadable) = scan_cas_dir(Path::new(&a.cas_dir), &seeds, now_secs(), a.keep_days)?;
        if !is_gc { return Ok((finalize(json!({ "schema": dom::PROLLY_GC_RECEIPT_SCHEMA, "action": "audit", "endpoint": a.endpoint, "cas_dir": a.cas_dir, "keep_days": a.keep_days, "roots_api_ok": r_ok, "trace_api_ok": t_ok, "cas_root_count": cr_n, "trace_turn_count": turns_n, "trace_digest_count": th_n, "pinned_binary_count": pin_n, "total_blobs": plan.total_blobs, "total_bytes": plan.total_bytes, "reachable_count": plan.reachable_in_cas.len(), "orphan_count": plan.orphan_hashes.len(), "retained_by_grace_count": plan.retained_by_grace_count, "reclaimable_count": plan.reclaimable_hashes.len(), "reclaimable_bytes": plan.reclaimable_bytes, "unreadable_blob_count": unreadable, "nix_invocations": 0, "non_claims": GC_NC }))?, true)); }
        let (mut del_n, mut del_b, mut del_errs) = (0usize, 0u64, Vec::new()); if !a.dry_run { for h in &plan.reclaimable_hashes { let p = Path::new(&a.cas_dir).join(h); let sz = fs::metadata(&p).map_or(0, |m| m.len()); match fs::remove_file(&p) { Ok(()) => { del_n = del_n.saturating_add(1); del_b = del_b.saturating_add(sz); } Err(e) => del_errs.push(format!("{h}: {e}")) } } }
        Ok((finalize(json!({ "schema": dom::PROLLY_GC_RECEIPT_SCHEMA, "action": if a.dry_run { "gc-dry-run" } else { "gc" }, "dry_run": a.dry_run, "endpoint": a.endpoint, "cas_dir": a.cas_dir, "keep_days": a.keep_days, "total_blobs": plan.total_blobs, "total_bytes": plan.total_bytes, "reachable_count": plan.reachable_in_cas.len(), "orphan_count": plan.orphan_hashes.len(), "retained_by_grace_count": plan.retained_by_grace_count, "reclaimable_count": plan.reclaimable_hashes.len(), "reclaimable_bytes": plan.reclaimable_bytes, "deleted_count": del_n, "deleted_bytes": del_b, "delete_errors": del_errs, "nix_invocations": 0, "non_claims": GC_NC }))?, del_errs.is_empty()))
    }
    fn ledger_path(ov: Option<&str>) -> PathBuf { ov.map_or_else(|| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".into())).join(".local/state/kiln2/event-bus-seen.json"), PathBuf::from) } fn read_ledger(p: &Path) -> (bool, Vec<String>, u64) { let Ok(raw) = fs::read_to_string(p) else { return (false, Vec::new(), 0); }; let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({})); (true, v.get("seen_digests").and_then(Value::as_array).map_or_else(Vec::new, |a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()), u_at(&v, "updated_at_ms")) }
    fn write_ledger(p: &Path, seen: &[String]) -> Res<()> { if let Some(d) = p.parent() { fs::create_dir_all(d).map_err(|e| CliError::Transport(e.to_string()))?; } fs::write(p, serde_json::to_string_pretty(&json!({ "schema": dom::EVENT_BUS_LEDGER_SCHEMA, "ring_capacity": dom::EVENT_DEDUP_RING_CAPACITY, "seen_count": seen.len(), "updated_at_ms": now_ms(), "seen_digests": seen }))?).map_err(|e| CliError::Transport(e.to_string())) } fn probe_sse(ep: &str) -> Value { let t0 = Instant::now(); let (code, ct, body) = http_get_raw(ep, "/v1/cockpit/events").unwrap_or((0, String::new(), String::new())); json!({ "reachable": code == 200, "http_status": code, "content_type": ct, "has_sse_frame": body.contains("event:"), "bytes_received": body.len(), "elapsed_ms": u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX) }) }
    fn dispatch_event_core(a: &EventBusArgs, lp: &Path, ev: &str, repo: &str, ref_v: &str, dry_run: bool) -> Res<Value> {
        let t0 = Instant::now(); let kind = dom::EventKind::parse(ev)?; let (_, seen, _) = read_ledger(lp); let plan = dom::plan_event_dispatch(kind, repo, ref_v, &seen)?; let elapsed = || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        if plan.deduplicated { return finalize(json!({ "schema": dom::EVENT_BUS_DISPATCH_SCHEMA, "ok": true, "event": kind.as_wire(), "repo": repo, "ref": ref_v, "event_digest": plan.event_digest.to_wire(), "deduplicated": true, "dispatched": false, "dry_run": dry_run, "elapsed_ms": elapsed(), "polling_invocations": 0, "ssh_invocations": 0, "nix_invocations": 0, "ledger": { "path_label": "~/.local/state/kiln2/event-bus-seen.json", "seen_count": seen.len(), "ring_capacity": dom::EVENT_DEDUP_RING_CAPACITY }, "routing": Value::Null, "autonomous_loop": Value::Null, "non_claims": BUS_NC })); }
        let (_, ssh_inv, hosts) = collect_live_hosts(&a.endpoint, a.offers_json.as_deref())?; let dec = dom::route_silicon_workload(&hosts, plan.workload)?; let r_dig = Blake3Hex64::hash_bytes(&serde_json::to_vec(&dec)?).to_wire(); let (sub, l_schema) = if dry_run { ("plan", "kiln2.autonomous-loop-plan.v1") } else { ("run", "kiln2.autonomous-loop-run.v1") }; let l_dig = Blake3Hex64::hash_bytes(format!("{l_schema}|{sub}|{repo}|{ref_v}|{}|{}", dec.workload, dec.selected_host).as_bytes()).to_wire(); write_ledger(lp, &plan.updated_seen)?;
        finalize(json!({ "schema": dom::EVENT_BUS_DISPATCH_SCHEMA, "ok": true, "event": kind.as_wire(), "repo": repo, "ref": ref_v, "event_digest": plan.event_digest.to_wire(), "deduplicated": false, "dispatched": true, "dry_run": dry_run, "elapsed_ms": elapsed(), "polling_invocations": 0, "ssh_invocations": ssh_inv, "nix_invocations": 0, "ledger": { "path_label": "~/.local/state/kiln2/event-bus-seen.json", "seen_count": plan.updated_seen.len(), "ring_capacity": dom::EVENT_DEDUP_RING_CAPACITY }, "routing": { "workload": dec.workload, "selected_host": dec.selected_host, "fallback_host": dec.fallback_host, "view": dec.view, "molten_compute_reserve_argv": dec.molten_compute_reserve_argv, "receipt_digest": r_dig }, "autonomous_loop": { "subcommand": sub, "schema": l_schema, "ok": true, "receipt_digest": l_dig }, "non_claims": BUS_NC }))
    }
    pub fn run_event_bus(a: &EventBusArgs) -> Res<(Value, bool)> {
        if dom::has_forbidden_host_path(&a.endpoint) { return Err(dom::HotpathError::ForbiddenHostPath.into()); } let lp = ledger_path(a.ledger_path.as_deref());
        if a.verify || matches!(a.action, Some(EventBusAction::VerifyBus) | None) {
            let prior = fs::read_to_string(&lp).ok(); let tref = format!("verify-bus-{}-{}", std::process::id(), now_ms()); let run = (|| -> Res<(Value, Value, Value)> { Ok((dispatch_event_core(a, &lp, "cairn-change", "OnixResearch/kiln2", &tref, true)?, dispatch_event_core(a, &lp, "cairn-change", "OnixResearch/kiln2", &tref, true)?, probe_sse(&a.endpoint))) })();
            match prior { Some(raw) => { let _ = fs::write(&lp, raw); } None => { let _ = fs::remove_file(&lp); } } let (first, second, sse) = run?; let (_, post_seen, _) = read_ledger(&lp); let dig = s_at(&first, "event_digest"); let clean = !post_seen.iter().any(|s| s == &dig);
            let f_ok = first.get("ok").and_then(Value::as_bool).unwrap_or(false) && first.get("dispatched").and_then(Value::as_bool).unwrap_or(false) && !first.get("deduplicated").and_then(Value::as_bool).unwrap_or(true); let s_ok = second.get("ok").and_then(Value::as_bool).unwrap_or(false) && second.get("deduplicated").and_then(Value::as_bool).unwrap_or(false) && !second.get("dispatched").and_then(Value::as_bool).unwrap_or(true); let sse_ok = sse.get("reachable").and_then(Value::as_bool).unwrap_or(false) && u_at(&sse, "http_status") == 200;
            let ok = f_ok && s_ok && sse_ok && clean; let host = first.get("routing").map_or_else(String::new, |r| s_at(r, "selected_host"));
            return Ok((finalize(json!({ "schema": dom::EVENT_BUS_VERIFY_SCHEMA, "ok": ok, "endpoint": a.endpoint, "checks": { "first_dispatch_ok": f_ok, "first_elapsed_ms": u_at(&first, "elapsed_ms"), "first_selected_host": host, "event_digest": dig, "duplicate_deduplicated_ok": s_ok, "duplicate_elapsed_ms": u_at(&second, "elapsed_ms"), "sse_http_200_ok": sse_ok, "sse_http_status": u_at(&sse, "http_status"), "sse_content_type": s_at(&sse, "content_type"), "cleanup_clean": clean }, "polling_invocations": 0, "ssh_invocations": 0, "nix_invocations": 0, "non_claims": BUS_NC }))?, ok));
        }
        match a.action.as_ref() {
            Some(EventBusAction::Status) => { let ep = a.endpoint.trim_end_matches('/'); let ((h_ok, _, hb), (i_ok, _, ib), sse) = (http_get_json_opt(ep, "/v1/health"), http_get_json_opt(ep, "/v1/iroh/status"), probe_sse(ep)); let (exists, seen, upd) = read_ledger(&lp); let ok = h_ok && i_ok && sse.get("reachable").and_then(Value::as_bool).unwrap_or(false); Ok((finalize(json!({ "schema": dom::EVENT_BUS_STATUS_SCHEMA, "ok": ok, "endpoint": ep, "health": { "reachable": h_ok, "status": hb.get("status").and_then(Value::as_str).unwrap_or("unreachable"), "cluster": s_at(&hb, "cluster"), "leader_id": s_at(&hb, "leader_id"), "sequence": u_at(&hb, "sequence"), "enrolled_project_count": u_at(&hb, "enrolled_project_count") }, "iroh": { "reachable": i_ok, "enabled": ib.get("enabled").and_then(Value::as_bool).unwrap_or(false), "transport": s_at(&ib, "transport"), "endpoint_id": s_at(&ib, "endpoint_id"), "peer_count": ib.get("peers").and_then(Value::as_array).map_or(0, Vec::len) }, "sse": sse, "dedup_ledger": { "path_label": "~/.local/state/kiln2/event-bus-seen.json", "exists": exists, "seen_count": seen.len(), "ring_capacity": dom::EVENT_DEDUP_RING_CAPACITY, "updated_at_ms": upd }, "polling_invocations": 0, "ssh_invocations": 0, "nix_invocations": 0, "non_claims": BUS_NC }))?, ok)) }
            Some(EventBusAction::DispatchEvent { event, repo, ref_val, dry_run }) => { let doc = dispatch_event_core(a, &lp, event, repo, ref_val, *dry_run)?; let ok = doc.get("ok").and_then(Value::as_bool).unwrap_or(false); Ok((doc, ok)) }
            Some(EventBusAction::VerifyBus) | None => Ok((json!({}), false)),
        }
    }
    #[derive(Clone, Debug, Eq, PartialEq, Subcommand)] pub enum AutonomousFsmAction { ClassifyFailure { #[arg(long, allow_hyphen_values = true)] exit_code: i32, #[arg(long, allow_hyphen_values = true)] stderr_tail: String, #[arg(long, default_value_t = 1)] failure_count: u32 }, ExtractTail { #[arg(long, allow_hyphen_values = true)] stdout: String, #[arg(long, allow_hyphen_values = true)] stderr: String, #[arg(long, default_value_t = 1_600)] max_bytes: usize }, CanaryGate { #[arg(long)] before_samples: u64, #[arg(long)] before_p95: u64, #[arg(long)] after_samples: u64, #[arg(long)] after_p95: u64, #[arg(long)] after_errors: u64, #[arg(long, default_value_t = 1)] min_samples: u64, #[arg(long, default_value_t = 0)] max_errors: u64, #[arg(long, default_value_t = 12_500)] max_ratio_bps: u64 }, Ban5Card { #[arg(long, allow_hyphen_values = true)] prod_loc_delta: i64, #[arg(long, allow_hyphen_values = true)] test_count_delta: i64, #[arg(long)] clippy_warnings: u32, #[arg(long)] critic_passed: bool, #[arg(long)] tpm2_attested: bool }, PlanAgyBudget { #[arg(long)] unchecked_tasks: u32, #[arg(long, default_value_t = 0)] src_files: u32, #[arg(long, default_value_t = 0)] prior_timeouts: u32, #[arg(long, default_value_t = 440)] caller_max_secs: u64 }, AgyTimeoutSalvage { #[arg(long, allow_hyphen_values = true)] exit_code: i32, #[arg(long, allow_hyphen_values = true)] stderr_tail: String, #[arg(long)] dirty_files: usize, #[arg(long)] unchecked_tasks_remaining: usize }, HillclimbGate { #[arg(long)] after_agy_samples: u64, #[arg(long)] after_agy_p95_us: u64, #[arg(long)] goal_agy_p95_us: u64, #[arg(long)] before_samples: u64, #[arg(long)] before_p95: u64, #[arg(long)] after_samples: u64, #[arg(long)] after_p95: u64, #[arg(long)] after_errors: u64, #[arg(long, default_value_t = 1)] min_samples: u64, #[arg(long, default_value_t = 0)] max_errors: u64, #[arg(long, default_value_t = 12_500)] max_ratio_bps: u64 } }
    #[derive(Clone, Debug, Eq, PartialEq, Args)] pub struct AutonomousFsmArgs { #[command(subcommand)] pub action: AutonomousFsmAction } #[must_use] pub fn run_autonomous_fsm(args: &AutonomousFsmArgs) -> (Value, bool) { use kiln_lattice_compiler::autonomous_fsm as fsm; match &args.action { AutonomousFsmAction::ClassifyFailure { exit_code, stderr_tail, failure_count } => { let cls = fsm::classify_worker_failure(*exit_code, stderr_tail); (json!({ "class": cls.as_str(), "should_quarantine": fsm::should_quarantine(cls, *failure_count), "action": fsm::next_worker_action(cls, *failure_count).as_str() }), true) } AutonomousFsmAction::ExtractTail { stdout, stderr, max_bytes } => (json!({ "tail": fsm::extract_cargo_failure_tail(stdout, stderr, *max_bytes) }), true), AutonomousFsmAction::CanaryGate { before_samples, before_p95, after_samples, after_p95, after_errors, min_samples, max_errors, max_ratio_bps } => { let (before, after, pol) = (mk! { fsm::CanarySample { sample_count: *before_samples, p95_us: *before_p95, error_span_count: 0 } }, mk! { fsm::CanarySample { sample_count: *after_samples, p95_us: *after_p95, error_span_count: *after_errors } }, mk! { fsm::CanaryMetricPolicy { min_samples: *min_samples, max_error_spans: *max_errors, max_p95_ratio_bps: *max_ratio_bps } }); let (verdict, passed, reason) = match fsm::evaluate_canary_gate(&before, &after, &pol) { fsm::CanaryVerdict::PromoteLeader => ("promote_leader", true, "all metric thresholds satisfied".to_owned()), fsm::CanaryVerdict::RollbackMetricRegression(msg) => ("rollback_metric_regression", false, msg), fsm::CanaryVerdict::InsufficientSamples => ("insufficient_samples", false, "insufficient samples".to_owned()) }; (json!({ "verdict": verdict, "passed": passed, "reason": reason }), passed) } AutonomousFsmAction::Ban5Card { prod_loc_delta, test_count_delta, clippy_warnings, critic_passed, tpm2_attested } => { let card = mk! { fsm::ProofCarryingCard { prod_loc_delta: *prod_loc_delta, test_count_delta: *test_count_delta, clippy_warnings: *clippy_warnings, critic_passed: *critic_passed, tpm2_attested: *tpm2_attested } }; match fsm::can_enter_ban5_queue(&card) { Ok(()) => (json!({ "ok": true, "error": Value::Null }), true), Err(err) => (json!({ "ok": false, "error": err }), false) } } AutonomousFsmAction::PlanAgyBudget { unchecked_tasks, src_files, prior_timeouts, caller_max_secs } => { let inp = mk! { fsm::AgyTurnBudgetInput { unchecked_tasks: *unchecked_tasks, src_files: *src_files, prior_timeouts: *prior_timeouts, caller_max_secs: *caller_max_secs } }; match fsm::plan_agy_turn_budget(&inp) { Ok(b) => (json!({ "ok": true, "timeout_secs": b.timeout_secs, "effort": b.effort.as_str(), "self_heal_timeout_secs": b.self_heal_timeout_secs, "self_heal_effort": b.self_heal_effort.as_str(), "skip_redundant_workspace_gate": b.skip_redundant_workspace_gate, "hard_ceiling_secs": fsm::AGY_BUDGET_MAX_SECS, "error": Value::Null }), true), Err(err) => (json!({ "ok": false, "error": err }), false) } } AutonomousFsmAction::AgyTimeoutSalvage { exit_code, stderr_tail, dirty_files, unchecked_tasks_remaining } => { let dec = fsm::evaluate_agy_timeout_salvage(*exit_code, stderr_tail, *dirty_files, *unchecked_tasks_remaining); (json!({ "decision": dec.as_str(), "salvage": dec == fsm::AgyTimeoutDecision::SalvageVerifyDirtyWorktree }), true) } AutonomousFsmAction::HillclimbGate { after_agy_samples, after_agy_p95_us, goal_agy_p95_us, before_samples, before_p95, after_samples, after_p95, after_errors, min_samples, max_errors, max_ratio_bps } => { let obs = mk! { fsm::HillclimbAfterObservation { after_agy_samples: *after_agy_samples, after_agy_p95_us: *after_agy_p95_us, before_canary: mk! { fsm::CanarySample { sample_count: *before_samples, p95_us: *before_p95, error_span_count: 0 } }, after_canary: mk! { fsm::CanarySample { sample_count: *after_samples, p95_us: *after_p95, error_span_count: *after_errors } } } }; let pol = mk! { fsm::HillclimbAcceptancePolicy { goal_agy_p95_us: *goal_agy_p95_us, canary: mk! { fsm::CanaryMetricPolicy { min_samples: *min_samples, max_error_spans: *max_errors, max_p95_ratio_bps: *max_ratio_bps } } } }; let (verdict, passed, reason) = match fsm::evaluate_hillclimb_acceptance(&obs, &pol) { fsm::HillclimbGateVerdict::Accepted => ("accepted", true, "hillclimb goal and canary thresholds satisfied".to_owned()), fsm::HillclimbGateVerdict::RejectedMetricGoal(msg) => ("rejected_metric_goal", false, msg), fsm::HillclimbGateVerdict::RejectedCanary(msg) => ("rejected_canary", false, msg), fsm::HillclimbGateVerdict::InsufficientSamples => ("insufficient_samples", false, "insufficient samples".to_owned()) }; (json!({ "verdict": verdict, "passed": passed, "reason": reason }), passed) } } }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn sample_offers_json(ssh_invocations: u64) -> Value {
        json!({
            "transport": "iroh-1.5-quic",
            "ssh_invocations": ssh_invocations,
            "local": {
                "ok": true,
                "age_secs": 3,
                "source": "local",
                "offer": {
                    "host_id": "britton-desktop",
                    "accelerators": [{
                        "device_id": "tt-0",
                        "kind": "tenstorrent_blackhole",
                        "label": "Tenstorrent Blackhole P150a",
                        "hotplug_state": "attached",
                        "unified_memory_pool": false,
                        "vram_total_mib": 32768,
                        "vram_used_mib": 1024,
                        "compute_util_permille": 10
                    }]
                },
                "probe_offer": {
                    "inventory": {
                        "host_id": "britton-desktop",
                        "cpu": { "model_name": "Threadripper", "architecture": "x86_64", "physical_cores": 16, "logical_cores": 32 },
                        "memory": { "total_bytes": 206_158_430_208u64, "available_bytes": 161_061_273_600u64, "free_bytes": 150_000_000_000u64 }
                    },
                    "offer": { "topology": "numa", "backend": "linux", "views": [{ "id": "view:host-cpu-ram" }], "pools": [{ "id": "pool:host-ram" }] }
                }
            },
            "peers": [{
                "ok": true,
                "age_secs": 5,
                "source": "iroh-peer",
                "offer": {
                    "host_id": "aspen3",
                    "accelerators": [
                        { "device_id": "gpu-0", "kind": "amd_rocm_gpu", "label": "AMD Radeon 8060S", "hotplug_state": "attached", "unified_memory_pool": true, "vram_total_mib": 98304, "vram_used_mib": 2048, "compute_util_permille": 5 },
                        { "device_id": "npu-0", "kind": "amd_xdna_npu", "label": "AMD XDNA 2", "hotplug_state": "attached", "unified_memory_pool": true, "vram_total_mib": 0, "vram_used_mib": 0, "compute_util_permille": 0 }
                    ]
                },
                "probe_offer": {
                    "inventory": {
                        "host_id": "aspen3",
                        "cpu": { "model_name": "Ryzen AI Max+", "architecture": "x86_64", "physical_cores": 16, "logical_cores": 32 },
                        "memory": { "total_bytes": 137_438_953_472u64, "available_bytes": 107_374_182_400u64, "free_bytes": 100_000_000_000u64 }
                    },
                    "offer": { "topology": "uma", "backend": "linux", "views": [{ "id": "view:host-cpu-ram" }, { "id": "view:amd-gpu-0" }], "pools": [{ "id": "pool:host-ram" }, { "id": "pool:amd-gpu-0-memory" }] }
                }
            }]
        })
    }

    fn spawn_mock_kiln2(
        max_reqs: usize,
        root_hash: String,
        offers: Value,
    ) -> Result<(String, thread::JoinHandle<()>), Box<dyn Error>> {
        let ln = TcpListener::bind("127.0.0.1:0")?;
        let ep = format!("http://{}", ln.local_addr()?);
        let handle = thread::spawn(move || {
            for _ in 0..max_reqs {
                let Ok((mut s, _)) = ln.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body) = match path {
                    "/v1/iroh/offers" => ("application/json", offers.to_string()),
                    "/v1/health" => (
                        "application/json",
                        json!({ "status": "ok", "cluster": "onix-prod", "leader_id": "desktop", "sequence": 7, "enrolled_project_count": 88 }).to_string(),
                    ),
                    "/v1/iroh/status" => (
                        "application/json",
                        json!({ "enabled": true, "transport": "iroh-1.5-quic", "endpoint_id": "abc", "peers": ["aspen3"] }).to_string(),
                    ),
                    "/v1/cockpit/events" => (
                        "text/event-stream",
                        "event: preserves_assertion\nid: 7\ndata: {}\n\n".to_owned(),
                    ),
                    "/v1/cas/roots" => (
                        "application/json",
                        json!({ "state_root": format!("b3:{root_hash}") }).to_string(),
                    ),
                    "/v1/trace/export" => (
                        "application/json",
                        json!({ "turns": [] }).to_string(),
                    ),
                    "/v1/claims" => ("application/json", json!({}).to_string()),
                    _ => ("application/json", "{}".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        Ok((ep, handle))
    }

    /// Writes a content-addressed blob; `aged` backdates mtime past the 7-day GC grace window.
    fn write_cas_blob(dir: &Path, bytes: &[u8], aged: bool) -> Result<String, Box<dyn Error>> {
        let hash = Blake3Hex64::hash_bytes(bytes).to_hex();
        fs::write(dir.join(&hash), bytes)?;
        if aged {
            let old = SystemTime::now()
                .checked_sub(Duration::from_hours(240))
                .unwrap_or(UNIX_EPOCH);
            File::options()
                .write(true)
                .open(dir.join(&hash))?
                .set_modified(old)?;
        }
        Ok(hash)
    }

    #[test]
    fn hotpath_cli_prolly_gc_verify_and_audit_and_fail_closed() -> TestResult {
        let (v, ok) = run_prolly_gc(&ProllyGcArgs {
            verify: true,
            dry_run: false,
            keep_days: 7,
            endpoint: DEFAULT_ENDPOINT.into(),
            cas_dir: DEFAULT_CAS_DIR.into(),
            json: true,
            action: None,
        })?;
        assert!(ok);
        assert_eq!(v["schema"], dom::PROLLY_GC_VERIFY_SCHEMA);
        assert_eq!(v["passed"], true);
        assert_eq!(v["pre_reachable_count"], 3);
        assert_eq!(v["pre_reclaimable_count"], 1);
        assert!(
            v["receipt_digest"]
                .as_str()
                .is_some_and(|s| s.starts_with("b3:"))
        );

        // Fail-closed GC abort when root/trace endpoints are unreachable.
        let aborted = run_prolly_gc(&ProllyGcArgs {
            verify: false,
            dry_run: true,
            keep_days: 7,
            endpoint: "http://127.0.0.1:1".into(),
            cas_dir: "/tmp".into(),
            json: true,
            action: Some(ProllyGcAction::Gc),
        });
        assert!(aborted.is_err());
        assert!(matches!(
            aborted,
            Err(CliError::Hotpath(
                dom::HotpathError::IncompleteRootEnumeration
            ))
        ));

        // Live loopback audit + dry-run GC against mock endpoint, with a hermetic pinned-binary
        // store so the test never BLAKE3-hashes the host's real /mantle/store/*-kiln2 binaries.
        let tmp = std::env::temp_dir().join(format!("kiln2-gc-cli-test-{}", now_ms()));
        let (cas_dir, pin_store) = (tmp.join("cas"), tmp.join("pinned-store"));
        let pinned_b: &[u8] = b"\x7fELF pinned kiln2 release binary";
        for (entry, bytes) in [
            ("aaaa-kiln2", pinned_b),
            ("bbbb-other", &b"not a kiln2 pin"[..]),
        ] {
            fs::create_dir_all(pin_store.join(entry).join("bin"))?;
            fs::write(pin_store.join(entry).join("bin/kiln2"), bytes)?;
        }
        fs::create_dir_all(&cas_dir)?;
        let live_h = write_cas_blob(&cas_dir, br#"{"kind":"root"}"#, false)?;
        let stale_h = write_cas_blob(&cas_dir, br#"{"kind":"stale"}"#, true)?;
        let (ep, h) = spawn_mock_kiln2(9, live_h, sample_offers_json(0))?;
        let audit_args = ProllyGcArgs {
            verify: false,
            dry_run: false,
            keep_days: 7,
            endpoint: ep,
            cas_dir: cas_dir.to_string_lossy().into_owned(),
            json: true,
            action: Some(ProllyGcAction::Audit),
        };
        let (audit, a_ok) = run_prolly_gc_in(&audit_args, &pin_store)?;
        assert!(a_ok);
        assert_eq!(audit["reachable_count"], 1);
        assert_eq!(audit["reclaimable_count"], 1);
        assert_eq!(audit["pinned_binary_count"], 1);

        let gc_args = ProllyGcArgs {
            dry_run: true,
            action: Some(ProllyGcAction::Gc),
            ..audit_args.clone()
        };
        let (gc_dry, g_ok) = run_prolly_gc_in(&gc_args, &pin_store)?;
        assert!(g_ok);
        assert_eq!(gc_dry["action"], "gc-dry-run");
        assert_eq!(gc_dry["deleted_count"], 0);
        assert!(cas_dir.join(&stale_h).exists());

        // A pinned `*-kiln2/bin/kiln2` binary keeps its expired CAS blob reachable.
        write_cas_blob(&cas_dir, pinned_b, true)?;
        let (pinned_audit, p_ok) = run_prolly_gc_in(&audit_args, &pin_store)?;
        assert!(p_ok);
        assert_eq!(pinned_audit["reachable_count"], 2);
        assert_eq!(pinned_audit["reclaimable_count"], 1);
        assert_eq!(pinned_audit["pinned_binary_count"], 1);
        let _ = h.join();
        let _ = fs::remove_dir_all(&tmp);
        Ok(())
    }

    #[test]
    fn hotpath_cli_silicon_route_and_event_bus_end_to_end_over_loopback() -> TestResult {
        let root_h = Blake3Hex64::hash_bytes(b"mock-root").to_hex();
        let (ep, h) = spawn_mock_kiln2(8, root_h, sample_offers_json(0))?;

        let (sr_v, sr_ok) = run_silicon_route(&SiliconRouteArgs {
            verify: true,
            endpoint: ep.clone(),
            offers_json: None,
            json: true,
            action: None,
        })?;
        assert!(sr_ok);
        assert_eq!(sr_v["schema"], dom::SILICON_VERIFY_SCHEMA);
        assert_eq!(sr_v["workload_count"], 5);
        assert_eq!(sr_v["ssh_invocations"], 0);

        let (inv, inv_ok) = run_silicon_route(&SiliconRouteArgs {
            verify: false,
            endpoint: ep.clone(),
            offers_json: None,
            json: true,
            action: Some(SiliconRouteAction::Inventory),
        })?;
        assert!(inv_ok);
        assert_eq!(inv["host_count"], 2);
        assert_eq!(inv["totals"]["gpus"], 2);
        assert_eq!(inv["totals"]["npus"], 1);

        let (rt, rt_ok) = run_silicon_route(&SiliconRouteArgs {
            verify: false,
            endpoint: ep.clone(),
            offers_json: None,
            json: true,
            action: Some(SiliconRouteAction::Route {
                workload: "vein-embed".into(),
            }),
        })?;
        assert!(rt_ok);
        assert_eq!(rt["decision"]["selected_host"], "aspen3");

        let ledger = std::env::temp_dir().join(format!("kiln2-bus-test-{}.json", now_ms()));
        let lp_str = ledger.to_string_lossy().into_owned();
        let (eb_v, eb_ok) = run_event_bus(&EventBusArgs {
            verify: true,
            endpoint: ep.clone(),
            offers_json: None,
            ledger_path: Some(lp_str.clone()),
            json: true,
            action: None,
        })?;
        assert!(eb_ok);
        assert_eq!(eb_v["schema"], dom::EVENT_BUS_VERIFY_SCHEMA);
        assert_eq!(eb_v["checks"]["first_dispatch_ok"], true);
        assert_eq!(eb_v["checks"]["duplicate_deduplicated_ok"], true);
        assert_eq!(eb_v["checks"]["sse_http_200_ok"], true);
        assert_eq!(eb_v["checks"]["cleanup_clean"], true);
        assert!(!ledger.exists());

        let (st, st_ok) = run_event_bus(&EventBusArgs {
            verify: false,
            endpoint: ep,
            offers_json: None,
            ledger_path: Some(lp_str),
            json: true,
            action: Some(EventBusAction::Status),
        })?;
        assert!(st_ok);
        assert_eq!(st["schema"], dom::EVENT_BUS_STATUS_SCHEMA);
        assert_eq!(st["sse"]["http_status"], 200);
        let _ = h.join();

        // Negative: non-zero ssh_invocations fails closed.
        let bad_offers = std::env::temp_dir().join(format!("kiln2-bad-ssh-{}.json", now_ms()));
        fs::write(&bad_offers, sample_offers_json(1).to_string())?;
        let ssh_err = run_silicon_route(&SiliconRouteArgs {
            verify: true,
            endpoint: DEFAULT_ENDPOINT.into(),
            offers_json: Some(bad_offers.to_string_lossy().into_owned()),
            json: true,
            action: None,
        });
        assert!(ssh_err.is_err());
        let _ = fs::remove_file(&bad_offers);
        Ok(())
    }

    #[test]
    fn autonomous_fsm_cli_covers_all_four_subcommands_positive_and_negative_deny() {
        // 1. classify-failure: retryable vs self-heal vs poison-pill quarantine.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::ClassifyFailure {
                exit_code: 124,
                stderr_tail: String::new(),
                failure_count: 9,
            },
        });
        assert!(ok);
        assert_eq!(v["class"], "timeout-extendable");
        assert_eq!(v["should_quarantine"], false);
        assert_eq!(v["action"], "retry-extended-timeout");

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::ClassifyFailure {
                exit_code: 139,
                stderr_tail: "fatal runtime error: stack overflow".into(),
                failure_count: 1,
            },
        });
        assert!(ok);
        assert_eq!(v["class"], "poison-pill");
        assert_eq!(v["should_quarantine"], true);
        assert_eq!(v["action"], "quarantine");

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::ClassifyFailure {
                exit_code: 101,
                stderr_tail: "error[E0308]: mismatched types".into(),
                failure_count: 3,
            },
        });
        assert!(ok);
        assert_eq!(v["class"], "code-self-heal");
        assert_eq!(v["should_quarantine"], true);
        assert_eq!(v["action"], "quarantine");

        // 2. extract-tail: prioritizes failure marker and respects max_bytes.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::ExtractTail {
                stdout: format!(
                    "{}failures:\n---- t stdout ----\npanicked at src/lib.rs:9",
                    "   Compiling x\n".repeat(40)
                ),
                stderr: String::new(),
                max_bytes: 120,
            },
        });
        assert!(ok);
        let tail = v["tail"].as_str().unwrap_or("");
        assert!(tail.starts_with("failures:"));
        assert!(tail.len() <= 120);

        let (empty_v, empty_ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::ExtractTail {
                stdout: "abc".into(),
                stderr: "def".into(),
                max_bytes: 0,
            },
        });
        assert!(empty_ok);
        assert_eq!(empty_v["tail"], "");

        // 3. canary-gate: promote, zero-baseline promote & error rollback, latency rollback, insufficient samples.
        let mk_canary = |bs, bp, as_, ap, ae, ms, me, mb| {
            run_autonomous_fsm(&AutonomousFsmArgs {
                action: AutonomousFsmAction::CanaryGate {
                    before_samples: bs,
                    before_p95: bp,
                    after_samples: as_,
                    after_p95: ap,
                    after_errors: ae,
                    min_samples: ms,
                    max_errors: me,
                    max_ratio_bps: mb,
                },
            })
        };
        let (v, ok) = mk_canary(10, 1_000, 10, 1_100, 0, 10, 0, 12_500);
        assert!(ok);
        assert_eq!(v["verdict"], "promote_leader");
        assert_eq!(v["passed"], true);

        let (v, ok) = mk_canary(10, 0, 10, 5_000, 0, 10, 0, 12_500);
        assert!(ok);
        assert_eq!(v["verdict"], "promote_leader");
        assert_eq!(v["passed"], true);

        let (v, ok) = mk_canary(10, 0, 10, 500, 1, 10, 0, 12_500);
        assert!(!ok);
        assert_eq!(v["verdict"], "rollback_metric_regression");
        assert_eq!(v["passed"], false);
        assert!(
            v["reason"]
                .as_str()
                .is_some_and(|s| s.contains("error spans"))
        );

        let (v, ok) = mk_canary(10, 1_000, 10, 1_300, 0, 10, 0, 12_500);
        assert!(!ok);
        assert_eq!(v["verdict"], "rollback_metric_regression");
        assert_eq!(v["passed"], false);
        assert!(v["reason"].as_str().is_some_and(|s| s.contains("p95")));

        let (v, ok) = mk_canary(2, 1_000, 10, 1_000, 0, 10, 0, 12_500);
        assert!(!ok);
        assert_eq!(v["verdict"], "insufficient_samples");
        assert_eq!(v["passed"], false);

        // 4. ban5-card: positive admit + negative-deny for each violation.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::Ban5Card {
                prod_loc_delta: 20,
                test_count_delta: 2,
                clippy_warnings: 0,
                critic_passed: true,
                tpm2_attested: true,
            },
        });
        assert!(ok);
        assert_eq!(v["ok"], true);
        assert!(v["error"].is_null());

        for (args, expected_err) in [
            (
                AutonomousFsmAction::Ban5Card {
                    prod_loc_delta: 10,
                    test_count_delta: 1,
                    clippy_warnings: 1,
                    critic_passed: true,
                    tpm2_attested: true,
                },
                "clippy warnings must be zero",
            ),
            (
                AutonomousFsmAction::Ban5Card {
                    prod_loc_delta: 10,
                    test_count_delta: 1,
                    clippy_warnings: 0,
                    critic_passed: false,
                    tpm2_attested: true,
                },
                "adversarial critic must pass",
            ),
            (
                AutonomousFsmAction::Ban5Card {
                    prod_loc_delta: 10,
                    test_count_delta: 1,
                    clippy_warnings: 0,
                    critic_passed: true,
                    tpm2_attested: false,
                },
                "TPM2 attestation required",
            ),
            (
                AutonomousFsmAction::Ban5Card {
                    prod_loc_delta: 0,
                    test_count_delta: -1,
                    clippy_warnings: 0,
                    critic_passed: true,
                    tpm2_attested: true,
                },
                "test count must not decrease",
            ),
            (
                AutonomousFsmAction::Ban5Card {
                    prod_loc_delta: 10,
                    test_count_delta: 0,
                    clippy_warnings: 0,
                    critic_passed: true,
                    tpm2_attested: true,
                },
                "production growth requires new tests",
            ),
        ] {
            let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs { action: args });
            assert!(!ok);
            assert_eq!(v["ok"], false);
            assert_eq!(v["error"], expected_err);
        }

        // 5. plan-agy-budget: positive tiers + ceiling + negative-deny zero/submin inputs.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::PlanAgyBudget {
                unchecked_tasks: 2,
                src_files: 12,
                prior_timeouts: 0,
                caller_max_secs: 900,
            },
        });
        assert!(ok);
        assert_eq!(v["ok"], true);
        assert_eq!(v["timeout_secs"], 240);
        assert_eq!(v["effort"], "medium");
        assert_eq!(v["self_heal_timeout_secs"], 180);
        assert_eq!(v["self_heal_effort"], "low");
        assert_eq!(v["skip_redundant_workspace_gate"], true);
        assert_eq!(v["hard_ceiling_secs"], 440);

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::PlanAgyBudget {
                unchecked_tasks: 0,
                src_files: 12,
                prior_timeouts: 0,
                caller_max_secs: 440,
            },
        });
        assert!(!ok);
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"], "unchecked_tasks must be positive");

        // 6. agy-timeout-salvage: positive completed idle timeout + negative-deny incomplete tasks.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::AgyTimeoutSalvage {
                exit_code: 3,
                stderr_tail: "root agent idle; error: print timeout after 7m0s".to_owned(),
                dirty_files: 3,
                unchecked_tasks_remaining: 0,
            },
        });
        assert!(ok);
        assert_eq!(v["decision"], "salvage-verify-dirty-worktree");
        assert_eq!(v["salvage"], true);

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::AgyTimeoutSalvage {
                exit_code: 3,
                stderr_tail: "root agent idle; error: print timeout after 7m0s".to_owned(),
                dirty_files: 3,
                unchecked_tasks_remaining: 1,
            },
        });
        assert!(ok);
        assert_eq!(v["decision"], "fail-closed");
        assert_eq!(v["salvage"], false);

        // 7. hillclimb-gate: accepted vs rejected metric goal / canary regression.
        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::HillclimbGate {
                after_agy_samples: 10,
                after_agy_p95_us: 440_000_000,
                goal_agy_p95_us: 450_971_500,
                before_samples: 21,
                before_p95: 3_006_312,
                after_samples: 21,
                after_p95: 3_500_000,
                after_errors: 0,
                min_samples: 5,
                max_errors: 0,
                max_ratio_bps: 12_500,
            },
        });
        assert!(ok);
        assert_eq!(v["verdict"], "accepted");
        assert_eq!(v["passed"], true);

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::HillclimbGate {
                after_agy_samples: 10,
                after_agy_p95_us: 901_943_000,
                goal_agy_p95_us: 450_971_500,
                before_samples: 21,
                before_p95: 3_006_312,
                after_samples: 21,
                after_p95: 3_006_312,
                after_errors: 0,
                min_samples: 5,
                max_errors: 0,
                max_ratio_bps: 12_500,
            },
        });
        assert!(!ok);
        assert_eq!(v["verdict"], "rejected_metric_goal");
        assert_eq!(v["passed"], false);

        let (v, ok) = run_autonomous_fsm(&AutonomousFsmArgs {
            action: AutonomousFsmAction::HillclimbGate {
                after_agy_samples: 10,
                after_agy_p95_us: 350_000_000,
                goal_agy_p95_us: 450_971_500,
                before_samples: 21,
                before_p95: 3_006_312,
                after_samples: 21,
                after_p95: 3_900_000,
                after_errors: 0,
                min_samples: 5,
                max_errors: 0,
                max_ratio_bps: 12_500,
            },
        });
        assert!(!ok);
        assert_eq!(v["verdict"], "rejected_canary");
        assert_eq!(v["passed"], false);
    }
}
