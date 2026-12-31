//! Pure `#![no_std]` hot-path kernels: event-bus dedup/classification, Prolly/CAS GC planning, and silicon workload routing.
use crate::{def_fns, dto, err_enum, mk, serde_enum};
def_fns! {
    use alloc::{collections::{BTreeMap, BTreeSet, VecDeque}, format, string::{String, ToString}, vec, vec::Vec};
    use core::cmp::Reverse;
    use crate::capabilities::{Blake3Hex64, check_non_empty_text};
    pub const EVENT_BUS_STATUS_SCHEMA: &str = "kiln2.event-bus-status.v1"; pub const EVENT_BUS_DISPATCH_SCHEMA: &str = "kiln2.event-bus-dispatch.v1"; pub const EVENT_BUS_VERIFY_SCHEMA: &str = "kiln2.event-bus-verify.v1"; pub const EVENT_BUS_LEDGER_SCHEMA: &str = "kiln2.event-bus-dedup-ledger.v1";
    pub const EVENT_DEDUP_RING_CAPACITY: usize = 256; pub const PROLLY_GC_MAX_INSPECT_BYTES: u64 = 262_144; pub const PROLLY_GC_RECEIPT_SCHEMA: &str = "kiln2.prolly-cas-gc.v1"; pub const PROLLY_GC_VERIFY_SCHEMA: &str = "kiln2.prolly-cas-gc-verify.v1";
    pub const SILICON_INVENTORY_SCHEMA: &str = "kiln2.silicon-router-inventory.v1"; pub const SILICON_ROUTE_SCHEMA: &str = "kiln2.silicon-router-decision.v1"; pub const SILICON_VERIFY_SCHEMA: &str = "kiln2.silicon-router-verify.v1";
}
err_enum! {
    pub enum HotpathError {
        #[error("unsupported event kind `{0}`")] UnsupportedEvent(String), #[error("unsupported workload `{0}`")] UnsupportedWorkload(String),
        #[error("forbidden host path in arguments")] ForbiddenHostPath, #[error("invalid hotpath argument: {0}")] InvalidArgument(String),
        #[error("no healthy live hosts returned by /v1/iroh/offers")] NoHealthyHosts, #[error("no suitable attached accelerator available for `{0}`")] NoSuitableAccelerator(&'static str),
        #[error("zero-SSH invariant violated: ssh_invocations={0}")] ZeroSshViolation(u64), #[error("fail-closed GC abort: live root/trace API unavailable")] IncompleteRootEnumeration,
    }
}
serde_enum! {
    pub enum EventKind { Webhook, Commit, CairnChange, Drift }
    pub enum SiliconWorkload { RustBuild, CiSweep, LlmReview, VeinEmbed, CairnVerify }
    pub enum AcceleratorKind { TenstorrentBlackhole, AmdRocmGpu, AmdXdnaNpu, OtherGpu, OtherNpu, Other }
}
dto! {
    pub struct EventDispatchPlan { pub event: EventKind, pub repo: String, pub ref_val: String, pub event_digest: Blake3Hex64, pub workload: SiliconWorkload, pub deduplicated: bool, pub updated_seen: Vec<String> }
    pub struct CasBlobEntry { pub hash: String, pub size_bytes: u64, pub modified_secs: u64, pub child_hashes: Vec<String> }
    pub struct ProllyGcPlan { pub total_blobs: usize, pub total_bytes: u64, pub reachable_seed_total: usize, pub reachable_in_cas: Vec<String>, pub orphan_hashes: Vec<String>, pub reclaimable_hashes: Vec<String>, pub retained_by_grace_count: usize, pub reclaimable_bytes: u64 }
    pub struct AcceleratorOffer { pub device_id: String, pub kind: String, pub label: String, pub hotplug_state: String, pub unified_memory_pool: bool, pub vram_total_mib: u64, pub vram_used_mib: u64, pub vram_free_mib: u64, pub compute_util_permille: u64 }
    pub struct HostSiliconOffer { pub host_id: String, pub role: String, pub ok: bool, pub age_secs: u64, pub source: String, pub topology: String, pub backend: String, pub cpu_model_name: String, pub cpu_architecture: String, pub physical_cores: u64, pub logical_cores: u64, pub total_bytes: u64, pub available_bytes: u64, pub free_bytes: u64, pub unified_gpu_total_bytes: u64, pub unified_gpu_headroom_bytes: u64, pub accelerators: Vec<AcceleratorOffer>, pub views: Vec<String>, pub pools: Vec<String> }
    pub struct SelectedAccelerator { pub device_id: String, pub kind: String, pub label: String, #[serde(skip_serializing_if = "Option::is_none")] pub vram_total_mib: Option<u64>, #[serde(skip_serializing_if = "Option::is_none")] pub attached_count: Option<usize>, #[serde(skip_serializing_if = "Option::is_none")] pub companion_gpu: Option<String> }
    pub struct SiliconRouteDecision { pub workload: String, pub selected_host: String, pub selected_role: String, pub selected_accelerator: Option<SelectedAccelerator>, pub fallback_host: String, pub view: String, pub pool_spec: String, pub molten_compute_reserve_argv: Vec<String>, pub reason: String }
    pub struct SiliconInventoryTotals { pub host_count: usize, pub logical_cores: u64, pub total_ram_bytes: u64, pub gpus: usize, pub npus: usize }
}
def_fns! {
    impl EventKind { pub fn parse(raw: &str) -> Result<Self, HotpathError> { match raw.trim() { "webhook" => Ok(Self::Webhook), "commit" => Ok(Self::Commit), "cairn-change" | "cairn_change" => Ok(Self::CairnChange), "drift" => Ok(Self::Drift), other => Err(HotpathError::UnsupportedEvent(other.into())) } } pub const fn as_wire(self) -> &'static str { match self { Self::Webhook => "webhook", Self::Commit => "commit", Self::CairnChange => "cairn-change", Self::Drift => "drift" } } pub const fn workload(self) -> SiliconWorkload { match self { Self::Webhook | Self::Drift => SiliconWorkload::CiSweep, Self::Commit => SiliconWorkload::RustBuild, Self::CairnChange => SiliconWorkload::CairnVerify } } }
    impl SiliconWorkload { pub const ALL: [Self; 5] = [Self::RustBuild, Self::CiSweep, Self::LlmReview, Self::VeinEmbed, Self::CairnVerify]; pub fn parse(raw: &str) -> Result<Self, HotpathError> { match raw.trim() { "rust-build" | "rust_build" => Ok(Self::RustBuild), "ci-sweep" | "ci_sweep" => Ok(Self::CiSweep), "llm-review" | "llm_review" => Ok(Self::LlmReview), "vein-embed" | "vein_embed" => Ok(Self::VeinEmbed), "cairn-verify" | "cairn_verify" => Ok(Self::CairnVerify), other => Err(HotpathError::UnsupportedWorkload(other.into())) } } pub const fn as_wire(self) -> &'static str { match self { Self::RustBuild => "rust-build", Self::CiSweep => "ci-sweep", Self::LlmReview => "llm-review", Self::VeinEmbed => "vein-embed", Self::CairnVerify => "cairn-verify" } } }
    impl AcceleratorKind { pub fn classify(kind: &str) -> Self { match kind { "tenstorrent_blackhole" => Self::TenstorrentBlackhole, "amd_rocm_gpu" => Self::AmdRocmGpu, "amd_xdna_npu" => Self::AmdXdnaNpu, o if o.contains("gpu") || o.contains("blackhole") => Self::OtherGpu, o if o.contains("npu") || o.contains("xdna") => Self::OtherNpu, _ => Self::Other } } pub const fn is_gpu(self) -> bool { match self { Self::TenstorrentBlackhole | Self::AmdRocmGpu | Self::OtherGpu => true, Self::AmdXdnaNpu | Self::OtherNpu | Self::Other => false } } pub const fn is_npu(self) -> bool { match self { Self::AmdXdnaNpu | Self::OtherNpu => true, Self::TenstorrentBlackhole | Self::AmdRocmGpu | Self::OtherGpu | Self::Other => false } } }
    impl AcceleratorOffer { pub fn classified_kind(&self) -> AcceleratorKind { AcceleratorKind::classify(&self.kind) } pub fn is_attached(&self) -> bool { self.hotplug_state == "attached" } pub fn is_gpu(&self) -> bool { self.classified_kind().is_gpu() } pub fn is_npu(&self) -> bool { self.classified_kind().is_npu() } }
    pub fn has_forbidden_host_path(text: &str) -> bool { text.contains(concat!("/", "home", "/")) || text.contains(concat!("/", "Users", "/")) }
    pub fn normalize_hex64(raw: &str) -> Option<String> { let t = raw.trim(); let s = t.strip_prefix("blake3:").or_else(|| t.strip_prefix("b3:")).unwrap_or(t); (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase()) }
    pub fn extract_hex64_from_text(text: &str) -> BTreeSet<String> { let (mut out, mut st) = (BTreeSet::new(), None::<usize>); for (i, b) in text.bytes().enumerate() { if b.is_ascii_hexdigit() { st.get_or_insert(i); } else if let Some(s) = st.take() && i - s == 64 && let Some(tok) = text.get(s..i) { out.insert(tok.to_ascii_lowercase()); } } if let Some(s) = st && text.len() - s == 64 && let Some(tok) = text.get(s..) { out.insert(tok.to_ascii_lowercase()); } out }
    pub fn canonical_event_digest(event: EventKind, repo: &str, ref_val: &str) -> Result<Blake3Hex64, HotpathError> { if has_forbidden_host_path(repo) || has_forbidden_host_path(ref_val) { return Err(HotpathError::ForbiddenHostPath); } check_non_empty_text(repo).map_err(|m| HotpathError::InvalidArgument(format!("repo {m}")))?; check_non_empty_text(ref_val).map_err(|m| HotpathError::InvalidArgument(format!("ref {m}")))?; let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\""); Ok(Blake3Hex64::hash_bytes(format!(r#"{{"event":"{}","repo":"{}","ref":"{}"}}"#, event.as_wire(), esc(repo), esc(ref_val)).as_bytes())) }
    pub fn plan_event_dispatch(event: EventKind, repo: &str, ref_val: &str, seen: &[String]) -> Result<EventDispatchPlan, HotpathError> {
        let event_digest = canonical_event_digest(event, repo, ref_val)?; let wire = event_digest.to_wire(); let deduplicated = seen.iter().any(|s| s == &wire); let mut updated_seen = seen.to_vec(); if !deduplicated { updated_seen.push(wire); }
        if updated_seen.len() > EVENT_DEDUP_RING_CAPACITY { updated_seen = updated_seen.get(updated_seen.len() - EVENT_DEDUP_RING_CAPACITY..).unwrap_or(&[]).to_vec(); } Ok(mk! { EventDispatchPlan { event, repo: repo.into(), ref_val: ref_val.into(), event_digest, workload: event.workload(), deduplicated, updated_seen } })
    }
    pub fn plan_prolly_gc(seeds: &[String], blobs: &[CasBlobEntry], now_secs: u64, keep_days: u64) -> ProllyGcPlan {
        let mut reach: BTreeSet<String> = seeds.iter().filter_map(|s| normalize_hex64(s)).collect(); let mut q: VecDeque<String> = reach.iter().cloned().collect(); let mut vis = BTreeSet::new(); let idx: BTreeMap<String, &CasBlobEntry> = blobs.iter().map(|b| (b.hash.to_ascii_lowercase(), b)).collect();
        while let Some(cur) = q.pop_front() { if vis.insert(cur.clone()) && let Some(b) = idx.get(&cur) { for ch in b.child_hashes.iter().filter_map(|c| normalize_hex64(c)) { if reach.insert(ch.clone()) { q.push_back(ch); } } } }
        let cutoff = now_secs.saturating_sub(keep_days.saturating_mul(86_400)); let (mut total_bytes, mut reclaimable_bytes, mut retained_by_grace_count) = (0u64, 0u64, 0usize); let (mut reachable_in_cas, mut orphan_hashes, mut reclaimable_hashes) = (Vec::new(), Vec::new(), Vec::new());
        for b in blobs { let h = b.hash.to_ascii_lowercase(); total_bytes = total_bytes.saturating_add(b.size_bytes); if normalize_hex64(&h).is_some() && reach.contains(&h) { reachable_in_cas.push(h); } else { orphan_hashes.push(h.clone()); if b.modified_secs < cutoff { reclaimable_hashes.push(h); reclaimable_bytes = reclaimable_bytes.saturating_add(b.size_bytes); } else { retained_by_grace_count = retained_by_grace_count.saturating_add(1); } } }
        mk! { ProllyGcPlan { total_blobs: blobs.len(), total_bytes, reachable_seed_total: reach.len(), reachable_in_cas, orphan_hashes, reclaimable_hashes, retained_by_grace_count, reclaimable_bytes } }
    }
    pub fn build_reserve_argv(host_id: &str, view: &str, pool_spec: &str, workload: SiliconWorkload, ttl_secs: u64) -> Vec<String> { vec!["molten".into(), "compute".into(), "reserve".into(), "--host-id".into(), host_id.into(), "--view".into(), view.into(), "--pool".into(), pool_spec.into(), "--consumer".into(), format!("kiln2-silicon-{}", workload.as_wire()), "--ttl-secs".into(), ttl_secs.to_string(), "--json".into()] }
    pub fn summarize_silicon_inventory(hosts: &[HostSiliconOffer]) -> SiliconInventoryTotals { let live: Vec<_> = hosts.iter().filter(|h| h.ok).collect(); mk! { SiliconInventoryTotals { host_count: live.len(), logical_cores: live.iter().fold(0u64, |a, h| a.saturating_add(h.logical_cores)), total_ram_bytes: live.iter().fold(0u64, |a, h| a.saturating_add(h.total_bytes)), gpus: live.iter().fold(0usize, |a, h| a.saturating_add(h.accelerators.iter().filter(|x| x.is_gpu()).count())), npus: live.iter().fold(0usize, |a, h| a.saturating_add(h.accelerators.iter().filter(|x| x.is_npu()).count())) } } }
    fn rocm_vp(h: &HostSiliconOffer, gb: u64, rb: u64) -> (&'static str, String) { (if h.views.iter().any(|v| v == "view:amd-gpu-0") { "view:amd-gpu-0" } else { "view:host-cpu-ram" }, if h.pools.iter().any(|p| p == "pool:amd-gpu-0-memory") { format!("pool:amd-gpu-0-memory={gb}") } else { format!("pool:host-ram={rb}") }) }
    fn mk_dec(w: SiliconWorkload, c: &HostSiliconOffer, a: Option<SelectedAccelerator>, fb: String, res: (&str, String, u64), reason: String) -> SiliconRouteDecision { let (view, pool, ttl) = res; let argv = build_reserve_argv(&c.host_id, view, &pool, w, ttl); mk! { SiliconRouteDecision { workload: w.as_wire().into(), selected_host: c.host_id.clone(), selected_role: c.role.clone(), selected_accelerator: a, fallback_host: fb, view: view.into(), pool_spec: pool, molten_compute_reserve_argv: argv, reason } } }
    fn rocm_ranked<'a>(xs: &[&'a HostSiliconOffer]) -> Vec<&'a HostSiliconOffer> { let mut r: Vec<_> = xs.iter().copied().filter(|h| h.accelerators.iter().any(|a| a.classified_kind() == AcceleratorKind::AmdRocmGpu && a.is_attached())).collect(); r.sort_by_key(|h| (Reverse(h.accelerators.iter().filter(|a| a.classified_kind() == AcceleratorKind::AmdRocmGpu && a.is_attached()).map(|a| a.vram_total_mib).max().unwrap_or(0)), h.host_id.as_str())); r }
    fn route_llm(live: &[&HostSiliconOffer], rocm: &[&HostSiliconOffer]) -> Result<SiliconRouteDecision, HotpathError> {
        let w = SiliconWorkload::LlmReview; let mut tt: Vec<_> = live.iter().copied().filter(|h| h.accelerators.iter().any(|a| a.classified_kind() == AcceleratorKind::TenstorrentBlackhole && a.is_attached())).collect(); tt.sort_by_key(|h| h.host_id.as_str());
        if let Some(&c) = tt.first() { let mut devs: Vec<_> = c.accelerators.iter().filter(|a| a.classified_kind() == AcceleratorKind::TenstorrentBlackhole && a.is_attached()).collect(); devs.sort_by_key(|a| a.device_id.as_str()); let Some(&d) = devs.first() else { return Err(HotpathError::NoSuitableAccelerator(w.as_wire())); }; let fb = rocm.iter().find(|h| h.host_id != c.host_id).map_or_else(String::new, |h| h.host_id.clone()); let sel = mk! { SelectedAccelerator { device_id: d.device_id.clone(), kind: d.kind.clone(), label: d.label.clone(), vram_total_mib: Some(d.vram_total_mib), attached_count: Some(devs.len()), companion_gpu: None } }; return Ok(mk_dec(w, c, Some(sel), fb.clone(), ("view:host-cpu-ram", "pool:host-ram=8589934592".into(), 900), format!("selected {} with {}x {} ({}, {} MiB VRAM); fallback={fb}", c.host_id, devs.len(), d.label, d.device_id, d.vram_total_mib))); }
        if let Some(&c) = rocm.first() { let mut devs: Vec<_> = c.accelerators.iter().filter(|a| a.classified_kind() == AcceleratorKind::AmdRocmGpu && a.is_attached()).collect(); devs.sort_by_key(|a| (Reverse(a.vram_total_mib), a.device_id.as_str())); let Some(&d) = devs.first() else { return Err(HotpathError::NoSuitableAccelerator(w.as_wire())); }; let (v, p) = rocm_vp(c, 17_179_869_184, 8_589_934_592); let sel = mk! { SelectedAccelerator { device_id: d.device_id.clone(), kind: d.kind.clone(), label: d.label.clone(), vram_total_mib: Some(d.vram_total_mib), attached_count: Some(1), companion_gpu: None } }; return Ok(mk_dec(w, c, Some(sel), String::new(), (v, p, 900), format!("selected {} with {} ({} MiB VRAM) for llm-review", c.host_id, d.label, d.vram_total_mib))); }
        Err(HotpathError::NoSuitableAccelerator(w.as_wire()))
    }
    fn route_embed(live: &[&HostSiliconOffer], rocm: &[&HostSiliconOffer]) -> Result<SiliconRouteDecision, HotpathError> {
        let w = SiliconWorkload::VeinEmbed; let mut npus: Vec<_> = live.iter().copied().filter(|h| h.accelerators.iter().any(|a| a.classified_kind() == AcceleratorKind::AmdXdnaNpu && a.is_attached())).collect(); npus.sort_by_key(|h| h.host_id.as_str());
        if let Some(&c) = npus.first() { let Some(n) = c.accelerators.iter().find(|a| a.classified_kind() == AcceleratorKind::AmdXdnaNpu && a.is_attached()) else { return Err(HotpathError::NoSuitableAccelerator(w.as_wire())); }; let comp = c.accelerators.iter().find(|a| a.classified_kind() == AcceleratorKind::AmdRocmGpu).map_or_else(String::new, |g| g.label.clone()); let (v, p) = rocm_vp(c, 4_294_967_296, 4_294_967_296); let fb = rocm.iter().find(|h| h.host_id != c.host_id).map_or_else(String::new, |h| h.host_id.clone()); let sel = mk! { SelectedAccelerator { device_id: n.device_id.clone(), kind: n.kind.clone(), label: n.label.clone(), vram_total_mib: None, attached_count: None, companion_gpu: Some(comp) } }; return Ok(mk_dec(w, c, Some(sel), fb, (v, p, 600), format!("selected {} with {} ({}) + unified headroom for vein-embed", c.host_id, n.label, n.device_id))); }
        if let Some(&c) = rocm.first() { let Some(d) = c.accelerators.iter().find(|a| a.classified_kind() == AcceleratorKind::AmdRocmGpu && a.is_attached()) else { return Err(HotpathError::NoSuitableAccelerator(w.as_wire())); }; let (v, p) = rocm_vp(c, 4_294_967_296, 4_294_967_296); let sel = mk! { SelectedAccelerator { device_id: d.device_id.clone(), kind: d.kind.clone(), label: d.label.clone(), vram_total_mib: Some(d.vram_total_mib), attached_count: None, companion_gpu: None } }; return Ok(mk_dec(w, c, Some(sel), String::new(), (v, p, 600), format!("selected {} with {} fallback for vein-embed", c.host_id, d.label))); }
        Err(HotpathError::NoSuitableAccelerator(w.as_wire()))
    }
    pub fn route_silicon_workload(hosts: &[HostSiliconOffer], workload: SiliconWorkload) -> Result<SiliconRouteDecision, HotpathError> {
        let mut live: Vec<_> = hosts.iter().filter(|h| h.ok).collect(); if live.is_empty() { return Err(HotpathError::NoHealthyHosts); }
        match workload {
            SiliconWorkload::RustBuild | SiliconWorkload::CiSweep => { live.sort_by_key(|h| (Reverse(h.total_bytes), Reverse(h.logical_cores), h.host_id.as_str())); let Some(&c) = live.first() else { return Err(HotpathError::NoHealthyHosts); }; let fb = live.get(1).map_or_else(String::new, |h| h.host_id.clone()); let ram = match workload { SiliconWorkload::RustBuild => 8_589_934_592u64, SiliconWorkload::CiSweep => 4_294_967_296u64, SiliconWorkload::LlmReview | SiliconWorkload::VeinEmbed | SiliconWorkload::CairnVerify => 0 }; Ok(mk_dec(workload, c, None, fb, ("view:host-cpu-ram", format!("pool:host-ram={ram}"), 1800), format!("selected highest-RAM/core host {} ({} logical cores) for {}", c.host_id, c.logical_cores, workload.as_wire()))) }
            SiliconWorkload::LlmReview => route_llm(&live, &rocm_ranked(&live)),
            SiliconWorkload::VeinEmbed => route_embed(&live, &rocm_ranked(&live)),
            SiliconWorkload::CairnVerify => { let fresh: Vec<_> = live.iter().copied().filter(|h| h.age_secs <= 60).collect(); let mut pool = if fresh.is_empty() { live } else { fresh }; pool.sort_by_key(|h| (Reverse(h.available_bytes), h.age_secs, h.host_id.as_str())); let Some(&c) = pool.first() else { return Err(HotpathError::NoHealthyHosts); }; let fb = pool.get(1).map_or_else(String::new, |h| h.host_id.clone()); Ok(mk_dec(workload, c, None, fb, ("view:host-cpu-ram", "pool:host-ram=1073741824".into(), 300), format!("selected lowest-load fresh host {} (age={}s) for cairn-verify", c.host_id, c.age_secs))) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_accel(id: &str, kind: &str, label: &str, state: &str, vram: u64) -> AcceleratorOffer {
        AcceleratorOffer {
            device_id: id.into(),
            kind: kind.into(),
            label: label.into(),
            hotplug_state: state.into(),
            unified_memory_pool: false,
            vram_total_mib: vram,
            vram_used_mib: 0,
            vram_free_mib: vram,
            compute_util_permille: 0,
        }
    }

    fn mk_host(
        id: &str,
        role: &str,
        ok: bool,
        age_secs: u64,
        cores: u64,
        total_gib: u64,
        avail_gib: u64,
        accelerators: Vec<AcceleratorOffer>,
    ) -> HostSiliconOffer {
        HostSiliconOffer {
            host_id: id.into(),
            role: role.into(),
            ok,
            age_secs,
            source: "local".into(),
            topology: "numa".into(),
            backend: "linux".into(),
            cpu_model_name: "Ryzen".into(),
            cpu_architecture: "x86_64".into(),
            physical_cores: cores / 2,
            logical_cores: cores,
            total_bytes: total_gib * 1_073_741_824,
            available_bytes: avail_gib * 1_073_741_824,
            free_bytes: avail_gib * 1_073_741_824,
            unified_gpu_total_bytes: 0,
            unified_gpu_headroom_bytes: 0,
            accelerators,
            views: vec!["view:host-cpu-ram".into(), "view:amd-gpu-0".into()],
            pools: vec!["pool:host-ram".into(), "pool:amd-gpu-0-memory".into()],
        }
    }

    #[test]
    fn event_bus_classification_dedup_ring_and_forbidden_paths() -> Result<(), HotpathError> {
        assert_eq!(EventKind::parse("webhook"), Ok(EventKind::Webhook));
        assert_eq!(EventKind::Webhook.workload(), SiliconWorkload::CiSweep);
        assert_eq!(EventKind::Commit.workload(), SiliconWorkload::RustBuild);
        assert_eq!(
            EventKind::CairnChange.workload(),
            SiliconWorkload::CairnVerify
        );
        assert_eq!(EventKind::Drift.workload(), SiliconWorkload::CiSweep);
        assert!(EventKind::parse("bogus").is_err());

        let first =
            plan_event_dispatch(EventKind::CairnChange, "OnixResearch/kiln2", "rev-1", &[])?;
        assert!(!first.deduplicated);
        assert_eq!(first.workload, SiliconWorkload::CairnVerify);
        assert_eq!(first.updated_seen.len(), 1);

        let dup = plan_event_dispatch(
            EventKind::CairnChange,
            "OnixResearch/kiln2",
            "rev-1",
            &first.updated_seen,
        )?;
        assert!(dup.deduplicated);
        assert_eq!(dup.updated_seen.len(), 1);

        let full: Vec<String> = (0..EVENT_DEDUP_RING_CAPACITY)
            .map(|i| Blake3Hex64::hash_bytes(format!("ev-{i}").as_bytes()).to_wire())
            .collect();
        let next = plan_event_dispatch(EventKind::Commit, "OnixResearch/kiln2", "rev-257", &full)?;
        assert!(!next.deduplicated);
        assert_eq!(next.updated_seen.len(), EVENT_DEDUP_RING_CAPACITY);

        let bad_path = format!("{}alice/kiln2", concat!("/", "home", "/"));
        assert_eq!(
            plan_event_dispatch(EventKind::Commit, &bad_path, "HEAD", &[]),
            Err(HotpathError::ForbiddenHostPath)
        );
        Ok(())
    }

    #[test]
    fn prolly_gc_transitive_reachability_and_retention_grace() {
        let child = Blake3Hex64::hash_bytes(b"prolly-child").to_hex();
        let root = Blake3Hex64::hash_bytes(b"prolly-root").to_hex();
        let trace = Blake3Hex64::hash_bytes(b"prolly-trace").to_hex();
        let exp_orphan = Blake3Hex64::hash_bytes(b"prolly-exp-orphan").to_hex();
        let fresh_orphan = Blake3Hex64::hash_bytes(b"prolly-fresh-orphan").to_hex();

        let extracted = extract_hex64_from_text(&format!(r#"{{"child":"b3:{child}"}}"#));
        assert!(extracted.contains(&child));

        let now = 1_700_000_000u64;
        let blobs = vec![
            CasBlobEntry {
                hash: root.clone(),
                size_bytes: 100,
                modified_secs: now - 86_400 * 30,
                child_hashes: vec![child.clone()],
            },
            CasBlobEntry {
                hash: child.clone(),
                size_bytes: 200,
                modified_secs: now - 86_400 * 30,
                child_hashes: Vec::new(),
            },
            CasBlobEntry {
                hash: trace.clone(),
                size_bytes: 50,
                modified_secs: now - 86_400 * 20,
                child_hashes: Vec::new(),
            },
            CasBlobEntry {
                hash: exp_orphan.clone(),
                size_bytes: 300,
                modified_secs: now - 86_400 * 10,
                child_hashes: Vec::new(),
            },
            CasBlobEntry {
                hash: fresh_orphan.clone(),
                size_bytes: 400,
                modified_secs: now - 86_400 * 2,
                child_hashes: Vec::new(),
            },
        ];
        let plan = plan_prolly_gc(
            &[format!("b3:{root}"), format!("blake3:{trace}")],
            &blobs,
            now,
            7,
        );
        assert_eq!(plan.total_blobs, 5);
        assert_eq!(plan.total_bytes, 1_050);
        assert_eq!(plan.reachable_in_cas.len(), 3);
        assert_eq!(plan.orphan_hashes.len(), 2);
        assert_eq!(plan.reclaimable_hashes, vec![exp_orphan]);
        assert_eq!(plan.retained_by_grace_count, 1);
        assert_eq!(plan.reclaimable_bytes, 300);
    }

    #[test]
    fn silicon_router_routes_all_five_workloads_and_fails_closed_without_accel()
    -> Result<(), HotpathError> {
        let desktop = mk_host(
            "britton-desktop",
            "local",
            true,
            5,
            32,
            192,
            150,
            vec![mk_accel(
                "tt-0",
                "tenstorrent_blackhole",
                "Blackhole P150a",
                "attached",
                32_768,
            )],
        );
        let aspen3 = mk_host(
            "aspen3",
            "peer",
            true,
            10,
            32,
            128,
            100,
            vec![
                mk_accel("gpu-0", "amd_rocm_gpu", "Radeon 8060S", "attached", 98_304),
                mk_accel("npu-0", "amd_xdna_npu", "AMD XDNA 2", "attached", 0),
            ],
        );
        let hosts = vec![aspen3, desktop];

        let inv = summarize_silicon_inventory(&hosts);
        assert_eq!(inv.host_count, 2);
        assert_eq!(inv.logical_cores, 64);
        assert_eq!(inv.gpus, 2);
        assert_eq!(inv.npus, 1);

        let rb = route_silicon_workload(&hosts, SiliconWorkload::RustBuild)?;
        assert_eq!(rb.selected_host, "britton-desktop");
        assert_eq!(rb.fallback_host, "aspen3");
        assert_eq!(rb.molten_compute_reserve_argv.len(), 14);

        let ci = route_silicon_workload(&hosts, SiliconWorkload::CiSweep)?;
        assert_eq!(ci.selected_host, "britton-desktop");
        assert_eq!(ci.pool_spec, "pool:host-ram=4294967296");

        let llm = route_silicon_workload(&hosts, SiliconWorkload::LlmReview)?;
        assert_eq!(llm.selected_host, "britton-desktop");
        assert_eq!(llm.fallback_host, "aspen3");

        let emb = route_silicon_workload(&hosts, SiliconWorkload::VeinEmbed)?;
        assert_eq!(emb.selected_host, "aspen3");
        assert_eq!(emb.view, "view:amd-gpu-0");

        let cv = route_silicon_workload(&hosts, SiliconWorkload::CairnVerify)?;
        assert_eq!(cv.selected_host, "britton-desktop");

        let cpu_only = vec![mk_host("cpu-box", "local", true, 5, 16, 64, 50, Vec::new())];
        assert_eq!(
            route_silicon_workload(&cpu_only, SiliconWorkload::LlmReview),
            Err(HotpathError::NoSuitableAccelerator("llm-review"))
        );
        assert_eq!(
            route_silicon_workload(&cpu_only, SiliconWorkload::VeinEmbed),
            Err(HotpathError::NoSuitableAccelerator("vein-embed"))
        );
        assert_eq!(
            route_silicon_workload(&[], SiliconWorkload::RustBuild),
            Err(HotpathError::NoHealthyHosts)
        );
        Ok(())
    }
}
