//! Pure maximal conflict-free Cairn wave-frontier compiler and paired Aspen fast-path
//! claim-fence + `CoW` workspace admission planner.

use std::collections::BTreeSet;

use kiln_domain::{
    Blake3Hex64, CONSTITUTIONAL_TCB_FILES, CONSTITUTIONAL_TCB_PREFIXES, ClaimScope,
    is_constitutional_tcb_path,
};
use serde::{Deserialize, Serialize};

use crate::promotion::is_forbidden_shell_glue_executable;
use crate::{bail_if, dto, err_enum, h_put, mk, wire_enum};

pub const WAVE_DISPATCH_MANIFEST_SCHEMA: &str = "kiln2.wave-dispatch-manifest.v1";
pub const COW_WORKSPACE_FENCE_SCHEMA: &str = "kiln2.cow-workspace-fence-plan.v1";
pub const CAP_ASPEN_CORE: &str = "aspen-core";
pub const CAP_MANTLE_NO_NIX: &str = "mantle-no-nix";
pub const CAP_AUTONOMOUS_NON_TCB: &str = "autonomous-non-tcb";
pub const CAP_TCB_HUMAN_BAN5: &str = "tcb-human-ban5-required";
pub const WORKER_EXECUTORS: [&str; 2] = ["lattice", "herdr-kiln"];
pub const COW_WORKSPACE_PROVIDERS: [&str; 2] = ["molten-vcs-core", "aspen-vcs-gateway"];

macro_rules! state_enums {
    ($($name:ident { $($v:ident),+ $(,)? })*) => {$(
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($v,)+ }
    )*};
}
state_enums! {
    FenceReceiptState { Active, Stale, Reconfigured }
    CowLeaseState { Active, Unprovisioned, Refused }
    WorkspaceIsolation { IsolatedCow, SharedMutable }
}
wire_enum! {
    pub enum DispatchCapabilityTag(as_str) { AutonomousNonTcb => "autonomous-non-tcb", TcbHumanBan5Required => "tcb-human-ban5-required" }
}

dto! {
    pub struct ClaimUnitsManifest {
        pub schema_version: u32, pub units: Vec<String>,
        #[serde(default)] pub generated: Vec<String>, #[serde(default)] pub shared_append: Vec<String>,
    }
    pub struct WaveCandidate {
        pub change_id: String, pub repo: String, pub priority: u8, pub snapshot_digest: String,
        pub footprint_units: Vec<String>, #[serde(default)] pub shared_append_paths: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] pub requested_capability: Option<DispatchCapabilityTag>,
        pub worker_executor: String,
    }
    pub struct WaveFrontierRequest {
        pub wave_id: String, pub policy_digest: String, pub manifest: ClaimUnitsManifest,
        pub candidates: Vec<WaveCandidate>, pub non_claims: Vec<String>,
    }
    pub struct WaveQueueItem {
        pub item_id: String, pub change_id: String, pub repo: String, pub priority: u8,
        pub snapshot_digest: Blake3Hex64, pub claim_scopes: Vec<ClaimScope>,
        pub shared_append_paths: Vec<String>, pub capability_tag: DispatchCapabilityTag,
        pub required_capabilities: Vec<String>, pub worker_executor: String,
    }
    pub struct DeferredWaveCandidate {
        pub change_id: String, pub conflicting_admitted_change_ids: Vec<String>, pub conflicting_units: Vec<String>,
    }
    pub struct CompiledWaveManifest {
        pub schema: String, pub wave_id: String, pub policy_digest: Blake3Hex64,
        pub admitted: Vec<WaveQueueItem>, pub deferred: Vec<DeferredWaveCandidate>,
        pub non_claims: Vec<String>, pub manifest_digest: Blake3Hex64,
    }
    pub struct FastPathFenceReceipt {
        pub claim_id: String, pub group_id: String, pub generation: u64, pub fence_token: u64,
        pub holder_session: String, pub scopes: Vec<ClaimScope>, pub receipt_digest: String,
        pub state: FenceReceiptState,
    }
    pub struct CowWorkspaceLease {
        pub lease_id: String, pub physical_host: String, pub base_tree_digest: String,
        pub workspace_provider: String, pub isolation: WorkspaceIsolation, pub state: CowLeaseState,
    }
    pub struct WorkerLeaseIdentity {
        pub worker_id: String, pub executor: String, pub capabilities: Vec<String>,
    }
    pub struct CowWorkspaceFenceRequest {
        pub item: WaveQueueItem, pub manifest: ClaimUnitsManifest, pub worker: WorkerLeaseIdentity,
        pub fence: FastPathFenceReceipt, pub expected_group_id: String, pub expected_generation: u64,
        pub min_fence_token: u64, pub cow_lease: CowWorkspaceLease,
        #[serde(default)] pub active_wave_scopes: Vec<ClaimScope>, pub non_claims: Vec<String>,
    }
    pub struct CowWorkspaceFencePlan {
        pub schema: String, pub item_id: String, pub change_id: String, pub worker_id: String,
        pub executor: String, pub capability_tag: DispatchCapabilityTag, pub physical_host: String,
        pub claim_id: String, pub group_id: String, pub generation: u64, pub fence_token: u64,
        pub fence_receipt_digest: Blake3Hex64, pub cow_lease_id: String, pub base_tree_digest: Blake3Hex64,
        pub claim_scopes: Vec<ClaimScope>, pub non_claims: Vec<String>, pub plan_digest: Blake3Hex64,
    }
}

err_enum! {
    pub enum WaveDispatchError {
        #[error("required dispatch field `{0}` must not be empty")] EmptyField(&'static str),
        #[error("dispatch manifest/plan requires at least one non-empty non_claim")] EmptyNonClaims,
        #[error("invalid .cairn/claim-units.ncl manifest: {0}")] InvalidManifest(&'static str),
        #[error("duplicate candidate change_id `{0}`")] DuplicateCandidate(String),
        #[error("invalid or synthetic placeholder BLAKE3 digest for `{field}`")] InvalidDigest { field: &'static str },
        #[error("candidate `{change_id}` must declare at least one footprint unit")] EmptyFootprint { change_id: String },
        #[error("whole-repo `.` claim is forbidden in parallel wave dispatch for `{change_id}`")] WholeRepoWaveClaimForbidden { change_id: String },
        #[error("unmapped .cairn/claim-units.ncl unit `{unit}` for `{change_id}`")] UnmappedClaimUnit { change_id: String, unit: String },
        #[error("TCB capability downgrade forbidden for `{change_id}`: footprint intersects constitutional TCB")] TcbCapabilityDowngrade { change_id: String },
        #[error("worker `{worker_id}` lacks `{CAP_TCB_HUMAN_BAN5}` required for TCB change `{change_id}`")] UnauthorizedTcbWorkerLease { worker_id: String, change_id: String },
        #[error("worker `{worker_id}` lacks required capability `{capability}` for `{change_id}`")] MissingWorkerCapability { worker_id: String, change_id: String, capability: String },
        #[error("forbidden or unsupported worker executor `{executor}` for `{change_id}`")] ForbiddenWorkerExecutor { change_id: String, executor: String },
        #[error("overlapping wave footprint between `{left}` and `{right}` on `{unit}`")] OverlappingFootprint { left: String, right: String, unit: String },
        #[error("fast-path fence denied or stale for `{change_id}`: {reason}")] StaleOrMissingFastPathFence { change_id: String, reason: &'static str },
        #[error("fast-path fence for `{change_id}` does not cover scope `{unit}`")] FenceScopeCoverageMissing { change_id: String, unit: String },
        #[error("CoW workspace lease refused for `{change_id}`: {reason}")] CowWorkspaceLeaseRefused { change_id: String, reason: &'static str },
        #[error("unverified physical host `{host}` for `{change_id}` (must be britton-desktop, aspen3, or spark-*)")] UnverifiedPhysicalHost { change_id: String, host: String },
    }
}

use {DispatchCapabilityTag as Tag, WaveDispatchError as E};

impl ClaimUnitsManifest {
    pub fn validate(&self) -> Result<(), E> {
        bail_if! { self.schema_version != 1, E::InvalidManifest("schema_version must be 1") };
        bail_if! { self.units.is_empty() || self.units.iter().any(|u| u.trim().is_empty()), E::InvalidManifest("units must be non-empty") };
        Ok(())
    }
    pub fn matches_unit(&self, path: &str) -> bool {
        norm_path(path)
            .is_some_and(|n| n != "." && self.units.iter().any(|p| pat_match(p, n, true)))
    }
    pub fn is_shared_append(&self, path: &str) -> bool {
        norm_path(path).is_some_and(|n| self.shared_append.iter().any(|p| pat_match(p, n, false)))
    }
    pub fn is_generated(&self, path: &str) -> bool {
        norm_path(path).is_some_and(|n| self.generated.iter().any(|p| pat_match(p, n, false)))
    }
}

pub fn is_verified_physical_host(raw: &str) -> bool {
    let h = raw.trim();
    h == "britton-desktop"
        || h == "aspen3"
        || h.strip_prefix("spark-").is_some_and(|s| {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn unit_intersects_tcb(raw: &str) -> bool {
    norm_path(raw).is_none_or(|n| {
        is_constitutional_tcb_path(n)
            || CONSTITUTIONAL_TCB_FILES
                .iter()
                .any(|&f| n == f || is_prefix(n, f))
            || CONSTITUTIONAL_TCB_PREFIXES.iter().any(|p| {
                let d = p.trim_end_matches('/');
                n == d || is_prefix(d, n) || is_prefix(n, d)
            })
    })
}

pub fn classify_footprint_capability(units: &[String], shared: &[String]) -> Tag {
    if units
        .iter()
        .chain(shared.iter())
        .any(|u| unit_intersects_tcb(u))
    {
        Tag::TcbHumanBan5Required
    } else {
        Tag::AutonomousNonTcb
    }
}

// r[impl kiln2.triad_native.spec_compiled_wave_frontier_dispatch]
pub fn compile_wave_frontier(req: &WaveFrontierRequest) -> Result<CompiledWaveManifest, E> {
    let (wave_id, policy_digest) = (
        req_ne(&req.wave_id, "wave_id")?,
        parse_digest(&req.policy_digest, "policy_digest")?,
    );
    req.manifest.validate()?;
    let non_claims = check_non_claims(&req.non_claims)?;
    let (mut validated, mut seen) = (Vec::with_capacity(req.candidates.len()), BTreeSet::new());
    for cand in &req.candidates {
        let item = validate_candidate(cand, &req.manifest)?;
        bail_if! { !seen.insert(item.change_id.clone()), E::DuplicateCandidate(item.change_id) };
        validated.push(item);
    }
    validated.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.change_id.cmp(&b.change_id))
    });
    let (mut admitted, mut deferred): (Vec<WaveQueueItem>, Vec<DeferredWaveCandidate>) =
        (Vec::new(), Vec::new());
    for item in validated {
        let (mut ids, mut units) = (BTreeSet::new(), BTreeSet::new());
        for p in &admitted {
            if let Some(u) = first_item_conflict(&item, p) {
                ids.insert(p.change_id.clone());
                units.insert(u);
            }
        }
        if ids.is_empty() {
            admitted.push(item);
        } else {
            deferred.push(mk! { DeferredWaveCandidate { change_id: item.change_id, conflicting_admitted_change_ids: ids.into_iter().collect(), conflicting_units: units.into_iter().collect() } });
        }
    }
    let manifest_digest =
        compute_wave_digest(wave_id, &policy_digest, &admitted, &deferred, &non_claims);
    Ok(
        mk! { CompiledWaveManifest { schema: WAVE_DISPATCH_MANIFEST_SCHEMA.to_owned(), wave_id: wave_id.to_owned(), policy_digest, admitted, deferred, non_claims, manifest_digest } },
    )
}

// r[impl kiln2.triad_native.spec_compiled_wave_frontier_dispatch]
pub fn verify_parallel_wave_conflict_free(items: &[WaveQueueItem]) -> Result<(), E> {
    for (idx, item) in items.iter().enumerate() {
        let _ = validate_item_core(&item.change_id, item, None)?;
        if let Some(rest) = items.get(idx.saturating_add(1)..) {
            for other in rest {
                if let Some(unit) = first_item_conflict(item, other) {
                    return Err(
                        mk! { E::OverlappingFootprint { left: item.change_id.clone(), right: other.change_id.clone(), unit } },
                    );
                }
            }
        }
    }
    Ok(())
}

// r[impl kiln2.triad_native.cow_workspace_fastpath_fencing]
pub fn admit_cow_workspace_fence(
    req: &CowWorkspaceFenceRequest,
) -> Result<CowWorkspaceFencePlan, E> {
    let (cid, item_id) = (
        req_ne(&req.item.change_id, "item.change_id")?,
        req_ne(&req.item.item_id, "item.item_id")?,
    );
    req.manifest.validate()?;
    let non_claims = check_non_claims(&req.non_claims)?;
    validate_item_and_worker(cid, &req.item, &req.manifest, &req.worker)?;
    let (fence_digest, claim_id, group_id) = validate_fastpath_fence(cid, req)?;
    let (lease_id, host, base_digest) = validate_cow_lease(cid, &req.cow_lease)?;
    let plan_digest = compute_fence_plan_digest(req, &fence_digest, &base_digest, &non_claims);
    Ok(mk! { CowWorkspaceFencePlan {
        schema: COW_WORKSPACE_FENCE_SCHEMA.to_owned(), item_id: item_id.to_owned(), change_id: cid.to_owned(),
        worker_id: req.worker.worker_id.trim().to_owned(), executor: req.worker.executor.trim().to_owned(),
        capability_tag: req.item.capability_tag, physical_host: host.to_owned(), claim_id: claim_id.to_owned(),
        group_id: group_id.to_owned(), generation: req.fence.generation, fence_token: req.fence.fence_token,
        fence_receipt_digest: fence_digest, cow_lease_id: lease_id.to_owned(), base_tree_digest: base_digest,
        claim_scopes: req.item.claim_scopes.clone(), non_claims, plan_digest,
    } })
}

fn validate_candidate(
    cand: &WaveCandidate,
    manifest: &ClaimUnitsManifest,
) -> Result<WaveQueueItem, E> {
    let (cid, repo, exec) = (
        req_ne(&cand.change_id, "change_id")?,
        req_ne(&cand.repo, "repo")?,
        check_executor(&cand.change_id, &cand.worker_executor)?,
    );
    let snap = parse_digest(&cand.snapshot_digest, "snapshot_digest")?;
    bail_if! { cand.footprint_units.is_empty(), mk! { E::EmptyFootprint { change_id: cid.to_owned() } } };
    let (mut scopes, mut shared): (BTreeSet<ClaimScope>, BTreeSet<String>) =
        (BTreeSet::new(), BTreeSet::new());
    for raw in &cand.footprint_units {
        let norm = validate_mapped_unit(cid, raw, manifest)?;
        if manifest.is_shared_append(norm) {
            shared.insert(norm.to_owned());
        } else if !manifest.is_generated(norm) {
            scopes.insert(mk! { ClaimScope { target: repo.to_owned(), unit: norm.to_owned() } });
        }
    }
    for raw in &cand.shared_append_paths {
        let norm = norm_path(raw).ok_or_else(
            || mk! { E::UnmappedClaimUnit { change_id: cid.to_owned(), unit: raw.clone() } },
        )?;
        bail_if! { norm == ".", mk! { E::WholeRepoWaveClaimForbidden { change_id: cid.to_owned() } } };
        shared.insert(norm.to_owned());
    }
    bail_if! { scopes.is_empty() && shared.is_empty(), mk! { E::EmptyFootprint { change_id: cid.to_owned() } } };
    let (scope_units, shared_vec): (Vec<String>, Vec<String>) = (
        scopes.iter().map(|s| s.unit.clone()).collect(),
        shared.into_iter().collect(),
    );
    let cap = classify_footprint_capability(&scope_units, &shared_vec);
    bail_if! { cand.requested_capability == Some(Tag::AutonomousNonTcb) && cap == Tag::TcbHumanBan5Required, mk! { E::TcbCapabilityDowngrade { change_id: cid.to_owned() } } };
    Ok(mk! { WaveQueueItem {
        item_id: format!("cairn-{cid}"), change_id: cid.to_owned(), repo: repo.to_owned(), priority: cand.priority,
        snapshot_digest: snap, claim_scopes: scopes.into_iter().collect(), shared_append_paths: shared_vec,
        capability_tag: cap, required_capabilities: vec![CAP_ASPEN_CORE.to_owned(), CAP_MANTLE_NO_NIX.to_owned(), cap.as_str().to_owned()],
        worker_executor: exec.to_owned(),
    } })
}

fn validate_item_core(
    cid: &str,
    item: &WaveQueueItem,
    manifest: Option<&ClaimUnitsManifest>,
) -> Result<Tag, E> {
    let _ = check_executor(cid, &item.worker_executor)?;
    bail_if! { item.snapshot_digest.is_repeated_byte_placeholder(), mk! { E::InvalidDigest { field: "snapshot_digest" } } };
    bail_if! { item.claim_scopes.is_empty(), mk! { E::EmptyFootprint { change_id: cid.to_owned() } } };
    for s in &item.claim_scopes {
        if let Some(m) = manifest {
            let _ = validate_mapped_unit(cid, &s.unit, m)?;
        } else {
            bail_if! { s.is_whole_target(), mk! { E::WholeRepoWaveClaimForbidden { change_id: cid.to_owned() } } };
        }
    }
    let units: Vec<String> = item.claim_scopes.iter().map(|s| s.unit.clone()).collect();
    let derived = classify_footprint_capability(&units, &item.shared_append_paths);
    bail_if! { derived == Tag::TcbHumanBan5Required && item.capability_tag != Tag::TcbHumanBan5Required, mk! { E::TcbCapabilityDowngrade { change_id: cid.to_owned() } } };
    Ok(derived)
}

fn validate_item_and_worker(
    cid: &str,
    item: &WaveQueueItem,
    manifest: &ClaimUnitsManifest,
    worker: &WorkerLeaseIdentity,
) -> Result<(), E> {
    let wid = req_ne(&worker.worker_id, "worker.worker_id")?;
    let _ = check_executor(cid, &worker.executor)?;
    let derived = validate_item_core(cid, item, Some(manifest))?;
    let caps: BTreeSet<&str> = worker.capabilities.iter().map(|c| c.trim()).collect();
    bail_if! { derived == Tag::TcbHumanBan5Required && !caps.contains(CAP_TCB_HUMAN_BAN5), mk! { E::UnauthorizedTcbWorkerLease { worker_id: wid.to_owned(), change_id: cid.to_owned() } } };
    for req_cap in [CAP_ASPEN_CORE, CAP_MANTLE_NO_NIX, derived.as_str()] {
        bail_if! { !caps.contains(req_cap), mk! { E::MissingWorkerCapability { worker_id: wid.to_owned(), change_id: cid.to_owned(), capability: req_cap.to_owned() } } };
    }
    Ok(())
}

fn validate_fastpath_fence<'a>(
    cid: &str,
    req: &'a CowWorkspaceFenceRequest,
) -> Result<(Blake3Hex64, &'a str, &'a str), E> {
    let f = &req.fence;
    let stale =
        |reason| mk! { E::StaleOrMissingFastPathFence { change_id: cid.to_owned(), reason } };
    bail_if! { f.state != FenceReceiptState::Active, stale("fence receipt is stale or partition reconfigured") };
    let (claim_id, group_id, exp_gid) = (
        req_ne(&f.claim_id, "fence.claim_id")?,
        req_ne(&f.group_id, "fence.group_id")?,
        req_ne(&req.expected_group_id, "expected_group_id")?,
    );
    let _ = req_ne(&f.holder_session, "fence.holder_session")?;
    bail_if! { group_id != exp_gid, stale("partition group_id mismatch") };
    bail_if! { f.generation == 0 || f.generation != req.expected_generation, stale("partition generation mismatch or zero") };
    bail_if! { f.fence_token == 0 || f.fence_token < req.min_fence_token, stale("monotonic fence_token is zero or stale") };
    let digest = parse_digest(&f.receipt_digest, "fence.receipt_digest")?;
    bail_if! { f.scopes.is_empty(), stale("fence receipt carries zero narrow claim scopes") };
    for s in f.scopes.iter().chain(req.item.claim_scopes.iter()) {
        bail_if! { s.is_whole_target(), mk! { E::WholeRepoWaveClaimForbidden { change_id: cid.to_owned() } } };
        bail_if! { req.active_wave_scopes.iter().any(|a| s.overlaps(a)), mk! { E::OverlappingFootprint { left: cid.to_owned(), right: "active-wave".to_owned(), unit: s.unit.clone() } } };
    }
    for need in &req.item.claim_scopes {
        let covered = f.scopes.iter().any(|fs| {
            fs.target == need.target && (fs.unit == need.unit || is_prefix(&fs.unit, &need.unit))
        });
        bail_if! { !covered, mk! { E::FenceScopeCoverageMissing { change_id: cid.to_owned(), unit: need.unit.clone() } } };
    }
    Ok((digest, claim_id, group_id))
}

fn validate_cow_lease<'a>(
    cid: &str,
    lease: &'a CowWorkspaceLease,
) -> Result<(&'a str, &'a str, Blake3Hex64), E> {
    let refuse = |reason| mk! { E::CowWorkspaceLeaseRefused { change_id: cid.to_owned(), reason } };
    bail_if! { lease.state != CowLeaseState::Active, refuse("CoW workspace lease is unprovisioned or refused") };
    bail_if! { lease.isolation != WorkspaceIsolation::IsolatedCow, refuse("mutable shared checkout is forbidden; isolated CoW lease required") };
    let lid = req_ne(&lease.lease_id, "cow_lease.lease_id")?;
    bail_if! { !COW_WORKSPACE_PROVIDERS.contains(&lease.workspace_provider.trim()), refuse("workspace provider must be molten-vcs-core or aspen-vcs-gateway") };
    let host = req_ne(&lease.physical_host, "cow_lease.physical_host")?;
    bail_if! { !is_verified_physical_host(host), mk! { E::UnverifiedPhysicalHost { change_id: cid.to_owned(), host: host.to_owned() } } };
    Ok((
        lid,
        host,
        parse_digest(&lease.base_tree_digest, "cow_lease.base_tree_digest")?,
    ))
}

fn validate_mapped_unit<'a>(
    cid: &str,
    raw: &'a str,
    manifest: &ClaimUnitsManifest,
) -> Result<&'a str, E> {
    let t = raw.trim();
    bail_if! { t == ".", mk! { E::WholeRepoWaveClaimForbidden { change_id: cid.to_owned() } } };
    let norm = norm_path(t).ok_or_else(
        || mk! { E::UnmappedClaimUnit { change_id: cid.to_owned(), unit: raw.to_owned() } },
    )?;
    bail_if! { !manifest.matches_unit(norm) && !manifest.is_shared_append(norm) && !manifest.is_generated(norm), mk! { E::UnmappedClaimUnit { change_id: cid.to_owned(), unit: norm.to_owned() } } };
    Ok(norm)
}

fn first_item_conflict(a: &WaveQueueItem, b: &WaveQueueItem) -> Option<String> {
    let all_scopes = |it: &WaveQueueItem| -> Vec<ClaimScope> {
        it.claim_scopes
            .iter()
            .cloned()
            .chain(
                it.shared_append_paths
                    .iter()
                    .map(|u| mk! { ClaimScope { target: it.repo.clone(), unit: u.clone() } }),
            )
            .collect()
    };
    let (sa, sb) = (all_scopes(a), all_scopes(b));
    sa.iter()
        .find_map(|x| sb.iter().any(|y| x.overlaps(y)).then(|| x.unit.clone()))
}

fn check_executor<'a>(cid: &str, raw: &'a str) -> Result<&'a str, E> {
    let t = raw.trim();
    bail_if! { t.is_empty() || is_forbidden_shell_glue_executable(t) || t.eq_ignore_ascii_case("nix") || !WORKER_EXECUTORS.contains(&t), mk! { E::ForbiddenWorkerExecutor { change_id: cid.to_owned(), executor: raw.to_owned() } } };
    Ok(t)
}
fn req_ne<'a>(raw: &'a str, field: &'static str) -> Result<&'a str, E> {
    let t = raw.trim();
    (!t.is_empty()).then_some(t).ok_or(E::EmptyField(field))
}
fn parse_digest(raw: &str, field: &'static str) -> Result<Blake3Hex64, E> {
    let t = raw.trim();
    Blake3Hex64::parse_non_placeholder_wire(t.strip_prefix("blake3:").unwrap_or(t))
        .map_err(|_| mk! { E::InvalidDigest { field } })
}
fn check_non_claims(raw: &[String]) -> Result<Vec<String>, E> {
    bail_if! { raw.is_empty() || raw.iter().any(|c| c.trim().is_empty()), E::EmptyNonClaims };
    Ok(raw.iter().map(|c| c.trim().to_owned()).collect())
}
fn norm_path(raw: &str) -> Option<&str> {
    let t = raw.trim().trim_end_matches('/');
    if t.is_empty() || t.starts_with('/') || t.contains('\\') || t.split('/').any(|s| s == "..") {
        return None;
    }
    let n = t.trim_start_matches("./");
    (!n.is_empty() && !n.starts_with('/')).then_some(n)
}
fn is_prefix(prefix: &str, candidate: &str) -> bool {
    candidate
        .strip_prefix(prefix)
        .is_some_and(|r| r.starts_with('/'))
}
fn seg_matches(pat: &str, seg: &str) -> bool {
    if pat == "*" {
        !seg.is_empty()
    } else if let Some(s) = pat.strip_prefix('*') {
        !seg.is_empty() && seg.ends_with(s)
    } else {
        pat == seg
    }
}
fn pat_match(pat: &str, path: &str, prefix_mode: bool) -> bool {
    let (ps, xs): (Vec<&str>, Vec<&str>) =
        (pat.trim().split('/').collect(), path.split('/').collect());
    if !prefix_mode && ps.len() == 1 && ps.first().is_some_and(|p| p.starts_with('*')) {
        return xs
            .last()
            .is_some_and(|l| ps.first().is_some_and(|p| seg_matches(p, l)));
    }
    (if prefix_mode {
        xs.len() >= ps.len()
    } else {
        xs.len() == ps.len()
    }) && ps.iter().zip(xs.iter()).all(|(p, x)| seg_matches(p, x))
}

fn compute_wave_digest(
    wave_id: &str,
    policy: &Blake3Hex64,
    admitted: &[WaveQueueItem],
    deferred: &[DeferredWaveCandidate],
    non_claims: &[String],
) -> Blake3Hex64 {
    let mut h = blake3::Hasher::new();
    h_put! { h, b"kiln2.wave-dispatch-manifest.v1\0", WAVE_DISPATCH_MANIFEST_SCHEMA.as_bytes(), b"\0", wave_id.as_bytes(), b"\0", policy.as_bytes() };
    for it in admitted {
        h_put! { h, b"\x1e", it.item_id.as_bytes(), b"|", it.change_id.as_bytes(), b"|", it.repo.as_bytes(), b"|", it.capability_tag.as_str().as_bytes(), b"|", it.worker_executor.as_bytes(), b"|", it.snapshot_digest.as_bytes(), &[it.priority] };
        for s in &it.claim_scopes {
            h_put! { h, b"\x1f", s.unit.as_bytes() };
        }
    }
    for d in deferred {
        h_put! { h, b"\x1d", d.change_id.as_bytes() };
    }
    for nc in non_claims {
        h_put! { h, b"\x1c", nc.as_bytes() };
    }
    crate::b3_done(&h)
}

fn compute_fence_plan_digest(
    req: &CowWorkspaceFenceRequest,
    fence_d: &Blake3Hex64,
    base_d: &Blake3Hex64,
    non_claims: &[String],
) -> Blake3Hex64 {
    let mut h = blake3::Hasher::new();
    h_put! { h, b"kiln2.cow-workspace-fence-plan.v1\0", COW_WORKSPACE_FENCE_SCHEMA.as_bytes(), b"\0", req.item.item_id.trim().as_bytes(), b"\0", req.item.change_id.trim().as_bytes(), b"\0", req.worker.worker_id.trim().as_bytes(), b"\0", req.cow_lease.physical_host.trim().as_bytes(), b"\0", req.fence.claim_id.trim().as_bytes(), b"\0", req.fence.group_id.trim().as_bytes(), b"\0", fence_d.as_bytes(), b"\0", req.cow_lease.lease_id.trim().as_bytes(), b"\0", base_d.as_bytes(), &req.fence.generation.to_le_bytes(), &req.fence.fence_token.to_le_bytes() };
    for s in &req.item.claim_scopes {
        h_put! { h, b"\x1f", s.target.as_bytes(), b":", s.unit.as_bytes() };
    }
    for nc in non_claims {
        h_put! { h, b"\x1c", nc.as_bytes() };
    }
    crate::b3_done(&h)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn kiln2_manifest() -> ClaimUnitsManifest {
        ClaimUnitsManifest {
            schema_version: 1,
            units: vec![
                "crates/*".to_owned(),
                "checks".to_owned(),
                "checks/*".to_owned(),
                "contracts/*".to_owned(),
                "verification/*".to_owned(),
                "workflows".to_owned(),
                "scripts".to_owned(),
                "deploy".to_owned(),
                "evidence".to_owned(),
                "docs".to_owned(),
                ".cairn/changes/*".to_owned(),
                ".cairn/specs/*".to_owned(),
            ],
            generated: vec![
                "Cargo.lock".to_owned(),
                "mantle.lock".to_owned(),
                "*.generated.json".to_owned(),
            ],
            shared_append: vec!["Cargo.toml".to_owned(), "crates/*/src/lib.rs".to_owned()],
        }
    }

    fn hex_digest(seed: &[u8]) -> String {
        Blake3Hex64::hash_bytes(seed).to_hex()
    }

    fn sample_non_claims() -> Vec<String> {
        vec![
            "conflict-free footprints do not prove semantic commutativity across concurrent changes"
                .to_owned(),
            "narrow fast-path claim fences do not bypass Rising-Tide or Ban 5 merge gates"
                .to_owned(),
        ]
    }

    fn candidate(
        id: &str,
        priority: u8,
        units: &[&str],
        shared: &[&str],
        exec: &str,
    ) -> WaveCandidate {
        WaveCandidate {
            change_id: id.to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            priority,
            snapshot_digest: hex_digest(id.as_bytes()),
            footprint_units: units.iter().map(|s| (*s).to_owned()).collect(),
            shared_append_paths: shared.iter().map(|s| (*s).to_owned()).collect(),
            requested_capability: None,
            worker_executor: exec.to_owned(),
        }
    }

    fn sample_fence_request(item: WaveQueueItem, host: &str) -> CowWorkspaceFenceRequest {
        CowWorkspaceFenceRequest {
            manifest: kiln2_manifest(),
            worker: WorkerLeaseIdentity {
                worker_id: "worker-spark-1".to_owned(),
                executor: "herdr-kiln".to_owned(),
                capabilities: item.required_capabilities.clone(),
            },
            fence: FastPathFenceReceipt {
                claim_id: "clm-wave9b-01".to_owned(),
                group_id: "aspen-claims-g1".to_owned(),
                generation: 4,
                fence_token: 17,
                holder_session: "herdr-kiln@spark-01".to_owned(),
                scopes: item.claim_scopes.clone(),
                receipt_digest: hex_digest(b"fence-receipt-17"),
                state: FenceReceiptState::Active,
            },
            expected_group_id: "aspen-claims-g1".to_owned(),
            expected_generation: 4,
            min_fence_token: 17,
            cow_lease: CowWorkspaceLease {
                lease_id: "vwl-001".to_owned(),
                physical_host: host.to_owned(),
                base_tree_digest: hex_digest(b"base-tree-rev-9b"),
                workspace_provider: "aspen-vcs-gateway".to_owned(),
                isolation: WorkspaceIsolation::IsolatedCow,
                state: CowLeaseState::Active,
            },
            active_wave_scopes: Vec::new(),
            non_claims: sample_non_claims(),
            item,
        }
    }

    #[test]
    fn wave_frontier_is_order_independent_maximal_and_tags_tcb_strictly() -> TestResult {
        let c1 = candidate(
            "aspen-live-raft-runtime-and-vault-edge",
            1,
            &["crates/kiln-cli", "docs"],
            &[],
            "lattice",
        );
        let c2 = candidate(
            "factory-spec-compiled-swarm-dispatch",
            2,
            &["crates/kiln-lattice-compiler", "scripts"],
            &[],
            "herdr-kiln",
        );
        let c3 = candidate(
            "factory-proof-carrying-merge-train",
            3,
            &["crates/kiln-domain", "workflows"],
            &[],
            "lattice",
        );
        let c4 = candidate(
            "cli-followup-colliding",
            4,
            &["crates/kiln-cli"],
            &[],
            "lattice",
        );

        let req_a = WaveFrontierRequest {
            wave_id: "wave-9b".to_owned(),
            policy_digest: hex_digest(b"policy-wave-9b"),
            manifest: kiln2_manifest(),
            candidates: vec![c1.clone(), c2.clone(), c3.clone(), c4.clone()],
            non_claims: sample_non_claims(),
        };
        let req_b = WaveFrontierRequest {
            candidates: vec![c4, c3, c2, c1],
            ..req_a.clone()
        };

        let m_a = compile_wave_frontier(&req_a)?;
        let m_b = compile_wave_frontier(&req_b)?;
        assert_eq!(m_a, m_b);
        assert_eq!(m_a.schema, WAVE_DISPATCH_MANIFEST_SCHEMA);
        assert_eq!(m_a.admitted.len(), 3);
        assert_eq!(m_a.deferred.len(), 1);
        assert_eq!(
            m_a.deferred.first().map(|d| d.change_id.as_str()),
            Some("cli-followup-colliding")
        );
        assert_eq!(
            m_a.admitted.first().map(|i| i.capability_tag),
            Some(DispatchCapabilityTag::AutonomousNonTcb)
        );
        assert_eq!(
            m_a.admitted.get(1).map(|i| i.capability_tag),
            Some(DispatchCapabilityTag::AutonomousNonTcb)
        );
        assert_eq!(
            m_a.admitted.get(2).map(|i| i.capability_tag),
            Some(DispatchCapabilityTag::TcbHumanBan5Required)
        );
        verify_parallel_wave_conflict_free(&m_a.admitted)?;

        // JSON round-trip succeeds cleanly.
        let encoded = serde_json::to_string(&m_a)?;
        let decoded: CompiledWaveManifest = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, m_a);
        Ok(())
    }

    #[test]
    fn wave_frontier_serializes_hierarchical_prefix_and_shared_append_collisions() -> TestResult {
        // Hierarchical prefix collision: checks vs checks/octet-anti-theater.
        let parent = candidate("chk-parent", 1, &["checks"], &[], "lattice");
        let child = candidate(
            "chk-child",
            2,
            &["checks/octet-anti-theater"],
            &[],
            "lattice",
        );
        let req = WaveFrontierRequest {
            wave_id: "wave-hier".to_owned(),
            policy_digest: hex_digest(b"pol-hier"),
            manifest: kiln2_manifest(),
            candidates: vec![child, parent],
            non_claims: sample_non_claims(),
        };
        let compiled = compile_wave_frontier(&req)?;
        assert_eq!(compiled.admitted.len(), 1);
        assert_eq!(compiled.deferred.len(), 1);
        assert_eq!(
            compiled.admitted.first().map(|i| i.change_id.as_str()),
            Some("chk-parent")
        );
        assert_eq!(
            compiled.admitted.first().map(|i| i.capability_tag),
            Some(DispatchCapabilityTag::TcbHumanBan5Required)
        );

        // shared_append collision on Cargo.toml serializes into deferred.
        let sa_a = candidate(
            "sa-a",
            1,
            &["crates/kiln-cli", "Cargo.toml"],
            &[],
            "lattice",
        );
        let sa_b = candidate(
            "sa-b",
            2,
            &["crates/kiln-projections", "Cargo.toml"],
            &[],
            "lattice",
        );
        let sa_req = WaveFrontierRequest {
            wave_id: "wave-sa".to_owned(),
            policy_digest: hex_digest(b"pol-sa"),
            manifest: kiln2_manifest(),
            candidates: vec![sa_b, sa_a],
            non_claims: sample_non_claims(),
        };
        let sa_compiled = compile_wave_frontier(&sa_req)?;
        assert_eq!(sa_compiled.admitted.len(), 1);
        assert_eq!(sa_compiled.deferred.len(), 1);
        Ok(())
    }

    #[test]
    fn deny_placeholder_digests_tcb_downgrade_unmapped_units_whole_repo_and_shell_glue() {
        let placeholder_hex = "a".repeat(64);
        let base_req = WaveFrontierRequest {
            wave_id: "wave-deny".to_owned(),
            policy_digest: hex_digest(b"pol-deny"),
            manifest: kiln2_manifest(),
            candidates: vec![candidate("chg-ok", 1, &["scripts"], &[], "lattice")],
            non_claims: sample_non_claims(),
        };

        // Synthetic repeated-byte placeholder policy digest -> DENY.
        let mut bad_pol = base_req.clone();
        bad_pol.policy_digest = placeholder_hex.clone();
        assert_eq!(
            compile_wave_frontier(&bad_pol),
            Err(WaveDispatchError::InvalidDigest {
                field: "policy_digest"
            })
        );

        // Synthetic placeholder snapshot digest -> DENY.
        let mut bad_snap = base_req.clone();
        if let Some(c) = bad_snap.candidates.first_mut() {
            c.snapshot_digest = placeholder_hex;
        }
        assert_eq!(
            compile_wave_frontier(&bad_snap),
            Err(WaveDispatchError::InvalidDigest {
                field: "snapshot_digest"
            })
        );

        // Unmapped unit (e.g. bare `crates` or `mystery/dir`) -> DENY.
        let mut unmapped = base_req.clone();
        unmapped.candidates = vec![candidate("chg-unmapped", 1, &["crates"], &[], "lattice")];
        assert!(matches!(
            compile_wave_frontier(&unmapped),
            Err(WaveDispatchError::UnmappedClaimUnit { .. })
        ));

        // Whole-repo `.` wave claim -> DENY.
        let mut whole = base_req.clone();
        whole.candidates = vec![candidate("chg-whole", 1, &["."], &[], "lattice")];
        assert!(matches!(
            compile_wave_frontier(&whole),
            Err(WaveDispatchError::WholeRepoWaveClaimForbidden { .. })
        ));

        // TCB capability downgrade (`crates/kiln-domain` tagged `autonomous-non-tcb`) -> DENY.
        let mut tcb_down = base_req.clone();
        let mut tcb_cand = candidate("chg-tcb", 1, &["crates/kiln-domain"], &[], "lattice");
        tcb_cand.requested_capability = Some(DispatchCapabilityTag::AutonomousNonTcb);
        tcb_down.candidates = vec![tcb_cand];
        assert!(matches!(
            compile_wave_frontier(&tcb_down),
            Err(WaveDispatchError::TcbCapabilityDowngrade { .. })
        ));

        // Forbidden shell glue or Nix executor -> DENY.
        for bad_exec in ["sh", "bash", "python3", "nix", "custom-runner"] {
            let mut bad = base_req.clone();
            bad.candidates = vec![candidate("chg-exec", 1, &["scripts"], &[], bad_exec)];
            assert!(matches!(
                compile_wave_frontier(&bad),
                Err(WaveDispatchError::ForbiddenWorkerExecutor { .. })
            ));
        }

        // Empty non_claims -> DENY.
        let mut no_nc = base_req;
        no_nc.non_claims.clear();
        assert_eq!(
            compile_wave_frontier(&no_nc),
            Err(WaveDispatchError::EmptyNonClaims)
        );
    }

    #[test]
    fn cow_workspace_fence_admits_verified_physical_hosts_deterministically() -> TestResult {
        let wave = compile_wave_frontier(&WaveFrontierRequest {
            wave_id: "wave-cow-ok".to_owned(),
            policy_digest: hex_digest(b"pol-cow-ok"),
            manifest: kiln2_manifest(),
            candidates: vec![candidate(
                "factory-spec-compiled-swarm-dispatch",
                1,
                &["crates/kiln-lattice-compiler", "scripts"],
                &[],
                "herdr-kiln",
            )],
            non_claims: sample_non_claims(),
        })?;
        let item = wave
            .admitted
            .first()
            .ok_or("missing admitted item")?
            .clone();

        for host in ["britton-desktop", "aspen3", "spark-01", "spark-gpu-2"] {
            let req = sample_fence_request(item.clone(), host);
            let plan_a = admit_cow_workspace_fence(&req)?;
            let plan_b = admit_cow_workspace_fence(&req)?;
            assert_eq!(plan_a, plan_b);
            assert_eq!(plan_a.schema, COW_WORKSPACE_FENCE_SCHEMA);
            assert_eq!(plan_a.physical_host, host);
            assert!(!plan_a.non_claims.is_empty());
        }
        Ok(())
    }

    #[test]
    fn cow_workspace_fence_rejects_overlap_stale_fence_bad_host_bad_cow_and_tcb_worker()
    -> TestResult {
        let wave = compile_wave_frontier(&WaveFrontierRequest {
            wave_id: "wave-cow-deny".to_owned(),
            policy_digest: hex_digest(b"pol-cow-deny"),
            manifest: kiln2_manifest(),
            candidates: vec![
                candidate(
                    "non-tcb-item",
                    1,
                    &["crates/kiln-lattice-compiler"],
                    &[],
                    "lattice",
                ),
                candidate("tcb-item", 2, &["crates/kiln-domain"], &[], "lattice"),
            ],
            non_claims: sample_non_claims(),
        })?;
        let non_tcb = wave.admitted.first().ok_or("missing non-tcb")?.clone();
        let tcb = wave.admitted.get(1).ok_or("missing tcb")?.clone();
        let base = sample_fence_request(non_tcb, "britton-desktop");

        // Overlapping active wave scope (hierarchical prefix) -> DENY.
        let mut overlap = base.clone();
        overlap.active_wave_scopes = vec![ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: "crates/kiln-lattice-compiler/src".to_owned(),
        }];
        assert!(matches!(
            admit_cow_workspace_fence(&overlap),
            Err(WaveDispatchError::OverlappingFootprint { .. })
        ));

        // Stale or reconfigured fast-path fence -> DENY.
        let mut stale = base.clone();
        stale.fence.state = FenceReceiptState::Reconfigured;
        assert!(matches!(
            admit_cow_workspace_fence(&stale),
            Err(WaveDispatchError::StaleOrMissingFastPathFence { .. })
        ));

        // Stale fence token (< min_fence_token) -> DENY.
        let mut low_tok = base.clone();
        low_tok.fence.fence_token = 16;
        assert!(matches!(
            admit_cow_workspace_fence(&low_tok),
            Err(WaveDispatchError::StaleOrMissingFastPathFence { .. })
        ));

        // Whole-repo `.` fence scope -> DENY.
        let mut whole_fence = base.clone();
        whole_fence.fence.scopes = vec![ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: ".".to_owned(),
        }];
        assert!(matches!(
            admit_cow_workspace_fence(&whole_fence),
            Err(WaveDispatchError::WholeRepoWaveClaimForbidden { .. })
        ));

        // Unprovisioned or shared-mutable CoW workspace -> DENY.
        let mut unprov = base.clone();
        unprov.cow_lease.state = CowLeaseState::Unprovisioned;
        assert!(matches!(
            admit_cow_workspace_fence(&unprov),
            Err(WaveDispatchError::CowWorkspaceLeaseRefused { .. })
        ));
        let mut mutable = base.clone();
        mutable.cow_lease.isolation = WorkspaceIsolation::SharedMutable;
        assert!(matches!(
            admit_cow_workspace_fence(&mutable),
            Err(WaveDispatchError::CowWorkspaceLeaseRefused { .. })
        ));

        // Unverified physical host -> DENY.
        let mut bad_host = base.clone();
        bad_host.cow_lease.physical_host = "rogue-laptop".to_owned();
        assert!(matches!(
            admit_cow_workspace_fence(&bad_host),
            Err(WaveDispatchError::UnverifiedPhysicalHost { .. })
        ));

        // Synthetic placeholder base_tree_digest -> DENY.
        let mut bad_base = base;
        bad_base.cow_lease.base_tree_digest = "0".repeat(64);
        assert_eq!(
            admit_cow_workspace_fence(&bad_base),
            Err(WaveDispatchError::InvalidDigest {
                field: "cow_lease.base_tree_digest"
            })
        );

        // Non-TCB autonomous worker attempting to lease a TCB item -> DENY.
        let mut tcb_req = sample_fence_request(tcb, "aspen3");
        tcb_req.worker.capabilities = vec![
            CAP_ASPEN_CORE.to_owned(),
            CAP_MANTLE_NO_NIX.to_owned(),
            CAP_AUTONOMOUS_NON_TCB.to_owned(),
        ];
        assert!(matches!(
            admit_cow_workspace_fence(&tcb_req),
            Err(WaveDispatchError::UnauthorizedTcbWorkerLease { .. })
        ));
        Ok(())
    }
}
