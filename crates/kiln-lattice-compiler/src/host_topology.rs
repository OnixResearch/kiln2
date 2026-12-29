//! Transport-neutral host-control topology and evacuation binding backed by `host_control_core`.

use core::net::IpAddr;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

pub use host_control_core::profiles::{
    MappingError, SemanticStatus, StreamItem, StreamState, advance_stream, map_animus_status,
    validate_scoped_index,
};
pub use host_control_core::wire::SelectorWire;
pub use host_control_core::{
    HostControlEnvelope, HostControlError, HostOperation, HostResourceKind, HostSelector,
    HostSelectorDraft, HostSemanticStatus, HostTopologyResource, HostTopologyResourceDraft,
    HostTopologySnapshot, HostTopologySnapshotDraft, SelectorLifetime, TopologyCommand,
    TopologyCommandDraft,
};
use kiln_domain::{Blake3Hex64, HostDrainPlan};
use lattice_workflow_contract::rising_tide::HostEndpointObservation;

use crate::{bail_if, dto, err_enum, h_put, mk};

pub const HOST_EVACUATION_TOPOLOGY_SCHEMA: &str = "kiln2.host-evacuation-topology.v1";
pub const HOST_CONTROL_PROTOCOL_VERSION: &str = "animus-host-control-v1";
const SOURCE_SUPPORTED_OPERATIONS: [&str; 5] = ["focus", "close", "read", "wait", "subscribe"];
const DESTINATION_SUPPORTED_OPERATIONS: [&str; 5] =
    ["focus", "read", "wait", "subscribe", "apply_layout"];
const EVACUATION_ENVELOPE_FEATURES: [&str; 2] = ["waits", "bounded_reads"];

dto! {
    pub struct PhysicalHostObservation {
        pub physical_host_id: String, pub routable_address: String, pub topology_revision: u64,
        pub semantic_status: String, #[serde(default)] pub hosted_resource_ids: Vec<String>,
    }
    pub struct HostEvacuationTopologySummary {
        pub schema: String, pub plan_id: Blake3Hex64, pub source_host_id: String,
        pub source_routable_address: String, pub source_revision: u64, pub destination_host_id: String,
        pub destination_routable_address: String, pub destination_revision: u64,
        pub selector_wires: Vec<SelectorWire>, pub evacuation_command_count: usize, pub topology_digest: Blake3Hex64,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostEvacuationTopology {
    pub schema: String,
    pub plan_id: Blake3Hex64,
    pub source_host_id: String,
    pub source_routable_address: String,
    pub destination_host_id: String,
    pub destination_routable_address: String,
    pub source_status: SemanticStatus,
    pub destination_status: SemanticStatus,
    pub source_snapshot: HostTopologySnapshot,
    pub destination_snapshot: HostTopologySnapshot,
    pub source_resources: Vec<HostTopologyResource>,
    pub evacuation_selectors: Vec<HostSelector>,
    pub evacuation_envelopes: Vec<HostControlEnvelope>,
    pub selector_wires: Vec<SelectorWire>,
    pub topology_digest: Blake3Hex64,
}

impl HostEvacuationTopology {
    pub fn to_wire_summary(&self) -> HostEvacuationTopologySummary {
        mk! { HostEvacuationTopologySummary { schema: self.schema.clone(), plan_id: self.plan_id, source_host_id: self.source_host_id.clone(), source_routable_address: self.source_routable_address.clone(), source_revision: self.source_snapshot.revision(), destination_host_id: self.destination_host_id.clone(), destination_routable_address: self.destination_routable_address.clone(), destination_revision: self.destination_snapshot.revision(), selector_wires: self.selector_wires.clone(), evacuation_command_count: self.evacuation_envelopes.len(), topology_digest: self.topology_digest, } }
    }
    pub fn host_endpoints(&self) -> [HostEndpointObservation; 2] {
        [
            mk! { HostEndpointObservation { physical_host_id: self.source_host_id.clone(), routable_address: self.source_routable_address.clone() } },
            mk! { HostEndpointObservation { physical_host_id: self.destination_host_id.clone(), routable_address: self.destination_routable_address.clone() } },
        ]
    }
    pub fn verify_source_command(
        &self,
        selector: &HostSelector,
        operation: &str,
    ) -> Result<TopologyCommand, HostTopologyError> {
        if selector.lifetime() == SelectorLifetime::Live {
            validate_scoped_index(
                self.source_snapshot.host_id(),
                selector.host_id(),
                self.source_snapshot.revision(),
                selector.revision(),
            )?;
        }
        Ok(TopologyCommand::validate(
            &self.source_snapshot,
            mk! { TopologyCommandDraft { operation, selector: Some(selector), label: None } },
        )?)
    }
}

err_enum! {
    pub enum HostTopologyError {
        #[error("drain plan must specify distinct non-empty source and destination hosts")] InvalidDrainHosts,
        #[error("duplicate physical host observation for `{host_id}`")] DuplicateHostObservation { host_id: String },
        #[error("missing physical host observation for `{host_id}`")] MissingHostObservation { host_id: String },
        #[error("invalid or non-routable endpoint `{address}` for host `{host_id}`")] InvalidRoutableAddress { host_id: String, address: String },
        #[error("distinct physical hosts `{existing_host}` and `{conflicting_host}` share routable address `{address}`")] SharedRoutableAddress { existing_host: String, conflicting_host: String, address: String },
        #[error("host `{host_id}` reported uninitialized topology revision 0")] ZeroTopologyRevision { host_id: String },
        #[error("destination host `{host_id}` is in failed semantic state and cannot accept drain")] DestinationHostFailed { host_id: String },
        #[error("drain resource `{resource_id}` is not observed on source host `{source_host}`")] MissingHostedResource { resource_id: String, source_host: String },
        #[error("drain resource `{resource_id}` is already observed on destination host `{destination_host}` (split-brain)")] SplitBrainResource { resource_id: String, destination_host: String },
        #[error("duplicate resource `{resource_id}` in drain plan")] DuplicateDrainResource { resource_id: String },
        #[error("host-control contract validation failed: {0:?}")] HostControl(HostControlError),
        #[error("host-control profile mapping failed: {0:?}")] ProfileMapping(MappingError),
    }
}
impl From<HostControlError> for HostTopologyError {
    fn from(v: HostControlError) -> Self {
        Self::HostControl(v)
    }
}
impl From<MappingError> for HostTopologyError {
    fn from(v: MappingError) -> Self {
        Self::ProfileMapping(v)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NegotiationState {
    Pending,
    Negotiated,
}

pub fn advance_evacuation_stream(
    negotiation: NegotiationState,
    state: StreamState,
    item: StreamItem,
) -> Result<StreamState, HostTopologyError> {
    Ok(advance_stream(
        negotiation == NegotiationState::Negotiated,
        state,
        item,
    )?)
}

pub fn validate_drain_host_topology(
    plan: &HostDrainPlan,
    observations: &[PhysicalHostObservation],
) -> Result<HostEvacuationTopology, HostTopologyError> {
    let (src_h, dst_h) = (plan.host.trim(), plan.destination_host.trim());
    let (src_obs, dst_obs, source_status, destination_status) =
        resolve_drain_hosts(src_h, dst_h, observations)?;
    let mut src = build_source_selectors_and_resources(plan, src_obs, dst_obs)?;
    let dest_wire = workspace_selector_wire(dst_h, dst_obs.topology_revision);
    let dest_sel = dest_wire.validate()?;
    src.wires.push(dest_wire);
    let source_snapshot = make_snapshot(
        src_h,
        src_obs.topology_revision,
        &src.selectors,
        &SOURCE_SUPPORTED_OPERATIONS,
    )?;
    let destination_snapshot = make_snapshot(
        dst_h,
        dst_obs.topology_revision,
        std::slice::from_ref(&dest_sel),
        &DESTINATION_SUPPORTED_OPERATIONS,
    )?;
    let evacuation_envelopes =
        build_evacuation_envelopes(plan, &source_snapshot, &src.evacuation_selectors)?;
    let topology_digest = compute_topology_digest(
        plan,
        src_obs,
        dst_obs,
        &src.wires,
        evacuation_envelopes.len(),
    );
    Ok(mk! { HostEvacuationTopology {
        schema: HOST_EVACUATION_TOPOLOGY_SCHEMA.to_owned(), plan_id: plan.plan_id,
        source_host_id: src_h.to_owned(), source_routable_address: src_obs.routable_address.trim().to_owned(),
        destination_host_id: dst_h.to_owned(), destination_routable_address: dst_obs.routable_address.trim().to_owned(),
        source_status, destination_status, source_snapshot, destination_snapshot,
        source_resources: src.resources, evacuation_selectors: src.evacuation_selectors,
        evacuation_envelopes, selector_wires: src.wires, topology_digest,
    } })
}

type ResolvedDrainHosts<'a> = (
    &'a PhysicalHostObservation,
    &'a PhysicalHostObservation,
    SemanticStatus,
    SemanticStatus,
);

fn resolve_drain_hosts<'a>(
    src_h: &str,
    dst_h: &str,
    observations: &'a [PhysicalHostObservation],
) -> Result<ResolvedDrainHosts<'a>, HostTopologyError> {
    bail_if! { src_h.is_empty() || dst_h.is_empty() || src_h == dst_h, HostTopologyError::InvalidDrainHosts };
    let idx = index_and_validate_observations(observations)?;
    let get = |h: &str| {
        idx.get(h).copied().ok_or_else(
            || mk! { HostTopologyError::MissingHostObservation { host_id: h.to_owned() } },
        )
    };
    let (src_obs, dst_obs) = (get(src_h)?, get(dst_h)?);
    let src_st = map_animus_status(src_obs.semantic_status.trim())?;
    let dst_st = map_animus_status(dst_obs.semantic_status.trim())?;
    let _ = HostSemanticStatus::parse(src_obs.semantic_status.trim())?;
    bail_if! { HostSemanticStatus::parse(dst_obs.semantic_status.trim())? == HostSemanticStatus::Failed || dst_st == SemanticStatus::Failed, mk! { HostTopologyError::DestinationHostFailed { host_id: dst_h.to_owned() } } };
    Ok((src_obs, dst_obs, src_st, dst_st))
}

fn hosted_resource_set(obs: &PhysicalHostObservation) -> BTreeSet<&str> {
    obs.hosted_resource_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .collect()
}

fn workspace_selector_wire(host_id: &str, revision: u64) -> SelectorWire {
    mk! { SelectorWire { host_id: host_id.to_owned(), resource_id: format!("host-workspace:{host_id}"), kind: HostResourceKind::Workspace.as_str().to_owned(), lifetime: SelectorLifetime::Durable.as_str().to_owned(), revision } }
}

fn index_and_validate_observations(
    observations: &[PhysicalHostObservation],
) -> Result<BTreeMap<String, &PhysicalHostObservation>, HostTopologyError> {
    let mut by_host: BTreeMap<String, &PhysicalHostObservation> = BTreeMap::new();
    let mut addr_owner: BTreeMap<String, String> = BTreeMap::new();
    for obs in observations {
        let hid = obs.physical_host_id.trim();
        bail_if! { hid.is_empty(), HostTopologyError::InvalidDrainHosts };
        bail_if! { obs.topology_revision == 0, mk! { HostTopologyError::ZeroTopologyRevision { host_id: hid.to_owned() } } };
        let addr = normalize_routable_endpoint(&obs.routable_address).ok_or_else(|| {
            mk! { HostTopologyError::InvalidRoutableAddress { host_id: hid.to_owned(), address: obs.routable_address.clone() } }
        })?;
        if let Some(ex) = addr_owner.get(&addr) {
            bail_if! { ex != hid, mk! { HostTopologyError::SharedRoutableAddress { existing_host: ex.clone(), conflicting_host: hid.to_owned(), address: addr } } };
        } else {
            addr_owner.insert(addr, hid.to_owned());
        }
        bail_if! { by_host.insert(hid.to_owned(), obs).is_some(), mk! { HostTopologyError::DuplicateHostObservation { host_id: hid.to_owned() } } };
    }
    Ok(by_host)
}

fn make_snapshot(
    host_id: &str,
    revision: u64,
    selectors: &[HostSelector],
    supported_operations: &[&str],
) -> Result<HostTopologySnapshot, HostTopologyError> {
    Ok(HostTopologySnapshot::validate(
        mk! { HostTopologySnapshotDraft { host_id, revision, selectors, labels: &[host_id], supported_operations } },
    )?)
}

#[derive(Default)]
struct SourceTopologyParts {
    selectors: Vec<HostSelector>,
    resources: Vec<HostTopologyResource>,
    evacuation_selectors: Vec<HostSelector>,
    wires: Vec<SelectorWire>,
}
impl SourceTopologyParts {
    fn push_resource(
        &mut self,
        wire: SelectorWire,
        label: &str,
        provenance: &str,
        focused: bool,
        status: &str,
    ) -> Result<HostSelector, HostTopologyError> {
        let sel = wire.validate()?;
        self.resources.push(HostTopologyResource::validate(
            mk! { HostTopologyResourceDraft { selector: &sel, label: Some(label), cwd_summary: None, provenance_summary: Some(provenance), focused, status: Some(status) } },
        )?);
        self.selectors.push(sel.clone());
        self.wires.push(wire);
        Ok(sel)
    }
}

fn build_source_selectors_and_resources(
    plan: &HostDrainPlan,
    src_obs: &PhysicalHostObservation,
    dst_obs: &PhysicalHostObservation,
) -> Result<SourceTopologyParts, HostTopologyError> {
    let (src_h, dst_h, status) = (
        plan.host.trim(),
        plan.destination_host.trim(),
        src_obs.semantic_status.trim(),
    );
    let (src_hosted, dst_hosted) = (hosted_resource_set(src_obs), hosted_resource_set(dst_obs));
    let (mut seen, mut parts) = (BTreeSet::new(), SourceTopologyParts::default());
    parts.push_resource(
        workspace_selector_wire(src_h, src_obs.topology_revision),
        src_h,
        "kiln2-host-drain-source",
        true,
        status,
    )?;
    let mut add = |ids: &[String],
                   kind: HostResourceKind,
                   prov: &str|
     -> Result<Vec<HostSelector>, HostTopologyError> {
        let mut out = Vec::with_capacity(ids.len());
        for raw in ids {
            let rid = raw.trim();
            bail_if! { rid.is_empty() || !src_hosted.contains(rid), mk! { HostTopologyError::MissingHostedResource { resource_id: rid.to_owned(), source_host: src_h.to_owned() } } };
            bail_if! { !seen.insert(rid.to_owned()), mk! { HostTopologyError::DuplicateDrainResource { resource_id: rid.to_owned() } } };
            bail_if! { dst_hosted.contains(rid), mk! { HostTopologyError::SplitBrainResource { resource_id: rid.to_owned(), destination_host: dst_h.to_owned() } } };
            let wire = mk! { SelectorWire { host_id: src_h.to_owned(), resource_id: rid.to_owned(), kind: kind.as_str().to_owned(), lifetime: SelectorLifetime::Live.as_str().to_owned(), revision: src_obs.topology_revision } };
            out.push(parts.push_resource(wire, rid, prov, false, status)?);
        }
        Ok(out)
    };
    let evac = add(
        &plan.movable_guest_ids,
        HostResourceKind::Agent,
        "movable-guest-evacuation",
    )?;
    let _ = add(
        &plan.pinned_workload_ids,
        HostResourceKind::Pane,
        "pinned-workload-stop",
    )?;
    parts.evacuation_selectors = evac;
    Ok(parts)
}

fn build_evacuation_envelopes(
    plan: &HostDrainPlan,
    source_snapshot: &HostTopologySnapshot,
    evacuation_selectors: &[HostSelector],
) -> Result<Vec<HostControlEnvelope>, HostTopologyError> {
    let phex = plan.plan_id.to_hex();
    evacuation_selectors
        .iter()
        .map(|sel| {
            let cmd = TopologyCommand::validate(source_snapshot, mk! { TopologyCommandDraft { operation: HostOperation::Wait.as_str(), selector: Some(sel), label: None } })?;
            Ok(HostControlEnvelope::new(&format!("drain:{phex}:{}", sel.resource_id()), HOST_CONTROL_PROTOCOL_VERSION, cmd, &EVACUATION_ENVELOPE_FEATURES)?)
        })
        .collect()
}

fn normalize_routable_endpoint(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let host = extract_endpoint_host(t)?;
    if let Ok(ip) = IpAddr::from_str(host) {
        let bad = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
        return (!bad).then(|| ip.to_string());
    }
    let lower = host.to_ascii_lowercase();
    let norm = lower.strip_suffix('.').unwrap_or(&lower);
    let ok = !norm.is_empty()
        && norm != "localhost"
        && !norm.ends_with(".localhost")
        && norm
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
    ok.then(|| norm.to_owned())
}

fn extract_endpoint_host(raw: &str) -> Option<&str> {
    if let Some(after) = raw.strip_prefix('[') {
        let (inside, rem) = after.split_once(']')?;
        return if rem.is_empty() {
            Some(inside)
        } else {
            u16::from_str(rem.strip_prefix(':')?).ok().map(|_| inside)
        };
    }
    if raw.bytes().filter(|&b| b == b':').count() == 1 {
        let (host, port) = raw.split_once(':')?;
        u16::from_str(port).ok().map(|_| host)
    } else {
        Some(raw)
    }
}

fn compute_topology_digest(
    plan: &HostDrainPlan,
    src: &PhysicalHostObservation,
    dst: &PhysicalHostObservation,
    wires: &[SelectorWire],
    env_count: usize,
) -> Blake3Hex64 {
    let mut h = crate::b3_init(
        b"kiln2.host-evacuation-topology.v1\0",
        &[
            HOST_EVACUATION_TOPOLOGY_SCHEMA.as_bytes(),
            plan.plan_id.as_bytes(),
            src.physical_host_id.trim().as_bytes(),
            src.routable_address.trim().as_bytes(),
        ],
    );
    h_put! { h, &src.topology_revision.to_le_bytes(), b"\0", dst.physical_host_id.trim().as_bytes(), b"\0", dst.routable_address.trim().as_bytes(), &dst.topology_revision.to_le_bytes(), &u64::try_from(env_count).unwrap_or(u64::MAX).to_le_bytes() };
    for w in wires {
        h_put! { h, b"\x1f", w.host_id.as_bytes(), b"|", w.resource_id.as_bytes(), b"|", w.kind.as_bytes(), b"|", w.lifetime.as_bytes(), &w.revision.to_le_bytes() };
    }
    crate::b3_done(&h)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{FleetDisruptionBudget, HostDrainPlan, HostDrainRequest};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn sample_plan() -> Result<HostDrainPlan, Box<dyn Error>> {
        let req = HostDrainRequest {
            host: "host-alpha".to_owned(),
            destination_host: "host-beta".to_owned(),
            reason: "host firmware update".to_owned(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-vm-01".to_owned(), "guest-vm-02".to_owned()],
            pinned_workload_ids: vec!["gpu-worker-01".to_owned()],
            allow_pinned_stop: true,
            now_ms: 1_700_000_123_000,
        };
        Ok(HostDrainPlan::plan(&req)?)
    }

    fn sample_observations() -> Vec<PhysicalHostObservation> {
        vec![
            PhysicalHostObservation {
                physical_host_id: "host-alpha".to_owned(),
                routable_address: "10.0.10.11:7781".to_owned(),
                topology_revision: 12,
                semantic_status: "running".to_owned(),
                hosted_resource_ids: vec![
                    "guest-vm-01".to_owned(),
                    "guest-vm-02".to_owned(),
                    "gpu-worker-01".to_owned(),
                ],
            },
            PhysicalHostObservation {
                physical_host_id: "host-beta".to_owned(),
                routable_address: "10.0.10.12:7781".to_owned(),
                topology_revision: 8,
                semantic_status: "idle".to_owned(),
                hosted_resource_ids: Vec::new(),
            },
        ]
    }

    #[test]
    fn valid_drain_host_topology_binds_snapshots_envelopes_and_fences_stale_selectors() -> TestResult
    {
        let plan = sample_plan()?;
        let observations = sample_observations();
        let topology = validate_drain_host_topology(&plan, &observations)?;

        assert_eq!(topology.schema, HOST_EVACUATION_TOPOLOGY_SCHEMA);
        assert_eq!(topology.source_snapshot.host_id(), "host-alpha");
        assert_eq!(topology.source_snapshot.revision(), 12);
        assert_eq!(topology.destination_snapshot.host_id(), "host-beta");
        assert_eq!(topology.evacuation_selectors.len(), 2);
        assert_eq!(topology.evacuation_envelopes.len(), 2);
        assert_eq!(topology.host_endpoints().len(), 2);

        // Live selector at current revision passes command validation.
        let first_selector = topology
            .evacuation_selectors
            .first()
            .ok_or("missing evacuation selector")?;
        let cmd = topology.verify_source_command(first_selector, "wait")?;
        assert_eq!(cmd.operation(), HostOperation::Wait);

        // Stale revision selector fails closed.
        let stale_selector = HostSelector::validate(HostSelectorDraft {
            host_id: "host-alpha",
            resource_id: "guest-vm-01",
            kind: "agent",
            lifetime: "live",
            revision: 11,
        })
        .map_err(|err| format!("{err:?}"))?;
        assert_eq!(
            topology.verify_source_command(&stale_selector, "wait"),
            Err(HostTopologyError::ProfileMapping(
                MappingError::StaleSelector
            ))
        );

        // Snapshot-first stream advancement enforces Snapshot before Incremental.
        assert_eq!(
            advance_evacuation_stream(
                NegotiationState::Negotiated,
                StreamState::AwaitingSnapshot,
                StreamItem::Incremental
            ),
            Err(HostTopologyError::ProfileMapping(MappingError::StreamOrder))
        );
        assert_eq!(
            advance_evacuation_stream(
                NegotiationState::Negotiated,
                StreamState::AwaitingSnapshot,
                StreamItem::Snapshot
            ),
            Ok(StreamState::Active)
        );

        // Serializable summary round-trips cleanly.
        let summary = topology.to_wire_summary();
        let encoded = serde_json::to_string(&summary)?;
        let decoded: HostEvacuationTopologySummary = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, summary);
        Ok(())
    }

    #[test]
    fn drain_host_topology_fails_closed_on_aliasing_loopback_failed_dest_and_split_brain()
    -> TestResult {
        let plan = sample_plan()?;

        // Same routable IP aliased across two host IDs fails closed.
        let mut aliased = sample_observations();
        if let Some(dest) = aliased.get_mut(1) {
            dest.routable_address = "10.0.10.11:9999".to_owned();
        }
        assert!(matches!(
            validate_drain_host_topology(&plan, &aliased),
            Err(HostTopologyError::SharedRoutableAddress { .. })
        ));

        // Loopback endpoint fails closed.
        let mut loopback = sample_observations();
        if let Some(dest) = loopback.get_mut(1) {
            dest.routable_address = "127.0.0.1:7781".to_owned();
        }
        assert!(matches!(
            validate_drain_host_topology(&plan, &loopback),
            Err(HostTopologyError::InvalidRoutableAddress { .. })
        ));

        // Failed destination host fails closed.
        let mut failed_dest = sample_observations();
        if let Some(dest) = failed_dest.get_mut(1) {
            dest.semantic_status = "failed".to_owned();
        }
        assert_eq!(
            validate_drain_host_topology(&plan, &failed_dest),
            Err(HostTopologyError::DestinationHostFailed {
                host_id: "host-beta".to_owned(),
            })
        );

        // Split-brain guest already present on destination fails closed.
        let mut split_brain = sample_observations();
        if let Some(dest) = split_brain.get_mut(1) {
            dest.hosted_resource_ids.push("guest-vm-01".to_owned());
        }
        assert_eq!(
            validate_drain_host_topology(&plan, &split_brain),
            Err(HostTopologyError::SplitBrainResource {
                resource_id: "guest-vm-01".to_owned(),
                destination_host: "host-beta".to_owned(),
            })
        );
        Ok(())
    }
}
