//! Transport-neutral host-control topology and evacuation binding backed directly
//! by `host_control_core`.
//!
//! Maps `kiln_domain::HostDrainPlan` and observed physical host metadata onto
//! validated `host_control_core` selectors, topology resources, snapshots,
//! commands, and protocol envelopes with fail-closed anti-aliasing and
//! revision-scoped fencing.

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
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical wire schema identifier for validated host evacuation topologies.
pub const HOST_EVACUATION_TOPOLOGY_SCHEMA: &str = "kiln2.host-evacuation-topology.v1";
/// Canonical `host_control_core` protocol envelope version.
pub const HOST_CONTROL_PROTOCOL_VERSION: &str = "animus-host-control-v1";

const SOURCE_SUPPORTED_OPERATIONS: [&str; 5] = ["focus", "close", "read", "wait", "subscribe"];
const DESTINATION_SUPPORTED_OPERATIONS: [&str; 5] =
    ["focus", "read", "wait", "subscribe", "apply_layout"];
const EVACUATION_ENVELOPE_FEATURES: [&str; 2] = ["waits", "bounded_reads"];

/// Observed physical host state supplied alongside a [`HostDrainPlan`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalHostObservation {
    pub physical_host_id: String,
    pub routable_address: String,
    pub topology_revision: u64,
    pub semantic_status: String,
    #[serde(default)]
    pub hosted_resource_ids: Vec<String>,
}

/// Wire-serializable projection of a validated [`HostEvacuationTopology`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostEvacuationTopologySummary {
    pub schema: String,
    pub plan_id: Blake3Hex64,
    pub source_host_id: String,
    pub source_routable_address: String,
    pub source_revision: u64,
    pub destination_host_id: String,
    pub destination_routable_address: String,
    pub destination_revision: u64,
    pub selector_wires: Vec<SelectorWire>,
    pub evacuation_command_count: usize,
    pub topology_digest: Blake3Hex64,
}

/// Validated, transport-neutral host-control evacuation topology backed by `host_control_core`.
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
    /// Emit a serializable [`HostEvacuationTopologySummary`] for projections and CLI output.
    pub fn to_wire_summary(&self) -> HostEvacuationTopologySummary {
        HostEvacuationTopologySummary {
            schema: self.schema.clone(),
            plan_id: self.plan_id,
            source_host_id: self.source_host_id.clone(),
            source_routable_address: self.source_routable_address.clone(),
            source_revision: self.source_snapshot.revision(),
            destination_host_id: self.destination_host_id.clone(),
            destination_routable_address: self.destination_routable_address.clone(),
            destination_revision: self.destination_snapshot.revision(),
            selector_wires: self.selector_wires.clone(),
            evacuation_command_count: self.evacuation_envelopes.len(),
            topology_digest: self.topology_digest,
        }
    }

    /// Return the two distinct physical host endpoints bound by this evacuation topology.
    pub fn host_endpoints(&self) -> [HostEndpointObservation; 2] {
        [
            HostEndpointObservation {
                physical_host_id: self.source_host_id.clone(),
                routable_address: self.source_routable_address.clone(),
            },
            HostEndpointObservation {
                physical_host_id: self.destination_host_id.clone(),
                routable_address: self.destination_routable_address.clone(),
            },
        ]
    }

    /// Validate a host-control topology command against the source host snapshot and
    /// revision-scoped selector discipline.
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
        TopologyCommand::validate(
            &self.source_snapshot,
            TopologyCommandDraft {
                operation,
                selector: Some(selector),
                label: None,
            },
        )
        .map_err(HostTopologyError::from)
    }
}

/// Typed fail-closed error returned by host-control evacuation topology validation.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum HostTopologyError {
    #[error("drain plan must specify distinct non-empty source and destination hosts")]
    InvalidDrainHosts,
    #[error("duplicate physical host observation for `{host_id}`")]
    DuplicateHostObservation { host_id: String },
    #[error("missing physical host observation for `{host_id}`")]
    MissingHostObservation { host_id: String },
    #[error("invalid or non-routable endpoint `{address}` for host `{host_id}`")]
    InvalidRoutableAddress { host_id: String, address: String },
    #[error(
        "distinct physical hosts `{existing_host}` and `{conflicting_host}` share routable address `{address}`"
    )]
    SharedRoutableAddress {
        existing_host: String,
        conflicting_host: String,
        address: String,
    },
    #[error("host `{host_id}` reported uninitialized topology revision 0")]
    ZeroTopologyRevision { host_id: String },
    #[error("destination host `{host_id}` is in failed semantic state and cannot accept drain")]
    DestinationHostFailed { host_id: String },
    #[error("drain resource `{resource_id}` is not observed on source host `{source_host}`")]
    MissingHostedResource {
        resource_id: String,
        source_host: String,
    },
    #[error(
        "drain resource `{resource_id}` is already observed on destination host `{destination_host}` (split-brain)"
    )]
    SplitBrainResource {
        resource_id: String,
        destination_host: String,
    },
    #[error("duplicate resource `{resource_id}` in drain plan")]
    DuplicateDrainResource { resource_id: String },
    #[error("host-control contract validation failed: {0:?}")]
    HostControl(HostControlError),
    #[error("host-control profile mapping failed: {0:?}")]
    ProfileMapping(MappingError),
}

impl From<HostControlError> for HostTopologyError {
    fn from(value: HostControlError) -> Self {
        Self::HostControl(value)
    }
}

impl From<MappingError> for HostTopologyError {
    fn from(value: MappingError) -> Self {
        Self::ProfileMapping(value)
    }
}

/// Negotiation state of a host-control event stream before advancement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NegotiationState {
    Pending,
    Negotiated,
}

/// Advance a snapshot-first host-control event stream via `host_control_core::profiles::advance_stream`.
pub fn advance_evacuation_stream(
    negotiation: NegotiationState,
    state: StreamState,
    item: StreamItem,
) -> Result<StreamState, HostTopologyError> {
    advance_stream(negotiation == NegotiationState::Negotiated, state, item)
        .map_err(HostTopologyError::from)
}

/// Validate a [`HostDrainPlan`] against observed physical host metadata and bind it
/// to transport-neutral `host_control_core` snapshots, selectors, resources, and envelopes.
pub fn validate_drain_host_topology(
    plan: &HostDrainPlan,
    observations: &[PhysicalHostObservation],
) -> Result<HostEvacuationTopology, HostTopologyError> {
    let source_host = plan.host.trim();
    let dest_host = plan.destination_host.trim();
    let (source_obs, dest_obs, source_status, dest_status) =
        resolve_drain_hosts(source_host, dest_host, observations)?;

    let mut source = build_source_selectors_and_resources(plan, source_obs, dest_obs)?;

    let dest_wire = workspace_selector_wire(dest_host, dest_obs.topology_revision);
    let dest_selector = dest_wire.validate()?;
    source.wires.push(dest_wire);

    let source_snapshot = HostTopologySnapshot::validate(HostTopologySnapshotDraft {
        host_id: source_host,
        revision: source_obs.topology_revision,
        selectors: &source.selectors,
        labels: &[source_host],
        supported_operations: &SOURCE_SUPPORTED_OPERATIONS,
    })?;
    let destination_snapshot = HostTopologySnapshot::validate(HostTopologySnapshotDraft {
        host_id: dest_host,
        revision: dest_obs.topology_revision,
        selectors: std::slice::from_ref(&dest_selector),
        labels: &[dest_host],
        supported_operations: &DESTINATION_SUPPORTED_OPERATIONS,
    })?;

    let evacuation_envelopes =
        build_evacuation_envelopes(plan, &source_snapshot, &source.evacuation_selectors)?;
    let topology_digest = compute_topology_digest(
        plan,
        source_obs,
        dest_obs,
        &source.wires,
        evacuation_envelopes.len(),
    );

    Ok(HostEvacuationTopology {
        schema: HOST_EVACUATION_TOPOLOGY_SCHEMA.to_owned(),
        plan_id: plan.plan_id,
        source_host_id: source_host.to_owned(),
        source_routable_address: source_obs.routable_address.trim().to_owned(),
        destination_host_id: dest_host.to_owned(),
        destination_routable_address: dest_obs.routable_address.trim().to_owned(),
        source_status,
        destination_status: dest_status,
        source_snapshot,
        destination_snapshot,
        source_resources: source.resources,
        evacuation_selectors: source.evacuation_selectors,
        evacuation_envelopes,
        selector_wires: source.wires,
        topology_digest,
    })
}

type ResolvedDrainHosts<'a> = (
    &'a PhysicalHostObservation,
    &'a PhysicalHostObservation,
    SemanticStatus,
    SemanticStatus,
);

fn resolve_drain_hosts<'a>(
    source_host: &str,
    dest_host: &str,
    observations: &'a [PhysicalHostObservation],
) -> Result<ResolvedDrainHosts<'a>, HostTopologyError> {
    if source_host.is_empty() || dest_host.is_empty() || source_host == dest_host {
        return Err(HostTopologyError::InvalidDrainHosts);
    }
    let indexed = index_and_validate_observations(observations)?;
    let lookup = |host: &str| {
        indexed
            .get(host)
            .copied()
            .ok_or_else(|| HostTopologyError::MissingHostObservation {
                host_id: host.to_owned(),
            })
    };
    let source_obs = lookup(source_host)?;
    let dest_obs = lookup(dest_host)?;
    let source_status = map_animus_status(source_obs.semantic_status.trim())?;
    let dest_status = map_animus_status(dest_obs.semantic_status.trim())?;
    let _ = HostSemanticStatus::parse(source_obs.semantic_status.trim())?;
    let dest_host_status = HostSemanticStatus::parse(dest_obs.semantic_status.trim())?;
    if dest_host_status == HostSemanticStatus::Failed || dest_status == SemanticStatus::Failed {
        return Err(HostTopologyError::DestinationHostFailed {
            host_id: dest_host.to_owned(),
        });
    }
    Ok((source_obs, dest_obs, source_status, dest_status))
}

fn hosted_resource_set(obs: &PhysicalHostObservation) -> BTreeSet<&str> {
    obs.hosted_resource_ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .collect()
}

fn workspace_selector_wire(host_id: &str, revision: u64) -> SelectorWire {
    SelectorWire {
        host_id: host_id.to_owned(),
        resource_id: format!("host-workspace:{host_id}"),
        kind: HostResourceKind::Workspace.as_str().to_owned(),
        lifetime: SelectorLifetime::Durable.as_str().to_owned(),
        revision,
    }
}

fn index_and_validate_observations(
    observations: &[PhysicalHostObservation],
) -> Result<BTreeMap<String, &PhysicalHostObservation>, HostTopologyError> {
    let mut by_host: BTreeMap<String, &PhysicalHostObservation> = BTreeMap::new();
    let mut address_owner: BTreeMap<String, String> = BTreeMap::new();

    for obs in observations {
        let host_id = obs.physical_host_id.trim();
        if host_id.is_empty() {
            return Err(HostTopologyError::InvalidDrainHosts);
        }
        if obs.topology_revision == 0 {
            return Err(HostTopologyError::ZeroTopologyRevision {
                host_id: host_id.to_owned(),
            });
        }
        let canonical_addr =
            normalize_routable_endpoint(&obs.routable_address).ok_or_else(|| {
                HostTopologyError::InvalidRoutableAddress {
                    host_id: host_id.to_owned(),
                    address: obs.routable_address.clone(),
                }
            })?;
        if let Some(existing_host) = address_owner.get(&canonical_addr) {
            if existing_host != host_id {
                return Err(HostTopologyError::SharedRoutableAddress {
                    existing_host: existing_host.clone(),
                    conflicting_host: host_id.to_owned(),
                    address: canonical_addr,
                });
            }
        } else {
            address_owner.insert(canonical_addr, host_id.to_owned());
        }
        if by_host.insert(host_id.to_owned(), obs).is_some() {
            return Err(HostTopologyError::DuplicateHostObservation {
                host_id: host_id.to_owned(),
            });
        }
    }
    Ok(by_host)
}

struct SourceTopologyParts {
    selectors: Vec<HostSelector>,
    resources: Vec<HostTopologyResource>,
    evacuation_selectors: Vec<HostSelector>,
    wires: Vec<SelectorWire>,
}

struct SourceResourceContext<'a> {
    source_host: &'a str,
    dest_host: &'a str,
    revision: u64,
    status: &'a str,
    source_hosted: &'a BTreeSet<&'a str>,
    dest_hosted: &'a BTreeSet<&'a str>,
}

fn build_source_selectors_and_resources(
    plan: &HostDrainPlan,
    source_obs: &PhysicalHostObservation,
    dest_obs: &PhysicalHostObservation,
) -> Result<SourceTopologyParts, HostTopologyError> {
    let source_host = plan.host.trim();
    let dest_host = plan.destination_host.trim();
    let status = source_obs.semantic_status.trim();
    let source_hosted = hosted_resource_set(source_obs);
    let dest_hosted = hosted_resource_set(dest_obs);
    let mut seen = BTreeSet::new();
    let mut parts = SourceTopologyParts {
        selectors: Vec::new(),
        resources: Vec::new(),
        evacuation_selectors: Vec::new(),
        wires: Vec::new(),
    };

    let ws_wire = workspace_selector_wire(source_host, source_obs.topology_revision);
    let ws_sel = ws_wire.validate()?;
    parts
        .resources
        .push(HostTopologyResource::validate(HostTopologyResourceDraft {
            selector: &ws_sel,
            label: Some(source_host),
            cwd_summary: None,
            provenance_summary: Some("kiln2-host-drain-source"),
            focused: true,
            status: Some(status),
        })?);
    parts.selectors.push(ws_sel);
    parts.wires.push(ws_wire);

    let ctx = SourceResourceContext {
        source_host,
        dest_host,
        revision: source_obs.topology_revision,
        status,
        source_hosted: &source_hosted,
        dest_hosted: &dest_hosted,
    };
    parts.evacuation_selectors = append_source_plan_resources(
        &ctx,
        &plan.movable_guest_ids,
        HostResourceKind::Agent,
        "movable-guest-evacuation",
        &mut seen,
        &mut parts,
    )?;
    let _ = append_source_plan_resources(
        &ctx,
        &plan.pinned_workload_ids,
        HostResourceKind::Pane,
        "pinned-workload-stop",
        &mut seen,
        &mut parts,
    )?;

    Ok(parts)
}

fn append_source_plan_resources(
    ctx: &SourceResourceContext<'_>,
    resource_ids: &[String],
    kind: HostResourceKind,
    provenance: &str,
    seen: &mut BTreeSet<String>,
    parts: &mut SourceTopologyParts,
) -> Result<Vec<HostSelector>, HostTopologyError> {
    let mut added = Vec::with_capacity(resource_ids.len());
    for raw_id in resource_ids {
        let resource_id = raw_id.trim();
        validate_plan_resource_membership(
            resource_id,
            ctx.source_host,
            ctx.dest_host,
            ctx.source_hosted,
            ctx.dest_hosted,
            seen,
        )?;
        let wire = SelectorWire {
            host_id: ctx.source_host.to_owned(),
            resource_id: resource_id.to_owned(),
            kind: kind.as_str().to_owned(),
            lifetime: SelectorLifetime::Live.as_str().to_owned(),
            revision: ctx.revision,
        };
        let selector = wire.validate()?;
        parts
            .resources
            .push(HostTopologyResource::validate(HostTopologyResourceDraft {
                selector: &selector,
                label: Some(resource_id),
                cwd_summary: None,
                provenance_summary: Some(provenance),
                focused: false,
                status: Some(ctx.status),
            })?);
        parts.selectors.push(selector.clone());
        added.push(selector);
        parts.wires.push(wire);
    }
    Ok(added)
}

fn validate_plan_resource_membership(
    resource_id: &str,
    source_host: &str,
    dest_host: &str,
    source_hosted: &BTreeSet<&str>,
    dest_hosted: &BTreeSet<&str>,
    seen_resources: &mut BTreeSet<String>,
) -> Result<(), HostTopologyError> {
    if resource_id.is_empty() {
        return Err(HostTopologyError::MissingHostedResource {
            resource_id: resource_id.to_owned(),
            source_host: source_host.to_owned(),
        });
    }
    if !seen_resources.insert(resource_id.to_owned()) {
        return Err(HostTopologyError::DuplicateDrainResource {
            resource_id: resource_id.to_owned(),
        });
    }
    if !source_hosted.contains(resource_id) {
        return Err(HostTopologyError::MissingHostedResource {
            resource_id: resource_id.to_owned(),
            source_host: source_host.to_owned(),
        });
    }
    if dest_hosted.contains(resource_id) {
        return Err(HostTopologyError::SplitBrainResource {
            resource_id: resource_id.to_owned(),
            destination_host: dest_host.to_owned(),
        });
    }
    Ok(())
}

fn build_evacuation_envelopes(
    plan: &HostDrainPlan,
    source_snapshot: &HostTopologySnapshot,
    evacuation_selectors: &[HostSelector],
) -> Result<Vec<HostControlEnvelope>, HostTopologyError> {
    let plan_hex = plan.plan_id.to_hex();
    let mut envelopes = Vec::with_capacity(evacuation_selectors.len());
    for selector in evacuation_selectors {
        let command = TopologyCommand::validate(
            source_snapshot,
            TopologyCommandDraft {
                operation: HostOperation::Wait.as_str(),
                selector: Some(selector),
                label: None,
            },
        )?;
        let correlation_id = format!("drain:{plan_hex}:{}", selector.resource_id());
        let envelope = HostControlEnvelope::new(
            &correlation_id,
            HOST_CONTROL_PROTOCOL_VERSION,
            command,
            &EVACUATION_ENVELOPE_FEATURES,
        )?;
        envelopes.push(envelope);
    }
    Ok(envelopes)
}

fn normalize_routable_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    let host_part = extract_endpoint_host(trimmed)?;
    if let Ok(ip) = IpAddr::from_str(host_part) {
        let is_non_routable = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
        if is_non_routable {
            return None;
        }
        return Some(ip.to_string());
    }
    let lower = host_part.to_ascii_lowercase();
    let normalized = lower.strip_suffix('.').unwrap_or(&lower);
    if normalized.is_empty()
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return None;
    }
    Some(normalized.to_owned())
}

fn extract_endpoint_host(raw: &str) -> Option<&str> {
    if let Some(after_bracket) = raw.strip_prefix('[') {
        let (inside, remainder) = after_bracket.split_once(']')?;
        if remainder.is_empty() {
            return Some(inside);
        }
        let port = remainder.strip_prefix(':')?;
        return u16::from_str(port).ok().map(|_| inside);
    }
    let colon_count = raw.bytes().filter(|byte| *byte == b':').count();
    if colon_count == 1 {
        let (host, port) = raw.split_once(':')?;
        u16::from_str(port).ok().map(|_| host)
    } else {
        Some(raw)
    }
}

fn compute_topology_digest(
    plan: &HostDrainPlan,
    source_obs: &PhysicalHostObservation,
    dest_obs: &PhysicalHostObservation,
    selector_wires: &[SelectorWire],
    envelope_count: usize,
) -> Blake3Hex64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"kiln2.host-evacuation-topology.v1\0");
    hasher.update(HOST_EVACUATION_TOPOLOGY_SCHEMA.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.plan_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(source_obs.physical_host_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(source_obs.routable_address.trim().as_bytes());
    hasher.update(&source_obs.topology_revision.to_le_bytes());
    hasher.update(b"\0");
    hasher.update(dest_obs.physical_host_id.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(dest_obs.routable_address.trim().as_bytes());
    hasher.update(&dest_obs.topology_revision.to_le_bytes());
    let env_count_u64 = u64::try_from(envelope_count).unwrap_or(u64::MAX);
    hasher.update(&env_count_u64.to_le_bytes());
    for wire in selector_wires {
        hasher.update(b"\x1f");
        hasher.update(wire.host_id.as_bytes());
        hasher.update(b"|");
        hasher.update(wire.resource_id.as_bytes());
        hasher.update(b"|");
        hasher.update(wire.kind.as_bytes());
        hasher.update(b"|");
        hasher.update(wire.lifetime.as_bytes());
        hasher.update(&wire.revision.to_le_bytes());
    }
    Blake3Hex64::hash_bytes(hasher.finalize().as_bytes())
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
