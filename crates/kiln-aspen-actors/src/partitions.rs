//! Deterministic Multi-Raft partition routing and Raft §4.1 membership validation for `kiln2`.
//!
//! Isolates `Claims`, `HostDrains`, `MergeTrain`, and `CairnChanges` onto distinct Aspen
//! [`MultiRaftGroupId`]s keyed by `(group_id, profile, generation)` with canonical BLAKE3
//! group-binding references and fail-closed membership transition checks.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use kiln_domain::Blake3Hex64;
use molten_preserves_core::build::{record, string, u64_value};
use molten_preserves_core::identity::domain_ref;
use molten_preserves_core::model::PackedValue;
use molten_preserves_core::writer::encode_canonical;
use molten_raft_core::model::RaftEngineProfile;
use molten_raft_core::multiraft::{MultiRaftError, MultiRaftGroupId, MultiRaftRoutingKey};
use molten_raft_core::reconfig::{
    ConfigChange, DEFAULT_MIN_SAFE_VOTERS, DynamicMembershipState, MembershipTransition, NodeId,
    PendingConfigChange, ProposeConfigRequest, ReconfigError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation context for computing deterministic SDLC partition group binding references.
pub const SDLC_PARTITION_BINDING_DOMAIN: &str = "kiln2.aspen.multiraft.group-binding.v1";
/// Canonical Preserves record schema for Multi-Raft partition transport frames.
pub const PARTITION_TRANSPORT_FRAME_SCHEMA: &str = "kiln2.aspen.multiraft-transport-frame.v1";

/// Built-in Aspen Multi-Raft group hosting exclusive SDLC claim leases.
pub const CLAIMS_GROUP_ID: MultiRaftGroupId = MultiRaftGroupId::KilnFleet;
/// Dedicated Aspen Multi-Raft group hosting zero-downtime host drains.
pub const HOST_DRAINS_GROUP_ID: MultiRaftGroupId = MultiRaftGroupId::Custom(101);
/// Dedicated Aspen Multi-Raft group hosting merge-train verdicts.
pub const MERGE_TRAIN_GROUP_ID: MultiRaftGroupId = MultiRaftGroupId::Custom(102);
/// Dedicated Aspen Multi-Raft group hosting Cairn change lifecycles.
pub const CAIRN_CHANGES_GROUP_ID: MultiRaftGroupId = MultiRaftGroupId::Custom(103);

/// Stable SDLC consensus partitions multiplexed over Aspen Multi-Raft.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdlcPartition {
    Claims,
    HostDrains,
    MergeTrain,
    CairnChanges,
}

impl SdlcPartition {
    /// All four canonical SDLC partitions in deterministic order.
    pub const ALL: [Self; 4] = [
        Self::Claims,
        Self::HostDrains,
        Self::MergeTrain,
        Self::CairnChanges,
    ];

    /// Canonical snake-case partition label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::HostDrains => "host_drains",
            Self::MergeTrain => "merge_train",
            Self::CairnChanges => "cairn_changes",
        }
    }

    /// Map this SDLC partition to its dedicated Aspen [`MultiRaftGroupId`].
    pub const fn group_id(self) -> MultiRaftGroupId {
        match self {
            Self::Claims => CLAIMS_GROUP_ID,
            Self::HostDrains => HOST_DRAINS_GROUP_ID,
            Self::MergeTrain => MERGE_TRAIN_GROUP_ID,
            Self::CairnChanges => CAIRN_CHANGES_GROUP_ID,
        }
    }

    /// Inverse bijective lookup from an Aspen [`MultiRaftGroupId`] back to an [`SdlcPartition`].
    pub const fn from_group_id(group_id: MultiRaftGroupId) -> Option<Self> {
        match group_id {
            CLAIMS_GROUP_ID => Some(Self::Claims),
            HOST_DRAINS_GROUP_ID => Some(Self::HostDrains),
            MERGE_TRAIN_GROUP_ID => Some(Self::MergeTrain),
            CAIRN_CHANGES_GROUP_ID => Some(Self::CairnChanges),
            _ => None,
        }
    }

    /// Construct a validated Aspen [`MultiRaftRoutingKey`] for this partition.
    pub fn routing_key(
        self,
        profile: RaftEngineProfile,
        generation: u64,
    ) -> Result<MultiRaftRoutingKey, PartitionError> {
        Ok(MultiRaftRoutingKey::new(
            self.group_id(),
            profile,
            generation,
        )?)
    }

    /// Construct a validated Aspen [`MultiRaftRoutingKey`] from a wire profile identifier.
    pub fn routing_key_from_profile_id(
        self,
        profile_id: &str,
        generation: u64,
    ) -> Result<MultiRaftRoutingKey, PartitionError> {
        Ok(MultiRaftRoutingKey::from_profile_id(
            self.group_id(),
            profile_id,
            generation,
        )?)
    }

    /// Deterministic Aspen Redb table namespace scoped to `(group_id, profile, generation)`.
    pub fn table_namespace(
        self,
        profile: RaftEngineProfile,
        generation: u64,
    ) -> Result<String, PartitionError> {
        Ok(self
            .routing_key(profile, generation)?
            .redb_table_namespace())
    }

    /// Deterministic domain-separated `blake3:` group binding reference preventing cross-cluster
    /// and cross-partition envelope bleed.
    pub fn group_binding_ref(
        self,
        cluster_id: &str,
        generation: u64,
    ) -> Result<String, PartitionError> {
        validate_cluster_id(cluster_id)?;
        if generation == 0 {
            return Err(MultiRaftError::InvalidGeneration {
                group_id: self.group_id(),
            }
            .into());
        }
        let payload = format!("{cluster_id}\0{}\0g{generation}", self.as_str());
        Ok(domain_ref(SDLC_PARTITION_BINDING_DOMAIN, payload.as_bytes()).into_string())
    }
}

/// Typed fail-closed error returned by SDLC Multi-Raft partition routing and membership checks.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum PartitionError {
    #[error("cluster_id must not be empty")]
    EmptyClusterId,
    #[error("cluster_id `{0}` contains forbidden characters")]
    InvalidClusterId(String),
    #[error("SDLC partition `{0:?}` is not registered in this router")]
    PartitionNotRegistered(SdlcPartition),
    #[error(
        "partition `{partition:?}` uses static Raft profile `{profile}` and forbids dynamic membership"
    )]
    StaticProfileForbidsDynamicMembership {
        partition: SdlcPartition,
        profile: RaftEngineProfile,
    },
    #[error("partition `{0:?}` does not have a dynamic membership state attached")]
    DynamicMembershipNotAttached(SdlcPartition),
    #[error(
        "cross-partition routing mismatch: expected `{expected:?}`, got group `{actual_group}`"
    )]
    CrossPartitionRoutingMismatch {
        expected: SdlcPartition,
        actual_group: MultiRaftGroupId,
    },
    #[error(
        "group binding mismatch for `{partition:?}`: expected `{expected_binding_ref}`, got `{actual_binding_ref}`"
    )]
    GroupBindingMismatch {
        partition: SdlcPartition,
        expected_binding_ref: String,
        actual_binding_ref: String,
    },
    #[error("proposed membership transition violated Raft §4.1 quorum intersection for `{0:?}`")]
    QuorumIntersectionViolated(SdlcPartition),
    #[error("transport frame payload for `{0:?}` must not be empty")]
    EmptyTransportPayload(SdlcPartition),
    #[error(
        "transport frame digest mismatch for `{partition:?}`: expected `{expected}`, got `{actual}`"
    )]
    TransportFrameDigestMismatch {
        partition: SdlcPartition,
        expected: Blake3Hex64,
        actual: Blake3Hex64,
    },
    #[error("Aspen Multi-Raft error: {0}")]
    MultiRaft(#[from] MultiRaftError),
    #[error("Aspen Raft reconfiguration error: {0}")]
    Reconfig(#[from] ReconfigError),
}

/// Deterministic Preserves-packed Multi-Raft transport frame bound to one SDLC partition.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionTransportFrame {
    pub partition: SdlcPartition,
    pub group_id: MultiRaftGroupId,
    pub profile: RaftEngineProfile,
    pub generation: u64,
    pub group_binding_ref: String,
    pub payload_bytes: Vec<u8>,
    pub frame_digest: Blake3Hex64,
}

impl PartitionTransportFrame {
    /// Encode this transport frame into canonical packed Preserves bytes.
    pub fn encode_preserves_bytes(&self) -> Vec<u8> {
        encode_canonical(&record(
            PARTITION_TRANSPORT_FRAME_SCHEMA,
            vec![
                string(self.partition.as_str()),
                string(self.group_id.as_label()),
                string(self.profile.as_str()),
                u64_value(self.generation),
                string(&self.group_binding_ref),
                PackedValue::ByteString(self.payload_bytes.clone()),
            ],
        ))
    }
}

/// Encode a canonical Preserves-packed Multi-Raft transport frame for `partition`.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn encode_partition_transport_frame(
    router: &SdlcPartitionRouter,
    partition: SdlcPartition,
    payload_bytes: &[u8],
) -> Result<PartitionTransportFrame, PartitionError> {
    if payload_bytes.is_empty() {
        return Err(PartitionError::EmptyTransportPayload(partition));
    }
    let slot = router.slot(partition)?;
    let key = slot.routing_key;
    let mut frame = PartitionTransportFrame {
        partition,
        group_id: key.group_id,
        profile: key.profile,
        generation: key.generation,
        group_binding_ref: slot.group_binding_ref.clone(),
        payload_bytes: payload_bytes.to_vec(),
        frame_digest: Blake3Hex64::hash_bytes(&[]),
    };
    frame.frame_digest = Blake3Hex64::hash_bytes(&frame.encode_preserves_bytes());
    Ok(frame)
}

/// Validate an incoming [`PartitionTransportFrame`] fail-closed against `router`.
// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn validate_partition_transport_frame(
    router: &SdlcPartitionRouter,
    frame: &PartitionTransportFrame,
) -> Result<(), PartitionError> {
    if frame.payload_bytes.is_empty() {
        return Err(PartitionError::EmptyTransportPayload(frame.partition));
    }
    let key = MultiRaftRoutingKey::new(frame.group_id, frame.profile, frame.generation)?;
    router.validate_envelope(frame.partition, &key, &frame.group_binding_ref)?;
    let expected = Blake3Hex64::hash_bytes(&frame.encode_preserves_bytes());
    if frame.frame_digest != expected {
        return Err(PartitionError::TransportFrameDigestMismatch {
            partition: frame.partition,
            expected,
            actual: frame.frame_digest,
        });
    }
    Ok(())
}

/// Read-only summary of one SDLC Multi-Raft partition binding for projections and diagnostics.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionSummary {
    pub partition: SdlcPartition,
    pub group_label: String,
    pub profile_id: String,
    pub generation: u64,
    pub table_namespace: String,
    pub group_binding_ref: String,
    pub config_epoch: Option<u64>,
    pub config_ref: Option<String>,
    pub voting_count: Option<usize>,
    pub quorum_count: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PartitionSlot {
    routing_key: MultiRaftRoutingKey,
    group_binding_ref: String,
    dynamic_membership: Option<DynamicMembershipState>,
}

/// Pure `#![no_std]` Multi-Raft partition router binding all four [`SdlcPartition`]s with
/// strict `(group_id, profile, generation, group_binding_ref)` isolation and Raft §4.1
/// single-server membership validation helpers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcPartitionRouter {
    cluster_id: String,
    profile: RaftEngineProfile,
    generation: u64,
    slots: BTreeMap<SdlcPartition, PartitionSlot>,
    binding_index: BTreeMap<String, SdlcPartition>,
}

impl SdlcPartitionRouter {
    /// Initialize deterministic routing keys and binding references for all four SDLC partitions.
    pub fn new(
        cluster_id: &str,
        profile: RaftEngineProfile,
        generation: u64,
    ) -> Result<Self, PartitionError> {
        validate_cluster_id(cluster_id)?;
        let mut slots = BTreeMap::new();
        let mut binding_index = BTreeMap::new();
        for partition in SdlcPartition::ALL {
            let routing_key = partition.routing_key(profile, generation)?;
            let binding_ref = partition.group_binding_ref(cluster_id, generation)?;
            binding_index.insert(binding_ref.clone(), partition);
            slots.insert(
                partition,
                PartitionSlot {
                    routing_key,
                    group_binding_ref: binding_ref,
                    dynamic_membership: None,
                },
            );
        }
        Ok(Self {
            cluster_id: cluster_id.to_string(),
            profile,
            generation,
            slots,
            binding_index,
        })
    }

    pub fn cluster_id(&self) -> &str {
        &self.cluster_id
    }

    pub const fn profile(&self) -> RaftEngineProfile {
        self.profile
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Return the validated Aspen [`MultiRaftRoutingKey`] for `partition`.
    pub fn routing_key(
        &self,
        partition: SdlcPartition,
    ) -> Result<MultiRaftRoutingKey, PartitionError> {
        self.slot(partition).map(|slot| slot.routing_key)
    }

    /// Return the canonical `blake3:` group binding reference for `partition`.
    pub fn group_binding_ref(&self, partition: SdlcPartition) -> Result<&str, PartitionError> {
        self.slot(partition)
            .map(|slot| slot.group_binding_ref.as_str())
    }

    /// Resolve a partition from its canonical `group_binding_ref`.
    pub fn partition_for_binding(&self, binding_ref: &str) -> Option<SdlcPartition> {
        self.binding_index.get(binding_ref).copied()
    }

    /// Verify fail-closed that an incoming routing key and binding reference strictly match
    /// `expected_partition`, preventing cross-group, cross-profile, or stale-generation bleed.
    pub fn validate_envelope(
        &self,
        expected_partition: SdlcPartition,
        incoming_key: &MultiRaftRoutingKey,
        incoming_binding_ref: &str,
    ) -> Result<(), PartitionError> {
        let slot = self.slot(expected_partition)?;
        let exp = slot.routing_key;
        if incoming_key.group_id != exp.group_id {
            return Err(PartitionError::CrossPartitionRoutingMismatch {
                expected: expected_partition,
                actual_group: incoming_key.group_id,
            });
        }
        if incoming_key.profile != exp.profile {
            return Err(MultiRaftError::ProfileMismatch {
                group_id: exp.group_id,
                expected_profile: exp.profile,
                actual_profile: incoming_key.profile,
            }
            .into());
        }
        if incoming_key.generation != exp.generation {
            return Err(MultiRaftError::GenerationMismatch {
                group_id: exp.group_id,
                expected_generation: exp.generation,
                actual_generation: incoming_key.generation,
            }
            .into());
        }
        if incoming_binding_ref != slot.group_binding_ref {
            return Err(PartitionError::GroupBindingMismatch {
                partition: expected_partition,
                expected_binding_ref: slot.group_binding_ref.clone(),
                actual_binding_ref: incoming_binding_ref.to_string(),
            });
        }
        Ok(())
    }

    /// Attach a high-availability (>= 3 voting members) Raft §4.1 [`DynamicMembershipState`] to
    /// `partition`. Fails closed if this router runs on a static Raft profile.
    pub fn attach_ha_membership(
        &mut self,
        partition: SdlcPartition,
        voters: impl IntoIterator<Item = NodeId>,
        witnesses: impl IntoIterator<Item = NodeId>,
        learners: impl IntoIterator<Item = NodeId>,
    ) -> Result<&DynamicMembershipState, PartitionError> {
        self.attach_membership_with_min_voters(
            partition,
            voters,
            witnesses,
            learners,
            DEFAULT_MIN_SAFE_VOTERS,
        )
    }

    /// Attach a Raft §4.1 [`DynamicMembershipState`] with an explicit `min_safe_voters` floor.
    pub fn attach_membership_with_min_voters(
        &mut self,
        partition: SdlcPartition,
        voters: impl IntoIterator<Item = NodeId>,
        witnesses: impl IntoIterator<Item = NodeId>,
        learners: impl IntoIterator<Item = NodeId>,
        min_safe_voters: usize,
    ) -> Result<&DynamicMembershipState, PartitionError> {
        self.require_dynamic(partition)?;
        let state = DynamicMembershipState::new(voters, witnesses, learners, min_safe_voters)?;
        let slot = self.slot_mut(partition)?;
        slot.dynamic_membership = Some(state);
        slot.dynamic_membership
            .as_ref()
            .ok_or(PartitionError::DynamicMembershipNotAttached(partition))
    }

    /// Inspect the attached [`DynamicMembershipState`] for `partition`, if any.
    pub fn membership(&self, partition: SdlcPartition) -> Option<&DynamicMembershipState> {
        self.slots
            .get(&partition)
            .and_then(|slot| slot.dynamic_membership.as_ref())
    }

    /// Mutable access to the attached [`DynamicMembershipState`] (e.g., to mark learner catch-up).
    pub fn membership_mut(
        &mut self,
        partition: SdlcPartition,
    ) -> Result<&mut DynamicMembershipState, PartitionError> {
        self.require_dynamic(partition)?;
        self.slot_mut(partition)?
            .dynamic_membership
            .as_mut()
            .ok_or(PartitionError::DynamicMembershipNotAttached(partition))
    }

    /// Side-effect-free validation of a proposed Raft §4.1 single-server membership change
    /// enforcing the current-term commit barrier, single in-flight change limit, and mathematical
    /// quorum intersection (`quorum(C_old) + quorum(C_new) > |C_old U C_new|`).
    pub fn validate_membership_change(
        &self,
        partition: SdlcPartition,
        request: &ProposeConfigRequest,
    ) -> Result<MembershipTransition, PartitionError> {
        let mut preview = self.dynamic_membership(partition)?.clone();
        let transition = preview.propose_with_barrier(request.clone())?;
        if !preview.quorum_intersects_committed() {
            return Err(PartitionError::QuorumIntersectionViolated(partition));
        }
        Ok(transition)
    }

    /// Propose and stage a Raft §4.1 single-server membership change on `partition`.
    pub fn propose_membership_change(
        &mut self,
        partition: SdlcPartition,
        request: ProposeConfigRequest,
    ) -> Result<MembershipTransition, PartitionError> {
        self.validate_membership_change(partition, &request)?;
        Ok(self
            .membership_mut(partition)?
            .propose_with_barrier(request)?)
    }

    /// Commit a pending Raft §4.1 configuration change once `commit_index` reaches it.
    pub fn commit_membership_change(
        &mut self,
        partition: SdlcPartition,
        commit_index: u64,
    ) -> Result<Option<PendingConfigChange>, PartitionError> {
        Ok(self.membership_mut(partition)?.commit(commit_index)?)
    }

    /// Plan a zero-downtime single-server voter handoff (`AddLearner` -> `PromoteVoter` ->
    /// `DemoteToLearner`) that always expands quorum before shrinking.
    pub fn plan_voter_handoff(
        &self,
        partition: SdlcPartition,
        from_voter: &str,
        to_node: &str,
    ) -> Result<Vec<ConfigChange>, PartitionError> {
        Ok(self
            .dynamic_membership(partition)?
            .plan_voter_handoff(from_voter, to_node)?)
    }

    /// Produce a read-only summary for one partition.
    pub fn summary(&self, partition: SdlcPartition) -> Result<PartitionSummary, PartitionError> {
        let slot = self.slot(partition)?;
        let mem = slot.dynamic_membership.as_ref();
        Ok(PartitionSummary {
            partition,
            group_label: slot.routing_key.group_id.as_label(),
            profile_id: slot.routing_key.profile_id().to_string(),
            generation: slot.routing_key.generation,
            table_namespace: slot.routing_key.redb_table_namespace(),
            group_binding_ref: slot.group_binding_ref.clone(),
            config_epoch: mem.map(DynamicMembershipState::config_epoch),
            config_ref: mem.map(|m| m.config_ref().to_string()),
            voting_count: mem.map(DynamicMembershipState::voting_count),
            quorum_count: mem.map(DynamicMembershipState::quorum_count),
        })
    }

    /// Produce deterministic read-only summaries for all registered partitions.
    pub fn summaries(&self) -> BTreeMap<SdlcPartition, PartitionSummary> {
        self.slots
            .keys()
            .filter_map(|&p| self.summary(p).ok().map(|s| (p, s)))
            .collect()
    }

    fn require_dynamic(&self, partition: SdlcPartition) -> Result<(), PartitionError> {
        if self.profile.is_static() {
            return Err(PartitionError::StaticProfileForbidsDynamicMembership {
                partition,
                profile: self.profile,
            });
        }
        Ok(())
    }

    fn dynamic_membership(
        &self,
        partition: SdlcPartition,
    ) -> Result<&DynamicMembershipState, PartitionError> {
        self.require_dynamic(partition)?;
        self.membership(partition)
            .ok_or(PartitionError::DynamicMembershipNotAttached(partition))
    }

    fn slot(&self, partition: SdlcPartition) -> Result<&PartitionSlot, PartitionError> {
        self.slots
            .get(&partition)
            .ok_or(PartitionError::PartitionNotRegistered(partition))
    }

    fn slot_mut(&mut self, partition: SdlcPartition) -> Result<&mut PartitionSlot, PartitionError> {
        self.slots
            .get_mut(&partition)
            .ok_or(PartitionError::PartitionNotRegistered(partition))
    }
}

fn validate_cluster_id(cluster_id: &str) -> Result<(), PartitionError> {
    if cluster_id.is_empty() {
        return Err(PartitionError::EmptyClusterId);
    }
    if cluster_id.len() > 128
        || cluster_id.starts_with('.')
        || cluster_id.contains("..")
        || !cluster_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PartitionError::InvalidClusterId(cluster_id.to_string()));
    }
    Ok(())
}
