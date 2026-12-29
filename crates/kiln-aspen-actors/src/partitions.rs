//! Deterministic Multi-Raft partition routing, Raft §4.1 membership validation, and
//! `molten-fastpath-core` narrow claim admission for `kiln2`.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use kiln_domain::{Blake3Hex64, ClaimId, ClaimRegistry, ClaimScope};
use molten_fastpath_core::{
    self as fp,
    acceleration::{blueprint as bp, charter as ch, helm, ledger as lg, tether as te},
    commute, envelope, quorate as q, succession as suc,
};
use molten_preserves_core::{
    build as pb, identity::domain_ref, model::PackedValue, writer::encode_canonical,
};
use molten_raft_core::{
    model::RaftEngineProfile as Prof,
    multiraft::{MultiRaftError as Mre, MultiRaftGroupId as Gid, MultiRaftRoutingKey as RKey},
    reconfig::{
        self as rc, ConfigChange as Cc, DynamicMembershipState as Dms,
        MembershipTransition as MemTr, NodeId as Nid, PendingConfigChange as Pcc,
        ProposeConfigRequest as CfgReq,
    },
};

use crate::actor::SdlcCommand;

pub const SDLC_PARTITION_BINDING_DOMAIN: &str = "kiln2.aspen.multiraft.group-binding.v1";
pub const PARTITION_TRANSPORT_FRAME_SCHEMA: &str = "kiln2.aspen.multiraft-transport-frame.v1";
pub const CLAIMS_FASTPATH_APP_SCHEMA: &str = "kiln2.aspen.claims.application.v1";
pub const CLAIMS_FASTPATH_CMD_SCHEMA: &str = "kiln2.aspen.claims.command.v1";
pub const CLAIMS_FASTPATH_CONTRACT_DOMAIN: &str = "kiln2.aspen.claims.fastpath-contract.v1";
pub const CLAIMS_FASTPATH_DEFAULT_INFLIGHT_BOUND: u32 = 64;

pub const CLAIMS_GROUP_ID: Gid = Gid::KilnFleet;
pub const HOST_DRAINS_GROUP_ID: Gid = Gid::Custom(101);
pub const MERGE_TRAIN_GROUP_ID: Gid = Gid::Custom(102);
pub const CAIRN_CHANGES_GROUP_ID: Gid = Gid::Custom(103);

type PRes<T> = Result<T, PartitionError>;
type FpRes<T> = Result<T, FastPathFallbackReason>;
type Pe = PartitionError;
type Sp = SdlcPartition;
type Fbr = FastPathFallbackReason;
type Router = SdlcPartitionRouter;
type Fpd = ClaimsFastPathDecision;
type Fpr = FastPathClaimReceipt;

copy_enum! { pub SdlcPartition { Claims, HostDrains, MergeTrain, CairnChanges } }

impl SdlcPartition {
    pub const ALL: [Self; 4] = [
        Self::Claims,
        Self::HostDrains,
        Self::MergeTrain,
        Self::CairnChanges,
    ];
    pub const fn as_str(self) -> &'static str {
        map_match!(self => { Self::Claims => "claims", Self::HostDrains => "host_drains", Self::MergeTrain => "merge_train", Self::CairnChanges => "cairn_changes" })
    }
    pub const fn group_id(self) -> Gid {
        map_match!(self => { Self::Claims => CLAIMS_GROUP_ID, Self::HostDrains => HOST_DRAINS_GROUP_ID, Self::MergeTrain => MERGE_TRAIN_GROUP_ID, Self::CairnChanges => CAIRN_CHANGES_GROUP_ID })
    }
    pub const fn from_group_id(g: Gid) -> Option<Self> {
        map_match!(g => { CLAIMS_GROUP_ID => Some(Self::Claims), HOST_DRAINS_GROUP_ID => Some(Self::HostDrains), MERGE_TRAIN_GROUP_ID => Some(Self::MergeTrain), CAIRN_CHANGES_GROUP_ID => Some(Self::CairnChanges), _ => None })
    }
    pub fn routing_key(self, p: Prof, g: u64) -> PRes<RKey> {
        Ok(RKey::new(self.group_id(), p, g)?)
    }
    pub fn routing_key_from_profile_id(self, id: &str, g: u64) -> PRes<RKey> {
        Ok(RKey::from_profile_id(self.group_id(), id, g)?)
    }
    pub fn table_namespace(self, p: Prof, g: u64) -> PRes<String> {
        Ok(self.routing_key(p, g)?.redb_table_namespace())
    }
    pub fn group_binding_ref(self, cid: &str, g: u64) -> PRes<String> {
        validate_cluster_id(cid)?;
        if g == 0 {
            return Err(Mre::InvalidGeneration {
                group_id: self.group_id(),
            }
            .into());
        }
        let p = format!("{cid}\0{}\0g{g}", self.as_str());
        Ok(domain_ref(SDLC_PARTITION_BINDING_DOMAIN, p.as_bytes()).into_string())
    }
}

err_enum! { pub PartitionError {
    EmptyClusterId => "cluster_id must not be empty", InvalidClusterId(String) => "cluster_id `{0}` contains forbidden characters",
    PartitionNotRegistered(Sp) => "SDLC partition `{0:?}` is not registered in this router",
    StaticProfileForbidsDynamicMembership { partition: Sp, profile: Prof } => "partition `{partition:?}` uses static Raft profile `{profile}` and forbids dynamic membership",
    DynamicMembershipNotAttached(Sp) => "partition `{0:?}` does not have a dynamic membership state attached",
    CrossPartitionRoutingMismatch { expected: Sp, actual_group: Gid } => "cross-partition routing mismatch: expected `{expected:?}`, got group `{actual_group}`",
    GroupBindingMismatch { partition: Sp, expected_binding_ref: String, actual_binding_ref: String } => "group binding mismatch for `{partition:?}`: expected `{expected_binding_ref}`, got `{actual_binding_ref}`",
    QuorumIntersectionViolated(Sp) => "proposed membership transition violated Raft §4.1 quorum intersection for `{0:?}`",
    EmptyTransportPayload(Sp) => "transport frame payload for `{0:?}` must not be empty",
    TransportFrameDigestMismatch { partition: Sp, expected: Blake3Hex64, actual: Blake3Hex64 } => "transport frame digest mismatch for `{partition:?}`: expected `{expected}`, got `{actual}`",
    FastPathContractInvalid(&'static str) => "fast-path contract/profile rejected: {0}", FastPathRecovery(#[from] suc::RecoveryIssue) => "fast-path view-change recovery error: {0}",
    MultiRaft(#[from] Mre) => "Aspen Multi-Raft error: {0}", Reconfig(#[from] rc::ReconfigError) => "Aspen Raft reconfiguration error: {0}",
} }

plain_struct! {
    // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
    pub PartitionTransportFrame { pub partition: Sp, pub group_id: Gid, pub profile: Prof, pub generation: u64, pub group_binding_ref: String, pub payload_bytes: Vec<u8>, pub frame_digest: Blake3Hex64 }
    PartitionSlot { routing_key: RKey, group_binding_ref: String, dynamic_membership: Option<Dms> }
    pub SdlcPartitionRouter { cluster_id: String, profile: Prof, generation: u64, slots: BTreeMap<Sp, PartitionSlot>, binding_index: BTreeMap<String, Sp> }
    // r[impl kiln2.triad_native.aspen_fastpath_claim_admission]
    pub ClaimsFastPathClassifier { contract: ch::ConflictClassifierContract, recovery: suc::RecoveryState, ledger: q::ApplicationLedger, routing_key: RKey, group_binding_ref: String, inflight_bound: u32 }
}

impl PartitionTransportFrame {
    pub fn encode_preserves_bytes(&self) -> Vec<u8> {
        encode_canonical(
            &rec![PARTITION_TRANSPORT_FRAME_SCHEMA; pb::string(self.partition.as_str()), pb::string(self.group_id.as_label()), pb::string(self.profile.as_str()), pb::u64_value(self.generation), pb::string(&self.group_binding_ref), PackedValue::ByteString(self.payload_bytes.clone())],
        )
    }
}

// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn encode_partition_transport_frame(
    r: &Router,
    p: Sp,
    payload: &[u8],
) -> PRes<PartitionTransportFrame> {
    if payload.is_empty() {
        return Err(Pe::EmptyTransportPayload(p));
    }
    let slot = r.slot(p)?;
    let k = slot.routing_key;
    let mut f = mk! { PartitionTransportFrame { partition: p, group_id: k.group_id, profile: k.profile, generation: k.generation, group_binding_ref: slot.group_binding_ref.clone(), payload_bytes: payload.to_vec(), frame_digest: Blake3Hex64::hash_bytes(&[]) } };
    f.frame_digest = Blake3Hex64::hash_bytes(&f.encode_preserves_bytes());
    Ok(f)
}

// r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
pub fn validate_partition_transport_frame(r: &Router, f: &PartitionTransportFrame) -> PRes<()> {
    if f.payload_bytes.is_empty() {
        return Err(Pe::EmptyTransportPayload(f.partition));
    }
    let key = RKey::new(f.group_id, f.profile, f.generation)?;
    r.validate_envelope(f.partition, &key, &f.group_binding_ref)?;
    let expected = Blake3Hex64::hash_bytes(&f.encode_preserves_bytes());
    if f.frame_digest != expected {
        return Err(
            mk! { Pe::TransportFrameDigestMismatch { partition: f.partition, expected, actual: f.frame_digest } },
        );
    }
    Ok(())
}

dto! {
    pub PartitionSummary { pub partition: Sp, pub group_label: String, pub profile_id: String, pub generation: u64, pub table_namespace: String, pub group_binding_ref: String, pub config_epoch: Option<u64>, pub config_ref: Option<String>, pub voting_count: Option<usize>, pub quorum_count: Option<usize> }
    // r[impl kiln2.triad_native.aspen_fastpath_claim_admission]
    pub FastPathClaimReceipt { pub partition: Sp, pub group_id: String, pub generation: u64, pub group_binding_ref: String, pub command_ref: String, pub session_ref: String, pub session_sequence: u64, pub fencing_epoch: u64, pub evidence_schema: String, pub receipt_digest: Blake3Hex64, pub non_claims: Vec<String> }
}

impl SdlcPartitionRouter {
    pub fn new(cid: &str, profile: Prof, generation: u64) -> PRes<Self> {
        validate_cluster_id(cid)?;
        let (mut slots, mut binding_index) = (BTreeMap::new(), BTreeMap::new());
        for p in Sp::ALL {
            let (routing_key, group_binding_ref) = (
                p.routing_key(profile, generation)?,
                p.group_binding_ref(cid, generation)?,
            );
            binding_index.insert(group_binding_ref.clone(), p);
            slots.insert(
                p,
                mk! { PartitionSlot { routing_key, group_binding_ref, dynamic_membership: None } },
            );
        }
        Ok(mk! { Self { cluster_id: cid.to_string(), profile, generation, slots, binding_index } })
    }

    const_getters! {
        pub fn profile(&self) -> Prof { self.profile }
        pub fn generation(&self) -> u64 { self.generation }
    }
    ref_getters! {
        pub fn cluster_id(&self) -> &str { &self.cluster_id }
        pub fn routing_key(&self, p: Sp) -> PRes<RKey> { self.slot(p).map(|s| s.routing_key) }
        pub fn group_binding_ref(&self, p: Sp) -> PRes<&str> { self.slot(p).map(|s| s.group_binding_ref.as_str()) }
        pub fn partition_for_binding(&self, b: &str) -> Option<Sp> { self.binding_index.get(b).copied() }
        pub fn membership(&self, p: Sp) -> Option<&Dms> { self.slots.get(&p).and_then(|s| s.dynamic_membership.as_ref()) }
        pub fn summaries(&self) -> BTreeMap<Sp, PartitionSummary> { self.slots.keys().filter_map(|&p| self.summary(p).ok().map(|s| (p, s))).collect() }
    }

    pub fn validate_envelope(&self, exp_p: Sp, key: &RKey, binding: &str) -> PRes<()> {
        let slot = self.slot(exp_p)?;
        let exp = slot.routing_key;
        if key.group_id != exp.group_id {
            return Err(
                mk! { Pe::CrossPartitionRoutingMismatch { expected: exp_p, actual_group: key.group_id } },
            );
        }
        if key.profile != exp.profile {
            return Err(mk! { Mre::ProfileMismatch { group_id: exp.group_id, expected_profile: exp.profile, actual_profile: key.profile } }.into());
        }
        if key.generation != exp.generation {
            return Err(mk! { Mre::GenerationMismatch { group_id: exp.group_id, expected_generation: exp.generation, actual_generation: key.generation } }.into());
        }
        if binding != slot.group_binding_ref {
            return Err(
                mk! { Pe::GroupBindingMismatch { partition: exp_p, expected_binding_ref: slot.group_binding_ref.clone(), actual_binding_ref: binding.to_string() } },
            );
        }
        Ok(())
    }

    pub fn attach_ha_membership(
        &mut self,
        p: Sp,
        v: impl IntoIterator<Item = Nid>,
        w: impl IntoIterator<Item = Nid>,
        l: impl IntoIterator<Item = Nid>,
    ) -> PRes<&Dms> {
        self.attach_membership_with_min_voters(p, v, w, l, rc::DEFAULT_MIN_SAFE_VOTERS)
    }

    pub fn attach_membership_with_min_voters(
        &mut self,
        p: Sp,
        v: impl IntoIterator<Item = Nid>,
        w: impl IntoIterator<Item = Nid>,
        l: impl IntoIterator<Item = Nid>,
        min: usize,
    ) -> PRes<&Dms> {
        self.require_dynamic(p)?;
        let st = Dms::new(v, w, l, min)?;
        let slot = self.slot_mut(p)?;
        slot.dynamic_membership = Some(st);
        slot.dynamic_membership
            .as_ref()
            .ok_or(Pe::DynamicMembershipNotAttached(p))
    }

    pub fn membership_mut(&mut self, p: Sp) -> PRes<&mut Dms> {
        self.require_dynamic(p)?;
        self.slot_mut(p)?
            .dynamic_membership
            .as_mut()
            .ok_or(Pe::DynamicMembershipNotAttached(p))
    }

    pub fn validate_membership_change(&self, p: Sp, req: &CfgReq) -> PRes<MemTr> {
        let mut preview = self.dynamic_membership(p)?.clone();
        let tr = preview.propose_with_barrier(req.clone())?;
        if !preview.quorum_intersects_committed() {
            return Err(Pe::QuorumIntersectionViolated(p));
        }
        Ok(tr)
    }

    pub fn propose_membership_change(&mut self, p: Sp, req: CfgReq) -> PRes<MemTr> {
        self.validate_membership_change(p, &req)?;
        Ok(self.membership_mut(p)?.propose_with_barrier(req)?)
    }

    pub fn commit_membership_change(&mut self, p: Sp, idx: u64) -> PRes<Option<Pcc>> {
        Ok(self.membership_mut(p)?.commit(idx)?)
    }
    pub fn plan_voter_handoff(&self, p: Sp, from: &str, to: &str) -> PRes<Vec<Cc>> {
        Ok(self.dynamic_membership(p)?.plan_voter_handoff(from, to)?)
    }

    pub fn summary(&self, partition: Sp) -> PRes<PartitionSummary> {
        let (slot, mem) = (self.slot(partition)?, self.membership(partition));
        Ok(
            mk! { PartitionSummary { partition, group_label: slot.routing_key.group_id.as_label(), profile_id: slot.routing_key.profile_id().to_string(), generation: slot.routing_key.generation, table_namespace: slot.routing_key.redb_table_namespace(), group_binding_ref: slot.group_binding_ref.clone(), config_epoch: mem.map(Dms::config_epoch), config_ref: mem.map(|m| m.config_ref().to_string()), voting_count: mem.map(Dms::voting_count), quorum_count: mem.map(Dms::quorum_count) } },
        )
    }

    fn require_dynamic(&self, partition: Sp) -> PRes<()> {
        if self.profile.is_static() {
            return Err(
                mk! { Pe::StaticProfileForbidsDynamicMembership { partition, profile: self.profile } },
            );
        }
        Ok(())
    }
    fn dynamic_membership(&self, p: Sp) -> PRes<&Dms> {
        self.require_dynamic(p)?;
        self.membership(p)
            .ok_or(Pe::DynamicMembershipNotAttached(p))
    }
    fn slot(&self, p: Sp) -> PRes<&PartitionSlot> {
        self.slots.get(&p).ok_or(Pe::PartitionNotRegistered(p))
    }
    fn slot_mut(&mut self, p: Sp) -> PRes<&mut PartitionSlot> {
        self.slots.get_mut(&p).ok_or(Pe::PartitionNotRegistered(p))
    }
}

// r[impl kiln2.triad_native.aspen_fastpath_claim_admission]
copy_enum! { pub FastPathFallbackReason { UnsupportedCommand, WholeRepoClaim, CrossHostTransfer, ScopeContention, ClassifierFallback, PartitionBindingMismatch, MembershipReconfiguration, ViewChangeInProgress, QuorumNotMet, DualPathConvergenceError, LoopbackHarnessForbidden } }

// r[impl kiln2.triad_native.aspen_fastpath_claim_admission]
data_enum! { pub ClaimsFastPathDecision { FastPathAdmitted(Fpr), FullConsensusFallback { reason: Fbr, non_claims: Vec<String> } } }

impl ClaimsFastPathClassifier {
    pub fn new(r: &Router) -> PRes<Self> {
        if fp::is_loopback_harness(envelope::SelectionMode::Production) {
            return Err(Pe::FastPathContractInvalid("loopback-harness-enabled"));
        }
        let prof = helm::course::original_only_profile();
        helm::course::validate(&prof)
            .map_err(|_| Pe::FastPathContractInvalid("routing-profile"))?;
        let (rk, gbr) = (
            r.routing_key(Sp::Claims)?,
            r.group_binding_ref(Sp::Claims)?.to_string(),
        );
        let cref = domain_ref(CLAIMS_FASTPATH_CONTRACT_DOMAIN, gbr.as_bytes()).into_string();
        let contract = mk! { ch::ConflictClassifierContract { contract_ref: cref.clone(), version: ch::CLASSIFIER_CONTRACT_VERSION, owner_extension_ref: gbr.clone(), application_schema_ref: CLAIMS_FASTPATH_APP_SCHEMA.to_string(), command_schema_ref: CLAIMS_FASTPATH_CMD_SCHEMA.to_string(), classifier: ch::ClassifierKind::PointKeyV1 } };
        let legacy = mk! { commute::ConflictContract { contract_ref: cref, version: "v1".to_string(), command_schema_ref: CLAIMS_FASTPATH_CMD_SCHEMA.to_string(), state_schema_ref: CLAIMS_FASTPATH_APP_SCHEMA.to_string() } };
        if !ch::validate_classifier_contract(&contract).is_empty()
            || !commute::validate_conflict_contract(&legacy).is_empty()
        {
            return Err(Pe::FastPathContractInvalid("classifier-contract"));
        }
        let recovery = mk! { suc::RecoveryState { acceleration_view: rk.generation, base_view: rk.generation, last_normal_view: rk.generation, phase: suc::RecoveryPhase::Normal, accepted_commands: BTreeSet::new(), recovery_set: BTreeSet::new(), marker_ref: None } };
        Ok(
            mk! { Self { contract, recovery, ledger: q::ApplicationLedger::new(), routing_key: rk, group_binding_ref: gbr, inflight_bound: CLAIMS_FASTPATH_DEFAULT_INFLIGHT_BOUND } },
        )
    }

    const_getters! {
        pub fn contract(&self) -> &ch::ConflictClassifierContract { &self.contract }
        pub fn recovery_state(&self) -> &suc::RecoveryState { &self.recovery }
    }

    pub fn apply_recovery_action(&mut self, a: &suc::RecoveryAction) -> PRes<&suc::RecoveryState> {
        self.recovery = suc::transition_recovery(&self.recovery, a)?;
        Ok(&self.recovery)
    }

    pub(crate) fn prepare_claim(
        &self,
        r: &Router,
        c: &ClaimRegistry,
        cmd: &SdlcCommand,
        k: &RKey,
        b: &str,
    ) -> FpRes<(String, String)> {
        if fp::is_loopback_harness(envelope::SelectionMode::Production) {
            return Err(Fbr::LoopbackHarnessForbidden);
        }
        if let Some(reason) = self.check_view(r, k, b) {
            return Err(reason);
        }
        let (s_ref, c_ref, scopes, excl) = extract_claim_target(c, cmd)?;
        if let Some(reason) = self.check_commutativity(c, &c_ref, &scopes, excl) {
            return Err(reason);
        }
        Ok((s_ref, c_ref))
    }

    pub(crate) fn finalize_prepared(
        &mut self,
        r: &Router,
        prep: FpRes<(String, String)>,
        seq: u64,
        fence: u64,
    ) -> Fpd {
        match prep.and_then(|(s, c)| self.admit_dual_path(r, &c, &s, seq, fence)) {
            Ok(rcpt) => Fpd::FastPathAdmitted(rcpt),
            Err(reason) => Fpd::FullConsensusFallback {
                reason,
                non_claims: fastpath_non_claims(),
            },
        }
    }

    pub fn classify_and_admit(
        &mut self,
        r: &Router,
        c: &ClaimRegistry,
        cmd: &SdlcCommand,
        envelope: (&RKey, &str),
        seq: u64,
        fence: u64,
    ) -> Fpd {
        let prep = self.prepare_claim(r, c, cmd, envelope.0, envelope.1);
        self.finalize_prepared(r, prep, seq, fence)
    }

    fn check_view(&self, r: &Router, k: &RKey, b: &str) -> Option<Fbr> {
        let ok = *k == self.routing_key
            && b == self.group_binding_ref
            && r.generation() == self.routing_key.generation
            && r.validate_envelope(Sp::Claims, k, b).is_ok();
        if !ok {
            return Some(Fbr::PartitionBindingMismatch);
        }
        if self.recovery.phase != suc::RecoveryPhase::Normal {
            return Some(Fbr::ViewChangeInProgress);
        }
        r.membership(Sp::Claims)
            .is_some_and(Dms::has_pending)
            .then_some(Fbr::MembershipReconfiguration)
    }

    fn check_commutativity(
        &self,
        c: &ClaimRegistry,
        c_ref: &str,
        scopes: &[ClaimScope],
        excl: Option<&ClaimId>,
    ) -> Option<Fbr> {
        if scopes.is_empty() || scopes.iter().any(ClaimScope::is_whole_target) {
            return Some(Fbr::WholeRepoClaim);
        }
        let mut inflight = Vec::new();
        for lease in c.active_claims().filter(|l| excl != Some(&l.id)) {
            for ex in &lease.scopes {
                if scopes.iter().any(|cand| cand.overlaps(ex)) {
                    return Some(Fbr::ScopeContention);
                }
                inflight.push(self.bound_cmd(&lease.id.0, ex));
            }
        }
        for scope in scopes {
            let dec = ch::classify_inflight(
                &self.contract,
                &self.bound_cmd(c_ref, scope),
                &inflight,
                self.inflight_bound,
            );
            if let Some(r) = map_match!(dec => { ch::BoundDecision::Independent => None, ch::BoundDecision::Conflict => Some(Fbr::ScopeContention), ch::BoundDecision::Fallback(_) => Some(Fbr::ClassifierFallback) })
            {
                return Some(r);
            }
        }
        None
    }

    fn admit_dual_path(
        &mut self,
        r: &Router,
        c_ref: &str,
        s_ref: &str,
        seq: u64,
        fence: u64,
    ) -> FpRes<Fpr> {
        let reps: BTreeSet<String> = r.membership(Sp::Claims).map_or_else(
            || ["r1", "r2", "r3"].into_iter().map(String::from).collect(),
            Dms::voting_members,
        );
        let quorums = envelope::derive_quorums(u32::try_from(reps.len()).unwrap_or(0))
            .ok_or(Fbr::QuorumNotMet)?;
        let prop = reps.iter().next().cloned().ok_or(Fbr::QuorumNotMet)?;
        let (av, bv) = (self.recovery.acceleration_view, self.recovery.base_view);
        let id = mk! { q::OperationIdentity { command_ref: c_ref.to_string(), session_ref: s_ref.to_string(), session_sequence: seq, group_ref: self.group_binding_ref.clone(), extension_generation: self.routing_key.generation, application_schema_ref: CLAIMS_FASTPATH_APP_SCHEMA.to_string(), policy_ref: self.contract.contract_ref.clone(), authority_ref: self.group_binding_ref.clone(), resource_ref: self.routing_key.redb_table_namespace(), engine_epoch: bv } };
        let acks = reps.iter().map(|n| mk! { q::FastAcknowledgement { replica_id: n.clone(), acceleration_view: av, base_view: bv, operation: id.clone() } }).collect();
        let promises = vec![
            mk! { q::ProposerPromise { proposer_id: prop.clone(), acceleration_view: av, base_view: bv, proposal_order_preserved: true } },
        ];
        let att = mk! { q::StableViewAttempt { operation: id.clone(), original_operation: id.clone(), acceleration_view: av, base_view: bv, conflict_free: true, acknowledgements: acks, promises, active_proposers: BTreeSet::from([prop.clone()]), replicas: reps, original_path_available: true } };
        if q::evaluate_stable_view(&att, quorums) != q::StableViewDecision::FastCommitted {
            return Err(Fbr::QuorumNotMet);
        }
        let op = mk! { te::CanonicalOperation { identity: id, fencing_epoch: fence } };
        let sub = |path| mk! { te::PathSubmission { path, operation: op.clone(), proposer_id: prop.clone(), acceleration_view: av, base_view: bv } };
        let fast = sub(te::PathKind::Fast);
        let bound = te::bind_dual_path(&fast, &sub(te::PathKind::Original))
            .map_err(|_| Fbr::DualPathConvergenceError)?;
        let pr =
            mk! { te::PathResult { submission: fast, outcome: te::NormalizedOutcome::Committed } };
        te::converge_path_result(&mut self.ledger, &bound, &pr)
            .map_err(|_| Fbr::DualPathConvergenceError)?;
        Ok(self.build_receipt(r, c_ref, s_ref, seq, fence))
    }

    fn build_receipt(&self, r: &Router, c_ref: &str, s_ref: &str, seq: u64, fence: u64) -> Fpr {
        let (nc, cfg) = (
            fastpath_non_claims(),
            r.membership(Sp::Claims).map_or(1, Dms::config_epoch),
        );
        let scope = mk! { lg::EvidenceScope { group_ref: self.group_binding_ref.clone(), service_profile_ref: self.routing_key.redb_table_namespace(), acceleration: mk! { bp::ProfileIdentity { acceleration_id: "kiln2.claims.fastpath.v1".to_string(), version: 1 } }, generation: self.routing_key.generation, base: mk! { bp::BaseEngineIdentity { algorithm_profile: bp::LIVE_RAFT_ALGORITHM_PROFILE.to_string(), implementation_profile: bp::LIVE_RAFT_IMPLEMENTATION_PROFILE.to_string(), implementation_ref: self.contract.contract_ref.clone() } }, environment_ref: r.cluster_id().to_string(), config_epoch: cfg, fencing_epoch: fence } };
        let payload = lg::EvidencePayload::FastCommitRange(
            mk! { lg::CommitRange { acceleration_view: self.recovery.acceleration_view, base_term: self.recovery.base_view, first_sequence: seq, last_sequence: seq, fast_committed: 1 } },
        );
        let ev = mk! { lg::EvidenceRecord { scope, admission_ref: Some(self.contract.contract_ref.clone()), payload, non_claims: nc.iter().cloned().collect() } };
        let packed = rec!["kiln2.aspen.fastpath-claim-receipt.v1"; pb::string(c_ref), pb::string(s_ref), material_to_preserves(&ev.canonical_material())];
        mk! { FastPathClaimReceipt { partition: Sp::Claims, group_id: self.routing_key.group_id.as_label(), generation: self.routing_key.generation, group_binding_ref: self.group_binding_ref.clone(), command_ref: c_ref.to_string(), session_ref: s_ref.to_string(), session_sequence: seq, fencing_epoch: fence, evidence_schema: lg::EVIDENCE_SCHEMA.to_string(), receipt_digest: Blake3Hex64::hash_bytes(&encode_canonical(&packed)), non_claims: nc } }
    }

    fn bound_cmd(&self, c_ref: &str, scope: &ClaimScope) -> ch::BoundCommand {
        mk! { ch::BoundCommand { command_ref: c_ref.to_string(), application_schema_ref: self.contract.application_schema_ref.clone(), command_schema_ref: self.contract.command_schema_ref.clone(), shape: commute::CommandShape::Put { key: format!("{}\0{}", scope.target, scope.unit), value_ref: c_ref.to_string() } } }
    }
}

fn fastpath_non_claims() -> Vec<String> {
    bp::required_non_claims()
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}
fn cmd_ref(tag: &str) -> String {
    domain_ref(CLAIMS_FASTPATH_CMD_SCHEMA, tag.as_bytes()).into_string()
}

fn extract_claim_target<'a>(
    c: &'a ClaimRegistry,
    cmd: &'a SdlcCommand,
) -> FpRes<(String, String, Vec<ClaimScope>, Option<&'a ClaimId>)> {
    let ex = |id: &'a ClaimId, tag: String| {
        let l = c
            .active_claims()
            .find(|l| l.id == *id)
            .ok_or(Fbr::ClassifierFallback)?;
        Ok((
            l.holder.session_id.clone(),
            cmd_ref(&tag),
            l.scopes.iter().cloned().collect(),
            Some(id),
        ))
    };
    map_match!(cmd => {
        SdlcCommand::TransferClaimHost { .. } => Err(Fbr::CrossHostTransfer),
        SdlcCommand::AcquireClaim(r) if r.force_whole => Err(Fbr::WholeRepoClaim),
        SdlcCommand::AcquireClaim(r) => Ok((r.holder.session_id.clone(), cmd_ref(&format!("acq\0{}\0{}\0{}", r.holder.session_id, r.holder.host, r.now_ms)), r.scopes.iter().cloned().collect(), None)),
        SdlcCommand::RecordTouched { units, .. } if units.iter().any(ClaimScope::is_whole_target) => Err(Fbr::WholeRepoClaim),
        SdlcCommand::RecordTouched { claim_id: id, expected_fence: f, .. } => ex(id, format!("tch\0{}\0{f}", id.0)),
        SdlcCommand::RenewClaim { claim_id: id, expected_fence: f, now_ms: n, .. } => ex(id, format!("rnw\0{}\0{f}\0{n}", id.0)),
        SdlcCommand::ReleaseClaim { claim_id: id, expected_fence: f } => ex(id, format!("rel\0{}\0{f}", id.0)),
        _ => Err(Fbr::UnsupportedCommand),
    })
}

fn material_to_preserves(m: &lg::Material) -> PackedValue {
    map_match!(m => {
        lg::Material::Record { label, fields } => pb::record(label, fields.iter().map(material_to_preserves).collect()),
        lg::Material::Symbol(sym) => pb::symbol(sym), lg::Material::Text(t) => pb::string(t),
        lg::Material::Count(n) => pb::u64_value(*n), lg::Material::Flag(b) => pb::bool_value(*b),
        lg::Material::Sequence(items) => pb::sequence(items.iter().map(material_to_preserves).collect()),
    })
}

fn validate_cluster_id(cid: &str) -> PRes<()> {
    if cid.is_empty() {
        return Err(Pe::EmptyClusterId);
    }
    let ok = cid.len() <= 128
        && !cid.starts_with('.')
        && !cid.contains("..")
        && cid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !ok {
        return Err(Pe::InvalidClusterId(cid.to_string()));
    }
    Ok(())
}
