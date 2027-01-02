//! Pure `#![no_std]` Aspen Dataspace actor compiling `kiln-domain` SDLC state machines with
//! `molten-fastpath-core` narrow claim admission and `molten-service-fsm-core` host-drain FSM.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};

use kiln_domain as kd;
use molten_dataspace_core::{
    dataspace::RuntimeState,
    datum::RuntimeValue,
    denial::DataspaceError,
    federated::{FederatedDataspaceError, FederatedDataspaceState},
    journal::{RuntimeAssertion, RuntimeStep, RuntimeTurnCause},
};
use molten_preserves_core::{build as pb, model::PackedValue, writer::encode_canonical};
use molten_raft_core::{model::RaftEngineProfile, multiraft::MultiRaftRoutingKey as RKey};
use molten_service_fsm_core::{denial::ServiceFsmError, phases};

use crate::authority::{
    DrainStagesStatus as Dss, DrainSupervisionFault, HostDrainServiceFsm,
    ServiceFsmDrainReceipt as Dsr,
};
use crate::partitions::{
    ClaimsFastPathClassifier, ClaimsFastPathDecision as Fpd, PartitionError,
    PartitionTransportFrame as Frame, SdlcPartition as Sp, SdlcPartitionRouter as Router,
    encode_partition_transport_frame, validate_partition_transport_frame,
};

type ARes<T> = Result<T, ActorError>;
type Rcpt = SdlcTransitionReceipt;
type Out = SdlcTransitionOutcome;
type Ae = ActorError;
type Key = AssertionKey;
type Cmd = SdlcCommand;

data_enum! { #[serde(deny_unknown_fields)] pub SdlcCommand {
    AcquireClaim(kd::ClaimRequest), RecordTouched { claim_id: kd::ClaimId, expected_fence: u64, units: BTreeSet<kd::ClaimScope> },
    RenewClaim { claim_id: kd::ClaimId, expected_fence: u64, extend_ms: u64, now_ms: u64 },
    TransferClaimHost { claim_id: kd::ClaimId, expected_fence: u64, destination_host: String },
    ReleaseClaim { claim_id: kd::ClaimId, expected_fence: u64 }, StartDrain(kd::HostDrainRequest),
    ObserveDrainStage { host: String, stage: kd::DrainStage, status: kd::DrainStageStatus },
    TransferDrainClaims { host: String }, VerifyDrainEvacuation { host: String }, RecordMergeVerdict(kd::MergeGateVerdict),
} }

impl SdlcCommand {
    pub const fn partition(&self) -> Sp {
        map_match!(self => {
            Self::AcquireClaim(_) | Self::RecordTouched { .. } | Self::RenewClaim { .. } | Self::TransferClaimHost { .. } | Self::ReleaseClaim { .. } => Sp::Claims,
            Self::StartDrain(_) | Self::ObserveDrainStage { .. } | Self::TransferDrainClaims { .. } | Self::VerifyDrainEvacuation { .. } => Sp::HostDrains,
            Self::RecordMergeVerdict(_) => Sp::MergeTrain,
        })
    }
    const fn cause_label(&self) -> &'static str {
        map_match!(self => {
            Self::AcquireClaim(_) => "sdlc.claim.acquire", Self::RecordTouched { .. } => "sdlc.claim.record-touched",
            Self::RenewClaim { .. } => "sdlc.claim.renew", Self::TransferClaimHost { .. } => "sdlc.claim.transfer-host",
            Self::ReleaseClaim { .. } => "sdlc.claim.release", Self::StartDrain(_) => "sdlc.drain.start",
            Self::ObserveDrainStage { .. } => "sdlc.drain.observe-stage", Self::TransferDrainClaims { .. } => "sdlc.drain.transfer-claims",
            Self::VerifyDrainEvacuation { .. } => "sdlc.drain.verify-evacuation", Self::RecordMergeVerdict(_) => "sdlc.merge.record-verdict",
        })
    }
}

data_enum! { pub SdlcTransitionOutcome {
    ClaimAcquired(kd::ClaimLease), ClaimTouched(kd::ClaimLease), ClaimRenewed(kd::ClaimLease),
    ClaimTransferred(kd::ClaimTransferOutcome), ClaimReleased(kd::ClaimLease), DrainStarted(kd::HostDrainPlan),
    DrainStageObserved { host: String, stage: kd::DrainStage, status: kd::DrainStageStatus, outcome: kd::DrainOutcome },
    DrainClaimsTransferred { host: String, destination_host: String, transferred_count: usize },
    DrainEvacuationVerified { host: String, ready_for_maintenance: bool }, MergeVerdictRecorded(kd::MergeGateVerdict),
} }

plain_struct! {
    pub SdlcTransitionReceipt { pub partition: Sp, pub sequence: u64, pub emitted_assertion: PackedValue, pub assertion_ref: String, pub value_ref: String, pub assertion_digest: kd::Blake3Hex64, pub state_digest: kd::Blake3Hex64, pub live_assertion_count: usize, pub outcome: Out }
    pub SdlcDataspaceActor { actor_id: String, partitions: Router, fastpath: ClaimsFastPathClassifier, last_fastpath: Option<Fpd>, dataspace: RuntimeState, claims: kd::ClaimRegistry, drains: BTreeMap<String, kd::HostDrainState>, drain_fsms: BTreeMap<String, HostDrainServiceFsm>, merge_verdicts: BTreeMap<String, kd::MergeGateVerdict>, assertions: BTreeMap<Key, RuntimeValue>, sequence: u64 }
}

dto! {
    pub SdlcDataspaceSnapshot { pub cluster_id: String, pub actor_id: String, pub sequence: u64, pub current_fence: u64, pub active_claims: Vec<kd::ClaimLease>, pub host_drains: BTreeMap<String, kd::HostDrainState>, pub merge_verdicts: BTreeMap<String, kd::MergeGateVerdict>, pub dataspace_snapshot_ref: String, pub state_digest: kd::Blake3Hex64, pub assertion_count: usize }
    pub FederatedAssertionEnvelope { pub kind: String, pub origin_node: String, pub facet_id: String, pub lease_epoch: u64, pub lease_expires_tick: u64, pub value_ref: String, pub anti_entropy_digest: String, pub summary: String, pub emitted_at_ms: u64 }
}
pub const FEDERATED_ASSERTIONS_SCHEMA: &str = "kiln2.federated-dataspace-assertions.v1";
pub const MAX_FEDERATED_ASSERTION_RING: usize = 64;

err_enum! { pub ActorError {
    EmptyActorId => "actor_id must not be empty", DrainNotFound(String) => "host drain not found for host `{0}`",
    DrainAlreadyActive(String) => "host `{0}` already has an active or halted drain", EmptyMergeVerdictChangeId => "merge verdict change_id must not be empty",
    Claim(#[from] kd::ClaimError) => "claim FSM error: {0}", Drain(#[from] kd::DrainError) => "host drain FSM error: {0}",
    MergeTrain(#[from] kd::MergeTrainError) => "merge-train gate error: {0}", Dataspace(#[from] DataspaceError) => "Aspen dataspace kernel error: {0}",
    Partition(#[from] PartitionError) => "Multi-Raft partition error: {0}", ServiceFsm(#[from] ServiceFsmError) => "Aspen service FSM error: {0}",
    ProllyBuild(String) => "prolly snapshot build failed: {0}",
} }

fn encode_scopes(s: &BTreeSet<kd::ClaimScope>) -> PackedValue {
    pb::sequence(
        s.iter()
            .map(|x| rec!["claim-scope"; pb::string(&x.target), pb::string(&x.unit)])
            .collect(),
    )
}

pub fn encode_claim_assertion(l: &kd::ClaimLease) -> PackedValue {
    let (_, id) = kd::encode_claim_preserves(l);
    rec!["kiln2.aspen.claim-lease.v1"; pb::string(&l.id.0), pb::string(&l.holder.session_id), pb::string(&l.holder.host), encode_scopes(&l.scopes), encode_scopes(&l.touched_units), pb::string(&l.purpose), pb::u64_value(l.fence), pb::u64_value(u64::from(l.renewals)), pb::u64_value(l.created_at_ms), pb::u64_value(l.expires_at_ms), pb::string(id.digest.to_wire())]
}

pub fn encode_claim_released_assertion(l: &kd::ClaimLease) -> PackedValue {
    rec!["kiln2.aspen.claim-released.v1"; pb::string(&l.id.0), pb::string(&l.holder.session_id), pb::string(&l.holder.host), pb::u64_value(l.fence)]
}

pub fn encode_drain_assertion(d: &kd::HostDrainState) -> PackedValue {
    let stages = d
        .plan
        .stages
        .iter()
        .map(|s| pb::string(drain_stage_label(*s)))
        .collect();
    let statuses = d.stage_status.iter().map(|(s, st)| rec!["drain-stage-status"; pb::string(drain_stage_label(*s)), pb::string(drain_stage_status_label(*st))]).collect();
    rec!["kiln2.aspen.host-drain.v1"; pb::string(d.plan.plan_id.to_wire()), pb::string(&d.plan.host), pb::string(&d.plan.destination_host), pb::string(drain_outcome_label(d.outcome)), pb::u64_value(d.plan.created_at_ms), pb::sequence(stages), pb::sequence(statuses), pb::sequence(d.plan.movable_guest_ids.iter().map(pb::string).collect()), pb::sequence(d.plan.pinned_workload_ids.iter().map(pb::string).collect())]
}

pub fn encode_merge_verdict_assertion(v: &kd::MergeGateVerdict) -> PackedValue {
    rec!["kiln2.merge-verdict.v1"; pb::string(&v.change_id), pb::bool_value(v.admitted), pb::string(v.gate_digest.to_wire()), pb::sequence(v.reasons.iter().map(pb::string).collect())]
}

const fn drain_stage_label(s: kd::DrainStage) -> &'static str {
    map_match!(s => { kd::DrainStage::CordonHost => "cordon_host", kd::DrainStage::TransferRaftLeaders => "transfer_raft_leaders", kd::DrainStage::EvacuateGuests => "evacuate_guests", kd::DrainStage::TransferAgentClaims => "transfer_agent_claims", kd::DrainStage::StopPinnedWorkloads => "stop_pinned_workloads", kd::DrainStage::VerifyEvacuation => "verify_evacuation" })
}
const fn drain_stage_status_label(s: kd::DrainStageStatus) -> &'static str {
    map_match!(s => { kd::DrainStageStatus::Pending => "pending", kd::DrainStageStatus::InProgress => "in_progress", kd::DrainStageStatus::Completed => "completed", kd::DrainStageStatus::Uncertain => "uncertain", kd::DrainStageStatus::Failed => "failed" })
}
const fn drain_outcome_label(o: kd::DrainOutcome) -> &'static str {
    map_match!(o => { kd::DrainOutcome::InProgress => "in_progress", kd::DrainOutcome::EvacuatedReadyForMaintenance => "evacuated_ready_for_maintenance", kd::DrainOutcome::HaltedUncertain => "halted_uncertain", kd::DrainOutcome::Failed => "failed" })
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum AssertionKey {
    Claim(kd::ClaimId),
    Drain(String),
    Verdict(String),
}

impl AssertionKey {
    const fn partition(&self) -> Sp {
        map_match!(self => { Self::Claim(_) => Sp::Claims, Self::Drain(_) => Sp::HostDrains, Self::Verdict(_) => Sp::MergeTrain })
    }
}

def_fns! {
    impl SdlcDataspaceActor {
        pub fn new(cid: &str, id: &str, seed: u64) -> ARes<Self> { Self::with_partition_router(id, seed, Router::new(cid, RaftEngineProfile::Dynamic, 1)?) }
        pub fn with_partition_router(id: &str, seed: u64, partitions: Router) -> ARes<Self> {
            let t = id.trim(); if t.is_empty() { return Err(Ae::EmptyActorId); }
            let fastpath = ClaimsFastPathClassifier::new(&partitions)?;
            Ok(mk! { Self { actor_id: t.to_string(), partitions, fastpath, last_fastpath: None, dataspace: RuntimeState::new(seed), claims: kd::ClaimRegistry::new(), drains: BTreeMap::new(), drain_fsms: BTreeMap::new(), merge_verdicts: BTreeMap::new(), assertions: BTreeMap::new(), sequence: 0 } })
        }
        pub fn from_snapshot(snap: &SdlcDataspaceSnapshot, min_claim_id_issued: u64) -> ARes<Self> {
            let aid = if snap.actor_id.trim().is_empty() { "kiln2-fleet-serve" } else { snap.actor_id.as_str() };
            let mut actor = Self::new(&snap.cluster_id, aid, 1)?;
            actor.claims = kd::ClaimRegistry::from_snapshot(snap.active_claims.clone(), snap.current_fence, min_claim_id_issued)?;
            for c in &snap.active_claims { actor.replace(Key::Claim(c.id.clone()), RuntimeValue::new(encode_claim_assertion(c)), "sdlc.hydrate.claim")?; }
            for (h, d) in &snap.host_drains {
                let mut fsm = HostDrainServiceFsm::start(&d.plan.host, &d.plan.plan_id)?;
                for (&stage, &status) in &d.stage_status { if status != kd::DrainStageStatus::Pending { fsm.observe_stage(stage, status)?; if stage == kd::DrainStage::TransferAgentClaims && status == kd::DrainStageStatus::Completed { fsm.record_claims_transferred()?; } } }
                if d.outcome == kd::DrainOutcome::EvacuatedReadyForMaintenance { fsm.verify_evacuation(actor.claims.claims_on_host(h).len(), Dss::Complete)?; } else if matches!(d.outcome, kd::DrainOutcome::HaltedUncertain | kd::DrainOutcome::Failed) && fsm.is_healthy() { fsm.halt_on_fault(&DrainSupervisionFault::WatchdogSupervisionFailed { detail: "hydrated halted drain".to_string() })?; }
                actor.drain_fsms.insert(h.clone(), fsm); actor.drains.insert(h.clone(), d.clone());
                actor.replace(Key::Drain(h.clone()), RuntimeValue::new(encode_drain_assertion(d)), "sdlc.hydrate.drain")?;
            }
            for (k, v) in &snap.merge_verdicts { actor.merge_verdicts.insert(k.clone(), v.clone()); actor.replace(Key::Verdict(k.clone()), RuntimeValue::new(encode_merge_verdict_assertion(v)), "sdlc.hydrate.verdict")?; }
            actor.sequence = snap.sequence; Ok(actor)
        }
        pub fn apply(&mut self, cmd: Cmd) -> ARes<Rcpt> { let c = cmd.cause_label(); map_match!(cmd.partition() => { Sp::Claims => self.apply_claim(c, cmd), Sp::HostDrains => self.apply_drain(c, cmd), Sp::MergeTrain | Sp::CairnChanges => self.apply_verdict(c, cmd) }) }
        pub fn evaluate_and_record_merge(&mut self, i: &kd::MergeTrainInput) -> ARes<Rcpt> { self.apply(Cmd::RecordMergeVerdict(kd::evaluate_merge_gate(i)?)) }
        pub fn snapshot(&self) -> SdlcDataspaceSnapshot { let s = self.dataspace.snapshot(); mk! { SdlcDataspaceSnapshot { cluster_id: self.partitions.cluster_id().to_string(), actor_id: self.actor_id.clone(), sequence: self.sequence, current_fence: self.claims.current_fence(), active_claims: self.claims.active_claims().cloned().collect(), host_drains: self.drains.clone(), merge_verdicts: self.merge_verdicts.clone(), dataspace_snapshot_ref: s.snapshot_ref(), state_digest: kd::Blake3Hex64::hash_bytes(&s.canonical_bytes()), assertion_count: self.dataspace.live_assertions().len() } } }
        const_getters! {
            pub fn claims(&self) -> &kd::ClaimRegistry { &self.claims }
            pub fn host_drains(&self) -> &BTreeMap<String, kd::HostDrainState> { &self.drains }
            pub fn merge_verdicts(&self) -> &BTreeMap<String, kd::MergeGateVerdict> { &self.merge_verdicts }
            pub fn dataspace(&self) -> &RuntimeState { &self.dataspace }
            pub fn partitions(&self) -> &Router { &self.partitions }
            pub fn fastpath(&self) -> &ClaimsFastPathClassifier { &self.fastpath }
            pub fn last_fastpath_decision(&self) -> Option<&Fpd> { self.last_fastpath.as_ref() }
            pub fn sequence(&self) -> u64 { self.sequence }
        }
        ref_getters! {
            pub fn host_drain(&self, h: &str) -> Option<&kd::HostDrainState> { self.drains.get(h) }
            pub fn merge_verdict(&self, id: &str) -> Option<&kd::MergeGateVerdict> { self.merge_verdicts.get(id) }
            pub fn last_drain_fsm_receipt(&self, h: &str) -> Option<&Dsr> { self.drain_fsms.get(h).map(HostDrainServiceFsm::last_receipt) }
        }
        pub const fn partitions_mut(&mut self) -> &mut Router { &mut self.partitions }
        pub const fn fastpath_mut(&mut self) -> &mut ClaimsFastPathClassifier { &mut self.fastpath }
        // r[impl kiln2.triad_native.aspen_fastpath_claim_admission]
        pub fn evaluate_claim_fastpath_envelope(&mut self, cmd: &Cmd, k: &RKey, b: &str) -> Fpd { let (seq, f) = (self.sequence.saturating_add(1), self.claims.current_fence().saturating_add(1)); self.fastpath.classify_and_admit(&self.partitions, &self.claims, cmd, (k, b), seq, f) }
        // r[impl kiln2.triad_native.aspen_service_fsm_host_drain]
        pub fn observe_drain_supervision_fault(&mut self, host: &str, fault: &DrainSupervisionFault) -> ARes<Dsr> {
            let fsm = self.drain_fsms.get_mut(host).ok_or_else(|| Ae::DrainNotFound(host.to_string()))?;
            let rcpt = fsm.halt_on_fault(fault)?; let d = self.drain_mut(host)?; d.outcome = kd::DrainOutcome::HaltedUncertain;
            let val = RuntimeValue::new(encode_drain_assertion(d)); self.replace(Key::Drain(host.to_string()), val, "sdlc.drain.halt")?; Ok(rcpt)
        }
        // r[impl kiln2.triad_native.aspen_service_fsm_host_drain]
        pub fn evaluate_drain_phase_transition(&self, h: &str, f: phases::State, t: phases::State, a: phases::Action) -> ARes<phases::TransitionReceipt> { Ok(HostDrainServiceFsm::evaluate_phase_transition(h, f, t, a, self.sequence.saturating_add(1))?) }
        // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
        pub fn encode_receipt_transport_frame(&self, r: &Rcpt) -> ARes<Frame> { Ok(encode_partition_transport_frame(&self.partitions, r.partition, &encode_canonical(&r.emitted_assertion))?) }
        // r[impl kiln2.triad_native.live_aspen_lattice_dispatch]
        pub fn validate_transport_frame(&self, f: &Frame) -> ARes<()> { Ok(validate_partition_transport_frame(&self.partitions, f)?) }
        fn apply_claim(&mut self, cause: &str, cmd: Cmd) -> ARes<Rcpt> {
            let (k, b) = (self.partitions.routing_key(Sp::Claims)?, self.partitions.group_binding_ref(Sp::Claims)?.to_string());
            let prep = self.fastpath.prepare_claim(&self.partitions, &self.claims, &cmd, &k, &b);
            let (rcpt, fence) = if let Cmd::ReleaseClaim { claim_id: id, expected_fence: f } = cmd { (self.apply_release(cause, &id, f)?, f) } else { let (l, out) = self.mutate_claim(cause, cmd)?; let f = l.fence; (self.commit(Key::Claim(l.id.clone()), encode_claim_assertion(&l), cause, out)?, f) };
            self.last_fastpath = Some(self.fastpath.finalize_prepared(&self.partitions, prep, rcpt.sequence, fence)); Ok(rcpt)
        }
        fn mutate_claim(&mut self, cause: &str, cmd: Cmd) -> ARes<(kd::ClaimLease, Out)> {
            map_match!(cmd => {
                Cmd::AcquireClaim(r) => { let l = self.claims.claim(r)?; self.reconcile_expired(cause)?; Ok((l.clone(), Out::ClaimAcquired(l))) },
                Cmd::RecordTouched { claim_id: id, expected_fence: f, units: u } => { let l = self.claims.record_touched(&id, f, u)?.clone(); Ok((l.clone(), Out::ClaimTouched(l))) },
                Cmd::RenewClaim { claim_id: id, expected_fence: f, extend_ms: e, now_ms: n } => { let l = self.claims.renew(&id, f, e, n)?; self.reconcile_expired(cause)?; Ok((l.clone(), Out::ClaimRenewed(l))) },
                Cmd::TransferClaimHost { claim_id: id, expected_fence: f, destination_host: d } => { let x = self.claims.transfer_host(&id, f, &d)?; let l = self.claims.active_claims().find(|l| l.id == id).cloned().ok_or_else(|| kd::ClaimError::NotFound(id.0.clone()))?; Ok((l, Out::ClaimTransferred(x))) },
                _ => Err(Ae::EmptyActorId),
            })
        }
        fn apply_release(&mut self, cause: &str, id: &kd::ClaimId, f: u64) -> ARes<Rcpt> {
            let rel = self.claims.release(id, f)?;
            if let Some(prev) = self.assertions.remove(&Key::Claim(id.clone())) { self.step(false, prev, cause)?; }
            Ok(self.finalize(Sp::Claims, &RuntimeValue::new(encode_claim_released_assertion(&rel)), Out::ClaimReleased(rel)))
        }
        fn apply_drain(&mut self, cause: &str, cmd: Cmd) -> ARes<Rcpt> {
            match cmd {
                Cmd::StartDrain(req) => {
                    let plan = kd::HostDrainPlan::plan(&req)?;
                    if self.drains.get(&plan.host).is_some_and(|e| matches!(e.outcome, kd::DrainOutcome::InProgress | kd::DrainOutcome::HaltedUncertain)) { return Err(Ae::DrainAlreadyActive(plan.host)); }
                    self.drain_fsms.insert(plan.host.clone(), HostDrainServiceFsm::start(&plan.host, &plan.plan_id)?);
                    let st = kd::HostDrainState::start(plan.clone()); self.drains.insert(plan.host.clone(), st.clone());
                    self.commit_drain(plan.host.clone(), &st, cause, Out::DrainStarted(plan))
                }
                Cmd::ObserveDrainStage { host, stage, status } => {
                    let d = self.drain_mut(&host)?; d.observe_stage(stage, status)?;
                    let (out, snap) = (Out::DrainStageObserved { host: host.clone(), stage, status, outcome: d.outcome }, d.clone());
                    if let Some(fsm) = self.drain_fsms.get_mut(&host) { fsm.observe_stage(stage, status)?; }
                    self.commit_drain(host, &snap, cause, out)
                }
                Cmd::VerifyDrainEvacuation { host } => self.verify_drain(cause, &host),
                Cmd::TransferDrainClaims { host } => self.transfer_drain_claims(cause, &host),
                _ => Err(Ae::EmptyActorId),
            }
        }
        fn drain_mut(&mut self, h: &str) -> ARes<&mut kd::HostDrainState> { self.drains.get_mut(h).ok_or_else(|| Ae::DrainNotFound(h.to_string())) }
        fn ensure_healthy(&self, h: &str) -> ARes<()> { if self.drain_fsms.get(h).is_some_and(|f| !f.is_healthy()) { return Err(Ae::Drain(kd::DrainError::DrainHalted)); } Ok(()) }
        fn commit_drain(&mut self, h: String, st: &kd::HostDrainState, cause: &str, out: Out) -> ARes<Rcpt> { self.commit(Key::Drain(h), encode_drain_assertion(st), cause, out) }
        fn verify_drain(&mut self, cause: &str, h: &str) -> ARes<Rcpt> {
            self.ensure_healthy(h)?; let rem = self.claims.claims_on_host(h).len();
            let d = self.drains.get_mut(h).ok_or_else(|| Ae::DrainNotFound(h.to_string()))?; d.verify_evacuation(&self.claims)?;
            let (ready, snap) = (d.ready_for_maintenance(), d.clone());
            if let Some(fsm) = self.drain_fsms.get_mut(h) { fsm.verify_evacuation(rem, if ready { Dss::Complete } else { Dss::Incomplete })?; }
            self.commit_drain(h.to_string(), &snap, cause, Out::DrainEvacuationVerified { host: h.to_string(), ready_for_maintenance: ready })
        }
        fn transfer_drain_claims(&mut self, cause: &str, h: &str) -> ARes<Rcpt> {
            self.ensure_healthy(h)?;
            let ids: Vec<kd::ClaimId> = self.claims.claims_on_host(h).into_iter().map(|l| l.id.clone()).collect();
            let d = self.drains.get_mut(h).ok_or_else(|| Ae::DrainNotFound(h.to_string()))?;
            let (count, dest, snap) = (d.transfer_all_host_claims(&mut self.claims)?, d.plan.destination_host.clone(), d.clone());
            for id in ids { let found = self.claims.active_claims().find(|l| l.id == id).cloned(); if let Some(l) = found { self.replace(Key::Claim(id), RuntimeValue::new(encode_claim_assertion(&l)), cause)?; } }
            if let Some(fsm) = self.drain_fsms.get_mut(h) { fsm.record_claims_transferred()?; }
            self.commit_drain(h.to_string(), &snap, cause, Out::DrainClaimsTransferred { host: h.to_string(), destination_host: dest, transferred_count: count })
        }
        fn apply_verdict(&mut self, cause: &str, cmd: Cmd) -> ARes<Rcpt> {
            let Cmd::RecordMergeVerdict(v) = cmd else { return Err(Ae::EmptyActorId); };
            if v.change_id.trim().is_empty() { return Err(Ae::EmptyMergeVerdictChangeId); }
            let (k, p) = (Key::Verdict(v.change_id.clone()), encode_merge_verdict_assertion(&v));
            self.merge_verdicts.insert(v.change_id.clone(), v.clone()); self.commit(k, p, cause, Out::MergeVerdictRecorded(v))
        }
        fn commit(&mut self, k: Key, p: PackedValue, cause: &str, out: Out) -> ARes<Rcpt> { let (part, val) = (k.partition(), RuntimeValue::new(p)); self.replace(k, val.clone(), cause)?; Ok(self.finalize(part, &val, out)) }
        fn replace(&mut self, k: Key, next: RuntimeValue, cause: &str) -> ARes<()> { if let Some(prev) = self.assertions.remove(&k) && prev != next { self.step(false, prev, cause)?; } self.step(true, next.clone(), cause)?; self.assertions.insert(k, next); Ok(()) }
        fn reconcile_expired(&mut self, cause: &str) -> ARes<()> {
            let active: BTreeSet<kd::ClaimId> = self.claims.active_claims().map(|l| l.id.clone()).collect();
            let stale: Vec<Key> = self.assertions.keys().filter(|k| matches!(k, Key::Claim(id) if !active.contains(id))).cloned().collect();
            for k in stale { if let Some(prev) = self.assertions.remove(&k) { self.step(false, prev, cause)?; } }
            Ok(())
        }
        fn step(&mut self, is_assert: bool, value: RuntimeValue, cause: &str) -> ARes<()> {
            let actor = self.actor_id.clone();
            let (step, sfx) = if is_assert { (RuntimeStep::Assert { actor, value }, "") } else { (RuntimeStep::Retract { actor, value }, ".retract") };
            self.dataspace.apply_step_with_cause(&step, &RuntimeTurnCause::external(&format!("{cause}{sfx}#{}", self.sequence + 1)))?; Ok(())
        }
        fn finalize(&mut self, partition: Sp, emitted: &RuntimeValue, outcome: Out) -> Rcpt {
            self.sequence = self.sequence.saturating_add(1);
            let a = mk! { RuntimeAssertion { actor: self.actor_id.clone(), value: emitted.clone(), facet: None } };
            mk! { SdlcTransitionReceipt { partition, sequence: self.sequence, emitted_assertion: emitted.as_packed().clone(), assertion_ref: a.assertion_ref(), value_ref: emitted.value_ref().to_string(), assertion_digest: kd::Blake3Hex64::hash_bytes(emitted.canonical_bytes()), state_digest: kd::Blake3Hex64::hash_bytes(&self.dataspace.snapshot().canonical_bytes()), live_assertion_count: self.dataspace.live_assertions().len(), outcome } }
        }
    }
    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    pub struct FederatedAssertionRing { origin_node: String, epoch: u64, state: FederatedDataspaceState, ring: Vec<FederatedAssertionEnvelope> }
    impl FederatedAssertionRing {
        pub fn new(origin_node: &str) -> Self { let n = origin_node.trim(); mk! { Self { origin_node: if n.is_empty() { "kiln2-local".to_string() } else { n.to_string() }, epoch: 0, state: FederatedDataspaceState::new(), ring: Vec::new() } } }
        fn push_federated(&mut self, kind: &str, facet_id: String, capability_id: Option<String>, packed: PackedValue, summary: String, emitted_at_ms: u64) -> Result<FederatedAssertionEnvelope, FederatedDataspaceError> {
            self.epoch = self.epoch.saturating_add(1);
            let (lease_epoch, lease_expires_tick, value) = (self.epoch, self.state.logical_tick().saturating_add(self.epoch).saturating_add(1_000), RuntimeValue::new(packed));
            let value_ref = value.value_ref().to_string();
            let assertion = mk! { molten_dataspace_core::federated::FederatedAssertion { origin_node: self.origin_node.clone(), facet_id: facet_id.clone(), lease_epoch, lease_expires_tick, capability_id, value } };
            let _ = self.state.apply(molten_dataspace_core::federated::FederatedOperation::Assert(assertion))?;
            let anti_entropy_digest = self.state.anti_entropy_digest(&self.origin_node).digest_ref();
            let env = mk! { FederatedAssertionEnvelope { kind: kind.to_string(), origin_node: self.origin_node.clone(), facet_id, lease_epoch, lease_expires_tick, value_ref, anti_entropy_digest, summary, emitted_at_ms } };
            if self.ring.len() >= MAX_FEDERATED_ASSERTION_RING { self.ring.remove(0); }
            self.ring.push(env.clone());
            Ok(env)
        }
        pub fn emit_ban5_approval(&mut self, change_id: &str, repo: &str, operator_id: &str, head_digest: &kd::Blake3Hex64, now_ms: u64) -> Result<FederatedAssertionEnvelope, FederatedDataspaceError> {
            let packed = rec!["kiln2.federated.ban5-approval.v1"; pb::string(change_id), pb::string(repo), pb::string(operator_id), pb::string(head_digest.to_wire()), pb::u64_value(now_ms)];
            self.push_federated("approve_ban5", format!("ban5:{change_id}"), Some(format!("operator:{operator_id}")), packed, format!("ban5 approved {change_id} on {repo} by {operator_id}"), now_ms)
        }
        pub fn emit_otel_anomaly(&mut self, route: &str, status_code: u16, duration_us: u64, anomaly_kind: &str, now_ms: u64) -> Result<FederatedAssertionEnvelope, FederatedDataspaceError> {
            let packed = rec!["kiln2.federated.otel-anomaly.v1"; pb::string(anomaly_kind), pb::string(route), pb::u64_value(u64::from(status_code)), pb::u64_value(duration_us), pb::u64_value(now_ms)];
            self.push_federated("otel_anomaly", format!("otel:{anomaly_kind}"), None, packed, format!("{anomaly_kind} on {route} (status={status_code}, {duration_us}us)"), now_ms)
        }
        pub fn revoke_peer_facet(&mut self, facet_id: &str, reason: &str) -> Result<usize, FederatedDataspaceError> {
            let rev_epoch = self.epoch.saturating_add(1);
            let tomb = mk! { molten_dataspace_core::federated::RevocationTombstone { subject: molten_dataspace_core::federated::RevocationSubject::PeerFacet { origin_node: self.origin_node.clone(), facet_id: facet_id.to_string() }, revocation_epoch: rev_epoch, revoked_by_node: self.origin_node.clone(), revoked_at_tick: self.state.logical_tick(), reason: reason.to_string() } };
            let notes = self.state.apply(molten_dataspace_core::federated::FederatedOperation::Revoke(tomb))?;
            Ok(notes.len())
        }
        pub fn envelopes(&self) -> &[FederatedAssertionEnvelope] { &self.ring }
        pub fn live_assertion_count(&self) -> usize { self.state.assertions().len() }
        pub fn anti_entropy_digest_ref(&self) -> String { self.state.anti_entropy_digest(&self.origin_node).digest_ref() }
    }
}
