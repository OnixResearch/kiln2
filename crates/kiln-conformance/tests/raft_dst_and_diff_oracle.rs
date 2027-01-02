#![forbid(unsafe_code)]

//! `TigerStyle` Fault-Injected Multi-Node Deterministic Simulation Testing (DST)
//! and Real Differential State-Machine Oracle for `kiln2`.
//!
//! Covers:
//! 1. Seeded deterministic PRNG (`splitmix64` + `xorshift64*`) with zero ambient
//!    randomness and zero wall-clock time.
//! 2. `ReferenceSdlcOracle` (`BTreeMap`-based reference model) vs real
//!    `SdlcDataspaceActor` across at least 500 randomized operations per seed across
//!    at least 5 distinct seeds, including hostile / negative-deny commands and
//!    bit-identical accepted-log replay invariance.
//! 3. Fault-injected 3-node and 5-node Raft-replicated `SdlcDataspaceActor`
//!    clusters over `SimNetwork` (symmetric & asymmetric partitions, ~20% packet
//!    drops, reordering, duplicate deliveries, node crash + clean/flight-recorder
//!    restart + quorum catchup) with per-tick safety invariants, post-heal
//!    `state_digest` convergence, and bit-identical seed reproducibility.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use kiln_aspen_actors::{
    ActorError, SdlcCommand, SdlcDataspaceActor, SdlcTransitionOutcome, SdlcTransitionReceipt,
};
use kiln_domain::claims::{MAX_NARROW_LEASE_MS, MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL};
use kiln_domain::{
    Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRequest, ClaimScope, DrainError,
    DrainOutcome, DrainStage, DrainStageStatus, FleetDisruptionBudget, HolderId, HostDrainPlan,
    HostDrainRequest, HostDrainState, MAX_CLAIMS_PER_HOLDER, MAX_WHOLE_REPO_LEASE_MS,
    MAX_WHOLE_REPO_RENEWALS, MergeGateVerdict,
};

type TestResult = Result<(), Box<dyn Error>>;

fn err_msg(msg: impl Into<String>) -> Box<dyn Error> {
    msg.into().into()
}

// ============================================================================
// 1. Seeded Deterministic PRNG (splitmix64 + xorshift64*)
// ============================================================================

#[derive(Clone, Debug)]
struct DetRng {
    state: u64,
}

impl DetRng {
    const fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let mixed = z ^ (z >> 31);
        let state = if mixed == 0 {
            0xD1B5_4A32_D192_ED03
        } else {
            mixed
        };
        Self { state }
    }

    const fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        let upper_u64 = u64::try_from(upper).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % upper_u64).unwrap_or(0)
    }

    const fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if hi_inclusive <= lo {
            return lo;
        }
        let span = hi_inclusive - lo;
        if span == u64::MAX {
            self.next_u64()
        } else {
            lo + (self.next_u64() % (span + 1))
        }
    }

    const fn chance(&mut self, pct: u64) -> bool {
        (self.next_u64() % 100) < pct
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            return None;
        }
        slice.get(self.range_usize(slice.len()))
    }
}

// ============================================================================
// 2. Real Differential Reference Oracle (`ReferenceSdlcOracle`)
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum OutcomeClass {
    OkClaimAcquired,
    OkClaimTouched,
    OkClaimRenewed,
    OkClaimTransferred,
    OkClaimReleased,
    OkDrainStarted,
    OkDrainStageObserved,
    OkDrainClaimsTransferred,
    OkDrainEvacuationVerified,
    OkMergeVerdictRecorded,
    ErrEmptyScopes,
    ErrSecretScreen,
    ErrWholeRepoRequiresForce,
    ErrLeaseExceedsCap,
    ErrHolderClaimCap,
    ErrScopeConflict,
    ErrClaimNotFound,
    ErrStaleFence,
    ErrWholeRepoRenewalDenied,
    ErrInvalidHostTransfer,
    ErrInvalidField,
    ErrTimeRegression,
    ErrDrainNotFound,
    ErrDrainAlreadyActive,
    ErrDrainInvalidHostTarget,
    ErrDrainDisruptionBudget,
    ErrDrainQuorumBreached,
    ErrDrainPinnedOverride,
    ErrDrainHalted,
    ErrDrainHostClaimsActive,
    ErrEmptyMergeVerdictChangeId,
    ErrOther,
}

const fn classify_actor_result(res: &Result<SdlcTransitionReceipt, ActorError>) -> OutcomeClass {
    match res {
        Ok(rcpt) => match &rcpt.outcome {
            SdlcTransitionOutcome::ClaimAcquired(_) => OutcomeClass::OkClaimAcquired,
            SdlcTransitionOutcome::ClaimTouched(_) => OutcomeClass::OkClaimTouched,
            SdlcTransitionOutcome::ClaimRenewed(_) => OutcomeClass::OkClaimRenewed,
            SdlcTransitionOutcome::ClaimTransferred(_) => OutcomeClass::OkClaimTransferred,
            SdlcTransitionOutcome::ClaimReleased(_) => OutcomeClass::OkClaimReleased,
            SdlcTransitionOutcome::DrainStarted(_) => OutcomeClass::OkDrainStarted,
            SdlcTransitionOutcome::DrainStageObserved { .. } => OutcomeClass::OkDrainStageObserved,
            SdlcTransitionOutcome::DrainClaimsTransferred { .. } => {
                OutcomeClass::OkDrainClaimsTransferred
            }
            SdlcTransitionOutcome::DrainEvacuationVerified { .. } => {
                OutcomeClass::OkDrainEvacuationVerified
            }
            SdlcTransitionOutcome::MergeVerdictRecorded(_) => OutcomeClass::OkMergeVerdictRecorded,
        },
        Err(err) => match err {
            ActorError::Claim(ce) => match ce {
                ClaimError::EmptyScopes => OutcomeClass::ErrEmptyScopes,
                ClaimError::SecretScreenViolation => OutcomeClass::ErrSecretScreen,
                ClaimError::WholeRepoRequiresForceAndReason => {
                    OutcomeClass::ErrWholeRepoRequiresForce
                }
                ClaimError::LeaseExceedsCap { .. } => OutcomeClass::ErrLeaseExceedsCap,
                ClaimError::HolderClaimCapExceeded { .. } => OutcomeClass::ErrHolderClaimCap,
                ClaimError::ScopeConflict { .. } => OutcomeClass::ErrScopeConflict,
                ClaimError::NotFound(_) => OutcomeClass::ErrClaimNotFound,
                ClaimError::StaleFence { .. } => OutcomeClass::ErrStaleFence,
                ClaimError::WholeRepoRenewalDenied(_) => OutcomeClass::ErrWholeRepoRenewalDenied,
                ClaimError::InvalidHostTransfer => OutcomeClass::ErrInvalidHostTransfer,
                ClaimError::InvalidField(_) => OutcomeClass::ErrInvalidField,
                ClaimError::TimeRegression { .. } => OutcomeClass::ErrTimeRegression,
            },
            ActorError::DrainNotFound(_) => OutcomeClass::ErrDrainNotFound,
            ActorError::DrainAlreadyActive(_) => OutcomeClass::ErrDrainAlreadyActive,
            ActorError::Drain(de) => match de {
                DrainError::InvalidHostTarget => OutcomeClass::ErrDrainInvalidHostTarget,
                DrainError::DisruptionBudgetBreached => OutcomeClass::ErrDrainDisruptionBudget,
                DrainError::RaftQuorumBreached { .. } => OutcomeClass::ErrDrainQuorumBreached,
                DrainError::PinnedWorkloadsRequireOverride => OutcomeClass::ErrDrainPinnedOverride,
                DrainError::DrainHalted => OutcomeClass::ErrDrainHalted,
                DrainError::HostClaimsStillActive { .. } => OutcomeClass::ErrDrainHostClaimsActive,
                DrainError::ClaimTransferFailed(_) => OutcomeClass::ErrOther,
            },
            ActorError::EmptyMergeVerdictChangeId => OutcomeClass::ErrEmptyMergeVerdictChangeId,
            ActorError::EmptyActorId
            | ActorError::MergeTrain(_)
            | ActorError::Dataspace(_)
            | ActorError::Partition(_)
            | ActorError::ServiceFsm(_)
            | ActorError::ProllyBuild(_) => OutcomeClass::ErrOther,
        },
    }
}

/// Simple, obviously-correct `BTreeMap`-based reference model of `SdlcDataspaceActor`.
#[derive(Clone, Debug, Default)]
struct ReferenceSdlcOracle {
    claims: BTreeMap<ClaimId, ClaimLease>,
    drains: BTreeMap<String, HostDrainState>,
    drain_healthy: BTreeMap<String, bool>,
    merge_verdicts: BTreeMap<String, MergeGateVerdict>,
    next_claim_seq: u64,
    global_fence: u64,
    last_time_ms: u64,
    sequence: u64,
}

impl ReferenceSdlcOracle {
    fn new() -> Self {
        Self::default()
    }

    fn is_valid_key(s: &str) -> bool {
        let t = s.trim();
        !t.is_empty() && !t.chars().any(char::is_whitespace) && !t.chars().any(char::is_control)
    }

    fn has_secret_token(text: &str) -> bool {
        text.split_whitespace().any(|w| {
            w.starts_with("ghp_")
                || w.starts_with("sk-")
                || w.starts_with("AKIA")
                || w.contains("BEGIN_PRIVATE_KEY")
        })
    }

    fn scopes_overlap(a: &ClaimScope, b: &ClaimScope) -> bool {
        if a.target != b.target {
            return false;
        }
        let is_whole_machine = |s: &ClaimScope| s.unit == "system" && !s.target.contains('/');
        if a.unit == "."
            || b.unit == "."
            || is_whole_machine(a)
            || is_whole_machine(b)
            || a.unit == b.unit
        {
            return true;
        }
        b.unit
            .strip_prefix(&a.unit)
            .is_some_and(|rest| rest.starts_with('/'))
            || a.unit
                .strip_prefix(&b.unit)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    fn expire_stale(&mut self, now_ms: u64) {
        self.claims.retain(|_, lease| lease.expires_at_ms > now_ms);
    }

    fn apply(&mut self, cmd: &SdlcCommand) -> OutcomeClass {
        match cmd {
            SdlcCommand::AcquireClaim(req) => self.apply_acquire(req),
            SdlcCommand::RecordTouched {
                claim_id,
                expected_fence,
                units,
            } => self.apply_record_touched(claim_id, *expected_fence, units),
            SdlcCommand::RenewClaim {
                claim_id,
                expected_fence,
                extend_ms,
                now_ms,
            } => self.apply_renew(claim_id, *expected_fence, *extend_ms, *now_ms),
            SdlcCommand::TransferClaimHost {
                claim_id,
                expected_fence,
                destination_host,
            } => self.apply_transfer_host(claim_id, *expected_fence, destination_host),
            SdlcCommand::ReleaseClaim {
                claim_id,
                expected_fence,
            } => self.apply_release(claim_id, *expected_fence),
            SdlcCommand::StartDrain(req) => self.apply_start_drain(req),
            SdlcCommand::ObserveDrainStage {
                host,
                stage,
                status,
            } => self.apply_observe_drain(host, *stage, *status),
            SdlcCommand::TransferDrainClaims { host } => self.apply_transfer_drain_claims(host),
            SdlcCommand::VerifyDrainEvacuation { host } => self.apply_verify_drain(host),
            SdlcCommand::RecordMergeVerdict(verdict) => self.apply_merge_verdict(verdict),
        }
    }

    fn apply_acquire(&mut self, req: &ClaimRequest) -> OutcomeClass {
        if req.now_ms < self.last_time_ms {
            return OutcomeClass::ErrTimeRegression;
        }
        self.expire_stale(req.now_ms);
        if req.scopes.is_empty() {
            return OutcomeClass::ErrEmptyScopes;
        }
        if !Self::is_valid_key(&req.holder.session_id) || !Self::is_valid_key(&req.holder.host) {
            return OutcomeClass::ErrInvalidField;
        }
        for scope in &req.scopes {
            if !Self::is_valid_key(&scope.target) || !Self::is_valid_key(&scope.unit) {
                return OutcomeClass::ErrInvalidField;
            }
        }
        if Self::has_secret_token(&req.purpose)
            || req
                .whole_reason
                .as_deref()
                .is_some_and(Self::has_secret_token)
        {
            return OutcomeClass::ErrSecretScreen;
        }
        let is_whole = req.scopes.iter().any(|s| s.unit == ".");
        if is_whole
            && (!req.force_whole
                || req
                    .whole_reason
                    .as_deref()
                    .is_none_or(|r| r.trim().is_empty()))
        {
            return OutcomeClass::ErrWholeRepoRequiresForce;
        }
        let cap_ms = if is_whole {
            MAX_WHOLE_REPO_LEASE_MS
        } else {
            MAX_NARROW_LEASE_MS
        };
        if req.lease_ms == 0 || req.lease_ms > cap_ms {
            return OutcomeClass::ErrLeaseExceedsCap;
        }
        let Some(expires_at_ms) = req.now_ms.checked_add(req.lease_ms) else {
            return OutcomeClass::ErrLeaseExceedsCap;
        };
        let active_for_holder = self
            .claims
            .values()
            .filter(|c| c.holder.session_id == req.holder.session_id)
            .count();
        if active_for_holder >= MAX_CLAIMS_PER_HOLDER {
            return OutcomeClass::ErrHolderClaimCap;
        }
        for existing in self
            .claims
            .values()
            .filter(|c| c.holder.session_id != req.holder.session_id)
        {
            if req
                .scopes
                .iter()
                .any(|w| existing.scopes.iter().any(|h| Self::scopes_overlap(h, w)))
            {
                return OutcomeClass::ErrScopeConflict;
            }
        }
        self.next_claim_seq = self.next_claim_seq.saturating_add(1);
        self.global_fence = self.global_fence.saturating_add(1);
        self.last_time_ms = req.now_ms;
        self.sequence = self.sequence.saturating_add(1);
        let id = ClaimId(format!("claim-{:06}", self.next_claim_seq));
        let lease = ClaimLease {
            id: id.clone(),
            holder: req.holder.clone(),
            scopes: req.scopes.clone(),
            touched_units: BTreeSet::new(),
            purpose: req.purpose.clone(),
            fence: self.global_fence,
            renewals: 0,
            created_at_ms: req.now_ms,
            expires_at_ms,
        };
        self.claims.insert(id, lease);
        OutcomeClass::OkClaimAcquired
    }

    fn apply_record_touched(
        &mut self,
        claim_id: &ClaimId,
        expected_fence: u64,
        units: &BTreeSet<ClaimScope>,
    ) -> OutcomeClass {
        let Some(lease) = self.claims.get_mut(claim_id) else {
            return OutcomeClass::ErrClaimNotFound;
        };
        if lease.fence != expected_fence {
            return OutcomeClass::ErrStaleFence;
        }
        lease.touched_units.extend(units.iter().cloned());
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkClaimTouched
    }

    fn apply_renew(
        &mut self,
        claim_id: &ClaimId,
        expected_fence: u64,
        extend_ms: u64,
        now_ms: u64,
    ) -> OutcomeClass {
        if now_ms < self.last_time_ms {
            return OutcomeClass::ErrTimeRegression;
        }
        self.expire_stale(now_ms);
        let Some(lease) = self.claims.get_mut(claim_id) else {
            return OutcomeClass::ErrClaimNotFound;
        };
        if lease.fence != expected_fence {
            return OutcomeClass::ErrStaleFence;
        }
        let is_whole = lease.scopes.iter().any(|s| s.unit == ".");
        if is_whole && lease.renewals >= MAX_WHOLE_REPO_RENEWALS {
            return OutcomeClass::ErrWholeRepoRenewalDenied;
        }
        if is_whole && lease.touched_units.len() < MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL {
            return OutcomeClass::ErrWholeRepoRenewalDenied;
        }
        let cap_ms = if is_whole {
            MAX_WHOLE_REPO_LEASE_MS
        } else {
            MAX_NARROW_LEASE_MS
        };
        if extend_ms == 0 || extend_ms > cap_ms {
            return OutcomeClass::ErrLeaseExceedsCap;
        }
        let Some(new_expiry) = now_ms.checked_add(extend_ms) else {
            return OutcomeClass::ErrLeaseExceedsCap;
        };
        self.global_fence = self.global_fence.saturating_add(1);
        self.last_time_ms = now_ms;
        self.sequence = self.sequence.saturating_add(1);
        lease.expires_at_ms = new_expiry;
        lease.fence = self.global_fence;
        lease.renewals = lease.renewals.saturating_add(1);
        OutcomeClass::OkClaimRenewed
    }

    fn apply_transfer_host(
        &mut self,
        claim_id: &ClaimId,
        expected_fence: u64,
        destination_host: &str,
    ) -> OutcomeClass {
        let dest = destination_host.trim();
        if !Self::is_valid_key(dest) {
            return OutcomeClass::ErrInvalidHostTransfer;
        }
        let Some(lease) = self.claims.get_mut(claim_id) else {
            return OutcomeClass::ErrClaimNotFound;
        };
        if lease.fence != expected_fence {
            return OutcomeClass::ErrStaleFence;
        }
        if lease.holder.host == dest {
            return OutcomeClass::ErrInvalidHostTransfer;
        }
        self.global_fence = self.global_fence.saturating_add(1);
        self.sequence = self.sequence.saturating_add(1);
        lease.holder.host = dest.to_string();
        lease.fence = self.global_fence;
        OutcomeClass::OkClaimTransferred
    }

    fn apply_release(&mut self, claim_id: &ClaimId, expected_fence: u64) -> OutcomeClass {
        let Some(lease) = self.claims.get(claim_id) else {
            return OutcomeClass::ErrClaimNotFound;
        };
        if lease.fence != expected_fence {
            return OutcomeClass::ErrStaleFence;
        }
        self.claims.remove(claim_id);
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkClaimReleased
    }

    fn apply_start_drain(&mut self, req: &HostDrainRequest) -> OutcomeClass {
        let plan = match HostDrainPlan::plan(req) {
            Ok(p) => p,
            Err(DrainError::InvalidHostTarget) => return OutcomeClass::ErrDrainInvalidHostTarget,
            Err(DrainError::DisruptionBudgetBreached) => {
                return OutcomeClass::ErrDrainDisruptionBudget;
            }
            Err(DrainError::RaftQuorumBreached { .. }) => {
                return OutcomeClass::ErrDrainQuorumBreached;
            }
            Err(DrainError::PinnedWorkloadsRequireOverride) => {
                return OutcomeClass::ErrDrainPinnedOverride;
            }
            Err(_) => return OutcomeClass::ErrOther,
        };
        if self.drains.get(&plan.host).is_some_and(|existing| {
            matches!(
                existing.outcome,
                DrainOutcome::InProgress | DrainOutcome::HaltedUncertain
            )
        }) {
            return OutcomeClass::ErrDrainAlreadyActive;
        }
        let host = plan.host.clone();
        self.drains
            .insert(host.clone(), HostDrainState::start(plan));
        self.drain_healthy.insert(host, true);
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkDrainStarted
    }

    fn apply_observe_drain(
        &mut self,
        host: &str,
        stage: DrainStage,
        status: DrainStageStatus,
    ) -> OutcomeClass {
        let Some(drain) = self.drains.get_mut(host) else {
            return OutcomeClass::ErrDrainNotFound;
        };
        if matches!(
            drain.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return OutcomeClass::ErrDrainHalted;
        }
        drain.stage_status.insert(stage, status);
        match status {
            DrainStageStatus::Uncertain => {
                drain.outcome = DrainOutcome::HaltedUncertain;
                self.drain_healthy.insert(host.to_string(), false);
            }
            DrainStageStatus::Failed => {
                drain.outcome = DrainOutcome::Failed;
                self.drain_healthy.insert(host.to_string(), false);
            }
            DrainStageStatus::Pending
            | DrainStageStatus::InProgress
            | DrainStageStatus::Completed => {}
        }
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkDrainStageObserved
    }

    fn apply_transfer_drain_claims(&mut self, host: &str) -> OutcomeClass {
        if self.drain_healthy.get(host).copied() == Some(false) {
            return OutcomeClass::ErrDrainHalted;
        }
        let Some(drain) = self.drains.get_mut(host) else {
            return OutcomeClass::ErrDrainNotFound;
        };
        if matches!(
            drain.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return OutcomeClass::ErrDrainHalted;
        }
        let dest = drain.plan.destination_host.clone();
        let target_ids: Vec<ClaimId> = self
            .claims
            .values()
            .filter(|c| c.holder.host == host)
            .map(|c| c.id.clone())
            .collect();
        for id in target_ids {
            if let Some(lease) = self.claims.get_mut(&id) {
                self.global_fence = self.global_fence.saturating_add(1);
                lease.holder.host.clone_from(&dest);
                lease.fence = self.global_fence;
            }
        }
        drain
            .stage_status
            .insert(DrainStage::TransferAgentClaims, DrainStageStatus::Completed);
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkDrainClaimsTransferred
    }

    fn apply_verify_drain(&mut self, host: &str) -> OutcomeClass {
        if self.drain_healthy.get(host).copied() == Some(false) {
            return OutcomeClass::ErrDrainHalted;
        }
        let Some(drain) = self.drains.get_mut(host) else {
            return OutcomeClass::ErrDrainNotFound;
        };
        if matches!(
            drain.outcome,
            DrainOutcome::HaltedUncertain | DrainOutcome::Failed
        ) {
            return OutcomeClass::ErrDrainHalted;
        }
        let remaining = self
            .claims
            .values()
            .filter(|c| c.holder.host == host)
            .count();
        if remaining > 0 {
            return OutcomeClass::ErrDrainHostClaimsActive;
        }
        drain
            .stage_status
            .insert(DrainStage::VerifyEvacuation, DrainStageStatus::Completed);
        if drain
            .stage_status
            .values()
            .all(|st| *st == DrainStageStatus::Completed)
        {
            drain.outcome = DrainOutcome::EvacuatedReadyForMaintenance;
        }
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkDrainEvacuationVerified
    }

    fn apply_merge_verdict(&mut self, verdict: &MergeGateVerdict) -> OutcomeClass {
        if verdict.change_id.trim().is_empty() {
            return OutcomeClass::ErrEmptyMergeVerdictChangeId;
        }
        self.merge_verdicts
            .insert(verdict.change_id.clone(), verdict.clone());
        self.sequence = self.sequence.saturating_add(1);
        OutcomeClass::OkMergeVerdictRecorded
    }
}

fn assert_no_overlapping_claims(claims: &[ClaimLease], context: &str) -> TestResult {
    for (i, a) in claims.iter().enumerate() {
        for b in claims.iter().skip(i + 1) {
            if a.holder.session_id != b.holder.session_id
                && a.scopes
                    .iter()
                    .any(|sa| b.scopes.iter().any(|sb| sa.overlaps(sb)))
            {
                return Err(err_msg(format!(
                    "{context}: split-brain overlapping claims {} ({}) vs {} ({})",
                    a.id.0, a.holder.session_id, b.id.0, b.holder.session_id
                )));
            }
        }
    }
    Ok(())
}

fn assert_oracle_actor_parity(
    oracle: &ReferenceSdlcOracle,
    actor: &SdlcDataspaceActor,
    seed: u64,
    step: usize,
) -> TestResult {
    if oracle.sequence != actor.sequence() {
        return Err(err_msg(format!(
            "seed={seed} step={step}: sequence mismatch oracle={} actor={}",
            oracle.sequence,
            actor.sequence()
        )));
    }
    if oracle.global_fence != actor.claims().current_fence() {
        return Err(err_msg(format!(
            "seed={seed} step={step}: fence mismatch oracle={} actor={}",
            oracle.global_fence,
            actor.claims().current_fence()
        )));
    }
    let actor_claims: BTreeMap<ClaimId, ClaimLease> = actor
        .claims()
        .active_claims()
        .map(|l| (l.id.clone(), l.clone()))
        .collect();
    if oracle.claims != actor_claims {
        return Err(err_msg(format!(
            "seed={seed} step={step}: active claims mismatch\noracle={:?}\nactor={:?}",
            oracle.claims, actor_claims
        )));
    }
    let claim_vec: Vec<ClaimLease> = actor_claims.values().cloned().collect();
    assert_no_overlapping_claims(&claim_vec, &format!("seed={seed} step={step}"))?;

    if oracle.drains != *actor.host_drains() {
        return Err(err_msg(format!(
            "seed={seed} step={step}: host drains mismatch\noracle={:?}\nactor={:?}",
            oracle.drains,
            actor.host_drains()
        )));
    }
    if oracle.merge_verdicts != *actor.merge_verdicts() {
        return Err(err_msg(format!(
            "seed={seed} step={step}: merge verdicts mismatch"
        )));
    }
    Ok(())
}

// ============================================================================
// 3. Randomized SDLC Command Generator (Valid + Hostile / Negative-Deny)
// ============================================================================

const HOLDERS: [&str; 6] = [
    "sess-alpha",
    "sess-beta",
    "sess-gamma",
    "sess-delta",
    "sess-eps",
    "sess-zeta",
];
const HOSTS: [&str; 4] = ["node-a", "node-b", "node-c", "node-d"];
const REPOS: [&str; 3] = [
    "OnixResearch/kiln2",
    "OnixResearch/lattice",
    "OnixResearch/aspen",
];
const NARROW_UNITS: [&str; 7] = [
    "crates/domain",
    "crates/domain/claims",
    "crates/domain/drain",
    "crates/actors",
    "crates/actors/raft",
    "crates/cli",
    "crates/projections",
];

fn make_scope(target: &str, unit: &str) -> ClaimScope {
    ClaimScope {
        target: target.to_string(),
        unit: unit.to_string(),
    }
}

fn gen_acquire_command(
    rng: &mut DetRng,
    oracle: &ReferenceSdlcOracle,
    sim_clock_ms: &mut u64,
    active_claims: &[&ClaimLease],
) -> SdlcCommand {
    let holder_s = rng.pick(&HOLDERS).copied().unwrap_or("sess-alpha");
    let host_s = rng.pick(&HOSTS).copied().unwrap_or("node-a");
    let repo = rng.pick(&REPOS).copied().unwrap_or("OnixResearch/kiln2");
    let mode = rng.range_u64(0, 99);

    if mode < 58 {
        let delta = if rng.chance(15) {
            rng.range_u64(60_000, 300_000)
        } else {
            rng.range_u64(100, 15_000)
        };
        *sim_clock_ms = sim_clock_ms.saturating_add(delta);
    }
    let now_ms = if mode >= 92 && oracle.last_time_ms > 5_000 {
        oracle.last_time_ms.saturating_sub(rng.range_u64(1, 5_000))
    } else if mode < 58 {
        *sim_clock_ms
    } else {
        oracle.last_time_ms
    };

    let mut scopes = BTreeSet::new();
    let mut force_whole = false;
    let mut whole_reason = None;
    let mut lease_ms = rng.range_u64(10_000, 180_000);
    let mut purpose = format!("task-{}", rng.range_u64(1, 9999));

    if mode < 48 {
        let count = if rng.chance(30) { 2 } else { 1 };
        for _ in 0..count {
            let unit = rng.pick(&NARROW_UNITS).copied().unwrap_or("crates/domain");
            scopes.insert(make_scope(repo, unit));
        }
    } else if mode < 58 {
        scopes.insert(make_scope(repo, "."));
        force_whole = true;
        whole_reason = Some("workspace mechanical fmt".to_string());
        lease_ms = rng.range_u64(30_000, MAX_WHOLE_REPO_LEASE_MS);
    } else if mode < 66 {
        if let Some(target_lease) = rng.pick(active_claims) {
            scopes.clone_from(&target_lease.scopes);
        } else {
            scopes.insert(make_scope(repo, "crates/domain"));
        }
    } else if mode < 72 {
        scopes.insert(make_scope(repo, "."));
        force_whole = rng.chance(50);
        whole_reason = force_whole.then(|| "   ".to_string());
    } else if mode < 78 {
        scopes.clear();
    } else if mode < 84 {
        scopes.insert(make_scope(repo, "crates/cli"));
        lease_ms = if rng.chance(50) {
            0
        } else {
            MAX_NARROW_LEASE_MS.saturating_add(1)
        };
    } else if mode < 90 {
        scopes.insert(make_scope(repo, "crates/actors"));
        purpose = "deploy ghp_1234567890abcdef1234567890abcdef1234".to_string();
    } else {
        scopes.insert(make_scope(repo, "crates/domain/claims"));
    }

    SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: holder_s.to_string(),
            host: host_s.to_string(),
        },
        scopes,
        purpose,
        lease_ms,
        now_ms,
        force_whole,
        whole_reason,
    })
}

fn gen_renew_command(
    rng: &mut DetRng,
    oracle: &ReferenceSdlcOracle,
    sim_clock_ms: &mut u64,
    active_claims: &[&ClaimLease],
) -> SdlcCommand {
    let hostile_regress = rng.chance(10) && oracle.last_time_ms > 1_000;
    let Some(lease) = rng.pick(active_claims) else {
        return SdlcCommand::RenewClaim {
            claim_id: ClaimId("claim-888888".to_string()),
            expected_fence: 1,
            extend_ms: 60_000,
            now_ms: oracle.last_time_ms,
        };
    };
    let stale_fence = rng.chance(20);
    let bad_extend = rng.chance(15);
    let is_whole = lease.scopes.iter().any(ClaimScope::is_whole_target);
    let whole_will_fail = is_whole
        && (lease.renewals >= MAX_WHOLE_REPO_RENEWALS
            || lease.touched_units.len() < MIN_TOUCHED_UNITS_FOR_WHOLE_RENEWAL);
    let now_ms = if hostile_regress {
        oracle.last_time_ms.saturating_sub(500)
    } else if stale_fence || bad_extend || whole_will_fail {
        oracle.last_time_ms
    } else {
        *sim_clock_ms = sim_clock_ms.saturating_add(rng.range_u64(500, 15_000));
        *sim_clock_ms
    };
    SdlcCommand::RenewClaim {
        claim_id: lease.id.clone(),
        expected_fence: if stale_fence {
            lease.fence.saturating_sub(1)
        } else {
            lease.fence
        },
        extend_ms: if bad_extend {
            MAX_NARROW_LEASE_MS.saturating_add(500)
        } else {
            rng.range_u64(20_000, MAX_WHOLE_REPO_LEASE_MS)
        },
        now_ms,
    }
}

fn gen_drain_command(
    rng: &mut DetRng,
    sim_clock_ms: u64,
    active_drains: &[(&String, &HostDrainState)],
    drain_transferred_once: &BTreeSet<String>,
) -> SdlcCommand {
    let drain_op = rng.range_u64(0, 3);
    if drain_op == 0 || active_drains.is_empty() {
        let host = rng.pick(&HOSTS).copied().unwrap_or("node-a");
        let dest = if rng.chance(15) {
            host
        } else {
            HOSTS
                .iter()
                .copied()
                .find(|h| *h != host)
                .unwrap_or("node-b")
        };
        let budget = if rng.chance(15) {
            FleetDisruptionBudget {
                total_hosts: 4,
                currently_unavailable: 1,
                max_unavailable: 1,
                min_available: 3,
            }
        } else {
            FleetDisruptionBudget {
                total_hosts: 4,
                currently_unavailable: 0,
                max_unavailable: 2,
                min_available: 2,
            }
        };
        return SdlcCommand::StartDrain(HostDrainRequest {
            host: host.to_string(),
            destination_host: dest.to_string(),
            reason: "planned kernel upgrade".to_string(),
            budget,
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: if rng.chance(15) { 1 } else { 2 },
            movable_guest_ids: Vec::new(),
            pinned_workload_ids: if rng.chance(15) {
                vec!["gpu-worker-0".to_string()]
            } else {
                Vec::new()
            },
            allow_pinned_stop: false,
            now_ms: sim_clock_ms,
        });
    }
    let Some((host, drain)) = rng.pick(active_drains) else {
        return SdlcCommand::VerifyDrainEvacuation {
            host: "node-a".to_string(),
        };
    };
    if drain_op == 1 {
        let stage = rng
            .pick(&[
                DrainStage::CordonHost,
                DrainStage::TransferRaftLeaders,
                DrainStage::TransferAgentClaims,
                DrainStage::VerifyEvacuation,
            ])
            .copied()
            .unwrap_or(DrainStage::CordonHost);
        let status = if rng.chance(12) {
            DrainStageStatus::Uncertain
        } else if rng.chance(10) {
            DrainStageStatus::Failed
        } else if rng.chance(25) {
            DrainStageStatus::InProgress
        } else {
            DrainStageStatus::Completed
        };
        SdlcCommand::ObserveDrainStage {
            host: (*host).clone(),
            stage,
            status,
        }
    } else if drain_op == 2
        && drain.outcome == DrainOutcome::InProgress
        && !drain_transferred_once.contains(*host)
    {
        SdlcCommand::TransferDrainClaims {
            host: (*host).clone(),
        }
    } else {
        SdlcCommand::VerifyDrainEvacuation {
            host: (*host).clone(),
        }
    }
}

fn generate_randomized_command(
    rng: &mut DetRng,
    oracle: &ReferenceSdlcOracle,
    sim_clock_ms: &mut u64,
    drain_transferred_once: &BTreeSet<String>,
) -> SdlcCommand {
    let active_claims: Vec<&ClaimLease> = oracle.claims.values().collect();
    let active_drains: Vec<(&String, &HostDrainState)> = oracle.drains.iter().collect();
    let roll = rng.range_u64(0, 99);

    if roll < 35 {
        return gen_acquire_command(rng, oracle, sim_clock_ms, &active_claims);
    }
    if roll < 50 {
        let repo = rng.pick(&REPOS).copied().unwrap_or("OnixResearch/kiln2");
        let n_units = rng.range_usize(3) + 1;
        let mut units = BTreeSet::new();
        for _ in 0..n_units {
            let u = rng.pick(&NARROW_UNITS).copied().unwrap_or("crates/domain");
            units.insert(make_scope(repo, u));
        }
        return match rng.pick(&active_claims) {
            Some(lease) => SdlcCommand::RecordTouched {
                claim_id: lease.id.clone(),
                expected_fence: if rng.chance(25) {
                    lease.fence.saturating_add(1)
                } else {
                    lease.fence
                },
                units,
            },
            None => SdlcCommand::RecordTouched {
                claim_id: ClaimId("claim-999999".to_string()),
                expected_fence: 1,
                units,
            },
        };
    }
    if roll < 65 {
        return gen_renew_command(rng, oracle, sim_clock_ms, &active_claims);
    }
    if roll < 75 {
        return match rng.pick(&active_claims) {
            Some(lease) => SdlcCommand::TransferClaimHost {
                claim_id: lease.id.clone(),
                expected_fence: if rng.chance(20) {
                    lease.fence.saturating_add(7)
                } else {
                    lease.fence
                },
                destination_host: if rng.chance(15) {
                    lease.holder.host.clone()
                } else if rng.chance(10) {
                    "   ".to_string()
                } else {
                    rng.pick(&HOSTS).copied().unwrap_or("node-b").to_string()
                },
            },
            None => SdlcCommand::TransferClaimHost {
                claim_id: ClaimId("claim-777777".to_string()),
                expected_fence: 1,
                destination_host: "node-b".to_string(),
            },
        };
    }
    if roll < 86 {
        return match rng.pick(&active_claims) {
            Some(lease) => SdlcCommand::ReleaseClaim {
                claim_id: lease.id.clone(),
                expected_fence: if rng.chance(20) {
                    lease.fence.saturating_add(3)
                } else {
                    lease.fence
                },
            },
            None => SdlcCommand::ReleaseClaim {
                claim_id: ClaimId("claim-000001".to_string()),
                expected_fence: 1,
            },
        };
    }
    if roll < 95 {
        return gen_drain_command(rng, *sim_clock_ms, &active_drains, drain_transferred_once);
    }
    let change_id = if rng.chance(20) {
        "   ".to_string()
    } else {
        format!("chg-{:03}", rng.range_u64(1, 20))
    };
    let admitted = rng.chance(70);
    let gate_digest = Blake3Hex64::hash_bytes(format!("{change_id}:{admitted}").as_bytes());
    SdlcCommand::RecordMergeVerdict(MergeGateVerdict {
        change_id,
        admitted,
        reasons: if admitted {
            Vec::new()
        } else {
            vec!["ban5-negative-deny missing".to_string()]
        },
        gate_digest,
    })
}

fn run_differential_seed(
    seed: u64,
    ops_per_seed: usize,
    global_outcome_counts: &mut BTreeMap<OutcomeClass, usize>,
) -> TestResult {
    let mut rng = DetRng::new(seed);
    let mut oracle = ReferenceSdlcOracle::new();
    let mut actor = SdlcDataspaceActor::new("kiln2-diff-oracle", "actor-oracle-1", 1)?;
    let mut sim_clock_ms: u64 = 10_000;
    let mut accepted_log: Vec<SdlcCommand> = Vec::new();
    let mut full_log: Vec<SdlcCommand> = Vec::new();
    let mut drain_transferred_once: BTreeSet<String> = BTreeSet::new();

    for step in 0..ops_per_seed {
        let cmd = generate_randomized_command(
            &mut rng,
            &oracle,
            &mut sim_clock_ms,
            &drain_transferred_once,
        );
        let oracle_outcome = oracle.apply(&cmd);
        let actor_res = actor.apply(cmd.clone());
        let actor_outcome = classify_actor_result(&actor_res);
        if oracle_outcome != actor_outcome {
            return Err(err_msg(format!(
                "seed={seed:#x} step={step}: outcome mismatch!\ncmd={cmd:?}\noracle={oracle_outcome:?}\nactor={actor_outcome:?}\nactor_res={actor_res:?}"
            )));
        }
        if actor_res.is_ok() {
            if let SdlcCommand::TransferDrainClaims { ref host } = cmd {
                drain_transferred_once.insert(host.clone());
            } else if let SdlcCommand::StartDrain(ref req) = cmd {
                drain_transferred_once.remove(req.host.trim());
            }
            accepted_log.push(cmd.clone());
        }
        full_log.push(cmd);
        *global_outcome_counts.entry(actor_outcome).or_insert(0) += 1;
        assert_oracle_actor_parity(&oracle, &actor, seed, step)?;
    }

    // Final sync probe at sim_clock_ms + 1 so lazy expiries reconcile deterministically.
    sim_clock_ms = sim_clock_ms.saturating_add(1);
    let sync_cmd = SdlcCommand::AcquireClaim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-sync-probe".to_string(),
            host: "node-a".to_string(),
        },
        scopes: BTreeSet::from([make_scope("OnixResearch/sync", "probe")]),
        purpose: "deterministic replay sync".to_string(),
        lease_ms: 60_000,
        now_ms: sim_clock_ms,
        force_whole: false,
        whole_reason: None,
    });
    let sync_res = actor.apply(sync_cmd.clone())?;
    assert_eq!(oracle.apply(&sync_cmd), OutcomeClass::OkClaimAcquired);
    accepted_log.push(sync_cmd.clone());
    full_log.push(sync_cmd);
    assert_oracle_actor_parity(&oracle, &actor, seed, ops_per_seed)?;

    let live_snap = actor.snapshot();
    assert_eq!(live_snap.state_digest, sync_res.state_digest);

    // Accepted-only replay invariance.
    let mut accepted_replay = SdlcDataspaceActor::new("kiln2-diff-oracle", "actor-oracle-1", 1)?;
    for (idx, cmd) in accepted_log.iter().enumerate() {
        accepted_replay.apply(cmd.clone()).map_err(|e| {
            err_msg(format!(
                "seed={seed:#x}: accepted-log replay failed at idx={idx}: {e}"
            ))
        })?;
    }
    let accepted_snap = accepted_replay.snapshot();
    assert_eq!(live_snap.state_digest, accepted_snap.state_digest);
    assert_eq!(live_snap.sequence, accepted_snap.sequence);
    assert_eq!(live_snap.current_fence, accepted_snap.current_fence);
    assert_eq!(live_snap.active_claims, accepted_snap.active_claims);
    assert_eq!(live_snap.host_drains, accepted_snap.host_drains);
    assert_eq!(live_snap.merge_verdicts, accepted_snap.merge_verdicts);

    // Full-log replay invariance.
    let mut full_replay = SdlcDataspaceActor::new("kiln2-diff-oracle", "actor-oracle-1", 1)?;
    for cmd in &full_log {
        let _ = full_replay.apply(cmd.clone());
    }
    assert_eq!(live_snap.state_digest, full_replay.snapshot().state_digest);

    // Snapshot hydration parity.
    let hydrated = SdlcDataspaceActor::from_snapshot(&live_snap, actor.claims().next_seq())?;
    let hydrated_snap = hydrated.snapshot();
    assert_eq!(live_snap.sequence, hydrated_snap.sequence);
    assert_eq!(live_snap.current_fence, hydrated_snap.current_fence);
    assert_eq!(live_snap.active_claims, hydrated_snap.active_claims);
    assert_eq!(live_snap.host_drains, hydrated_snap.host_drains);
    assert_eq!(live_snap.merge_verdicts, hydrated_snap.merge_verdicts);
    Ok(())
}

#[test]
fn differential_oracle_matches_real_actor_across_seeds() -> TestResult {
    const SEEDS: [u64; 7] = [
        0x1001_2027_0001,
        0x2002_2027_0002,
        0x3003_2027_0003,
        0x4004_2027_0004,
        0x5005_2027_0005,
        0x6006_2027_0006,
        0xDEAD_BEEF_CAFE_BABE,
    ];
    const OPS_PER_SEED: usize = 600;

    let mut global_outcome_counts: BTreeMap<OutcomeClass, usize> = BTreeMap::new();
    for &seed in &SEEDS {
        run_differential_seed(seed, OPS_PER_SEED, &mut global_outcome_counts)?;
    }

    for required in [
        OutcomeClass::OkClaimAcquired,
        OutcomeClass::OkClaimTouched,
        OutcomeClass::OkClaimRenewed,
        OutcomeClass::OkClaimTransferred,
        OutcomeClass::OkClaimReleased,
        OutcomeClass::OkDrainStarted,
        OutcomeClass::OkDrainStageObserved,
        OutcomeClass::OkMergeVerdictRecorded,
        OutcomeClass::ErrEmptyScopes,
        OutcomeClass::ErrSecretScreen,
        OutcomeClass::ErrWholeRepoRequiresForce,
        OutcomeClass::ErrLeaseExceedsCap,
        OutcomeClass::ErrScopeConflict,
        OutcomeClass::ErrStaleFence,
        OutcomeClass::ErrClaimNotFound,
        OutcomeClass::ErrTimeRegression,
        OutcomeClass::ErrInvalidHostTransfer,
        OutcomeClass::ErrEmptyMergeVerdictChangeId,
    ] {
        let count = global_outcome_counts.get(&required).copied().unwrap_or(0);
        if count == 0 {
            return Err(err_msg(format!(
                "differential oracle coverage gap: {required:?} was never exercised"
            )));
        }
    }
    Ok(())
}

// ============================================================================
// 4. TigerStyle Fault-Injected Multi-Node DST (3-Node & 5-Node Raft Clusters)
// ============================================================================

#[derive(Clone, Debug)]
struct LogEntry {
    index: u64,
    term: u64,
    command: SdlcCommand,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RaftRole {
    Follower,
    Candidate,
    Leader,
    Crashed,
}

#[derive(Clone, Debug)]
enum RpcMsg {
    RequestVote {
        term: u64,
        candidate_id: usize,
        last_log_index: u64,
        last_log_term: u64,
    },
    RequestVoteResp {
        term: u64,
        vote_granted: bool,
        voter_id: usize,
    },
    AppendEntries {
        term: u64,
        prev_log_index: u64,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
        leader_commit: u64,
    },
    AppendEntriesResp {
        term: u64,
        success: bool,
        match_index: u64,
        follower_id: usize,
    },
}

struct AppendEntriesArgs {
    from: usize,
    term: u64,
    prev_log_index: u64,
    prev_log_term: u64,
    entries: Vec<LogEntry>,
    leader_commit: u64,
}

#[derive(Clone, Debug)]
struct Envelope {
    deliver_at: u64,
    from: usize,
    to: usize,
    msg: RpcMsg,
}

struct SimNetwork {
    node_count: usize,
    can_deliver: Vec<Vec<bool>>,
    in_flight: Vec<Envelope>,
    drop_rate_pct: u64,
    dup_rate_pct: u64,
    max_delay_ticks: u64,
    drops: u64,
    duplicates: u64,
    reorders: u64,
    partitions_injected: u64,
    fault_trace: Vec<u8>,
}

impl SimNetwork {
    fn new(node_count: usize) -> Self {
        Self {
            node_count,
            can_deliver: vec![vec![true; node_count]; node_count],
            in_flight: Vec::new(),
            drop_rate_pct: 20,
            dup_rate_pct: 15,
            max_delay_ticks: 5,
            drops: 0,
            duplicates: 0,
            reorders: 0,
            partitions_injected: 0,
            fault_trace: Vec::new(),
        }
    }

    fn record_fault(&mut self, tag: u8, tick: u64, a: usize, b: usize) {
        self.fault_trace.push(tag);
        self.fault_trace.extend_from_slice(&tick.to_le_bytes());
        self.fault_trace.push(u8::try_from(a).unwrap_or(u8::MAX));
        self.fault_trace.push(u8::try_from(b).unwrap_or(u8::MAX));
    }

    fn is_connected(&self, from: usize, to: usize) -> bool {
        self.can_deliver
            .get(from)
            .and_then(|row| row.get(to))
            .copied()
            .unwrap_or(false)
    }

    fn set_link(&mut self, from: usize, to: usize, up: bool) {
        if let Some(cell) = self.can_deliver.get_mut(from).and_then(|r| r.get_mut(to)) {
            *cell = up;
        }
    }

    fn inject_symmetric_partition(&mut self, tick: u64, isolated: &[usize]) {
        self.heal_all_partitions(tick);
        for &a in isolated {
            for b in 0..self.node_count {
                if !isolated.contains(&b) {
                    self.set_link(a, b, false);
                    self.set_link(b, a, false);
                }
            }
        }
        self.partitions_injected = self.partitions_injected.saturating_add(1);
        self.record_fault(
            1,
            tick,
            isolated.first().copied().unwrap_or(0),
            isolated.len(),
        );
    }

    fn inject_asymmetric_partition(&mut self, tick: u64, from: usize, to: usize) {
        self.set_link(from, to, false);
        self.partitions_injected = self.partitions_injected.saturating_add(1);
        self.record_fault(2, tick, from, to);
    }

    fn heal_all_partitions(&mut self, tick: u64) {
        for from in 0..self.node_count {
            for to in 0..self.node_count {
                self.set_link(from, to, true);
            }
        }
        self.record_fault(3, tick, 0, self.node_count);
    }

    fn send(&mut self, tick: u64, from: usize, to: usize, msg: RpcMsg, rng: &mut DetRng) {
        if from == to {
            return;
        }
        if !self.is_connected(from, to) {
            self.drops = self.drops.saturating_add(1);
            self.record_fault(4, tick, from, to);
            return;
        }
        if self.drop_rate_pct > 0 && rng.chance(self.drop_rate_pct) {
            self.drops = self.drops.saturating_add(1);
            self.record_fault(5, tick, from, to);
            return;
        }
        let delay = rng.range_u64(1, self.max_delay_ticks.max(1));
        if delay > 1 {
            self.reorders = self.reorders.saturating_add(1);
        }
        self.in_flight.push(Envelope {
            deliver_at: tick.saturating_add(delay),
            from,
            to,
            msg: msg.clone(),
        });
        if self.dup_rate_pct > 0 && rng.chance(self.dup_rate_pct) {
            let dup_delay = rng.range_u64(1, self.max_delay_ticks.saturating_add(2));
            self.duplicates = self.duplicates.saturating_add(1);
            self.record_fault(6, tick, from, to);
            self.in_flight.push(Envelope {
                deliver_at: tick.saturating_add(dup_delay),
                from,
                to,
                msg,
            });
        }
    }

    fn drain_ready(&mut self, tick: u64) -> Vec<Envelope> {
        let mut ready = Vec::new();
        let mut pending = Vec::new();
        let batch = std::mem::take(&mut self.in_flight);
        for env in batch {
            if env.deliver_at <= tick {
                if self.is_connected(env.from, env.to) {
                    ready.push(env);
                } else {
                    self.drops = self.drops.saturating_add(1);
                    self.record_fault(7, tick, env.from, env.to);
                }
            } else {
                pending.push(env);
            }
        }
        self.in_flight = pending;
        ready
    }

    fn fault_trace_digest(&self) -> Blake3Hex64 {
        Blake3Hex64::hash_bytes(&self.fault_trace)
    }
}

struct RaftNode {
    id: usize,
    node_count: usize,
    term: u64,
    role: RaftRole,
    voted_for: Option<usize>,
    votes_granted: BTreeSet<usize>,
    log: Vec<LogEntry>,
    commit_index: u64,
    last_applied: u64,
    next_index: Vec<u64>,
    match_index: Vec<u64>,
    election_deadline: u64,
    heartbeat_due: u64,
    actor: SdlcDataspaceActor,
    applied_digests: BTreeMap<u64, Blake3Hex64>,
    applied_claims: BTreeMap<u64, Vec<ClaimLease>>,
    max_fence: u64,
    max_seq: u64,
    flight_recorder: Vec<LogEntry>,
}

impl RaftNode {
    fn new(id: usize, node_count: usize, initial_deadline: u64) -> Result<Self, Box<dyn Error>> {
        let actor = SdlcDataspaceActor::new("kiln2-dst-cluster", "kiln2-dst-actor", 1)?;
        Ok(Self {
            id,
            node_count,
            term: 0,
            role: RaftRole::Follower,
            voted_for: None,
            votes_granted: BTreeSet::new(),
            log: Vec::new(),
            commit_index: 0,
            last_applied: 0,
            next_index: vec![1; node_count],
            match_index: vec![0; node_count],
            election_deadline: initial_deadline,
            heartbeat_due: 0,
            actor,
            applied_digests: BTreeMap::new(),
            applied_claims: BTreeMap::new(),
            max_fence: 0,
            max_seq: 0,
            flight_recorder: Vec::new(),
        })
    }

    fn quorum(&self) -> usize {
        (self.node_count / 2) + 1
    }

    fn last_log_index(&self) -> u64 {
        self.log.last().map_or(0, |e| e.index)
    }

    fn last_log_term(&self) -> u64 {
        self.log.last().map_or(0, |e| e.term)
    }

    fn log_term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        let pos = usize::try_from(index.checked_sub(1)?).ok()?;
        self.log.get(pos).map(|e| e.term)
    }

    fn reset_election_timer(&mut self, tick: u64, rng: &mut DetRng) {
        self.election_deadline = tick.saturating_add(rng.range_u64(10, 22));
    }

    fn step_down(&mut self, new_term: u64, tick: u64, rng: &mut DetRng) {
        self.term = new_term;
        self.role = RaftRole::Follower;
        self.voted_for = None;
        self.votes_granted.clear();
        self.reset_election_timer(tick, rng);
    }

    fn apply_committed(&mut self) -> TestResult {
        while self.last_applied < self.commit_index {
            let next_idx = self.last_applied.saturating_add(1);
            let pos = usize::try_from(next_idx.saturating_sub(1))
                .map_err(|_| err_msg("commit index overflow"))?;
            let entry = self.log.get(pos).cloned().ok_or_else(|| {
                err_msg(format!(
                    "node {} missing committed entry {next_idx}",
                    self.id
                ))
            })?;

            // Apply deterministically to real SdlcDataspaceActor. Rejected domain commands
            // (e.g. concurrent conflicting claims) are still deterministic across all replicas.
            let _ = self.actor.apply(entry.command.clone());

            let cur_fence = self.actor.claims().current_fence();
            let cur_seq = self.actor.sequence();
            if cur_fence < self.max_fence {
                return Err(err_msg(format!(
                    "node {} fence regressed: {cur_fence} < {}",
                    self.id, self.max_fence
                )));
            }
            if cur_seq < self.max_seq {
                return Err(err_msg(format!(
                    "node {} sequence regressed: {cur_seq} < {}",
                    self.id, self.max_seq
                )));
            }
            self.max_fence = cur_fence;
            self.max_seq = cur_seq;

            let snap = self.actor.snapshot();
            assert_no_overlapping_claims(
                &snap.active_claims,
                &format!("node {} commit_index={next_idx}", self.id),
            )?;
            self.applied_digests.insert(next_idx, snap.state_digest);
            self.applied_claims.insert(next_idx, snap.active_claims);
            if self.flight_recorder.len() < pos + 1 {
                self.flight_recorder.push(entry);
            }
            self.last_applied = next_idx;
        }
        Ok(())
    }

    fn crash(&mut self) {
        self.role = RaftRole::Crashed;
        self.votes_granted.clear();
    }

    /// Restart a crashed node with a fresh empty `SdlcDataspaceActor`:
    /// - Durable Raft WAL (`term`, `voted_for`, `log`) is preserved per Raft §5.1 safety.
    /// - Volatile state (`actor`, `commit_index`, `last_applied`) is wiped on crash.
    /// - If `replay_flight_recorder` is true, immediately replays the persisted
    ///   Flight-Recorder committed prefix before catching up remaining entries from quorum.
    /// - Otherwise starts at `commit_index = 0, last_applied = 0` and catches up via
    ///   quorum `AppendEntries` from the current leader.
    fn restart(&mut self, tick: u64, rng: &mut DetRng, replay_flight_recorder: bool) -> TestResult {
        self.role = RaftRole::Follower;
        self.votes_granted.clear();
        self.actor = SdlcDataspaceActor::new("kiln2-dst-cluster", "kiln2-dst-actor", 1)?;
        self.applied_digests.clear();
        self.applied_claims.clear();
        self.max_fence = 0;
        self.max_seq = 0;
        self.last_applied = 0;
        self.commit_index = 0;

        if replay_flight_recorder {
            let fr_len = u64::try_from(self.flight_recorder.len()).unwrap_or(0);
            self.commit_index = fr_len.min(self.last_log_index());
            self.apply_committed()?;
        }
        self.reset_election_timer(tick, rng);
        Ok(())
    }
}

struct SimCluster {
    nodes: Vec<RaftNode>,
    net: SimNetwork,
    rng: DetRng,
    tick: u64,
    sim_clock_ms: u64,
    crashes_injected: u64,
    submitted_cmds: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DstRunSummary {
    seed: u64,
    node_count: usize,
    commit_index: u64,
    sequence: u64,
    current_fence: u64,
    final_state_digest: Blake3Hex64,
    fault_trace_digest: Blake3Hex64,
    drops: u64,
    duplicates: u64,
    partitions_injected: u64,
    crashes_injected: u64,
}

impl SimCluster {
    fn new(node_count: usize, seed: u64) -> Result<Self, Box<dyn Error>> {
        let mut rng = DetRng::new(seed);
        let mut nodes = Vec::with_capacity(node_count);
        for id in 0..node_count {
            let deadline = rng.range_u64(4, 18);
            nodes.push(RaftNode::new(id, node_count, deadline)?);
        }
        Ok(Self {
            nodes,
            net: SimNetwork::new(node_count),
            rng,
            tick: 0,
            sim_clock_ms: 50_000,
            crashes_injected: 0,
            submitted_cmds: 0,
        })
    }

    fn current_leader(&self) -> Option<usize> {
        self.nodes
            .iter()
            .filter(|n| n.role == RaftRole::Leader)
            .max_by_key(|n| n.term)
            .map(|n| n.id)
    }

    fn submit_client_command(&mut self, target_node: usize, cmd: SdlcCommand) -> bool {
        let Some(node) = self.nodes.get_mut(target_node) else {
            return false;
        };
        if node.role != RaftRole::Leader {
            return false;
        }
        let next_idx = node.last_log_index().saturating_add(1);
        let term = node.term;
        node.log.push(LogEntry {
            index: next_idx,
            term,
            command: cmd,
        });
        if let Some(m) = node.match_index.get_mut(target_node) {
            *m = next_idx;
        }
        self.submitted_cmds = self.submitted_cmds.saturating_add(1);
        true
    }

    fn generate_cluster_command(&mut self) -> SdlcCommand {
        self.sim_clock_ms = self
            .sim_clock_ms
            .saturating_add(self.rng.range_u64(250, 8_000));
        let roll = self.rng.range_u64(0, 99);
        let holder = self.rng.pick(&HOLDERS).copied().unwrap_or("sess-alpha");
        let host = self.rng.pick(&HOSTS).copied().unwrap_or("node-a");
        let repo = self
            .rng
            .pick(&REPOS)
            .copied()
            .unwrap_or("OnixResearch/kiln2");
        let unit = self
            .rng
            .pick(&NARROW_UNITS)
            .copied()
            .unwrap_or("crates/domain");
        let leader_claims: Vec<ClaimLease> = self
            .current_leader()
            .and_then(|lid| self.nodes.get(lid))
            .map(|n| n.actor.claims().active_claims().cloned().collect())
            .unwrap_or_default();
        let picked_lease = self.rng.pick(&leader_claims).cloned();

        if roll < 45 || picked_lease.is_none() {
            let is_whole = roll >= 40;
            let scope = make_scope(repo, if is_whole { "." } else { unit });
            return SdlcCommand::AcquireClaim(ClaimRequest {
                holder: HolderId {
                    session_id: holder.to_string(),
                    host: host.to_string(),
                },
                scopes: BTreeSet::from([scope]),
                purpose: format!("dst-op-{}", self.submitted_cmds),
                lease_ms: self.rng.range_u64(20_000, 120_000),
                now_ms: self.sim_clock_ms,
                force_whole: is_whole,
                whole_reason: is_whole.then(|| "dst whole-repo sweep".to_string()),
            });
        }
        let Some(lease) = picked_lease else {
            return SdlcCommand::RecordMergeVerdict(MergeGateVerdict {
                change_id: format!("dst-chg-{}", self.rng.range_u64(1, 12)),
                admitted: true,
                reasons: Vec::new(),
                gate_digest: Blake3Hex64::hash_bytes(b"dst-fallback"),
            });
        };
        if roll < 62 {
            let fence = if self.rng.chance(20) {
                lease.fence.saturating_add(1)
            } else {
                lease.fence
            };
            SdlcCommand::RecordTouched {
                claim_id: lease.id,
                expected_fence: fence,
                units: BTreeSet::from([make_scope(repo, unit)]),
            }
        } else if roll < 76 {
            SdlcCommand::RenewClaim {
                claim_id: lease.id,
                expected_fence: lease.fence,
                extend_ms: self.rng.range_u64(30_000, 120_000),
                now_ms: self.sim_clock_ms,
            }
        } else if roll < 88 {
            let dest = HOSTS
                .iter()
                .copied()
                .find(|h| *h != lease.holder.host)
                .unwrap_or("node-b");
            SdlcCommand::TransferClaimHost {
                claim_id: lease.id,
                expected_fence: lease.fence,
                destination_host: dest.to_string(),
            }
        } else if roll < 95 {
            SdlcCommand::ReleaseClaim {
                claim_id: lease.id,
                expected_fence: lease.fence,
            }
        } else {
            let cid = format!("dst-chg-{}", self.rng.range_u64(1, 12));
            SdlcCommand::RecordMergeVerdict(MergeGateVerdict {
                change_id: cid.clone(),
                admitted: self.rng.chance(75),
                reasons: Vec::new(),
                gate_digest: Blake3Hex64::hash_bytes(cid.as_bytes()),
            })
        }
    }

    fn handle_rpc(
        &mut self,
        env: Envelope,
        tick: u64,
        node_count: usize,
        outbound: &mut Vec<(usize, usize, RpcMsg)>,
    ) -> TestResult {
        let Some(node) = self.nodes.get_mut(env.to) else {
            return Ok(());
        };
        if node.role == RaftRole::Crashed {
            return Ok(());
        }
        match env.msg {
            RpcMsg::RequestVote {
                term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => {
                if term > node.term {
                    node.step_down(term, tick, &mut self.rng);
                }
                let log_ok = last_log_term > node.last_log_term()
                    || (last_log_term == node.last_log_term()
                        && last_log_index >= node.last_log_index());
                let can_vote = term == node.term
                    && (node.voted_for.is_none() || node.voted_for == Some(candidate_id))
                    && log_ok;
                if can_vote {
                    node.voted_for = Some(candidate_id);
                    node.reset_election_timer(tick, &mut self.rng);
                }
                outbound.push((
                    node.id,
                    env.from,
                    RpcMsg::RequestVoteResp {
                        term: node.term,
                        vote_granted: can_vote,
                        voter_id: node.id,
                    },
                ));
            }
            RpcMsg::RequestVoteResp {
                term,
                vote_granted,
                voter_id,
            } => {
                if term > node.term {
                    node.step_down(term, tick, &mut self.rng);
                } else if node.role == RaftRole::Candidate && term == node.term && vote_granted {
                    node.votes_granted.insert(voter_id);
                    if node.votes_granted.len() >= node.quorum() {
                        node.role = RaftRole::Leader;
                        let last_idx = node.last_log_index();
                        node.next_index = vec![last_idx.saturating_add(1); node_count];
                        node.match_index = vec![0; node_count];
                        if let Some(m) = node.match_index.get_mut(node.id) {
                            *m = last_idx;
                        }
                        node.heartbeat_due = tick;
                    }
                }
            }
            RpcMsg::AppendEntries {
                term,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
            } => {
                let req = AppendEntriesArgs {
                    from: env.from,
                    term,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit,
                };
                Self::handle_append_entries(node, &mut self.rng, tick, req, outbound)?;
            }
            RpcMsg::AppendEntriesResp {
                term,
                success,
                match_index,
                follower_id,
            } => {
                Self::handle_append_entries_resp(
                    node,
                    &mut self.rng,
                    tick,
                    term,
                    success,
                    match_index,
                    follower_id,
                )?;
            }
        }
        Ok(())
    }

    fn handle_append_entries_resp(
        node: &mut RaftNode,
        rng: &mut DetRng,
        tick: u64,
        term: u64,
        success: bool,
        match_index: u64,
        follower_id: usize,
    ) -> TestResult {
        if term > node.term {
            node.step_down(term, tick, rng);
        } else if node.role == RaftRole::Leader && term == node.term {
            if success {
                if let Some(m) = node.match_index.get_mut(follower_id)
                    && match_index > *m
                {
                    *m = match_index;
                }
                if let Some(n) = node.next_index.get_mut(follower_id) {
                    *n = match_index.saturating_add(1);
                }
                let last_idx = node.last_log_index();
                for candidate_commit in (node.commit_index.saturating_add(1)..=last_idx).rev() {
                    if node.log_term_at(candidate_commit) == Some(node.term) {
                        let replicated = node
                            .match_index
                            .iter()
                            .filter(|&&mi| mi >= candidate_commit)
                            .count();
                        if replicated >= node.quorum() {
                            node.commit_index = candidate_commit;
                            break;
                        }
                    }
                }
                node.apply_committed()?;
            } else if let Some(n) = node.next_index.get_mut(follower_id) {
                *n = (*n).saturating_sub(1).max(1);
            }
        }
        Ok(())
    }

    fn handle_append_entries(
        node: &mut RaftNode,
        rng: &mut DetRng,
        tick: u64,
        req: AppendEntriesArgs,
        outbound: &mut Vec<(usize, usize, RpcMsg)>,
    ) -> TestResult {
        if req.term < node.term {
            outbound.push((
                node.id,
                req.from,
                RpcMsg::AppendEntriesResp {
                    term: node.term,
                    success: false,
                    match_index: 0,
                    follower_id: node.id,
                },
            ));
            return Ok(());
        }
        if req.term > node.term || node.role != RaftRole::Follower {
            node.step_down(req.term, tick, rng);
        } else {
            node.reset_election_timer(tick, rng);
        }
        if node.log_term_at(req.prev_log_index) != Some(req.prev_log_term) {
            outbound.push((
                node.id,
                req.from,
                RpcMsg::AppendEntriesResp {
                    term: node.term,
                    success: false,
                    match_index: node
                        .last_log_index()
                        .min(req.prev_log_index.saturating_sub(1)),
                    follower_id: node.id,
                },
            ));
            return Ok(());
        }
        let last_matched_index = req
            .prev_log_index
            .saturating_add(u64::try_from(req.entries.len()).unwrap_or(0));
        for entry in req.entries {
            let pos = usize::try_from(entry.index.saturating_sub(1)).unwrap_or(0);
            match node.log.get(pos) {
                Some(existing) if existing.term == entry.term => {}
                Some(_) => {
                    node.log.truncate(pos);
                    node.log.push(entry);
                }
                None => {
                    if node.log.len() == pos {
                        node.log.push(entry);
                    }
                }
            }
        }
        if req.leader_commit > node.commit_index {
            node.commit_index = req.leader_commit.min(last_matched_index);
            node.apply_committed()?;
        }
        outbound.push((
            node.id,
            req.from,
            RpcMsg::AppendEntriesResp {
                term: node.term,
                success: true,
                match_index: last_matched_index,
                follower_id: node.id,
            },
        ));
        Ok(())
    }

    fn advance_timers(
        &mut self,
        tick: u64,
        node_count: usize,
        outbound: &mut Vec<(usize, usize, RpcMsg)>,
    ) {
        for idx in 0..node_count {
            let Some(node) = self.nodes.get_mut(idx) else {
                continue;
            };
            if node.role == RaftRole::Crashed {
                continue;
            }
            if node.role != RaftRole::Leader && tick >= node.election_deadline {
                node.term = node.term.saturating_add(1);
                node.role = RaftRole::Candidate;
                node.voted_for = Some(node.id);
                node.votes_granted.clear();
                node.votes_granted.insert(node.id);
                node.reset_election_timer(tick, &mut self.rng);
                let msg = RpcMsg::RequestVote {
                    term: node.term,
                    candidate_id: node.id,
                    last_log_index: node.last_log_index(),
                    last_log_term: node.last_log_term(),
                };
                for peer in 0..node_count {
                    if peer != node.id {
                        outbound.push((node.id, peer, msg.clone()));
                    }
                }
            } else if node.role == RaftRole::Leader && tick >= node.heartbeat_due {
                node.heartbeat_due = tick.saturating_add(3);
                for peer in 0..node_count {
                    if peer == node.id {
                        continue;
                    }
                    let next_idx = node.next_index.get(peer).copied().unwrap_or(1).max(1);
                    let prev_log_index = next_idx.saturating_sub(1);
                    let prev_log_term = node.log_term_at(prev_log_index).unwrap_or(0);
                    let start_pos = usize::try_from(prev_log_index).unwrap_or(0);
                    let entries: Vec<LogEntry> = node
                        .log
                        .get(start_pos..)
                        .map(|s| s.iter().take(16).cloned().collect())
                        .unwrap_or_default();
                    outbound.push((
                        node.id,
                        peer,
                        RpcMsg::AppendEntries {
                            term: node.term,
                            prev_log_index,
                            prev_log_term,
                            entries,
                            leader_commit: node.commit_index,
                        },
                    ));
                }
            }
        }
    }

    fn step_tick(&mut self) -> TestResult {
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let node_count = self.nodes.len();
        let ready = self.net.drain_ready(tick);
        let mut outbound: Vec<(usize, usize, RpcMsg)> = Vec::new();
        for env in ready {
            self.handle_rpc(env, tick, node_count, &mut outbound)?;
        }
        self.advance_timers(tick, node_count, &mut outbound);
        for (from, to, msg) in outbound {
            self.net.send(tick, from, to, msg, &mut self.rng);
        }
        self.assert_tick_invariants()
    }

    fn assert_tick_invariants(&self) -> TestResult {
        let mut leaders_by_term: BTreeMap<u64, usize> = BTreeMap::new();
        for node in &self.nodes {
            if node.role == RaftRole::Leader
                && let Some(other) = leaders_by_term.insert(node.term, node.id)
            {
                return Err(err_msg(format!(
                    "tick {}: election safety violated! two leaders ({other} and {}) in term {}",
                    self.tick, node.id, node.term
                )));
            }
        }

        for (i, a) in self.nodes.iter().enumerate() {
            if a.role == RaftRole::Crashed {
                continue;
            }
            let claims_a: Vec<ClaimLease> = a.actor.claims().active_claims().cloned().collect();
            assert_no_overlapping_claims(&claims_a, &format!("tick={} node={}", self.tick, a.id))?;
            for b in self.nodes.iter().skip(i + 1) {
                if b.role == RaftRole::Crashed {
                    continue;
                }
                for (&idx, digest_a) in &a.applied_digests {
                    if let Some(digest_b) = b.applied_digests.get(&idx)
                        && digest_a != digest_b
                    {
                        return Err(err_msg(format!(
                            "tick {}: state_digest divergence at commit_index={idx} between node {} ({}) and node {} ({})",
                            self.tick,
                            a.id,
                            digest_a.to_wire(),
                            b.id,
                            digest_b.to_wire()
                        )));
                    }
                    if let (Some(ca), Some(cb)) =
                        (a.applied_claims.get(&idx), b.applied_claims.get(&idx))
                        && ca != cb
                    {
                        return Err(err_msg(format!(
                            "tick {}: active claims diverged at commit_index={idx} between node {} and node {}",
                            self.tick, a.id, b.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn quiesce_and_verify(&mut self, seed: u64) -> Result<DstRunSummary, Box<dyn Error>> {
        let node_count = self.nodes.len();
        self.net.heal_all_partitions(self.tick);
        for _ in 0..160 {
            self.step_tick()?;
        }
        self.net.drop_rate_pct = 0;
        self.net.dup_rate_pct = 0;
        for _ in 0..160 {
            self.step_tick()?;
            if let Some(lid) = self.current_leader()
                && self
                    .nodes
                    .get(lid)
                    .is_some_and(|n| n.last_log_term() < n.term)
            {
                let sync_cmd = self.generate_cluster_command();
                self.submit_client_command(lid, sync_cmd);
            }
            let all_converged = self.current_leader().is_some_and(|lid| {
                let target_commit = self.nodes.get(lid).map_or(0, |n| n.commit_index);
                target_commit > 0
                    && self
                        .nodes
                        .iter()
                        .all(|n| n.last_applied == target_commit && n.commit_index == target_commit)
            });
            if all_converged {
                break;
            }
        }

        let leader_id = self
            .current_leader()
            .ok_or_else(|| err_msg(format!("seed={seed:#x}: no leader elected after heal")))?;
        let leader_snap = self
            .nodes
            .get(leader_id)
            .ok_or_else(|| err_msg("missing leader"))?
            .actor
            .snapshot();
        let target_commit = self.nodes.get(leader_id).map_or(0, |n| n.commit_index);
        if target_commit < 10 {
            return Err(err_msg(format!(
                "seed={seed:#x} ({node_count}-node): expected >= 10 committed ops, got {target_commit}"
            )));
        }

        for node in &self.nodes {
            if node.commit_index != target_commit || node.last_applied != target_commit {
                return Err(err_msg(format!(
                    "seed={seed:#x}: node {} failed to converge (commit={}, applied={}, expected={target_commit})",
                    node.id, node.commit_index, node.last_applied
                )));
            }
            let snap = node.actor.snapshot();
            if snap.state_digest != leader_snap.state_digest {
                return Err(err_msg(format!(
                    "seed={seed:#x}: node {} state_digest {} != leader {} ({})",
                    node.id,
                    snap.state_digest.to_wire(),
                    leader_id,
                    leader_snap.state_digest.to_wire()
                )));
            }
            assert_eq!(snap.sequence, leader_snap.sequence);
            assert_eq!(snap.current_fence, leader_snap.current_fence);
            assert_eq!(snap.active_claims, leader_snap.active_claims);
            assert_eq!(snap.merge_verdicts, leader_snap.merge_verdicts);
        }

        let mut fresh_actor = SdlcDataspaceActor::new("kiln2-dst-cluster", "kiln2-dst-actor", 1)?;
        let committed_len = usize::try_from(target_commit).unwrap_or(0);
        let leader_log = self
            .nodes
            .get(leader_id)
            .map_or(&[][..], |n| n.log.as_slice());
        for entry in leader_log.iter().take(committed_len) {
            let _ = fresh_actor.apply(entry.command.clone());
        }
        assert_eq!(
            fresh_actor.snapshot().state_digest,
            leader_snap.state_digest,
            "seed={seed:#x}: fresh committed-log replay diverged from converged cluster"
        );

        Ok(DstRunSummary {
            seed,
            node_count,
            commit_index: target_commit,
            sequence: leader_snap.sequence,
            current_fence: leader_snap.current_fence,
            final_state_digest: leader_snap.state_digest,
            fault_trace_digest: self.net.fault_trace_digest(),
            drops: self.net.drops,
            duplicates: self.net.duplicates,
            partitions_injected: self.net.partitions_injected,
            crashes_injected: self.crashes_injected,
        })
    }

    fn run_fault_injected_scenario(
        node_count: usize,
        seed: u64,
    ) -> Result<DstRunSummary, Box<dyn Error>> {
        let mut cluster = Self::new(node_count, seed)?;

        for _ in 0..90 {
            cluster.step_tick()?;
            if cluster.tick % 4 == 0
                && let Some(leader) = cluster.current_leader()
            {
                let cmd = cluster.generate_cluster_command();
                cluster.submit_client_command(leader, cmd);
            }
        }

        let isolated_leader = cluster.current_leader().unwrap_or(0);
        let minority: Vec<usize> = if node_count >= 5 {
            vec![isolated_leader, (isolated_leader + 1) % node_count]
        } else {
            vec![isolated_leader]
        };
        cluster
            .net
            .inject_symmetric_partition(cluster.tick, &minority);
        for _ in 0..80 {
            cluster.step_tick()?;
            if cluster.tick % 4 == 0 {
                let cmd_a = cluster.generate_cluster_command();
                cluster.submit_client_command(isolated_leader, cmd_a);
                if let Some(maj_leader) = cluster
                    .nodes
                    .iter()
                    .filter(|n| n.role == RaftRole::Leader && !minority.contains(&n.id))
                    .max_by_key(|n| n.term)
                    .map(|n| n.id)
                {
                    let cmd_b = cluster.generate_cluster_command();
                    cluster.submit_client_command(maj_leader, cmd_b);
                }
            }
        }

        cluster.net.heal_all_partitions(cluster.tick);
        let asym_from = cluster.current_leader().unwrap_or(0);
        let asym_to = (asym_from + 1) % node_count;
        cluster
            .net
            .inject_asymmetric_partition(cluster.tick, asym_from, asym_to);
        for _ in 0..60 {
            cluster.step_tick()?;
            if cluster.tick % 4 == 0
                && let Some(leader) = cluster.current_leader()
            {
                let cmd = cluster.generate_cluster_command();
                cluster.submit_client_command(leader, cmd);
            }
        }

        cluster.net.heal_all_partitions(cluster.tick);
        let victim_a = cluster.current_leader().unwrap_or(0);
        if let Some(n) = cluster.nodes.get_mut(victim_a) {
            n.crash();
            cluster.crashes_injected = cluster.crashes_injected.saturating_add(1);
            cluster.net.record_fault(8, cluster.tick, victim_a, 0);
        }
        for _ in 0..40 {
            cluster.step_tick()?;
            if cluster.tick % 4 == 0
                && let Some(leader) = cluster.current_leader()
            {
                let cmd = cluster.generate_cluster_command();
                cluster.submit_client_command(leader, cmd);
            }
        }
        if let Some(n) = cluster.nodes.get_mut(victim_a) {
            n.restart(cluster.tick, &mut cluster.rng, false)?;
            cluster.net.record_fault(9, cluster.tick, victim_a, 0);
        }
        for _ in 0..40 {
            cluster.step_tick()?;
            if cluster.tick % 5 == 0
                && let Some(leader) = cluster.current_leader()
            {
                let cmd = cluster.generate_cluster_command();
                cluster.submit_client_command(leader, cmd);
            }
        }

        let victim_b = (victim_a + 1) % node_count;
        if let Some(n) = cluster.nodes.get_mut(victim_b) {
            n.crash();
            cluster.crashes_injected = cluster.crashes_injected.saturating_add(1);
            cluster.net.record_fault(8, cluster.tick, victim_b, 1);
        }
        for _ in 0..30 {
            cluster.step_tick()?;
            if cluster.tick % 5 == 0
                && let Some(leader) = cluster.current_leader()
            {
                let cmd = cluster.generate_cluster_command();
                cluster.submit_client_command(leader, cmd);
            }
        }
        if let Some(n) = cluster.nodes.get_mut(victim_b) {
            n.restart(cluster.tick, &mut cluster.rng, true)?;
            cluster.net.record_fault(10, cluster.tick, victim_b, 1);
        }

        cluster.quiesce_and_verify(seed)
    }
}

#[test]
fn dst_three_node_cluster_fault_injected_safety_and_convergence() -> TestResult {
    const SEEDS: [u64; 5] = [
        0x3001_A11C_E001,
        0x3002_B22D_F002,
        0x3003_C33E_0003,
        0x3004_D44F_1004,
        0x3005_E550_2005,
    ];

    for &seed in &SEEDS {
        let summary = SimCluster::run_fault_injected_scenario(3, seed)?;
        assert!(summary.drops > 0, "seed={seed:#x}: expected injected drops");
        assert!(
            summary.duplicates > 0,
            "seed={seed:#x}: expected injected duplicates"
        );
        assert!(
            summary.partitions_injected >= 2,
            "seed={seed:#x}: expected symmetric + asymmetric partitions"
        );
        assert!(
            summary.crashes_injected >= 2,
            "seed={seed:#x}: expected clean + flight-recorder restarts"
        );
    }
    Ok(())
}

#[test]
fn dst_five_node_cluster_fault_injected_safety_and_convergence() -> TestResult {
    const SEEDS: [u64; 3] = [0x5001_0A1B_2C3D, 0x5002_4E5F_6A7B, 0x5003_8C9D_AEBF];

    for &seed in &SEEDS {
        let summary = SimCluster::run_fault_injected_scenario(5, seed)?;
        assert!(summary.drops > 0, "seed={seed:#x}: expected injected drops");
        assert!(
            summary.duplicates > 0,
            "seed={seed:#x}: expected injected duplicates"
        );
        assert!(
            summary.partitions_injected >= 2,
            "seed={seed:#x}: expected symmetric + asymmetric partitions"
        );
        assert!(
            summary.crashes_injected >= 2,
            "seed={seed:#x}: expected clean + flight-recorder restarts"
        );
    }
    Ok(())
}

#[test]
fn dst_bit_identical_determinism_across_repeated_runs() -> TestResult {
    for &(node_count, seed) in &[
        (3usize, 0x7777_1234_5678_9ABC),
        (5usize, 0x9999_FEDC_BA98_7654),
    ] {
        let run_a = SimCluster::run_fault_injected_scenario(node_count, seed)?;
        let run_b = SimCluster::run_fault_injected_scenario(node_count, seed)?;
        assert_eq!(
            run_a, run_b,
            "non-determinism detected for {node_count}-node cluster seed={seed:#x}"
        );
    }
    Ok(())
}

#[test]
fn differential_oracle_receipt_seals_live_run_and_rejects_forgery() -> TestResult {
    use kiln_domain::ouroboros::{
        DifferentialOracleReceipt, OuroborosError, verify_differential_oracle_receipt,
    };

    const RECEIPT_SEEDS: [u64; 5] = [
        0x4301_2027_0001,
        0x4302_2027_0002,
        0x4303_2027_0003,
        0x4304_2027_0004,
        0x4305_2027_0005,
    ];
    const OPS_PER_SEED: usize = 120;

    let mut counts: BTreeMap<OutcomeClass, usize> = BTreeMap::new();
    for &seed in &RECEIPT_SEEDS {
        run_differential_seed(seed, OPS_PER_SEED, &mut counts)?;
    }
    let ops_verified = u64::try_from(RECEIPT_SEEDS.len().saturating_mul(OPS_PER_SEED))?;
    let dst_summary = SimCluster::run_fault_injected_scenario(3, 0x4301_A11C_E001)?;

    let valid = DifferentialOracleReceipt::seal(
        "kiln2.raft-dst-and-diff-oracle.v1",
        u32::try_from(RECEIPT_SEEDS.len())?,
        ops_verified,
        true,
        dst_summary.commit_index,
    );
    verify_differential_oracle_receipt(&valid)?;

    let mut forged = valid.clone();
    forged.receipt_digest = Blake3Hex64::hash_bytes(b"forged-differential-oracle-digest");
    assert_eq!(
        verify_differential_oracle_receipt(&forged),
        Err(OuroborosError::InvalidOracleReceipt("receipt_digest"))
    );

    let low_ops = DifferentialOracleReceipt::seal(
        "kiln2.raft-dst-and-diff-oracle.v1",
        5,
        499,
        true,
        dst_summary.commit_index,
    );
    assert_eq!(
        verify_differential_oracle_receipt(&low_ops),
        Err(OuroborosError::InvalidOracleReceipt("ops_verified"))
    );

    let failed_dst = DifferentialOracleReceipt::seal(
        "kiln2.raft-dst-and-diff-oracle.v1",
        5,
        ops_verified,
        false,
        dst_summary.commit_index,
    );
    assert_eq!(
        verify_differential_oracle_receipt(&failed_dst),
        Err(OuroborosError::InvalidOracleReceipt("multiraft_dst_passed"))
    );

    let few_seeds = DifferentialOracleReceipt::seal(
        "kiln2.raft-dst-and-diff-oracle.v1",
        4,
        ops_verified,
        true,
        dst_summary.commit_index,
    );
    assert_eq!(
        verify_differential_oracle_receipt(&few_seeds),
        Err(OuroborosError::InvalidOracleReceipt("seeds_executed"))
    );

    let empty_suite =
        DifferentialOracleReceipt::seal("   ", 5, ops_verified, true, dst_summary.commit_index);
    assert_eq!(
        verify_differential_oracle_receipt(&empty_suite),
        Err(OuroborosError::InvalidOracleReceipt("oracle_suite_id"))
    );

    Ok(())
}

#[test]
fn differential_oracle_machine_system_scope_overlap_parity() -> TestResult {
    let mk_cmd = |session: &str, host: &str, target: &str, unit: &str, now_ms: u64| {
        let mut scopes = BTreeSet::new();
        scopes.insert(make_scope(target, unit));
        SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: session.to_string(),
                host: host.to_string(),
            },
            scopes,
            purpose: "machine system wildcard overlap parity".to_string(),
            lease_ms: 60_000,
            now_ms,
            force_whole: false,
            whole_reason: None,
        })
    };

    let mut actor = SdlcDataspaceActor::new("oracle-cluster", "oracle-machine-scope", 0x4401)?;
    let mut oracle = ReferenceSdlcOracle::new();

    // aspen3 system acquired first -> aspen3 kiln2.service by another session conflicts.
    let c1 = mk_cmd("sess-alpha", "aspen3", "aspen3", "system", 1_000);
    let r1 = actor.apply(c1.clone());
    assert_eq!(classify_actor_result(&r1), OutcomeClass::OkClaimAcquired);
    assert_eq!(oracle.apply(&c1), OutcomeClass::OkClaimAcquired);
    let (sys_id, sys_fence) = match r1?.outcome {
        SdlcTransitionOutcome::ClaimAcquired(lease) => (lease.id, lease.fence),
        other => return Err(err_msg(format!("unexpected outcome: {other:?}"))),
    };

    let c2 = mk_cmd("sess-beta", "aspen3", "aspen3", "kiln2.service", 1_001);
    assert_eq!(
        classify_actor_result(&actor.apply(c2.clone())),
        OutcomeClass::ErrScopeConflict
    );
    assert_eq!(oracle.apply(&c2), OutcomeClass::ErrScopeConflict);

    let rel1 = SdlcCommand::ReleaseClaim {
        claim_id: sys_id,
        expected_fence: sys_fence,
    };
    assert_eq!(
        classify_actor_result(&actor.apply(rel1.clone())),
        OutcomeClass::OkClaimReleased
    );
    assert_eq!(oracle.apply(&rel1), OutcomeClass::OkClaimReleased);

    // Reverse direction: aspen3 kiln2.service first -> aspen3 system conflicts.
    let c3 = mk_cmd("sess-beta", "aspen3", "aspen3", "kiln2.service", 1_002);
    assert_eq!(
        classify_actor_result(&actor.apply(c3.clone())),
        OutcomeClass::OkClaimAcquired
    );
    assert_eq!(oracle.apply(&c3), OutcomeClass::OkClaimAcquired);

    let c4 = mk_cmd("sess-alpha", "aspen3", "aspen3", "system", 1_003);
    assert_eq!(
        classify_actor_result(&actor.apply(c4.clone())),
        OutcomeClass::ErrScopeConflict
    );
    assert_eq!(oracle.apply(&c4), OutcomeClass::ErrScopeConflict);

    // Repo target with '/' does NOT treat `system` as whole-target wildcard.
    let c5 = mk_cmd("sess-alpha", "aspen3", "OnixResearch/repo", "system", 1_004);
    assert_eq!(
        classify_actor_result(&actor.apply(c5.clone())),
        OutcomeClass::OkClaimAcquired
    );
    assert_eq!(oracle.apply(&c5), OutcomeClass::OkClaimAcquired);

    let c6 = mk_cmd("sess-beta", "aspen3", "OnixResearch/repo", "crates", 1_005);
    assert_eq!(
        classify_actor_result(&actor.apply(c6.clone())),
        OutcomeClass::OkClaimAcquired
    );
    assert_eq!(oracle.apply(&c6), OutcomeClass::OkClaimAcquired);

    assert_oracle_actor_parity(&oracle, &actor, 0, 6)?;
    Ok(())
}

// ============================================================================
// 6. Wave 49 Live-Server Differential Oracle (Claims + CAS + Trace + OTel)
// ============================================================================

mod live_diff_oracle {
    use std::collections::{BTreeMap, BTreeSet};
    use std::error::Error;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor, SdlcTransitionOutcome};
    use kiln_conformance::discover_workspace_root;
    use kiln_domain::{
        Blake3Hex64, ClaimError, ClaimId, ClaimLease, ClaimRequest, ClaimScope, HolderId,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    use super::{DetRng, TestResult, assert_no_overlapping_claims, err_msg, make_scope};

    const DIFF_CLUSTER: &str = "diff-oracle-w49";
    const DIFF_ACTOR_ID: &str = "kiln2-fleet-serve";
    const DIFF_REPO: &str = "OnixResearch/kiln2";
    const WRITE_TOKEN: &str = "wave49-diff-oracle-local-token";

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Result<Self, Box<dyn Error>> {
            let unique = format!(
                "{prefix}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir)?;
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MockMantleCasServer {
        addr: SocketAddr,
        store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        tampered: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockMantleCasServer {
        fn start() -> Result<Self, Box<dyn Error>> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let store = Arc::new(Mutex::new(BTreeMap::new()));
            let tampered = Arc::new(Mutex::new(BTreeMap::new()));
            let shutdown = Arc::new(AtomicBool::new(false));
            let store_bg = Arc::clone(&store);
            let tampered_bg = Arc::clone(&tampered);
            let shutdown_bg = Arc::clone(&shutdown);

            let handle = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        break;
                    };
                    let _ = handle_mock_cas_conn(&mut stream, &store_bg, &tampered_bg);
                }
            });

            Ok(Self {
                addr,
                store,
                tampered,
                shutdown,
                handle: Some(handle),
            })
        }

        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn get_bytes(&self, hex: &str) -> Option<Vec<u8>> {
            self.store.lock().ok().and_then(|map| map.get(hex).cloned())
        }

        fn insert_bytes(&self, hex: String, bytes: Vec<u8>) -> TestResult {
            let mut guard = self
                .store
                .lock()
                .map_err(|_| err_msg("mock mantle-cas mutex poisoned"))?;
            guard.insert(hex, bytes);
            Ok(())
        }

        fn inject_tampered(&self, hex: String, corrupted: Vec<u8>) -> TestResult {
            let mut guard = self
                .tampered
                .lock()
                .map_err(|_| err_msg("mock mantle-cas tampered mutex poisoned"))?;
            guard.insert(hex, corrupted);
            Ok(())
        }

        fn clear_tampered(&self, hex: &str) -> TestResult {
            let mut guard = self
                .tampered
                .lock()
                .map_err(|_| err_msg("mock mantle-cas tampered mutex poisoned"))?;
            guard.remove(hex);
            Ok(())
        }
    }

    impl Drop for MockMantleCasServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct MockRaftPeerServer {
        addr: SocketAddr,
        inject_next_503: Arc<AtomicBool>,
        injected_503_count: Arc<AtomicUsize>,
        append_ok_count: Arc<AtomicUsize>,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockRaftPeerServer {
        fn start() -> Result<Self, Box<dyn Error>> {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let inject_next_503 = Arc::new(AtomicBool::new(false));
            let injected_503_count = Arc::new(AtomicUsize::new(0));
            let append_ok_count = Arc::new(AtomicUsize::new(0));
            let shutdown = Arc::new(AtomicBool::new(false));

            let f_503 = Arc::clone(&inject_next_503);
            let c_503 = Arc::clone(&injected_503_count);
            let c_ok = Arc::clone(&append_ok_count);
            let shutdown_bg = Arc::clone(&shutdown);

            let handle = thread::spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        break;
                    };
                    let _ = handle_mock_raft_conn(&mut stream, &f_503, &c_503, &c_ok);
                }
            });

            Ok(Self {
                addr,
                inject_next_503,
                injected_503_count,
                append_ok_count,
                shutdown,
                handle: Some(handle),
            })
        }

        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn arm_transient_503(&self) {
            self.inject_next_503.store(true, Ordering::Release);
        }

        fn injected_503_count(&self) -> usize {
            self.injected_503_count.load(Ordering::Acquire)
        }

        fn append_ok_count(&self) -> usize {
            self.append_ok_count.load(Ordering::Acquire)
        }
    }

    impl Drop for MockRaftPeerServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn handle_mock_raft_conn(
        stream: &mut TcpStream,
        inject_next_503: &AtomicBool,
        injected_503_count: &AtomicUsize,
        append_ok_count: &AtomicUsize,
    ) -> Option<()> {
        let (head, _body) = read_http_framed(stream)?;
        let mut req_line = head.lines().next()?.split_whitespace();
        let method = req_line.next()?;
        let raw_path = req_line.next()?;
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let (status, reason, body) = match (method, path) {
            ("GET", "/v1/raft/log") => (200u16, "OK", r#"{"entries":[]}"#),
            ("POST", "/v1/raft/append") => {
                if inject_next_503.swap(false, Ordering::AcqRel) {
                    injected_503_count.fetch_add(1, Ordering::AcqRel);
                    (
                        503u16,
                        "Service Unavailable",
                        r#"{"ok":false,"error":"injected_transient_503"}"#,
                    )
                } else {
                    append_ok_count.fetch_add(1, Ordering::AcqRel);
                    (
                        200u16,
                        "OK",
                        r#"{"ok":true,"term":1,"applied":1,"follower_redb_us":4200}"#,
                    )
                }
            }
            ("POST", "/v1/multiraft/frame") => (200u16, "OK", r#"{"ok":true,"replies":[]}"#),
            _ => (200u16, "OK", r#"{"ok":true}"#),
        };
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        Some(())
    }

    fn read_http_framed(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let hdr_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 2 * 1024 * 1024 {
                return None;
            }
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
        };
        let head = std::str::from_utf8(buf.get(..hdr_end)?).ok()?.to_owned();
        let content_len = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len().saturating_sub(hdr_end) < content_len {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(chunk.get(..n)?);
        }
        let body = buf
            .get(hdr_end..hdr_end.saturating_add(content_len))?
            .to_vec();
        Some((head, body))
    }

    fn handle_mock_cas_conn(
        stream: &mut TcpStream,
        store: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        tampered: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    ) -> Option<()> {
        let (head, body) = read_http_framed(stream)?;
        let mut req_line = head.lines().next()?.split_whitespace();
        let method = req_line.next()?;
        let path = req_line.next()?;
        let hex = path.strip_prefix("/v1/cas/objects/")?;
        match method {
            "PUT" => {
                let actual = Blake3Hex64::hash_bytes(&body).to_hex();
                if actual != hex {
                    let _ = stream.write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 8\r\nConnection: close\r\n\r\nmismatch",
                    );
                    return Some(());
                }
                if let Ok(mut map) = store.lock() {
                    map.insert(hex.to_owned(), body);
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
            "GET" => {
                let found = tampered
                    .lock()
                    .ok()
                    .and_then(|m| m.get(hex).cloned())
                    .or_else(|| store.lock().ok().and_then(|m| m.get(hex).cloned()));
                if let Some(bytes) = found {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(&bytes);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
            _ => {
                let _ = stream.write_all(
                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        Some(())
    }

    fn locate_kiln2_binary() -> Result<PathBuf, Box<dyn Error>> {
        if let Some(explicit) = std::env::var_os("KILN2_BIN") {
            let p = PathBuf::from(explicit);
            if p.is_file() {
                return Ok(p);
            }
        }
        let current = std::env::current_exe()?;
        let profile_dir = current
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| err_msg("cannot resolve cargo profile dir from current_exe"))?;
        let candidate = profile_dir.join("kiln2");
        if candidate.is_file() {
            return Ok(candidate);
        }
        let root = discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let status = Command::new("cargo")
            .arg("build")
            .arg("--manifest-path")
            .arg(root.join("Cargo.toml"))
            .arg("-p")
            .arg("kiln-cli")
            .arg("--bin")
            .arg("kiln2")
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(err_msg(format!(
                "failed to build kiln2 binary for differential oracle: {status}"
            )));
        }
        if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(err_msg(format!(
                "kiln2 binary not found at {}",
                candidate.display()
            )))
        }
    }

    struct LiveKilnServer {
        addr: SocketAddr,
        child: Child,
        token: String,
    }

    impl LiveKilnServer {
        fn spawn(
            temp_dir: &Path,
            cas_dir: &Path,
            mantle_cas_url: &str,
        ) -> Result<Self, Box<dyn Error>> {
            Self::spawn_with_peer(temp_dir, cas_dir, mantle_cas_url, None, true)
        }

        fn spawn_with_peer(
            temp_dir: &Path,
            cas_dir: &Path,
            mantle_cas_url: &str,
            replication_peer: Option<&str>,
            write_seed: bool,
        ) -> Result<Self, Box<dyn Error>> {
            let kiln2_bin = locate_kiln2_binary()?;
            let seed_path = temp_dir.join("seed.json");
            let redb_path = temp_dir.join("state.redb");
            let token_path = temp_dir.join("write.token");

            if write_seed {
                let seed_actor = SdlcDataspaceActor::new(DIFF_CLUSTER, DIFF_ACTOR_ID, 1)?;
                let seed_snap = seed_actor.snapshot();
                let snap_blake3 =
                    Blake3Hex64::hash_bytes(&serde_json::to_vec(&seed_snap)?).to_wire();
                let log_digest =
                    Blake3Hex64::hash_bytes(b"wave49-diff-oracle-genesis-log").to_wire();
                let seed_env = json!({
                    "schema": "molten-raft-runtime.edge.v1",
                    "cluster_id": DIFF_CLUSTER,
                    "generation": 1,
                    "leader_node_id": "diff-leader",
                    "hard_state": {
                        "term": 1,
                        "voted_for": "diff-leader",
                        "commit_index": 1,
                        "applied_index": 1,
                        "prevote_enabled": true,
                        "transfer_leadership_supported": true,
                        "storage_backend": "redb",
                        "quorum": "healthy",
                        "current_term": 1,
                        "leader_id": "diff-leader",
                        "leader_lease_until_ms": 0
                    },
                    "log_digest": log_digest,
                    "snapshot_blake3": snap_blake3,
                    "snapshot": seed_snap,
                    "non_claims": ["wave 49 differential seed does not prove WAN partition tolerance"]
                });
                fs::write(&seed_path, serde_json::to_vec(&seed_env)?)?;
                fs::write(&token_path, WRITE_TOKEN)?;
                fs::create_dir_all(cas_dir)?;
            }

            let probe = TcpListener::bind("127.0.0.1:0")?;
            let addr = probe.local_addr()?;
            drop(probe);

            let peer_id = Blake3Hex64::hash_bytes(b"wave49-diff-peer-id").to_hex();
            let local_id = Blake3Hex64::hash_bytes(b"wave49-diff-local-id").to_hex();
            let fabric_peer = format!("iroh://{peer_id}@10.42.0.12:7781");

            let mut cmd = Command::new(&kiln2_bin);
            cmd.arg("--cluster")
                .arg(DIFF_CLUSTER)
                .arg("--fabric-peer")
                .arg(&fabric_peer)
                .arg("fleet-serve")
                .arg("--bind")
                .arg(addr.to_string())
                .arg("--role")
                .arg("leader")
                .arg("--generation")
                .arg("1")
                .arg("--max-requests")
                .arg("0")
                .arg("--redb-db-path")
                .arg(&redb_path)
                .arg("--redb-snapshot-path")
                .arg(&seed_path)
                .arg("--cas-dir")
                .arg(cas_dir)
                .arg("--mantle-cas-url")
                .arg(mantle_cas_url)
                .arg("--peer-trust-root")
                .arg(&peer_id)
                .arg("--local-node-id")
                .arg(&local_id)
                .arg("--local-write-token-file")
                .arg(&token_path);
            if let Some(peer_url) = replication_peer {
                cmd.arg("--replication-peer").arg(peer_url);
            }
            let child = cmd.stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;

            let mut srv = Self {
                addr,
                child,
                token: WRITE_TOKEN.to_owned(),
            };
            srv.wait_ready()?;
            Ok(srv)
        }

        fn wait_ready(&mut self) -> TestResult {
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if let Some(status) = self.child.try_wait()? {
                    return Err(err_msg(format!(
                        "kiln2 fleet-serve exited prematurely during startup: {status}"
                    )));
                }
                if let Ok((200, _)) = self.request("GET", "/v1/health", None, "application/json") {
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(err_msg(
                "timed out waiting for live kiln2 fleet-serve /v1/health",
            ))
        }

        fn request(
            &self,
            method: &str,
            path: &str,
            body: Option<&[u8]>,
            content_type: &str,
        ) -> Result<(u16, Vec<u8>), Box<dyn Error>> {
            let mut stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(3))?;
            stream.set_nodelay(true)?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;

            let auth = if method == "POST" {
                format!("Authorization: Bearer {}\r\n", self.token)
            } else {
                String::new()
            };
            let body_hdrs = body.map_or_else(String::new, |b| {
                format!(
                    "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                    b.len()
                )
            });
            let req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth}{body_hdrs}Connection: close\r\n\r\n",
                self.addr
            );
            stream.write_all(req.as_bytes())?;
            if let Some(b) = body {
                stream.write_all(b)?;
            }

            let mut raw = Vec::new();
            stream.read_to_end(&mut raw)?;
            let hdr_end = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .ok_or_else(|| err_msg("malformed HTTP response from kiln2 fleet-serve"))?;
            let head = std::str::from_utf8(raw.get(..hdr_end).unwrap_or(&[]))?;
            let status = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| err_msg(format!("malformed HTTP status line: {head}")))?;
            let resp_body = raw.get(hdr_end..).unwrap_or(&[]).to_vec();
            Ok((status, resp_body))
        }

        fn json_req(
            &self,
            method: &str,
            path: &str,
            payload: Option<&Value>,
        ) -> Result<(u16, Value), Box<dyn Error>> {
            let encoded = payload.map(serde_json::to_vec).transpose()?;
            let (status, bytes) =
                self.request(method, path, encoded.as_deref(), "application/json")?;
            let val: Value = serde_json::from_slice(&bytes).map_err(|e| {
                err_msg(format!(
                    "{method} {path} HTTP {status} invalid JSON: {e} body={}",
                    String::from_utf8_lossy(&bytes)
                ))
            })?;
            Ok((status, val))
        }

        fn keepalive_two_health_requests(
            &self,
            idle_sleep: Duration,
        ) -> Result<(u16, u16), Box<dyn Error>> {
            let mut stream = TcpStream::connect_timeout(&self.addr, Duration::from_secs(3))?;
            stream.set_nodelay(true)?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;

            let req1 = format!(
                "GET /v1/health HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n",
                self.addr
            );
            stream.write_all(req1.as_bytes())?;
            stream.flush()?;
            let (head1, body1) = read_http_framed(&mut stream)
                .ok_or_else(|| err_msg("keep-alive request 1 failed to read HTTP response"))?;
            let status1 = head1
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| err_msg(format!("malformed keep-alive status 1: {head1}")))?;
            let _: Value = serde_json::from_slice(&body1)?;

            thread::sleep(idle_sleep);

            let req2 = format!(
                "GET /v1/health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                self.addr
            );
            stream.write_all(req2.as_bytes())?;
            stream.flush()?;
            let (head2, body2) = read_http_framed(&mut stream)
                .ok_or_else(|| err_msg("keep-alive request 2 failed to read HTTP response"))?;
            let status2 = head2
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| err_msg(format!("malformed keep-alive status 2: {head2}")))?;
            let _: Value = serde_json::from_slice(&body2)?;
            Ok((status1, status2))
        }

        fn shutdown(mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Drop for LiveKilnServer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct RefProjectQualityFlags {
        #[serde(default)]
        cairn_enabled: bool,
        #[serde(default)]
        vein_octet_enabled: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct RefProjectRuntimeFlags {
        #[serde(default)]
        mneme_enabled: bool,
        #[serde(default)]
        mantle_native: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct RefEnrolledProject {
        repo: String,
        vcs: String,
        default_branch: String,
        #[serde(default)]
        claim_units: Vec<String>,
        #[serde(flatten)]
        quality: RefProjectQualityFlags,
        #[serde(flatten)]
        runtime: RefProjectRuntimeFlags,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tier: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct RefChangeRequestRecord {
        change_id: String,
        repo: String,
        tier: String,
        base_branch: String,
        head_sha: String,
        head_digest: Blake3Hex64,
        route_kind: String,
        gate_digest: String,
        cas_bundle_hash: String,
        #[serde(default)]
        changed_files: Vec<String>,
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decided_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_note: Option<String>,
        #[serde(default)]
        updated_at_ms: u64,
    }

    struct ReferenceLiveModel {
        actor: SdlcDataspaceActor,
        projects: BTreeMap<String, RefEnrolledProject>,
        changes: Vec<RefChangeRequestRecord>,
        ext_sequence: u64,
    }

    impl ReferenceLiveModel {
        fn new() -> Result<Self, Box<dyn Error>> {
            Ok(Self {
                actor: SdlcDataspaceActor::new(DIFF_CLUSTER, DIFF_ACTOR_ID, 1)?,
                projects: BTreeMap::new(),
                changes: Vec::new(),
                ext_sequence: 0,
            })
        }

        fn scope_covers(outer: &ClaimScope, inner: &ClaimScope) -> bool {
            outer.target == inner.target
                && (outer.is_whole_target()
                    || outer.unit == inner.unit
                    || inner
                        .unit
                        .strip_prefix(outer.unit.as_str())
                        .is_some_and(|r| r.starts_with('/')))
        }

        fn map_claim_err(err: &kiln_aspen_actors::ActorError) -> u16 {
            match err {
                kiln_aspen_actors::ActorError::Claim(ClaimError::NotFound(_)) => 404,
                kiln_aspen_actors::ActorError::Claim(
                    ClaimError::StaleFence { .. } | ClaimError::ScopeConflict { .. },
                ) => 409,
                _ => 400,
            }
        }

        fn acquire(
            &mut self,
            session_id: &str,
            host: &str,
            scopes: BTreeSet<ClaimScope>,
            lease_secs: u64,
            now_secs: u64,
            purpose: &str,
        ) -> Result<ClaimLease, u16> {
            let req = ClaimRequest {
                holder: HolderId {
                    session_id: session_id.to_owned(),
                    host: host.to_owned(),
                },
                scopes,
                purpose: purpose.to_owned(),
                lease_ms: lease_secs.saturating_mul(1_000),
                now_ms: now_secs.saturating_mul(1_000),
                force_whole: false,
                whole_reason: None,
            };
            match self.actor.apply(SdlcCommand::AcquireClaim(req)) {
                Ok(rcpt) => match rcpt.outcome {
                    SdlcTransitionOutcome::ClaimAcquired(lease) => Ok(lease),
                    _ => Err(400),
                },
                Err(e) => Err(Self::map_claim_err(&e)),
            }
        }

        fn touch(
            &mut self,
            claim_id: &str,
            fence: u64,
            target: &str,
            paths: &[&str],
        ) -> Result<ClaimLease, u16> {
            let units: BTreeSet<ClaimScope> = paths.iter().map(|p| make_scope(target, p)).collect();
            let cmd = SdlcCommand::RecordTouched {
                claim_id: ClaimId(claim_id.to_owned()),
                expected_fence: fence,
                units,
            };
            match self.actor.apply(cmd) {
                Ok(rcpt) => match rcpt.outcome {
                    SdlcTransitionOutcome::ClaimTouched(lease) => Ok(lease),
                    _ => Err(400),
                },
                Err(e) => Err(Self::map_claim_err(&e)),
            }
        }

        fn renew(
            &mut self,
            claim_id: &str,
            fence: u64,
            extra_secs: u64,
            now_secs: u64,
        ) -> Result<ClaimLease, u16> {
            let cmd = SdlcCommand::RenewClaim {
                claim_id: ClaimId(claim_id.to_owned()),
                expected_fence: fence,
                extend_ms: extra_secs.saturating_mul(1_000),
                now_ms: now_secs.saturating_mul(1_000),
            };
            match self.actor.apply(cmd) {
                Ok(rcpt) => match rcpt.outcome {
                    SdlcTransitionOutcome::ClaimRenewed(lease) => Ok(lease),
                    _ => Err(400),
                },
                Err(e) => Err(Self::map_claim_err(&e)),
            }
        }

        fn resize(
            &mut self,
            claim_id: &str,
            fence: u64,
            scopes: &BTreeSet<ClaimScope>,
            is_widen: bool,
        ) -> Result<ClaimLease, u16> {
            let cid = ClaimId(claim_id.to_owned());
            let Some(cur) = self
                .actor
                .claims()
                .active_claims()
                .find(|l| l.id == cid)
                .cloned()
            else {
                return Err(404);
            };
            if cur.fence != fence {
                return Err(409);
            }
            let new_scopes: BTreeSet<ClaimScope> = if is_widen {
                for other in self
                    .actor
                    .claims()
                    .active_claims()
                    .filter(|c| c.id != cid && c.holder.session_id != cur.holder.session_id)
                {
                    if other
                        .scopes
                        .iter()
                        .any(|h| scopes.iter().any(|w| h.overlaps(w)))
                    {
                        return Err(409);
                    }
                }
                cur.scopes.union(scopes).cloned().collect()
            } else {
                if !scopes
                    .iter()
                    .all(|s| cur.scopes.iter().any(|e| Self::scope_covers(e, s)))
                {
                    return Err(400);
                }
                scopes.clone()
            };
            if new_scopes == cur.scopes {
                return Ok(cur);
            }
            let prev_seq = self.actor.claims().next_seq();
            let mut next_snap = self.actor.snapshot();
            next_snap.current_fence = next_snap.current_fence.saturating_add(1);
            next_snap.sequence = next_snap.sequence.saturating_add(1);
            if let Some(slot) = next_snap.active_claims.iter_mut().find(|l| l.id == cid) {
                slot.scopes = new_scopes;
                slot.fence = next_snap.current_fence;
            }
            self.actor =
                SdlcDataspaceActor::from_snapshot(&next_snap, prev_seq).map_err(|_| 400u16)?;
            self.actor
                .claims()
                .active_claims()
                .find(|l| l.id == cid)
                .cloned()
                .ok_or(404)
        }

        fn release(&mut self, claim_id: &str, fence: u64) -> Result<ClaimLease, u16> {
            let cmd = SdlcCommand::ReleaseClaim {
                claim_id: ClaimId(claim_id.to_owned()),
                expected_fence: fence,
            };
            match self.actor.apply(cmd) {
                Ok(rcpt) => match rcpt.outcome {
                    SdlcTransitionOutcome::ClaimReleased(lease) => Ok(lease),
                    _ => Err(400),
                },
                Err(e) => Err(Self::map_claim_err(&e)),
            }
        }

        fn active_claims(&self) -> Vec<ClaimLease> {
            self.actor.claims().active_claims().cloned().collect()
        }

        fn enroll_project(&mut self, project: RefEnrolledProject) {
            self.projects.insert(project.repo.clone(), project);
            self.ext_sequence = self.ext_sequence.saturating_add(1);
        }

        fn upsert_change(&mut self, cr: RefChangeRequestRecord) {
            if let Some(slot) = self
                .changes
                .iter_mut()
                .find(|x| x.change_id == cr.change_id)
            {
                *slot = cr;
            } else {
                self.changes.push(cr);
            }
            self.ext_sequence = self.ext_sequence.saturating_add(1);
        }

        fn decide_change(
            &mut self,
            change_id: &str,
            status: &str,
            operator_id: &str,
            note: Option<String>,
            updated_at_ms: u64,
        ) -> TestResult {
            let slot = self
                .changes
                .iter_mut()
                .find(|c| c.change_id == change_id)
                .ok_or_else(|| err_msg(format!("model missing change_id {change_id}")))?;
            status.clone_into(&mut slot.status);
            slot.decided_by = Some(operator_id.to_owned());
            slot.decision_note = note;
            slot.updated_at_ms = updated_at_ms;
            self.ext_sequence = self.ext_sequence.saturating_add(1);
            Ok(())
        }

        fn effective_sequence(&self) -> u64 {
            self.actor
                .snapshot()
                .sequence
                .saturating_add(self.ext_sequence)
        }

        fn effective_digest(&self) -> Result<Blake3Hex64, Box<dyn Error>> {
            let base = self.actor.snapshot().state_digest;
            if self.projects.is_empty() && self.changes.is_empty() {
                return Ok(base);
            }
            let pj = serde_json::to_vec(&self.projects)?;
            let fj = b"[]";
            let mut tail = Vec::with_capacity(pj.len() + 64);
            tail.push(b',');
            tail.extend_from_slice(&pj);
            tail.push(b',');
            tail.extend_from_slice(fj);
            if !self.changes.is_empty() {
                tail.extend_from_slice(b",\"cr\",");
                tail.extend_from_slice(&serde_json::to_vec(&self.changes)?);
            }
            tail.push(b']');
            let base_wire = base.to_wire();
            Ok(Blake3Hex64::hash_slices(&[
                b"[\"",
                base_wire.as_bytes(),
                b"\"",
                &tail,
            ]))
        }

        fn verify_parity_ext_mutation(&self, resp: &Value, step: &str) -> TestResult {
            let expected_digest = self.effective_digest()?.to_wire();
            let expected_seq = self.effective_sequence();
            let got_digest = resp
                .get("state_digest")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg(format!("{step}: missing state_digest in {resp}")))?;
            let got_seq = resp
                .get("sequence")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg(format!("{step}: missing sequence in {resp}")))?;
            if got_digest != expected_digest {
                return Err(err_msg(format!(
                    "{step}: state_digest mismatch ref={expected_digest} live={got_digest}"
                )));
            }
            if got_seq != expected_seq {
                return Err(err_msg(format!(
                    "{step}: sequence mismatch ref={expected_seq} live={got_seq}"
                )));
            }
            assert_no_overlapping_claims(&self.actor.snapshot().active_claims, step)?;
            Ok(())
        }

        fn verify_parity_with_mutation(&self, resp: &Value, step: &str) -> TestResult {
            self.verify_parity_ext_mutation(resp, step)?;
            let snap = self.actor.snapshot();
            let got_fence = resp
                .get("current_fence")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg(format!("{step}: missing current_fence in {resp}")))?;
            if got_fence != snap.current_fence {
                return Err(err_msg(format!(
                    "{step}: current_fence mismatch ref={} live={got_fence}",
                    snap.current_fence
                )));
            }
            Ok(())
        }

        fn verify_parity_via_health(&self, server: &LiveKilnServer, step: &str) -> TestResult {
            let (code, health) = server.json_req("GET", "/v1/health", None)?;
            if code != 200 {
                return Err(err_msg(format!("{step}: /v1/health returned HTTP {code}")));
            }
            self.verify_parity_with_mutation(&health, step)
        }
    }

    fn count_stale_tmp_files(dir: &Path) -> Result<usize, Box<dyn Error>> {
        let mut count = 0usize;
        if !dir.exists() {
            return Ok(0);
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                count = count.saturating_add(count_stale_tmp_files(&path)?);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".tmp."))
            {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    fn verify_cas_put_and_get(
        server: &LiveKilnServer,
        mock_cas: &MockMantleCasServer,
        cas_dir: &Path,
        payload: &[u8],
        expect_already_present: bool,
        step: &str,
    ) -> TestResult {
        let expected_hex = Blake3Hex64::hash_bytes(payload).to_hex();
        let shard = expected_hex.get(..2).unwrap_or("00");
        let expected_rel = format!("objects/{shard}/{expected_hex}");

        let (code, bytes) = server.request(
            "POST",
            "/v1/cas/put",
            Some(payload),
            "application/octet-stream",
        )?;
        if code != 200 {
            return Err(err_msg(format!(
                "{step}: POST /v1/cas/put returned HTTP {code}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        let resp: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(
            resp.get("ok").and_then(Value::as_bool),
            Some(true),
            "{step}: {resp}"
        );
        assert_eq!(
            resp.get("hex").and_then(Value::as_str),
            Some(expected_hex.as_str()),
            "{step}: {resp}"
        );
        assert_eq!(
            resp.get("already_present").and_then(Value::as_bool),
            Some(expect_already_present),
            "{step}: {resp}"
        );
        assert_eq!(
            resp.get("sharded_rel_path").and_then(Value::as_str),
            Some(expected_rel.as_str()),
            "{step}: {resp}"
        );
        assert_eq!(
            resp.get("mantle_cas_mirrored").and_then(Value::as_bool),
            Some(true),
            "{step}: expected mantle_cas_mirrored=true in {resp}"
        );

        let disk_path = cas_dir.join(&expected_rel);
        let disk_bytes = fs::read(&disk_path).map_err(|e| {
            err_msg(format!(
                "{step}: missing sharded CAS file {}: {e}",
                disk_path.display()
            ))
        })?;
        assert_eq!(
            disk_bytes.as_slice(),
            payload,
            "{step}: disk bytes mismatch"
        );

        let mirrored = mock_cas.get_bytes(&expected_hex).ok_or_else(|| {
            err_msg(format!(
                "{step}: mock mantle-cas-http missing mirrored object {expected_hex}"
            ))
        })?;
        assert_eq!(
            mirrored.as_slice(),
            payload,
            "{step}: mirrored bytes mismatch"
        );

        let stale_tmp = count_stale_tmp_files(cas_dir)?;
        assert_eq!(
            stale_tmp,
            0,
            "{step}: found {stale_tmp} stale .tmp. files in {}",
            cas_dir.display()
        );

        let (get_code, got_bytes) = server.request(
            "GET",
            &format!("/v1/cas/block/{expected_hex}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(
            get_code, 200,
            "{step}: GET /v1/cas/block/{expected_hex} failed"
        );
        assert_eq!(
            got_bytes.as_slice(),
            payload,
            "{step}: GET CAS block bytes mismatch"
        );
        Ok(())
    }

    fn verify_trace_export_and_replay(
        server: &LiveKilnServer,
        expected_final_digest: &str,
    ) -> TestResult {
        let (exp_code, exp_bytes) =
            server.request("GET", "/v1/trace/export", None, "application/json")?;
        assert_eq!(exp_code, 200, "GET /v1/trace/export failed");
        let (rep_code, rep_bytes) = server.request(
            "POST",
            "/v1/trace/replay",
            Some(&exp_bytes),
            "application/json",
        )?;
        assert_eq!(
            rep_code,
            200,
            "POST /v1/trace/replay failed: {}",
            String::from_utf8_lossy(&rep_bytes)
        );
        let replay: Value = serde_json::from_slice(&rep_bytes)?;
        assert_eq!(
            replay.get("ok").and_then(Value::as_bool),
            Some(true),
            "trace replay ok != true: {replay}"
        );
        assert_eq!(
            replay.get("merkle_chain_valid").and_then(Value::as_bool),
            Some(true),
            "trace replay merkle_chain_valid != true: {replay}"
        );
        assert_eq!(
            replay
                .get("preserves_evidence_valid")
                .and_then(Value::as_bool),
            Some(true),
            "trace replay preserves_evidence_valid != true: {replay}"
        );
        assert_eq!(
            replay.get("first_divergence_turn"),
            Some(&Value::Null),
            "trace replay reported divergence: {replay}"
        );
        assert_eq!(
            replay.get("final_state_digest").and_then(Value::as_str),
            Some(expected_final_digest),
            "trace replay final_state_digest mismatch: {replay}"
        );
        let turns = replay
            .get("replayed_turns")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        assert!(
            turns >= 20,
            "expected >= 20 replayed trace turns, got {turns}: {replay}"
        );
        Ok(())
    }

    fn verify_metrics_telemetry(server: &LiveKilnServer) -> TestResult {
        let (code, metrics) = server.json_req("GET", "/v1/metrics", None)?;
        assert_eq!(code, 200, "GET /v1/metrics failed");
        let stages = metrics
            .pointer("/telemetry/stages")
            .ok_or_else(|| err_msg(format!("missing telemetry.stages in {metrics}")))?;
        for stage in [
            "http_parse",
            "auth_check",
            "state_apply",
            "prolly_sync",
            "redb_commit",
            "cas_local_io",
            "mantle_cas_http",
            "total_request",
        ] {
            let count = stages
                .get(stage)
                .and_then(|s| s.get("count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            assert!(
                count > 0,
                "expected telemetry.stages.{stage}.count > 0, got {count} in {stages}"
            );
        }

        let top_stage = metrics
            .pointer("/telemetry/bottleneck_summary/top_stage")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                err_msg(format!(
                    "missing or null telemetry.bottleneck_summary.top_stage in {metrics}"
                ))
            })?;
        assert!(
            !top_stage.is_empty() && top_stage != "total_request",
            "invalid bottleneck_summary.top_stage={top_stage} in {metrics}"
        );
        let ranked_len = metrics
            .pointer("/telemetry/bottleneck_summary/ranked")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        assert!(
            ranked_len > 0,
            "expected non-empty telemetry.bottleneck_summary.ranked in {metrics}"
        );
        Ok(())
    }

    struct AcquireSpec<'a> {
        session: &'a str,
        host: &'a str,
        units: &'a [&'a str],
        lease_secs: u64,
        now_secs: u64,
        purpose: &'a str,
    }

    fn exec_acquire(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        spec: &AcquireSpec<'_>,
        step: &str,
    ) -> Result<Option<ClaimLease>, Box<dyn Error>> {
        let scopes: BTreeSet<ClaimScope> = spec
            .units
            .iter()
            .map(|u| make_scope(DIFF_REPO, u))
            .collect();
        let req_scopes: Vec<Value> = scopes
            .iter()
            .map(|s| json!({"target": s.target, "unit": s.unit}))
            .collect();
        let body = json!({
            "holder": {"session_id": spec.session, "host": spec.host},
            "scopes": req_scopes,
            "lease_secs": spec.lease_secs,
            "now_secs": spec.now_secs,
            "purpose": spec.purpose,
        });
        let ref_res = model.acquire(
            spec.session,
            spec.host,
            scopes,
            spec.lease_secs,
            spec.now_secs,
            spec.purpose,
        );
        let (code, resp) = server.json_req("POST", "/v1/claims/acquire", Some(&body))?;
        match ref_res {
            Ok(lease) => {
                assert_eq!(
                    code, 200,
                    "{step}: expected 200 acquire, got {code}: {resp}"
                );
                assert_eq!(
                    resp.pointer("/lease/id").and_then(Value::as_str),
                    Some(lease.id.0.as_str()),
                    "{step}: claim id mismatch"
                );
                assert_eq!(
                    resp.pointer("/lease/fence").and_then(Value::as_u64),
                    Some(lease.fence),
                    "{step}: lease fence mismatch"
                );
                model.verify_parity_with_mutation(&resp, step)?;
                Ok(Some(lease))
            }
            Err(expected_code) => {
                assert_eq!(
                    code, expected_code,
                    "{step}: expected HTTP {expected_code}, got {code}: {resp}"
                );
                model.verify_parity_via_health(server, step)?;
                Ok(None)
            }
        }
    }

    fn exec_touch(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        claim_id: &str,
        fence: u64,
        paths: &[&str],
        step: &str,
    ) -> TestResult {
        let body = json!({
            "claim_id": claim_id,
            "fence": fence,
            "target": DIFF_REPO,
            "paths": paths,
        });
        let ref_res = model.touch(claim_id, fence, DIFF_REPO, paths);
        let (code, resp) = server.json_req("POST", "/v1/claims/touch", Some(&body))?;
        match ref_res {
            Ok(_) => {
                assert_eq!(code, 200, "{step}: expected 200 touch, got {code}: {resp}");
                model.verify_parity_with_mutation(&resp, step)?;
            }
            Err(expected_code) => {
                assert_eq!(
                    code, expected_code,
                    "{step}: expected HTTP {expected_code}, got {code}: {resp}"
                );
                model.verify_parity_via_health(server, step)?;
            }
        }
        Ok(())
    }

    fn exec_renew(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        claim_id: &str,
        fence: u64,
        extra_secs: u64,
        now_secs: u64,
        step: &str,
    ) -> Result<Option<ClaimLease>, Box<dyn Error>> {
        let body = json!({
            "claim_id": claim_id,
            "fence": fence,
            "extra_secs": extra_secs,
            "now_secs": now_secs,
        });
        let ref_res = model.renew(claim_id, fence, extra_secs, now_secs);
        let (code, resp) = server.json_req("POST", "/v1/claims/renew", Some(&body))?;
        match ref_res {
            Ok(lease) => {
                assert_eq!(code, 200, "{step}: expected 200 renew, got {code}: {resp}");
                model.verify_parity_with_mutation(&resp, step)?;
                Ok(Some(lease))
            }
            Err(expected_code) => {
                assert_eq!(
                    code, expected_code,
                    "{step}: expected HTTP {expected_code}, got {code}: {resp}"
                );
                model.verify_parity_via_health(server, step)?;
                Ok(None)
            }
        }
    }

    fn exec_resize(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        claim_id: &str,
        fence: u64,
        units: &[&str],
        is_widen: bool,
        step: &str,
    ) -> Result<Option<ClaimLease>, Box<dyn Error>> {
        let scopes: BTreeSet<ClaimScope> = units.iter().map(|u| make_scope(DIFF_REPO, u)).collect();
        let req_scopes: Vec<Value> = scopes
            .iter()
            .map(|s| json!({"target": s.target, "unit": s.unit}))
            .collect();
        let path = if is_widen {
            "/v1/claims/widen"
        } else {
            "/v1/claims/narrow"
        };
        let body = json!({
            "claim_id": claim_id,
            "fence": fence,
            "scopes": req_scopes,
        });
        let ref_res = model.resize(claim_id, fence, &scopes, is_widen);
        let (code, resp) = server.json_req("POST", path, Some(&body))?;
        match ref_res {
            Ok(lease) => {
                assert_eq!(code, 200, "{step}: expected 200 {path}, got {code}: {resp}");
                model.verify_parity_with_mutation(&resp, step)?;
                Ok(Some(lease))
            }
            Err(expected_code) => {
                assert_eq!(
                    code, expected_code,
                    "{step}: expected HTTP {expected_code} on {path}, got {code}: {resp}"
                );
                model.verify_parity_via_health(server, step)?;
                Ok(None)
            }
        }
    }

    fn exec_release(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        claim_id: &str,
        fence: u64,
        step: &str,
    ) -> Result<bool, Box<dyn Error>> {
        let body = json!({
            "claim_id": claim_id,
            "fence": fence,
        });
        let ref_res = model.release(claim_id, fence);
        let (code, resp) = server.json_req("POST", "/v1/claims/release", Some(&body))?;
        match ref_res {
            Ok(_) => {
                assert_eq!(
                    code, 200,
                    "{step}: expected 200 release, got {code}: {resp}"
                );
                model.verify_parity_with_mutation(&resp, step)?;
                Ok(true)
            }
            Err(expected_code) => {
                assert_eq!(
                    code, expected_code,
                    "{step}: expected HTTP {expected_code} on release, got {code}: {resp}"
                );
                model.verify_parity_via_health(server, step)?;
                Ok(false)
            }
        }
    }

    fn run_directed_claims_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        sim_secs: &mut u64,
    ) -> Result<ClaimLease, Box<dyn Error>> {
        let c1 = exec_acquire(
            model,
            server,
            &AcquireSpec {
                session: "sess-alpha",
                host: "host-a",
                units: &["crates/domain"],
                lease_secs: 600,
                now_secs: *sim_secs,
                purpose: "diff oracle alpha domain",
            },
            "step-01-acquire-alpha",
        )?
        .ok_or_else(|| err_msg("step-01 acquire unexpectedly failed"))?;
        *sim_secs += 10;

        let c2 = exec_acquire(
            model,
            server,
            &AcquireSpec {
                session: "sess-beta",
                host: "host-b",
                units: &["crates/cli"],
                lease_secs: 600,
                now_secs: *sim_secs,
                purpose: "diff oracle beta cli",
            },
            "step-02-acquire-beta",
        )?
        .ok_or_else(|| err_msg("step-02 acquire unexpectedly failed"))?;
        *sim_secs += 10;

        let conflict = exec_acquire(
            model,
            server,
            &AcquireSpec {
                session: "sess-gamma",
                host: "host-c",
                units: &["crates/domain/claims"],
                lease_secs: 600,
                now_secs: *sim_secs,
                purpose: "diff oracle conflict overlap",
            },
            "step-03-conflict-409",
        )?;
        assert!(
            conflict.is_none(),
            "expected 409 conflict on overlapping scope"
        );

        exec_touch(
            model,
            server,
            &c1.id.0,
            c1.fence,
            &["crates/domain/claims.rs"],
            "step-04-touch-c1",
        )?;
        exec_touch(
            model,
            server,
            &c1.id.0,
            c1.fence.saturating_add(77),
            &["crates/domain/lib.rs"],
            "step-05-touch-stale-409",
        )?;

        let old_c1_fence = c1.fence;
        let c1_renewed = exec_renew(
            model,
            server,
            &c1.id.0,
            old_c1_fence,
            900,
            *sim_secs,
            "step-06-renew-c1",
        )?
        .ok_or_else(|| err_msg("step-06 renew failed"))?;
        *sim_secs += 10;
        assert!(c1_renewed.fence > old_c1_fence);
        let stale_rel = exec_release(
            model,
            server,
            &c1.id.0,
            old_c1_fence,
            "step-07-release-stale-409",
        )?;
        assert!(!stale_rel, "expected stale-fence 409 on pre-renew fence");
        run_directed_resize_phase(model, server, &c1_renewed)?;
        Ok(c2)
    }

    fn run_directed_resize_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        c1_renewed: &ClaimLease,
    ) -> TestResult {
        let c1_widened = exec_resize(
            model,
            server,
            &c1_renewed.id.0,
            c1_renewed.fence,
            &["crates/actors"],
            true,
            "step-08-widen-c1",
        )?
        .ok_or_else(|| err_msg("step-08 widen failed"))?;
        let bad_widen = exec_resize(
            model,
            server,
            &c1_widened.id.0,
            c1_widened.fence,
            &["crates/cli"],
            true,
            "step-09-widen-conflict-409",
        )?;
        assert!(bad_widen.is_none(), "expected 409 on overlapping widen");

        let c1_narrowed = exec_resize(
            model,
            server,
            &c1_widened.id.0,
            c1_widened.fence,
            &["crates/domain/claims"],
            false,
            "step-10-narrow-c1",
        )?
        .ok_or_else(|| err_msg("step-10 narrow failed"))?;
        assert!(c1_narrowed.fence > c1_widened.fence);
        Ok(())
    }

    fn run_directed_cas_phase(
        server: &LiveKilnServer,
        mock_cas: &MockMantleCasServer,
        cas_dir: &Path,
    ) -> TestResult {
        let blob_a = b"wave49-cas-oracle-blob-alpha-deterministic-payload-01";
        verify_cas_put_and_get(
            server,
            mock_cas,
            cas_dir,
            blob_a,
            false,
            "step-11-cas-put-a",
        )?;
        verify_cas_put_and_get(
            server,
            mock_cas,
            cas_dir,
            blob_a,
            true,
            "step-12-cas-put-a-dup",
        )?;
        let remote_blob = b"wave49-remote-only-mantle-cas-read-through-payload";
        let remote_hex = Blake3Hex64::hash_bytes(remote_blob).to_hex();
        mock_cas.insert_bytes(remote_hex.clone(), remote_blob.to_vec())?;
        let (rt_code, rt_bytes) = server.request(
            "GET",
            &format!("/v1/cas/block/{remote_hex}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(rt_code, 200, "step-13: mantle-cas read-through GET failed");
        assert_eq!(rt_bytes.as_slice(), remote_blob);
        assert_eq!(count_stale_tmp_files(cas_dir)?, 0);
        Ok(())
    }

    fn run_randomized_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        mock_cas: &MockMantleCasServer,
        cas_dir: &Path,
        sim_secs: &mut u64,
    ) -> TestResult {
        let mut rng = DetRng::new(0x49_D1FF_0CAC_1E49);
        let sessions = ["sess-alpha", "sess-beta", "sess-gamma", "sess-delta"];
        let units = [
            "crates/domain",
            "crates/domain/claims",
            "crates/cli",
            "crates/actors",
            "crates/projections",
            "crates/conformance",
            "crates/forge",
        ];

        for idx in 0..18usize {
            let step = format!("step-rand-{idx:02}");
            let op = rng.range_u64(0, 99);
            let active = model.active_claims();
            if op < 28 || active.is_empty() {
                let sess = rng.pick(&sessions).copied().unwrap_or("sess-alpha");
                let unit = rng.pick(&units).copied().unwrap_or("crates/domain");
                let purpose = format!("seeded diff op {idx}");
                let _ = exec_acquire(
                    model,
                    server,
                    &AcquireSpec {
                        session: sess,
                        host: "host-rand",
                        units: &[unit],
                        lease_secs: 600,
                        now_secs: *sim_secs,
                        purpose: &purpose,
                    },
                    &step,
                )?;
                *sim_secs += 10;
            } else if op < 44 {
                let target = rng.pick(&active).ok_or_else(|| err_msg("empty active"))?;
                let fence = if rng.chance(25) {
                    target.fence.saturating_sub(1)
                } else {
                    target.fence
                };
                let touched = format!("crates/touched/file_{idx}.rs");
                exec_touch(model, server, &target.id.0, fence, &[&touched], &step)?;
            } else if op < 58 {
                let target = rng.pick(&active).ok_or_else(|| err_msg("empty active"))?;
                let fence = if rng.chance(25) {
                    target.fence.saturating_add(5)
                } else {
                    target.fence
                };
                let _ = exec_renew(model, server, &target.id.0, fence, 720, *sim_secs, &step)?;
                *sim_secs += 10;
            } else if op < 72 {
                let target = rng.pick(&active).ok_or_else(|| err_msg("empty active"))?;
                let extra_unit = rng.pick(&units).copied().unwrap_or("crates/forge");
                let _ = exec_resize(
                    model,
                    server,
                    &target.id.0,
                    target.fence,
                    &[extra_unit],
                    true,
                    &step,
                )?;
            } else if op < 82 {
                let target = rng.pick(&active).ok_or_else(|| err_msg("empty active"))?;
                if let Some(first_scope) = target.scopes.iter().next() {
                    let narrowed = format!("{}/sub{idx}", first_scope.unit);
                    let _ = exec_resize(
                        model,
                        server,
                        &target.id.0,
                        target.fence,
                        &[&narrowed],
                        false,
                        &step,
                    )?;
                }
            } else if op < 92 {
                let payload = format!("wave49-seeded-cas-blob-{idx}-{}", rng.next_u64());
                verify_cas_put_and_get(
                    server,
                    mock_cas,
                    cas_dir,
                    payload.as_bytes(),
                    false,
                    &step,
                )?;
            } else {
                let target = rng.pick(&active).ok_or_else(|| err_msg("empty active"))?;
                let _ = exec_release(model, server, &target.id.0, target.fence, &step)?;
            }
        }
        Ok(())
    }

    fn run_drain_phase(model: &mut ReferenceLiveModel, server: &LiveKilnServer) -> TestResult {
        for (i, lease) in model.active_claims().into_iter().enumerate() {
            assert!(exec_release(
                model,
                server,
                &lease.id.0,
                lease.fence,
                &format!("step-cleanup-release-{i}")
            )?);
        }
        assert!(model.active_claims().is_empty());

        let (claims_code, claims_val) = server.json_req("GET", "/v1/claims", None)?;
        assert_eq!(claims_code, 200);
        assert_eq!(
            claims_val.get("total_active").and_then(Value::as_u64),
            Some(0),
            "expected zero leaked active claims on live server: {claims_val}"
        );
        model.verify_parity_via_health(server, "step-final-drained")
    }

    fn run_seeded_mixed_schedule(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        mock_cas: &MockMantleCasServer,
        cas_dir: &Path,
    ) -> TestResult {
        let mut sim_secs = 1_800_000_000u64;
        let c2 = run_directed_claims_phase(model, server, &mut sim_secs)?;
        run_directed_cas_phase(server, mock_cas, cas_dir)?;
        assert!(exec_release(
            model,
            server,
            &c2.id.0,
            c2.fence,
            "step-14-release-c2"
        )?);
        run_randomized_phase(model, server, mock_cas, cas_dir, &mut sim_secs)?;
        run_drain_phase(model, server)
    }

    pub fn run() -> TestResult {
        let temp = TempDirGuard::new("kiln2-w49-diff-oracle")?;
        let cas_dir = temp.path().join("cas");
        let mock_cas = MockMantleCasServer::start()?;
        let server = LiveKilnServer::spawn(temp.path(), &cas_dir, &mock_cas.base_url())?;
        let mut model = ReferenceLiveModel::new()?;

        model.verify_parity_via_health(&server, "step-00-genesis")?;
        run_seeded_mixed_schedule(&mut model, &server, &mock_cas, &cas_dir)?;

        let final_digest = model.actor.snapshot().state_digest.to_wire();
        verify_trace_export_and_replay(&server, &final_digest)?;
        verify_metrics_telemetry(&server)?;

        assert_eq!(
            count_stale_tmp_files(&cas_dir)?,
            0,
            "expected 0 stale .tmp. files in cas_dir before shutdown"
        );
        server.shutdown();
        drop(mock_cas);
        let temp_path = temp.path().to_path_buf();
        drop(temp);
        assert!(
            !temp_path.exists(),
            "temp dir was not deleted on exit: {}",
            temp_path.display()
        );
        Ok(())
    }

    fn exec_acquire_expect_repl(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        spec: &AcquireSpec<'_>,
        expected_repl_ok: usize,
        step: &str,
    ) -> Result<ClaimLease, Box<dyn Error>> {
        let scopes: BTreeSet<ClaimScope> = spec
            .units
            .iter()
            .map(|u| make_scope(DIFF_REPO, u))
            .collect();
        let req_scopes: Vec<Value> = scopes
            .iter()
            .map(|s| json!({"target": s.target, "unit": s.unit}))
            .collect();
        let body = json!({
            "holder": {"session_id": spec.session, "host": spec.host},
            "scopes": req_scopes,
            "lease_secs": spec.lease_secs,
            "now_secs": spec.now_secs,
            "purpose": spec.purpose,
        });
        let lease = model
            .acquire(
                spec.session,
                spec.host,
                scopes,
                spec.lease_secs,
                spec.now_secs,
                spec.purpose,
            )
            .map_err(|code| err_msg(format!("{step}: reference acquire denied with {code}")))?;
        let (code, resp) = server.json_req("POST", "/v1/claims/acquire", Some(&body))?;
        assert_eq!(
            code, 200,
            "{step}: expected 200 acquire, got {code}: {resp}"
        );
        assert_eq!(
            resp.get("redb_durable").and_then(Value::as_bool),
            Some(true),
            "{step}: expected redb_durable=true: {resp}"
        );
        assert_eq!(
            resp.get("replicated_peers_ok").and_then(Value::as_u64),
            Some(u64::try_from(expected_repl_ok).unwrap_or(0)),
            "{step}: replicated_peers_ok mismatch: {resp}"
        );
        model.verify_parity_with_mutation(&resp, step)?;
        Ok(lease)
    }

    fn run_w50_fault_injected_claims_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        mock_raft: &MockRaftPeerServer,
        sim_secs: &mut u64,
    ) -> Result<ClaimLease, Box<dyn Error>> {
        let c1 = exec_acquire_expect_repl(
            model,
            server,
            &AcquireSpec {
                session: "sess-w50-alpha",
                host: "host-a",
                units: &["crates/domain"],
                lease_secs: 900,
                now_secs: *sim_secs,
                purpose: "wave50 alpha normal replicated acquire",
            },
            1,
            "w50-step-01-acquire-normal",
        )?;
        *sim_secs += 10;

        // Fault injection: transient 503 from mock Raft peer on 1 write.
        // Leader must commit durably to redb, maintain exact parity, and report 0 replicated peers.
        mock_raft.arm_transient_503();
        let c2 = exec_acquire_expect_repl(
            model,
            server,
            &AcquireSpec {
                session: "sess-w50-beta",
                host: "host-b",
                units: &["crates/cli"],
                lease_secs: 900,
                now_secs: *sim_secs,
                purpose: "wave50 beta under transient raft 503",
            },
            0,
            "w50-step-02-acquire-raft-503",
        )?;
        *sim_secs += 10;
        assert_eq!(
            mock_raft.injected_503_count(),
            1,
            "expected mock Raft peer to inject exactly 1 transient 503"
        );

        // Next write recovers cleanly with replicated_peers_ok == 1.
        let c3 = exec_acquire_expect_repl(
            model,
            server,
            &AcquireSpec {
                session: "sess-w50-gamma",
                host: "host-c",
                units: &["crates/forge"],
                lease_secs: 900,
                now_secs: *sim_secs,
                purpose: "wave50 gamma recovery after raft 503",
            },
            1,
            "w50-step-03-acquire-recovery",
        )?;
        *sim_secs += 10;

        run_w50_claim_mutations_and_negatives(model, server, &c1, &c3, sim_secs)?;
        Ok(c2)
    }

    fn run_w50_claim_mutations_and_negatives(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        c1: &ClaimLease,
        c3: &ClaimLease,
        sim_secs: &mut u64,
    ) -> TestResult {
        let conflict = exec_acquire(
            model,
            server,
            &AcquireSpec {
                session: "sess-w50-delta",
                host: "host-d",
                units: &["crates/domain/claims"],
                lease_secs: 600,
                now_secs: *sim_secs,
                purpose: "wave50 overlap conflict check",
            },
            "w50-step-04-conflict-409",
        )?;
        assert!(conflict.is_none(), "expected 409 overlap conflict");

        exec_touch(
            model,
            server,
            &c1.id.0,
            c1.fence,
            &["crates/domain/claims.rs"],
            "w50-step-05-touch-c1",
        )?;
        exec_touch(
            model,
            server,
            &c1.id.0,
            c1.fence.saturating_add(55),
            &["crates/domain/lib.rs"],
            "w50-step-06-touch-stale-409",
        )?;

        let old_fence = c1.fence;
        let c1_renewed = exec_renew(
            model,
            server,
            &c1.id.0,
            old_fence,
            1_200,
            *sim_secs,
            "w50-step-07-renew-c1",
        )?
        .ok_or_else(|| err_msg("w50-step-07 renew failed"))?;
        *sim_secs += 10;
        let stale_rel = exec_release(
            model,
            server,
            &c1.id.0,
            old_fence,
            "w50-step-08-release-stale-409",
        )?;
        assert!(!stale_rel, "expected stale-fence 409 on release");

        run_directed_resize_phase(model, server, &c1_renewed)?;
        assert!(exec_release(
            model,
            server,
            &c3.id.0,
            c3.fence,
            "w50-step-12-release-c3"
        )?);
        Ok(())
    }

    fn run_w50_projects_enroll_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
    ) -> TestResult {
        let flags_q = RefProjectQualityFlags {
            cairn_enabled: true,
            vein_octet_enabled: true,
        };
        let flags_r = RefProjectRuntimeFlags {
            mneme_enabled: true,
            mantle_native: true,
        };
        let projects_to_enroll = [
            RefEnrolledProject {
                repo: "OnixResearch/kiln2".to_owned(),
                vcs: "jj".to_owned(),
                default_branch: "main".to_owned(),
                claim_units: vec![
                    "crates/kiln-cli".to_owned(),
                    "crates/kiln-domain".to_owned(),
                ],
                quality: flags_q.clone(),
                runtime: flags_r.clone(),
                tier: Some("tier1".to_owned()),
            },
            RefEnrolledProject {
                repo: "OnixResearch/lattice".to_owned(),
                vcs: "jj".to_owned(),
                default_branch: "main".to_owned(),
                claim_units: vec!["crates/lattice-core".to_owned()],
                quality: flags_q,
                runtime: flags_r,
                tier: Some("tier1".to_owned()),
            },
        ];

        for (idx, proj) in projects_to_enroll.into_iter().enumerate() {
            let step = format!("w50-step-enroll-{idx}");
            let payload = serde_json::to_value(&proj)?;
            let (code, resp) = server.json_req("POST", "/v1/projects/enroll", Some(&payload))?;
            assert_eq!(code, 200, "{step}: enroll failed: {resp}");
            assert_eq!(resp.get("ok").and_then(Value::as_bool), Some(true));
            model.enroll_project(proj);
            model.verify_parity_ext_mutation(&resp, &step)?;
        }
        Ok(())
    }

    fn run_w50_changes_phase(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
    ) -> Result<Blake3Hex64, Box<dyn Error>> {
        let head_digest = Blake3Hex64::hash_bytes(b"wave50-cr-head-v1");
        let wrong_digest = Blake3Hex64::hash_bytes(b"wave50-cr-head-wrong");
        let gate_digest = Blake3Hex64::hash_bytes(b"wave50-cr-gate-v1").to_wire();
        let cas_bundle_hash = Blake3Hex64::hash_bytes(b"wave50-cr-cas-bundle-v1").to_wire();

        // Negative-deny: invalid ChangeTier must be rejected fail-closed with 400.
        let bad_tier_body = json!({
            "change_id": "cr-w50-bad-tier",
            "repo": "OnixResearch/kiln2",
            "tier": "not-a-valid-tier",
            "base_branch": "main",
            "head_sha": "abcdef0123456789",
            "head_digest": head_digest.to_wire(),
            "route_kind": "human_ban5_approval_required",
            "gate_digest": gate_digest,
            "cas_bundle_hash": cas_bundle_hash,
            "changed_files": ["crates/kiln-cli/src/server.rs"]
        });
        let (bad_code, bad_resp) = server.json_req("POST", "/v1/changes", Some(&bad_tier_body))?;
        assert_eq!(
            bad_code, 400,
            "w50-step-15: invalid ChangeTier must return 400, got {bad_code}: {bad_resp}"
        );

        let submit_body = json!({
            "change_id": "cr-w50-alpha",
            "repo": "OnixResearch/kiln2",
            "tier": "core-infra",
            "base_branch": "main",
            "head_sha": "deadbeef5050cafe",
            "head_digest": head_digest.to_wire(),
            "route_kind": "human_ban5_approval_required",
            "gate_digest": gate_digest,
            "cas_bundle_hash": cas_bundle_hash,
            "changed_files": ["crates/kiln-cli/src/server.rs", "crates/kiln-cli/src/telemetry.rs"]
        });
        let (sub_code, sub_resp) = server.json_req("POST", "/v1/changes", Some(&submit_body))?;
        assert_eq!(
            sub_code, 200,
            "w50-step-16: POST /v1/changes failed: {sub_resp}"
        );
        let returned_cr: RefChangeRequestRecord = serde_json::from_value(
            sub_resp
                .get("change")
                .cloned()
                .ok_or_else(|| err_msg(format!("missing change in {sub_resp}")))?,
        )?;
        assert_eq!(returned_cr.change_id, "cr-w50-alpha");
        assert_eq!(returned_cr.tier, "core-infra");
        assert_eq!(returned_cr.route_kind, "human_ban5_approval_required");
        assert_eq!(returned_cr.status, "open");
        model.upsert_change(returned_cr);
        model.verify_parity_ext_mutation(&sub_resp, "w50-step-16-change-submit")?;

        // Negative-deny: wrong expected_head_digest on decide -> 409 TOCTOU guard.
        let wrong_decide = json!({
            "change_id": "cr-w50-alpha",
            "decision": "approve_ban5",
            "operator_id": "brittonr",
            "expected_head_digest": wrong_digest.to_wire(),
            "note": "wrong digest check"
        });
        let (wd_code, wd_resp) =
            server.json_req("POST", "/v1/changes/decide", Some(&wrong_decide))?;
        assert_eq!(
            wd_code, 409,
            "w50-step-17: wrong expected_head_digest must return 409, got {wd_code}: {wd_resp}"
        );

        let approve_body = json!({
            "change_id": "cr-w50-alpha",
            "decision": "approve_ban5",
            "operator_id": "brittonr",
            "expected_head_digest": head_digest.to_wire(),
            "note": "wave50 ban5 verified"
        });
        let (ap_code, ap_resp) =
            server.json_req("POST", "/v1/changes/decide", Some(&approve_body))?;
        assert_eq!(
            ap_code, 200,
            "w50-step-18: POST /v1/changes/decide failed: {ap_resp}"
        );
        let updated_ts = ap_resp
            .pointer("/change/updated_at_ms")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg(format!("missing change.updated_at_ms in {ap_resp}")))?;
        assert_eq!(
            ap_resp.pointer("/change/status").and_then(Value::as_str),
            Some("approved_ban5")
        );
        model.decide_change(
            "cr-w50-alpha",
            "approved_ban5",
            "brittonr",
            Some("wave50 ban5 verified".to_owned()),
            updated_ts,
        )?;
        model.verify_parity_ext_mutation(&ap_resp, "w50-step-18-change-approve")?;
        Ok(head_digest)
    }

    fn run_w50_cas_and_tamper_phase(
        server: &LiveKilnServer,
        mock_cas: &MockMantleCasServer,
        cas_dir: &Path,
    ) -> Result<(String, Vec<u8>), Box<dyn Error>> {
        let blob_a = b"wave50-cas-immutable-cached-blob-alpha-deterministic-01";
        verify_cas_put_and_get(
            server,
            mock_cas,
            cas_dir,
            blob_a,
            false,
            "w50-step-19-cas-put-a",
        )?;
        verify_cas_put_and_get(
            server,
            mock_cas,
            cas_dir,
            blob_a,
            true,
            "w50-step-20-cas-put-a-dup",
        )?;

        let remote_blob = b"wave50-remote-only-valid-mantle-cas-blob";
        let remote_hex = Blake3Hex64::hash_bytes(remote_blob).to_hex();
        mock_cas.insert_bytes(remote_hex.clone(), remote_blob.to_vec())?;
        let (rt_code, rt_bytes) = server.request(
            "GET",
            &format!("/v1/cas/block/{remote_hex}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(rt_code, 200, "w50-step-21: remote read-through GET failed");
        assert_eq!(rt_bytes.as_slice(), remote_blob);

        // Tampered remote blob fault injection: kiln2 MUST fail closed 500 and NEVER poison local CAS.
        let valid_target = b"wave50-expected-authentic-payload-for-tamper-test";
        let tampered_hex = Blake3Hex64::hash_bytes(valid_target).to_hex();
        mock_cas.inject_tampered(
            tampered_hex.clone(),
            b"CORRUPTED-TAMPERED-MANTLE-BLOB-BYTES".to_vec(),
        )?;
        let (tamper_code, tamper_resp) = server.request(
            "GET",
            &format!("/v1/cas/block/{tampered_hex}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(
            tamper_code,
            500,
            "w50-step-22: tampered remote blob must fail closed with 500, got {tamper_code}: {}",
            String::from_utf8_lossy(&tamper_resp)
        );
        let shard = tampered_hex.get(..2).unwrap_or("00");
        let poisoned_path = cas_dir.join(format!("objects/{shard}/{tampered_hex}"));
        assert!(
            !poisoned_path.exists(),
            "w50-step-22: tampered blob must NEVER poison local sharded CAS at {}",
            poisoned_path.display()
        );
        assert_eq!(count_stale_tmp_files(cas_dir)?, 0);

        // Clear tamper and serve authentic bytes: subsequent GET must succeed cleanly (proving zero cache poisoning).
        mock_cas.clear_tampered(&tampered_hex)?;
        mock_cas.insert_bytes(tampered_hex.clone(), valid_target.to_vec())?;
        let (heal_code, heal_bytes) = server.request(
            "GET",
            &format!("/v1/cas/block/{tampered_hex}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(
            heal_code, 200,
            "w50-step-22b: authentic blob fetch after tamper rejection failed"
        );
        assert_eq!(heal_bytes.as_slice(), valid_target);

        let hex_a = Blake3Hex64::hash_bytes(blob_a).to_hex();
        Ok((hex_a, blob_a.to_vec()))
    }

    fn run_w50_partition_cache_burst_and_keepalive(
        model: &mut ReferenceLiveModel,
        server: &LiveKilnServer,
        hex_a: &str,
        expected_blob_a: &[u8],
        sim_secs: &mut u64,
    ) -> TestResult {
        let c_burst = exec_acquire_expect_repl(
            model,
            server,
            &AcquireSpec {
                session: "sess-w50-burst",
                host: "host-burst",
                units: &["crates/burst"],
                lease_secs: 900,
                now_secs: *sim_secs,
                purpose: "wave50 partition cache isolation burst",
            },
            1,
            "w50-burst-acquire",
        )?;
        *sim_secs += 10;

        // Interleave 6 claim writes (which bump ONLY Claims + Global) with
        // 60x GET /v1/projects + 60x GET /v1/changes + 60x GET /v1/cas/block/<hex_a>.
        for round in 0..6usize {
            let touched_path = format!("crates/burst/round_{round}.rs");
            exec_touch(
                model,
                server,
                &c_burst.id.0,
                c_burst.fence,
                &[&touched_path],
                &format!("w50-burst-write-{round}"),
            )?;
            for _ in 0..10 {
                let (pc, pv) = server.json_req("GET", "/v1/projects", None)?;
                assert_eq!(pc, 200);
                assert_eq!(pv.get("count").and_then(Value::as_u64), Some(2));

                let (cc, cv) = server.json_req("GET", "/v1/changes", None)?;
                assert_eq!(cc, 200);
                assert_eq!(cv.get("count").and_then(Value::as_u64), Some(1));

                let (bc, bb) = server.request(
                    "GET",
                    &format!("/v1/cas/block/{hex_a}"),
                    None,
                    "application/octet-stream",
                )?;
                assert_eq!(bc, 200);
                assert_eq!(bb.as_slice(), expected_blob_a);
            }
        }

        assert!(exec_release(
            model,
            server,
            &c_burst.id.0,
            c_burst.fence,
            "w50-burst-release"
        )?);

        // Keep-alive idle isolation: 150ms sleep between two requests on the same socket
        // must NOT inflate telemetry.stages.http_parse.max_us.
        let (ka_c1, ka_c2) = server.keepalive_two_health_requests(Duration::from_millis(150))?;
        assert_eq!(ka_c1, 200, "keep-alive request 1 failed");
        assert_eq!(ka_c2, 200, "keep-alive request 2 failed");

        let (mc, metrics) = server.json_req("GET", "/v1/metrics", None)?;
        assert_eq!(mc, 200, "GET /v1/metrics failed");

        let hit_bps = metrics
            .get("read_cache_hit_bps")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        assert!(
            hit_bps >= 9_000,
            "expected read_cache_hit_bps >= 9000 (>90%) across mixed read/write burst, got {hit_bps}: {metrics}"
        );
        for part in ["projects", "changes", "immutable_cas"] {
            let hits = metrics
                .pointer(&format!("/read_cache_partitions/{part}/hits"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            assert!(
                hits > 0,
                "expected read_cache_partitions.{part}.hits > 0, got {hits} in {metrics}"
            );
        }

        let http_parse_max_us = metrics
            .pointer("/telemetry/stages/http_parse/max_us")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg(format!("missing http_parse.max_us in {metrics}")))?;
        assert!(
            http_parse_max_us < 100_000,
            "keep-alive 150ms idle wait polluted http_parse.max_us={http_parse_max_us} (>= 100_000us)"
        );

        for stage in ["follower_redb_commit", "quic_rtt"] {
            let count = metrics
                .pointer(&format!("/telemetry/stages/{stage}/count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            assert!(
                count > 0,
                "expected telemetry.stages.{stage}.count > 0, got {count} in {metrics}"
            );
        }
        assert!(
            metrics
                .get("replicated_writes_err")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                >= 1,
            "expected replicated_writes_err >= 1 after injected Raft 503: {metrics}"
        );
        Ok(())
    }

    fn verify_w50_restart_recovery(
        model: &mut ReferenceLiveModel,
        restarted: &LiveKilnServer,
        hex_a: &str,
        expected_blob_a: &[u8],
        expected_head_digest: &Blake3Hex64,
    ) -> TestResult {
        let (hc, health) = restarted.json_req("GET", "/v1/health", None)?;
        assert_eq!(hc, 200, "post-restart /v1/health failed");
        model.verify_parity_with_mutation(&health, "w50-post-restart-health")?;
        let active_cnt = health
            .get("active_claim_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let expected_active = u64::try_from(model.active_claims().len()).unwrap_or(0);
        assert!(
            expected_active > 0 && active_cnt == expected_active,
            "post-restart active_claim_count mismatch: live={active_cnt} ref={expected_active}"
        );
        assert_eq!(
            health.get("enrolled_project_count").and_then(Value::as_u64),
            Some(u64::try_from(model.projects.len()).unwrap_or(0)),
            "post-restart enrolled_project_count mismatch: {health}"
        );

        let (pc, projects_resp) = restarted.json_req("GET", "/v1/projects", None)?;
        assert_eq!(pc, 200);
        assert_eq!(
            projects_resp.get("count").and_then(Value::as_u64),
            Some(2),
            "post-restart projects count mismatch: {projects_resp}"
        );

        let (cc, changes_resp) = restarted.json_req("GET", "/v1/changes", None)?;
        assert_eq!(cc, 200);
        assert_eq!(changes_resp.get("count").and_then(Value::as_u64), Some(1));
        assert_eq!(
            changes_resp.get("approved_count").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            changes_resp
                .pointer("/changes/0/change_id")
                .and_then(Value::as_str),
            Some("cr-w50-alpha")
        );
        assert_eq!(
            changes_resp
                .pointer("/changes/0/tier")
                .and_then(Value::as_str),
            Some("core-infra")
        );
        assert_eq!(
            changes_resp
                .pointer("/changes/0/route_kind")
                .and_then(Value::as_str),
            Some("human_ban5_approval_required")
        );
        assert_eq!(
            changes_resp
                .pointer("/changes/0/head_digest")
                .and_then(Value::as_str),
            Some(expected_head_digest.to_wire().as_str())
        );

        let (bc, got_blob) = restarted.request(
            "GET",
            &format!("/v1/cas/block/{hex_a}"),
            None,
            "application/octet-stream",
        )?;
        assert_eq!(bc, 200, "post-restart CAS block GET failed");
        assert_eq!(got_blob.as_slice(), expected_blob_a);

        // Execute 1 live mutation after restart to verify durable read/write continuity.
        if let Some(first_active) = model.active_claims().into_iter().next() {
            assert!(exec_release(
                model,
                restarted,
                &first_active.id.0,
                first_active.fence,
                "w50-post-restart-release"
            )?);
        }
        Ok(())
    }

    pub fn run_wave50() -> TestResult {
        let temp = TempDirGuard::new("kiln2-w50-diff-oracle")?;
        let cas_dir = temp.path().join("cas");
        let mock_cas = MockMantleCasServer::start()?;
        let mock_raft = MockRaftPeerServer::start()?;
        let raft_url = mock_raft.base_url();
        let cas_url = mock_cas.base_url();

        let server = LiveKilnServer::spawn_with_peer(
            temp.path(),
            &cas_dir,
            &cas_url,
            Some(&raft_url),
            true,
        )?;
        let mut model = ReferenceLiveModel::new()?;
        let mut sim_secs = 1_810_000_000u64;

        model.verify_parity_via_health(&server, "w50-step-00-genesis")?;
        let _c2 =
            run_w50_fault_injected_claims_phase(&mut model, &server, &mock_raft, &mut sim_secs)?;
        run_w50_projects_enroll_phase(&mut model, &server)?;
        let head_digest = run_w50_changes_phase(&mut model, &server)?;
        let (hex_a, blob_a) = run_w50_cas_and_tamper_phase(&server, &mock_cas, &cas_dir)?;
        run_randomized_phase(&mut model, &server, &mock_cas, &cas_dir, &mut sim_secs)?;
        if model.active_claims().is_empty() {
            let _ = exec_acquire_expect_repl(
                &mut model,
                &server,
                &AcquireSpec {
                    session: "sess-w50-survivor",
                    host: "host-survivor",
                    units: &["crates/survivor"],
                    lease_secs: 900,
                    now_secs: sim_secs,
                    purpose: "wave50 restart survivor claim",
                },
                1,
                "w50-ensure-survivor-claim",
            )?;
            sim_secs += 10;
        }
        run_w50_partition_cache_burst_and_keepalive(
            &mut model,
            &server,
            &hex_a,
            &blob_a,
            &mut sim_secs,
        )?;
        assert!(
            mock_raft.append_ok_count() > 0 && mock_raft.injected_503_count() == 1,
            "unexpected mock Raft stats: ok={} 503={}",
            mock_raft.append_ok_count(),
            mock_raft.injected_503_count()
        );

        // Live restart recovery against the exact same state.redb and cas_dir.
        server.shutdown();
        let restarted = LiveKilnServer::spawn_with_peer(
            temp.path(),
            &cas_dir,
            &cas_url,
            Some(&raft_url),
            false,
        )?;
        verify_w50_restart_recovery(&mut model, &restarted, &hex_a, &blob_a, &head_digest)?;

        assert_eq!(
            count_stale_tmp_files(&cas_dir)?,
            0,
            "expected 0 stale .tmp. files in cas_dir before shutdown"
        );
        restarted.shutdown();
        drop(mock_raft);
        drop(mock_cas);
        let temp_path = temp.path().to_path_buf();
        drop(temp);
        assert!(
            !temp_path.exists(),
            "temp dir was not deleted on exit: {}",
            temp_path.display()
        );
        Ok(())
    }
}

#[test]
fn wave49_differential_domain_vs_live_server_claims_and_cas_oracle() -> TestResult {
    live_diff_oracle::run()
}

#[test]
fn wave50_differential_fault_injected_live_server_and_partition_cache_oracle() -> TestResult {
    live_diff_oracle::run_wave50()
}
