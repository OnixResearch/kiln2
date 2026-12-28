//! Pure `#![no_std]` authority wrappers over `replay-ledger-core`, `revocation-view-core`,
//! and `host-control-core`.
//!
//! Provides fail-closed consume-once replay admission, revocation currentness and credential
//! lookup enforcement, and host-control label/topology target admission without clocks, I/O,
//! or non-deterministic hash collections.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::marker::PhantomData;

use host_control_core::validation::{FieldName, normalized_adapter_field};
use host_control_core::{
    AdapterContractError, HostControlError, HostSelector, HostSelectorDraft, HostTopologySnapshot,
    HostTopologySnapshotDraft, TopologyCommand, TopologyCommandDraft,
};
use replay_ledger_core::{
    ActorDigest, AdmissionError as ReplayAdmissionError, AttemptIdentity, AuthorityGeneration,
    CommitObservation, ConsumptionDecision, DurabilityObservation, GateStatus,
    LedgerNamespaceDigest, NonceDigest, OperationProfileDigest, OutcomeDigest, QuarantineReason,
    ReceiptError, ReplayReceipt, ReplayRecord, ReplayScope, ReplayScopeInput, ReplaySlotIdentity,
    ReplayStateClass, RequestDigest, SlotObservation, TenantDigest, TransitionError, plan_commit,
    plan_consumption, project_receipt, quarantine_gate,
};
use revocation_view_core::{
    AdmissionError as RevocationAdmissionError, CurrentnessDecision, CurrentnessRequirement,
    LookupDecision, RevocationEntryDigest, RevocationSnapshot, SnapshotInput, SourceDigest,
    SourceGeneration, UnixTime, evaluate_currentness, lookup,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capabilities::is_control_or_nul;

const REPLAY_DEFAULT_GENERATION: u64 = 1;
const HOST_LABEL_FIELD: FieldName = FieldName::new("host_label");

/// Domain namespace partitioning consume-once replay slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayNamespace {
    /// GitHub webhook `X-GitHub-Delivery` identifiers.
    GithubWebhookDelivery,
    /// Radicle patch and COB event identifiers/receipts.
    RadicleCobEvent,
    /// Claim host-transfer tokens.
    ClaimTransferToken,
}

impl ReplayNamespace {
    /// Stable domain-separation tag for deterministic namespace digests.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubWebhookDelivery => "kiln2.replay.github_webhook_delivery.v1",
            Self::RadicleCobEvent => "kiln2.replay.radicle_cob_event.v1",
            Self::ClaimTransferToken => "kiln2.replay.claim_transfer_token.v1",
        }
    }
}

/// Borrowed inputs for one consume-once replay admission check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayConsumptionInput<'a> {
    /// Logical replay namespace.
    pub namespace: ReplayNamespace,
    /// Tenant scope (e.g., forge name, repository ID, or claim ID).
    pub tenant: &'a str,
    /// Actor scope (e.g., ingress adapter, author DID, or holder host).
    pub actor: &'a str,
    /// Operation profile (e.g., webhook event kind or claim transfer).
    pub operation: &'a str,
    /// Unique consume-once nonce (delivery ID, event receipt, or transfer token).
    pub nonce: &'a str,
    /// Canonical request payload bytes bound to the nonce.
    pub request_payload: &'a [u8],
    /// Positive authority generation (`>= 1`).
    pub generation: u64,
}

/// Fail-closed error surface for [`ConsumeOnceReplayLedger`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ReplayGuardError {
    /// Required replay scope field was empty or whitespace-only.
    #[error("replay scope field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    /// `replay-ledger-core` rejected scope or generation admission.
    #[error("replay scope admission failed: {0:?}")]
    Admission(ReplayAdmissionError),
    /// Ledger gate is quarantined and refuses all new admissions.
    #[error("replay ledger is quarantined: {0:?}")]
    Quarantined(QuarantineReason),
    /// Exact duplicate replay consumption was rejected.
    #[error("duplicate replay consumption rejected")]
    DuplicateConsumption,
    /// Nonce slot was previously bound to a different request identity.
    #[error("conflicting replay nonce reuse rejected")]
    ConflictingNonceReuse,
    /// Slot already holds an active reservation.
    #[error("replay slot is already reserved")]
    AlreadyReserved,
    /// Slot is in a terminal cancelled state.
    #[error("replay slot was previously cancelled")]
    PreviouslyCancelled,
    /// Slot is in an uncertain terminal state and requires reconciliation.
    #[error("replay slot is uncertain and requires reconciliation")]
    UncertainState,
    /// Underlying slot observation was unavailable.
    #[error("replay slot state unavailable")]
    StateUnavailable,
    /// Pure `replay-ledger-core` state transition failed.
    #[error("replay transition failed: {0:?}")]
    Transition(TransitionError),
    /// Metadata-only replay receipt projection failed.
    #[error("replay receipt projection failed: {0:?}")]
    Receipt(ReceiptError),
}

/// Pure deterministic consume-once replay ledger backed by `replay-ledger-core`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumeOnceReplayLedger {
    records: BTreeMap<ReplaySlotIdentity, ReplayRecord>,
    gate: GateStatus,
}

impl Default for ConsumeOnceReplayLedger {
    fn default() -> Self {
        Self::new()
    }
}

fn domain_hash_32(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0u8]);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn hd<T>(
    tag: &[u8],
    data: &[u8],
    ctor: fn([u8; 32]) -> Result<T, ReplayAdmissionError>,
) -> Result<T, ReplayGuardError> {
    ctor(domain_hash_32(tag, data)).map_err(ReplayGuardError::Admission)
}

fn build_replay_scope(
    input: ReplayConsumptionInput<'_>,
) -> Result<(ReplayScope, AttemptIdentity, OutcomeDigest), ReplayGuardError> {
    for (field, value) in [
        ("tenant", input.tenant),
        ("actor", input.actor),
        ("operation", input.operation),
        ("nonce", input.nonce),
    ] {
        if value.trim().is_empty() {
            return Err(ReplayGuardError::EmptyField { field });
        }
    }
    let scope = ReplayScope::new(ReplayScopeInput {
        tenant: hd(
            b"kiln2.replay.tenant.v1",
            input.tenant.as_bytes(),
            TenantDigest::new,
        )?,
        actor: hd(
            b"kiln2.replay.actor.v1",
            input.actor.as_bytes(),
            ActorDigest::new,
        )?,
        operation_profile: hd(
            b"kiln2.replay.operation.v1",
            input.operation.as_bytes(),
            OperationProfileDigest::new,
        )?,
        request: hd(
            b"kiln2.replay.request.v1",
            input.request_payload,
            RequestDigest::new,
        )?,
        nonce: hd(
            b"kiln2.replay.nonce.v1",
            input.nonce.as_bytes(),
            NonceDigest::new,
        )?,
        generation: AuthorityGeneration::new(input.generation)
            .map_err(ReplayGuardError::Admission)?,
        namespace: hd(
            b"kiln2.replay.namespace.v1",
            input.namespace.as_str().as_bytes(),
            LedgerNamespaceDigest::new,
        )?,
    });
    let id = scope.record_identity();
    let attempt = hd(
        b"kiln2.replay.attempt.v1",
        id.as_bytes(),
        AttemptIdentity::new,
    )?;
    let outcome = hd(
        b"kiln2.replay.outcome.v1",
        id.as_bytes(),
        OutcomeDigest::new,
    )?;
    Ok((scope, attempt, outcome))
}

impl ConsumeOnceReplayLedger {
    /// Create an empty, open consume-once replay ledger.
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            gate: GateStatus::Open,
        }
    }

    /// Return the current adapter gate status.
    pub const fn gate_status(&self) -> GateStatus {
        self.gate
    }

    /// Transition the gate to quarantined; an already quarantined gate retains its first reason.
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.gate = quarantine_gate(self.gate, reason);
    }

    /// Return the number of consumed replay slots tracked in memory.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Return `true` when no replay slots have been recorded.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Report whether a derived slot identity has already been recorded.
    pub fn contains_slot(&self, slot: ReplaySlotIdentity) -> bool {
        self.records.contains_key(&slot)
    }

    /// Enforce strict consume-once admission for `input`, returning a deterministic
    /// [`ReplayReceipt`] on first use and failing closed on duplicates or conflicts.
    pub fn consume_once(
        &mut self,
        input: ReplayConsumptionInput<'_>,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        if let GateStatus::Quarantined(reason) = self.gate {
            return Err(ReplayGuardError::Quarantined(reason));
        }

        let (scope, attempt, outcome) = build_replay_scope(input)?;
        let slot = scope.slot_identity();
        let observation = self
            .records
            .get(&slot)
            .copied()
            .map_or(SlotObservation::Empty, SlotObservation::Present);

        let reserve_cmd = match plan_consumption(scope, attempt, observation) {
            ConsumptionDecision::First { command } => command,
            ConsumptionDecision::ExactDuplicate { .. } => {
                return Err(ReplayGuardError::DuplicateConsumption);
            }
            ConsumptionDecision::Conflict => return Err(ReplayGuardError::ConflictingNonceReuse),
            ConsumptionDecision::Reserved { .. } => return Err(ReplayGuardError::AlreadyReserved),
            ConsumptionDecision::Cancelled => return Err(ReplayGuardError::PreviouslyCancelled),
            ConsumptionDecision::Uncertain => return Err(ReplayGuardError::UncertainState),
            ConsumptionDecision::StateUnavailable => {
                return Err(ReplayGuardError::StateUnavailable);
            }
        };

        let reserved = reserve_cmd.replacement();
        let commit_cmd =
            plan_commit(reserved, attempt, outcome).map_err(ReplayGuardError::Transition)?;
        let committed = commit_cmd.replacement();
        let receipt = project_receipt(
            committed,
            CommitObservation::Applied {
                version: committed.version(),
                durability: DurabilityObservation::Synchronized,
            },
        )
        .map_err(ReplayGuardError::Receipt)?;

        self.records.insert(slot, committed);
        Ok(receipt)
    }

    /// Consume a GitHub webhook delivery ID once.
    pub fn consume_webhook_delivery(
        &mut self,
        event_name: &str,
        delivery_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_once(ReplayConsumptionInput {
            namespace: ReplayNamespace::GithubWebhookDelivery,
            tenant: "github",
            actor: "webhook-ingress",
            operation: event_name,
            nonce: delivery_id,
            request_payload: payload,
            generation: REPLAY_DEFAULT_GENERATION,
        })
    }

    /// Consume a Radicle patch or COB event ID/receipt once.
    pub fn consume_radicle_event(
        &mut self,
        rid: &str,
        author_did: &str,
        event_kind: &str,
        event_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_once(ReplayConsumptionInput {
            namespace: ReplayNamespace::RadicleCobEvent,
            tenant: rid,
            actor: author_did,
            operation: event_kind,
            nonce: event_id,
            request_payload: payload,
            generation: REPLAY_DEFAULT_GENERATION,
        })
    }

    /// Consume a claim host-transfer token once under its monotonic fence generation.
    pub fn consume_claim_transfer_token(
        &mut self,
        claim_id: &str,
        holder_host: &str,
        transfer_token: &str,
        fence_generation: u64,
        destination_host: &str,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_once(ReplayConsumptionInput {
            namespace: ReplayNamespace::ClaimTransferToken,
            tenant: claim_id,
            actor: holder_host,
            operation: "claim.transfer_host",
            nonce: transfer_token,
            request_payload: destination_host.as_bytes(),
            generation: fence_generation,
        })
    }
}

/// Pure `#![no_std]` namespace-scoped consume-once replay guard backed by `replay-ledger-core`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedReplayGuard<M = ()> {
    namespace: ReplayNamespace,
    ledger: ConsumeOnceReplayLedger,
    last_receipt: Option<ReplayReceipt>,
    _marker: PhantomData<M>,
}

impl ScopedReplayGuard {
    /// Create a fresh, open replay guard bound to `namespace`.
    pub const fn new(namespace: ReplayNamespace) -> Self {
        Self::new_scoped(namespace)
    }
}

impl<M> ScopedReplayGuard<M> {
    /// Create a fresh, open marker-scoped replay guard bound to `namespace`.
    pub const fn new_scoped(namespace: ReplayNamespace) -> Self {
        Self {
            namespace,
            ledger: ConsumeOnceReplayLedger::new(),
            last_receipt: None,
            _marker: PhantomData,
        }
    }

    /// Return the fixed [`ReplayNamespace`] enforced by this guard.
    pub const fn namespace(&self) -> ReplayNamespace {
        self.namespace
    }

    /// Enforce strict consume-once admission within this guard's namespace.
    pub fn record(
        &mut self,
        tenant: &str,
        actor: &str,
        operation: &str,
        nonce: &str,
        request_payload: &[u8],
        generation: u64,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        let receipt = self.ledger.consume_once(ReplayConsumptionInput {
            namespace: self.namespace,
            tenant,
            actor,
            operation,
            nonce,
            request_payload,
            generation,
        })?;
        if receipt.state != ReplayStateClass::Committed {
            return Err(ReplayGuardError::UncertainState);
        }
        self.last_receipt = Some(receipt);
        Ok(receipt)
    }

    /// Return the number of unique replay slots admitted so far.
    pub fn consumed_count(&self) -> usize {
        self.ledger.len()
    }

    /// Return `true` when no replay slots have been admitted.
    pub fn is_empty(&self) -> bool {
        self.ledger.is_empty()
    }

    /// Return the most recent [`ReplayReceipt`] recorded by this guard.
    pub const fn last_receipt(&self) -> Option<ReplayReceipt> {
        self.last_receipt
    }

    /// Quarantine the underlying replay ledger so all subsequent admissions fail closed.
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.ledger.quarantine(reason);
    }
}

/// Declare a marker-scoped replay guard newtype delegating bookkeeping to [`ScopedReplayGuard`].
#[macro_export]
macro_rules! define_scoped_replay_guard {
    ($(#[$meta:meta])* $vis:vis struct $name:ident ($domain:ident, $ns:expr);) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        $vis struct $domain;

        $(#[$meta])*
        #[derive(Clone, Debug, Eq, PartialEq)]
        $vis struct $name($crate::ScopedReplayGuard<$domain>);

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl ::core::ops::Deref for $name {
            type Target = $crate::ScopedReplayGuard<$domain>;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl ::core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl $name {
            /// Create a fresh, open replay guard bound to its fixed namespace.
            pub const fn new() -> Self {
                Self($crate::ScopedReplayGuard::new_scoped($ns))
            }
        }
    };
}

/// Fail-closed error surface for [`RevocationPolicyGuard`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RevocationGuardError {
    /// Required revocation label or credential identifier was empty.
    #[error("revocation field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    /// `revocation-view-core` rejected snapshot or digest admission.
    #[error("revocation admission failed: {0:?}")]
    Admission(RevocationAdmissionError),
    /// Revocation snapshot failed currentness policy (stale, expired, partial, or unverified).
    #[error("revocation snapshot failed currentness policy: {0:?}")]
    SnapshotNotCurrent(CurrentnessDecision),
    /// Credential identifier is explicitly revoked in the current snapshot.
    #[error("credential is revoked")]
    CredentialRevoked,
}

/// Pure fail-closed revocation currentness and lookup policy guard backed by
/// `revocation-view-core`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationPolicyGuard {
    source: SourceDigest,
    minimum_generation: SourceGeneration,
}

impl RevocationPolicyGuard {
    /// Construct a policy guard from already-admitted `revocation-view-core` primitives.
    pub const fn new(source: SourceDigest, minimum_generation: SourceGeneration) -> Self {
        Self {
            source,
            minimum_generation,
        }
    }

    /// Construct a policy guard from a non-empty source label and minimum generation (`>= 1`).
    pub fn for_source_label(
        source_label: &str,
        minimum_generation: u64,
    ) -> Result<Self, RevocationGuardError> {
        if source_label.trim().is_empty() {
            return Err(RevocationGuardError::EmptyField {
                field: "source_label",
            });
        }
        let source = SourceDigest::new(domain_hash_32(
            b"kiln2.revocation.source.v1",
            source_label.as_bytes(),
        ))
        .map_err(RevocationGuardError::Admission)?;
        let minimum_generation =
            SourceGeneration::new(minimum_generation).map_err(RevocationGuardError::Admission)?;
        Ok(Self {
            source,
            minimum_generation,
        })
    }

    /// Derive a canonical [`RevocationEntryDigest`] from a non-empty credential identifier.
    pub fn derive_entry_digest(
        credential_id: &str,
    ) -> Result<RevocationEntryDigest, RevocationGuardError> {
        if credential_id.trim().is_empty() {
            return Err(RevocationGuardError::EmptyField {
                field: "credential_id",
            });
        }
        RevocationEntryDigest::new(domain_hash_32(
            b"kiln2.revocation.entry.v1",
            credential_id.as_bytes(),
        ))
        .map_err(RevocationGuardError::Admission)
    }

    /// Admit and canonicalize a raw [`SnapshotInput`] via `revocation-view-core`.
    pub fn admit_snapshot(
        input: SnapshotInput,
    ) -> Result<RevocationSnapshot, RevocationGuardError> {
        RevocationSnapshot::admit(input).map_err(RevocationGuardError::Admission)
    }

    /// Return the required revocation source digest.
    pub const fn source(&self) -> SourceDigest {
        self.source
    }

    /// Return the oldest admitted source generation.
    pub const fn minimum_generation(&self) -> SourceGeneration {
        self.minimum_generation
    }

    /// Build a [`CurrentnessRequirement`] at an explicit caller-supplied Unix timestamp.
    pub const fn requirement_at(&self, current_time: UnixTime) -> CurrentnessRequirement {
        CurrentnessRequirement {
            source: self.source,
            minimum_generation: self.minimum_generation,
            current_time,
        }
    }

    /// Verify that `snapshot` satisfies source, generation, effective-window, completeness,
    /// and authenticity currentness requirements at `current_time`.
    pub fn verify_currentness(
        &self,
        snapshot: &RevocationSnapshot,
        current_time: UnixTime,
    ) -> Result<(), RevocationGuardError> {
        match evaluate_currentness(snapshot, self.requirement_at(current_time)) {
            CurrentnessDecision::Admitted => Ok(()),
            decision => Err(RevocationGuardError::SnapshotNotCurrent(decision)),
        }
    }

    /// Fail closed if `snapshot` is not current or if `identifier` is revoked.
    pub fn admit_credential_digest(
        &self,
        snapshot: &RevocationSnapshot,
        current_time: UnixTime,
        identifier: RevocationEntryDigest,
    ) -> Result<(), RevocationGuardError> {
        match lookup(snapshot, self.requirement_at(current_time), identifier) {
            LookupDecision::NotRevoked => Ok(()),
            LookupDecision::Revoked => Err(RevocationGuardError::CredentialRevoked),
            LookupDecision::Unknown(reason) => {
                Err(RevocationGuardError::SnapshotNotCurrent(reason))
            }
        }
    }

    /// Fail closed if `snapshot` is not current or if `credential_id` is revoked.
    pub fn admit_credential_id(
        &self,
        snapshot: &RevocationSnapshot,
        current_time: UnixTime,
        credential_id: &str,
    ) -> Result<(), RevocationGuardError> {
        let digest = Self::derive_entry_digest(credential_id)?;
        self.admit_credential_digest(snapshot, current_time, digest)
    }
}

/// Fail-closed error surface for host-control label and topology target admission.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum HostControlAdmissionError {
    /// Label or field failed `host-control-core` adapter contract validation.
    #[error("host-control adapter contract rejected field: {0}")]
    Contract(AdapterContractError),
    /// Host selector or topology descriptor failed `host-control-core` validation.
    #[error("host-control topology admission failed: {0:?}")]
    HostControl(HostControlError),
    /// Label contained ASCII control characters or tripped `secret-screen-core`.
    #[error("host-control label rejected: {reason}")]
    UnsafeLabel { reason: &'static str },
}

/// Borrowed descriptor for admitting one host-control topology target and operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostControlTargetDescriptor<'a> {
    /// Target host identity.
    pub host_id: &'a str,
    /// Target host resource identity.
    pub resource_id: &'a str,
    /// Target resource kind label (`workspace`, `tab`, `pane`, or `agent`).
    pub kind: &'a str,
    /// Selector lifetime (`live` or `durable`).
    pub lifetime: &'a str,
    /// Observed topology revision.
    pub revision: u64,
    /// Requested host-control operation (`focus`, `rename`, `close`, `read`, `send`, etc.).
    pub operation: &'a str,
    /// Optional target label (validated and checked for rename collisions).
    pub label: Option<&'a str>,
}

/// Admitted host-control selector, command, and optional sanitized label.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedHostControlTarget {
    /// Validated `host-control-core` selector.
    pub selector: HostSelector,
    /// Validated `host-control-core` topology command.
    pub command: TopologyCommand,
    /// Normalized, secret-screened target label when supplied.
    pub label: Option<String>,
}

/// Admit and normalize a host-control label via `host-control-core` and `secret-screen-core`.
pub fn admit_host_control_label(label: &str) -> Result<String, HostControlAdmissionError> {
    let normalized = normalized_adapter_field(HOST_LABEL_FIELD, label)
        .map_err(HostControlAdmissionError::Contract)?;
    if normalized.chars().any(is_control_or_nul) {
        return Err(HostControlAdmissionError::UnsafeLabel {
            reason: "contains forbidden control characters",
        });
    }
    if secret_screen_core::is_secret_value(&normalized) {
        return Err(HostControlAdmissionError::UnsafeLabel {
            reason: "tripped secret-screen hygiene policy",
        });
    }
    Ok(normalized)
}

/// Validate a `host-control-core` topology snapshot from a borrowed draft.
pub fn admit_host_topology_snapshot(
    draft: HostTopologySnapshotDraft<'_>,
) -> Result<HostTopologySnapshot, HostControlAdmissionError> {
    HostTopologySnapshot::validate(draft).map_err(HostControlAdmissionError::HostControl)
}

/// Validate a host-control target descriptor and operation against an admitted topology snapshot.
pub fn admit_host_control_target(
    snapshot: &HostTopologySnapshot,
    descriptor: HostControlTargetDescriptor<'_>,
) -> Result<AdmittedHostControlTarget, HostControlAdmissionError> {
    let selector = HostSelector::validate(HostSelectorDraft {
        host_id: descriptor.host_id,
        resource_id: descriptor.resource_id,
        kind: descriptor.kind,
        lifetime: descriptor.lifetime,
        revision: descriptor.revision,
    })
    .map_err(HostControlAdmissionError::HostControl)?;

    let label = match descriptor.label {
        Some(raw) => Some(admit_host_control_label(raw)?),
        None => None,
    };

    let command = TopologyCommand::validate(
        snapshot,
        TopologyCommandDraft {
            operation: descriptor.operation,
            selector: Some(&selector),
            label: label.as_deref(),
        },
    )
    .map_err(HostControlAdmissionError::HostControl)?;

    Ok(AdmittedHostControlTarget {
        selector,
        command,
        label,
    })
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use replay_ledger_core::{ReplayStateClass, validate_receipt_labels};
    use revocation_view_core::{AuthenticityObservation, CompletenessObservation, EntryLimit};

    use super::*;

    fn sample_snapshot(
        guard: &RevocationPolicyGuard,
        generation: u64,
        revoked_ids: &[&str],
        completeness: CompletenessObservation,
        authenticity: AuthenticityObservation,
    ) -> Result<RevocationSnapshot, RevocationGuardError> {
        let mut entries = alloc::vec::Vec::new();
        for id in revoked_ids {
            entries.push(RevocationPolicyGuard::derive_entry_digest(id)?);
        }
        RevocationPolicyGuard::admit_snapshot(SnapshotInput {
            source: Some(guard.source()),
            generation: Some(
                SourceGeneration::new(generation).map_err(RevocationGuardError::Admission)?,
            ),
            observed_at: UnixTime::from_seconds(1_000),
            effective_from: UnixTime::from_seconds(1_000),
            expires_at: UnixTime::from_seconds(2_000),
            completeness,
            authenticity,
            entries,
            entry_limit: EntryLimit::new(64).map_err(RevocationGuardError::Admission)?,
        })
    }

    fn sample_host_snapshot() -> Result<HostTopologySnapshot, HostControlAdmissionError> {
        let selector = HostSelector::validate(HostSelectorDraft {
            host_id: "host-alpha",
            resource_id: "pane-7",
            kind: "pane",
            lifetime: "live",
            revision: 5,
        })
        .map_err(HostControlAdmissionError::HostControl)?;
        admit_host_topology_snapshot(HostTopologySnapshotDraft {
            host_id: "host-alpha",
            revision: 5,
            selectors: &[selector],
            labels: &["existing-label"],
            supported_operations: &["focus", "rename"],
        })
    }

    #[test]
    fn replay_ledger_accepts_first_and_rejects_duplicate_or_conflict()
    -> Result<(), ReplayGuardError> {
        let mut ledger = ConsumeOnceReplayLedger::new();
        let receipt = ledger.consume_webhook_delivery("pull_request", "deliv-100", b"payload-a")?;
        assert_eq!(receipt.state, ReplayStateClass::Committed);
        assert_eq!(receipt.version.get(), 2);
        assert_eq!(ledger.len(), 1);
        assert!(validate_receipt_labels(&["record_identity", "version"]).is_ok());

        assert_eq!(
            ledger.consume_webhook_delivery("pull_request", "deliv-100", b"payload-a"),
            Err(ReplayGuardError::DuplicateConsumption)
        );
        assert_eq!(
            ledger.consume_webhook_delivery("pull_request", "deliv-100", b"payload-b"),
            Err(ReplayGuardError::ConflictingNonceReuse)
        );
        Ok(())
    }

    #[test]
    fn replay_ledger_isolates_radicle_and_claim_transfer_namespaces() -> Result<(), ReplayGuardError>
    {
        let mut ledger = ConsumeOnceReplayLedger::new();
        let rad_receipt = ledger.consume_radicle_event(
            "rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5",
            "did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT",
            "cob",
            "evt-9001",
            b"cob-body",
        )?;
        assert_eq!(rad_receipt.state, ReplayStateClass::Committed);
        assert_eq!(
            ledger.consume_radicle_event(
                "rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5",
                "did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT",
                "cob",
                "evt-9001",
                b"cob-body",
            ),
            Err(ReplayGuardError::DuplicateConsumption)
        );

        let transfer_receipt = ledger.consume_claim_transfer_token(
            "claim-1",
            "host-alpha",
            "xfer-tok-1",
            3,
            "host-beta",
        )?;
        assert_eq!(transfer_receipt.state, ReplayStateClass::Committed);
        assert_eq!(
            ledger.consume_claim_transfer_token(
                "claim-1",
                "host-alpha",
                "xfer-tok-1",
                3,
                "host-beta",
            ),
            Err(ReplayGuardError::DuplicateConsumption)
        );
        Ok(())
    }

    #[test]
    fn replay_ledger_fails_closed_on_invalid_input_and_quarantine() {
        let mut ledger = ConsumeOnceReplayLedger::new();
        assert_eq!(
            ledger.consume_webhook_delivery("pull_request", "   ", b"body"),
            Err(ReplayGuardError::EmptyField { field: "nonce" })
        );
        assert_eq!(
            ledger.consume_claim_transfer_token("claim-1", "host-a", "tok-1", 0, "host-b"),
            Err(ReplayGuardError::Admission(
                ReplayAdmissionError::MissingGeneration
            ))
        );

        ledger.quarantine(QuarantineReason::CorruptRecord);
        assert_eq!(
            ledger.gate_status(),
            GateStatus::Quarantined(QuarantineReason::CorruptRecord)
        );
        assert_eq!(
            ledger.consume_webhook_delivery("pull_request", "deliv-2", b"body"),
            Err(ReplayGuardError::Quarantined(
                QuarantineReason::CorruptRecord
            ))
        );
    }

    #[test]
    fn scoped_replay_guard_enforces_namespace_and_quarantine() -> Result<(), ReplayGuardError> {
        let mut guard = ScopedReplayGuard::new(ReplayNamespace::GithubWebhookDelivery);
        assert_eq!(guard.namespace(), ReplayNamespace::GithubWebhookDelivery);
        assert!(guard.is_empty());
        assert_eq!(guard.last_receipt(), None);

        let receipt = guard.record("github", "webhook", "pull_request", "n-1", b"body", 1)?;
        assert_eq!(guard.consumed_count(), 1);
        assert_eq!(guard.last_receipt(), Some(receipt));
        assert_eq!(
            guard.record("github", "webhook", "pull_request", "n-1", b"body", 1),
            Err(ReplayGuardError::DuplicateConsumption)
        );
        guard.quarantine(QuarantineReason::CorruptRecord);
        assert_eq!(
            guard.record("github", "webhook", "pull_request", "n-2", b"body", 1),
            Err(ReplayGuardError::Quarantined(
                QuarantineReason::CorruptRecord
            ))
        );
        Ok(())
    }

    #[test]
    fn revocation_guard_admits_current_non_revoked_and_rejects_revoked()
    -> Result<(), RevocationGuardError> {
        let guard = RevocationPolicyGuard::for_source_label("kiln2-ca", 2)?;
        let snapshot = sample_snapshot(
            &guard,
            2,
            &["cred-revoked-1"],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        let now = UnixTime::from_seconds(1_500);

        guard.verify_currentness(&snapshot, now)?;
        guard.admit_credential_id(&snapshot, now, "cred-valid-9")?;
        assert_eq!(
            guard.admit_credential_id(&snapshot, now, "cred-revoked-1"),
            Err(RevocationGuardError::CredentialRevoked)
        );
        Ok(())
    }

    #[test]
    fn revocation_guard_fails_closed_on_stale_partial_or_unverified_snapshot()
    -> Result<(), RevocationGuardError> {
        let guard = RevocationPolicyGuard::for_source_label("kiln2-ca", 3)?;
        let current = sample_snapshot(
            &guard,
            3,
            &[],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            guard.admit_credential_id(&current, UnixTime::from_seconds(2_001), "cred-1"),
            Err(RevocationGuardError::SnapshotNotCurrent(
                CurrentnessDecision::Expired
            ))
        );
        assert_eq!(
            guard.admit_credential_id(&current, UnixTime::from_seconds(999), "cred-1"),
            Err(RevocationGuardError::SnapshotNotCurrent(
                CurrentnessDecision::NotYetEffective
            ))
        );

        let old_gen = sample_snapshot(
            &guard,
            2,
            &[],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            guard.admit_credential_id(&old_gen, UnixTime::from_seconds(1_500), "cred-1"),
            Err(RevocationGuardError::SnapshotNotCurrent(
                CurrentnessDecision::GenerationTooOld
            ))
        );

        let partial = sample_snapshot(
            &guard,
            3,
            &[],
            CompletenessObservation::Partial,
            AuthenticityObservation::Verified,
        )?;
        assert_eq!(
            guard.admit_credential_id(&partial, UnixTime::from_seconds(1_500), "cred-1"),
            Err(RevocationGuardError::SnapshotNotCurrent(
                CurrentnessDecision::Incomplete
            ))
        );

        let unverified = sample_snapshot(
            &guard,
            3,
            &[],
            CompletenessObservation::Complete,
            AuthenticityObservation::Unverified,
        )?;
        assert_eq!(
            guard.admit_credential_id(&unverified, UnixTime::from_seconds(1_500), "cred-1"),
            Err(RevocationGuardError::SnapshotNotCurrent(
                CurrentnessDecision::Unauthenticated
            ))
        );
        Ok(())
    }

    #[test]
    fn host_control_label_admission_trims_valid_and_rejects_unsafe()
    -> Result<(), HostControlAdmissionError> {
        assert_eq!(
            admit_host_control_label("  build-pane-1  ")?,
            "build-pane-1"
        );
        assert!(matches!(
            admit_host_control_label("   "),
            Err(HostControlAdmissionError::Contract(
                AdapterContractError::EmptyField { .. }
            ))
        ));
        assert!(matches!(
            admit_host_control_label("bad\0label"),
            Err(HostControlAdmissionError::Contract(
                AdapterContractError::NulCharacter { .. }
            ))
        ));
        let secret_like = format!("{}{}", "ghp_", "Ab12Cd34Ef56".repeat(3));
        assert_eq!(
            admit_host_control_label(&secret_like),
            Err(HostControlAdmissionError::UnsafeLabel {
                reason: "tripped secret-screen hygiene policy",
            })
        );
        Ok(())
    }

    #[test]
    fn host_control_target_admission_enforces_snapshot_invariants()
    -> Result<(), HostControlAdmissionError> {
        let snapshot = sample_host_snapshot()?;
        let admitted = admit_host_control_target(
            &snapshot,
            HostControlTargetDescriptor {
                host_id: "host-alpha",
                resource_id: "pane-7",
                kind: "pane",
                lifetime: "live",
                revision: 5,
                operation: "rename",
                label: Some("  fresh-label "),
            },
        )?;
        assert_eq!(admitted.label.as_deref(), Some("fresh-label"));
        assert_eq!(admitted.selector.resource_id(), "pane-7");

        let stale = admit_host_control_target(
            &snapshot,
            HostControlTargetDescriptor {
                host_id: "host-alpha",
                resource_id: "pane-7",
                kind: "pane",
                lifetime: "live",
                revision: 4,
                operation: "focus",
                label: None,
            },
        );
        assert_eq!(
            stale,
            Err(HostControlAdmissionError::HostControl(
                HostControlError::StaleSelector
            ))
        );

        let dup_label = admit_host_control_target(
            &snapshot,
            HostControlTargetDescriptor {
                host_id: "host-alpha",
                resource_id: "pane-7",
                kind: "pane",
                lifetime: "live",
                revision: 5,
                operation: "rename",
                label: Some("existing-label"),
            },
        );
        assert_eq!(
            dup_label,
            Err(HostControlAdmissionError::HostControl(
                HostControlError::DuplicateLabel
            ))
        );
        Ok(())
    }
}
