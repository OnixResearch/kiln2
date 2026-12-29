//! Pure `#![no_std]` authority wrappers over `replay-ledger-core`, `revocation-view-core`,
//! `host-control-core`, and `molten-vault-core` (`SecretCatalog`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::marker::PhantomData;

use host_control_core::validation::{FieldName, normalized_adapter_field};
use host_control_core::{
    AdapterContractError, HostControlError, HostSelector, HostSelectorDraft, HostTopologySnapshot,
    HostTopologySnapshotDraft, TopologyCommand, TopologyCommandDraft,
};
pub use molten_vault_core::{
    AuthorizedFetch, MachineRevocation, PrincipalRevocation, PutSecretInput, RotationNotification,
    SecretAcl, SecretCatalog, SecretError, SecretId, SecretMetadata, SecretPlaintext, SecretScope,
    VaultRevealReceipt,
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

use crate::capabilities::{domain_hash_parts, is_control_or_nul};

const REPLAY_DEFAULT_GENERATION: u64 = 1;
const HOST_LABEL_FIELD: FieldName = FieldName::new("host_label");

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayNamespace {
    GithubWebhookDelivery,
    RadicleCobEvent,
    ClaimTransferToken,
}
impl ReplayNamespace {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubWebhookDelivery => "kiln2.replay.github_webhook_delivery.v1",
            Self::RadicleCobEvent => "kiln2.replay.radicle_cob_event.v1",
            Self::ClaimTransferToken => "kiln2.replay.claim_transfer_token.v1",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayConsumptionInput<'a> {
    pub namespace: ReplayNamespace,
    pub tenant: &'a str,
    pub actor: &'a str,
    pub operation: &'a str,
    pub nonce: &'a str,
    pub request_payload: &'a [u8],
    pub generation: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ReplayGuardError {
    #[error("replay scope field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("replay scope admission failed: {0:?}")]
    Admission(ReplayAdmissionError),
    #[error("replay ledger is quarantined: {0:?}")]
    Quarantined(QuarantineReason),
    #[error("duplicate replay consumption rejected")]
    DuplicateConsumption,
    #[error("conflicting replay nonce reuse rejected")]
    ConflictingNonceReuse,
    #[error("replay slot is already reserved")]
    AlreadyReserved,
    #[error("replay slot was previously cancelled")]
    PreviouslyCancelled,
    #[error("replay slot is uncertain and requires reconciliation")]
    UncertainState,
    #[error("replay slot state unavailable")]
    StateUnavailable,
    #[error("replay transition failed: {0:?}")]
    Transition(TransitionError),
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
fn rhd<T>(
    sub: &[u8],
    data: &[u8],
    ctor: fn([u8; 32]) -> Result<T, ReplayAdmissionError>,
) -> Result<T, ReplayGuardError> {
    let digest = domain_hash_parts(&[b"kiln2.replay.", sub, b".v1\0", data]);
    ctor(digest).map_err(ReplayGuardError::Admission)
}
fn build_replay_scope(
    i: ReplayConsumptionInput<'_>,
) -> Result<(ReplayScope, AttemptIdentity, OutcomeDigest), ReplayGuardError> {
    for (field, val) in [
        ("tenant", i.tenant),
        ("actor", i.actor),
        ("operation", i.operation),
        ("nonce", i.nonce),
    ] {
        if val.trim().is_empty() {
            return Err(ReplayGuardError::EmptyField { field });
        }
    }
    let scope = ReplayScope::new(ReplayScopeInput {
        tenant: rhd(b"tenant", i.tenant.as_bytes(), TenantDigest::new)?,
        actor: rhd(b"actor", i.actor.as_bytes(), ActorDigest::new)?,
        operation_profile: rhd(
            b"operation",
            i.operation.as_bytes(),
            OperationProfileDigest::new,
        )?,
        request: rhd(b"request", i.request_payload, RequestDigest::new)?,
        nonce: rhd(b"nonce", i.nonce.as_bytes(), NonceDigest::new)?,
        generation: AuthorityGeneration::new(i.generation).map_err(ReplayGuardError::Admission)?,
        namespace: rhd(
            b"namespace",
            i.namespace.as_str().as_bytes(),
            LedgerNamespaceDigest::new,
        )?,
    });
    let id = scope.record_identity();
    Ok((
        scope,
        rhd(b"attempt", id.as_bytes(), AttemptIdentity::new)?,
        rhd(b"outcome", id.as_bytes(), OutcomeDigest::new)?,
    ))
}
impl ConsumeOnceReplayLedger {
    pub const fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            gate: GateStatus::Open,
        }
    }
    pub const fn gate_status(&self) -> GateStatus {
        self.gate
    }
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.gate = quarantine_gate(self.gate, reason);
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn contains_slot(&self, slot: ReplaySlotIdentity) -> bool {
        self.records.contains_key(&slot)
    }
    pub fn consume_once(
        &mut self,
        input: ReplayConsumptionInput<'_>,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        use ConsumptionDecision as D;
        use ReplayGuardError as E;
        if let GateStatus::Quarantined(reason) = self.gate {
            return Err(E::Quarantined(reason));
        }
        let (scope, attempt, outcome) = build_replay_scope(input)?;
        let slot = scope.slot_identity();
        let obs = self
            .records
            .get(&slot)
            .copied()
            .map_or(SlotObservation::Empty, SlotObservation::Present);
        let cmd = match plan_consumption(scope, attempt, obs) {
            D::First { command } => command,
            D::ExactDuplicate { .. } => return Err(E::DuplicateConsumption),
            D::Conflict => return Err(E::ConflictingNonceReuse),
            D::Reserved { .. } => return Err(E::AlreadyReserved),
            D::Cancelled => return Err(E::PreviouslyCancelled),
            D::Uncertain => return Err(E::UncertainState),
            D::StateUnavailable => return Err(E::StateUnavailable),
        };
        let committed = plan_commit(cmd.replacement(), attempt, outcome)
            .map_err(E::Transition)?
            .replacement();
        let applied = CommitObservation::Applied {
            version: committed.version(),
            durability: DurabilityObservation::Synchronized,
        };
        let receipt = project_receipt(committed, applied).map_err(E::Receipt)?;
        self.records.insert(slot, committed);
        Ok(receipt)
    }
    fn consume_fields(
        &mut self,
        namespace: ReplayNamespace,
        (tenant, actor, operation): (&str, &str, &str),
        nonce: &str,
        request_payload: &[u8],
        generation: u64,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_once(ReplayConsumptionInput {
            namespace,
            tenant,
            actor,
            operation,
            nonce,
            request_payload,
            generation,
        })
    }
    pub fn consume_webhook_delivery(
        &mut self,
        event_name: &str,
        delivery_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_fields(
            ReplayNamespace::GithubWebhookDelivery,
            ("github", "webhook-ingress", event_name),
            delivery_id,
            payload,
            REPLAY_DEFAULT_GENERATION,
        )
    }
    pub fn consume_radicle_event(
        &mut self,
        rid: &str,
        author_did: &str,
        event_kind: &str,
        event_id: &str,
        payload: &[u8],
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_fields(
            ReplayNamespace::RadicleCobEvent,
            (rid, author_did, event_kind),
            event_id,
            payload,
            REPLAY_DEFAULT_GENERATION,
        )
    }
    pub fn consume_claim_transfer_token(
        &mut self,
        claim_id: &str,
        holder_host: &str,
        transfer_token: &str,
        fence_generation: u64,
        destination_host: &str,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        self.consume_fields(
            ReplayNamespace::ClaimTransferToken,
            (claim_id, holder_host, "claim.transfer_host"),
            transfer_token,
            destination_host.as_bytes(),
            fence_generation,
        )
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
    pub const fn new(namespace: ReplayNamespace) -> Self {
        Self::new_scoped(namespace)
    }
}
impl<M> ScopedReplayGuard<M> {
    pub const fn new_scoped(namespace: ReplayNamespace) -> Self {
        Self {
            namespace,
            ledger: ConsumeOnceReplayLedger::new(),
            last_receipt: None,
            _marker: PhantomData,
        }
    }
    pub const fn namespace(&self) -> ReplayNamespace {
        self.namespace
    }
    pub fn record(
        &mut self,
        tenant: &str,
        actor: &str,
        operation: &str,
        nonce: &str,
        request_payload: &[u8],
        generation: u64,
    ) -> Result<ReplayReceipt, ReplayGuardError> {
        let r = self.ledger.consume_fields(
            self.namespace,
            (tenant, actor, operation),
            nonce,
            request_payload,
            generation,
        )?;
        if r.state != ReplayStateClass::Committed {
            return Err(ReplayGuardError::UncertainState);
        }
        self.last_receipt = Some(r);
        Ok(r)
    }
    pub fn consumed_count(&self) -> usize {
        self.ledger.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ledger.is_empty()
    }
    pub const fn last_receipt(&self) -> Option<ReplayReceipt> {
        self.last_receipt
    }
    pub fn quarantine(&mut self, reason: QuarantineReason) {
        self.ledger.quarantine(reason);
    }
}
#[macro_export]
macro_rules! define_scoped_replay_guard {
    ($(#[$meta:meta])* $vis:vis struct $name:ident ($domain:ident, $ns:expr);) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)] $vis struct $domain;
        $(#[$meta])* #[derive(Clone, Debug, Eq, PartialEq)]
        $vis struct $name($crate::ScopedReplayGuard<$domain>);
        impl Default for $name { fn default() -> Self { Self::new() } }
        impl ::core::ops::Deref for $name {
            type Target = $crate::ScopedReplayGuard<$domain>;
            fn deref(&self) -> &Self::Target { &self.0 }
        }
        impl ::core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
        }
        impl $name {
            pub const fn new() -> Self { Self($crate::ScopedReplayGuard::new_scoped($ns)) }
        }
    };
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum RevocationGuardError {
    #[error("revocation field '{field}' must not be empty")]
    EmptyField { field: &'static str },
    #[error("revocation admission failed: {0:?}")]
    Admission(RevocationAdmissionError),
    #[error("revocation snapshot failed currentness policy: {0:?}")]
    SnapshotNotCurrent(CurrentnessDecision),
    #[error("credential is revoked")]
    CredentialRevoked,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationPolicyGuard {
    source: SourceDigest,
    minimum_generation: SourceGeneration,
}
impl RevocationPolicyGuard {
    pub const fn new(source: SourceDigest, minimum_generation: SourceGeneration) -> Self {
        Self {
            source,
            minimum_generation,
        }
    }
    pub fn for_source_label(label: &str, min_gen: u64) -> Result<Self, RevocationGuardError> {
        use RevocationGuardError as E;
        if label.trim().is_empty() {
            return Err(E::EmptyField {
                field: "source_label",
            });
        }
        let d = domain_hash_parts(&[b"kiln2.revocation.source.v1\0", label.as_bytes()]);
        Ok(Self {
            source: SourceDigest::new(d).map_err(E::Admission)?,
            minimum_generation: SourceGeneration::new(min_gen).map_err(E::Admission)?,
        })
    }
    pub fn derive_entry_digest(id: &str) -> Result<RevocationEntryDigest, RevocationGuardError> {
        use RevocationGuardError as E;
        if id.trim().is_empty() {
            return Err(E::EmptyField {
                field: "credential_id",
            });
        }
        let d = domain_hash_parts(&[b"kiln2.revocation.entry.v1\0", id.as_bytes()]);
        RevocationEntryDigest::new(d).map_err(E::Admission)
    }
    pub fn admit_snapshot(
        input: SnapshotInput,
    ) -> Result<RevocationSnapshot, RevocationGuardError> {
        RevocationSnapshot::admit(input).map_err(RevocationGuardError::Admission)
    }
    pub const fn source(&self) -> SourceDigest {
        self.source
    }
    pub const fn minimum_generation(&self) -> SourceGeneration {
        self.minimum_generation
    }
    pub const fn requirement_at(&self, current_time: UnixTime) -> CurrentnessRequirement {
        CurrentnessRequirement {
            source: self.source,
            minimum_generation: self.minimum_generation,
            current_time,
        }
    }
    pub fn verify_currentness(
        &self,
        snap: &RevocationSnapshot,
        now: UnixTime,
    ) -> Result<(), RevocationGuardError> {
        match evaluate_currentness(snap, self.requirement_at(now)) {
            CurrentnessDecision::Admitted => Ok(()),
            decision => Err(RevocationGuardError::SnapshotNotCurrent(decision)),
        }
    }
    pub fn admit_credential_digest(
        &self,
        snap: &RevocationSnapshot,
        now: UnixTime,
        id: RevocationEntryDigest,
    ) -> Result<(), RevocationGuardError> {
        match lookup(snap, self.requirement_at(now), id) {
            LookupDecision::NotRevoked => Ok(()),
            LookupDecision::Revoked => Err(RevocationGuardError::CredentialRevoked),
            LookupDecision::Unknown(r) => Err(RevocationGuardError::SnapshotNotCurrent(r)),
        }
    }
    pub fn admit_credential_id(
        &self,
        snap: &RevocationSnapshot,
        now: UnixTime,
        id: &str,
    ) -> Result<(), RevocationGuardError> {
        self.admit_credential_digest(snap, now, Self::derive_entry_digest(id)?)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum VaultGuardError {
    #[error("vault revocation check failed: {0}")]
    Revocation(#[from] RevocationGuardError),
    #[error("vault catalog rejected request: {0}")]
    Vault(SecretError),
}
/// Pure `#![no_std]` zero-plaintext secret-lease and revocation guard over `molten-vault-core`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAuthorityGuard {
    catalog: SecretCatalog,
}
impl VaultAuthorityGuard {
    pub const fn new() -> Self {
        Self {
            catalog: SecretCatalog::new(),
        }
    }
    pub const fn catalog(&self) -> &SecretCatalog {
        &self.catalog
    }
    pub fn put_or_rotate(
        &mut self,
        input: PutSecretInput<'_>,
    ) -> Result<RotationNotification, VaultGuardError> {
        self.catalog
            .put_or_rotate(input)
            .map_err(VaultGuardError::Vault)
    }
    pub fn revoke_principal(
        &mut self,
        principal: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<MachineRevocation, VaultGuardError> {
        self.catalog
            .revoke_machine(principal, actor, reason, now_ms)
            .map_err(VaultGuardError::Vault)
    }
    pub fn is_principal_revoked(&self, principal: &str) -> bool {
        self.catalog.is_machine_revoked(principal)
    }
    pub fn list_metadata(&self) -> Vec<SecretMetadata> {
        self.catalog.list_metadata()
    }
    // r[impl kiln2.domain_authority.aspen_vault_and_evidence_proof_delegation]
    pub fn admit_secret_lease(
        &mut self,
        id: &SecretId,
        principal: &str,
        unit: &str,
        revocation_guard: &RevocationPolicyGuard,
        snapshot: &RevocationSnapshot,
        now_ms: u64,
    ) -> Result<AuthorizedFetch, VaultGuardError> {
        revocation_guard.admit_credential_id(
            snapshot,
            UnixTime::from_seconds(now_ms / 1_000),
            principal,
        )?;
        self.catalog
            .authorize_fetch(id, principal, unit, now_ms)
            .map_err(VaultGuardError::Vault)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum HostControlAdmissionError {
    #[error("host-control adapter contract rejected field: {0}")]
    Contract(AdapterContractError),
    #[error("host-control topology admission failed: {0:?}")]
    HostControl(HostControlError),
    #[error("host-control label rejected: {reason}")]
    UnsafeLabel { reason: &'static str },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostControlTargetDescriptor<'a> {
    pub host_id: &'a str,
    pub resource_id: &'a str,
    pub kind: &'a str,
    pub lifetime: &'a str,
    pub revision: u64,
    pub operation: &'a str,
    pub label: Option<&'a str>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmittedHostControlTarget {
    pub selector: HostSelector,
    pub command: TopologyCommand,
    pub label: Option<String>,
}
pub fn admit_host_control_label(label: &str) -> Result<String, HostControlAdmissionError> {
    use HostControlAdmissionError as E;
    let normalized = normalized_adapter_field(HOST_LABEL_FIELD, label).map_err(E::Contract)?;
    if normalized.chars().any(is_control_or_nul) {
        return Err(E::UnsafeLabel {
            reason: "contains forbidden control characters",
        });
    }
    if secret_screen_core::is_secret_value(&normalized) {
        return Err(E::UnsafeLabel {
            reason: "tripped secret-screen hygiene policy",
        });
    }
    Ok(normalized)
}
pub fn admit_host_topology_snapshot(
    draft: HostTopologySnapshotDraft<'_>,
) -> Result<HostTopologySnapshot, HostControlAdmissionError> {
    HostTopologySnapshot::validate(draft).map_err(HostControlAdmissionError::HostControl)
}
pub fn admit_host_control_target(
    snapshot: &HostTopologySnapshot,
    d: HostControlTargetDescriptor<'_>,
) -> Result<AdmittedHostControlTarget, HostControlAdmissionError> {
    use HostControlAdmissionError::HostControl as Hc;
    let selector = HostSelector::validate(HostSelectorDraft {
        host_id: d.host_id,
        resource_id: d.resource_id,
        kind: d.kind,
        lifetime: d.lifetime,
        revision: d.revision,
    })
    .map_err(Hc)?;
    let label = d.label.map(admit_host_control_label).transpose()?;
    let draft = TopologyCommandDraft {
        operation: d.operation,
        selector: Some(&selector),
        label: label.as_deref(),
    };
    let command = TopologyCommand::validate(snapshot, draft).map_err(Hc)?;
    Ok(AdmittedHostControlTarget {
        selector,
        command,
        label,
    })
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::format;

    use molten_vault_core::{ClusterKek, EnvelopeEntropy, SealRequest, seal_secret};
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
    fn negative_deny_vault_authority_guard_blocks_revoked_principals_and_redacts_plaintext()
    -> Result<(), VaultGuardError> {
        let secret_marker = "TOP-SECRET-VAULT-VALUE-NEVER-ECHO";
        let plaintext = SecretPlaintext::new(secret_marker.as_bytes().to_vec());
        assert!(!format!("{plaintext:?}").contains(secret_marker));

        let kek = ClusterKek::from_bytes([0x5a; 32]);
        let id = SecretId::new(SecretScope::Shared, "kiln2-forge", "webhook-hmac")
            .map_err(VaultGuardError::Vault)?;
        let envelope = seal_secret(SealRequest {
            kek: &kek,
            id: &id,
            version: 1,
            plaintext: plaintext.as_bytes(),
            entropy: EnvelopeEntropy {
                dek: [0x11; 32],
                nonce: [0x22; 12],
                dek_nonce: [0x33; 12],
            },
            now_ms: 1_500_000,
        })
        .map_err(VaultGuardError::Vault)?;

        let mut allowed_machines = BTreeSet::new();
        allowed_machines.insert("aspen1".into());
        allowed_machines.insert("aspen2".into());
        let mut allowed_units = BTreeSet::new();
        allowed_units.insert("kiln-forge.service".into());

        let mut vault = VaultAuthorityGuard::new();
        vault.put_or_rotate(PutSecretInput {
            id: id.clone(),
            envelope,
            acl: SecretAcl {
                allowed_machines,
                allowed_units,
                max_lease_secs: 3_600,
                allow_offline_cache: false,
            },
            actor: "operator-1",
            now_ms: 1_500_000,
        })?;

        let rev_guard = RevocationPolicyGuard::for_source_label("kiln2-vault-ca", 2)?;
        let current_snap = sample_snapshot(
            &rev_guard,
            2,
            &["aspen2"],
            CompletenessObservation::Complete,
            AuthenticityObservation::Verified,
        )?;

        let admitted = vault.admit_secret_lease(
            &id,
            "aspen1",
            "kiln-forge.service",
            &rev_guard,
            &current_snap,
            1_500_000,
        )?;
        assert!(!format!("{admitted:?}").contains(secret_marker));
        assert!(!format!("{vault:?}").contains(secret_marker));
        assert!(!format!("{:?}", vault.list_metadata()).contains(secret_marker));

        assert_eq!(
            vault.admit_secret_lease(
                &id,
                "aspen2",
                "kiln-forge.service",
                &rev_guard,
                &current_snap,
                1_500_000,
            ),
            Err(VaultGuardError::Revocation(
                RevocationGuardError::CredentialRevoked
            ))
        );

        assert_eq!(
            vault.admit_secret_lease(
                &id,
                "aspen1",
                "kiln-forge.service",
                &rev_guard,
                &current_snap,
                2_005_000,
            ),
            Err(VaultGuardError::Revocation(
                RevocationGuardError::SnapshotNotCurrent(CurrentnessDecision::Expired)
            ))
        );

        vault.revoke_principal("aspen1", "operator-1", "compromised host", 1_600_000)?;
        assert!(vault.is_principal_revoked("aspen1"));
        assert!(matches!(
            vault.admit_secret_lease(
                &id,
                "aspen1",
                "kiln-forge.service",
                &rev_guard,
                &current_snap,
                1_600_000,
            ),
            Err(VaultGuardError::Vault(SecretError::MachineRevoked(_)))
        ));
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
