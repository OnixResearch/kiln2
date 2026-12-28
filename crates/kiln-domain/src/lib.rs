#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` SDLC Domain Authority for `OnixResearch/kiln2`.
//!
//! Owns the minimal, formally verified SDLC laws lifted from `OnixResearch/kiln`:
//! - [`authority`]: pure consume-once replay ledger, revocation currentness/lookup policy, and
//!   host-control label/topology admission over `replay-ledger-core`, `revocation-view-core`,
//!   and `host-control-core`.
//! - [`capabilities`]: parse-don't-validate capability newtypes (`SafeAbsPath`, `Blake3Hex64`,
//!   `DirectLanIrohUri`, `ArgvSafe`, non-deserializable `PinnedTrustRoot`) and canonical
//!   `/mantle/store` + `/nix/store` store-path validation.
//! - [`claims`]: exclusive claim-lease FSM with monotonic fencing tokens, whole-repo `.` caps,
//!   untouched-unit auto-carve, atomic `holder.host` transfer, and `secret-screen-core` hygiene.
//! - [`drain`]: zero-downtime host-drain & `FleetDisruptionBudget` orchestrator.
//! - [`merge_train`]: fail-closed Vein / Octet / Kamacite strict 3-axiom & Ban 5 merge-train gate.
//! - [`preserves`]: canonical packed Preserves encoding & BLAKE3 content identities via
//!   `molten-preserves-core` and `content-identity-core`.

extern crate alloc;

pub mod authority;
pub mod bao_cas;
pub mod capabilities;
pub mod claims;
pub mod drain;
pub mod merge_train;
pub mod ouroboros;
pub mod preserves;
pub mod rsi;

pub use authority::{
    AdmittedHostControlTarget, ConsumeOnceReplayLedger, HostControlAdmissionError,
    HostControlTargetDescriptor, ReplayConsumptionInput, ReplayGuardError, ReplayNamespace,
    RevocationGuardError, RevocationPolicyGuard, admit_host_control_label,
    admit_host_control_target, admit_host_topology_snapshot,
};

pub use bao_cas::{
    BAO_CAS_PLAN_SCHEMA, BAO_CHUNK_BYTES, BaoCasError, BaoCasObjectSpec, BaoCasPlan,
    BaoRangeRequest, DEFAULT_ASPEN_LEASE_TTL_SECS, MAX_ASPEN_LEASE_TTL_SECS,
    MAX_BAO_ARTIFACT_BYTES, MAX_BAO_PLAN_CHUNKS, plan_bao_cas_object, validate_bao_range_pull,
};
pub use capabilities::{
    ArgvSafe, Blake3Hex64, CapabilityError, DirectLanIrohUri, PinnedTrustRoot, SafeAbsPath,
    StorePath,
};
pub use claims::{
    ClaimError, ClaimId, ClaimLease, ClaimRegistry, ClaimRequest, ClaimScope, ClaimTransferOutcome,
    HolderId, MAX_CLAIMS_PER_HOLDER, MAX_WHOLE_REPO_LEASE_MS, MAX_WHOLE_REPO_RENEWALS,
};
pub use drain::{
    DrainError, DrainOutcome, DrainStage, DrainStageStatus, FleetDisruptionBudget, HostDrainPlan,
    HostDrainRequest, HostDrainState,
};
pub use merge_train::{
    MergeGateVerdict, MergeTrainEntry, MergeTrainError, MergeTrainInput, NegativeDenyReceipt,
    ProofCertReceipt, STRICT_LEAN_AXIOMS, VeinDriftFinding, evaluate_merge_gate,
};
pub use ouroboros::{
    CONSTITUTIONAL_TCB_FILES, CONSTITUTIONAL_TCB_PREFIXES, MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT,
    OUROBOROS_CHANNEL_PREFIX, OUROBOROS_CONSTITUTION_SCHEMA, OuroborosCandidate, OuroborosDecision,
    OuroborosError, OuroborosVerdict, TcbApprovalAttestation, evaluate_ouroboros_proposal,
    is_constitutional_tcb_path,
};
pub use preserves::{DomainIdentity, encode_claim_preserves, encode_merge_verdict_preserves};
pub use rsi::{
    AntiGoodhartRsiInput, MIN_PAIRED_SEEDS, PairedTrialSample, ParetoVerdict,
    REQUIRED_MUTANT_KILL_BPS, RSI_PROMOTION_SCHEMA, RsiError, RsiMetricsVector,
    RsiPromotionVerdict, RsiVerificationEvidence, evaluate_anti_goodhart_rsi_gate,
    evaluate_pareto_dominance,
};
