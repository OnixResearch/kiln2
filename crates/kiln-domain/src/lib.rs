#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` SDLC Domain Authority for `OnixResearch/kiln2`.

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
    AdmittedHostControlTarget, AuthorizedFetch, ConsumeOnceReplayLedger, HostControlAdmissionError,
    HostControlTargetDescriptor, MachineRevocation, PrincipalRevocation, PutSecretInput,
    ReplayConsumptionInput, ReplayGuardError, ReplayNamespace, RevocationGuardError,
    RevocationPolicyGuard, RotationNotification, ScopedReplayGuard, SecretAcl, SecretCatalog,
    SecretError, SecretId, SecretMetadata, SecretPlaintext, SecretScope, VaultAuthorityGuard,
    VaultGuardError, VaultRevealReceipt, admit_host_control_label, admit_host_control_target,
    admit_host_topology_snapshot,
};

pub use bao_cas::{
    BAO_ATTESTATION_SCHEMA, BAO_CAS_PLAN_SCHEMA, BAO_CHUNK_BYTES, BaoAttestationEnvelope,
    BaoCasError, BaoCasObjectSpec, BaoCasPlan, BaoLeasePin, BaoRangeRequest,
    DEFAULT_ASPEN_LEASE_TTL_SECS, MAX_ASPEN_LEASE_TTL_SECS, MAX_BAO_ARTIFACT_BYTES,
    MAX_BAO_PLAN_CHUNKS, canonical_bao_attestation_signing_bytes, plan_bao_cas_object,
    validate_bao_range_pull, verify_bao_attestation,
};
pub use capabilities::{
    ArgvSafe, Blake3Hex64, CapabilityError, DirectLanIrohUri, PinnedTrustRoot, SafeAbsPath,
    StorePath, check_non_empty_text, check_text_no_control, contains_secret_token,
    has_forbidden_control_byte, is_lowercase_git_oid,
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
    Blake3EvidenceReceiptPort, CAIRN_CHANNEL_PREFIX, CAIRN_ONLY_SELF_BUILD_SCHEMA,
    CONSTITUTIONAL_TCB_FILES, CONSTITUTIONAL_TCB_PREFIXES, CairnChangeAuthorization,
    CairnSelfBuildVerdict, EvidenceReceipt, EvidenceReceiptError, EvidenceReceiptPort,
    MAX_AUTONOMOUS_ATTEMPTS_PER_FINGERPRINT, OUROBOROS_CHANNEL_PREFIX,
    OUROBOROS_CONSTITUTION_SCHEMA, OuroborosCandidate, OuroborosDecision, OuroborosError,
    OuroborosVerdict, TcbApprovalAttestation, evaluate_cairn_only_self_build,
    evaluate_ouroboros_proposal, is_constitutional_tcb_path, path_within_cairn_footprint,
};
pub use preserves::{DomainIdentity, encode_claim_preserves, encode_merge_verdict_preserves};
pub use revocation_view_core::RevocationSnapshot;
pub use rsi::{
    AntiGoodhartRsiInput, MIN_PAIRED_SEEDS, PairedTrialSample, ParetoVerdict,
    REQUIRED_MUTANT_KILL_BPS, RSI_PROMOTION_SCHEMA, RsiError, RsiMetricsVector,
    RsiPromotionVerdict, RsiVerificationEvidence, evaluate_anti_goodhart_rsi_gate,
    evaluate_pareto_dominance, verify_ouroboros_rsi_evidence_chain,
};
