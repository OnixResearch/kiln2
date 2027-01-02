#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` SDLC Domain Authority for `OnixResearch/kiln2`.

extern crate alloc;

pub mod authority;
pub mod bao_cas;
pub mod capabilities;
pub mod claims;
pub mod drain;
pub mod hotpath;
pub mod merge_train;
pub mod ouroboros;
pub mod pqc;
pub mod preserves;
pub mod rsi;
pub mod silicon_placement;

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
    BaoCasError, BaoCasObjectSpec, BaoCasPlan, BaoLeasePin, BaoRangeRequest, BaoRetentionRequest,
    BaoRetentionVerdict, DEFAULT_ASPEN_LEASE_TTL_SECS, FastCdcTransferPlan,
    MAX_ASPEN_LEASE_TTL_SECS, MAX_BAO_ARTIFACT_BYTES, MAX_BAO_PLAN_CHUNKS,
    canonical_bao_attestation_signing_bytes, evaluate_bao_retention_eligibility,
    plan_bao_cas_object, validate_bao_range_pull, validate_fastcdc_delta_geometry,
    verify_bao_attestation,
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
macro_rules! dto {
    ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? })*) => {$(
        $(#[$m])* #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)] pub struct $name { $($(#[$fm])* pub $f: $t,)* }
    )*};
}
macro_rules! mk { ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } }; }
macro_rules! err_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($(#[$vm:meta])* $v:ident $(($($t:tt)*))? $({ $($f:tt)* })?),* $(,)? }) => {
        $(#[$m])* #[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
        pub enum $name { $($(#[$vm])* $v $(($($t)*))? $({ $($f)* })?,)* }
    };
}
macro_rules! serde_enum {
    ($($(#[$m:meta])* pub enum $name:ident { $($(#[$vm:meta])* $v:ident),* $(,)? })*) => {$(
        $(#[$m])* #[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "snake_case")] pub enum $name { $($(#[$vm])* $v,)* }
    )*};
}
macro_rules! plain_struct {
    ($($(#[$m:meta])* pub struct $name:ident $(<$lt:lifetime>)? { $($fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        $(#[$m])* pub struct $name $(<$lt>)? { $($fv $f: $t,)* }
    )*};
}
macro_rules! def_fns { ($($item:item)*) => { $($item)* }; }
pub use hotpath::*;
pub(crate) use {def_fns, dto, err_enum, mk, plain_struct, serde_enum};

pub use merge_train::{
    MergeGateVerdict, MergeTrainEntry, MergeTrainError, MergeTrainInput, NON_BYPASSABLE_CHECKS,
    NegativeDenyReceipt, PROOF_ATTEST_BUNDLE_SCHEMA, PROOF_CERT_TRIGGER_FILES, ProofAttestBundle,
    ProofCertReceipt, SECURITY_GATE_FILES, SHORT_CIRCUIT_PLAN_SCHEMA, STRICT_LEAN_AXIOMS,
    ShortCircuitDenial, ShortCircuitPlan, ShortCircuitRequest, SubtreeTarget, VeinDriftFinding,
    canonical_proof_attest_signing_bytes, canonical_subtree_digest, evaluate_merge_gate,
    evaluate_merge_train_short_circuit, parse_non_placeholder_digest, verify_proof_attest_bundle,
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
pub use pqc::{
    CNSA_2_0_POLICY_REF, CRYPTO_AGILITY_POSTURE_SCHEMA, CRYPTO_AGILITY_VERDICT_SCHEMA,
    CryptoAgilityComplianceProfile, CryptoAgilityDescriptor, CryptoAgilityVerdict,
    CryptoAgilityViolation, ED25519_PUBLIC_KEY_BYTES, ED25519_SIGNATURE_BYTES,
    HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES, HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PQC_SIGNATURE_RECEIPT_SCHEMA,
    PqcPolicyError, PqcSignatureReceipt, SLH_DSA_SHAKE_256F_PUBLIC_KEY_BYTES,
    SLH_DSA_SHAKE_256F_SIGNATURE_BYTES, SignatureAlgorithm, SignatureAlgorithmMetadata,
    TlsKexGroup, TlsKexPolicy, evaluate_crypto_agility_policy, ml_dsa_87_key_identity,
    sign_ed25519_seed, validate_signature_algorithm_metadata, verify_ed25519_strict,
    verify_hybrid_ed25519_ml_dsa_87, verify_ml_dsa_87, verify_negotiated_kex_group,
};
pub use preserves::{DomainIdentity, encode_claim_preserves, encode_merge_verdict_preserves};
pub use revocation_view_core::RevocationSnapshot;
pub use rsi::{
    AntiGoodhartRsiInput, MIN_PAIRED_SEEDS, PairedTrialSample, ParetoVerdict,
    REQUIRED_MUTANT_KILL_BPS, RSI_PROMOTION_SCHEMA, RsiError, RsiFrontierCandidate,
    RsiFrontierPlan, RsiMetricsVector, RsiPromotionVerdict, RsiVerificationEvidence,
    evaluate_anti_goodhart_rsi_gate, evaluate_pareto_dominance, plan_rsi_campaign_frontier,
    validate_rsi_frontier_discipline, verify_ouroboros_rsi_evidence_chain,
};
pub use silicon_placement::{
    ActiveAllocation, HostSiliconSnapshot, MIN_VRAM_HEADROOM_BYTES, PlacementDecision,
    PlacementDenialReason, PlacementRequest, WorkloadPriority, plan_fleet_placement,
};
