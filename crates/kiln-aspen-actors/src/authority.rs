//! Capability authority isolation & deterministic WASM Cairn Operation Pack admission bridge.
//!
//! Wraps:
//! - [`molten_capability_authority_core::isolation`] for non-interconvertible production vs
//!   dev-ephemeral trust anchors and authenticated wire-token admission.
//! - [`molten_capability_authority_core::join_token`] for single-use, cluster-bound,
//!   replay-resistant `ClusterJoinToken` redemption.
//! - [`molten_wasm_policy_core::component`] for deterministic, closed no-WASI WASM component
//!   admission of Cairn Operation Packs.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use kiln_domain::{Blake3Hex64, CapabilityError, PinnedTrustRoot};
use molten_capability_authority_core::denial::AuthorityError;
use molten_capability_authority_core::isolation::{
    DevAdmissionReceipt, DevEphemeralAnchorInput, DevEphemeralCa, DevTrustAnchor,
    ProductionAdmissionReceipt, ProductionAnchorInput, ProductionTrustAnchor,
    ProductionTrustLoader, TrustAdmissionRequest, TrustDomainDenial, TrustTokenIssueInput,
    admit_dev_wire_token, admit_production_wire_token,
};
use molten_capability_authority_core::join_token::{
    ClusterJoinToken, JoinTokenIssueInput, JoinTokenLedger, JoinTokenRedemption,
};
use molten_preserves_core::identity::{ContentRef, ref_digest};
use molten_wasm_policy_core::component::admission::{
    ArtifactFacts, ExecutionPlan, ImportGrant, plan_execution,
};
use molten_wasm_policy_core::component::materialization::Admission as MaterializationAdmission;
use molten_wasm_policy_core::component::model::{
    DeterminismProfile, EvidenceScope, FeatureCohort, ProfileExport, ResourceLimits,
    RuntimeProfile, ToolchainCohort, WitCohort,
};
use molten_wasm_policy_core::component::profile::{
    COMPONENT_FIXED_GROWTH, COMPONENT_FUEL_LIMIT, COMPONENT_MAX_BYTES, COMPONENT_MAX_CONCURRENCY,
    COMPONENT_MAX_EXPORTS, COMPONENT_MAX_HOSTCALL_BYTES, COMPONENT_MAX_IMPORTS,
    COMPONENT_MAX_INSTANCES, COMPONENT_MAX_MEMORIES, COMPONENT_MAX_MEMORY_BYTES,
    COMPONENT_MAX_RESULT_BYTES, COMPONENT_MAX_STACK_BYTES, COMPONENT_MAX_TABLE_ELEMENTS,
    COMPONENT_MAX_TABLES, COMPONENT_MAX_WIT_BYTES, COMPONENT_NON_CLAIMS, COMPONENT_PROFILE_ID,
    COMPONENT_RECORDED_HOST_INPUTS, COMPONENT_RUNTIME_STRATEGY, COMPONENT_WASI_PACKAGE_VERSION,
    COMPONENT_WASM_TOOLS_VERSION, COMPONENT_WASMPARSER_VERSION, COMPONENT_WASMTIME_VERSION,
    COMPONENT_WASMTIME_WASI_VERSION, COMPONENT_WIT_BINDGEN_VERSION, COMPONENT_WIT_PACKAGE,
    COMPONENT_WIT_SOURCE_REF, COMPONENT_WIT_WORLD, HOST_PROFILE_ID, HOST_REQUEST_IMPORT,
    HOST_WIT_PACKAGE, HOST_WIT_SOURCE_REF, HOST_WIT_WORLD, admit_export, validate_runtime,
};
use molten_wasm_policy_core::component::verdict::Denial as WasmDenial;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation tag for hashing admitted Cairn Operation Pack receipts.
pub const CAIRN_PACK_ADMISSION_DOMAIN: &str = "kiln2.aspen.cairn-op-pack-admission.v1";

/// Typed fail-closed error across capability authority and WASM Cairn Operation Pack admission.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AuthorityBridgeError {
    #[error("Cairn operation pack identifier must not be empty")]
    EmptyPackId,
    #[error("invalid Aspen blake3 content reference `{value}`: {detail}")]
    InvalidAspenContentRef { value: String, detail: String },
    #[error("trust-domain isolation denial: {0}")]
    TrustDomain(#[from] TrustDomainDenial),
    #[error("capability authority denial: {0}")]
    Authority(#[from] AuthorityError),
    #[error("WASM component policy denial: {0}")]
    WasmPolicy(#[from] WasmDenial),
    #[error("domain capability error: {0}")]
    Capability(#[from] CapabilityError),
}

/// Convert a `kiln_domain` [`Blake3Hex64`] (`b3:<64-hex>`) into Aspen's canonical `blake3:<64-hex>`
/// content reference.
pub fn blake3_to_aspen_ref(digest: &Blake3Hex64) -> Result<String, AuthorityBridgeError> {
    let hex = digest.to_hex();
    ContentRef::from_hex(&hex)
        .map(ContentRef::into_string)
        .map_err(|err| AuthorityBridgeError::InvalidAspenContentRef {
            value: hex,
            detail: err.to_string(),
        })
}

/// Convert an Aspen canonical `blake3:<64-hex>` content reference into a `kiln_domain`
/// [`Blake3Hex64`].
pub fn aspen_ref_to_blake3(aspen_ref: &str) -> Result<Blake3Hex64, AuthorityBridgeError> {
    let hex =
        ref_digest(aspen_ref).map_err(|err| AuthorityBridgeError::InvalidAspenContentRef {
            value: aspen_ref.to_string(),
            detail: err.to_string(),
        })?;
    Ok(Blake3Hex64::parse(hex)?)
}

/// Issue a validated, integrity-bound single-use [`ClusterJoinToken`].
pub fn issue_cluster_join_token(
    input: &JoinTokenIssueInput<'_>,
) -> Result<ClusterJoinToken, AuthorityBridgeError> {
    Ok(ClusterJoinToken::issue(input)?)
}

/// Verified production trust-domain authority pairing Aspen's [`ProductionTrustAnchor`],
/// a non-deserializable [`PinnedTrustRoot`], and a single-use [`JoinTokenLedger`].
///
/// Intentionally non-interconvertible with [`SdlcDevAuthority`]: dev tokens are denied at both
/// the type boundary and the cryptographic wire-domain separator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcProductionAuthority {
    anchor: ProductionTrustAnchor,
    pinned_root: PinnedTrustRoot,
    join_ledger: JoinTokenLedger,
}

impl SdlcProductionAuthority {
    /// Verify signed production inputs and mint an isolated [`SdlcProductionAuthority`].
    pub fn verify_and_mint(
        input: &ProductionAnchorInput<'_>,
        pinned_root: PinnedTrustRoot,
        cluster_secret_ref: &str,
    ) -> Result<Self, AuthorityBridgeError> {
        let anchor = ProductionTrustLoader::verify_and_mint(input)?;
        let join_ledger = JoinTokenLedger::new(anchor.cluster_id(), cluster_secret_ref)?;
        Ok(Self {
            anchor,
            pinned_root,
            join_ledger,
        })
    }

    pub const fn anchor(&self) -> &ProductionTrustAnchor {
        &self.anchor
    }

    pub const fn pinned_root(&self) -> PinnedTrustRoot {
        self.pinned_root
    }

    pub fn cluster_id(&self) -> &str {
        self.anchor.cluster_id()
    }

    /// Issue a production-domain authenticated wire token.
    pub fn issue_wire_token(
        &self,
        input: &TrustTokenIssueInput<'_>,
    ) -> Result<String, AuthorityBridgeError> {
        Ok(self.anchor.issue_wire_token(input)?)
    }

    /// Admit a wire token strictly against the verified [`ProductionTrustAnchor`].
    pub fn admit_wire_token(
        &self,
        wire_token: &str,
        request: &TrustAdmissionRequest<'_>,
    ) -> Result<ProductionAdmissionReceipt, AuthorityBridgeError> {
        Ok(admit_production_wire_token(
            &self.anchor,
            wire_token,
            request,
        )?)
    }

    /// Redeem a single-use [`ClusterJoinToken`], rejecting expiry, tampering, wrong cluster, or
    /// token-ID/nonce replay fail-closed.
    pub fn redeem_join_token(
        &mut self,
        token: &ClusterJoinToken,
        node_id: &str,
        now_epoch: u64,
    ) -> Result<JoinTokenRedemption, AuthorityBridgeError> {
        redeem_join_token_checked(&mut self.join_ledger, token, node_id, now_epoch)
    }

    pub fn is_join_token_redeemed(&self, token_id: &str) -> bool {
        self.join_ledger.is_redeemed(token_id)
    }

    pub fn redeemed_join_token_count(&self) -> u64 {
        self.join_ledger.redeemed_count()
    }
}

/// Verified dev-ephemeral trust-domain authority pairing Aspen's [`DevTrustAnchor`] with a
/// single-use [`JoinTokenLedger`].
///
/// Intentionally non-interconvertible with [`SdlcProductionAuthority`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdlcDevAuthority {
    anchor: DevTrustAnchor,
    join_ledger: JoinTokenLedger,
}

impl SdlcDevAuthority {
    /// Verify isolated loopback dev inputs and mint an isolated [`SdlcDevAuthority`].
    pub fn verify_and_mint(
        input: &DevEphemeralAnchorInput<'_>,
        cluster_secret_ref: &str,
    ) -> Result<Self, AuthorityBridgeError> {
        let anchor = DevEphemeralCa::verify_and_mint(input)?;
        let join_ledger = JoinTokenLedger::new(anchor.cluster_id(), cluster_secret_ref)?;
        Ok(Self {
            anchor,
            join_ledger,
        })
    }

    pub const fn anchor(&self) -> &DevTrustAnchor {
        &self.anchor
    }

    pub fn cluster_id(&self) -> &str {
        self.anchor.cluster_id()
    }

    /// Issue a dev-ephemeral-domain authenticated wire token.
    pub fn issue_wire_token(
        &self,
        input: &TrustTokenIssueInput<'_>,
    ) -> Result<String, AuthorityBridgeError> {
        Ok(self.anchor.issue_wire_token(input)?)
    }

    /// Admit a wire token strictly against the verified [`DevTrustAnchor`].
    pub fn admit_wire_token(
        &self,
        wire_token: &str,
        request: &TrustAdmissionRequest<'_>,
    ) -> Result<DevAdmissionReceipt, AuthorityBridgeError> {
        Ok(admit_dev_wire_token(&self.anchor, wire_token, request)?)
    }

    /// Redeem a single-use [`ClusterJoinToken`] against this dev cluster ledger.
    pub fn redeem_join_token(
        &mut self,
        token: &ClusterJoinToken,
        node_id: &str,
        now_epoch: u64,
    ) -> Result<JoinTokenRedemption, AuthorityBridgeError> {
        redeem_join_token_checked(&mut self.join_ledger, token, node_id, now_epoch)
    }

    pub fn is_join_token_redeemed(&self, token_id: &str) -> bool {
        self.join_ledger.is_redeemed(token_id)
    }

    pub fn redeemed_join_token_count(&self) -> u64 {
        self.join_ledger.redeemed_count()
    }
}

fn redeem_join_token_checked(
    join_ledger: &mut JoinTokenLedger,
    token: &ClusterJoinToken,
    node_id: &str,
    now_epoch: u64,
) -> Result<JoinTokenRedemption, AuthorityBridgeError> {
    Ok(join_ledger.redeem(token, node_id, now_epoch)?)
}

/// Deterministic serializable receipt emitted after admitting a WASM Cairn Operation Pack.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnPackAdmissionReceipt {
    pub pack_id: String,
    pub component_ref: String,
    pub wit_ref: String,
    pub profile_ref: String,
    pub runtime_configuration_ref: String,
    pub imports: Vec<String>,
    pub capabilities: Vec<String>,
    pub admission_digest: Blake3Hex64,
}

/// Construct Aspen's reviewed closed no-WASI WASM component [`RuntimeProfile`] for pure Cairn
/// Operation Packs (`molten.wasm.component.v1`).
pub fn reviewed_cairn_component_profile() -> RuntimeProfile {
    build_reviewed_profile(
        COMPONENT_PROFILE_ID,
        COMPONENT_WIT_PACKAGE,
        COMPONENT_WIT_WORLD,
        COMPONENT_WIT_SOURCE_REF,
        Vec::new(),
    )
}

/// Construct Aspen's reviewed closed effect-request WASM component [`RuntimeProfile`] for
/// capability-gated Cairn Operation Packs (`molten.wasm.component.effects.v1`).
pub fn reviewed_cairn_effects_profile() -> RuntimeProfile {
    build_reviewed_profile(
        HOST_PROFILE_ID,
        HOST_WIT_PACKAGE,
        HOST_WIT_WORLD,
        HOST_WIT_SOURCE_REF,
        vec![HOST_REQUEST_IMPORT.to_string()],
    )
}

const fn reviewed_feature_cohort() -> FeatureCohort {
    FeatureCohort {
        component_model: true,
        multi_value: true,
        bulk_memory: true,
        reference_types: true,
        simd: true,
        relaxed_simd: false,
        threads: false,
        tail_call: false,
        multi_memory: false,
        exceptions: false,
        gc: false,
        memory64: false,
        extended_const: false,
        function_references: false,
        custom_page_sizes: false,
        wide_arithmetic: false,
        component_async: false,
    }
}

fn build_reviewed_profile(
    profile_id: &str,
    wit_package: &str,
    wit_world: &str,
    wit_source_ref: &str,
    allowed_imports: Vec<String>,
) -> RuntimeProfile {
    RuntimeProfile {
        profile_id: profile_id.to_string(),
        evidence_scope: EvidenceScope::Production,
        runtime_strategy: COMPONENT_RUNTIME_STRATEGY.to_string(),
        toolchain: ToolchainCohort {
            wasmtime: COMPONENT_WASMTIME_VERSION.to_string(),
            wasm_tools: COMPONENT_WASM_TOOLS_VERSION.to_string(),
            wasmparser: COMPONENT_WASMPARSER_VERSION.to_string(),
            wit_bindgen: COMPONENT_WIT_BINDGEN_VERSION.to_string(),
            wasmtime_wasi: COMPONENT_WASMTIME_WASI_VERSION.to_string(),
            wasi_package: COMPONENT_WASI_PACKAGE_VERSION.to_string(),
        },
        wit: WitCohort {
            package: wit_package.to_string(),
            world: wit_world.to_string(),
            source_ref: wit_source_ref.to_string(),
        },
        features: reviewed_feature_cohort(),
        determinism: DeterminismProfile {
            fuel_interruption: true,
            nan_canonicalization: true,
            relaxed_simd_deterministic: true,
            memory_growth: COMPONENT_FIXED_GROWTH.to_string(),
            table_growth: COMPONENT_FIXED_GROWTH.to_string(),
            host_inputs: COMPONENT_RECORDED_HOST_INPUTS.to_string(),
        },
        resources: ResourceLimits {
            fuel: COMPONENT_FUEL_LIMIT,
            max_component_bytes: COMPONENT_MAX_BYTES,
            max_wit_bytes: COMPONENT_MAX_WIT_BYTES,
            max_memory_bytes: COMPONENT_MAX_MEMORY_BYTES,
            max_table_elements: COMPONENT_MAX_TABLE_ELEMENTS,
            max_instances: COMPONENT_MAX_INSTANCES,
            max_memories: COMPONENT_MAX_MEMORIES,
            max_tables: COMPONENT_MAX_TABLES,
            max_stack_bytes: COMPONENT_MAX_STACK_BYTES,
            max_hostcall_bytes: COMPONENT_MAX_HOSTCALL_BYTES,
            max_result_bytes: COMPONENT_MAX_RESULT_BYTES,
            max_concurrency: COMPONENT_MAX_CONCURRENCY,
            max_imports: COMPONENT_MAX_IMPORTS,
            max_exports: COMPONENT_MAX_EXPORTS,
        },
        slicing: None,
        allowed_imports,
        allowed_wasi_interfaces: Vec::new(),
        non_claims: COMPONENT_NON_CLAIMS
            .iter()
            .map(|entry| (*entry).to_string())
            .collect(),
    }
}

/// Validate and admit a decoded Nickel [`ProfileExport`] through Aspen's WASM policy core.
pub fn admit_cairn_profile_export(
    exported: ProfileExport,
) -> Result<RuntimeProfile, AuthorityBridgeError> {
    Ok(admit_export(exported)?)
}

/// Deterministically validate a WASM Cairn Operation Pack against a reviewed [`RuntimeProfile`],
/// materialization facts, parsed [`ArtifactFacts`], and explicit per-import [`ImportGrant`]s.
///
/// Denies ambient WASI imports, non-fixed memory/table growth, ungranted imports, core modules,
/// and stale cohort bindings fail-closed via [`molten_wasm_policy_core::component::admission::plan_execution`].
pub fn admit_cairn_operation_pack<F>(
    pack_id: &str,
    profile: &RuntimeProfile,
    materialization: MaterializationAdmission,
    facts: &ArtifactFacts,
    grants: &[ImportGrant],
    admit_declared_surface: F,
) -> Result<(ExecutionPlan, CairnPackAdmissionReceipt), AuthorityBridgeError>
where
    F: FnOnce(
        &RuntimeProfile,
        &MaterializationAdmission,
        &ArtifactFacts,
    ) -> molten_wasm_policy_core::component::model::Result<()>,
{
    let trimmed_id = pack_id.trim();
    if trimmed_id.is_empty() {
        return Err(AuthorityBridgeError::EmptyPackId);
    }
    validate_runtime(profile)?;
    let plan = plan_execution(
        profile,
        materialization,
        facts,
        grants,
        admit_declared_surface,
    )?;

    let mut hasher = blake3::Hasher::new_derive_key(CAIRN_PACK_ADMISSION_DOMAIN);
    hasher.update(trimmed_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.component_ref.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.wit_ref.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.profile_ref.as_bytes());
    hasher.update(b"\0");
    hasher.update(plan.runtime_configuration_ref.as_bytes());
    let admission_digest = Blake3Hex64::hash_bytes(hasher.finalize().as_bytes());

    let receipt = CairnPackAdmissionReceipt {
        pack_id: trimmed_id.to_string(),
        component_ref: plan.component_ref.clone(),
        wit_ref: plan.wit_ref.clone(),
        profile_ref: plan.profile_ref.clone(),
        runtime_configuration_ref: plan.runtime_configuration_ref.clone(),
        imports: plan.imports.clone(),
        capabilities: plan.capabilities.clone(),
        admission_digest,
    };
    Ok((plan, receipt))
}
