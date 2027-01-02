//! Capability authority isolation, WASM Cairn Operation Pack admission, and
//! `molten-service-fsm-core` host-drain / service lifecycle delegation.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use kiln_domain::{Blake3Hex64, CapabilityError, DrainStage, DrainStageStatus, PinnedTrustRoot};
use molten_capability_authority_core::{
    denial::AuthorityError, isolation as iso, join_token as jt,
};
use molten_preserves_core::{
    build as pb,
    identity::{ContentRef, ref_digest},
    model::PackedValue,
    writer::encode_canonical,
};
use molten_service_fsm_core::{
    auto_containment::{
        AdmittedAutoContainmentPolicy, AutoContainmentPolicyUpdate, ContainmentAuthorityGrant,
        ContainmentDecision, ContainmentPolicyError, EbpfContainmentObservation,
        PROTECTED_RESCUE_ALLOWLIST, PinnedRescueBinaryDigest, evaluate_ebpf_containment,
        match_verified_protected_rescue, validate_auto_containment_policy_update,
    },
    denial::ServiceFsmError,
    fsm,
    phases::{self, Action as Pa, EntityKind as Ek, State as Ps, TransitionReceipt as PTr},
    roster, watchdog,
};
use molten_wasm_policy_core::component::{self as wc, profile as wp};

pub const CAIRN_PACK_ADMISSION_DOMAIN: &str = "kiln2.aspen.cairn-op-pack-admission.v1";
pub const DRAIN_FSM_DEFAULT_MAX_RESTARTS: u64 = 2;
pub const DRAIN_FSM_NON_CLAIMS: [&str; 3] = [
    "service-locks-are-lifecycle-evidence-only-not-operation-authority",
    "service-fsm-receipt-does-not-grant-cluster-mutation-authority",
    "host-drain-completion-requires-zero-active-claims-and-healthy-supervision",
];

type BRes<T> = Result<T, AuthorityBridgeError>;
type SRes<T> = Result<T, ServiceFsmError>;
type Dsr = ServiceFsmDrainReceipt;
type Fault = DrainSupervisionFault;
type Rp = wc::model::RuntimeProfile;
type Mat = wc::materialization::Admission;
type Facts = wc::admission::ArtifactFacts;
type Grant = wc::admission::ImportGrant;

err_enum! { pub AuthorityBridgeError {
    EmptyPackId => "Cairn operation pack identifier must not be empty", InvalidAspenContentRef { value: String, detail: String } => "invalid Aspen blake3 content reference `{value}`: {detail}",
    TrustDomain(#[from] iso::TrustDomainDenial) => "trust-domain isolation denial: {0}", Authority(#[from] AuthorityError) => "capability authority denial: {0}",
    WasmPolicy(#[from] wc::verdict::Denial) => "WASM component policy denial: {0}", Capability(#[from] CapabilityError) => "domain capability error: {0}",
} }

pub fn blake3_to_aspen_ref(d: &Blake3Hex64) -> BRes<String> {
    let hex = d.to_hex();
    ContentRef::from_hex(&hex).map(ContentRef::into_string).map_err(|e| mk! { AuthorityBridgeError::InvalidAspenContentRef { value: hex, detail: e.to_string() } })
}

pub fn aspen_ref_to_blake3(r: &str) -> BRes<Blake3Hex64> {
    let hex = ref_digest(r).map_err(|e| mk! { AuthorityBridgeError::InvalidAspenContentRef { value: r.to_string(), detail: e.to_string() } })?;
    Ok(Blake3Hex64::parse(hex)?)
}

pub fn issue_cluster_join_token(i: &jt::JoinTokenIssueInput<'_>) -> BRes<jt::ClusterJoinToken> {
    Ok(jt::ClusterJoinToken::issue(i)?)
}

plain_struct! {
    pub SdlcProductionAuthority { anchor: iso::ProductionTrustAnchor, pinned_root: PinnedTrustRoot, join_ledger: jt::JoinTokenLedger }
    pub SdlcDevAuthority { anchor: iso::DevTrustAnchor, join_ledger: jt::JoinTokenLedger }
    // r[impl kiln2.triad_native.aspen_service_fsm_host_drain]
    pub HostDrainServiceFsm { host: String, plan_tag: String, service_id: String, fsm_state: fsm::State, phase: Ps, manifest: PackedValue, manifest_ref: String, restart_policy: PackedValue, last_fsm_ref: String, step: u64, supervision_healthy: bool, last_receipt: Dsr }
}

macro_rules! impl_authority_common {
    ($anchor:ty, $receipt:ty, $admit:path) => {
        pub const fn anchor(&self) -> &$anchor {
            &self.anchor
        }
        pub fn cluster_id(&self) -> &str {
            self.anchor.cluster_id()
        }
        pub fn issue_wire_token(&self, i: &iso::TrustTokenIssueInput<'_>) -> BRes<String> {
            Ok(self.anchor.issue_wire_token(i)?)
        }
        pub fn redeem_join_token(
            &mut self,
            t: &jt::ClusterJoinToken,
            n: &str,
            e: u64,
        ) -> BRes<jt::JoinTokenRedemption> {
            Ok(self.join_ledger.redeem(t, n, e)?)
        }
        pub fn is_join_token_redeemed(&self, id: &str) -> bool {
            self.join_ledger.is_redeemed(id)
        }
        pub fn redeemed_join_token_count(&self) -> u64 {
            self.join_ledger.redeemed_count()
        }
        pub fn admit_wire_token(
            &self,
            t: &str,
            r: &iso::TrustAdmissionRequest<'_>,
        ) -> BRes<$receipt> {
            Ok($admit(&self.anchor, t, r)?)
        }
    };
}

impl SdlcProductionAuthority {
    pub fn verify_and_mint(
        i: &iso::ProductionAnchorInput<'_>,
        pinned_root: PinnedTrustRoot,
        sec: &str,
    ) -> BRes<Self> {
        let anchor = iso::ProductionTrustLoader::verify_and_mint(i)?;
        Ok(
            mk! { Self { join_ledger: jt::JoinTokenLedger::new(anchor.cluster_id(), sec)?, anchor, pinned_root } },
        )
    }
    const_getters! { pub fn pinned_root(&self) -> PinnedTrustRoot { self.pinned_root } }
    impl_authority_common!(
        iso::ProductionTrustAnchor,
        iso::ProductionAdmissionReceipt,
        iso::admit_production_wire_token
    );
}

impl SdlcDevAuthority {
    pub fn verify_and_mint(i: &iso::DevEphemeralAnchorInput<'_>, sec: &str) -> BRes<Self> {
        let anchor = iso::DevEphemeralCa::verify_and_mint(i)?;
        Ok(
            mk! { Self { join_ledger: jt::JoinTokenLedger::new(anchor.cluster_id(), sec)?, anchor } },
        )
    }
    impl_authority_common!(
        iso::DevTrustAnchor,
        iso::DevAdmissionReceipt,
        iso::admit_dev_wire_token
    );
}

copy_enum! { pub DrainDecision { Pending, Pass, Deny } }

def_fns! {
    #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
    #[serde(rename_all = "kebab-case")]
    pub enum DrainFsmState { Uninitialized, Initialized, StartupLocked, ServiceLockHeld, Serving, Draining, Stopped, StaleLockRecoveryPending, StaleLockRecovered, Failed }
    impl DrainFsmState {
        pub const ALL: [Self; 10] = [Self::Uninitialized, Self::Initialized, Self::StartupLocked, Self::ServiceLockHeld, Self::Serving, Self::Draining, Self::Stopped, Self::StaleLockRecoveryPending, Self::StaleLockRecovered, Self::Failed];
        pub const fn as_str(self) -> &'static str { map_match!(self => { Self::Uninitialized => "uninitialized", Self::Initialized => "initialized", Self::StartupLocked => "startup-locked", Self::ServiceLockHeld => "service-lock-held", Self::Serving => "serving", Self::Draining => "draining", Self::Stopped => "stopped", Self::StaleLockRecoveryPending => "stale-lock-recovery-pending", Self::StaleLockRecovered => "stale-lock-recovered", Self::Failed => "failed" }) }
        pub fn parse_wire(raw: &str) -> SRes<Self> { map_match!(raw => { "uninitialized" => Ok(Self::Uninitialized), "initialized" => Ok(Self::Initialized), "startup-locked" => Ok(Self::StartupLocked), "service-lock-held" => Ok(Self::ServiceLockHeld), "serving" => Ok(Self::Serving), "draining" => Ok(Self::Draining), "stopped" => Ok(Self::Stopped), "stale-lock-recovery-pending" => Ok(Self::StaleLockRecoveryPending), "stale-lock-recovered" => Ok(Self::StaleLockRecovered), "failed" => Ok(Self::Failed), _ => Err(ServiceFsmError::NodeFsm(format!("unsupported drain FSM state `{raw}`"))) }) }
    }
    impl DrainDecision {
        pub const ALL: [Self; 3] = [Self::Pending, Self::Pass, Self::Deny];
        pub const fn as_str(self) -> &'static str { map_match!(self => { Self::Pending => "pending", Self::Pass => "pass", Self::Deny => "deny" }) }
        pub fn parse_wire(raw: &str) -> SRes<Self> { map_match!(raw => { "pending" => Ok(Self::Pending), "pass" => Ok(Self::Pass), "deny" => Ok(Self::Deny), _ => Err(ServiceFsmError::Lifecycle(format!("unsupported drain decision `{raw}`"))) }) }
    }
}

macro_rules! impl_wire_enum_cmp {
    ($($t:ty),+ $(,)?) => {$(
        impl core::fmt::Display for $t { fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { f.write_str(self.as_str()) } }
        impl PartialEq<&str> for $t { fn eq(&self, other: &&str) -> bool { self.as_str() == *other } }
        impl PartialEq<str> for $t { fn eq(&self, other: &str) -> bool { self.as_str() == other } }
    )+};
}
impl_wire_enum_cmp!(DrainFsmState, DrainDecision);

dto! {
    pub CairnPackAdmissionReceipt { pub pack_id: String, pub component_ref: String, pub wit_ref: String, pub profile_ref: String, pub runtime_configuration_ref: String, pub imports: Vec<String>, pub capabilities: Vec<String>, pub admission_digest: Blake3Hex64 }
    // r[impl kiln2.triad_native.aspen_service_fsm_host_drain]
    pub ServiceFsmDrainReceipt { pub host: String, pub fsm_state: DrainFsmState, pub fsm_transition_ref: String, pub phase_receipt_ref: String, pub lifecycle_receipt_ref: String, pub supervision_report_ref: Option<String>, pub decision: DrainDecision, pub diagnostics: Vec<String>, pub receipt_digest: Blake3Hex64, pub non_claims: Vec<String> }
}

pub fn reviewed_cairn_component_profile() -> Rp {
    build_profile(
        [
            wp::COMPONENT_PROFILE_ID,
            wp::COMPONENT_WIT_PACKAGE,
            wp::COMPONENT_WIT_WORLD,
            wp::COMPONENT_WIT_SOURCE_REF,
        ],
        Vec::new(),
    )
}
pub fn reviewed_cairn_effects_profile() -> Rp {
    build_profile(
        [
            wp::HOST_PROFILE_ID,
            wp::HOST_WIT_PACKAGE,
            wp::HOST_WIT_WORLD,
            wp::HOST_WIT_SOURCE_REF,
        ],
        vec![wp::HOST_REQUEST_IMPORT.to_string()],
    )
}

fn build_profile([pid, pkg, world, src]: [&str; 4], allowed_imports: Vec<String>) -> Rp {
    use wc::model as m;
    let toolchain = mk! { m::ToolchainCohort { wasmtime: wp::COMPONENT_WASMTIME_VERSION.to_string(), wasm_tools: wp::COMPONENT_WASM_TOOLS_VERSION.to_string(), wasmparser: wp::COMPONENT_WASMPARSER_VERSION.to_string(), wit_bindgen: wp::COMPONENT_WIT_BINDGEN_VERSION.to_string(), wasmtime_wasi: wp::COMPONENT_WASMTIME_WASI_VERSION.to_string(), wasi_package: wp::COMPONENT_WASI_PACKAGE_VERSION.to_string() } };
    let wit = mk! { m::WitCohort { package: pkg.to_string(), world: world.to_string(), source_ref: src.to_string() } };
    let features = mk! { m::FeatureCohort { component_model: true, multi_value: true, bulk_memory: true, reference_types: true, simd: true, relaxed_simd: false, threads: false, tail_call: false, multi_memory: false, exceptions: false, gc: false, memory64: false, extended_const: false, function_references: false, custom_page_sizes: false, wide_arithmetic: false, component_async: false } };
    let determinism = mk! { m::DeterminismProfile { fuel_interruption: true, nan_canonicalization: true, relaxed_simd_deterministic: true, memory_growth: wp::COMPONENT_FIXED_GROWTH.to_string(), table_growth: wp::COMPONENT_FIXED_GROWTH.to_string(), host_inputs: wp::COMPONENT_RECORDED_HOST_INPUTS.to_string() } };
    let resources = mk! { m::ResourceLimits { fuel: wp::COMPONENT_FUEL_LIMIT, max_component_bytes: wp::COMPONENT_MAX_BYTES, max_wit_bytes: wp::COMPONENT_MAX_WIT_BYTES, max_memory_bytes: wp::COMPONENT_MAX_MEMORY_BYTES, max_table_elements: wp::COMPONENT_MAX_TABLE_ELEMENTS, max_instances: wp::COMPONENT_MAX_INSTANCES, max_memories: wp::COMPONENT_MAX_MEMORIES, max_tables: wp::COMPONENT_MAX_TABLES, max_stack_bytes: wp::COMPONENT_MAX_STACK_BYTES, max_hostcall_bytes: wp::COMPONENT_MAX_HOSTCALL_BYTES, max_result_bytes: wp::COMPONENT_MAX_RESULT_BYTES, max_concurrency: wp::COMPONENT_MAX_CONCURRENCY, max_imports: wp::COMPONENT_MAX_IMPORTS, max_exports: wp::COMPONENT_MAX_EXPORTS } };
    let non_claims = wp::COMPONENT_NON_CLAIMS
        .iter()
        .map(|e| (*e).to_string())
        .collect();
    mk! { m::RuntimeProfile { profile_id: pid.to_string(), evidence_scope: m::EvidenceScope::Production, runtime_strategy: wp::COMPONENT_RUNTIME_STRATEGY.to_string(), toolchain, wit, features, determinism, resources, slicing: None, allowed_imports, allowed_wasi_interfaces: Vec::new(), non_claims } }
}

pub fn admit_cairn_profile_export(e: wc::model::ProfileExport) -> BRes<Rp> {
    Ok(wp::admit_export(e)?)
}

pub fn admit_cairn_operation_pack<F>(
    pack_id: &str,
    p: &Rp,
    mat: Mat,
    facts: &Facts,
    grants: &[Grant],
    admit: F,
) -> BRes<(wc::admission::ExecutionPlan, CairnPackAdmissionReceipt)>
where
    F: FnOnce(&Rp, &Mat, &Facts) -> wc::model::Result<()>,
{
    let id = pack_id.trim();
    if id.is_empty() {
        return Err(AuthorityBridgeError::EmptyPackId);
    }
    wp::validate_runtime(p)?;
    let plan = wc::admission::plan_execution(p, mat, facts, grants, admit)?;
    let mut h = blake3::Hasher::new_derive_key(CAIRN_PACK_ADMISSION_DOMAIN);
    h.update(id.as_bytes());
    let refs = [
        &plan.component_ref,
        &plan.wit_ref,
        &plan.profile_ref,
        &plan.runtime_configuration_ref,
    ];
    for f in refs {
        h.update(b"\0");
        h.update(f.as_bytes());
    }
    let rcpt = mk! { CairnPackAdmissionReceipt { pack_id: id.to_string(), component_ref: plan.component_ref.clone(), wit_ref: plan.wit_ref.clone(), profile_ref: plan.profile_ref.clone(), runtime_configuration_ref: plan.runtime_configuration_ref.clone(), imports: plan.imports.clone(), capabilities: plan.capabilities.clone(), admission_digest: Blake3Hex64::hash_bytes(h.finalize().as_bytes()) } };
    Ok((plan, rcpt))
}

copy_enum! { pub DrainStagesStatus { Complete, Incomplete } }

// r[impl kiln2.triad_native.aspen_service_fsm_host_drain]
data_enum! { pub DrainSupervisionFault {
    RaftQuorumLost { healthy_voters: u16, required_quorum: u16 }, WatchdogSupervisionFailed { detail: String },
    RestartBudgetExhausted { attempts: u64, max_attempts: u64 }, OutOfOrderPhaseTransition { from: String, to: String },
} }

impl HostDrainServiceFsm {
    pub fn start(host: &str, plan_id: &Blake3Hex64) -> SRes<Self> {
        let (service_id, pid) = (format!("svc:drain-{host}"), plan_id.to_wire());
        let [auth, pol, res, eff] =
            ["authority", "policy", "resource", "effect"].map(|k| fsm_ref(k, host, &pid));
        let rp = roster::service_restart_policy_value(
            &mk! { roster::ServiceRestartPolicyInput { policy_id: format!("restart:{host}"), max_attempts: DRAIN_FSM_DEFAULT_MAX_RESTARTS, window_steps: 8, backoff_steps: 1, resource_refs: vec![res.clone()] } },
        )?;
        let m = roster::service_manifest_value(
            &mk! { roster::ServiceManifestInput { service_id: service_id.clone(), owner_authority_ref: auth.clone(), target_ref: fsm_ref("target", host, &pid), dependencies: Vec::new(), provided_assertion_refs: vec![fsm_ref("drain-plan", host, &pid)], restart_policy_ref: pb::canonical_hash(&rp), policy_refs: vec![pol.clone()], resource_refs: vec![res.clone()], effect_profile_refs: vec![eff] } },
        )?;
        let (fsm_state, last_fsm_ref) = bootstrap_draining_fsm(host, &pid, &auth, &pol, &res)?;
        let mut c = mk! { Self { host: host.to_string(), plan_tag: pid, service_id, fsm_state, phase: Ps::Ready, manifest_ref: pb::canonical_hash(&m), manifest: m, restart_policy: rp, last_fsm_ref, step: 1, supervision_healthy: true, last_receipt: empty_receipt(host) } };
        let r =
            phases::transition_receipt(&c.phase_in(Ps::Degraded, Pa::Degrade, "sdlc.drain.start"))?;
        c.phase = Ps::Degraded;
        c.finish_ok(
            "stop",
            &r.receipt_ref,
            DrainDecision::parse_wire(&r.decision)?,
            r.diagnostics,
        )?;
        Ok(c)
    }

    const_getters! {
        pub fn is_healthy(&self) -> bool { self.supervision_healthy }
        pub fn last_receipt(&self) -> &Dsr { &self.last_receipt }
    }

    pub fn evaluate_phase_transition(h: &str, from: Ps, to: Ps, act: Pa, step: u64) -> SRes<PTr> {
        let t = fsm_ref("phase-check", h, act.as_str());
        let inp = mk! { phases::TransitionInput { entity_kind: Ek::Service, entity_id: format!("svc:drain-{h}"), from_state: from, to_state: to, action: act, cause: format!("sdlc.drain.phase.{}", act.as_str()), policy_refs: vec![t.clone()], resource_refs: vec![t.clone()], evidence_refs: vec![t], supervisor_ref: None, logical_step: step } };
        phases::transition_receipt(&inp)
    }

    pub fn observe_stage(&mut self, stage: DrainStage, status: DrainStageStatus) -> SRes<Dsr> {
        if matches!(
            status,
            DrainStageStatus::Uncertain | DrainStageStatus::Failed
        ) {
            return self.halt_on_fault(&Fault::WatchdogSupervisionFailed {
                detail: format!("stage {stage:?} {status:?}"),
            });
        }
        self.step = self.step.saturating_add(1);
        let inp = mk! { phases::TransitionInput { from_state: Ps::Ready, ..self.phase_in(self.phase, Pa::Degrade, &format!("sdlc.drain.stage.{stage:?}")) } };
        self.finish_ok(
            "status",
            &phases::trace_event(&inp)?.event_ref,
            DrainDecision::Pass,
            Vec::new(),
        )
    }

    pub fn record_claims_transferred(&mut self) -> SRes<Dsr> {
        self.step = self.step.saturating_add(1);
        let r = phases::transition_receipt(&self.phase_in(
            Ps::Stopping,
            Pa::Stop,
            "sdlc.drain.transfer-claims",
        ))?;
        self.phase = Ps::Stopping;
        self.finish_ok(
            "stop",
            &r.receipt_ref,
            DrainDecision::parse_wire(&r.decision)?,
            r.diagnostics,
        )
    }

    pub fn verify_evacuation(&mut self, rem: usize, stages: DrainStagesStatus) -> SRes<Dsr> {
        self.step = self.step.saturating_add(1);
        let ev = mk! { fsm::Event { pending_inbox: u64::try_from(rem).unwrap_or(u64::MAX), drain_bound: 0, ..base_event("drain-complete", &self.fsm_state) } };
        let tr = fsm::evaluate_transition(&self.fsm_state, &ev)?;
        let ok = DrainDecision::parse_wire(&tr.decision)? == DrainDecision::Pass
            && stages == DrainStagesStatus::Complete
            && self.supervision_healthy;
        let to = if ok { Ps::Stopped } else { self.phase };
        let r = phases::transition_receipt(&self.phase_in(
            to,
            Pa::Stop,
            "sdlc.drain.verify-evacuation",
        ))?;
        let mut diag = tr.diagnostics;
        diag.extend(r.diagnostics);
        if ok {
            (self.fsm_state, self.last_fsm_ref, self.phase) =
                (tr.next_state, tr.transition_ref, Ps::Stopped);
        }
        self.finish_ok(
            "stop",
            &r.receipt_ref,
            if ok {
                DrainDecision::Pass
            } else {
                DrainDecision::Deny
            },
            diag,
        )
    }

    pub fn halt_on_fault(&mut self, fault: &Fault) -> SRes<Dsr> {
        self.supervision_healthy = false;
        self.step = self.step.saturating_add(1);
        let tr =
            fsm::evaluate_transition(&self.fsm_state, &base_event("failure", &self.fsm_state))?;
        (self.fsm_state, self.last_fsm_ref) = (tr.next_state, tr.transition_ref);
        let label = fault_label(fault);
        let r = phases::transition_receipt(&self.phase_in(Ps::Failed, Pa::Fail, &label))?;
        self.phase = Ps::Failed;
        let (rep, sup, mut diag) = self.run_watchdog(fault)?;
        diag.push(label);
        self.finish(
            "fail",
            &r.receipt_ref,
            DrainDecision::Deny,
            Some(rep.clone()),
            vec![rep, sup],
            diag,
        )
    }

    fn tag(&self, k: &str) -> String {
        fsm_ref(k, &self.host, &self.plan_tag)
    }

    fn phase_in(&self, to_state: Ps, action: Pa, cause: &str) -> phases::TransitionInput {
        mk! { phases::TransitionInput { entity_kind: Ek::Service, entity_id: self.service_id.clone(), from_state: self.phase, to_state, action, cause: cause.to_string(), policy_refs: vec![self.tag("policy")], resource_refs: vec![self.tag("resource")], evidence_refs: vec![self.last_fsm_ref.clone()], supervisor_ref: None, logical_step: self.step } }
    }

    fn finish_ok(
        &mut self,
        op: &str,
        p_ref: &str,
        dec: DrainDecision,
        diag: Vec<String>,
    ) -> SRes<Dsr> {
        self.finish(op, p_ref, dec, None, Vec::new(), diag)
    }

    fn finish(
        &mut self,
        op: &str,
        p_ref: &str,
        dec: DrainDecision,
        sup_r: Option<String>,
        sup: Vec<String>,
        diag: Vec<String>,
    ) -> SRes<Dsr> {
        let fsm_state = DrainFsmState::parse_wire(&self.fsm_state.state_name)?;
        let val = roster::service_lifecycle_receipt_value(
            &mk! { roster::ServiceLifecycleReceiptInput { operation: op.to_string(), decision: dec.as_str().to_string(), service_id: self.service_id.clone(), manifest_ref: Some(self.manifest_ref.clone()), status_ref: None, authority_refs: vec![self.tag("authority")], resource_refs: vec![self.tag("resource")], effect_profile_refs: vec![self.tag("effect")], supervision_refs: sup, diagnostics: diag.clone() } },
        )?;
        let lc = pb::canonical_hash(&val);
        let nc: Vec<String> = DRAIN_FSM_NON_CLAIMS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let packed = rec!["kiln2.aspen.service-fsm-drain-receipt.v1"; pb::string(&self.host), pb::string(fsm_state.as_str()), pb::string(&self.last_fsm_ref), pb::string(p_ref), pb::string(&lc), pb::string(sup_r.as_deref().unwrap_or("none")), pb::string(dec.as_str()), pb::sequence(diag.iter().map(pb::string).collect()), pb::sequence(nc.iter().map(pb::string).collect())];
        let rcpt = mk! { ServiceFsmDrainReceipt { host: self.host.clone(), fsm_state, fsm_transition_ref: self.last_fsm_ref.clone(), phase_receipt_ref: p_ref.to_string(), lifecycle_receipt_ref: lc, supervision_report_ref: sup_r, decision: dec, diagnostics: diag, receipt_digest: Blake3Hex64::hash_bytes(&encode_canonical(&packed)), non_claims: nc } };
        self.last_receipt = rcpt.clone();
        Ok(rcpt)
    }

    fn run_watchdog(&self, fault: &Fault) -> SRes<(String, String, Vec<String>)> {
        let (attempts, max_r) = map_match!(fault => { Fault::RestartBudgetExhausted { attempts, max_attempts } => (*attempts, *max_attempts), _ => (DRAIN_FSM_DEFAULT_MAX_RESTARTS, DRAIN_FSM_DEFAULT_MAX_RESTARTS) });
        let [auth, pol, res, eff] =
            ["authority", "policy", "resource", "effect"].map(|k| self.tag(k));
        let sup_id = format!("supervisor:{}", self.host);
        let owned = watchdog::service_owned_state_value(
            &mk! { watchdog::ServiceOwnedStateInput { service_id: self.service_id.clone(), manifest_ref: Some(self.manifest_ref.clone()), owned_assertion_refs: vec![self.last_fsm_ref.clone()], observer_refs: Vec::new(), live_ref_refs: Vec::new(), exposed_ref_refs: Vec::new(), pending_effect_refs: Vec::new(), foreign_ref_claims: Vec::new() } },
        )?;
        let link = roster::service_link_value(
            &mk! { roster::ServiceLinkInput { supervisor_id: sup_id.clone(), parent_service_id: self.service_id.clone(), child_service_id: self.service_id.clone(), propagation: "restart".to_string(), policy_refs: vec![pol.clone()] } },
        )?;
        let mon = roster::service_monitor_value(
            &mk! { roster::ServiceMonitorInput { monitor_id: format!("monitor:{}", self.host), service_id: self.service_id.clone(), observer_ref: auth.clone(), notification_policy: "failure".to_string(), policy_refs: vec![pol.clone()] } },
        )?;
        let ev = mk! { watchdog::ServiceSupervisionEvidenceInput { authority_refs: vec![auth], resource_refs: vec![res], revocation_refs: Vec::new(), retention_policy_refs: vec![pol.clone()], prior_lifecycle_refs: vec![self.last_fsm_ref.clone()], effect_log_refs: vec![eff] } };
        let suite = watchdog::service_supervision_suite_value(
            &mk! { watchdog::ServiceSupervisionSuiteInput { manifest: self.manifest.clone(), links: vec![link], monitors: vec![mon], restart_policy: self.restart_policy.clone(), owned_state: owned, restart_attempt: attempts, logical_step: self.step, evidence: ev } },
        )?;
        let run = watchdog::run_service_supervision_suite_value(&suite)?;
        let gate_ev = [watchdog::gate_service_supervision_report(&run.value)?.receipt_ref];
        let policy = mk! { phases::SupervisorPolicy { supervisor_id: sup_id, strategy: phases::RestartStrategy::Bounded, restart_window: Some(mk! { phases::RestartWindow { start_step: 0, end_step: self.step.saturating_add(8), max_restarts: max_r } }), policy_refs: vec![pol] } };
        let sup = phases::supervisor_decision_receipt(
            &mk! { phases::SupervisorDecisionInput { policy: &policy, child_id: &self.service_id, child_failure_ref: &run.report_ref, restart_count_in_window: attempts, logical_step: self.step, evidence_refs: &gate_ev } },
        )?;
        Ok((run.report_ref, sup.receipt_ref, sup.diagnostics))
    }
}

def_fns! {
    fn bootstrap_draining_fsm(host: &str, pid: &str, auth: &str, pol: &str, res: &str) -> SRes<(fsm::State, String)> {
        let [start_r, lock_r, shut_r] = ["startup", "lock", "shutdown"].map(|k| fsm_ref(k, host, pid));
        let mut st = mk! { fsm::State { state_name: DrainFsmState::Uninitialized.as_str().to_string(), state_ref: fsm_ref("init-state", host, pid), startup_ref: None, service_lock_ref: None, supervisor_policy_ref: None, heartbeat_count: 0, restart_count: 0 } };
        let steps = [raw_event("init", None, None), raw_event("startup", Some(start_r.clone()), None), raw_event("acquire-service-lock", Some(start_r.clone()), Some(lock_r.clone())), mk! { fsm::Event { authority_refs: vec![auth.to_string()], policy_refs: vec![pol.to_string()], resource_refs: vec![res.to_string()], ..raw_event("serve", Some(start_r.clone()), Some(lock_r.clone())) } }, mk! { fsm::Event { shutdown_ref: Some(shut_r), ..raw_event("shutdown-requested", Some(start_r), Some(lock_r)) } }];
        let mut last_ref = String::new();
        for ev in &steps { let tr = fsm::evaluate_transition(&st, ev)?; (st, last_ref) = (tr.next_state, tr.transition_ref); }
        Ok((st, last_ref))
    }
    fn base_event(n: &str, st: &fsm::State) -> fsm::Event { raw_event(n, st.startup_ref.clone(), st.service_lock_ref.clone()) }
    fn raw_event(n: &str, s: Option<String>, l: Option<String>) -> fsm::Event { mk! { fsm::Event { event_name: n.to_string(), startup_ref: s, service_lock_ref: l, supervisor_policy_ref: None, heartbeat_tick: 0, max_heartbeat_gap: 1, pending_inbox: 0, drain_bound: 0, max_restarts: DRAIN_FSM_DEFAULT_MAX_RESTARTS, stale_lock_observed: false, duplicate_runner_observed: false, shutdown_ref: None, authority_refs: Vec::new(), policy_refs: Vec::new(), resource_refs: Vec::new() } } }
    fn empty_receipt(h: &str) -> Dsr { mk! { ServiceFsmDrainReceipt { host: h.to_string(), fsm_state: DrainFsmState::Uninitialized, fsm_transition_ref: String::new(), phase_receipt_ref: String::new(), lifecycle_receipt_ref: String::new(), supervision_report_ref: None, decision: DrainDecision::Pending, diagnostics: Vec::new(), receipt_digest: Blake3Hex64::hash_bytes(&[]), non_claims: DRAIN_FSM_NON_CLAIMS.iter().map(|s| (*s).to_string()).collect() } } }
    fn fsm_ref(k: &str, h: &str, t: &str) -> String { pb::canonical_hash(&rec!["kiln2-drain-fsm-ref"; pb::string(k), pb::string(h), pb::string(t)]) }
    fn fault_label(fault: &Fault) -> String { map_match!(fault => { Fault::RaftQuorumLost { healthy_voters, required_quorum } => format!("raft-quorum-lost:{healthy_voters}<{required_quorum}"), Fault::WatchdogSupervisionFailed { detail } => format!("watchdog-supervision-failed:{detail}"), Fault::RestartBudgetExhausted { attempts, max_attempts } => format!("restart-budget-exhausted:{attempts}/{max_attempts}"), Fault::OutOfOrderPhaseTransition { from, to } => format!("out-of-order-phase-transition:{from}->{to}") }) }
    pub fn admit_host_containment_policy(update: &AutoContainmentPolicyUpdate) -> Result<AdmittedAutoContainmentPolicy, ContainmentPolicyError> { validate_auto_containment_policy_update(update) }
    pub fn evaluate_host_containment(policy: &AdmittedAutoContainmentPolicy, grant: Option<&ContainmentAuthorityGrant>, obs: &EbpfContainmentObservation, now_tick: u64) -> Result<ContainmentDecision, ContainmentPolicyError> { evaluate_ebpf_containment(policy, grant, obs, now_tick) }
    pub fn verify_protected_rescue_exemption(policy: &AdmittedAutoContainmentPolicy, obs: &EbpfContainmentObservation) -> Option<&'static str> { match_verified_protected_rescue(policy, obs).map(|e| e.rescue_id) }
    pub fn default_pinned_rescue_digests(seed_domain: &str) -> Vec<PinnedRescueBinaryDigest> { PROTECTED_RESCUE_ALLOWLIST.iter().map(|e| mk! { PinnedRescueBinaryDigest { rescue_id: e.rescue_id.to_string(), immutable_store_path: format!("{}0123456789abcdfghijklmnpqrsvwxyz-{}{}", e.required_store_prefix, e.rescue_id, e.required_store_binary_suffix), binary_digest_ref: format!("blake3:{}", Blake3Hex64::hash_bytes(format!("{seed_domain}:{}", e.rescue_id).as_bytes()).to_hex()) } }).collect() }
}

#[cfg(test)]
mod tests {
    use serde::{
        Deserialize, Serialize, Serializer,
        de::value::{Error as DeErr, StrDeserializer},
        ser::Impossible,
    };

    use super::*;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct WireSerErr(String);
    impl core::fmt::Display for WireSerErr {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str(&self.0)
        }
    }
    impl core::error::Error for WireSerErr {}
    impl serde::ser::Error for WireSerErr {
        fn custom<T: core::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct WireVariantSer;
    impl WireVariantSer {
        fn unsupported<T>() -> Result<T, WireSerErr> {
            Err(WireSerErr("expected unit enum variant".to_string()))
        }
    }
    impl Serializer for WireVariantSer {
        type Ok = String;
        type Error = WireSerErr;
        type SerializeSeq = Impossible<String, WireSerErr>;
        type SerializeTuple = Impossible<String, WireSerErr>;
        type SerializeTupleStruct = Impossible<String, WireSerErr>;
        type SerializeTupleVariant = Impossible<String, WireSerErr>;
        type SerializeMap = Impossible<String, WireSerErr>;
        type SerializeStruct = Impossible<String, WireSerErr>;
        type SerializeStructVariant = Impossible<String, WireSerErr>;

        fn serialize_bool(self, _: bool) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_i8(self, _: i8) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_i16(self, _: i16) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_i32(self, _: i32) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_i64(self, _: i64) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_u8(self, _: u8) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_u16(self, _: u16) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_u32(self, _: u32) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_u64(self, _: u64) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_f32(self, _: f32) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_f64(self, _: f64) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_char(self, _: char) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_str(self, v: &str) -> Result<String, WireSerErr> {
            Ok(v.to_string())
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_none(self) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_unit(self) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_unit_variant(
            self,
            _: &'static str,
            _: u32,
            variant: &'static str,
        ) -> Result<String, WireSerErr> {
            Ok(variant.to_string())
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: &T,
        ) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: &T,
        ) -> Result<String, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_tuple_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleStruct, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_tuple_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeTupleVariant, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_struct(
            self,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStruct, WireSerErr> {
            Self::unsupported()
        }
        fn serialize_struct_variant(
            self,
            _: &'static str,
            _: u32,
            _: &'static str,
            _: usize,
        ) -> Result<Self::SerializeStructVariant, WireSerErr> {
            Self::unsupported()
        }
    }

    #[test]
    fn drain_fsm_state_and_decision_serde_and_parse_wire_roundtrip() -> SRes<()> {
        for state in DrainFsmState::ALL {
            let wire = state.as_str();
            assert!(!wire.is_empty());
            assert_eq!(DrainFsmState::parse_wire(wire)?, state);
            assert_eq!(state.to_string(), wire);
            assert_eq!(state, wire);
            let encoded = state
                .serialize(WireVariantSer)
                .map_err(|e| ServiceFsmError::NodeFsm(e.0))?;
            assert_eq!(encoded, wire);
            let decoded = DrainFsmState::deserialize(StrDeserializer::<DeErr>::new(&encoded))
                .map_err(|e| ServiceFsmError::NodeFsm(e.to_string()))?;
            assert_eq!(decoded, state);
        }

        for invalid in [
            "",
            "unknown",
            "Draining",
            "startup_locked",
            "running",
            "degraded",
        ] {
            assert!(matches!(
                DrainFsmState::parse_wire(invalid),
                Err(ServiceFsmError::NodeFsm(_))
            ));
            assert!(DrainFsmState::deserialize(StrDeserializer::<DeErr>::new(invalid)).is_err());
        }

        for dec in DrainDecision::ALL {
            let wire = dec.as_str();
            assert!(!wire.is_empty());
            assert_eq!(DrainDecision::parse_wire(wire)?, dec);
            assert_eq!(dec.to_string(), wire);
            assert_eq!(dec, wire);
            let encoded = dec
                .serialize(WireVariantSer)
                .map_err(|e| ServiceFsmError::Lifecycle(e.0))?;
            assert_eq!(encoded, wire);
            let decoded = DrainDecision::deserialize(StrDeserializer::<DeErr>::new(&encoded))
                .map_err(|e| ServiceFsmError::Lifecycle(e.to_string()))?;
            assert_eq!(decoded, dec);
        }

        for invalid in ["", "unknown", "PASS", "allow", "error"] {
            assert!(matches!(
                DrainDecision::parse_wire(invalid),
                Err(ServiceFsmError::Lifecycle(_))
            ));
            assert!(DrainDecision::deserialize(StrDeserializer::<DeErr>::new(invalid)).is_err());
        }
        Ok(())
    }

    #[test]
    fn empty_receipt_has_typed_non_placeholder_defaults_and_deterministic_digest() -> SRes<()> {
        let init = empty_receipt("aspen1");
        assert_eq!(init.fsm_state, DrainFsmState::Uninitialized);
        assert_eq!(init.fsm_state, "uninitialized");
        assert!(!init.fsm_state.as_str().is_empty());
        assert_eq!(init.decision, DrainDecision::Pending);
        assert_eq!(init.decision, "pending");
        assert!(!init.decision.as_str().is_empty());

        let plan_id = Blake3Hex64::hash_bytes(b"drain-digest-parity");
        let fsm = HostDrainServiceFsm::start("aspen1", &plan_id)?;
        let rcpt = fsm.last_receipt();
        assert_eq!(rcpt.fsm_state, DrainFsmState::Draining);
        assert_eq!(rcpt.fsm_state, "draining");
        assert_eq!(rcpt.decision, DrainDecision::Pass);
        assert_eq!(rcpt.decision, "pass");

        let packed = rec!["kiln2.aspen.service-fsm-drain-receipt.v1";
            pb::string(&rcpt.host),
            pb::string(rcpt.fsm_state.as_str()),
            pb::string(&rcpt.fsm_transition_ref),
            pb::string(&rcpt.phase_receipt_ref),
            pb::string(&rcpt.lifecycle_receipt_ref),
            pb::string(rcpt.supervision_report_ref.as_deref().unwrap_or("none")),
            pb::string(rcpt.decision.as_str()),
            pb::sequence(rcpt.diagnostics.iter().map(pb::string).collect()),
            pb::sequence(rcpt.non_claims.iter().map(pb::string).collect()),
        ];
        assert_eq!(
            rcpt.receipt_digest,
            Blake3Hex64::hash_bytes(&encode_canonical(&packed))
        );
        Ok(())
    }
}
