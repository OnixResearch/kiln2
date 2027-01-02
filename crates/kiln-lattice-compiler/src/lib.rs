#![forbid(unsafe_code)]
//! Pure SDLC workflow compiler, DAG scheduler, wave-frontier compiler, and Lattice bridge for `OnixResearch/kiln2`.

pub mod autonomous_fsm;
pub mod compiler;
pub mod dag;
pub mod host_topology;
pub mod incidents;
pub mod promotion;
pub mod reconnect;
pub mod rising_tide_mandate;
pub mod speculative_dispatch;
pub mod wave_dispatch;

pub use autonomous_fsm::*;
pub use compiler::{
    CairnVerificationSpec, CompiledWorkflow, CompilerError, DEFAULT_WORKFLOW_PLATFORM,
    HostDrainCompileOptions, MergeTrainBatchSpec, SDLC_MAX_EDGES, SDLC_MAX_LOG_READ_BYTES,
    SDLC_MAX_LOG_REFERENCES, SDLC_MAX_NODES, SDLC_MAX_TOTAL_LOG_BYTES, WorkflowKind,
    compile_cairn_verification_workflow, compile_host_drain_workflow, compile_merge_train_workflow,
    sdlc_capability_profile,
};
pub use dag::{
    AdmittedSdlcDag, AmbientTokenOrder, Bottleneck, CAIRN_CHANGES_PARTITION_NAME,
    CAIRN_DAG_SUBMISSION_ENVELOPE_SCHEMA, CairnDagSubmissionEnvelope, DagError, DependencyOracle,
    ExecutionGraphEdge, ExecutionGraphNode, ExecutionGraphPlan, ExecutionGraphTopology,
    ExecutionGroup, FencedJobClaim, FencedJobOwnershipRegistry, GraphDiagnostic,
    GraphDiagnosticCode, JOB_FENCED_CLAIM_SCHEMA, JobClaimRequest, JobDag, JobDagError, JobEdge,
    JobFenceError, JobFenceToken, JobNode, JobOutputRequest, JobOwnershipPhase, MAX_JOB_EDGES,
    MAX_JOB_NODES, MoltenExecutionPlan, MoltenPackedValue, ResumeDecision,
    SDLC_EXECUTION_DAG_SCHEMA, SdlcAmbientTokenOrder, SdlcDependencyOracle, SdlcExecutionDag,
    SdlcExecutionDagSummary, SdlcFencedJobCoordinator, StepAction, StepState, StepTransitionError,
    admit_cairn_job_output_request, admit_graph, admit_molten_node, admit_sdlc_dag,
    build_cairn_submission_envelope, compile_cairn_execution_dag, compile_drain_execution_dag,
    compile_merge_batch_dag, compile_workflow_execution_dag, dependencies_ready,
    direct_dependencies, direct_dependents, ensure_count_at_most, is_terminal_state, ready_nodes,
    resume_decision, schedule_molten_topology, transition_step_state,
    validate_cairn_submission_envelope, validate_graph_topology, validate_node_id,
    would_create_cycle,
};
pub use host_topology::{
    HOST_CONTROL_PROTOCOL_VERSION, HOST_EVACUATION_TOPOLOGY_SCHEMA, HostControlEnvelope,
    HostControlError, HostEvacuationTopology, HostEvacuationTopologySummary, HostOperation,
    HostResourceKind, HostSelector, HostSelectorDraft, HostSemanticStatus, HostTopologyError,
    HostTopologyResource, HostTopologyResourceDraft, HostTopologySnapshot,
    HostTopologySnapshotDraft, MappingError, NegotiationState, PhysicalHostObservation,
    SelectorLifetime, SelectorWire, SemanticStatus, StreamItem, StreamState, TopologyCommand,
    TopologyCommandDraft, advance_evacuation_stream, advance_stream, map_animus_status,
    validate_drain_host_topology, validate_scoped_index,
};
pub use incidents::{
    DEFAULT_NON_RETRYABLE_ERROR_CODES, IncidentError, IncidentSeverity, LatticeRunIncident,
    MAX_INCIDENT_SUMMARY_CHARS, MNEME_INCIDENT_SIGNAL_SCHEMA, MnemeIncidentSignal, RetryDecision,
    RetryError, RetryPolicy, compute_incident_fingerprint, default_sdlc_retry_policy,
    evaluate_retry, ingest_failed_run_incident,
};
pub use promotion::{
    EvidenceProvenanceClass, HostEndpointObservation, MIN_MULTI_HOST_PHYSICAL_HOSTS,
    PromotionError, PromotionProfile, RISING_TIDE_GATE_SCHEMA, RisingTideGateVerdict,
    RisingTidePromotionGate, RisingTideViolation, RisingTideViolationCode, SdlcPromotionAssessment,
    StageEvidenceObservation, StageExecutionStatus, build_promotion_gate,
    evaluate_rising_tide_promotion_gate, evaluate_sdlc_promotion,
    is_forbidden_shell_glue_executable, provenance_satisfies_strict, require_promoted,
};
pub use reconnect::{
    DrainGuestReconnectReceipt, DrainReconnectError, GUEST_RECONNECT_SCHEMA, GuestSessionBinding,
    PendingDrainReconnect, ReconnectPhase, ReconnectRefusal, ReconnectRequest, admit_guest_binding,
    admit_initial_binding, begin_drain_guest_evacuation, begin_reconnect, checkpoint_digest_wire,
    compute_handoff_token, confirm_drain_guest_evacuation, confirm_reconnect, fence_frame,
    fence_guest_frame, halt_drain_guest_evacuation_uncertain, mark_reconnect_uncertain,
    verify_handoff_token,
};
pub use rising_tide_mandate::{
    ALGORITHM_BLAKE3, ALGORITHM_ED25519, ArtifactRef, ArtifactStatement, AuthenticationDecision,
    AuthenticationIssue, AuthenticationPolicy, AuthenticationScope, CryptographicObservation,
    ED25519_PUBLIC_KEY_PROFILE_V1, KeyCurrentness, MandateAuthAttestation, MandateProvenanceClass,
    MandateStageEvidence, MandateViolation, MandateViolationCode, POLICY_SCHEMA_V1,
    RISING_TIDE_MANDATE_SCHEMA, RisingTideMandateError, RisingTideMandateReport,
    STATEMENT_SCHEMA_V1, SignatureEvidence, TrustedKeyObservation,
    VALENCE_EVIDENCE_ENVELOPE_SCHEMA, ValenceEvidenceEnvelope, enforce_rising_tide_mandate,
    evaluate_authentication, evaluate_rising_tide_mandate, mandate_provenance_satisfies_strict,
    plan_evidence_binding_transition, required_non_claims, trace_evidence_reachability,
};
pub use speculative_dispatch::{
    DispatchAdmissionPolicy, DispatchRejectReason, DispatchRoute, ExecutabilityVerdict,
    MAX_SPECULATIVE_BATCH_SIZE, ProofReceiptRef, QuarantineReason, RepoTier,
    SPECULATIVE_DISPATCH_SCHEMA, SpeculativeTrainBatch, SpeculativeTrainItem,
    evaluate_cairn_executability, evaluate_speculative_dispatch, speculative_dispatch_digest,
};
pub use wave_dispatch::{
    CAP_ASPEN_CORE, CAP_AUTONOMOUS_NON_TCB, CAP_MANTLE_NO_NIX, CAP_TCB_HUMAN_BAN5,
    COW_WORKSPACE_FENCE_SCHEMA, COW_WORKSPACE_PROVIDERS, ClaimUnitsManifest, CompiledWaveManifest,
    CowLeaseState, CowWorkspaceFencePlan, CowWorkspaceFenceRequest, CowWorkspaceLease,
    DeferredWaveCandidate, DispatchCapabilityTag, FastPathFenceReceipt, FenceReceiptState,
    WAVE_DISPATCH_MANIFEST_SCHEMA, WORKER_EXECUTORS, WaveCandidate, WaveDispatchError,
    WaveFrontierRequest, WaveQueueItem, WorkerLeaseIdentity, WorkspaceIsolation,
    admit_cow_workspace_fence, classify_footprint_capability, compile_wave_frontier,
    is_verified_physical_host, unit_intersects_tcb, verify_parallel_wave_conflict_free,
};

pub(crate) fn b3_sep(h: &mut blake3::Hasher, sep: &[u8], parts: &[&[u8]]) {
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h.update(sep);
        }
        h.update(p);
    }
}

pub(crate) fn b3_init(domain: &[u8], parts: &[&[u8]]) -> blake3::Hasher {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    b3_sep(&mut h, b"\0", parts);
    h
}

pub(crate) fn b3_done(h: &blake3::Hasher) -> kiln_domain::Blake3Hex64 {
    kiln_domain::Blake3Hex64::hash_bytes(h.finalize().as_bytes())
}

macro_rules! dto {
    ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? })*) => {$(
        $(#[$m])* #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)] pub struct $name { $($(#[$fm])* pub $f: $t,)* }
    )*};
}
macro_rules! mk {
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } };
}
macro_rules! err_enum {
    ($(#[$m:meta])* pub enum $name:ident { $($(#[$vm:meta])* $v:ident $(($($t:tt)*))? $({ $($f:tt)* })?),* $(,)? }) => {
        $(#[$m])* #[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
        pub enum $name { $($(#[$vm])* $v $(($($t)*))? $({ $($f)* })?,)* }
    };
}
macro_rules! bail_if {
    ($cond:expr, $err:expr) => {
        if $cond {
            return Err($err);
        }
    };
}
macro_rules! h_put {
    ($h:expr, $($c:expr),+ $(,)?) => { { $($h.update($c);)+ } };
}
macro_rules! wire_enum {
    ($(#[$m:meta])* pub enum $name:ident ($fn:ident) { $($v:ident => $s:literal),* $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
        pub enum $name { $(#[serde(rename = $s)] $v,)* }
        impl $name { pub const fn $fn(self) -> &'static str { match self { $(Self::$v => $s,)* } } }
        impl std::fmt::Display for $name { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.$fn()) } }
    };
}
macro_rules! def_fns { ($($item:item)*) => { $($item)* }; }
pub(crate) use {bail_if, def_fns, dto, err_enum, h_put, mk, wire_enum};

#[cfg(test)]
mod tests {
    use std::error::Error;

    use kiln_domain::{
        Blake3Hex64, DrainStage, FleetDisruptionBudget, HostDrainPlan, HostDrainRequest,
        MergeGateVerdict, MergeTrainEntry, MergeTrainInput, evaluate_merge_gate,
    };
    use lattice_workflow_contract::{
        Identity, Label, graph_identity, request_identity, validate_request,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    fn sample_digest(seed: &[u8]) -> Blake3Hex64 {
        Blake3Hex64::hash_bytes(seed)
    }

    fn sample_identity(seed: &[u8]) -> Result<Identity, Box<dyn Error>> {
        let digest = sample_digest(seed);
        Identity::new(digest.to_wire()).map_err(|err| format!("{err}").into())
    }

    fn sample_cairn_spec() -> CairnVerificationSpec {
        CairnVerificationSpec {
            change_id: "cutover-to-kiln2".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            revision: "pijul:change-abc123".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: sample_digest(b"policy-v1"),
            pipeline_revision_digest: sample_digest(b"pipeline-v1"),
            attempt: 1,
            run_octet_seams: true,
            run_lean_proof_check: true,
            extra_checks: vec!["conformance".to_owned(), "ban5-deny".to_owned()],
        }
    }

    fn sample_drain_plan() -> Result<HostDrainPlan, Box<dyn Error>> {
        let req = HostDrainRequest {
            host: "host-alpha".to_owned(),
            destination_host: "host-beta".to_owned(),
            reason: "kernel upgrade".to_owned(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-vm-01".to_owned(), "guest-vm-02".to_owned()],
            pinned_workload_ids: vec!["gpu-worker-01".to_owned()],
            allow_pinned_stop: true,
            now_ms: 1_700_000_000_000,
        };
        Ok(HostDrainPlan::plan(&req)?)
    }

    #[test]
    fn cairn_verification_compiles_deterministically_and_validates() -> TestResult {
        let spec = sample_cairn_spec();
        let compiled_a = compile_cairn_verification_workflow(&spec)?;
        let compiled_b = compile_cairn_verification_workflow(&spec)?;

        assert_eq!(compiled_a, compiled_b);
        assert_eq!(compiled_a.kind, WorkflowKind::CairnVerification);
        assert_eq!(compiled_a.request.identity, compiled_a.request_identity);
        assert_eq!(
            compiled_a.request_identity,
            request_identity(&compiled_a.request)
        );
        assert_eq!(
            compiled_a.request.graph.identity,
            graph_identity(&compiled_a.request.graph)
        );
        assert_eq!(
            validate_request(&compiled_a.capability_profile, &compiled_a.request),
            Ok(())
        );
        // validate + cargo-test + octet + lean + 2 extra checks + emit-verdict = 7 nodes
        assert_eq!(compiled_a.request.graph.nodes.len(), 7);
        // 5 fan-out edges + 5 fan-in edges = 10 edges
        assert_eq!(compiled_a.request.graph.edges.len(), 10);

        // JSON round-trip for kiln-projections / kiln-cli inspection.
        let json = serde_json::to_string(&compiled_a)?;
        let decoded: CompiledWorkflow = serde_json::from_str(&json)?;
        assert_eq!(decoded, compiled_a);
        Ok(())
    }

    #[test]
    fn cairn_verification_rejects_empty_fields_zero_attempt_and_duplicate_checks() {
        let mut bad_attempt = sample_cairn_spec();
        bad_attempt.attempt = 0;
        assert_eq!(
            compile_cairn_verification_workflow(&bad_attempt),
            Err(CompilerError::InvalidAttempt(0))
        );

        let mut dup_checks = sample_cairn_spec();
        dup_checks.extra_checks = vec!["lint".to_owned(), "lint".to_owned()];
        assert_eq!(
            compile_cairn_verification_workflow(&dup_checks),
            Err(CompilerError::DuplicateItem {
                field: "extra_checks",
                value: "lint".to_owned(),
            })
        );

        let mut bad_provider = sample_cairn_spec();
        bad_provider.source_provider = "INVALID PROVIDER".to_owned();
        assert!(matches!(
            compile_cairn_verification_workflow(&bad_provider),
            Err(CompilerError::InvalidLabel {
                field: "source_provider",
                ..
            })
        ));
    }

    #[test]
    fn merge_train_batch_compiles_deterministically_regardless_of_input_order() -> TestResult {
        let entry_a = MergeTrainEntry {
            change_id: "chg-a".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: sample_digest(b"head-a"),
            priority: 10,
        };
        let entry_b = MergeTrainEntry {
            change_id: "chg-b".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: sample_digest(b"head-b"),
            priority: 20,
        };

        let verdict_a = evaluate_merge_gate(&MergeTrainInput {
            entry: entry_a.clone(),
            changed_files: vec!["crates/kiln-projections/src/lib.rs".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;
        let verdict_b = evaluate_merge_gate(&MergeTrainInput {
            entry: entry_b.clone(),
            changed_files: vec!["crates/kiln-cli/src/main.rs".to_owned()],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: Vec::new(),
            negative_deny_receipts: Vec::new(),
        })?;

        let spec_1 = MergeTrainBatchSpec {
            batch_id: "batch-001".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            base_revision: "main-rev-42".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: sample_digest(b"merge-policy"),
            pipeline_revision_digest: sample_digest(b"merge-pipeline"),
            attempt: 1,
            entries: vec![entry_a.clone(), entry_b.clone()],
            verdicts: vec![verdict_a.clone(), verdict_b.clone()],
        };
        let spec_2 = MergeTrainBatchSpec {
            entries: vec![entry_b, entry_a],
            verdicts: vec![verdict_b, verdict_a],
            ..spec_1.clone()
        };

        let compiled_1 = compile_merge_train_workflow(&spec_1)?;
        let compiled_2 = compile_merge_train_workflow(&spec_2)?;
        assert_eq!(compiled_1.request_identity, compiled_2.request_identity);
        assert_eq!(compiled_1.kind, WorkflowKind::MergeTrain);
        assert_eq!(
            validate_request(&compiled_1.capability_profile, &compiled_1.request),
            Ok(())
        );
        // merge + 2 verify + suite + gate + publish = 6 nodes
        assert_eq!(compiled_1.request.graph.nodes.len(), 6);
        // 2 (merge->verify) + 2 (verify->suite) + 1 (suite->gate) + 1 (gate->publish) = 6 edges
        assert_eq!(compiled_1.request.graph.edges.len(), 6);
        Ok(())
    }

    #[test]
    fn merge_train_fails_closed_on_rejected_verdict_or_repo_mismatch() {
        let entry = MergeTrainEntry {
            change_id: "chg-bad".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: sample_digest(b"head-bad"),
            priority: 5,
        };
        let rejected = MergeGateVerdict {
            change_id: "chg-bad".to_owned(),
            admitted: false,
            reasons: vec!["Ban 5: missing deny receipt".to_owned()],
            gate_digest: sample_digest(b"gate-bad"),
        };
        let spec = MergeTrainBatchSpec {
            batch_id: "batch-002".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            base_revision: "main-rev-43".to_owned(),
            source_provider: "pijul".to_owned(),
            platform: DEFAULT_WORKFLOW_PLATFORM.to_owned(),
            policy_digest: sample_digest(b"merge-policy"),
            pipeline_revision_digest: sample_digest(b"merge-pipeline"),
            attempt: 1,
            entries: vec![entry],
            verdicts: vec![rejected],
        };
        assert!(matches!(
            compile_merge_train_workflow(&spec),
            Err(CompilerError::MergeTrainRejected { .. })
        ));

        let mut mismatch = spec;
        mismatch.repo = "OnixResearch/other".to_owned();
        mismatch.verdicts.clear();
        assert!(matches!(
            compile_merge_train_workflow(&mismatch),
            Err(CompilerError::MergeTrainRepoMismatch { .. })
        ));
    }

    #[test]
    fn host_drain_plan_compiles_sequential_stages_and_validates() -> TestResult {
        let plan = sample_drain_plan()?;
        let options = HostDrainCompileOptions::new(
            sample_digest(b"drain-policy"),
            sample_digest(b"drain-pipeline"),
            1,
        );
        let compiled = compile_host_drain_workflow(&plan, &options)?;

        assert_eq!(compiled.kind, WorkflowKind::HostDrain);
        assert_eq!(compiled.request.source, None);
        assert_eq!(
            validate_request(&compiled.capability_profile, &compiled.request),
            Ok(())
        );
        assert_eq!(compiled.request.graph.nodes.len(), plan.stages.len());
        assert_eq!(
            compiled.request.graph.edges.len(),
            plan.stages.len().saturating_sub(1)
        );

        let mut dup_plan = plan;
        dup_plan.stages.push(DrainStage::CordonHost);
        assert_eq!(
            compile_host_drain_workflow(&dup_plan, &options),
            Err(CompilerError::DuplicateDrainStage(DrainStage::CordonHost))
        );
        Ok(())
    }

    #[test]
    fn rising_tide_promotion_enforces_multi_host_non_substitution_and_zero_glue() -> TestResult {
        let wf_id = sample_identity(b"workflow-01")?;

        // Refuse single-host multi-host floor downgrade.
        assert_eq!(
            build_promotion_gate(PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: 1,
            }),
            Err(PromotionError::InsufficientMultiHostFloor {
                requested: 1,
                minimum: MIN_MULTI_HOST_PHYSICAL_HOSTS,
            })
        );

        // Strict non-substitutable provenance check.
        assert!(provenance_satisfies_strict(
            EvidenceProvenanceClass::FreshPhysicalHost,
            EvidenceProvenanceClass::FreshPhysicalHost
        ));
        assert!(!provenance_satisfies_strict(
            EvidenceProvenanceClass::CassetteReplay,
            EvidenceProvenanceClass::FreshPhysicalHost
        ));
        assert!(!provenance_satisfies_strict(
            EvidenceProvenanceClass::FreshPhysicalHost,
            EvidenceProvenanceClass::DeterministicChaosControlVm
        ));

        let valid_stage = StageEvidenceObservation {
            stage_id: "fleet-qualify".to_owned(),
            status: StageExecutionStatus::Passed,
            provenance: EvidenceProvenanceClass::FreshPhysicalHost,
            executable: "kiln-cli".to_owned(),
            host_endpoints: vec![
                HostEndpointObservation {
                    physical_host_id: "node-a".to_owned(),
                    routable_address: "10.0.10.11:7781".to_owned(),
                },
                HostEndpointObservation {
                    physical_host_id: "node-b".to_owned(),
                    routable_address: "10.0.10.12:7781".to_owned(),
                },
            ],
            non_claims: vec!["does not prove kernel hardware errata absence".to_owned()],
        };
        let promoted = evaluate_sdlc_promotion(
            "cand-01",
            &wf_id,
            PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: 2,
            },
            std::slice::from_ref(&valid_stage),
        )?;
        assert!(promoted.verdict.is_promoted());
        assert_eq!(require_promoted(&promoted), Ok(()));

        // Same-host IP aliasing, shell glue, and cassette replay must all fail closed.
        let spoofed_stage = StageEvidenceObservation {
            provenance: EvidenceProvenanceClass::CassetteReplay,
            executable: "bash".to_owned(),
            host_endpoints: vec![
                HostEndpointObservation {
                    physical_host_id: "node-a".to_owned(),
                    routable_address: "10.0.10.11:7781".to_owned(),
                },
                HostEndpointObservation {
                    physical_host_id: "node-b".to_owned(),
                    routable_address: "10.0.10.11:7781".to_owned(),
                },
            ],
            ..valid_stage
        };
        let refused = evaluate_sdlc_promotion(
            "cand-02",
            &wf_id,
            PromotionProfile::FleetMultiHost {
                min_distinct_physical_hosts: 2,
            },
            &[spoofed_stage],
        )?;
        assert!(!refused.verdict.is_promoted());
        assert!(
            refused
                .verdict
                .has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
        );
        assert!(
            refused
                .verdict
                .has_violation(RisingTideViolationCode::ShellGlueForbidden)
        );
        assert!(
            refused
                .verdict
                .has_violation(RisingTideViolationCode::SameHostSubstitution)
        );
        assert!(matches!(
            require_promoted(&refused),
            Err(PromotionError::GateRefused { .. })
        ));
        Ok(())
    }

    #[test]
    fn drain_guest_reconnect_advances_monotonic_epoch_and_fences_source() -> TestResult {
        let plan = sample_drain_plan()?;
        let initial = admit_guest_binding("sess-10", "att-1", "guest-vm-01", "host-alpha", 40)?;
        assert_eq!(initial.epoch, 1);
        assert_eq!(fence_guest_frame(&initial, 1, "host-alpha"), Ok(()));

        // Guest not in drain plan must fail closed.
        let stranger = admit_guest_binding("sess-99", "att-1", "guest-unknown", "host-alpha", 40)?;
        let ckpt = sample_digest(b"guest-checkpoint-1");
        assert!(matches!(
            begin_drain_guest_evacuation(&plan, &stranger, 41, &ckpt),
            Err(DrainReconnectError::GuestNotInDrainPlan { .. })
        ));

        // Stale placement fence must fail closed.
        assert_eq!(
            begin_drain_guest_evacuation(&plan, &initial, 40, &ckpt),
            Err(DrainReconnectError::Refused(
                ReconnectRefusal::StalePlacementFence {
                    current: 40,
                    got: 40,
                }
            ))
        );

        let pending = begin_drain_guest_evacuation(&plan, &initial, 41, &ckpt)?;
        assert_eq!(
            fence_guest_frame(&pending.pending_binding, 1, "host-alpha"),
            Err(DrainReconnectError::Refused(
                ReconnectRefusal::PhaseNotActive
            ))
        );

        // Forged handoff token fails closed.
        let bad_token = checkpoint_digest_wire(&sample_digest(b"forged"));
        assert_eq!(
            confirm_drain_guest_evacuation(&pending, "host-beta", 2, 41, &bad_token),
            Err(DrainReconnectError::Refused(
                ReconnectRefusal::HandoffTokenMismatch
            ))
        );

        // Valid confirmation emits deterministic receipt and fences retired source host.
        let receipt =
            confirm_drain_guest_evacuation(&pending, "host-beta", 2, 41, &pending.handoff_token)?;
        assert_eq!(receipt.previous_epoch, 1);
        assert_eq!(receipt.new_epoch, 2);
        assert_eq!(receipt.previous_placement_fence, 40);
        assert_eq!(receipt.new_placement_fence, 41);
        assert_eq!(receipt.destination_host, "host-beta");
        assert_ne!(receipt.previous_epoch_receipt, receipt.new_epoch_receipt);

        assert_eq!(fence_guest_frame(&receipt.binding, 2, "host-beta"), Ok(()));
        assert_eq!(
            fence_guest_frame(&receipt.binding, 1, "host-alpha"),
            Err(DrainReconnectError::Refused(ReconnectRefusal::StaleEpoch {
                expected: 2,
                got: 1,
            }))
        );
        assert_eq!(
            fence_guest_frame(&receipt.binding, 2, "host-alpha"),
            Err(DrainReconnectError::Refused(
                ReconnectRefusal::HostMismatch {
                    active_host: "host-beta".to_owned(),
                    frame_host: "host-alpha".to_owned(),
                }
            ))
        );

        // Lost reply locks session into Uncertain.
        let uncertain = halt_drain_guest_evacuation_uncertain(&pending, "transport timeout")?;
        assert!(matches!(uncertain.phase, ReconnectPhase::Uncertain { .. }));
        Ok(())
    }

    #[test]
    fn failed_run_incident_ingestion_deduplicates_and_classifies_retries() -> TestResult {
        let policy = default_sdlc_retry_policy();
        let failed_node = Label::new("02-cargo-test".to_owned()).map_err(|err| format!("{err}"))?;

        let transient = LatticeRunIncident {
            workflow_kind: WorkflowKind::CairnVerification,
            request_identity: sample_identity(b"req-1")?,
            execution_identity: sample_identity(b"exec-1")?,
            failed_node_id: failed_node.clone(),
            attempt_number: 1,
            error_code: "E_TRANSIENT_RPC_TIMEOUT".to_owned(),
            error_summary: "upstream store timed out\nwith control".to_owned(),
            effect_uncertain: false,
            observed_at_ms: 1_700_000_001_000,
            repo: Some("OnixResearch/kiln2".to_owned()),
            host: Some("host-alpha".to_owned()),
        };

        let signal_1 = ingest_failed_run_incident(&transient, &policy)?;
        assert_eq!(signal_1.schema, MNEME_INCIDENT_SIGNAL_SCHEMA);
        assert_eq!(signal_1.severity, IncidentSeverity::Transient);
        assert!(!signal_1.requires_operator_attention);
        assert!(matches!(
            signal_1.retry_decision,
            RetryDecision::RetryAfterMs(delay) if delay > 0
        ));
        assert!(!signal_1.error_summary.contains('\n'));

        // Second occurrence on a new execution shares fingerprint, differs in occurrence_digest.
        let retry_exhausted = LatticeRunIncident {
            execution_identity: sample_identity(b"exec-2")?,
            attempt_number: 3,
            observed_at_ms: 1_700_000_010_000,
            ..transient.clone()
        };
        let signal_2 = ingest_failed_run_incident(&retry_exhausted, &policy)?;
        assert_eq!(signal_1.fingerprint, signal_2.fingerprint);
        assert_ne!(signal_1.occurrence_digest, signal_2.occurrence_digest);
        assert_eq!(signal_2.severity, IncidentSeverity::Terminal);
        assert!(signal_2.requires_operator_attention);
        assert_eq!(signal_2.retry_decision, RetryDecision::StopBudgetExhausted);

        // Non-retryable security gate error stops immediately.
        let non_retryable = LatticeRunIncident {
            error_code: "E_VEIN_WEAKER_DRIFT".to_owned(),
            attempt_number: 1,
            ..transient.clone()
        };
        let signal_3 = ingest_failed_run_incident(&non_retryable, &policy)?;
        assert_eq!(signal_3.severity, IncidentSeverity::Terminal);
        assert!(signal_3.requires_operator_attention);
        assert_eq!(signal_3.retry_decision, RetryDecision::StopNonRetryable);

        // Uncertain side effect always stops with CriticalUncertain regardless of attempt count.
        let uncertain = LatticeRunIncident {
            effect_uncertain: true,
            attempt_number: 1,
            ..transient
        };
        let signal_4 = ingest_failed_run_incident(&uncertain, &policy)?;
        assert_eq!(signal_4.severity, IncidentSeverity::CriticalUncertain);
        assert!(signal_4.requires_operator_attention);
        assert_eq!(signal_4.retry_decision, RetryDecision::StopUncertainEffect);

        // Invalid attempt 0 fails closed.
        let invalid = LatticeRunIncident {
            attempt_number: 0,
            ..uncertain
        };
        assert_eq!(
            ingest_failed_run_incident(&invalid, &policy),
            Err(IncidentError::RetryEvaluation(
                RetryError::InvalidAttemptNumber { got: 0 }
            ))
        );

        // Blank error_code or control-only summary fails closed.
        let blank_code = LatticeRunIncident {
            attempt_number: 1,
            error_code: "   ".to_owned(),
            ..invalid.clone()
        };
        assert_eq!(
            ingest_failed_run_incident(&blank_code, &policy),
            Err(IncidentError::EmptyField("error_code"))
        );
        let blank_summary = LatticeRunIncident {
            attempt_number: 1,
            error_summary: "\n\r\t".to_owned(),
            ..invalid
        };
        assert_eq!(
            ingest_failed_run_incident(&blank_summary, &policy),
            Err(IncidentError::EmptyField("error_summary"))
        );
        Ok(())
    }

    #[test]
    fn promotion_vm_profiles_reject_cross_class_substitution_and_drain_checks_source_host()
    -> TestResult {
        let wf_id = sample_identity(b"workflow-vm")?;
        let vm_stage = StageEvidenceObservation {
            stage_id: "chaos-sim".to_owned(),
            status: StageExecutionStatus::Passed,
            provenance: EvidenceProvenanceClass::DeterministicChaosControlVm,
            executable: "kiln-cli".to_owned(),
            host_endpoints: Vec::new(),
            non_claims: vec!["simulation does not prove bare-metal NIC driver behavior".to_owned()],
        };
        let chaos_ok = evaluate_sdlc_promotion(
            "cand-vm",
            &wf_id,
            PromotionProfile::ChaosControlVm,
            std::slice::from_ref(&vm_stage),
        )?;
        assert!(chaos_ok.verdict.is_promoted());

        let hermetic_refused = evaluate_sdlc_promotion(
            "cand-vm",
            &wf_id,
            PromotionProfile::HermeticLocalVm,
            std::slice::from_ref(&vm_stage),
        )?;
        assert!(!hermetic_refused.verdict.is_promoted());
        assert!(
            hermetic_refused
                .verdict
                .has_violation(RisingTideViolationCode::ProvenanceSubstitution)
        );

        let plan = sample_drain_plan()?;
        let wrong_host_binding =
            admit_guest_binding("sess-33", "att-1", "guest-vm-01", "host-gamma", 10)?;
        let ckpt = sample_digest(b"ckpt-wrong-host");
        assert_eq!(
            begin_drain_guest_evacuation(&plan, &wrong_host_binding, 11, &ckpt),
            Err(DrainReconnectError::SourceHostMismatch {
                binding_host: "host-gamma".to_owned(),
                plan_host: "host-alpha".to_owned(),
            })
        );
        Ok(())
    }
}
