#![forbid(unsafe_code)]

//! Shadow-parity and fail-closed conformance tests for `kiln-domain` SDLC invariants.
//!
//! Mirrors the machine-checked Vermilion Lean 4 specifications (`ClaimExclusivity.lean` and
//! `FdbAndFinalizers.lean`), parse-don't-validate capability newtypes, Vein/Octet/Kamacite
//! strict 3-axiom + Ban 5 merge-train admission, and canonical Aspen Preserves identities.

use std::collections::BTreeSet;
use std::error::Error;
use std::path::Path;

use differential_execution_core::{
    AdmittedObservation, CanonicalValue, CaseDraft, ExecutionCase, Identity, MismatchPath,
    MismatchSurface, NormalizedObservation, ObservationBounds, ObservationProfiles,
    OptionalOutcome, ResourceOutcome, admit_case, admit_observation,
};
use kiln_conformance::{
    MIN_COCKPIT_DTO_TYPES_VERIFIED, MIN_SHADOW_SOAK_HOURS, SHADOW_PARITY_QUALIFICATION_SCHEMA,
    ShadowDomainParityRecord, ShadowParityDomain, ShadowParityQualificationInput,
    discover_workspace_root, evaluate_shadow_parity_qualification,
};
use kiln_domain::{
    ArgvSafe, Blake3Hex64, CapabilityError, ClaimError, ClaimRegistry, ClaimRequest, ClaimScope,
    DirectLanIrohUri, DrainError, DrainOutcome, DrainStage, DrainStageStatus,
    FleetDisruptionBudget, HolderId, HostDrainPlan, HostDrainRequest, HostDrainState,
    MAX_CLAIMS_PER_HOLDER, MAX_WHOLE_REPO_LEASE_MS, MergeTrainEntry, MergeTrainInput,
    NegativeDenyReceipt, PinnedTrustRoot, ProofCertReceipt, STRICT_LEAN_AXIOMS, SafeAbsPath,
    StorePath, VeinDriftFinding, encode_claim_preserves, encode_merge_verdict_preserves,
    evaluate_merge_gate,
};

fn single_scope(target: &str, unit: &str) -> BTreeSet<ClaimScope> {
    let mut set = BTreeSet::new();
    set.insert(ClaimScope {
        target: target.to_string(),
        unit: unit.to_string(),
    });
    set
}

#[test]
fn capability_newtypes_fail_closed_across_parse_and_serde() {
    assert!(SafeAbsPath::parse("/mantle/store/artifact").is_ok());
    assert_eq!(
        SafeAbsPath::parse("relative/path"),
        Err(CapabilityError::InvalidAbsolutePath)
    );
    assert_eq!(
        SafeAbsPath::parse("/"),
        Err(CapabilityError::InvalidAbsolutePath)
    );
    assert_eq!(
        SafeAbsPath::parse("/var/data/../secret"),
        Err(CapabilityError::PathTraversal)
    );
    assert_eq!(
        SafeAbsPath::parse("/var/data/\u{202E}bidi"),
        Err(CapabilityError::WhitespaceOrFormat)
    );
    assert!(serde_json::from_str::<SafeAbsPath>("\"/tmp/../escape\"").is_err());

    assert!(ArgvSafe::parse("kiln-domain").is_ok());
    assert_eq!(
        ArgvSafe::parse("--upload-pack=evil"),
        Err(CapabilityError::LeadingDash)
    );
    assert!(serde_json::from_str::<ArgvSafe>("\"-rf\"").is_err());

    let digest = Blake3Hex64::hash_bytes(b"kiln2-shadow-parity");
    assert_eq!(Blake3Hex64::parse(&digest.to_wire()), Ok(digest));
    assert_eq!(
        Blake3Hex64::parse(&format!("b3:b3:{}", digest.to_hex())),
        Err(CapabilityError::InvalidBlake3Hex)
    );

    let rfc1918_uri = format!("iroh://{}@10.0.0.42:7781", "cd".repeat(32));
    assert!(DirectLanIrohUri::parse(&rfc1918_uri).is_ok());
    let public_uri = format!("iroh://{}@8.8.8.8:7781", "cd".repeat(32));
    assert_eq!(
        DirectLanIrohUri::parse(&public_uri),
        Err(CapabilityError::InvalidDirectLanIrohUri)
    );
    let weak_key_uri = format!("iroh://{}@192.168.1.10:7781", "00".repeat(32));
    assert_eq!(
        DirectLanIrohUri::parse(&weak_key_uri),
        Err(CapabilityError::InvalidDirectLanIrohUri)
    );

    assert_eq!(
        PinnedTrustRoot::from_pinned_bytes([0u8; 32]),
        Err(CapabilityError::WeakTrustRoot)
    );
    assert_eq!(
        PinnedTrustRoot::from_pinned_bytes([0xffu8; 32]),
        Err(CapabilityError::WeakTrustRoot)
    );
    assert!(PinnedTrustRoot::from_pinned_bytes([0x42u8; 32]).is_ok());

    assert!(
        StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2")
            .is_ok_and(|p| p.is_mantle_store())
    );
    assert!(
        StorePath::parse("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2")
            .is_ok_and(|p| !p.is_mantle_store())
    );
    assert_eq!(
        StorePath::parse("/etc/passwd"),
        Err(CapabilityError::InvalidStorePath)
    );
}

#[test]
fn claim_exclusivity_monotonic_fences_and_host_transfer_match_vermilion_laws()
-> Result<(), ClaimError> {
    let mut registry = ClaimRegistry::new();

    let lease = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-1".to_string(),
            host: "aspen1".to_string(),
        },
        scopes: single_scope("OnixResearch/kiln2", "crates/kiln-domain"),
        purpose: "harden domain laws".to_string(),
        lease_ms: 60_000,
        now_ms: 1_000,
        force_whole: false,
        whole_reason: None,
    })?;
    assert_eq!(lease.fence, 1);

    // Distinct holder overlapping prefix MUST be rejected (ClaimExclusivity).
    let overlap_err = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-2".to_string(),
            host: "aspen2".to_string(),
        },
        scopes: single_scope("OnixResearch/kiln2", "crates/kiln-domain/src"),
        purpose: "conflicting edit".to_string(),
        lease_ms: 60_000,
        now_ms: 2_000,
        force_whole: false,
        whole_reason: None,
    });
    assert!(matches!(overlap_err, Err(ClaimError::ScopeConflict { .. })));

    // Stale fence renewal MUST fail without mutating state.
    let stale_err = registry.renew(&lease.id, lease.fence.saturating_add(99), 60_000, 3_000);
    assert_eq!(
        stale_err,
        Err(ClaimError::StaleFence {
            expected: 1,
            got: 100
        })
    );

    // Valid renewal strictly increases fence.
    let renewed = registry.renew(&lease.id, lease.fence, 60_000, 3_000)?;
    assert!(renewed.fence > lease.fence);

    // Atomic host transfer preserves scopes and strictly increases fence.
    let transfer = registry.transfer_host(&lease.id, renewed.fence, "aspen2")?;
    assert_eq!(transfer.previous_host, "aspen1");
    assert_eq!(transfer.destination_host, "aspen2");
    assert!(transfer.new_fence > transfer.previous_fence);
    assert!(registry.claims_on_host("aspen1").is_empty());
    assert_eq!(registry.claims_on_host("aspen2").len(), 1);

    Ok(())
}

#[test]
fn claim_whole_repo_and_per_holder_caps_enforce_hardened_ceilings() -> Result<(), ClaimError> {
    let mut registry = ClaimRegistry::new();

    // Whole-repo `.` claim requires force_whole=true + non-empty reason and <= 20m lease.
    let whole_no_force = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-whole".to_string(),
            host: "aspen3".to_string(),
        },
        scopes: single_scope("OnixResearch/other", "."),
        purpose: "workspace fmt".to_string(),
        lease_ms: MAX_WHOLE_REPO_LEASE_MS,
        now_ms: 4_000,
        force_whole: false,
        whole_reason: None,
    });
    assert_eq!(
        whole_no_force,
        Err(ClaimError::WholeRepoRequiresForceAndReason)
    );

    let whole_lease = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-whole".to_string(),
            host: "aspen3".to_string(),
        },
        scopes: single_scope("OnixResearch/other", "."),
        purpose: "workspace fmt".to_string(),
        lease_ms: MAX_WHOLE_REPO_LEASE_MS,
        now_ms: 4_000,
        force_whole: true,
        whole_reason: Some("mechanical workspace formatting".to_string()),
    })?;

    // Whole-repo renewal denied until >= 3 touched units are recorded.
    let denied_renew = registry.renew(&whole_lease.id, whole_lease.fence, 60_000, 5_000);
    assert!(matches!(
        denied_renew,
        Err(ClaimError::WholeRepoRenewalDenied(_))
    ));

    // Per-holder simultaneous claim cap (6 max).
    for idx in 0..MAX_CLAIMS_PER_HOLDER {
        let _ = registry.claim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-cap".to_string(),
                host: "aspen4".to_string(),
            },
            scopes: single_scope("OnixResearch/cap-repo", &format!("crates/unit-{idx}")),
            purpose: "unit work".to_string(),
            lease_ms: 60_000,
            now_ms: 6_000,
            force_whole: false,
            whole_reason: None,
        })?;
    }
    let seventh = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-cap".to_string(),
            host: "aspen4".to_string(),
        },
        scopes: single_scope("OnixResearch/cap-repo", "crates/unit-overflow"),
        purpose: "seventh claim".to_string(),
        lease_ms: 60_000,
        now_ms: 6_000,
        force_whole: false,
        whole_reason: None,
    });
    assert_eq!(
        seventh,
        Err(ClaimError::HolderClaimCapExceeded {
            active: MAX_CLAIMS_PER_HOLDER
        })
    );

    Ok(())
}

#[test]
fn host_drain_enforces_fdb_quorum_uncertain_halt_and_claim_evacuation()
-> Result<(), Box<dyn std::error::Error>> {
    // FDB breach rejected fail-closed.
    let breached = HostDrainPlan::plan(&HostDrainRequest {
        host: "aspen1".to_string(),
        destination_host: "aspen2".to_string(),
        reason: "kernel upgrade".to_string(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 1,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 2,
        movable_guest_ids: vec![],
        pinned_workload_ids: vec![],
        allow_pinned_stop: false,
        now_ms: 10_000,
    });
    assert_eq!(breached, Err(DrainError::DisruptionBudgetBreached));

    // Raft quorum breach rejected fail-closed (3 voters require quorum 2).
    let quorum_err = HostDrainPlan::plan(&HostDrainRequest {
        host: "aspen1".to_string(),
        destination_host: "aspen2".to_string(),
        reason: "kernel upgrade".to_string(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 1,
        movable_guest_ids: vec![],
        pinned_workload_ids: vec![],
        allow_pinned_stop: false,
        now_ms: 10_000,
    });
    assert_eq!(
        quorum_err,
        Err(DrainError::RaftQuorumBreached {
            healthy: 1,
            quorum: 2
        })
    );

    // Valid plan + full evacuation with atomic claim transfer.
    let plan = HostDrainPlan::plan(&HostDrainRequest {
        host: "aspen1".to_string(),
        destination_host: "aspen2".to_string(),
        reason: "scheduled maintenance".to_string(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 2,
        movable_guest_ids: vec!["guest-a".to_string()],
        pinned_workload_ids: vec![],
        allow_pinned_stop: false,
        now_ms: 20_000,
    })?;

    let mut registry = ClaimRegistry::new();
    let _ = registry.claim(ClaimRequest {
        holder: HolderId {
            session_id: "agent-drain".to_string(),
            host: "aspen1".to_string(),
        },
        scopes: single_scope("OnixResearch/kiln2", "crates/kiln-conformance"),
        purpose: "conformance verification".to_string(),
        lease_ms: 60_000,
        now_ms: 20_000,
        force_whole: false,
        whole_reason: None,
    })?;

    let mut state = HostDrainState::start(plan.clone());
    state.observe_stage(DrainStage::CordonHost, DrainStageStatus::Completed)?;
    state.observe_stage(DrainStage::TransferRaftLeaders, DrainStageStatus::Completed)?;
    state.observe_stage(DrainStage::EvacuateGuests, DrainStageStatus::Completed)?;

    // Verification MUST fail while host-bound claims still remain on aspen1.
    assert_eq!(
        state.verify_evacuation(&registry),
        Err(DrainError::HostClaimsStillActive { remaining: 1 })
    );
    assert!(!state.ready_for_maintenance());

    // After atomic transfer, evacuation completes cleanly.
    let moved = state.transfer_all_host_claims(&mut registry)?;
    assert_eq!(moved, 1);
    state.verify_evacuation(&registry)?;
    assert!(state.ready_for_maintenance());

    // Any Uncertain observation halts fail-closed and blocks further progression.
    let mut uncertain = HostDrainState::start(plan);
    uncertain.observe_stage(DrainStage::EvacuateGuests, DrainStageStatus::Uncertain)?;
    assert_eq!(uncertain.outcome, DrainOutcome::HaltedUncertain);
    assert!(!uncertain.ready_for_maintenance());
    assert_eq!(
        uncertain.verify_evacuation(&registry),
        Err(DrainError::DrainHalted)
    );

    Ok(())
}

#[test]
fn merge_train_gate_and_preserves_identities_are_fail_closed_and_deterministic()
-> Result<(), Box<dyn std::error::Error>> {
    let head_digest = Blake3Hex64::hash_bytes(b"change-head");
    let cert_digest = Blake3Hex64::hash_bytes(b"equiv-cert");
    let audit_digest = Blake3Hex64::hash_bytes(b"axiom-audit");
    let deny_digest = Blake3Hex64::hash_bytes(b"negative-deny");

    let valid_input = MergeTrainInput {
        entry: MergeTrainEntry {
            change_id: "chg-001".to_string(),
            repo: "OnixResearch/kiln2".to_string(),
            head_digest,
            priority: 1,
        },
        changed_files: vec![
            "verification/EquivCerts.lean".to_string(),
            "crates/kiln-domain/src/capabilities.rs".to_string(),
        ],
        octet_seams_passed: true,
        drift_findings: vec![],
        proof_receipts: vec![ProofCertReceipt {
            cert_file: "verification/EquivCerts.lean".to_string(),
            cert_blake3: cert_digest,
            audit_blake3: audit_digest,
            passed: true,
            axiom_audit_passed: true,
            verified_theorem_count: 12,
            used_axioms: STRICT_LEAN_AXIOMS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }],
        negative_deny_receipts: vec![NegativeDenyReceipt {
            target_file: "crates/kiln-domain/src/capabilities.rs".to_string(),
            test_name: "capability_newtypes_fail_closed_across_parse_and_serde".to_string(),
            rejected_as_expected: true,
            receipt_digest: deny_digest,
        }],
    };

    let verdict_a = evaluate_merge_gate(&valid_input)?;
    let verdict_b = evaluate_merge_gate(&valid_input)?;
    assert!(verdict_a.admitted);
    assert_eq!(verdict_a, verdict_b);

    let (bytes_a, id_a) = encode_merge_verdict_preserves(&verdict_a);
    let (bytes_b, id_b) = encode_merge_verdict_preserves(&verdict_b);
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(id_a, id_b);
    assert_eq!(id_a.schema, "kiln2.merge-verdict.v1");

    // Unapproved Lean axiom MUST fail closed.
    let mut bad_axiom_input = valid_input.clone();
    if let Some(receipt) = bad_axiom_input.proof_receipts.first_mut() {
        receipt.used_axioms.push("sorryAx".to_string());
    }
    let bad_axiom_verdict = evaluate_merge_gate(&bad_axiom_input)?;
    assert!(!bad_axiom_verdict.admitted);

    // Missing Ban 5 negative-DENY receipt MUST fail closed.
    let mut no_deny_input = valid_input.clone();
    no_deny_input.negative_deny_receipts.clear();
    let no_deny_verdict = evaluate_merge_gate(&no_deny_input)?;
    assert!(!no_deny_verdict.admitted);

    // Weaker semantic drift MUST fail closed.
    let mut drift_input = valid_input;
    drift_input.drift_findings.push(VeinDriftFinding {
        symbol: "kiln_domain::capabilities::SafeAbsPath::parse".to_string(),
        strictly_weaker: true,
        has_concrete_witness: true,
    });
    let drift_verdict = evaluate_merge_gate(&drift_input)?;
    assert!(!drift_verdict.admitted);

    // Canonical Preserves claim identity is deterministic.
    let mut reg = ClaimRegistry::new();
    let lease = reg.claim(ClaimRequest {
        holder: HolderId {
            session_id: "sess-preserves".to_string(),
            host: "aspen1".to_string(),
        },
        scopes: single_scope("OnixResearch/kiln2", "crates/kiln-conformance"),
        purpose: "preserves determinism".to_string(),
        lease_ms: 60_000,
        now_ms: 30_000,
        force_whole: false,
        whole_reason: None,
    })?;
    let (cb1, cid1) = encode_claim_preserves(&lease);
    let (cb2, cid2) = encode_claim_preserves(&lease);
    assert_eq!(cb1, cb2);
    assert_eq!(cid1, cid2);
    assert_eq!(cid1.schema, "kiln2.claim-lease.v1");

    Ok(())
}

fn domain_tag(label: &str) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(b"kiln2.domain-shadow-parity.tag.v1", &[label.as_bytes()])
        .map_err(|err| format!("{err:?}").into())
}

fn domain_case(domain: ShadowParityDomain) -> Result<ExecutionCase, Box<dyn Error>> {
    admit_case(CaseDraft {
        program: Some(domain_tag(&format!("program.{}", domain.as_str()))?),
        arguments: Some(domain_tag("args.vermilion-law-check.v1")?),
        initial_state: Some(domain_tag("state.empty.v1")?),
        effects: Some(domain_tag("effects.pure.v1")?),
        backend_cohort: Some(domain_tag("cohort.legacy-vs-kiln2.v1")?),
        runtime_cohort: Some(domain_tag("runtime.no-io.v1")?),
        resources: Some(domain_tag("resources.bounded.v1")?),
        adapter_contract: Some(domain_tag("adapter-contract.shadow-parity.v1")?),
        normalization: Some(domain_tag("normalization.canonical.v1")?),
    })
    .map_err(|err| format!("{err:?}").into())
}

fn domain_obs(
    case: &ExecutionCase,
    backend_tag: &str,
    payload: &[u8],
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let bounds = ObservationBounds::new(16, 4_096, 16).map_err(|err| format!("{err:?}"))?;
    let obs = NormalizedObservation {
        case: case.identity(),
        profiles: ObservationProfiles::from(case.profiles()),
        backend_implementation: domain_tag(backend_tag)?,
        adapter_implementation: domain_tag(&format!("adapter.{backend_tag}"))?,
        value: CanonicalValue {
            schema: domain_tag("schema.domain-law.v1")?,
            bytes: payload.to_vec(),
        },
        events: Vec::new(),
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: domain_tag("resource.ok")?,
            detail: domain_tag("resource.within-bounds")?,
        },
        final_state: Identity::derive(b"kiln2.domain-shadow-parity.state.v1", &[payload])
            .map_err(|err| format!("{err:?}"))?,
        set_metadata: vec![domain_tag("meta.vermilion")?],
    };
    admit_observation(case, obs, bounds).map_err(|err| format!("{err:?}").into())
}

fn build_clean_domain_qualification_input() -> Result<ShadowParityQualificationInput, Box<dyn Error>>
{
    let root = discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))?;
    let schema_json = std::fs::read_to_string(root.join("contracts/cockpit-gui-dto/schema.json"))?;
    let parsed: serde_json::Value = serde_json::from_str(&schema_json)?;
    let dto_count = parsed
        .get("types")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(dto_count, MIN_COCKPIT_DTO_TYPES_VERIFIED);

    let mut records = Vec::with_capacity(ShadowParityDomain::ALL.len());
    for domain in ShadowParityDomain::ALL {
        let case = domain_case(domain)?;
        let payload = format!("{{\"domain\":\"{}\",\"laws\":\"ok\"}}", domain.as_str());
        records.push(ShadowDomainParityRecord {
            domain,
            legacy: domain_obs(&case, "backend.legacy-kiln", payload.as_bytes())?,
            kiln2: domain_obs(&case, "backend.kiln2-domain", payload.as_bytes())?,
        });
    }

    Ok(ShadowParityQualificationInput {
        candidate_id: "cand-domain-shadow-01".to_owned(),
        shadow_namespace: "shadow/domain-parity".to_owned(),
        soak_hours: MIN_SHADOW_SOAK_HOURS,
        external_write_count: 0,
        cockpit_dto_types_verified: dto_count,
        domain_records: records,
        non_claims: vec![
            "domain law parity does not prove live multi-host network convergence".to_owned(),
        ],
    })
}

#[test]
fn domain_shadow_parity_qualification_admits_clean_and_rejects_drift_and_self_comparison()
-> Result<(), Box<dyn Error>> {
    let clean = build_clean_domain_qualification_input()?;
    let admitted = evaluate_shadow_parity_qualification(&clean);
    assert!(admitted.is_admitted());
    assert_eq!(admitted.schema, SHADOW_PARITY_QUALIFICATION_SCHEMA);
    assert_eq!(admitted.domain_outcomes.len(), 5);

    // Negative-DENY 1: Injected domain drift produces concrete MismatchPath and denies receipt.
    let mut drifted = clean.clone();
    let drain_case = domain_case(ShadowParityDomain::HostDrains)?;
    if let Some(rec) = drifted
        .domain_records
        .iter_mut()
        .find(|r| r.domain == ShadowParityDomain::HostDrains)
    {
        rec.legacy = domain_obs(
            &drain_case,
            "backend.legacy-kiln",
            b"{\"domain\":\"host_drains\",\"laws\":\"uncertain_ignored\"}",
        )?;
    }
    let drift_report = evaluate_shadow_parity_qualification(&drifted);
    assert!(!drift_report.is_admitted());
    assert_eq!(
        drift_report.mismatch_for(ShadowParityDomain::HostDrains),
        Some(MismatchPath {
            surface: MismatchSurface::ValueBytes,
            index: None,
        })
    );

    // Negative-DENY 2: Self-comparison (same backend implementation on both sides) MUST fail closed.
    let mut duplicate_backend = clean.clone();
    if let Some(rec) = duplicate_backend.domain_records.first_mut() {
        rec.legacy = rec.kiln2.clone();
    }
    let dup_report = evaluate_shadow_parity_qualification(&duplicate_backend);
    assert!(!dup_report.is_admitted());
    assert!(dup_report.has_reason_containing("E_SPQ_NON_INDEPENDENT_BACKENDS"));

    // Negative-DENY 3: External shadow write, short soak, and missing non_claims fail closed.
    let mut bad_meta = clean;
    bad_meta.external_write_count = 2;
    bad_meta.soak_hours = 24;
    bad_meta.non_claims.clear();
    let bad_meta_report = evaluate_shadow_parity_qualification(&bad_meta);
    assert!(!bad_meta_report.is_admitted());
    assert!(bad_meta_report.has_reason_containing("E_SPQ_SHADOW_EXTERNAL_WRITE"));
    assert!(bad_meta_report.has_reason_containing("E_SPQ_INSUFFICIENT_SOAK_WINDOW"));
    assert!(bad_meta_report.has_reason_containing("E_RTM_MISSING_NON_CLAIMS"));
    Ok(())
}
