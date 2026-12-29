#![forbid(unsafe_code)]

//! Wave 7 integration & Ban-5 negative-DENY tests for `aspen-world-prolly-and-playback-spine`:
//! - `r[kiln2.triad_native.aspen_world_and_prolly_projections]`
//! - `r[kiln2.triad_native.aspen_world_replay_and_playback_parity]`

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use differential_execution_core::{
    AdmittedObservation, CanonicalValue, CaseDraft, ExecutionCase, Identity, MismatchSurface,
    NormalizedObservation, ObservationBounds, ObservationProfiles, OptionalOutcome,
    ResourceOutcome, SemanticEvent, admit_case, admit_observation,
};
use kiln_aspen_actors::{SdlcCommand, SdlcDataspaceActor};
use kiln_conformance::{
    FIVE_DOMAIN_REPLAY_REPORT_SCHEMA, FiveDomainReplayReport, MIN_COCKPIT_DTO_TYPES_VERIFIED,
    MIN_SHADOW_SOAK_HOURS, PlaybackEffectEntry, ReplayFreshnessWindow, ShadowDomainParityRecord,
    ShadowParityDomain, ShadowParityQualificationInput, WORLD_REPLAY_JOURNAL_SCHEMA,
    WorldReplayJournal, chain_playback_effect, default_world_replay_non_claims,
    evaluate_shadow_parity_with_world_replay, replay_five_domain_world_journal,
};
use kiln_domain::{
    Blake3Hex64, ClaimRequest, ClaimScope, FleetDisruptionBudget, HolderId, HostDrainRequest,
    MergeTrainEntry, MergeTrainInput, evaluate_merge_gate,
};
use kiln_projections::{
    CanonicalWorldProllyPort, EvidenceProvenanceClass, HostEndpointObservation,
    OUROBOROS_WORLD_CHANNEL_SCHEMA, PROLLY_DIFF_PROOF_SCHEMA, PROLLY_STATE_ROOT_SCHEMA,
    RisingTidePromotionGate, RisingTideViolationCode, StreamResumeMode, WitnessSignatureStatus,
    WorldBranchClass, WorldProllyProjectionError, WorldProllyProjectionPort,
    admit_world_promotion_projection, build_prolly_state_root, build_witness_promotion_receipt,
    default_world_prolly_non_claims, diff_prolly_roots, parse_isolated_branch,
    project_cockpit_prolly_frame, project_merge_train_prolly_batch, project_snapshot_prolly_root,
    project_world_branch_head, verify_prolly_merkle_diff_proof, verify_prolly_state_root,
};

type TestResult = Result<(), Box<dyn Error>>;

const BACKEND_LEGACY: &str = "backend.legacy-kiln-shadow.v1";
const ADAPTER_LEGACY: &str = "adapter.legacy-kiln-shadow.v1";
const BACKEND_KILN2: &str = "backend.kiln2-aspen-projections.v1";
const ADAPTER_KILN2: &str = "adapter.kiln2-aspen-projections.v1";

fn err_box<E: fmt::Debug>(err: E) -> Box<dyn Error> {
    format!("{err:?}").into()
}

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Result<Identity, Box<dyn Error>> {
    Identity::derive(domain, parts).map_err(err_box)
}

fn tag_id(tag: &str) -> Result<Identity, Box<dyn Error>> {
    derive_id(b"kiln2.w7-replay.tag.v1", &[tag.as_bytes()])
}

fn make_event(
    class: &str,
    operation: &str,
    payload: &str,
) -> Result<SemanticEvent, Box<dyn Error>> {
    Ok(SemanticEvent {
        class: tag_id(class)?,
        operation: tag_id(operation)?,
        payload: derive_id(b"kiln2.w7-replay.payload.v1", &[payload.as_bytes()])?,
    })
}

fn build_observation(
    case: &ExecutionCase,
    backend_tag: &str,
    adapter_tag: &str,
    domain: ShadowParityDomain,
    payload: &str,
) -> Result<AdmittedObservation, Box<dyn Error>> {
    let bounds = ObservationBounds::new(64, 65_536, 32).map_err(err_box)?;
    let obs = NormalizedObservation {
        case: case.identity(),
        profiles: ObservationProfiles::from(case.profiles()),
        backend_implementation: tag_id(backend_tag)?,
        adapter_implementation: tag_id(adapter_tag)?,
        value: CanonicalValue {
            schema: tag_id(&format!("schema.{}.v1", domain.as_str()))?,
            bytes: payload.as_bytes().to_vec(),
        },
        events: vec![make_event(domain.as_str(), "apply_transition", payload)?],
        trap: OptionalOutcome::Absent,
        interrupt: OptionalOutcome::Absent,
        resource: ResourceOutcome {
            class: tag_id("resource.ok")?,
            detail: tag_id("resource.within-bounds")?,
        },
        final_state: derive_id(b"kiln2.w7-replay.final-state.v1", &[payload.as_bytes()])?,
        set_metadata: vec![tag_id("meta.world-playback.v1")?],
    };
    admit_observation(case, obs, bounds).map_err(err_box)
}

fn build_domain_record(
    domain: ShadowParityDomain,
    legacy_payload: &str,
    kiln2_payload: &str,
) -> Result<ShadowDomainParityRecord, Box<dyn Error>> {
    let case = admit_case(CaseDraft {
        program: Some(tag_id(&format!("program.{}", domain.as_str()))?),
        arguments: Some(tag_id("args.five-domain-replay.v1")?),
        initial_state: Some(tag_id("init.aspen-world.v1")?),
        effects: Some(tag_id("effects.sealed-world-playback.v1")?),
        backend_cohort: Some(tag_id("cohort.legacy-vs-kiln2.v1")?),
        runtime_cohort: Some(tag_id("runtime.sealed-replay.v1")?),
        resources: Some(tag_id("resources.bounded.v1")?),
        adapter_contract: Some(tag_id("adapter-contract.world-playback.v1")?),
        normalization: Some(tag_id("normalization.preserves-canonical.v1")?),
    })
    .map_err(err_box)?;
    Ok(ShadowDomainParityRecord {
        domain,
        legacy: build_observation(
            &case,
            BACKEND_LEGACY,
            ADAPTER_LEGACY,
            domain,
            legacy_payload,
        )?,
        kiln2: build_observation(&case, BACKEND_KILN2, ADAPTER_KILN2, domain, kiln2_payload)?,
    })
}

fn build_valid_five_domain_journal() -> Result<WorldReplayJournal, Box<dyn Error>> {
    let mut effects: Vec<PlaybackEffectEntry> = Vec::new();
    let mut domain_records = Vec::new();
    for (idx, domain) in ShadowParityDomain::ALL.iter().enumerate() {
        let seq = u64::try_from(idx)?;
        let req = Blake3Hex64::hash_bytes(format!("req:{}", domain.as_str()).as_bytes());
        let resp = Blake3Hex64::hash_bytes(format!("resp:{}", domain.as_str()).as_bytes());
        let entry = chain_playback_effect(
            effects.last(),
            seq,
            *domain,
            "dataspace_apply",
            &format!("boundary://shadow/raft-epoch-7/{}", domain.as_str()),
            req,
            resp,
        );
        effects.push(entry);
        let payload = format!(
            "{{\"domain\":\"{}\",\"epoch\":7,\"seq\":{seq}}}",
            domain.as_str()
        );
        domain_records.push(build_domain_record(*domain, &payload, &payload)?);
    }
    let identity = Blake3Hex64::hash_bytes(b"kiln2.w7.replay-identity.v1");
    Ok(WorldReplayJournal {
        schema: WORLD_REPLAY_JOURNAL_SCHEMA.to_owned(),
        journal_id: "journal-w7-five-domain-01".to_owned(),
        shadow_namespace: "shadow/aspen-w7-parity".to_owned(),
        freshness: ReplayFreshnessWindow {
            captured_at_ms: 100_000,
            replayed_at_ms: 105_000,
            max_age_ms: 60_000,
            expected_identity_digest: identity,
            evidence_identity_digest: identity,
        },
        external_write_count: 0,
        sealed_observation_boundary: true,
        effects,
        domain_records,
        non_claims: default_world_replay_non_claims(),
    })
}

fn seeded_entries(count: usize) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for i in 0..count {
        map.insert(format!("key/{i:03}"), format!("value-{i:03}"));
    }
    map
}

#[test]
fn prolly_merkle_root_and_early_cutoff_reuse_are_deterministic() -> TestResult {
    let port = CanonicalWorldProllyPort;
    let map_a = seeded_entries(48);
    let root_a1 = port.project_prolly_root("sdlc/onix-prod", &map_a);
    let root_a2 = build_prolly_state_root("sdlc/onix-prod", &map_a);
    assert_eq!(root_a1, root_a2);
    assert!(root_a1.chunks.len() >= 3, "expected multiple Prolly chunks");
    assert!(root_a1.tree_depth >= 2, "expected Merkle tree depth >= 2");
    verify_prolly_state_root(&root_a1)?;

    // Mutate exactly 1 key out of 48 -> unchanged chunks must reuse identical BLAKE3 digests.
    let mut map_b = map_a;
    map_b.insert("key/024".to_owned(), "value-024-mutated".to_owned());
    let root_b = port.project_prolly_root("sdlc/onix-prod", &map_b);
    verify_prolly_state_root(&root_b)?;
    assert_ne!(root_a1.root_digest, root_b.root_digest);

    let diff = diff_prolly_roots(&root_a1, &root_b, vec!["key/024".to_owned()])?;
    assert_eq!(diff.map_id, "sdlc/onix-prod");
    assert!(!PROLLY_STATE_ROOT_SCHEMA.is_empty() && !PROLLY_DIFF_PROOF_SCHEMA.is_empty());
    assert!(diff.achieved_early_cutoff());
    assert!(diff.reused_chunks > 0);
    assert!(diff.changed_chunks < diff.total_next_chunks);
    port.verify_diff(&root_a1, &root_b, &diff)?;

    // Wire round-trip preserves exact canonical equality.
    let encoded = serde_json::to_string(&diff)?;
    let decoded = serde_json::from_str(&encoded)?;
    assert_eq!(diff, decoded);
    verify_prolly_merkle_diff_proof(&root_a1, &root_b, &decoded)?;
    Ok(())
}

#[test]
fn witness_backed_ouroboros_world_promotion_succeeds_deterministically() -> TestResult {
    let port = CanonicalWorldProllyPort;
    let branch = "ouroboros/cairn-w7-world-prolly";
    assert_eq!(
        parse_isolated_branch(branch)?,
        WorldBranchClass::OuroborosCairn
    );

    let map_v1 = seeded_entries(40);
    let root_v1 = port.project_prolly_root("world/ouroboros", &map_v1);
    let head_v1 = project_world_branch_head(None, branch, 1, "agent-proposer-1", &[], root_v1)?;
    let rcpt_v1 = build_witness_promotion_receipt(
        &head_v1,
        "witness-quorum-a",
        WitnessSignatureStatus::Verified,
        default_world_prolly_non_claims(),
    )?;
    let view_v1 = port.admit_promotion(None, &head_v1, &rcpt_v1, None)?;
    assert_eq!(view_v1.schema, OUROBOROS_WORLD_CHANNEL_SCHEMA);
    assert!(!view_v1.non_claims.is_empty());

    let mut map_v2 = map_v1;
    map_v2.insert("key/010".to_owned(), "updated-by-cairn-w7".to_owned());
    let root_v2 = port.project_prolly_root("world/ouroboros", &map_v2);
    let diff = diff_prolly_roots(&head_v1.prolly_root, &root_v2, vec!["key/010".to_owned()])?;
    assert!(diff.achieved_early_cutoff());

    let merge_parent = Blake3Hex64::hash_bytes(b"merge-parent-batch-1");
    let head_v2 = project_world_branch_head(
        Some(&head_v1),
        branch,
        2,
        "agent-proposer-1",
        &[merge_parent],
        root_v2,
    )?;
    let rcpt_v2 = build_witness_promotion_receipt(
        &head_v2,
        "witness-quorum-a",
        WitnessSignatureStatus::Verified,
        default_world_prolly_non_claims(),
    )?;
    let view_v2_a = port.admit_promotion(Some(&head_v1), &head_v2, &rcpt_v2, Some(&diff))?;
    let view_v2_b =
        admit_world_promotion_projection(Some(&head_v1), &head_v2, &rcpt_v2, Some(&diff))?;
    assert_eq!(view_v2_a, view_v2_b);
    assert_eq!(view_v2_a.merkle_diff.as_ref(), Some(&diff));
    Ok(())
}

#[test]
fn cockpit_prolly_frames_and_merge_train_batch_achieve_early_cutoff() -> TestResult {
    let mut actor = SdlcDataspaceActor::new("onix-prod", "kiln2-authority", 17)?;
    for idx in 0..10u64 {
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_owned(),
            unit: format!("crates/unit-{idx:02}"),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: format!("sess-{idx:02}"),
                host: "aspen1".to_owned(),
            },
            scopes,
            purpose: "w7 prolly cockpit projection".to_owned(),
            lease_ms: 60_000,
            now_ms: 1_000 + idx,
            force_whole: false,
            whole_reason: None,
        }))?;
    }
    let snap_1 = actor.snapshot();
    let frame_1 = project_cockpit_prolly_frame(
        None,
        None,
        StreamResumeMode::Incremental,
        &snap_1,
        &[],
        &[],
        &[],
    )?;
    assert_eq!(frame_1.prolly_root, project_snapshot_prolly_root(&snap_1));

    let verdict = evaluate_merge_gate(&MergeTrainInput {
        entry: MergeTrainEntry {
            change_id: "chg-w7-01".to_owned(),
            repo: "OnixResearch/kiln2".to_owned(),
            head_digest: Blake3Hex64::hash_bytes(b"head-w7-01"),
            priority: 1,
        },
        changed_files: vec!["README.md".to_owned()],
        octet_seams_passed: true,
        drift_findings: Vec::new(),
        proof_receipts: Vec::new(),
        negative_deny_receipts: Vec::new(),
    })?;
    actor.apply(SdlcCommand::RecordMergeVerdict(verdict))?;
    actor.apply(SdlcCommand::StartDrain(HostDrainRequest {
        host: "aspen1".to_owned(),
        destination_host: "aspen2".to_owned(),
        reason: "planned upgrade".to_owned(),
        budget: FleetDisruptionBudget {
            total_hosts: 3,
            currently_unavailable: 0,
            max_unavailable: 1,
            min_available: 2,
        },
        raft_voters_total: 3,
        raft_voters_healthy_after_drain: 2,
        movable_guest_ids: vec!["guest-1".to_owned()],
        pinned_workload_ids: Vec::new(),
        allow_pinned_stop: false,
        now_ms: 2_000,
    }))?;
    let snap_2 = actor.snapshot();
    let frame_2 = project_cockpit_prolly_frame(
        Some(&frame_1.frame.cursor),
        Some(&frame_1.prolly_root),
        StreamResumeMode::Incremental,
        &snap_2,
        &[],
        &[],
        &[],
    )?;
    let prolly_diff = frame_2
        .prolly_diff
        .as_ref()
        .ok_or("expected incremental ProllyMerkleDiffProof")?;
    assert!(prolly_diff.achieved_early_cutoff());
    verify_prolly_merkle_diff_proof(&frame_1.prolly_root, &frame_2.prolly_root, prolly_diff)?;

    let batch_head = project_merge_train_prolly_batch(
        &snap_2,
        "merge-train/speculative-batch-07",
        1,
        "merge-train-coordinator",
        None,
    )?;
    assert_eq!(
        batch_head.branch_class,
        WorldBranchClass::MergeTrainSpeculative
    );
    assert_eq!(batch_head.commit_link.merge_parent_digests.len(), 1);
    Ok(())
}

#[test]
fn world_branch_isolation_and_witness_negative_deny_cases_fail_closed() -> TestResult {
    let map_v1 = seeded_entries(32);
    let root_v1 = build_prolly_state_root("world/ouroboros", &map_v1);
    let mut map_v2 = map_v1;
    map_v2.insert("key/005".to_owned(), "v2".to_owned());
    let root_v2 = build_prolly_state_root("world/ouroboros", &map_v2);
    let diff = diff_prolly_roots(&root_v1, &root_v2, vec!["key/005".to_owned()])?;

    // 1. Direct unisolated `main` or malformed branch names MUST fail closed.
    for bad_branch in [
        "main",
        "master",
        "ouroboros/cairn-",
        "merge-train/../main",
        "ouroboros/cairn-a b",
    ] {
        assert!(matches!(
            project_world_branch_head(None, bad_branch, 1, "proposer-1", &[], root_v1.clone()),
            Err(WorldProllyProjectionError::UnisolatedBranch(_))
        ));
    }

    let branch = "ouroboros/cairn-deny-test";
    let head_1 = project_world_branch_head(None, branch, 1, "proposer-1", &[], root_v1)?;
    let head_2 =
        project_world_branch_head(Some(&head_1), branch, 2, "proposer-1", &[], root_v2.clone())?;

    // 2. Non-monotonic generation, self-witnessing, and empty non_claims MUST fail closed.
    assert!(matches!(
        project_world_branch_head(Some(&head_1), branch, 1, "proposer-1", &[], root_v2),
        Err(WorldProllyProjectionError::NonMonotonicGeneration(1, 1))
    ));
    assert!(matches!(
        build_witness_promotion_receipt(
            &head_2,
            "proposer-1",
            WitnessSignatureStatus::Verified,
            default_world_prolly_non_claims(),
        ),
        Err(WorldProllyProjectionError::SelfWitnessedPromotion(_))
    ));
    assert!(matches!(
        build_witness_promotion_receipt(
            &head_2,
            "witness-ext",
            WitnessSignatureStatus::Verified,
            Vec::new(),
        ),
        Err(WorldProllyProjectionError::EmptyNonClaims)
    ));

    // 3. Unverified witness signature or `witness_grants_authority = true` MUST fail closed.
    let unverified_rcpt = build_witness_promotion_receipt(
        &head_2,
        "witness-ext",
        WitnessSignatureStatus::Unverified,
        default_world_prolly_non_claims(),
    )?;
    assert_eq!(
        admit_world_promotion_projection(Some(&head_1), &head_2, &unverified_rcpt, Some(&diff)),
        Err(WorldProllyProjectionError::MissingWitnessAttestation)
    );
    let mut grants_auth_rcpt = build_witness_promotion_receipt(
        &head_2,
        "witness-ext",
        WitnessSignatureStatus::Verified,
        default_world_prolly_non_claims(),
    )?;
    grants_auth_rcpt.witness_grants_authority = true;
    assert_eq!(
        admit_world_promotion_projection(Some(&head_1), &head_2, &grants_auth_rcpt, Some(&diff)),
        Err(WorldProllyProjectionError::MissingWitnessAttestation)
    );
    Ok(())
}

#[test]
fn ancestry_merkle_proof_and_witness_root_tampering_fail_closed() -> TestResult {
    let map_v1 = seeded_entries(32);
    let root_v1 = build_prolly_state_root("world/ouroboros", &map_v1);
    let mut map_v2 = map_v1;
    map_v2.insert("key/005".to_owned(), "v2".to_owned());
    let root_v2 = build_prolly_state_root("world/ouroboros", &map_v2);
    let diff = diff_prolly_roots(&root_v1, &root_v2, vec!["key/005".to_owned()])?;

    let branch = "ouroboros/cairn-tamper-test";
    let head_1 = project_world_branch_head(None, branch, 1, "proposer-1", &[], root_v1.clone())?;
    let head_2 =
        project_world_branch_head(Some(&head_1), branch, 2, "proposer-1", &[], root_v2.clone())?;
    let valid_rcpt = build_witness_promotion_receipt(
        &head_2,
        "witness-ext",
        WitnessSignatureStatus::Verified,
        default_world_prolly_non_claims(),
    )?;

    // 1. Mismatched parent commit ancestry MUST fail closed.
    let alt_head_1 = project_world_branch_head(
        None,
        branch,
        1,
        "other-proposer",
        &[Blake3Hex64::hash_bytes(b"different-ancestry")],
        root_v1.clone(),
    )?;
    assert!(matches!(
        admit_world_promotion_projection(Some(&alt_head_1), &head_2, &valid_rcpt, Some(&diff)),
        Err(WorldProllyProjectionError::ParentCommitMismatch(_, _))
    ));

    // 2. Corrupted or missing Prolly Merkle diff proof MUST fail closed.
    let mut forged_diff = diff.clone();
    forged_diff.reused_chunks = forged_diff.reused_chunks.saturating_add(1);
    assert!(matches!(
        verify_prolly_merkle_diff_proof(&root_v1, &root_v2, &forged_diff),
        Err(WorldProllyProjectionError::BrokenProllyMerkleProof(_))
    ));
    assert!(matches!(
        admit_world_promotion_projection(Some(&head_1), &head_2, &valid_rcpt, Some(&forged_diff)),
        Err(WorldProllyProjectionError::BrokenProllyMerkleProof(_))
    ));
    assert!(matches!(
        admit_world_promotion_projection(Some(&head_1), &head_2, &valid_rcpt, None),
        Err(WorldProllyProjectionError::BrokenProllyMerkleProof(_))
    ));

    // 3. Forged witness root MUST fail closed.
    let mut bad_root_rcpt = build_witness_promotion_receipt(
        &head_1,
        "witness-ext",
        WitnessSignatureStatus::Verified,
        default_world_prolly_non_claims(),
    )?;
    bad_root_rcpt.generation = head_2.generation;
    assert!(
        admit_world_promotion_projection(Some(&head_1), &head_2, &bad_root_rcpt, Some(&diff))
            .is_err()
    );
    Ok(())
}

#[test]
fn sealed_five_domain_world_replay_is_deterministic_with_zero_drift() -> TestResult {
    let journal = build_valid_five_domain_journal()?;
    let rep_a = replay_five_domain_world_journal(&journal);
    let rep_b = replay_five_domain_world_journal(&journal);

    assert_eq!(rep_a, rep_b);
    assert_eq!(rep_a.schema, FIVE_DOMAIN_REPLAY_REPORT_SCHEMA);
    assert!(
        rep_a.is_admitted(),
        "unexpected divergences: {:?}",
        rep_a.divergences
    );
    assert_eq!(rep_a.external_write_count, 0);
    assert_eq!(rep_a.replayed_domains, ShadowParityDomain::ALL.to_vec());
    assert_eq!(
        rep_a.provenance_class,
        EvidenceProvenanceClass::CassetteReplay
    );
    assert!(!rep_a.non_claims.is_empty());

    // Wire serialization round-trip preserves exact receipt.
    let encoded = serde_json::to_string(&rep_a)?;
    let decoded: FiveDomainReplayReport = serde_json::from_str(&encoded)?;
    assert_eq!(rep_a, decoded);

    // Combined qualification helper admits clean five-domain parity + replay.
    let shadow_input = ShadowParityQualificationInput {
        candidate_id: "kiln2-w7-cand".to_owned(),
        shadow_namespace: journal.shadow_namespace.clone(),
        soak_hours: MIN_SHADOW_SOAK_HOURS,
        external_write_count: 0,
        cockpit_dto_types_verified: MIN_COCKPIT_DTO_TYPES_VERIFIED,
        domain_records: journal.domain_records.clone(),
        non_claims: journal.non_claims.clone(),
    };
    let combined = evaluate_shadow_parity_with_world_replay(&shadow_input, &journal);
    assert!(combined.is_admitted());
    assert_eq!(
        combined.world_replay.provenance_class,
        EvidenceProvenanceClass::CassetteReplay
    );
    Ok(())
}

#[test]
fn replay_negative_deny_rejects_chain_tamper_freshness_boundary_and_every_domain_drift()
-> TestResult {
    let base = build_valid_five_domain_journal()?;

    // 1. Tampered effect entry_digest -> E_WRP_EFFECT_CHAIN_BROKEN with exact event index.
    let mut bad_chain = base.clone();
    if let Some(entry) = bad_chain.effects.get_mut(2) {
        entry.entry_digest = Blake3Hex64::hash_bytes(b"tampered-effect");
    }
    let rep_chain = replay_five_domain_world_journal(&bad_chain);
    assert!(!rep_chain.is_admitted());
    assert!(rep_chain.has_code("E_WRP_EFFECT_CHAIN_BROKEN"));
    assert!(
        rep_chain
            .divergences
            .iter()
            .any(|d| d.event_index == Some(2) && d.journal_digest == rep_chain.journal_digest)
    );

    // 2. Out-of-order effect sequence -> E_WRP_NON_MONOTONIC_SEQUENCE.
    let mut bad_seq = base.clone();
    if let Some(entry) = bad_seq.effects.get_mut(3) {
        entry.sequence = 1;
    }
    let rep_seq = replay_five_domain_world_journal(&bad_seq);
    assert!(!rep_seq.is_admitted());
    assert!(rep_seq.has_code("E_WRP_NON_MONOTONIC_SEQUENCE"));

    // 3. Live effect fallback and unsealed observation boundary -> fail closed.
    let mut live_fallback = base.clone();
    live_fallback.sealed_observation_boundary = false;
    if let Some(entry) = live_fallback.effects.get_mut(1) {
        entry.used_live_fallback = true;
    }
    let rep_unsealed = replay_five_domain_world_journal(&live_fallback);
    assert!(!rep_unsealed.is_admitted());
    assert!(rep_unsealed.has_code("E_WRP_UNSEALED_BOUNDARY"));
    assert!(rep_unsealed.has_code("E_WRP_LIVE_EFFECT_FALLBACK"));

    // 4. Expired freshness window & mismatched identity -> fail closed.
    let mut stale = base.clone();
    stale.freshness.replayed_at_ms =
        stale.freshness.captured_at_ms + stale.freshness.max_age_ms + 1;
    stale.freshness.evidence_identity_digest = Blake3Hex64::hash_bytes(b"wrong-identity");
    let rep_stale = replay_five_domain_world_journal(&stale);
    assert!(!rep_stale.is_admitted());
    assert!(rep_stale.has_code("E_WRP_FRESHNESS_EXPIRED"));
    assert!(rep_stale.has_code("E_WRP_IDENTITY_MISMATCH"));

    // 5. External write, non-shadow namespace, and empty non_claims -> fail closed.
    let mut bad_hdr = base.clone();
    bad_hdr.external_write_count = 1;
    bad_hdr.shadow_namespace = "main".to_owned();
    bad_hdr.non_claims.clear();
    let rep_hdr = replay_five_domain_world_journal(&bad_hdr);
    assert!(!rep_hdr.is_admitted());
    assert!(rep_hdr.has_code("E_WRP_EXTERNAL_WRITE"));
    assert!(rep_hdr.has_code("E_WRP_INVALID_SHADOW_NAMESPACE"));
    assert!(rep_hdr.has_code("E_RTM_MISSING_NON_CLAIMS"));

    // 6. Injected divergence in EACH of the 5 domains -> pinpoints domain + MismatchPath + event_index + journal_digest.
    for (idx, domain) in ShadowParityDomain::ALL.iter().enumerate() {
        let mut drifted = base.clone();
        let bad_rec = build_domain_record(
            *domain,
            &format!(
                "{{\"domain\":\"{}\",\"state\":\"legacy-ok\"}}",
                domain.as_str()
            ),
            &format!(
                "{{\"domain\":\"{}\",\"state\":\"kiln2-drifted\"}}",
                domain.as_str()
            ),
        )?;
        if let Some(slot) = drifted.domain_records.get_mut(idx) {
            *slot = bad_rec;
        }
        let rep = replay_five_domain_world_journal(&drifted);
        assert!(
            !rep.is_admitted(),
            "domain `{domain}` drift must fail closed"
        );
        let diag = rep
            .divergence_for(*domain)
            .ok_or("expected localized ReplayDivergenceDiagnostic for drifted domain")?;
        assert_eq!(diag.code, "E_WRP_DOMAIN_DIVERGENCE");
        assert_eq!(diag.journal_digest, rep.journal_digest);
        assert!(diag.event_index.is_some());
        let path = diag.mismatch_path.ok_or("expected concrete MismatchPath")?;
        assert_eq!(path.surface, MismatchSurface::ValueBytes);
    }
    Ok(())
}

#[test]
fn rising_tide_promotion_gate_rejects_playback_cassette_substitution() -> TestResult {
    let journal = build_valid_five_domain_journal()?;
    let report = replay_five_domain_world_journal(&journal);
    assert!(report.is_admitted());
    assert_eq!(
        report.provenance_class,
        EvidenceProvenanceClass::CassetteReplay
    );

    let two_physical_hosts = vec![
        HostEndpointObservation {
            physical_host_id: "aspen1".to_owned(),
            routable_address: "10.42.0.11".to_owned(),
        },
        HostEndpointObservation {
            physical_host_id: "aspen2".to_owned(),
            routable_address: "10.42.0.12".to_owned(),
        },
    ];

    // 1. Playback / CassetteReplay MUST NEVER satisfy `fresh_physical_host >= 2`.
    let multi_host_gate = RisingTidePromotionGate::fresh_multi_host(2);
    let multi_host_verdict = report.evaluate_against_rising_tide_gate(
        "shadow-world-replay",
        &multi_host_gate,
        two_physical_hosts.clone(),
    );
    assert!(!multi_host_verdict.is_promoted());
    assert!(multi_host_verdict.has_violation(RisingTideViolationCode::CassetteReplayNotFresh));

    // 2. Playback / CassetteReplay MUST NEVER satisfy `deterministic_chaoscontrol_vm`.
    let chaos_gate = RisingTidePromotionGate {
        required_provenance: EvidenceProvenanceClass::DeterministicChaosControlVm,
        min_distinct_physical_hosts: 0,
        forbid_shell_glue: true,
        require_non_claims: true,
        fail_closed_on_stage_error: true,
    };
    let chaos_verdict = report.evaluate_against_rising_tide_gate(
        "shadow-world-replay",
        &chaos_gate,
        two_physical_hosts,
    );
    assert!(!chaos_verdict.is_promoted());
    assert!(
        chaos_verdict.has_violation(RisingTideViolationCode::CassetteReplayNotFresh)
            || chaos_verdict.has_violation(RisingTideViolationCode::ProvenanceSubstitution)
    );
    Ok(())
}
