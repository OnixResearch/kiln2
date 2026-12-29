#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` Aspen Multi-Raft Dataspace actors for `OnixResearch/kiln2`.
//!
//! Compiles `kiln-domain` SDLC state machines onto Aspen's pure runtime kernels:
//! - [`partitions`]: deterministic Multi-Raft partition routing (`Claims`, `HostDrains`,
//!   `MergeTrain`, `CairnChanges`) and Raft §4.1 membership validation via `molten-raft-core`.
//! - [`authority`]: non-interconvertible trust-domain isolation, single-use `ClusterJoinToken`
//!   redemption, and closed no-WASI WASM Cairn Operation Pack admission via
//!   `molten-capability-authority-core` and `molten-wasm-policy-core`.
//! - [`actor`]: [`SdlcDataspaceActor`] executing claim, host-drain, and merge-train commands over
//!   `molten-dataspace-core` and `molten-preserves-core` with read-only [`SdlcDataspaceSnapshot`]
//!   projections for `kiln-projections`.

extern crate alloc;

pub mod actor;
pub mod authority;
pub mod partitions;

pub use actor::{
    ActorError, SdlcCommand, SdlcDataspaceActor, SdlcDataspaceSnapshot, SdlcTransitionOutcome,
    SdlcTransitionReceipt, encode_claim_assertion, encode_claim_released_assertion,
    encode_drain_assertion, encode_merge_verdict_assertion,
};
pub use authority::{
    AuthorityBridgeError, CAIRN_PACK_ADMISSION_DOMAIN, CairnPackAdmissionReceipt, SdlcDevAuthority,
    SdlcProductionAuthority, admit_cairn_operation_pack, admit_cairn_profile_export,
    aspen_ref_to_blake3, blake3_to_aspen_ref, issue_cluster_join_token,
    reviewed_cairn_component_profile, reviewed_cairn_effects_profile,
};
pub use partitions::{
    CAIRN_CHANGES_GROUP_ID, CLAIMS_GROUP_ID, HOST_DRAINS_GROUP_ID, MERGE_TRAIN_GROUP_ID,
    PARTITION_TRANSPORT_FRAME_SCHEMA, PartitionError, PartitionSummary, PartitionTransportFrame,
    SDLC_PARTITION_BINDING_DOMAIN, SdlcPartition, SdlcPartitionRouter,
    encode_partition_transport_frame, validate_partition_transport_frame,
};

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;

    use kiln_domain::{
        Blake3Hex64, ClaimError, ClaimId, ClaimRequest, ClaimScope, DrainError, DrainOutcome,
        DrainStage, DrainStageStatus, FleetDisruptionBudget, HolderId, HostDrainRequest,
        MergeTrainEntry, MergeTrainInput, NegativeDenyReceipt, PinnedTrustRoot, ProofCertReceipt,
    };
    use molten_capability_authority_core::isolation::{
        DevEphemeralAnchorInput, ProductionAnchorInput, TrustAdmissionRequest, TrustDomainDenial,
        TrustTokenIssueInput,
    };
    use molten_capability_authority_core::join_token::{JoinRole, JoinTokenIssueInput};
    use molten_raft_core::model::{RaftEngineProfile, StaticVoterCount};
    use molten_raft_core::reconfig::{ConfigChange, ProposeConfigRequest, ReconfigError};
    use molten_wasm_policy_core::component::admission::{ArtifactFacts, GrowthFacts, ImportGrant};
    use molten_wasm_policy_core::component::materialization::Admission as MaterializationAdmission;
    use molten_wasm_policy_core::component::model::{
        ArtifactKind, Consumer, EvidenceScope, GrowthStrategy, ProfileExport,
    };
    use molten_wasm_policy_core::component::profile::{
        COMPONENT_PROFILE_ID, COMPONENT_PROFILE_SCHEMA, COMPONENT_PROFILE_SCHEMA_VERSION,
        COMPONENT_PROFILE_SOURCE_LANGUAGE, COMPONENT_WIT_WORLD, HOST_PROFILE_ID,
        HOST_REQUEST_IMPORT, HOST_WIT_WORLD, r#ref as profile_ref,
    };

    use super::*;

    const REF_A: &str = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
    const REF_B: &str = "blake3:2222222222222222222222222222222222222222222222222222222222222222";
    const REF_C: &str = "blake3:3333333333333333333333333333333333333333333333333333333333333333";
    const REF_D: &str = "blake3:4444444444444444444444444444444444444444444444444444444444444444";
    const REF_E: &str = "blake3:5555555555555555555555555555555555555555555555555555555555555555";
    const REF_F: &str = "blake3:6666666666666666666666666666666666666666666666666666666666666666";

    fn sample_materialization(cohort_ref: &str) -> MaterializationAdmission {
        MaterializationAdmission {
            evidence_scope: EvidenceScope::Production,
            component_ref: REF_A.to_string(),
            wit_ref: REF_B.to_string(),
            bundle_ref: Some(REF_C.to_string()),
            consumer: Consumer::Actor,
            profile_ref: cohort_ref.to_string(),
            mantle_evidence_refs: vec![REF_D.to_string()],
            valence_evidence_refs: vec![REF_E.to_string()],
            cairn_evidence_refs: vec![REF_F.to_string()],
            policy_refs: vec![REF_A.to_string()],
            authority_refs: vec![REF_B.to_string()],
            resource_refs: vec![REF_C.to_string()],
        }
    }

    fn sample_component_facts(cohort_ref: &str) -> ArtifactFacts {
        ArtifactFacts {
            artifact_kind: ArtifactKind::Component,
            declared_profile_id: COMPONENT_PROFILE_ID.to_string(),
            declared_cohort_ref: cohort_ref.to_string(),
            declared_world: COMPONENT_WIT_WORLD.to_string(),
            imports: Vec::new(),
            exports: vec!["invoke".to_string()],
            enabled_features: vec![
                "bulk-memory".to_string(),
                "component-model".to_string(),
                "multi-value".to_string(),
                "reference-types".to_string(),
                "simd".to_string(),
            ],
            memory: GrowthFacts {
                initial: 65_536,
                maximum: Some(65_536),
                strategy: GrowthStrategy::Fixed,
            },
            table: GrowthFacts {
                initial: 16,
                maximum: Some(16),
                strategy: GrowthStrategy::Fixed,
            },
            instances: 1,
            memories: 1,
            tables: 1,
        }
    }

    fn sample_prod_authority() -> Result<SdlcProductionAuthority, AuthorityBridgeError> {
        let pinned_root = PinnedTrustRoot::from_pinned_bytes([9u8; 32])?;
        SdlcProductionAuthority::verify_and_mint(
            &ProductionAnchorInput {
                cluster_id: "kiln-prod",
                source_binding_ref: REF_A,
                committed_policy_ref: REF_B,
                trust_bundle_ref: REF_C,
                ca_key_ref: REF_D,
                is_signed_source_verified: true,
            },
            pinned_root,
            REF_E,
        )
    }

    #[test]
    fn multiraft_partitions_are_bijective_and_reject_cross_partition_bleed()
    -> Result<(), PartitionError> {
        let mut seen_groups = BTreeSet::new();
        for partition in SdlcPartition::ALL {
            let group_id = partition.group_id();
            assert!(seen_groups.insert(group_id));
            assert_eq!(SdlcPartition::from_group_id(group_id), Some(partition));
        }

        let router = SdlcPartitionRouter::new("kiln-prod", RaftEngineProfile::Dynamic, 2)?;
        let claims_key = router.routing_key(SdlcPartition::Claims)?;
        let drains_key = router.routing_key(SdlcPartition::HostDrains)?;
        let claims_binding = router.group_binding_ref(SdlcPartition::Claims)?.to_string();
        let drains_binding = router
            .group_binding_ref(SdlcPartition::HostDrains)?
            .to_string();

        assert_ne!(claims_key, drains_key);
        assert_ne!(claims_binding, drains_binding);
        assert_eq!(
            router.partition_for_binding(&claims_binding),
            Some(SdlcPartition::Claims)
        );
        router.validate_envelope(SdlcPartition::Claims, &claims_key, &claims_binding)?;

        assert!(matches!(
            router.validate_envelope(SdlcPartition::Claims, &drains_key, &claims_binding),
            Err(PartitionError::CrossPartitionRoutingMismatch { .. })
        ));
        assert!(matches!(
            router.validate_envelope(SdlcPartition::Claims, &claims_key, &drains_binding),
            Err(PartitionError::GroupBindingMismatch { .. })
        ));
        assert_eq!(router.summaries().len(), 4);
        Ok(())
    }

    #[test]
    fn multiraft_dynamic_membership_enforces_barrier_handoff_and_static_denial()
    -> Result<(), PartitionError> {
        let mut router = SdlcPartitionRouter::new("kiln-prod", RaftEngineProfile::Dynamic, 2)?;
        router.attach_ha_membership(
            SdlcPartition::Claims,
            vec![
                "node-1".to_string(),
                "node-2".to_string(),
                "node-3".to_string(),
            ],
            Vec::new(),
            Vec::new(),
        )?;

        let handoff = router.plan_voter_handoff(SdlcPartition::Claims, "node-1", "node-4")?;
        assert_eq!(
            handoff,
            vec![
                ConfigChange::AddLearner("node-4".to_string()),
                ConfigChange::PromoteVoter("node-4".to_string()),
                ConfigChange::DemoteToLearner("node-1".to_string()),
            ]
        );

        let bad_barrier = ProposeConfigRequest {
            log_index: 5,
            term: 2,
            commit_index: 4,
            commit_term: 1,
            change: ConfigChange::AddLearner("node-4".to_string()),
            next_config_ref: REF_A.to_string(),
        };
        assert!(matches!(
            router.validate_membership_change(SdlcPartition::Claims, &bad_barrier),
            Err(PartitionError::Reconfig(
                ReconfigError::CurrentTermCommitRequired { .. }
            ))
        ));

        let good_req = ProposeConfigRequest {
            log_index: 5,
            term: 2,
            commit_index: 4,
            commit_term: 2,
            change: ConfigChange::AddLearner("node-4".to_string()),
            next_config_ref: REF_A.to_string(),
        };
        let transition = router.propose_membership_change(SdlcPartition::Claims, good_req)?;
        assert_eq!(transition.new_epoch, 2);
        assert!(
            router
                .commit_membership_change(SdlcPartition::Claims, 5)?
                .is_some()
        );

        let summary = router.summary(SdlcPartition::Claims)?;
        assert_eq!(summary.config_epoch, Some(2));
        assert_eq!(summary.voting_count, Some(3));
        assert_eq!(summary.quorum_count, Some(2));

        let mut static_router = SdlcPartitionRouter::new(
            "kiln-static",
            RaftEngineProfile::Static(StaticVoterCount::Three),
            1,
        )?;
        assert!(matches!(
            static_router.attach_ha_membership(
                SdlcPartition::Claims,
                vec!["a".to_string(), "b".to_string(), "c".to_string()],
                Vec::new(),
                Vec::new(),
            ),
            Err(PartitionError::StaticProfileForbidsDynamicMembership { .. })
        ));
        Ok(())
    }

    #[test]
    fn trust_domain_isolation_rejects_unsigned_non_loopback_and_cross_domain_tokens()
    -> Result<(), AuthorityBridgeError> {
        let digest = Blake3Hex64::hash_bytes(b"kiln2-aspen-ref");
        let aspen_ref = blake3_to_aspen_ref(&digest)?;
        assert_eq!(aspen_ref_to_blake3(&aspen_ref)?, digest);

        let pinned_root = PinnedTrustRoot::from_pinned_bytes([9u8; 32])?;
        assert!(matches!(
            SdlcProductionAuthority::verify_and_mint(
                &ProductionAnchorInput {
                    cluster_id: "kiln-prod",
                    source_binding_ref: REF_A,
                    committed_policy_ref: REF_B,
                    trust_bundle_ref: REF_C,
                    ca_key_ref: REF_D,
                    is_signed_source_verified: false,
                },
                pinned_root,
                REF_E,
            ),
            Err(AuthorityBridgeError::TrustDomain(
                TrustDomainDenial::UnsignedProductionSourceRejected
            ))
        ));

        assert!(matches!(
            SdlcDevAuthority::verify_and_mint(
                &DevEphemeralAnchorInput {
                    cluster_id: "kiln-dev",
                    state_root_ref: REF_A,
                    keyring_ref: REF_B,
                    listener_addr: "0.0.0.0:9001",
                    ca_key_ref: REF_C,
                },
                REF_E,
            ),
            Err(AuthorityBridgeError::TrustDomain(
                TrustDomainDenial::NonLoopbackDevListener
            ))
        ));

        let prod = sample_prod_authority()?;
        let dev = SdlcDevAuthority::verify_and_mint(
            &DevEphemeralAnchorInput {
                cluster_id: "kiln-dev",
                state_root_ref: REF_A,
                keyring_ref: REF_B,
                listener_addr: "127.0.0.1:9001",
                ca_key_ref: REF_C,
            },
            REF_E,
        )?;

        let issue_req = TrustTokenIssueInput {
            subject_ref: REF_F,
            scope: "sdlc:claims:write",
            nonce_ref: REF_B,
            expires_at_secs: 5_000,
        };
        let prod_token = prod.issue_wire_token(&issue_req)?;
        let dev_token = dev.issue_wire_token(&issue_req)?;

        let admit_req = TrustAdmissionRequest {
            expected_subject_ref: REF_F,
            required_scope: "sdlc:claims:write",
            now_secs: 4_000,
        };
        assert_eq!(
            prod.admit_wire_token(&prod_token, &admit_req)?.cluster_id,
            "kiln-prod"
        );
        assert_eq!(
            dev.admit_wire_token(&dev_token, &admit_req)?.cluster_id,
            "kiln-dev"
        );
        assert!(matches!(
            prod.admit_wire_token(&dev_token, &admit_req),
            Err(AuthorityBridgeError::TrustDomain(
                TrustDomainDenial::CrossDomainWireToken { .. }
            ))
        ));
        assert!(matches!(
            dev.admit_wire_token(&prod_token, &admit_req),
            Err(AuthorityBridgeError::TrustDomain(
                TrustDomainDenial::CrossDomainWireToken { .. }
            ))
        ));
        Ok(())
    }

    #[test]
    fn join_token_ledger_enforces_single_use_and_nonce_replay_protection()
    -> Result<(), AuthorityBridgeError> {
        let mut prod = sample_prod_authority()?;
        let join_token = issue_cluster_join_token(&JoinTokenIssueInput {
            token_id: "join-node-4",
            cluster_id: "kiln-prod",
            role: JoinRole::Learner,
            expires_at_epoch: 500,
            nonce_blake3: REF_F,
            issuer_ref: REF_A,
            cluster_secret_ref: REF_E,
        })?;
        let redemption = prod.redeem_join_token(&join_token, "aspen4", 100)?;
        assert_eq!(redemption.node_id, "aspen4");
        assert!(prod.is_join_token_redeemed("join-node-4"));
        assert_eq!(prod.redeemed_join_token_count(), 1);
        assert!(prod.redeem_join_token(&join_token, "aspen5", 101).is_err());

        let nonce_replay = issue_cluster_join_token(&JoinTokenIssueInput {
            token_id: "join-node-5",
            cluster_id: "kiln-prod",
            role: JoinRole::Worker,
            expires_at_epoch: 500,
            nonce_blake3: REF_F,
            issuer_ref: REF_A,
            cluster_secret_ref: REF_E,
        })?;
        assert!(
            prod.redeem_join_token(&nonce_replay, "aspen5", 102)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn wasm_cairn_pack_admits_reviewed_no_wasi_component_and_denies_ambient_wasi()
    -> Result<(), AuthorityBridgeError> {
        let exported = ProfileExport {
            schema_id: COMPONENT_PROFILE_SCHEMA.to_string(),
            schema_version: COMPONENT_PROFILE_SCHEMA_VERSION,
            source_language: COMPONENT_PROFILE_SOURCE_LANGUAGE.to_string(),
            profile: reviewed_cairn_component_profile(),
        };
        let admitted_profile = admit_cairn_profile_export(exported)?;
        let cohort_ref = profile_ref(&admitted_profile);
        let materialization = sample_materialization(&cohort_ref);
        let facts = sample_component_facts(&cohort_ref);

        let (plan1, receipt1) = admit_cairn_operation_pack(
            "cairn-pack.verify-change",
            &admitted_profile,
            materialization.clone(),
            &facts,
            &[],
            |_, _, _| Ok(()),
        )?;
        let (plan2, receipt2) = admit_cairn_operation_pack(
            "cairn-pack.verify-change",
            &admitted_profile,
            materialization.clone(),
            &facts,
            &[],
            |_, _, _| Ok(()),
        )?;
        assert_eq!(plan1, plan2);
        assert_eq!(receipt1, receipt2);
        assert_eq!(receipt1.profile_ref, cohort_ref);

        let mut wasi_facts = facts;
        wasi_facts.imports = vec!["wasi:filesystem/types@0.2.6".to_string()];
        let denied = admit_cairn_operation_pack(
            "cairn-pack.ambient-wasi",
            &admitted_profile,
            materialization,
            &wasi_facts,
            &[],
            |_, _, _| Ok(()),
        );
        assert!(matches!(denied, Err(AuthorityBridgeError::WasmPolicy(_))));
        Ok(())
    }

    #[test]
    fn wasm_cairn_effects_profile_admits_closed_effect_grant_only()
    -> Result<(), AuthorityBridgeError> {
        let effects_profile = reviewed_cairn_effects_profile();
        let effects_ref = profile_ref(&effects_profile);
        let effects_mat = sample_materialization(&effects_ref);
        let mut effects_facts = sample_component_facts(&effects_ref);
        effects_facts.declared_profile_id = HOST_PROFILE_ID.to_string();
        effects_facts.declared_world = HOST_WIT_WORLD.to_string();
        effects_facts.imports = vec![HOST_REQUEST_IMPORT.to_string()];

        // Missing import grant MUST fail closed.
        assert!(matches!(
            admit_cairn_operation_pack(
                "cairn-pack.missing-grant",
                &effects_profile,
                effects_mat.clone(),
                &effects_facts,
                &[],
                |_, _, _| Ok(()),
            ),
            Err(AuthorityBridgeError::WasmPolicy(_))
        ));

        let grant = ImportGrant {
            import: HOST_REQUEST_IMPORT.to_string(),
            capability: "cairn.effect.verify".to_string(),
            policy_ref: REF_A.to_string(),
            authority_ref: REF_B.to_string(),
            resource_ref: REF_C.to_string(),
            recorded_effect_ref: REF_D.to_string(),
        };
        let (_, receipt) = admit_cairn_operation_pack(
            "cairn-pack.effectful",
            &effects_profile,
            effects_mat,
            &effects_facts,
            &[grant],
            |_, _, _| Ok(()),
        )?;
        assert_eq!(receipt.capabilities, vec!["cairn.effect.verify"]);
        Ok(())
    }

    fn run_claim_commands(actor: &mut SdlcDataspaceActor) -> Result<(), ActorError> {
        let mut scope_a = BTreeSet::new();
        scope_a.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-aspen-actors".to_string(),
        });
        let acquire = actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-1".to_string(),
                host: "aspen1".to_string(),
            },
            scopes: scope_a.clone(),
            purpose: "implement aspen dataspace actor".to_string(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        assert_eq!(acquire.partition, SdlcPartition::Claims);
        assert_eq!(acquire.live_assertion_count, 1);
        let SdlcTransitionOutcome::ClaimAcquired(lease) = acquire.outcome else {
            return Err(ActorError::EmptyActorId);
        };

        let touched = actor.apply(SdlcCommand::RecordTouched {
            claim_id: lease.id.clone(),
            expected_fence: lease.fence,
            units: scope_a,
        })?;
        assert_ne!(touched.assertion_digest, acquire.assertion_digest);
        assert_eq!(touched.live_assertion_count, 1);

        let renewed = actor.apply(SdlcCommand::RenewClaim {
            claim_id: lease.id.clone(),
            expected_fence: lease.fence,
            extend_ms: 60_000,
            now_ms: 2_000,
        })?;
        let SdlcTransitionOutcome::ClaimRenewed(renewed_lease) = renewed.outcome else {
            return Err(ActorError::EmptyActorId);
        };
        assert!(renewed_lease.fence > lease.fence);

        let transferred = actor.apply(SdlcCommand::TransferClaimHost {
            claim_id: renewed_lease.id.clone(),
            expected_fence: renewed_lease.fence,
            destination_host: "aspen2".to_string(),
        })?;
        let SdlcTransitionOutcome::ClaimTransferred(xfer) = transferred.outcome else {
            return Err(ActorError::EmptyActorId);
        };
        assert_eq!(xfer.destination_host, "aspen2");

        let mut scope_b = BTreeSet::new();
        scope_b.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-projections".to_string(),
        });
        let acquire_b = actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-2".to_string(),
                host: "aspen2".to_string(),
            },
            scopes: scope_b,
            purpose: "build read-only projections".to_string(),
            lease_ms: 60_000,
            now_ms: 3_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        assert_eq!(acquire_b.live_assertion_count, 2);

        let released = actor.apply(SdlcCommand::ReleaseClaim {
            claim_id: renewed_lease.id,
            expected_fence: xfer.new_fence,
        })?;
        assert_eq!(released.live_assertion_count, 1);
        assert!(released.assertion_ref.starts_with("blake3:"));
        Ok(())
    }

    fn run_drain_and_merge_commands(actor: &mut SdlcDataspaceActor) -> Result<(), ActorError> {
        let drain_start = actor.apply(SdlcCommand::StartDrain(HostDrainRequest {
            host: "aspen2".to_string(),
            destination_host: "aspen3".to_string(),
            reason: "rolling kernel update".to_string(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-a".to_string()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 4_000,
        }))?;
        assert_eq!(drain_start.partition, SdlcPartition::HostDrains);
        assert_eq!(drain_start.live_assertion_count, 2);

        assert_eq!(
            actor.apply(SdlcCommand::VerifyDrainEvacuation {
                host: "aspen2".to_string(),
            }),
            Err(ActorError::Drain(DrainError::HostClaimsStillActive {
                remaining: 1
            }))
        );

        for stage in [
            DrainStage::CordonHost,
            DrainStage::TransferRaftLeaders,
            DrainStage::EvacuateGuests,
        ] {
            actor.apply(SdlcCommand::ObserveDrainStage {
                host: "aspen2".to_string(),
                stage,
                status: DrainStageStatus::Completed,
            })?;
        }

        let xfer_drain = actor.apply(SdlcCommand::TransferDrainClaims {
            host: "aspen2".to_string(),
        })?;
        assert_eq!(
            xfer_drain.outcome,
            SdlcTransitionOutcome::DrainClaimsTransferred {
                host: "aspen2".to_string(),
                destination_host: "aspen3".to_string(),
                transferred_count: 1,
            }
        );
        assert!(actor.claims().claims_on_host("aspen2").is_empty());
        assert_eq!(actor.claims().claims_on_host("aspen3").len(), 1);

        let verified = actor.apply(SdlcCommand::VerifyDrainEvacuation {
            host: "aspen2".to_string(),
        })?;
        assert_eq!(
            verified.outcome,
            SdlcTransitionOutcome::DrainEvacuationVerified {
                host: "aspen2".to_string(),
                ready_for_maintenance: true,
            }
        );

        let verdict_receipt = actor.evaluate_and_record_merge(&MergeTrainInput {
            entry: MergeTrainEntry {
                change_id: "chg-aspen-1".to_string(),
                repo: "OnixResearch/kiln2".to_string(),
                head_digest: Blake3Hex64::hash_bytes(b"head-aspen-1"),
                priority: 1,
            },
            changed_files: vec![
                "verification/EquivCerts.lean".to_string(),
                "crates/kiln-domain/src/claims.rs".to_string(),
            ],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: vec![ProofCertReceipt {
                cert_file: "verification/EquivCerts.lean".to_string(),
                cert_blake3: Blake3Hex64::hash_bytes(b"cert-1"),
                audit_blake3: Blake3Hex64::hash_bytes(b"audit-1"),
                passed: true,
                axiom_audit_passed: true,
                verified_theorem_count: 3,
                used_axioms: vec!["propext".to_string(), "Quot.sound".to_string()],
            }],
            negative_deny_receipts: vec![NegativeDenyReceipt {
                target_file: "crates/kiln-domain/src/claims.rs".to_string(),
                test_name: "rejects_stale_fence".to_string(),
                rejected_as_expected: true,
                receipt_digest: Blake3Hex64::hash_bytes(b"deny-1"),
            }],
        })?;
        assert_eq!(verdict_receipt.partition, SdlcPartition::MergeTrain);
        assert_eq!(verdict_receipt.live_assertion_count, 3);
        Ok(())
    }

    #[test]
    fn sdlc_dataspace_actor_replays_deterministically_across_all_commands() -> Result<(), ActorError>
    {
        let mut actor_a = SdlcDataspaceActor::new("kiln-prod", "sdlc-actor", 42)?;
        let mut actor_b = SdlcDataspaceActor::new("kiln-prod", "sdlc-actor", 42)?;

        run_claim_commands(&mut actor_a)?;
        run_drain_and_merge_commands(&mut actor_a)?;
        run_claim_commands(&mut actor_b)?;
        run_drain_and_merge_commands(&mut actor_b)?;

        let snap_a = actor_a.snapshot();
        let snap_b = actor_b.snapshot();
        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.state_digest, snap_b.state_digest);
        assert_eq!(snap_a.dataspace_snapshot_ref, snap_b.dataspace_snapshot_ref);
        assert_eq!(snap_a.assertion_count, 3);
        assert_eq!(snap_a.active_claims.len(), 1);
        assert_eq!(snap_a.host_drains.len(), 1);
        assert_eq!(snap_a.merge_verdicts.len(), 1);
        assert!(
            snap_a
                .merge_verdicts
                .get("chg-aspen-1")
                .is_some_and(|v| v.admitted)
        );
        Ok(())
    }

    #[test]
    fn sdlc_dataspace_actor_halts_uncertain_drain_and_evicts_expired_claim_assertions()
    -> Result<(), ActorError> {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-actor", 7)?;
        let mut scope_1 = BTreeSet::new();
        scope_1.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-cli".to_string(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-old".to_string(),
                host: "aspen1".to_string(),
            },
            scopes: scope_1,
            purpose: "short lease".to_string(),
            lease_ms: 5_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        assert_eq!(actor.snapshot().assertion_count, 1);

        let mut scope_2 = BTreeSet::new();
        scope_2.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-cli".to_string(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-new".to_string(),
                host: "aspen2".to_string(),
            },
            scopes: scope_2,
            purpose: "takeover after expiry".to_string(),
            lease_ms: 60_000,
            now_ms: 7_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        assert_eq!(actor.snapshot().assertion_count, 1);
        assert_eq!(actor.claims().active_count(), 1);

        let before_digest = actor.snapshot().state_digest;
        assert!(matches!(
            actor.apply(SdlcCommand::ReleaseClaim {
                claim_id: ClaimId("claim-000002".to_string()),
                expected_fence: 999,
            }),
            Err(ActorError::Claim(ClaimError::StaleFence { .. }))
        ));
        assert_eq!(actor.snapshot().state_digest, before_digest);

        actor.apply(SdlcCommand::StartDrain(HostDrainRequest {
            host: "aspen1".to_string(),
            destination_host: "aspen2".to_string(),
            reason: "disk check".to_string(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: Vec::new(),
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 8_000,
        }))?;
        let halted = actor.apply(SdlcCommand::ObserveDrainStage {
            host: "aspen1".to_string(),
            stage: DrainStage::TransferRaftLeaders,
            status: DrainStageStatus::Uncertain,
        })?;
        assert_eq!(
            halted.outcome,
            SdlcTransitionOutcome::DrainStageObserved {
                host: "aspen1".to_string(),
                stage: DrainStage::TransferRaftLeaders,
                status: DrainStageStatus::Uncertain,
                outcome: DrainOutcome::HaltedUncertain,
            }
        );
        assert_eq!(
            actor.apply(SdlcCommand::VerifyDrainEvacuation {
                host: "aspen1".to_string(),
            }),
            Err(ActorError::Drain(DrainError::DrainHalted))
        );
        Ok(())
    }

    #[test]
    fn multiraft_transport_frame_encodes_and_validates_for_all_partitions() -> Result<(), ActorError>
    {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "sdlc-transport", 99)?;
        let router = SdlcPartitionRouter::new("kiln-prod", RaftEngineProfile::Dynamic, 3)?;

        for partition in SdlcPartition::ALL {
            let payload = alloc::format!("canonical-payload:{}", partition.as_str());
            let frame_a = encode_partition_transport_frame(&router, partition, payload.as_bytes())?;
            let frame_b = encode_partition_transport_frame(&router, partition, payload.as_bytes())?;
            assert_eq!(frame_a, frame_b);
            assert_eq!(
                frame_a.encode_preserves_bytes(),
                frame_b.encode_preserves_bytes()
            );
            assert_eq!(frame_a.group_id, partition.group_id());
            assert_eq!(frame_a.profile, RaftEngineProfile::Dynamic);
            assert_eq!(frame_a.generation, 3);
            validate_partition_transport_frame(&router, &frame_a)?;
        }

        let mut scope = BTreeSet::new();
        scope.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-aspen-actors".to_string(),
        });
        let receipt = actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-transport".to_string(),
                host: "aspen1".to_string(),
            },
            scopes: scope,
            purpose: "wire aspen raft transport".to_string(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        }))?;
        let frame = actor.encode_receipt_transport_frame(&receipt)?;
        assert_eq!(frame.partition, SdlcPartition::Claims);
        assert_eq!(frame.group_id, CLAIMS_GROUP_ID);
        actor.validate_transport_frame(&frame)?;
        Ok(())
    }

    #[test]
    fn multiraft_transport_frame_rejects_mismatched_binding_stale_generation_and_tampering()
    -> Result<(), PartitionError> {
        let router = SdlcPartitionRouter::new("kiln-prod", RaftEngineProfile::Dynamic, 4)?;
        let frame =
            encode_partition_transport_frame(&router, SdlcPartition::CairnChanges, b"preserves")?;

        // Empty payload fails closed on encode and validate.
        assert_eq!(
            encode_partition_transport_frame(&router, SdlcPartition::Claims, b""),
            Err(PartitionError::EmptyTransportPayload(SdlcPartition::Claims))
        );
        let mut empty_payload = frame.clone();
        empty_payload.payload_bytes.clear();
        assert_eq!(
            validate_partition_transport_frame(&router, &empty_payload),
            Err(PartitionError::EmptyTransportPayload(
                SdlcPartition::CairnChanges
            ))
        );

        // Mismatched group_id fails closed.
        let mut wrong_group = frame.clone();
        wrong_group.group_id = CLAIMS_GROUP_ID;
        assert!(matches!(
            validate_partition_transport_frame(&router, &wrong_group),
            Err(PartitionError::CrossPartitionRoutingMismatch { .. })
        ));

        // Mismatched profile fails closed.
        let mut wrong_profile = frame.clone();
        wrong_profile.profile = RaftEngineProfile::Static(StaticVoterCount::Three);
        assert!(matches!(
            validate_partition_transport_frame(&router, &wrong_profile),
            Err(PartitionError::MultiRaft(_))
        ));

        // Stale generation fails closed.
        let mut stale_gen = frame.clone();
        stale_gen.generation = 3;
        assert!(matches!(
            validate_partition_transport_frame(&router, &stale_gen),
            Err(PartitionError::MultiRaft(_))
        ));

        // Mismatched group_binding_ref fails closed.
        let mut wrong_binding = frame.clone();
        wrong_binding.group_binding_ref =
            router.group_binding_ref(SdlcPartition::Claims)?.to_string();
        assert!(matches!(
            validate_partition_transport_frame(&router, &wrong_binding),
            Err(PartitionError::GroupBindingMismatch { .. })
        ));

        // Tampered payload fails closed on digest verification.
        let mut tampered_payload = frame.clone();
        tampered_payload.payload_bytes.push(0xff);
        assert!(matches!(
            validate_partition_transport_frame(&router, &tampered_payload),
            Err(PartitionError::TransportFrameDigestMismatch { .. })
        ));

        // Tampered frame digest fails closed.
        let mut tampered_digest = frame;
        tampered_digest.frame_digest = Blake3Hex64::hash_bytes(b"forged-digest");
        assert!(matches!(
            validate_partition_transport_frame(&router, &tampered_digest),
            Err(PartitionError::TransportFrameDigestMismatch { .. })
        ));
        Ok(())
    }
}
