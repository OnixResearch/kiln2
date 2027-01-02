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

macro_rules! mk {
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),* $(,)? }) => { $($t)::+ { $($k $(: $v)?),* } };
    ($($t:ident)::+ { $($k:ident $(: $v:expr)?),*, ..$rest:expr }) => { $($t)::+ { $($k $(: $v)?),*, ..$rest } };
}
macro_rules! rec {
    ($l:expr; $($e:expr),* $(,)?) => { molten_preserves_core::build::record($l, alloc::vec![$($e),*]) };
}
macro_rules! dto {
    ($($(#[$sm:meta])* $vis:vis $name:ident { $($(#[$m:meta])* $fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        $(#[$sm])*
        $vis struct $name { $($(#[$m])* $fv $f: $t,)* }
    )*};
}
macro_rules! plain_struct {
    ($($(#[$sm:meta])* $vis:vis $name:ident { $($fv:vis $f:ident : $t:ty),* $(,)? })*) => {$(
        #[derive(Clone, Debug, Eq, PartialEq)]
        $(#[$sm])*
        $vis struct $name { $($fv $f: $t,)* }
    )*};
}
macro_rules! err_enum {
    ($vis:vis $name:ident { $($v:ident $( ( $($t:tt)* ) )? $( { $($ft:tt)* } )? => $msg:literal),* $(,)? }) => {
        #[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
        $vis enum $name { $(#[error($msg)] $v $( ( $($t)* ) )? $( { $($ft)* } )?,)* }
    };
}
macro_rules! data_enum {
    ($(#[$em:meta])* $vis:vis $name:ident { $($v:ident $( ( $($t:tt)* ) )? $( { $($ft:tt)* } )?),* $(,)? }) => {
        #[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        $(#[$em])*
        $vis enum $name { $($v $( ( $($t)* ) )? $( { $($ft)* } )?,)* }
    };
}
macro_rules! const_getters {
    ($($vis:vis fn $name:ident(&$this:ident) -> $ret:ty { $body:expr })*) => { $($vis const fn $name(&$this) -> $ret { $body })* };
}
macro_rules! ref_getters {
    ($($vis:vis fn $name:ident(&$this:ident $(, $a:ident : $at:ty)*) -> $ret:ty { $body:expr })*) => { $($vis fn $name(&$this $(, $a: $at)*) -> $ret { $body })* };
}
macro_rules! copy_enum {
    ($(#[$em:meta])* $vis:vis $name:ident { $($v:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "snake_case")]
        $(#[$em])*
        $vis enum $name { $($v,)* }
    };
}
macro_rules! map_match {
    ($val:expr => { $($p:pat $(if $g:expr)? => $r:expr),* $(,)? }) => { match $val { $($p $(if $g)? => $r,)* } };
}
macro_rules! def_fns { ($($it:item)*) => { $($it)* }; }

pub mod actor;
pub mod authority;
pub mod fabric;
pub mod partitions;

pub use actor::{
    ActorError, FEDERATED_ASSERTIONS_SCHEMA, FederatedAssertionEnvelope, FederatedAssertionRing,
    MAX_FEDERATED_ASSERTION_RING, SdlcCommand, SdlcDataspaceActor, SdlcDataspaceSnapshot,
    SdlcTransitionOutcome, SdlcTransitionReceipt, encode_claim_assertion,
    encode_claim_released_assertion, encode_drain_assertion, encode_merge_verdict_assertion,
};
pub use authority::{
    AuthorityBridgeError, CAIRN_PACK_ADMISSION_DOMAIN, CairnPackAdmissionReceipt,
    DRAIN_FSM_DEFAULT_MAX_RESTARTS, DRAIN_FSM_NON_CLAIMS, DrainDecision, DrainFsmState,
    DrainStagesStatus, DrainSupervisionFault, HostDrainServiceFsm, SdlcDevAuthority,
    SdlcProductionAuthority, ServiceFsmDrainReceipt, admit_cairn_operation_pack,
    admit_cairn_profile_export, admit_host_containment_policy, aspen_ref_to_blake3,
    blake3_to_aspen_ref, default_pinned_rescue_digests, evaluate_host_containment,
    issue_cluster_join_token, reviewed_cairn_component_profile, reviewed_cairn_effects_profile,
    verify_protected_rescue_exemption,
};
pub use fabric::{
    ASPEN_EVIDENCE_SCHEMA, KILN_FABRIC_COMPONENT_NAME, KilnFabricComponent, KilnFabricReply,
    KilnFabricRequest, PROLLY_PRESERVES_ENCODING, ProllyPreservesSnapshot, SdlcStepReceiptVerifier,
    WasmFabricAudit, admit_aspen_capability_claim, attest_flight_recorder_evidence,
    build_dataspace_assertions_preserves, build_prolly_preserves_snapshot,
    encode_flight_recorder_preserves_evidence, verify_sdlc_transition_proof_trace,
    verify_wasm_actor_component, verify_wasm_zero_wasi,
};
pub use partitions::{
    CAIRN_CHANGES_GROUP_ID, CLAIMS_FASTPATH_APP_SCHEMA, CLAIMS_FASTPATH_CMD_SCHEMA,
    CLAIMS_FASTPATH_CONTRACT_DOMAIN, CLAIMS_FASTPATH_DEFAULT_INFLIGHT_BOUND, CLAIMS_GROUP_ID,
    ClaimsFastPathClassifier, ClaimsFastPathDecision, FastPathClaimReceipt, FastPathFallbackReason,
    HOST_DRAINS_GROUP_ID, MERGE_TRAIN_GROUP_ID, PARTITION_TRANSPORT_FRAME_SCHEMA, PartitionError,
    PartitionSummary, PartitionTransportFrame, SDLC_PARTITION_BINDING_DOMAIN, SdlcPartition,
    SdlcPartitionRouter, encode_partition_transport_frame, validate_partition_transport_frame,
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

    const REF_A: &str = "blake3:1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f801";
    const REF_B: &str = "blake3:2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f80902";
    const REF_C: &str = "blake3:3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a03";
    const REF_D: &str = "blake3:4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b04";
    const REF_E: &str = "blake3:5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c05";
    const REF_F: &str = "blake3:6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d06";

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

    fn narrow_claim_cmd(session: &str, host: &str, unit: &str, now_ms: u64) -> SdlcCommand {
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: unit.to_string(),
        });
        SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: session.to_string(),
                host: host.to_string(),
            },
            scopes,
            purpose: "narrow fastpath test".to_string(),
            lease_ms: 60_000,
            now_ms,
            force_whole: false,
            whole_reason: None,
        })
    }

    // r[verify kiln2.triad_native.aspen_fastpath_claim_admission.accepted]
    #[test]
    fn fastpath_admits_non_conflicting_narrow_claims_with_deterministic_receipts_and_non_claims()
    -> Result<(), ActorError> {
        assert!(!molten_fastpath_core::is_loopback_harness(
            molten_fastpath_core::envelope::SelectionMode::Production
        ));
        let mut a = SdlcDataspaceActor::new("kiln-prod", "fp-actor", 11)?;
        let mut b = SdlcDataspaceActor::new("kiln-prod", "fp-actor", 11)?;

        let r1a = a.apply(narrow_claim_cmd(
            "s1",
            "aspen1",
            "crates/kiln-domain",
            1_000,
        ))?;
        let d1a = a.last_fastpath_decision().cloned();
        let r1b = b.apply(narrow_claim_cmd(
            "s1",
            "aspen1",
            "crates/kiln-domain",
            1_000,
        ))?;
        let d1b = b.last_fastpath_decision().cloned();
        assert_eq!(d1a, d1b);
        let Some(ClaimsFastPathDecision::FastPathAdmitted(fp1)) = d1a else {
            return Err(ActorError::EmptyActorId);
        };
        assert_eq!(fp1.partition, SdlcPartition::Claims);
        assert_eq!(fp1.group_id, CLAIMS_GROUP_ID.as_label());
        assert_eq!(fp1.fencing_epoch, 1);
        assert!(!fp1.non_claims.is_empty());
        let SdlcTransitionOutcome::ClaimAcquired(lease1) = r1a.outcome else {
            return Err(ActorError::EmptyActorId);
        };
        assert_eq!(lease1.fence, 1);
        assert_eq!(r1a.assertion_digest, r1b.assertion_digest);

        // Second disjoint narrow claim also admits on fast-path with monotonic fence.
        let r2 = a.apply(narrow_claim_cmd(
            "s2",
            "aspen2",
            "crates/kiln-projections",
            2_000,
        ))?;
        let Some(ClaimsFastPathDecision::FastPathAdmitted(fp2)) = a.last_fastpath_decision() else {
            return Err(ActorError::EmptyActorId);
        };
        assert_eq!(fp2.fencing_epoch, 2);
        assert!(!fp2.non_claims.is_empty());
        assert_ne!(fp2.receipt_digest, fp1.receipt_digest);
        assert!(matches!(
            r2.outcome,
            SdlcTransitionOutcome::ClaimAcquired(_)
        ));

        // Narrow renew & release also admit on fast-path with monotonic fencing.
        let renewed = a.apply(SdlcCommand::RenewClaim {
            claim_id: lease1.id.clone(),
            expected_fence: lease1.fence,
            extend_ms: 60_000,
            now_ms: 3_000,
        })?;
        let Some(ClaimsFastPathDecision::FastPathAdmitted(fp3)) = a.last_fastpath_decision() else {
            return Err(ActorError::EmptyActorId);
        };
        let SdlcTransitionOutcome::ClaimRenewed(renewed_lease) = renewed.outcome else {
            return Err(ActorError::EmptyActorId);
        };
        assert!(renewed_lease.fence > lease1.fence);
        assert_eq!(fp3.fencing_epoch, renewed_lease.fence);
        assert!(!fp3.non_claims.is_empty());
        Ok(())
    }

    // r[verify kiln2.triad_native.aspen_fastpath_claim_admission.rejected]
    #[test]
    fn fastpath_falls_back_fail_closed_on_contention_whole_repo_and_host_transfer()
    -> Result<(), ActorError> {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "fp-deny", 13)?;
        actor.partitions_mut().attach_ha_membership(
            SdlcPartition::Claims,
            vec!["n1".to_string(), "n2".to_string(), "n3".to_string()],
            Vec::new(),
            Vec::new(),
        )?;
        let acq = actor.apply(narrow_claim_cmd(
            "s1",
            "aspen1",
            "crates/kiln-domain",
            1_000,
        ))?;
        let SdlcTransitionOutcome::ClaimAcquired(lease) = acq.outcome else {
            return Err(ActorError::EmptyActorId);
        };
        let valid_key = actor.partitions().routing_key(SdlcPartition::Claims)?;
        let valid_bind = actor
            .partitions()
            .group_binding_ref(SdlcPartition::Claims)?
            .to_string();

        // 1. Overlapping scope (exact & hierarchical prefix) -> ScopeContention fallback.
        let overlap_cmd = narrow_claim_cmd("s2", "aspen2", "crates", 1_100);
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&overlap_cmd, &valid_key, &valid_bind),
            ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::ScopeContention,
                non_claims,
            } if !non_claims.is_empty()
        ));

        // 2. Whole-repo `.` claim -> WholeRepoClaim fallback (even when valid via full Multi-Raft).
        let mut whole_scopes = BTreeSet::new();
        whole_scopes.insert(ClaimScope {
            target: "OnixResearch/other-repo".to_string(),
            unit: ".".to_string(),
        });
        actor.apply(SdlcCommand::AcquireClaim(ClaimRequest {
            holder: HolderId {
                session_id: "s-whole".to_string(),
                host: "aspen2".to_string(),
            },
            scopes: whole_scopes,
            purpose: "workspace mechanical fmt".to_string(),
            lease_ms: 60_000,
            now_ms: 1_200,
            force_whole: true,
            whole_reason: Some("mechanical fmt across workspace".to_string()),
        }))?;
        assert!(matches!(
            actor.last_fastpath_decision(),
            Some(ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::WholeRepoClaim,
                non_claims,
            }) if !non_claims.is_empty()
        ));

        // 3. Cross-host TransferClaimHost -> CrossHostTransfer fallback.
        actor.apply(SdlcCommand::TransferClaimHost {
            claim_id: lease.id,
            expected_fence: lease.fence,
            destination_host: "aspen2".to_string(),
        })?;
        assert!(matches!(
            actor.last_fastpath_decision(),
            Some(ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::CrossHostTransfer,
                non_claims,
            }) if !non_claims.is_empty()
        ));
        Ok(())
    }

    // r[verify kiln2.triad_native.aspen_fastpath_claim_admission.rejected]
    #[test]
    fn fastpath_falls_back_fail_closed_on_binding_mismatch_reconfig_and_view_change()
    -> Result<(), ActorError> {
        use molten_fastpath_core::succession::RecoveryAction;

        let mut actor = SdlcDataspaceActor::new("kiln-prod", "fp-deny-trans", 14)?;
        actor.partitions_mut().attach_ha_membership(
            SdlcPartition::Claims,
            vec!["n1".to_string(), "n2".to_string(), "n3".to_string()],
            Vec::new(),
            Vec::new(),
        )?;
        let valid_key = actor.partitions().routing_key(SdlcPartition::Claims)?;
        let valid_bind = actor
            .partitions()
            .group_binding_ref(SdlcPartition::Claims)?
            .to_string();

        // 1. Mismatched (group_id / generation / group_binding_ref) -> PartitionBindingMismatch.
        let disjoint = narrow_claim_cmd("s3", "aspen3", "crates/kiln-cli", 1_300);
        let wrong_key = actor.partitions().routing_key(SdlcPartition::HostDrains)?;
        let wrong_bind = actor
            .partitions()
            .group_binding_ref(SdlcPartition::HostDrains)?
            .to_string();
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&disjoint, &wrong_key, &valid_bind),
            ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::PartitionBindingMismatch,
                ..
            }
        ));
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&disjoint, &valid_key, &wrong_bind),
            ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::PartitionBindingMismatch,
                ..
            }
        ));

        // 2. Active Raft §4.1 membership reconfiguration -> MembershipReconfiguration fallback.
        actor.partitions_mut().propose_membership_change(
            SdlcPartition::Claims,
            ProposeConfigRequest {
                log_index: 5,
                term: 2,
                commit_index: 4,
                commit_term: 2,
                change: ConfigChange::AddLearner("n4".to_string()),
                next_config_ref: REF_A.to_string(),
            },
        )?;
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&disjoint, &valid_key, &valid_bind),
            ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::MembershipReconfiguration,
                ..
            }
        ));
        actor
            .partitions_mut()
            .commit_membership_change(SdlcPartition::Claims, 5)?;

        // 3. Active view-change succession -> ViewChangeInProgress fallback until resumed.
        actor
            .fastpath_mut()
            .apply_recovery_action(&RecoveryAction::BeginViewChange { new_base_view: 2 })?;
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&disjoint, &valid_key, &valid_bind),
            ClaimsFastPathDecision::FullConsensusFallback {
                reason: FastPathFallbackReason::ViewChangeInProgress,
                ..
            }
        ));
        actor
            .fastpath_mut()
            .apply_recovery_action(&RecoveryAction::AgreeRecoverySet {
                commands: BTreeSet::new(),
            })?;
        actor
            .fastpath_mut()
            .apply_recovery_action(&RecoveryAction::CommitRecoveryMarker {
                marker_ref: REF_B.to_string(),
            })?;
        actor
            .fastpath_mut()
            .apply_recovery_action(&RecoveryAction::ResumeNormalView {
                new_acceleration_view: 2,
            })?;
        assert!(matches!(
            actor.evaluate_claim_fastpath_envelope(&disjoint, &valid_key, &valid_bind),
            ClaimsFastPathDecision::FastPathAdmitted(_)
        ));
        Ok(())
    }

    fn sample_drain_req(host: &str, dest: &str, now_ms: u64) -> HostDrainRequest {
        HostDrainRequest {
            host: host.to_string(),
            destination_host: dest.to_string(),
            reason: "service fsm drain test".to_string(),
            budget: FleetDisruptionBudget {
                total_hosts: 3,
                currently_unavailable: 0,
                max_unavailable: 1,
                min_available: 2,
            },
            raft_voters_total: 3,
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-1".to_string()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms,
        }
    }

    // r[verify kiln2.triad_native.aspen_service_fsm_host_drain.accepted]
    #[test]
    fn service_fsm_host_drain_emits_canonical_blake3_receipts_and_completes_cleanly()
    -> Result<(), ActorError> {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "fsm-drain", 21)?;
        actor.apply(narrow_claim_cmd(
            "s1",
            "aspen1",
            "crates/kiln-aspen-actors",
            1_000,
        ))?;
        actor.apply(SdlcCommand::StartDrain(sample_drain_req(
            "aspen1", "aspen2", 2_000,
        )))?;

        let start_rcpt = actor
            .last_drain_fsm_receipt("aspen1")
            .cloned()
            .ok_or_else(|| ActorError::DrainNotFound("aspen1".to_string()))?;
        assert_eq!(start_rcpt.fsm_state, "draining");
        assert_eq!(start_rcpt.decision, "pass");
        assert!(start_rcpt.fsm_transition_ref.starts_with("blake3:"));
        assert!(start_rcpt.phase_receipt_ref.starts_with("blake3:"));
        assert!(start_rcpt.lifecycle_receipt_ref.starts_with("blake3:"));
        assert!(!start_rcpt.non_claims.is_empty());

        for stage in [
            DrainStage::CordonHost,
            DrainStage::TransferRaftLeaders,
            DrainStage::EvacuateGuests,
        ] {
            actor.apply(SdlcCommand::ObserveDrainStage {
                host: "aspen1".to_string(),
                stage,
                status: DrainStageStatus::Completed,
            })?;
        }
        actor.apply(SdlcCommand::TransferDrainClaims {
            host: "aspen1".to_string(),
        })?;
        assert!(actor.claims().claims_on_host("aspen1").is_empty());
        let verified = actor.apply(SdlcCommand::VerifyDrainEvacuation {
            host: "aspen1".to_string(),
        })?;
        assert_eq!(
            verified.outcome,
            SdlcTransitionOutcome::DrainEvacuationVerified {
                host: "aspen1".to_string(),
                ready_for_maintenance: true,
            }
        );
        let done_rcpt = actor
            .last_drain_fsm_receipt("aspen1")
            .ok_or_else(|| ActorError::DrainNotFound("aspen1".to_string()))?;
        assert_eq!(done_rcpt.fsm_state, "stopped");
        assert_eq!(done_rcpt.decision, "pass");
        assert_ne!(done_rcpt.receipt_digest, start_rcpt.receipt_digest);
        assert!(!done_rcpt.non_claims.is_empty());
        Ok(())
    }

    // r[verify kiln2.triad_native.aspen_service_fsm_host_drain.rejected]
    #[test]
    fn service_fsm_host_drain_halts_fail_closed_on_quorum_watchdog_restart_budget_and_phase_order()
    -> Result<(), ActorError> {
        let mut actor = SdlcDataspaceActor::new("kiln-prod", "fsm-deny", 22)?;

        // 1. Out-of-order lifecycle phase transition is denied by molten-service-fsm-core::phases.
        let bad_phase = actor.evaluate_drain_phase_transition(
            "aspen1",
            molten_service_fsm_core::phases::State::Declared,
            molten_service_fsm_core::phases::State::Stopped,
            molten_service_fsm_core::phases::Action::Stop,
        )?;
        assert_eq!(bad_phase.decision, "deny");
        assert!(!bad_phase.diagnostics.is_empty());

        // 2. Raft quorum loss mid-drain -> HaltedUncertain + watchdog supervision receipt + non_claims.
        actor.apply(SdlcCommand::StartDrain(sample_drain_req(
            "aspen1", "aspen2", 2_000,
        )))?;
        let quorum_halt = actor.observe_drain_supervision_fault(
            "aspen1",
            &DrainSupervisionFault::RaftQuorumLost {
                healthy_voters: 1,
                required_quorum: 2,
            },
        )?;
        assert_eq!(quorum_halt.fsm_state, "failed");
        assert_eq!(quorum_halt.decision, "deny");
        assert!(
            quorum_halt
                .supervision_report_ref
                .as_deref()
                .is_some_and(|r| r.starts_with("blake3:"))
        );
        assert!(!quorum_halt.non_claims.is_empty());
        assert_eq!(
            actor.host_drain("aspen1").map(|d| d.outcome),
            Some(DrainOutcome::HaltedUncertain)
        );
        assert_eq!(
            actor.apply(SdlcCommand::VerifyDrainEvacuation {
                host: "aspen1".to_string()
            }),
            Err(ActorError::Drain(DrainError::DrainHalted))
        );

        // 3. Restart-budget exhaustion -> HaltedUncertain + watchdog restart denial diagnostic.
        actor.apply(SdlcCommand::StartDrain(sample_drain_req(
            "aspen2", "aspen3", 3_000,
        )))?;
        let budget_halt = actor.observe_drain_supervision_fault(
            "aspen2",
            &DrainSupervisionFault::RestartBudgetExhausted {
                attempts: 2,
                max_attempts: 2,
            },
        )?;
        assert_eq!(budget_halt.fsm_state, "failed");
        assert_eq!(budget_halt.decision, "deny");
        assert!(
            budget_halt
                .diagnostics
                .iter()
                .any(|d| d.contains("restart budget exhausted"))
        );
        assert!(budget_halt.supervision_report_ref.is_some());
        assert!(!budget_halt.non_claims.is_empty());
        assert_eq!(
            actor.host_drain("aspen2").map(|d| d.outcome),
            Some(DrainOutcome::HaltedUncertain)
        );
        assert_eq!(
            actor.apply(SdlcCommand::VerifyDrainEvacuation {
                host: "aspen2".to_string()
            }),
            Err(ActorError::Drain(DrainError::DrainHalted))
        );
        Ok(())
    }

    #[test]
    fn aspen_sdk_fabric_component_and_prolly_preserves_roundtrip()
    -> Result<(), alloc::boxed::Box<dyn core::error::Error>> {
        use aspen_sdk::{
            ActorContext, PreservesCodec, ServiceHandler, dispatch_invoke, mock::InMemoryFabricHost,
        };

        let actor = SdlcDataspaceActor::new("onix-prod", "kiln2-fabric-test", 1)?;
        let mut component = KilnFabricComponent::new(actor);
        assert_eq!(
            component.service_descriptor().wit_package,
            "aspen:fabric@1.0.0"
        );
        assert_eq!(component.service_descriptor().required_interfaces.len(), 6);

        let mut host = InMemoryFabricHost::new("kiln2-fabric-test", 5_000);
        let mut ctx = ActorContext::new(&mut host);

        let acq_req = KilnFabricRequest::AcquireClaim {
            session_id: "sess-fabric-1".to_string(),
            host: "britton-desktop".to_string(),
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-aspen-actors".to_string(),
            purpose: "verify aspen-sdk fabric component".to_string(),
            lease_ms: 60_000,
        };
        let acq_raw = dispatch_invoke(&mut component, &mut ctx, &acq_req.to_canonical_bytes())?;
        let acq_reply = KilnFabricReply::from_canonical_bytes(&acq_raw)?;
        assert_eq!(acq_reply.kind, "acquire_claim");
        assert_eq!(acq_reply.active_claims, 1);
        assert_eq!(acq_reply.logical_now_ms, 5_000);
        assert!(acq_reply.prolly_root.starts_with("blake3:"));
        assert!(acq_reply.blob_ref.starts_with("blake3:"));

        let snap = component.actor().snapshot();
        let prolly = build_prolly_preserves_snapshot(&snap, &[("projects/count", b"88")])?;
        assert!(!prolly.blocks.is_empty());
        assert!(!prolly.canonical_preserves.is_empty());
        assert!(prolly.entry_count >= 5);

        let (ev_digest, ev_bytes) = encode_flight_recorder_preserves_evidence(
            "onix-prod",
            &snap.state_digest.to_wire(),
            1,
            &["b3:0000000000000000000000000000000000000000000000000000000000000001"],
        );
        assert!(ev_digest.starts_with("b3:"));
        assert!(!ev_bytes.is_empty());

        let rel_req = KilnFabricRequest::ReleaseClaim {
            claim_id: "claim-000001".to_string(),
            fence: acq_reply.current_fence,
        };
        let rel_raw = dispatch_invoke(&mut component, &mut ctx, &rel_req.to_canonical_bytes())?;
        let rel_reply = KilnFabricReply::from_canonical_bytes(&rel_raw)?;
        assert_eq!(rel_reply.kind, "release_claim");
        assert_eq!(rel_reply.active_claims, 0);
        assert_ne!(rel_reply.prolly_root, acq_reply.prolly_root);
        Ok(())
    }
}
