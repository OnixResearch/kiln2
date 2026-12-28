//! Canonical packed Preserves encoding & BLAKE3 content-identity framing for SDLC assertions.
//!
//! Uses Aspen's `molten-preserves-core` (`PackedValue` + canonical `writer`) so every `kiln2`
//! claim lease and merge verdict hashes identically inside Aspen's dataspace without JSON drift.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use molten_preserves_core::model::{PackedRecord, PackedValue};
use molten_preserves_core::writer::encode_canonical;
use serde::{Deserialize, Serialize};

use crate::capabilities::Blake3Hex64;
use crate::claims::ClaimLease;
use crate::merge_train::MergeGateVerdict;

/// Content-addressed Preserves assertion digest + canonical byte length.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainIdentity {
    pub schema: String,
    pub digest: Blake3Hex64,
    pub encoded_bytes: usize,
}

fn sym(name: &str) -> PackedValue {
    PackedValue::Symbol(name.to_string())
}

fn text(s: &str) -> PackedValue {
    PackedValue::String(s.to_string())
}

fn int_u64(v: u64) -> PackedValue {
    PackedValue::SignedInteger(i128::from(v).into())
}

/// Encode a [`ClaimLease`] as a canonical Aspen Preserves record and return `(bytes, identity)`.
pub fn encode_claim_preserves(lease: &ClaimLease) -> (Vec<u8>, DomainIdentity) {
    let scopes: Vec<PackedValue> = lease
        .scopes
        .iter()
        .map(|s| {
            PackedValue::Record(PackedRecord {
                label: alloc::boxed::Box::new(sym("claim-scope")),
                fields: alloc::vec![text(&s.target), text(&s.unit)],
            })
        })
        .collect();

    let record = PackedValue::Record(PackedRecord {
        label: alloc::boxed::Box::new(sym("kiln2.claim-lease.v1")),
        fields: alloc::vec![
            text(&lease.id.0),
            text(&lease.holder.session_id),
            text(&lease.holder.host),
            PackedValue::Sequence(scopes),
            int_u64(lease.fence),
            int_u64(lease.expires_at_ms),
        ],
    });
    let bytes = encode_canonical(&record);
    let digest = Blake3Hex64::hash_bytes(&bytes);
    let identity = DomainIdentity {
        schema: "kiln2.claim-lease.v1".to_string(),
        digest,
        encoded_bytes: bytes.len(),
    };
    (bytes, identity)
}

/// Encode a [`MergeGateVerdict`] as a canonical Aspen Preserves record and return `(bytes, identity)`.
pub fn encode_merge_verdict_preserves(verdict: &MergeGateVerdict) -> (Vec<u8>, DomainIdentity) {
    let reasons: Vec<PackedValue> = verdict.reasons.iter().map(|r| text(r)).collect();
    let record = PackedValue::Record(PackedRecord {
        label: alloc::boxed::Box::new(sym("kiln2.merge-verdict.v1")),
        fields: alloc::vec![
            text(&verdict.change_id),
            PackedValue::Boolean(verdict.admitted),
            text(&verdict.gate_digest.to_wire()),
            PackedValue::Sequence(reasons),
        ],
    });
    let bytes = encode_canonical(&record);
    let digest = Blake3Hex64::hash_bytes(&bytes);
    let identity = DomainIdentity {
        schema: "kiln2.merge-verdict.v1".to_string(),
        digest,
        encoded_bytes: bytes.len(),
    };
    (bytes, identity)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::vec;

    use super::*;
    use crate::capabilities::{
        ArgvSafe, CapabilityError, DirectLanIrohUri, PinnedTrustRoot, SafeAbsPath, StorePath,
    };
    use crate::claims::{
        ClaimError, ClaimRegistry, ClaimRequest, ClaimScope, HolderId, MAX_WHOLE_REPO_LEASE_MS,
    };
    use crate::drain::{
        DrainError, DrainStage, DrainStageStatus, FleetDisruptionBudget, HostDrainPlan,
        HostDrainRequest, HostDrainState,
    };
    use crate::merge_train::{
        MergeTrainEntry, MergeTrainInput, NegativeDenyReceipt, ProofCertReceipt, VeinDriftFinding,
        evaluate_merge_gate,
    };

    #[test]
    fn capability_newtypes_fail_closed() {
        assert!(SafeAbsPath::parse("/mantle/store/abc").is_ok());
        assert_eq!(
            SafeAbsPath::parse("/tmp/../etc/passwd"),
            Err(CapabilityError::PathTraversal)
        );
        assert_eq!(
            SafeAbsPath::parse("/tmp/\u{200B}evil"),
            Err(CapabilityError::WhitespaceOrFormat)
        );
        assert_eq!(
            ArgvSafe::parse("--inject"),
            Err(CapabilityError::LeadingDash)
        );
        assert!(ArgvSafe::parse("safe-token").is_ok());

        let h = Blake3Hex64::hash_bytes(b"kiln2");
        assert_eq!(Blake3Hex64::parse(&h.to_wire()), Ok(h));
        assert_eq!(
            Blake3Hex64::parse(&alloc::format!("b3:b3:{}", h.to_hex())),
            Err(CapabilityError::InvalidBlake3Hex)
        );

        let good_uri = alloc::format!("iroh://{}@192.168.1.239:7781", "ab".repeat(32));
        assert!(DirectLanIrohUri::parse(&good_uri).is_ok());
        let bad_tailscale = alloc::format!("iroh://{}@100.64.0.1:7781", "ab".repeat(32));
        assert_eq!(
            DirectLanIrohUri::parse(&bad_tailscale),
            Err(CapabilityError::InvalidDirectLanIrohUri)
        );

        assert_eq!(
            PinnedTrustRoot::from_pinned_bytes([0u8; 32]),
            Err(CapabilityError::WeakTrustRoot)
        );
        assert!(PinnedTrustRoot::from_pinned_bytes([7u8; 32]).is_ok());

        assert!(
            StorePath::parse("/mantle/store/0123456789abcdfghijklmnpqrsvwxyz-kiln2")
                .is_ok_and(|p| p.is_mantle_store())
        );
        assert_eq!(
            StorePath::parse("/tmp/not-a-store"),
            Err(CapabilityError::InvalidStorePath)
        );
    }

    #[test]
    fn claim_registry_enforces_exclusivity_caps_and_atomic_transfer() {
        let mut reg = ClaimRegistry::new();
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-domain".to_string(),
        });

        let lease = reg.claim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-a".to_string(),
                host: "aspen1".to_string(),
            },
            scopes: scopes.clone(),
            purpose: "implement domain kernel".to_string(),
            lease_ms: 60_000,
            now_ms: 1_000,
            force_whole: false,
            whole_reason: None,
        });
        assert!(lease.is_ok());
        let Ok(lease) = lease else {
            return;
        };

        // Overlapping claim from different session MUST be rejected.
        let conflict = reg.claim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-b".to_string(),
                host: "aspen2".to_string(),
            },
            scopes,
            purpose: "conflicting edit".to_string(),
            lease_ms: 60_000,
            now_ms: 2_000,
            force_whole: false,
            whole_reason: None,
        });
        assert!(matches!(conflict, Err(ClaimError::ScopeConflict { .. })));

        // Whole-repo '.' without force_whole MUST be rejected.
        let mut whole = BTreeSet::new();
        whole.insert(ClaimScope {
            target: "OnixResearch/other".to_string(),
            unit: ".".to_string(),
        });
        let bad_whole = reg.claim(ClaimRequest {
            holder: HolderId {
                session_id: "sess-c".to_string(),
                host: "aspen2".to_string(),
            },
            scopes: whole,
            purpose: "workspace fmt".to_string(),
            lease_ms: MAX_WHOLE_REPO_LEASE_MS,
            now_ms: 2_000,
            force_whole: false,
            whole_reason: None,
        });
        assert_eq!(bad_whole, Err(ClaimError::WholeRepoRequiresForceAndReason));

        // Atomic host transfer advances fence without releasing scope.
        let transferred = reg.transfer_host(&lease.id, lease.fence, "aspen2");
        assert!(transferred.is_ok());
        let Ok(transferred) = transferred else {
            return;
        };
        assert!(transferred.new_fence > transferred.previous_fence);
        assert!(reg.claims_on_host("aspen1").is_empty());
        assert_eq!(reg.claims_on_host("aspen2").len(), 1);

        // Deterministic Preserves encoding & identity framing.
        let (bytes1, id1) = encode_claim_preserves(&lease);
        let (bytes2, id2) = encode_claim_preserves(&lease);
        assert_eq!(bytes1, bytes2);
        assert_eq!(id1, id2);
    }

    #[test]
    fn drain_orchestrator_enforces_fdb_quorum_and_claim_evacuation() {
        let req = HostDrainRequest {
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
            raft_voters_healthy_after_drain: 2,
            movable_guest_ids: vec!["guest-1".to_string()],
            pinned_workload_ids: Vec::new(),
            allow_pinned_stop: false,
            now_ms: 5_000,
        };
        let plan = HostDrainPlan::plan(&req);
        assert!(plan.is_ok());
        let Ok(plan) = plan else {
            return;
        };

        let mut reg = ClaimRegistry::new();
        let mut scopes = BTreeSet::new();
        scopes.insert(ClaimScope {
            target: "OnixResearch/kiln2".to_string(),
            unit: "crates/kiln-cli".to_string(),
        });
        assert!(
            reg.claim(ClaimRequest {
                holder: HolderId {
                    session_id: "agent-1".to_string(),
                    host: "aspen1".to_string(),
                },
                scopes,
                purpose: "cli polish".to_string(),
                lease_ms: 60_000,
                now_ms: 5_000,
                force_whole: false,
                whole_reason: None,
            })
            .is_ok()
        );

        let mut state = HostDrainState::start(plan);
        assert_eq!(
            state.verify_evacuation(&reg),
            Err(DrainError::HostClaimsStillActive { remaining: 1 })
        );
        assert!(
            state
                .observe_stage(DrainStage::CordonHost, DrainStageStatus::Completed)
                .is_ok()
        );
        assert!(
            state
                .observe_stage(DrainStage::TransferRaftLeaders, DrainStageStatus::Completed)
                .is_ok()
        );
        assert!(
            state
                .observe_stage(DrainStage::EvacuateGuests, DrainStageStatus::Completed)
                .is_ok()
        );
        assert_eq!(state.transfer_all_host_claims(&mut reg), Ok(1));
        assert!(state.verify_evacuation(&reg).is_ok());
        assert!(state.ready_for_maintenance());
    }

    #[test]
    fn merge_gate_enforces_vein_axioms_and_ban5() {
        let entry = MergeTrainEntry {
            change_id: "chg-1".to_string(),
            repo: "OnixResearch/kiln2".to_string(),
            head_digest: Blake3Hex64::hash_bytes(b"head-1"),
            priority: 1,
        };
        let failing = MergeTrainInput {
            entry: entry.clone(),
            changed_files: vec![
                "verification/EquivCerts.lean".to_string(),
                "crates/kiln-domain/src/capabilities.rs".to_string(),
            ],
            octet_seams_passed: true,
            drift_findings: vec![VeinDriftFinding {
                symbol: "foo".to_string(),
                strictly_weaker: true,
                has_concrete_witness: false,
            }],
            proof_receipts: vec![ProofCertReceipt {
                cert_file: "verification/EquivCerts.lean".to_string(),
                cert_blake3: Blake3Hex64::hash_bytes(b"cert"),
                audit_blake3: Blake3Hex64::hash_bytes(b"audit"),
                passed: true,
                axiom_audit_passed: true,
                verified_theorem_count: 2,
                used_axioms: vec!["sorryAx".to_string()],
            }],
            negative_deny_receipts: Vec::new(),
        };
        let verdict = evaluate_merge_gate(&failing);
        assert!(verdict.is_ok());
        let Ok(verdict) = verdict else {
            return;
        };
        assert!(!verdict.admitted);
        assert_eq!(verdict.reasons.len(), 3);

        let passing = MergeTrainInput {
            entry,
            changed_files: vec![
                "verification/EquivCerts.lean".to_string(),
                "crates/kiln-domain/src/capabilities.rs".to_string(),
            ],
            octet_seams_passed: true,
            drift_findings: Vec::new(),
            proof_receipts: vec![ProofCertReceipt {
                cert_file: "verification/EquivCerts.lean".to_string(),
                cert_blake3: Blake3Hex64::hash_bytes(b"cert"),
                audit_blake3: Blake3Hex64::hash_bytes(b"audit"),
                passed: true,
                axiom_audit_passed: true,
                verified_theorem_count: 2,
                used_axioms: vec!["propext".to_string(), "Quot.sound".to_string()],
            }],
            negative_deny_receipts: vec![NegativeDenyReceipt {
                target_file: "crates/kiln-domain/src/capabilities.rs".to_string(),
                test_name: "rejects_traversal".to_string(),
                rejected_as_expected: true,
                receipt_digest: Blake3Hex64::hash_bytes(b"deny-1"),
            }],
        };
        let ok_verdict = evaluate_merge_gate(&passing);
        assert!(ok_verdict.is_ok());
        let Ok(ok_verdict) = ok_verdict else {
            return;
        };
        assert!(ok_verdict.admitted);
        let (_, id) = encode_merge_verdict_preserves(&ok_verdict);
        assert_eq!(id.schema, "kiln2.merge-verdict.v1");
    }
}
