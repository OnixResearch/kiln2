use kiln_domain::{Blake3Hex64, MergeGateVerdict, ReplayGuardError};
use replay_ledger_core::{QuarantineReason, ReplayStateClass};

use crate::{
    BoundedLoopbackRadiclePublicationTransport, BoundedLoopbackRadicleStream,
    MAX_RADICLE_PAYLOAD_BYTES, OperatorAuthorityAttestation, OperatorPublicationGuard,
    PublicationAuthorization, RADICLE_CLI_BINARY, RadicleCobEvent, RadicleEventKind,
    RadicleEventPayload, RadicleEventReplayGuard, RadicleForgeError, RadicleMutationCommand,
    RadiclePatchEvent, authorize_publication, build_authorized_radicle_egress_plan,
    dispatch_authorized_publication, ingest_radicle_frame_once, ingest_radicle_stream_once,
    translate_radicle_event, translate_radicle_event_once, translate_radicle_json,
    translate_radicle_json_once,
};

const TEST_RID: &str = "rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5";
const TEST_PATCH_ID: &str = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d";
const TEST_REV_ID: &str = "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e";
const TEST_HEAD_OID: &str = "abcdef0123456789abcdef0123456789abcdef01";
const TEST_DID: &str = "did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT";

fn sample_secret_token() -> String {
    format!("{}{}", "ghp_", "Zy98Xw76Vu54".repeat(3))
}

fn sample_patch_event(title: &str, description: Option<&str>) -> RadiclePatchEvent {
    RadiclePatchEvent {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        revision_id: TEST_REV_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
        action: "opened".to_string(),
        title: title.to_string(),
        description: description.map(ToString::to_string),
        author_did: TEST_DID.to_string(),
        labels: vec!["merge-train".to_string(), "pure-core".to_string()],
    }
}

#[test]
fn patch_ingestion_produces_merge_train_entry_and_deterministic_blake3_receipt()
-> Result<(), RadicleForgeError> {
    let payload = RadicleEventPayload::Patch(sample_patch_event(
        "Add stateless Radicle translator",
        Some("Pure patch ingestion without local DB"),
    ));
    let raw_json =
        serde_json::to_vec(&payload).map_err(|err| RadicleForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;

    let event_a = translate_radicle_json(&raw_json)?;
    let event_b = translate_radicle_event(&payload)?;

    assert_eq!(event_a, event_b);
    assert_eq!(event_a.kind, RadicleEventKind::Patch);
    assert_eq!(event_a.rid, TEST_RID);
    assert_eq!(event_a.object_id, TEST_PATCH_ID);
    assert_eq!(event_a.revision_id.as_deref(), Some(TEST_REV_ID));
    assert_eq!(
        event_a.merge_train_entry.change_id,
        format!("{TEST_RID}#patch-{TEST_PATCH_ID}")
    );
    assert_eq!(event_a.merge_train_entry.repo, TEST_RID);
    assert_eq!(event_a.merge_train_entry.priority, 100);
    assert_eq!(event_a.event_receipt.to_hex().len(), 64);

    // Changing the patch title changes the deterministic event receipt.
    let modified = RadicleEventPayload::Patch(sample_patch_event(
        "Different patch title",
        Some("Pure patch ingestion without local DB"),
    ));
    let event_c = translate_radicle_event(&modified)?;
    assert_ne!(event_a.event_receipt, event_c.event_receipt);
    // Same rid + head_oid still preserves the exact same head_digest.
    assert_eq!(
        event_a.merge_train_entry.head_digest,
        event_c.merge_train_entry.head_digest
    );
    Ok(())
}

#[test]
fn cob_ingestion_produces_merge_train_entry_and_receipt() -> Result<(), RadicleForgeError> {
    let cob = RadicleEventPayload::Cob(RadicleCobEvent {
        rid: TEST_RID.to_string(),
        cob_type: "xyz.radicle.review".to_string(),
        object_id: TEST_PATCH_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
        action: "comment".to_string(),
        summary: "Vein seams verified cleanly".to_string(),
        body: Some("No weaker semantic drift found".to_string()),
        author_did: TEST_DID.to_string(),
    });

    let event = translate_radicle_event(&cob)?;
    assert_eq!(event.kind, RadicleEventKind::Cob);
    assert_eq!(event.cob_type.as_deref(), Some("xyz.radicle.review"));
    assert_eq!(event.revision_id, None);
    assert_eq!(
        event.merge_train_entry.change_id,
        format!("{TEST_RID}#cob-{TEST_PATCH_ID}")
    );
    assert_eq!(event.merge_train_entry.priority, 50);
    Ok(())
}

#[test]
fn secret_screen_rejects_tokens_in_patch_and_cob_fields() {
    let leaked_token = sample_secret_token();

    let bad_title = RadicleEventPayload::Patch(sample_patch_event(
        &format!("Debug {leaked_token}"),
        Some("clean description"),
    ));
    assert_eq!(
        translate_radicle_event(&bad_title),
        Err(RadicleForgeError::SecretScreenViolation { field: "title" })
    );

    let bad_desc = RadicleEventPayload::Patch(sample_patch_event(
        "Clean title",
        Some(&format!("leaked={leaked_token}.")),
    ));
    assert_eq!(
        translate_radicle_event(&bad_desc),
        Err(RadicleForgeError::SecretScreenViolation {
            field: "description"
        })
    );

    let bad_cob = RadicleEventPayload::Cob(RadicleCobEvent {
        rid: TEST_RID.to_string(),
        cob_type: "xyz.radicle.review".to_string(),
        object_id: TEST_PATCH_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
        action: "comment".to_string(),
        summary: "Clean summary".to_string(),
        body: Some(format!("secret: {leaked_token}")),
        author_did: TEST_DID.to_string(),
    });
    assert_eq!(
        translate_radicle_event(&bad_cob),
        Err(RadicleForgeError::SecretScreenViolation { field: "body" })
    );
}

#[test]
fn ingress_rejects_oversized_payload_control_chars_and_malformed_ids() {
    let oversized = vec![b' '; MAX_RADICLE_PAYLOAD_BYTES + 1];
    assert_eq!(
        translate_radicle_json(&oversized),
        Err(RadicleForgeError::PayloadTooLarge {
            len: MAX_RADICLE_PAYLOAD_BYTES + 1,
            max: MAX_RADICLE_PAYLOAD_BYTES,
        })
    );

    assert_eq!(
        translate_radicle_json(b"{\"kind\":\"patch\"}\0"),
        Err(RadicleForgeError::ControlCharactersInPayload)
    );

    let mut bad_rid = sample_patch_event("Clean", None);
    bad_rid.rid = "https://github.com/OnixResearch/kiln2".to_string();
    assert!(matches!(
        translate_radicle_event(&RadicleEventPayload::Patch(bad_rid)),
        Err(RadicleForgeError::InvalidField { field: "rid", .. })
    ));
}

#[test]
fn publication_guard_fails_closed_without_explicit_operator_authority_and_attestation() {
    let guard = OperatorPublicationGuard::new();
    let command = RadicleMutationCommand::PublishPatch {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        revision_id: TEST_REV_ID.to_string(),
    };

    // Default authorization is fail-closed.
    let default_auth = PublicationAuthorization::default();
    assert_eq!(
        guard.authorize(&default_auth, &command),
        Err(RadicleForgeError::OperatorAuthorityRequired)
    );

    // Non-empty attestation without explicit_operator_authority == true is refused.
    let missing_flag = PublicationAuthorization {
        explicit_operator_authority: false,
        operator_attestation: "operator approved seed push".to_string(),
        operator_id: Some("britton".to_string()),
    };
    assert_eq!(
        guard.authorize(&missing_flag, &command),
        Err(RadicleForgeError::OperatorAuthorityRequired)
    );

    // explicit_operator_authority == true with empty or whitespace-only attestation is refused.
    let empty_attestation = PublicationAuthorization {
        explicit_operator_authority: true,
        operator_attestation: "   \t  ".to_string(),
        operator_id: Some("britton".to_string()),
    };
    assert_eq!(
        guard.authorize(&empty_attestation, &command),
        Err(RadicleForgeError::EmptyOperatorAttestation)
    );

    // Secret leaked inside operator attestation is refused.
    let leaked_token = sample_secret_token();
    let tainted_attestation = PublicationAuthorization {
        explicit_operator_authority: true,
        operator_attestation: format!("approved with {leaked_token}"),
        operator_id: Some("britton".to_string()),
    };
    assert_eq!(
        guard.authorize(&tainted_attestation, &command),
        Err(RadicleForgeError::SecretScreenViolation {
            field: "operator_attestation"
        })
    );
}

#[test]
fn publication_guard_approves_explicit_operator_authority_and_mints_deterministic_receipt()
-> Result<(), RadicleForgeError> {
    let auth = PublicationAuthorization {
        explicit_operator_authority: true,
        operator_attestation: "Operator explicitly authorized verdict publication for patch"
            .to_string(),
        operator_id: Some("britton".to_string()),
    };
    let command = RadicleMutationCommand::PostPatchVerdict {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        verdict: MergeGateVerdict {
            change_id: format!("{TEST_RID}#patch-{TEST_PATCH_ID}"),
            admitted: true,
            reasons: Vec::new(),
            gate_digest: Blake3Hex64::hash_bytes(b"radicle-verdict"),
        },
    };

    let receipt_a = authorize_publication(&auth, &command)?;
    let receipt_b = OperatorPublicationGuard::new().authorize(&auth, &command)?;

    assert_eq!(receipt_a, receipt_b);
    assert_eq!(receipt_a.command_kind(), "post_patch_verdict");
    assert_eq!(receipt_a.rid(), TEST_RID);
    assert_eq!(receipt_a.operator_id(), Some("britton"));
    assert_eq!(receipt_a.authorization_digest().to_hex().len(), 64);

    // Different command yields a different deterministic authorization digest.
    let sync_cmd = RadicleMutationCommand::SyncSeedNode {
        rid: TEST_RID.to_string(),
    };
    let receipt_sync = authorize_publication(&auth, &sync_cmd)?;
    assert_ne!(
        receipt_a.authorization_digest(),
        receipt_sync.authorization_digest()
    );
    Ok(())
}

#[test]
fn publication_guard_validates_command_and_verdict_hygiene_even_when_authorized() {
    let auth = PublicationAuthorization {
        explicit_operator_authority: true,
        operator_attestation: "Operator approved command".to_string(),
        operator_id: Some("britton".to_string()),
    };

    let bad_merge = RadicleMutationCommand::MergePatch {
        rid: "not-a-radicle-id".to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
    };
    assert!(matches!(
        authorize_publication(&auth, &bad_merge),
        Err(RadicleForgeError::InvalidField {
            field: "command.rid",
            ..
        })
    ));

    let leaked_token = sample_secret_token();
    let tainted_verdict_cmd = RadicleMutationCommand::PostPatchVerdict {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        verdict: MergeGateVerdict {
            change_id: format!("{TEST_RID}#patch-{TEST_PATCH_ID}"),
            admitted: false,
            reasons: vec![format!("denied because {leaked_token}")],
            gate_digest: Blake3Hex64::hash_bytes(b"tainted-rad"),
        },
    };
    assert_eq!(
        authorize_publication(&auth, &tainted_verdict_cmd),
        Err(RadicleForgeError::SecretScreenViolation {
            field: "command.verdict.reasons"
        })
    );
}

#[test]
fn ingress_rejects_malformed_oid_and_author_did() {
    let mut malformed_head_oid = sample_patch_event("Clean", None);
    malformed_head_oid.head_oid = "NOT_HEX_UPPER".to_string();
    assert!(matches!(
        translate_radicle_event(&RadicleEventPayload::Patch(malformed_head_oid)),
        Err(RadicleForgeError::InvalidField {
            field: "head_oid",
            ..
        })
    ));

    let mut malformed_author = sample_patch_event("Clean", None);
    malformed_author.author_did = "mailto:nobody@example.com".to_string();
    assert!(matches!(
        translate_radicle_event(&RadicleEventPayload::Patch(malformed_author)),
        Err(RadicleForgeError::InvalidField {
            field: "author_did",
            ..
        })
    ));
}

#[test]
fn translate_radicle_event_once_accepts_first_and_rejects_duplicate_patch_and_cob()
-> Result<(), RadicleForgeError> {
    let mut guard = RadicleEventReplayGuard::new();
    assert!(guard.is_empty());

    let patch_payload = RadicleEventPayload::Patch(sample_patch_event(
        "Consume-once Radicle patch",
        Some("Initial patch delivery"),
    ));
    let patch_event = translate_radicle_event_once(&mut guard, &patch_payload)?;
    let patch_receipt = patch_event.event_receipt.to_hex();
    assert_eq!(guard.consumed_count(), 1);
    assert_eq!(
        guard.last_receipt().map(|r| r.state),
        Some(ReplayStateClass::Committed)
    );

    // Exact duplicate patch event fails closed.
    assert_eq!(
        translate_radicle_event_once(&mut guard, &patch_payload),
        Err(RadicleForgeError::ReplayRejected {
            event_receipt: patch_receipt,
            reason: ReplayGuardError::DuplicateConsumption,
        })
    );

    // First COB event succeeds; duplicate COB event via JSON helper also fails closed.
    let cob_payload = RadicleEventPayload::Cob(RadicleCobEvent {
        rid: TEST_RID.to_string(),
        cob_type: "xyz.radicle.review".to_string(),
        object_id: TEST_PATCH_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
        action: "comment".to_string(),
        summary: "Consume-once review COB".to_string(),
        body: Some("Approved".to_string()),
        author_did: TEST_DID.to_string(),
    });
    let cob_event = translate_radicle_event_once(&mut guard, &cob_payload)?;
    let cob_receipt = cob_event.event_receipt.to_hex();
    assert_eq!(guard.consumed_count(), 2);

    let cob_json =
        serde_json::to_vec(&cob_payload).map_err(|err| RadicleForgeError::InvalidJsonPayload {
            message: err.to_string(),
        })?;
    assert_eq!(
        translate_radicle_json_once(&mut guard, &cob_json),
        Err(RadicleForgeError::ReplayRejected {
            event_receipt: cob_receipt,
            reason: ReplayGuardError::DuplicateConsumption,
        })
    );
    Ok(())
}

#[test]
fn radicle_replay_guard_rejects_conflicting_payload_and_quarantine() -> Result<(), RadicleForgeError>
{
    let mut guard = RadicleEventReplayGuard::new();
    guard.admit_event_receipt(TEST_RID, TEST_DID, "cob", "cob-evt-7", b"payload-1")?;
    assert_eq!(
        guard.admit_event_receipt(TEST_RID, TEST_DID, "cob", "cob-evt-7", b"payload-2"),
        Err(RadicleForgeError::ReplayRejected {
            event_receipt: "cob-evt-7".to_string(),
            reason: ReplayGuardError::ConflictingNonceReuse,
        })
    );

    guard.quarantine(QuarantineReason::InconsistentState);
    let fresh_patch = RadicleEventPayload::Patch(sample_patch_event("After quarantine", None));
    assert!(matches!(
        translate_radicle_event_once(&mut guard, &fresh_patch),
        Err(RadicleForgeError::ReplayRejected {
            reason: ReplayGuardError::Quarantined(QuarantineReason::InconsistentState),
            ..
        })
    ));
    Ok(())
}

#[test]
fn live_radicle_frame_and_stream_ingestion_admit_fresh_and_reject_replayed_or_tainted()
-> Result<(), RadicleForgeError> {
    let mut guard = RadicleEventReplayGuard::new();
    let patch_payload = RadicleEventPayload::Patch(sample_patch_event(
        "Live framed patch",
        Some("NDJSON stream delivery"),
    ));
    let cob_payload = RadicleEventPayload::Cob(RadicleCobEvent {
        rid: TEST_RID.to_string(),
        cob_type: "xyz.radicle.review".to_string(),
        object_id: TEST_PATCH_ID.to_string(),
        head_oid: TEST_HEAD_OID.to_string(),
        action: "comment".to_string(),
        summary: "Framed COB event".to_string(),
        body: Some("Clean review".to_string()),
        author_did: TEST_DID.to_string(),
    });

    let mut frame_patch =
        serde_json::to_vec(&patch_payload).map_err(|e| RadicleForgeError::InvalidJsonPayload {
            message: e.to_string(),
        })?;
    frame_patch.push(b'\n');
    let mut frame_cob =
        serde_json::to_vec(&cob_payload).map_err(|e| RadicleForgeError::InvalidJsonPayload {
            message: e.to_string(),
        })?;
    frame_cob.extend_from_slice(b"\r\n");

    let mut stream = BoundedLoopbackRadicleStream::from_frames([frame_patch, frame_cob.clone()]);
    let admitted = ingest_radicle_stream_once(&mut guard, &mut stream, 8)?;
    assert_eq!(admitted.len(), 2);
    assert_eq!(guard.consumed_count(), 2);

    // Duplicate COB frame fails closed with ReplayRejected.
    assert!(matches!(
        ingest_radicle_frame_once(&mut guard, &frame_cob),
        Err(RadicleForgeError::ReplayRejected {
            reason: ReplayGuardError::DuplicateConsumption,
            ..
        })
    ));

    // Empty, oversized, and control-tainted frames fail closed.
    assert!(matches!(
        ingest_radicle_frame_once(&mut guard, b"   \r\n "),
        Err(RadicleForgeError::InvalidField { field: "frame", .. })
    ));
    let oversized = vec![b' '; MAX_RADICLE_PAYLOAD_BYTES + 1];
    assert_eq!(
        ingest_radicle_frame_once(&mut guard, &oversized),
        Err(RadicleForgeError::PayloadTooLarge {
            len: MAX_RADICLE_PAYLOAD_BYTES + 1,
            max: MAX_RADICLE_PAYLOAD_BYTES,
        })
    );
    assert_eq!(
        ingest_radicle_frame_once(&mut guard, b"{\"kind\":\"cob\"}\0\n"),
        Err(RadicleForgeError::ControlCharactersInPayload)
    );
    Ok(())
}

#[test]
fn authorized_radicle_egress_plan_emits_direct_rad_argv_for_all_variants_and_dispatches()
-> Result<(), RadicleForgeError> {
    let auth = OperatorAuthorityAttestation {
        explicit_operator_authority: true,
        operator_attestation: "Operator approved direct non-shell rad publication".to_string(),
        operator_id: Some("britton".to_string()),
    };
    let verdict = MergeGateVerdict {
        change_id: format!("{TEST_RID}#patch-{TEST_PATCH_ID}"),
        admitted: true,
        reasons: Vec::new(),
        gate_digest: Blake3Hex64::hash_bytes(b"radicle-live-egress"),
    };
    let commands = [
        RadicleMutationCommand::PublishPatch {
            rid: TEST_RID.to_string(),
            patch_id: TEST_PATCH_ID.to_string(),
            revision_id: TEST_REV_ID.to_string(),
        },
        RadicleMutationCommand::PostPatchVerdict {
            rid: TEST_RID.to_string(),
            patch_id: TEST_PATCH_ID.to_string(),
            verdict,
        },
        RadicleMutationCommand::MergePatch {
            rid: TEST_RID.to_string(),
            patch_id: TEST_PATCH_ID.to_string(),
            head_oid: TEST_HEAD_OID.to_string(),
        },
        RadicleMutationCommand::SyncSeedNode {
            rid: TEST_RID.to_string(),
        },
        RadicleMutationCommand::UpdateCob {
            rid: TEST_RID.to_string(),
            cob_type: "xyz.radicle.review".to_string(),
            object_id: TEST_PATCH_ID.to_string(),
        },
    ];
    let mut transport = BoundedLoopbackRadiclePublicationTransport::default();
    for cmd in &commands {
        let receipt = authorize_publication(&auth, cmd)?;
        let plan = dispatch_authorized_publication(&mut transport, &receipt, cmd)?;
        assert_eq!(plan.binary(), RADICLE_CLI_BINARY);
        assert_eq!(plan.rid(), TEST_RID);
        assert_eq!(plan.authorization_digest(), receipt.authorization_digest());
        assert!(!plan.argv().is_empty());
    }
    assert_eq!(transport.dispatched().len(), 5);
    assert_eq!(
        transport
            .dispatched()
            .get(3)
            .map(crate::RadicleEgressCommandPlan::argv),
        Some(
            &[
                "sync".to_string(),
                "--announce".to_string(),
                TEST_RID.to_string()
            ][..]
        )
    );
    Ok(())
}

#[test]
fn authorized_radicle_egress_plan_rejects_mismatched_receipt_and_shell_metachars()
-> Result<(), RadicleForgeError> {
    let auth = OperatorAuthorityAttestation {
        explicit_operator_authority: true,
        operator_attestation: "Operator approved sync only".to_string(),
        operator_id: Some("britton".to_string()),
    };
    let sync_cmd = RadicleMutationCommand::SyncSeedNode {
        rid: TEST_RID.to_string(),
    };
    let sync_receipt = authorize_publication(&auth, &sync_cmd)?;

    // Receipt minted for SyncSeedNode cannot authorize PublishPatch.
    let publish_cmd = RadicleMutationCommand::PublishPatch {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        revision_id: TEST_REV_ID.to_string(),
    };
    assert!(matches!(
        build_authorized_radicle_egress_plan(&sync_receipt, &publish_cmd),
        Err(RadicleForgeError::InvalidField {
            field: "receipt.authorization_digest",
            ..
        })
    ));

    // Receipt minted for one RID cannot authorize another RID.
    let other_rid_cmd = RadicleMutationCommand::SyncSeedNode {
        rid: "rad:z42hL2jL4XNk6K8oHQaSWfMgCL7ji".to_string(),
    };
    assert!(matches!(
        build_authorized_radicle_egress_plan(&sync_receipt, &other_rid_cmd),
        Err(RadicleForgeError::InvalidField {
            field: "receipt.authorization_digest",
            ..
        })
    ));

    // Shell metacharacters in verdict payload fail closed before emitting any argv.
    let shell_cmd = RadicleMutationCommand::PostPatchVerdict {
        rid: TEST_RID.to_string(),
        patch_id: TEST_PATCH_ID.to_string(),
        verdict: MergeGateVerdict {
            change_id: format!("{TEST_RID}#patch-{TEST_PATCH_ID};rm -rf /"),
            admitted: false,
            reasons: vec!["blocked $(id)".to_string()],
            gate_digest: Blake3Hex64::hash_bytes(b"shell-injection"),
        },
    };
    let shell_receipt = authorize_publication(&auth, &shell_cmd)?;
    let mut transport = BoundedLoopbackRadiclePublicationTransport::default();
    assert!(matches!(
        dispatch_authorized_publication(&mut transport, &shell_receipt, &shell_cmd),
        Err(RadicleForgeError::InvalidField {
            field: "command.verdict.change_id",
            ..
        })
    ));
    assert!(transport.dispatched().is_empty());
    Ok(())
}

#[test]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.accepted]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
fn molten_vcs_core_validates_radicle_cob_record_and_rejects_tampered_or_oversized()
-> Result<(), RadicleForgeError> {
    use molten_vcs_core::{
        CobRecord, MAX_COB_PAYLOAD_BYTES, VcsDigest, VcsModelError, VcsStateError,
    };

    let payload_json = r#"{"verdict":"admitted","change":"wave6"}"#.to_string();
    let payload_digest = VcsDigest::of_bytes(payload_json.as_bytes());
    let cob = CobRecord {
        repo: "OnixResearch/kiln2".to_string(),
        cob_type: "xyz.radicle.review".to_string(),
        object_id: TEST_PATCH_ID.to_string(),
        epoch: 1,
        actor_id: "onix-agent".to_string(),
        payload_digest: payload_digest.clone(),
        payload_json,
        updated_log_index: 1,
        updated_term: 1,
    };
    assert_eq!(
        crate::validate_radicle_cob_record(TEST_RID, &cob)?,
        payload_digest
    );

    // Tampered payload digest fails closed.
    let mut bad_digest = cob.clone();
    bad_digest.payload_digest = VcsDigest::of_bytes(b"forged");
    assert!(matches!(
        crate::validate_radicle_cob_record(TEST_RID, &bad_digest),
        Err(RadicleForgeError::VcsState(
            VcsStateError::CobPayloadDigestMismatch { .. }
        ))
    ));

    // Malformed JSON payload fails closed.
    let bad_json_body = "{not-json".to_string();
    let mut bad_json = cob.clone();
    bad_json.payload_digest = VcsDigest::of_bytes(bad_json_body.as_bytes());
    bad_json.payload_json = bad_json_body;
    assert!(matches!(
        crate::validate_radicle_cob_record(TEST_RID, &bad_json),
        Err(RadicleForgeError::VcsState(VcsStateError::Model(
            VcsModelError::Serialization { .. }
        )))
    ));

    // Oversized COB payload fails closed.
    let big_body = format!("\"{}\"", "a".repeat(MAX_COB_PAYLOAD_BYTES + 1));
    let mut big_cob = cob.clone();
    big_cob.payload_digest = VcsDigest::of_bytes(big_body.as_bytes());
    big_cob.payload_json = big_body;
    assert!(matches!(
        crate::validate_radicle_cob_record(TEST_RID, &big_cob),
        Err(RadicleForgeError::VcsState(VcsStateError::Model(
            VcsModelError::PayloadTooLarge { .. }
        )))
    ));

    // Secret leaked inside COB JSON fails closed.
    let secret_body = format!(r#"{{"token":"{}"}}"#, sample_secret_token());
    let mut secret_cob = cob;
    secret_cob.payload_digest = VcsDigest::of_bytes(secret_body.as_bytes());
    secret_cob.payload_json = secret_body;
    assert_eq!(
        crate::validate_radicle_cob_record(TEST_RID, &secret_cob),
        Err(RadicleForgeError::SecretScreenViolation {
            field: "cob.payload_json"
        })
    );
    Ok(())
}

#[test]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.accepted]
// r[verify kiln2.triad_native.aspen_vcs_core_forge_unification.rejected]
fn molten_vcs_core_validates_radicle_workspace_lease_commit_tree_and_receipt_non_claims()
-> Result<(), RadicleForgeError> {
    use molten_vcs_core::{
        OverlayDelta, VcsBlob, VcsCommit, VcsFileMode, VcsModelError, VcsStateError, VcsTree,
        VcsTreeEntry, VirtualWorkspaceLease,
    };

    let blob = VcsBlob::from_bytes(b"pub fn radicle() {}\n".to_vec());
    let entry = VcsTreeEntry::new(
        "src/lib.rs".to_string(),
        blob.digest,
        VcsFileMode::Regular,
        blob.size_bytes,
    )?;
    let tree = VcsTree::from_entries(vec![entry])?;
    let commit = VcsCommit::new(molten_vcs_core::VcsRevisionDraft {
        parents: Vec::new(),
        tree_digest: tree.digest.clone(),
        author: "onix-bot".to_string(),
        timestamp_epoch: 1_700_000_000,
        message: "Radicle patch commit".to_string(),
        git_oid: Some(TEST_HEAD_OID.to_string()),
    })?;
    let lease = VirtualWorkspaceLease {
        workspace_id: "ws-radicle-1".to_string(),
        repo: "OnixResearch/kiln2".to_string(),
        base_ref: "refs/heads/main".to_string(),
        base_commit: commit.commit_digest.clone(),
        agent_id: "agent-alpha".to_string(),
        fence_token: 1,
        acquired_tick: 10,
        expires_at_tick: 100,
        active: true,
        last_flush_commit: None,
        accumulated_delta: OverlayDelta::default(),
    };
    assert_eq!(
        crate::validate_radicle_workspace_publication(TEST_RID, &lease, &commit, &tree)?,
        commit.commit_digest
    );

    // Invalid ref name (traversal) fails closed.
    let mut bad_ref = lease.clone();
    bad_ref.base_ref = "refs/heads/../escape".to_string();
    assert!(matches!(
        crate::validate_radicle_workspace_publication(TEST_RID, &bad_ref, &commit, &tree),
        Err(RadicleForgeError::VcsModel(
            VcsModelError::InvalidIdentifier { .. }
        ))
    ));

    // Inactive lease & zero/inverted TTL fail closed.
    let mut inactive = lease.clone();
    inactive.active = false;
    assert!(matches!(
        crate::validate_radicle_workspace_publication(TEST_RID, &inactive, &commit, &tree),
        Err(RadicleForgeError::VcsState(
            VcsStateError::WorkspaceInactive { .. }
        ))
    ));
    let mut bad_ttl = lease;
    bad_ttl.expires_at_tick = bad_ttl.acquired_tick;
    assert!(matches!(
        crate::validate_radicle_workspace_publication(TEST_RID, &bad_ttl, &commit, &tree),
        Err(RadicleForgeError::VcsState(
            VcsStateError::InvalidLeaseTtl { .. }
        ))
    ));

    // AuthorizedPublicationReceipt carries mandatory non-empty non_claims.
    let auth = OperatorAuthorityAttestation {
        explicit_operator_authority: true,
        operator_attestation: "Operator approved publication".to_string(),
        operator_id: Some("britton".to_string()),
    };
    let receipt = authorize_publication(
        &auth,
        &RadicleMutationCommand::SyncSeedNode {
            rid: TEST_RID.to_string(),
        },
    )?;
    assert!(!receipt.non_claims().is_empty());
    Ok(())
}
