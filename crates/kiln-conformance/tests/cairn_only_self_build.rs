#![forbid(unsafe_code)]

//! Conformance and negative-DENY tests for the Cairn-Only Self-Build constitutional gate
//! ("No Cairn, No Mutation") in `kiln-domain::ouroboros`.

use kiln_domain::{
    Blake3Hex64, CAIRN_CHANNEL_PREFIX, CAIRN_ONLY_SELF_BUILD_SCHEMA, CairnChangeAuthorization,
    OuroborosCandidate, OuroborosError, TcbApprovalAttestation, evaluate_cairn_only_self_build,
    path_within_cairn_footprint,
};

fn clean_candidate() -> OuroborosCandidate {
    OuroborosCandidate {
        incident_fingerprint: Blake3Hex64::hash_bytes(b"cairn-self-build-01"),
        channel_name: format!("{CAIRN_CHANNEL_PREFIX}align-cross-language-schemas"),
        trusted_verifier_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-trusted"),
        candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-candidate"),
        changed_files: vec![
            "crates/kiln-projections/src/views.rs".to_string(),
            "contracts/cockpit-gui-dto/index.d.ts".to_string(),
        ],
        prior_attempts: 0,
        differential_parity_passed: true,
        rising_tide_promoted: true,
        tcb_approval: TcbApprovalAttestation::None,
    }
}

fn clean_auth() -> CairnChangeAuthorization {
    CairnChangeAuthorization {
        change_id: "align-cross-language-schemas".to_string(),
        cairn_receipt_hash: Blake3Hex64::hash_bytes(b"cairn-check-receipt-01"),
        declared_footprint: vec![
            "crates/kiln-projections".to_string(),
            "contracts/cockpit-gui-dto/".to_string(),
        ],
        merge_safety_passed: true,
        contracts_verified: true,
    }
}

#[test]
fn clean_cairn_authorized_self_build_is_admitted() -> Result<(), OuroborosError> {
    let verdict = evaluate_cairn_only_self_build(&clean_candidate(), &clean_auth())?;
    assert_eq!(verdict.schema, CAIRN_ONLY_SELF_BUILD_SCHEMA);
    assert!(verdict.admitted);
    assert!(verdict.out_of_footprint_paths.is_empty());
    assert!(verdict.reasons.is_empty());

    let repeat = evaluate_cairn_only_self_build(&clean_candidate(), &clean_auth())?;
    assert_eq!(verdict.verdict_digest, repeat.verdict_digest);
    Ok(())
}

#[test]
fn negative_deny_channel_mismatch_or_non_cairn_channel_rejected() -> Result<(), OuroborosError> {
    let mut wrong_slug = clean_candidate();
    wrong_slug.channel_name = format!("{CAIRN_CHANNEL_PREFIX}other-change");
    let v1 = evaluate_cairn_only_self_build(&wrong_slug, &clean_auth())?;
    assert!(!v1.admitted);

    let mut plain_ouro = clean_candidate();
    plain_ouro.channel_name = "ouroboros/ad-hoc-patch".to_string();
    let v2 = evaluate_cairn_only_self_build(&plain_ouro, &clean_auth())?;
    assert!(!v2.admitted);

    let mut bad_id = clean_auth();
    bad_id.change_id = "../escape".to_string();
    let v3 = evaluate_cairn_only_self_build(&clean_candidate(), &bad_id)?;
    assert!(!v3.admitted);
    Ok(())
}

#[test]
fn negative_deny_out_of_footprint_and_traversal_paths_rejected() -> Result<(), OuroborosError> {
    let mut out_of_scope = clean_candidate();
    out_of_scope
        .changed_files
        .push("crates/kiln-cli/src/main.rs".to_string());
    let v1 = evaluate_cairn_only_self_build(&out_of_scope, &clean_auth())?;
    assert!(!v1.admitted);
    assert_eq!(
        v1.out_of_footprint_paths,
        vec!["crates/kiln-cli/src/main.rs".to_string()]
    );

    assert!(!path_within_cairn_footprint(
        "crates/kiln-projections-evil/src/lib.rs",
        &["crates/kiln-projections".to_string()]
    ));
    assert!(!path_within_cairn_footprint(
        "../crates/kiln-projections/src/lib.rs",
        &["crates/kiln-projections".to_string()]
    ));
    assert!(!path_within_cairn_footprint(
        "/etc/passwd",
        &["/etc".to_string()]
    ));
    assert!(path_within_cairn_footprint(
        "./crates/kiln-projections/src/views.rs",
        &["crates/kiln-projections".to_string()]
    ));
    Ok(())
}

#[test]
fn negative_deny_unverified_merge_safety_contracts_or_tcb_freeze() -> Result<(), OuroborosError> {
    let mut no_merge_safety = clean_auth();
    no_merge_safety.merge_safety_passed = false;
    assert!(!evaluate_cairn_only_self_build(&clean_candidate(), &no_merge_safety)?.admitted);

    let mut no_contracts = clean_auth();
    no_contracts.contracts_verified = false;
    assert!(!evaluate_cairn_only_self_build(&clean_candidate(), &no_contracts)?.admitted);

    // Even when a Cairn explicitly lists a frozen TCB path in its footprint, autonomous
    // admission MUST STILL remain blocked without HumanWithBan5NegativeDeny approval.
    let mut tcb_cand = clean_candidate();
    tcb_cand.changed_files = vec!["verification/vermilion/ClaimExclusivity.lean".to_string()];
    let mut tcb_auth = clean_auth();
    tcb_auth
        .declared_footprint
        .push("verification/vermilion".to_string());
    let blocked = evaluate_cairn_only_self_build(&tcb_cand, &tcb_auth)?;
    assert!(!blocked.admitted);
    assert!(blocked.out_of_footprint_paths.is_empty());

    tcb_cand.tcb_approval = TcbApprovalAttestation::HumanWithBan5NegativeDeny;
    let admitted = evaluate_cairn_only_self_build(&tcb_cand, &tcb_auth)?;
    assert!(admitted.admitted);
    Ok(())
}
