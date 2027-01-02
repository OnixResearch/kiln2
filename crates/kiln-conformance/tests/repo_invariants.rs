#![forbid(unsafe_code)]

//! Day-0 repository architectural invariant ratchets, supply-chain ceilings,
//! and anti-theater negative-DENY self-tests for `OnixResearch/kiln2`.

use std::fs;
use std::path::{Path, PathBuf};

use kiln_conformance::{
    CohortPinsManifest, ConformanceError, INCIDENT_GUARD_EXPORT_SCHEMA, IncidentGuardExport,
    LatticeSimRegressionFixture, MAX_PROD_RUST_LOC, MAX_WORKSPACE_CRATES, MnemeStrictCheckResult,
    audit_workspace, check_architecture_mneme_rsi_and_incident_guards, check_aspen_ncl_invariants,
    check_cohort_pins_parity, check_deny_toml_crypto_bans, check_deny_toml_zero_ignores,
    check_mantle_ncl_invariants, check_pqc_signature_manifest_invariants,
    check_pqc_transport_manifest_invariants, collect_production_rust_files,
    count_workspace_production_loc, discover_workspace_root, expected_incident_mneme_guard_id,
    extract_production_lines, find_forbidden_crates_in_lockfile, find_forbidden_crates_in_manifest,
    find_forbidden_nix_files, find_forbidden_script_files, find_forbidden_shell_glue_in_workflow,
    find_lean_proof_holes, find_placeholder_digests_in_workflow, find_ssh_urls_in_lockfile,
    parse_workspace_members, scan_production_rust_hygiene, verify_aspen_native_manifest,
    verify_bao_cas_and_cairn_native, verify_cairn_only_self_build, verify_cockpit_gui_dto_contract,
    verify_cohort_pins_parity, verify_deny_toml_crypto_bans, verify_dylint_and_clippy_configs,
    verify_incident_guard_ingestion, verify_kamacite_mneme_and_rsi_native,
    verify_lattice_native_workflows, verify_mantle_native_manifest, verify_ouroboros_workflows,
    verify_pqc_crypto_agility_invariants, verify_repo_scaffolding,
    verify_tcb_conformance_mutation_gate, verify_vermilion_lean_proofs,
};
use kiln_domain::{
    Blake3Hex64, ED25519_SIGNATURE_BYTES, HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES,
    HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES, OuroborosCandidate, PQC_SIGNATURE_RECEIPT_SCHEMA,
    PqcPolicyError, SignatureAlgorithm, TcbApprovalAttestation, ml_dsa_87_key_identity,
    verify_hybrid_ed25519_ml_dsa_87, verify_ml_dsa_87,
};

fn workspace_root() -> Result<PathBuf, ConformanceError> {
    discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))
}

fn read_repo_file(rel: &str) -> Result<String, ConformanceError> {
    let path = workspace_root()?.join(rel);
    fs::read_to_string(&path).map_err(|err| ConformanceError::Io {
        path,
        message: err.to_string(),
    })
}

fn scan_all_production_violations_for_rule(
    rule: &'static str,
) -> Result<Vec<String>, ConformanceError> {
    let root = workspace_root()?;
    let files = collect_production_rust_files(&root)?;
    let mut hits = Vec::new();
    for file in files {
        let src = fs::read_to_string(&file).map_err(|err| ConformanceError::Io {
            path: file.clone(),
            message: err.to_string(),
        })?;
        for violation in scan_production_rust_hygiene(&file, &src) {
            if violation.rule == rule {
                hits.push(violation.to_string());
            }
        }
    }
    Ok(hits)
}

#[test]
fn workspace_crate_count_within_ceiling() -> Result<(), ConformanceError> {
    let cargo_toml = read_repo_file("Cargo.toml")?;
    let members = parse_workspace_members(&cargo_toml)?;
    assert!(
        !members.is_empty(),
        "workspace must declare at least one member"
    );
    assert!(
        members.len() <= MAX_WORKSPACE_CRATES,
        "workspace crate count {} exceeds ceiling {MAX_WORKSPACE_CRATES}: {members:?}",
        members.len()
    );
    Ok(())
}

#[test]
fn production_rust_loc_within_ceiling() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let (file_count, total_loc) = count_workspace_production_loc(&root)?;
    assert!(file_count > 0, "expected production Rust files in crates/");
    assert!(
        total_loc <= MAX_PROD_RUST_LOC,
        "production Rust LOC {total_loc} exceeds hard ceiling {MAX_PROD_RUST_LOC}"
    );
    Ok(())
}

#[test]
fn zero_forbidden_crates_in_lockfile_and_manifest() -> Result<(), ConformanceError> {
    let cargo_lock = read_repo_file("Cargo.lock")?;
    let lock_hits = find_forbidden_crates_in_lockfile(&cargo_lock);
    assert!(
        lock_hits.is_empty(),
        "forbidden crates present in Cargo.lock: {lock_hits:?}"
    );

    let cargo_toml = read_repo_file("Cargo.toml")?;
    let manifest_hits = find_forbidden_crates_in_manifest(&cargo_toml);
    assert!(
        manifest_hits.is_empty(),
        "forbidden crates present in root Cargo.toml: {manifest_hits:?}"
    );
    Ok(())
}

#[test]
fn deny_toml_has_zero_ignored_advisories() -> Result<(), ConformanceError> {
    let deny_toml = read_repo_file("deny.toml")?;
    check_deny_toml_zero_ignores(&deny_toml)
}

#[test]
fn deny_toml_enforces_rustcrypto_cve_bans() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_deny_toml_crypto_bans(&root)
}

#[test]
fn zero_python_or_shell_scripts_in_repo() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let forbidden = find_forbidden_script_files(&root)?;
    assert!(
        forbidden.is_empty(),
        "forbidden .py/.sh files found in repository: {forbidden:?}"
    );
    Ok(())
}

#[test]
fn production_rust_zero_unsafe_keywords() -> Result<(), ConformanceError> {
    let hits = scan_all_production_violations_for_rule("zero_unsafe_keyword")?;
    assert!(
        hits.is_empty(),
        "forbidden keyword in production Rust: {hits:?}"
    );
    Ok(())
}

#[test]
fn production_rust_zero_std_os_unix() -> Result<(), ConformanceError> {
    let hits = scan_all_production_violations_for_rule("zero_std_os_unix")?;
    assert!(
        hits.is_empty(),
        "forbidden unix-specific std import in production Rust: {hits:?}"
    );
    Ok(())
}

#[test]
fn production_rust_zero_split_at() -> Result<(), ConformanceError> {
    let hits = scan_all_production_violations_for_rule("zero_split_at")?;
    assert!(
        hits.is_empty(),
        "forbidden panicking split call in production Rust: {hits:?}"
    );
    Ok(())
}

#[test]
fn production_rust_zero_bug_class_clippy_allows() -> Result<(), ConformanceError> {
    let hits = scan_all_production_violations_for_rule("zero_bug_class_allow")?;
    assert!(
        hits.is_empty(),
        "forbidden bug-class allow suppression in production Rust: {hits:?}"
    );
    Ok(())
}

#[test]
fn production_rust_zero_cargo_manifest_dir_env_macro() -> Result<(), ConformanceError> {
    let hits = scan_all_production_violations_for_rule("zero_cargo_manifest_dir_env")?;
    assert!(
        hits.is_empty(),
        "forbidden compile-time manifest-dir lookup in production Rust: {hits:?}"
    );
    Ok(())
}

#[test]
fn dylint_lists_all_pure_core_crates_with_clippy_toml() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_dylint_and_clippy_configs(&root)
}

#[test]
fn cockpit_gui_dto_contract_artifacts_and_valid_schema_json() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_cockpit_gui_dto_contract(&root)
}

#[test]
fn vermilion_lean_proofs_exist_with_zero_sorry_or_axiom() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_vermilion_lean_proofs(&root)
}

#[test]
fn zero_flake_nix_or_flake_lock_anywhere_in_repo() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let forbidden = find_forbidden_nix_files(&root)?;
    assert!(
        forbidden.is_empty(),
        "forbidden Nix flake files found in Mantle-native repository: {forbidden:?}"
    );
    Ok(())
}

#[test]
fn mantle_ncl_enforces_mantle_native_and_rising_tide_mandate() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_mantle_native_manifest(&root)
}

#[test]
fn aspen_ncl_and_molten_spine_are_aspen_native() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_aspen_native_manifest(&root)
}

#[test]
fn workflows_and_lattice_spine_are_lattice_native() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_lattice_native_workflows(&root)
}

#[test]
fn ouroboros_workflows_exist_and_contain_zero_shell_glue() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_ouroboros_workflows(&root)
}

#[test]
fn bao_cas_and_cairn_native_invariants_hold() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_bao_cas_and_cairn_native(&root)
}

#[test]
fn kamacite_mneme_and_rsi_native_invariants_hold() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_kamacite_mneme_and_rsi_native(&root)
}

#[test]
fn cairn_only_self_build_invariants_hold() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_cairn_only_self_build(&root)
}

#[test]
fn negative_deny_ouroboros_workflow_shell_glue_is_rejected() {
    let clean = "\
# comment mentioning bash and python3 is ignored
let prelude = import \"./pre-commit-prelude.ncl\" in
{
  configs = [
    prelude.shell_cfg 1 60 \"kiln2 status\",
    prelude.shell_cfg 2 60 \"nu scripts/mantle_shell.nu --check\",
  ],
}
";
    assert!(find_forbidden_shell_glue_in_workflow(clean).is_empty());

    let with_bash = "prelude.shell_cfg 1 60 \"bash -c 'kiln2 status'\"";
    assert_eq!(
        find_forbidden_shell_glue_in_workflow(with_bash),
        vec![(1, "bash")]
    );

    let with_python = "prelude.shell_cfg 1 60 \"python3 scripts/heal.py\"";
    assert_eq!(
        find_forbidden_shell_glue_in_workflow(with_python),
        vec![(1, "python3")]
    );

    let with_shebang = "#!/bin/sh\nkiln2 status\n";
    assert_eq!(
        find_forbidden_shell_glue_in_workflow(with_shebang),
        vec![(1, "#!/bin/sh")]
    );
}

#[test]
fn negative_deny_workflow_placeholder_digests_and_missing_crypto_bans_are_rejected() {
    let comment_placeholder = "1".repeat(64);
    let clean = format!(
        "\
# comment mentioning b3:{comment_placeholder} is ignored
let contracts = import \"./ouroboros-contracts.ncl\" in
{{
  configs = [
    \"nu scripts/cairn_self_build.nu live-gate cairn-build-gate\",
    \"kiln2 cas-plan --bao-root b3:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\",
  ],
}}
"
    );
    assert!(find_placeholder_digests_in_workflow(&clean).is_empty());

    let dirty_b3 = format!(
        "\"kiln2 cas-plan --bao-root b3:{}\"\n\"kiln2 rsi-gate --holdout blake3:{}\"",
        "1".repeat(64),
        "f".repeat(64),
    );
    assert_eq!(
        find_placeholder_digests_in_workflow(&dirty_b3),
        vec![
            (1, concat!("11111111", "11111111")),
            (2, concat!("ffffffff", "ffffffff")),
        ]
    );

    let missing_bans = "[advisories]\nignore = []\n";
    assert!(check_deny_toml_crypto_bans(missing_bans).is_err());

    let missing_curve = "[bans]\ndeny = [\n  { crate = \"ed25519-dalek:<3.0.0\" },\n]\n";
    assert!(check_deny_toml_crypto_bans(missing_curve).is_err());

    let valid_bans = "\
[bans]
deny = [
  { crate = \"ed25519-dalek:<3.0.0\", reason = \"RUSTSEC-2026-0620\" },
  { crate = \"curve25519-dalek:<5.0.0\", reason = \"RUSTSEC-2026-0620\" },
]
";
    assert!(check_deny_toml_crypto_bans(valid_bans).is_ok());
}

#[test]
fn negative_deny_tampered_aspen_ncl_is_rejected() {
    let valid = "\
{
  schema = \"molten.kiln2-runtime.v1\",
  runtime_binary = \"molten\",
  local_sqlite_forbidden = true,
  custom_raft_forbidden = true,
  logical_time_only = true,
  receipt_grants_authority = false,
  wasm_policy_wasi_forbidden = true,
  partitions = [
    { name = \"claims\" },
    { name = \"host-drains\" },
    { name = \"merge-train\" },
    { name = \"cairn-changes\" },
  ],
  non_claims = [\"actor-identity-does-not-grant-authority\"],
}
";
    assert!(check_aspen_ncl_invariants(valid).is_ok());
    assert!(
        check_aspen_ncl_invariants(&valid.replace(
            "local_sqlite_forbidden = true",
            "local_sqlite_forbidden = false"
        ))
        .is_err()
    );
    assert!(
        check_aspen_ncl_invariants(&valid.replace(
            "custom_raft_forbidden = true",
            "custom_raft_forbidden = false"
        ))
        .is_err()
    );
    assert!(
        check_aspen_ncl_invariants(&valid.replace("name = \"merge-train\"", "name = \"other\""))
            .is_err()
    );
}

#[test]
fn cargo_lock_contains_zero_ssh_urls() -> Result<(), ConformanceError> {
    let cargo_lock = read_repo_file("Cargo.lock")?;
    let ssh_hits = find_ssh_urls_in_lockfile(&cargo_lock);
    assert!(
        ssh_hits.is_empty(),
        "forbidden ssh:// URLs present in Cargo.lock: {ssh_hits:?}"
    );
    Ok(())
}

#[test]
fn mantle_pijul_git_mirror_and_precommit_artifacts_exist_and_no_gemini_md()
-> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_repo_scaffolding(&root)
}

#[test]
fn full_workspace_audit_passes() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let report = audit_workspace(&root)?;
    assert!(report.workspace_crate_count <= MAX_WORKSPACE_CRATES);
    assert!(report.production_rust_files > 0);
    assert!(report.production_rust_loc <= MAX_PROD_RUST_LOC);
    Ok(())
}

#[test]
fn negative_deny_mantle_native_and_zero_ssh_scanners_fail_closed() {
    let ssh_lock = "[[package]]\nname = \"dep\"\nsource = \"git+ssh://git@github.com/OnixResearch/dep.git#deadbeef\"\n";
    assert_eq!(find_ssh_urls_in_lockfile(ssh_lock).len(), 1);

    let baseline = "\
{
  store_prefix = \"/mantle/store\",
  nix_invocations_allowed = 0,
  flake_nix_forbidden = true,
  rising_tide_mandate = {
    forbid_cross_class_substitution = true,
    require_explicit_non_claims = true,
    forbid_shell_glue_executables = true,
    fail_closed_on_stage_error = true,
  },
}
";
    assert!(check_mantle_ncl_invariants(baseline).is_ok());

    let tampered_cases = [
        baseline.replace(
            "nix_invocations_allowed = 0",
            "nix_invocations_allowed = 1",
        ),
        baseline.replace(
            "store_prefix = \"/mantle/store\"",
            "store_prefix = \"/nix/store\"",
        ),
        baseline.replace("flake_nix_forbidden = true", "flake_nix_forbidden = false"),
        baseline.replace(
            "forbid_cross_class_substitution = true",
            "forbid_cross_class_substitution = false",
        ),
        baseline.replace(
            "require_explicit_non_claims = true",
            "require_explicit_non_claims = false",
        ),
        baseline.replace(
            "forbid_shell_glue_executables = true",
            "forbid_shell_glue_executables = false",
        ),
        baseline.replace(
            "fail_closed_on_stage_error = true",
            "fail_closed_on_stage_error = false",
        ),
        "{ store_prefix = \"/mantle/store\", nix_invocations_allowed = 0, flake_nix_forbidden = true }".to_string(),
    ];
    for tampered in &tampered_cases {
        assert!(
            check_mantle_ncl_invariants(tampered).is_err(),
            "expected tampered mantle.ncl to be denied:\n{tampered}"
        );
    }
}

#[test]
fn negative_deny_scanners_reject_synthetic_supply_chain_and_policy_breaches() {
    let bad_lock = "[[package]]\nname = \"rusqlite\"\nversion = \"0.32.0\"\n";
    assert_eq!(
        find_forbidden_crates_in_lockfile(bad_lock),
        vec!["rusqlite".to_string()]
    );

    let bad_manifest = "[workspace.dependencies]\nreqwest = \"0.12\"\n";
    assert_eq!(
        find_forbidden_crates_in_manifest(bad_manifest),
        vec!["reqwest".to_string()]
    );

    let bad_deny = "[advisories]\nignore = [\"RUSTSEC-2026-0001\"]\n";
    assert!(check_deny_toml_zero_ignores(bad_deny).is_err());

    let missing_ignore = "[advisories]\nversion = 2\n";
    assert!(check_deny_toml_zero_ignores(missing_ignore).is_err());

    let bad_lean = "theorem broken : False := by\n  sorry\n";
    assert_eq!(find_lean_proof_holes(bad_lean), vec![(2, "sorry")]);

    let bad_axiom = "axiom magic : False\n";
    assert_eq!(find_lean_proof_holes(bad_axiom), vec![(1, "axiom")]);

    let synthetic_prod = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        concat!("pub fn a() { ", "un", "safe {} }"),
        concat!("use ", "std::os", "::unix::io::AsRawFd;"),
        concat!("let _ = data", ".split_", "at(2);"),
        concat!("let _ = env!(", "\"CARGO_MANIFEST", "_DIR\");"),
        concat!("#[", "allow(", "clippy::", "indexing_slicing)]"),
    );
    let violations = scan_production_rust_hygiene(Path::new("synthetic.rs"), &synthetic_prod);
    assert_eq!(violations.len(), 5);
}

fn sample_incident_guard_export() -> IncidentGuardExport {
    let fp = Blake3Hex64::hash_bytes(b"lattice-run-failure-rsi-goodhart-01");
    let guard_id = expected_incident_mneme_guard_id(&fp);
    let fp_hex = fp.to_hex();
    let short_hex = fp_hex.get(..12).unwrap_or(fp_hex.as_str());
    IncidentGuardExport {
        schema: INCIDENT_GUARD_EXPORT_SCHEMA.to_owned(),
        run_id: "run-2026-12-29-001".to_owned(),
        incident_fingerprint_wire: fp.to_wire(),
        workflow_path: "workflows/rsi-campaign.ncl".to_owned(),
        failure_class: "rsi_pareto_loc_regression".to_owned(),
        mneme_guard_id: guard_id.clone(),
        mneme_guard_snippet: format!(
            "propose {guard_id}: kiln2 incident_guard_loop inc-{short_hex} source \"workflows/rsi-campaign.ncl\"\n\
             ratify {guard_id} by architecture-owner because \"Blocked recurrence of {short_hex} rsi_pareto_loc_regression\""
        ),
        mneme_check: MnemeStrictCheckResult {
            consistent: true,
            scope: "project:kiln2-architecture".to_owned(),
            layer: "certain".to_owned(),
            diagnostics: Vec::new(),
        },
        sim_regression_fixture: Some(LatticeSimRegressionFixture {
            workflow_path: "workflows/rsi-campaign.ncl".to_owned(),
            branch_scenario_id: "branch-rsi-promoted-false".to_owned(),
            expected_failure_class: "rsi_pareto_loc_regression".to_owned(),
            scenarios_total: 1,
            scenarios_completed: 1,
            deadlocked_count: 0,
            branch_coverage_pct: 100,
            conformance_test_symbol: "negative_deny_incident_guard_ingestion_fails_closed"
                .to_owned(),
        }),
        non_claims: vec![
            "incident regression fixture does not prove absence of unexported failure modes"
                .to_owned(),
        ],
    }
}

fn sample_tcb_conformance_candidate(attestation: TcbApprovalAttestation) -> OuroborosCandidate {
    OuroborosCandidate {
        incident_fingerprint: Blake3Hex64::hash_bytes(b"incident-tcb-guard-01"),
        channel_name: "ouroboros/cairn-incident-guard-01".to_owned(),
        trusted_verifier_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-10"),
        candidate_gen: Blake3Hex64::hash_bytes(b"kiln2-gen-11"),
        changed_files: vec![
            "crates/kiln-conformance/src/manifests.rs".to_owned(),
            "crates/kiln-conformance/tests/repo_invariants.rs".to_owned(),
        ],
        prior_attempts: 0,
        differential_parity_passed: true,
        rising_tide_promoted: true,
        tcb_approval: attestation,
    }
}

#[test]
fn incident_guard_export_and_tcb_conformance_gate_admit_valid_artifacts()
-> Result<(), ConformanceError> {
    let mneme = read_repo_file("docs/architecture.mneme")?;
    check_architecture_mneme_rsi_and_incident_guards(&mneme)?;

    let export = sample_incident_guard_export();
    let first = verify_incident_guard_ingestion(&export)?;
    let second = verify_incident_guard_ingestion(&export)?;
    assert_eq!(first, second);
    assert_eq!(first.schema, INCIDENT_GUARD_EXPORT_SCHEMA);
    assert_eq!(first.mneme_guard_id, export.mneme_guard_id);
    assert!(!first.non_claims.is_empty());

    let tcb_cand =
        sample_tcb_conformance_candidate(TcbApprovalAttestation::HumanWithBan5NegativeDeny);
    let ban5_proofs = vec![
        "negative_deny_incident_guard_ingestion_fails_closed".to_owned(),
        "negative_deny_tcb_conformance_mutation_without_human_ban5_fails_closed".to_owned(),
    ];
    let non_claims = vec![
        "human Ban-5 attestation does not waive downstream physical host verification".to_owned(),
    ];
    let verdict = verify_tcb_conformance_mutation_gate(&tcb_cand, &ban5_proofs, &non_claims)?;
    assert!(verdict.decision.is_autonomous_admitted());
    assert!(!verdict.non_claims.is_empty());
    Ok(())
}

#[test]
fn negative_deny_incident_guard_ingestion_fails_closed() {
    let mut inconsistent = sample_incident_guard_export();
    inconsistent.mneme_check.consistent = false;
    assert!(verify_incident_guard_ingestion(&inconsistent).is_err());

    let mut with_diags = sample_incident_guard_export();
    with_diags
        .mneme_check
        .diagnostics
        .push("contradictory assertion".to_owned());
    assert!(verify_incident_guard_ingestion(&with_diags).is_err());

    let mut placeholder_fp = sample_incident_guard_export();
    placeholder_fp.incident_fingerprint_wire = format!("b3:{}", "a".repeat(64));
    assert!(verify_incident_guard_ingestion(&placeholder_fp).is_err());

    let mut malformed_fp = sample_incident_guard_export();
    malformed_fp.incident_fingerprint_wire = "b3:not-valid-hex".to_owned();
    assert!(verify_incident_guard_ingestion(&malformed_fp).is_err());

    let mut missing_fixture = sample_incident_guard_export();
    missing_fixture.sim_regression_fixture = None;
    assert!(verify_incident_guard_ingestion(&missing_fixture).is_err());

    let mut deadlocked_fixture = sample_incident_guard_export();
    if let Some(fixture) = deadlocked_fixture.sim_regression_fixture.as_mut() {
        fixture.deadlocked_count = 1;
    }
    assert!(verify_incident_guard_ingestion(&deadlocked_fixture).is_err());

    let mut missing_non_claims = sample_incident_guard_export();
    missing_non_claims.non_claims.clear();
    assert!(verify_incident_guard_ingestion(&missing_non_claims).is_err());

    let mut wrong_guard_id = sample_incident_guard_export();
    wrong_guard_id.mneme_guard_id = "p_inc_manual_override".to_owned();
    assert!(verify_incident_guard_ingestion(&wrong_guard_id).is_err());
}

#[test]
fn negative_deny_tcb_conformance_mutation_without_human_ban5_fails_closed() {
    let ban5_proofs = vec!["negative_deny_incident_guard_ingestion_fails_closed".to_owned()];
    let non_claims = vec!["TCB test does not verify external signatures".to_owned()];

    for unapproved in [
        TcbApprovalAttestation::None,
        TcbApprovalAttestation::HumanOnly,
    ] {
        let cand = sample_tcb_conformance_candidate(unapproved);
        let err = verify_tcb_conformance_mutation_gate(&cand, &ban5_proofs, &non_claims);
        assert!(err.is_err());
        assert!(
            err.err()
                .is_some_and(|e| e.to_string().contains("HumanApprovalRequired"))
        );
    }

    // HumanWithBan5NegativeDeny without concrete Ban-5 proof list fails closed.
    let valid_att =
        sample_tcb_conformance_candidate(TcbApprovalAttestation::HumanWithBan5NegativeDeny);
    assert!(verify_tcb_conformance_mutation_gate(&valid_att, &[], &non_claims).is_err());

    // Missing non_claims fails closed.
    assert!(verify_tcb_conformance_mutation_gate(&valid_att, &ban5_proofs, &[]).is_err());

    // Synthetic repeated-byte placeholder digest fails closed.
    let placeholder_raw = format!("b3:{}", "f".repeat(64));
    if let Ok(placeholder) = Blake3Hex64::parse(&placeholder_raw) {
        let mut bad_fp =
            sample_tcb_conformance_candidate(TcbApprovalAttestation::HumanWithBan5NegativeDeny);
        bad_fp.incident_fingerprint = placeholder;
        assert!(verify_tcb_conformance_mutation_gate(&bad_fp, &ban5_proofs, &non_claims).is_err());
    }

    // Self-attestation (trusted_verifier_gen == candidate_gen) fails closed.
    let mut self_attest =
        sample_tcb_conformance_candidate(TcbApprovalAttestation::HumanWithBan5NegativeDeny);
    self_attest.candidate_gen = self_attest.trusted_verifier_gen;
    assert!(verify_tcb_conformance_mutation_gate(&self_attest, &ban5_proofs, &non_claims).is_err());
}

#[test]
fn cohort_pins_and_pqc_crypto_agility_invariants_hold() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let pinned_count = verify_cohort_pins_parity(&root)?;
    assert!(
        pinned_count >= 25,
        "expected >= 25 pinned sibling crates, got {pinned_count}"
    );
    verify_pqc_crypto_agility_invariants(&root)
}

#[test]
fn negative_deny_cohort_pins_parity_and_pqc_manifest_reject_drift() -> Result<(), ConformanceError>
{
    let cargo_toml = read_repo_file("Cargo.toml")?;
    let cohort_pins = read_repo_file("cohort-pins.json")?;
    assert!(check_cohort_pins_parity(&cargo_toml, &cohort_pins).is_ok());

    // Dropping a pinned Aspen sibling crate MUST fail closed.
    let missing_crate = cohort_pins.replace(",\n        \"molten-vcs-core\"", "");
    assert!(check_cohort_pins_parity(&cargo_toml, &missing_crate).is_err());

    // Placeholder repeated-byte git head MUST fail closed.
    let parsed_pins: CohortPinsManifest =
        serde_json::from_str(&cohort_pins).map_err(|err| ConformanceError::Parse {
            path: PathBuf::from("cohort-pins.json"),
            message: err.to_string(),
        })?;
    let aspen_head = parsed_pins
        .siblings
        .get("aspen")
        .map(|pin| pin.head.as_str())
        .ok_or_else(|| {
            ConformanceError::InvariantViolation("missing aspen entry in cohort-pins.json".into())
        })?;
    let placeholder_head = cohort_pins.replace(aspen_head, &"0".repeat(40));
    assert!(check_cohort_pins_parity(&cargo_toml, &placeholder_head).is_err());

    // /nix/store regression in cohort-pins.json MUST fail closed.
    let nix_store = cohort_pins.replace("/mantle/store", "/nix/store");
    assert!(check_cohort_pins_parity(&cargo_toml, &nix_store).is_err());

    // Absolute host path in Cargo.toml sibling dependency MUST fail closed.
    let abs_path_toml = cargo_toml.replace(
        "../aspen/crates/molten-vcs-core",
        &format!(
            "{}dev/aspen/crates/molten-vcs-core",
            concat!("/", "home", "/")
        ),
    );
    assert!(check_cohort_pins_parity(&abs_path_toml, &cohort_pins).is_err());

    // Classical-only ring rustls/noq regression MUST fail closed.
    let ring_rustls = "\
[workspace.dependencies]
noq = { version = \"1.5.0\", default-features = false, features = [\"runtime-tokio\", \"rustls\", \"ring\"] }
rustls = { version = \"0.23.46\", default-features = false, features = [\"ring\", \"std\"] }
";
    assert!(check_pqc_transport_manifest_invariants(ring_rustls).is_err());

    let missing_pq = "\
[workspace.dependencies]
noq = { version = \"1.5.0\", default-features = false, features = [\"runtime-tokio\", \"rustls\", \"aws-lc-rs\"] }
rustls = { version = \"0.23.46\", default-features = false, features = [\"aws_lc_rs\", \"std\"] }
";
    assert!(check_pqc_transport_manifest_invariants(missing_pq).is_err());

    // Missing or ambient-RNG fips204 manifest regressions MUST fail closed.
    assert!(check_pqc_signature_manifest_invariants(missing_pq).is_err());
    let bad_fips204_rng = "\
[workspace.dependencies]
fips204 = { version = \"0.5.2\", default-features = false, features = [\"ml-dsa-87\", \"default-rng\"] }
";
    assert!(check_pqc_signature_manifest_invariants(bad_fips204_rng).is_err());
    Ok(())
}

#[test]
fn pqc_ml_dsa_87_and_hybrid_signature_conformance_fails_closed() -> Result<(), ConformanceError> {
    use fips204::ml_dsa_87::KG;
    use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
    use kiln_domain::sign_ed25519_seed;

    let (mldsa_key, mldsa_secret) = KG::keygen_from_seed(&[31_u8; 32]);
    let (other_mldsa_key, _other_mldsa_secret) = KG::keygen_from_seed(&[37_u8; 32]);
    let mldsa_verifying = mldsa_key.into_bytes();
    let other_mldsa_verifying = other_mldsa_key.into_bytes();

    let message = b"kiln2.conformance.pqc-receipt.v1\0fips204-ml-dsa-87";
    let mldsa_sig = mldsa_secret
        .try_sign_with_seed(&[0_u8; 32], message, &[])
        .map_err(|_| ConformanceError::InvariantViolation("ML-DSA-87 sign failed".into()))?;

    // Valid FIPS 204 ML-DSA-87 receipt verification + BLAKE3 key identity parity.
    let receipt = verify_ml_dsa_87(message, &mldsa_verifying, &mldsa_sig)
        .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    assert_eq!(receipt.schema, PQC_SIGNATURE_RECEIPT_SCHEMA);
    assert_eq!(receipt.algorithm, SignatureAlgorithm::MlDsa87);
    assert_eq!(
        receipt.key_identity,
        ml_dsa_87_key_identity(&mldsa_verifying)
    );
    assert_eq!(receipt.message_digest, Blake3Hex64::hash_bytes(message));

    // Negative ML-DSA-87 cases: tampered message, tampered sig, wrong key.
    assert!(verify_ml_dsa_87(b"tampered", &mldsa_verifying, &mldsa_sig).is_err());
    assert!(verify_ml_dsa_87(message, &other_mldsa_verifying, &mldsa_sig).is_err());
    let mut bad_mldsa_sig = mldsa_sig;
    if let Some(byte) = bad_mldsa_sig.get_mut(42) {
        *byte ^= 0x40;
    }
    assert_eq!(
        verify_ml_dsa_87(message, &mldsa_verifying, &bad_mldsa_sig),
        Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: "ml-dsa-87"
        })
    );

    // Valid Hybrid Ed25519 + ML-DSA-87 receipt verification.
    let (ed_verifying, ed_sig) = sign_ed25519_seed(&[41_u8; 32], message);
    let (other_ed_verifying, _) = sign_ed25519_seed(&[43_u8; 32], message);

    let mut hybrid_pk = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_PUBLIC_KEY_BYTES);
    hybrid_pk.extend_from_slice(&ed_verifying);
    hybrid_pk.extend_from_slice(&mldsa_verifying);
    let mut hybrid_sig = Vec::with_capacity(HYBRID_ED25519_ML_DSA_87_SIGNATURE_BYTES);
    hybrid_sig.extend_from_slice(&ed_sig);
    hybrid_sig.extend_from_slice(&mldsa_sig);

    let hyb_receipt = verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &hybrid_sig)
        .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    assert_eq!(
        hyb_receipt.algorithm,
        SignatureAlgorithm::HybridEd25519MlDsa87
    );
    assert_eq!(
        hyb_receipt.key_identity,
        Blake3Hex64::hash_bytes(&hybrid_pk)
    );

    // Hybrid MUST fail closed if Ed25519 half fails while ML-DSA-87 half is valid.
    let mut bad_ed_half_sig = hybrid_sig.clone();
    if let Some(byte) = bad_ed_half_sig.get_mut(7) {
        *byte ^= 0x01;
    }
    assert_eq!(
        verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &bad_ed_half_sig),
        Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: "ed25519"
        })
    );
    let mut wrong_ed_half_pk = Vec::from(other_ed_verifying);
    wrong_ed_half_pk.extend_from_slice(&mldsa_verifying);
    assert_eq!(
        verify_hybrid_ed25519_ml_dsa_87(message, &wrong_ed_half_pk, &hybrid_sig),
        Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: "ed25519"
        })
    );

    // Hybrid MUST fail closed if ML-DSA-87 half fails while Ed25519 half is valid.
    let mut bad_mldsa_half_sig = hybrid_sig.clone();
    if let Some(byte) = bad_mldsa_half_sig.get_mut(ED25519_SIGNATURE_BYTES + 123) {
        *byte ^= 0x01;
    }
    assert_eq!(
        verify_hybrid_ed25519_ml_dsa_87(message, &hybrid_pk, &bad_mldsa_half_sig),
        Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: "ml-dsa-87"
        })
    );
    let mut wrong_mldsa_half_pk = Vec::from(ed_verifying);
    wrong_mldsa_half_pk.extend_from_slice(&other_mldsa_verifying);
    assert_eq!(
        verify_hybrid_ed25519_ml_dsa_87(message, &wrong_mldsa_half_pk, &hybrid_sig),
        Err(PqcPolicyError::SignatureVerificationFailed {
            algorithm: "ml-dsa-87"
        })
    );

    // Hybrid MUST fail closed on tampered message.
    assert!(verify_hybrid_ed25519_ml_dsa_87(b"tampered", &hybrid_pk, &hybrid_sig).is_err());
    Ok(())
}

fn sample_silicon_offers() -> (kiln_domain::HostSiliconOffer, kiln_domain::HostSiliconOffer) {
    use kiln_domain::{AcceleratorOffer, HostSiliconOffer};
    let cpu_host = HostSiliconOffer {
        host_id: "cpu-only".into(),
        role: "local".into(),
        ok: true,
        age_secs: 2,
        source: "local".into(),
        topology: "numa".into(),
        backend: "linux".into(),
        cpu_model_name: "EPYC".into(),
        cpu_architecture: "x86_64".into(),
        physical_cores: 16,
        logical_cores: 32,
        total_bytes: 137_438_953_472,
        available_bytes: 100_000_000_000,
        free_bytes: 90_000_000_000,
        unified_gpu_total_bytes: 0,
        unified_gpu_headroom_bytes: 0,
        accelerators: Vec::new(),
        views: vec!["view:host-cpu-ram".into()],
        pools: vec!["pool:host-ram".into()],
    };
    let mut gpu_host = cpu_host.clone();
    gpu_host.host_id = "aspen3".into();
    gpu_host.accelerators = vec![AcceleratorOffer {
        device_id: "npu-0".into(),
        kind: "amd_xdna_npu".into(),
        label: "AMD XDNA 2".into(),
        hotplug_state: "attached".into(),
        unified_memory_pool: true,
        vram_total_mib: 0,
        vram_used_mib: 0,
        vram_free_mib: 0,
        compute_util_permille: 0,
    }];
    (cpu_host, gpu_host)
}

#[test]
fn hotpath_rust_kernels_and_thin_nu_wrapper_ratchet_hold() -> Result<(), ConformanceError> {
    use kiln_domain::{
        CasBlobEntry, EVENT_DEDUP_RING_CAPACITY, EventKind, HotpathError, SiliconWorkload,
        plan_event_dispatch, plan_prolly_gc, route_silicon_workload,
    };

    // 1. Hot-path Nushell wrappers MUST stay thin (< 50 LOC) and delegate to native `kiln2` subcommands.
    for (rel, subcmd) in [
        ("scripts/kiln2_event_bus.nu", "event-bus"),
        ("scripts/kiln2_prolly_gc.nu", "prolly-gc"),
        ("scripts/kiln2_silicon_router.nu", "silicon-route"),
    ] {
        let src = read_repo_file(rel)?;
        let loc = src.lines().count();
        assert!(
            loc < 50,
            "{rel} wrapper regressed to {loc} LOC (must remain < 50 LOC)"
        );
        assert!(
            src.contains(subcmd),
            "{rel} must delegate to native `kiln2 {subcmd}`"
        );
    }

    // 2. Event-bus pure kernel: deterministic dedup + forbidden host path fail-closed.
    let first = plan_event_dispatch(EventKind::Commit, "OnixResearch/kiln2", "rev-a", &[])
        .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    assert!(!first.deduplicated);
    assert_eq!(first.workload, SiliconWorkload::RustBuild);
    let dup = plan_event_dispatch(
        EventKind::Commit,
        "OnixResearch/kiln2",
        "rev-a",
        &first.updated_seen,
    )
    .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    assert!(dup.deduplicated);
    assert_eq!(EVENT_DEDUP_RING_CAPACITY, 256);
    let bad_repo = format!("{}alice/kiln2", concat!("/", "home", "/"));
    assert_eq!(
        plan_event_dispatch(EventKind::Webhook, &bad_repo, "HEAD", &[]),
        Err(HotpathError::ForbiddenHostPath)
    );

    // 3. Prolly/CAS GC pure kernel: transitive reachability + retention grace.
    let child = Blake3Hex64::hash_bytes(b"conf-child").to_hex();
    let root = Blake3Hex64::hash_bytes(b"conf-root").to_hex();
    let stale = Blake3Hex64::hash_bytes(b"conf-stale").to_hex();
    let fresh = Blake3Hex64::hash_bytes(b"conf-fresh").to_hex();
    let now = 1_750_000_000u64;
    let plan = plan_prolly_gc(
        &[format!("b3:{root}")],
        &[
            CasBlobEntry {
                hash: root,
                size_bytes: 64,
                modified_secs: now - 86_400 * 30,
                child_hashes: vec![child.clone()],
            },
            CasBlobEntry {
                hash: child,
                size_bytes: 32,
                modified_secs: now - 86_400 * 30,
                child_hashes: Vec::new(),
            },
            CasBlobEntry {
                hash: stale.clone(),
                size_bytes: 128,
                modified_secs: now - 86_400 * 14,
                child_hashes: Vec::new(),
            },
            CasBlobEntry {
                hash: fresh,
                size_bytes: 256,
                modified_secs: now - 86_400,
                child_hashes: Vec::new(),
            },
        ],
        now,
        7,
    );
    assert_eq!(plan.reachable_in_cas.len(), 2);
    assert_eq!(plan.reclaimable_hashes, vec![stale]);
    assert_eq!(plan.retained_by_grace_count, 1);

    // 4. Silicon router pure kernel: heterogeneous routing + fail-closed without accelerator.
    let (cpu_host, gpu_host) = sample_silicon_offers();
    assert_eq!(
        route_silicon_workload(std::slice::from_ref(&cpu_host), SiliconWorkload::VeinEmbed),
        Err(HotpathError::NoSuitableAccelerator("vein-embed"))
    );
    let routed = route_silicon_workload(&[cpu_host, gpu_host], SiliconWorkload::VeinEmbed)
        .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    assert_eq!(routed.selected_host, "aspen3");
    assert_eq!(routed.molten_compute_reserve_argv.len(), 14);
    Ok(())
}

#[test]
fn default_uds_socket_routing_scoped_to_8096() -> Result<(), ConformanceError> {
    let hook = read_repo_file("scripts/kiln2_claim_hook.nu")?;
    let hook_uds_fn = hook
        .split("def kiln2-uds-post")
        .nth(1)
        .and_then(|rest| rest.split("\ndef ").next())
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "scripts/kiln2_claim_hook.nu missing `def kiln2-uds-post`".into(),
            )
        })?;
    assert!(
        hook_uds_fn.contains("\"/run/kiln2/kiln2.sock\""),
        "kiln2-uds-post must reference default /run/kiln2/kiln2.sock"
    );
    assert!(
        hook_uds_fn.contains(":8096"),
        "kiln2-uds-post must gate default /run/kiln2/kiln2.sock auto-binding on :8096"
    );
    assert!(
        !hook_uds_fn.contains("default \"/run/kiln2/kiln2.sock\""),
        "kiln2-uds-post must not unconditionally default KILN2_UDS_SOCKET to /run/kiln2/kiln2.sock"
    );
    let gate_pos = hook_uds_fn.find(":8096").ok_or_else(|| {
        ConformanceError::InvariantViolation("missing :8096 gate in kiln2-uds-post".into())
    })?;
    let sock_pos = hook_uds_fn
        .find("\"/run/kiln2/kiln2.sock\"")
        .ok_or_else(|| {
            ConformanceError::InvariantViolation("missing default sock in kiln2-uds-post".into())
        })?;
    assert!(
        gate_pos < sock_pos,
        "kiln2-uds-post must check :8096 before returning /run/kiln2/kiln2.sock"
    );

    let cli_main = read_repo_file("crates/kiln-cli/src/main.rs")?;
    let uds_assign = cli_main
        .split("st.live_uds_socket =")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/main.rs missing `st.live_uds_socket =` assignment".into(),
            )
        })?;
    assert!(
        uds_assign.contains("\"/run/kiln2/kiln2.sock\""),
        "st.live_uds_socket assignment must reference default /run/kiln2/kiln2.sock"
    );
    assert!(
        uds_assign.contains(":8096"),
        "st.live_uds_socket must scope default /run/kiln2/kiln2.sock auto-binding to :8096"
    );
    assert!(
        uds_assign.contains("filter(") || uds_assign.contains("if "),
        "st.live_uds_socket must conditionally filter endpoint before auto-binding /run/kiln2/kiln2.sock"
    );
    assert!(
        !uds_assign.contains("unwrap_or_else(|| \"/run/kiln2/kiln2.sock\""),
        "st.live_uds_socket must never unconditionally fallback to /run/kiln2/kiln2.sock"
    );
    Ok(())
}

#[test]
fn trace_replay_handles_compute_reserve_and_large_capsules() -> Result<(), ConformanceError> {
    let server_rs = read_repo_file("crates/kiln-cli/src/server.rs")?;
    let replay_fn = server_rs
        .split("fn replay_one_turn(")
        .nth(1)
        .and_then(|rest| rest.split("\n    fn ").next())
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/server.rs missing `fn replay_one_turn(`".into(),
            )
        })?;
    assert!(
        replay_fn.contains("\"compute_reserve\"")
            || replay_fn.contains("TraceTurnKind::ComputeReserve"),
        "replay_one_turn must explicitly handle compute_reserve turns"
    );

    assert!(
        server_rs.contains("MAX_FLEET_HTTP_BYTES"),
        "server.rs must declare MAX_FLEET_HTTP_BYTES"
    );
    let body_max_line = server_rs
        .lines()
        .find(|line| line.contains("body_max") && line.contains("/v1/trace/replay"))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/server.rs must define elevated bounded body_max for /v1/trace/replay"
                    .into(),
            )
        })?;
    assert!(
        body_max_line.contains("saturating_mul("),
        "body_max for /v1/trace/replay must scale MAX_FLEET_HTTP_BYTES via bounded saturating_mul: {body_max_line}"
    );
    assert!(
        server_rs.contains("content_len > body_max"),
        "HTTP reader must enforce bounded content_len > body_max check"
    );
    assert!(
        server_rs.contains("\"/v1/trace/replay\" => return jr(handle_trace_replay(&req))"),
        "server.rs must route /v1/trace/replay to handle_trace_replay"
    );
    Ok(())
}

#[test]
fn wasm_actor_verifier_rejects_empty_stubs() -> Result<(), ConformanceError> {
    let fabric_rs = read_repo_file("crates/kiln-aspen-actors/src/fabric.rs")?;
    let verifier_fn = fabric_rs
        .split("pub fn verify_wasm_actor_component(")
        .nth(1)
        .and_then(|rest| rest.split("\n    pub fn ").next())
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-aspen-actors/src/fabric.rs missing `pub fn verify_wasm_actor_component(`"
                    .into(),
            )
        })?;
    assert!(
        verifier_fn.contains("bytes_len < 128"),
        "verify_wasm_actor_component must enforce bytes_len >= 128"
    );
    assert!(
        verifier_fn.contains("export_count < 2"),
        "verify_wasm_actor_component must enforce export_count >= 2"
    );

    let guest_rs = read_repo_file("crates/kiln-aspen-actors/src/bin/guest.rs")?;
    assert!(
        guest_rs.contains("#![forbid(unsafe_code)]"),
        "crates/kiln-aspen-actors/src/bin/guest.rs must declare #![forbid(unsafe_code)]"
    );
    assert!(
        guest_rs.contains("KilnFabricComponent"),
        "crates/kiln-aspen-actors/src/bin/guest.rs must link real KilnFabricComponent"
    );

    // Behavioral negative-DENY: 8-byte empty Wasm stub MUST be rejected.
    let empty_stub = [0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    assert!(
        kiln_aspen_actors::verify_wasm_actor_component(&empty_stub).is_err(),
        "verify_wasm_actor_component must reject 8-byte empty Wasm stub"
    );

    // Behavioral negative-DENY: >=128-byte Wasm with only 1 export MUST also be rejected.
    let mut one_export_stub = Vec::from(empty_stub);
    // Custom section (id=0, len=120) filled with zeros to exceed 128 bytes.
    one_export_stub.push(0x00);
    one_export_stub.push(120);
    one_export_stub.extend_from_slice(&[0u8; 120]);
    // Export section (id=7, len=5): 1 export named "a" (func 0).
    one_export_stub.extend_from_slice(&[0x07, 0x05, 0x01, 0x01, b'a', 0x00, 0x00]);
    assert!(one_export_stub.len() >= 128);
    assert!(
        kiln_aspen_actors::verify_wasm_actor_component(&one_export_stub).is_err(),
        "verify_wasm_actor_component must reject stub with < 2 exports"
    );
    Ok(())
}

#[test]
fn sovereign_worker_forbids_github_pr_creation() -> Result<(), ConformanceError> {
    use kiln_lattice_compiler::{
        ExecutabilityVerdict, QuarantineReason, evaluate_cairn_executability,
    };

    let worker_rel = "scripts/kiln2_worker_exec.nu";
    let worker_path = workspace_root()?.join(worker_rel);
    assert!(
        worker_path.is_file(),
        "sovereign worker script must exist at {worker_rel}"
    );
    let worker_src = read_repo_file(worker_rel)?;
    assert!(
        !worker_src.contains("^gh "),
        "{worker_rel} must contain ZERO `^gh ` external CLI invocations"
    );
    assert!(
        !worker_src.contains("gh pr"),
        "{worker_rel} must contain ZERO `gh pr` GitHub PR creation calls"
    );
    for required_route in [
        "/v1/train/dispatch-plan",
        "/v1/merge-verdicts",
        "/v1/cas/put",
    ] {
        assert!(
            worker_src.contains(required_route),
            "{worker_rel} must route sovereign delivery through {required_route}"
        );
    }

    // Shift-left pre-flight executability gate MUST fail closed on Nix-only and hosted-runner Cairns.
    let nix_only_tasks = "\
# Tasks
- [ ] Run `nix build .#compiler-lab --no-link` and verify derivation output.
";
    assert_eq!(
        evaluate_cairn_executability(nix_only_tasks, "Package build via flake.nix derivation."),
        ExecutabilityVerdict::Quarantined(QuarantineReason::NixBuildRequired)
    );

    let hosted_runner_tasks = "\
# Tasks
- [ ] Run the package job on both native runners (`ubuntu-24.04` and `macos-15`) in GitHub Actions.
";
    assert_eq!(
        evaluate_cairn_executability(hosted_runner_tasks, "Hosted package job verification."),
        ExecutabilityVerdict::Quarantined(QuarantineReason::ExternalHostedRunnerRequired)
    );

    let clean_rust_tasks = "\
# Tasks
- [ ] Implement bounded pure-core classifier in `src/lib.rs`.
- [ ] Pass `cargo test` and `cargo clippy --all-targets -- -D warnings`.
";
    assert_eq!(
        evaluate_cairn_executability(clean_rust_tasks, "Pure Rust Cairn without Nix or GH CI."),
        ExecutabilityVerdict::Executable { unchecked_tasks: 2 }
    );
    Ok(())
}

fn contains_macro_call(tokens: &str, macro_name: &str) -> bool {
    let needle = format!("{macro_name}!(");
    let mut offset = 0usize;
    while let Some(slice) = tokens.get(offset..) {
        let Some(pos) = slice.find(&needle) else {
            return false;
        };
        let abs = offset.saturating_add(pos);
        let prev_is_ident = abs
            .checked_sub(1)
            .and_then(|i| tokens.as_bytes().get(i))
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if !prev_is_ident {
            return true;
        }
        offset = abs.saturating_add(needle.len());
    }
    false
}

fn scan_tigerstyle_prod_panics(path: &Path, source: &str) -> Vec<String> {
    let unwrap_call = concat!(".un", "wrap(");
    let expect_call = concat!(".ex", "pect(");
    let panic_macro = concat!("pan", "ic");
    let todo_macro = concat!("to", "do");
    let unimpl_macro = concat!("unimplem", "ented");

    let mut hits = Vec::new();
    for line in extract_production_lines(source) {
        let tokens = line.code_tokens_only.as_str();
        for (rule, matched) in [
            (unwrap_call, tokens.contains(unwrap_call)),
            (expect_call, tokens.contains(expect_call)),
            ("panic!(", contains_macro_call(tokens, panic_macro)),
            ("todo!(", contains_macro_call(tokens, todo_macro)),
            ("unimplemented!(", contains_macro_call(tokens, unimpl_macro)),
        ] {
            if matched {
                hits.push(format!(
                    "{}:{}: forbidden `{rule}` in production code",
                    path.display(),
                    line.line_number
                ));
            }
        }
    }
    hits
}

#[test]
fn wave49_tigerstyle_zero_prod_unwrap_expect_panic() -> Result<(), ConformanceError> {
    // Negative-DENY self-test: verify banned constructs in production lines are caught,
    // while identical constructs inside #[cfg(test)] are ignored.
    let synthetic = format!(
        "\
pub fn prod_bad(x: Option<u64>) -> u64 {{
    let a = x{u});
    let b = x{e}\"boom\");
    {p}\"nope\");
    {t});
    {ui});
    a + b
}}
#[cfg(test)]
mod tests {{
    fn allowed_in_tests(x: Option<u64>) -> u64 {{
        let a = x{u});
        let b = x{e}\"ok\");
        if a == 0 {{ {p}\"ok\"); }}
        if b == 0 {{ {t}); }}
        if a == b {{ {ui}); }}
        a
    }}
}}
",
        u = concat!(".un", "wrap("),
        e = concat!(".ex", "pect("),
        p = concat!("pan", "ic!("),
        t = concat!("to", "do!("),
        ui = concat!("unimplem", "ented!("),
    );
    let synth_hits = scan_tigerstyle_prod_panics(Path::new("synthetic_tigerstyle.rs"), &synthetic);
    assert_eq!(
        synth_hits.len(),
        5,
        "expected synthetic TigerStyle scanner to catch all 5 prod panic forms: {synth_hits:?}"
    );

    let root = workspace_root()?;
    let files = collect_production_rust_files(&root)?;
    assert!(
        !files.is_empty(),
        "expected workspace production Rust files"
    );

    let mut violations = Vec::new();
    for file in files {
        if file.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
            continue;
        }
        let src = fs::read_to_string(&file).map_err(|err| ConformanceError::Io {
            path: file.clone(),
            message: err.to_string(),
        })?;
        violations.extend(scan_tigerstyle_prod_panics(&file, &src));
    }
    assert!(
        violations.is_empty(),
        "TigerStyle violation: non-test production Rust must contain ZERO .unwrap(/expect(/panic!(/todo!(/unimplemented!(: {violations:?}"
    );
    Ok(())
}

#[test]
fn wave49_lockfree_telemetry_and_ten_otel_stages() -> Result<(), ConformanceError> {
    let telemetry_rs = read_repo_file("crates/kiln-cli/src/telemetry.rs")?;
    let prod_lines = extract_production_lines(&telemetry_rs);
    let prod_tokens: String = prod_lines
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let prod_code: String = prod_lines
        .iter()
        .map(|l| l.code_no_comments.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        !telemetry_rs.contains("std::sync::Mutex")
            && !telemetry_rs.contains("tokio::sync::Mutex")
            && !prod_tokens.contains("Mutex"),
        "crates/kiln-cli/src/telemetry.rs must be 100% lock-free with ZERO Mutex"
    );

    let stage_enum_body = prod_tokens
        .split("enum ComponentStage")
        .nth(1)
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/telemetry.rs missing `enum ComponentStage { ... }`".into(),
            )
        })?;

    let expected_stages = [
        "HttpParse",
        "AuthCheck",
        "ActorQueue",
        "StateApply",
        "ProllySync",
        "RedbCommit",
        "IrohReplicate",
        "CasLocalIo",
        "MantleCasHttp",
        "TotalRequest",
    ];
    let mut last_pos = 0usize;
    for variant in expected_stages {
        let Some(rel_pos) = stage_enum_body
            .get(last_pos..)
            .and_then(|s| s.find(variant))
        else {
            return Err(ConformanceError::InvariantViolation(format!(
                "ComponentStage missing or out-of-order variant `{variant}` in: {stage_enum_body}"
            )));
        };
        last_pos = last_pos
            .saturating_add(rel_pos)
            .saturating_add(variant.len());
    }

    assert!(
        prod_code.contains("\"bottleneck_summary\""),
        "crates/kiln-cli/src/telemetry.rs must emit `bottleneck_summary` in snapshot_json"
    );
    Ok(())
}

#[test]
fn wave49_typed_trace_turn_kind_and_write_authority_mode() -> Result<(), ConformanceError> {
    let server_rs = read_repo_file("crates/kiln-cli/src/server.rs")?;
    let prod_lines = extract_production_lines(&server_rs);
    let prod_tokens: String = prod_lines
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        prod_tokens.contains("enum TraceTurnKind"),
        "crates/kiln-cli/src/server.rs must define `enum TraceTurnKind`"
    );

    let trace_rec_body = prod_tokens
        .split("pub TraceTurnRecord")
        .nth(1)
        .or_else(|| prod_tokens.split("struct TraceTurnRecord").nth(1))
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/server.rs missing `TraceTurnRecord { ... }` definition".into(),
            )
        })?;
    assert!(
        trace_rec_body.contains("pub kind: TraceTurnKind"),
        "TraceTurnRecord must use `pub kind: TraceTurnKind`, found: {trace_rec_body}"
    );
    assert!(
        !trace_rec_body.contains("pub kind: String"),
        "TraceTurnRecord must NOT use untyped `pub kind: String`"
    );

    assert!(
        prod_tokens.contains("enum WriteAuthorityMode"),
        "crates/kiln-cli/src/server.rs must define `enum WriteAuthorityMode`"
    );
    Ok(())
}

fn contains_standalone_token(tokens: &str, needle: &str, forbid_preceding: Option<&str>) -> bool {
    let mut offset = 0usize;
    while let Some(slice) = tokens.get(offset..) {
        let Some(pos) = slice.find(needle) else {
            return false;
        };
        let abs = offset.saturating_add(pos);
        let prev_is_ident = abs
            .checked_sub(1)
            .and_then(|i| tokens.as_bytes().get(i))
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        let next_is_ident = tokens
            .as_bytes()
            .get(abs.saturating_add(needle.len()))
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        let allowed_prefix = forbid_preceding.is_some_and(|prefix| {
            tokens
                .get(..abs)
                .is_some_and(|before| before.ends_with(prefix))
        });
        if !prev_is_ident && !next_is_ident && !allowed_prefix {
            return true;
        }
        offset = abs.saturating_add(needle.len());
    }
    false
}

fn scan_kiln_cli_forbidden_locks(path: &Path, source: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in extract_production_lines(source) {
        let tokens = line.code_tokens_only.as_str();
        for (rule, matched) in [
            (
                "StdMutex",
                contains_standalone_token(tokens, "StdMutex", None),
            ),
            (
                "StdRwLock",
                contains_standalone_token(tokens, "StdRwLock", None),
            ),
            (
                "std::sync::Mutex",
                contains_standalone_token(tokens, "std::sync::Mutex", None),
            ),
            (
                "std::sync::RwLock",
                contains_standalone_token(tokens, "std::sync::RwLock", None),
            ),
            (
                "Mutex::new",
                contains_standalone_token(tokens, "Mutex::new", None),
            ),
            (
                "RwLock::new",
                contains_standalone_token(tokens, "RwLock::new", Some("tokio::sync::")),
            ),
            (
                "tokio::sync::Mutex",
                contains_standalone_token(tokens, "tokio::sync::Mutex", None),
            ),
        ] {
            if matched {
                hits.push(format!(
                    "{}:{}: forbidden blocking or async Mutex lock `{rule}` in kiln-cli production code",
                    path.display(),
                    line.line_number
                ));
            }
        }
    }
    hits
}

fn collect_rs_files_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ConformanceError> {
    let entries = fs::read_dir(dir).map_err(|err| ConformanceError::Io {
        path: dir.to_path_buf(),
        message: err.to_string(),
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|err| ConformanceError::Io {
            path: dir.to_path_buf(),
            message: err.to_string(),
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_under(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    out.sort();
    Ok(())
}

#[test]
fn wave50_zero_std_mutex_and_rwlock_in_kiln_cli_prod() -> Result<(), ConformanceError> {
    // Negative-DENY self-test: verify all 7 banned lock forms are rejected in prod lines,
    // while tokio::sync::RwLock / AsyncRwLock and #[cfg(test)] locks remain permitted.
    let synthetic = "\
use tokio::sync::RwLock as AsyncRwLock;
pub fn allowed_async_rwlock() {
    let _a = AsyncRwLock::new(1u64);
    let _b = tokio::sync::RwLock::new(2u64);
}
pub fn bad_locks() {
    let _c = StdMutex::new(1u64);
    let _d = StdRwLock::new(1u64);
    let _e = std::sync::Mutex::new(1u64);
    let _f = std::sync::RwLock::new(1u64);
    let _g = Mutex::new(1u64);
    let _h = RwLock::new(1u64);
    let _i = tokio::sync::Mutex::new(1u64);
}
#[cfg(test)]
mod tests {
    fn ok_in_tests() {
        let _x = std::sync::Mutex::new(0u64);
        let _y = StdRwLock::new(0u64);
    }
}
";
    let synth_hits = scan_kiln_cli_forbidden_locks(Path::new("synthetic_locks.rs"), synthetic);
    for expected_rule in [
        "StdMutex",
        "StdRwLock",
        "std::sync::Mutex",
        "std::sync::RwLock",
        "Mutex::new",
        "RwLock::new",
        "tokio::sync::Mutex",
    ] {
        assert!(
            synth_hits.iter().any(|h| h.contains(expected_rule)),
            "expected synthetic lock scanner to catch `{expected_rule}`, got: {synth_hits:?}"
        );
    }
    assert!(
        synth_hits
            .iter()
            .all(|h| !h.contains("synthetic_locks.rs:3:") && !h.contains("synthetic_locks.rs:4:")),
        "AsyncRwLock::new and tokio::sync::RwLock::new must be allowed: {synth_hits:?}"
    );
    assert!(
        synth_hits.iter().all(|h| !h.contains("synthetic_locks.rs:18:")
            && !h.contains("synthetic_locks.rs:19:")),
        "#[cfg(test)] locks must be ignored by prod scanner: {synth_hits:?}"
    );

    let root = workspace_root()?;
    let cli_src = root.join("crates/kiln-cli/src");
    let mut files = Vec::new();
    collect_rs_files_under(&cli_src, &mut files)?;
    assert!(
        !files.is_empty(),
        "expected Rust source files under {}",
        cli_src.display()
    );

    let mut violations = Vec::new();
    for file in files {
        if file.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
            continue;
        }
        let src = fs::read_to_string(&file).map_err(|err| ConformanceError::Io {
            path: file.clone(),
            message: err.to_string(),
        })?;
        violations.extend(scan_kiln_cli_forbidden_locks(&file, &src));
    }
    assert!(
        violations.is_empty(),
        "Wave 50 zero-lock violation in crates/kiln-cli/src production code: {violations:?}"
    );
    Ok(())
}

#[test]
fn wave50_twelve_otel_stages_and_per_partition_cache() -> Result<(), ConformanceError> {
    let telemetry_rs = read_repo_file("crates/kiln-cli/src/telemetry.rs")?;
    let telemetry_lines = extract_production_lines(&telemetry_rs);
    let telemetry_tokens: String = telemetry_lines
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let stage_enum_body = telemetry_tokens
        .split("enum ComponentStage")
        .nth(1)
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/telemetry.rs missing `enum ComponentStage { ... }`".into(),
            )
        })?;

    let expected_twelve = [
        "HttpParse",
        "AuthCheck",
        "ActorQueue",
        "StateApply",
        "ProllySync",
        "RedbCommit",
        "IrohReplicate",
        "FollowerRedbCommit",
        "QuicRtt",
        "CasLocalIo",
        "MantleCasHttp",
        "TotalRequest",
    ];
    let mut last_pos = 0usize;
    for variant in expected_twelve {
        let Some(rel_pos) = stage_enum_body
            .get(last_pos..)
            .and_then(|s| s.find(variant))
        else {
            return Err(ConformanceError::InvariantViolation(format!(
                "ComponentStage missing or out-of-order Wave 50 variant `{variant}` in: {stage_enum_body}"
            )));
        };
        last_pos = last_pos
            .saturating_add(rel_pos)
            .saturating_add(variant.len());
    }

    let server_rs = read_repo_file("crates/kiln-cli/src/server.rs")?;
    let server_lines = extract_production_lines(&server_rs);
    let server_tokens: String = server_lines
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let server_code: String = server_lines
        .iter()
        .map(|l| l.code_no_comments.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let cache_part_body = server_tokens
        .split("enum CachePartition")
        .nth(1)
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/server.rs missing `enum CachePartition { ... }`".into(),
            )
        })?;
    for variant in ["Claims", "Projects", "Changes", "ImmutableCas", "Global"] {
        assert!(
            cache_part_body.contains(variant),
            "CachePartition missing variant `{variant}` in: {cache_part_body}"
        );
    }
    assert!(
        server_code.contains("read_cache_partitions"),
        "crates/kiln-cli/src/server.rs must expose `read_cache_partitions` in /v1/metrics"
    );
    Ok(())
}

#[test]
fn wave50_typed_drain_receipt_and_change_tier_route() -> Result<(), ConformanceError> {
    // Compile-time type proof: DrainFsmState and DrainDecision are real exported enums.
    let fsm_state: kiln_aspen_actors::DrainFsmState =
        kiln_aspen_actors::DrainFsmState::Uninitialized;
    let drain_decision: kiln_aspen_actors::DrainDecision =
        kiln_aspen_actors::DrainDecision::Pending;
    assert_eq!(fsm_state, "uninitialized");
    assert_eq!(drain_decision, "pending");

    let authority_rs = read_repo_file("crates/kiln-aspen-actors/src/authority.rs")?;
    let auth_tokens: String = extract_production_lines(&authority_rs)
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        auth_tokens.contains("enum DrainFsmState")
            || auth_tokens.contains("copy_enum! { pub DrainFsmState"),
        "crates/kiln-aspen-actors/src/authority.rs must define `DrainFsmState` enum"
    );
    assert!(
        auth_tokens.contains("enum DrainDecision")
            || auth_tokens.contains("copy_enum! { pub DrainDecision"),
        "crates/kiln-aspen-actors/src/authority.rs must define `DrainDecision` enum"
    );
    let drain_rec_body = auth_tokens
        .split("pub ServiceFsmDrainReceipt")
        .nth(1)
        .or_else(|| auth_tokens.split("struct ServiceFsmDrainReceipt").nth(1))
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-aspen-actors/src/authority.rs missing `ServiceFsmDrainReceipt { ... }`"
                    .into(),
            )
        })?;
    assert!(
        drain_rec_body.contains("pub fsm_state: DrainFsmState"),
        "ServiceFsmDrainReceipt must use `pub fsm_state: DrainFsmState`, found: {drain_rec_body}"
    );
    assert!(
        drain_rec_body.contains("pub decision: DrainDecision"),
        "ServiceFsmDrainReceipt must use `pub decision: DrainDecision`, found: {drain_rec_body}"
    );
    assert!(
        !drain_rec_body.contains("pub fsm_state: String")
            && !drain_rec_body.contains("pub decision: String"),
        "ServiceFsmDrainReceipt must NOT use untyped `String` for fsm_state or decision"
    );

    let server_rs = read_repo_file("crates/kiln-cli/src/server.rs")?;
    let server_tokens: String = extract_production_lines(&server_rs)
        .iter()
        .map(|l| l.code_tokens_only.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(
        server_tokens.contains("enum ChangeTier"),
        "crates/kiln-cli/src/server.rs must define `enum ChangeTier`"
    );
    assert!(
        server_tokens.contains("enum ChangeRouteKind"),
        "crates/kiln-cli/src/server.rs must define `enum ChangeRouteKind`"
    );
    let change_rec_body = server_tokens
        .split("pub ChangeRequestRecord")
        .nth(1)
        .or_else(|| server_tokens.split("struct ChangeRequestRecord").nth(1))
        .and_then(|rest| rest.split_once('{').map(|(_, b)| b))
        .and_then(|rest| rest.split_once('}').map(|(b, _)| b))
        .ok_or_else(|| {
            ConformanceError::InvariantViolation(
                "crates/kiln-cli/src/server.rs missing `ChangeRequestRecord { ... }`".into(),
            )
        })?;
    assert!(
        change_rec_body.contains("pub tier: ChangeTier"),
        "ChangeRequestRecord must use `pub tier: ChangeTier`, found: {change_rec_body}"
    );
    assert!(
        change_rec_body.contains("pub route_kind: ChangeRouteKind"),
        "ChangeRequestRecord must use `pub route_kind: ChangeRouteKind`, found: {change_rec_body}"
    );
    assert!(
        !change_rec_body.contains("pub tier: String")
            && !change_rec_body.contains("pub route_kind: String"),
        "ChangeRequestRecord must NOT use untyped `String` for tier or route_kind"
    );
    Ok(())
}
