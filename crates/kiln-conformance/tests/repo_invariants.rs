#![forbid(unsafe_code)]

//! Day-0 repository architectural invariant ratchets, supply-chain ceilings,
//! and anti-theater negative-DENY self-tests for `OnixResearch/kiln2`.

use std::fs;
use std::path::{Path, PathBuf};

use kiln_conformance::{
    ConformanceError, MAX_PROD_RUST_LOC, MAX_WORKSPACE_CRATES, audit_workspace,
    check_aspen_ncl_invariants, check_deny_toml_crypto_bans, check_deny_toml_zero_ignores,
    check_mantle_ncl_invariants, collect_production_rust_files, count_workspace_production_loc,
    discover_workspace_root, find_forbidden_crates_in_lockfile, find_forbidden_crates_in_manifest,
    find_forbidden_nix_files, find_forbidden_script_files, find_forbidden_shell_glue_in_workflow,
    find_lean_proof_holes, find_placeholder_digests_in_workflow, find_ssh_urls_in_lockfile,
    parse_workspace_members, scan_production_rust_hygiene, verify_aspen_native_manifest,
    verify_bao_cas_and_cairn_native, verify_cairn_only_self_build, verify_cockpit_gui_dto_contract,
    verify_deny_toml_crypto_bans, verify_dylint_and_clippy_configs,
    verify_kamacite_mneme_and_rsi_native, verify_lattice_native_workflows,
    verify_mantle_native_manifest, verify_ouroboros_workflows, verify_repo_scaffolding,
    verify_vermilion_lean_proofs,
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
    let clean = "\
# comment mentioning b3:1111111111111111111111111111111111111111111111111111111111111111 is ignored
let contracts = import \"./ouroboros-contracts.ncl\" in
{
  configs = [
    \"nu scripts/cairn_self_build.nu live-gate cairn-build-gate\",
    \"kiln2 cas-plan --bao-root b3:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\",
  ],
}
";
    assert!(find_placeholder_digests_in_workflow(clean).is_empty());

    let dirty_b3 = format!(
        "\"kiln2 cas-plan --bao-root b3:{}\"\n\"kiln2 rsi-gate --holdout blake3:{}\"",
        "1".repeat(64),
        "f".repeat(64),
    );
    assert_eq!(
        find_placeholder_digests_in_workflow(&dirty_b3),
        vec![(1, "1111111111111111"), (2, "ffffffffffffffff")]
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
