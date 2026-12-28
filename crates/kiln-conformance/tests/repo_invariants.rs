#![forbid(unsafe_code)]

//! Day-0 repository architectural invariant ratchets, supply-chain ceilings,
//! and anti-theater negative-DENY self-tests for `OnixResearch/kiln2`.

use std::fs;
use std::path::{Path, PathBuf};

use kiln_conformance::{
    ConformanceError, MAX_PROD_RUST_LOC, MAX_WORKSPACE_CRATES, audit_workspace,
    check_deny_toml_zero_ignores, collect_production_rust_files, count_workspace_production_loc,
    discover_workspace_root, find_forbidden_crates_in_lockfile, find_forbidden_crates_in_manifest,
    find_forbidden_script_files, find_lean_proof_holes, parse_workspace_members,
    scan_production_rust_hygiene, verify_cockpit_gui_dto_contract,
    verify_dylint_and_clippy_configs, verify_repo_scaffolding, verify_vermilion_lean_proofs,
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
