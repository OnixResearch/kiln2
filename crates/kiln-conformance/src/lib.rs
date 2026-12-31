#![forbid(unsafe_code)]

//! Day-0 architectural invariant ratchets, supply-chain ceilings, anti-theater guards,
//! and shadow-parity conformance helpers for `OnixResearch/kiln2`.
//!
//! All workspace discovery in non-test code is performed strictly at runtime via
//! [`discover_workspace_root`] or [`discover_workspace_root_from_cwd`]; compile-time
//! `CARGO_MANIFEST_DIR` lookups are forbidden outside `#[cfg(test)]` and integration tests.

pub mod anti_theater;
mod hygiene;
mod manifests;
mod pqc_and_cohort;
pub mod qualification;
mod rust_lexer;
mod supply_chain;
mod types;
mod workflows;
pub mod world_playback;

use std::path::Path;

pub use anti_theater::*;
pub use hygiene::{BUG_CLASS_CLIPPY_LINTS, MAX_PROD_RUST_LOC, scan_production_rust_hygiene};
pub use manifests::{
    FORBIDDEN_REPO_FILES, REQUIRED_ARCHITECTURE_MNEME, REQUIRED_ARCHITECTURE_MNEME_SCOPE,
    REQUIRED_ASPEN_CRATES, REQUIRED_ASPEN_PARTITIONS, REQUIRED_ASPEN_TOP_LEVEL_ASSIGNMENTS,
    REQUIRED_BAO_CAS_CAIRN_MANTLE_ASSIGNMENTS, REQUIRED_COCKPIT_CONTRACT_FILES,
    REQUIRED_KAMACITE_MNEME_RSI_MANTLE_ASSIGNMENTS, REQUIRED_MANTLE_TOP_LEVEL_ASSIGNMENTS,
    REQUIRED_REPO_DIRS, REQUIRED_REPO_FILES, REQUIRED_RISING_TIDE_MANDATE_ASSIGNMENTS,
    REQUIRED_VERMILION_PROOFS, check_architecture_mneme_invariants, check_aspen_ncl_invariants,
    check_bao_cas_and_cairn_mantle_invariants, check_deny_toml_crypto_bans,
    check_kamacite_mneme_rsi_mantle_invariants, check_mantle_ncl_invariants, find_lean_proof_holes,
    verify_aspen_native_manifest, verify_cockpit_gui_dto_contract, verify_deny_toml_crypto_bans,
    verify_mantle_native_manifest, verify_repo_scaffolding, verify_vermilion_lean_proofs,
};
pub use pqc_and_cohort::{
    COHORT_PINS_SCHEMA, CohortPinsManifest, CohortSiblingPin, CohortVcsPins,
    check_cohort_pins_parity, check_pqc_signature_manifest_invariants,
    check_pqc_transport_manifest_invariants, parse_workspace_sibling_crates,
    verify_cohort_pins_parity, verify_pqc_crypto_agility_invariants,
};
pub use qualification::*;
pub use rust_lexer::{
    collect_production_rust_files, count_production_loc, count_workspace_production_loc,
    extract_production_lines,
};
pub use supply_chain::{
    FORBIDDEN_CRATES, FORBIDDEN_NIX_FILES, MAX_WORKSPACE_CRATES, PURE_CORE_CRATES, SKIP_WALK_DIRS,
    check_deny_toml_zero_ignores, discover_workspace_root, discover_workspace_root_from_cwd,
    find_forbidden_crates_in_lockfile, find_forbidden_crates_in_manifest, find_forbidden_nix_files,
    find_forbidden_script_files, find_ssh_urls_in_lockfile, parse_workspace_members,
    verify_dylint_and_clippy_configs,
};
pub use types::{CodeHygieneViolation, ConformanceError, ProductionLine, WorkspaceAuditReport};
pub use workflows::{
    REQUIRED_BAO_CAS_WORKFLOW, REQUIRED_CAIRN_SPECS, REQUIRED_LATTICE_CRATES,
    REQUIRED_OUROBOROS_WORKFLOWS, REQUIRED_RSI_CAMPAIGN_WORKFLOW, REQUIRED_RSI_TCB_FILE,
    check_cairn_spec_invariants, find_forbidden_shell_glue_in_workflow,
    find_placeholder_digests_in_workflow, verify_bao_cas_and_cairn_native,
    verify_cairn_only_self_build, verify_kamacite_mneme_and_rsi_native,
    verify_lattice_native_workflows, verify_ouroboros_workflows,
};
pub use world_playback::*;

use rust_lexer::is_conformance_harness_file;
use types::read_text;

/// Run the full Day-0 workspace architectural invariant audit against `root`.
pub fn audit_workspace(root: &Path) -> Result<WorkspaceAuditReport, ConformanceError> {
    let workspace_crate_count = audit_supply_chain(root)?;
    let (production_rust_files, production_rust_loc) = audit_production_rust(root)?;
    audit_manifests_and_workflows(root)?;
    verify_anti_theater_fixtures_and_crates(root)?;

    Ok(WorkspaceAuditReport {
        workspace_crate_count,
        production_rust_files,
        production_rust_loc,
    })
}

fn audit_supply_chain(root: &Path) -> Result<usize, ConformanceError> {
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let members = parse_workspace_members(&cargo_toml)?;
    if members.len() > MAX_WORKSPACE_CRATES {
        return Err(ConformanceError::InvariantViolation(format!(
            "workspace crate count {} exceeds hard ceiling {MAX_WORKSPACE_CRATES}",
            members.len()
        )));
    }

    let cargo_lock = read_text(&root.join("Cargo.lock"))?;
    let bad_lock = find_forbidden_crates_in_lockfile(&cargo_lock);
    if !bad_lock.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "forbidden crates found in Cargo.lock: {}",
            bad_lock.join(", ")
        )));
    }
    let ssh_urls = find_ssh_urls_in_lockfile(&cargo_lock);
    if !ssh_urls.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "forbidden ssh:// URLs found in Cargo.lock: {}",
            ssh_urls.join(", ")
        )));
    }
    let bad_manifest = find_forbidden_crates_in_manifest(&cargo_toml);
    if !bad_manifest.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "forbidden crates found in root Cargo.toml: {}",
            bad_manifest.join(", ")
        )));
    }

    let deny_toml = read_text(&root.join("deny.toml"))?;
    check_deny_toml_zero_ignores(&deny_toml)?;

    let bad_scripts = find_forbidden_script_files(root)?;
    if !bad_scripts.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "forbidden .py/.sh files found: {bad_scripts:?}"
        )));
    }

    let bad_nix_files = find_forbidden_nix_files(root)?;
    if !bad_nix_files.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "forbidden Nix flake files found: {bad_nix_files:?}"
        )));
    }

    Ok(members.len())
}

fn audit_production_rust(root: &Path) -> Result<(usize, usize), ConformanceError> {
    let prod_files = collect_production_rust_files(root)?;
    let mut total_loc = 0usize;
    let mut violations = Vec::new();
    for file in &prod_files {
        let src = read_text(file)?;
        if !is_conformance_harness_file(root, file) {
            total_loc = total_loc.saturating_add(count_production_loc(&src));
        }
        violations.extend(scan_production_rust_hygiene(file, &src));
    }

    if total_loc > MAX_PROD_RUST_LOC {
        return Err(ConformanceError::InvariantViolation(format!(
            "production Rust LOC {total_loc} exceeds hard ceiling {MAX_PROD_RUST_LOC}"
        )));
    }

    if let Some(first) = violations.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{} production Rust hygiene violation(s); first: {first}",
            violations.len()
        )));
    }

    Ok((prod_files.len(), total_loc))
}

fn audit_manifests_and_workflows(root: &Path) -> Result<(), ConformanceError> {
    verify_dylint_and_clippy_configs(root)?;
    verify_deny_toml_crypto_bans(root)?;
    verify_cohort_pins_parity(root)?;
    verify_pqc_crypto_agility_invariants(root)?;
    verify_cockpit_gui_dto_contract(root)?;
    verify_vermilion_lean_proofs(root)?;
    verify_mantle_native_manifest(root)?;
    verify_aspen_native_manifest(root)?;
    verify_lattice_native_workflows(root)?;
    verify_ouroboros_workflows(root)?;
    verify_bao_cas_and_cairn_native(root)?;
    verify_kamacite_mneme_and_rsi_native(root)?;
    verify_cairn_only_self_build(root)?;
    verify_repo_scaffolding(root)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn runtime_workspace_discovery_finds_repo_root() -> Result<(), ConformanceError> {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = discover_workspace_root(manifest_dir)?;
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("crates/kiln-conformance/Cargo.toml").is_file());
        Ok(())
    }

    #[test]
    fn production_line_extractor_strips_cfg_test_blocks_accurately() {
        let sample = "\
pub fn prod_a() -> usize { 1 }
#[cfg(test)]
mod tests {
    fn ignored_with_braces() {
        let s = \"}\";
        let _ = s;
    }
}
pub fn prod_b() -> usize { 2 }
#[cfg(test)]
mod external_tests;
pub fn prod_c() -> usize { 3 }
";
        let prod = extract_production_lines(sample);
        assert_eq!(prod.len(), 3);
        let texts: Vec<&str> = prod.iter().map(|l| l.raw.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "pub fn prod_a() -> usize { 1 }",
                "pub fn prod_b() -> usize { 2 }",
                "pub fn prod_c() -> usize { 3 }",
            ]
        );
    }

    #[test]
    fn hygiene_scanner_catches_all_banned_constructs_and_ignores_cfg_test() {
        let unsafe_line = concat!("pub fn bad() { ", "un", "safe {} }");
        let unix_line = concat!("use ", "std::os", "::unix::fs::PermissionsExt;");
        let split_line = concat!("let _ = s", ".split_", "at(1);");
        let env_line = concat!("let _ = env!(", "\"CARGO_MANIFEST", "_DIR\");");
        let allow_line = concat!("#[", "allow(", "clippy::", "unwrap_used)]");

        let sample = format!(
            "\
#![forbid(unsafe_code)]
// comment mentioning {unsafe_kw} is ignored
{unsafe_line}
{unix_line}
{split_line}
{env_line}
{allow_line}
pub fn ok() -> usize {{ 42 }}
#[cfg(test)]
mod tests {{
    fn test_only() {{
        {env_line}
        {split_line}
    }}
}}
",
            unsafe_kw = concat!("un", "safe"),
        );

        let findings = scan_production_rust_hygiene(Path::new("synthetic.rs"), &sample);
        let rules: BTreeSet<&'static str> = findings.iter().map(|v| v.rule).collect();
        assert_eq!(findings.len(), 5);
        assert!(rules.contains("zero_unsafe_keyword"));
        assert!(rules.contains("zero_std_os_unix"));
        assert!(rules.contains("zero_split_at"));
        assert!(rules.contains("zero_cargo_manifest_dir_env"));
        assert!(rules.contains("zero_bug_class_allow"));
    }

    #[test]
    fn lean_hole_scanner_rejects_sorry_and_axiom_while_ignoring_comments() {
        let clean = "\
/- comment mentioning sorry and axiom -/
-- another sorry comment
theorem ok : True := by trivial
";
        assert!(find_lean_proof_holes(clean).is_empty());

        let dirty = "\
axiom bad_ax : False
theorem hole : False := by sorry
";
        let holes = find_lean_proof_holes(dirty);
        assert_eq!(holes, vec![(1, "axiom"), (2, "sorry")]);
    }

    #[test]
    fn mantle_ncl_and_ssh_lockfile_scanners_enforce_fail_closed_invariants() {
        let valid_mantle = "\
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
        assert!(check_mantle_ncl_invariants(valid_mantle).is_ok());

        let tampered_nix =
            valid_mantle.replace("nix_invocations_allowed = 0", "nix_invocations_allowed = 1");
        assert!(check_mantle_ncl_invariants(&tampered_nix).is_err());

        let tampered_rt = valid_mantle.replace(
            "forbid_cross_class_substitution = true",
            "forbid_cross_class_substitution = false",
        );
        assert!(check_mantle_ncl_invariants(&tampered_rt).is_err());

        let ssh_lock = "[[package]]\nsource = \"git+ssh://git@example.invalid/repo.git#abc\"\n";
        assert_eq!(find_ssh_urls_in_lockfile(ssh_lock).len(), 1);
        assert!(
            find_ssh_urls_in_lockfile(
                "source = \"registry+https://github.com/rust-lang/crates.io-index\""
            )
            .is_empty()
        );
    }

    #[test]
    fn ouroboros_workflow_shell_glue_scanner_fails_closed() {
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

        let dirty = "\
#!/bin/sh
prelude.shell_cfg 1 60 \"bash -c 'echo bad'\"
prelude.shell_cfg 2 60 \"python3 heal.py\"
";
        let hits = find_forbidden_shell_glue_in_workflow(dirty);
        assert_eq!(hits, vec![(1, "#!/bin/sh"), (2, "bash"), (3, "python3")]);
    }
}
