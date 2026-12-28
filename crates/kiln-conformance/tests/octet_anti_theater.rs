#![forbid(unsafe_code)]

//! Octet anti-theater Bans 1-4 verification suite for `OnixResearch/kiln2`.
//!
//! Replaces the legacy Nushell anti-theater scanner (`checks/octet-anti-theater/check.nu`)
//! with deterministic, type-checked Rust enforcement over fixtures, all 7 shipped crates,
//! and `.cairn/quality-ratchet.json` zero-ceiling scopes.

use std::path::{Path, PathBuf};

use kiln_conformance::{
    ANTI_THEATER_FIXTURES_DIR, BAN1_RULE_ID, BAN2_RULE_ID, BAN3_RULE_ID, BAN4_RULE_ID,
    ConformanceError, SHIPPED_CRATE_SRC_DIRS, discover_workspace_root, load_allowlist_ratchet,
    scan_anti_theater_file, scan_anti_theater_source, scan_shipped_crates_anti_theater,
    verify_anti_theater_fixtures_and_crates, verify_quality_ratchet_zero_ceilings,
};

fn workspace_root() -> Result<PathBuf, ConformanceError> {
    discover_workspace_root(Path::new(env!("CARGO_MANIFEST_DIR")))
}

fn assert_negative_fixture(
    fixture_name: &str,
    expected_rule: &str,
    min_findings: usize,
) -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let ratchet = load_allowlist_ratchet(&root)?;
    let fixture_path = root.join(ANTI_THEATER_FIXTURES_DIR).join(fixture_name);
    let findings =
        scan_anti_theater_file(&root, &fixture_path, &ratchet.audited_capability_allowlist)?;
    assert!(
        findings.len() >= min_findings,
        "negative fixture `{fixture_name}` expected at least {min_findings} finding(s), got: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.rule_id == expected_rule),
        "negative fixture `{fixture_name}` did not emit expected rule `{expected_rule}`; got: {findings:?}"
    );
    Ok(())
}

#[test]
fn negative_fixture_ban1_self_hash_fails_closed() -> Result<(), ConformanceError> {
    assert_negative_fixture("negative_ban1_self_hash.rs", BAN1_RULE_ID, 1)
}

#[test]
fn negative_fixture_ban2_self_referential_pubkey_fails_closed() -> Result<(), ConformanceError> {
    assert_negative_fixture("negative_ban2_self_referential_pubkey.rs", BAN2_RULE_ID, 1)
}

#[test]
fn negative_fixture_ban3_regalloc_unwrap_or_zero_fails_closed() -> Result<(), ConformanceError> {
    assert_negative_fixture("negative_ban3_regalloc_unwrap_or_zero.rs", BAN3_RULE_ID, 1)
}

#[test]
fn negative_fixture_ban4_raw_fs_and_command_arg_fails_closed() -> Result<(), ConformanceError> {
    assert_negative_fixture("negative_ban4_raw_fs_and_command_arg.rs", BAN4_RULE_ID, 2)
}

#[test]
fn positive_clean_fixture_emits_zero_violations() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let ratchet = load_allowlist_ratchet(&root)?;
    let fixture_path = root
        .join(ANTI_THEATER_FIXTURES_DIR)
        .join("positive_clean.rs");
    let findings =
        scan_anti_theater_file(&root, &fixture_path, &ratchet.audited_capability_allowlist)?;
    assert!(
        findings.is_empty(),
        "positive_clean.rs emitted unexpected violation(s): {findings:?}"
    );
    Ok(())
}

#[test]
fn all_seven_shipped_kiln2_crates_emit_zero_violations() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let ratchet = load_allowlist_ratchet(&root)?;
    assert_eq!(SHIPPED_CRATE_SRC_DIRS.len(), 7);
    let report = scan_shipped_crates_anti_theater(&root, &ratchet.audited_capability_allowlist)?;
    assert!(
        report.scanned_files > 0,
        "expected production Rust files across the 7 shipped kiln2 crates"
    );
    assert!(
        report.findings.is_empty(),
        "shipped kiln2 crates violated anti-theater bans: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn quality_ratchet_enforces_zero_bug_class_allow_ceilings() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    let ratchet = load_allowlist_ratchet(&root)?;
    verify_quality_ratchet_zero_ceilings(&root, &ratchet)
}

#[test]
fn full_anti_theater_verification_passes() -> Result<(), ConformanceError> {
    let root = workspace_root()?;
    verify_anti_theater_fixtures_and_crates(&root)
}

#[test]
fn synthetic_multiline_ban1_and_method_ban2_and_cfg_test_skip() {
    let allowlist = vec!["crates/kiln-domain/".to_string()];

    let ban1_multiline = "\
pub fn bad_binding(payload: &[u8]) -> bool {
    let expected_digest = Blake3Hex64::hash_bytes(payload);
    validate_artifact(payload, expected_digest)
}
";
    let hits = scan_anti_theater_source("crates/kiln-cli/src/x.rs", ban1_multiline, &allowlist);
    assert!(hits.iter().any(|f| f.rule_id == BAN1_RULE_ID));

    let ban2_method = "\
pub fn bad_method(env: &UntrustedEnvelope) -> bool {
    env.verifying_key.verify_strict(&env.body, &env.sig).is_ok()
}
";
    let hits = scan_anti_theater_source("crates/kiln-cli/src/x.rs", ban2_method, &allowlist);
    assert!(hits.iter().any(|f| f.rule_id == BAN2_RULE_ID));

    let ban3_compiler_path = "\
pub fn bad_compiler_lookup(map: &BTreeMap<u32, u32>, k: u32) -> u32 {
    map.get(&k).copied().unwrap_or_default()
}
";
    let hits = scan_anti_theater_source(
        "crates/kiln-lattice-compiler/src/lowering.rs",
        ban3_compiler_path,
        &allowlist,
    );
    assert!(hits.iter().any(|f| f.rule_id == BAN3_RULE_ID));

    let ban4_allowlisted = "\
pub fn domain_io(p: &str) -> std::io::Result<Vec<u8>> {
    std::fs::read(p)
}
";
    assert!(
        scan_anti_theater_source("crates/kiln-domain/src/io.rs", ban4_allowlisted, &allowlist)
            .is_empty()
    );
    assert!(
        scan_anti_theater_source("crates/kiln-cli/src/io.rs", ban4_allowlisted, &allowlist)
            .iter()
            .any(|f| f.rule_id == BAN4_RULE_ID)
    );

    let cfg_test_only = "\
pub fn ok() -> usize { 1 }
#[cfg(test)]
mod tests {
    fn test_only(payload: &[u8], user_path: &str) {
        let _ = verify_digest(payload, blake3::hash(payload));
        let _ = std::fs::read(user_path);
    }
}
";
    assert!(
        scan_anti_theater_source("crates/kiln-cli/src/ok.rs", cfg_test_only, &allowlist).is_empty()
    );
}
