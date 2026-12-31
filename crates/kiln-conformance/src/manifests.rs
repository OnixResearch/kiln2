use std::collections::BTreeSet;
use std::path::Path;

use kiln_domain::{
    Blake3Hex64, OuroborosCandidate, OuroborosDecision, OuroborosVerdict,
    evaluate_ouroboros_proposal, is_constitutional_tcb_path,
};
use serde::{Deserialize, Serialize};

use crate::qualification::{DigestBuf, has_non_empty_non_claims};
use crate::types::{
    ConformanceError, contains_standalone_ident, is_ident_char, read_text, strip_toml_comment,
};

/// Required Cockpit GUI DTO contract files under `contracts/cockpit-gui-dto/`.
pub const REQUIRED_COCKPIT_CONTRACT_FILES: [&str; 4] = [
    "contracts/cockpit-gui-dto/schema.json",
    "contracts/cockpit-gui-dto/index.d.ts",
    "contracts/cockpit-gui-dto/manifest.json",
    "contracts/cockpit-gui-dto/test_drift.nu",
];

/// Required Vermilion Lean 4 formal proof files under `verification/vermilion/`.
pub const REQUIRED_VERMILION_PROOFS: [&str; 2] = [
    "verification/vermilion/ClaimExclusivity.lean",
    "verification/vermilion/FdbAndFinalizers.lean",
];

/// Required VCS root directories (canonical Pijul + 1-way Git mirror).
pub const REQUIRED_REPO_DIRS: [&str; 2] = [".pijul", ".git"];

/// Required Mantle, Aspen (Molten), Lattice, Pijul/Git mirror, and agent-doc files.
pub const REQUIRED_REPO_FILES: [&str; 13] = [
    "aspen.ncl",
    "mantle.ncl",
    "mantle-project.ncl",
    "mantle.lock",
    "mantle.devshell.ncl",
    "cohort-pins.json",
    "scripts/mantle_shell.nu",
    "scripts/pijul-git-mirror.nu",
    "workflows/pre-commit.ncl",
    "workflows/pre-commit-prelude.ncl",
    "workflows/ci-verify.ncl",
    "workflows/host-drain-evacuate.ncl",
    "AGENTS.md",
];

/// Required top-level Aspen (Molten)-native assignments in `aspen.ncl`.
pub const REQUIRED_ASPEN_TOP_LEVEL_ASSIGNMENTS: [(&str, &str); 7] = [
    ("schema", "\"molten.kiln2-runtime.v1\""),
    ("runtime_binary", "\"molten\""),
    ("local_sqlite_forbidden", "true"),
    ("custom_raft_forbidden", "true"),
    ("logical_time_only", "true"),
    ("receipt_grants_authority", "false"),
    ("wasm_policy_wasi_forbidden", "true"),
];

/// Required Aspen Multi-Raft SDLC partition names in `aspen.ncl`.
pub const REQUIRED_ASPEN_PARTITIONS: [&str; 4] =
    ["claims", "host-drains", "merge-train", "cairn-changes"];

/// Required Aspen (`molten-*`) workspace crates wired in root `Cargo.toml`.
pub const REQUIRED_ASPEN_CRATES: [&str; 5] = [
    "molten-preserves-core",
    "molten-dataspace-core",
    "molten-raft-core",
    "molten-capability-authority-core",
    "molten-wasm-policy-core",
];

/// Required Bao/CAS and Cairn governance assignments in `mantle.ncl`.
pub const REQUIRED_BAO_CAS_CAIRN_MANTLE_ASSIGNMENTS: [(&str, &str); 7] = [
    ("bao_chunk_bytes", "16384"),
    ("bao_verified_streaming", "true"),
    ("ca_store_required", "true"),
    ("aspen_lease_pin_required", "true"),
    ("cairn_native", "true"),
    ("specs_dir", "\".cairn/specs\""),
    ("require_zero_validate_findings", "true"),
];

/// Required Mneme epistemic architecture contract path.
pub const REQUIRED_ARCHITECTURE_MNEME: &str = "docs/architecture.mneme";

/// Required scope declaration in `docs/architecture.mneme`.
pub const REQUIRED_ARCHITECTURE_MNEME_SCOPE: &str = "scope project:kiln2-architecture";

/// Required operational runbook for overnight subtractive RSI and Mneme incident guards.
pub const REQUIRED_RSI_INCIDENT_RUNBOOK: &str = "docs/rsi-and-incident-guards.md";

/// Canonical schema emitted by `lattice runs export-incident --json`.
pub const INCIDENT_GUARD_EXPORT_SCHEMA: &str = "lattice.run-incident.v1";

/// Required Wave 10 epistemic guard declarations ratified in `docs/architecture.mneme`.
pub const REQUIRED_ARCHITECTURE_MNEME_GUARDS: [&str; 3] = [
    "subtractive_rsi_campaign",
    "incident_guard_loop",
    "conformance_tcb_freeze",
];

/// Required Kamacite, Mneme, and Anti-Goodhart RSI assignments in `mantle.ncl`.
pub const REQUIRED_KAMACITE_MNEME_RSI_MANTLE_ASSIGNMENTS: [(&str, &str); 7] = [
    ("kamacite_native", "true"),
    ("mneme_native", "true"),
    ("forbid_single_scalar_optimization", "true"),
    ("min_paired_seeds", "3"),
    ("required_mutant_kill_bps", "10000"),
    ("require_double_bootstrap_bao_equality", "true"),
    ("require_sealed_holdout_bao_root", "true"),
];

/// Files strictly forbidden from existing at the repository root.
pub const FORBIDDEN_REPO_FILES: [&str; 1] = ["GEMINI.md"];

/// Required top-level Mantle-native assignments in `mantle.ncl`.
pub const REQUIRED_MANTLE_TOP_LEVEL_ASSIGNMENTS: [(&str, &str); 3] = [
    ("nix_invocations_allowed", "0"),
    ("store_prefix", "\"/mantle/store\""),
    ("flake_nix_forbidden", "true"),
];

/// Required `rising_tide_mandate` block assignments in `mantle.ncl`.
pub const REQUIRED_RISING_TIDE_MANDATE_ASSIGNMENTS: [(&str, &str); 4] = [
    ("forbid_cross_class_substitution", "true"),
    ("require_explicit_non_claims", "true"),
    ("forbid_shell_glue_executables", "true"),
    ("fail_closed_on_stage_error", "true"),
];

/// Verify `contracts/cockpit-gui-dto/` artifacts exist and `schema.json` + `manifest.json` are valid JSON.
pub fn verify_cockpit_gui_dto_contract(root: &Path) -> Result<(), ConformanceError> {
    for &rel in &REQUIRED_COCKPIT_CONTRACT_FILES {
        let path = root.join(rel);
        if !path.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing Cockpit GUI DTO contract artifact: {rel}"
            )));
        }
        let text = read_text(&path)?;
        if text.trim().is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "empty Cockpit GUI DTO contract artifact: {rel}"
            )));
        }
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            let parsed: serde_json::Value =
                serde_json::from_str(&text).map_err(|err| ConformanceError::Parse {
                    path: path.clone(),
                    message: err.to_string(),
                })?;
            if !parsed.is_object() {
                return Err(ConformanceError::InvariantViolation(format!(
                    "expected top-level JSON object in {rel}"
                )));
            }
        }
    }
    Ok(())
}

/// Scan Lean 4 source text for forbidden `sorry` or `axiom ` proof holes (ignoring comments).
pub fn find_lean_proof_holes(lean_source: &str) -> Vec<(usize, &'static str)> {
    let mut holes = Vec::new();
    let mut block_depth = 0usize;

    for (idx, raw_line) in lean_source.lines().enumerate() {
        let code = strip_lean_comments_line(raw_line, &mut block_depth);
        if contains_standalone_ident(&code, "sorry") {
            holes.push((idx + 1, "sorry"));
        }
        let trimmed = code.trim_start();
        if trimmed.starts_with("axiom ") || contains_standalone_ident(&code, "axiom") {
            holes.push((idx + 1, "axiom"));
        }
    }
    holes
}

fn strip_lean_comments_line(raw_line: &str, block_depth: &mut usize) -> String {
    let mut code = String::with_capacity(raw_line.len());
    let chars: Vec<char> = raw_line.chars().collect();
    let mut pos = 0usize;

    while let Some(&ch) = chars.get(pos) {
        let next = chars.get(pos + 1).copied();
        if *block_depth > 0 {
            if ch == '/' && next == Some('-') {
                *block_depth = block_depth.saturating_add(1);
                pos += 2;
            } else if ch == '-' && next == Some('/') {
                *block_depth -= 1;
                pos += 2;
            } else {
                pos += 1;
            }
        } else if ch == '-' && next == Some('-') {
            break;
        } else if ch == '/' && next == Some('-') {
            *block_depth = 1;
            code.push(' ');
            pos += 2;
        } else {
            code.push(ch);
            pos += 1;
        }
    }
    code
}

/// Verify `verification/vermilion/{ClaimExclusivity,FdbAndFinalizers}.lean` exist with zero `sorry` or `axiom `.
pub fn verify_vermilion_lean_proofs(root: &Path) -> Result<(), ConformanceError> {
    for &rel in &REQUIRED_VERMILION_PROOFS {
        let path = root.join(rel);
        if !path.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing Vermilion Lean proof file: {rel}"
            )));
        }
        let text = read_text(&path)?;
        if text.trim().is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "empty Vermilion Lean proof file: {rel}"
            )));
        }
        let holes = find_lean_proof_holes(&text);
        if let Some((line, kind)) = holes.first() {
            return Err(ConformanceError::InvariantViolation(format!(
                "{rel}:{line} contains forbidden Lean `{kind}`"
            )));
        }
    }
    Ok(())
}

fn parse_nickel_assignment(line: &str) -> Option<(&str, &str)> {
    let (lhs, rhs) = line.split_once('=')?;
    if lhs.contains('|') {
        return None;
    }
    let key = lhs.trim();
    if key.is_empty() || !key.chars().all(is_ident_char) {
        return None;
    }
    let value = rhs.trim().trim_end_matches(',').trim();
    Some((key, value))
}

fn count_braces_outside_strings(line: &str) -> (usize, usize) {
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '{' => opens = opens.saturating_add(1),
                '}' => closes = closes.saturating_add(1),
                _ => {}
            }
        }
    }
    (opens, closes)
}

fn check_required_mantle_assignments(
    mantle_ncl: &str,
    required: &[(&str, &str)],
) -> Result<(), ConformanceError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for raw_line in mantle_ncl.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_nickel_assignment(line)
            && let Some((_, expected)) = required.iter().find(|(req_key, _)| *req_key == key)
        {
            if value == *expected {
                seen.insert(key);
            } else {
                return Err(ConformanceError::InvariantViolation(format!(
                    "mantle.ncl `{key}` must equal {expected}, found {value}"
                )));
            }
        }
    }
    for &(key, expected) in required {
        if !seen.contains(key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl is missing required `{key} = {expected}`"
            )));
        }
    }
    Ok(())
}

/// Verify `mantle.ncl` declares all required Mantle-native and Rising-Tide Mandate invariants.
pub fn check_mantle_ncl_invariants(mantle_ncl: &str) -> Result<(), ConformanceError> {
    let mut seen_top_level: BTreeSet<&str> = BTreeSet::new();
    let mut seen_rising_tide: BTreeSet<&str> = BTreeSet::new();
    let mut saw_rising_tide_block = false;
    let mut rising_tide_depth: Option<usize> = None;

    for raw_line in mantle_ncl.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(depth) = rising_tide_depth {
            rising_tide_depth = scan_rising_tide_line(line, depth, &mut seen_rising_tide)?;
            continue;
        }
        scan_mantle_top_level_line(
            line,
            &mut seen_top_level,
            &mut saw_rising_tide_block,
            &mut rising_tide_depth,
        )?;
    }

    verify_mantle_completeness(&seen_top_level, saw_rising_tide_block, &seen_rising_tide)
}

fn scan_rising_tide_line<'a>(
    line: &'a str,
    depth: usize,
    seen_rising_tide: &mut BTreeSet<&'a str>,
) -> Result<Option<usize>, ConformanceError> {
    if let Some((key, value)) = parse_nickel_assignment(line)
        && let Some((_, expected)) = REQUIRED_RISING_TIDE_MANDATE_ASSIGNMENTS
            .iter()
            .find(|(req_key, _)| *req_key == key)
    {
        if value == *expected {
            seen_rising_tide.insert(key);
        } else {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl rising_tide_mandate.{key} must equal {expected}, found {value}"
            )));
        }
    }
    let (opens, closes) = count_braces_outside_strings(line);
    let next_depth = depth.saturating_add(opens).saturating_sub(closes);
    Ok((next_depth > 0).then_some(next_depth))
}

fn scan_mantle_top_level_line<'a>(
    line: &'a str,
    seen_top_level: &mut BTreeSet<&'a str>,
    saw_rising_tide_block: &mut bool,
    rising_tide_depth: &mut Option<usize>,
) -> Result<(), ConformanceError> {
    let Some((key, value)) = parse_nickel_assignment(line) else {
        return Ok(());
    };
    if key == "rising_tide_mandate" && value.starts_with('{') {
        *saw_rising_tide_block = true;
        let (opens, closes) = count_braces_outside_strings(value);
        let next_depth = opens.saturating_sub(closes);
        if next_depth > 0 {
            *rising_tide_depth = Some(next_depth);
        }
        return Ok(());
    }
    if let Some((_, expected)) = REQUIRED_MANTLE_TOP_LEVEL_ASSIGNMENTS
        .iter()
        .find(|(req_key, _)| *req_key == key)
    {
        if value == *expected {
            seen_top_level.insert(key);
        } else {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl {key} must equal {expected}, found {value}"
            )));
        }
    }
    Ok(())
}

fn verify_mantle_completeness(
    seen_top_level: &BTreeSet<&str>,
    saw_rising_tide_block: bool,
    seen_rising_tide: &BTreeSet<&str>,
) -> Result<(), ConformanceError> {
    for (key, expected) in REQUIRED_MANTLE_TOP_LEVEL_ASSIGNMENTS {
        if !seen_top_level.contains(key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl is missing required `{key} = {expected}`"
            )));
        }
    }
    if !saw_rising_tide_block {
        return Err(ConformanceError::InvariantViolation(
            "mantle.ncl is missing required `rising_tide_mandate = { ... }` block".to_string(),
        ));
    }
    for (key, expected) in REQUIRED_RISING_TIDE_MANDATE_ASSIGNMENTS {
        if !seen_rising_tide.contains(key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl rising_tide_mandate is missing required `{key} = {expected}`"
            )));
        }
    }
    Ok(())
}

/// Verify `mantle.ncl` exists at `root` and satisfies all Mantle-native and Rising-Tide invariants.
pub fn verify_mantle_native_manifest(root: &Path) -> Result<(), ConformanceError> {
    let path = root.join("mantle.ncl");
    if !path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Mantle-native manifest: mantle.ncl".to_string(),
        ));
    }
    let text = read_text(&path)?;
    check_mantle_ncl_invariants(&text)
}

/// Validate Aspen (Molten)-native runtime invariants in `aspen.ncl`.
pub fn check_aspen_ncl_invariants(aspen_ncl: &str) -> Result<(), ConformanceError> {
    let mut seen = BTreeSet::new();
    for raw_line in aspen_ncl.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || raw_line.starts_with("    ") {
            continue;
        }
        let cleaned = trimmed.trim_end_matches(',').trim();
        if let Some((lhs, rhs)) = cleaned.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim();
            for (req_key, req_val) in REQUIRED_ASPEN_TOP_LEVEL_ASSIGNMENTS {
                if key == req_key {
                    if val != req_val {
                        return Err(ConformanceError::InvariantViolation(format!(
                            "aspen.ncl `{req_key}` must be `{req_val}`, found `{val}`"
                        )));
                    }
                    seen.insert(req_key);
                }
            }
        }
    }
    for (req_key, req_val) in REQUIRED_ASPEN_TOP_LEVEL_ASSIGNMENTS {
        if !seen.contains(req_key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "aspen.ncl missing required `{req_key} = {req_val}`"
            )));
        }
    }
    for part in REQUIRED_ASPEN_PARTITIONS {
        let needle = format!("name = \"{part}\"");
        if !aspen_ncl.contains(&needle) {
            return Err(ConformanceError::InvariantViolation(format!(
                "aspen.ncl missing required Multi-Raft partition `{part}`"
            )));
        }
    }
    if !aspen_ncl.contains("non_claims = [") {
        return Err(ConformanceError::InvariantViolation(
            "aspen.ncl missing required `non_claims` list".to_string(),
        ));
    }
    Ok(())
}

/// Verify `aspen.ncl` and root `Cargo.toml` satisfy Aspen (Molten)-native invariants.
pub fn verify_aspen_native_manifest(root: &Path) -> Result<(), ConformanceError> {
    let path = root.join("aspen.ncl");
    if !path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Aspen (Molten)-native manifest: aspen.ncl".to_string(),
        ));
    }
    let text = read_text(&path)?;
    check_aspen_ncl_invariants(&text)?;
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    for crate_name in REQUIRED_ASPEN_CRATES {
        let dep_needle = format!("{crate_name} =");
        if !cargo_toml.contains(&dep_needle) {
            return Err(ConformanceError::InvariantViolation(format!(
                "root Cargo.toml missing required Aspen crate `{crate_name}`"
            )));
        }
    }
    Ok(())
}

/// Verify `mantle.ncl` declares all required 16 KiB Bao/CAS and Cairn-native invariants.
pub fn check_bao_cas_and_cairn_mantle_invariants(mantle_ncl: &str) -> Result<(), ConformanceError> {
    check_required_mantle_assignments(mantle_ncl, &REQUIRED_BAO_CAS_CAIRN_MANTLE_ASSIGNMENTS)
}

/// Verify `docs/architecture.mneme` is non-empty and declares `scope project:kiln2-architecture`.
pub fn check_architecture_mneme_invariants(content: &str) -> Result<(), ConformanceError> {
    if content.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty Mneme architecture contract: {REQUIRED_ARCHITECTURE_MNEME}"
        )));
    }
    let has_scope = content
        .lines()
        .map(strip_toml_comment)
        .any(|line| line.trim() == REQUIRED_ARCHITECTURE_MNEME_SCOPE);
    if !has_scope {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_ARCHITECTURE_MNEME} is missing required `{REQUIRED_ARCHITECTURE_MNEME_SCOPE}`"
        )));
    }
    Ok(())
}

/// Verify `mantle.ncl` declares all required Kamacite, Mneme, and Anti-Goodhart RSI invariants.
pub fn check_kamacite_mneme_rsi_mantle_invariants(
    mantle_ncl: &str,
) -> Result<(), ConformanceError> {
    check_required_mantle_assignments(mantle_ncl, &REQUIRED_KAMACITE_MNEME_RSI_MANTLE_ASSIGNMENTS)
}

/// Verify `deny.toml` text declares a `[bans]` section explicitly denying vulnerable
/// `ed25519-dalek` (`<3.0.0`) and `curve25519-dalek` (`<5.0.0`) ranges (`RUSTSEC-2026-0620`).
pub fn check_deny_toml_crypto_bans(deny_toml: &str) -> Result<(), ConformanceError> {
    let mut in_bans = false;
    let mut in_deny = false;
    let mut bans_ed25519 = false;
    let mut bans_curve25519 = false;

    for raw_line in deny_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_bans = line == "[bans]";
            in_deny = false;
            continue;
        }
        if !in_bans {
            continue;
        }
        if let Some(rest) = line.strip_prefix("deny")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            in_deny = true;
            scan_crypto_ban_entry(val, &mut bans_ed25519, &mut bans_curve25519);
            if val.contains(']') {
                in_deny = false;
            }
            continue;
        }
        if in_deny {
            scan_crypto_ban_entry(line, &mut bans_ed25519, &mut bans_curve25519);
            if line.contains(']') {
                in_deny = false;
            }
        }
    }

    if !bans_ed25519 {
        return Err(ConformanceError::InvariantViolation(
            "deny.toml [bans] must deny `ed25519-dalek` `<3.0.0` (RUSTSEC-2026-0620)".to_string(),
        ));
    }
    if !bans_curve25519 {
        return Err(ConformanceError::InvariantViolation(
            "deny.toml [bans] must deny `curve25519-dalek` `<5.0.0` (RUSTSEC-2026-0620)"
                .to_string(),
        ));
    }
    Ok(())
}

fn scan_crypto_ban_entry(line: &str, bans_ed25519: &mut bool, bans_curve25519: &mut bool) {
    if line.contains("ed25519-dalek:<3.0.0")
        || (line.contains("\"ed25519-dalek\"") && line.contains("\"<3.0.0\""))
    {
        *bans_ed25519 = true;
    }
    if line.contains("curve25519-dalek:<5.0.0")
        || (line.contains("\"curve25519-dalek\"") && line.contains("\"<5.0.0\""))
    {
        *bans_curve25519 = true;
    }
}

/// Verify `deny.toml` at `root` declares `[bans]` denying `ed25519-dalek` `<3.0.0` and
/// `curve25519-dalek` `<5.0.0`.
pub fn verify_deny_toml_crypto_bans(root: &Path) -> Result<(), ConformanceError> {
    let path = root.join("deny.toml");
    let text = read_text(&path)?;
    check_deny_toml_crypto_bans(&text)
}

fn resolve_vcs_root_for_scaffolding(root: &Path) -> Result<std::path::PathBuf, ConformanceError> {
    let git_path = root.join(".git");
    if git_path.is_file() {
        let raw = read_text(&git_path)?;
        if let Some(gitdir) = raw.trim().strip_prefix("gitdir:").map(str::trim) {
            let gitdir_path = Path::new(gitdir);
            if gitdir_path.is_dir()
                && let Some(worktrees_dir) = gitdir_path.parent()
                && worktrees_dir.file_name().and_then(|n| n.to_str()) == Some("worktrees")
                && let Some(canonical_git) = worktrees_dir.parent()
                && canonical_git.file_name().and_then(|n| n.to_str()) == Some(".git")
                && let Some(canonical_root) = canonical_git.parent()
            {
                return Ok(canonical_root.to_path_buf());
            }
        }
    }
    Ok(root.to_path_buf())
}

/// Verify Mantle, Pijul, 1-way Git mirror, Lattice pre-commit, and agent-doc scaffolding.
pub fn verify_repo_scaffolding(root: &Path) -> Result<(), ConformanceError> {
    let vcs_root = resolve_vcs_root_for_scaffolding(root)?;
    for &rel_dir in &REQUIRED_REPO_DIRS {
        if !vcs_root.join(rel_dir).is_dir() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required repository directory: {rel_dir}/"
            )));
        }
    }

    for &rel_file in &REQUIRED_REPO_FILES {
        let path = root.join(rel_file);
        if !path.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required repository artifact: {rel_file}"
            )));
        }
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            let text = read_text(&path)?;
            let _: serde_json::Value =
                serde_json::from_str(&text).map_err(|err| ConformanceError::Parse {
                    path,
                    message: err.to_string(),
                })?;
        }
    }

    for &forbidden in &FORBIDDEN_REPO_FILES {
        if root.join(forbidden).exists() {
            return Err(ConformanceError::InvariantViolation(format!(
                "forbidden repository file exists: {forbidden}"
            )));
        }
    }

    Ok(())
}

/// Structured output from `mneme check docs/architecture.mneme --strict --json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MnemeStrictCheckResult {
    pub consistent: bool,
    pub scope: String,
    pub layer: String,
    pub diagnostics: Vec<String>,
}

/// Deterministic `lattice sim --all-branches` regression fixture paired with an exported incident.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatticeSimRegressionFixture {
    pub workflow_path: String,
    pub branch_scenario_id: String,
    pub expected_failure_class: String,
    pub scenarios_total: u32,
    pub scenarios_completed: u32,
    pub deadlocked_count: u32,
    pub branch_coverage_pct: u8,
    pub conformance_test_symbol: String,
}

/// Exported failed Lattice workflow run (`lattice runs export-incident --json`) mapped to a
/// ratified `docs/architecture.mneme` epistemic guard and `lattice sim --all-branches` fixture.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentGuardExport {
    pub schema: String,
    pub run_id: String,
    pub incident_fingerprint_wire: String,
    pub workflow_path: String,
    pub failure_class: String,
    pub mneme_guard_id: String,
    pub mneme_guard_snippet: String,
    pub mneme_check: MnemeStrictCheckResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sim_regression_fixture: Option<LatticeSimRegressionFixture>,
    pub non_claims: Vec<String>,
}

/// Verified, content-addressed receipt emitted by [`verify_incident_guard_ingestion`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedIncidentGuardReceipt {
    pub schema: String,
    pub run_id: String,
    pub incident_fingerprint: Blake3Hex64,
    pub mneme_guard_id: String,
    pub workflow_path: String,
    pub failure_class: String,
    pub non_claims: Vec<String>,
    pub receipt_digest: Blake3Hex64,
}

/// Verify `docs/architecture.mneme` contains ratified Wave 10 subtractive RSI, incident-guard
/// feedback loop, and `kiln-conformance` TCB freeze declarations, inertial policies, and rules.
pub fn check_architecture_mneme_rsi_and_incident_guards(
    content: &str,
) -> Result<(), ConformanceError> {
    check_architecture_mneme_invariants(content)?;
    for guard in REQUIRED_ARCHITECTURE_MNEME_GUARDS {
        let decl = format!("declare functional {guard}");
        if !content.contains(&decl) {
            return Err(ConformanceError::InvariantViolation(format!(
                "{REQUIRED_ARCHITECTURE_MNEME} missing required `{decl}`"
            )));
        }
    }
    for required in [
        "declare inertial incident_guard_policy",
        "declare inertial conformance_tcb_policy",
        "ratify p_subtractive_rsi_campaign by architecture-owner",
        "ratify p_incident_guard_loop by architecture-owner",
        "ratify p_conformance_tcb_freeze by architecture-owner",
        "rule subtractive_rsi_guard(",
        "rule incident_feedback_guard(",
        "rule tcb_conformance_guard(",
    ] {
        if !content.contains(required) {
            return Err(ConformanceError::InvariantViolation(format!(
                "{REQUIRED_ARCHITECTURE_MNEME} missing required ratified guard clause `{required}`"
            )));
        }
    }
    Ok(())
}

/// Deterministically derive the Mneme assertion identifier (`p_inc_<first12hex>`) for an
/// exported incident fingerprint.
pub fn expected_incident_mneme_guard_id(fingerprint: &Blake3Hex64) -> String {
    let hex = fingerprint.to_hex();
    let prefix = hex.get(..12).unwrap_or(hex.as_str());
    format!("p_inc_{prefix}")
}

pub(crate) fn contains_forbidden_host_prefix(text: &str) -> bool {
    let linux_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    text.contains(linux_home) || text.contains(macos_users)
}

fn is_safe_workflow_rel_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.starts_with("workflows/")
        && Path::new(trimmed)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ncl"))
        && !trimmed.contains("..")
        && !trimmed.contains('\\')
        && !contains_forbidden_host_prefix(trimmed)
}

fn validate_incident_mneme_check(
    check: &MnemeStrictCheckResult,
    guard_id: &str,
    snippet: &str,
    fingerprint: &Blake3Hex64,
) -> Result<(), ConformanceError> {
    if !check.consistent || !check.diagnostics.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "mneme check --strict --json rejected incident guard `{guard_id}` (consistent={}, diagnostics={})",
            check.consistent,
            check.diagnostics.len()
        )));
    }
    if check.scope.trim() != "project:kiln2-architecture" {
        return Err(ConformanceError::InvariantViolation(format!(
            "mneme check scope `{}` does not match `project:kiln2-architecture`",
            check.scope.trim()
        )));
    }
    if !matches!(check.layer.trim(), "shadow" | "certain") {
        return Err(ConformanceError::InvariantViolation(format!(
            "mneme check layer `{}` must be `shadow` or `certain`",
            check.layer.trim()
        )));
    }
    let hex = fingerprint.to_hex();
    let short_hex = hex.get(..12).unwrap_or(hex.as_str());
    if snippet.trim().is_empty()
        || !snippet.contains(guard_id)
        || !snippet.contains("propose ")
        || !snippet.contains("ratify ")
        || !snippet.contains(short_hex)
        || contains_forbidden_host_prefix(snippet)
    {
        return Err(ConformanceError::InvariantViolation(format!(
            "incident Mneme guard snippet for `{guard_id}` must declare ratified assertion bound to fingerprint `{short_hex}` without host paths"
        )));
    }
    Ok(())
}

fn validate_incident_sim_fixture(
    fixture: &LatticeSimRegressionFixture,
    expected_workflow: &str,
    expected_failure_class: &str,
) -> Result<(), ConformanceError> {
    if fixture.workflow_path.trim() != expected_workflow {
        return Err(ConformanceError::InvariantViolation(format!(
            "lattice sim fixture workflow `{}` does not match incident workflow `{expected_workflow}`",
            fixture.workflow_path.trim()
        )));
    }
    if fixture.expected_failure_class.trim() != expected_failure_class {
        return Err(ConformanceError::InvariantViolation(format!(
            "lattice sim fixture failure class `{}` does not match `{expected_failure_class}`",
            fixture.expected_failure_class.trim()
        )));
    }
    if fixture.branch_scenario_id.trim().is_empty()
        || fixture.conformance_test_symbol.trim().is_empty()
    {
        return Err(ConformanceError::InvariantViolation(
            "lattice sim regression fixture must specify branch_scenario_id and conformance_test_symbol"
                .to_owned(),
        ));
    }
    if fixture.scenarios_total == 0
        || fixture.scenarios_completed != fixture.scenarios_total
        || fixture.deadlocked_count != 0
        || fixture.branch_coverage_pct != 100
    {
        return Err(ConformanceError::InvariantViolation(format!(
            "lattice sim --all-branches fixture failed coverage/liveness (scenarios={}/{}, deadlocked={}, coverage={}%)",
            fixture.scenarios_completed,
            fixture.scenarios_total,
            fixture.deadlocked_count,
            fixture.branch_coverage_pct
        )));
    }
    Ok(())
}

/// Verify fail-closed ingestion of an exported Lattice incident (`lattice runs export-incident`)
/// into `docs/architecture.mneme` and a synchronized `lattice sim --all-branches` /
/// `kiln-conformance` regression fixture.
// r[impl kiln2.domain_authority.mneme_incident_guard_feedback_loop]
pub fn verify_incident_guard_ingestion(
    export: &IncidentGuardExport,
) -> Result<VerifiedIncidentGuardReceipt, ConformanceError> {
    if export.schema.trim() != INCIDENT_GUARD_EXPORT_SCHEMA {
        return Err(ConformanceError::InvariantViolation(format!(
            "unsupported incident export schema `{}`; expected `{INCIDENT_GUARD_EXPORT_SCHEMA}`",
            export.schema.trim()
        )));
    }
    let run_id = export.run_id.trim();
    let workflow_path = export.workflow_path.trim();
    let failure_class = export.failure_class.trim();
    if run_id.is_empty() || contains_forbidden_host_prefix(run_id) || failure_class.is_empty() {
        return Err(ConformanceError::InvariantViolation(
            "incident export requires non-empty run_id and failure_class without host paths"
                .to_owned(),
        ));
    }
    if !is_safe_workflow_rel_path(workflow_path) {
        return Err(ConformanceError::InvariantViolation(format!(
            "incident export workflow_path `{workflow_path}` must be a relative workflows/*.ncl path"
        )));
    }
    let incident_fingerprint = Blake3Hex64::parse_non_placeholder_wire(
        export.incident_fingerprint_wire.trim(),
    )
    .map_err(|err| {
        ConformanceError::InvariantViolation(format!(
            "incident fingerprint rejected fail-closed: {err}"
        ))
    })?;
    let expected_guard_id = expected_incident_mneme_guard_id(&incident_fingerprint);
    if export.mneme_guard_id.trim() != expected_guard_id {
        return Err(ConformanceError::InvariantViolation(format!(
            "incident Mneme guard ID `{}` does not match deterministic fingerprint ID `{expected_guard_id}`",
            export.mneme_guard_id.trim()
        )));
    }
    validate_incident_mneme_check(
        &export.mneme_check,
        &expected_guard_id,
        &export.mneme_guard_snippet,
        &incident_fingerprint,
    )?;
    let fixture = export.sim_regression_fixture.as_ref().ok_or_else(|| {
        ConformanceError::InvariantViolation(
            "incident export missing required lattice sim --all-branches regression fixture"
                .to_owned(),
        )
    })?;
    validate_incident_sim_fixture(fixture, workflow_path, failure_class)?;
    if !has_non_empty_non_claims(&export.non_claims) {
        return Err(ConformanceError::InvariantViolation(
            "incident guard ingestion requires at least one non-empty non-claim".to_owned(),
        ));
    }
    let receipt_digest =
        compute_incident_guard_digest(export, &incident_fingerprint, &expected_guard_id, fixture);
    Ok(VerifiedIncidentGuardReceipt {
        schema: INCIDENT_GUARD_EXPORT_SCHEMA.to_owned(),
        run_id: run_id.to_owned(),
        incident_fingerprint,
        mneme_guard_id: expected_guard_id,
        workflow_path: workflow_path.to_owned(),
        failure_class: failure_class.to_owned(),
        non_claims: export.non_claims.clone(),
        receipt_digest,
    })
}

fn compute_incident_guard_digest(
    export: &IncidentGuardExport,
    fingerprint: &Blake3Hex64,
    guard_id: &str,
    fixture: &LatticeSimRegressionFixture,
) -> Blake3Hex64 {
    let mut buf = DigestBuf::new(b"kiln2.incident-guard-ingestion.v1\0");
    buf.push_str(export.run_id.trim());
    buf.push_bytes(fingerprint.as_bytes());
    buf.push_str(guard_id);
    buf.push_str(export.workflow_path.trim());
    buf.push_str(export.failure_class.trim());
    buf.push_str(fixture.branch_scenario_id.trim());
    buf.push_str(fixture.conformance_test_symbol.trim());
    buf.push_u64(u64::from(fixture.scenarios_total));
    buf.push_sorted_trimmed(&export.non_claims);
    buf.finish()
}

/// Gate any mutation touching `crates/kiln-conformance/` (or another path in
/// `CONSTITUTIONAL_TCB_PREFIXES` / `CONSTITUTIONAL_TCB_FILES`) fail-closed through production
/// [`kiln_domain::evaluate_ouroboros_proposal`], requiring
/// `TcbApprovalAttestation::HumanWithBan5NegativeDeny`, non-empty Ban-5 negative-deny proof names,
/// non-placeholder `Blake3Hex64` digests, and mandatory non-empty `non_claims`.
// r[impl kiln2.domain_authority.mneme_incident_guard_feedback_loop]
pub fn verify_tcb_conformance_mutation_gate(
    candidate: &OuroborosCandidate,
    ban5_negative_deny_tests: &[String],
    non_claims: &[String],
) -> Result<OuroborosVerdict, ConformanceError> {
    for (label, digest) in [
        ("incident_fingerprint", candidate.incident_fingerprint),
        ("trusted_verifier_gen", candidate.trusted_verifier_gen),
        ("candidate_gen", candidate.candidate_gen),
    ] {
        Blake3Hex64::parse_non_placeholder_wire(&digest.to_wire()).map_err(|err| {
            ConformanceError::InvariantViolation(format!(
                "TCB conformance mutation `{label}` failed non-placeholder check: {err}"
            ))
        })?;
    }
    if !has_non_empty_non_claims(non_claims) {
        return Err(ConformanceError::InvariantViolation(
            "TCB conformance mutation requires at least one non-empty non-claim".to_owned(),
        ));
    }
    let verdict = evaluate_ouroboros_proposal(candidate).map_err(|err| {
        ConformanceError::InvariantViolation(format!("Ouroboros TCB gate error: {err}"))
    })?;
    let touches_tcb = candidate
        .changed_files
        .iter()
        .any(|path| is_constitutional_tcb_path(path));
    if touches_tcb && !has_non_empty_non_claims(ban5_negative_deny_tests) {
        return Err(ConformanceError::InvariantViolation(
            "HumanApprovalRequired: TCB update requires non-empty Ban-5 negative-deny proof test names"
                .to_owned(),
        ));
    }
    match &verdict.decision {
        OuroborosDecision::AutonomousMergeAdmitted => Ok(verdict),
        OuroborosDecision::HumanApprovalRequired { tcb_paths } => {
            Err(ConformanceError::InvariantViolation(format!(
                "HumanApprovalRequired: TCB paths require TcbApprovalAttestation::HumanWithBan5NegativeDeny: {}",
                tcb_paths.join(", ")
            )))
        }
        OuroborosDecision::CircuitOpenEscalation {
            prior_attempts,
            max_attempts,
        } => Err(ConformanceError::InvariantViolation(format!(
            "CircuitOpenEscalation: prior_attempts {prior_attempts} >= max_attempts {max_attempts}"
        ))),
        OuroborosDecision::Rejected { reasons } => Err(ConformanceError::InvariantViolation(
            format!("Rejected: {}", reasons.join("; ")),
        )),
    }
}
