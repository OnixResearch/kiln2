use std::fs;
use std::path::Path;

use crate::manifests::{
    REQUIRED_ARCHITECTURE_MNEME, REQUIRED_RSI_INCIDENT_RUNBOOK,
    check_architecture_mneme_rsi_and_incident_guards, check_bao_cas_and_cairn_mantle_invariants,
    check_kamacite_mneme_rsi_mantle_invariants,
};
use crate::types::{ConformanceError, contains_standalone_ident, read_text, strip_toml_comment};

/// Required Lattice workspace crates wired in root `Cargo.toml`.
pub const REQUIRED_LATTICE_CRATES: [&str; 2] = ["lattice-workflow-contract", "lattice-core"];

/// Required Lattice-native Ouroboros self-hosting and self-healing workflow DAGs.
pub const REQUIRED_OUROBOROS_WORKFLOWS: [&str; 3] = [
    "workflows/ouroboros-bootstrap.ncl",
    "workflows/ouroboros-self-heal.ncl",
    "workflows/ouroboros-rollout.ncl",
];

/// Required Lattice-native Bao/CAS + Cairn workflow DAG.
pub const REQUIRED_BAO_CAS_WORKFLOW: &str = "workflows/mantle-cas-bao.ncl";

/// Required Cairn Day-0 specification documents under `.cairn/specs/`.
pub const REQUIRED_CAIRN_SPECS: [&str; 4] = [
    ".cairn/specs/domain-authority/spec.md",
    ".cairn/specs/triad-native/spec.md",
    ".cairn/specs/bao-cas/spec.md",
    ".cairn/specs/rising-tide/spec.md",
];

/// Required Lattice-native Anti-Goodhart RSI campaign workflow DAG.
pub const REQUIRED_RSI_CAMPAIGN_WORKFLOW: &str = "workflows/rsi-campaign.ncl";

/// Required pure Nickel contract file governing Ouroboros & RSI workflows.
pub const REQUIRED_OUROBOROS_CONTRACTS_FILE: &str = "contracts/ouroboros-contracts.ncl";

/// Required frozen RSI module path inside `kiln_domain::CONSTITUTIONAL_TCB_FILES`.
pub const REQUIRED_RSI_TCB_FILE: &str = "crates/kiln-domain/src/rsi.rs";

/// Verify Lattice-native workflows exist, legacy `.github/workflows` YAML is absent, and Lattice
/// core crates are wired in root `Cargo.toml`.
pub fn verify_lattice_native_workflows(root: &Path) -> Result<(), ConformanceError> {
    let legacy_ci = root.join(".github").join("workflows");
    if legacy_ci.exists() {
        return Err(ConformanceError::InvariantViolation(
            "legacy .github/workflows directory is forbidden in Lattice-native kiln2".to_string(),
        ));
    }
    for rel in [
        "workflows/pre-commit-prelude.ncl",
        "workflows/pre-commit.ncl",
        "workflows/ci-verify.ncl",
        "workflows/host-drain-evacuate.ncl",
    ] {
        if !root.join(rel).is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required Lattice-native workflow: {rel}"
            )));
        }
    }
    let gate_script = root.join("scripts/vein_octet_precommit.nu");
    if !gate_script.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Vein + Octet pre-commit runner: scripts/vein_octet_precommit.nu"
                .to_string(),
        ));
    }
    let precommit_ncl = read_text(&root.join("workflows/pre-commit.ncl"))?;
    for required_gate in [
        "id = \"octet_pure_core\"",
        "id = \"octet_workspace\"",
        "id = \"octet_seams\"",
        "id = \"antitheater\"",
        "id = \"vein_pre_commit\"",
        "id = \"vein_drift\"",
    ] {
        if !precommit_ncl.contains(required_gate) {
            return Err(ConformanceError::InvariantViolation(format!(
                "workflows/pre-commit.ncl missing required Vein/Octet gate `{required_gate}`"
            )));
        }
    }
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    for crate_name in REQUIRED_LATTICE_CRATES {
        let dep_needle = format!("{crate_name} =");
        if !cargo_toml.contains(&dep_needle) {
            return Err(ConformanceError::InvariantViolation(format!(
                "root Cargo.toml missing required Lattice crate `{crate_name}`"
            )));
        }
    }
    Ok(())
}

/// Scan a Lattice Nickel workflow file for forbidden shell-glue executables (`bash`, `python3`,
/// `#!/bin/sh`, etc.).
pub fn find_forbidden_shell_glue_in_workflow(workflow_ncl: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (idx, raw_line) in workflow_ncl.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        for shebang in [
            "#!/bin/sh",
            "#!/bin/bash",
            "#!/usr/bin/env sh",
            "#!/usr/bin/env bash",
            "#!/usr/bin/env python",
            "#!/usr/bin/env python3",
        ] {
            if raw_line.contains(shebang) {
                hits.push((line_no, shebang));
            }
        }
        let code = strip_toml_comment(raw_line);
        if code.contains("/bin/sh") {
            hits.push((line_no, "/bin/sh"));
        }
        for token in ["bash", "python3", "python"] {
            if contains_standalone_ident(code, token) {
                hits.push((line_no, token));
            }
        }
    }
    hits
}

const PLACEHOLDER_HEX_RUNS: [&str; 6] = [
    concat!("00000000", "00000000"),
    concat!("11111111", "11111111"),
    concat!("22222222", "22222222"),
    concat!("33333333", "33333333"),
    concat!("44444444", "44444444"),
    concat!("ffffffff", "ffffffff"),
];

/// Scan a Lattice Nickel workflow file for synthetic repeated-hex placeholder digests
/// inside `b3:` or `blake3:` values on non-comment lines.
pub fn find_placeholder_digests_in_workflow(workflow_ncl: &str) -> Vec<(usize, &'static str)> {
    let mut hits = Vec::new();
    for (idx, raw_line) in workflow_ncl.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let code = strip_toml_comment(raw_line).to_ascii_lowercase();
        for prefix in ["b3:", "blake3:"] {
            let mut rest = code.as_str();
            while let Some((_, after)) = rest.split_once(prefix) {
                let hex_len = after.bytes().take_while(u8::is_ascii_hexdigit).count();
                let digest_hex = after.get(..hex_len).unwrap_or("");
                for run in PLACEHOLDER_HEX_RUNS {
                    if digest_hex.contains(run) {
                        hits.push((line_no, run));
                    }
                }
                rest = after.get(hex_len..).unwrap_or("");
            }
        }
    }
    hits
}

fn verify_workflow_file_clean(root: &Path, rel: &str, label: &str) -> Result<(), ConformanceError> {
    let path = root.join(rel);
    if !path.is_file() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing required {label}: {rel}"
        )));
    }
    let text = read_text(&path)?;
    if text.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty {label}: {rel}"
        )));
    }
    let glue = find_forbidden_shell_glue_in_workflow(&text);
    if let Some((line, token)) = glue.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{rel}:{line} contains forbidden shell-glue executable `{token}`"
        )));
    }
    let placeholders = find_placeholder_digests_in_workflow(&text);
    if let Some((line, run)) = placeholders.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{rel}:{line} contains forbidden synthetic placeholder digest `{run}`"
        )));
    }
    Ok(())
}

/// Verify all required Ouroboros Lattice workflows exist, are non-empty, and contain zero
/// forbidden shell-glue executables (`bash`, `python3`, `#!/bin/sh`).
pub fn verify_ouroboros_workflows(root: &Path) -> Result<(), ConformanceError> {
    for &rel in &REQUIRED_OUROBOROS_WORKFLOWS {
        verify_workflow_file_clean(root, rel, "Ouroboros Lattice workflow")?;
    }
    Ok(())
}

/// Verify a Cairn specification markdown file is non-empty and declares both
/// `### Requirement:` and `#### Scenario:` sections.
pub fn check_cairn_spec_invariants(rel: &str, content: &str) -> Result<(), ConformanceError> {
    if content.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty Cairn specification file: {rel}"
        )));
    }
    if !content.contains("### Requirement:") {
        return Err(ConformanceError::InvariantViolation(format!(
            "{rel} is missing required `### Requirement:` section"
        )));
    }
    if !content.contains("#### Scenario:") {
        return Err(ConformanceError::InvariantViolation(format!(
            "{rel} is missing required `#### Scenario:` section"
        )));
    }
    Ok(())
}

/// Verify Bao/CAS-native and Cairn-native Day-0 invariants across `mantle.ncl`, `Cargo.toml`,
/// `workflows/mantle-cas-bao.ncl`, and all 4 required `.cairn/specs/*/spec.md` files.
pub fn verify_bao_cas_and_cairn_native(root: &Path) -> Result<(), ConformanceError> {
    let mantle_path = root.join("mantle.ncl");
    if !mantle_path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Mantle-native manifest: mantle.ncl".to_string(),
        ));
    }
    let mantle_text = read_text(&mantle_path)?;
    check_bao_cas_and_cairn_mantle_invariants(&mantle_text)?;

    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let has_artifact_transfer = cargo_toml
        .lines()
        .map(strip_toml_comment)
        .any(|line| line.contains("artifact-transfer-core ="));
    if !has_artifact_transfer {
        return Err(ConformanceError::InvariantViolation(
            "root Cargo.toml missing required `artifact-transfer-core =` dependency".to_string(),
        ));
    }

    verify_workflow_file_clean(root, REQUIRED_BAO_CAS_WORKFLOW, "Bao/CAS Lattice workflow")?;

    for &rel in &REQUIRED_CAIRN_SPECS {
        let spec_path = root.join(rel);
        if !spec_path.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required Cairn specification: {rel}"
            )));
        }
        let spec_text = read_text(&spec_path)?;
        check_cairn_spec_invariants(rel, &spec_text)?;
    }

    Ok(())
}

/// Verify `contracts/ouroboros-contracts.ncl` defines the compile/eval-time contracts
/// governing Ouroboros and subtractive RSI workflows.
pub fn check_ouroboros_contracts_invariants(contracts_ncl: &str) -> Result<(), ConformanceError> {
    if contracts_ncl.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty Ouroboros workflow contract file: {REQUIRED_OUROBOROS_CONTRACTS_FILE}"
        )));
    }
    for required in [
        "NonPlaceholderCommand =",
        "NonPlaceholderHex64 =",
        "CircuitBreakerRetry =",
        "OuroborosWorkflow =",
    ] {
        if !contracts_ncl.contains(required) {
            return Err(ConformanceError::InvariantViolation(format!(
                "{REQUIRED_OUROBOROS_CONTRACTS_FILE} missing required contract `{required}`"
            )));
        }
    }
    Ok(())
}

/// Verify `workflows/rsi-campaign.ncl` enforces `contracts/ouroboros-contracts.ncl`
/// `OuroborosWorkflow` compliance, zero shell glue, zero synthetic placeholder digests,
/// zero host path prefixes, and all required subtractive RSI DAG gates.
// r[impl kiln2.domain_authority.overnight_subtractive_rsi_campaigns]
pub fn check_rsi_campaign_workflow_invariants(workflow_ncl: &str) -> Result<(), ConformanceError> {
    if workflow_ncl.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty RSI campaign workflow: {REQUIRED_RSI_CAMPAIGN_WORKFLOW}"
        )));
    }
    if let Some((line, token)) = find_forbidden_shell_glue_in_workflow(workflow_ncl).first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_RSI_CAMPAIGN_WORKFLOW}:{line} contains forbidden shell-glue `{token}`"
        )));
    }
    if let Some((line, run)) = find_placeholder_digests_in_workflow(workflow_ncl).first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_RSI_CAMPAIGN_WORKFLOW}:{line} contains forbidden placeholder digest `{run}`"
        )));
    }
    let linux_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    if workflow_ncl.contains(linux_home) || workflow_ncl.contains(macos_users) {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_RSI_CAMPAIGN_WORKFLOW} contains forbidden hardcoded host path prefix"
        )));
    }
    for required in [
        "../contracts/ouroboros-contracts.ncl",
        "| contracts.OuroborosWorkflow",
        "mneme check docs/architecture.mneme --strict --json",
        "cairn validate --root .",
        "rsi-anti-goodhart-gate",
        "rsi-gate",
        "route-rsi-promoted",
        "json_eq:/promoted=true",
        "kiln2 triad-status",
    ] {
        if !workflow_ncl.contains(required) {
            return Err(ConformanceError::InvariantViolation(format!(
                "{REQUIRED_RSI_CAMPAIGN_WORKFLOW} missing required RSI campaign clause `{required}`"
            )));
        }
    }
    Ok(())
}

/// Verify `lattice sim <workflow> --all-branches` summary output reports zero deadlocks,
/// 100% branch coverage, and all scenarios completed (`>= 1`).
pub fn check_lattice_sim_all_branches_output(
    workflow_name: &str,
    sim_output: &str,
) -> Result<(), ConformanceError> {
    let expected_prefix = format!("Workflow '{workflow_name}' simulation:");
    let Some(summary_line) = sim_output
        .lines()
        .find(|line| line.contains(&expected_prefix))
    else {
        return Err(ConformanceError::InvariantViolation(format!(
            "lattice sim output missing summary line for workflow `{workflow_name}`"
        )));
    };
    let scenarios = parse_u32_kv(summary_line, "scenarios=").ok_or_else(|| {
        ConformanceError::InvariantViolation(
            "lattice sim output missing `scenarios=<N>`".to_owned(),
        )
    })?;
    let completed = parse_u32_kv(summary_line, "completed=").ok_or_else(|| {
        ConformanceError::InvariantViolation(
            "lattice sim output missing `completed=<N>`".to_owned(),
        )
    })?;
    let deadlocked = parse_u32_kv(summary_line, "deadlocked=").ok_or_else(|| {
        ConformanceError::InvariantViolation(
            "lattice sim output missing `deadlocked=<N>`".to_owned(),
        )
    })?;
    if scenarios == 0
        || completed != scenarios
        || deadlocked != 0
        || !summary_line.contains("(100%)")
    {
        return Err(ConformanceError::InvariantViolation(format!(
            "lattice sim --all-branches failed for `{workflow_name}`: {summary_line}"
        )));
    }
    Ok(())
}

fn parse_u32_kv(line: &str, key: &str) -> Option<u32> {
    let (_, after) = line.split_once(key)?;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u32>().ok()
}

/// Verify Kamacite, Mneme, and Anti-Goodhart RSI Day-0 invariants across
/// `docs/architecture.mneme`, `docs/rsi-and-incident-guards.md`, `mantle.ncl`, `Cargo.toml`,
/// `contracts/ouroboros-contracts.ncl`, `workflows/rsi-campaign.ncl`, and
/// `kiln_domain::CONSTITUTIONAL_TCB_FILES`.
pub fn verify_kamacite_mneme_and_rsi_native(root: &Path) -> Result<(), ConformanceError> {
    let mneme_path = root.join(REQUIRED_ARCHITECTURE_MNEME);
    if !mneme_path.is_file() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing required Mneme architecture contract: {REQUIRED_ARCHITECTURE_MNEME}"
        )));
    }
    let mneme_text = read_text(&mneme_path)?;
    check_architecture_mneme_rsi_and_incident_guards(&mneme_text)?;

    let runbook_path = root.join(REQUIRED_RSI_INCIDENT_RUNBOOK);
    if !runbook_path.is_file() || read_text(&runbook_path)?.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing or empty RSI/incident-guard runbook: {REQUIRED_RSI_INCIDENT_RUNBOOK}"
        )));
    }

    let mantle_path = root.join("mantle.ncl");
    if !mantle_path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Mantle-native manifest: mantle.ncl".to_string(),
        ));
    }
    let mantle_text = read_text(&mantle_path)?;
    check_kamacite_mneme_rsi_mantle_invariants(&mantle_text)?;

    let contracts_text = read_text(&root.join(REQUIRED_OUROBOROS_CONTRACTS_FILE))?;
    check_ouroboros_contracts_invariants(&contracts_text)?;

    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let has_campaign_core = cargo_toml
        .lines()
        .map(strip_toml_comment)
        .any(|line| line.contains("campaign-core ="));
    if !has_campaign_core {
        return Err(ConformanceError::InvariantViolation(
            "root Cargo.toml missing required `campaign-core =` dependency".to_string(),
        ));
    }

    verify_workflow_file_clean(
        root,
        REQUIRED_RSI_CAMPAIGN_WORKFLOW,
        "Anti-Goodhart RSI workflow",
    )?;
    let rsi_wf_text = read_text(&root.join(REQUIRED_RSI_CAMPAIGN_WORKFLOW))?;
    check_rsi_campaign_workflow_invariants(&rsi_wf_text)?;

    if !kiln_domain::CONSTITUTIONAL_TCB_FILES.contains(&REQUIRED_RSI_TCB_FILE) {
        return Err(ConformanceError::InvariantViolation(format!(
            "`{REQUIRED_RSI_TCB_FILE}` must be frozen in kiln_domain::CONSTITUTIONAL_TCB_FILES"
        )));
    }

    Ok(())
}

/// Verify Cairn-Only Self-Build invariants: orchestrator script, zero-shell-glue Lattice DAG,
/// pre-commit hook wiring, `mantle.ncl` declaration, `schema_version = 1` claim-units manifest,
/// and seeded active or archived Cairn backlog.
pub fn verify_cairn_only_self_build(root: &Path) -> Result<(), ConformanceError> {
    verify_cairn_self_build_workflow_and_hooks(root)?;
    verify_cairn_self_build_manifests_and_backlog(root)
}

fn verify_cairn_self_build_workflow_and_hooks(root: &Path) -> Result<(), ConformanceError> {
    let script = root.join("scripts/cairn_self_build.nu");
    if !script.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Cairn-only self-build orchestrator: scripts/cairn_self_build.nu"
                .to_string(),
        ));
    }

    let wf_path = root.join("workflows/cairn-self-build.ncl");
    if !wf_path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Cairn-only self-build workflow: workflows/cairn-self-build.ncl"
                .to_string(),
        ));
    }
    let wf_text = read_text(&wf_path)?;
    if !wf_text.contains("cairn-build-gate") {
        return Err(ConformanceError::InvariantViolation(
            "workflows/cairn-self-build.ncl must invoke `kiln2 cairn-build-gate`".to_string(),
        ));
    }
    if let Some((line, token)) = find_forbidden_shell_glue_in_workflow(&wf_text).first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "workflows/cairn-self-build.ncl:{line} contains forbidden shell-glue `{token}`"
        )));
    }
    if let Some((line, run)) = find_placeholder_digests_in_workflow(&wf_text).first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "workflows/cairn-self-build.ncl:{line} contains forbidden synthetic placeholder digest `{run}`"
        )));
    }

    let precommit = read_text(&root.join("workflows/pre-commit.ncl"))?;
    if !precommit.contains("workflows/cairn-self-build.ncl")
        || !precommit.contains("scripts/cairn_self_build.nu")
    {
        return Err(ConformanceError::InvariantViolation(
            "workflows/pre-commit.ncl must validate workflows/cairn-self-build.ncl and run scripts/cairn_self_build.nu"
                .to_string(),
        ));
    }
    Ok(())
}

fn verify_cairn_self_build_manifests_and_backlog(root: &Path) -> Result<(), ConformanceError> {
    let mantle_text = read_text(&root.join("mantle.ncl"))?;
    for required in [
        "cairn_only_self_build",
        "enforce_no_cairn_no_land = true",
        "ouroboros/cairn-",
    ] {
        if !mantle_text.contains(required) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl missing required Cairn-only self-build declaration `{required}`"
            )));
        }
    }

    let claim_units = read_text(&root.join(".cairn/claim-units.ncl"))?;
    if !claim_units.contains("schema_version = 1") {
        return Err(ConformanceError::InvariantViolation(
            ".cairn/claim-units.ncl must declare `schema_version = 1` for `cairn footprints kiln-claims`"
                .to_string(),
        ));
    }

    let changes_dir = root.join(".cairn/changes");
    let archive_dir = root.join(".cairn/archive");
    let has_cairn_footprint =
        dir_has_cairn_footprint(&changes_dir)? || dir_has_cairn_footprint(&archive_dir)?;
    if !has_cairn_footprint {
        return Err(ConformanceError::InvariantViolation(
            ".cairn/changes/ or .cairn/archive/ must contain at least one Cairn with footprint.json"
                .to_string(),
        ));
    }
    Ok(())
}

fn dir_has_cairn_footprint(dir: &Path) -> Result<bool, ConformanceError> {
    if !dir.is_dir() {
        return Ok(false);
    }
    let has_footprint = fs::read_dir(dir)
        .map_err(|err| ConformanceError::Io {
            path: dir.to_path_buf(),
            message: err.to_string(),
        })?
        .filter_map(Result::ok)
        .any(|entry| entry.path().join("footprint.json").is_file());
    Ok(has_footprint)
}
