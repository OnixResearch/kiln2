use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use kiln_domain::{
    CRYPTO_AGILITY_POSTURE_SCHEMA, CryptoAgilityComplianceProfile, CryptoAgilityDescriptor,
    CryptoAgilityViolation, SignatureAlgorithm, TlsKexGroup, TlsKexPolicy,
    evaluate_crypto_agility_policy, is_lowercase_git_oid, validate_signature_algorithm_metadata,
    verify_negotiated_kex_group,
};
use serde::{Deserialize, Serialize};

use crate::types::{ConformanceError, extract_quoted_strings, read_text, strip_toml_comment};

/// Canonical schema identifier for `cohort-pins.json`.
pub const COHORT_PINS_SCHEMA: &str = "onix.cohort-pins.v1";

/// VCS metadata declared in `cohort-pins.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortVcsPins {
    pub canonical: String,
    pub mirror: String,
}

/// Single sibling repository pin entry in `cohort-pins.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortSiblingPin {
    pub path: String,
    pub head: String,
    pub crates: Vec<String>,
}

/// Parsed `cohort-pins.json` manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortPinsManifest {
    pub schema: String,
    pub repo: String,
    pub vcs: CohortVcsPins,
    pub build_system: String,
    pub store_prefix: String,
    pub siblings: BTreeMap<String, CohortSiblingPin>,
}

fn is_repeated_char_placeholder(hex: &str) -> bool {
    let Some(first) = hex.bytes().next() else {
        return true;
    };
    hex.bytes().all(|b| b == first)
}

fn contains_forbidden_host_path(path: &str) -> bool {
    let linux_home = concat!("/", "home", "/");
    let macos_users = concat!("/", "Users", "/");
    path.contains(linux_home) || path.contains(macos_users)
}

/// Extract all `../<sibling>` crate dependencies from `[workspace.dependencies]` in root `Cargo.toml`.
pub fn parse_workspace_sibling_crates(
    cargo_toml: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, ConformanceError> {
    let mut in_ws_deps = false;
    let mut siblings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_ws_deps = line == "[workspace.dependencies]";
            continue;
        }
        if !in_ws_deps {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let crate_name = lhs.trim();
        if crate_name.is_empty() {
            continue;
        }
        let Some(path_idx) = rhs.find("path") else {
            continue;
        };
        let Some(after_path) = rhs.get(path_idx + 4..) else {
            continue;
        };
        let after_eq = after_path.trim_start().strip_prefix('=');
        let Some(val_part) = after_eq else {
            continue;
        };
        let mut quoted = Vec::new();
        extract_quoted_strings(val_part, &mut quoted);
        let Some(path_val) = quoted.first() else {
            continue;
        };
        if contains_forbidden_host_path(path_val) {
            return Err(ConformanceError::InvariantViolation(format!(
                "Cargo.toml dependency `{crate_name}` contains forbidden absolute host path `{path_val}`"
            )));
        }
        if let Some(rest) = path_val.strip_prefix("../") {
            let sibling = rest.split('/').next().unwrap_or("");
            if sibling.is_empty() || sibling == "." || sibling == ".." {
                return Err(ConformanceError::InvariantViolation(format!(
                    "Cargo.toml dependency `{crate_name}` has malformed sibling path `{path_val}`"
                )));
            }
            siblings
                .entry(sibling.to_owned())
                .or_default()
                .insert(crate_name.to_owned());
        }
    }

    Ok(siblings)
}

fn validate_cohort_sibling_pins(
    manifest: &CohortPinsManifest,
) -> Result<(BTreeMap<String, BTreeSet<String>>, usize), ConformanceError> {
    let mut pinned_siblings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut total_crates = 0usize;

    for (sibling, pin) in &manifest.siblings {
        let expected_path = format!("../{sibling}");
        if pin.path != expected_path || contains_forbidden_host_path(&pin.path) {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json sibling `{sibling}` path must be `{expected_path}`, found `{}`",
                pin.path
            )));
        }
        if !is_lowercase_git_oid(&pin.head)
            || pin.head.len() != 40
            || is_repeated_char_placeholder(&pin.head)
        {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json sibling `{sibling}` has invalid or placeholder 40-hex git head `{}`",
                pin.head
            )));
        }
        if pin.crates.is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json sibling `{sibling}` must list at least one crate"
            )));
        }
        let mut set = BTreeSet::new();
        for crate_name in &pin.crates {
            let trimmed = crate_name.trim();
            if trimmed.is_empty() || !set.insert(trimmed.to_owned()) {
                return Err(ConformanceError::InvariantViolation(format!(
                    "cohort-pins.json sibling `{sibling}` has empty or duplicate crate `{crate_name}`"
                )));
            }
            total_crates = total_crates.saturating_add(1);
        }
        pinned_siblings.insert(sibling.clone(), set);
    }

    Ok((pinned_siblings, total_crates))
}

/// Validate `cohort-pins.json` structure and strict bidirectional sibling crate parity against `Cargo.toml`.
pub fn check_cohort_pins_parity(
    cargo_toml: &str,
    cohort_pins_json: &str,
) -> Result<usize, ConformanceError> {
    let manifest: CohortPinsManifest =
        serde_json::from_str(cohort_pins_json).map_err(|err| ConformanceError::Parse {
            path: Path::new("cohort-pins.json").to_path_buf(),
            message: err.to_string(),
        })?;

    if manifest.schema != COHORT_PINS_SCHEMA {
        return Err(ConformanceError::InvariantViolation(format!(
            "cohort-pins.json schema must be `{COHORT_PINS_SCHEMA}`, found `{}`",
            manifest.schema
        )));
    }
    if manifest.repo != "OnixResearch/kiln2" {
        return Err(ConformanceError::InvariantViolation(format!(
            "cohort-pins.json repo must be `OnixResearch/kiln2`, found `{}`",
            manifest.repo
        )));
    }
    if manifest.vcs.canonical != "pijul" || manifest.vcs.mirror != "git-one-way" {
        return Err(ConformanceError::InvariantViolation(
            "cohort-pins.json vcs must declare canonical=`pijul` and mirror=`git-one-way`"
                .to_owned(),
        ));
    }
    if manifest.build_system != "mantle-native" || manifest.store_prefix != "/mantle/store" {
        return Err(ConformanceError::InvariantViolation(
            "cohort-pins.json must declare build_system=`mantle-native` and store_prefix=`/mantle/store`"
                .to_owned(),
        ));
    }

    let cargo_siblings = parse_workspace_sibling_crates(cargo_toml)?;
    let (pinned_siblings, total_crates) = validate_cohort_sibling_pins(&manifest)?;

    for (sibling, expected_crates) in &cargo_siblings {
        let Some(actual_crates) = pinned_siblings.get(sibling) else {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json is missing sibling `{sibling}` referenced in Cargo.toml"
            )));
        };
        let missing: Vec<&str> = expected_crates
            .difference(actual_crates)
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json sibling `{sibling}` is missing Cargo.toml crate(s): {}",
                missing.join(", ")
            )));
        }
        let extra: Vec<&str> = actual_crates
            .difference(expected_crates)
            .map(String::as_str)
            .collect();
        if !extra.is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json sibling `{sibling}` declares unreferenced crate(s): {}",
                extra.join(", ")
            )));
        }
    }

    for sibling in pinned_siblings.keys() {
        if !cargo_siblings.contains_key(sibling) {
            return Err(ConformanceError::InvariantViolation(format!(
                "cohort-pins.json declares unreferenced sibling `{sibling}` not present in Cargo.toml"
            )));
        }
    }

    Ok(total_crates)
}

/// Verify `cohort-pins.json` against root `Cargo.toml` at `root`.
pub fn verify_cohort_pins_parity(root: &Path) -> Result<usize, ConformanceError> {
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let cohort_pins = read_text(&root.join("cohort-pins.json"))?;
    check_cohort_pins_parity(&cargo_toml, &cohort_pins)
}

/// Verify root `Cargo.toml` configures `rustls` and `noq` with PQ-capable `aws-lc-rs` +
/// `prefer-post-quantum` rather than classical-only `ring`.
pub fn check_pqc_transport_manifest_invariants(cargo_toml: &str) -> Result<(), ConformanceError> {
    let mut in_ws_deps = false;
    let mut saw_rustls_pq = false;
    let mut saw_noq_aws_lc = false;

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_ws_deps = line == "[workspace.dependencies]";
            continue;
        }
        if !in_ws_deps {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        match lhs.trim() {
            "rustls" => {
                let mut quoted = Vec::new();
                extract_quoted_strings(rhs, &mut quoted);
                let has_aws_lc = quoted.iter().any(|s| s == "aws_lc_rs" || s == "aws-lc-rs");
                let has_pq = quoted.iter().any(|s| s == "prefer-post-quantum");
                let has_ring = quoted.iter().any(|s| s == "ring");
                if has_ring || !has_aws_lc || !has_pq {
                    return Err(ConformanceError::InvariantViolation(
                        "Cargo.toml `rustls` must enable `aws_lc_rs` + `prefer-post-quantum` without classical-only `ring`"
                            .to_owned(),
                    ));
                }
                saw_rustls_pq = true;
            }
            "noq" => {
                let mut quoted = Vec::new();
                extract_quoted_strings(rhs, &mut quoted);
                let has_aws_lc = quoted.iter().any(|s| s == "aws-lc-rs");
                let has_ring = quoted.iter().any(|s| s == "ring");
                if has_ring || !has_aws_lc {
                    return Err(ConformanceError::InvariantViolation(
                        "Cargo.toml `noq` must enable `aws-lc-rs` without classical-only `ring`"
                            .to_owned(),
                    ));
                }
                saw_noq_aws_lc = true;
            }
            _ => {}
        }
    }

    if !saw_rustls_pq {
        return Err(ConformanceError::InvariantViolation(
            "Cargo.toml [workspace.dependencies] is missing PQ-enabled `rustls`".to_owned(),
        ));
    }
    if !saw_noq_aws_lc {
        return Err(ConformanceError::InvariantViolation(
            "Cargo.toml [workspace.dependencies] is missing `aws-lc-rs`-enabled `noq`".to_owned(),
        ));
    }
    Ok(())
}

/// Verify root `Cargo.toml` wires pure-Rust `#![no_std]` `fips204` (`ml-dsa-87`,
/// `default-features = false`) for real FIPS 204 ML-DSA-87 verification.
pub fn check_pqc_signature_manifest_invariants(cargo_toml: &str) -> Result<(), ConformanceError> {
    let mut in_ws_deps = false;
    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_ws_deps = line == "[workspace.dependencies]";
            continue;
        }
        if !in_ws_deps {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() == "fips204" {
            let mut quoted = Vec::new();
            extract_quoted_strings(rhs, &mut quoted);
            let compact: String = rhs.chars().filter(|c| !c.is_whitespace()).collect();
            let no_default = compact.contains("default-features=false");
            let has_ml_dsa_87 = quoted.iter().any(|s| s == "ml-dsa-87");
            let has_default_rng = quoted.iter().any(|s| s == "default-rng");
            if !no_default || !has_ml_dsa_87 || has_default_rng {
                return Err(ConformanceError::InvariantViolation(
                    "Cargo.toml `fips204` must set `default-features = false` with `ml-dsa-87` and zero `default-rng`"
                        .to_owned(),
                ));
            }
            return Ok(());
        }
    }
    Err(ConformanceError::InvariantViolation(
        "Cargo.toml [workspace.dependencies] is missing `#![no_std]` `fips204` (`ml-dsa-87`)"
            .to_owned(),
    ))
}

/// Verify CNSA 2.0 / USG Article 4687735 crypto-agility readiness invariants across `Cargo.toml`
/// and the `kiln-domain` pure `#![no_std]` PQC policy kernel.
pub fn verify_pqc_crypto_agility_invariants(root: &Path) -> Result<(), ConformanceError> {
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    check_pqc_transport_manifest_invariants(&cargo_toml)?;
    check_pqc_signature_manifest_invariants(&cargo_toml)?;

    // Verify all 4 typed signature algorithms enforce exact RFC 8032 / FIPS 204 / FIPS 205 sizes.
    for alg in [
        SignatureAlgorithm::Ed25519,
        SignatureAlgorithm::MlDsa87,
        SignatureAlgorithm::SlhDsaShake256f,
        SignatureAlgorithm::HybridEd25519MlDsa87,
    ] {
        validate_signature_algorithm_metadata(alg, alg.public_key_bytes(), alg.signature_bytes())
            .map_err(|e| ConformanceError::InvariantViolation(e.to_string()))?;
    }

    // Verify strict PQ transport rejects classical X25519 downgrade fail-closed.
    if verify_negotiated_kex_group(TlsKexPolicy::StrictHybridPqOnly, TlsKexGroup::X25519).is_ok() {
        return Err(ConformanceError::InvariantViolation(
            "StrictHybridPqOnly must reject classical X25519 negotiation".to_owned(),
        ));
    }

    // Verify classical-only signatures without explicit non-claims fail closed.
    let unstated_classical = CryptoAgilityDescriptor {
        schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_owned(),
        signature_algorithm: SignatureAlgorithm::Ed25519,
        tls_kex_policy: TlsKexPolicy::StrictHybridPqOnly,
        tls_provider: "aws-lc-rs".to_owned(),
        non_claims: vec!["unrelated non-claim".to_owned()],
    };
    let denied = evaluate_crypto_agility_policy(
        CryptoAgilityComplianceProfile::StrictPqTransportAndTransitionSign,
        &unstated_classical,
    );
    if denied.admitted
        || !denied
            .violations
            .contains(&CryptoAgilityViolation::MissingClassicalSignatureNonClaim)
    {
        return Err(ConformanceError::InvariantViolation(
            "crypto-agility policy must deny Ed25519 signatures lacking explicit classical non-claim"
                .to_owned(),
        ));
    }

    // Verify strict CNSA 2.0 posture admits ML-DSA-87 + ML-KEM-1024 + aws-lc-rs.
    let cnsa_full = CryptoAgilityDescriptor {
        schema: CRYPTO_AGILITY_POSTURE_SCHEMA.to_owned(),
        signature_algorithm: SignatureAlgorithm::MlDsa87,
        tls_kex_policy: TlsKexPolicy::StrictCnsa20MlKem1024Only,
        tls_provider: "aws-lc-rs".to_owned(),
        non_claims: vec![
            "static crypto-agility posture verification does not prove remote host hardware RNG integrity"
                .to_owned(),
        ],
    };
    let admitted = evaluate_crypto_agility_policy(
        CryptoAgilityComplianceProfile::StrictCnsa20Full,
        &cnsa_full,
    );
    if !admitted.admitted
        || !admitted.quantum_resistant_transport
        || !admitted.quantum_resistant_signatures
    {
        return Err(ConformanceError::InvariantViolation(format!(
            "CNSA 2.0 full posture failed admission unexpectedly: {:?}",
            admitted.violations
        )));
    }

    Ok(())
}
