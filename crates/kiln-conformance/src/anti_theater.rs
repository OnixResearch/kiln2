use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::rust_lexer::{collect_production_rust_files, extract_production_lines};
use crate::types::{ConformanceError, read_text};

/// Ban 1 rule ID: self-hash verification tautology (`blake3::hash(x)` checked against `x`).
pub const BAN1_RULE_ID: &str = "octet.anti_theater.ban1_self_hash_tautology";

/// Ban 2 rule ID: self-referential public-key verification without `PinnedTrustRoot`.
pub const BAN2_RULE_ID: &str = "octet.anti_theater.ban2_self_referential_pubkey";

/// Ban 3 rule ID: silent `.unwrap_or(0)` / `.unwrap_or_default()` in compiler reg/stack tables.
pub const BAN3_RULE_ID: &str = "octet.anti_theater.ban3_regalloc_unwrap_or_zero";

/// Ban 4 rule ID: raw `std::fs::*` or `Command::new(...).arg(s)` outside allowlisted crates.
pub const BAN4_RULE_ID: &str = "octet.anti_theater.ban4_raw_fs_or_command_arg";

/// Relative path to the audited Ban 4 allowlist ratchet JSON file.
pub const ALLOWLIST_RATCHET_PATH: &str = "checks/octet-anti-theater/allowlist-ratchet.json";

/// Relative path to the workspace quality-ratchet JSON file.
pub const QUALITY_RATCHET_PATH: &str = ".cairn/quality-ratchet.json";

/// Relative path to the anti-theater fixture directory.
pub const ANTI_THEATER_FIXTURES_DIR: &str = "checks/octet-anti-theater/fixtures";

/// All 7 shipped `kiln2` production crate source trees scanned fail-closed against Bans 1-4.
pub const SHIPPED_CRATE_SRC_DIRS: [&str; 7] = [
    "crates/kiln-domain/src",
    "crates/kiln-aspen-actors/src",
    "crates/kiln-lattice-compiler/src",
    "crates/kiln-projections/src",
    "crates/kiln-forge-github/src",
    "crates/kiln-forge-radicle/src",
    "crates/kiln-cli/src",
];

const HASH_FN_NAMES: [&str; 3] = ["blake3::hash", "blake3_hash_hex", "Blake3Hex64::hash_bytes"];
const BAN1_VERIFIER_PREFIXES: [&str; 4] = ["verify_", "check_", "validate_", "assert_"];
const BAN2_VERIFIER_PREFIXES: [&str; 4] = ["verify_", "check_", "validate_", "ed25519_verify"];
const PUBKEY_FIELDS: [&str; 6] = [
    "pubkey",
    "pub_key",
    "public_key",
    "verifying_key",
    "pubkey_hex",
    "signer_pubkey",
];
const METHOD_PUBKEY_FIELDS: [&str; 4] = ["pubkey", "pub_key", "public_key", "verifying_key"];
const COMPILER_PATH_TOKENS: [&str; 9] = [
    "regalloc", "codegen", "compiler", "stack", "frame", "isel", "emit", "lowering", "ir",
];
const REG_STACK_LINE_TOKENS: [&str; 12] = [
    "reg_table",
    "slot_table",
    "stack_offset",
    "frame_offset",
    "offset_table",
    "reg_map",
    "spill_slot",
    "vreg",
    "phys_reg",
    "reg_alloc",
    "stack_slot",
    "local_offset",
];
const ZERO_INT_SUFFIXES: [&str; 10] = [
    "i8", "i16", "i32", "i64", "isize", "u8", "u16", "u32", "u64", "usize",
];
const NEGATIVE_FIXTURES: [(&str, &str); 4] = [
    ("negative_ban1_self_hash.rs", BAN1_RULE_ID),
    ("negative_ban2_self_referential_pubkey.rs", BAN2_RULE_ID),
    ("negative_ban3_regalloc_unwrap_or_zero.rs", BAN3_RULE_ID),
    ("negative_ban4_raw_fs_and_command_arg.rs", BAN4_RULE_ID),
];

/// Single Octet anti-theater violation (Bans 1-4).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AntiTheaterFinding {
    pub rule_id: String,
    pub file: String,
    pub line: usize,
    pub symbol: String,
    pub message: String,
    pub remediation: String,
}

impl fmt::Display for AntiTheaterFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}:{} ({}): {}",
            self.rule_id, self.file, self.line, self.symbol, self.message
        )
    }
}

/// Parsed `checks/octet-anti-theater/allowlist-ratchet.json` configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AllowlistRatchet {
    pub schema: String,
    pub repo: String,
    pub zero_new_suppression: bool,
    pub max_allowlist_entries: usize,
    pub audited_capability_allowlist: Vec<String>,
    pub required_zero_ceiling_quality_ratchet_scopes: Vec<String>,
}

/// Aggregated anti-theater scan report across one or more Rust source files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AntiTheaterReport {
    pub scanned_files: usize,
    pub findings: Vec<AntiTheaterFinding>,
}

#[derive(Deserialize)]
struct QualityRatchetFile {
    scopes: BTreeMap<String, QualityRatchetScope>,
}

#[derive(Deserialize)]
struct QualityRatchetScope {
    bug_class_allow_max: usize,
}

/// Load and validate `checks/octet-anti-theater/allowlist-ratchet.json` under `root`.
pub fn load_allowlist_ratchet(root: &Path) -> Result<AllowlistRatchet, ConformanceError> {
    let path = root.join(ALLOWLIST_RATCHET_PATH);
    let raw = read_text(&path)?;
    let ratchet: AllowlistRatchet =
        serde_json::from_str(&raw).map_err(|err| ConformanceError::Parse {
            path: path.clone(),
            message: err.to_string(),
        })?;
    if ratchet.audited_capability_allowlist.len() > ratchet.max_allowlist_entries {
        return Err(ConformanceError::InvariantViolation(format!(
            "audited_capability_allowlist length ({}) exceeds ratchet ceiling ({})",
            ratchet.audited_capability_allowlist.len(),
            ratchet.max_allowlist_entries
        )));
    }
    Ok(ratchet)
}

/// Return whether `rel_path` falls under an audited Ban 4 capability allowlist prefix.
pub fn is_ban4_allowlisted(rel_path: &str, allowlist: &[String]) -> bool {
    let norm = normalize_rel_path(rel_path);
    allowlist
        .iter()
        .any(|prefix| norm == *prefix || norm.starts_with(prefix.as_str()))
}

/// Scan a single Rust source string for Octet anti-theater Bans 1-4, skipping `#[cfg(test)]`.
pub fn scan_anti_theater_source(
    rel_path: &str,
    source: &str,
    allowlist: &[String],
) -> Vec<AntiTheaterFinding> {
    let prod_lines = extract_production_lines(source);
    let allow_ban4 = is_ban4_allowlisted(rel_path, allowlist);
    let path_looks_compiler = path_is_compiler_module(rel_path);
    let mut self_hashed_bindings = BTreeMap::new();
    let mut findings = Vec::new();

    for line in &prod_lines {
        let code = line.code_tokens_only.as_str();
        if code.trim().is_empty() {
            continue;
        }
        record_self_hashed_binding(code, &mut self_hashed_bindings);
        scan_ban1_line(
            rel_path,
            line.line_number,
            code,
            &self_hashed_bindings,
            &mut findings,
        );
        scan_ban2_line(rel_path, line.line_number, code, &mut findings);
        scan_ban3_line(
            rel_path,
            line.line_number,
            code,
            path_looks_compiler,
            &mut findings,
        );
        if !allow_ban4 {
            scan_ban4_line(rel_path, line.line_number, code, &mut findings);
        }
    }

    findings
}

/// Scan a single Rust source file on disk against Octet anti-theater Bans 1-4.
pub fn scan_anti_theater_file(
    root: &Path,
    path: &Path,
    allowlist: &[String],
) -> Result<Vec<AntiTheaterFinding>, ConformanceError> {
    let source = read_text(path)?;
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    Ok(scan_anti_theater_source(&rel_str, &source, allowlist))
}

/// Scan all 7 shipped `kiln2` production crate trees fail-closed against Bans 1-4.
pub fn scan_shipped_crates_anti_theater(
    root: &Path,
    allowlist: &[String],
) -> Result<AntiTheaterReport, ConformanceError> {
    let shipped_dirs: Vec<PathBuf> = SHIPPED_CRATE_SRC_DIRS
        .iter()
        .map(|rel| root.join(rel))
        .collect();
    for dir in &shipped_dirs {
        if !dir.is_dir() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required shipped crate source directory {}",
                dir.display()
            )));
        }
    }

    let prod_files = collect_production_rust_files(root)?;
    let mut scanned_files = 0usize;
    let mut findings = Vec::new();
    for file in &prod_files {
        if !shipped_dirs.iter().any(|dir| file.starts_with(dir)) {
            continue;
        }
        scanned_files = scanned_files.saturating_add(1);
        findings.extend(scan_anti_theater_file(root, file, allowlist)?);
    }

    Ok(AntiTheaterReport {
        scanned_files,
        findings,
    })
}

/// Verify `.cairn/quality-ratchet.json` enforces `bug_class_allow_max == 0` for all required scopes.
pub fn verify_quality_ratchet_zero_ceilings(
    root: &Path,
    ratchet: &AllowlistRatchet,
) -> Result<(), ConformanceError> {
    let qr_path = root.join(QUALITY_RATCHET_PATH);
    let raw = read_text(&qr_path)?;
    let qr: QualityRatchetFile =
        serde_json::from_str(&raw).map_err(|err| ConformanceError::Parse {
            path: qr_path.clone(),
            message: err.to_string(),
        })?;

    for scope in &ratchet.required_zero_ceiling_quality_ratchet_scopes {
        let Some(entry) = qr.scopes.get(scope) else {
            return Err(ConformanceError::InvariantViolation(format!(
                "{QUALITY_RATCHET_PATH} missing required scope `{scope}`"
            )));
        };
        if entry.bug_class_allow_max != 0 {
            return Err(ConformanceError::InvariantViolation(format!(
                "quality ratchet scope `{scope}` has bug_class_allow_max={}, expected 0",
                entry.bug_class_allow_max
            )));
        }
    }
    Ok(())
}

/// Verify all 4 negative fixtures fail closed with their exact rule IDs and `positive_clean.rs` passes.
pub fn verify_anti_theater_fixtures(
    root: &Path,
    allowlist: &[String],
) -> Result<(), ConformanceError> {
    let fixtures_dir = root.join(ANTI_THEATER_FIXTURES_DIR);
    for (filename, expected_rule) in NEGATIVE_FIXTURES {
        let fixture_path = fixtures_dir.join(filename);
        let findings = scan_anti_theater_file(root, &fixture_path, allowlist)?;
        let matched = findings.iter().any(|f| f.rule_id == expected_rule);
        if !matched {
            return Err(ConformanceError::InvariantViolation(format!(
                "negative fixture `{filename}` did not emit expected rule `{expected_rule}` (got {findings:?})"
            )));
        }
    }

    let clean_path = fixtures_dir.join("positive_clean.rs");
    let clean_findings = scan_anti_theater_file(root, &clean_path, allowlist)?;
    if !clean_findings.is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "positive_clean.rs emitted {} unexpected anti-theater finding(s): {clean_findings:?}",
            clean_findings.len()
        )));
    }
    Ok(())
}

/// Run the full Octet anti-theater verification suite:
/// fixtures (Bans 1-4 negative + positive clean), all 7 shipped crates, and quality-ratchet ceilings.
pub fn verify_anti_theater_fixtures_and_crates(root: &Path) -> Result<(), ConformanceError> {
    let ratchet = load_allowlist_ratchet(root)?;
    verify_anti_theater_fixtures(root, &ratchet.audited_capability_allowlist)?;

    let report = scan_shipped_crates_anti_theater(root, &ratchet.audited_capability_allowlist)?;
    if report.scanned_files == 0 {
        return Err(ConformanceError::InvariantViolation(
            "anti-theater scanner found zero production Rust files across shipped crates"
                .to_string(),
        ));
    }
    if let Some(first) = report.findings.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{} Octet anti-theater violation(s) in shipped crates; first: {first}",
            report.findings.len()
        )));
    }

    verify_quality_ratchet_zero_ceilings(root, &ratchet)
}

fn normalize_rel_path(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    let mut trimmed = replaced.as_str();
    loop {
        if let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('/') {
            trimmed = rest;
        } else if let Some(rest) = trimmed.strip_prefix('.') {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.to_string()
}

fn path_is_compiler_module(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    COMPILER_PATH_TOKENS
        .iter()
        .any(|token| lower.contains(token))
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_expr_char(ch: char) -> bool {
    is_ident_continue(ch) || ch == '.'
}

fn is_binding_subj_char(ch: char) -> bool {
    is_ident_continue(ch) || matches!(ch, '.' | '(' | ')')
}

fn starts_at_word_boundary(text: &str, byte_idx: usize) -> bool {
    text.get(..byte_idx)
        .and_then(|prefix| prefix.chars().next_back())
        .is_none_or(|ch| !is_ident_continue(ch))
}

fn ends_at_word_boundary(text: &str, end_idx: usize) -> bool {
    text.get(end_idx..)
        .and_then(|suffix| suffix.chars().next())
        .is_none_or(|ch| !is_ident_continue(ch))
}

fn preceded_by_fn_keyword(text: &str, byte_idx: usize) -> bool {
    let before = text.get(..byte_idx).unwrap_or("").trim_end();
    if let Some(prefix) = before.strip_suffix("fn") {
        prefix
            .chars()
            .next_back()
            .is_none_or(|ch| !is_ident_continue(ch))
    } else {
        false
    }
}

fn take_while_str(text: &str, pred: fn(char) -> bool) -> (&str, &str) {
    for (idx, ch) in text.char_indices() {
        if !pred(ch) {
            return (
                text.get(..idx).unwrap_or(text),
                text.get(idx..).unwrap_or(""),
            );
        }
    }
    (text, "")
}

fn extract_balanced_parens(text: &str, open_idx: usize) -> Option<(&str, usize)> {
    let after_open = text.get(open_idx + 1..)?;
    let mut depth = 1usize;
    for (rel_idx, ch) in after_open.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let inner = after_open.get(..rel_idx)?;
                    return Some((inner, open_idx + 1 + rel_idx + 1));
                }
            }
            ';' if depth == 1 => return None,
            _ => {}
        }
    }
    None
}

fn contains_bounded_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(slice) = haystack.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let start = offset + rel;
        let end = start + needle.len();
        if starts_at_word_boundary(haystack, start) && ends_at_word_boundary(haystack, end) {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn contains_root_field_access(haystack: &str, root: &str) -> bool {
    let pattern = format!("{root}.");
    let mut offset = 0usize;
    while let Some(slice) = haystack.get(offset..) {
        let Some(rel) = slice.find(&pattern) else {
            break;
        };
        let start = offset + rel;
        if starts_at_word_boundary(haystack, start) {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn record_self_hashed_binding(code: &str, bindings: &mut BTreeMap<String, String>) {
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find("let") else {
            break;
        };
        let start = offset + rel;
        let after_let = start + 3;
        if starts_at_word_boundary(code, start)
            && code
                .get(after_let..)
                .and_then(|s| s.chars().next())
                .is_some_and(char::is_whitespace)
            && let Some((var, subj)) =
                parse_expected_hash_binding(code.get(after_let..).unwrap_or(""))
        {
            bindings.insert(var.to_string(), subj.to_string());
        }
        offset = after_let;
    }
}

fn parse_expected_hash_binding(after_let: &str) -> Option<(&str, &str)> {
    let mut rest = after_let.trim_start();
    if let Some(after_mut) = rest.strip_prefix("mut")
        && after_mut.chars().next().is_some_and(char::is_whitespace)
    {
        rest = after_mut.trim_start();
    }
    let (var, tail) = take_while_str(rest, is_ident_continue);
    if !var.starts_with("expected_") {
        return None;
    }
    let after_eq = tail.trim_start().strip_prefix('=')?.trim_start();
    let hash_call = HASH_FN_NAMES
        .iter()
        .find_map(|name| after_eq.strip_prefix(name))?;
    let paren_tail = hash_call.trim_start();
    if !paren_tail.starts_with('(') {
        return None;
    }
    let (inner, _) = extract_balanced_parens(paren_tail, 0)?;
    let subj = inner
        .trim()
        .strip_prefix('&')
        .unwrap_or(inner.trim())
        .trim();
    if !subj.is_empty() && subj.chars().all(is_binding_subj_char) {
        Some((var, subj))
    } else {
        None
    }
}

fn find_verifier_calls<'a>(code: &'a str, prefixes: &[&str]) -> Vec<(&'a str, &'a str)> {
    let mut calls = Vec::new();
    let mut cursor = 0usize;
    while let Some(slice) = code.get(cursor..) {
        let Some((rel_start, sym, after_sym)) = next_prefixed_ident(slice, prefixes) else {
            break;
        };
        let abs_start = cursor + rel_start;
        if starts_at_word_boundary(code, abs_start) && !preceded_by_fn_keyword(code, abs_start) {
            let trimmed_after = after_sym.trim_start();
            let ws_len = after_sym.len().saturating_sub(trimmed_after.len());
            if trimmed_after.starts_with('(') {
                let open_idx = abs_start + sym.len() + ws_len;
                if let Some((args, _)) = extract_balanced_parens(code, open_idx) {
                    calls.push((sym, args));
                }
            }
        }
        cursor = abs_start + sym.len().max(1);
    }
    calls
}

fn next_prefixed_ident<'a>(slice: &'a str, prefixes: &[&str]) -> Option<(usize, &'a str, &'a str)> {
    let mut best: Option<usize> = None;
    for prefix in prefixes {
        if let Some(pos) = slice.find(prefix)
            && best.is_none_or(|cur| pos < cur)
        {
            best = Some(pos);
        }
    }
    let rel_start = best?;
    let from = slice.get(rel_start..)?;
    let (sym, rest) = take_while_str(from, |ch| is_ident_continue(ch) || ch == ':');
    Some((rel_start, sym, rest))
}

fn find_inline_hash_call(args: &str) -> Option<(&str, usize, usize)> {
    for hash_fn in HASH_FN_NAMES {
        let mut offset = 0usize;
        while let Some(slice) = args.get(offset..) {
            let Some(rel) = slice.find(hash_fn) else {
                break;
            };
            let start = offset + rel;
            let after_fn = start + hash_fn.len();
            if starts_at_word_boundary(args, start) {
                let tail = args.get(after_fn..).unwrap_or("");
                let trimmed = tail.trim_start();
                let ws = tail.len().saturating_sub(trimmed.len());
                if trimmed.starts_with('(')
                    && let Some((inner, end_idx)) = extract_balanced_parens(args, after_fn + ws)
                {
                    let subj = inner
                        .trim()
                        .strip_prefix('&')
                        .unwrap_or(inner.trim())
                        .trim();
                    if !subj.is_empty() && subj.chars().all(is_expr_char) {
                        return Some((subj, start, end_idx));
                    }
                }
            }
            offset = after_fn;
        }
    }
    None
}

fn scan_ban1_line(
    rel_path: &str,
    line_no: usize,
    code: &str,
    bindings: &BTreeMap<String, String>,
    findings: &mut Vec<AntiTheaterFinding>,
) {
    for (sym, args) in find_verifier_calls(code, &BAN1_VERIFIER_PREFIXES) {
        if let Some((subj, start, end)) = find_inline_hash_call(args) {
            let without_hash = format!(
                "{}{}",
                args.get(..start).unwrap_or(""),
                args.get(end..).unwrap_or("")
            );
            if contains_bounded_token(&without_hash, subj) {
                findings.push(AntiTheaterFinding {
                    rule_id: BAN1_RULE_ID.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    symbol: sym.to_string(),
                    message: format!(
                        "self-hash tautology: passes blake3::hash({subj}) as expected digest to {sym} operating on the same value `{subj}`"
                    ),
                    remediation: "Compare against an independently sourced out-of-band expected Blake3Hex64 digest, never blake3::hash(x) of the same subject.".to_string(),
                });
            }
        } else {
            for (var, subj) in bindings {
                if contains_bounded_token(args, var) && contains_bounded_token(args, subj) {
                    findings.push(AntiTheaterFinding {
                        rule_id: BAN1_RULE_ID.to_string(),
                        file: rel_path.to_string(),
                        line: line_no,
                        symbol: sym.to_string(),
                        message: format!(
                            "self-hash tautology: binding `{var}` was computed via blake3::hash({subj}) and passed to {sym} alongside `{subj}`"
                        ),
                        remediation: "Compare against an independently sourced out-of-band expected Blake3Hex64 digest.".to_string(),
                    });
                }
            }
        }
    }
}

fn scan_ban2_line(
    rel_path: &str,
    line_no: usize,
    code: &str,
    findings: &mut Vec<AntiTheaterFinding>,
) {
    if code.contains("PinnedTrustRoot") {
        return;
    }
    for (sym, args) in find_verifier_calls(code, &BAN2_VERIFIER_PREFIXES) {
        if let Some((root, start, end)) = find_pubkey_field_access(args) {
            let rest = format!(
                "{}{}",
                args.get(..start).unwrap_or(""),
                args.get(end..).unwrap_or("")
            );
            if contains_root_field_access(&rest, root) {
                findings.push(AntiTheaterFinding {
                    rule_id: BAN2_RULE_ID.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    symbol: sym.to_string(),
                    message: format!(
                        "self-referential pubkey verification: {sym} verifies fields of `{root}` using `{root}`'s own deserialized public key without PinnedTrustRoot"
                    ),
                    remediation: "Pass a non-deserializable `&PinnedTrustRoot` constructed from out-of-band trusted configuration.".to_string(),
                });
            }
        }
    }
    scan_ban2_method_calls(rel_path, line_no, code, findings);
}

fn find_pubkey_field_access(args: &str) -> Option<(&str, usize, usize)> {
    for (dot_idx, ch) in args.char_indices() {
        if ch != '.' {
            continue;
        }
        let after_dot = args.get(dot_idx + 1..)?;
        let (field, _) = take_while_str(after_dot, is_ident_continue);
        if !PUBKEY_FIELDS.contains(&field) {
            continue;
        }
        let before_dot = args.get(..dot_idx)?;
        let root_start = find_trailing_ident_start(before_dot)?;
        let root = before_dot.get(root_start..)?;
        if !root
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        {
            continue;
        }
        let span_start = if root_start > 0
            && args
                .get(..root_start)
                .is_some_and(|prefix| prefix.ends_with('&'))
        {
            root_start - 1
        } else {
            root_start
        };
        let span_end = dot_idx + 1 + field.len();
        return Some((root, span_start, span_end));
    }
    None
}

fn find_trailing_ident_start(prefix: &str) -> Option<usize> {
    let mut start = prefix.len();
    for (idx, ch) in prefix.char_indices().rev() {
        if is_ident_continue(ch) {
            start = idx;
        } else {
            break;
        }
    }
    if start < prefix.len() {
        Some(start)
    } else {
        None
    }
}

fn scan_ban2_method_calls(
    rel_path: &str,
    line_no: usize,
    code: &str,
    findings: &mut Vec<AntiTheaterFinding>,
) {
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(".verify") else {
            break;
        };
        let dot_verify = offset + rel;
        let after = code.get(dot_verify + 7..).unwrap_or("");
        let (method_tail, extra_len) = if let Some(rest) = after.strip_prefix("_strict") {
            (rest, 7usize)
        } else {
            (after, 0usize)
        };
        let trimmed = method_tail.trim_start();
        let ws = method_tail.len().saturating_sub(trimmed.len());
        if trimmed.starts_with('(') {
            let open_idx = dot_verify + 7 + extra_len + ws;
            if let Some((args, _)) = extract_balanced_parens(code, open_idx)
                && let Some((root, pk)) =
                    parse_root_and_pk_before(code.get(..dot_verify).unwrap_or(""))
                && contains_root_field_access(args, root)
            {
                findings.push(AntiTheaterFinding {
                    rule_id: BAN2_RULE_ID.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    symbol: format!("{root}.{pk}.verify"),
                    message: format!(
                        "self-referential pubkey verification: `{root}.{pk}.verify(...)` verifies payload from the same struct `{root}` without PinnedTrustRoot"
                    ),
                    remediation: "Pass a non-deserializable `&PinnedTrustRoot` constructed from out-of-band trusted configuration.".to_string(),
                });
            }
        }
        offset = dot_verify + 7;
    }
}

fn parse_root_and_pk_before(prefix: &str) -> Option<(&str, &str)> {
    let pk_start = find_trailing_ident_start(prefix)?;
    let pk = prefix.get(pk_start..)?;
    if !METHOD_PUBKEY_FIELDS.contains(&pk) {
        return None;
    }
    let before_pk = prefix.get(..pk_start)?.strip_suffix('.')?;
    let root_start = find_trailing_ident_start(before_pk)?;
    let root = before_pk.get(root_start..)?;
    if root
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
    {
        Some((root, pk))
    } else {
        None
    }
}

fn scan_ban3_line(
    rel_path: &str,
    line_no: usize,
    code: &str,
    path_looks_compiler: bool,
    findings: &mut Vec<AntiTheaterFinding>,
) {
    if !has_zero_fallback(code) {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let line_looks_reg_stack = REG_STACK_LINE_TOKENS.iter().any(|tok| lower.contains(tok));
    if line_looks_reg_stack || (path_looks_compiler && has_dot_get_call(code)) {
        findings.push(AntiTheaterFinding {
            rule_id: BAN3_RULE_ID.to_string(),
            file: rel_path.to_string(),
            line: line_no,
            symbol: "unwrap_or(0)".to_string(),
            message: "silent zero-slot/register-0 fallback in compiler register/stack-offset lookup"
                .to_string(),
            remediation: "Return a typed Result error via `.ok_or(RegAllocError::MissingSlot(...))?` instead of `.unwrap_or(0)`.".to_string(),
        });
    }
}

fn has_zero_fallback(code: &str) -> bool {
    has_unwrap_or_zero(code) || has_unwrap_or_default(code)
}

fn has_unwrap_or_zero(code: &str) -> bool {
    let needle = ".unwrap_or";
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let after_idx = offset + rel + needle.len();
        let tail = code.get(after_idx..).unwrap_or("");
        let trimmed = tail.trim_start();
        let ws = tail.len().saturating_sub(trimmed.len());
        if trimmed.starts_with('(')
            && let Some((inner, _)) = extract_balanced_parens(code, after_idx + ws)
            && is_zero_int_literal(inner.trim())
        {
            return true;
        }
        offset = after_idx;
    }
    false
}

fn is_zero_int_literal(lit: &str) -> bool {
    let Some(rest) = lit.strip_prefix('0') else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let suffix = rest.strip_prefix('_').unwrap_or(rest);
    ZERO_INT_SUFFIXES.contains(&suffix)
}

fn has_unwrap_or_default(code: &str) -> bool {
    let needle = ".unwrap_or_default";
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let after_idx = offset + rel + needle.len();
        let tail = code.get(after_idx..).unwrap_or("");
        let trimmed = tail.trim_start();
        let ws = tail.len().saturating_sub(trimmed.len());
        if trimmed.starts_with('(')
            && let Some((inner, _)) = extract_balanced_parens(code, after_idx + ws)
            && inner.trim().is_empty()
        {
            return true;
        }
        offset = after_idx;
    }
    false
}

fn has_dot_get_call(code: &str) -> bool {
    let needle = ".get";
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let after_idx = offset + rel + needle.len();
        if code
            .get(after_idx..)
            .is_some_and(|tail| tail.trim_start().starts_with('('))
        {
            return true;
        }
        offset = after_idx;
    }
    false
}

fn scan_ban4_line(
    rel_path: &str,
    line_no: usize,
    code: &str,
    findings: &mut Vec<AntiTheaterFinding>,
) {
    if let Some(sym) = find_raw_std_fs_call(code) {
        findings.push(AntiTheaterFinding {
            rule_id: BAN4_RULE_ID.to_string(),
            file: rel_path.to_string(),
            line: line_no,
            symbol: sym.clone(),
            message: format!("raw filesystem call `{sym}` outside audited capability crates"),
            remediation: "Route file operations through `bounded_tree_cap::BoundedTreeRoot` and `onix_fleet_wire_core::SafeAbsPath`.".to_string(),
        });
    }
    if let Some(sym) = find_raw_command_arg_call(code) {
        findings.push(AntiTheaterFinding {
            rule_id: BAN4_RULE_ID.to_string(),
            file: rel_path.to_string(),
            line: line_no,
            symbol: format!("{sym}.arg"),
            message: "raw `Command::arg` / `Command::args` invocation outside audited capability crates".to_string(),
            remediation: "Validate external arguments with `onix_fleet_wire_core::ArgvSafe` and `SafeAbsPath` or use audited `bounded-exec` adapters.".to_string(),
        });
    }
}

fn find_raw_std_fs_call(code: &str) -> Option<String> {
    let needle = "std::fs::";
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let start = offset + rel;
        let after_prefix = start + needle.len();
        if starts_at_word_boundary(code, start) {
            let tail = code.get(after_prefix..).unwrap_or("");
            let (ident, rest) = take_while_str(tail, |ch| {
                ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'
            });
            if ident
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_lowercase() || ch == '_')
                && rest.trim_start().starts_with('(')
            {
                return Some(format!("std::fs::{ident}"));
            }
        }
        offset = after_prefix;
    }
    None
}

fn find_raw_command_arg_call(code: &str) -> Option<String> {
    let needle = "Command::new";
    let mut offset = 0usize;
    while let Some(slice) = code.get(offset..) {
        let Some(rel) = slice.find(needle) else {
            break;
        };
        let start = offset + rel;
        let after_new = start + needle.len();
        if starts_at_word_boundary(code, start) {
            let tail = code.get(after_new..).unwrap_or("");
            let trimmed = tail.trim_start();
            let ws = tail.len().saturating_sub(trimmed.len());
            if trimmed.starts_with('(')
                && let Some((_, after_parens)) = extract_balanced_parens(code, after_new + ws)
                && has_chained_arg_call(code.get(after_parens..).unwrap_or(""))
            {
                let qualified = code
                    .get(..start)
                    .is_some_and(|p| p.ends_with("std::process::"));
                let sym = if qualified {
                    "std::process::Command::new"
                } else {
                    "Command::new"
                };
                return Some(sym.to_string());
            }
        }
        offset = after_new;
    }
    None
}

fn has_chained_arg_call(after_parens: &str) -> bool {
    let trimmed = after_parens.trim_start();
    let Some(after_dot) = trimmed.strip_prefix('.') else {
        return false;
    };
    let (method, rest) = take_while_str(after_dot, is_ident_continue);
    matches!(method, "arg" | "args") && rest.trim_start().starts_with('(')
}
