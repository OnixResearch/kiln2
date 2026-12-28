#![forbid(unsafe_code)]

//! Day-0 architectural invariant ratchets, supply-chain ceilings, anti-theater guards,
//! and shadow-parity conformance helpers for `OnixResearch/kiln2`.
//!
//! All workspace discovery in non-test code is performed strictly at runtime via
//! [`discover_workspace_root`] or [`discover_workspace_root_from_cwd`]; compile-time
//! `CARGO_MANIFEST_DIR` lookups are forbidden outside `#[cfg(test)]` and integration tests.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Hard ceiling on total workspace member crates in `kiln2`.
pub const MAX_WORKSPACE_CRATES: usize = 8;

/// Hard ceiling on total production Rust LOC across `crates/*/src/**/*.rs` (excluding `#[cfg(test)]`).
pub const MAX_PROD_RUST_LOC: usize = 12_000;

/// Supply-chain crates strictly banned from root `Cargo.toml` and `Cargo.lock`.
pub const FORBIDDEN_CRATES: [&str; 8] = [
    "rusqlite",
    "libsqlite3-sys",
    "openssl-sys",
    "git2",
    "libgit2-sys",
    "libpijul",
    "serde_yaml",
    "reqwest",
];

/// Pure-core workspace crates that MUST appear in `dylint.toml` and own a `clippy.toml`.
pub const PURE_CORE_CRATES: [&str; 4] = [
    "kiln-domain",
    "kiln-aspen-actors",
    "kiln-lattice-compiler",
    "kiln-projections",
];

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

/// Required Lattice-native Anti-Goodhart RSI campaign workflow DAG.
pub const REQUIRED_RSI_CAMPAIGN_WORKFLOW: &str = "workflows/rsi-campaign.ncl";

/// Required frozen RSI module path inside `kiln_domain::CONSTITUTIONAL_TCB_FILES`.
pub const REQUIRED_RSI_TCB_FILE: &str = "crates/kiln-domain/src/rsi.rs";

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

/// Legacy Nix flake files strictly forbidden anywhere in a Mantle-native repository.
pub const FORBIDDEN_NIX_FILES: [&str; 2] = ["flake.nix", "flake.lock"];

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

/// Directory names skipped when walking the repository tree for forbidden script files.
pub const SKIP_WALK_DIRS: [&str; 4] = [".git", ".pijul", ".mantle", "target"];

/// Bug-class Clippy lint names disallowed in production `allow(...)` attributes.
pub const BUG_CLASS_CLIPPY_LINTS: [&str; 25] = [
    "unwrap_used",
    "expect_used",
    "panic",
    "indexing_slicing",
    "todo",
    "unimplemented",
    "dbg_macro",
    "unreachable",
    "all",
    "correctness",
    "suspicious",
    "cast_possible_truncation",
    "cast_sign_loss",
    "cast_possible_wrap",
    "arithmetic_side_effects",
    "integer_division",
    "float_cmp",
    "mem_forget",
    "let_underscore_must_use",
    "fallible_impl_from",
    "undocumented_unsafe_blocks",
    "missing_safety_doc",
    "string_slice",
    "panicking_unwrap",
    "unwrap_in_result",
];

/// Typed fail-closed error returned by conformance checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConformanceError {
    Io { path: PathBuf, message: String },
    WorkspaceRootNotFound,
    Parse { path: PathBuf, message: String },
    InvariantViolation(String),
}

impl fmt::Display for ConformanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(f, "I/O error at {}: {message}", path.display())
            }
            Self::WorkspaceRootNotFound => {
                write!(
                    f,
                    "failed to locate kiln2 workspace root with [workspace] Cargo.toml and crates/"
                )
            }
            Self::Parse { path, message } => {
                write!(f, "parse error in {}: {message}", path.display())
            }
            Self::InvariantViolation(detail) => write!(f, "invariant violation: {detail}"),
        }
    }
}

impl std::error::Error for ConformanceError {}

/// Single production Rust hygiene violation reported by [`scan_production_rust_hygiene`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeHygieneViolation {
    pub path: PathBuf,
    pub line: usize,
    pub rule: &'static str,
    pub detail: String,
}

impl fmt::Display for CodeHygieneViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}:{}: {}",
            self.rule,
            self.path.display(),
            self.line,
            self.detail
        )
    }
}

/// Summary metrics produced by [`audit_workspace`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceAuditReport {
    pub workspace_crate_count: usize,
    pub production_rust_files: usize,
    pub production_rust_loc: usize,
}

/// Extracted production Rust line with both comment-stripped and string+comment-stripped views.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProductionLine {
    pub line_number: usize,
    pub raw: String,
    pub code_no_comments: String,
    pub code_tokens_only: String,
}

fn read_text(path: &Path) -> Result<String, ConformanceError> {
    fs::read_to_string(path).map_err(|err| ConformanceError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

/// Discover the `kiln2` workspace root by walking ancestors of `start` at runtime.
pub fn discover_workspace_root(start: &Path) -> Result<PathBuf, ConformanceError> {
    let mut cursor = if start.is_file() {
        start.parent().unwrap_or(start)
    } else {
        start
    };
    loop {
        let manifest = cursor.join("Cargo.toml");
        let crates_dir = cursor.join("crates");
        if manifest.is_file()
            && crates_dir.is_dir()
            && let Ok(text) = fs::read_to_string(&manifest)
            && text.contains("[workspace]")
        {
            return Ok(cursor.to_path_buf());
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent,
            _ => return Err(ConformanceError::WorkspaceRootNotFound),
        }
    }
}

/// Discover the `kiln2` workspace root starting from the current working directory.
pub fn discover_workspace_root_from_cwd() -> Result<PathBuf, ConformanceError> {
    let cwd = std::env::current_dir().map_err(|err| ConformanceError::Io {
        path: PathBuf::from("."),
        message: err.to_string(),
    })?;
    discover_workspace_root(&cwd)
}

/// Parse `[workspace] members = [...]` entries from a root `Cargo.toml`.
pub fn parse_workspace_members(cargo_toml: &str) -> Result<Vec<String>, ConformanceError> {
    let mut in_workspace = false;
    let mut collecting_members = false;
    let mut members = Vec::new();

    for raw_line in cargo_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_workspace = line == "[workspace]";
            collecting_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if collecting_members {
            extract_quoted_strings(line, &mut members);
            if line.contains(']') {
                collecting_members = false;
            }
        } else if let Some(rest) = line.strip_prefix("members") {
            let after = rest.trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let val = val.trim();
                extract_quoted_strings(val, &mut members);
                if !val.contains(']') {
                    collecting_members = true;
                }
            }
        }
    }

    if members.is_empty() {
        return Err(ConformanceError::Parse {
            path: PathBuf::from("Cargo.toml"),
            message: "no [workspace] members entries found".to_string(),
        });
    }
    Ok(members)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => {
                return line.get(..idx).unwrap_or(line);
            }
            _ => {}
        }
    }
    line
}

fn extract_quoted_strings(fragment: &str, out: &mut Vec<String>) {
    let mut in_quote = false;
    let mut escaped = false;
    let mut buf = String::new();
    for ch in fragment.chars() {
        if in_quote {
            if escaped {
                buf.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                out.push(std::mem::take(&mut buf));
                in_quote = false;
            } else {
                buf.push(ch);
            }
        } else if ch == '"' {
            in_quote = true;
        }
    }
}

/// Collect all production Rust files under `crates/*/src/**/*.rs` in sorted order,
/// excluding external module files declared strictly under `#[cfg(test)] mod <name>;`.
pub fn collect_production_rust_files(root: &Path) -> Result<Vec<PathBuf>, ConformanceError> {
    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir).map_err(|err| ConformanceError::Io {
        path: crates_dir.clone(),
        message: err.to_string(),
    })?;

    let mut files = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| ConformanceError::Io {
            path: crates_dir.clone(),
            message: err.to_string(),
        })?;
        let src_dir = entry.path().join("src");
        if src_dir.is_dir() {
            collect_rs_files_recursive(&src_dir, &mut files)?;
        }
    }

    let mut test_only_files = BTreeSet::new();
    let mut test_only_dirs = Vec::new();
    for file in &files {
        let content = read_text(file)?;
        for mod_name in find_cfg_test_external_modules(&content) {
            if let Some(base_dir) = module_child_dir(file) {
                test_only_files.insert(base_dir.join(format!("{mod_name}.rs")));
                test_only_dirs.push(base_dir.join(mod_name));
            }
        }
    }

    files.retain(|path| {
        !test_only_files.contains(path) && !test_only_dirs.iter().any(|dir| path.starts_with(dir))
    });
    files.sort();
    Ok(files)
}

fn module_child_dir(file: &Path) -> Option<PathBuf> {
    let parent = file.parent()?;
    let stem = file.file_stem().and_then(|s| s.to_str())?;
    if matches!(stem, "lib" | "main" | "mod") {
        Some(parent.to_path_buf())
    } else {
        Some(parent.join(stem))
    }
}

fn extract_external_mod_name(fragment: &str) -> Option<String> {
    let trimmed = fragment.trim();
    let without_semi = trimmed.strip_suffix(';')?;
    let rest = without_semi
        .strip_prefix("pub ")
        .unwrap_or(without_semi)
        .trim_start();
    let name = rest.strip_prefix("mod ")?.trim();
    if !name.is_empty() && name.chars().all(is_ident_char) {
        Some(name.to_string())
    } else {
        None
    }
}

fn find_cfg_test_external_modules(source: &str) -> Vec<String> {
    let cleaned = lex_lines(source);
    let mut state = CfgTestState::Prod;
    let mut external_mods = Vec::new();

    for line in cleaned {
        match state {
            CfgTestState::Prod => {
                if let Some(after_attr) = find_cfg_test_tail(&line.code_tokens_only) {
                    if let Some(name) = extract_external_mod_name(after_attr) {
                        external_mods.push(name);
                    }
                    state = advance_after_cfg_test(after_attr);
                }
            }
            CfgTestState::AwaitingItem => {
                if let Some(name) = extract_external_mod_name(&line.code_tokens_only) {
                    external_mods.push(name);
                }
                state = advance_awaiting_item(&line.code_tokens_only);
            }
            CfgTestState::InBlock(depth) => {
                state = advance_in_block(depth, &line.code_tokens_only);
            }
        }
    }
    external_mods
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ConformanceError> {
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
            collect_rs_files_recursive(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LexMode {
    Normal,
    BlockComment(usize),
    StringLit,
    RawStringLit(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CfgTestState {
    Prod,
    AwaitingItem,
    InBlock(usize),
}

/// Extract production lines from a Rust source file, excluding `#[cfg(test)]` blocks and items.
pub fn extract_production_lines(source: &str) -> Vec<ProductionLine> {
    let cleaned = lex_lines(source);
    let mut prod = Vec::new();
    let mut state = CfgTestState::Prod;

    for line in cleaned {
        match state {
            CfgTestState::Prod => {
                if let Some(after_attr) = find_cfg_test_tail(&line.code_tokens_only) {
                    state = advance_after_cfg_test(after_attr);
                } else {
                    prod.push(line);
                }
            }
            CfgTestState::AwaitingItem => {
                state = advance_awaiting_item(&line.code_tokens_only);
            }
            CfgTestState::InBlock(depth) => {
                state = advance_in_block(depth, &line.code_tokens_only);
            }
        }
    }
    prod
}

/// Count production Rust LOC (non-`#[cfg(test)]` lines) for one file.
pub fn count_production_loc(source: &str) -> usize {
    extract_production_lines(source).len()
}

fn is_conformance_harness_file(root: &Path, file: &Path) -> bool {
    file.strip_prefix(root)
        .ok()
        .is_some_and(|rel| rel.starts_with("crates/kiln-conformance"))
}

/// Count total production Rust LOC across the 7 shipped crates (excluding the `kiln-conformance`
/// test harness itself, which still undergoes full hygiene scanning).
pub fn count_workspace_production_loc(root: &Path) -> Result<(usize, usize), ConformanceError> {
    let files = collect_production_rust_files(root)?;
    let mut shipped_files = 0usize;
    let mut total_loc = 0usize;
    for file in &files {
        if is_conformance_harness_file(root, file) {
            continue;
        }
        shipped_files = shipped_files.saturating_add(1);
        let content = read_text(file)?;
        total_loc = total_loc.saturating_add(count_production_loc(&content));
    }
    Ok((shipped_files, total_loc))
}

fn find_cfg_test_tail(tokens_line: &str) -> Option<&str> {
    let trimmed = tokens_line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("#[cfg(test)]") {
        return Some(rest);
    }
    if trimmed.starts_with("#[cfg(all(test,")
        && let Some(close_idx) = trimmed.find(")]")
    {
        return trimmed.get(close_idx + 2..);
    }
    None
}

fn advance_after_cfg_test(tail: &str) -> CfgTestState {
    let mut depth = 0usize;
    let mut saw_open = false;
    for ch in tail.chars() {
        match ch {
            '{' => {
                saw_open = true;
                depth = depth.saturating_add(1);
            }
            '}' if saw_open => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return CfgTestState::Prod;
                }
            }
            ';' if !saw_open => return CfgTestState::Prod,
            _ => {}
        }
    }
    if saw_open {
        CfgTestState::InBlock(depth)
    } else {
        CfgTestState::AwaitingItem
    }
}

fn advance_awaiting_item(tokens_line: &str) -> CfgTestState {
    advance_after_cfg_test(tokens_line)
}

fn advance_in_block(mut depth: usize, tokens_line: &str) -> CfgTestState {
    for ch in tokens_line.chars() {
        match ch {
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return CfgTestState::Prod;
                }
            }
            _ => {}
        }
    }
    CfgTestState::InBlock(depth)
}

fn lex_lines(source: &str) -> Vec<ProductionLine> {
    let mut mode = LexMode::Normal;
    source
        .lines()
        .enumerate()
        .map(|(idx, raw_line)| lex_single_line(idx + 1, raw_line, &mut mode))
        .collect()
}

fn lex_single_line(line_number: usize, raw_line: &str, mode: &mut LexMode) -> ProductionLine {
    let mut no_comments = String::with_capacity(raw_line.len());
    let mut tokens_only = String::with_capacity(raw_line.len());
    let chars: Vec<char> = raw_line.chars().collect();
    let mut pos = 0usize;

    while let Some(&ch) = chars.get(pos) {
        match *mode {
            LexMode::Normal => {
                if !lex_normal_step(&chars, &mut pos, mode, &mut no_comments, &mut tokens_only) {
                    break;
                }
            }
            LexMode::BlockComment(depth) => {
                let next = chars.get(pos + 1).copied();
                if ch == '/' && next == Some('*') {
                    *mode = LexMode::BlockComment(depth.saturating_add(1));
                    pos += 2;
                } else if ch == '*' && next == Some('/') {
                    *mode = if depth <= 1 {
                        LexMode::Normal
                    } else {
                        LexMode::BlockComment(depth - 1)
                    };
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            LexMode::StringLit => {
                no_comments.push(ch);
                if ch == '\\' {
                    if let Some(&escaped) = chars.get(pos + 1) {
                        no_comments.push(escaped);
                        pos += 2;
                    } else {
                        pos += 1;
                    }
                } else if ch == '"' {
                    tokens_only.push('"');
                    *mode = LexMode::Normal;
                    pos += 1;
                } else {
                    pos += 1;
                }
            }
            LexMode::RawStringLit(hashes) => {
                if ch == '"' && has_exact_hashes(&chars, pos + 1, hashes) {
                    for &c in chars.get(pos..=pos + hashes).unwrap_or(&[]) {
                        no_comments.push(c);
                    }
                    tokens_only.push('"');
                    *mode = LexMode::Normal;
                    pos += 1 + hashes;
                } else {
                    no_comments.push(ch);
                    pos += 1;
                }
            }
        }
    }

    ProductionLine {
        line_number,
        raw: raw_line.to_string(),
        code_no_comments: no_comments,
        code_tokens_only: tokens_only,
    }
}

fn lex_normal_step(
    chars: &[char],
    pos: &mut usize,
    mode: &mut LexMode,
    no_comments: &mut String,
    tokens_only: &mut String,
) -> bool {
    let Some(&ch) = chars.get(*pos) else {
        return false;
    };
    let next = chars.get(*pos + 1).copied();
    if ch == '/' && next == Some('/') {
        return false;
    }
    if ch == '/' && next == Some('*') {
        *mode = LexMode::BlockComment(1);
        no_comments.push(' ');
        tokens_only.push(' ');
        *pos += 2;
        return true;
    }
    if let Some((hashes, advance)) = try_raw_string_start(chars, *pos) {
        for &c in chars.get(*pos..*pos + advance).unwrap_or(&[]) {
            no_comments.push(c);
        }
        tokens_only.push('"');
        *mode = LexMode::RawStringLit(hashes);
        *pos += advance;
        return true;
    }
    if ch == '"' {
        no_comments.push('"');
        tokens_only.push('"');
        *mode = LexMode::StringLit;
        *pos += 1;
        return true;
    }
    if ch == '\''
        && let Some(advance) = try_char_literal_len(chars, *pos)
    {
        for &c in chars.get(*pos..*pos + advance).unwrap_or(&[]) {
            no_comments.push(c);
        }
        tokens_only.push_str("''");
        *pos += advance;
        return true;
    }
    no_comments.push(ch);
    tokens_only.push(ch);
    *pos += 1;
    true
}

fn try_raw_string_start(chars: &[char], pos: usize) -> Option<(usize, usize)> {
    let mut cursor = pos;
    let first = *chars.get(cursor)?;
    if first == 'b' && chars.get(cursor + 1) == Some(&'r') {
        cursor += 2;
    } else if first == 'r' {
        cursor += 1;
    } else {
        return None;
    }
    if pos > 0 && chars.get(pos - 1).is_some_and(|c| is_ident_char(*c)) {
        return None;
    }
    let mut hashes = 0usize;
    while chars.get(cursor) == Some(&'#') {
        hashes += 1;
        cursor += 1;
    }
    if chars.get(cursor) == Some(&'"') {
        Some((hashes, cursor - pos + 1))
    } else {
        None
    }
}

fn has_exact_hashes(chars: &[char], start: usize, hashes: usize) -> bool {
    (0..hashes).all(|offset| chars.get(start + offset) == Some(&'#'))
}

fn try_char_literal_len(chars: &[char], pos: usize) -> Option<usize> {
    let next = *chars.get(pos + 1)?;
    if next == '\\' {
        let mut cursor = pos + 2;
        chars.get(cursor)?;
        cursor += 1;
        while let Some(&c) = chars.get(cursor) {
            if c == '\'' {
                return Some(cursor - pos + 1);
            }
            if cursor - pos > 12 {
                return None;
            }
            cursor += 1;
        }
        None
    } else if next != '\'' && chars.get(pos + 2) == Some(&'\'') {
        Some(3)
    } else {
        None
    }
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn contains_standalone_ident(text: &str, ident: &str) -> bool {
    let mut current = String::new();
    for ch in text.chars() {
        if is_ident_char(ch) {
            current.push(ch);
        } else {
            if current == ident {
                return true;
            }
            current.clear();
        }
    }
    current == ident
}

/// Find any forbidden crate names listed as `[[package]]` entries in `Cargo.lock`.
pub fn find_forbidden_crates_in_lockfile(lock_content: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("name") {
            let after = rest.trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let mut names = Vec::new();
                extract_quoted_strings(val, &mut names);
                for name in names {
                    if FORBIDDEN_CRATES.contains(&name.as_str()) {
                        found.insert(name);
                    }
                }
            }
        }
    }
    found.into_iter().collect()
}

/// Find any forbidden crate references in non-comment lines of root `Cargo.toml`.
pub fn find_forbidden_crates_in_manifest(manifest_content: &str) -> Vec<String> {
    let mut found = BTreeSet::new();
    for raw_line in manifest_content.lines() {
        let line = strip_toml_comment(raw_line);
        for &crate_name in &FORBIDDEN_CRATES {
            if contains_crate_token(line, crate_name) {
                found.insert(crate_name.to_string());
            }
        }
    }
    found.into_iter().collect()
}

fn contains_crate_token(line: &str, crate_name: &str) -> bool {
    let mut token = String::new();
    for ch in line.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            token.push(ch);
        } else {
            if token == crate_name {
                return true;
            }
            token.clear();
        }
    }
    token == crate_name
}

/// Verify `deny.toml` enforces `ignore = []` under `[advisories]`.
pub fn check_deny_toml_zero_ignores(deny_toml: &str) -> Result<(), ConformanceError> {
    let mut in_advisories = false;
    let mut saw_empty_ignore = false;

    for raw_line in deny_toml.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_advisories = line == "[advisories]";
            continue;
        }
        if !in_advisories {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ignore") {
            let after = rest.trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let compact: String = val.chars().filter(|c| !c.is_whitespace()).collect();
                if compact == "[]" {
                    saw_empty_ignore = true;
                } else {
                    return Err(ConformanceError::InvariantViolation(format!(
                        "deny.toml [advisories] must set `ignore = []`, found `ignore = {}`",
                        val.trim()
                    )));
                }
            }
        }
    }

    if saw_empty_ignore {
        Ok(())
    } else {
        Err(ConformanceError::InvariantViolation(
            "deny.toml [advisories] is missing explicit `ignore = []`".to_string(),
        ))
    }
}

/// Walk `root` (skipping `.git/`, `.pijul/`, `.mantle/`, `target/`) and return any `.py`/`.sh` files.
pub fn find_forbidden_script_files(root: &Path) -> Result<Vec<PathBuf>, ConformanceError> {
    let mut found = Vec::new();
    walk_for_forbidden_scripts(root, &mut found)?;
    found.sort();
    Ok(found)
}

fn walk_for_forbidden_scripts(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ConformanceError> {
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
        let file_type = entry.file_type().map_err(|err| ConformanceError::Io {
            path: path.clone(),
            message: err.to_string(),
        })?;
        if file_type.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && SKIP_WALK_DIRS.contains(&name)
            {
                continue;
            }
            walk_for_forbidden_scripts(&path, out)?;
        } else if file_type.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && (ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("sh"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Scan production Rust lines (excluding `#[cfg(test)]`) for forbidden constructs:
/// - standalone raw-memory safety bypass keyword
/// - Unix-specific `std` OS imports/paths
/// - panicking byte-index slice/str split calls
/// - compile-time manifest-directory macro lookups
/// - bug-class Clippy/correctness lint suppressions
pub fn scan_production_rust_hygiene(path: &Path, source: &str) -> Vec<CodeHygieneViolation> {
    let prod_lines = extract_production_lines(source);
    let mut violations = Vec::new();

    let forbidden_unsafe_kw = concat!("un", "safe");
    let forbidden_unix = concat!("std::os", "::unix");
    let forbidden_split_at = concat!(".split_", "at(");
    let forbidden_manifest_env = concat!("env!(\"CARGO_MANIFEST", "_DIR\")");
    let mut allow_scanner = AllowAttrScanner::new();

    for line in &prod_lines {
        if contains_standalone_ident(&line.code_tokens_only, forbidden_unsafe_kw) {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line.line_number,
                rule: "zero_unsafe_keyword",
                detail: "forbidden keyword found in production code".to_string(),
            });
        }

        if line.code_tokens_only.contains(forbidden_unix) {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line.line_number,
                rule: "zero_std_os_unix",
                detail: "forbidden unix-specific std import/path in production code".to_string(),
            });
        }

        if line.code_tokens_only.contains(forbidden_split_at) {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line.line_number,
                rule: "zero_split_at",
                detail: "forbidden panicking slice/str split call in production code".to_string(),
            });
        }

        let compact_code: String = line
            .code_no_comments
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if compact_code.contains(forbidden_manifest_env) {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line.line_number,
                rule: "zero_cargo_manifest_dir_env",
                detail: "compile-time manifest-dir macro is forbidden in production code"
                    .to_string(),
            });
        }

        allow_scanner.scan_line(path, line, &mut violations);
    }

    violations
}

struct AllowAttrScanner {
    allow_outer: &'static str,
    allow_inner: &'static str,
    clippy_prefix: &'static str,
    in_allow_attr: bool,
    paren_depth: usize,
    start_line: usize,
    buf: String,
}

impl AllowAttrScanner {
    const fn new() -> Self {
        Self {
            allow_outer: concat!("#[", "allow("),
            allow_inner: concat!("#![", "allow("),
            clippy_prefix: concat!("clippy", "::"),
            in_allow_attr: false,
            paren_depth: 0,
            start_line: 0,
            buf: String::new(),
        }
    }

    fn scan_line(
        &mut self,
        path: &Path,
        line: &ProductionLine,
        violations: &mut Vec<CodeHygieneViolation>,
    ) {
        let text = line.code_tokens_only.as_str();
        let mut cursor = 0usize;

        while let Some(slice) = text.get(cursor..) {
            if self.in_allow_attr {
                let mut closed_at = None;
                for (rel_idx, ch) in slice.char_indices() {
                    match ch {
                        '(' => {
                            self.paren_depth = self.paren_depth.saturating_add(1);
                            self.buf.push(ch);
                        }
                        ')' => {
                            self.paren_depth = self.paren_depth.saturating_sub(1);
                            if self.paren_depth == 0 {
                                closed_at = Some(rel_idx + 1);
                                break;
                            }
                            self.buf.push(ch);
                        }
                        _ => self.buf.push(ch),
                    }
                }
                if let Some(advance) = closed_at {
                    check_allow_body(
                        path,
                        self.start_line,
                        &self.buf,
                        self.clippy_prefix,
                        violations,
                    );
                    self.in_allow_attr = false;
                    self.buf.clear();
                    cursor += advance;
                } else {
                    self.buf.push(' ');
                    break;
                }
            } else {
                let next_outer = slice
                    .find(self.allow_outer)
                    .map(|i| (i, self.allow_outer.len()));
                let next_inner = slice
                    .find(self.allow_inner)
                    .map(|i| (i, self.allow_inner.len()));
                let found = match (next_outer, next_inner) {
                    (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let Some((offset, prefix_len)) = found else {
                    break;
                };
                self.in_allow_attr = true;
                self.paren_depth = 1;
                self.start_line = line.line_number;
                self.buf.clear();
                cursor += offset + prefix_len;
            }
        }
    }
}

fn check_allow_body(
    path: &Path,
    line_number: usize,
    body: &str,
    clippy_prefix: &str,
    violations: &mut Vec<CodeHygieneViolation>,
) {
    let forbidden_unsafe_lint = concat!("un", "safe_code");
    for item in body.split(',') {
        let trimmed: String = item.chars().filter(|c| !c.is_whitespace()).collect();
        if trimmed == forbidden_unsafe_lint || trimmed == "unused_must_use" {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line_number,
                rule: "zero_bug_class_allow",
                detail: format!("disallowed safety/correctness lint suppression `{trimmed}`"),
            });
            continue;
        }
        if let Some(lint_name) = trimmed.strip_prefix(clippy_prefix)
            && BUG_CLASS_CLIPPY_LINTS.contains(&lint_name)
        {
            violations.push(CodeHygieneViolation {
                path: path.to_path_buf(),
                line: line_number,
                rule: "zero_bug_class_allow",
                detail: format!("disallowed bug-class lint suppression `{trimmed}`"),
            });
        }
    }
}

/// Verify `dylint.toml` lists all 4 pure-core crates and each crate owns a `clippy.toml`.
pub fn verify_dylint_and_clippy_configs(root: &Path) -> Result<(), ConformanceError> {
    let dylint_path = root.join("dylint.toml");
    let dylint_text = read_text(&dylint_path)?;

    let mut listed = BTreeSet::new();
    for raw_line in dylint_text.lines() {
        let line = strip_toml_comment(raw_line);
        let mut quoted = Vec::new();
        extract_quoted_strings(line, &mut quoted);
        for entry in quoted {
            listed.insert(entry);
        }
    }

    for &crate_name in &PURE_CORE_CRATES {
        let expected_scope = format!("crates/{crate_name}");
        if !listed.contains(&expected_scope) {
            return Err(ConformanceError::InvariantViolation(format!(
                "dylint.toml is missing pure-core crate scope `{expected_scope}`"
            )));
        }
        let clippy_toml = root.join(&expected_scope).join("clippy.toml");
        if !clippy_toml.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "pure-core crate `{crate_name}` is missing {}",
                clippy_toml.display()
            )));
        }
        let content = read_text(&clippy_toml)?;
        if content.trim().is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "pure-core crate `{crate_name}` has empty clippy.toml"
            )));
        }
    }

    Ok(())
}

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
        let mut code = String::with_capacity(raw_line.len());
        let chars: Vec<char> = raw_line.chars().collect();
        let mut pos = 0usize;

        while let Some(&ch) = chars.get(pos) {
            let next = chars.get(pos + 1).copied();
            if block_depth > 0 {
                if ch == '/' && next == Some('-') {
                    block_depth = block_depth.saturating_add(1);
                    pos += 2;
                } else if ch == '-' && next == Some('/') {
                    block_depth -= 1;
                    pos += 2;
                } else {
                    pos += 1;
                }
            } else if ch == '-' && next == Some('-') {
                break;
            } else if ch == '/' && next == Some('-') {
                block_depth = 1;
                code.push(' ');
                pos += 2;
            } else {
                code.push(ch);
                pos += 1;
            }
        }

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

/// Find any forbidden `ssh://` URLs in non-comment lines of `Cargo.lock`.
pub fn find_ssh_urls_in_lockfile(lock_content: &str) -> Vec<String> {
    let mut found = Vec::new();
    for raw_line in lock_content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.to_ascii_lowercase().contains("ssh://") {
            found.push(line.to_string());
        }
    }
    found
}

/// Walk `root` (skipping `.git/`, `.pijul/`, `.mantle/`, `target/`) and return any `flake.nix` or
/// `flake.lock` files.
pub fn find_forbidden_nix_files(root: &Path) -> Result<Vec<PathBuf>, ConformanceError> {
    let mut found = Vec::new();
    walk_for_forbidden_nix_files(root, &mut found)?;
    found.sort();
    Ok(found)
}

fn walk_for_forbidden_nix_files(
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), ConformanceError> {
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
        let file_type = entry.file_type().map_err(|err| ConformanceError::Io {
            path: path.clone(),
            message: err.to_string(),
        })?;
        if file_type.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && SKIP_WALK_DIRS.contains(&name)
            {
                continue;
            }
            walk_for_forbidden_nix_files(&path, out)?;
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && FORBIDDEN_NIX_FILES
                .iter()
                .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
        {
            out.push(path);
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
            rising_tide_depth = if next_depth == 0 {
                None
            } else {
                Some(next_depth)
            };
            continue;
        }

        if let Some((key, value)) = parse_nickel_assignment(line) {
            if key == "rising_tide_mandate" && value.starts_with('{') {
                saw_rising_tide_block = true;
                let (opens, closes) = count_braces_outside_strings(value);
                let next_depth = opens.saturating_sub(closes);
                if next_depth > 0 {
                    rising_tide_depth = Some(next_depth);
                }
                continue;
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
        }
    }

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
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Only check top-level assignments (2-space indented inside the root record) so nested
        // sub-records like `survival_matrix = { schema = "..." }` do not collide.
        if raw_line.starts_with("    ") {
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

/// Verify all required Ouroboros Lattice workflows exist, are non-empty, and contain zero
/// forbidden shell-glue executables (`bash`, `python3`, `#!/bin/sh`).
pub fn verify_ouroboros_workflows(root: &Path) -> Result<(), ConformanceError> {
    for &rel in &REQUIRED_OUROBOROS_WORKFLOWS {
        let path = root.join(rel);
        if !path.is_file() {
            return Err(ConformanceError::InvariantViolation(format!(
                "missing required Ouroboros Lattice workflow: {rel}"
            )));
        }
        let text = read_text(&path)?;
        if text.trim().is_empty() {
            return Err(ConformanceError::InvariantViolation(format!(
                "empty Ouroboros Lattice workflow: {rel}"
            )));
        }
        let glue = find_forbidden_shell_glue_in_workflow(&text);
        if let Some((line, token)) = glue.first() {
            return Err(ConformanceError::InvariantViolation(format!(
                "{rel}:{line} contains forbidden shell-glue executable `{token}`"
            )));
        }
    }
    Ok(())
}

/// Verify `mantle.ncl` declares all required 16 KiB Bao/CAS and Cairn-native invariants.
pub fn check_bao_cas_and_cairn_mantle_invariants(mantle_ncl: &str) -> Result<(), ConformanceError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for raw_line in mantle_ncl.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_nickel_assignment(line)
            && let Some((_, expected)) = REQUIRED_BAO_CAS_CAIRN_MANTLE_ASSIGNMENTS
                .iter()
                .find(|(req_key, _)| *req_key == key)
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
    for (key, expected) in REQUIRED_BAO_CAS_CAIRN_MANTLE_ASSIGNMENTS {
        if !seen.contains(key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl is missing required `{key} = {expected}`"
            )));
        }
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

    let wf_path = root.join(REQUIRED_BAO_CAS_WORKFLOW);
    if !wf_path.is_file() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing required Bao/CAS Lattice workflow: {REQUIRED_BAO_CAS_WORKFLOW}"
        )));
    }
    let wf_text = read_text(&wf_path)?;
    if wf_text.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty Bao/CAS Lattice workflow: {REQUIRED_BAO_CAS_WORKFLOW}"
        )));
    }
    let glue = find_forbidden_shell_glue_in_workflow(&wf_text);
    if let Some((line, token)) = glue.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_BAO_CAS_WORKFLOW}:{line} contains forbidden shell-glue executable `{token}`"
        )));
    }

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
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for raw_line in mantle_ncl.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_nickel_assignment(line)
            && let Some((_, expected)) = REQUIRED_KAMACITE_MNEME_RSI_MANTLE_ASSIGNMENTS
                .iter()
                .find(|(req_key, _)| *req_key == key)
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
    for (key, expected) in REQUIRED_KAMACITE_MNEME_RSI_MANTLE_ASSIGNMENTS {
        if !seen.contains(key) {
            return Err(ConformanceError::InvariantViolation(format!(
                "mantle.ncl is missing required `{key} = {expected}`"
            )));
        }
    }
    Ok(())
}

/// Verify Kamacite, Mneme, and Anti-Goodhart RSI Day-0 invariants across
/// `docs/architecture.mneme`, `mantle.ncl`, `Cargo.toml`, `workflows/rsi-campaign.ncl`, and
/// `kiln_domain::CONSTITUTIONAL_TCB_FILES`.
pub fn verify_kamacite_mneme_and_rsi_native(root: &Path) -> Result<(), ConformanceError> {
    let mneme_path = root.join(REQUIRED_ARCHITECTURE_MNEME);
    if !mneme_path.is_file() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing required Mneme architecture contract: {REQUIRED_ARCHITECTURE_MNEME}"
        )));
    }
    let mneme_text = read_text(&mneme_path)?;
    check_architecture_mneme_invariants(&mneme_text)?;

    let mantle_path = root.join("mantle.ncl");
    if !mantle_path.is_file() {
        return Err(ConformanceError::InvariantViolation(
            "missing required Mantle-native manifest: mantle.ncl".to_string(),
        ));
    }
    let mantle_text = read_text(&mantle_path)?;
    check_kamacite_mneme_rsi_mantle_invariants(&mantle_text)?;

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

    let wf_path = root.join(REQUIRED_RSI_CAMPAIGN_WORKFLOW);
    if !wf_path.is_file() {
        return Err(ConformanceError::InvariantViolation(format!(
            "missing required Anti-Goodhart RSI workflow: {REQUIRED_RSI_CAMPAIGN_WORKFLOW}"
        )));
    }
    let wf_text = read_text(&wf_path)?;
    if wf_text.trim().is_empty() {
        return Err(ConformanceError::InvariantViolation(format!(
            "empty Anti-Goodhart RSI workflow: {REQUIRED_RSI_CAMPAIGN_WORKFLOW}"
        )));
    }
    let glue = find_forbidden_shell_glue_in_workflow(&wf_text);
    if let Some((line, token)) = glue.first() {
        return Err(ConformanceError::InvariantViolation(format!(
            "{REQUIRED_RSI_CAMPAIGN_WORKFLOW}:{line} contains forbidden shell-glue executable `{token}`"
        )));
    }

    if !kiln_domain::CONSTITUTIONAL_TCB_FILES.contains(&REQUIRED_RSI_TCB_FILE) {
        return Err(ConformanceError::InvariantViolation(format!(
            "`{REQUIRED_RSI_TCB_FILE}` must be frozen in kiln_domain::CONSTITUTIONAL_TCB_FILES"
        )));
    }

    Ok(())
}

/// Verify Cairn-Only Self-Build invariants: orchestrator script, zero-shell-glue Lattice DAG,
/// pre-commit hook wiring, `mantle.ncl` declaration, `schema_version = 1` claim-units manifest,
/// and seeded active Cairn backlog.
pub fn verify_cairn_only_self_build(root: &Path) -> Result<(), ConformanceError> {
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

    let precommit = read_text(&root.join("workflows/pre-commit.ncl"))?;
    if !precommit.contains("workflows/cairn-self-build.ncl")
        || !precommit.contains("scripts/cairn_self_build.nu")
    {
        return Err(ConformanceError::InvariantViolation(
            "workflows/pre-commit.ncl must validate workflows/cairn-self-build.ncl and run scripts/cairn_self_build.nu"
                .to_string(),
        ));
    }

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
    let has_seeded_cairn = fs::read_dir(&changes_dir)
        .map_err(|err| ConformanceError::Io {
            path: changes_dir.clone(),
            message: err.to_string(),
        })?
        .filter_map(Result::ok)
        .any(|entry| entry.path().join("footprint.json").is_file());
    if !has_seeded_cairn {
        return Err(ConformanceError::InvariantViolation(
            ".cairn/changes/ must contain at least one seeded self-build Cairn with footprint.json"
                .to_string(),
        ));
    }

    Ok(())
}

/// Verify Mantle, Pijul, 1-way Git mirror, Lattice pre-commit, and agent-doc scaffolding.
pub fn verify_repo_scaffolding(root: &Path) -> Result<(), ConformanceError> {
    for &rel_dir in &REQUIRED_REPO_DIRS {
        if !root.join(rel_dir).is_dir() {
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

/// Run the full Day-0 workspace architectural invariant audit against `root`.
pub fn audit_workspace(root: &Path) -> Result<WorkspaceAuditReport, ConformanceError> {
    let cargo_toml_path = root.join("Cargo.toml");
    let cargo_toml = read_text(&cargo_toml_path)?;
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

    verify_dylint_and_clippy_configs(root)?;
    verify_cockpit_gui_dto_contract(root)?;
    verify_vermilion_lean_proofs(root)?;
    verify_mantle_native_manifest(root)?;
    verify_aspen_native_manifest(root)?;
    verify_lattice_native_workflows(root)?;
    verify_ouroboros_workflows(root)?;
    verify_bao_cas_and_cairn_native(root)?;
    verify_kamacite_mneme_and_rsi_native(root)?;
    verify_cairn_only_self_build(root)?;
    verify_repo_scaffolding(root)?;

    Ok(WorkspaceAuditReport {
        workspace_crate_count: members.len(),
        production_rust_files: prod_files.len(),
        production_rust_loc: total_loc,
    })
}

#[cfg(test)]
mod tests {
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
