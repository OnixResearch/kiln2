use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::types::{
    ConformanceError, contains_token_matching, extract_quoted_strings, is_ident_char, read_text,
    strip_toml_comment,
};

/// Hard ceiling on total workspace member crates in `kiln2`.
pub const MAX_WORKSPACE_CRATES: usize = 8;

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

/// Legacy Nix flake files strictly forbidden anywhere in a Mantle-native repository.
pub const FORBIDDEN_NIX_FILES: [&str; 2] = ["flake.nix", "flake.lock"];

/// Directory names skipped when walking the repository tree for forbidden files.
pub const SKIP_WALK_DIRS: [&str; 4] = [".git", ".pijul", ".mantle", "target"];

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
    contains_token_matching(line, crate_name, |ch| is_ident_char(ch) || ch == '-')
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

/// Walk `dir` (skipping [`SKIP_WALK_DIRS`]) and collect every non-directory entry matching `predicate`.
pub(crate) fn walk_matching_files<F>(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    predicate: &F,
) -> Result<(), ConformanceError>
where
    F: Fn(&Path, &fs::FileType) -> bool,
{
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
            walk_matching_files(&path, out, predicate)?;
        } else if predicate(&path, &file_type) {
            out.push(path);
        }
    }
    Ok(())
}

/// Walk `root` (skipping `.git/`, `.pijul/`, `.mantle/`, `target/`) and return any `.py`/`.sh` files.
pub fn find_forbidden_script_files(root: &Path) -> Result<Vec<PathBuf>, ConformanceError> {
    let mut found = Vec::new();
    walk_matching_files(root, &mut found, &|path, file_type| {
        file_type.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("py") || ext.eq_ignore_ascii_case("sh"))
    })?;
    found.sort();
    Ok(found)
}

/// Walk `root` (skipping `.git/`, `.pijul/`, `.mantle/`, `target/`) and return any `flake.nix` or
/// `flake.lock` files.
pub fn find_forbidden_nix_files(root: &Path) -> Result<Vec<PathBuf>, ConformanceError> {
    let mut found = Vec::new();
    walk_matching_files(root, &mut found, &|path, _file_type| {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                FORBIDDEN_NIX_FILES
                    .iter()
                    .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
            })
    })?;
    found.sort();
    Ok(found)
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
