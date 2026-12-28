use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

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

/// Single production Rust hygiene violation reported by [`crate::scan_production_rust_hygiene`].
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

/// Summary metrics produced by [`crate::audit_workspace`].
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

pub(crate) fn read_text(path: &Path) -> Result<String, ConformanceError> {
    fs::read_to_string(path).map_err(|err| ConformanceError::Io {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

pub(crate) fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

pub(crate) fn contains_token_matching(
    text: &str,
    needle: &str,
    is_token_char: fn(char) -> bool,
) -> bool {
    let mut current = String::new();
    for ch in text.chars() {
        if is_token_char(ch) {
            current.push(ch);
        } else {
            if current == needle {
                return true;
            }
            current.clear();
        }
    }
    current == needle
}

pub(crate) fn contains_standalone_ident(text: &str, ident: &str) -> bool {
    contains_token_matching(text, ident, is_ident_char)
}

pub(crate) fn strip_toml_comment(line: &str) -> &str {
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

pub(crate) fn extract_quoted_strings(fragment: &str, out: &mut Vec<String>) {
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
