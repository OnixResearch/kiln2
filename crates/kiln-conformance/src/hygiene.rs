use std::path::Path;

use crate::rust_lexer::extract_production_lines;
use crate::types::{CodeHygieneViolation, ProductionLine, contains_standalone_ident};

/// Hard ceiling on total production Rust LOC across `crates/*/src/**/*.rs` (excluding `#[cfg(test)]`).
pub const MAX_PROD_RUST_LOC: usize = 12_000;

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
                let Some(advance) = self.consume_allow_body(slice, path, violations) else {
                    break;
                };
                cursor += advance;
            } else {
                let Some(advance) = self.find_allow_start(slice, line.line_number) else {
                    break;
                };
                cursor += advance;
            }
        }
    }

    fn consume_allow_body(
        &mut self,
        slice: &str,
        path: &Path,
        violations: &mut Vec<CodeHygieneViolation>,
    ) -> Option<usize> {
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
            Some(advance)
        } else {
            self.buf.push(' ');
            None
        }
    }

    fn find_allow_start(&mut self, slice: &str, line_number: usize) -> Option<usize> {
        let next_outer = slice
            .find(self.allow_outer)
            .map(|i| (i, self.allow_outer.len()));
        let next_inner = slice
            .find(self.allow_inner)
            .map(|i| (i, self.allow_inner.len()));
        let (offset, prefix_len) = match (next_outer, next_inner) {
            (Some(a), Some(b)) => {
                if a.0 <= b.0 {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return None,
        };
        self.in_allow_attr = true;
        self.paren_depth = 1;
        self.start_line = line_number;
        self.buf.clear();
        Some(offset + prefix_len)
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
