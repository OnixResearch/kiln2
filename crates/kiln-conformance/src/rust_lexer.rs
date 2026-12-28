use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::types::{ConformanceError, ProductionLine, is_ident_char, read_text};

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

pub(crate) fn is_conformance_harness_file(root: &Path, file: &Path) -> bool {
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
                lex_block_comment_step(&chars, ch, depth, &mut pos, mode);
            }
            LexMode::StringLit => {
                lex_string_lit_step(
                    &chars,
                    ch,
                    &mut pos,
                    mode,
                    &mut no_comments,
                    &mut tokens_only,
                );
            }
            LexMode::RawStringLit(hashes) => {
                lex_raw_string_step(
                    &chars,
                    ch,
                    hashes,
                    &mut pos,
                    mode,
                    &mut no_comments,
                    &mut tokens_only,
                );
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

fn lex_block_comment_step(
    chars: &[char],
    ch: char,
    depth: usize,
    pos: &mut usize,
    mode: &mut LexMode,
) {
    let next = chars.get(*pos + 1).copied();
    if ch == '/' && next == Some('*') {
        *mode = LexMode::BlockComment(depth.saturating_add(1));
        *pos += 2;
    } else if ch == '*' && next == Some('/') {
        *mode = if depth <= 1 {
            LexMode::Normal
        } else {
            LexMode::BlockComment(depth - 1)
        };
        *pos += 2;
    } else {
        *pos += 1;
    }
}

fn lex_string_lit_step(
    chars: &[char],
    ch: char,
    pos: &mut usize,
    mode: &mut LexMode,
    no_comments: &mut String,
    tokens_only: &mut String,
) {
    no_comments.push(ch);
    if ch == '\\' {
        if let Some(&escaped) = chars.get(*pos + 1) {
            no_comments.push(escaped);
            *pos += 2;
        } else {
            *pos += 1;
        }
    } else if ch == '"' {
        tokens_only.push('"');
        *mode = LexMode::Normal;
        *pos += 1;
    } else {
        *pos += 1;
    }
}

fn lex_raw_string_step(
    chars: &[char],
    ch: char,
    hashes: usize,
    pos: &mut usize,
    mode: &mut LexMode,
    no_comments: &mut String,
    tokens_only: &mut String,
) {
    if ch == '"' && has_exact_hashes(chars, *pos + 1, hashes) {
        for &c in chars.get(*pos..=*pos + hashes).unwrap_or(&[]) {
            no_comments.push(c);
        }
        tokens_only.push('"');
        *mode = LexMode::Normal;
        *pos += 1 + hashes;
    } else {
        no_comments.push(ch);
        *pos += 1;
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
