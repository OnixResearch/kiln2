#!/usr/bin/env nu
# Sovereign kiln2 Adversarial Critic Gate.
#
#   review : deterministic, fail-closed static + semantic triad audit over `git diff <base>..<rev>`
#            emitting a `kiln2.critic-verdict.v1` proof-carrying receipt.
#
# Checks (added lines only; Rust `#[cfg(test)]` / `#[test]` regions and tests/ files are
# excluded from the production checks):
#   1. exact prod_loc_added / prod_loc_removed / test_loc_added / changed_file_count
#   2. newly added bug-class `#[allow(...)]` / `#[expect(...)]` suppressions
#   3. newly added unsafe / unwrap / expect / panic / todo / unimplemented / Std*Mutex / AsyncMutex
#   4. newly added .py / .sh files and nix build / nix develop invocations
#   5. `cairn validate --strict` when `.cairn/` files were touched
#   6. live Static/Semantic Triad (`cargo-octet` + `vein` + `valence` + `mneme`; opt-out via `--skip-semantic-triad`)
#   7. optional read-only `agy` adversarial pass (state-machine holes, TOCTOU, missing deny tests)
#
# Exits non-zero when verdict == "reject". Zero Python/POSIX shell, zero Nix invocations.

const CRITIC_SCHEMA = "kiln2.critic-verdict.v1"
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const NIX_INVOCATIONS = 0
const EXCERPT_MAX = 160
const AGY_DIFF_MAX_CHARS = 60000
const AGY_TIMEOUT = "120s"
const VEIN_MAX_MATCHES = 100
const VEIN_HIGH_SIM_JACCARD = 0.85

const CRITIC_NON_CLAIMS = [
    "the static and semantic-triad audit inspects diff lines and AST/clone/blast-radius metadata via cargo-octet, vein, valence, and mneme; it does not compile, execute tests, or prove absence of all defects"
    "Rust test-region detection is brace-counting over the revision's file text and may misclassify braces inside string or char literals; misclassification can only shift lines between prod and test counts"
    "prod_loc counts non-blank added or removed lines in .rs/.nu/.ncl files outside test regions, comments included; docs, cairn markdown, and data files are excluded"
    "cairn validate --strict and vein scan inspect the working tree of --repo-dir, not necessarily a historical --rev"
    "the optional agy pass is a nondeterministic LLM review; it can add findings but a clean agy pass never overrides a deterministic rejection"
    "a pass verdict is advisory evidence for Ban-5 operator steering and never approves, merges, or pushes anything by itself"
]

# Added-line checks over production Rust lines: kind, severity, regex.
const RUST_PROD_PATTERNS = [
    { kind: "unsafe_code", re: '\bunsafe\b' }
    { kind: "unwrap_call", re: '\.unwrap\(\)' }
    { kind: "expect_call", re: '\.expect\(' }
    { kind: "panic_macro", re: '\bpanic!\s*\(' }
    { kind: "todo_macro", re: '\btodo!\s*\(' }
    { kind: "unimplemented_macro", re: '\bunimplemented!\s*\(' }
    { kind: "std_mutex", re: '(\bStdMutex\b|\bstd::sync::(?:\{[^}]*\b)?Mutex\b)' }
    { kind: "std_rwlock", re: '(\bStdRwLock\b|\bstd::sync::(?:\{[^}]*\b)?RwLock\b)' }
    { kind: "async_mutex", re: '(\bAsyncMutex\b|\btokio::sync::(?:\{[^}]*\b)?Mutex\b)' }
    { kind: "async_rwlock", re: '\btokio::sync::(?:\{[^}]*\b)?RwLock\b' }
    { kind: "parking_lot_mutex", re: '\bparking_lot::(?:\{[^}]*\b)?Mutex\b' }
    { kind: "parking_lot_rwlock", re: '\bparking_lot::(?:\{[^}]*\b)?RwLock\b' }
]

const BUG_CLASS_LINT_RE = '(unwrap|expect|panic|too_many_arguments|catch_all|ignored_result|sentinel|unbounded|explicit_defaults|unchecked|overflow|indexing_slicing|arithmetic_side_effects|must_use|ambiguous_params|numeric_units|exhaustiveness|cast_|unsafe|todo|unimplemented|type_complexity|await_holding|unreachable)'

def git-run [repo_dir: string, args: list<string>]: nothing -> record {
    ^git -C $repo_dir ...$args | complete
}

def git-must [repo_dir: string, args: list<string>, what: string]: nothing -> string {
    let res = (git-run $repo_dir $args)
    if $res.exit_code != 0 {
        error make { msg: $"git failed while ($what): ($res.stderr | str trim)" }
    }
    $res.stdout
}

def normalize-b3 [raw: string, label: string]: nothing -> string {
    let t = ($raw | str trim | str lowercase)
    let hex = if ($t | str starts-with "b3:") { $t | str substring 3.. } else { $t }
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid ($label): expected b3:<64-hex> or 64-hex BLAKE3 digest" }
    }
    $"b3:($hex)"
}

def count-char [line: string, ch: string]: nothing -> int {
    (($line | split row $ch | length) - 1)
}

# Strip string/char literals first so `//` inside URLs (e.g. "http://...") or `{`/`}`
# inside string/char literals never corrupt brace depth or truncate production code.
def strip-code-literals-and-comments [line: string]: nothing -> string {
    (
        $line
        | str replace --all --regex 'r#".*?"#' '""'
        | str replace --all --regex 'r"[^"]*"' '""'
        | str replace --all --regex '"(?:\\.|[^"\\])*"' '""'
        | str replace --all --regex "'(?:\\\\.|[^'\\\\])'" "''"
        | str replace --regex '//.*$' ''
    )
}

def strip-line-comment [line: string]: nothing -> string {
    strip-code-literals-and-comments $line
}

def is-test-path [path: string]: nothing -> bool {
    let segs = ($path | split row "/")
    let name = ($segs | last)
    (
        ($segs | any {|s| $s in ["tests" "benches" "testdata" "fixtures"] })
        or ($name | str ends-with "_test.rs")
        or ($name | str ends-with "_tests.rs")
        or ($name == "tests.rs")
    )
}

def is-code-path [path: string]: nothing -> bool {
    ($path | str ends-with ".rs") or ($path | str ends-with ".nu") or ($path | str ends-with ".ncl")
}

def is-test-attr [trimmed: string]: nothing -> bool {
    ($trimmed =~ '^#\[cfg\(\s*(?:test|all\(\s*test\b|any\(\s*test\b)') or ($trimmed =~ '^#\[(test|tokio::test|rstest|async_std::test)(\]|\()')
}

# Compute 1-based inclusive [start, end] line ranges covered by test-only Rust items
# from the full file text at the inspected revision (never relying on -U3 diff hunk context).
def rust-test-ranges [text: string]: nothing -> list<record<start: int, end: int>> {
    let lines = ($text | lines)
    let total = ($lines | length)
    mut ranges = []
    mut i = 0
    while $i < $total {
        let trimmed = ($lines | get $i | str trim)
        if (is-test-attr $trimmed) {
            let start = ($i + 1)
            mut depth = 0
            mut seen_open = false
            mut j = $i
            mut end_ln = $total
            while $j < $total {
                let raw = ($lines | get $j)
                let code = (strip-code-literals-and-comments $raw)
                let opens = (count-char $code "{")
                let closes = (count-char $code "}")
                if $opens > 0 { $seen_open = true }
                $depth = ($depth + $opens - $closes)
                if $seen_open and $depth <= 0 {
                    $end_ln = ($j + 1)
                    break
                }
                let ct = ($code | str trim)
                if (not $seen_open) and ($ct | str ends-with ";") and not ($ct | str contains "fn ") {
                    $end_ln = ($j + 1)
                    break
                }
                $j = ($j + 1)
            }
            $ranges = ($ranges | append { start: $start, end: $end_ln })
            $i = ([$end_ln ($i + 1)] | math max)
        } else {
            $i = ($i + 1)
        }
    }
    $ranges
}

def in-ranges [ranges: list<record<start: int, end: int>>, ln: int]: nothing -> bool {
    $ranges | any {|r| $ln >= $r.start and $ln <= $r.end }
}

# Parse `git diff --unified=0` into added/removed rows and file metadata.
def parse-diff [diff_text: string]: nothing -> record {
    mut rows = []
    mut files = []
    mut new_files = []
    mut cur_old = ""
    mut cur_new = ""
    mut cur_is_new = false
    mut in_hunk = false
    mut old_ln = 0
    mut new_ln = 0
    for line in ($diff_text | lines) {
        if ($line | str starts-with "diff --git ") {
            $in_hunk = false
            $cur_old = ""
            $cur_new = ""
            $cur_is_new = false
            continue
        }
        if $in_hunk and ($line | str starts-with "@@") == false {
            if ($line | str starts-with "+") {
                let path = if ($cur_new | is-not-empty) { $cur_new } else { $cur_old }
                $rows = ($rows | append { path: $path, kind: "add", ln: $new_ln, text: ($line | str substring 1..) })
                $new_ln = ($new_ln + 1)
            } else if ($line | str starts-with "-") {
                let path = if ($cur_old | is-not-empty) { $cur_old } else { $cur_new }
                $rows = ($rows | append { path: $path, kind: "del", ln: $old_ln, text: ($line | str substring 1..) })
                $old_ln = ($old_ln + 1)
            }
            continue
        }
        if ($line | str starts-with "@@") {
            let m = ($line | parse --regex '^@@ -(?<os>\d+)(?:,\d+)? \+(?<ns>\d+)(?:,\d+)? @@')
            if ($m | is-empty) {
                error make { msg: $"unparseable diff hunk header: ($line)" }
            }
            $old_ln = ($m.0.os | into int)
            $new_ln = ($m.0.ns | into int)
            $in_hunk = true
            continue
        }
        if ($line | str starts-with "new file mode") {
            $cur_is_new = true
        } else if ($line | str starts-with "--- ") {
            let p = ($line | str substring 4.. | split row "\t" | first)
            $cur_old = (if $p == "/dev/null" { "" } else { $p | str replace --regex '^a/' '' })
        } else if ($line | str starts-with "+++ ") {
            let p = ($line | str substring 4.. | split row "\t" | first)
            $cur_new = (if $p == "/dev/null" { "" } else { $p | str replace --regex '^b/' '' })
            let path = if ($cur_new | is-not-empty) { $cur_new } else { $cur_old }
            if ($path | is-not-empty) and not ($path in $files) {
                $files = ($files | append $path)
            }
            if $cur_is_new and ($cur_new | is-not-empty) {
                $new_files = ($new_files | append $cur_new)
            }
        }
    }
    { rows: $rows, files: $files, new_files: $new_files }
}

def excerpt [text: string]: nothing -> string {
    let t = ($text | str trim)
    if ($t | str length) > $EXCERPT_MAX { $"($t | str substring 0..<$EXCERPT_MAX)..." } else { $t }
}

def make-finding [kind: string, severity: string, path: string, line: int, detail: string, text: string]: nothing -> record {
    {
        kind: $kind
        severity: $severity
        path: $path
        line: $line
        detail: $detail
        excerpt: (excerpt $text)
    }
}

def is-comment-line [trimmed: string]: nothing -> bool {
    ($trimmed | str starts-with "//") or ($trimmed | str starts-with "#") and not ($trimmed | str starts-with "#[") and not ($trimmed | str starts-with "#![")
}

# Classify rows and run deterministic checks. Returns counts + findings.
def audit-rows [repo_dir: string, base_rev: string, head_rev: string, parsed: record]: nothing -> record {
    mut cache = {}
    mut findings = []
    mut prod_added = 0
    mut prod_removed = 0
    mut test_added = 0

    # Newly added forbidden file types.
    for f in $parsed.new_files {
        if ($f | str ends-with ".py") or ($f | str ends-with ".sh") {
            $findings = ($findings | append (make-finding "forbidden_file_type" "reject" $f 0 "newly added .py/.sh file violates the no-Python/no-POSIX-shell rule" $f))
        }
    }

    for r in $parsed.rows {
        let path = $r.path
        let trimmed = ($r.text | str trim)
        let is_rs = ($path | str ends-with ".rs")
        let test_file = (is-test-path $path)
        let in_test = if $test_file {
            true
        } else if $is_rs {
            let side = if $r.kind == "add" { $head_rev } else { $base_rev }
            let key = $"($side):($path)"
            let ranges = if ($key in ($cache | columns)) {
                $cache | get $key
            } else {
                let shown = (git-run $repo_dir ["show" $"($side):($path)"])
                let computed = if $shown.exit_code == 0 { rust-test-ranges $shown.stdout } else { [] }
                $cache = ($cache | insert $key $computed)
                $computed
            }
            (in-ranges $ranges $r.ln)
        } else {
            false
        }

        if ($trimmed | is-empty) { continue }

        if (is-code-path $path) {
            if $r.kind == "add" {
                if $in_test { $test_added = ($test_added + 1) } else { $prod_added = ($prod_added + 1) }
            } else if (not $in_test) {
                $prod_removed = ($prod_removed + 1)
            }
        }

        if $r.kind != "add" { continue }

        # nix build / nix develop invocations in any added non-markdown, non-comment executable code
        # (ignoring quoted documentation/prohibition strings like "NEVER run `nix build`").
        let non_str_code = (strip-code-literals-and-comments $r.text)
        if (not ($path | str ends-with ".md")) and (not (is-comment-line $trimmed)) and ($non_str_code =~ '\bnix\s+(build|develop)\b') {
            $findings = ($findings | append (make-finding "nix_invocation" "reject" $path $r.ln "newly added nix build/develop invocation" $r.text))
        }

        if $is_rs and (not $in_test) and (not (is-comment-line $trimmed)) {
            let code = (strip-line-comment $r.text)
            if $code =~ '#!?\[(allow|expect)\(' {
                let lints = ($code | parse --regex '#!?\[(?:allow|expect)\((?<lints>[^\]]*)\)\]' | get -o 0.lints | default $code)
                if $lints =~ $BUG_CLASS_LINT_RE {
                    $findings = ($findings | append (make-finding "bug_class_suppression" "reject" $path $r.ln $"newly added bug-class lint suppression: ($lints)" $r.text))
                } else {
                    $findings = ($findings | append (make-finding "other_suppression" "warn" $path $r.ln $"newly added lint suppression: ($lints)" $r.text))
                }
            }
            for p in $RUST_PROD_PATTERNS {
                if $code =~ $p.re {
                    $findings = ($findings | append (make-finding $p.kind "reject" $path $r.ln $"newly added ($p.kind) in non-test Rust code" $r.text))
                }
            }
        }
    }

    {
        prod_loc_added: $prod_added
        prod_loc_removed: $prod_removed
        test_loc_added: $test_added
        findings: $findings
    }
}

def run-cairn-validate [repo_dir: string, touched_policy: bool = false]: nothing -> record {
    let res = (try {
        do { cd $repo_dir; ^cairn validate --strict | complete }
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cairn not runnable") }
    })
    if $res.exit_code == 0 {
        { ok: true, findings: [] }
    } else {
        let combined = ($"($res.stdout)\n($res.stderr)" | str trim)
        let tail = ($combined | lines | where {|l| $l | str trim | is-not-empty } | last 3 | str join " | ")
        let is_baseline_policy_drift = ((not $touched_policy) and ($combined | str contains "cairn-policy") and (($combined | str contains "missing field") or ($combined | str contains "unknown field") or ($combined | str contains "invalid field") or ($combined | str contains "schema")))
        if $is_baseline_policy_drift {
            { ok: true, findings: [(make-finding "cairn_policy_baseline_drift" "warn" "cairn-policy" 0 $"cairn validate --strict exited ($res.exit_code) due to untouched baseline cairn-policy schema drift" $tail)] }
        } else {
            { ok: false, findings: [(make-finding "cairn_validate_failed" "reject" ".cairn" 0 $"cairn validate --strict exited ($res.exit_code)" $tail)] }
        }
    }
}

def agy-prompt [diff_text: string]: nothing -> string {
    let clipped = if ($diff_text | str length) > $AGY_DIFF_MAX_CHARS { $diff_text | str substring 0..<$AGY_DIFF_MAX_CHARS } else { $diff_text }
    [
        "You are a hostile, read-only code reviewer. Do NOT edit files or run mutating commands."
        "Review the following git diff of a Rust/Nushell control plane for: (1) state-machine holes (missing or wildcard transitions), (2) TOCTOU races between check and use, (3) missing negative-deny tests for new authorization or validation paths."
        "Respond with ONE JSON object and nothing else: {\"findings\":[{\"severity\":\"high|medium|low\",\"kind\":\"state_machine_hole|toctou|missing_negative_deny_test|other\",\"path\":\"...\",\"line\":0,\"detail\":\"...\"}]}. Use an empty findings array when you find nothing concrete. Only report issues you can point at in the diff."
        "DIFF:"
        $clipped
    ] | str join "\n"
}

def run-agy-critic [repo_dir: string, diff_text: string]: nothing -> record {
    let prompt = (agy-prompt $diff_text)
    let res = (try {
        do { cd $repo_dir; ^agy --mode plan --print $prompt --print-timeout $AGY_TIMEOUT | complete }
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "agy not runnable") }
    })
    if $res.exit_code != 0 {
        return { ran: false, findings: [(make-finding "agy_critic_failed" "reject" "" 0 $"agy critic exited ($res.exit_code); fail-closed because --run-agy-critic was requested" ($res.stderr | str trim))] }
    }
    let found = ($res.stdout | parse --regex '(?s)(\{.*\})' | get -o 0.capture0 | default "")
    let doc = (try { $found | from json } catch { null })
    if $doc == null or (($doc.findings? | describe) !~ "^(list|table)") {
        return { ran: false, findings: [(make-finding "agy_critic_unparseable" "reject" "" 0 "agy critic output was not the requested JSON object; fail-closed" ($res.stdout | str trim))] }
    }
    let mapped = ($doc.findings | each {|f|
        let sev = ($f.severity? | default "low" | into string | str lowercase)
        make-finding $"agy_($f.kind? | default 'other')" (if $sev == "high" { "reject" } else { "warn" }) ($f.path? | default "" | into string) ($f.line? | default 0 | into int) ($f.detail? | default "" | into string) ($f.detail? | default "" | into string)
    })
    { ran: true, findings: $mapped }
}

def now-ms []: nothing -> int {
    ((date now | into int) // 1_000_000)
}

def resolve-bin [name: string]: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let home_bin = if ($home | is-not-empty) { $home | path join ".local" "bin" $name } else { "" }
    if ($home_bin | is-not-empty) and ($home_bin | path exists) {
        return $home_bin
    }
    try { which $name | get -o 0.path | default "" } catch { "" }
}

def is-octet-eligible [path: string]: nothing -> bool {
    ($path | str ends-with ".rs") or ($path | str ends-with ".ncl") or ($path | str ends-with ".nssa")
}

def parse-octet-json [raw_stdout: string]: nothing -> record {
    let doc = (try { $raw_stdout | str trim | from json } catch { null })
    if $doc == null {
        return { parsed: false, files_scanned: 0, elapsed_ms: 0, findings: [] }
    }
    let schema = ($doc.schema? | default "" | into string)
    if $schema == "octet.guard.batch.v1" {
        mut flat = []
        for fe in ($doc.files? | default []) {
            let fpath = ($fe.file? | default "" | into string)
            for item in ($fe.findings? | default []) {
                $flat = ($flat | append {
                    path: $fpath
                    rule_id: ($item.rule_id? | default "unknown" | into string)
                    severity: ($item.severity? | default "error" | into string | str lowercase)
                    line: ($item.line? | default 0 | into int)
                    column: ($item.column? | default 0 | into int)
                    message: ($item.message? | default "" | into string)
                    symbol: ($item.symbol? | default "" | into string)
                })
            }
        }
        {
            parsed: true
            files_scanned: ($doc.files_scanned? | default 0 | into int)
            elapsed_ms: ($doc.elapsed_ms? | default 0 | into int)
            findings: $flat
        }
    } else {
        let fpath = ($doc.file? | default "" | into string)
        let flat = (($doc.findings? | default []) | each {|item|
            {
                path: $fpath
                rule_id: ($item.rule_id? | default "unknown" | into string)
                severity: ($item.severity? | default "error" | into string | str lowercase)
                line: ($item.line? | default 0 | into int)
                column: ($item.column? | default 0 | into int)
                message: ($item.message? | default "" | into string)
                symbol: ($item.symbol? | default "" | into string)
            }
        })
        {
            parsed: true
            files_scanned: 1
            elapsed_ms: ($doc.elapsed_ms? | default 0 | into int)
            findings: $flat
        }
    }
}

def run-octet-triad [
    repo: string
    rev_sha: string
    head_sha: string
    changed_files: list<string>
    explicit_files: list<string>
    diff_base: string
    parsed_diff: record
]: nothing -> record {
    let t0 = (now-ms)
    let bin = (resolve-bin "cargo-octet")
    if ($bin | is-empty) {
        let f = (make-finding "octet_unavailable" "reject" "" 0 "cargo-octet binary not found in ~/.local/bin or PATH; fail-closed" "")
        return {
            summary: {
                available: false
                ran: false
                ok: false
                mode: "unavailable"
                files_scanned: 0
                finding_count: 0
                error_count: 0
                warning_count: 0
                elapsed_ms: ((now-ms) - $t0)
                rules: []
                findings: []
                error: "cargo-octet binary not found"
            }
            critic_findings: [$f]
        }
    }

    mut mode = "changed_files"
    mut parsed_ok = true
    mut files_scanned = 0
    mut all_findings = []
    mut err_msg = ""
    mut hard_fail = false

    if ($explicit_files | is-not-empty) {
        $mode = "explicit_files"
        let res = (try {
            do { cd $repo; ^$bin guard ...$explicit_files --fail-on-findings --output-format json | complete }
        } catch {|e|
            { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cargo-octet failed") }
        })
        let p = (parse-octet-json $res.stdout)
        $parsed_ok = $p.parsed
        $files_scanned = $p.files_scanned
        $all_findings = $p.findings
        if (not $p.parsed) or ($res.exit_code > 1) {
            $hard_fail = true
            $err_msg = $"cargo-octet guard exited ($res.exit_code): ($res.stderr | str trim)"
        }
    } else if ($diff_base | str trim | is-not-empty) {
        $mode = "diff_base"
        let db = ($diff_base | str trim)
        let res = (try {
            do { cd $repo; ^$bin guard --changed-only --diff-base $db --fail-on-findings --output-format json | complete }
        } catch {|e|
            { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cargo-octet failed") }
        })
        let p = (parse-octet-json $res.stdout)
        $parsed_ok = $p.parsed
        $files_scanned = $p.files_scanned
        $all_findings = $p.findings
        if (not $p.parsed) or ($res.exit_code > 1) {
            $hard_fail = true
            $err_msg = $"cargo-octet guard --changed-only exited ($res.exit_code): ($res.stderr | str trim)"
        }
    } else {
        let eligible = ($changed_files | where {|f| is-octet-eligible $f })
        if ($eligible | is-empty) {
            $mode = "no_eligible_changed_files"
        } else if ($rev_sha == $head_sha) {
            let on_disk = ($eligible | where {|f| ($repo | path join $f) | path exists })
            if ($on_disk | is-empty) {
                $mode = "no_eligible_changed_files"
            } else {
                $mode = "changed_files"
                let res = (try {
                    do { cd $repo; ^$bin guard ...$on_disk --fail-on-findings --output-format json | complete }
                } catch {|e|
                    { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cargo-octet failed") }
                })
                let p = (parse-octet-json $res.stdout)
                $parsed_ok = $p.parsed
                $files_scanned = $p.files_scanned
                $all_findings = $p.findings
                if (not $p.parsed) or ($res.exit_code > 1) {
                    $hard_fail = true
                    $err_msg = $"cargo-octet guard exited ($res.exit_code): ($res.stderr | str trim)"
                }
            }
        } else {
            $mode = "stdin_historical"
            for f in $eligible {
                let shown = (git-run $repo ["show" $"($rev_sha):($f)"])
                if $shown.exit_code != 0 { continue }
                let res = (try {
                    do { cd $repo; $shown.stdout | ^$bin guard --stdin $f --fail-on-findings --output-format json | complete }
                } catch {|e|
                    { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cargo-octet stdin failed") }
                })
                let p = (parse-octet-json $res.stdout)
                if (not $p.parsed) or ($res.exit_code > 1) {
                    $parsed_ok = false
                    $hard_fail = true
                    $err_msg = $"cargo-octet guard --stdin ($f) exited ($res.exit_code): ($res.stderr | str trim)"
                    break
                }
                $files_scanned = ($files_scanned + $p.files_scanned)
                $all_findings = ($all_findings | append $p.findings)
            }
        }
    }

    let finding_count = ($all_findings | length)
    let raw_error_count = ($all_findings | where {|f| $f.severity == "error" } | length)
    let warning_count = ($all_findings | where {|f| $f.severity != "error" } | length)
    let rules = ($all_findings | each {|f| $f.rule_id } | uniq)

    let added_rows = ($parsed_diff.rows? | default [] | where kind == "add")
    let new_files = ($parsed_diff.new_files? | default [])
    let strict_whole_file = ($explicit_files | is-not-empty)

    mut critic_findings = []
    mut introduced_error_count = 0
    mut legacy_error_count = 0
    if $hard_fail {
        $critic_findings = ($critic_findings | append (make-finding "octet_guard_failed" "reject" "" 0 $err_msg ""))
    }
    for f in $all_findings {
        let short_rule = ($f.rule_id | str replace 'octet.guard.' '' | str replace --all '.' '_')
        if $f.severity == "error" {
            let f_norm = ($f.path | str replace --regex '^\./' '')
            let is_introduced = if $strict_whole_file or ($f.line <= 0) or ($f_norm in $new_files) {
                true
            } else {
                ($added_rows | where path == $f_norm | any {|r| (($r.ln - $f.line) | math abs) <= 3 })
            }
            if $is_introduced {
                $introduced_error_count = ($introduced_error_count + 1)
                $critic_findings = ($critic_findings | append (
                    make-finding $"octet_($short_rule)" "reject" $f.path $f.line $"cargo-octet [($f.severity)] ($f.rule_id): ($f.message)" $"($f.rule_id) ($f.symbol)"
                ))
            } else {
                $legacy_error_count = ($legacy_error_count + 1)
                $critic_findings = ($critic_findings | append (
                    make-finding $"octet_legacy_($short_rule)" "warn" $f.path $f.line $"pre-existing cargo-octet [($f.severity)] on untouched line ($f.rule_id): ($f.message)" $"($f.rule_id) ($f.symbol)"
                ))
            }
        } else {
            $critic_findings = ($critic_findings | append (
                make-finding $"octet_($short_rule)" "warn" $f.path $f.line $"cargo-octet [($f.severity)] ($f.rule_id): ($f.message)" $"($f.rule_id) ($f.symbol)"
            ))
        }
    }

    let ok = ($parsed_ok and (not $hard_fail) and ($introduced_error_count == 0))
    {
        summary: {
            available: true
            ran: true
            ok: $ok
            mode: $mode
            files_scanned: $files_scanned
            finding_count: $finding_count
            error_count: $introduced_error_count
            legacy_error_count: $legacy_error_count
            raw_error_count: $raw_error_count
            warning_count: $warning_count
            elapsed_ms: ((now-ms) - $t0)
            rules: $rules
            findings: $all_findings
            error: $err_msg
        }
        critic_findings: $critic_findings
    }
}

def run-vein-triad [repo: string, changed_files: list<string>]: nothing -> record {
    let t0 = (now-ms)
    let bin = (resolve-bin "vein")
    if ($bin | is-empty) {
        return {
            summary: {
                available: false
                ran: false
                ok: false
                files_indexed: 0
                units_indexed: 0
                seams_count: 0
                same_repo_clones: 0
                high_similarity_seams: 0
                touched_high_similarity_seams: []
                touched_seams_flagged: false
                elapsed_ms: ((now-ms) - $t0)
                error: "vein binary not found"
            }
            critic_findings: [(make-finding "vein_unavailable" "warn" "" 0 "vein binary not found in ~/.local/bin or PATH" "")]
        }
    }

    let res = (try {
        ^$bin --json --max-matches $VEIN_MAX_MATCHES $repo | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "vein failed") }
    })
    let doc = (try { $res.stdout | str trim | from json } catch { null })
    if $res.exit_code != 0 or $doc == null {
        let em = $"vein exited ($res.exit_code): ($res.stderr | str trim)"
        return {
            summary: {
                available: true
                ran: false
                ok: false
                files_indexed: 0
                units_indexed: 0
                seams_count: 0
                same_repo_clones: 0
                high_similarity_seams: 0
                touched_high_similarity_seams: []
                touched_seams_flagged: false
                elapsed_ms: ((now-ms) - $t0)
                error: $em
            }
            critic_findings: [(make-finding "vein_scan_failed" "warn" "" 0 $em "")]
        }
    }

    let matches = ($doc.matches? | default [])
    let seams_count = ($matches | length)
    let same_repo_clones = ($matches | where {|m| ($m.left?.repo? | default "") == ($m.right?.repo? | default "") } | length)
    let high_sim = ($matches | where {|m|
        (($m.exact_ast_match? | default "" | into string) == "exact") or (($m.jaccard? | default 0.0 | into float) >= $VEIN_HIGH_SIM_JACCARD)
    })
    let touched_high_sim = ($high_sim | where {|m|
        let lp = ($m.left?.path? | default "" | into string)
        let rp = ($m.right?.path? | default "" | into string)
        ((not (is-test-path $lp)) and ($lp in $changed_files)) or ((not (is-test-path $rp)) and ($rp in $changed_files))
    } | each {|m|
        {
            left_path: ($m.left?.path? | default "" | into string)
            left_symbol: ($m.left?.symbol? | default "" | into string)
            right_path: ($m.right?.path? | default "" | into string)
            right_symbol: ($m.right?.symbol? | default "" | into string)
            jaccard: ($m.jaccard? | default 0.0 | into float)
            containment: ($m.containment? | default 0.0 | into float)
            exact_ast_match: ($m.exact_ast_match? | default "" | into string)
        }
    })
    let flagged = ($touched_high_sim | is-not-empty)
    let critic_findings = ($touched_high_sim | each {|s|
        let j_str = ($s.jaccard | math round --precision 3)
        make-finding "vein_high_similarity_clone_seam" "warn" $s.left_path 0 $"high-similarity clone seam [($s.exact_ast_match), jaccard=($j_str)] between ($s.left_symbol) and ($s.right_path)::($s.right_symbol)" $"($s.left_symbol) <-> ($s.right_symbol)"
    })
    {
        summary: {
            available: true
            ran: true
            ok: true
            files_indexed: ($doc.files_indexed? | default 0 | into int)
            units_indexed: ($doc.units_indexed? | default 0 | into int)
            seams_count: $seams_count
            same_repo_clones: $same_repo_clones
            high_similarity_seams: ($high_sim | length)
            touched_high_similarity_seams: $touched_high_sim
            touched_seams_flagged: $flagged
            elapsed_ms: ((now-ms) - $t0)
            error: ""
        }
        critic_findings: $critic_findings
    }
}

def classify-path-blast-radius [path: string]: nothing -> record {
    let p = ($path | str trim)
    let cls = if ($p | str starts-with "crates/kiln-domain/") or ($p =~ '^crates/[^/]+-(domain|core)/') {
        { blast_class: "high_authority_core", authority_rank: 4 }
    } else if ($p | str starts-with "crates/kiln-cli/") or ($p | str starts-with "crates/kiln-forge-") {
        { blast_class: "control_plane_shell", authority_rank: 3 }
    } else if ($p | str starts-with "crates/kiln-aspen-actors/") or ($p | str starts-with "crates/kiln-lattice-compiler/") or ($p | str starts-with "crates/kiln-projections/") {
        { blast_class: "pure_core_engine", authority_rank: 3 }
    } else if ($p | str starts-with "workflows/") {
        { blast_class: "lattice_dag", authority_rank: 2 }
    } else if ($p | str starts-with "scripts/") {
        { blast_class: "operator_adapter", authority_rank: 2 }
    } else if ($p | str starts-with ".cairn/") or ($p | str starts-with "contracts/") or ($p | str starts-with "deploy/") or ($p in ["Cargo.toml" "Cargo.lock" "dylint.toml" "deny.toml" "aspen.ncl" "mantle.ncl" "mantle.devshell.ncl"]) {
        { blast_class: "governance_config", authority_rank: 2 }
    } else if ($p | str starts-with "crates/kiln-conformance/") or ($p | str starts-with "tests/") or ($p | str starts-with "verification/") or ($p | str starts-with "checks/") {
        { blast_class: "conformance_verification", authority_rank: 1 }
    } else if ($p | str starts-with "crates/") {
        { blast_class: "workspace_crate", authority_rank: 2 }
    } else if ($p | str starts-with "docs/") or ($p | str starts-with "evidence/") or ($p | str ends-with ".md") {
        { blast_class: "docs_evidence", authority_rank: 0 }
    } else {
        { blast_class: "other", authority_rank: 1 }
    }
    { path: $p, blast_class: $cls.blast_class, authority_rank: $cls.authority_rank }
}

def run-valence-triad [repo: string, changed_files: list<string>]: nothing -> record {
    let t0 = (now-ms)
    let path_classes = ($changed_files | each {|p| classify-path-blast-radius $p })
    let blast_classes = ($path_classes | each {|c| $c.blast_class } | uniq)
    let highest = if ($path_classes | is-empty) {
        "none"
    } else {
        ($path_classes | sort-by authority_rank --reverse | first | get blast_class)
    }
    let high_auth = ("high_authority_core" in $blast_classes)

    let bin = (resolve-bin "valence")
    if ($bin | is-empty) {
        return {
            summary: {
                available: false
                version: ""
                ok: false
                store_present: false
                store_path: ""
                diff_impact_ran: false
                diff_impact: null
                highest_blast_radius: $highest
                high_authority_touched: $high_auth
                blast_classes: $blast_classes
                path_classifications: $path_classes
                elapsed_ms: ((now-ms) - $t0)
                error: "valence binary not found"
            }
            critic_findings: [(make-finding "valence_unavailable" "warn" "" 0 "valence binary not found in ~/.local/bin or PATH" "")]
        }
    }

    let ver_res = (try { ^$bin version | complete } catch {|e| { exit_code: 127, stdout: "", stderr: ($e.msg? | default "") } })
    let version = if $ver_res.exit_code == 0 { $ver_res.stdout | str trim } else { "" }

    let home = ($env.HOME? | default "" | str trim)
    let candidates = (
        [($repo | path join ".valence")]
        | append (if ($home | is-not-empty) {
            [($home | path join ".local" "state" "valence") ($home | path join ".local" "state" "kiln2" "valence")]
        } else { [] })
    )
    let found_store = ($candidates | where {|p| $p | path exists } | get -o 0 | default "")
    let store_present = ($found_store | is-not-empty)

    mut diff_impact_ran = false
    mut diff_impact: any = null
    mut err_msg = ""

    if $store_present and ($changed_files | is-not-empty) {
        let path_args = ($changed_files | each {|p| ["--path" $p] } | flatten)
        let di_res = (try {
            ^$bin diff-impact --store $found_store ...$path_args --json | complete
        } catch {|e|
            { exit_code: 127, stdout: "", stderr: ($e.msg? | default "valence diff-impact failed") }
        })
        $diff_impact_ran = true
        let di_doc = (try { $di_res.stdout | str trim | from json } catch { null })
        if $di_doc != null {
            $diff_impact = $di_doc
        } else if $di_res.exit_code != 0 {
            $err_msg = $"valence diff-impact exited ($di_res.exit_code): ($di_res.stderr | str trim)"
        }
    }

    {
        summary: {
            available: ($ver_res.exit_code == 0)
            version: $version
            ok: ($ver_res.exit_code == 0)
            store_present: $store_present
            store_path: $found_store
            diff_impact_ran: $diff_impact_ran
            diff_impact: $diff_impact
            highest_blast_radius: $highest
            high_authority_touched: $high_auth
            blast_classes: $blast_classes
            path_classifications: $path_classes
            elapsed_ms: ((now-ms) - $t0)
            error: $err_msg
        }
        critic_findings: []
    }
}

def find-mneme-workspace [repo: string]: nothing -> string {
    let repo_ws = ($repo | path join ".mneme")
    if ($repo_ws | path exists) {
        return $repo_ws
    }
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-empty) {
        return ""
    }
    let share_root = ($home | path join ".local" "share" "mneme")
    if not ($share_root | path exists) {
        return ""
    }
    let host = (try { sys host | get hostname | str trim } catch { "" })
    if ($host | is-not-empty) {
        let host_ws = ($share_root | path join $host)
        if ($host_ws | path exists) {
            return $host_ws
        }
    }
    let dirs = (try { ls $share_root | where type == "dir" | get name } catch { [] })
    $dirs | get -o 0 | default ""
}

def run-mneme-triad [repo: string, changed_files: list<string>]: nothing -> record {
    let t0 = (now-ms)
    let bin = (resolve-bin "mneme")
    let ws_path = (find-mneme-workspace $repo)
    let ws_present = ($ws_path | is-not-empty)
    let arch_path = ($repo | path join "docs" "architecture.mneme")
    let arch_present = ($arch_path | path exists)

    if ($bin | is-empty) {
        return {
            summary: {
                mneme_available: false
                version: ""
                ok: false
                workspace_present: $ws_present
                workspace_path: $ws_path
                workspace_revision: ""
                record_count: 0
                playbook_present: false
                playbook_count: 0
                architecture_mneme_present: $arch_present
                architecture_consistent: null
                elapsed_ms: ((now-ms) - $t0)
                error: "mneme binary not found"
            }
            critic_findings: [(make-finding "mneme_unavailable" "warn" "" 0 "mneme binary not found in ~/.local/bin or PATH" "")]
        }
    }

    let ver_res = (try { ^$bin --version | complete } catch {|e| { exit_code: 127, stdout: "", stderr: ($e.msg? | default "") } })
    let version = if $ver_res.exit_code == 0 { $ver_res.stdout | str trim } else { "" }

    mut ws_rev = ""
    mut record_count = 0
    mut playbook_count = 0
    mut playbook_present = false

    if $ws_present {
        let st_res = (try { ^$bin workspace status $ws_path | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        let st_doc = (try { $st_res.stdout | str trim | from json } catch { null })
        if $st_res.exit_code == 0 and $st_doc != null {
            $ws_rev = ($st_doc.revision? | default "" | into string)
            $record_count = ($st_doc.recordCount? | default 0 | into int)
        }
        let pb_res = (try { ^$bin playbook list --workspace $ws_path --scope "project:onixresearch" --json | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        let pb_doc = (try { $pb_res.stdout | str trim | from json } catch { null })
        if $pb_res.exit_code == 0 and $pb_doc != null {
            $playbook_count = ($pb_doc.totalCount? | default 0 | into int)
            $playbook_present = ($playbook_count > 0)
        }
    }

    mut arch_consistent: any = null
    mut critic_findings = []
    if $arch_present {
        let chk_res = (try { ^$bin check --strict --json $arch_path | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        let chk_doc = (try { $chk_res.stdout | str trim | from json } catch { null })
        $arch_consistent = ($chk_res.exit_code == 0 and ($chk_doc != null) and ($chk_doc.consistent? | default false))
        if not $arch_consistent {
            let sev = if ("docs/architecture.mneme" in $changed_files) { "reject" } else { "warn" }
            $critic_findings = ($critic_findings | append (make-finding "mneme_architecture_inconsistent" $sev "docs/architecture.mneme" 0 "mneme check --strict failed on docs/architecture.mneme" ($chk_res.stderr | str trim)))
        }
    }

    let ok = (($ver_res.exit_code == 0) and (($arch_consistent == null) or ($arch_consistent == true)))
    {
        summary: {
            mneme_available: ($ver_res.exit_code == 0)
            version: $version
            ok: $ok
            workspace_present: $ws_present
            workspace_path: $ws_path
            workspace_revision: $ws_rev
            record_count: $record_count
            playbook_present: $playbook_present
            playbook_count: $playbook_count
            architecture_mneme_present: $arch_present
            architecture_consistent: $arch_consistent
            elapsed_ms: ((now-ms) - $t0)
            error: ""
        }
        critic_findings: $critic_findings
    }
}

def skipped-semantic-triad []: nothing -> record {
    {
        triad: {
            enabled: false
            triad_verdict: "skipped"
            elapsed_ms: 0
            octet: { available: false, ran: false, ok: true, mode: "skipped", files_scanned: 0, finding_count: 0, error_count: 0, warning_count: 0, elapsed_ms: 0, rules: [], findings: [], error: "" }
            vein: { available: false, ran: false, ok: true, files_indexed: 0, units_indexed: 0, seams_count: 0, same_repo_clones: 0, high_similarity_seams: 0, touched_high_similarity_seams: [], touched_seams_flagged: false, elapsed_ms: 0, error: "" }
            valence: { available: false, version: "", ok: true, store_present: false, store_path: "", diff_impact_ran: false, diff_impact: null, highest_blast_radius: "none", high_authority_touched: false, blast_classes: [], path_classifications: [], elapsed_ms: 0, error: "" }
            mneme: { mneme_available: false, version: "", ok: true, workspace_present: false, workspace_path: "", workspace_revision: "", record_count: 0, playbook_present: false, playbook_count: 0, architecture_mneme_present: false, architecture_consistent: null, elapsed_ms: 0, error: "" }
        }
        critic_findings: []
    }
}

def run-semantic-triad [
    repo: string
    rev_sha: string
    head_sha: string
    changed_files: list<string>
    explicit_files: list<string>
    diff_base: string
    parsed_diff: record
]: nothing -> record {
    let t0 = (now-ms)
    let octet = (run-octet-triad $repo $rev_sha $head_sha $changed_files $explicit_files $diff_base $parsed_diff)
    let vein = (run-vein-triad $repo $changed_files)
    let valence = (run-valence-triad $repo $changed_files)
    let mneme = (run-mneme-triad $repo $changed_files)
    let all_findings = ($octet.critic_findings | append $vein.critic_findings | append $valence.critic_findings | append $mneme.critic_findings)
    let triad_ok = ($octet.summary.ok and $mneme.summary.ok and $valence.summary.ok)
    {
        triad: {
            enabled: true
            triad_verdict: (if $triad_ok { "pass" } else { "fail" })
            elapsed_ms: ((now-ms) - $t0)
            octet: $octet.summary
            vein: $vein.summary
            valence: $valence.summary
            mneme: $mneme.summary
        }
        critic_findings: $all_findings
    }
}

# Deterministic adversarial static + semantic triad audit of a git diff; emits kiln2.critic-verdict.v1.
def "main review" [
    --repo-dir: string = "."                  # Git repository to audit
    --rev: string = "HEAD"                    # Head revision under review
    --base: string = "HEAD~1"                 # Base revision to diff against
    --files: string = ""                      # Optional comma-separated paths for explicit cargo-octet guard audit
    --diff-base: string = ""                  # Optional diff-base override for cargo-octet guard --changed-only
    --cas-hash: string = ""                   # Optional change-delivery bundle CAS hash this verdict is bound to
    --skip-semantic-triad                     # Opt out of the live Static/Semantic Triad (runs by default)
    --run-agy-critic                          # Also run a fresh read-only agy adversarial pass
    --store-cas                               # Store the receipt in kiln2 CAS over UDS
    --socket: string = $DEFAULT_SOCKET        # kiln2 UDS socket
    --json                                    # Emit structured JSON output
] {
    let repo = ($repo_dir | path expand)
    let rev_sha = (git-must $repo ["rev-parse" "--verify" $"($rev)^{commit}"] $"resolving rev ($rev)" | str trim)
    let base_sha = (git-must $repo ["rev-parse" "--verify" $"($base)^{commit}"] $"resolving base ($base)" | str trim)
    let head_res = (git-run $repo ["rev-parse" "--verify" "HEAD^{commit}"])
    let head_sha = if $head_res.exit_code == 0 { $head_res.stdout | str trim } else { "" }
    let bound_cas = if ($cas_hash | str trim | is-not-empty) { normalize-b3 $cas_hash "cas-hash" } else { "" }

    let diff_text = (git-must $repo ["diff" "--no-color" "--no-ext-diff" "--no-renames" "--unified=0" $"($base_sha)..($rev_sha)"] "computing diff")
    let parsed = (parse-diff $diff_text)
    let audit = (audit-rows $repo $base_sha $rev_sha $parsed)
    let explicit_files = if ($files | str trim | is-not-empty) {
        $files | split row "," | each {|f| $f | str trim } | where {|f| $f | is-not-empty }
    } else {
        []
    }
    let triad_files = ($parsed.files | append $explicit_files | uniq)

    let touched_cairn = ($parsed.files | any {|f| ($f | str starts-with ".cairn/") or ($f | str starts-with "cairn/") })
    let touched_policy = ($parsed.files | any {|f| $f | str starts-with "cairn-policy/" })
    let cairn = if $touched_cairn { run-cairn-validate $repo $touched_policy } else { { ok: true, findings: [] } }
    let triad_run = if $skip_semantic_triad {
        skipped-semantic-triad
    } else {
        run-semantic-triad $repo $rev_sha $head_sha $triad_files $explicit_files $diff_base $parsed
    }
    let agy = if $run_agy_critic { run-agy-critic $repo $diff_text } else { { ran: false, findings: [] } }

    mut findings = ($audit.findings | append $cairn.findings | append $triad_run.critic_findings | append $agy.findings)
    let static_rejects = ($audit.findings | append $cairn.findings | append $triad_run.critic_findings | where severity == "reject")

    let proof_card = {
        prod_loc_added: $audit.prod_loc_added
        prod_loc_removed: $audit.prod_loc_removed
        prod_loc_net: ($audit.prod_loc_added - $audit.prod_loc_removed)
        test_loc_added: $audit.test_loc_added
        changed_file_count: ($parsed.files | length)
        bug_class_findings: ($findings | where severity == "reject" | length)
        static_gates_passed: ($static_rejects | is-empty)
        cairn_validate_ran: $touched_cairn
        semantic_triad_ran: $triad_run.triad.enabled
        semantic_triad_verdict: $triad_run.triad.triad_verdict
        octet_findings: $triad_run.triad.octet.finding_count
        vein_seams: $triad_run.triad.vein.seams_count
        valence_blast_radius: $triad_run.triad.valence.highest_blast_radius
        agy_critic_ran: $agy.ran
    }

    mut report = {
        schema: $CRITIC_SCHEMA
        ok: false
        verdict: "reject"
        rev: $rev_sha
        base: $base_sha
        repo_dir: $repo
        bound_cas_bundle_hash: $bound_cas
        changed_files: $parsed.files
        findings: $findings
        proof_card: $proof_card
        semantic_triad: $triad_run.triad
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CRITIC_NON_CLAIMS
    }

    # Receipt digest: BLAKE3 over the canonical verdict body (before digest / CAS fields).
    let reject_count = ($findings | where severity == "reject" | length)
    let is_pass = ($reject_count == 0)
    let verdict_str = if $is_pass { "pass" } else { "reject" }
    let body_json = ($report | upsert ok $is_pass | upsert verdict $verdict_str | to json --raw)
    let digest_hex = ($body_json | ^b3sum --no-names | str trim | str lowercase)
    $report = ($report | upsert ok $is_pass | upsert verdict $verdict_str | insert receipt_digest $"b3:($digest_hex)")

    mut cas_hash_out = ""
    if $store_cas {
        let sock = ($socket | str trim)
        let put = if ($sock | path exists) {
            try {
                let payload = ($report | to json --raw)
                let curl_bin = (resolve-bin "curl")
                if ($curl_bin | is-not-empty) {
                    let res = ($payload | ^$curl_bin --silent --show-error --unix-socket $sock -X POST -H "Content-Type: application/json" --data-binary "@-" "http://localhost/v1/cas/put" -w "\n%{http_code}" | complete)
                    if $res.exit_code != 0 { error make { msg: ($res.stderr | str trim) } }
                    let parts = ($res.stdout | lines)
                    let http_code = ($parts | last | str trim | into int)
                    let resp_body = ($parts | drop 1 | str join "\n" | from json)
                    if $http_code != 200 { error make { msg: $"cas/put http=($http_code)" } }
                    { ok: true, hash: ($resp_body.hash? | default ""), error: "" }
                } else {
                    let kiln2_bin = (resolve-bin "kiln2")
                    if ($kiln2_bin | is-empty) { error make { msg: "neither curl nor kiln2 binary found in PATH" } }
                    let res = (^$kiln2_bin uds-req --socket $sock --method POST --path "/v1/cas/put" --body $payload | complete)
                    if $res.exit_code != 0 { error make { msg: ($res.stderr | str trim) } }
                    let parsed_put = ($res.stdout | from json)
                    if ($parsed_put.status? | default 0) != 200 { error make { msg: $"cas/put http=($parsed_put.status? | default 0)" } }
                    { ok: true, hash: ($parsed_put.body.hash? | default ""), error: "" }
                }
            } catch {|e|
                { ok: false, hash: "", error: ($e.msg? | default "cas put failed") }
            }
        } else {
            { ok: false, hash: "", error: $"kiln2 UDS socket not found: ($sock)" }
        }
        if $put.ok and ($put.hash | str starts-with "b3:") {
            $cas_hash_out = $put.hash
        } else {
            let f = (make-finding "cas_store_failed" "reject" "" 0 $"--store-cas requested but CAS put failed: ($put.error)" "")
            $findings = ($findings | append $f)
            $report = ($report | upsert findings $findings | upsert ok false | upsert verdict "reject")
        }
    }
    $report = ($report | insert critic_cas_hash $cas_hash_out)

    if $json {
        print ($report | to json --indent 2)
    } else {
        let pc = $report.proof_card
        let st = $report.semantic_triad
        print $"kiln2 critic verdict=($report.verdict) rev=($rev_sha | str substring 0..<12) base=($base_sha | str substring 0..<12) digest=($report.receipt_digest)"
        print $"  prod +($pc.prod_loc_added)/-($pc.prod_loc_removed) net=($pc.prod_loc_net) test_added=($pc.test_loc_added) files=($pc.changed_file_count) bug_class_findings=($pc.bug_class_findings) static_gates_passed=($pc.static_gates_passed) agy=($pc.agy_critic_ran)"
        print $"  triad=($st.triad_verdict) octet_findings=($st.octet.finding_count) vein_seams=($st.vein.seams_count) valence=($st.valence.highest_blast_radius) mneme_ok=($st.mneme.ok) elapsed_ms=($st.elapsed_ms)"
        if ($cas_hash_out | is-not-empty) { print $"  critic_cas_hash=($cas_hash_out)" }
        for f in $report.findings {
            print $"  [($f.severity)] ($f.kind) ($f.path):($f.line) ($f.detail)"
        }
    }

    if $report.verdict == "reject" {
        exit 1
    }
}

# Sovereign kiln2 Adversarial Critic Gate.
def main [] {
    print "Usage: nu scripts/kiln2_critic.nu review [--repo-dir .] [--rev HEAD] [--base HEAD~1] [--files a.rs,b.rs] [--diff-base REV] [--cas-hash <b3:...>] [--skip-semantic-triad] [--run-agy-critic] [--store-cas] [--socket /run/kiln2/kiln2.sock] [--json]"
}
