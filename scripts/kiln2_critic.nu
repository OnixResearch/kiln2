#!/usr/bin/env nu
# Sovereign kiln2 Adversarial Critic Gate.
#
#   review : deterministic, fail-closed static audit over `git diff <base>..<rev>`
#            emitting a `kiln2.critic-verdict.v1` proof-carrying receipt.
#
# Checks (added lines only; Rust `#[cfg(test)]` / `#[test]` regions and tests/ files are
# excluded from the production checks):
#   1. exact prod_loc_added / prod_loc_removed / test_loc_added / changed_file_count
#   2. newly added bug-class `#[allow(...)]` / `#[expect(...)]` suppressions
#   3. newly added unsafe / unwrap / expect / panic / todo / unimplemented / Std*Mutex / AsyncMutex
#   4. newly added .py / .sh files and nix build / nix develop invocations
#   5. `cairn validate --strict` when `.cairn/` files were touched
#   6. optional read-only `agy` adversarial pass (state-machine holes, TOCTOU, missing deny tests)
#
# Exits non-zero when verdict == "reject". Zero Python/POSIX shell, zero Nix invocations.

const CRITIC_SCHEMA = "kiln2.critic-verdict.v1"
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const NIX_INVOCATIONS = 0
const EXCERPT_MAX = 160
const AGY_DIFF_MAX_CHARS = 60000
const AGY_TIMEOUT = "120s"

const CRITIC_NON_CLAIMS = [
    "the static audit is a line-pattern review of added diff lines only; it does not compile, execute tests, or prove absence of defects in unchanged code"
    "Rust test-region detection is brace-counting over the revision's file text and may misclassify braces inside string or char literals; misclassification can only shift lines between prod and test counts"
    "prod_loc counts non-blank added or removed lines in .rs/.nu/.ncl files outside test regions, comments included; docs, cairn markdown, and data files are excluded"
    "cairn validate --strict validates the working tree of --repo-dir, not necessarily the reviewed --rev"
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

def run-cairn-validate [repo_dir: string]: nothing -> record {
    let res = (try {
        do { cd $repo_dir; ^cairn validate --strict | complete }
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "cairn not runnable") }
    })
    if $res.exit_code == 0 {
        { ok: true, findings: [] }
    } else {
        let tail = ($"($res.stdout)($res.stderr)" | str trim | lines | last 3 | str join " | ")
        { ok: false, findings: [(make-finding "cairn_validate_failed" "reject" ".cairn" 0 $"cairn validate --strict exited ($res.exit_code)" $tail)] }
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

# Deterministic adversarial static audit of a git diff; emits kiln2.critic-verdict.v1.
def "main review" [
    --repo-dir: string = "."                  # Git repository to audit
    --rev: string = "HEAD"                    # Head revision under review
    --base: string = "HEAD~1"                 # Base revision to diff against
    --cas-hash: string = ""                   # Optional change-delivery bundle CAS hash this verdict is bound to
    --run-agy-critic                          # Also run a fresh read-only agy adversarial pass
    --store-cas                               # Store the receipt in kiln2 CAS over UDS
    --socket: string = $DEFAULT_SOCKET        # kiln2 UDS socket
    --json                                    # Emit structured JSON output
] {
    let repo = ($repo_dir | path expand)
    let rev_sha = (git-must $repo ["rev-parse" "--verify" $"($rev)^{commit}"] $"resolving rev ($rev)" | str trim)
    let base_sha = (git-must $repo ["rev-parse" "--verify" $"($base)^{commit}"] $"resolving base ($base)" | str trim)
    let bound_cas = if ($cas_hash | str trim | is-not-empty) { normalize-b3 $cas_hash "cas-hash" } else { "" }

    let diff_text = (git-must $repo ["diff" "--no-color" "--no-ext-diff" "--no-renames" "--unified=0" $"($base_sha)..($rev_sha)"] "computing diff")
    let parsed = (parse-diff $diff_text)
    let audit = (audit-rows $repo $base_sha $rev_sha $parsed)

    let touched_cairn = ($parsed.files | any {|f| $f | str starts-with ".cairn/" })
    let cairn = if $touched_cairn { run-cairn-validate $repo } else { { ok: true, findings: [] } }
    let agy = if $run_agy_critic { run-agy-critic $repo $diff_text } else { { ran: false, findings: [] } }

    mut findings = ($audit.findings | append $cairn.findings | append $agy.findings)
    let static_rejects = ($audit.findings | append $cairn.findings | where severity == "reject")

    let proof_card = {
        prod_loc_added: $audit.prod_loc_added
        prod_loc_removed: $audit.prod_loc_removed
        prod_loc_net: ($audit.prod_loc_added - $audit.prod_loc_removed)
        test_loc_added: $audit.test_loc_added
        changed_file_count: ($parsed.files | length)
        bug_class_findings: ($findings | where severity == "reject" | length)
        static_gates_passed: ($static_rejects | is-empty)
        cairn_validate_ran: $touched_cairn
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
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CRITIC_NON_CLAIMS
    }

    # Receipt digest: BLAKE3 over the canonical verdict body (before digest / CAS fields).
    mut reject_count = ($findings | where severity == "reject" | length)
    let body_json = ($report | upsert ok ($reject_count == 0) | upsert verdict (if $reject_count == 0 { "pass" } else { "reject" }) | to json --raw)
    let digest_hex = ($body_json | ^b3sum --no-names | str trim | str lowercase)
    $report = ($report | upsert ok ($reject_count == 0) | upsert verdict (if $reject_count == 0 { "pass" } else { "reject" }))
    $report = ($report | insert receipt_digest $"b3:($digest_hex)")

    mut cas_hash_out = ""
    if $store_cas {
        let sock = ($socket | str trim)
        let put = if ($sock | path exists) {
            try {
                let home = ($env.HOME? | default "" | str trim)
                let home_bin = if ($home | is-empty) { "" } else { $home | path join ".local" "bin" "kiln2" }
                let kiln2_bin = if ($home_bin | is-not-empty) and ($home_bin | path exists) {
                    $home_bin
                } else {
                    which kiln2 | get -o 0.path | default ""
                }
                if ($kiln2_bin | is-empty) { error make { msg: "kiln2 binary not found in ~/.local/bin or PATH" } }
                let res = (^$kiln2_bin uds-req --socket $sock --method POST --path "/v1/cas/put" --body ($report | to json --raw) | complete)
                if $res.exit_code != 0 { error make { msg: ($res.stderr | str trim) } }
                let parsed_put = ($res.stdout | from json)
                if ($parsed_put.status? | default 0) != 200 { error make { msg: $"cas/put http=($parsed_put.status? | default 0)" } }
                { ok: true, hash: ($parsed_put.body.hash? | default ""), error: "" }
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
        print $"kiln2 critic verdict=($report.verdict) rev=($rev_sha | str substring 0..<12) base=($base_sha | str substring 0..<12) digest=($report.receipt_digest)"
        print $"  prod +($pc.prod_loc_added)/-($pc.prod_loc_removed) net=($pc.prod_loc_net) test_added=($pc.test_loc_added) files=($pc.changed_file_count) bug_class_findings=($pc.bug_class_findings) static_gates_passed=($pc.static_gates_passed) agy=($pc.agy_critic_ran)"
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
    print "Usage: nu scripts/kiln2_critic.nu review [--repo-dir .] [--rev HEAD] [--base HEAD~1] [--cas-hash <b3:...>] [--run-agy-critic] [--store-cas] [--socket /run/kiln2/kiln2.sock] [--json]"
}
