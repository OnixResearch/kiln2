#!/usr/bin/env nu
# Pre-Flight Cairn Complexity Gate & Read-Only Auto-Splitter (`kiln2_cairn_splitter.nu`).
#
# Wave 43 Pillar #3:
#   - `analyze --repo <org/name> --slug <slug> [--max-tasks-per-slice 4] [--json]`:
#     parses unchecked `- [ ]` tasks from `.cairn/changes/<slug>/tasks.md`, counts
#     workspace crates in `Cargo.toml`, evaluates complexity budget matching
#     `kiln_lattice_compiler::speculative_dispatch::classify_cairn_budget`, and emits
#     a deterministic `kiln2.cairn-split-plan.v1` JSON with disjoint ordered `slices[]`.
#     Read-only: never mutates the target repository.
#   - `scan [--max-tasks-per-slice 4] [--json]`:
#     scans local `~/git/OnixResearch/*/.cairn/changes/*` and identifies all oversized
#     Cairns that recommend splitting.

const SPLIT_PLAN_SCHEMA = "kiln2.cairn-split-plan.v1"
const SPLIT_SCAN_SCHEMA = "kiln2.cairn-split-scan.v1"
const MAX_SINGLE_WORKER_TASKS = 10
const MAX_SINGLE_WORKER_CRATES = 6
const MAX_SINGLE_WORKER_COMPILE_SECS = 420
const SPLITTER_NON_CLAIMS = [
    "cairn splitter is strictly read-only and never mutates target repositories or tasks.md files",
    "estimated compile seconds is a deterministic static heuristic over workspace crate count and Rust source file count, not a measured build duration",
    "slice partitioning preserves tasks.md order into strictly disjoint subsets without executing nix or GitHub pull-request commands"
]

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    if ($parts | length) != 2 {
        return ""
    }
    let org = ($parts | get 0)
    let name = ($parts | get 1)
    let p1 = ($env.HOME | path join "git" $org $name)
    if ($p1 | path exists) {
        return $p1
    }
    let p2 = ($env.HOME | path join "git" $name)
    if ($p2 | path exists) {
        return $p2
    }
    ""
}

def count-workspace-crates [repo_dir: string]: nothing -> int {
    let cargo_path = ($repo_dir | path join "Cargo.toml")
    if not ($cargo_path | path exists) {
        return 0
    }
    let doc = (try { open $cargo_path } catch { {} })
    let members = ($doc.workspace?.members? | default [])
    if ($members | is-empty) {
        if ($doc.package? != null) {
            return 1
        }
        return 0
    }
    mut expanded = []
    for m in $members {
        let m_str = ($m | into string | str trim)
        if ($m_str | is-empty) { continue }
        if ($m_str | str contains "*") {
            let pattern = ($repo_dir | path join $m_str "Cargo.toml")
            let hits = (try { glob $pattern } catch { [] })
            for h in $hits {
                $expanded = ($expanded | append ($h | path dirname))
            }
        } else {
            let cand = ($repo_dir | path join $m_str)
            if (($cand | path join "Cargo.toml") | path exists) {
                $expanded = ($expanded | append $cand)
            }
        }
    }
    let unique_count = ($expanded | uniq | length)
    if $unique_count > 0 { $unique_count } else { ($members | length) }
}

def count-rust-files [repo_dir: string]: nothing -> int {
    let res = (try { ^git -C $repo_dir ls-files "*.rs" | complete } catch { { exit_code: 1, stdout: "" } })
    if $res.exit_code == 0 {
        return ($res.stdout | lines | where {|l| ($l | str trim | is-not-empty) } | length)
    }
    let src_rs = (try { glob ($repo_dir | path join "src" "**" "*.rs") | length } catch { 0 })
    let crates_rs = (try { glob ($repo_dir | path join "crates" "**" "*.rs") | length } catch { 0 })
    ($src_rs + $crates_rs)
}

def div-ceil [num: int, den: int]: nothing -> int {
    if $num <= 0 {
        return 0
    }
    (($num + $den - 1) // $den)
}

def clamp-int [val: int, lo: int, hi: int]: nothing -> int {
    if $val < $lo {
        $lo
    } else if $val > $hi {
        $hi
    } else {
        $val
    }
}

def resolve-kiln2-bin []: nothing -> string {
    let env_bin = ($env.KILN2_BIN? | default "")
    if ($env_bin | is-not-empty) and ($env_bin | path exists) {
        return $env_bin
    }
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) {
        return $home_bin
    }
    (which kiln2 | get -o 0.path | default "")
}

def probe-kiln2-cairn-budget [kiln2_bin: string]: nothing -> bool {
    if ($kiln2_bin | is-empty) {
        return false
    }
    let res = (try {
        ^$kiln2_bin cairn-budget --tasks 1 --crates 1 --est-secs 1 | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "" }
    })
    if $res.exit_code != 0 {
        return false
    }
    let doc = (try { $res.stdout | from json } catch { {} })
    (($doc.schema? | default "") == "kiln2.cairn-budget.v1")
}

def classify-budget-via-kiln2 [
    kiln2_bin: string
    unchecked_tasks: int
    crate_count: int
    est_compile_secs: int
]: nothing -> record {
    if ($kiln2_bin | is-empty) {
        return { used_kiln2: false }
    }
    let res = (try {
        ^$kiln2_bin cairn-budget --tasks ($unchecked_tasks | into string) --crates ($crate_count | into string) --est-secs ($est_compile_secs | into string) | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "" }
    })
    if $res.exit_code != 0 {
        return { used_kiln2: false }
    }
    let doc = (try { $res.stdout | from json } catch { {} })
    if ($doc.schema? | default "") != "kiln2.cairn-budget.v1" {
        return { used_kiln2: false }
    }
    if ($doc.single_worker_ready? | default false) {
        return {
            used_kiln2: true
            verdict: "single_worker_ready"
            split_recommended: false
            suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 })
            reason: "within_single_worker_budget"
            classifier: "kiln2_cli"
        }
    }
    let sr = ($doc.verdict?.split_recommended? | default {})
    {
        used_kiln2: true
        verdict: "split_recommended"
        split_recommended: true
        suggested_slices: ($sr.suggested_slices? | default 2 | into int)
        reason: ($sr.reason? | default "budget_exceeded")
        classifier: "kiln2_cli"
    }
}

def classify-budget [
    unchecked_tasks: int
    crate_count: int
    est_compile_secs: int
    kiln2_bin: string = ""
]: nothing -> record {
    let via_cli = (classify-budget-via-kiln2 $kiln2_bin $unchecked_tasks $crate_count $est_compile_secs)
    if ($via_cli.used_kiln2? | default false) {
        return {
            verdict: $via_cli.verdict
            split_recommended: $via_cli.split_recommended
            suggested_slices: $via_cli.suggested_slices
            reason: $via_cli.reason
            classifier: $via_cli.classifier
        }
    }
    if ($unchecked_tasks <= $MAX_SINGLE_WORKER_TASKS) and ($crate_count <= $MAX_SINGLE_WORKER_CRATES) and ($est_compile_secs <= $MAX_SINGLE_WORKER_COMPILE_SECS) {
        return {
            verdict: "single_worker_ready"
            split_recommended: false
            suggested_slices: (if $unchecked_tasks > 0 { 1 } else { 0 })
            reason: "within_single_worker_budget"
            classifier: "nushell_fallback"
        }
    }
    let by_tasks = (div-ceil $unchecked_tasks 4)
    let by_crates = (div-ceil $crate_count 4)
    let by_compile = (div-ceil $est_compile_secs 240)
    let max_ab = if $by_tasks > $by_crates { $by_tasks } else { $by_crates }
    let max_all = if $max_ab > $by_compile { $max_ab } else { $by_compile }
    let suggested = (clamp-int $max_all 2 6)
    let reason = if $unchecked_tasks > $MAX_SINGLE_WORKER_TASKS {
        "unchecked_tasks_exceeds_budget"
    } else if $crate_count > $MAX_SINGLE_WORKER_CRATES {
        "crate_count_exceeds_budget"
    } else {
        "est_compile_secs_exceeds_budget"
    }
    {
        verdict: "split_recommended"
        split_recommended: true
        suggested_slices: $suggested
        reason: $reason
        classifier: "nushell_fallback"
    }
}

def parse-unchecked-tasks [tasks_path: string]: nothing -> list<record> {
    if not ($tasks_path | path exists) {
        return []
    }
    let raw = (try { open --raw $tasks_path } catch { "" })
    mut out = []
    mut idx = 0
    mut line_no = 0
    for line in ($raw | lines) {
        $line_no = ($line_no + 1)
        let trimmed = ($line | str trim)
        if ($trimmed | str starts-with "- [ ]") {
            $idx = ($idx + 1)
            let text = ($trimmed | str replace --regex '^- \[ \]\s*' '' | str trim)
            $out = ($out | append {
                task_index: $idx
                line_number: $line_no
                text: $text
            })
        }
    }
    $out
}

def build-disjoint-slices [
    slug: string
    tasks: list<record>
    max_tasks_per_slice: int
    split_recommended: bool
    suggested_slices: int
]: nothing -> list<record> {
    let total = ($tasks | length)
    if $total == 0 {
        return []
    }
    let safe_max = if $max_tasks_per_slice < 1 { 1 } else { $max_tasks_per_slice }
    let chunk_size = if $split_recommended and ($total > 1) and ($suggested_slices > 1) {
        let balanced = (div-ceil $total $suggested_slices)
        let bounded = if $balanced < 1 { 1 } else { $balanced }
        if $bounded < $safe_max { $bounded } else { $safe_max }
    } else {
        $safe_max
    }
    let groups = ($tasks | chunks $chunk_size)
    mut slices = []
    mut slice_idx = 0
    for g in $groups {
        $slice_idx = ($slice_idx + 1)
        $slices = ($slices | append {
            slice_index: $slice_idx
            slice_slug: $"($slug)-part-($slice_idx)"
            task_count: ($g | length)
            task_indices: ($g | get task_index)
            tasks: ($g | get text)
        })
    }
    $slices
}

def analyze-cairn-with-stats [
    repo: string
    slug: string
    tasks_path: string
    crate_count: int
    rs_file_count: int
    max_tasks_per_slice: int
    kiln2_bin: string = ""
]: nothing -> record {
    let unchecked = (parse-unchecked-tasks $tasks_path)
    let unchecked_count = ($unchecked | length)
    let est_compile_secs = (($crate_count * 45) + ($rs_file_count * 2))
    let budget = (classify-budget $unchecked_count $crate_count $est_compile_secs $kiln2_bin)
    let slices = (build-disjoint-slices $slug $unchecked $max_tasks_per_slice $budget.split_recommended $budget.suggested_slices)
    let covered_indices = ($slices | each {|s| $s.task_indices } | flatten)
    let disjoint_ok = (($covered_indices | length) == $unchecked_count) and (($covered_indices | uniq | length) == $unchecked_count)

    {
        schema: $SPLIT_PLAN_SCHEMA
        repo: $repo
        slug: $slug
        key: $"($repo):($slug)"
        unchecked_tasks: $unchecked_count
        crate_count: $crate_count
        rs_file_count: $rs_file_count
        est_compile_secs: $est_compile_secs
        max_tasks_per_slice: (if $max_tasks_per_slice < 1 { 1 } else { $max_tasks_per_slice })
        verdict: $budget.verdict
        split_recommended: $budget.split_recommended
        suggested_slices: $budget.suggested_slices
        reason: $budget.reason
        classifier: $budget.classifier
        slice_count: ($slices | length)
        disjoint_verified: $disjoint_ok
        slices: $slices
        mutated_repo: false
        nix_invocations: 0
        github_pr_used: false
        non_claims: $SPLITTER_NON_CLAIMS
    }
}

def analyze-cairn [repo: string, slug: string, max_tasks_per_slice: int]: nothing -> record {
    let repo_dir = (resolve-repo-dir $repo)
    if ($repo_dir | is-empty) {
        error make { msg: $"repository checkout not found for ($repo)" }
    }
    let tasks_path = ($repo_dir | path join ".cairn" "changes" $slug "tasks.md")
    if not ($tasks_path | path exists) {
        error make { msg: $"tasks.md not found for ($repo):($slug) at ($tasks_path)" }
    }
    let crate_count = (count-workspace-crates $repo_dir)
    let rs_file_count = (count-rust-files $repo_dir)
    let candidate_bin = (resolve-kiln2-bin)
    let active_bin = if (probe-kiln2-cairn-budget $candidate_bin) { $candidate_bin } else { "" }
    analyze-cairn-with-stats $repo $slug $tasks_path $crate_count $rs_file_count $max_tasks_per_slice $active_bin
}

# Analyze a single Cairn change and emit a deterministic read-only split plan.
def "main analyze" [
    --repo: string                    # Repository in org/name format (e.g. OnixResearch/kiln2)
    --slug: string                    # Cairn change slug under .cairn/changes/<slug>
    --max-tasks-per-slice: int = 4    # Maximum unchecked tasks per slice
    --json                            # Emit structured JSON
] {
    let plan = (analyze-cairn $repo $slug $max_tasks_per_slice)
    if $json { print ($plan | to json --indent 2) } else { print $plan }
}

# Scan all local ~/git/OnixResearch/*/.cairn/changes/* and identify oversized Cairns.
def "main scan" [
    --max-tasks-per-slice: int = 4    # Maximum unchecked tasks per slice
    --limit: int = 0                  # Optional max oversized Cairns to include (0 = unlimited)
    --json                            # Emit structured JSON
] {
    let root = ($env.HOME | path join "git" "OnixResearch")
    let repo_dirs = if ($root | path exists) {
        (ls $root | where {|e| $e.type == "dir" } | get name | sort)
    } else {
        []
    }
    let candidate_bin = (resolve-kiln2-bin)
    let active_bin = if (probe-kiln2-cairn-budget $candidate_bin) { $candidate_bin } else { "" }

    mut scanned = 0
    mut ready_count = 0
    mut oversized = []

    for rdir in $repo_dirs {
        let changes_dir = ($rdir | path join ".cairn" "changes")
        if not ($changes_dir | path exists) { continue }
        let slug_dirs = (try { ls $changes_dir | where {|e| $e.type == "dir" } | get name | sort } catch { [] })
        if ($slug_dirs | is-empty) { continue }
        let repo_name = ($rdir | path basename)
        let repo = $"OnixResearch/($repo_name)"
        let crate_count = (count-workspace-crates $rdir)
        let rs_file_count = (count-rust-files $rdir)
        for sdir in $slug_dirs {
            let tasks_path = ($sdir | path join "tasks.md")
            if not ($tasks_path | path exists) { continue }
            let slug = ($sdir | path basename)
            let unchecked = (parse-unchecked-tasks $tasks_path)
            if ($unchecked | is-empty) { continue }
            $scanned = ($scanned + 1)
            let plan = (analyze-cairn-with-stats $repo $slug $tasks_path $crate_count $rs_file_count $max_tasks_per_slice $active_bin)
            if $plan.split_recommended {
                $oversized = ($oversized | append $plan)
            } else {
                $ready_count = ($ready_count + 1)
            }
        }
    }

    let sorted_oversized = ($oversized | sort-by repo slug | sort-by -r unchecked_tasks crate_count est_compile_secs)
    let emitted_oversized = if $limit > 0 { ($sorted_oversized | first $limit) } else { $sorted_oversized }
    let out = {
        schema: $SPLIT_SCAN_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        max_tasks_per_slice: (if $max_tasks_per_slice < 1 { 1 } else { $max_tasks_per_slice })
        classifier: (if ($active_bin | is-not-empty) { "kiln2_cli" } else { "nushell_fallback" })
        scanned_cairns: $scanned
        single_worker_ready_count: $ready_count
        oversized_count: ($sorted_oversized | length)
        oversized_cairns: $emitted_oversized
        mutated_repo: false
        nix_invocations: 0
        github_pr_used: false
        non_claims: $SPLITTER_NON_CLAIMS
    }
    if $json { print ($out | to json --indent 2) } else { print $out }
}

def main [] {
    help main
}
