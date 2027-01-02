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

use ./kiln2_cairn_budget_lib.nu *

const SPLIT_PLAN_SCHEMA = "kiln2.cairn-split-plan.v1"
const SPLIT_SCAN_SCHEMA = "kiln2.cairn-split-scan.v1"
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

def count-unchecked-tasks-in-raw [raw: string]: nothing -> int {
    if not ($raw | str contains "- [ ]") {
        return 0
    }
    $raw
    | lines
    | where {|l| ($l | str trim | str starts-with "- [ ]") }
    | length
}

def parse-unchecked-tasks-from-raw [raw: string]: nothing -> list<record> {
    if not ($raw | str contains "- [ ]") {
        return []
    }
    $raw
    | lines
    | enumerate
    | where {|e| ($e.item | str trim | str starts-with "- [ ]") }
    | enumerate
    | each {|row|
        let trimmed = ($row.item.item | str trim)
        {
            task_index: ($row.index + 1)
            line_number: ($row.item.index + 1)
            text: ($trimmed | str substring 5.. | str trim)
        }
    }
}

def parse-unchecked-tasks [tasks_path: string]: nothing -> list<record> {
    if not ($tasks_path | path exists) {
        return []
    }
    let raw = (try { open --raw $tasks_path } catch { "" })
    parse-unchecked-tasks-from-raw $raw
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
    $tasks
    | chunks $chunk_size
    | enumerate
    | each {|row|
        let slice_idx = ($row.index + 1)
        let g = $row.item
        {
            slice_index: $slice_idx
            slice_slug: $"($slug)-part-($slice_idx)"
            task_count: ($g | length)
            task_indices: ($g | get task_index)
            tasks: ($g | get text)
        }
    }
}

def analyze-cairn-with-stats [
    repo: string
    slug: string
    unchecked: list<record>
    crate_count: int
    rs_file_count: int
    max_tasks_per_slice: int
    kiln2_bin: string = ""
    --budget: any = null
]: nothing -> record {
    let unchecked_count = ($unchecked | length)
    let est_compile_secs = (($crate_count * 45) + ($rs_file_count * 2))
    let resolved_budget = if $budget != null {
        $budget
    } else {
        classify-cairn-budget $unchecked_count $crate_count $est_compile_secs $kiln2_bin
    }
    let slices = (build-disjoint-slices $slug $unchecked $max_tasks_per_slice $resolved_budget.split_recommended $resolved_budget.suggested_slices)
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
        verdict: $resolved_budget.verdict
        split_recommended: $resolved_budget.split_recommended
        suggested_slices: $resolved_budget.suggested_slices
        reason: $resolved_budget.reason
        classifier: $resolved_budget.classifier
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
    let unchecked = (parse-unchecked-tasks $tasks_path)
    let crate_count = (count-workspace-crates $repo_dir)
    let rs_file_count = (count-rust-files $repo_dir)
    let candidate_bin = (resolve-kiln2-bin)
    let active_bin = if (probe-kiln2-cairn-budget $candidate_bin) { $candidate_bin } else { "" }
    analyze-cairn-with-stats $repo $slug $unchecked $crate_count $rs_file_count $max_tasks_per_slice $active_bin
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

    let candidates = (
        $repo_dirs
        | par-each {|rdir|
            let changes_dir = ($rdir | path join ".cairn" "changes")
            if not ($changes_dir | path exists) {
                return []
            }
            let slug_dirs = (try { ls $changes_dir | where {|e| $e.type == "dir" } | get name | sort } catch { [] })
            if ($slug_dirs | is-empty) {
                return []
            }
            let open_slugs = (
                $slug_dirs
                | each {|sdir|
                    let tasks_path = ($sdir | path join "tasks.md")
                    if not ($tasks_path | path exists) {
                        return null
                    }
                    let raw = (try { open --raw $tasks_path } catch { "" })
                    let unchecked_tasks = (count-unchecked-tasks-in-raw $raw)
                    if $unchecked_tasks == 0 {
                        return null
                    }
                    {
                        slug: ($sdir | path basename)
                        raw: $raw
                        unchecked_tasks: $unchecked_tasks
                    }
                }
                | compact
            )
            if ($open_slugs | is-empty) {
                return []
            }
            let repo_name = ($rdir | path basename)
            let repo = $"OnixResearch/($repo_name)"
            let crate_count = (count-workspace-crates $rdir)
            let rs_file_count = (count-rust-files $rdir)
            let est_compile_secs = (($crate_count * 45) + ($rs_file_count * 2))
            $open_slugs | each {|o|
                {
                    repo: $repo
                    slug: $o.slug
                    raw: $o.raw
                    unchecked_tasks: $o.unchecked_tasks
                    crate_count: $crate_count
                    rs_file_count: $rs_file_count
                    est_compile_secs: $est_compile_secs
                    budget_key: $"($o.unchecked_tasks):($crate_count):($est_compile_secs)"
                }
            }
        }
        | flatten
    )

    let unique_budgets = if ($candidates | is-empty) {
        {}
    } else {
        $candidates
        | select budget_key unchecked_tasks crate_count est_compile_secs
        | uniq-by budget_key
        | par-each {|u|
            {
                key: $u.budget_key
                budget: (classify-cairn-budget $u.unchecked_tasks $u.crate_count $u.est_compile_secs $active_bin)
            }
        }
        | reduce -f {} {|it, acc| $acc | upsert $it.key $it.budget }
    }

    let classified = (
        $candidates
        | each {|c|
            let b = ($unique_budgets | get $c.budget_key)
            $c | upsert budget $b | upsert split_recommended $b.split_recommended
        }
    )

    let scanned = ($classified | length)
    let oversized_candidates = ($classified | where split_recommended)
    let ready_count = ($scanned - ($oversized_candidates | length))

    let sorted_oversized = ($oversized_candidates | sort-by repo slug | sort-by -r unchecked_tasks crate_count est_compile_secs)
    let emitted_candidates = if $limit > 0 { ($sorted_oversized | first $limit) } else { $sorted_oversized }
    let emitted_oversized = if ($emitted_candidates | length) > 1 {
        $emitted_candidates
        | par-each --keep-order {|c|
            let unchecked = (parse-unchecked-tasks-from-raw $c.raw)
            analyze-cairn-with-stats $c.repo $c.slug $unchecked $c.crate_count $c.rs_file_count $max_tasks_per_slice $active_bin --budget $c.budget
        }
    } else {
        $emitted_candidates
        | each {|c|
            let unchecked = (parse-unchecked-tasks-from-raw $c.raw)
            analyze-cairn-with-stats $c.repo $c.slug $unchecked $c.crate_count $c.rs_file_count $max_tasks_per_slice $active_bin --budget $c.budget
        }
    }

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
