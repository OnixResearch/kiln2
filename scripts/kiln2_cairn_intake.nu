#!/usr/bin/env nu
# Pure-Nushell Autonomous Cairn Intake Scanner for OnixResearch/kiln2.
# Replaces legacy `kiln-fleet-cairn-intake` SQLite daemon with a strictly
# read-only, deterministic BLAKE3-digested Cairn change inventory scanner.
#
# Reads enrolled repositories from `GET <endpoint>/v1/projects` (with
# `deploy/projects.ncl` via `mantle eval` fallback), scans each repo's
# `.cairn/changes/` read-only (excluding `archive/`), computes metadata and
# readiness counts, and writes `~/.local/state/kiln2/cairn-intake-latest.json`.
#
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero repo mutations,
# zero hardcoded host home paths, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/kiln2_cairn_intake.nu scan [--endpoint http://127.0.0.1:8096] [--manifest deploy/projects.ncl] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_MANIFEST = "deploy/projects.ncl"
const EXPECTED_PROJECTS_SCHEMA = "kiln2.projects.v1"
const NIX_INVOCATIONS = 0

const CAIRN_INTAKE_NON_CLAIMS = [
    "cairn intake executes strictly read-only filesystem scans of enrolled repositories and never mutates working trees, Cairn specs, or SQLite state"
    "readiness classifications reflect on-disk presence of proposal.md, tasks.md checkboxes, and metadata.json at observation time; they do not run cairn validate --strict or claim merge authority"
    "repositories without a local checkout or without .cairn/changes are reported explicitly with zero open Cairns rather than synthesized"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def state-receipt-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "cairn-intake-latest.json"
}

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    let digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    $digits | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        let r16 = $"($r4)($r4)($r4)($r4)"
        $lower | str contains $r16
    }
}

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def resolve-repo-file [rel_path: string]: nothing -> string {
    if ($rel_path | path exists) {
        $rel_path
    } else {
        let script_dir = ($env.FILE_PWD? | default (pwd))
        let repo_root = ($script_dir | path dirname)
        let candidate = ($repo_root | path join $rel_path)
        if ($candidate | path exists) {
            $candidate
        } else {
            error make { msg: $"required file not found: ($rel_path)" }
        }
    }
}

def http-get-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 15sec --redirect-mode error $url)
        let body_type = ($resp.body | describe)
        let parsed = if ($body_type | str starts-with "record") or ($body_type | str starts-with "table") or ($body_type | str starts-with "list") {
            $resp.body
        } else {
            let txt = ($resp.body | into string | str trim)
            try { $txt | from json } catch { { raw: $txt } }
        }
        {
            transport_ok: true
            http_status: $resp.status
            parsed: $parsed
            error: ""
        }
    } catch {|e|
        {
            transport_ok: false
            http_status: 0
            parsed: {}
            error: ($e.msg? | default "http get transport failure")
        }
    }
}

def load-enrolled-repos [base_endpoint: string, manifest: string]: nothing -> record {
    let live_resp = (http-get-json $"($base_endpoint)/v1/projects")
    if $live_resp.transport_ok and ($live_resp.http_status == 200) {
        let live_projects = ($live_resp.parsed.projects? | default [])
        if ($live_projects | is-not-empty) {
            let normalized = (
                $live_projects
                | each {|p|
                    {
                        repo: ($p.repo? | default "")
                        tier: ($p.tier? | default "unknown")
                        cairn_enabled: ($p.cairn_enabled? | default true)
                    }
                }
                | where {|p| ($p.repo | is-not-empty) }
                | sort-by repo
            )
            return {
                source: "kiln2_v1_projects"
                projects_digest: ($live_resp.parsed.projects_digest? | default "")
                projects: $normalized
            }
        }
    }

    let resolved = (resolve-repo-file $manifest)
    let res = (^mantle eval $resolved | complete)
    if $res.exit_code != 0 {
        error make { msg: $"fallback mantle eval failed for ($manifest): ($res.stderr | str trim)" }
    }
    let raw_json = ($res.stdout | str trim)
    let doc = ($raw_json | from json)
    let sv = ($doc.schema_version? | default "")
    if $sv != $EXPECTED_PROJECTS_SCHEMA {
        error make { msg: $"unexpected manifest schema_version '($sv)'; expected '($EXPECTED_PROJECTS_SCHEMA)'" }
    }
    let projects = (
        ($doc.projects? | default [])
        | each {|p|
            {
                repo: ($p.repo? | default "")
                tier: ($p.tier? | default "unknown")
                cairn_enabled: ($p.cairn_enabled? | default true)
            }
        }
        | where {|p| ($p.repo | is-not-empty) }
        | sort-by repo
    )
    {
        source: $"manifest_fallback:($manifest)"
        projects_digest: (blake3-text $raw_json)
        projects: $projects
    }
}

def count-markdown-tasks [tasks_path: string]: nothing -> record {
    if not ($tasks_path | path exists) {
        return { total: 0, completed: 0, remaining: 0 }
    }
    let raw = (try { open --raw $tasks_path } catch { "" })
    let lines_list = ($raw | lines)
    let completed = ($lines_list | where {|l| $l =~ '^\s*[-*]\s+\[[xX]\]' } | length)
    let remaining = ($lines_list | where {|l| $l =~ '^\s*[-*]\s+\[ \]' } | length)
    {
        total: ($completed + $remaining)
        completed: $completed
        remaining: $remaining
    }
}

def inspect-cairn-change [change_dir: string]: nothing -> record {
    let slug = ($change_dir | path basename)
    let has_proposal = (($change_dir | path join "proposal.md") | path exists)
    let has_design = (($change_dir | path join "design.md") | path exists)
    let tasks_path = ($change_dir | path join "tasks.md")
    let has_tasks = ($tasks_path | path exists)
    let has_specs = (($change_dir | path join "specs") | path exists)
    let meta_path = ($change_dir | path join "metadata.json")
    let has_metadata = ($meta_path | path exists)

    let meta = if $has_metadata {
        try { open $meta_path } catch { {} }
    } else {
        {}
    }

    let meta_status = ($meta.status? | default "open" | into string | str lowercase)
    let depends_on = ($meta.depends_on? | default [])
    let groups = ($meta.groups? | default [])
    let workflow_profile = ($meta.workflow_profile?.id? | default "")
    let task_counts = (count-markdown-tasks $tasks_path)

    let is_blocked = (($meta_status == "blocked") or ($depends_on | is-not-empty))
    let readiness = if $is_blocked {
        "blocked"
    } else if (not $has_proposal) or (not $has_tasks) {
        "incomplete_spec"
    } else if ($task_counts.total > 0) and ($task_counts.remaining == 0) {
        "complete_pending_archive"
    } else {
        "ready"
    }

    {
        slug: $slug
        readiness: $readiness
        metadata_status: $meta_status
        workflow_profile: $workflow_profile
        groups: $groups
        depends_on: $depends_on
        has_proposal: $has_proposal
        has_design: $has_design
        has_tasks: $has_tasks
        has_specs: $has_specs
        has_metadata: $has_metadata
        tasks_total: $task_counts.total
        tasks_completed: $task_counts.completed
        tasks_remaining: $task_counts.remaining
    }
}

def scan-single-repo [project: record]: nothing -> record {
    let parts = ($project.repo | split row "/")
    let org = ($parts | get 0)
    let name = ($parts | get 1)
    let primary_dir = ($env.HOME | path join "git" $org $name)
    let flat_dir = ($env.HOME | path join "git" $name)
    let repo_dir = if ($primary_dir | path exists) {
        $primary_dir
    } else if ($flat_dir | path exists) {
        $flat_dir
    } else {
        $primary_dir
    }
    let checkout_exists = ($repo_dir | path exists)
    let cairn_dir = ($repo_dir | path join ".cairn")
    let has_cairn_dir = ($cairn_dir | path exists)
    let changes_dir = ($cairn_dir | path join "changes")
    let has_changes_dir = ($changes_dir | path exists)

    if (not $checkout_exists) or (not $has_changes_dir) {
        return {
            repo: $project.repo
            tier: $project.tier
            cairn_enabled: $project.cairn_enabled
            checkout_exists: $checkout_exists
            cairn_dir_exists: $has_cairn_dir
            changes_dir_exists: $has_changes_dir
            open_cairns_count: 0
            ready_count: 0
            blocked_count: 0
            complete_pending_archive_count: 0
            incomplete_spec_count: 0
            tasks_total: 0
            tasks_completed: 0
            tasks_remaining: 0
            open_cairns: []
        }
    }

    let entries = (
        try {
            ls --short-names $changes_dir
            | where type == "dir"
            | get name
            | where {|n| ($n != "archive") and (not ($n | str starts-with ".")) }
            | sort
        } catch {
            []
        }
    )

    let changes = ($entries | each {|slug| inspect-cairn-change ($changes_dir | path join $slug) })
    let ready_cnt = ($changes | where readiness == "ready" | length)
    let blocked_cnt = ($changes | where readiness == "blocked" | length)
    let complete_cnt = ($changes | where readiness == "complete_pending_archive" | length)
    let incomplete_cnt = ($changes | where readiness == "incomplete_spec" | length)
    let tasks_total = if ($changes | is-empty) { 0 } else { $changes | get tasks_total | math sum }
    let tasks_completed = if ($changes | is-empty) { 0 } else { $changes | get tasks_completed | math sum }
    let tasks_remaining = if ($changes | is-empty) { 0 } else { $changes | get tasks_remaining | math sum }

    {
        repo: $project.repo
        tier: $project.tier
        cairn_enabled: $project.cairn_enabled
        checkout_exists: true
        cairn_dir_exists: true
        changes_dir_exists: true
        open_cairns_count: ($changes | length)
        ready_count: $ready_cnt
        blocked_count: $blocked_cnt
        complete_pending_archive_count: $complete_cnt
        incomplete_spec_count: $incomplete_cnt
        tasks_total: $tasks_total
        tasks_completed: $tasks_completed
        tasks_remaining: $tasks_remaining
        open_cairns: $changes
    }
}

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

# Scan enrolled repositories' .cairn/changes/ read-only and write BLAKE3-digested intake receipt.
def "main scan" [
    --endpoint: string = $DEFAULT_ENDPOINT # kiln2 HTTP endpoint for /v1/projects
    --manifest: string = $DEFAULT_MANIFEST # Fallback projects manifest when endpoint unreachable
    --json                                 # Emit structured JSON output
] {
    let base = (trim-slash $endpoint)
    let receipt_path = (state-receipt-path)
    let observed_at = (date now | format date "%s" | into int)

    let catalog = (load-enrolled-repos $base $manifest)
    let repo_reports = ($catalog.projects | each {|p| scan-single-repo $p })

    let repos_scanned = ($repo_reports | length)
    let repos_with_checkout = ($repo_reports | where checkout_exists == true | length)
    let repos_with_cairn_dir = ($repo_reports | where cairn_dir_exists == true | length)
    let repos_with_open_cairns = ($repo_reports | where open_cairns_count > 0 | length)
    let total_open = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get open_cairns_count | math sum }
    let total_ready = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get ready_count | math sum }
    let total_blocked = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get blocked_count | math sum }
    let total_complete = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get complete_pending_archive_count | math sum }
    let total_incomplete = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get incomplete_spec_count | math sum }
    let total_tasks = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get tasks_total | math sum }
    let completed_tasks = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get tasks_completed | math sum }
    let remaining_tasks = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get tasks_remaining | math sum }

    mut violations = []
    if $repos_scanned == 0 {
        $violations = ($violations | append "NO_ENROLLED_REPOS_SCANNED")
    }

    let canonical_inventory = ($repo_reports | each {|r|
        {
            repo: $r.repo
            checkout_exists: $r.checkout_exists
            open_cairns_count: $r.open_cairns_count
            ready_count: $r.ready_count
            blocked_count: $r.blocked_count
            complete_pending_archive_count: $r.complete_pending_archive_count
            incomplete_spec_count: $r.incomplete_spec_count
            open_cairns: ($r.open_cairns | each {|c|
                {
                    slug: $c.slug
                    readiness: $c.readiness
                    metadata_status: $c.metadata_status
                    tasks_total: $c.tasks_total
                    tasks_completed: $c.tasks_completed
                    tasks_remaining: $c.tasks_remaining
                }
            })
        }
    } | to json --raw)
    let intake_digest = (blake3-text $canonical_inventory)

    let report = {
        schema: "kiln2.cairn-intake.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        sqlite_used: false
        mutation_executed: false
        ok: ($violations | is-empty)
        endpoint: $base
        repos_source: $catalog.source
        projects_digest: $catalog.projects_digest
        receipt_path: $receipt_path
        intake_digest: $intake_digest
        summary: {
            repos_scanned: $repos_scanned
            repos_with_checkout: $repos_with_checkout
            repos_with_cairn_dir: $repos_with_cairn_dir
            repos_with_open_cairns: $repos_with_open_cairns
            total_open_cairns: $total_open
            ready_cairns: $total_ready
            blocked_cairns: $total_blocked
            complete_pending_archive_cairns: $total_complete
            incomplete_spec_cairns: $total_incomplete
            total_tasks: $total_tasks
            completed_tasks: $completed_tasks
            remaining_tasks: $remaining_tasks
        }
        repos: $repo_reports
        violations: $violations
        non_claims: $CAIRN_INTAKE_NON_CLAIMS
    }

    write-receipt-atomic $receipt_path $report

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Cairn Intake: ok=($report.ok) repos=($repos_scanned) open_cairns=($total_open) ready=($total_ready) blocked=($total_blocked) complete_pending_archive=($total_complete) incomplete_spec=($total_incomplete) digest=($intake_digest)"
        print $"Receipt: ($receipt_path)"
    }

    if not $report.ok {
        exit 1
    }
}

# Autonomous Cairn Intake Scanner CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_cairn_intake.nu scan [--endpoint http://127.0.0.1:8096] [--manifest deploy/projects.ncl] [--json]"
}
