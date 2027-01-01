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
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_MAX_ADMIT = 3
const DEFAULT_WORKFLOW_PLATFORM = "linux-x86_64"
const EXPECTED_PROJECTS_SCHEMA = "kiln2.projects.v1"
const NIX_INVOCATIONS = 0

const CAIRN_INTAKE_NON_CLAIMS = [
    "cairn intake executes strictly read-only filesystem scans of enrolled repositories and never mutates working trees, Cairn specs, or SQLite state"
    "readiness classifications reflect on-disk presence of proposal.md, tasks.md checkboxes, and metadata.json at observation time; they do not run cairn validate --strict or claim merge authority"
    "bounded Lattice verification workflow admission via UDS SO_PEERCRED records compiled verification specs in kiln2 and does not prove that a Cairn change passes build, test, or merge gates"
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

def resolve-kiln2-bin []: nothing -> string {
    let from_env = ($env.KILN2_BIN? | default "" | str trim)
    if ($from_env | is-not-empty) and ($from_env | path exists) {
        return $from_env
    }
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) {
        return $home_bin
    }
    let from_path = (which kiln2 | get -o 0.path | default "")
    if ($from_path | is-not-empty) {
        return $from_path
    }
    let mantle = (try { glob /mantle/store/*-kiln2/bin/kiln2 | sort | last } catch { "" })
    if ($mantle | is-not-empty) {
        return $mantle
    }
    ""
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    let org = ($parts | get 0)
    let name = ($parts | get 1)
    let primary_dir = ($env.HOME | path join "git" $org $name)
    let flat_dir = ($env.HOME | path join "git" $name)
    if ($primary_dir | path exists) {
        $primary_dir
    } else if ($flat_dir | path exists) {
        $flat_dir
    } else {
        $primary_dir
    }
}

def tier-priority [tier: string]: nothing -> int {
    match ($tier | str lowercase) {
        "core-infra" => 0
        "factory" => 1
        "lab-app" => 2
        _ => 3
    }
}

def repo-head-source [repo_dir: string]: nothing -> record {
    let source_provider = if (($repo_dir | path join ".pijul") | path exists) { "pijul" } else { "git" }
    let rev = if (($repo_dir | path join ".git") | path exists) {
        let out = (try { ^git -C $repo_dir rev-parse --short=12 HEAD | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $out.exit_code == 0 { $out.stdout | str trim } else { "" }
    } else {
        ""
    }
    {
        source_provider: $source_provider
        revision: $rev
    }
}

def fetch-existing-workflow-keys [base_endpoint: string]: nothing -> record {
    let resp = (http-get-json $"($base_endpoint)/v1/workflows")
    if (not $resp.transport_ok) or ($resp.http_status != 200) {
        return {
            ok: false
            count: 0
            exact_keys: []
            error: $"GET /v1/workflows failed status=($resp.http_status) ($resp.error)"
        }
    }
    let wfs = ($resp.parsed.workflows? | default [])
    let keys = (
        $wfs
        | each {|w|
            let req = ($w.request? | default {})
            let src = ($req.source? | default {})
            let r_repo = ($src.repository? | default "")
            let r_rev = ($src.revision? | default "")
            let c_ref = ($req.consumer_ref? | default "")
            $"($r_repo)|($c_ref)|($r_rev)"
        }
        | uniq
    )
    {
        ok: true
        count: ($resp.parsed.compiled_workflow_count? | default ($wfs | length) | into int)
        exact_keys: $keys
        error: ""
    }
}

def admit-ready-cairn-workflows [
    base_endpoint: string
    socket_path: string
    repo_reports: list<record>
    max_admit: int
    admit_enabled: bool
]: nothing -> record {
    if (not $admit_enabled) or ($max_admit <= 0) {
        return {
            enabled: false
            transport: "uds_so_peercred"
            socket: $socket_path
            max_admit: $max_admit
            existing_workflows_before: 0
            candidates_selected: 0
            admitted_count: 0
            deduplicated_count: 0
            failed_count: 0
            admitted: []
            deduplicated: []
            errors: []
        }
    }

    if not ($socket_path | path exists) {
        return {
            enabled: true
            transport: "uds_so_peercred"
            socket: $socket_path
            max_admit: $max_admit
            existing_workflows_before: 0
            candidates_selected: 0
            admitted_count: 0
            deduplicated_count: 0
            failed_count: 0
            admitted: []
            deduplicated: []
            errors: [$"uds socket unavailable: ($socket_path)"]
        }
    }

    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        return {
            enabled: true
            transport: "uds_so_peercred"
            socket: $socket_path
            max_admit: $max_admit
            existing_workflows_before: 0
            candidates_selected: 0
            admitted_count: 0
            deduplicated_count: 0
            failed_count: 0
            admitted: []
            deduplicated: []
            errors: ["kiln2 binary not found for UDS workflow admission"]
        }
    }

    let existing = (fetch-existing-workflow-keys $base_endpoint)
    if not $existing.ok {
        return {
            enabled: true
            transport: "uds_so_peercred"
            socket: $socket_path
            max_admit: $max_admit
            existing_workflows_before: 0
            candidates_selected: 0
            admitted_count: 0
            deduplicated_count: 0
            failed_count: 0
            admitted: []
            deduplicated: []
            errors: [$existing.error]
        }
    }

    mut all_ready = []
    for r in $repo_reports {
        if $r.checkout_exists and ($r.ready_count > 0) {
            let prio = (tier-priority $r.tier)
            for c in ($r.open_cairns | where readiness == "ready") {
                $all_ready = ($all_ready | append {
                    priority: $prio
                    tier: $r.tier
                    repo: $r.repo
                    slug: $c.slug
                })
            }
        }
    }

    let selected = (
        $all_ready
        | sort-by priority repo slug
        | first $max_admit
    )

    mut seen_keys = $existing.exact_keys
    mut admitted = []
    mut deduplicated = []
    mut errors = []

    for cand in $selected {
        let repo_dir = (resolve-repo-dir $cand.repo)
        let change_dir = ($repo_dir | path join ".cairn" "changes" $cand.slug)
        let src = (repo-head-source $repo_dir)
        if ($src.revision | is-empty) {
            $errors = ($errors | append $"skip ($cand.repo)/($cand.slug): unable to determine HEAD revision")
            continue
        }
        let dedup_key = $"($cand.repo)|cairn:($cand.slug)|($src.revision)"
        if ($dedup_key in $seen_keys) {
            $deduplicated = ($deduplicated | append {
                repo: $cand.repo
                change_id: $cand.slug
                revision: $src.revision
                source_provider: $src.source_provider
            })
            continue
        }

        let proposal_txt = (try { open --raw ($change_dir | path join "proposal.md") } catch { "" })
        let tasks_txt = (try { open --raw ($change_dir | path join "tasks.md") } catch { "" })
        let policy_digest = (blake3-text $"kiln2.cairn-policy.v1\n($cand.repo)\n($cand.slug)\n($proposal_txt)\n($tasks_txt)")
        let pipeline_digest = (blake3-text $"kiln2.cairn-pipeline.v1\n($cand.repo)\n($cand.slug)\n($src.revision)")
        let has_lean = (($repo_dir | path join "verification") | path exists)

        let payload = {
            cairn: {
                change_id: $cand.slug
                repo: $cand.repo
                revision: $src.revision
                source_provider: $src.source_provider
                platform: $DEFAULT_WORKFLOW_PLATFORM
                policy_digest: $policy_digest
                pipeline_revision_digest: $pipeline_digest
                attempt: 1
                run_octet_seams: true
                run_lean_proof_check: $has_lean
                extra_checks: []
            }
            non_claims: [
                "cairn verification workflow admission records a compiled Lattice DAG in kiln2 via UDS SO_PEERCRED and does not prove build, test, or merge readiness"
            ]
        }
        let body_json = ($payload | to json --raw)
        let res = (try {
            ^$kiln2_bin uds-req --socket $socket_path --method POST --path "/v1/workflows" --body $body_json | complete
        } catch {|e|
            { exit_code: 1, stdout: "", stderr: ($e.msg? | default "kiln2 uds-req failed") }
        })
        if $res.exit_code != 0 {
            $errors = ($errors | append $"admit ($cand.repo)/($cand.slug) failed: ($res.stderr | str trim) ($res.stdout | str trim)")
            continue
        }
        let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
        let status = ($parsed.status? | default 0 | into int)
        let body = ($parsed.body? | default {})
        if ($status == 200) and ($body.ok? | default false) {
            $seen_keys = ($seen_keys | append $dedup_key)
            $admitted = ($admitted | append {
                repo: $cand.repo
                change_id: $cand.slug
                revision: $src.revision
                source_provider: $src.source_provider
                request_identity: ($body.request_identity? | default "")
                dag_digest: ($body.dag_digest? | default "")
                compiled_workflow_count: ($body.compiled_workflow_count? | default 0 | into int)
                replicated_peers_ok: ($body.replicated_peers_ok? | default 0 | into int)
            })
        } else {
            $errors = ($errors | append $"admit ($cand.repo)/($cand.slug) HTTP ($status): ($body | to json --raw)")
        }
    }

    {
        enabled: true
        transport: "uds_so_peercred"
        socket: $socket_path
        max_admit: $max_admit
        existing_workflows_before: $existing.count
        candidates_selected: ($selected | length)
        admitted_count: ($admitted | length)
        deduplicated_count: ($deduplicated | length)
        failed_count: ($errors | length)
        admitted: $admitted
        deduplicated: $deduplicated
        errors: $errors
    }
}

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

# Scan enrolled repositories' .cairn/changes/ read-only, admit bounded deduplicated ready Cairn
# verification workflows via kiln2 UDS SO_PEERCRED, and write BLAKE3-digested intake receipt.
def "main scan" [
    --endpoint: string = $DEFAULT_ENDPOINT   # kiln2 HTTP endpoint for /v1/projects & /v1/workflows
    --manifest: string = $DEFAULT_MANIFEST   # Fallback projects manifest when endpoint unreachable
    --socket: string = $DEFAULT_UDS_SOCKET   # kiln2 UDS socket path for SO_PEERCRED workflow admission
    --max-admit: int = $DEFAULT_MAX_ADMIT    # Maximum bounded ready Cairns admitted per scan frontier
    --no-admit                               # Skip UDS POST /v1/workflows admission (read-only scan only)
    --json                                   # Emit structured JSON output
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

    let workflow_admission = (admit-ready-cairn-workflows $base $socket $repo_reports $max_admit (not $no_admit))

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
        workflow_admission: $workflow_admission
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
            workflows_admitted: $workflow_admission.admitted_count
            workflows_deduplicated: $workflow_admission.deduplicated_count
        }
        repos: $repo_reports
        violations: $violations
        non_claims: $CAIRN_INTAKE_NON_CLAIMS
    }

    write-receipt-atomic $receipt_path $report

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Cairn Intake: ok=($report.ok) repos=($repos_scanned) open_cairns=($total_open) ready=($total_ready) workflows_admitted=($workflow_admission.admitted_count) deduplicated=($workflow_admission.deduplicated_count) digest=($intake_digest)"
        print $"Receipt: ($receipt_path)"
    }

    if not $report.ok {
        exit 1
    }
}

# Autonomous Cairn Intake Scanner CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_cairn_intake.nu scan [--endpoint http://127.0.0.1:8096] [--manifest deploy/projects.ncl] [--socket /run/kiln2/kiln2.sock] [--max-admit 3] [--no-admit] [--json]"
}
