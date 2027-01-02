#!/usr/bin/env nu
# Pure-Nushell Autonomous Cairn Intake Scanner for OnixResearch/kiln2.
# Read-only, deterministic BLAKE3-digested Cairn change inventory scanner & bounded UDS workflow admitter.
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero repo mutations, mandatory `non_claims`.
#
# Usage:
#   nu scripts/kiln2_cairn_intake.nu scan [--endpoint http://127.0.0.1:8096] [--manifest deploy/projects.ncl] [--json]
#   nu scripts/kiln2_cairn_intake.nu status [--json]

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

def trim-slash [url: string]: nothing -> string { $url | str trim | str trim --right --char '/' }

def state-receipt-path []: nothing -> string { $env.HOME | path join ".local" "state" "kiln2" "cairn-intake-latest.json" }

def sum-col [rows: list<record>, col: string]: nothing -> int {
    if ($rows | is-empty) { 0 } else { $rows | get $col | math sum }
}

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 { error make { msg: $"b3sum failed: ($out.stderr | str trim)" } }
    let hex = ($out.stdout | str trim | str lowercase)
    let is_placeholder = (["0" "1" "2" "3" "4" "5" "6" "7" "8" "9" "a" "b" "c" "d" "e" "f"] | any {|d| $hex | str contains ($d | fill -c $d -w 16) })
    if (not ($hex =~ '^[0-9a-f]{64}$')) or $is_placeholder {
        error make { msg: $"invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def resolve-repo-file [rel_path: string]: nothing -> string {
    if ($rel_path | path exists) { return $rel_path }
    let candidate = (($env.FILE_PWD? | default (pwd)) | path dirname | path join $rel_path)
    if ($candidate | path exists) { $candidate } else { error make { msg: $"required file not found: ($rel_path)" } }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    let primary = ($env.HOME | path join "git" ($parts | get 0) ($parts | get 1))
    let flat = ($env.HOME | path join "git" ($parts | get 1))
    if ($primary | path exists) { $primary } else if ($flat | path exists) { $flat } else { $primary }
}

def resolve-kiln2-bin []: nothing -> string {
    let candidates = [
        ($env.KILN2_BIN? | default "" | str trim)
        ($env.HOME | path join ".local" "bin" "kiln2")
        (which kiln2 | get -o 0.path | default "")
        (try { glob /mantle/store/*-kiln2/bin/kiln2 | sort | last } catch { "" })
    ]
    ($candidates | where {|p| ($p | is-not-empty) and ($p | path exists) } | get -o 0 | default "")
}

def http-get-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 15sec --redirect-mode error $url)
        let bt = ($resp.body | describe)
        let parsed = if ($bt | str starts-with "record") or ($bt | str starts-with "table") or ($bt | str starts-with "list") {
            $resp.body
        } else {
            let txt = ($resp.body | into string | str trim)
            try { $txt | from json } catch { { raw: $txt } }
        }
        { transport_ok: true, http_status: $resp.status, parsed: $parsed, error: "" }
    } catch {|e|
        { transport_ok: false, http_status: 0, parsed: {}, error: ($e.msg? | default "http get transport failure") }
    }
}

def normalize-projects [raw: list<record>]: nothing -> list<record> {
    $raw
    | each {|p| { repo: ($p.repo? | default ""), tier: ($p.tier? | default "unknown"), cairn_enabled: ($p.cairn_enabled? | default true) } }
    | where {|p| $p.repo | is-not-empty }
    | sort-by repo
}

def load-enrolled-repos [base_endpoint: string, manifest: string]: nothing -> record {
    let live = (http-get-json $"($base_endpoint)/v1/projects")
    if $live.transport_ok and ($live.http_status == 200) {
        let live_projects = ($live.parsed.projects? | default [])
        if ($live_projects | is-not-empty) {
            return {
                source: "kiln2_v1_projects"
                projects_digest: ($live.parsed.projects_digest? | default "")
                projects: (normalize-projects $live_projects)
            }
        }
    }
    let res = (^mantle eval (resolve-repo-file $manifest) | complete)
    if $res.exit_code != 0 { error make { msg: $"fallback mantle eval failed for ($manifest): ($res.stderr | str trim)" } }
    let raw_json = ($res.stdout | str trim)
    let doc = ($raw_json | from json)
    let sv = ($doc.schema_version? | default "")
    if $sv != $EXPECTED_PROJECTS_SCHEMA {
        error make { msg: $"unexpected manifest schema_version '($sv)'; expected '($EXPECTED_PROJECTS_SCHEMA)'" }
    }
    {
        source: $"manifest_fallback:($manifest)"
        projects_digest: (blake3-text $raw_json)
        projects: (normalize-projects ($doc.projects? | default []))
    }
}

def count-markdown-tasks [tasks_path: string]: nothing -> record {
    if not ($tasks_path | path exists) { return { total: 0, completed: 0, remaining: 0 } }
    let ls_lines = (try { open --raw $tasks_path } catch { "" } | lines)
    let completed = ($ls_lines | where {|l| $l =~ '^\s*[-*]\s+\[[xX]\]' } | length)
    let remaining = ($ls_lines | where {|l| $l =~ '^\s*[-*]\s+\[ \]' } | length)
    { total: ($completed + $remaining), completed: $completed, remaining: $remaining }
}

def inspect-cairn-change [change_dir: string]: nothing -> record {
    let has_proposal = (($change_dir | path join "proposal.md") | path exists)
    let tasks_path = ($change_dir | path join "tasks.md")
    let has_tasks = ($tasks_path | path exists)
    let meta_path = ($change_dir | path join "metadata.json")
    let has_metadata = ($meta_path | path exists)
    let meta = if $has_metadata { try { open $meta_path } catch { {} } } else { {} }
    let meta_status = ($meta.status? | default "open" | into string | str lowercase)
    let depends_on = ($meta.depends_on? | default [])
    let tc = (count-markdown-tasks $tasks_path)
    let readiness = if ($meta_status == "blocked") or ($depends_on | is-not-empty) {
        "blocked"
    } else if (not $has_proposal) or (not $has_tasks) {
        "incomplete_spec"
    } else if ($tc.total > 0) and ($tc.remaining == 0) {
        "complete_pending_archive"
    } else {
        "ready"
    }
    {
        slug: ($change_dir | path basename)
        readiness: $readiness
        metadata_status: $meta_status
        workflow_profile: ($meta.workflow_profile?.id? | default "")
        groups: ($meta.groups? | default [])
        depends_on: $depends_on
        has_proposal: $has_proposal
        has_design: (($change_dir | path join "design.md") | path exists)
        has_tasks: $has_tasks
        has_specs: (($change_dir | path join "specs") | path exists)
        has_metadata: $has_metadata
        tasks_total: $tc.total
        tasks_completed: $tc.completed
        tasks_remaining: $tc.remaining
    }
}

def scan-single-repo [project: record]: nothing -> record {
    let repo_dir = (resolve-repo-dir $project.repo)
    let checkout_exists = ($repo_dir | path exists)
    let dot_cairn_dir = ($repo_dir | path join ".cairn")
    let plain_cairn_dir = ($repo_dir | path join "cairn")
    let has_cairn_dir = (($dot_cairn_dir | path exists) or ($plain_cairn_dir | path exists))
    let candidate_roots = ([
        { rel: ".cairn/changes", dir: ($dot_cairn_dir | path join "changes") }
        { rel: "cairn/changes", dir: ($plain_cairn_dir | path join "changes") }
    ] | where {|r| $r.dir | path exists })
    let has_changes_dir = ($candidate_roots | is-not-empty)
    mut seen_slugs: list<string> = []
    mut changes: list<record> = []
    if $checkout_exists and $has_changes_dir {
        for root in $candidate_roots {
            let slugs = (try {
                ls --short-names $root.dir
                | where type == "dir"
                | get name
                | where {|n| ($n != "archive") and (not ($n | str starts-with ".")) }
                | sort
            } catch { [] })
            for slug in $slugs {
                if $slug in $seen_slugs { continue }
                $seen_slugs = ($seen_slugs | append $slug)
                $changes = ($changes | append ((inspect-cairn-change ($root.dir | path join $slug)) | upsert cairn_dir_rel $"($root.rel)/($slug)"))
            }
        }
    }
    let changes = ($changes | sort-by slug)
    {
        repo: $project.repo
        tier: $project.tier
        cairn_enabled: $project.cairn_enabled
        checkout_exists: $checkout_exists
        cairn_dir_exists: $has_cairn_dir
        changes_dir_exists: $has_changes_dir
        open_cairns_count: ($changes | length)
        ready_count: ($changes | where readiness == "ready" | length)
        blocked_count: ($changes | where readiness == "blocked" | length)
        complete_pending_archive_count: ($changes | where readiness == "complete_pending_archive" | length)
        incomplete_spec_count: ($changes | where readiness == "incomplete_spec" | length)
        tasks_total: (sum-col $changes "tasks_total")
        tasks_completed: (sum-col $changes "tasks_completed")
        tasks_remaining: (sum-col $changes "tasks_remaining")
        open_cairns: $changes
    }
}

def tier-priority [tier: string]: nothing -> int {
    match ($tier | str lowercase) { "core-infra" => 0, "factory" => 1, "lab-app" => 2, _ => 3 }
}

def repo-head-source [repo_dir: string]: nothing -> record {
    let source_provider = if (($repo_dir | path join ".pijul") | path exists) { "pijul" } else { "git" }
    let rev = if (($repo_dir | path join ".git") | path exists) {
        let out = (try { ^git -C $repo_dir rev-parse --short=12 HEAD | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $out.exit_code == 0 { $out.stdout | str trim } else { "" }
    } else { "" }
    { source_provider: $source_provider, revision: $rev }
}

def fetch-existing-workflow-keys [base_endpoint: string]: nothing -> record {
    let resp = (http-get-json $"($base_endpoint)/v1/workflows")
    if (not $resp.transport_ok) or ($resp.http_status != 200) {
        return { ok: false, count: 0, exact_keys: [], error: $"GET /v1/workflows failed status=($resp.http_status) ($resp.error)" }
    }
    let wfs = ($resp.parsed.workflows? | default [])
    let keys = ($wfs | each {|w|
        let req = ($w.request? | default {})
        let src = ($req.source? | default {})
        $"($src.repository? | default '')|($req.consumer_ref? | default '')|($src.revision? | default '')"
    } | uniq)
    { ok: true, count: ($resp.parsed.compiled_workflow_count? | default ($wfs | length) | into int), exact_keys: $keys, error: "" }
}

def empty-admission-result [enabled: bool, socket_path: string, max_admit: int, errors: list<string> = []]: nothing -> record {
    {
        enabled: $enabled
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
        errors: $errors
    }
}

def admit-ready-cairn-workflows [
    base_endpoint: string
    socket_path: string
    repo_reports: list<record>
    max_admit: int
    admit_enabled: bool
]: nothing -> record {
    if (not $admit_enabled) or ($max_admit <= 0) { return (empty-admission-result false $socket_path $max_admit) }
    if not ($socket_path | path exists) { return (empty-admission-result true $socket_path $max_admit [$"uds socket unavailable: ($socket_path)"]) }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) { return (empty-admission-result true $socket_path $max_admit ["kiln2 binary not found for UDS workflow admission"]) }
    let existing = (fetch-existing-workflow-keys $base_endpoint)
    if not $existing.ok { return (empty-admission-result true $socket_path $max_admit [$existing.error]) }

    mut all_ready = []
    for r in ($repo_reports | where {|x| $x.checkout_exists and ($x.ready_count > 0) }) {
        let prio = (tier-priority $r.tier)
        for c in ($r.open_cairns | where readiness == "ready") {
            $all_ready = ($all_ready | append { priority: $prio, tier: $r.tier, repo: $r.repo, slug: $c.slug })
        }
    }
    let selected = ($all_ready | sort-by priority repo slug | first $max_admit)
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
            $deduplicated = ($deduplicated | append { repo: $cand.repo, change_id: $cand.slug, revision: $src.revision, source_provider: $src.source_provider })
            continue
        }
        let proposal_txt = (try { open --raw ($change_dir | path join "proposal.md") } catch { "" })
        let tasks_txt = (try { open --raw ($change_dir | path join "tasks.md") } catch { "" })
        let payload = {
            cairn: {
                change_id: $cand.slug
                repo: $cand.repo
                revision: $src.revision
                source_provider: $src.source_provider
                platform: $DEFAULT_WORKFLOW_PLATFORM
                policy_digest: (blake3-text $"kiln2.cairn-policy.v1\n($cand.repo)\n($cand.slug)\n($proposal_txt)\n($tasks_txt)")
                pipeline_revision_digest: (blake3-text $"kiln2.cairn-pipeline.v1\n($cand.repo)\n($cand.slug)\n($src.revision)")
                attempt: 1
                run_octet_seams: true
                run_lean_proof_check: (($repo_dir | path join "verification") | path exists)
                extra_checks: []
            }
            non_claims: [
                "cairn verification workflow admission records a compiled Lattice DAG in kiln2 via UDS SO_PEERCRED and does not prove build, test, or merge readiness"
            ]
        }
        let res = (try {
            ^$kiln2_bin uds-req --socket $socket_path --method POST --path "/v1/workflows" --body ($payload | to json --raw) | complete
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
    mkdir ($path | path dirname)
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

# Report the latest Cairn intake receipt without mutating state or scanning repositories.
def "main status" [
    --json                                   # Emit structured JSON output
] {
    let p = (state-receipt-path)
    let out = if ($p | path exists) {
        open $p
    } else {
        { schema: "kiln2.cairn-intake.v1", present: false, receipt_path: $p, message: "no cairn intake receipt recorded yet", non_claims: $CAIRN_INTAKE_NON_CLAIMS }
    }
    if $json { print ($out | to json --indent 2) } else { print $out }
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
    let catalog = (load-enrolled-repos $base $manifest)
    let repo_reports = ($catalog.projects | each {|p| scan-single-repo $p })
    let repos_scanned = ($repo_reports | length)
    let total_open = (sum-col $repo_reports "open_cairns_count")
    let total_ready = (sum-col $repo_reports "ready_count")
    let workflow_admission = (admit-ready-cairn-workflows $base $socket $repo_reports $max_admit (not $no_admit))
    let violations = if $repos_scanned == 0 { ["NO_ENROLLED_REPOS_SCANNED"] } else { [] }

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
                { slug: $c.slug, readiness: $c.readiness, metadata_status: $c.metadata_status, tasks_total: $c.tasks_total, tasks_completed: $c.tasks_completed, tasks_remaining: $c.tasks_remaining }
            })
        }
    } | to json --raw)
    let intake_digest = (blake3-text $canonical_inventory)

    let report = {
        schema: "kiln2.cairn-intake.v1"
        observed_at_secs: (date now | format date "%s" | into int)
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
            repos_with_checkout: ($repo_reports | where checkout_exists == true | length)
            repos_with_cairn_dir: ($repo_reports | where cairn_dir_exists == true | length)
            repos_with_open_cairns: ($repo_reports | where open_cairns_count > 0 | length)
            total_open_cairns: $total_open
            ready_cairns: $total_ready
            blocked_cairns: (sum-col $repo_reports "blocked_count")
            complete_pending_archive_cairns: (sum-col $repo_reports "complete_pending_archive_count")
            incomplete_spec_cairns: (sum-col $repo_reports "incomplete_spec_count")
            total_tasks: (sum-col $repo_reports "tasks_total")
            completed_tasks: (sum-col $repo_reports "tasks_completed")
            remaining_tasks: (sum-col $repo_reports "tasks_remaining")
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
    if not $report.ok { exit 1 }
}

# Autonomous Cairn Intake Scanner CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_cairn_intake.nu <scan|status> [--endpoint http://127.0.0.1:8096] [--manifest deploy/projects.ncl] [--socket /run/kiln2/kiln2.sock] [--max-admit 3] [--no-admit] [--json]"
}
