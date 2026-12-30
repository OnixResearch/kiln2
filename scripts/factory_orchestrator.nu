#!/usr/bin/env nu
# Pure-Nushell Full-Fleet 88-Repo Autonomous Software Factory Orchestrator
# for OnixResearch/kiln2.
#
# Evaluates `deploy/projects.ncl` via `mantle eval`, routes compute placement via
# `scripts/silicon_scheduler.nu`, plans isolated Aspen World CoW branches, constructs each
# repository's exact gate DAG (`cairn`, `vein+octet`, `mneme`, `mantle`, `cargo test`),
# enforces `gate_mode` (`strict` vs `observe`), classifies `tcb_required` vs
# `review_inversion_auto_admit`, runs strictly read-only on-disk + live enrollment
# verifications, and emits BLAKE3-signed proof receipts with `non_claims`.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero hardcoded host paths, zero placeholder hex digests,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/factory_orchestrator.nu plan --repo <org/name> [--trigger webhook|cairn|manual] [--workload <class>] [--json]
#   nu scripts/factory_orchestrator.nu dispatch --repo <org/name> [--trigger webhook|cairn|manual] [--workload <class>] [--execute] [--no-cache] [--json]
#   nu scripts/factory_orchestrator.nu sweep [--trigger webhook|cairn|manual] [--workload <class>] [--tier all|core-infra|factory|kernel|ui|lab-app] [--gate-mode all|strict|observe] [--no-cache] [--json]

use kiln2_cas_cache.nu [
    cas-default-cache-dir
    cas-precompute-tool-hashes
    cas-compute-input-hash
    cas-lookup
    cas-store
]

const DEFAULT_MANIFEST = "deploy/projects.ncl"
const DEFAULT_PROFILES = "deploy/silicon-profiles.ncl"
const DEFAULT_SCHEDULER_SCRIPT = "scripts/silicon_scheduler.nu"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_WORKLOAD = "rust_build_heavy"
const EXPECTED_PROJECTS_SCHEMA = "kiln2.projects.v1"
const VALID_TRIGGERS = ["webhook", "cairn", "manual"]
const VALID_TIERS = ["all", "core-infra", "factory", "kernel", "ui", "lab-app"]
const VALID_GATE_MODES = ["all", "strict", "observe"]
const SWEEP_THREADS = 8
const NIX_INVOCATIONS = 0

const FACTORY_NON_CLAIMS = [
    "factory orchestrator executes strictly read-only repository checks, live enrollment queries, and silicon placement reads without mutating working trees, Aspen World branches, or live systemd services"
    "a verdict of 'admitted' proves strict-tier local manifest alignment, live enrollment, and passing read-only gate checks (cairn/mneme/mantle) at observation time; it does not execute cargo test or grant merge authority"
    "a verdict of 'admitted_observe' proves observe-tier enrollment and checkout alignment while preserving raw cairn/mneme/mantle findings in checks and observed_issues without hiding onboarding debt"
    "review_inversion_auto_admit classification reflects declared gate coverage in deploy/projects.ncl and remains bounded by Rising-Tide and Cairn policy enforcement"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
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
    let out = ($text | ^b3sum --num-threads 1 --no-names | complete)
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

def validate-trigger [trigger: string]: nothing -> string {
    let t = ($trigger | str trim | str lowercase)
    if ($t in $VALID_TRIGGERS) {
        $t
    } else {
        error make { msg: $"invalid trigger '($trigger)'; expected one of: ($VALID_TRIGGERS | str join ', ')" }
    }
}

def validate-tier [tier: string]: nothing -> string {
    let t = ($tier | str trim | str lowercase)
    if ($t in $VALID_TIERS) {
        $t
    } else {
        error make { msg: $"invalid tier '($tier)'; expected one of: ($VALID_TIERS | str join ', ')" }
    }
}

def validate-gate-mode [gate_mode: string]: nothing -> string {
    let g = ($gate_mode | str trim | str lowercase)
    if ($g in $VALID_GATE_MODES) {
        $g
    } else {
        error make { msg: $"invalid gate_mode '($gate_mode)'; expected one of: ($VALID_GATE_MODES | str join ', ')" }
    }
}

def project-gate-mode [project: record]: nothing -> string {
    let raw = ($project.gate_mode? | default "observe" | str trim | str lowercase)
    if ($raw in ["strict", "observe"]) {
        $raw
    } else {
        "observe"
    }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let lower = ($repo | str lowercase)
    if $lower == "onixcomputer/onix-core" {
        return ($env.HOME | path join "git" "onix-core")
    }
    if $lower == "brittonr/kiln-fleet-sandbox" {
        return ($env.HOME | path join "git" "kiln-fleet-sandbox")
    }
    let parts = ($repo | split row "/")
    if ($parts | length) != 2 {
        return ($env.HOME | path join "git" $repo)
    }
    let org = ($parts | get 0)
    let name = ($parts | get 1)
    let primary = ($env.HOME | path join "git" $org $name)
    if ($primary | path exists) {
        $primary
    } else {
        let flat = ($env.HOME | path join "git" $name)
        if ($flat | path exists) { $flat } else { $primary }
    }
}

def redact-host-paths [text: string, repo_dir: string]: nothing -> string {
    let step1 = if ($repo_dir | is-not-empty) {
        $text
        | str replace --all $"($repo_dir)/" ""
        | str replace --all $repo_dir "."
    } else {
        $text
    }
    $step1
    | str replace --all $"($env.HOME)/" "~/"
    | str replace --all $env.HOME "~"
}

def load-projects-manifest [manifest: string]: nothing -> record {
    let resolved = (resolve-repo-file $manifest)
    let res = (^mantle eval $resolved | complete)
    if $res.exit_code != 0 {
        error make { msg: $"mantle eval failed for ($manifest): ($res.stderr | str trim)" }
    }
    let raw_json = ($res.stdout | str trim)
    if ($raw_json | is-empty) {
        error make { msg: $"mantle eval returned empty output for ($manifest)" }
    }
    let doc = (try { $raw_json | from json } catch {|e|
        error make { msg: $"mantle eval output is not valid JSON: ($e.msg)" }
    })
    let sv = ($doc.schema_version? | default "")
    if $sv != $EXPECTED_PROJECTS_SCHEMA {
        error make { msg: $"unexpected manifest schema_version '($sv)'; expected '($EXPECTED_PROJECTS_SCHEMA)'" }
    }
    let projects = ($doc.projects? | default [])
    if ($projects | is-empty) {
        error make { msg: $"manifest ($manifest) evaluated to zero projects" }
    }
    {
        manifest: $manifest
        schema_version: $sv
        manifest_digest: (blake3-text $raw_json)
        projects: $projects
    }
}

def find-project [manifest_meta: record, repo: string]: nothing -> record {
    let matches = ($manifest_meta.projects | where repo == $repo)
    if ($matches | is-empty) {
        let known = ($manifest_meta.projects | get repo | str join ", ")
        error make { msg: $"unknown repo '($repo)' not found in ($manifest_meta.manifest); enrolled repos: ($known)" }
    } else {
        $matches | get 0
    }
}

def invoke-silicon-place [workload: string, profiles: string]: nothing -> record {
    let sched_script = (resolve-repo-file $DEFAULT_SCHEDULER_SCRIPT)
    let resolved_profiles = (resolve-repo-file $profiles)
    let res = (^nu $sched_script place --workload $workload --profiles $resolved_profiles --json | complete)
    let stdout = ($res.stdout | str trim)
    if ($stdout | is-empty) {
        error make { msg: $"silicon_scheduler.nu place failed \(exit=($res.exit_code)\): ($res.stderr | str trim)" }
    }
    try { $stdout | from json } catch {|e|
        error make { msg: $"invalid JSON from silicon_scheduler.nu place: ($e.msg)" }
    }
}

def invoke-silicon-plan-all [profiles: string]: nothing -> record {
    let sched_script = (resolve-repo-file $DEFAULT_SCHEDULER_SCRIPT)
    let resolved_profiles = (resolve-repo-file $profiles)
    let res = (^nu $sched_script plan-all --profiles $resolved_profiles --json | complete)
    let stdout = ($res.stdout | str trim)
    if ($stdout | is-empty) {
        error make { msg: $"silicon_scheduler.nu plan-all failed \(exit=($res.exit_code)\): ($res.stderr | str trim)" }
    }
    try { $stdout | from json } catch {|e|
        error make { msg: $"invalid JSON from silicon_scheduler.nu plan-all: ($e.msg)" }
    }
}

def http-get-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 10sec --redirect-mode error $url)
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

def query-live-projects [endpoint: string]: nothing -> record {
    let base = (trim-slash $endpoint)
    let url = $"($base)/v1/projects"
    let resp = (http-get-json $url)
    if (not $resp.transport_ok) or ($resp.http_status != 200) {
        return {
            reachable: false
            endpoint: $base
            http_status: $resp.http_status
            count: 0
            projects_digest: ""
            commit_index: 0
            enrolled_repos: []
            error: (if ($resp.error | is-not-empty) { $resp.error } else { $"HTTP ($resp.http_status)" })
        }
    }
    let live_projects = ($resp.parsed.projects? | default [])
    let repo_names = ($live_projects | each {|p| $p.repo? | default "" } | where {|r| $r | is-not-empty } | sort)
    {
        reachable: true
        endpoint: $base
        http_status: $resp.http_status
        count: ($resp.parsed.count? | default ($repo_names | length) | into int)
        projects_digest: ($resp.parsed.projects_digest? | default "")
        commit_index: ($resp.parsed.commit_index? | default 0 | into int)
        enrolled_repos: $repo_names
        error: ""
    }
}

def sanitize-branch-segment [raw: string]: nothing -> string {
    $raw
    | str trim
    | str lowercase
    | str replace --all -r '[^a-z0-9._-]+' '-'
    | str trim --char '-'
}

def classify-admission-lane [project: record]: nothing -> record {
    if $project.tier == "core-infra" {
        {
            admission_class: "tcb_required"
            auto_admit_eligible: false
            rationale: "core-infra tier sits inside the Trusted Computing Base and requires human TCB review even after all machine gates pass"
        }
    } else if $project.cairn_enabled and $project.vein_octet_enabled {
        {
            admission_class: "review_inversion_auto_admit"
            auto_admit_eligible: true
            rationale: "non-core-infra repository with both Cairn spec validation and Vein+Octet structural lint gates enabled qualifies for review-inversion auto-admit"
        }
    } else {
        let missing = (
            (if not $project.cairn_enabled { ["cairn"] } else { [] })
            | append (if not $project.vein_octet_enabled { ["vein+octet"] } else { [] })
        )
        {
            admission_class: "tcb_required"
            auto_admit_eligible: false
            rationale: $"lacks full machine proof gate coverage \(missing: ($missing | str join ', ')\); falls back fail-closed to tcb_required"
        }
    }
}

def build-gate-dag [project: record, branch_name: string]: nothing -> record {
    mut nodes = [
        {
            id: "world_cow_branch"
            gate: "aspen_world_branch"
            depends_on: []
            enabled: true
            command: $"nu scripts/aspen_worlds.nu branch --name ($branch_name) --json"
        }
    ]
    mut gate_names = []
    mut pre_cargo_deps = ["world_cow_branch"]

    if $project.cairn_enabled {
        $nodes = ($nodes | append {
            id: "gate_cairn"
            gate: "cairn"
            depends_on: ["world_cow_branch"]
            enabled: true
            command: "cairn validate --strict"
        })
        $gate_names = ($gate_names | append "cairn")
        $pre_cargo_deps = ($pre_cargo_deps | append "gate_cairn")
    }

    if $project.vein_octet_enabled {
        $nodes = ($nodes | append {
            id: "gate_vein_octet"
            gate: "vein+octet"
            depends_on: ["world_cow_branch"]
            enabled: true
            command: "nu scripts/vein_octet_precommit.nu --json"
        })
        $gate_names = ($gate_names | append "vein+octet")
        $pre_cargo_deps = ($pre_cargo_deps | append "gate_vein_octet")
    }

    if $project.mneme_enabled {
        $nodes = ($nodes | append {
            id: "gate_mneme"
            gate: "mneme"
            depends_on: ["world_cow_branch"]
            enabled: true
            command: "mneme check --strict <*.mneme>"
        })
        $gate_names = ($gate_names | append "mneme")
        $pre_cargo_deps = ($pre_cargo_deps | append "gate_mneme")
    }

    if $project.mantle_native {
        $nodes = ($nodes | append {
            id: "gate_mantle"
            gate: "mantle"
            depends_on: ["world_cow_branch"]
            enabled: true
            command: "mantle eval mantle.ncl"
        })
        $gate_names = ($gate_names | append "mantle")
        $pre_cargo_deps = ($pre_cargo_deps | append "gate_mantle")
    }

    $nodes = ($nodes | append {
        id: "gate_cargo_test"
        gate: "cargo test"
        depends_on: $pre_cargo_deps
        enabled: true
        command: "cargo test"
    })
    $gate_names = ($gate_names | append "cargo test")

    {
        gate_names: $gate_names
        node_count: ($nodes | length)
        nodes: $nodes
    }
}

def build-repo-plan [
    manifest_meta: record
    project: record
    trigger: string
    workload: string
    placement: record
]: nothing -> record {
    let parts = ($project.repo | split row "/")
    let repo_name = (sanitize-branch-segment ($parts | get 1))
    let branch_name = $"kiln2-factory-($repo_name)-($trigger)"
    let branch_id = $"world/($branch_name)"
    let dag = (build-gate-dag $project $branch_name)
    let admission = (classify-admission-lane $project)
    let gate_mode = (project-gate-mode $project)

    let canonical_plan = ({
        schema: "kiln2.factory-plan.v1"
        manifest_digest: $manifest_meta.manifest_digest
        repo: $project.repo
        gate_mode: $gate_mode
        trigger: $trigger
        workload: $workload
        selected_host: ($placement.selected_host? | default "")
        schedule_digest: ($placement.schedule_digest? | default "")
        world_branch: $branch_name
        gate_names: $dag.gate_names
        admission_class: $admission.admission_class
    } | to json --raw)
    let plan_digest = (blake3-text $canonical_plan)

    {
        schema: "kiln2.factory-plan.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        manifest: $manifest_meta.manifest
        manifest_digest: $manifest_meta.manifest_digest
        repo: $project.repo
        tier: $project.tier
        gate_mode: $gate_mode
        vcs: $project.vcs
        default_branch: $project.default_branch
        trigger: $trigger
        workload: $workload
        silicon_placement: {
            admitted: ($placement.admitted? | default false)
            selected_host: ($placement.selected_host? | default "")
            match_tier_label: ($placement.match_tier_label? | default "")
            matched_devices: ($placement.matched_devices? | default [])
            schedule_digest: ($placement.schedule_digest? | default "")
            non_selected_hosts: ($placement.non_selected_hosts? | default [])
        }
        aspen_world: {
            branch_name: $branch_name
            branch_id: $branch_id
            plan_command: $"nu scripts/aspen_worlds.nu branch --name ($branch_name) --json"
        }
        gate_dag: $dag
        admission_class: $admission.admission_class
        auto_admit_eligible: $admission.auto_admit_eligible
        admission_rationale: $admission.rationale
        claim_units_count: ($project.claim_units | length)
        plan_digest: $plan_digest
        non_claims: $FACTORY_NON_CLAIMS
    }
}

def find-mneme-files [repo_dir: string]: nothing -> list<string> {
    let top = (try { glob ($repo_dir | path join "*.mneme") } catch { [] })
    let docs = if (($repo_dir | path join "docs") | path exists) {
        try { glob ($repo_dir | path join "docs" "**" "*.mneme") } catch { [] }
    } else {
        []
    }
    ($top | append $docs)
    | uniq
    | each {|p| $p | path relative-to $repo_dir }
    | sort
}

def run-repo-checks [
    project: record
    repo_dir: string
    use_cache: bool
    cache_dir: string
    endpoint: string
    tool_hashes: record
]: nothing -> record {
    mut gate_issues = []
    mut cache_hits = 0
    mut cache_misses = 0
    mut cairn_check = { invoked: false, required: $project.cairn_enabled, passed: (not $project.cairn_enabled), exit_code: 0, receipt_hash: "", detail: "not enabled in manifest" }
    mut mneme_checks = []
    mut mneme_all_ok = true
    mut mantle_check = { invoked: false, present: false, required: $project.mantle_native, passed: (not $project.mantle_native), exit_code: 0, detail: "mantle.ncl absent" }

    if $project.cairn_enabled {
        let cairn_dir_exists = (($repo_dir | path join ".cairn") | path exists)
        if not $cairn_dir_exists {
            $cairn_check = {
                invoked: false
                required: true
                passed: false
                exit_code: 1
                receipt_hash: ""
                detail: ".cairn directory missing"
            }
            $gate_issues = ($gate_issues | append "CAIRN_DIR_MISSING: cairn_enabled=true but .cairn/ absent")
        } else {
            let input_info = (cas-compute-input-hash $repo_dir "cairn-validate" --tool-binary-blake3 $tool_hashes.cairn)
            let lookup = if $use_cache {
                cas-lookup $input_info.input_blake3 --cache-dir $cache_dir
            } else {
                { hit: false, verified: false, payload: null }
            }
            if $use_cache and $lookup.hit and $lookup.verified {
                $cache_hits = $cache_hits + 1
                $cairn_check = ($lookup.payload.check | upsert required true)
                if not $cairn_check.passed {
                    $gate_issues = ($gate_issues | append $"CAIRN_STRICT_FAILED: ($cairn_check.detail)")
                }
            } else {
                $cache_misses = $cache_misses + 1
                let c_res = (^cairn validate --root $repo_dir --strict | complete)
                let c_parsed = (try { $c_res.stdout | from json } catch { {} })
                let c_hash = ($c_parsed.receipt_hash? | default "")
                let c_valid = (($c_res.exit_code == 0) and ($c_parsed.valid? | default true))
                let issue_count = (($c_parsed.issues? | default []) | length)
                let change_issue_count = (($c_parsed.change_issues? | default []) | length)
                let spec_issue_count = (($c_parsed.spec_issues? | default []) | length)
                let detail = if $c_valid {
                    $"valid \(specs=($c_parsed.specs_validated? | default 0), changes=($c_parsed.changes? | default 0)\)"
                } else {
                    $"cairn validate --strict failed \(exit=($c_res.exit_code), issues=($issue_count), change_issues=($change_issue_count), spec_issues=($spec_issue_count)\)"
                }
                $cairn_check = {
                    invoked: true
                    required: true
                    passed: $c_valid
                    exit_code: $c_res.exit_code
                    receipt_hash: $c_hash
                    detail: $detail
                }
                let _ = (cas-store $input_info.input_blake3 {
                    action: "cairn-validate"
                    repo: $project.repo
                    check: $cairn_check
                } --cache-dir $cache_dir --endpoint $endpoint)
                if not $c_valid {
                    $gate_issues = ($gate_issues | append $"CAIRN_STRICT_FAILED: ($detail)")
                }
            }
        }
    }

    let mneme_files = (find-mneme-files $repo_dir)
    if ($mneme_files | is-not-empty) {
        let input_info = (cas-compute-input-hash $repo_dir "mneme-check" --tool-binary-blake3 $tool_hashes.mneme)
        let lookup = if $use_cache {
            cas-lookup $input_info.input_blake3 --cache-dir $cache_dir
        } else {
            { hit: false, verified: false, payload: null }
        }
        if $use_cache and $lookup.hit and $lookup.verified {
            $cache_hits = $cache_hits + 1
            $mneme_checks = ($lookup.payload.results? | default [])
            $mneme_all_ok = ($lookup.payload.passed? | default true)
            let cached_issues = ($lookup.payload.gate_issues? | default [])
            $gate_issues = ($gate_issues | append $cached_issues)
        } else {
            $cache_misses = $cache_misses + 1
            mut mneme_gate_issues = []
            for rel_m in $mneme_files {
                let full_m = ($repo_dir | path join $rel_m)
                let m_res = (^mneme check --strict $full_m | complete)
                let m_ok = ($m_res.exit_code == 0)
                let m_raw_msg = if $m_ok {
                    ($m_res.stdout | str trim)
                } else {
                    let err_txt = ($m_res.stderr | str trim)
                    if ($err_txt | is-not-empty) { $err_txt } else { ($m_res.stdout | str trim) }
                }
                let m_msg = (redact-host-paths $m_raw_msg $repo_dir)
                $mneme_checks = ($mneme_checks | append {
                    file: $rel_m
                    passed: $m_ok
                    exit_code: $m_res.exit_code
                    detail: $m_msg
                })
                if not $m_ok {
                    $mneme_all_ok = false
                    $mneme_gate_issues = ($mneme_gate_issues | append $"MNEME_STRICT_FAILED: ($rel_m) \(exit=($m_res.exit_code)\)")
                }
            }
            let _ = (cas-store $input_info.input_blake3 {
                action: "mneme-check"
                repo: $project.repo
                results: $mneme_checks
                passed: $mneme_all_ok
                gate_issues: $mneme_gate_issues
            } --cache-dir $cache_dir --endpoint $endpoint)
            $gate_issues = ($gate_issues | append $mneme_gate_issues)
        }
    } else if $project.mneme_enabled {
        $mneme_all_ok = false
        $gate_issues = ($gate_issues | append "MNEME_FILES_MISSING: mneme_enabled=true but no *.mneme files found")
    }

    let mantle_ncl_path = ($repo_dir | path join "mantle.ncl")
    if ($mantle_ncl_path | path exists) {
        let input_info = (cas-compute-input-hash $repo_dir "mantle-eval" --tool-binary-blake3 $tool_hashes.mantle)
        let lookup = if $use_cache {
            cas-lookup $input_info.input_blake3 --cache-dir $cache_dir
        } else {
            { hit: false, verified: false, payload: null }
        }
        if $use_cache and $lookup.hit and $lookup.verified {
            $cache_hits = $cache_hits + 1
            $mantle_check = ($lookup.payload.check | upsert required $project.mantle_native)
            if not $mantle_check.passed {
                $gate_issues = ($gate_issues | append $"MANTLE_EVAL_FAILED: mantle.ncl \(exit=($mantle_check.exit_code)\)")
            }
        } else {
            $cache_misses = $cache_misses + 1
            let mt_res = (^mantle eval $mantle_ncl_path | complete)
            let mt_ok = ($mt_res.exit_code == 0)
            let mt_digest = if $mt_ok { (blake3-text ($mt_res.stdout | str trim)) } else { "" }
            let mt_err = (redact-host-paths ($mt_res.stderr | str trim) $repo_dir)
            $mantle_check = {
                invoked: true
                present: true
                required: $project.mantle_native
                passed: $mt_ok
                exit_code: $mt_res.exit_code
                detail: (if $mt_ok { $"evaluated ok \(($mt_digest)\)" } else { $"mantle eval failed: ($mt_err)" })
            }
            let _ = (cas-store $input_info.input_blake3 {
                action: "mantle-eval"
                repo: $project.repo
                check: $mantle_check
            } --cache-dir $cache_dir --endpoint $endpoint)
            if not $mt_ok {
                $gate_issues = ($gate_issues | append $"MANTLE_EVAL_FAILED: mantle.ncl \(exit=($mt_res.exit_code)\)")
            }
        }
    } else if $project.mantle_native {
        $mantle_check = {
            invoked: false
            present: false
            required: true
            passed: false
            exit_code: 1
            detail: "mantle_native=true but mantle.ncl missing"
        }
        $gate_issues = ($gate_issues | append "MANTLE_NCL_MISSING: mantle_native=true but mantle.ncl absent")
    }

    {
        cairn_check: $cairn_check
        mneme_checks: $mneme_checks
        mneme_all_ok: $mneme_all_ok
        mantle_check: $mantle_check
        gate_issues: $gate_issues
        cache_hits: $cache_hits
        cache_misses: $cache_misses
    }
}

def verify-repo-readonly [
    project: record
    plan: record
    live_enrollment: record
    execute_mode: bool
    use_cache: bool
    cache_dir: string
    endpoint: string
    tool_hashes: record
]: nothing -> record {
    let gate_mode = (project-gate-mode $project)
    let repo_dir = (resolve-repo-dir $project.repo)
    let checkout_exists = ($repo_dir | path exists)

    mut attention = []
    mut gate_issues = []

    let enrolled_live = ($live_enrollment.reachable and ($project.repo in $live_enrollment.enrolled_repos))
    if not $live_enrollment.reachable {
        $attention = ($attention | append $"LIVE_KILN2_UNREACHABLE: ($live_enrollment.error)")
    } else if not $enrolled_live {
        $attention = ($attention | append $"REPO_NOT_ENROLLED_LIVE: ($project.repo) missing from ($live_enrollment.endpoint)/v1/projects")
    }

    if not $plan.silicon_placement.admitted {
        $attention = ($attention | append $"SILICON_PLACEMENT_FAILED: workload ($plan.workload) not admitted on any live host")
    }

    mut detected_vcs = "missing"
    mut vcs_matches = false
    mut missing_units = $project.claim_units
    mut cairn_check = { invoked: false, required: $project.cairn_enabled, passed: (not $project.cairn_enabled), exit_code: 0, receipt_hash: "", detail: "not enabled in manifest" }
    mut mneme_checks = []
    mut mneme_all_ok = true
    mut mantle_check = { invoked: false, present: false, required: $project.mantle_native, passed: (not $project.mantle_native), exit_code: 0, detail: "mantle.ncl absent" }
    mut cache_hits = 0
    mut cache_misses = 0

    if not $checkout_exists {
        $attention = ($attention | append $"CHECKOUT_MISSING: repository checkout absent for ($project.repo)")
    } else {
        let has_pijul = (($repo_dir | path join ".pijul") | path exists)
        let has_jj = (($repo_dir | path join ".jj") | path exists)
        let has_git = (($repo_dir | path join ".git") | path exists)
        $detected_vcs = if ($has_pijul and $has_git) {
            "pijul+git"
        } else if $has_pijul {
            "pijul"
        } else if $has_jj {
            "jj"
        } else if $has_git {
            "git"
        } else {
            "none"
        }
        $vcs_matches = ($detected_vcs == $project.vcs)
        if not $vcs_matches {
            $attention = ($attention | append $"VCS_MISMATCH: expected '($project.vcs)', detected '($detected_vcs)'")
        }

        $missing_units = ($project.claim_units | where {|u| not (($repo_dir | path join $u) | path exists) })
        if ($missing_units | is-not-empty) {
            $attention = ($attention | append $"MISSING_CLAIM_UNITS: ($missing_units | str join ', ')")
        }

        let check_res = (run-repo-checks $project $repo_dir $use_cache $cache_dir $endpoint $tool_hashes)
        $cairn_check = $check_res.cairn_check
        $mneme_checks = $check_res.mneme_checks
        $mneme_all_ok = $check_res.mneme_all_ok
        $mantle_check = $check_res.mantle_check
        $gate_issues = ($gate_issues | append $check_res.gate_issues)
        $cache_hits = $check_res.cache_hits
        $cache_misses = $check_res.cache_misses
    }

    let observed_issues = if $gate_mode == "observe" {
        $gate_issues
    } else {
        []
    }
    if $gate_mode == "strict" {
        $attention = ($attention | append $gate_issues)
    }

    let verdict = if ($attention | is-not-empty) {
        "needs_attention"
    } else if $gate_mode == "observe" {
        "admitted_observe"
    } else {
        "admitted"
    }

    let receipt_payload = ({
        schema: "kiln2.factory-dispatch.v1"
        repo: $project.repo
        gate_mode: $gate_mode
        trigger: $plan.trigger
        plan_digest: $plan.plan_digest
        selected_host: $plan.silicon_placement.selected_host
        world_branch: $plan.aspen_world.branch_name
        admission_class: $plan.admission_class
        enrolled_live: $enrolled_live
        live_projects_digest: $live_enrollment.projects_digest
        checkout_exists: $checkout_exists
        vcs_matches: $vcs_matches
        cairn_passed: $cairn_check.passed
        mneme_passed: $mneme_all_ok
        mantle_passed: $mantle_check.passed
        verdict: $verdict
        attention_reasons: $attention
        observed_issues: $observed_issues
    } | to json --raw)
    let proof_receipt_digest = (blake3-text $receipt_payload)

    {
        schema: "kiln2.factory-dispatch.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        execution_mode: (if $execute_mode { "read-only-verified-dispatch" } else { "dry-run-verified-plan" })
        repo: $project.repo
        tier: $project.tier
        gate_mode: $gate_mode
        trigger: $plan.trigger
        workload: $plan.workload
        admission_class: $plan.admission_class
        auto_admit_eligible: $plan.auto_admit_eligible
        selected_host: $plan.silicon_placement.selected_host
        world_branch: $plan.aspen_world.branch_name
        gate_names: $plan.gate_dag.gate_names
        plan_digest: $plan.plan_digest
        verdict: $verdict
        proof_receipt_digest: $proof_receipt_digest
        cas_cache: {
            enabled: $use_cache
            cache_hits: $cache_hits
            cache_misses: $cache_misses
        }
        checks: {
            checkout_exists: $checkout_exists
            detected_vcs: $detected_vcs
            manifest_vcs: $project.vcs
            vcs_matches_manifest: $vcs_matches
            claim_units_present: (($project.claim_units | length) - ($missing_units | length))
            claim_units_total: ($project.claim_units | length)
            missing_claim_units: $missing_units
            live_enrollment: {
                endpoint: $live_enrollment.endpoint
                reachable: $live_enrollment.reachable
                enrolled: $enrolled_live
                live_project_count: $live_enrollment.count
                projects_digest: $live_enrollment.projects_digest
                commit_index: $live_enrollment.commit_index
            }
            cairn: $cairn_check
            mneme: {
                required: $project.mneme_enabled
                files_checked: ($mneme_checks | length)
                passed: $mneme_all_ok
                results: $mneme_checks
            }
            mantle: $mantle_check
        }
        attention_reasons: $attention
        observed_issues: $observed_issues
        non_claims: $FACTORY_NON_CLAIMS
    }
}

# Plan silicon placement, Aspen World CoW branch, gate DAG, and admission lane for a repository.
def "main plan" [
    --repo: string                         # Repository slug (<org/name>) from deploy/projects.ncl
    --trigger: string = "manual"           # Event trigger: webhook | cairn | manual
    --workload: string = $DEFAULT_WORKLOAD # Silicon workload class from deploy/silicon-profiles.ncl
    --manifest: string = $DEFAULT_MANIFEST # Path to deploy/projects.ncl
    --profiles: string = $DEFAULT_PROFILES # Path to deploy/silicon-profiles.ncl
    --json                                 # Emit structured JSON output
] {
    let trig = (validate-trigger $trigger)
    let manifest_meta = (load-projects-manifest $manifest)
    let project = (find-project $manifest_meta $repo)
    let placement = (invoke-silicon-place $workload $profiles)
    let plan = (build-repo-plan $manifest_meta $project $trig $workload $placement)

    if $json {
        print ($plan | to json --indent 2)
    } else {
        print $"Repo: ($plan.repo) \(tier=($plan.tier), gate_mode=($plan.gate_mode), vcs=($plan.vcs)\)"
        print $"  trigger=($plan.trigger) workload=($plan.workload) -> host=($plan.silicon_placement.selected_host)"
        print $"  world_branch=($plan.aspen_world.branch_name) admission=($plan.admission_class)"
        print $"  gates=($plan.gate_dag.gate_names | str join ' -> ')"
        print $"  plan_digest=($plan.plan_digest)"
    }
}

# Run read-only repo checks, live enrollment verification, and emit a BLAKE3 proof receipt.
def "main dispatch" [
    --repo: string                         # Repository slug (<org/name>) from deploy/projects.ncl
    --trigger: string = "manual"           # Event trigger: webhook | cairn | manual
    --workload: string = $DEFAULT_WORKLOAD # Silicon workload class from deploy/silicon-profiles.ncl
    --execute                              # Record verified read-only dispatch mode
    --no-cache                             # Bypass BLAKE3 CA proof cache lookup (force fresh run and populate cache)
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint for enrollment verification
    --manifest: string = $DEFAULT_MANIFEST # Path to deploy/projects.ncl
    --profiles: string = $DEFAULT_PROFILES # Path to deploy/silicon-profiles.ncl
    --json                                 # Emit structured JSON output
] {
    let started_at = (date now)
    let use_cache = (not $no_cache)
    let cache_dir = (cas-default-cache-dir)
    let trig = (validate-trigger $trigger)
    let manifest_meta = (load-projects-manifest $manifest)
    let project = (find-project $manifest_meta $repo)
    let placement = (invoke-silicon-place $workload $profiles)
    let plan = (build-repo-plan $manifest_meta $project $trig $workload $placement)
    let live_enrollment = (query-live-projects $endpoint)
    let tool_hashes = (cas-precompute-tool-hashes)
    let receipt_raw = (verify-repo-readonly $project $plan $live_enrollment $execute $use_cache $cache_dir $endpoint $tool_hashes)
    let elapsed_ms = ((((date now) - $started_at) | into int) / 1_000_000 | math round)
    let receipt = ($receipt_raw | upsert elapsed_ms $elapsed_ms)

    if $json {
        print ($receipt | to json --indent 2)
    } else {
        print $"Dispatch: ($receipt.repo) gate_mode=($receipt.gate_mode) verdict=($receipt.verdict) host=($receipt.selected_host) branch=($receipt.world_branch)"
        print $"  admission=($receipt.admission_class) enrolled=($receipt.checks.live_enrollment.enrolled) cache_hits=($receipt.cas_cache.cache_hits) cache_misses=($receipt.cas_cache.cache_misses) elapsed=($receipt.elapsed_ms)ms receipt=($receipt.proof_receipt_digest)"
        if ($receipt.attention_reasons | is-not-empty) {
            for r in $receipt.attention_reasons {
                print $"  attention: ($r)"
            }
        }
        if ($receipt.observed_issues | is-not-empty) {
            for r in $receipt.observed_issues {
                print $"  observed_issue: ($r)"
            }
        }
    }
}

# Plan and verify readiness across all 88 enrolled repositories (with optional --tier and --gate-mode filters).
def "main sweep" [
    --trigger: string = "manual"           # Event trigger: webhook | cairn | manual
    --workload: string = $DEFAULT_WORKLOAD # Silicon workload class for repo builds
    --tier: string = "all"                 # Tier filter: all | core-infra | factory | kernel | ui | lab-app
    --gate-mode: string = "all"            # Gate mode filter: all | strict | observe
    --no-cache                             # Bypass BLAKE3 CA proof cache lookup (force cold run and populate cache)
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint for enrollment verification
    --manifest: string = $DEFAULT_MANIFEST # Path to deploy/projects.ncl
    --profiles: string = $DEFAULT_PROFILES # Path to deploy/silicon-profiles.ncl
    --json                                 # Emit structured JSON output
] {
    let sweep_started_at = (date now)
    let use_cache = (not $no_cache)
    let cache_dir = (cas-default-cache-dir)
    let trig = (validate-trigger $trigger)
    let tier_filter = (validate-tier $tier)
    let gate_mode_filter = (validate-gate-mode $gate_mode)
    let manifest_meta = (load-projects-manifest $manifest)
    let plan_all = (invoke-silicon-plan-all $profiles)
    let matching_placements = ($plan_all.placements? | default [] | where workload == $workload)
    if ($matching_placements | is-empty) {
        error make { msg: $"workload '($workload)' not found in silicon_scheduler.nu plan-all output" }
    }
    let placement = ($matching_placements | get 0)
    let live_enrollment = (query-live-projects $endpoint)
    let tool_hashes = (cas-precompute-tool-hashes)

    let selected_projects = (
        $manifest_meta.projects
        | where {|p|
            let tier_ok = ($tier_filter == "all") or ($p.tier == $tier_filter)
            let gm_ok = ($gate_mode_filter == "all") or ((project-gate-mode $p) == $gate_mode_filter)
            $tier_ok and $gm_ok
        }
    )

    let repo_results = if ($selected_projects | is-empty) {
        []
    } else {
        $selected_projects
        | enumerate
        | par-each --threads $SWEEP_THREADS {|row|
            let project = $row.item
            let gm = (project-gate-mode $project)
            let plan = (build-repo-plan $manifest_meta $project $trig $workload $placement)
            let dispatch = (verify-repo-readonly $project $plan $live_enrollment true $use_cache $cache_dir $endpoint $tool_hashes)
            {
                idx: $row.index
                item: {
                    repo: $project.repo
                    tier: $project.tier
                    gate_mode: $gm
                    vcs: $project.vcs
                    workload: $workload
                    selected_host: $plan.silicon_placement.selected_host
                    world_branch: $plan.aspen_world.branch_name
                    gate_names: $plan.gate_dag.gate_names
                    admission_class: $plan.admission_class
                    enrolled_live: $dispatch.checks.live_enrollment.enrolled
                    verdict: $dispatch.verdict
                    plan_digest: $plan.plan_digest
                    proof_receipt_digest: $dispatch.proof_receipt_digest
                    cas_cache: $dispatch.cas_cache
                    checks: $dispatch.checks
                    attention_reasons: $dispatch.attention_reasons
                    observed_issues: $dispatch.observed_issues
                }
            }
        }
        | sort-by idx
        | get item
    }

    let total = ($repo_results | length)
    let manifest_total = ($manifest_meta.projects | length)
    let enrolled_count = ($repo_results | where enrolled_live == true | length)
    let checkout_missing_count = ($repo_results | where {|r| not $r.checks.checkout_exists } | length)
    let strict_repos_count = ($repo_results | where gate_mode == "strict" | length)
    let strict_admitted_count = ($repo_results | where {|r| $r.gate_mode == "strict" and $r.verdict == "admitted" } | length)
    let strict_needs_attention_count = ($repo_results | where {|r| $r.gate_mode == "strict" and $r.verdict == "needs_attention" } | length)
    let observe_repos_count = ($repo_results | where gate_mode == "observe" | length)
    let observe_tracked_count = ($repo_results | where verdict == "admitted_observe" | length)
    let observe_clean_count = ($repo_results | where {|r| $r.verdict == "admitted_observe" and ($r.observed_issues | is-empty) } | length)
    let observe_with_issues_count = ($repo_results | where {|r| $r.gate_mode == "observe" and ($r.observed_issues | is-not-empty) } | length)
    let admitted_count = ($repo_results | where verdict == "admitted" | length)
    let needs_attention_count = ($repo_results | where verdict == "needs_attention" | length)
    let tcb_count = ($repo_results | where admission_class == "tcb_required" | length)
    let auto_admit_count = ($repo_results | where admission_class == "review_inversion_auto_admit" | length)
    let total_cache_hits = if ($repo_results | is-empty) { 0 } else { $repo_results | get cas_cache.cache_hits | math sum }
    let total_cache_misses = if ($repo_results | is-empty) { 0 } else { $repo_results | get cas_cache.cache_misses | math sum }
    let total_cache_ops = ($total_cache_hits + $total_cache_misses)
    let cache_hit_rate_pct = if $total_cache_ops <= 0 or $total_cache_hits <= 0 {
        0.0
    } else if $total_cache_hits == $total_cache_ops {
        100
    } else {
        ((($total_cache_hits * 100.0) / $total_cache_ops) | math round --precision 2)
    }
    let elapsed_ms = ((((date now) - $sweep_started_at) | into int) / 1_000_000 | math round)

    let canonical_sweep = ($repo_results | each {|r|
        {
            repo: $r.repo
            gate_mode: $r.gate_mode
            selected_host: $r.selected_host
            enrolled_live: $r.enrolled_live
            verdict: $r.verdict
            proof_receipt_digest: $r.proof_receipt_digest
        }
    } | to json --raw)
    let sweep_receipt_digest = (blake3-text $canonical_sweep)

    let report = {
        schema: "kiln2.factory-sweep.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        elapsed_ms: $elapsed_ms
        cache_hits: $total_cache_hits
        cache_misses: $total_cache_misses
        cache_hit_rate_pct: $cache_hit_rate_pct
        nix_invocations: $NIX_INVOCATIONS
        manifest: $manifest_meta.manifest
        manifest_digest: $manifest_meta.manifest_digest
        trigger: $trig
        workload: $workload
        filters: {
            tier: $tier_filter
            gate_mode: $gate_mode_filter
        }
        cas_cache: {
            enabled: $use_cache
            cache_dir: (redact-host-paths $cache_dir "")
            cache_hits: $total_cache_hits
            cache_misses: $total_cache_misses
            cache_ops: $total_cache_ops
            cache_hit_rate_pct: $cache_hit_rate_pct
            tool_binary_hashes: $tool_hashes
        }
        silicon_schedule_digest: ($plan_all.schedule_digest? | default "")
        silicon_routing_map: ($plan_all.routing_map? | default {})
        live_enrollment: {
            endpoint: $live_enrollment.endpoint
            reachable: $live_enrollment.reachable
            count: $live_enrollment.count
            projects_digest: $live_enrollment.projects_digest
            commit_index: $live_enrollment.commit_index
        }
        summary: {
            total_repos: $total
            manifest_total_repos: $manifest_total
            planned_repos: $total
            verified_repos: $total
            enrolled_repos: $enrolled_count
            checkout_missing: $checkout_missing_count
            strict_repos: $strict_repos_count
            strict_admitted: $strict_admitted_count
            strict_needs_attention: $strict_needs_attention_count
            observe_repos: $observe_repos_count
            observe_tracked: $observe_tracked_count
            observe_clean: $observe_clean_count
            observe_with_issues: $observe_with_issues_count
            admitted_repos: $admitted_count
            admitted_observe_repos: $observe_tracked_count
            needs_attention_repos: $needs_attention_count
            tcb_required_repos: $tcb_count
            review_inversion_auto_admit_repos: $auto_admit_count
            cache_hits: $total_cache_hits
            cache_misses: $total_cache_misses
            cache_hit_rate_pct: $cache_hit_rate_pct
            elapsed_ms: $elapsed_ms
        }
        sweep_receipt_digest: $sweep_receipt_digest
        repos: $repo_results
        non_claims: $FACTORY_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        let rows = ($repo_results | each {|r|
            {
                repo: $r.repo
                tier: $r.tier
                gate_mode: $r.gate_mode
                host: $r.selected_host
                branch: $r.world_branch
                admission: $r.admission_class
                enrolled: $r.enrolled_live
                verdict: $r.verdict
                observed_issues: ($r.observed_issues | length)
                gates: ($r.gate_names | str join ",")
            }
        })
        print $rows
        print $"Summary: ($total)/($manifest_total) verified | enrolled=($enrolled_count)/($total) | checkout_missing=($checkout_missing_count) | strict_admitted=($strict_admitted_count)/($strict_repos_count) | observe_tracked=($observe_tracked_count)/($observe_repos_count) \(with_issues=($observe_with_issues_count)\) | needs_attention=($needs_attention_count) | cache=($total_cache_hits)/($total_cache_ops) \(($cache_hit_rate_pct)%\) | elapsed=($elapsed_ms)ms | digest=($sweep_receipt_digest)"
    }
}

# Full-Fleet 88-Repo Autonomous Software Factory Orchestrator CLI.
def main [] {
    print "Usage: nu scripts/factory_orchestrator.nu <plan|dispatch|sweep> [flags]"
    print $"Default manifest: ($DEFAULT_MANIFEST)"
    print $"Default profiles: ($DEFAULT_PROFILES)"
}
