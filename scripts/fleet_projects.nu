#!/usr/bin/env nu
# Pure-Nushell Full-Fleet Multi-Repo Auto-Discovery, Tiered Enrollment, Read-Only Repo Audit
# & GitHub Webhook Smoke CLI for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero POSIX/bash shell glue, zero `nix` invocations, zero hardcoded host
# home paths, zero echoed secrets, and RFC 4231 in-process HMAC-SHA256 signing.
#
# Usage:
#   nu scripts/fleet_projects.nu list [--manifest deploy/projects.ncl] [--json]
#   nu scripts/fleet_projects.nu discover [--manifest deploy/projects.ncl] [--json]
#   nu scripts/fleet_projects.nu audit-repos [--manifest deploy/projects.ncl] [--json]
#   nu scripts/fleet_projects.nu enroll-live [--manifest deploy/projects.ncl] [--endpoint http://127.0.0.1:8096] [--peer-endpoint http://100.108.13.4:8096] [--peer-ssh root@100.108.13.4] [--batch-size 16] [--json]
#   nu scripts/fleet_projects.nu webhook-smoke [--endpoint http://127.0.0.1:8096] [--secret-path /etc/kiln2/github-webhook.secret] [--json]

const DEFAULT_MANIFEST = "deploy/projects.ncl"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_PEER_ENDPOINT = ""
const DEFAULT_WEBHOOK_SECRET_PATH = "/etc/kiln2/github-webhook.secret"
const DEFAULT_ENROLL_BATCH_SIZE = 16
const MAX_FLEET_HTTP_BYTES = 262144
const EXPECTED_SCHEMA_VERSION = "kiln2.projects.v1"
const NIX_INVOCATIONS = 0

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid BLAKE3 digest from b3sum: ($hex)" }
    }
    $"b3:($hex)"
}

def resolve-manifest-path [manifest: string]: nothing -> string {
    if ($manifest | path exists) {
        $manifest
    } else {
        let repo_root = ($env.FILE_PWD? | default (pwd) | path dirname)
        let fallback = ($repo_root | path join $manifest)
        if ($fallback | path exists) {
            $fallback
        } else {
            error make { msg: $"projects manifest not found: ($manifest)" }
        }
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

def projects-index-cache-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "projects-index.json"
}

def write-projects-index [evaled: record]: nothing -> record {
    let cache_path = (projects-index-cache-path)
    let parent_dir = ($cache_path | path dirname)
    mkdir $parent_dir
    let by_repo = ($evaled.projects | reduce -f {} {|p, acc|
        $acc | insert $p.repo {
            claim_units: $p.claim_units
            tier: $p.tier
            gate_mode: ($p.gate_mode? | default "observe")
            vcs: $p.vcs
            default_branch: $p.default_branch
        }
    })
    let index_doc = {
        schema: "kiln2.projects-index.v1"
        manifest_digest: $evaled.manifest_digest
        count: ($evaled.projects | length)
        by_repo: $by_repo
    }
    let raw = ($index_doc | to json --raw)
    $raw | save --force $cache_path
    {
        written: true
        count: ($evaled.projects | length)
        index_digest: (blake3-text $raw)
    }
}

def eval-projects-manifest [manifest: string]: nothing -> record {
    let resolved = (resolve-manifest-path $manifest)
    let res = (^mantle eval $resolved | complete)
    if $res.exit_code != 0 {
        let err_text = ($res.stderr | str trim)
        error make { msg: $"mantle eval failed for ($manifest): ($err_text)" }
    }
    let raw_json = ($res.stdout | str trim)
    if ($raw_json | is-empty) {
        error make { msg: $"mantle eval returned empty output for ($manifest)" }
    }
    let doc = (try { $raw_json | from json } catch {|e|
        error make { msg: $"mantle eval output is not valid JSON: ($e.msg)" }
    })
    let sv = ($doc.schema_version? | default "")
    if $sv != $EXPECTED_SCHEMA_VERSION {
        error make { msg: $"unexpected manifest schema_version '($sv)'; expected '($EXPECTED_SCHEMA_VERSION)'" }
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
        raw_json: $raw_json
    }
}

def project-to-wire [p: record]: nothing -> record {
    {
        repo: $p.repo
        vcs: $p.vcs
        default_branch: $p.default_branch
        claim_units: $p.claim_units
        cairn_enabled: $p.cairn_enabled
        vein_octet_enabled: $p.vein_octet_enabled
        mneme_enabled: $p.mneme_enabled
        mantle_native: $p.mantle_native
        tier: $p.tier
    }
}

# Pure-Nushell RFC 4231 HMAC-SHA256 returning 64 lowercase hex characters.
# Secret key bytes never cross a subprocess boundary or argv.
def hmac-sha256-hex [key_raw: binary, msg_raw: binary]: nothing -> string {
    let k0 = if ($key_raw | bytes length) > 64 {
        $key_raw | hash sha256 --binary
    } else {
        $key_raw
    }
    let k_hex = ($k0 | encode hex)
    let k_len = ($k0 | bytes length)
    let k_bytes = (
        (if $k_len > 0 {
            0..($k_len - 1) | each {|i| $"0x($k_hex | str substring ($i * 2)..<($i * 2 + 2))" | into int }
        } else {
            []
        })
        | append (if $k_len < 64 { 0..(63 - $k_len) | each { 0 } } else { [] })
    )
    let ipad_hex = ($k_bytes | each {|b| ($b bit-xor 0x36) | format number | get lowerhex | str replace "0x" "" | fill -a r -c "0" -w 2 } | str join "")
    let opad_hex = ($k_bytes | each {|b| ($b bit-xor 0x5c) | format number | get lowerhex | str replace "0x" "" | fill -a r -c "0" -w 2 } | str join "")
    let ipad = ($ipad_hex | decode hex)
    let opad = ($opad_hex | decode hex)
    let inner = ([$ipad, $msg_raw] | bytes collect | hash sha256 --binary)
    [$opad, $inner] | bytes collect | hash sha256 | str lowercase
}

def flip-first-hex-nibble [hex64: string]: nothing -> string {
    let first = ($hex64 | str substring 0..<1)
    let replacement = if $first == "a" { "b" } else { "a" }
    $"($replacement)($hex64 | str substring 1..)"
}

def http-get-json [url: string]: nothing -> record {
    let res = (try {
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
    })
    $res
}

def ssh-get-json [ssh_target: string, remote_url: string]: nothing -> record {
    let cmd = $"curl -sf ($remote_url)"
    let res = (^ssh -o ConnectTimeout=8 $ssh_target $cmd | complete)
    if $res.exit_code != 0 {
        return {
            transport_ok: false
            http_status: 0
            parsed: {}
            error: ($res.stderr | str trim | default $"ssh curl exited ($res.exit_code)")
        }
    }
    let txt = ($res.stdout | str trim)
    let parsed = (try { $txt | from json } catch { { raw: $txt } })
    {
        transport_ok: true
        http_status: 200
        parsed: $parsed
        error: ""
    }
}

def http-post-raw [url: string, raw_body: string, headers: record]: nothing -> record {
    let raw_bytes = ($raw_body | into binary)
    let full_headers = ($headers | upsert "Content-Type" "application/json")
    let res = (try {
        let resp = (http post --full --allow-errors --max-time 15sec --redirect-mode error --headers $full_headers $url $raw_bytes)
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
            error: ($e.msg? | default "http post transport failure")
        }
    })
    $res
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

def inspect-vcs-dir [repo_dir: string]: nothing -> record {
    let git_marker = ($repo_dir | path join ".git")
    let pijul_marker = ($repo_dir | path join ".pijul")
    let jj_marker = ($repo_dir | path join ".jj")
    let jj_repo_marker = ($repo_dir | path join ".jj" "repo")

    let has_git = ($git_marker | path exists)
    let has_pijul = ($pijul_marker | path exists)
    let has_jj = ($jj_marker | path exists)

    let is_git_worktree = ($has_git and (($git_marker | path type) == "file"))
    let is_jj_workspace = ($has_jj and ($jj_repo_marker | path exists) and (($jj_repo_marker | path type) == "file"))
    let is_worktree = ($is_git_worktree or $is_jj_workspace)
    let is_canonical_vcs = ((not $is_worktree) and ($has_git or $has_pijul or $has_jj))

    let vcs = if ($has_pijul and $has_git) {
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

    let default_branch = if $has_git and (not $is_worktree) {
        let head = (^git -C $repo_dir rev-parse --abbrev-ref HEAD | complete)
        let head_br = if $head.exit_code == 0 { $head.stdout | str trim } else { "" }
        if ($head_br in ["main", "master", "molten"]) {
            $head_br
        } else {
            let sym = (^git -C $repo_dir symbolic-ref --short refs/remotes/origin/HEAD | complete)
            if $sym.exit_code == 0 {
                $sym.stdout | str trim | str replace "origin/" ""
            } else if ($head_br | is-not-empty) and ($head_br != "HEAD") {
                $head_br
            } else {
                "main"
            }
        }
    } else {
        "main"
    }

    {
        has_git: $has_git
        has_pijul: $has_pijul
        has_jj: $has_jj
        is_worktree: $is_worktree
        is_canonical_vcs: $is_canonical_vcs
        vcs: $vcs
        default_branch: $default_branch
    }
}

def audit-single-repo [project: record]: nothing -> record {
    let repo_dir = (resolve-repo-dir $project.repo)
    let checkout_exists = ($repo_dir | path exists)
    let gate_mode = ($project.gate_mode? | default "observe")

    if not $checkout_exists {
        return {
            repo: $project.repo
            tier: $project.tier
            gate_mode: $gate_mode
            manifest_vcs: $project.vcs
            manifest_default_branch: $project.default_branch
            checkout_exists: false
            detected_pijul: false
            detected_jj: false
            detected_git: false
            detected_vcs: "missing"
            vcs_matches_manifest: false
            cairn_dir: false
            claim_units_ncl: false
            mneme_files: []
            mneme_count: 0
            mantle_ncl: false
            mantle_devshell_ncl: false
            flake_nix: false
            claim_units_total: ($project.claim_units | length)
            claim_units_present: 0
            missing_claim_units: $project.claim_units
            readiness_status: "missing-checkout"
        }
    }

    let vcs_info = (inspect-vcs-dir $repo_dir)
    let vcs_matches = ($vcs_info.vcs == $project.vcs)
    let cairn_dir = (($repo_dir | path join ".cairn") | path exists)
    let claim_units_ncl = (($repo_dir | path join ".cairn" "claim-units.ncl") | path exists)
    let mneme_files = (find-mneme-files $repo_dir)
    let mantle_ncl = (($repo_dir | path join "mantle.ncl") | path exists)
    let mantle_devshell_ncl = (($repo_dir | path join "mantle.devshell.ncl") | path exists)
    let flake_nix = (($repo_dir | path join "flake.nix") | path exists)

    let missing_units = ($project.claim_units | where {|u| not (($repo_dir | path join $u) | path exists) })
    let total_units = ($project.claim_units | length)
    let present_units = ($total_units - ($missing_units | length))

    let readiness = if (not $vcs_matches) or ($missing_units | is-not-empty) {
        "drift"
    } else if $cairn_dir and $mantle_ncl and (not $flake_nix) {
        "mantle-native-ready"
    } else if $cairn_dir {
        "enrolled-ready"
    } else {
        "needs-cairn-onboarding"
    }

    {
        repo: $project.repo
        tier: $project.tier
        gate_mode: $gate_mode
        manifest_vcs: $project.vcs
        manifest_default_branch: $project.default_branch
        checkout_exists: true
        detected_pijul: $vcs_info.has_pijul
        detected_jj: $vcs_info.has_jj
        detected_git: $vcs_info.has_git
        detected_vcs: $vcs_info.vcs
        vcs_matches_manifest: $vcs_matches
        cairn_dir: $cairn_dir
        claim_units_ncl: $claim_units_ncl
        mneme_files: $mneme_files
        mneme_count: ($mneme_files | length)
        mantle_ncl: $mantle_ncl
        mantle_devshell_ncl: $mantle_devshell_ncl
        flake_nix: $flake_nix
        claim_units_total: $total_units
        claim_units_present: $present_units
        missing_claim_units: $missing_units
        readiness_status: $readiness
    }
}

# Evaluate deploy/projects.ncl via `mantle eval` and print the multi-repo catalog.
def "main list" [
    --manifest: string = $DEFAULT_MANIFEST # Path to projects Nickel manifest
    --json                                 # Emit structured JSON output
] {
    let evaled = (eval-projects-manifest $manifest)
    let report = {
        schema: "kiln2.fleet-projects-list.v1"
        nix_invocations: $NIX_INVOCATIONS
        manifest: $evaled.manifest
        schema_version: $evaled.schema_version
        manifest_digest: $evaled.manifest_digest
        count: ($evaled.projects | length)
        projects: $evaled.projects
        non_claims: [
            "evaluating deploy/projects.ncl validates declarative contracts locally and does not prove live enrollment on kiln2 servers"
        ]
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        let rows = ($evaled.projects | each {|p|
            {
                repo: $p.repo
                vcs: $p.vcs
                branch: $p.default_branch
                tier: $p.tier
                gate_mode: ($p.gate_mode? | default "observe")
                cairn: $p.cairn_enabled
                vein_octet: $p.vein_octet_enabled
                mneme: $p.mneme_enabled
                mantle: $p.mantle_native
                units: ($p.claim_units | length)
            }
        })
        print $rows
    }
}

# Read-only discovery scan of local canonical VCS repositories vs deploy/projects.ncl.
def "main discover" [
    --manifest: string = $DEFAULT_MANIFEST # Path to projects Nickel manifest
    --json                                 # Emit structured JSON output
] {
    let evaled = (eval-projects-manifest $manifest)
    let enrolled_map = ($evaled.projects | reduce -f {} {|p, acc|
        $acc | insert $p.repo $p
    })

    let onix_dir = ($env.HOME | path join "git" "OnixResearch")
    mut candidates: list<record> = []
    if ($onix_dir | path exists) {
        let entries = (ls --long $onix_dir | where type == "dir" | sort-by name)
        for e in $entries {
            let dir_name = ($e.name | path basename)
            $candidates = ($candidates | append {
                dir_path: $e.name
                dir_name: $dir_name
                repo: $"OnixResearch/($dir_name)"
            })
        }
    }

    let onix_core_dir = ($env.HOME | path join "git" "onix-core")
    if ($onix_core_dir | path exists) {
        $candidates = ($candidates | append {
            dir_path: $onix_core_dir
            dir_name: "onix-core"
            repo: "OnixComputer/onix-core"
        })
    }

    let sandbox_dir = ($env.HOME | path join "git" "kiln-fleet-sandbox")
    if ($sandbox_dir | path exists) {
        $candidates = ($candidates | append {
            dir_path: $sandbox_dir
            dir_name: "kiln-fleet-sandbox"
            repo: "brittonr/kiln-fleet-sandbox"
        })
    }

    mut discovered: list<record> = []
    mut skipped_worktrees: list<string> = []
    mut skipped_non_vcs: list<string> = []

    for c in $candidates {
        let vcs_info = (inspect-vcs-dir $c.dir_path)
        if $vcs_info.is_worktree {
            $skipped_worktrees = ($skipped_worktrees | append $c.dir_name)
            continue
        }
        if not $vcs_info.is_canonical_vcs {
            $skipped_non_vcs = ($skipped_non_vcs | append $c.dir_name)
            continue
        }
        let cairn_dir = (($c.dir_path | path join ".cairn") | path exists)
        let claim_units_ncl = (($c.dir_path | path join ".cairn" "claim-units.ncl") | path exists)
        let mneme_files = (find-mneme-files $c.dir_path)
        let mantle_ncl = (($c.dir_path | path join "mantle.ncl") | path exists)
        let flake_nix = (($c.dir_path | path join "flake.nix") | path exists)
        let manifest_entry = ($enrolled_map | get -o $c.repo)
        let is_enrolled = ($manifest_entry != null)

        $discovered = ($discovered | append {
            repo: $c.repo
            dir_name: $c.dir_name
            vcs: $vcs_info.vcs
            default_branch: $vcs_info.default_branch
            cairn_dir: $cairn_dir
            claim_units_ncl: $claim_units_ncl
            mneme_count: ($mneme_files | length)
            mantle_ncl: $mantle_ncl
            flake_nix: $flake_nix
            enrolled: $is_enrolled
            manifest_tier: (if $is_enrolled { $manifest_entry.tier } else { "" })
            manifest_gate_mode: (if $is_enrolled { $manifest_entry.gate_mode? | default "observe" } else { "" })
        })
    }

    let discovered_sorted = ($discovered | sort-by repo)
    let discovered_slugs = ($discovered_sorted | get repo)
    let unenrolled = ($discovered_sorted | where enrolled == false | get repo)
    let missing_local = ($evaled.projects | get repo | where {|r| $r not-in $discovered_slugs })

    let report = {
        schema: "kiln2.fleet-projects-discover.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        manifest: $evaled.manifest
        schema_version: $evaled.schema_version
        manifest_digest: $evaled.manifest_digest
        ok: (($unenrolled | is-empty) and ($missing_local | is-empty))
        summary: {
            discovered_count: ($discovered_sorted | length)
            manifest_count: ($evaled.projects | length)
            enrolled_count: ($discovered_sorted | where enrolled == true | length)
            unenrolled_count: ($unenrolled | length)
            unenrolled_repos: $unenrolled
            missing_local_from_manifest: $missing_local
            skipped_worktrees_count: ($skipped_worktrees | length)
            skipped_non_vcs_count: ($skipped_non_vcs | length)
            cairn_dir_present: ($discovered_sorted | where cairn_dir == true | length)
            mantle_ncl_present: ($discovered_sorted | where mantle_ncl == true | length)
            mneme_repos_present: ($discovered_sorted | where mneme_count > 0 | length)
        }
        repos: $discovered_sorted
        non_claims: [
            "read-only discovery inspects canonical local VCS repositories under the user git checkout root while skipping linked git worktrees and jj workspaces; it does not mutate any repository or verify remote kiln2 enrollment"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        let rows = ($discovered_sorted | each {|r|
            {
                repo: $r.repo
                vcs: $r.vcs
                branch: $r.default_branch
                cairn: $r.cairn_dir
                mneme: $r.mneme_count
                mantle: $r.mantle_ncl
                enrolled: $r.enrolled
                tier: $r.manifest_tier
                gate_mode: $r.manifest_gate_mode
            }
        })
        print $rows
    }
    if not $report.ok {
        exit 1
    }
}

# Read-only audit of all manifest repositories under local git checkout root.
def "main audit-repos" [
    --manifest: string = $DEFAULT_MANIFEST # Path to projects Nickel manifest
    --json                                 # Emit structured JSON output
] {
    let evaled = (eval-projects-manifest $manifest)
    let rows = ($evaled.projects | each {|p| audit-single-repo $p })
    let total = ($rows | length)
    let present = ($rows | where checkout_exists == true | length)
    let vcs_ok = ($rows | where vcs_matches_manifest == true | length)
    let units_ok = ($rows | where {|r| ($r.missing_claim_units | is-empty) } | length)
    let cairn_count = ($rows | where cairn_dir == true | length)
    let mantle_count = ($rows | where mantle_ncl == true | length)
    let mneme_total = ($rows | get mneme_count | math sum)
    let drift_repos = ($rows | where readiness_status in ["drift", "missing-checkout"] | get repo)

    let report = {
        schema: "kiln2.fleet-projects-audit.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        manifest: $evaled.manifest
        schema_version: $evaled.schema_version
        manifest_digest: $evaled.manifest_digest
        ok: ($drift_repos | is-empty)
        summary: {
            total_repos: $total
            checkouts_present: $present
            vcs_aligned: $vcs_ok
            claim_units_all_present: $units_ok
            cairn_dir_present: $cairn_count
            mantle_ncl_present: $mantle_count
            mneme_files_total: $mneme_total
            drift_repos: $drift_repos
        }
        repos: $rows
        non_claims: [
            "read-only local checkout audit inspects VCS markers, .cairn/, *.mneme, mantle.ncl/flake.nix, and declared claim_units without mutating any repository or live kiln2 server"
        ]
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        let summary_rows = ($rows | each {|r|
            {
                repo: $r.repo
                tier: $r.tier
                gate_mode: $r.gate_mode
                exists: $r.checkout_exists
                vcs: $r.detected_vcs
                match: $r.vcs_matches_manifest
                cairn: $r.cairn_dir
                mneme: $r.mneme_count
                mantle: $r.mantle_ncl
                flake: $r.flake_nix
                units: $"($r.claim_units_present)/($r.claim_units_total)"
                status: $r.readiness_status
            }
        })
        print $summary_rows
    }
    if not $report.ok {
        exit 1
    }
}

# Evaluate deploy/projects.ncl, chunk-enroll projects on live kiln2, cache fast hook index,
def uds-post-raw [socket_path: string, path: string, raw_body: string]: nothing -> record {
    let res = (try {
        $raw_body | ^curl -sS --max-time 15 --unix-socket $socket_path -w "\n%{http_code}" -X POST $"http://localhost($path)" -H "Content-Type: application/json" --data-binary "@-" | complete
    } catch {|e|
        return { transport_ok: false, http_status: 0, parsed: {}, error: ($e.msg? | default "uds post transport failure") }
    })
    if $res.exit_code != 0 {
        return { transport_ok: false, http_status: 0, parsed: {}, error: ($res.stderr | str trim) }
    }
    let lines = ($res.stdout | lines)
    let status = (try { $lines | last | str trim | into int } catch { 0 })
    let body = ($lines | drop 1 | str join "\n" | str trim)
    let parsed = (try { $body | from json } catch { { raw: $body } })
    { transport_ok: true, http_status: $status, parsed: $parsed, error: "" }
}

# and verify primary + peer convergence.
def "main enroll-live" [
    --manifest: string = $DEFAULT_MANIFEST          # Path to projects Nickel manifest
    --endpoint: string = $DEFAULT_ENDPOINT          # Primary kiln2 HTTP endpoint
    --socket: string = $DEFAULT_UDS_SOCKET          # Primary kiln2 SO_PEERCRED UDS socket for writes
    --peer-endpoint: string = $DEFAULT_PEER_ENDPOINT # Optional peer kiln2 HTTP endpoint (empty to skip)
    --peer-ssh: string = ""                         # Optional SSH target to probe peer loopback :8096
    --batch-size: int = $DEFAULT_ENROLL_BATCH_SIZE  # Chunk size per POST /v1/projects/enroll (15-20 recommended)
    --json                                          # Emit structured JSON output
] {
    if ($batch_size < 1) or ($batch_size > 25) {
        error make { msg: $"--batch-size must be between 1 and 25, got ($batch_size)" }
    }
    let evaled = (eval-projects-manifest $manifest)
    let primary = (trim-slash $endpoint)
    let sock = ($socket | str trim)
    let peer = (trim-slash $peer_endpoint)
    let peer_ssh_clean = ($peer_ssh | str trim)
    let expected_count = ($evaled.projects | length)
    let wire_projects = ($evaled.projects | each {|p| project-to-wire $p })
    let batches = ($wire_projects | chunks $batch_size)

    mut violations: list<string> = []
    mut batch_receipts: list<record> = []
    mut batch_idx = 0

    for batch in $batches {
        $batch_idx = ($batch_idx + 1)
        let payload = ({
            schema_version: $EXPECTED_SCHEMA_VERSION
            projects: $batch
        } | to json --raw)
        let payload_bytes = ($payload | into binary | bytes length)
        if $payload_bytes > $MAX_FLEET_HTTP_BYTES {
            $violations = ($violations | append $"ENROLL_BATCH_OVERSIZED: batch=($batch_idx) bytes=($payload_bytes) max=($MAX_FLEET_HTTP_BYTES)")
            $batch_receipts = ($batch_receipts | append {
                batch_index: $batch_idx
                batch_size: ($batch | length)
                payload_bytes: $payload_bytes
                http_status: 0
                total_projects: 0
                commit_index: 0
                replicated_peers_ok: 0
                error: "payload exceeds MAX_FLEET_HTTP_BYTES"
            })
            continue
        }
        let resp = if ($sock | is-not-empty) and ($sock | path exists) {
            uds-post-raw $sock "/v1/projects/enroll" $payload
        } else {
            http-post-raw $"($primary)/v1/projects/enroll" $payload {}
        }
        if (not $resp.transport_ok) or ($resp.http_status != 200) {
            let err_detail = if ($resp.error | is-not-empty) {
                $resp.error
            } else {
                $resp.parsed | to json --raw
            }
            $violations = ($violations | append $"ENROLL_POST_FAILED: batch=($batch_idx) status=($resp.http_status) err=($err_detail)")
        }
        $batch_receipts = ($batch_receipts | append {
            batch_index: $batch_idx
            batch_size: ($batch | length)
            payload_bytes: $payload_bytes
            http_status: $resp.http_status
            total_projects: ($resp.parsed.total_projects? | default 0)
            commit_index: ($resp.parsed.commit_index? | default 0)
            replicated_peers_ok: ($resp.parsed.replicated_peers_ok? | default 0)
            error: $resp.error
        })
    }

    let index_cache = (write-projects-index $evaled)

    let primary_get = (http-get-json $"($primary)/v1/projects")
    let primary_health = (http-get-json $"($primary)/v1/health")
    let primary_count = ($primary_get.parsed.count? | default (-1))
    let primary_digest = ($primary_get.parsed.projects_digest? | default "")
    let primary_state_digest = ($primary_health.parsed.state_digest? | default "")
    if (not $primary_get.transport_ok) or ($primary_get.http_status != 200) {
        $violations = ($violations | append $"PRIMARY_GET_PROJECTS_FAILED: status=($primary_get.http_status) err=($primary_get.error)")
    } else {
        if $primary_count != $expected_count {
            $violations = ($violations | append $"PRIMARY_COUNT_MISMATCH: expected ($expected_count), got ($primary_count)")
        }
        if ($primary_digest | is-empty) {
            $violations = ($violations | append "PRIMARY_PROJECTS_DIGEST_EMPTY")
        }
    }

    mut peer_checked = false
    mut peer_via = "none"
    mut peer_status = 0
    mut peer_count = -1
    mut peer_digest = ""
    mut peer_state_digest = ""
    mut peer_error = ""
    mut digests_match = false
    mut state_digests_match = false

    if ($peer | is-not-empty) or ($peer_ssh_clean | is-not-empty) {
        $peer_checked = true
        let peer_get = if ($peer | is-not-empty) {
            $peer_via = "http"
            http-get-json $"($peer)/v1/projects"
        } else {
            $peer_via = "ssh"
            ssh-get-json $peer_ssh_clean "http://127.0.0.1:8096/v1/projects"
        }
        let peer_health = if ($peer | is-not-empty) {
            http-get-json $"($peer)/v1/health"
        } else {
            ssh-get-json $peer_ssh_clean "http://127.0.0.1:8096/v1/health"
        }
        $peer_status = $peer_get.http_status
        $peer_count = ($peer_get.parsed.count? | default (-1))
        $peer_digest = ($peer_get.parsed.projects_digest? | default "")
        $peer_state_digest = ($peer_health.parsed.state_digest? | default "")
        $peer_error = $peer_get.error
        if (not $peer_get.transport_ok) or ($peer_get.http_status != 200) {
            $violations = ($violations | append $"PEER_GET_PROJECTS_FAILED: via=($peer_via) status=($peer_get.http_status) err=($peer_get.error)")
        } else {
            if $peer_count != $expected_count {
                $violations = ($violations | append $"PEER_COUNT_MISMATCH: expected ($expected_count), got ($peer_count)")
            }
            $digests_match = (($primary_digest | is-not-empty) and ($primary_digest == $peer_digest))
            if not $digests_match {
                $violations = ($violations | append $"PROJECTS_DIGEST_MISMATCH: primary=($primary_digest) peer=($peer_digest)")
            }
            $state_digests_match = (($primary_state_digest | is-not-empty) and ($primary_state_digest == $peer_state_digest))
            if not $state_digests_match {
                $violations = ($violations | append $"STATE_DIGEST_MISMATCH: primary=($primary_state_digest) peer=($peer_state_digest)")
            }
        }
    } else {
        $digests_match = ($primary_digest | is-not-empty)
        $state_digests_match = ($primary_state_digest | is-not-empty)
    }

    let report = {
        schema: "kiln2.fleet-projects-enroll.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        manifest: $evaled.manifest
        manifest_digest: $evaled.manifest_digest
        expected_count: $expected_count
        batch_size: $batch_size
        batch_count: ($batch_receipts | length)
        batches: $batch_receipts
        index_cache: $index_cache
        primary: {
            endpoint: $primary
            get_http_status: $primary_get.http_status
            count: $primary_count
            projects_digest: $primary_digest
            state_digest: $primary_state_digest
            commit_index: ($primary_get.parsed.commit_index? | default 0)
            sequence: ($primary_get.parsed.sequence? | default 0)
            get_error: $primary_get.error
        }
        peer: {
            checked: $peer_checked
            via: $peer_via
            endpoint: (if ($peer | is-not-empty) { $peer } else { $peer_ssh_clean })
            get_http_status: $peer_status
            count: $peer_count
            projects_digest: $peer_digest
            state_digest: $peer_state_digest
            error: $peer_error
        }
        digests_match: $digests_match
        state_digests_match: $state_digests_match
        violations: $violations
        non_claims: [
            "live project enrollment verifies chunked /v1/projects/enroll HTTP admission, primary/peer projects_digest and state_digest equality, and local projects-index cache refresh; it does not enroll offline nodes that are not queried"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print ($report | to json --indent 2)
    }
    if not $report.ok {
        exit 1
    }
}

# Smoke-test GitHub webhook HMAC-SHA256 ingress against live kiln2 (zero secrets echoed).
def "main webhook-smoke" [
    --endpoint: string = $DEFAULT_ENDPOINT               # kiln2 HTTP endpoint
    --secret-path: string = $DEFAULT_WEBHOOK_SECRET_PATH # Path to webhook shared secret file
    --json                                               # Emit structured JSON output
] {
    let base = (trim-slash $endpoint)
    let url = $"($base)/v1/forge/github/webhook"
    let _ = $json

    if not ($secret_path | path exists) {
        let err_report = {
            schema: "kiln2.webhook-smoke.v1"
            observed_at_secs: (date now | format date "%s" | into int)
            nix_invocations: $NIX_INVOCATIONS
            ok: false
            secrets_echoed: 0
            endpoint: $base
            secret_path: $secret_path
            checks: []
            violations: [$"WEBHOOK_SECRET_MISSING: ($secret_path)"]
            non_claims: [
                "webhook smoke failed closed before sending requests because the configured secret file does not exist"
            ]
        }
        print ($err_report | to json --indent 2)
        exit 1
    }

    let secret_read = (try {
        let raw = (open --raw $secret_path | str trim --right --char "\n" | str trim --right --char "\r")
        { ok: true, value: $raw, error: "" }
    } catch {|e|
        { ok: false, value: "", error: ($e.msg? | default "unreadable secret file") }
    })

    if (not $secret_read.ok) or ($secret_read.value | is-empty) {
        let err_report = {
            schema: "kiln2.webhook-smoke.v1"
            observed_at_secs: (date now | format date "%s" | into int)
            nix_invocations: $NIX_INVOCATIONS
            ok: false
            secrets_echoed: 0
            endpoint: $base
            secret_path: $secret_path
            checks: []
            violations: [$"WEBHOOK_SECRET_UNREADABLE_OR_EMPTY: ($secret_read.error)"]
            non_claims: [
                "webhook smoke failed closed before sending requests without echoing secret material"
            ]
        }
        print ($err_report | to json --indent 2)
        exit 1
    }

    let secret_bytes = ($secret_read.value | into binary)
    let run_nonce = ($"kiln2-webhook-smoke-(date now | format date '%s%f')" | ^b3sum --no-names | str trim | str substring 0..<16)
    let commit_sha = ($"kiln2-wave14-pr-($run_nonce)" | ^b3sum --no-names | str trim | str substring 0..<40)

    let ping_delivery = $"smoke-ping-($run_nonce)"
    let pr_delivery = $"smoke-pr-($run_nonce)"
    let tamper_delivery = $"smoke-tamper-($run_nonce)"
    let missing_delivery = $"smoke-missing-($run_nonce)"

    let ping_body = ({
        zen: "Logical determinism beats ambient authority."
        hook_id: 14001
        repository: { full_name: "OnixResearch/kiln2" }
    } | to json --raw)

    let pr_body = ({
        action: "synchronize"
        number: 14
        repository: { full_name: "OnixResearch/kiln2" }
        pull_request: {
            number: 14
            state: "open"
            head: { sha: $commit_sha, ref: "wave14/smoke" }
            base: { ref: "main" }
        }
    } | to json --raw)

    let ping_sig_hex = (hmac-sha256-hex $secret_bytes ($ping_body | into binary))
    let pr_sig_hex = (hmac-sha256-hex $secret_bytes ($pr_body | into binary))
    let tampered_sig_hex = (flip-first-hex-nibble $pr_sig_hex)

    # (a) Signed ping -> HTTP 200
    let r_ping = (http-post-raw $url $ping_body {
        "X-GitHub-Event": "ping"
        "X-GitHub-Delivery": $ping_delivery
        "X-Hub-Signature-256": $"sha256=($ping_sig_hex)"
    })
    let c_ping_ok = ($r_ping.transport_ok and ($r_ping.http_status == 200))

    # (b) Signed pull_request -> HTTP 200 and status == "admitted"
    let r_pr = (http-post-raw $url $pr_body {
        "X-GitHub-Event": "pull_request"
        "X-GitHub-Delivery": $pr_delivery
        "X-Hub-Signature-256": $"sha256=($pr_sig_hex)"
    })
    let pr_status = ($r_pr.parsed.status? | default "")
    let c_pr_ok = ($r_pr.transport_ok and ($r_pr.http_status == 200) and ($pr_status == "admitted"))

    # (c) Duplicate X-GitHub-Delivery replay -> HTTP 200 and status == "duplicate"
    let r_dup = (http-post-raw $url $pr_body {
        "X-GitHub-Event": "pull_request"
        "X-GitHub-Delivery": $pr_delivery
        "X-Hub-Signature-256": $"sha256=($pr_sig_hex)"
    })
    let dup_status = ($r_dup.parsed.status? | default "")
    let c_dup_ok = ($r_dup.transport_ok and ($r_dup.http_status == 200) and ($dup_status == "duplicate"))

    # (d) Tampered X-Hub-Signature-256 -> HTTP 401
    let r_tamper = (http-post-raw $url $pr_body {
        "X-GitHub-Event": "pull_request"
        "X-GitHub-Delivery": $tamper_delivery
        "X-Hub-Signature-256": $"sha256=($tampered_sig_hex)"
    })
    let c_tamper_ok = ($r_tamper.transport_ok and ($r_tamper.http_status == 401))

    # (e) Missing X-Hub-Signature-256 -> HTTP 401
    let r_missing = (http-post-raw $url $pr_body {
        "X-GitHub-Event": "pull_request"
        "X-GitHub-Delivery": $missing_delivery
    })
    let c_missing_ok = ($r_missing.transport_ok and ($r_missing.http_status == 401))

    let checks = [
        {
            name: "signed_ping"
            expected_http: 200
            http_status: $r_ping.http_status
            response_status: ($r_ping.parsed.status? | default "")
            delivery_id: $ping_delivery
            passed: $c_ping_ok
            error: $r_ping.error
        }
        {
            name: "signed_pull_request"
            expected_http: 200
            expected_status: "admitted"
            http_status: $r_pr.http_status
            response_status: $pr_status
            delivery_id: $pr_delivery
            passed: $c_pr_ok
            error: $r_pr.error
        }
        {
            name: "duplicate_delivery_replay"
            expected_http: 200
            expected_status: "duplicate"
            http_status: $r_dup.http_status
            response_status: $dup_status
            delivery_id: $pr_delivery
            passed: $c_dup_ok
            error: $r_dup.error
        }
        {
            name: "tampered_signature"
            expected_http: 401
            http_status: $r_tamper.http_status
            delivery_id: $tamper_delivery
            passed: $c_tamper_ok
            error: $r_tamper.error
        }
        {
            name: "missing_signature"
            expected_http: 401
            http_status: $r_missing.http_status
            delivery_id: $missing_delivery
            passed: $c_missing_ok
            error: $r_missing.error
        }
    ]

    let violations = ($checks | where passed == false | each {|c|
        $"WEBHOOK_CHECK_FAILED: ($c.name) http=($c.http_status) status=($c.response_status? | default '') err=($c.error)"
    })

    let report = {
        schema: "kiln2.webhook-smoke.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        secrets_echoed: 0
        hmac_engine: "nushell-rfc4231-sha256"
        endpoint: $base
        route: "/v1/forge/github/webhook"
        secret_path: $secret_path
        checks: $checks
        violations: $violations
        non_claims: [
            "local webhook smoke verifies HMAC-SHA256 admission, replay deduplication, and fail-closed 401 rejection without echoing secret material; it does not prove external GitHub.com internet ingress or TLS reverse proxy routing"
        ]
    }
    print ($report | to json --indent 2)
    if not $report.ok {
        exit 1
    }
}

# Multi-repo discovery, enrollment catalog, local repo audit, live enrollment, and webhook smoke CLI.
def main [] {
    print "Usage: nu scripts/fleet_projects.nu <list|discover|audit-repos|enroll-live|webhook-smoke> [flags]"
    print $"Default manifest: ($DEFAULT_MANIFEST)"
    print $"Default endpoint: ($DEFAULT_ENDPOINT)"
}
