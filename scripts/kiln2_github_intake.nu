#!/usr/bin/env nu
# Pure-Nushell Autonomous GitHub Intake Poller for OnixResearch/kiln2.
# Replaces legacy `kiln-fleet-github-poll` SQLite daemon with Mantle/Redb-native
# HMAC-SHA256 webhook ingress into `kiln2`.
#
# Read-only against GitHub (`gh api` GET only; never mutates GitHub).
# Signs exact raw JSON payload bytes in-process via RFC 4231 HMAC-SHA256
# (`secrets_echoed: 0`) and POSTs to `<endpoint>/v1/forge/github/webhook`,
# relying on `kiln2`'s deterministic delivery-ID deduplication + Raft/Redb
# replication across `britton-desktop` and `aspen3`.
#
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero hardcoded host
# home paths, zero echoed secrets, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/kiln2_github_intake.nu poll [--endpoint http://127.0.0.1:8096] [--secret-path /etc/kiln2/github-webhook.secret] [--repos <csv>] [--limit 5] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_WEBHOOK_SECRET_PATH = "/etc/kiln2/github-webhook.secret"
const DEFAULT_LIMIT = 5
const NIX_INVOCATIONS = 0

const DEFAULT_REPOS = [
    { repo: "OnixResearch/kiln2", default_branch: "main" }
    { repo: "OnixResearch/aspen", default_branch: "molten" }
    { repo: "OnixResearch/lattice", default_branch: "main" }
    { repo: "OnixResearch/mantle", default_branch: "main" }
    { repo: "OnixResearch/cairn", default_branch: "main" }
    { repo: "OnixResearch/vein", default_branch: "main" }
    { repo: "OnixResearch/octet", default_branch: "main" }
    { repo: "OnixResearch/mneme", default_branch: "main" }
    { repo: "OnixResearch/onixos", default_branch: "main" }
    { repo: "OnixResearch/kiln-cockpit-gui", default_branch: "main" }
]

const INTAKE_NON_CLAIMS = [
    "github intake performs strictly read-only gh api queries and never mutates GitHub pull requests, check runs, comments, or statuses"
    "repositories returning HTTP 404 from GitHub (for example local-only or unmirrored repos) are recorded as not_found without failing healthy repository intake"
    "webhook admission proves HMAC-SHA256 verification and kiln2 Redb/replication acceptance at poll time; it does not grant merge authority or execute CI gates"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def state-receipt-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "github-intake-latest.json"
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

def http-post-raw [url: string, raw_body: string, headers: record]: nothing -> record {
    let raw_bytes = ($raw_body | into binary)
    let full_headers = ($headers | upsert "Content-Type" "application/json")
    try {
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
    }
}

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

def resolve-target-repos [base_endpoint: string, repos_csv: string]: nothing -> record {
    let live_resp = (http-get-json $"($base_endpoint)/v1/projects")
    let live_projects = if $live_resp.transport_ok and ($live_resp.http_status == 200) {
        $live_resp.parsed.projects? | default []
    } else {
        []
    }

    if ($repos_csv | str trim | is-not-empty) {
        let items = (
            $repos_csv
            | split row ","
            | each {|r| $r | str trim }
            | where {|r| ($r | is-not-empty) }
            | uniq
            | each {|slug|
                let live_match = ($live_projects | where {|p| ($p.repo? | default "") == $slug })
                let def_match = ($DEFAULT_REPOS | where repo == $slug)
                let branch = if ($live_match | is-not-empty) {
                    $live_match | get 0 | get default_branch? | default "main"
                } else if ($def_match | is-not-empty) {
                    $def_match | get 0 | get default_branch
                } else {
                    "main"
                }
                { repo: $slug, default_branch: $branch }
            }
        )
        return { source: "cli_repos_flag", repos: $items }
    }

    if ($live_projects | is-not-empty) {
        let tier01_names = ($DEFAULT_REPOS | get repo)
        let normalized = (
            $live_projects
            | each {|p|
                {
                    repo: ($p.repo? | default "")
                    default_branch: ($p.default_branch? | default "main")
                }
            }
            | where {|p| ($p.repo | is-not-empty) }
            | sort-by repo
        )
        if ($normalized | length) > 15 {
            let scoped = ($normalized | where {|p| $p.repo in $tier01_names })
            if ($scoped | is-not-empty) {
                return { source: "kiln2_v1_projects_tier01", repos: $scoped }
            }
        }
        return { source: "kiln2_v1_projects", repos: $normalized }
    }

    { source: "default_tier01_list", repos: ($DEFAULT_REPOS | sort-by repo) }
}

const DEFAULT_ETAG_CACHE_REL = ".local/state/kiln2/github-etag-cache.json"

def etag-cache-path []: nothing -> string {
    $env.HOME | path join $DEFAULT_ETAG_CACHE_REL
}

def load-etag-cache []: nothing -> record {
    let p = (etag-cache-path)
    if ($p | path exists) {
        try { open $p } catch { {} }
    } else {
        {}
    }
}

def save-etag-cache [cache: record]: nothing -> nothing {
    let p = (etag-cache-path)
    let dir = ($p | path dirname)
    mkdir $dir
    let tmp = $"($p).tmp.(date now | format date '%s%f')"
    $cache | to json --indent 2 | save --force $tmp
    mv --force $tmp $p
}

def gh-api-get [api_path: string]: nothing -> record {
    let cache = (load-etag-cache)
    let cached_entry = ($cache | get -o $api_path)
    let cached_etag = if ($cached_entry != null) { ($cached_entry.etag? | default "") } else { "" }

    mut attempt = 0
    mut last_res = { exit_code: 1, stdout: "", stderr: "unattempted" }
    while $attempt < 2 {
        $attempt = ($attempt + 1)
        let args = if ($cached_etag | is-not-empty) {
            ["api", "--method", "GET", "--include", "-H", $"If-None-Match: ($cached_etag)", $api_path]
        } else {
            ["api", "--method", "GET", "--include", $api_path]
        }
        let res = (try {
            ^gh ...$args | complete
        } catch {|e|
            { exit_code: 1, stdout: "", stderr: ($e.msg? | default "gh invocation failed") }
        })
        $last_res = $res
        let combined_out = $"($res.stdout)\n($res.stderr)"
        if ($combined_out | str contains "304 Not Modified") and ($cached_entry != null) {
            return {
                ok: true
                status: "not_modified_etag"
                data: ($cached_entry.data? | default [])
                error: ""
            }
        }
        if $res.exit_code == 0 {
            let split_parts = ($res.stdout | split row "\r\n\r\n")
            let hdr_body = if ($split_parts | length) >= 2 {
                { headers: ($split_parts | get 0), body: ($split_parts | skip 1 | str join "\r\n\r\n") }
            } else {
                let lf_parts = ($res.stdout | split row "\n\n")
                if ($lf_parts | length) >= 2 {
                    { headers: ($lf_parts | get 0), body: ($lf_parts | skip 1 | str join "\n\n") }
                } else {
                    { headers: "", body: $res.stdout }
                }
            }
            let parsed = (try {
                $hdr_body.body | from json
            } catch {|e|
                return {
                    ok: false
                    status: "json_error"
                    data: null
                    error: ($e.msg? | default "invalid JSON from gh api")
                }
            })
            let etag_line = ($hdr_body.headers | lines | where {|l| ($l | str lowercase | str starts-with "etag:") } | get -o 0 | default "")
            if ($etag_line | is-not-empty) {
                let new_etag = ($etag_line | split row ":" | skip 1 | str join ":" | str trim)
                if ($new_etag | is-not-empty) {
                    let next_cache = ($cache | upsert $api_path { etag: $new_etag, data: $parsed })
                    try { save-etag-cache $next_cache } catch { }
                }
            }
            return {
                ok: true
                status: "ok"
                data: $parsed
                error: ""
            }
        }
        let is_transient = (($combined_out | str contains "TLS handshake timeout") or ($combined_out | str contains "i/o timeout") or ($combined_out | str contains "connection reset") or ($combined_out | str contains "EOF"))
        if $is_transient and ($attempt < 2) {
            sleep 1500ms
            continue
        }
        break
    }

    let combined = $"($last_res.stderr) ($last_res.stdout)"
    let status = if ($combined | str contains "HTTP 404") or ($combined | str contains '"status":"404"') or ($combined | str contains "Not Found") {
        "not_found"
    } else {
        "api_error"
    }
    {
        ok: false
        status: $status
        data: null
        error: ($last_res.stderr | str trim | str substring 0..<240)
    }
}

def sanitize-repo-for-id [repo: string]: nothing -> string {
    $repo | str trim | str lowercase | str replace --all "/" "-"
}

def sha12 [sha: string]: nothing -> string {
    let clean = ($sha | str trim | str lowercase)
    if ($clean | str length) >= 12 {
        $clean | str substring 0..<12
    } else if ($clean | is-not-empty) {
        $clean
    } else {
        "nosha0000000"
    }
}

def submit-signed-event [
    webhook_url: string
    secret_bytes: binary
    event_name: string
    delivery_id: string
    repo: string
    payload: record
]: nothing -> record {
    let raw_body = ($payload | to json --raw)
    let sig_hex = (hmac-sha256-hex $secret_bytes ($raw_body | into binary))
    let resp = (http-post-raw $webhook_url $raw_body {
        "X-GitHub-Event": $event_name
        "X-GitHub-Delivery": $delivery_id
        "X-Hub-Signature-256": $"sha256=($sig_hex)"
    })
    let webhook_status = ($resp.parsed.status? | default "")
    let ok = ($resp.transport_ok and ($resp.http_status == 200) and ($webhook_status in ["admitted", "duplicate"]))
    {
        delivery_id: $delivery_id
        repo: $repo
        event: $event_name
        http_status: $resp.http_status
        webhook_status: $webhook_status
        commit_index: ($resp.parsed.commit_index? | default 0)
        replicated_peers_ok: ($resp.parsed.replicated_peers_ok? | default 0)
        ok: $ok
        error: (if $ok { "" } else if ($resp.error | is-not-empty) { $resp.error } else { $"http=($resp.http_status) status=($webhook_status)" })
    }
}

# Poll active OnixResearch repositories read-only via `gh api` and submit HMAC-signed events to kiln2.
def "main poll" [
    --endpoint: string = $DEFAULT_ENDPOINT               # kiln2 HTTP endpoint
    --secret-path: string = $DEFAULT_WEBHOOK_SECRET_PATH # Path to webhook shared secret file
    --repos: string = ""                                 # Optional comma-separated owner/repo override
    --limit: int = $DEFAULT_LIMIT                        # Max open PRs / check runs per repo
    --json                                               # Emit structured JSON output
] {
    let base = (trim-slash $endpoint)
    let webhook_url = $"($base)/v1/forge/github/webhook"
    let receipt_path = (state-receipt-path)
    let observed_at = (date now | format date "%s" | into int)
    let bounded_limit = if $limit < 1 { 1 } else if $limit > 25 { 25 } else { $limit }

    if not ($secret_path | path exists) {
        let err_report = {
            schema: "kiln2.github-intake.v1"
            observed_at_secs: $observed_at
            nix_invocations: $NIX_INVOCATIONS
            sqlite_used: false
            secrets_echoed: 0
            hmac_engine: "nushell-rfc4231-sha256"
            ok: false
            endpoint: $base
            secret_path: $secret_path
            receipt_path: $receipt_path
            repos_source: "unpolled"
            summary: {
                repos_polled: 0
                repos_reachable_on_github: 0
                repos_not_found_on_github: 0
                repos_api_error: 0
                prs_observed: 0
                check_runs_observed: 0
                events_submitted: 0
                events_admitted: 0
                events_duplicate: 0
                events_failed: 0
            }
            intake_digest: (blake3-text $"missing-secret:($secret_path)")
            repos: []
            deliveries: []
            violations: [$"WEBHOOK_SECRET_MISSING: ($secret_path)"]
            non_claims: $INTAKE_NON_CLAIMS
        }
        write-receipt-atomic $receipt_path $err_report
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
            schema: "kiln2.github-intake.v1"
            observed_at_secs: $observed_at
            nix_invocations: $NIX_INVOCATIONS
            sqlite_used: false
            secrets_echoed: 0
            hmac_engine: "nushell-rfc4231-sha256"
            ok: false
            endpoint: $base
            secret_path: $secret_path
            receipt_path: $receipt_path
            repos_source: "unpolled"
            summary: {
                repos_polled: 0
                repos_reachable_on_github: 0
                repos_not_found_on_github: 0
                repos_api_error: 0
                prs_observed: 0
                check_runs_observed: 0
                events_submitted: 0
                events_admitted: 0
                events_duplicate: 0
                events_failed: 0
            }
            intake_digest: (blake3-text $"unreadable-secret:($secret_path)")
            repos: []
            deliveries: []
            violations: [$"WEBHOOK_SECRET_UNREADABLE_OR_EMPTY: ($secret_read.error)"]
            non_claims: $INTAKE_NON_CLAIMS
        }
        write-receipt-atomic $receipt_path $err_report
        print ($err_report | to json --indent 2)
        exit 1
    }

    let secret_bytes = ($secret_read.value | into binary)
    let target_meta = (resolve-target-repos $base $repos)
    let target_repos = $target_meta.repos

    mut repo_reports = []
    mut all_deliveries = []
    mut violations = []

    for item in $target_repos {
        let repo = $item.repo
        let default_branch = $item.default_branch
        let repo_id = (sanitize-repo-for-id $repo)

        let pr_resp = (gh-api-get $"repos/($repo)/pulls?state=open&per_page=($bounded_limit)")
        if not $pr_resp.ok {
            $repo_reports = ($repo_reports | append {
                repo: $repo
                default_branch: $default_branch
                github_status: $pr_resp.status
                open_prs: 0
                check_runs: 0
                events_submitted: 0
                events_admitted: 0
                events_duplicate: 0
                events_failed: 0
                error: $pr_resp.error
            })
            if $pr_resp.status == "api_error" {
                $violations = ($violations | append $"GH_API_ERROR: ($repo) ($pr_resp.error)")
            }
            continue
        }

        let prs = if (($pr_resp.data | describe) | str starts-with "list") or (($pr_resp.data | describe) | str starts-with "table") {
            $pr_resp.data | first $bounded_limit
        } else {
            []
        }

        mut repo_deliveries = []

        for pr in $prs {
            let pr_num = ($pr.number? | default 0 | into int)
            let pr_state = ($pr.state? | default "open" | into string)
            let head_sha = ($pr.head?.sha? | default "" | into string)
            let head_ref = ($pr.head?.ref? | default "" | into string)
            let base_ref = ($pr.base?.ref? | default $default_branch | into string)
            let delivery_id = $"gh-poll-($repo_id)-pr($pr_num)-(sha12 $head_sha)"
            let payload = {
                action: "synchronize"
                number: $pr_num
                repository: { full_name: $repo }
                pull_request: {
                    number: $pr_num
                    state: $pr_state
                    head: { sha: $head_sha, ref: $head_ref }
                    base: { ref: $base_ref }
                }
            }
            let d = (submit-signed-event $webhook_url $secret_bytes "pull_request" $delivery_id $repo $payload)
            $repo_deliveries = ($repo_deliveries | append $d)
            $all_deliveries = ($all_deliveries | append $d)
            if not $d.ok {
                $violations = ($violations | append $"WEBHOOK_SUBMIT_FAILED: ($delivery_id) ($d.error)")
            }
        }

        let cr_resp = (gh-api-get $"repos/($repo)/commits/($default_branch)/check-runs?per_page=($bounded_limit)")
        let check_runs = if $cr_resp.ok {
            let raw_cr = ($cr_resp.data.check_runs? | default [])
            if (($raw_cr | describe) | str starts-with "list") or (($raw_cr | describe) | str starts-with "table") {
                $raw_cr | first $bounded_limit
            } else {
                []
            }
        } else {
            []
        }

        for cr in $check_runs {
            let cr_id = ($cr.id? | default 0 | into int)
            let cr_name = ($cr.name? | default "check" | into string)
            let cr_status = ($cr.status? | default "completed" | into string)
            let cr_conclusion = ($cr.conclusion? | default "" | into string)
            let cr_sha = ($cr.head_sha? | default "" | into string)
            let action = if $cr_status == "completed" { "completed" } else if $cr_status == "in_progress" { "in_progress" } else { "created" }
            let delivery_id = $"gh-poll-($repo_id)-cr($cr_id)-(sha12 $cr_sha)"
            let payload = {
                action: $action
                repository: { full_name: $repo }
                check_run: {
                    id: $cr_id
                    name: $cr_name
                    status: $cr_status
                    conclusion: $cr_conclusion
                    head_sha: $cr_sha
                }
            }
            let d = (submit-signed-event $webhook_url $secret_bytes "check_run" $delivery_id $repo $payload)
            $repo_deliveries = ($repo_deliveries | append $d)
            $all_deliveries = ($all_deliveries | append $d)
            if not $d.ok {
                $violations = ($violations | append $"WEBHOOK_SUBMIT_FAILED: ($delivery_id) ($d.error)")
            }
        }

        let admitted_cnt = ($repo_deliveries | where webhook_status == "admitted" | length)
        let dup_cnt = ($repo_deliveries | where webhook_status == "duplicate" | length)
        let fail_cnt = ($repo_deliveries | where ok == false | length)

        $repo_reports = ($repo_reports | append {
            repo: $repo
            default_branch: $default_branch
            github_status: "ok"
            open_prs: ($prs | length)
            check_runs: ($check_runs | length)
            events_submitted: ($repo_deliveries | length)
            events_admitted: $admitted_cnt
            events_duplicate: $dup_cnt
            events_failed: $fail_cnt
            error: ""
        })
    }

    let reachable_cnt = ($repo_reports | where github_status == "ok" | length)
    let not_found_cnt = ($repo_reports | where github_status == "not_found" | length)
    let api_err_cnt = ($repo_reports | where github_status == "api_error" | length)
    let total_prs = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get open_prs | math sum }
    let total_crs = if ($repo_reports | is-empty) { 0 } else { $repo_reports | get check_runs | math sum }
    let total_submitted = ($all_deliveries | length)
    let total_admitted = ($all_deliveries | where webhook_status == "admitted" | length)
    let total_dup = ($all_deliveries | where webhook_status == "duplicate" | length)
    let total_failed = ($all_deliveries | where ok == false | length)

    if ($reachable_cnt == 0) and (($repo_reports | length) > 0) {
        $violations = ($violations | append "NO_GITHUB_REPOS_REACHABLE: zero target repos returned HTTP 200")
    }

    let canonical_payload = ({
        repos: ($repo_reports | each {|r| { repo: $r.repo, github_status: $r.github_status, open_prs: $r.open_prs, check_runs: $r.check_runs } })
        deliveries: ($all_deliveries | each {|d| { delivery_id: $d.delivery_id, event: $d.event, repo: $d.repo, ok: $d.ok } })
    } | to json --raw)
    let intake_digest = (blake3-text $canonical_payload)

    let report = {
        schema: "kiln2.github-intake.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        sqlite_used: false
        secrets_echoed: 0
        hmac_engine: "nushell-rfc4231-sha256"
        ok: ($violations | is-empty)
        endpoint: $base
        route: "/v1/forge/github/webhook"
        secret_path: $secret_path
        receipt_path: $receipt_path
        repos_source: $target_meta.source
        summary: {
            repos_polled: ($repo_reports | length)
            repos_reachable_on_github: $reachable_cnt
            repos_not_found_on_github: $not_found_cnt
            repos_api_error: $api_err_cnt
            prs_observed: $total_prs
            check_runs_observed: $total_crs
            events_submitted: $total_submitted
            events_admitted: $total_admitted
            events_duplicate: $total_dup
            events_failed: $total_failed
        }
        intake_digest: $intake_digest
        repos: $repo_reports
        deliveries: $all_deliveries
        violations: $violations
        non_claims: $INTAKE_NON_CLAIMS
    }

    write-receipt-atomic $receipt_path $report

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 GitHub Intake: ok=($report.ok) repos=($reachable_cnt)/($report.summary.repos_polled) prs=($total_prs) check_runs=($total_crs) admitted=($total_admitted) duplicate=($total_dup) failed=($total_failed) digest=($intake_digest)"
        print $"Receipt: ($receipt_path)"
    }

    if not $report.ok {
        exit 1
    }
}

# Autonomous GitHub Intake Poller CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_github_intake.nu poll [--endpoint http://127.0.0.1:8096] [--secret-path /etc/kiln2/github-webhook.secret] [--repos <csv>] [--limit 5] [--json]"
}
