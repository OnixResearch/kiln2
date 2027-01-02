#!/usr/bin/env nu
# Sovereign kiln2 Cockpit Change Request Review CLI.
#
# Replaces hosted pull-request CLIs with sovereign kiln2 Change Request review
# over Tailscale HTTPS (read-only) and local UDS SO_PEERCRED (fail-closed writes):
#   - list    : GET /v1/changes (graceful fallback to /v1/merge-verdicts + worker-completed.json)
#   - show    : GET /v1/cas/block/<hex> with fail-closed BLAKE3 proof-bundle verification
#   - repro   : GET /v1/cas/block/<hex>, verify BLAKE3, and emit a one-command local reproducer
#   - approve : POST /v1/changes/decide (decision: "approve_ban5") over UDS SO_PEERCRED
#   - reject  : POST /v1/changes/decide (decision: "reject") over UDS SO_PEERCRED
#
# Zero Python/POSIX, zero Nix invocations, zero static Bearer tokens,
# zero hardcoded user home paths, and mandatory non-empty non_claims.

const DEFAULT_ENDPOINT = "https://britton-desktop.bison-tailor.ts.net:8096"
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const NIX_INVOCATIONS = 0

const COCKPIT_CHANGES_NON_CLAIMS = [
    "listing or viewing sovereign kiln2 CAS delivery bundles verifies content-addressed BLAKE3 integrity and recorded gate receipts only; it does not re-execute test suites or prove production soak"
    "approve and reject decisions record Ban-5 operator steering over UDS SO_PEERCRED bound to expected_head_digest and never push or rewrite git history by themselves"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def worker-completed-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "worker-completed.json"
}

def resolve-kiln2-bin []: nothing -> string {
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) {
        return $home_bin
    }
    let from_path = (try { which kiln2 | get -o 0.path | default "" } catch { "" })
    if ($from_path | is-not-empty) and ($from_path | path exists) {
        return $from_path
    }
    error make { msg: "kiln2 binary not found in ~/.local/bin/kiln2 or PATH" }
    ""
}

def normalize-b3-digest [raw: string, label: string]: nothing -> record<hash: string, hex: string> {
    let trimmed = ($raw | str trim | str lowercase)
    let hex = if ($trimmed | str starts-with "b3:") {
        $trimmed | str substring 3..
    } else {
        $trimmed
    }
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid ($label): expected b3:<64-hex> or 64-hex BLAKE3 digest" }
    }
    {
        hash: $"b3:($hex)"
        hex: $hex
    }
}

def short-sha [val: string]: nothing -> string {
    let s = ($val | str trim)
    if ($s | str length) > 12 {
        $s | str substring 0..12
    } else {
        $s
    }
}

def short-digest [val: string]: nothing -> string {
    let s = ($val | str trim)
    if ($s | str length) > 19 {
        $s | str substring 0..19
    } else {
        $s
    }
}

def load-worker-history []: nothing -> list<record> {
    let p = (worker-completed-path)
    if not ($p | path exists) {
        return []
    }
    try {
        let doc = (open $p)
        $doc.history? | default []
    } catch {
        []
    }
}

def http-get-json-safe [url: string]: nothing -> record<status: int, ok: bool, body: any, error: string> {
    try {
        let resp = (http get --full --allow-errors --max-time 15sec --redirect-mode error $url)
        let st = ($resp.status | into int)
        {
            status: $st
            ok: ($st >= 200 and $st < 300)
            body: $resp.body
            error: ""
        }
    } catch {|e|
        {
            status: 0
            ok: false
            body: {}
            error: ($e.msg? | default "http request failed")
        }
    }
}

def normalize-live-change [c: record]: nothing -> record {
    let st = ($c.status? | default "open" | into string | str lowercase)
    {
        change_id: ($c.change_id? | default "" | into string)
        repo: ($c.repo? | default "" | into string)
        tier: ($c.tier? | default "" | into string)
        base_branch: ($c.base_branch? | default "main" | into string)
        status: $st
        admitted: ($st in ["open", "approved_ban5", "landed"])
        commit_sha: ($c.head_sha? | default "" | into string)
        head_digest: ($c.head_digest? | default "" | into string)
        route_kind: ($c.route_kind? | default "" | into string)
        gate_digest: ($c.gate_digest? | default "" | into string)
        cas_bundle_hash: ($c.cas_bundle_hash? | default "" | into string)
        decided_by: ($c.decided_by? | default null)
        decision_note: ($c.decision_note? | default null)
        updated_at_ms: ($c.updated_at_ms? | default 0 | into int)
    }
}

def merge-fallback-records [verdicts: list<record>, history: list<record>]: nothing -> list<record> {
    mut rows = []
    mut seen_ids = []

    for h in $history {
        let cid = ($h.slug? | default ($h.change_id? | default "") | into string)
        if ($cid | is-empty) { continue }
        let matched = ($verdicts | where {|v| ($v.change_id? | default "") == $cid } | get -o 0 | default null)
        let admitted = if $matched != null {
            $matched.admitted? | default false
        } else {
            true
        }
        let delivery_status = ($h.delivery_status? | default "landed_fast_forward" | into string | str lowercase)
        let st = if ($delivery_status | str starts-with "landed") {
            "landed"
        } else if ($delivery_status | str starts-with "staged") {
            "open"
        } else {
            $delivery_status
        }
        let gate_dig = if $matched != null {
            $matched.gate_digest? | default ($h.gate_digest? | default "")
        } else {
            $h.gate_digest? | default ""
        }
        $seen_ids = ($seen_ids | append $cid)
        $rows = ($rows | append {
            change_id: $cid
            repo: ($h.repo? | default "" | into string)
            tier: "lab-app"
            base_branch: "main"
            status: $st
            admitted: $admitted
            commit_sha: ($h.commit_sha? | default "" | into string)
            head_digest: ""
            route_kind: "auto_merge_ready"
            gate_digest: ($gate_dig | into string)
            cas_bundle_hash: ($h.delivery_cas_hash? | default "" | into string)
            decided_by: null
            decision_note: null
            updated_at_ms: (($h.completed_at_secs? | default 0 | into int) * 1000)
        })
    }

    for v in $verdicts {
        let cid = ($v.change_id? | default "" | into string)
        if ($cid | is-empty) or ($cid in $seen_ids) { continue }
        let admitted = ($v.admitted? | default false)
        $rows = ($rows | append {
            change_id: $cid
            repo: ""
            tier: ""
            base_branch: "main"
            status: (if $admitted { "admitted" } else { "rejected" })
            admitted: $admitted
            commit_sha: ""
            head_digest: ""
            route_kind: ""
            gate_digest: ($v.gate_digest? | default "" | into string)
            cas_bundle_hash: ""
            decided_by: null
            decision_note: null
            updated_at_ms: 0
        })
    }

    $rows
}

def submit-decision [
    decision: string
    change_id: string
    expected_head_digest: string
    operator: string
    note: string
    socket: string
    as_json: bool
]: nothing -> nothing {
    let cid = ($change_id | str trim)
    if ($cid | is-empty) {
        error make { msg: "--change-id must not be empty" }
    }
    let op = ($operator | str trim)
    if ($op | is-empty) {
        error make { msg: "--operator must not be empty" }
    }
    let norm = (normalize-b3-digest $expected_head_digest "expected-head-digest")
    let trimmed_note = ($note | str trim)
    if ($decision == "reject") and ($trimmed_note | is-empty) {
        error make { msg: "reject requires a non-empty --note explaining the decision" }
    }
    let sock = ($socket | str trim)
    if ($sock | is-empty) or (not ($sock | path exists)) {
        error make { msg: $"kiln2 UDS socket not found: ($sock)" }
    }
    let kiln2_bin = (resolve-kiln2-bin)

    let payload = {
        change_id: $cid
        decision: $decision
        operator_id: $op
        expected_head_digest: $norm.hash
        note: (if ($trimmed_note | is-not-empty) { $trimmed_note } else { null })
    }
    let raw_body = ($payload | to json --raw)
    let res = (^$kiln2_bin uds-req --socket $sock --method POST --path "/v1/changes/decide" --body $raw_body | complete)
    if $res.exit_code != 0 {
        let err_msg = ($res.stderr | str trim)
        if $as_json {
            print ({
                schema: "kiln2.cockpit-change-decide.v1"
                ok: false
                decision: $decision
                change_id: $cid
                expected_head_digest: $norm.hash
                operator_id: $op
                socket: $sock
                http_status: 0
                error: $err_msg
                nix_invocations: $NIX_INVOCATIONS
                non_claims: $COCKPIT_CHANGES_NON_CLAIMS
            } | to json --indent 2)
        } else {
            print -e $"POST /v1/changes/decide failed via UDS ($sock): ($err_msg)"
        }
        exit 1
    }

    let parsed = (try { $res.stdout | from json } catch { { status: 500, body: { error: "malformed uds-req output" } } })
    let status = ($parsed.status? | default 500 | into int)
    let body = ($parsed.body? | default {})
    let ok = ($status >= 200 and $status < 300)

    let report = {
        schema: "kiln2.cockpit-change-decide.v1"
        ok: $ok
        auth_transport: "uds_so_peercred"
        socket: $sock
        http_status: $status
        change_id: $cid
        decision: $decision
        operator_id: $op
        expected_head_digest: $norm.hash
        note: (if ($trimmed_note | is-not-empty) { $trimmed_note } else { null })
        response: $body
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $COCKPIT_CHANGES_NON_CLAIMS
    }

    if $as_json {
        print ($report | to json --indent 2)
    } else if $ok {
        let repl = ($body.replicated_peers_ok? | default 0)
        print $"OK decision=($decision) change_id=($cid) operator=($op) head=($norm.hash) replicated_peers_ok=($repl)"
    } else {
        let err_detail = ($body.error? | default ($body | to json --raw))
        print -e $"DENIED HTTP ($status) decision=($decision) change_id=($cid): ($err_detail)"
    }

    if not $ok {
        if $status == 409 {
            exit 2
        } else if ($status == 401) or ($status == 403) {
            exit 3
        } else {
            exit 1
        }
    }
}

# List sovereign kiln2 Change Requests (with pre-cutover fallback to /v1/merge-verdicts + worker history).
def "main list" [
    --endpoint: string = $DEFAULT_ENDPOINT # kiln2 HTTPS/HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let base = (trim-slash $endpoint)
    let live_url = $"($base)/v1/changes"
    let live = (http-get-json-safe $live_url)

    let live_changes = if $live.ok {
        try { $live.body.changes? | default null } catch { null }
    } else {
        null
    }

    mut source = "kiln2_v1_changes"
    mut rows = []
    mut state_digest = ""
    mut sequence = 0

    if $live.ok and ($live_changes != null) {
        $rows = ($live_changes | each {|c| normalize-live-change $c })
        $state_digest = ($live.body.state_digest? | default "" | into string)
        $sequence = ($live.body.sequence? | default 0 | into int)
    } else {
        $source = "fallback_merge_verdicts_and_worker_history"
        let mv_url = $"($base)/v1/merge-verdicts"
        let mv = (http-get-json-safe $mv_url)
        let verdicts = if $mv.ok {
            $mv.body.verdicts? | default []
        } else {
            []
        }
        $state_digest = if $mv.ok { $mv.body.state_digest? | default "" | into string } else { "" }
        let history = (load-worker-history)
        $rows = (merge-fallback-records $verdicts $history)
    }

    let open_count = ($rows | where {|r| $r.status == "open" } | length)
    let approved_count = ($rows | where {|r| $r.status == "approved_ban5" } | length)
    let landed_count = ($rows | where {|r| $r.status == "landed" } | length)
    let rejected_count = ($rows | where {|r| $r.status == "rejected" } | length)

    let report = {
        schema: "kiln2.cockpit-changes-list.v1"
        ok: true
        endpoint: $base
        source: $source
        v1_changes_http_status: $live.status
        sequence: $sequence
        state_digest: $state_digest
        count: ($rows | length)
        open_count: $open_count
        approved_count: $approved_count
        landed_count: $landed_count
        rejected_count: $rejected_count
        changes: $rows
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $COCKPIT_CHANGES_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 sovereign changes endpoint=($base) source=($source) total=($report.count) open=($open_count) approved=($approved_count) landed=($landed_count)"
        if ($rows | is-empty) {
            print "No sovereign changes recorded."
        } else {
            let table_rows = ($rows | each {|r|
                {
                    change_id: $r.change_id
                    repo: (if ($r.repo | is-not-empty) { $r.repo } else { "-" })
                    status: $r.status
                    admitted: $r.admitted
                    commit: (if ($r.commit_sha | is-not-empty) { short-sha $r.commit_sha } else { "-" })
                    cas_hash: (if ($r.cas_bundle_hash | is-not-empty) { short-digest $r.cas_bundle_hash } else { "-" })
                    gate_digest: (if ($r.gate_digest | is-not-empty) { short-digest $r.gate_digest } else { "-" })
                }
            })
            print ($table_rows | table --index false)
        }
    }
}

# Show and cryptographically verify a sovereign kiln2.change-delivery.v1 proof bundle from CAS.
def "main show" [
    --cas-hash: string                     # Content-addressed BLAKE3 hash b3:<64-hex> or <64-hex>
    --endpoint: string = $DEFAULT_ENDPOINT # kiln2 HTTPS/HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let norm = (normalize-b3-digest $cas_hash "cas-hash")
    let base = (trim-slash $endpoint)
    let cas_url = $"($base)/v1/cas/block/($norm.hex)"

    let resp = (http get --full --raw --allow-errors --max-time 15sec --redirect-mode error $cas_url)
    let status = ($resp.status | into int)
    if $status != 200 {
        let err_report = {
            schema: "kiln2.cockpit-change-show.v1"
            ok: false
            endpoint: $base
            cas_hash: $norm.hash
            cas_hex: $norm.hex
            cas_url: $cas_url
            http_status: $status
            cas_verified: false
            error: $"CAS block fetch failed with HTTP ($status)"
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $COCKPIT_CHANGES_NON_CLAIMS
        }
        if $json {
            print ($err_report | to json --indent 2)
        } else {
            print -e $"ERROR: CAS block ($norm.hash) fetch failed at ($cas_url) with HTTP ($status)"
        }
        exit 1
    }

    let raw_body = $resp.body
    let body_type = ($raw_body | describe)
    let byte_len = if $body_type == "binary" {
        $raw_body | bytes length
    } else {
        $raw_body | str length
    }
    let computed_hex = ($raw_body | ^b3sum --no-names | str trim | str lowercase)
    if $computed_hex != $norm.hex {
        error make { msg: $"fail-closed CAS integrity mismatch: expected ($norm.hex), got ($computed_hex)" }
    }

    let json_text = if $body_type == "binary" {
        $raw_body | decode utf-8
    } else {
        $raw_body | into string
    }
    let bundle = ($json_text | from json)
    let bundle_schema = ($bundle.schema? | default "" | into string)

    let report = {
        schema: "kiln2.cockpit-change-show.v1"
        ok: true
        endpoint: $base
        cas_hash: $norm.hash
        cas_hex: $norm.hex
        cas_url: $cas_url
        http_status: $status
        cas_verified: true
        bytes: $byte_len
        bundle_schema: $bundle_schema
        bundle: $bundle
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $COCKPIT_CHANGES_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        let changed = ($bundle.changed_files? | default [])
        let tests = ($bundle.test_summary? | default [])
        print $"Sovereign Change Proof Bundle: ($norm.hash)"
        print $"  CAS URL      : ($cas_url)"
        print $"  CAS Verified : true | bytes=($byte_len) | schema=($bundle_schema)"
        print $"  Repo / Tier  : ($bundle.repo? | default '-') | ($bundle.tier? | default '-')"
        print $"  Change ID    : ($bundle.change_id? | default '-')"
        print $"  Status       : ($bundle.delivery_status? | default '-') | github_pr_used=($bundle.github_pr_used? | default false)"
        print $"  Commit SHA   : ($bundle.commit_sha? | default '-')"
        print $"  Commit B3    : ($bundle.commit_digest? | default '-')"
        print $"  Dispatch     : ($bundle.rust_dispatch_route? | default '-') | ($bundle.rust_dispatch_digest? | default '-')"
        print $"  Placement    : ($bundle.placement_host? | default '-') | ($bundle.placement_digest? | default '-')"
        print $"  Merge Gate   : ($bundle.merge_verdict_gate_digest? | default '-') | replicated_peers_ok=($bundle.merge_verdict_replicated_peers_ok? | default 0)"
        print $"  Test Digest  : ($bundle.test_digest? | default '-')"
        print $"  Clippy Digest: ($bundle.clippy_digest? | default '-')"
        print $"  Changed Files: ($changed | length)"
        for f in $changed {
            print $"    - ($f)"
        }
        if ($tests | is-not-empty) {
            print $"  Test Suites  : ($tests | length)"
        }
    }
}

def verify-cas-subref [base: string, raw_hash: string]: nothing -> record<present: bool, hash: string, verified: bool, error: string> {
    let trimmed = ($raw_hash | str trim | str lowercase)
    if ($trimmed | is-empty) {
        return { present: false, hash: "", verified: false, error: "" }
    }
    if not ($trimmed =~ '^b3:[0-9a-f]{64}$') {
        return { present: true, hash: $trimmed, verified: false, error: "invalid_b3_digest_format" }
    }
    let hex = ($trimmed | str substring 3..)
    let url = $"($base)/v1/cas/block/($hex)"
    let resp = (try {
        http get --full --raw --allow-errors --max-time 15sec --redirect-mode error $url
    } catch {|e|
        return { present: true, hash: $trimmed, verified: false, error: ($e.msg? | default "cas_fetch_failed") }
    })
    let st = ($resp.status | into int)
    if $st != 200 {
        return { present: true, hash: $trimmed, verified: false, error: $"http_($st)" }
    }
    let computed_hex = ($resp.body | ^b3sum --no-names | str trim | str lowercase)
    if $computed_hex != $hex {
        return { present: true, hash: $trimmed, verified: false, error: $"blake3_mismatch_got_($computed_hex)" }
    }
    { present: true, hash: $trimmed, verified: true, error: "" }
}

# Fetch a sovereign CAS delivery bundle, verify BLAKE3 integrity, and emit a one-command local reproducer.
def "main repro" [
    --cas-hash: string                     # Content-addressed BLAKE3 hash b3:<64-hex> or <64-hex>
    --endpoint: string = $DEFAULT_ENDPOINT # kiln2 HTTPS/HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let norm = (normalize-b3-digest $cas_hash "cas-hash")
    let base = (trim-slash $endpoint)
    let cas_url = $"($base)/v1/cas/block/($norm.hex)"

    let resp = (http get --full --raw --allow-errors --max-time 15sec --redirect-mode error $cas_url)
    let status = ($resp.status | into int)
    if $status != 200 {
        let err_report = {
            schema: "kiln2.cockpit-change-repro.v1"
            ok: false
            endpoint: $base
            cas_hash: $norm.hash
            cas_hex: $norm.hex
            cas_url: $cas_url
            http_status: $status
            cas_verified: false
            error: $"CAS block fetch failed with HTTP ($status)"
            nix_invocations: $NIX_INVOCATIONS
            github_pr_used: false
            non_claims: $COCKPIT_CHANGES_NON_CLAIMS
        }
        if $json {
            print ($err_report | to json --indent 2)
        } else {
            print -e $"ERROR: CAS block ($norm.hash) fetch failed at ($cas_url) with HTTP ($status)"
        }
        exit 1
    }

    let raw_body = $resp.body
    let body_type = ($raw_body | describe)
    let byte_len = if $body_type == "binary" {
        $raw_body | bytes length
    } else {
        $raw_body | str length
    }
    let computed_hex = ($raw_body | ^b3sum --no-names | str trim | str lowercase)
    if $computed_hex != $norm.hex {
        error make { msg: $"fail-closed CAS integrity mismatch: expected ($norm.hex), got ($computed_hex)" }
    }

    let json_text = if $body_type == "binary" {
        $raw_body | decode utf-8
    } else {
        $raw_body | into string
    }
    let bundle = ($json_text | from json)
    let bundle_schema = ($bundle.schema? | default "" | into string)
    let repo = ($bundle.repo? | default "" | into string)
    let slug = ($bundle.change_id? | default ($bundle.slug? | default "") | into string)
    let base_branch = ($bundle.base_branch? | default "main" | into string)
    let head_sha = ($bundle.commit_sha? | default ($bundle.head_sha? | default "") | into string | str trim)
    if ($head_sha | is-empty) {
        error make { msg: $"CAS bundle ($norm.hash) is missing commit_sha/head_sha; cannot synthesize reproducer" }
    }
    if not ($head_sha =~ '^[0-9a-fA-F]{7,64}$') {
        error make { msg: $"CAS bundle ($norm.hash) has invalid commit_sha format: ($head_sha)" }
    }
    let commit_digest = ($bundle.commit_digest? | default "" | into string)
    let changed_files = ($bundle.changed_files? | default [])
    let test_receipt_digest = ($bundle.test_digest? | default ($bundle.test_receipt_digest? | default "") | into string)
    let clippy_receipt_digest = ($bundle.clippy_digest? | default "" | into string)
    let merge_verdict_gate_digest = ($bundle.merge_verdict_gate_digest? | default "" | into string)
    let delivery_status = ($bundle.delivery_status? | default "" | into string)
    let telemetry_cas_b3 = ($bundle.telemetry_cas_b3? | default "" | into string | str trim)
    let release_manifest_cas_b3 = ($bundle.release_manifest_cas_b3? | default "" | into string | str trim)
    let workspace_tree_b3 = ($bundle.workspace_tree_b3? | default "" | into string | str trim)
    let rustc_store_path = ($bundle.rustc_store_path? | default "" | into string | str trim)

    let telemetry_check = (verify-cas-subref $base $telemetry_cas_b3)
    let release_manifest_check = (verify-cas-subref $base $release_manifest_cas_b3)
    let telemetry_ok = (if $telemetry_check.present { $telemetry_check.verified } else { true })
    let release_manifest_ok = (if $release_manifest_check.present { $release_manifest_check.verified } else { true })
    let ca_closure = {
        bundle_cas_verified: true
        telemetry_cas_b3: $telemetry_check.hash
        telemetry_cas_verified: $telemetry_check.verified
        release_manifest_cas_b3: $release_manifest_check.hash
        release_manifest_cas_verified: $release_manifest_check.verified
        workspace_tree_b3: $workspace_tree_b3
        rustc_store_path: $rustc_store_path
        ca_closure_verified: ($telemetry_ok and $release_manifest_ok)
    }

    let target_dir = $"/tmp/kiln2-repro-(short-sha $head_sha)"
    let repro_steps = [
        $"git checkout ($head_sha)"
        $"CARGO_TARGET_DIR=($target_dir) cargo test"
        $"CARGO_TARGET_DIR=($target_dir) cargo clippy --workspace --lib --bins -- -D warnings"
    ]
    let repro_command = ($repro_steps | str join " && ")

    let report = {
        schema: "kiln2.cockpit-change-repro.v1"
        ok: true
        endpoint: $base
        cas_hash: $norm.hash
        cas_hex: $norm.hex
        cas_url: $cas_url
        http_status: $status
        cas_verified: true
        ca_closure: $ca_closure
        bytes: $byte_len
        bundle_schema: $bundle_schema
        repo: $repo
        slug: $slug
        change_id: $slug
        base_branch: $base_branch
        delivery_status: $delivery_status
        head_sha: $head_sha
        commit_digest: $commit_digest
        changed_files: $changed_files
        changed_files_count: ($changed_files | length)
        test_receipt_digest: $test_receipt_digest
        clippy_receipt_digest: $clippy_receipt_digest
        merge_verdict_gate_digest: $merge_verdict_gate_digest
        target_dir: $target_dir
        repro_command: $repro_command
        repro_steps: $repro_steps
        nix_invocations: $NIX_INVOCATIONS
        github_pr_used: false
        non_claims: $COCKPIT_CHANGES_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"Sovereign CAS Reproducer: ($norm.hash)"
        print $"  CAS Verified  : true | bytes=($byte_len) | schema=($bundle_schema)"
        print $"  CA Closure    : verified=($ca_closure.ca_closure_verified) | telemetry=($ca_closure.telemetry_cas_verified) | release_manifest=($ca_closure.release_manifest_cas_verified)"
        print $"  Repo / Slug   : ($repo) | ($slug)"
        print $"  Head SHA      : ($head_sha) [base=($base_branch)]"
        print $"  Test Receipt  : ($test_receipt_digest)"
        print $"  Clippy Digest : ($clippy_receipt_digest)"
        print $"  Changed Files : ($changed_files | length)"
        for f in $changed_files {
            print $"    - ($f)"
        }
        print $"  Repro Command :"
        print $"    ($repro_command)"
    }
}

# Record a Ban-5 operator approval for a sovereign Change Request over UDS SO_PEERCRED.
def "main approve" [
    --change-id: string                 # Sovereign Change Request ID
    --expected-head-digest: string      # Expected commit/head BLAKE3 digest b3:<64-hex>
    --operator: string                  # Approving operator identifier
    --note: string = ""                 # Optional approval note
    --socket: string = $DEFAULT_SOCKET  # Local kiln2 UDS socket for SO_PEERCRED auth
    --json                              # Emit structured JSON output
] {
    submit-decision "approve_ban5" $change_id $expected_head_digest $operator $note $socket $json
}

# Record an operator rejection for a sovereign Change Request over UDS SO_PEERCRED.
def "main reject" [
    --change-id: string                 # Sovereign Change Request ID
    --expected-head-digest: string      # Expected commit/head BLAKE3 digest b3:<64-hex>
    --operator: string                  # Rejecting operator identifier
    --note: string                      # Required rejection reason
    --socket: string = $DEFAULT_SOCKET  # Local kiln2 UDS socket for SO_PEERCRED auth
    --json                              # Emit structured JSON output
] {
    submit-decision "reject" $change_id $expected_head_digest $operator $note $socket $json
}

const PROOF_CARD_SCHEMA = "kiln2.cockpit-change-proof-card.v1"
const DEFAULT_PROOF_CARD_ENDPOINT = "http://127.0.0.1:8096"

# Fetch a CAS delivery bundle over HTTP and verify its BLAKE3 digest fail-closed (never throws).
def fetch-verified-bundle [base: string, raw_hash: string]: nothing -> record {
    let trimmed = ($raw_hash | str trim | str lowercase)
    if ($trimmed | is-empty) {
        return { present: false, verified: false, hash: "", bytes: 0, bundle: null, error: "change has no cas_bundle_hash" }
    }
    if not ($trimmed =~ '^b3:[0-9a-f]{64}$') {
        return { present: true, verified: false, hash: $trimmed, bytes: 0, bundle: null, error: "invalid_b3_digest_format" }
    }
    let hex = ($trimmed | str substring 3..)
    let resp = (try {
        http get --full --raw --allow-errors --max-time 15sec --redirect-mode error $"($base)/v1/cas/block/($hex)"
    } catch {|e|
        return { present: true, verified: false, hash: $trimmed, bytes: 0, bundle: null, error: ($e.msg? | default "cas_fetch_failed") }
    })
    let st = ($resp.status | into int)
    if $st != 200 {
        return { present: true, verified: false, hash: $trimmed, bytes: 0, bundle: null, error: $"cas_block_http_($st)" }
    }
    let raw_body = $resp.body
    let computed_hex = ($raw_body | ^b3sum --no-names | str trim | str lowercase)
    if $computed_hex != $hex {
        return { present: true, verified: false, hash: $trimmed, bytes: 0, bundle: null, error: $"blake3_mismatch_got_($computed_hex)" }
    }
    let byte_len = if ($raw_body | describe) == "binary" { $raw_body | bytes length } else { $raw_body | str length }
    let text = if ($raw_body | describe) == "binary" { $raw_body | decode utf-8 } else { $raw_body | into string }
    let bundle = (try { $text | from json } catch { null })
    if $bundle == null {
        return { present: true, verified: false, hash: $trimmed, bytes: $byte_len, bundle: null, error: "bundle_not_valid_json" }
    }
    { present: true, verified: true, hash: $trimmed, bytes: $byte_len, bundle: $bundle, error: "" }
}

# Derive a compact proof summary from the delivery bundle's recorded test_summary lines.
def derive-proof-card [bundle: record]: nothing -> record {
    let raw_ts = ($bundle.test_summary? | default [])
    let ts_desc = ($raw_ts | describe)
    let lines = if ($ts_desc =~ "^list") {
        ($raw_ts | each {|l| if (($l | describe) == "string") { $l } else { $l | to json --raw } })
    } else if $ts_desc == "string" {
        ($raw_ts | lines)
    } else {
        []
    }
    let parsed = ($lines | each {|l| $l | parse --regex 'test result: (?<res>\w+)\. (?<passed>\d+) passed; (?<failed>\d+) failed' | get -o 0 } | compact)
    let parsed_passed = if ($parsed | is-empty) { 0 } else { $parsed | each {|p| $p.passed | into int } | math sum }
    let parsed_failed = if ($parsed | is-empty) { 0 } else { $parsed | each {|p| $p.failed | into int } | math sum }
    let ts_rec_passed = if ($ts_desc =~ "^record") { ($raw_ts.passed? | default ($raw_ts.tests_passed? | default 0) | into int) } else { 0 }
    let ts_rec_failed = if ($ts_desc =~ "^record") { ($raw_ts.failed? | default ($raw_ts.tests_failed? | default 0) | into int) } else { 0 }
    let fallback_passed = if $ts_rec_passed > 0 { $ts_rec_passed } else { ($bundle.tests_passed? | default ($bundle.verification?.tests_passed? | default 0) | into int) }
    let fallback_failed = if $ts_rec_failed > 0 { $ts_rec_failed } else { ($bundle.tests_failed? | default ($bundle.verification?.tests_failed? | default 0) | into int) }
    let tests_passed = if ($parsed | is-not-empty) { $parsed_passed } else { $fallback_passed }
    let tests_failed = if ($parsed | is-not-empty) { $parsed_failed } else { $fallback_failed }
    let all_ok = if ($parsed | is-not-empty) {
        ($parsed | where res != "ok" | is-empty)
    } else {
        ($tests_passed > 0) and ($tests_failed == 0)
    }
    {
        test_suites: ($parsed | length)
        tests_passed: $tests_passed
        tests_failed: $tests_failed
        all_suites_ok: $all_ok
        test_digest: ($bundle.test_digest? | default ($bundle.test_receipt_digest? | default "") | into string)
        clippy_digest: ($bundle.clippy_digest? | default "" | into string)
        rust_dispatch_route: ($bundle.rust_dispatch_route? | default "" | into string)
        placement_host: ($bundle.placement_host? | default "" | into string)
        placement_digest: ($bundle.placement_digest? | default "" | into string)
    }
}

def resolve-tool-bin [name: string]: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let home_bin = if ($home | is-not-empty) { $home | path join ".local" "bin" $name } else { "" }
    if ($home_bin | is-not-empty) and ($home_bin | path exists) {
        return $home_bin
    }
    try { which $name | get -o 0.path | default "" } catch { "" }
}

def probe-triad-env []: nothing -> record {
    let octet_bin = (resolve-tool-bin "cargo-octet")
    let vein_bin = (resolve-tool-bin "vein")
    let valence_bin = (resolve-tool-bin "valence")
    let mneme_bin = (resolve-tool-bin "mneme")
    let home = ($env.HOME? | default "" | str trim)
    mut mneme_ws = ""
    if ($home | is-not-empty) {
        let share_root = ($home | path join ".local" "share" "mneme")
        if ($share_root | path exists) {
            let host = (try { sys host | get hostname | str trim } catch { "" })
            let host_ws = if ($host | is-not-empty) { $share_root | path join $host } else { "" }
            if ($host_ws | is-not-empty) and ($host_ws | path exists) {
                $mneme_ws = $host_ws
            } else {
                $mneme_ws = (try { ls $share_root | where type == "dir" | get -o 0.name | default "" } catch { "" })
            }
        }
    }
    let mneme_status = if ($mneme_bin | is-empty) {
        "unavailable"
    } else if ($mneme_ws | is-not-empty) {
        "ready"
    } else {
        "available_no_workspace"
    }
    {
        octet_bin: $octet_bin
        vein_bin: $vein_bin
        valence_bin: $valence_bin
        mneme_bin: $mneme_bin
        mneme_workspace: $mneme_ws
        mneme_status: $mneme_status
    }
}

def is-test-path-card [path: string]: nothing -> bool {
    let segs = ($path | split row "/")
    let name = ($segs | last)
    (
        ($segs | any {|s| $s in ["tests" "benches" "testdata" "fixtures"] })
        or ($name | str ends-with "_test.rs")
        or ($name | str ends-with "_tests.rs")
        or ($name == "tests.rs")
    )
}

def classify-blast-radius [changed_files: list<string>]: nothing -> string {
    if ($changed_files | is-empty) {
        return "none"
    }
    let ranked = ($changed_files | each {|raw|
        let p = ($raw | into string | str trim)
        if ($p | str starts-with "crates/kiln-domain/") or ($p =~ '^crates/[^/]+-(domain|core)/') {
            { blast_class: "high_authority_core", rank: 4 }
        } else if ($p | str starts-with "crates/kiln-cli/") or ($p | str starts-with "crates/kiln-forge-") {
            { blast_class: "control_plane_shell", rank: 3 }
        } else if ($p | str starts-with "crates/kiln-aspen-actors/") or ($p | str starts-with "crates/kiln-lattice-compiler/") or ($p | str starts-with "crates/kiln-projections/") {
            { blast_class: "pure_core_engine", rank: 3 }
        } else if ($p | str starts-with "workflows/") {
            { blast_class: "lattice_dag", rank: 2 }
        } else if ($p | str starts-with "scripts/") {
            { blast_class: "operator_adapter", rank: 2 }
        } else if ($p | str starts-with ".cairn/") or ($p | str starts-with "contracts/") or ($p | str starts-with "deploy/") or ($p in ["Cargo.toml" "Cargo.lock" "dylint.toml" "deny.toml" "aspen.ncl" "mantle.ncl" "mantle.devshell.ncl"]) {
            { blast_class: "governance_config", rank: 2 }
        } else if ($p | str starts-with "crates/kiln-conformance/") or ($p | str starts-with "tests/") or ($p | str starts-with "verification/") or ($p | str starts-with "checks/") {
            { blast_class: "conformance_verification", rank: 1 }
        } else if ($p | str starts-with "crates/") {
            { blast_class: "workspace_crate", rank: 2 }
        } else if ($p | str starts-with "docs/") or ($p | str starts-with "evidence/") or ($p | str ends-with ".md") {
            { blast_class: "docs_evidence", rank: 0 }
        } else {
            { blast_class: "other", rank: 1 }
        }
    })
    $ranked | sort-by rank --reverse | first | get blast_class
}

def summarize-triad-receipt [triad: record, source: string, receipt_hash: string, changed_files: list<string>]: nothing -> record {
    let oc = ($triad.octet? | default {})
    let vn = ($triad.vein? | default {})
    let vl = ($triad.valence? | default {})
    let mn = ($triad.mneme? | default {})
    let mn_avail = ($mn.mneme_available? | default false)
    let mn_ws = ($mn.workspace_present? | default false)
    let mn_ok = ($mn.ok? | default false)
    let mn_status = if ($triad.triad_verdict? | default "" | into string) == "skipped" {
        "skipped"
    } else if (not $mn_avail) {
        "unavailable"
    } else if (not $mn_ok) {
        "degraded"
    } else if $mn_ws {
        "ready"
    } else {
        "available_no_workspace"
    }
    let oc_errors = if ($oc.error_count? | default null) != null {
        ($oc.error_count | into int)
    } else if (($triad.triad_verdict? | default "" | into string | str lowercase) == "pass") {
        0
    } else {
        ($oc.finding_count? | default 0 | into int)
    }
    let blast = ($vl.highest_blast_radius? | default (classify-blast-radius $changed_files) | into string)
    {
        source: $source
        critic_cas_hash: $receipt_hash
        octet_findings: ($oc.finding_count? | default 0 | into int)
        octet_errors: $oc_errors
        octet_rules: ($oc.rules? | default [])
        vein_seams: ($vn.seams_count? | default 0 | into int)
        valence_blast_radius: $blast
        mneme_status: $mn_status
        triad_verdict: ($triad.triad_verdict? | default "fail" | into string | str lowercase)
    }
}

def resolve-semantic-triad [
    base: string
    bundle: record
    critic: any
    repo: string
    commit_sha: string
    changed_files: list<string>
    env_probe: record
    run_vein_fallback: bool
]: nothing -> record {
    let bundle_triad = ($bundle.semantic_triad? | default null)
    if $bundle_triad != null {
        return (summarize-triad-receipt $bundle_triad "bundle" "" $changed_files)
    }
    let critic_is_rec = (($critic != null) and (($critic | describe) =~ "^record"))
    let critic_cas = if $critic_is_rec {
        ($critic.critic_cas_hash? | default ($bundle.critic_cas_hash? | default "") | into string | str trim)
    } else {
        ($bundle.critic_cas_hash? | default "" | into string | str trim)
    }
    if $critic_is_rec {
        let embedded = ($critic.semantic_triad? | default null)
        if $embedded != null {
            return (summarize-triad-receipt $embedded "bundle_critic_verdict" $critic_cas $changed_files)
        }
    }
    if ($critic_cas | is-not-empty) {
        let fetched_critic = (fetch-verified-bundle $base $critic_cas)
        if $fetched_critic.verified and (($fetched_critic.bundle.semantic_triad? | default null) != null) {
            return (summarize-triad-receipt $fetched_critic.bundle.semantic_triad "critic_cas_receipt" $fetched_critic.hash $changed_files)
        }
    }

    let blast = (classify-blast-radius $changed_files)
    let home = ($env.HOME? | default "" | str trim)
    let repo_short = ($repo | split row "/" | last)
    let cand_full = if ($home | is-not-empty) and ($repo | is-not-empty) { $home | path join "git" $repo } else { "" }
    let cand_short = if ($home | is-not-empty) and ($repo_short | is-not-empty) { $home | path join "git" $repo_short } else { "" }
    let local_repo = if ($cand_full | is-not-empty) and ($cand_full | path exists) {
        $cand_full
    } else if ($cand_short | is-not-empty) and ($cand_short | path exists) {
        $cand_short
    } else {
        ""
    }
    let repo_exists = ($local_repo | is-not-empty) and ($local_repo | path exists)
    let commit_present = if $repo_exists and ($commit_sha | is-not-empty) {
        let chk = (try { ^git -C $local_repo cat-file -e $"($commit_sha)^{commit}" | complete } catch { { exit_code: 1 } })
        $chk.exit_code == 0
    } else {
        false
    }

    mut octet_findings: any = null
    mut octet_errors: any = null
    mut octet_rules = []
    mut octet_scanned = false
    if ($env_probe.octet_bin | is-not-empty) and $commit_present {
        let eligible = ($changed_files | each {|f| $f | into string } | where {|f|
            (not (is-test-path-card $f)) and (($f | str ends-with ".rs") or ($f | str ends-with ".ncl") or ($f | str ends-with ".nssa"))
        })
        mut count = 0
        mut err_count = 0
        mut scan_ok = true
        for f in $eligible {
            let shown = (try { ^git -C $local_repo show $"($commit_sha):($f)" | complete } catch { { exit_code: 1, stdout: "" } })
            if $shown.exit_code != 0 { continue }
            let res = (try {
                do { cd $local_repo; $shown.stdout | ^$env_probe.octet_bin guard --stdin $f --output-format json | complete }
            } catch {
                { exit_code: 127, stdout: "" }
            })
            let doc = (try { $res.stdout | str trim | from json } catch { null })
            if $doc == null {
                $scan_ok = false
                break
            }
            $count = ($count + ($doc.finding_count? | default 0 | into int))
            for item in ($doc.findings? | default []) {
                let sev = ($item.severity? | default "error" | into string | str lowercase)
                if $sev != "warning" and $sev != "warn" and $sev != "info" {
                    $err_count = ($err_count + 1)
                }
                let rid = ($item.rule_id? | default "unknown" | into string)
                if not ($rid in $octet_rules) {
                    $octet_rules = ($octet_rules | append $rid)
                }
            }
        }
        if $scan_ok {
            $octet_findings = $count
            $octet_errors = $err_count
            $octet_scanned = true
        }
    }

    mut vein_seams: any = null
    if $run_vein_fallback and ($env_probe.vein_bin | is-not-empty) and $repo_exists {
        let vres = (try { ^$env_probe.vein_bin --json --max-matches 100 $local_repo | complete } catch { { exit_code: 127, stdout: "" } })
        let vdoc = (try { $vres.stdout | str trim | from json } catch { null })
        if $vres.exit_code == 0 and $vdoc != null {
            $vein_seams = ($vdoc.matches? | default [] | length)
        }
    }

    let verdict = if $octet_scanned and (($octet_errors | default 0) > 0) {
        "fail"
    } else if $octet_scanned {
        "pass"
    } else {
        "unverified"
    }

    {
        source: "fast_local_summary"
        critic_cas_hash: ""
        octet_findings: $octet_findings
        octet_errors: $octet_errors
        octet_rules: $octet_rules
        vein_seams: $vein_seams
        valence_blast_radius: $blast
        mneme_status: $env_probe.mneme_status
        triad_verdict: $verdict
    }
}

def build-proof-card [base: string, c: record, env_probe: record, run_vein_fallback: bool]: nothing -> record {
    let fetched = (fetch-verified-bundle $base ($c.cas_bundle_hash? | default "" | into string))
    let bundle = if $fetched.verified { $fetched.bundle } else { {} }
    let status = ($c.status? | default "" | into string | str lowercase)
    let head_digest = ($c.head_digest? | default "" | into string)
    let bundle_commit_digest = ($bundle.commit_digest? | default ($bundle.head_digest? | default "") | into string)
    let bundle_commit_sha = ($bundle.commit_sha? | default ($bundle.head_sha? | default "") | into string)
    let record_sha = ($c.head_sha? | default "" | into string)
    let effective_sha = if ($bundle_commit_sha | is-not-empty) { $bundle_commit_sha } else { $record_sha }
    let repo = ($c.repo? | default ($bundle.repo? | default "") | into string)
    let changed_files = ($bundle.changed_files? | default ($c.changed_files? | default []))
    let head_bound = ($fetched.verified and ($head_digest | is-not-empty) and ($head_digest == $bundle_commit_digest) and (($record_sha | is-empty) or ($record_sha == $bundle_commit_sha)))
    let gate_digest = ($c.gate_digest? | default ($bundle.merge_verdict_gate_digest? | default ($bundle.gate_digest? | default "")) | into string)
    let critic = ($bundle.critic_verdict? | default ($bundle.critic? | default null))
    let critic_verdict_str = if $critic == null {
        ""
    } else if (($critic | describe) =~ "^record") {
        ($critic.verdict? | default "pass" | into string | str lowercase)
    } else {
        ($critic | into string | str lowercase)
    }
    let critic_blocks = ($critic != null) and ($critic_verdict_str in ["reject" "fail"])
    let semantic_triad = (resolve-semantic-triad $base $bundle $critic $repo $effective_sha $changed_files $env_probe $run_vein_fallback)
    let triad_verdict = ($semantic_triad.triad_verdict? | default "unverified" | into string | str lowercase)
    let octet_err_cnt = ($semantic_triad.octet_errors? | default ($semantic_triad.octet_findings? | default 0) | into int)
    let triad_blocks = ($triad_verdict == "fail") or ($octet_err_cnt > 0)
    let approvable = ($status == "open") and $head_bound and (not $critic_blocks) and (not $triad_blocks)
    let change_id = ($c.change_id? | default "" | into string)
    let approve_command = if $approvable {
        $"nu scripts/kiln2_cockpit_changes.nu approve --change-id ($change_id) --expected-head-digest ($head_digest) --operator <OPERATOR> --note \"<why>\""
    } else {
        null
    }
    let blocked_reason = if $approvable {
        ""
    } else if $status != "open" {
        $"status is ($status), not open; nothing to approve"
    } else if not $fetched.verified {
        $"CAS bundle not verified: ($fetched.error)"
    } else if not $head_bound {
        "change head_digest/head_sha does not match the verified bundle commit_digest/commit_sha"
    } else if $critic_blocks {
        "attached critic verdict is reject"
    } else {
        let of = ($semantic_triad.octet_findings? | default 0)
        $"semantic triad verdict is ($triad_verdict) [octet_findings=($of)]"
    }
    {
        schema: $PROOF_CARD_SCHEMA
        ok: $fetched.verified
        change_id: $change_id
        repo: $repo
        tier: ($c.tier? | default "" | into string)
        status: $status
        route_kind: ($c.route_kind? | default "" | into string)
        commit_sha: $effective_sha
        commit_digest: $bundle_commit_digest
        expected_head_digest: $head_digest
        head_digest_bound_to_bundle: $head_bound
        gate_digest: $gate_digest
        cas_bundle_hash: $fetched.hash
        cas_verified: $fetched.verified
        cas_error: $fetched.error
        bundle_bytes: $fetched.bytes
        delivery_status: ($bundle.delivery_status? | default "" | into string)
        changed_files: $changed_files
        proof_card: ($bundle.proof_card? | default (if $fetched.verified { derive-proof-card $bundle } else { null }))
        proof_card_source: (if ($bundle.proof_card? | default null) != null { "bundle" } else if $fetched.verified { "derived_from_test_summary" } else { "none" })
        critic_verdict: $critic
        semantic_triad: $semantic_triad
        approvable: $approvable
        blocked_reason: $blocked_reason
        approve_command: $approve_command
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $COCKPIT_CHANGES_NON_CLAIMS
    }
}

def render-proof-card [card: record] {
    let pc = ($card.proof_card? | default null)
    let st = ($card.semantic_triad? | default null)
    print $"=== Ban-5 Sign-Off Card: ($card.change_id) ==="
    print $"  Repo / Tier   : ($card.repo) | ($card.tier) | status=($card.status) | route=($card.route_kind)"
    print $"  Commit        : ($card.commit_sha) | ($card.commit_digest)"
    print $"  Gate Digest   : ($card.gate_digest)"
    print $"  CAS Bundle    : ($card.cas_bundle_hash) | verified=($card.cas_verified) | bytes=($card.bundle_bytes)(if ($card.cas_error | is-not-empty) { $' | error=($card.cas_error)' } else { '' })"
    if $pc != null {
        let summary = if ($pc.test_suites? | default null) != null {
            $"suites=($pc.test_suites) passed=($pc.tests_passed) failed=($pc.tests_failed) all_ok=($pc.all_suites_ok) | tests=($pc.test_digest) | clippy=($pc.clippy_digest) | host=($pc.placement_host)"
        } else {
            $pc | to json --raw
        }
        print $"  Proof Card    : [($card.proof_card_source)] ($summary)"
    } else {
        print "  Proof Card    : none (CAS bundle unavailable)"
    }
    if $card.critic_verdict != null {
        let cv = $card.critic_verdict
        print $"  Critic        : verdict=($cv.verdict? | default '-') | digest=($cv.receipt_digest? | default '-') | findings=(($cv.findings? | default []) | length)"
    } else {
        print "  Critic        : none attached to bundle (run scripts/kiln2_critic.nu review --cas-hash <bundle>)"
    }
    if $st != null {
        print $"  Semantic Triad: [($st.source? | default '-')] verdict=($st.triad_verdict? | default '-') | octet_findings=($st.octet_findings? | default '-') | vein_seams=($st.vein_seams? | default '-') | valence=($st.valence_blast_radius? | default '-') | mneme=($st.mneme_status? | default '-')"
    }
    print $"  Changed Files : ($card.changed_files | length)"
    for f in $card.changed_files {
        print $"    - ($f)"
    }
    if $card.approvable {
        print "  Approve (Ban-5, bound to expected_head_digest):"
        print $"    ($card.approve_command)"
    } else {
        print $"  Approve       : BLOCKED - ($card.blocked_reason)"
    }
}

# Render proof-carrying Ban-5 sign-off cards for open / approved Change Requests (or one --change-id).
def "main proof-card" [
    --change-id: string = ""                              # Show this Change Request (any status); default: open + approved_ban5
    --endpoint: string = $DEFAULT_PROOF_CARD_ENDPOINT     # kiln2 HTTP endpoint (read-only CAS + /v1/changes)
    --json                                                # Emit a JSON array of cards
] {
    let base = (trim-slash $endpoint)
    let live = (http-get-json-safe $"($base)/v1/changes")
    if not $live.ok {
        let msg = $"GET ($base)/v1/changes failed: http=($live.status) ($live.error)"
        if $json { print ({ schema: $PROOF_CARD_SCHEMA, ok: false, error: $msg } | to json --indent 2) } else { print -e $"ERROR: ($msg)" }
        exit 1
    }
    let all = ($live.body.changes? | default [])
    let wanted = ($change_id | str trim)
    let selected = if ($wanted | is-not-empty) {
        $all | where {|c| ($c.change_id? | default "") == $wanted }
    } else {
        $all | where {|c| (($c.status? | default "" | into string | str lowercase) in ["open" "approved_ban5"]) }
    }
    if ($wanted | is-not-empty) and ($selected | is-empty) {
        let msg = $"change ($wanted) not found at ($base)/v1/changes"
        if $json { print ({ schema: $PROOF_CARD_SCHEMA, ok: false, error: $msg } | to json --indent 2) } else { print -e $"ERROR: ($msg)" }
        exit 1
    }
    let env_probe = (probe-triad-env)
    let run_vein_fallback = ($wanted | is-not-empty)
    let cards = ($selected | each {|c| build-proof-card $base $c $env_probe $run_vein_fallback })
    if $json {
        print ($cards | to json --indent 2)
    } else if ($cards | is-empty) {
        print "No open or approved_ban5 Change Requests awaiting sign-off."
    } else {
        for card in $cards {
            render-proof-card $card
        }
    }
    if ($wanted | is-not-empty) and ($cards | any {|c| not $c.ok }) {
        exit 1
    }
}

# Sovereign kiln2 Cockpit Change Request Review CLI.
def main [] {
    print "Usage: nu scripts/kiln2_cockpit_changes.nu <list|show|repro|proof-card|approve|reject> [options]"
    print "  proof-card [--change-id <ID>] [--endpoint http://127.0.0.1:8096] [--json]"
    print "  list    [--endpoint https://britton-desktop.bison-tailor.ts.net:8096] [--json]"
    print "  show    --cas-hash <b3:...> [--endpoint https://britton-desktop.bison-tailor.ts.net:8096] [--json]"
    print "  repro   --cas-hash <b3:...> [--endpoint https://britton-desktop.bison-tailor.ts.net:8096] [--json]"
    print "  approve --change-id <ID> --expected-head-digest <b3:...> --operator <NAME> [--note \"...\"] [--socket /run/kiln2/kiln2.sock] [--json]"
    print "  reject  --change-id <ID> --expected-head-digest <b3:...> --operator <NAME> --note \"...\" [--socket /run/kiln2/kiln2.sock] [--json]"
}
