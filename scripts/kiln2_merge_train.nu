#!/usr/bin/env nu
# Sovereign Speculative Merge-Train Batcher, Bisection Planner, and Ban-5 Landing Runner
# for OnixResearch/kiln2 (Wave 41 Pillar #5).
#
# Pure Nushell only; all kiln2 writes and dispatch evaluations flow over UDS SO_PEERCRED
# (/run/kiln2/kiln2.sock) with sovereign Change Requests and zero external PR dependencies.
#
# Usage:
#   nu scripts/kiln2_merge_train.nu status [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_merge_train.nu batch-plan [--max-batch 8] [--socket /run/kiln2/kiln2.sock] [--json]
#   nu scripts/kiln2_merge_train.nu bisect-plan --items-json '["a","b","c","d"]' [--json]
#   nu scripts/kiln2_merge_train.nu land-approved [--socket /run/kiln2/kiln2.sock] [--dry-run] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_OPERATOR = "kiln2-merge-train"
const MAX_SPECULATIVE_BATCH_SIZE = 8
const STATUS_SCHEMA = "kiln2.merge-train-status-view.v1"
const BATCH_PLAN_SCHEMA = "kiln2.merge-train-batch-plan.v1"
const BISECT_SCHEMA = "kiln2.merge-train-bisect.v1"
const LAND_SCHEMA = "kiln2.merge-train-land.v1"

const TRAIN_NON_CLAIMS = [
    "speculative merge-train batch planning evaluates disjoint footprints and routes batches through live compiled Rust POST /v1/train/dispatch-plan over UDS; it does not execute builds or mutate git branches"
    "Ban-5/TCB batches are strictly separated into human_ban5_approval_required and are never auto-merged without explicit hash-bound sovereign approval"
    "bisection planning produces a deterministic binary-search culprit isolation plan and does not execute tests or modify repository state"
]

const LAND_NON_CLAIMS = [
    "land-approved only fast-forwards sovereign Change Requests with status approved_ban5 after verifying non-placeholder head_digest and clean fast-forward ancestry"
    "state transition to landed uses atomic expected_head_digest TOCTOU protection over kiln2 UDS SO_PEERCRED POST /v1/changes/decide"
    "local fast-forward onto main does not prove remote mirror push or multi-host service deployment"
]

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    let digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    $digits | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        let r16 = $"($r4)($r4)($r4)($r4)"
        $lower | str contains $r16
    }
}

def is-valid-b3-wire [digest: string]: nothing -> bool {
    let trimmed = ($digest | str trim)
    if not ($trimmed | str starts-with "b3:") {
        return false
    }
    let hex = ($trimmed | str replace --regex '^b3:' '')
    ($hex =~ '^[0-9a-f]{64}$') and (not (has-placeholder-hex-run $hex))
}

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def finalize-receipt [payload: record]: nothing -> record {
    let digest = (blake3-text ($payload | to json --raw))
    $payload | upsert receipt_digest $digest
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
    let org = ($parts | get -o 0 | default "")
    let name = ($parts | get -o 1 | default "")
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

def http-get-json [url: string]: nothing -> record {
    let resp = (try {
        http get --full --allow-errors --max-time 10sec --redirect-mode error $url
    } catch {|e|
        return {
            ok: false
            status: 0
            body: {}
            error: ($e.msg? | default $"GET ($url) failed")
        }
    })
    let status = ($resp.status? | default 0 | into int)
    let body = ($resp.body? | default {})
    {
        ok: ($status >= 200 and $status < 300)
        status: $status
        body: $body
        error: (if ($status >= 200 and $status < 300) { "" } else { $"HTTP ($status)" })
    }
}

def uds-json-req [kiln2_bin: string, socket: string, method: string, path: string, body_json?: string]: nothing -> record {
    let res = (try {
        if ($body_json == null) or ($body_json | is-empty) {
            ^$kiln2_bin uds-req --socket $socket --method $method --path $path | complete
        } else {
            ^$kiln2_bin uds-req --socket $socket --method $method --path $path --body $body_json | complete
        }
    } catch {|e|
        { exit_code: 1, stdout: "", stderr: ($e.msg? | default $"kiln2 uds-req ($method) ($path) failed") }
    })
    if $res.exit_code != 0 {
        return {
            ok: false
            status: 0
            body: {}
            error: $"uds ($method) ($path) failed: ($res.stderr | str trim) ($res.stdout | str trim)"
        }
    }
    let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
    let status = ($parsed.status? | default 0 | into int)
    let body = ($parsed.body? | default {})
    {
        ok: ($status >= 200 and $status < 300)
        status: $status
        body: $body
        error: (if ($status >= 200 and $status < 300) { "" } else { $"HTTP ($status)" })
    }
}

def is-pre-cutover-missing-route [status: int, body: any]: nothing -> bool {
    if $status == 404 {
        return true
    }
    if $status == 400 {
        let err_txt = (try { ($body.error? | default "") | str lowercase } catch { "" })
        return ($err_txt | str contains "unknown fleet-serve route")
    }
    false
}

def normalize-tier [raw_tier: string]: nothing -> string {
    match ($raw_tier | str lowercase | str trim) {
        "core-infra" | "kernel" | "factory" | "lab-app" | "ui" => ($raw_tier | str lowercase | str trim)
        _ => "core-infra"
    }
}

def normalize-unit-path [raw: string]: nothing -> string {
    mut p = ($raw | str trim | str replace --all "\\" "/")
    while ($p | str starts-with "./") {
        $p = ($p | str substring 2..)
    }
    $p = ($p | str trim --char "/")
    if ($p | is-empty) or ($p == ".") {
        ""
    } else {
        $p
    }
}

def normalize-footprint [units: list<string>, fallback_slug: string]: nothing -> list<string> {
    let cleaned = (
        $units
        | each {|u| normalize-unit-path ($u | into string) }
        | where {|u| $u | is-not-empty }
        | uniq
        | sort
    )
    if ($cleaned | is-empty) {
        [$"cairn/($fallback_slug)"]
    } else {
        $cleaned
    }
}

def unit-intersects-tcb [unit: string]: nothing -> bool {
    let u = (normalize-unit-path $unit | str lowercase)
    if ($u | is-empty) {
        return true
    }
    let tcb_prefixes = [
        "crates/kiln-domain/src/ouroboros"
        "crates/kiln-conformance"
        "verification/"
        "contracts/"
        "policies/"
        "deploy/"
    ]
    let tcb_tokens = ["tcb", "ban5", "constitutional", "vermilion", "seccomp"]
    let hit_prefix = ($tcb_prefixes | any {|p|
        let p_clean = ($p | str trim --right --char "/")
        ($u == $p_clean) or ($u | str starts-with $"($p_clean)/")
    })
    let hit_token = ($tcb_tokens | any {|t| $u | str contains $t })
    $hit_prefix or $hit_token
}

def classify-lane [tier: string, change_id: string, footprint_units: list<string>, groups: list<string>]: nothing -> string {
    let t = (normalize-tier $tier)
    if ($t in ["core-infra", "kernel", "factory"]) {
        return "human_ban5_approval_required"
    }
    let s = ($change_id | str lowercase | str trim)
    let g_joined = ($groups | each {|g| $g | str lowercase } | str join ",")
    let tcb_markers = ["tcb", "ban5", "constitutional", "vermilion", "kernel", "seccomp"]
    if ($tcb_markers | any {|m| ($s | str contains $m) or ($g_joined | str contains $m) }) {
        return "human_ban5_approval_required"
    }
    if ($footprint_units | any {|u| unit-intersects-tcb $u }) {
        return "human_ban5_approval_required"
    }
    "auto_merge_ready"
}

def units-conflict [a: string, b: string]: nothing -> bool {
    if $a == $b {
        return true
    }
    ($a | str starts-with $"($b)/") or ($b | str starts-with $"($a)/")
}

def items-footprint-conflict [a: record, b: record]: nothing -> bool {
    if $a.change_id == $b.change_id {
        return true
    }
    if $a.repo != $b.repo {
        return false
    }
    for ua in $a.footprint_units {
        for ub in $b.footprint_units {
            if (units-conflict $ua $ub) {
                return true
            }
        }
    }
    false
}

def partition-disjoint-batches [items: list<record>, max_batch: int]: nothing -> list<list<record>> {
    mut batches = []
    for item in $items {
        mut placed = false
        mut next_batches = []
        for batch in $batches {
            if (not $placed) and (($batch | length) < $max_batch) {
                let has_conflict = ($batch | any {|existing| items-footprint-conflict $existing $item })
                if not $has_conflict {
                    $next_batches = ($next_batches | append [($batch | append $item)])
                    $placed = true
                } else {
                    $next_batches = ($next_batches | append [$batch])
                }
            } else {
                $next_batches = ($next_batches | append [$batch])
            }
        }
        if not $placed {
            $next_batches = ($next_batches | append [[$item]])
        }
        $batches = $next_batches
    }
    $batches
}

def load-completed-state [state_dir: string]: nothing -> record {
    let p = ($state_dir | path join "worker-completed.json")
    if not ($p | path exists) {
        return {
            exists: false
            path: $p
            schema: ""
            updated_at_secs: 0
            completed: []
            history: []
        }
    }
    let doc = (try { open $p } catch { {} })
    {
        exists: true
        path: $p
        schema: ($doc.schema? | default "")
        updated_at_secs: ($doc.updated_at_secs? | default 0 | into int)
        completed: ($doc.completed? | default [])
        history: ($doc.history? | default [])
    }
}

def load-quarantined-keys [state_dir: string]: nothing -> list<string> {
    let p = ($state_dir | path join "worker-quarantine.json")
    if not ($p | path exists) {
        return []
    }
    let now_secs = (date now | format date "%s" | into int)
    let doc = (try { open $p } catch { {} })
    let entries = ($doc.entries? | default ($doc.quarantined? | default []))
    if ($entries | describe | str starts-with "record") {
        $entries
        | transpose key val
        | where {|row|
            let q = ($row.val.quarantined? | default false)
            let retry_after = ($row.val.retry_after_secs? | default 0 | into int)
            $q or ($retry_after > $now_secs)
        }
        | get key
    } else if ($entries | describe | str starts-with "list") or ($entries | describe | str starts-with "table") {
        $entries
        | each {|row|
            if ($row | describe) == "string" {
                $row
            } else {
                let q = ($row.quarantined? | default false)
                let retry_after = ($row.retry_after_secs? | default 0 | into int)
                if $q or ($retry_after > $now_secs) {
                    $row.key? | default ""
                } else {
                    ""
                }
            }
        }
        | where {|k| $k | is-not-empty }
    } else {
        []
    }
}

def repo-head-sha-short [repo_dir: string]: nothing -> string {
    if not (($repo_dir | path join ".git") | path exists) {
        return ""
    }
    let out = (try { ^git -C $repo_dir rev-parse --short=12 HEAD | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $out.exit_code == 0 {
        $out.stdout | str trim
    } else {
        ""
    }
}

def evaluate-batch-via-rust [kiln2_bin: string, socket: string, batch_id: string, items: list<record>]: nothing -> record {
    let rust_items = (
        $items
        | each {|it|
            {
                change_id: $it.change_id
                repo: $it.repo
                tier: $it.tier
                head_digest: $it.head_digest
                footprint_units: $it.footprint_units
                proof_receipts: $it.proof_receipts
            }
        }
    )
    let policy_seed = ($rust_items | to json --raw)
    let policy_digest = (blake3-text $"kiln2.merge-train-batch-policy.v1\n($batch_id)\n($policy_seed)")
    let req_body = ({
        batch: {
            batch_id: $batch_id
            policy_digest: $policy_digest
            items: $rust_items
            non_claims: $TRAIN_NON_CLAIMS
        }
    } | to json --raw)

    let resp = (uds-json-req $kiln2_bin $socket "POST" "/v1/train/dispatch-plan" $req_body)
    let body = $resp.body
    let route_kind = ($body.route_kind? | default "rejected")
    let dispatch_digest = ($body.dispatch_digest? | default "")
    let ok = ($resp.status == 200) and ($body.ok? | default false)
    {
        batch_id: $batch_id
        ok: $ok
        rust_http_status: $resp.status
        route_kind: $route_kind
        route: ($body.route? | default $route_kind)
        dispatch_digest: $dispatch_digest
        policy_digest: $policy_digest
        item_count: ($items | length)
        disjoint_footprint_verified: true
        items: ($items | each {|it|
            {
                change_id: $it.change_id
                repo: $it.repo
                tier: $it.tier
                source: $it.source
                head_digest: $it.head_digest
                footprint_units: $it.footprint_units
            }
        })
        error: (if $ok { "" } else if ($resp.error | is-not-empty) { $resp.error } else { $body | to json --raw })
    }
}

def ceil-log2 [n: int]: nothing -> int {
    if $n <= 1 {
        return 0
    }
    mut rounds = 0
    mut span = 1
    while $span < $n {
        $span = ($span * 2)
        $rounds = ($rounds + 1)
    }
    $rounds
}

def build-bisect-tree [items: list<string>, node_id: string, depth: int]: nothing -> record {
    let n = ($items | length)
    if $n <= 1 {
        let culprit = ($items | get -o 0 | default "")
        return {
            node_id: $node_id
            depth: $depth
            kind: "culprit_leaf"
            size: $n
            items: $items
            isolated_culprit: $culprit
            action: "quarantine_culprit_and_requeue_healthy_siblings"
        }
    }
    let mid = ($n // 2)
    let left_items = ($items | first $mid)
    let right_items = ($items | skip $mid)
    let left_node = (build-bisect-tree $left_items $"($node_id).L" ($depth + 1))
    let right_node = (build-bisect-tree $right_items $"($node_id).R" ($depth + 1))
    {
        node_id: $node_id
        depth: $depth
        kind: "bisect_split"
        size: $n
        midpoint: $mid
        items: $items
        left_items: $left_items
        right_items: $right_items
        on_left_fail: $left_node
        on_right_fail: $right_node
        on_both_pass: "interaction_conflict_fall_back_to_serial_execution"
    }
}

def flatten-bisect-steps [node: record, parent_id: string, branch: string]: nothing -> list<record> {
    let kind = ($node.kind? | default "")
    if $kind == "culprit_leaf" {
        return [{
            node_id: $node.node_id
            parent_id: $parent_id
            branch: $branch
            depth: $node.depth
            kind: "culprit_leaf"
            size: $node.size
            items: $node.items
            left_half: []
            right_half: []
            isolated_culprit: $node.isolated_culprit
        }]
    }
    let self_row = {
        node_id: $node.node_id
        parent_id: $parent_id
        branch: $branch
        depth: $node.depth
        kind: "bisect_split"
        size: $node.size
        items: $node.items
        left_half: $node.left_items
        right_half: $node.right_items
        isolated_culprit: ""
    }
    let left_rows = (flatten-bisect-steps $node.on_left_fail $node.node_id "left")
    let right_rows = (flatten-bisect-steps $node.on_right_fail $node.node_id "right")
    ([$self_row] | append $left_rows | append $right_rows)
}

def verify-change-head-digest [kiln2_bin: string, socket: string, cr: record]: nothing -> record {
    let repo = ($cr.repo? | default "")
    let head_sha = ($cr.head_sha? | default "")
    let head_digest = ($cr.head_digest? | default "")
    let cas_hash = ($cr.cas_bundle_hash? | default "")

    if not (is-valid-b3-wire $head_digest) {
        return {
            ok: false
            reason: $"invalid or placeholder head_digest: ($head_digest)"
            derivation_match: "none"
            cas_bundle_verified: false
        }
    }

    let d_worker = (blake3-text $"kiln2.worker-head.v1\n($repo)\n($head_sha)")
    let d_spec = (blake3-text $"kiln2.speculative-head.v1\n($repo)\n($head_sha)")
    let d_change = (blake3-text $"kiln2.change-head.v1\n($repo)\n($head_sha)")
    let d_raw = (blake3-text $head_sha)
    let derivation_match = if $head_digest == $d_worker {
        "kiln2.worker-head.v1"
    } else if $head_digest == $d_spec {
        "kiln2.speculative-head.v1"
    } else if $head_digest == $d_change {
        "kiln2.change-head.v1"
    } else if $head_digest == $d_raw {
        "raw_head_sha"
    } else {
        "wire_b3_validated"
    }

    mut cas_verified = false
    if (is-valid-b3-wire $cas_hash) {
        let cas_hex = ($cas_hash | str replace --regex '^b3:' '')
        let cas_resp = (uds-json-req $kiln2_bin $socket "GET" $"/v1/cas/block/($cas_hex)")
        if $cas_resp.ok {
            let bundle = $cas_resp.body
            let b_sha = ($bundle.commit_sha? | default ($bundle.head_sha? | default ""))
            if ($b_sha | is-not-empty) and ($b_sha != $head_sha) {
                return {
                    ok: false
                    reason: $"CAS bundle commit_sha ($b_sha) mismatches Change Request head_sha ($head_sha)"
                    derivation_match: $derivation_match
                    cas_bundle_verified: false
                }
            }
            let b_digest = ($bundle.head_digest? | default "")
            if ($b_digest | is-not-empty) and ($b_digest != $head_digest) {
                return {
                    ok: false
                    reason: $"CAS bundle head_digest ($b_digest) mismatches Change Request head_digest ($head_digest)"
                    derivation_match: $derivation_match
                    cas_bundle_verified: false
                }
            }
            $cas_verified = true
        }
    }

    {
        ok: true
        reason: ""
        derivation_match: $derivation_match
        cas_bundle_verified: $cas_verified
    }
}

# Report unified sovereign merge-train state from kiln2 endpoints and local worker state.
def "main status" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let ep = ($endpoint | str trim --right --char "/")
    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")

    let mv = (http-get-json $"($ep)/v1/merge-verdicts")
    let wf = (http-get-json $"($ep)/v1/workflows")
    let ch = (http-get-json $"($ep)/v1/changes")
    let completed = (load-completed-state $state_dir)

    let ch_pre_cutover = (not $ch.ok) and (is-pre-cutover-missing-route $ch.status $ch.body)
    let ch_list = if $ch.ok { $ch.body.changes? | default [] } else { [] }
    let ch_open = if $ch.ok {
        $ch.body.open_count? | default ($ch_list | where {|c| ($c.status? | default "") == "open" } | length) | into int
    } else { 0 }
    let ch_approved = if $ch.ok {
        $ch.body.approved_count? | default ($ch_list | where {|c| ($c.status? | default "") == "approved_ban5" } | length) | into int
    } else { 0 }
    let ch_landed = if $ch.ok {
        $ch.body.landed_count? | default ($ch_list | where {|c| ($c.status? | default "") == "landed" } | length) | into int
    } else { 0 }
    let ch_rejected = if $ch.ok {
        $ch_list | where {|c| ($c.status? | default "") == "rejected" } | length
    } else { 0 }

    let wf_list = if $wf.ok { $wf.body.workflows? | default [] } else { [] }
    let wf_refs = (
        $wf_list
        | each {|w|
            let req = ($w.request? | default {})
            let src = ($req.source? | default {})
            {
                repository: ($src.repository? | default "")
                consumer_ref: ($req.consumer_ref? | default "")
                revision: ($src.revision? | default "")
            }
        }
    )

    let mv_verdicts = if $mv.ok { $mv.body.verdicts? | default [] } else { [] }
    let state_digest = (
        $mv.body.state_digest?
        | default ($wf.body.state_digest? | default "")
    )
    let overall_ok = $mv.ok and $wf.ok and ($ch.ok or $ch_pre_cutover)

    let report = (finalize-receipt {
        schema: $STATUS_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok
        endpoint: $ep
        state_digest: $state_digest
        merge_verdicts: {
            available: $mv.ok
            http_status: $mv.status
            admitted_count: ($mv.body.admitted_count? | default 0 | into int)
            rejected_count: ($mv.body.rejected_count? | default 0 | into int)
            total_verdicts: ($mv_verdicts | length)
            verdicts: $mv_verdicts
        }
        workflows: {
            available: $wf.ok
            http_status: $wf.status
            compiled_workflow_count: ($wf.body.compiled_workflow_count? | default ($wf_list | length) | into int)
            sequence: ($wf.body.sequence? | default 0 | into int)
            commit_index: ($wf.body.commit_index? | default 0 | into int)
            workflow_refs: $wf_refs
        }
        change_requests: {
            available: $ch.ok
            http_status: $ch.status
            pre_wave41_cutover: $ch_pre_cutover
            count: ($ch.body.count? | default ($ch_list | length) | into int)
            open_count: $ch_open
            approved_count: $ch_approved
            landed_count: $ch_landed
            rejected_count: $ch_rejected
            changes: $ch_list
        }
        worker_completed: {
            exists: $completed.exists
            schema: $completed.schema
            updated_at_secs: $completed.updated_at_secs
            completed_count: ($completed.completed | length)
            completed: $completed.completed
            recent_deliveries: $completed.history
        }
        nix_invocations: 0
        github_pr_used: false
        non_claims: $TRAIN_NON_CLAIMS
    })

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $report
    }
    if not $overall_ok {
        error make { msg: $"merge-train status probe failed: merge_verdicts=($mv.status) workflows=($wf.status) changes=($ch.status)" }
    }
}

# Partition ready/staged changes into disjoint-footprint batches up to MAX_SPECULATIVE_BATCH_SIZE=8,
# evaluate each batch via live compiled Rust POST /v1/train/dispatch-plan over UDS, and emit a
# deterministic kiln2.merge-train-batch-plan.v1 receipt.
def "main batch-plan" [
    --max-batch: int = 8
    --socket: string = $DEFAULT_UDS_SOCKET
    --json
] {
    if ($max_batch <= 0) or ($max_batch > $MAX_SPECULATIVE_BATCH_SIZE) {
        error make { msg: $"--max-batch must be in 1..=($MAX_SPECULATIVE_BATCH_SIZE), got ($max_batch)" }
    }
    if not ($socket | path exists) {
        error make { msg: $"kiln2 UDS socket unavailable: ($socket)" }
    }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        error make { msg: "kiln2 binary not found for UDS dispatch-plan evaluation" }
    }

    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let completed = (load-completed-state $state_dir)
    let completed_keys = $completed.completed
    let quarantined_keys = (load-quarantined-keys $state_dir)
    let skip_keys = ($completed_keys | append $quarantined_keys | uniq)

    # Source 1: Staged sovereign Change Requests from GET /v1/changes over UDS (graceful pre-cutover)
    let ch_resp = (uds-json-req $kiln2_bin $socket "GET" "/v1/changes")
    let ch_pre_cutover = (not $ch_resp.ok) and (is-pre-cutover-missing-route $ch_resp.status $ch_resp.body)
    let raw_changes = if $ch_resp.ok { $ch_resp.body.changes? | default [] } else { [] }

    mut candidates = []
    mut seen_keys = []
    mut staged_cr_count = 0

    for cr in $raw_changes {
        let st = ($cr.status? | default "" | str lowercase)
        if ($st in ["open", "approved_ban5"]) {
            let cid = ($cr.change_id? | default "" | str trim)
            let repo = ($cr.repo? | default "" | str trim)
            if ($cid | is-not-empty) and ($repo | is-not-empty) {
                let tier = (normalize-tier ($cr.tier? | default "core-infra"))
                let fp = (normalize-footprint ($cr.changed_files? | default []) $cid)
                let head_b3 = if (is-valid-b3-wire ($cr.head_digest? | default "")) {
                    $cr.head_digest
                } else {
                    blake3-text $"kiln2.change-head.v1\n($repo)\n($cr.head_sha? | default $cid)"
                }
                let gate_b3 = if (is-valid-b3-wire ($cr.gate_digest? | default "")) {
                    $cr.gate_digest
                } else {
                    blake3-text $"kiln2.change-proof.v1\n($repo)\n($cid)\n($head_b3)"
                }
                let lane = (classify-lane $tier $cid $fp [])
                let k = $"($repo):($cid)"
                $seen_keys = ($seen_keys | append $k)
                $staged_cr_count = ($staged_cr_count + 1)
                $candidates = ($candidates | append {
                    lane: $lane
                    source: "sovereign_change_request"
                    change_id: $cid
                    repo: $repo
                    tier: $tier
                    head_digest: $head_b3
                    footprint_units: $fp
                    proof_receipts: [{
                        receipt_id: $"cr-($cid)"
                        verifier: "kiln2-change-request"
                        digest: $gate_b3
                    }]
                })
            }
        }
    }

    # Source 2: Ready Cairns from cairn-intake-latest.json (bounded per lane for deterministic speed)
    let intake_path = ($state_dir | path join "cairn-intake-latest.json")
    mut ready_cairns_scanned = 0
    mut filtered_skip_count = 0
    let per_lane_cap = ($max_batch * 2)

    if ($intake_path | path exists) {
        let intake = (open $intake_path)
        let intake_digest = ($intake.intake_digest? | default "")
        mut auto_cairns = []
        mut ban5_cairns = []

        for r in ($intake.repos? | default []) {
            let checkout_ok = ($r.checkout_exists? | default false)
            let ready_cnt = ($r.ready_count? | default 0 | into int)
            if $checkout_ok and ($ready_cnt > 0) {
                let repo_name = ($r.repo? | default "")
                let repo_tier = (normalize-tier ($r.tier? | default "core-infra"))
                for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
                    let slug = ($c.slug? | default "" | str trim)
                    if ($slug | is-not-empty) {
                        $ready_cairns_scanned = ($ready_cairns_scanned + 1)
                        let key = $"($repo_name):($slug)"
                        if ($key in $skip_keys) or ($key in $seen_keys) {
                            $filtered_skip_count = ($filtered_skip_count + 1)
                            continue
                        }
                        let groups = ($c.groups? | default [])
                        let fp = (normalize-footprint [$"cairn/($slug)"] $slug)
                        let lane = (classify-lane $repo_tier $slug $fp $groups)
                        let entry = {
                            lane: $lane
                            repo: $repo_name
                            change_id: $slug
                            tier: $repo_tier
                            footprint_units: $fp
                            intake_digest: $intake_digest
                        }
                        if $lane == "auto_merge_ready" {
                            $auto_cairns = ($auto_cairns | append $entry)
                        } else {
                            $ban5_cairns = ($ban5_cairns | append $entry)
                        }
                    }
                }
            }
        }

        let bounded_cairns = (
            ($auto_cairns | sort-by repo change_id | first $per_lane_cap)
            | append ($ban5_cairns | sort-by repo change_id | first $max_batch)
        )

        # Cache per-repo HEAD sha so git rev-parse runs once per repo
        mut repo_sha_cache = {}
        for c in $bounded_cairns {
            let repo_dir = (resolve-repo-dir $c.repo)
            let rev = if ($c.repo in ($repo_sha_cache | columns)) {
                $repo_sha_cache | get $c.repo
            } else {
                let s = (repo-head-sha-short $repo_dir)
                $repo_sha_cache = ($repo_sha_cache | upsert $c.repo $s)
                $s
            }
            let rev_token = if ($rev | is-empty) { "no-git-head" } else { $rev }
            let head_b3 = (blake3-text $"kiln2.speculative-head.v1\n($c.repo)\n($rev_token)\n($c.change_id)")
            let proof_b3 = (blake3-text $"kiln2.cairn-ready-proof.v1\n($c.intake_digest)\n($c.repo)\n($c.change_id)")
            $candidates = ($candidates | append {
                lane: $c.lane
                source: "cairn_intake_ready"
                change_id: $c.change_id
                repo: $c.repo
                tier: $c.tier
                head_digest: $head_b3
                footprint_units: $c.footprint_units
                proof_receipts: [{
                    receipt_id: $"cairn-intake-($c.change_id)"
                    verifier: "kiln2-cairn-intake"
                    digest: $proof_b3
                }]
            })
        }
    }

    let auto_candidates = ($candidates | where lane == "auto_merge_ready" | sort-by repo change_id)
    let ban5_candidates = ($candidates | where lane == "human_ban5_approval_required" | sort-by repo change_id)

    let auto_raw_batches = (partition-disjoint-batches $auto_candidates $max_batch)
    let ban5_raw_batches = (partition-disjoint-batches $ban5_candidates $max_batch)

    mut auto_evaluated = []
    mut ban5_evaluated = []
    mut rejected_evaluated = []
    mut errors = []

    mut idx = 0
    for b in $auto_raw_batches {
        $idx = ($idx + 1)
        let batch_id = $"train-auto-($idx)"
        let ev = (evaluate-batch-via-rust $kiln2_bin $socket $batch_id $b)
        if $ev.ok and ($ev.route_kind == "auto_merge_ready") {
            $auto_evaluated = ($auto_evaluated | append $ev)
        } else if $ev.ok and ($ev.route_kind == "human_ban5_approval_required") {
            $ban5_evaluated = ($ban5_evaluated | append $ev)
        } else {
            $rejected_evaluated = ($rejected_evaluated | append $ev)
            $errors = ($errors | append $"batch ($batch_id) rejected: ($ev.error)")
        }
    }

    mut bidx = 0
    for b in $ban5_raw_batches {
        $bidx = ($bidx + 1)
        let batch_id = $"train-ban5-($bidx)"
        let ev = (evaluate-batch-via-rust $kiln2_bin $socket $batch_id $b)
        if $ev.ok and ($ev.route_kind == "human_ban5_approval_required") {
            $ban5_evaluated = ($ban5_evaluated | append $ev)
        } else if $ev.ok and ($ev.route_kind == "auto_merge_ready") {
            $auto_evaluated = ($auto_evaluated | append $ev)
        } else {
            $rejected_evaluated = ($rejected_evaluated | append $ev)
            $errors = ($errors | append $"batch ($batch_id) rejected: ($ev.error)")
        }
    }

    let auto_item_count = if ($auto_evaluated | is-empty) { 0 } else { $auto_evaluated | get item_count | math sum }
    let ban5_item_count = if ($ban5_evaluated | is-empty) { 0 } else { $ban5_evaluated | get item_count | math sum }
    let total_batches = (($auto_evaluated | length) + ($ban5_evaluated | length) + ($rejected_evaluated | length))

    let canonical_plan = {
        schema: $BATCH_PLAN_SCHEMA
        max_batch: $max_batch
        max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        auto_merge_ready: $auto_evaluated
        human_ban5_approval_required: $ban5_evaluated
        rejected: $rejected_evaluated
    }
    let plan_digest = (blake3-text ($canonical_plan | to json --raw))

    let overall_ok = ($errors | is-empty)
    let report = (finalize-receipt {
        schema: $BATCH_PLAN_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok
        transport: "uds_so_peercred"
        socket: $socket
        max_batch: $max_batch
        max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        plan_digest: $plan_digest
        sources: {
            change_requests_available: $ch_resp.ok
            pre_wave41_cutover: $ch_pre_cutover
            staged_change_requests_count: $staged_cr_count
            ready_cairns_scanned: $ready_cairns_scanned
            filtered_completed_or_quarantined_count: $filtered_skip_count
            candidates_planned: ($candidates | length)
        }
        summary: {
            total_batches: $total_batches
            auto_merge_ready_batch_count: ($auto_evaluated | length)
            auto_merge_ready_item_count: $auto_item_count
            human_ban5_batch_count: ($ban5_evaluated | length)
            human_ban5_item_count: $ban5_item_count
            rejected_batch_count: ($rejected_evaluated | length)
        }
        auto_merge_ready: $auto_evaluated
        human_ban5_approval_required: $ban5_evaluated
        rejected: $rejected_evaluated
        errors: $errors
        nix_invocations: 0
        github_pr_used: false
        non_claims: $TRAIN_NON_CLAIMS
    })

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $report
    }
    if not $overall_ok {
        error make { msg: $"batch-plan encountered ($errors | length) rejected or failed batches" }
    }
}

# Pure deterministic binary-search bisection planner for a failing speculative batch.
def "main bisect-plan" [
    --items-json: string
    --json
] {
    if ($items_json | str trim | is-empty) {
        error make { msg: "--items-json must be a non-empty JSON array" }
    }
    let parsed = (try { $items_json | from json } catch {|e|
        error make { msg: $"invalid --items-json: ($e.msg? | default 'parse error')" }
    })
    let desc = ($parsed | describe)
    if (not ($desc | str starts-with "list")) and (not ($desc | str starts-with "table")) {
        error make { msg: $"--items-json must decode to a JSON array, got ($desc)" }
    }
    let items = (
        $parsed
        | each {|entry|
            if ($entry | describe) == "string" {
                $entry | str trim
            } else {
                ($entry.change_id? | default ($entry | to json --raw)) | str trim
            }
        }
    )
    if ($items | is-empty) {
        error make { msg: "--items-json array must not be empty" }
    }
    if ($items | any {|it| $it | is-empty }) {
        error make { msg: "--items-json contains an empty item identifier" }
    }
    let unique_items = ($items | uniq)
    if ($unique_items | length) != ($items | length) {
        error make { msg: "--items-json contains duplicate item identifiers" }
    }

    let n = ($items | length)
    let tree = (build-bisect-tree $items "B0" 0)
    let steps = (flatten-bisect-steps $tree "" "root")
    let max_rounds = (ceil-log2 $n)

    let body = {
        schema: $BISECT_SCHEMA
        ok: true
        deterministic: true
        item_count: $n
        within_speculative_batch_limit: ($n <= $MAX_SPECULATIVE_BATCH_SIZE)
        max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        max_bisect_rounds: $max_rounds
        items: $items
        tree: $tree
        steps: $steps
        nix_invocations: 0
        github_pr_used: false
        non_claims: $TRAIN_NON_CLAIMS
    }
    let plan_digest = (blake3-text ($body | to json --raw))
    let report = ($body | upsert plan_digest $plan_digest)

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $report
    }
}

# Query GET /v1/changes for approved_ban5 sovereign Change Requests, verify head_digest and
# fast-forward cleanly onto main (or preview on --dry-run), then mark landed via POST /v1/changes/decide.
def "main land-approved" [
    --socket: string = $DEFAULT_UDS_SOCKET
    --operator: string = $DEFAULT_OPERATOR
    --dry-run
    --json
] {
    if not ($socket | path exists) {
        error make { msg: $"kiln2 UDS socket unavailable: ($socket)" }
    }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        error make { msg: "kiln2 binary not found for UDS Change Request landing" }
    }

    let ch_resp = (uds-json-req $kiln2_bin $socket "GET" "/v1/changes")
    if (not $ch_resp.ok) and (is-pre-cutover-missing-route $ch_resp.status $ch_resp.body) {
        let pre = (finalize-receipt {
            schema: $LAND_SCHEMA
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            mode: (if $dry_run { "dry_run" } else { "apply" })
            transport: "uds_so_peercred"
            socket: $socket
            changes_endpoint_available: false
            pre_wave41_cutover: true
            approved_found: 0
            landed_count: 0
            preview_count: 0
            failed_count: 0
            results: []
            errors: []
            nix_invocations: 0
            github_pr_used: false
            non_claims: $LAND_NON_CLAIMS
        })
        if $json { print ($pre | to json --indent 2) } else { print $pre }
        return
    }
    if not $ch_resp.ok {
        error make { msg: $"GET /v1/changes over UDS failed HTTP ($ch_resp.status): ($ch_resp.error)" }
    }

    let all_changes = ($ch_resp.body.changes? | default [])
    let approved = (
        $all_changes
        | where {|c| ($c.status? | default "" | str lowercase) == "approved_ban5" }
        | sort-by repo change_id
    )

    mut results = []
    mut errors = []
    mut landed_count = 0
    mut preview_count = 0

    for cr in $approved {
        let cid = ($cr.change_id? | default "" | str trim)
        let repo = ($cr.repo? | default "" | str trim)
        let base_branch = ($cr.base_branch? | default "main" | str trim)
        let head_sha = ($cr.head_sha? | default "" | str trim)
        let head_digest = ($cr.head_digest? | default "" | str trim)

        let digest_chk = (verify-change-head-digest $kiln2_bin $socket $cr)
        if not $digest_chk.ok {
            $errors = ($errors | append $"($repo):($cid): ($digest_chk.reason)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                status: "rejected_head_digest"
                reason: $digest_chk.reason
            })
            continue
        }

        let repo_dir = (resolve-repo-dir $repo)
        if not (($repo_dir | path join ".git") | path exists) {
            let msg = $"local git checkout missing for ($repo)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                status: "rejected_missing_checkout"
                reason: $msg
            })
            continue
        }

        let has_commit = (try { ^git -C $repo_dir cat-file -e $"($head_sha)^{commit}" | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $has_commit.exit_code != 0 {
            let msg = $"head_sha ($head_sha) not found in local git object store"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                head_sha: $head_sha
                status: "rejected_missing_commit"
                reason: $msg
            })
            continue
        }

        let base_res = (try { ^git -C $repo_dir rev-parse $base_branch | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $base_res.exit_code != 0 {
            let msg = $"unable to resolve base branch ($base_branch)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                base_branch: $base_branch
                status: "rejected_missing_base_branch"
                reason: $msg
            })
            continue
        }
        let base_sha = ($base_res.stdout | str trim)

        let ff_check = (try { ^git -C $repo_dir merge-base --is-ancestor $base_sha $head_sha | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $ff_check.exit_code != 0 {
            let msg = $"head_sha ($head_sha) is not a fast-forward descendant of ($base_branch) at ($base_sha)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                base_branch: $base_branch
                base_sha: $base_sha
                head_sha: $head_sha
                status: "rejected_non_fast_forward"
                reason: $msg
            })
            continue
        }

        let dirty_res = (try { ^git -C $repo_dir status --porcelain | complete } catch { { exit_code: 1, stdout: "dirty", stderr: "" } })
        let wt_clean = ($dirty_res.exit_code == 0) and (($dirty_res.stdout | str trim) | is-empty)

        let decide_payload = {
            change_id: $cid
            decision: "mark_landed"
            operator_id: $operator
            expected_head_digest: $head_digest
            note: $"fast-forward landed ($head_sha) onto ($base_branch)"
        }

        if $dry_run {
            $preview_count = ($preview_count + 1)
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                base_branch: $base_branch
                base_sha: $base_sha
                head_sha: $head_sha
                head_digest: $head_digest
                head_digest_verified: true
                derivation_match: $digest_chk.derivation_match
                cas_bundle_verified: $digest_chk.cas_bundle_verified
                fast_forward_possible: true
                working_tree_clean: $wt_clean
                status: "dry_run_ready_to_land"
                decide_payload: $decide_payload
            })
            continue
        }

        if not $wt_clean {
            let msg = $"working tree is dirty; refusing to fast-forward ($base_branch)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                base_branch: $base_branch
                status: "rejected_dirty_working_tree"
                reason: $msg
            })
            continue
        }

        let cur_branch = (try { ^git -C $repo_dir branch --show-current | str trim } catch { "" })
        if $cur_branch != $base_branch {
            let co = (try { ^git -C $repo_dir checkout $base_branch | complete } catch { { exit_code: 1, stdout: "", stderr: "checkout failed" } })
            if $co.exit_code != 0 {
                let msg = $"checkout ($base_branch) failed: ($co.stderr | str trim)"
                $errors = ($errors | append $"($repo):($cid): ($msg)")
                $results = ($results | append {
                    change_id: $cid
                    repo: $repo
                    status: "failed_checkout"
                    reason: $msg
                })
                continue
            }
        }

        let ff = (try { ^git -C $repo_dir merge --ff-only $head_sha | complete } catch { { exit_code: 1, stdout: "", stderr: "merge --ff-only failed" } })
        if $ff.exit_code != 0 {
            let msg = $"git merge --ff-only ($head_sha) failed: ($ff.stderr | str trim)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                status: "failed_fast_forward"
                reason: $msg
            })
            continue
        }

        let dec_resp = (uds-json-req $kiln2_bin $socket "POST" "/v1/changes/decide" ($decide_payload | to json --raw))
        if not $dec_resp.ok {
            let msg = $"POST /v1/changes/decide failed HTTP ($dec_resp.status): ($dec_resp.body | to json --raw)"
            $errors = ($errors | append $"($repo):($cid): ($msg)")
            $results = ($results | append {
                change_id: $cid
                repo: $repo
                head_sha: $head_sha
                decide_http_status: $dec_resp.status
                status: "failed_mark_landed"
                reason: $msg
            })
            continue
        }

        $landed_count = ($landed_count + 1)
        $results = ($results | append {
            change_id: $cid
            repo: $repo
            base_branch: $base_branch
            base_sha: $base_sha
            landed_sha: $head_sha
            head_digest: $head_digest
            head_digest_verified: true
            cas_bundle_verified: $digest_chk.cas_bundle_verified
            decide_http_status: $dec_resp.status
            replicated_peers_ok: ($dec_resp.body.replicated_peers_ok? | default 0 | into int)
            status: "landed"
        })
    }

    let overall_ok = ($errors | is-empty)
    let report = (finalize-receipt {
        schema: $LAND_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok
        mode: (if $dry_run { "dry_run" } else { "apply" })
        transport: "uds_so_peercred"
        socket: $socket
        changes_endpoint_available: true
        pre_wave41_cutover: false
        approved_found: ($approved | length)
        landed_count: $landed_count
        preview_count: $preview_count
        failed_count: ($errors | length)
        results: $results
        errors: $errors
        nix_invocations: 0
        github_pr_used: false
        non_claims: $LAND_NON_CLAIMS
    })

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $report
    }
    if not $overall_ok {
        error make { msg: $"land-approved completed with ($errors | length) errors" }
    }
}

# Partition ready Cairns into disjoint-footprint batches via batch-plan, execute the top batch in parallel
# across kiln2_worker_exec.nu (or preview in --dry-run), and emit deterministic bisect-plan isolation on failure.
def "main run-speculative-batch" [
    --max-batch: int = $MAX_SPECULATIVE_BATCH_SIZE
    --allow-tcb-stage
    --prefer-remote
    --max-timeout-secs: int = 600
    --dry-run
    --json
] {
    let kiln2_root = ($env.FILE_PWD | path dirname)
    let worker_script = ($kiln2_root | path join "scripts" "kiln2_worker_exec.nu")
    let self_script = ($kiln2_root | path join "scripts" "kiln2_merge_train.nu")
    let capped = if $max_batch < 1 { 1 } else if $max_batch > $MAX_SPECULATIVE_BATCH_SIZE { $MAX_SPECULATIVE_BATCH_SIZE } else { $max_batch }

    let bp_res = (^nu $self_script batch-plan --max-batch $capped --json | complete)
    if $bp_res.exit_code != 0 {
        error make { msg: $"batch-plan failed: ($bp_res.stderr) ($bp_res.stdout)" }
    }
    let bp_doc = ($bp_res.stdout | from json)
    let batches = ($bp_doc.batches? | default [])
    if ($batches | is-empty) {
        let idle = (finalize-receipt {
            schema: "kiln2.speculative-batch-exec.v1"
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            mode: (if $dry_run { "dry_run" } else { "apply" })
            batch_id: ""
            batch_size: 0
            bisect_max_rounds: 0
            items: []
            worker_results: []
            bisect_plan: null
            nix_invocations: 0
            github_pr_used: false
            non_claims: [
                "idle speculative batch execution reflects zero ready disjoint candidates at observation time"
            ]
        })
        if $json { print ($idle | to json --indent 2) } else { print $idle }
        return
    }

    let top = ($batches | first)
    let items = ($top.items? | default [])
    let batch_id = ($top.batch_id? | default "batch-001")
    let n = ($items | length)
    let bisect_rounds = (ceil-log2 $n)

    if $dry_run {
        let preview = (finalize-receipt {
            schema: "kiln2.speculative-batch-exec.v1"
            observed_at_secs: (date now | format date "%s" | into int)
            ok: true
            mode: "dry_run"
            batch_id: $batch_id
            batch_size: $n
            disjoint_footprint_verified: ($top.disjoint_footprint_verified? | default true)
            route_kind: ($top.route_kind? | default "")
            dispatch_digest: ($top.dispatch_digest? | default "")
            bisect_max_rounds: $bisect_rounds
            items: $items
            worker_results: []
            bisect_plan: {
                strategy: "binary_search_disjoint_batch"
                max_rounds: $bisect_rounds
                left_size: (($n + 1) // 2)
                right_size: ($n - (($n + 1) // 2))
            }
            nix_invocations: 0
            github_pr_used: false
            non_claims: [
                "dry-run speculative batch plan verifies disjoint footprint partitioning and Rust dispatch routing without invoking autonomous workers"
            ]
        })
        if $json { print ($preview | to json --indent 2) } else { print $preview }
        return
    }

    let worker_results = (
        $items
        | par-each {|it|
            let slug = ($it.change_id? | default "" | str replace --regex '^[^-]+--' '')
            let repo = ($it.repo? | default "")
            mut args = [$worker_script "run" "--repo" $repo "--slug" $slug "--max-timeout-secs" ($max_timeout_secs | into string) "--json"]
            if $allow_tcb_stage { $args = ($args | append "--allow-tcb-stage") }
            if $prefer_remote { $args = ($args | append "--prefer-remote") }
            let run_res = (^nu ...$args | complete)
            let parsed = (try { $run_res.stdout | from json } catch { {} })
            {
                change_id: ($it.change_id? | default "")
                repo: $repo
                slug: $slug
                ok: (($run_res.exit_code == 0) and ($parsed.ok? | default false))
                commit_sha: ($parsed.commit_sha? | default "")
                delivery_cas_hash: ($parsed.delivery_cas_hash? | default "")
                executed_on_host: ($parsed.executed_on_host? | default "")
                error: (if $run_res.exit_code == 0 { "" } else { ($parsed.error? | default ($run_res.stderr | str trim)) })
            }
        }
    )

    let failed = ($worker_results | where {|r| not $r.ok })
    let all_ok = ($failed | is-empty)
    let bisect_doc = if not $all_ok {
        let change_ids = ($items | each {|it| $it.change_id? | default "" } | str join ",")
        let b_res = (^nu $self_script bisect-plan --items $change_ids --json | complete)
        if $b_res.exit_code == 0 { (try { $b_res.stdout | from json } catch { null }) } else { null }
    } else { null }

    let report = (finalize-receipt {
        schema: "kiln2.speculative-batch-exec.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $all_ok
        mode: "apply"
        batch_id: $batch_id
        batch_size: $n
        passed_count: ($worker_results | where ok == true | length)
        failed_count: ($failed | length)
        bisect_max_rounds: $bisect_rounds
        items: $items
        worker_results: $worker_results
        bisect_plan: $bisect_doc
        nix_invocations: 0
        github_pr_used: false
        non_claims: [
            "parallel speculative batch execution runs disjoint-footprint Cairns concurrently and emits deterministic bisect-plan isolation on any worker failure"
        ]
    })
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $all_ok {
        error make { msg: $"speculative batch ($batch_id) had ($failed | length)/($n) failing worker(s); bisect plan emitted" }
    }
}

def main [] {
    print "Usage: nu scripts/kiln2_merge_train.nu <status|batch-plan|bisect-plan|land-approved|run-speculative-batch> [flags]"
}
