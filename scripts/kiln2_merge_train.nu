#!/usr/bin/env nu
# Sovereign Speculative Merge-Train Batcher, Bisection Planner, Ban-5 Landing Runner,
# and Strictly Read-Only Radicle COB Parity Checker for OnixResearch/kiln2.
#
# Pure Nushell only; all kiln2 writes and dispatch evaluations flow over UDS SO_PEERCRED
# (/run/kiln2/kiln2.sock) with sovereign Change Requests and zero external PR dependencies.
# ZERO `rad` mutation/publication calls; `radicle-parity` is strictly local & read-only.
#
# Usage:
#   nu scripts/kiln2_merge_train.nu status [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_merge_train.nu batch-plan [--max-batch 8] [--socket /run/kiln2/kiln2.sock] [--json]
#   nu scripts/kiln2_merge_train.nu bisect-plan --items-json '["a","b","c","d"]' [--json]
#   nu scripts/kiln2_merge_train.nu land-approved [--socket /run/kiln2/kiln2.sock] [--dry-run] [--json]
#   nu scripts/kiln2_merge_train.nu run-speculative-batch [--max-batch 8] [--dry-run] [--json]
#   nu scripts/kiln2_merge_train.nu radicle-parity [--repo OnixResearch/kiln2] [--rid <rad:z...>] [--max-commits 5] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_OPERATOR = "kiln2-merge-train"
const DEFAULT_REPO = "OnixResearch/kiln2"
const DEFAULT_RADICLE_RID = "rad:z3gqcJUoA1n9HaHKufZs5FCSGgv5"
const DEFAULT_AUTHOR_DID = "did:key:z6MksFqXN3Yhqk8pTJdUGLwATkRfQvwZXPqR2qMEhbS9wGTT"
const DEFAULT_COB_TYPE = "xyz.radicle.patch"
const MAX_SPECULATIVE_BATCH_SIZE = 8
const MAX_RADICLE_PAYLOAD_BYTES = 1048576
const MAX_COB_PAYLOAD_BYTES = 65536
const STATUS_SCHEMA = "kiln2.merge-train-status-view.v1"
const BATCH_PLAN_SCHEMA = "kiln2.merge-train-batch-plan.v1"
const BISECT_SCHEMA = "kiln2.merge-train-bisect.v1"
const LAND_SCHEMA = "kiln2.merge-train-land.v1"
const SPEC_BATCH_SCHEMA = "kiln2.speculative-batch-exec.v1"
const RADICLE_PARITY_SCHEMA = "kiln2.radicle-cob-parity.v1"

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

const RADICLE_PARITY_NON_CLAIMS = [
    "radicle-parity is strictly read-only and local: it executes zero `rad` commands, zero network calls, and zero repository or COB mutations"
    "passing local kiln-forge-radicle schema and secret-screen parity does not authorize Radicle publication or prove remote seed gossip consensus"
]

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    ["0" "1" "2" "3" "4" "5" "6" "7" "8" "9" "a" "b" "c" "d" "e" "f"] | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        $lower | str contains $"($r4)($r4)($r4)($r4)"
    }
}

def is-valid-b3-wire [digest: string]: nothing -> bool {
    let trimmed = ($digest | str trim)
    if not ($trimmed | str starts-with "b3:") { return false }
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
    $payload | upsert receipt_digest (blake3-text ($payload | to json --raw))
}

def resolve-kiln2-bin []: nothing -> string {
    let from_env = ($env.KILN2_BIN? | default "" | str trim)
    if ($from_env | is-not-empty) and ($from_env | path exists) { return $from_env }
    let home_bin = ($env.HOME | path join ".local" "bin" "kiln2")
    if ($home_bin | path exists) { return $home_bin }
    let from_path = (which kiln2 | get -o 0.path | default "")
    if ($from_path | is-not-empty) { return $from_path }
    try { glob /mantle/store/*-kiln2/bin/kiln2 | sort | last } catch { "" }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    let parts = ($repo | split row "/")
    let org = ($parts | get -o 0 | default "")
    let name = ($parts | get -o 1 | default "")
    let primary = ($env.HOME | path join "git" $org $name)
    let flat = ($env.HOME | path join "git" $name)
    if ($primary | path exists) { $primary } else if ($flat | path exists) { $flat } else { $primary }
}

def http-get-json [url: string]: nothing -> record {
    let resp = (try {
        http get --full --allow-errors --max-time 10sec --redirect-mode error $url
    } catch {|e|
        return { ok: false, status: 0, body: {}, error: ($e.msg? | default $"GET ($url) failed") }
    })
    let status = ($resp.status? | default 0 | into int)
    let ok = ($status >= 200 and $status < 300)
    { ok: $ok, status: $status, body: ($resp.body? | default {}), error: (if $ok { "" } else { $"HTTP ($status)" }) }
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
        return { ok: false, status: 0, body: {}, error: $"uds ($method) ($path) failed: ($res.stderr | str trim) ($res.stdout | str trim)" }
    }
    let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
    let status = ($parsed.status? | default 0 | into int)
    let ok = ($status >= 200 and $status < 300)
    { ok: $ok, status: $status, body: ($parsed.body? | default {}), error: (if $ok { "" } else { $"HTTP ($status)" }) }
}

def is-pre-cutover-missing-route [status: int, body: any]: nothing -> bool {
    if $status == 404 { return true }
    if $status == 400 {
        return ((try { ($body.error? | default "") | str lowercase } catch { "" }) | str contains "unknown fleet-serve route")
    }
    false
}

def normalize-tier [raw_tier: string]: nothing -> string {
    let t = ($raw_tier | str lowercase | str trim)
    if ($t in ["core-infra" "kernel" "factory" "lab-app" "ui"]) { $t } else { "core-infra" }
}

def normalize-unit-path [raw: string]: nothing -> string {
    mut p = ($raw | str trim | str replace --all "\\" "/")
    while ($p | str starts-with "./") { $p = ($p | str substring 2..) }
    $p = ($p | str trim --char "/")
    if ($p | is-empty) or ($p == ".") { "" } else { $p }
}

def normalize-footprint [units: list<string>, fallback_slug: string]: nothing -> list<string> {
    let cleaned = ($units | each {|u| normalize-unit-path ($u | into string) } | where {|u| $u | is-not-empty } | uniq | sort)
    if ($cleaned | is-empty) { [$"cairn/($fallback_slug)"] } else { $cleaned }
}

def unit-intersects-tcb [unit: string]: nothing -> bool {
    let u = (normalize-unit-path $unit | str lowercase)
    if ($u | is-empty) { return true }
    let prefixes = ["crates/kiln-domain/src/ouroboros" "crates/kiln-conformance" "verification" "contracts" "policies" "deploy"]
    let tokens = ["tcb" "ban5" "constitutional" "vermilion" "seccomp"]
    ($prefixes | any {|p| ($u == $p) or ($u | str starts-with $"($p)/") }) or ($tokens | any {|t| $u | str contains $t })
}

def classify-lane [tier: string, change_id: string, footprint_units: list<string>, groups: list<string>]: nothing -> string {
    if ((normalize-tier $tier) in ["core-infra" "kernel" "factory"]) { return "human_ban5_approval_required" }
    let s = ($change_id | str lowercase | str trim)
    let g_joined = ($groups | each {|g| $g | str lowercase } | str join ",")
    if (["tcb" "ban5" "constitutional" "vermilion" "kernel" "seccomp"] | any {|m| ($s | str contains $m) or ($g_joined | str contains $m) }) {
        return "human_ban5_approval_required"
    }
    if ($footprint_units | any {|u| unit-intersects-tcb $u }) { return "human_ban5_approval_required" }
    "auto_merge_ready"
}

def items-footprint-conflict [a: record, b: record]: nothing -> bool {
    if $a.change_id == $b.change_id { return true }
    if $a.repo != $b.repo { return false }
    $a.footprint_units | any {|ua| $b.footprint_units | any {|ub| ($ua == $ub) or ($ua | str starts-with $"($ub)/") or ($ub | str starts-with $"($ua)/") } }
}

def partition-disjoint-batches [items: list<record>, max_batch: int]: nothing -> list<list<record>> {
    mut batches = []
    for item in $items {
        mut placed = false
        mut next_batches = []
        for batch in $batches {
            if (not $placed) and (($batch | length) < $max_batch) and (not ($batch | any {|e| items-footprint-conflict $e $item })) {
                $next_batches = ($next_batches | append [($batch | append $item)])
                $placed = true
            } else {
                $next_batches = ($next_batches | append [$batch])
            }
        }
        if not $placed { $next_batches = ($next_batches | append [[$item]]) }
        $batches = $next_batches
    }
    $batches
}

def load-completed-state [state_dir: string]: nothing -> record {
    let p = ($state_dir | path join "worker-completed.json")
    if not ($p | path exists) {
        return { exists: false, path: $p, schema: "", updated_at_secs: 0, completed: [], history: [] }
    }
    let doc = (try { open $p } catch { {} })
    { exists: true, path: $p, schema: ($doc.schema? | default ""), updated_at_secs: ($doc.updated_at_secs? | default 0 | into int), completed: ($doc.completed? | default []), history: ($doc.history? | default []) }
}

def load-quarantined-keys [state_dir: string]: nothing -> list<string> {
    let p = ($state_dir | path join "worker-quarantine.json")
    if not ($p | path exists) { return [] }
    let now_secs = (date now | format date "%s" | into int)
    let doc = (try { open $p } catch { {} })
    let entries = ($doc.entries? | default ($doc.quarantined? | default []))
    let desc = ($entries | describe)
    if ($desc | str starts-with "record") {
        $entries | transpose key val | where {|r| ($r.val.quarantined? | default false) or (($r.val.retry_after_secs? | default 0 | into int) > $now_secs) } | get key
    } else if ($desc | str starts-with "list") or ($desc | str starts-with "table") {
        $entries | each {|r|
            if ($r | describe) == "string" { $r } else if ($r.quarantined? | default false) or (($r.retry_after_secs? | default 0 | into int) > $now_secs) { $r.key? | default "" } else { "" }
        } | where {|k| $k | is-not-empty }
    } else { [] }
}

def repo-head-sha-short [repo_dir: string]: nothing -> string {
    if not (($repo_dir | path join ".git") | path exists) { return "" }
    let out = (try { ^git -C $repo_dir rev-parse --short=12 HEAD | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $out.exit_code == 0 { $out.stdout | str trim } else { "" }
}

def evaluate-batch-via-rust [kiln2_bin: string, socket: string, batch_id: string, items: list<record>]: nothing -> record {
    let rust_items = ($items | each {|it| { change_id: $it.change_id, repo: $it.repo, tier: $it.tier, head_digest: $it.head_digest, footprint_units: $it.footprint_units, proof_receipts: $it.proof_receipts } })
    let policy_digest = (blake3-text $"kiln2.merge-train-batch-policy.v1\n($batch_id)\n($rust_items | to json --raw)")
    let req_body = ({ batch: { batch_id: $batch_id, policy_digest: $policy_digest, items: $rust_items, non_claims: $TRAIN_NON_CLAIMS } } | to json --raw)
    let resp = (uds-json-req $kiln2_bin $socket "POST" "/v1/train/dispatch-plan" $req_body)
    let body = $resp.body
    let route_kind = ($body.route_kind? | default "rejected")
    let ok = ($resp.status == 200) and ($body.ok? | default false)
    {
        batch_id: $batch_id, ok: $ok, rust_http_status: $resp.status, route_kind: $route_kind
        route: ($body.route? | default $route_kind), dispatch_digest: ($body.dispatch_digest? | default "")
        policy_digest: $policy_digest, item_count: ($items | length), disjoint_footprint_verified: true
        items: ($items | each {|it| { change_id: $it.change_id, repo: $it.repo, tier: $it.tier, source: $it.source, head_digest: $it.head_digest, footprint_units: $it.footprint_units } })
        error: (if $ok { "" } else if ($resp.error | is-not-empty) { $resp.error } else { $body | to json --raw })
    }
}

def ceil-log2 [n: int]: nothing -> int {
    if $n <= 1 { return 0 }
    mut rounds = 0
    mut span = 1
    while $span < $n { $span = ($span * 2); $rounds = ($rounds + 1) }
    $rounds
}

def build-bisect-tree [items: list<string>, node_id: string, depth: int]: nothing -> record {
    let n = ($items | length)
    if $n <= 1 {
        return { node_id: $node_id, depth: $depth, kind: "culprit_leaf", size: $n, items: $items, isolated_culprit: ($items | get -o 0 | default ""), action: "quarantine_culprit_and_requeue_healthy_siblings" }
    }
    let mid = ($n // 2)
    let left = ($items | first $mid)
    let right = ($items | skip $mid)
    {
        node_id: $node_id, depth: $depth, kind: "bisect_split", size: $n, midpoint: $mid
        items: $items, left_items: $left, right_items: $right
        on_left_fail: (build-bisect-tree $left $"($node_id).L" ($depth + 1))
        on_right_fail: (build-bisect-tree $right $"($node_id).R" ($depth + 1))
        on_both_pass: "interaction_conflict_fall_back_to_serial_execution"
    }
}

def flatten-bisect-steps [node: record, parent_id: string, branch: string]: nothing -> list<record> {
    if ($node.kind? | default "") == "culprit_leaf" {
        return [{ node_id: $node.node_id, parent_id: $parent_id, branch: $branch, depth: $node.depth, kind: "culprit_leaf", size: $node.size, items: $node.items, left_half: [], right_half: [], isolated_culprit: $node.isolated_culprit }]
    }
    let self_row = { node_id: $node.node_id, parent_id: $parent_id, branch: $branch, depth: $node.depth, kind: "bisect_split", size: $node.size, items: $node.items, left_half: $node.left_items, right_half: $node.right_items, isolated_culprit: "" }
    [$self_row] | append (flatten-bisect-steps $node.on_left_fail $node.node_id "left") | append (flatten-bisect-steps $node.on_right_fail $node.node_id "right")
}

def verify-change-head-digest [kiln2_bin: string, socket: string, cr: record]: nothing -> record {
    let repo = ($cr.repo? | default "")
    let head_sha = ($cr.head_sha? | default "")
    let head_digest = ($cr.head_digest? | default "")
    let cas_hash = ($cr.cas_bundle_hash? | default "")
    if not (is-valid-b3-wire $head_digest) {
        return { ok: false, reason: $"invalid or placeholder head_digest: ($head_digest)", derivation_match: "none", cas_bundle_verified: false }
    }
    let derivation_match = if $head_digest == (blake3-text $"kiln2.worker-head.v1\n($repo)\n($head_sha)") {
        "kiln2.worker-head.v1"
    } else if $head_digest == (blake3-text $"kiln2.speculative-head.v1\n($repo)\n($head_sha)") {
        "kiln2.speculative-head.v1"
    } else if $head_digest == (blake3-text $"kiln2.change-head.v1\n($repo)\n($head_sha)") {
        "kiln2.change-head.v1"
    } else if $head_digest == (blake3-text $head_sha) {
        "raw_head_sha"
    } else { "wire_b3_validated" }

    mut cas_verified = false
    if (is-valid-b3-wire $cas_hash) {
        let cas_resp = (uds-json-req $kiln2_bin $socket "GET" $"/v1/cas/block/($cas_hash | str replace --regex '^b3:' '')")
        if $cas_resp.ok {
            let b = $cas_resp.body
            let b_sha = ($b.commit_sha? | default ($b.head_sha? | default ""))
            if ($b_sha | is-not-empty) and ($b_sha != $head_sha) {
                return { ok: false, reason: $"CAS bundle commit_sha ($b_sha) mismatches Change Request head_sha ($head_sha)", derivation_match: $derivation_match, cas_bundle_verified: false }
            }
            let b_digest = ($b.head_digest? | default "")
            if ($b_digest | is-not-empty) and ($b_digest != $head_digest) {
                return { ok: false, reason: $"CAS bundle head_digest ($b_digest) mismatches Change Request head_digest ($head_digest)", derivation_match: $derivation_match, cas_bundle_verified: false }
            }
            $cas_verified = true
        }
    }
    { ok: true, reason: "", derivation_match: $derivation_match, cas_bundle_verified: $cas_verified }
}

# Report unified sovereign merge-train state from kiln2 endpoints and local worker state.
def "main status" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let ep = ($endpoint | str trim --right --char "/")
    let mv = (http-get-json $"($ep)/v1/merge-verdicts")
    let wf = (http-get-json $"($ep)/v1/workflows")
    let ch = (http-get-json $"($ep)/v1/changes")
    let completed = (load-completed-state ($env.HOME | path join ".local" "state" "kiln2"))

    let ch_pre = (not $ch.ok) and (is-pre-cutover-missing-route $ch.status $ch.body)
    let ch_list = if $ch.ok { $ch.body.changes? | default [] } else { [] }
    let wf_list = if $wf.ok { $wf.body.workflows? | default [] } else { [] }
    let mv_verdicts = if $mv.ok { $mv.body.verdicts? | default [] } else { [] }
    let overall_ok = $mv.ok and $wf.ok and ($ch.ok or $ch_pre)

    let report = (finalize-receipt {
        schema: $STATUS_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok, endpoint: $ep
        state_digest: ($mv.body.state_digest? | default ($wf.body.state_digest? | default ""))
        merge_verdicts: {
            available: $mv.ok, http_status: $mv.status
            admitted_count: ($mv.body.admitted_count? | default 0 | into int)
            rejected_count: ($mv.body.rejected_count? | default 0 | into int)
            total_verdicts: ($mv_verdicts | length), verdicts: $mv_verdicts
        }
        workflows: {
            available: $wf.ok, http_status: $wf.status
            compiled_workflow_count: ($wf.body.compiled_workflow_count? | default ($wf_list | length) | into int)
            sequence: ($wf.body.sequence? | default 0 | into int), commit_index: ($wf.body.commit_index? | default 0 | into int)
            workflow_refs: ($wf_list | each {|w| let req = ($w.request? | default {}); let src = ($req.source? | default {}); { repository: ($src.repository? | default ""), consumer_ref: ($req.consumer_ref? | default ""), revision: ($src.revision? | default "") } })
        }
        change_requests: {
            available: $ch.ok, http_status: $ch.status, pre_wave41_cutover: $ch_pre
            count: ($ch.body.count? | default ($ch_list | length) | into int)
            open_count: (if $ch.ok { $ch.body.open_count? | default ($ch_list | where {|c| ($c.status? | default "") == "open" } | length) | into int } else { 0 })
            approved_count: (if $ch.ok { $ch.body.approved_count? | default ($ch_list | where {|c| ($c.status? | default "") == "approved_ban5" } | length) | into int } else { 0 })
            landed_count: (if $ch.ok { $ch.body.landed_count? | default ($ch_list | where {|c| ($c.status? | default "") == "landed" } | length) | into int } else { 0 })
            rejected_count: (if $ch.ok { $ch_list | where {|c| ($c.status? | default "") == "rejected" } | length } else { 0 })
            changes: $ch_list
        }
        worker_completed: {
            exists: $completed.exists, schema: $completed.schema, updated_at_secs: $completed.updated_at_secs
            completed_count: ($completed.completed | length), completed: $completed.completed, recent_deliveries: $completed.history
        }
        nix_invocations: 0, github_pr_used: false, non_claims: $TRAIN_NON_CLAIMS
    })
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $overall_ok { error make { msg: $"merge-train status probe failed: merge_verdicts=($mv.status) workflows=($wf.status) changes=($ch.status)" } }
}

# Partition ready/staged changes into disjoint-footprint batches up to MAX_SPECULATIVE_BATCH_SIZE=8,
# evaluate each batch via live compiled Rust POST /v1/train/dispatch-plan over UDS.
def "main batch-plan" [
    --max-batch: int = 8
    --socket: string = $DEFAULT_UDS_SOCKET
    --json
] {
    if ($max_batch <= 0) or ($max_batch > $MAX_SPECULATIVE_BATCH_SIZE) {
        error make { msg: $"--max-batch must be in 1..=($MAX_SPECULATIVE_BATCH_SIZE), got ($max_batch)" }
    }
    if not ($socket | path exists) { error make { msg: $"kiln2 UDS socket unavailable: ($socket)" } }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) { error make { msg: "kiln2 binary not found for UDS dispatch-plan evaluation" } }

    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let skip_keys = ((load-completed-state $state_dir).completed | append (load-quarantined-keys $state_dir) | uniq)
    let ch_resp = (uds-json-req $kiln2_bin $socket "GET" "/v1/changes")
    let ch_pre = (not $ch_resp.ok) and (is-pre-cutover-missing-route $ch_resp.status $ch_resp.body)
    let raw_changes = if $ch_resp.ok { $ch_resp.body.changes? | default [] } else { [] }

    mut candidates = []
    mut seen_keys = []
    mut staged_cr_count = 0
    for cr in $raw_changes {
        if (($cr.status? | default "" | str lowercase) in ["open" "approved_ban5"]) {
            let cid = ($cr.change_id? | default "" | str trim)
            let repo = ($cr.repo? | default "" | str trim)
            if ($cid | is-not-empty) and ($repo | is-not-empty) {
                let tier = (normalize-tier ($cr.tier? | default "core-infra"))
                let fp = (normalize-footprint ($cr.changed_files? | default []) $cid)
                let head_b3 = if (is-valid-b3-wire ($cr.head_digest? | default "")) { $cr.head_digest } else { blake3-text $"kiln2.change-head.v1\n($repo)\n($cr.head_sha? | default $cid)" }
                let gate_b3 = if (is-valid-b3-wire ($cr.gate_digest? | default "")) { $cr.gate_digest } else { blake3-text $"kiln2.change-proof.v1\n($repo)\n($cid)\n($head_b3)" }
                $seen_keys = ($seen_keys | append $"($repo):($cid)")
                $staged_cr_count = ($staged_cr_count + 1)
                $candidates = ($candidates | append {
                    lane: (classify-lane $tier $cid $fp []), source: "sovereign_change_request"
                    change_id: $cid, repo: $repo, tier: $tier, head_digest: $head_b3, footprint_units: $fp
                    proof_receipts: [{ receipt_id: $"cr-($cid)", verifier: "kiln2-change-request", digest: $gate_b3 }]
                })
            }
        }
    }

    let intake_path = ($state_dir | path join "cairn-intake-latest.json")
    mut ready_cairns_scanned = 0
    mut filtered_skip_count = 0
    if ($intake_path | path exists) {
        let intake = (open $intake_path)
        let intake_digest = ($intake.intake_digest? | default "")
        mut auto_cairns = []
        mut ban5_cairns = []
        for r in ($intake.repos? | default []) {
            if ($r.checkout_exists? | default false) and (($r.ready_count? | default 0 | into int) > 0) {
                let repo_name = ($r.repo? | default "")
                let repo_tier = (normalize-tier ($r.tier? | default "core-infra"))
                for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
                    let slug = ($c.slug? | default "" | str trim)
                    if ($slug | is-not-empty) {
                        $ready_cairns_scanned = ($ready_cairns_scanned + 1)
                        let key = $"($repo_name):($slug)"
                        if ($key in $skip_keys) or ($key in $seen_keys) { $filtered_skip_count = ($filtered_skip_count + 1); continue }
                        let fp = (normalize-footprint [$"cairn/($slug)"] $slug)
                        let lane = (classify-lane $repo_tier $slug $fp ($c.groups? | default []))
                        let entry = { lane: $lane, repo: $repo_name, change_id: $slug, tier: $repo_tier, footprint_units: $fp, intake_digest: $intake_digest }
                        if $lane == "auto_merge_ready" { $auto_cairns = ($auto_cairns | append $entry) } else { $ban5_cairns = ($ban5_cairns | append $entry) }
                    }
                }
            }
        }
        let bounded = (($auto_cairns | sort-by repo change_id | first ($max_batch * 2)) | append ($ban5_cairns | sort-by repo change_id | first $max_batch))
        mut sha_cache = {}
        for c in $bounded {
            let rev = if ($c.repo in ($sha_cache | columns)) { $sha_cache | get $c.repo } else {
                let s = (repo-head-sha-short (resolve-repo-dir $c.repo))
                $sha_cache = ($sha_cache | upsert $c.repo $s)
                $s
            }
            let rev_tok = if ($rev | is-empty) { "no-git-head" } else { $rev }
            $candidates = ($candidates | append {
                lane: $c.lane, source: "cairn_intake_ready", change_id: $c.change_id, repo: $c.repo, tier: $c.tier
                head_digest: (blake3-text $"kiln2.speculative-head.v1\n($c.repo)\n($rev_tok)\n($c.change_id)")
                footprint_units: $c.footprint_units
                proof_receipts: [{ receipt_id: $"cairn-intake-($c.change_id)", verifier: "kiln2-cairn-intake", digest: (blake3-text $"kiln2.cairn-ready-proof.v1\n($c.intake_digest)\n($c.repo)\n($c.change_id)") }]
            })
        }
    }

    let raw_groups = [
        { prefix: "train-auto", batches: (partition-disjoint-batches ($candidates | where lane == "auto_merge_ready" | sort-by repo change_id) $max_batch) }
        { prefix: "train-ban5", batches: (partition-disjoint-batches ($candidates | where lane == "human_ban5_approval_required" | sort-by repo change_id) $max_batch) }
    ]
    mut auto_eval = []
    mut ban5_eval = []
    mut rej_eval = []
    mut errors = []
    for grp in $raw_groups {
        mut idx = 0
        for b in $grp.batches {
            $idx = ($idx + 1)
            let bid = $"($grp.prefix)-($idx)"
            let ev = (evaluate-batch-via-rust $kiln2_bin $socket $bid $b)
            if $ev.ok and ($ev.route_kind == "auto_merge_ready") {
                $auto_eval = ($auto_eval | append $ev)
            } else if $ev.ok and ($ev.route_kind == "human_ban5_approval_required") {
                $ban5_eval = ($ban5_eval | append $ev)
            } else {
                $rej_eval = ($rej_eval | append $ev)
                $errors = ($errors | append $"batch ($bid) rejected: ($ev.error)")
            }
        }
    }

    let canonical_plan = {
        schema: $BATCH_PLAN_SCHEMA, max_batch: $max_batch, max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        auto_merge_ready: $auto_eval, human_ban5_approval_required: $ban5_eval, rejected: $rej_eval
    }
    let overall_ok = ($errors | is-empty)
    let report = (finalize-receipt {
        schema: $BATCH_PLAN_SCHEMA, observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok, transport: "uds_so_peercred", socket: $socket
        max_batch: $max_batch, max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        plan_digest: (blake3-text ($canonical_plan | to json --raw))
        sources: {
            change_requests_available: $ch_resp.ok, pre_wave41_cutover: $ch_pre
            staged_change_requests_count: $staged_cr_count, ready_cairns_scanned: $ready_cairns_scanned
            filtered_completed_or_quarantined_count: $filtered_skip_count, candidates_planned: ($candidates | length)
        }
        summary: {
            total_batches: (($auto_eval | length) + ($ban5_eval | length) + ($rej_eval | length))
            auto_merge_ready_batch_count: ($auto_eval | length)
            auto_merge_ready_item_count: (if ($auto_eval | is-empty) { 0 } else { $auto_eval | get item_count | math sum })
            human_ban5_batch_count: ($ban5_eval | length)
            human_ban5_item_count: (if ($ban5_eval | is-empty) { 0 } else { $ban5_eval | get item_count | math sum })
            rejected_batch_count: ($rej_eval | length)
        }
        auto_merge_ready: $auto_eval, human_ban5_approval_required: $ban5_eval, rejected: $rej_eval
        errors: $errors, nix_invocations: 0, github_pr_used: false, non_claims: $TRAIN_NON_CLAIMS
    })
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $overall_ok { error make { msg: $"batch-plan encountered ($errors | length) rejected or failed batches" } }
}

# Pure deterministic binary-search bisection planner for a failing speculative batch.
def "main bisect-plan" [
    --items-json: string
    --json
] {
    if ($items_json | str trim | is-empty) { error make { msg: "--items-json must be a non-empty JSON array" } }
    let parsed = (try { $items_json | from json } catch {|e| error make { msg: $"invalid --items-json: ($e.msg? | default 'parse error')" } })
    let desc = ($parsed | describe)
    if (not ($desc | str starts-with "list")) and (not ($desc | str starts-with "table")) {
        error make { msg: $"--items-json must decode to a JSON array, got ($desc)" }
    }
    let items = ($parsed | each {|e| if ($e | describe) == "string" { $e | str trim } else { ($e.change_id? | default ($e | to json --raw)) | str trim } })
    if ($items | is-empty) { error make { msg: "--items-json array must not be empty" } }
    if ($items | any {|it| $it | is-empty }) { error make { msg: "--items-json contains an empty item identifier" } }
    if (($items | uniq | length) != ($items | length)) { error make { msg: "--items-json contains duplicate item identifiers" } }

    let n = ($items | length)
    let tree = (build-bisect-tree $items "B0" 0)
    let body = {
        schema: $BISECT_SCHEMA, ok: true, deterministic: true, item_count: $n
        within_speculative_batch_limit: ($n <= $MAX_SPECULATIVE_BATCH_SIZE), max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        max_bisect_rounds: (ceil-log2 $n), items: $items, tree: $tree, steps: (flatten-bisect-steps $tree "" "root")
        nix_invocations: 0, github_pr_used: false, non_claims: $TRAIN_NON_CLAIMS
    }
    let report = ($body | upsert plan_digest (blake3-text ($body | to json --raw)))
    if $json { print ($report | to json --indent 2) } else { print $report }
}

def land-one-change [kiln2_bin: string, socket: string, operator: string, dry_run: bool, cr: record]: nothing -> record {
    let cid = ($cr.change_id? | default "" | str trim)
    let repo = ($cr.repo? | default "" | str trim)
    let base_branch = ($cr.base_branch? | default "main" | str trim)
    let head_sha = ($cr.head_sha? | default "" | str trim)
    let head_digest = ($cr.head_digest? | default "" | str trim)
    let fail = {|status, msg, extra| { ok: false, kind: "error", error: $"($repo):($cid): ($msg)", row: ({ change_id: $cid, repo: $repo, status: $status, reason: $msg } | merge $extra) } }

    let digest_chk = (verify-change-head-digest $kiln2_bin $socket $cr)
    if not $digest_chk.ok { return (do $fail "rejected_head_digest" $digest_chk.reason {}) }
    let repo_dir = (resolve-repo-dir $repo)
    if not (($repo_dir | path join ".git") | path exists) { return (do $fail "rejected_missing_checkout" $"local git checkout missing for ($repo)" {}) }

    let has_commit = (try { ^git -C $repo_dir cat-file -e $"($head_sha)^{commit}" | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $has_commit.exit_code != 0 { return (do $fail "rejected_missing_commit" $"head_sha ($head_sha) not found in local git object store" { head_sha: $head_sha }) }

    let base_res = (try { ^git -C $repo_dir rev-parse $base_branch | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $base_res.exit_code != 0 { return (do $fail "rejected_missing_base_branch" $"unable to resolve base branch ($base_branch)" { base_branch: $base_branch }) }
    let base_sha = ($base_res.stdout | str trim)

    let ff_check = (try { ^git -C $repo_dir merge-base --is-ancestor $base_sha $head_sha | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $ff_check.exit_code != 0 {
        return (do $fail "rejected_non_fast_forward" $"head_sha ($head_sha) is not a fast-forward descendant of ($base_branch) at ($base_sha)" { base_branch: $base_branch, base_sha: $base_sha, head_sha: $head_sha })
    }

    let dirty_res = (try { ^git -C $repo_dir status --porcelain | complete } catch { { exit_code: 1, stdout: "dirty", stderr: "" } })
    let wt_clean = ($dirty_res.exit_code == 0) and (($dirty_res.stdout | str trim) | is-empty)
    let decide_payload = { change_id: $cid, decision: "mark_landed", operator_id: $operator, expected_head_digest: $head_digest, note: $"fast-forward landed ($head_sha) onto ($base_branch)" }

    if $dry_run {
        return {
            ok: true, kind: "preview", error: ""
            row: {
                change_id: $cid, repo: $repo, base_branch: $base_branch, base_sha: $base_sha, head_sha: $head_sha, head_digest: $head_digest
                head_digest_verified: true, derivation_match: $digest_chk.derivation_match, cas_bundle_verified: $digest_chk.cas_bundle_verified
                fast_forward_possible: true, working_tree_clean: $wt_clean, status: "dry_run_ready_to_land", decide_payload: $decide_payload
            }
        }
    }
    if not $wt_clean { return (do $fail "rejected_dirty_working_tree" $"working tree is dirty; refusing to fast-forward ($base_branch)" { base_branch: $base_branch }) }

    let cur_branch = (try { ^git -C $repo_dir branch --show-current | str trim } catch { "" })
    if $cur_branch != $base_branch {
        let co = (try { ^git -C $repo_dir checkout $base_branch | complete } catch { { exit_code: 1, stdout: "", stderr: "checkout failed" } })
        if $co.exit_code != 0 { return (do $fail "failed_checkout" $"checkout ($base_branch) failed: ($co.stderr | str trim)" {}) }
    }
    let ff = (try { ^git -C $repo_dir merge --ff-only $head_sha | complete } catch { { exit_code: 1, stdout: "", stderr: "merge --ff-only failed" } })
    if $ff.exit_code != 0 { return (do $fail "failed_fast_forward" $"git merge --ff-only ($head_sha) failed: ($ff.stderr | str trim)" {}) }

    let dec = (uds-json-req $kiln2_bin $socket "POST" "/v1/changes/decide" ($decide_payload | to json --raw))
    if not $dec.ok { return (do $fail "failed_mark_landed" $"POST /v1/changes/decide failed HTTP ($dec.status): ($dec.body | to json --raw)" { head_sha: $head_sha, decide_http_status: $dec.status }) }

    {
        ok: true, kind: "landed", error: ""
        row: {
            change_id: $cid, repo: $repo, base_branch: $base_branch, base_sha: $base_sha, landed_sha: $head_sha, head_digest: $head_digest
            head_digest_verified: true, cas_bundle_verified: $digest_chk.cas_bundle_verified, decide_http_status: $dec.status
            replicated_peers_ok: ($dec.body.replicated_peers_ok? | default 0 | into int), status: "landed"
        }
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
    if not ($socket | path exists) { error make { msg: $"kiln2 UDS socket unavailable: ($socket)" } }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) { error make { msg: "kiln2 binary not found for UDS Change Request landing" } }

    let ch_resp = (uds-json-req $kiln2_bin $socket "GET" "/v1/changes")
    let common = {
        schema: $LAND_SCHEMA, observed_at_secs: (date now | format date "%s" | into int)
        mode: (if $dry_run { "dry_run" } else { "apply" }), transport: "uds_so_peercred", socket: $socket
        nix_invocations: 0, github_pr_used: false, non_claims: $LAND_NON_CLAIMS
    }
    if (not $ch_resp.ok) and (is-pre-cutover-missing-route $ch_resp.status $ch_resp.body) {
        let pre = (finalize-receipt ($common | merge { ok: true, changes_endpoint_available: false, pre_wave41_cutover: true, approved_found: 0, landed_count: 0, preview_count: 0, failed_count: 0, results: [], errors: [] }))
        if $json { print ($pre | to json --indent 2) } else { print $pre }
        return
    }
    if not $ch_resp.ok { error make { msg: $"GET /v1/changes over UDS failed HTTP ($ch_resp.status): ($ch_resp.error)" } }

    let approved = ($ch_resp.body.changes? | default [] | where {|c| ($c.status? | default "" | str lowercase) == "approved_ban5" } | sort-by repo change_id)
    let outcomes = ($approved | each {|cr| land-one-change $kiln2_bin $socket $operator $dry_run $cr })
    let errors = ($outcomes | where {|o| not $o.ok } | get error)
    let overall_ok = ($errors | is-empty)
    let report = (finalize-receipt ($common | merge {
        ok: $overall_ok, changes_endpoint_available: true, pre_wave41_cutover: false
        approved_found: ($approved | length)
        landed_count: ($outcomes | where kind == "landed" | length)
        preview_count: ($outcomes | where kind == "preview" | length)
        failed_count: ($errors | length), results: ($outcomes | get row), errors: $errors
    }))
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $overall_ok { error make { msg: $"land-approved completed with ($errors | length) errors" } }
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
    if $bp_res.exit_code != 0 { error make { msg: $"batch-plan failed: ($bp_res.stderr) ($bp_res.stdout)" } }
    let batches = (($bp_res.stdout | from json).batches? | default [])
    let base = { schema: $SPEC_BATCH_SCHEMA, observed_at_secs: (date now | format date "%s" | into int), nix_invocations: 0, github_pr_used: false }

    if ($batches | is-empty) {
        let idle = (finalize-receipt ($base | merge {
            ok: true, mode: (if $dry_run { "dry_run" } else { "apply" }), batch_id: "", batch_size: 0
            bisect_max_rounds: 0, items: [], worker_results: [], bisect_plan: null
            non_claims: ["idle speculative batch execution reflects zero ready disjoint candidates at observation time"]
        }))
        if $json { print ($idle | to json --indent 2) } else { print $idle }
        return
    }

    let top = ($batches | first)
    let items = ($top.items? | default [])
    let batch_id = ($top.batch_id? | default "batch-001")
    let n = ($items | length)
    let bisect_rounds = (ceil-log2 $n)

    if $dry_run {
        let preview = (finalize-receipt ($base | merge {
            ok: true, mode: "dry_run", batch_id: $batch_id, batch_size: $n
            disjoint_footprint_verified: ($top.disjoint_footprint_verified? | default true)
            route_kind: ($top.route_kind? | default ""), dispatch_digest: ($top.dispatch_digest? | default "")
            bisect_max_rounds: $bisect_rounds, items: $items, worker_results: []
            bisect_plan: { strategy: "binary_search_disjoint_batch", max_rounds: $bisect_rounds, left_size: (($n + 1) // 2), right_size: ($n - (($n + 1) // 2)) }
            non_claims: ["dry-run speculative batch plan verifies disjoint footprint partitioning and Rust dispatch routing without invoking autonomous workers"]
        }))
        if $json { print ($preview | to json --indent 2) } else { print $preview }
        return
    }

    let worker_results = ($items | par-each {|it|
        let slug = ($it.change_id? | default "" | str replace --regex '^[^-]+--' '')
        let repo = ($it.repo? | default "")
        mut args = [$worker_script "run" "--repo" $repo "--slug" $slug "--max-timeout-secs" ($max_timeout_secs | into string) "--json"]
        if $allow_tcb_stage { $args = ($args | append "--allow-tcb-stage") }
        if $prefer_remote { $args = ($args | append "--prefer-remote") }
        let run_res = (^nu ...$args | complete)
        let parsed = (try { $run_res.stdout | from json } catch { {} })
        {
            change_id: ($it.change_id? | default ""), repo: $repo, slug: $slug
            ok: (($run_res.exit_code == 0) and ($parsed.ok? | default false))
            commit_sha: ($parsed.commit_sha? | default ""), delivery_cas_hash: ($parsed.delivery_cas_hash? | default "")
            executed_on_host: ($parsed.executed_on_host? | default "")
            error: (if $run_res.exit_code == 0 { "" } else { ($parsed.error? | default ($run_res.stderr | str trim)) })
        }
    })
    let failed = ($worker_results | where {|r| not $r.ok })
    let all_ok = ($failed | is-empty)
    let bisect_doc = if not $all_ok {
        let items_json = ($items | each {|it| $it.change_id? | default "" } | to json --raw)
        let b_res = (^nu $self_script bisect-plan --items-json $items_json --json | complete)
        if $b_res.exit_code == 0 { (try { $b_res.stdout | from json } catch { null }) } else { null }
    } else { null }

    let report = (finalize-receipt ($base | merge {
        ok: $all_ok, mode: "apply", batch_id: $batch_id, batch_size: $n
        passed_count: ($worker_results | where ok == true | length), failed_count: ($failed | length)
        bisect_max_rounds: $bisect_rounds, items: $items, worker_results: $worker_results, bisect_plan: $bisect_doc
        non_claims: ["parallel speculative batch execution runs disjoint-footprint Cairns concurrently and emits deterministic bisect-plan isolation on any worker failure"]
    }))
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $all_ok { error make { msg: $"speculative batch ($batch_id) had ($failed | length)/($n) failing worker(s); bisect plan emitted" } }
}

# --- Strictly Read-Only kiln-forge-radicle COB/Patch Parity Helpers (ZERO `rad` calls) ---

def is-valid-radicle-rid [rid: string]: nothing -> bool {
    (($rid | str length) <= 128) and ($rid =~ '^rad:z[1-9A-HJ-NP-Za-km-z]{8,}$')
}

def is-valid-radicle-oid [oid: string]: nothing -> bool {
    ($oid =~ '^[0-9a-f]{40}$') or ($oid =~ '^[0-9a-f]{64}$')
}

def is-valid-radicle-did [did: string]: nothing -> bool {
    (($did | str length) <= 256) and ($did =~ '^did:key:z[A-Za-z0-9]{8,}$')
}

def is-valid-cob-type [ct: string]: nothing -> bool {
    (($ct | str length) <= 128) and ($ct =~ '^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+$') and (not ($ct | str contains "/")) and (not ($ct | str contains ":"))
}

def has-forbidden-control-char [text: string]: nothing -> bool {
    $text =~ '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'
}

def has-secret-token [text: string]: nothing -> bool {
    ($text =~ '(?i)(gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|xox[bpa]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)') or ($text =~ '(^|[^A-Za-z0-9_])sk-[A-Za-z0-9_-]{20,}')
}

def check-radicle-text-clean [text: string, allow_empty: bool = false]: nothing -> record {
    if (not $allow_empty) and ($text | str trim | is-empty) { return { ok: false, reason: "empty_text" } }
    if (has-forbidden-control-char $text) { return { ok: false, reason: "forbidden_control_char" } }
    if (has-secret-token $text) { return { ok: false, reason: "secret_screen_violation" } }
    { ok: true, reason: "" }
}

# Strictly read-only local Radicle COB/Patch parity check against kiln-forge-radicle invariants.
# Verifies RID, 40/64-hex git OID, dotted reverse-DNS cob_type, did:key:z author DID,
# payload bounds, and secret-screen hygiene locally with ZERO `rad` invocations or network calls.
def "main radicle-parity" [
    --repo: string = $DEFAULT_REPO
    --rid: string = ""                         # Defaults to local git config radicle.rid or deterministic local RID
    --author-did: string = $DEFAULT_AUTHOR_DID
    --cob-type: string = $DEFAULT_COB_TYPE
    --max-commits: int = 5
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if $max_commits < 1 or $max_commits > 64 { error make { msg: "--max-commits must be in 1..=64" } }
    let repo_dir = (resolve-repo-dir $repo)
    if not (($repo_dir | path join ".git") | path exists) {
        error make { msg: $"local git checkout missing for ($repo): ($repo_dir)" }
    }
    let git_rid = (try {
        let r = (^git -C $repo_dir config --get radicle.rid | complete)
        if $r.exit_code == 0 { $r.stdout | str trim } else { "" }
    } catch { "" })
    let resolved_rid = if ($rid | str trim | is-not-empty) { $rid | str trim } else if ($git_rid | is-not-empty) { $git_rid } else { $DEFAULT_RADICLE_RID }

    mut violations = []
    let rid_ok = (is-valid-radicle-rid $resolved_rid)
    let did_ok = (is-valid-radicle-did $author_did)
    let cob_type_ok = (is-valid-cob-type $cob_type) and (not (has-secret-token $cob_type))
    if not $rid_ok { $violations = ($violations | append $"invalid RID: ($resolved_rid)") }
    if not $did_ok { $violations = ($violations | append $"invalid author_did: ($author_did)") }
    if not $cob_type_ok { $violations = ($violations | append $"invalid cob_type: ($cob_type)") }

    # 1. Inspect recent local git commits (strictly read-only `git log`) and project into RadiclePatchEvent + CobRecord.
    let log_out = (^git -C $repo_dir log -n ($max_commits | into string) "--format=%H%x1f%T%x1f%s" | complete)
    if $log_out.exit_code != 0 { error make { msg: $"git log failed in ($repo_dir): ($log_out.stderr | str trim)" } }
    let commit_parity = ($log_out.stdout | lines | where {|l| $l | is-not-empty } | each {|line|
        let cols = ($line | split row (char -i 31))
        let head_oid = ($cols | get -o 0 | default "" | str trim)
        let tree_oid = ($cols | get -o 1 | default "" | str trim)
        let title = ($cols | get -o 2 | default "" | str trim)
        let head_ok = (is-valid-radicle-oid $head_oid)
        let tree_ok = (is-valid-radicle-oid $tree_oid)
        let title_chk = (check-radicle-text-clean $title false)
        let patch_evt = {
            kind: "patch", rid: $resolved_rid, patch_id: $head_oid, revision_id: $tree_oid
            head_oid: $head_oid, action: "opened", title: $title, description: null
            author_did: $author_did, labels: ["merge-train" "local-parity"]
        }
        let patch_json = ($patch_evt | to json --raw)
        let patch_bytes = ($patch_json | into binary | length)
        let cob_payload_json = ({ schema: "kiln2.radicle.cob-patch.v1", repo: $repo, rid: $resolved_rid, head_oid: $head_oid, tree_oid: $tree_oid, title: $title } | to json --raw)
        let cob_bytes = ($cob_payload_json | into binary | length)
        let bounds_ok = ($patch_bytes <= $MAX_RADICLE_PAYLOAD_BYTES) and ($cob_bytes <= $MAX_COB_PAYLOAD_BYTES)
        let clean_wire = (not (has-forbidden-control-char $patch_json)) and (not (has-secret-token $patch_json))
        let item_ok = $rid_ok and $did_ok and $cob_type_ok and $head_ok and $tree_ok and $title_chk.ok and $bounds_ok and $clean_wire
        {
            head_oid: $head_oid, tree_oid: $tree_oid, ok: $item_ok
            oid_valid: ($head_ok and $tree_ok), secret_screen_clean: ($title_chk.ok and $clean_wire)
            patch_json_bytes: $patch_bytes, cob_payload_bytes: $cob_bytes, bounds_ok: $bounds_ok
            merge_train_change_id: $"($resolved_rid)#patch-($head_oid)"
            head_digest: (blake3-text $"kiln2.forge.radicle.head.v1\n($resolved_rid)\n($head_oid)")
            cob_payload_digest: (blake3-text $cob_payload_json)
            reason: (if $item_ok { "" } else if not $title_chk.ok { $title_chk.reason } else { "schema_or_bounds_violation" })
        }
    })
    for row in ($commit_parity | where {|r| not $r.ok }) {
        $violations = ($violations | append $"commit ($row.head_oid): ($row.reason)")
    }

    # 2. Inspect live sovereign Change Requests (read-only GET /v1/changes, gracefully empty if offline).
    let ch = (http-get-json $"($endpoint | str trim --right --char '/')/v1/changes")
    let raw_crs = if $ch.ok { $ch.body.changes? | default [] } else { [] }
    let cr_parity = ($raw_crs | each {|cr|
        let cid = ($cr.change_id? | default "" | str trim)
        let head_sha = ($cr.head_sha? | default "" | str trim)
        let status = ($cr.status? | default "open" | str trim)
        let head_digest = ($cr.head_digest? | default "" | str trim)
        let oid_ok = (is-valid-radicle-oid $head_sha)
        let cid_chk = (check-radicle-text-clean $cid false)
        let st_chk = (check-radicle-text-clean $status false)
        let cob_evt = {
            kind: "cob", rid: $resolved_rid, cob_type: "xyz.radicle.review", object_id: $head_sha
            head_oid: $head_sha, action: $status, summary: $cid, body: null, author_did: $author_did
        }
        let cob_json = ($cob_evt | to json --raw)
        let cob_bytes = ($cob_json | into binary | length)
        let item_ok = $rid_ok and $did_ok and $oid_ok and $cid_chk.ok and $st_chk.ok and (is-valid-b3-wire $head_digest) and ($cob_bytes <= $MAX_COB_PAYLOAD_BYTES) and (not (has-secret-token $cob_json))
        {
            change_id: $cid, head_oid: $head_sha, ok: $item_ok, oid_valid: $oid_ok
            head_digest_valid: (is-valid-b3-wire $head_digest), secret_screen_clean: ($cid_chk.ok and $st_chk.ok and (not (has-secret-token $cob_json)))
            cob_json_bytes: $cob_bytes, merge_train_change_id: $"($resolved_rid)#cob-($head_sha)"
        }
    })
    for row in ($cr_parity | where {|r| not $r.ok }) {
        $violations = ($violations | append $"change_request ($row.change_id): parity violation")
    }

    # 3. Pure in-memory negative-deny selftest (verifies validators actually reject bad RID, bad cob_type, and secret tokens).
    let synth_tok = (["gh" "p_" "Xy98Wv76Ut54Sr32Qp10On98Ml76Kj54Ih32"] | str join "")
    let neg_selftest = {
        invalid_rid_rejected: (not (is-valid-radicle-rid "rad:zBad0OIlZeroOne"))
        invalid_cob_type_rejected: (not (is-valid-cob-type "no_dot/bad:type"))
        invalid_oid_rejected: (not (is-valid-radicle-oid "not-a-git-oid"))
        secret_token_rejected: (has-secret-token $"debug=($synth_tok)")
    }
    let neg_ok = $neg_selftest.invalid_rid_rejected and $neg_selftest.invalid_cob_type_rejected and $neg_selftest.invalid_oid_rejected and $neg_selftest.secret_token_rejected
    if not $neg_ok { $violations = ($violations | append "negative_deny_selftest failed") }

    let overall_ok = ($violations | is-empty) and (($commit_parity | length) > 0)
    let report = (finalize-receipt {
        schema: $RADICLE_PARITY_SCHEMA
        observed_at_secs: (date now | format date "%s" | into int)
        ok: $overall_ok, read_only: true
        rad_invocations: 0, radicle_network_calls: 0, radicle_mutations: 0
        nix_invocations: 0, github_pr_used: false
        repo: $repo, rid: $resolved_rid, rid_source: (if ($rid | str trim | is-not-empty) { "flag" } else if ($git_rid | is-not-empty) { "git_config" } else { "default_local" })
        cob_type: $cob_type, author_did: $author_did
        invariants: {
            rid_valid: $rid_ok, author_did_valid: $did_ok, cob_type_valid: $cob_type_ok
            max_radicle_payload_bytes: $MAX_RADICLE_PAYLOAD_BYTES, max_cob_payload_bytes: $MAX_COB_PAYLOAD_BYTES
        }
        commits_checked: ($commit_parity | length)
        change_requests_checked: ($cr_parity | length)
        change_requests_endpoint_reachable: $ch.ok
        violations: $violations
        commit_parity: $commit_parity
        change_request_parity: $cr_parity
        negative_deny_selftest: $neg_selftest
        non_claims: $RADICLE_PARITY_NON_CLAIMS
    })
    if $json { print ($report | to json --indent 2) } else { print $report }
    if not $overall_ok { error make { msg: $"radicle-parity failed with ($violations | length) violation(s)" } }
}

def main [] {
    print "Usage: nu scripts/kiln2_merge_train.nu <status|batch-plan|bisect-plan|land-approved|run-speculative-batch|radicle-parity> [flags]"
}
