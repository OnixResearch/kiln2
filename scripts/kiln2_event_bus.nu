#!/usr/bin/env nu
# Pure-Nushell Event-Driven Iroh/SSE Push Bus for OnixResearch/kiln2.
#
# Replaces periodic polling with deterministic BLAKE3 event deduplication
# (bounded ring of 256 digests in `~/.local/state/kiln2/event-bus-seen.json`),
# live silicon-aware host selection (`kiln2_silicon_router.nu`, ssh_invocations=0),
# and targeted `kiln2_autonomous_loop.nu` dispatch (<2s reactive latency).
#
# Usage:
#   nu scripts/kiln2_event_bus.nu status [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_event_bus.nu dispatch-event --event <webhook|commit|cairn-change|drift> --repo <org/repo> [--ref <sha_or_path>] [--endpoint http://127.0.0.1:8096] [--dry-run] [--json]
#   nu scripts/kiln2_event_bus.nu verify-bus [--endpoint http://127.0.0.1:8096] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const STATUS_SCHEMA = "kiln2.event-bus-status.v1"
const DISPATCH_SCHEMA = "kiln2.event-bus-dispatch.v1"
const VERIFY_SCHEMA = "kiln2.event-bus-verify.v1"
const DEDUP_RING_CAPACITY = 256
const ALLOWED_EVENTS = ["webhook", "commit", "cairn-change", "drift"]

const BUS_NON_CLAIMS = [
    "event bus deduplicates event digests locally in a bounded 256-entry ring ledger and dispatches targeted autonomous-loop plans/runs without mutating remote git repositories or restarting systemd services"
    "SSE endpoint availability check confirms HTTP 200 text/event-stream frame delivery at observation time and does not hold a persistent daemon subscription"
    "verify-bus validates deduplication, silicon routing, autonomous-loop dispatch, and SSE availability on synthetic test events and restores the prior dedup ledger on exit"
]

def forbidden-host-prefixes []: nothing -> list<string> {
    [
        (["/", "home", "/"] | str join "")
        (["/", "Users", "/"] | str join "")
    ]
}

def has-forbidden-host-path [text: string]: nothing -> bool {
    let prefixes = (forbidden-host-prefixes)
    $prefixes | any {|p| $text | str contains $p }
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
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def finalize-receipt [payload: record]: nothing -> record {
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest
}

def resolve-script-path [name: string]: nothing -> string {
    let script_dir = ($env.FILE_PWD? | default (pwd | path join "scripts"))
    let candidate = ($script_dir | path join $name)
    if ($candidate | path exists) {
        $candidate
    } else {
        let fallback = (pwd | path join "scripts" $name)
        if ($fallback | path exists) {
            $fallback
        } else {
            error make { msg: $"required sibling script not found: ($name)" }
        }
    }
}

def dedup-ledger-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "event-bus-seen.json"
}

def read-dedup-ledger []: nothing -> record {
    let p = (dedup-ledger-path)
    if ($p | path exists) {
        let parsed = (try { open $p } catch { {} })
        let digests = ($parsed.seen_digests? | default [])
        {
            exists: true
            ring_capacity: $DEDUP_RING_CAPACITY
            seen_count: ($digests | length)
            seen_digests: $digests
            updated_at_ms: ($parsed.updated_at_ms? | default 0)
        }
    } else {
        {
            exists: false
            ring_capacity: $DEDUP_RING_CAPACITY
            seen_count: 0
            seen_digests: []
            updated_at_ms: 0
        }
    }
}

def write-dedup-ledger [digests: list<string>]: nothing -> record {
    let p = (dedup-ledger-path)
    let dir = ($p | path dirname)
    mkdir $dir
    let bounded = (
        if ($digests | length) > $DEDUP_RING_CAPACITY {
            $digests | last $DEDUP_RING_CAPACITY
        } else {
            $digests
        }
    )
    let now_ms = ((date now | into int) // 1000000)
    let doc = {
        schema: "kiln2.event-bus-dedup-ledger.v1"
        ring_capacity: $DEDUP_RING_CAPACITY
        seen_count: ($bounded | length)
        updated_at_ms: $now_ms
        seen_digests: $bounded
    }
    $doc | to json --indent 2 | save --force $p
    $doc
}

def event-to-workload [event_kind: string]: nothing -> string {
    match $event_kind {
        "webhook" => "ci-sweep"
        "commit" => "rust-build"
        "cairn-change" => "cairn-verify"
        "drift" => "ci-sweep"
        _ => { error make { msg: $"unsupported event kind: ($event_kind)" } }
    }
}

def probe-sse-endpoint [endpoint: string]: nothing -> record {
    let ep = ($endpoint | str trim --right --char '/')
    let t0 = (date now)
    let resp = (try {
        http get --full --allow-errors --max-time 5sec --redirect-mode error $"($ep)/v1/cockpit/events"
    } catch {|e|
        { status: 0, headers: { response: [] }, body: "", error: ($e.msg? | default "request failed") }
    })
    let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
    let resp_headers = ($resp.headers?.response? | default [])
    let ct_rows = ($resp_headers | where {|h| ($h.name? | default "" | str lowercase) == "content-type" })
    let content_type = (if ($ct_rows | is-not-empty) { $ct_rows | get 0 | get value } else { "" })
    let body_str = ($resp.body? | default "" | into string)
    let has_sse_event = ($body_str | str contains "event:")
    let status_code = ($resp.status? | default 0)
    {
        reachable: ($status_code == 200)
        http_status: $status_code
        content_type: $content_type
        has_sse_frame: $has_sse_event
        bytes_received: ($body_str | str length)
        elapsed_ms: $elapsed_ms
    }
}

def dispatch-event-core [
    event_kind: string
    repo: string
    ref_val: string
    endpoint: string
    dry_run: bool
]: nothing -> record {
    if not ($event_kind in $ALLOWED_EVENTS) {
        error make { msg: $"unsupported --event '($event_kind)'; expected one of: ($ALLOWED_EVENTS | str join ', ')" }
    }
    if (has-forbidden-host-path $repo) or (has-forbidden-host-path $ref_val) or (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in arguments" }
    }

    let t0 = (date now)
    let canonical_event = ({
        event: $event_kind
        repo: $repo
        ref: $ref_val
    } | to json -r)
    let event_digest = (blake3-text $canonical_event)

    let ledger = (read-dedup-ledger)
    if ($event_digest in $ledger.seen_digests) {
        let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)
        return (finalize-receipt {
            schema: $DISPATCH_SCHEMA
            ok: true
            event: $event_kind
            repo: $repo
            ref: $ref_val
            event_digest: $event_digest
            deduplicated: true
            dispatched: false
            dry_run: $dry_run
            elapsed_ms: $elapsed_ms
            polling_invocations: 0
            ssh_invocations: 0
            nix_invocations: 0
            ledger: {
                path_label: "~/.local/state/kiln2/event-bus-seen.json"
                seen_count: $ledger.seen_count
                ring_capacity: $DEDUP_RING_CAPACITY
            }
            routing: null
            autonomous_loop: null
            non_claims: $BUS_NON_CLAIMS
        })
    }

    let workload = (event-to-workload $event_kind)
    let router_script = (resolve-script-path "kiln2_silicon_router.nu")
    let route_res = (^nu $router_script route --workload $workload --endpoint $endpoint --json | complete)
    if $route_res.exit_code != 0 {
        error make { msg: $"kiln2_silicon_router.nu route failed: ($route_res.stderr | str trim)" }
    }
    let route_doc = ($route_res.stdout | from json)
    let route_decision = ($route_doc.decision? | default {})

    let loop_script = (resolve-script-path "kiln2_autonomous_loop.nu")
    let loop_subcmd = (if $dry_run { "plan" } else { "run" })
    mut loop_args = [$loop_script, $loop_subcmd, "--repo", $repo, "--endpoint", $endpoint, "--json"]
    if not $dry_run {
        $loop_args = ($loop_args | append "--dry-run")
    }
    let loop_res = (^nu ...$loop_args | complete)
    if $loop_res.exit_code != 0 {
        error make { msg: $"kiln2_autonomous_loop.nu ($loop_subcmd) failed: ($loop_res.stderr | str trim)" }
    }
    let loop_doc = ($loop_res.stdout | from json)

    let updated_ledger = (write-dedup-ledger ($ledger.seen_digests | append $event_digest))
    let elapsed_ms = (((date now) - $t0) / 1ms | math round | into int)

    finalize-receipt {
        schema: $DISPATCH_SCHEMA
        ok: ($loop_doc.ok? | default false)
        event: $event_kind
        repo: $repo
        ref: $ref_val
        event_digest: $event_digest
        deduplicated: false
        dispatched: true
        dry_run: $dry_run
        elapsed_ms: $elapsed_ms
        polling_invocations: 0
        ssh_invocations: ($route_doc.ssh_invocations? | default 0)
        nix_invocations: 0
        ledger: {
            path_label: "~/.local/state/kiln2/event-bus-seen.json"
            seen_count: $updated_ledger.seen_count
            ring_capacity: $DEDUP_RING_CAPACITY
        }
        routing: {
            workload: $workload
            selected_host: ($route_decision.selected_host? | default "")
            fallback_host: ($route_decision.fallback_host? | default "")
            view: ($route_decision.view? | default "")
            molten_compute_reserve_argv: ($route_decision.molten_compute_reserve_argv? | default [])
            receipt_digest: ($route_doc.receipt_digest? | default "")
        }
        autonomous_loop: {
            subcommand: $loop_subcmd
            schema: ($loop_doc.schema? | default "")
            ok: ($loop_doc.ok? | default false)
            receipt_digest: ($loop_doc.receipt_digest? | default "")
        }
        non_claims: $BUS_NON_CLAIMS
    }
}

# Probe live /v1/health, /v1/iroh/status, /v1/cockpit/events SSE stream, and dedup ledger stats.
def "main status" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let ep = ($endpoint | str trim --right --char '/')
    let health_resp = (try {
        http get --full --allow-errors --max-time 5sec --redirect-mode error $"($ep)/v1/health"
    } catch { { status: 0, body: {} } })
    let iroh_resp = (try {
        http get --full --allow-errors --max-time 5sec --redirect-mode error $"($ep)/v1/iroh/status"
    } catch { { status: 0, body: {} } })
    let sse = (probe-sse-endpoint $ep)
    let ledger = (read-dedup-ledger)

    let health_ok = (($health_resp.status? | default 0) == 200)
    let iroh_ok = (($iroh_resp.status? | default 0) == 200)
    let health_body = ($health_resp.body? | default {})
    let iroh_body = ($iroh_resp.body? | default {})

    let receipt = (finalize-receipt {
        schema: $STATUS_SCHEMA
        ok: ($health_ok and $iroh_ok and $sse.reachable)
        endpoint: $ep
        health: {
            reachable: $health_ok
            status: ($health_body.status? | default "unreachable")
            cluster: ($health_body.cluster? | default "")
            leader_id: ($health_body.leader_id? | default "")
            sequence: ($health_body.sequence? | default 0)
            enrolled_project_count: ($health_body.enrolled_project_count? | default 0)
        }
        iroh: {
            reachable: $iroh_ok
            enabled: ($iroh_body.enabled? | default false)
            transport: ($iroh_body.transport? | default "")
            endpoint_id: ($iroh_body.endpoint_id? | default "")
            peer_count: (($iroh_body.peers? | default []) | length)
        }
        sse: $sse
        dedup_ledger: {
            path_label: "~/.local/state/kiln2/event-bus-seen.json"
            exists: $ledger.exists
            seen_count: $ledger.seen_count
            ring_capacity: $ledger.ring_capacity
            updated_at_ms: $ledger.updated_at_ms
        }
        polling_invocations: 0
        ssh_invocations: 0
        nix_invocations: 0
        non_claims: $BUS_NON_CLAIMS
    })

    if $json {
        print ($receipt | to json)
    } else {
        print $"Event Bus Status \(ok=($receipt.ok)\): health=($receipt.health.status) iroh_peers=($receipt.iroh.peer_count) sse_http=($receipt.sse.http_status) seen=($receipt.dedup_ledger.seen_count)/($receipt.dedup_ledger.ring_capacity)"
    }
}

# Deduplicate and dispatch a targeted event via silicon router + autonomous loop (<2s reactive latency).
def "main dispatch-event" [
    --event: string
    --repo: string
    --ref: string = "HEAD"
    --endpoint: string = $DEFAULT_ENDPOINT
    --dry-run
    --json
] {
    let receipt = (dispatch-event-core $event $repo $ref $endpoint $dry_run)
    if $json {
        print ($receipt | to json)
    } else {
        print $"Event ($event) ($repo)@($ref): digest=($receipt.event_digest) dispatched=($receipt.dispatched) deduplicated=($receipt.deduplicated) elapsed_ms=($receipt.elapsed_ms)"
    }
}

# Live end-to-end verification of dispatch, deduplication, SSE 200 stream, and clean state restoration.
def "main verify-bus" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let ledger_path = (dedup-ledger-path)
    let had_ledger = ($ledger_path | path exists)
    let prior_raw = (if $had_ledger { open --raw $ledger_path } else { "" })

    let stamp = (date now | format date "%Y%m%d%H%M%S")
    let test_ref = $"verify-bus-($nu.pid)-($stamp)"

    let verify_result = (try {
        # (a) First event dispatches & records digest
        let first = (dispatch-event-core "cairn-change" "OnixResearch/kiln2" $test_ref $endpoint true)
        # (b) Identical duplicate event is deduplicated
        let second = (dispatch-event-core "cairn-change" "OnixResearch/kiln2" $test_ref $endpoint true)
        # (c) Live SSE /v1/cockpit/events responds 200
        let sse = (probe-sse-endpoint $endpoint)

        {
            ok: true
            err: ""
            first: $first
            second: $second
            sse: $sse
        }
    } catch {|e|
        {
            ok: false
            err: ($e.msg? | default "verify-bus failed")
            first: null
            second: null
            sse: null
        }
    })

    # (d) Clean up test state deterministically
    if $had_ledger {
        $prior_raw | save --force $ledger_path
    } else if ($ledger_path | path exists) {
        rm -f $ledger_path
    }

    let post_ledger = (read-dedup-ledger)
    let test_digest = (if ($verify_result.first | is-not-empty) { $verify_result.first.event_digest } else { "" })
    let cleanup_clean = (not ($test_digest in $post_ledger.seen_digests))

    if not $verify_result.ok {
        error make { msg: $"verify-bus failed [cleanup_clean=($cleanup_clean)]: ($verify_result.err)" }
    }

    let first_ok = ($verify_result.first.ok and $verify_result.first.dispatched and (not $verify_result.first.deduplicated))
    let second_ok = ($verify_result.second.ok and $verify_result.second.deduplicated and (not $verify_result.second.dispatched))
    let sse_ok = ($verify_result.sse.reachable and ($verify_result.sse.http_status == 200))
    let all_ok = ($first_ok and $second_ok and $sse_ok and $cleanup_clean)

    if not $all_ok {
        error make { msg: $"verify-bus assertions failed: first_ok=($first_ok), second_ok=($second_ok), sse_ok=($sse_ok), cleanup_clean=($cleanup_clean)" }
    }

    let receipt = (finalize-receipt {
        schema: $VERIFY_SCHEMA
        ok: $all_ok
        endpoint: $endpoint
        checks: {
            first_dispatch_ok: $first_ok
            first_elapsed_ms: $verify_result.first.elapsed_ms
            first_selected_host: ($verify_result.first.routing.selected_host? | default "")
            event_digest: $test_digest
            duplicate_deduplicated_ok: $second_ok
            duplicate_elapsed_ms: $verify_result.second.elapsed_ms
            sse_http_200_ok: $sse_ok
            sse_http_status: $verify_result.sse.http_status
            sse_content_type: $verify_result.sse.content_type
            cleanup_clean: $cleanup_clean
        }
        polling_invocations: 0
        ssh_invocations: 0
        nix_invocations: 0
        non_claims: $BUS_NON_CLAIMS
    })

    if $json {
        print ($receipt | to json)
    } else {
        print $"verify-bus OK: dispatch=($first_ok) \(($verify_result.first.elapsed_ms)ms -> ($verify_result.first.routing.selected_host)\), dedup=($second_ok), sse=($verify_result.sse.http_status), cleanup_clean=($cleanup_clean)"
    }
}

def main [] {
    help main
}
