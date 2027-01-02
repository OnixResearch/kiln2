#!/usr/bin/env nu
# Closed-Loop Telemetry Performance Hillclimbing CLI (Pillar #6).
#
# Audits live kiln2 telemetry across four measured sources with zero Nix
# invocations and zero repository mutations:
#   1. <endpoint>/v1/metrics (kiln2.telemetry.v1 stage p50/p95/p99)
#   2. <endpoint>/v1/otel/spans (kiln2.otel.spans.v1 route latency & errors)
#   3. $env.HOME/.local/state/kiln2/worker-telemetry.jsonl (worker phase timings)
#   4. /var/lib/kiln-mantle/rust-cache-receipts/ (hit/miss/degraded/bypass counts)
#
# Subcommands:
#   - audit         [--endpoint http://127.0.0.1:8096] [--receipt-limit 250] [--json]
#   - propose-cairn [--endpoint http://127.0.0.1:8096] [--receipt-limit 250] [--json]
#
# Zero Python/POSIX, zero Nix invocations, zero gh pr calls, zero hardcoded
# user home paths, and mandatory non-empty non_claims.

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_RECEIPT_DIR = "/var/lib/kiln-mantle/rust-cache-receipts"
const DEFAULT_RECEIPT_LIMIT = 250
const NIX_INVOCATIONS = 0
const GITHUB_PR_USED = false

const HILLCLIMB_NON_CLAIMS = [
    "perf-hillclimb audit reports point-in-time telemetry from live kiln2 endpoints, local worker JSONL logs, and sampled rust-cache receipts; it does not prove sustained production soak"
    "propose-cairn is strictly dry-run and synthesizes proposal_md and tasks_md in memory without mutating any repository or acquiring Kiln claims"
    "goal_p95 targets are heuristic hillclimbing budgets derived from current measured p95 baselines and require empirical benchmark validation after implementation"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def b3-digest-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim | str lowercase)
    $"b3:($hex)"
}

def sanitize-slug [raw: string]: nothing -> string {
    $raw
    | str trim
    | str lowercase
    | str replace --all --regex '[^a-z0-9-]+' '-'
    | str replace --all --regex '-+' '-'
    | str trim --char '-'
}

def worker-telemetry-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "worker-telemetry.jsonl"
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

def nearest-rank-percentile [values: list<float>, pct: float]: nothing -> float {
    let n = ($values | length)
    if $n == 0 {
        return 0.0
    }
    let sorted = ($values | sort)
    let raw_idx = (($pct / 100.0) * ($n | into float) | math ceil | into int) - 1
    let idx = if $raw_idx < 0 {
        0
    } else if $raw_idx >= $n {
        $n - 1
    } else {
        $raw_idx
    }
    $sorted | get $idx
}

def round2 [val: float]: nothing -> float {
    (($val * 100.0) | math round) / 100.0
}

def collect-metrics [base: string]: nothing -> record {
    let url = $"($base)/v1/metrics"
    let resp = (http-get-json-safe $url)
    if not $resp.ok {
        return {
            ok: false
            url: $url
            http_status: $resp.status
            error: (if ($resp.error | is-not-empty) { $resp.error } else { $"HTTP ($resp.status)" })
            cluster: ""
            telemetry_schema: ""
            http_requests_total: 0
            replicated_writes_ok: 0
            replicated_writes_err: 0
            read_cache_hit_bps: 0
            stages: []
        }
    }
    let body = $resp.body
    let telem = ($body.telemetry? | default {})
    let stages_rec = ($telem.stages? | default {})
    let stage_names = (try { $stages_rec | columns | sort } catch { [] })
    let stages = ($stage_names | each {|sname|
        let st = ($stages_rec | get $sname)
        {
            stage: $sname
            count: ($st.count? | default 0 | into int)
            avg_us: ($st.avg_us? | default 0 | into int)
            p50_us: ($st.p50_us? | default 0 | into int)
            p95_us: ($st.p95_us? | default 0 | into int)
            p99_us: ($st.p99_us? | default 0 | into int)
            max_us: ($st.max_us? | default 0 | into int)
        }
    })
    {
        ok: true
        url: $url
        http_status: $resp.status
        error: ""
        cluster: ($body.cluster? | default "" | into string)
        telemetry_schema: ($telem.schema? | default "" | into string)
        http_requests_total: ($body.http_requests_total? | default 0 | into int)
        replicated_writes_ok: ($body.replicated_writes_ok? | default 0 | into int)
        replicated_writes_err: ($body.replicated_writes_err? | default 0 | into int)
        read_cache_hit_bps: ($body.read_cache_hit_bps? | default 0 | into int)
        write_latency_us: ($body.write_latency_us? | default {})
        repl_latency_us: ($body.repl_latency_us? | default {})
        stages: $stages
    }
}

def span-route [s: record]: nothing -> string {
    let attrs = ($s.attributes? | default {})
    let from_attr = (try { $attrs | get -o "http.route" | default "" | into string } catch { "" })
    if ($from_attr | is-not-empty) {
        $from_attr
    } else {
        $s.name? | default "unknown" | into string
    }
}

def collect-otel-spans [base: string]: nothing -> record {
    let url = $"($base)/v1/otel/spans"
    let resp = (http-get-json-safe $url)
    if not $resp.ok {
        return {
            ok: false
            url: $url
            http_status: $resp.status
            error: (if ($resp.error | is-not-empty) { $resp.error } else { $"HTTP ($resp.status)" })
            schema: ""
            total_spans: 0
            error_spans: 0
            slowest_routes: []
        }
    }
    let body = $resp.body
    let spans = ($body.spans? | default [])
    let total_spans = ($spans | length)
    let error_spans = ($spans | where {|s| ($s.status_code? | default "OK" | into string) != "OK" } | length)

    let tagged = ($spans | each {|s|
        {
            route: (span-route $s)
            duration_us: ($s.duration_us? | default 0 | into float)
            is_err: (($s.status_code? | default "OK" | into string) != "OK")
        }
    })
    let grouped = ($tagged | group-by route)
    let route_names = (try { $grouped | columns | sort } catch { [] })
    let route_stats = ($route_names | each {|rname|
        let matching = ($grouped | get $rname)
        let durs = ($matching | get duration_us)
        let errs = ($matching | where is_err | length)
        let p50 = (nearest-rank-percentile $durs 50.0)
        let p95 = (nearest-rank-percentile $durs 95.0)
        let p99 = (nearest-rank-percentile $durs 99.0)
        let max_v = if ($durs | is-empty) { 0.0 } else { $durs | math max }
        {
            route: $rname
            count: ($matching | length)
            error_count: $errs
            p50_us: ($p50 | math round | into int)
            p95_us: ($p95 | math round | into int)
            p99_us: ($p99 | math round | into int)
            max_us: ($max_v | math round | into int)
        }
    } | sort-by p95_us --reverse)

    {
        ok: true
        url: $url
        http_status: $resp.status
        error: ""
        schema: ($body.schema? | default "" | into string)
        total_spans: $total_spans
        error_spans: $error_spans
        slowest_routes: ($route_stats | first 10)
    }
}

def collect-worker-telemetry [telemetry_path_override: string = "", window: int = 0]: nothing -> record {
    let path = if ($telemetry_path_override | str trim | is-not-empty) {
        $telemetry_path_override | str trim
    } else {
        worker-telemetry-path
    }
    if not ($path | path exists) {
        return {
            ok: false
            path_present: false
            error: "worker-telemetry.jsonl not found"
            total_runs: 0
            ok_runs: 0
            failed_runs: 0
            phases: []
        }
    }
    let raw_lines = (try { open --raw $path | lines | where {|l| ($l | str trim | is-not-empty) } } catch { [] })
    let parsed_entries = ($raw_lines | each {|line|
        try { $line | from json } catch { null }
    } | where {|e| $e != null })
    let entries = if $window > 0 { ($parsed_entries | last $window) } else { $parsed_entries }

    let total_runs = ($entries | length)
    let ok_runs = ($entries | where {|e| ($e.ok? | default false) == true } | length)
    let failed_runs = $total_runs - $ok_runs

    let phase_keys = [
        "preflight_ms"
        "worktree_ms"
        "agy_ms"
        "cargo_test_ms"
        "cargo_clippy_ms"
        "self_heal_ms"
        "merge_verdict_ms"
        "land_ms"
        "total_ms"
    ]

    let phases = ($phase_keys | each {|pkey|
        let vals = ($entries | each {|e|
            let pt = ($e.phase_timings_ms? | default {})
            $pt | get -o $pkey | default 0 | into float
        } | where {|v| $v > 0.0 })
        let cnt = ($vals | length)
        let p50 = (nearest-rank-percentile $vals 50.0)
        let p95 = (nearest-rank-percentile $vals 95.0)
        let p99 = (nearest-rank-percentile $vals 99.0)
        let max_v = if $cnt == 0 { 0.0 } else { $vals | math max }
        {
            phase: $pkey
            samples: $cnt
            p50_ms: (round2 $p50)
            p95_ms: (round2 $p95)
            p99_ms: (round2 $p99)
            max_ms: (round2 $max_v)
        }
    } | where {|p| $p.samples > 0 } | sort-by p95_ms --reverse)

    {
        ok: true
        path_present: true
        error: ""
        total_runs: $total_runs
        ok_runs: $ok_runs
        failed_runs: $failed_runs
        phases: $phases
    }
}

def collect-rust-cache-receipts [receipt_dir: string, limit: int]: nothing -> record {
    if not ($receipt_dir | path exists) {
        return {
            ok: false
            receipt_dir: $receipt_dir
            error: "rust-cache-receipts directory not found"
            total_files: 0
            sampled: 0
            hits: 0
            local_hits: 0
            shared_hits: 0
            misses: 0
            degraded: 0
            bypass: 0
            other: 0
            hit_rate_pct: 0.0
            non_bypass_hit_rate_pct: 0.0
            top_reasons: []
        }
    }

    let all_json = (try {
        ls -f $receipt_dir
        | where {|it| $it.type == "file" and ($it.name | str ends-with ".json") }
        | sort-by modified --reverse
    } catch { [] })
    let total_files = ($all_json | length)
    let sampled_files = ($all_json | first $limit)

    let docs = (
        $sampled_files
        | each {|f| try { open $f.name } catch { null } }
        | where {|d| $d != null }
    )
    let disps = ($docs | each {|d| $d.disposition? | default "other" | into string })
    let reasons = (
        $docs
        | each {|d| $d.reason_codes? | default [] }
        | flatten
        | each {|rc| $rc | into string }
    )

    let local_hits = ($disps | where {|x| $x == "local-hit" } | length)
    let shared_hits = ($disps | where {|x| $x == "shared-hit" } | length)
    let misses = ($disps | where {|x| $x == "compiled" } | length)
    let degraded = ($disps | where {|x| $x == "compiled-shared-publish-degraded" } | length)
    let bypass = ($disps | where {|x| $x == "bypass" } | length)
    let other = (($disps | length) - $local_hits - $shared_hits - $misses - $degraded - $bypass)

    let sampled = ($sampled_files | length)
    let hits = $local_hits + $shared_hits
    let non_bypass = $hits + $misses + $degraded
    let hit_rate_pct = if $sampled > 0 {
        round2 ((($hits | into float) * 100.0) / ($sampled | into float))
    } else {
        0.0
    }
    let non_bypass_hit_rate_pct = if $non_bypass > 0 {
        round2 ((($hits | into float) * 100.0) / ($non_bypass | into float))
    } else {
        0.0
    }
    let top_reasons = if ($reasons | is-empty) {
        []
    } else {
        $reasons
        | uniq --count
        | sort-by count --reverse
        | first 8
        | each {|it| { reason: $it.value, count: $it.count } }
    }

    {
        ok: true
        receipt_dir: $receipt_dir
        error: ""
        total_files: $total_files
        sampled: $sampled
        hits: $hits
        local_hits: $local_hits
        shared_hits: $shared_hits
        misses: $misses
        degraded: $degraded
        bypass: $bypass
        other: $other
        hit_rate_pct: $hit_rate_pct
        non_bypass_hit_rate_pct: $non_bypass_hit_rate_pct
        top_reasons: $top_reasons
    }
}

def build-bottlenecks [
    metrics: record
    otel: record
    worker: record
    cache: record
]: nothing -> list<record> {
    mut candidates: list<any> = []

    # 1. Worker phase latency bottlenecks (exclude aggregate total_ms to target specific phase)
    if $worker.ok {
        for ph in $worker.phases {
            if $ph.phase == "total_ms" { continue }
            if $ph.p95_ms <= 0.0 { continue }
            let goal = (round2 ($ph.p95_ms * 0.5))
            $candidates = ($candidates | append {
                id: $"worker_phase.($ph.phase)"
                source: "worker_telemetry"
                category: "worker_latency"
                metric_name: $"worker_phase.($ph.phase).p95_ms"
                unit: "ms"
                current_p50: $ph.p50_ms
                current_p95: $ph.p95_ms
                current_p99: $ph.p99_ms
                samples: $ph.samples
                severity_score: (round2 $ph.p95_ms)
                goal_p95: $goal
                summary: $"Worker phase ($ph.phase) p95 is ($ph.p95_ms)ms across ($ph.samples) runs [failed_runs=($worker.failed_runs)/($worker.total_runs)]"
            })
        }
    }

    # 2. Live kiln2 control-plane stage latency bottlenecks (exclude aggregate total_request)
    if $metrics.ok {
        for st in $metrics.stages {
            if $st.stage == "total_request" { continue }
            if $st.count == 0 or $st.p95_us <= 0 { continue }
            let p50_ms = (round2 (($st.p50_us | into float) / 1000.0))
            let p95_ms = (round2 (($st.p95_us | into float) / 1000.0))
            let p99_ms = (round2 (($st.p99_us | into float) / 1000.0))
            let goal_us = ((($st.p95_us | into float) * 0.5) | math round | into int)
            $candidates = ($candidates | append {
                id: $"kiln2_stage.($st.stage)"
                source: "kiln2_metrics"
                category: "control_plane_latency"
                metric_name: $"kiln2.telemetry.stages.($st.stage).p95_us"
                unit: "us"
                current_p50: ($st.p50_us | into float)
                current_p95: ($st.p95_us | into float)
                current_p99: ($st.p99_us | into float)
                samples: $st.count
                severity_score: $p95_ms
                goal_p95: ($goal_us | into float)
                summary: $"kiln2 stage ($st.stage) p95 is ($st.p95_us)us [($p95_ms)ms] across ($st.count) samples [p50=($p50_ms)ms, p99=($p99_ms)ms]"
            })
        }
    }

    # 3. Live OTel slowest route bottlenecks
    if $otel.ok {
        for rt in ($otel.slowest_routes | first 5) {
            if $rt.p95_us < 1000 { continue }
            let p95_ms = (round2 (($rt.p95_us | into float) / 1000.0))
            let goal_us = ((($rt.p95_us | into float) * 0.5) | math round | into int)
            let rslug = (sanitize-slug $rt.route)
            $candidates = ($candidates | append {
                id: $"otel_route.($rslug)"
                source: "otel_spans"
                category: "route_latency"
                metric_name: $"otel.route.($rslug).p95_us"
                unit: "us"
                current_p50: ($rt.p50_us | into float)
                current_p95: ($rt.p95_us | into float)
                current_p99: ($rt.p99_us | into float)
                samples: $rt.count
                severity_score: $p95_ms
                goal_p95: ($goal_us | into float)
                summary: $"OTel route ($rt.route) p95 is ($rt.p95_us)us [($p95_ms)ms] across ($rt.count) spans [errors=($rt.error_count)]"
            })
        }
    }

    # 4. Rust cache hit/miss/degraded bottleneck
    if $cache.ok and $cache.sampled > 0 {
        let miss_or_bypass = $cache.misses + $cache.degraded + $cache.bypass
        if $miss_or_bypass > 0 and $cache.hit_rate_pct < 80.0 {
            let miss_pct = (round2 (100.0 - $cache.hit_rate_pct))
            # Scale cache inefficiency onto a comparable severity scale (up to 500.0)
            let score = (round2 ($miss_pct * 5.0))
            $candidates = ($candidates | append {
                id: "rust_cache.hit_rate"
                source: "rust_cache_receipts"
                category: "cache_efficiency"
                metric_name: "rust_cache.miss_or_bypass_pct"
                unit: "pct"
                current_p50: $miss_pct
                current_p95: $miss_pct
                current_p99: $miss_pct
                samples: $cache.sampled
                severity_score: $score
                goal_p95: 20.0
                summary: $"Rust cache hit rate is ($cache.hit_rate_pct)% [hits=($cache.hits), misses=($cache.misses), degraded=($cache.degraded), bypass=($cache.bypass) across ($cache.sampled) receipts]"
            })
        }
    }

    let sorted = ($candidates | sort-by severity_score --reverse)
    $sorted | enumerate | each {|item|
        $item.item | merge { rank: ($item.index + 1) }
    }
}

def run-audit [
    endpoint: string
    receipt_limit: int
    telemetry_path: string = ""
    window: int = 0
]: nothing -> record {
    let base = (trim-slash $endpoint)
    let collected = ([
        "metrics"
        "otel"
        "worker"
        "cache"
    ] | par-each --threads 4 {|key|
        let val = if $key == "metrics" {
            collect-metrics $base
        } else if $key == "otel" {
            collect-otel-spans $base
        } else if $key == "worker" {
            collect-worker-telemetry $telemetry_path $window
        } else {
            collect-rust-cache-receipts $DEFAULT_RECEIPT_DIR $receipt_limit
        }
        { key: $key, val: $val }
    } | reduce -f {} {|it, acc| $acc | upsert $it.key $it.val })
    let metrics = $collected.metrics
    let otel = $collected.otel
    let worker = $collected.worker
    let cache = $collected.cache
    let bottlenecks = (build-bottlenecks $metrics $otel $worker $cache)
    let top = if ($bottlenecks | is-empty) { null } else { $bottlenecks | first }

    let payload = {
        schema: "kiln2.perf-hillclimb-audit.v1"
        ok: true
        endpoint: $base
        sources: {
            metrics: $metrics
            otel_spans: $otel
            worker_telemetry: $worker
            rust_cache_receipts: $cache
        }
        bottleneck_count: ($bottlenecks | length)
        top_bottleneck: $top
        bottlenecks: $bottlenecks
        nix_invocations: $NIX_INVOCATIONS
        github_pr_used: $GITHUB_PR_USED
    }
    let audit_digest = (b3-digest-text ($payload | to json --raw))

    $payload | merge {
        audit_digest: $audit_digest
        non_claims: $HILLCLIMB_NON_CLAIMS
    }
}

def synthesize-proposal [audit: record]: nothing -> record {
    if ($audit.top_bottleneck == null) {
        error make { msg: "no measured performance bottlenecks found to synthesize a Cairn proposal" }
    }
    let top = $audit.top_bottleneck
    let slug = $"hillclimb-(sanitize-slug $top.id)"
    let target_metric = $top.metric_name
    let current_p95 = $top.current_p95
    let goal_p95 = $top.goal_p95
    let unit = $top.unit

    let focus_area = if $top.source == "worker_telemetry" {
        "worker execution pipeline (scripts/kiln2_worker_exec.nu & agent timeout/budgeting)"
    } else if $top.source == "kiln2_metrics" {
        "kiln2 control-plane hot path (crates/kiln-server replication, redb commit, or actor queue)"
    } else if $top.source == "otel_spans" {
        "kiln2 HTTP/RPC handler latency for the slowest observed OTel route"
    } else {
        "mantle-rust-cache shared hit rate and receipt bypass elimination"
    }

    let proposal_md = [
        $"# Proposal: ($slug)"
        ""
        "## Why"
        $"Closed-loop telemetry audit [digest=($audit.audit_digest)] ranked `($top.id)` as the #1 measured bottleneck."
        ""
        $"- **Observed Summary**: ($top.summary)"
        $"- **Source**: `($top.source)` / category `($top.category)`"
        $"- **Focus Area**: ($focus_area)"
        ""
        "## Measured Baseline & Target SLO"
        $"| Metric | Current p50 | Current p95 | Current p99 | Goal p95 | Samples |"
        $"| :--- | ---: | ---: | ---: | ---: | ---: |"
        $"| `($target_metric)` | ($top.current_p50) ($unit) | ($current_p95) ($unit) | ($top.current_p99) ($unit) | ($goal_p95) ($unit) | ($top.samples) |"
        ""
        "## Approach"
        "1. Capture a deterministic before-snapshot via `nu scripts/kiln2_perf_hillclimb.nu audit --json`."
        $"2. Profile and optimize `($focus_area)` targeting `($target_metric)` without regressing correctness or safety invariants."
        "3. Re-measure under identical workload and verify `current_p95 <= goal_p95` with zero Nix invocations (`nix_invocations: 0`)."
        ""
        "## Non-Claims"
        "- This proposal was synthesized in dry-run mode from point-in-time telemetry and does not mutate any repository."
        "- Improvement is only claimed once post-change telemetry confirms the p95 reduction and all cargo verification gates pass."
    ] | str join "\n"

    let tasks_md = [
        $"# Tasks: ($slug)"
        ""
        $"- [ ] 1. Acquire a narrow Kiln claim covering the files for ($focus_area)."
        $"- [ ] 2. Save baseline telemetry receipt from `nu scripts/kiln2_perf_hillclimb.nu audit --endpoint ($audit.endpoint) --json` [baseline `($target_metric)` = ($current_p95) ($unit)]."
        $"- [ ] 3. Implement targeted optimization reducing `($target_metric)` toward goal `($goal_p95) ($unit)` without introducing lint suppressions or Nix calls."
        "- [ ] 4. Run zero-Nix verification gates: `cargo fmt --all --check`, `cargo clippy --workspace --lib --bins -- -D warnings`, and relevant `cargo test` suites."
        $"- [ ] 5. Re-run `nu scripts/kiln2_perf_hillclimb.nu audit --endpoint ($audit.endpoint) --json` and record before/after p50/p95/p99 deltas in the delivery proof bundle."
    ] | str join "\n"

    let proposal_digest = (b3-digest-text ($proposal_md + "\n---\n" + $tasks_md))

    {
        schema: "kiln2.perf-hillclimb-proposal.v1"
        ok: true
        dry_run: true
        mutated_files: []
        endpoint: $audit.endpoint
        audit_digest: $audit.audit_digest
        proposal_digest: $proposal_digest
        slug: $slug
        target_metric: $target_metric
        metric_unit: $unit
        current_p95: $current_p95
        goal_p95: $goal_p95
        bottleneck: $top
        proposal_md: $proposal_md
        tasks_md: $tasks_md
        nix_invocations: $NIX_INVOCATIONS
        github_pr_used: $GITHUB_PR_USED
        non_claims: $HILLCLIMB_NON_CLAIMS
    }
}

# Audit live kiln2 metrics, OTel spans, worker telemetry JSONL, and rust-cache receipts, ranking measured bottlenecks.
def "main audit" [
    --endpoint: string = $DEFAULT_ENDPOINT       # Live kiln2 HTTP/HTTPS endpoint
    --receipt-limit: int = $DEFAULT_RECEIPT_LIMIT # Max recent rust-cache receipts to sample
    --json                                       # Emit kiln2.perf-hillclimb-audit.v1 JSON
] {
    let report = (run-audit $endpoint $receipt_limit)
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Perf Hillclimb Audit [endpoint=($report.endpoint) digest=($report.audit_digest)]"
        print $"  Metrics OK  : ($report.sources.metrics.ok) | stages=($report.sources.metrics.stages | length) | http_reqs=($report.sources.metrics.http_requests_total)"
        print $"  OTel OK     : ($report.sources.otel_spans.ok) | spans=($report.sources.otel_spans.total_spans) | errors=($report.sources.otel_spans.error_spans)"
        print $"  Worker Log  : ($report.sources.worker_telemetry.ok) | runs=($report.sources.worker_telemetry.total_runs) | failed=($report.sources.worker_telemetry.failed_runs)"
        let c = $report.sources.rust_cache_receipts
        print $"  Rust Cache  : ($c.ok) | sampled=($c.sampled)/($c.total_files) | hits=($c.hits) misses=($c.misses) degraded=($c.degraded) bypass=($c.bypass) hit_rate=($c.hit_rate_pct)%"
        print $"  Bottlenecks : ($report.bottleneck_count)"
        for b in ($report.bottlenecks | first 8) {
            print $"    #($b.rank) [score=($b.severity_score)] ($b.id) -> ($b.summary)"
        }
        print $"  Invariants  : nix_invocations=($report.nix_invocations) github_pr_used=($report.github_pr_used)"
    }
}

# Dry-run synthesize a concrete Cairn hillclimbing proposal targeting the #1 measured bottleneck without mutating any repo.
def "main propose-cairn" [
    --endpoint: string = $DEFAULT_ENDPOINT       # Live kiln2 HTTP/HTTPS endpoint
    --receipt-limit: int = $DEFAULT_RECEIPT_LIMIT # Max recent rust-cache receipts to sample
    --json                                       # Emit kiln2.perf-hillclimb-proposal.v1 JSON
] {
    let audit = (run-audit $endpoint $receipt_limit)
    let proposal = (synthesize-proposal $audit)
    if $json {
        print ($proposal | to json --indent 2)
    } else {
        print $"Cairn Hillclimb Proposal [dry_run=true, mutated_files=0]"
        print $"  Slug          : ($proposal.slug)"
        print $"  Target Metric : ($proposal.target_metric)"
        print $"  Current p95   : ($proposal.current_p95) ($proposal.metric_unit)"
        print $"  Goal p95      : ($proposal.goal_p95) ($proposal.metric_unit)"
        print $"  Audit Digest  : ($proposal.audit_digest)"
        print $"  Prop Digest   : ($proposal.proposal_digest)"
        print "--- proposal.md ---"
        print $proposal.proposal_md
        print "--- tasks.md ---"
        print $proposal.tasks_md
    }
}

# Closed-Loop Telemetry Performance Hillclimbing CLI.
def main [] {
    print "Usage: nu scripts/kiln2_perf_hillclimb.nu <audit|propose-cairn> [options]"
    print "  audit         [--endpoint http://127.0.0.1:8096] [--receipt-limit 250] [--json]"
    print "  propose-cairn [--endpoint http://127.0.0.1:8096] [--receipt-limit 250] [--json]"
}
