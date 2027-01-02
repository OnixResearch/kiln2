#!/usr/bin/env nu
# Pure-Nushell Reactive Ouroboros Closed-Loop Driver for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero `ssh`/`scp`. Live telemetry in, Cairn change out;
# Ban-5 approval in, metric-gated canary rollout out; native Lattice DAG execution via `run-lattice-dag`.
#
# Usage:
#   nu scripts/kiln2_ouroboros_train.nu auto-seed-cairn [--repo OnixResearch/kiln2] [--endpoint http://127.0.0.1:8096] [--dry-run] [--apply] [--json]
#   nu scripts/kiln2_ouroboros_train.nu on-ban5-approved [--endpoint http://127.0.0.1:8096] [--aspen3-host aspen3] [--dry-run] [--skip-deploy] [--json]
#   nu scripts/kiln2_ouroboros_train.nu run-step --id <step> [--aspen3-host aspen3] [--hw-kind auto] [--state-file <path>] [--dry-run] [--json]
#   nu scripts/kiln2_ouroboros_train.nu run-lattice-dag [--workflow workflows/ouroboros-self-improve.ncl] [--data-dir <path>] [--cassette-dir <path>] [--json]

const SEED_SCHEMA = "kiln2.ouroboros-seed.v1"
const CYCLE_SCHEMA = "kiln2.ouroboros-cycle.v1"
const LATTICE_DAG_SCHEMA = "kiln2.ouroboros-lattice-dag-run.v1"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_REPO = "OnixResearch/kiln2"
const DEFAULT_WORKFLOW = "workflows/ouroboros-self-improve.ncl"
const DEFAULT_WORKFLOW_NAME = "kiln2-ouroboros-self-improve"
const DEFAULT_IROH_PEERS_FILE = "/etc/kiln2/iroh-raft-peers.json"
const DEFAULT_IROH_SECRET_KEY_FILE = "/etc/kiln2/iroh-raft.key"
const DEFAULT_TRUSTED_PUBKEYS_FILE = "/etc/molten/trusted-source-gate-pubkeys.json"
const DEFAULT_SIGNING_KEY_FILE = "/etc/molten/source-gate-signer.key"
const DEFAULT_DEST_STORE = "/mantle/store"
const DEFAULT_HTTP_PORT = 8096
const DEFAULT_CURRENT_GEN_LINK = "/var/lib/kiln2/current-gen"
const REMOTE_STAGED_BINARY_PATH = "/var/lib/kiln2/cas/staging-kiln2-ouroboros"
const REMOTE_RELEASES_ROOT = "/var/lib/kiln2/releases"
const NIX_INVOCATIONS = 0
const SSH_INVOCATIONS = 0
const SPEC_DOMAIN = "perf-hillclimb"

const SEED_NON_CLAIMS = [
    "the synthesized Cairn change is derived from point-in-time telemetry and a heuristic bottleneck ranking; it proposes work and proves no improvement until AFTER metrics are measured"
    "cairn validate --strict checks change structure and requirement linkage, not that the proposed optimization is correct or achievable"
    "preview mode validates a throwaway staging copy of .cairn and leaves the repository byte-identical"
]

const CYCLE_NON_CLAIMS = [
    "this driver sequences existing gated tools; it does not itself prove merge correctness beyond the land-approved, adopt, rollout and self-host-verify gates it invokes"
    "the canary metric gate compares point-in-time OTel p95 and error-span snapshots around a short probe burst and detects gross regressions, not statistically significant ones"
    "a dry-run plan is deterministic given the live approved_ban5 change set but executes nothing and proves no rollout"
    "zero-SSH canary and QUIC rollback require the remote kiln2 /onix/kiln2-ctrl/1 handler to implement promote-store, flip-gen and health; missing support fails closed and halts the cycle"
]

const LATTICE_DAG_NON_CLAIMS = [
    "native Lattice DAG execution evaluates live node outcomes and records a content-addressed cassette; when no approved_ban5 Change Request exists, route-ban5-approved safely halts downstream rollout nodes as skipped"
    "stopping cleanly at route-ban5-approved proves pre-gate intake, critic, and Ban-5 gate wiring, not a live rollout of unapproved changes"
]

def repo-root []: nothing -> string {
    $env.CURRENT_FILE | path expand | path dirname | path dirname
}

def script-path [name: string]: nothing -> string {
    $env.CURRENT_FILE | path expand | path dirname | path join $name
}

def state-base-dir []: nothing -> string {
    let state_home = ($env.XDG_STATE_HOME? | default (($env.HOME? | default "") | path join ".local" "state"))
    $state_home | path join "kiln2"
}

def find-bin [name: string]: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let local_cand = if ($home | is-not-empty) { $home | path join ".local" "bin" $name } else { "" }
    if ($local_cand | is-not-empty) and ($local_cand | path exists) { return $local_cand }
    let hit = (which $name | get -o 0.path | default "")
    if ($hit | is-empty) { error make { msg: $"($name) CLI not found in ~/.local/bin or PATH" } }
    $hit
}

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 { error make { msg: $"b3sum failed: ($out.stderr | str trim)" } }
    let hex = ($out.stdout | str trim | str lowercase)
    if not ($hex =~ '^[0-9a-f]{64}$') { error make { msg: $"b3sum returned a non-hex digest: ($hex)" } }
    $"b3:($hex)"
}

# Digest a receipt record over its canonical compact JSON (field order as emitted), excluding receipt_digest itself.
def seal-receipt [rec: record]: nothing -> record {
    $rec | merge { receipt_digest: (blake3-text ($rec | to json -r)) }
}

def http-get-json [url: string, timeout_secs: int = 5]: nothing -> record {
    let out = (^curl -sS -m $timeout_secs -w "\n%{http_code}" $url | complete)
    if $out.exit_code != 0 {
        return { ok: false, http_status: 0, body: null, error: ($out.stderr | str trim) }
    }
    let lines = ($out.stdout | lines)
    let status = (try { $lines | last | str trim | into int } catch { 0 })
    let parsed = (try { $lines | drop 1 | str join "\n" | from json } catch { null })
    { ok: (($status == 200) and ($parsed != null)), http_status: $status, body: $parsed, error: (if $status == 200 { "" } else { $"HTTP ($status)" }) }
}

# Parse the trailing JSON document of a tool's stdout (tolerates leading log lines).
def parse-json-tail [text: string]: nothing -> any {
    let trimmed = ($text | str trim)
    let direct = (try { $trimmed | from json } catch { null })
    if $direct != null { return $direct }
    let tail = ($trimmed | lines | skip until {|l| ($l | str starts-with "{") } | str join "\n")
    try { $tail | from json } catch { null }
}

def footprint-unit-for [source: string]: nothing -> string {
    if $source in ["otel_spans" "metrics" "control_plane"] { "crates/kiln-cli" } else { "scripts" }
}

def resolve-repo-dir [repo: string]: nothing -> string {
    if $repo == $DEFAULT_REPO { return (repo-root) }
    let home = ($env.HOME? | default "" | str trim)
    let cand = ($home | path join "git" $repo)
    if ($home | is-empty) or (not ($cand | path exists)) {
        error make { msg: $"repo checkout not found for ($repo) \(expected ($cand)\)" }
    }
    $cand
}

# Build the strict-valid Cairn change file set from live telemetry plus the perf-hillclimb proposal.
def synthesize-change-files [repo: string, proposal: record, otel: record, metrics: record]: nothing -> record {
    let slug = $proposal.slug
    let rid = $"kiln2.perf_hillclimb.($slug | str replace --all '-' '_')"
    let b = $proposal.bottleneck
    let unit = (footprint-unit-for $b.source)
    let metric = $proposal.target_metric
    let ulabel = $proposal.metric_unit
    let cur = $proposal.current_p95
    let goal = $proposal.goal_p95

    let proposal_md = ([
        $"# Hillclimb: ($metric)" "" "## Motivation" ""
        $"Live telemetry seeded by `scripts/kiln2_ouroboros_train.nu auto-seed-cairn` ranked `($b.id)` as the top measured bottleneck in ($repo): ($b.summary)."
        $"Audit digest `($proposal.audit_digest)`; proposal digest `($proposal.proposal_digest)`."
        "" "## Measured Baseline" "" "| Metric | BEFORE | Goal |" "| :--- | ---: | ---: |"
        $"| `($metric)` | ($cur) ($ulabel) | ($goal) ($ulabel) |"
        $"| `/v1/otel/spans` `bottleneck_summary.top_p95_us` | ($otel.top_p95_us) us | no more than 1.25x BEFORE |"
        $"| `/v1/otel/spans` `error_span_count` | ($otel.error_span_count) | 0 on the restarted canary |"
        $"| `/v1/metrics` `http_requests_total` / `read_cache_hit_bps` | ($metrics.http_requests_total | default 0) / ($metrics.read_cache_hit_bps | default 0) | informational |"
        "" "## Scope" ""
        $"- Footprint unit: `($unit)`"
        $"- Target metric: `($metric)` from ($cur) toward ($goal) ($ulabel)."
        "- No lint suppressions, no Nix invocations, no Python or POSIX shell glue."
        "" "## Non-Claims" ""
        "- Seeded from point-in-time telemetry; improvement is claimed only after AFTER metrics confirm it." ""
    ] | str join "\n")

    let design_md = ([
        $"# Design: Hillclimb ($metric)" "" "## Approach" ""
        "- Capture a deterministic BEFORE snapshot with `nu scripts/kiln2_perf_hillclimb.nu audit --json` and `GET /v1/otel/spans`."
        $"- Optimize the code under `($unit)` that dominates `($b.id)` without widening any Day-0 ceiling."
        "- Re-measure under an identical workload and roll out through the metric-gated canary."
        "" "## Acceptance Gate" ""
        "- The rollout uses `rollout-with-rollback --metric-gate` with `--max-error-spans 0` and `--max-p95-ratio-bps 12500`, so a regression auto-rolls back to prev-gen." ""
    ] | str join "\n")

    let spec_md = ([
        "## ADDED Requirements" "" $"### Requirement: Hillclimb ($metric)" ""
        $"r[($rid)] The implementation under `($unit)` MUST reduce `($metric)` from its BEFORE baseline of ($cur) ($ulabel) toward the goal of ($goal) ($ulabel) while keeping live `/v1/otel/spans` `error_span_count` at 0 after restart and `bottleneck_summary.top_p95_us` within 12500 bps of the BEFORE value."
        "" "#### Scenario: Candidate meets the measured goal" "" $"r[($rid).accepted]"
        $"- GIVEN the BEFORE baseline ($cur) ($ulabel) recorded for `($metric)`"
        "- WHEN the candidate generation is rolled out with the metric gate enabled and the audit is re-run under the same workload"
        $"- THEN the AFTER `($metric)` MUST be at most ($goal) ($ulabel) and the metric gate MUST report `passed: true`."
        "" "#### Scenario: Regressing candidate is rolled back" "" $"r[($rid).rejected]"
        "- GIVEN a candidate whose AFTER `error_span_count` exceeds the ceiling or whose AFTER `top_p95_us` exceeds 12500 bps of BEFORE"
        "- WHEN `rollout-with-rollback --metric-gate` evaluates the candidate"
        "- THEN the rollout MUST restore prev-gen with `unit_mutations: 0` and record `metric_gate.passed: false` with a reason." ""
    ] | str join "\n")

    let tasks_md = ([
        $"## Phase 1: Baseline, Optimization and Metric-Gated Acceptance for ($metric)" ""
        $"- [ ] [serial] Capture the BEFORE baseline: `($metric)` = ($cur) ($ulabel); `/v1/otel/spans` top_stage `($otel.top_stage | default 'none')` top_p95_us = ($otel.top_p95_us); error_span_count = ($otel.error_span_count); save the `audit --json` receipt linked to r[($rid)]."
        $"- [ ] [serial] Implement the targeted optimization under `($unit)` reducing `($metric)` toward ($goal) ($ulabel) without lint suppressions or Nix calls linked to r[($rid)]."
        $"- [ ] [serial] Add deterministic positive and negative-deny tests for the optimized path linked to r[($rid).accepted] and r[($rid).rejected]."
        $"- [ ] [serial] Acceptance \(AFTER\): re-run the audit and confirm `($metric)` <= ($goal) ($ulabel), AFTER `error_span_count` = 0 and AFTER `top_p95_us` <= 1.25x ($otel.top_p95_us) us, then land through the canary `rollout-with-rollback --metric-gate` linked to r[($rid).accepted]." ""
    ] | str join "\n")

    {
        slug: $slug
        rid: $rid
        unit: $unit
        files: [
            { path: "proposal.md", content: $proposal_md }
            { path: "design.md", content: $design_md }
            { path: "metadata.json", content: ({ depends_on: [], workflow_profile: { id: "spec-driven", source: "change_create", version: 1 } } | to json -i 2) }
            { path: "footprint.json", content: ({ units: [$unit] } | to json -i 2) }
            { path: $"specs/($SPEC_DOMAIN)/spec.md", content: $spec_md }
            { path: "tasks.md", content: $tasks_md }
        ]
    }
}

def write-change-files [change_dir: string, files: list<record>] {
    for f in $files {
        let dest = ($change_dir | path join $f.path)
        mkdir ($dest | path dirname)
        $"($f.content)\n" | save -f $dest
    }
}

def run-cairn-validate [root: string]: nothing -> record {
    let out = (^cairn validate --strict --root $root | complete)
    let parsed = (parse-json-tail $out.stdout)
    let issue_count = if $parsed == null { -1 } else {
        ([($parsed.issues? | default []) ($parsed.change_issues? | default []) ($parsed.findings? | default []) ($parsed.profile_issues? | default [])] | each {|l| $l | length } | math sum)
    }
    {
        ran: true
        ok: (($out.exit_code == 0) and ($issue_count == 0))
        exit_code: $out.exit_code
        issue_count: $issue_count
        detail: (if $out.exit_code == 0 { "" } else { $"($out.stdout | str trim) ($out.stderr | str trim)" })
    }
}

# Query live telemetry, synthesize a `cairn validate --strict` compliant Cairn change targeting the top
# measured bottleneck, and preview it (default) or write it into the repo with --apply.
def "main auto-seed-cairn" [
    --repo: string = $DEFAULT_REPO
    --endpoint: string = $DEFAULT_ENDPOINT
    --dry-run                                  # Force preview; never writes into the repo
    --apply                                    # Write .cairn/changes/<slug> (requires a passing strict validation)
    --json
] {
    let base = ($endpoint | str trim --right --char '/')
    let otel_resp = (http-get-json $"($base)/v1/otel/spans")
    if not $otel_resp.ok { error make { msg: $"GET /v1/otel/spans failed: ($otel_resp.error)" } }
    let metrics_resp = (http-get-json $"($base)/v1/metrics")
    if not $metrics_resp.ok { error make { msg: $"GET /v1/metrics failed: ($metrics_resp.error)" } }
    let otel = {
        error_span_count: ($otel_resp.body.error_span_count? | default 0 | into int)
        top_p95_us: ($otel_resp.body.bottleneck_summary?.top_p95_us? | default 0 | into int)
        top_stage: ($otel_resp.body.bottleneck_summary?.top_stage? | default null)
        retained_spans: ($otel_resp.body.count? | default 0)
    }
    let metrics = {
        http_requests_total: ($metrics_resp.body.http_requests_total? | default 0)
        read_cache_hit_bps: ($metrics_resp.body.read_cache_hit_bps? | default 0)
    }

    let prop_out = (^nu (script-path "kiln2_perf_hillclimb.nu") propose-cairn --endpoint $base --json | complete)
    if $prop_out.exit_code != 0 {
        error make { msg: $"kiln2_perf_hillclimb.nu propose-cairn failed: ($prop_out.stderr | str trim)" }
    }
    let proposal = (parse-json-tail $prop_out.stdout)
    if $proposal == null or ($proposal.slug? | default "") == "" {
        error make { msg: "propose-cairn returned no parseable proposal" }
    }
    if not ($proposal.slug =~ '^[a-z0-9-]+$') {
        error make { msg: $"proposal slug is not a valid Cairn change id: ($proposal.slug)" }
    }

    let repo_dir = (resolve-repo-dir $repo)
    let change = (synthesize-change-files $repo $proposal $otel $metrics)
    let target_dir = ($repo_dir | path join ".cairn" "changes" $change.slug)
    let already_exists = ($target_dir | path exists)

    let stage_root = (mktemp --directory --tmpdir kiln2-ouroboros-seed.XXXXXX)
    let staged = (try {
        cp -r ($repo_dir | path join ".cairn") ($stage_root | path join ".cairn")
        let staged_dir = ($stage_root | path join ".cairn" "changes" $change.slug)
        if ($staged_dir | path exists) { rm -rf $staged_dir }
        write-change-files $staged_dir $change.files
        run-cairn-validate $stage_root
    } catch {|e|
        { ran: true, ok: false, exit_code: -1, issue_count: -1, detail: ($e.msg? | default "staging validation failed") }
    })
    try { rm -rf $stage_root } catch { null }

    mut applied = false
    mut final_validate = { ran: false }
    mut skip_reason = ""
    if ($apply and (not $dry_run)) {
        if $already_exists {
            $skip_reason = $"change already exists at ($target_dir); refusing to overwrite"
        } else if not $staged.ok {
            $skip_reason = "staging cairn validate --strict failed; refusing to write"
        } else {
            write-change-files $target_dir $change.files
            $applied = true
            $final_validate = (run-cairn-validate $repo_dir)
        }
    }

    let files_summary = ($change.files | each {|f|
        { path: $".cairn/changes/($change.slug)/($f.path)", bytes: ($f.content | str length), blake3: (blake3-text $f.content) }
    })
    let report = (seal-receipt {
        schema: $SEED_SCHEMA
        ok: ($staged.ok and ($skip_reason | is-empty))
        dry_run: (not $applied)
        applied: $applied
        repo: $repo
        slug: $change.slug
        change_dir: $target_dir
        footprint_unit: $change.unit
        requirement_id: $change.rid
        already_exists: $already_exists
        skip_reason: (if ($skip_reason | is-empty) { null } else { $skip_reason })
        mutated_files: (if $applied { $files_summary | get path } else { [] })
        live_inputs: {
            endpoint: $base
            otel: $otel
            metrics: $metrics
            perf_hillclimb: {
                audit_digest: $proposal.audit_digest
                proposal_digest: $proposal.proposal_digest
                target_metric: $proposal.target_metric
                current_p95: $proposal.current_p95
                goal_p95: $proposal.goal_p95
                bottleneck_id: $proposal.bottleneck.id
            }
        }
        files: $files_summary
        cairn_validate_staging: $staged
        cairn_validate_repo: $final_validate
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $SEED_NON_CLAIMS
    })

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"auto-seed-cairn slug=($change.slug) unit=($change.unit) applied=($applied) staging_validate_ok=($staged.ok) digest=($report.receipt_digest)"
        if not $applied {
            for f in $change.files { print $"--- ($f.path) ---\n($f.content)" }
        }
    }
    if not $report.ok { exit 1 }
}

def resolve-peer [host: string]: nothing -> record {
    let cfg = (try { open --raw $DEFAULT_IROH_PEERS_FILE | from json } catch { {} })
    let p = ($cfg.peers? | default {} | get -o $host | default {})
    let ep = ($p.endpoint_id? | default "")
    let addr = ($p.addr? | default "")
    if ($ep | is-empty) or ($addr | is-empty) {
        return { host: $host, resolved: false, peer_spec: $"<($host)-endpoint-id>@<($host)-addr>", metric_endpoint: $"http://<($host)-addr>:($DEFAULT_HTTP_PORT)" }
    }
    let metric_ep = $"http://($addr | split row ':' | get -o 0 | default ''):($DEFAULT_HTTP_PORT)"
    let http_probe = (^curl -fsS --max-time 1 $"($metric_ep)/v1/health" | complete)
    { host: $host, resolved: true, peer_spec: $"($ep)@($addr)", metric_endpoint: $metric_ep, http_metrics_reachable: ($http_probe.exit_code == 0) }
}

def resolve-trusted-pubkey []: nothing -> string {
    if not ($DEFAULT_TRUSTED_PUBKEYS_FILE | path exists) {
        error make { msg: $"trusted source-gate pubkeys file missing: ($DEFAULT_TRUSTED_PUBKEYS_FILE)" }
    }
    let cfg = (try { open --raw $DEFAULT_TRUSTED_PUBKEYS_FILE | from json } catch {|e|
        error make { msg: $"failed to parse ($DEFAULT_TRUSTED_PUBKEYS_FILE): ($e.msg? | default 'invalid json')" }
    })
    let pk = ($cfg.ed25519_public_keys? | default [] | get -o 0 | default "" | into string | str trim | str lowercase)
    if not ($pk =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid or missing ed25519_public_keys[0] in ($DEFAULT_TRUSTED_PUBKEYS_FILE): ($pk)" }
    }
    $pk
}

# Argument vectors per step. `ctx` carries values learned from earlier steps (placeholders in dry-run).
def step-args [id: string, ctx: record]: nothing -> list<string> {
    let pubkey = ($ctx.trusted_pubkey? | default "" | str trim)
    if ($pubkey | is-empty) { error make { msg: "ouroboros cycle context is missing trusted_pubkey" } }
    match $id {
        "land-approved" => ["nu" "scripts/kiln2_merge_train.nu" "land-approved" "--json"]
        "mantle-adopt-pin" => [
            "nu" "scripts/mantle_adopt_kiln2.nu" "adopt"
            "--dest-store" $DEFAULT_DEST_STORE "--signing-key-file" $DEFAULT_SIGNING_KEY_FILE
            "--trusted-pubkey" $pubkey "--hw-kind" ($ctx.hw_kind? | default "auto") "--pin" "--json"
        ]
        "deploy-delta" => [
            "nu" "scripts/kiln2_ca_release.nu" "deploy-quic"
            "--bin" $ctx.adopted_binary_path "--basis" $ctx.basis_binary_path
            "--remote-host" $ctx.aspen3.host "--dest" $REMOTE_STAGED_BINARY_PATH "--json"
        ]
        "canary-aspen3-metric-gate" => {
            mut cmd = [
                "nu" "scripts/kiln2_ca_release.nu" "remote-rollout-quic"
                "--peer" $ctx.aspen3.peer_spec "--staged-path" $REMOTE_STAGED_BINARY_PATH
                "--target-blake3" $ctx.final_binary_blake3_hex
                "--store-dir" $"($REMOTE_RELEASES_ROOT)/($ctx.adopted_store_basename)"
                "--trusted-pubkey" $pubkey "--secret-key-file" $DEFAULT_IROH_SECRET_KEY_FILE
            ]
            if ($ctx.aspen3.http_metrics_reachable? | default false) {
                $cmd = ($cmd | append ["--metric-gate" "--metric-endpoint" $ctx.aspen3.metric_endpoint "--max-error-spans" "0" "--max-p95-ratio-bps" "25000"])
            }
            $cmd | append ["--json"]
        }
        "leader-desktop-rollout" => [
            "nu" "scripts/kiln2_ca_release.nu" "rollout-with-rollback"
            "--trusted-pubkey" $pubkey "--metric-gate" "--store-dir" $ctx.adopted_store_path
            "--max-error-spans" "0" "--max-p95-ratio-bps" "25000" "--json"
        ]
        "self-host-verify-13" => ["nu" "scripts/kiln2_self_host_verify.nu" "verify" "--json"]
        _ => (error make { msg: $"unknown ouroboros step id: ($id)" })
    }
}

def step-catalog [skip_deploy: bool]: nothing -> list<record> {
    [
        { id: "land-approved", description: "fast-forward every approved_ban5 Change Request onto main and mark it landed" }
        { id: "mantle-adopt-pin", description: "adopt the landed build into the Mantle store and pin it" }
        { id: "deploy-delta", description: "push the adopted binary to the canary host over Iroh QUIC FastCDC delta" }
        { id: "canary-aspen3-metric-gate", description: "zero-SSH QUIC flip on the canary host, gated on live OTel before/after metrics with automatic QUIC rollback" }
        { id: "leader-desktop-rollout", description: "flip the leader host with metric gate and automatic prev-gen rollback" }
        { id: "self-host-verify-13", description: "require the 13-feature self-host verification suite to pass" }
    ] | enumerate | each {|e|
        let skipped = ($skip_deploy and ($e.item.id in ["deploy-delta" "canary-aspen3-metric-gate" "leader-desktop-rollout"]))
        $e.item | merge { order: ($e.index + 1), skipped: $skipped, skip_reason: (if $skipped { "--skip-deploy" } else { null }), on_failure: "halt-cycle" }
    }
}

def placeholder-ctx [aspen3: record]: nothing -> record {
    {
        aspen3: $aspen3
        hw_kind: "auto"
        trusted_pubkey: (resolve-trusted-pubkey)
        adopted_store_path: "<adopted_store_path from mantle-adopt-pin>"
        adopted_store_basename: "<adopted_store_basename from mantle-adopt-pin>"
        adopted_binary_path: "<adopted_binary_path from mantle-adopt-pin>"
        final_binary_blake3_hex: "<final_binary_blake3_hex from mantle-adopt-pin>"
        basis_binary_path: $"($DEFAULT_CURRENT_GEN_LINK)/bin/kiln2"
        remote_store_dir: $"($REMOTE_RELEASES_ROOT)/<adopted_store_basename from mantle-adopt-pin>"
    }
}

# Execute one step as a child `nu` process (cwd is the repo root) and fold adopt results into the context.
def exec-step [id: string, ctx: record]: nothing -> record {
    let unresolved = (
        ($id in ["deploy-delta" "canary-aspen3-metric-gate" "leader-desktop-rollout"])
        and (($ctx.adopted_store_path =~ '^<') or (($id == "canary-aspen3-metric-gate") and (($ctx.final_binary_blake3_hex =~ '^<') or ($ctx.adopted_store_basename =~ '^<'))))
    )
    if $unresolved {
        return {
            row: { id: $id, ran: false, ok: false, skipped: false, exit_code: null, tool_schema: null, stdout_blake3: null, error: "no adopted_store_path/final_binary_blake3_hex in cycle context; run mantle-adopt-pin first" }
            ctx: $ctx
        }
    }
    let out = (^nu ...(step-args $id $ctx | skip 1) | complete)
    let parsed = (parse-json-tail $out.stdout)
    mut step_ok = ($out.exit_code == 0) and (($parsed.ok? | default true) != false)
    mut error_text: any = (if $step_ok { null } else { ($out.stderr | str trim) })
    mut next_ctx = $ctx
    if $step_ok and $id == "mantle-adopt-pin" {
        let store_path = ($parsed.adopted_store_path? | default "" | into string | str trim)
        let bin_path = ($parsed.adopted_binary_path? | default "" | into string | str trim)
        let store_basename = if ($store_path | is-not-empty) { ($store_path | path basename) } else { "" }
        let raw_b3 = ($parsed.blake3_digest?.final_binary_blake3_hex? | default ($parsed.final_binary_blake3_hex? | default "") | into string | str trim | str replace -r '^b3:' '' | str lowercase)
        let final_b3_hex = if ($raw_b3 =~ '^[0-9a-f]{64}$') {
            $raw_b3
        } else if ($bin_path | is-not-empty) and ($bin_path | path exists) {
            let b3_out = (^b3sum --no-names $bin_path | complete)
            if $b3_out.exit_code == 0 { ($b3_out.stdout | str trim | str lowercase) } else { "" }
        } else { "" }
        if ($store_path | is-empty) or ($bin_path | is-empty) or ($store_basename | is-empty) or (not ($final_b3_hex =~ '^[0-9a-f]{64}$')) {
            $step_ok = false
            $error_text = "adopt receipt lacks adopted_store_path/adopted_binary_path/final_binary_blake3_hex"
        } else {
            let live_bin = ((try { $DEFAULT_CURRENT_GEN_LINK | path expand } catch { $DEFAULT_CURRENT_GEN_LINK }) | path join "bin" "kiln2")
            let safe_basis = if ($live_bin | path exists) and (($live_bin | str starts-with "/mantle/store/") or ($live_bin | str starts-with "/var/lib/kiln2/cas/")) { $live_bin } else { "" }
            $next_ctx = ($ctx | merge {
                adopted_store_path: $store_path, adopted_store_basename: $store_basename
                adopted_binary_path: $bin_path, final_binary_blake3_hex: $final_b3_hex
                basis_binary_path: $safe_basis, remote_store_dir: ($REMOTE_RELEASES_ROOT | path join $store_basename)
            })
        }
    }
    {
        row: { id: $id, ran: true, ok: $step_ok, skipped: false, exit_code: $out.exit_code, tool_schema: ($parsed.schema? | default null), stdout_blake3: (blake3-text $out.stdout), error: $error_text }
        ctx: $next_ctx
    }
}

# Run ONE closed-loop step by id, persisting adopt results to a cycle-context file so the
# per-step Lattice DAG nodes (workflows/ouroboros-self-improve.ncl) can chain store paths.
def "main run-step" [
    --id: string                               # land-approved | mantle-adopt-pin | deploy-delta | canary-aspen3-metric-gate | leader-desktop-rollout | self-host-verify-13
    --aspen3-host: string = "aspen3"
    --hw-kind: string = "auto"                 # mantle adopt hardware attestation kind: auto | tpm2 | software_ephemeral
    --state-file: string = ""
    --dry-run
    --json
] {
    cd (repo-root)
    let state_path = if ($state_file | str trim | is-empty) { state-base-dir | path join "ouroboros-cycle-ctx.json" } else { $state_file }
    let saved = if ($state_path | path exists) { try { open --raw $state_path | from json } catch { {} } } else { {} }
    let ctx = ((placeholder-ctx (resolve-peer $aspen3_host)) | merge ($saved | reject -o aspen3 | reject -o trusted_pubkey) | merge { hw_kind: $hw_kind })
    if $dry_run {
        let rep = (seal-receipt {
            schema: "kiln2.ouroboros-step.v1", ok: true, dry_run: true, id: $id, command: (step-args $id $ctx)
            state_file: $state_path, ssh_invocations: $SSH_INVOCATIONS, nix_invocations: $NIX_INVOCATIONS
        })
        if $json { print ($rep | to json -i 2) } else { print ($rep.command | str join " ") }
        return
    }
    let res = (exec-step $id $ctx)
    if $res.row.ok and $id == "mantle-adopt-pin" {
        mkdir ($state_path | path dirname)
        ($res.ctx | reject -o aspen3 | to json -i 2) | save -f $state_path
    }
    let rep = (seal-receipt ($res.row | merge {
        schema: "kiln2.ouroboros-step.v1", dry_run: false, state_file: $state_path, ssh_invocations: $SSH_INVOCATIONS, nix_invocations: $NIX_INVOCATIONS
    }))
    if $json { print ($rep | to json -i 2) } else { print $"run-step ($id) ok=($res.row.ok)" }
    if not $res.row.ok { exit 1 }
}

def build-cycle-receipt [base: record, extra: record]: nothing -> record {
    seal-receipt ($base | merge $extra | merge { ssh_invocations: $SSH_INVOCATIONS, nix_invocations: $NIX_INVOCATIONS, non_claims: $CYCLE_NON_CLAIMS })
}

# React to approved_ban5 Change Requests: land, adopt+pin, QUIC delta deploy, metric-gated canary,
# metric-gated leader rollout, 13-feature self-host verification. --dry-run prints the exact plan.
def "main on-ban5-approved" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --aspen3-host: string = "aspen3"
    --dry-run
    --skip-deploy                              # Skip deploy-delta and both rollouts; still land, adopt+pin and verify
    --json
] {
    cd (repo-root)
    let base = ($endpoint | str trim --right --char '/')
    let ch_resp = (http-get-json $"($base)/v1/changes")
    if not $ch_resp.ok { error make { msg: $"GET /v1/changes failed: ($ch_resp.error)" } }
    let approved = ($ch_resp.body.changes? | default []
        | where {|c| ($c.status? | default "") == "approved_ban5" }
        | sort-by change_id
        | each {|c| { change_id: $c.change_id, repo: ($c.repo? | default ""), head_sha: ($c.head_sha? | default ""), head_digest: ($c.head_digest? | default ""), gate_digest: ($c.gate_digest? | default "") } })
    let aspen3 = (resolve-peer $aspen3_host)
    let catalog = (step-catalog $skip_deploy)
    let ctx0 = (placeholder-ctx $aspen3)
    let plan = ($catalog | each {|s| $s | merge { command: (step-args $s.id $ctx0) } })
    let plan_digest = (blake3-text ($plan | to json -r))
    let common = {
        schema: $CYCLE_SCHEMA, approved_count: ($approved | length), approved_changes: $approved
        canary_host: $aspen3, skip_deploy: $skip_deploy, plan_digest: $plan_digest
    }

    if $dry_run {
        let report = (build-cycle-receipt $common {
            ok: true, dry_run: true, applied: false
            status: (if ($approved | is-empty) { "idle-dry-run" } else { "planned" })
            triggered: ($approved | is-not-empty), plan: $plan, steps_run: []
        })
        if $json { print ($report | to json -i 2) } else {
            print $"on-ban5-approved dry-run: approved=($approved | length) steps=($plan | length) plan_digest=($plan_digest)"
            for s in $plan { print $"  ($s.order). ($s.id)(if $s.skipped { ' [skipped]' } else { '' }): ($s.command | str join ' ')" }
        }
        return
    }

    if ($approved | is-empty) {
        let report = (build-cycle-receipt $common {
            ok: true, dry_run: false, applied: false, status: "idle", triggered: false, steps_run: []
        })
        if $json { print ($report | to json -i 2) } else { print "on-ban5-approved: no approved_ban5 changes; nothing to do" }
        return
    }

    mut ctx = $ctx0
    mut steps_run = []
    mut halted_at: any = null
    for s in $catalog {
        if $halted_at != null { break }
        if $s.skipped {
            $steps_run = ($steps_run | append [{ id: $s.id, order: $s.order, ran: false, ok: true, skipped: true, skip_reason: $s.skip_reason }])
            continue
        }
        let res = (exec-step $s.id $ctx)
        $steps_run = ($steps_run | append [($res.row | merge { order: $s.order })])
        $ctx = $res.ctx
        if not $res.row.ok { $halted_at = $s.id }
    }

    let all_ok = ($halted_at == null)
    let report = (build-cycle-receipt $common {
        ok: $all_ok, dry_run: false, applied: true
        status: (if $all_ok { "completed" } else { "halted" }), triggered: true
        halted_at: $halted_at, steps_run: $steps_run
        adopted_store_path: (if $ctx.adopted_store_path =~ '^<' { null } else { $ctx.adopted_store_path })
    })
    if $json { print ($report | to json -i 2) } else {
        print $"on-ban5-approved status=($report.status) halted_at=($halted_at | default 'none') digest=($report.receipt_digest)"
    }
    if not $all_ok { exit 1 }
}

# Import workflows/ouroboros-self-improve.ncl into a bounded Lattice data directory and execute it
# natively via `lattice run --allow-local-effects --output json`, returning the sealed run receipt.
def "main run-lattice-dag" [
    --workflow: string = $DEFAULT_WORKFLOW
    --workflow-name: string = $DEFAULT_WORKFLOW_NAME
    --data-dir: string = ""                    # Bounded Lattice store dir (defaults to ~/.local/state/kiln2/lattice-ouroboros)
    --cassette-dir: string = ""                # Cassette output dir (defaults to <data-dir>/cassette-latest)
    --skip-lint                                # Skip `lattice lint --strict` before import
    --json
] {
    cd (repo-root)
    let lat = (find-bin "lattice")
    let wf_path = ($workflow | str trim)
    if not ($wf_path | path exists) { error make { msg: $"workflow file not found: ($wf_path)" } }

    let resolved_data = if ($data_dir | str trim | is-not-empty) { $data_dir | str trim } else { state-base-dir | path join "lattice-ouroboros" }
    let resolved_cassette = if ($cassette_dir | str trim | is-not-empty) { $cassette_dir | str trim } else { $resolved_data | path join "cassette-latest" }
    mkdir $resolved_data
    mkdir $resolved_cassette

    if not $skip_lint {
        let lint = (^$lat lint $wf_path --strict | complete)
        if $lint.exit_code != 0 {
            error make { msg: $"lattice lint --strict failed: ($lint.stderr | str trim) ($lint.stdout | str trim)" }
        }
    }

    let imp = (^$lat import --data-dir $resolved_data $wf_path | complete)
    if $imp.exit_code != 0 {
        error make { msg: $"lattice import failed: ($imp.stderr | str trim) ($imp.stdout | str trim)" }
    }

    let run = (^$lat run --data-dir $resolved_data --allow-local-effects --record-cassette $resolved_cassette --output json $workflow_name | complete)
    let summary = (parse-json-tail $run.stdout)
    if $run.exit_code != 0 or $summary == null {
        error make { msg: $"lattice run failed \(exit=($run.exit_code)\): ($run.stderr | str trim) ($run.stdout | str trim)" }
    }

    let run_id = ($summary.run_id? | default 0 | into int)
    let show = (^$lat runs show --data-dir $resolved_data --output json ($run_id | into string) | complete)
    let evidence = if $show.exit_code == 0 { (parse-json-tail $show.stdout) } else { null }
    let cassette_file = ($resolved_cassette | path join "cassette.json")
    let cassette = if ($cassette_file | path exists) { try { open --raw $cassette_file | from json } catch { null } } else { null }

    let label_map = if $cassette != null {
        $cassette.entries? | default [] | reduce -f {} {|e, acc| $acc | upsert ($e.node_id | into string) $e }
    } else { {} }
    let ev_nodes = ($evidence.details?.nodes? | default [])
    let node_outcomes = ($ev_nodes | each {|n|
        let c = ($label_map | get -o ($n.node_id | into string) | default {})
        {
            node_id: $n.node_id
            label: ($c.node_label? | default $"node-($n.node_id)")
            status: $n.status
            cached: ($n.cached? | default false)
            exit_code: ($c.exit_code? | default null)
            error_present: ($n.error_present? | default false)
        }
    })
    let completed = ($summary.completed? | default ($node_outcomes | where status == "completed" | length) | into int)
    let skipped = ($node_outcomes | where status == "skipped" | length)
    let failures = ($summary.failures? | default 0 | into int)
    let stopped_at_gate = (
        ($node_outcomes | any {|n| ($n.label == "route-ban5-approved") and ($n.status == "completed") })
        and ($node_outcomes | any {|n| ($n.label == "merge-train-land") and ($n.status == "skipped") })
    )
    let ok = ($run.exit_code == 0) and (($summary.status? | default "") == "succeeded") and ($failures == 0)

    let report = (seal-receipt {
        schema: $LATTICE_DAG_SCHEMA
        ok: $ok
        workflow_file: $wf_path
        workflow_name: ($summary.workflow_name? | default $workflow_name)
        workflow_identity: ($evidence.workflow_identity? | default null)
        workflow_revision: ($cassette.workflow_revision? | default null)
        run_id: $run_id
        status: ($summary.status? | default "unknown")
        node_count: ($summary.node_count? | default ($node_outcomes | length) | into int)
        steps_run: ($summary.steps_run? | default 0 | into int)
        completed: $completed
        skipped: $skipped
        failures: $failures
        cache_hits: ($summary.cache_hits? | default 0 | into int)
        stopped_at_ban5_gate: $stopped_at_gate
        node_outcomes: $node_outcomes
        evidence: {
            data_dir: $resolved_data
            store_path: ($resolved_data | path join "lattice.redb")
            cassette_path: (if ($cassette_file | path exists) { $cassette_file } else { null })
            cassette_manifest_blake3: ($cassette.manifest_blake3? | default null)
            replay_state: ($evidence.replay?.state? | default null)
            replay_event_count: ($evidence.replay?.event_count? | default 0)
        }
        ssh_invocations: $SSH_INVOCATIONS
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $LATTICE_DAG_NON_CLAIMS
    })
    if $json { print ($report | to json -i 2) } else {
        print $"run-lattice-dag run_id=($run_id) status=($report.status) completed=($completed) skipped=($skipped) failures=($failures) stopped_at_ban5_gate=($stopped_at_gate) digest=($report.receipt_digest)"
    }
    if not $ok { exit 1 }
}

def main [] { help main }
