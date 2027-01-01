#!/usr/bin/env nu
# Pure-Nushell Closed-Loop Autonomous Ouroboros Factory for OnixResearch/kiln2.
#
# Chains live Wave 18-20 primitives end-to-end in one deterministic pipeline:
#   1. Intake (GitHub receipt + Cairn scanner)
#   2. Narrow kiln2 claim acquire
#   3. Aspen compute placement (Iroh QUIC, ssh=0)
#   4. Live `molten compute reserve` bounded execution
#   5. CAS-cached Vein + Octet pre-commit gate (`KILN2_CAS_CACHE=1`)
#   6. Review-inversion gate (TCB vs non-TCB)
#   7. World promotion plan + fail-closed verify-plan
#   8. Deterministic claim release + temp-file cleanup (always runs even on failure)
#
# Usage:
#   nu scripts/kiln2_autonomous_loop.nu plan [--repo OnixResearch/kiln2] [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_autonomous_loop.nu run [--repo OnixResearch/kiln2] [--endpoint http://127.0.0.1:8096] [--dry-run] [--json]
#   nu scripts/kiln2_autonomous_loop.nu verify-loop [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_autonomous_loop.nu dispatch-ready [--max 3] [--socket /run/kiln2/kiln2.sock] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_REPO = "OnixResearch/kiln2"
const DEFAULT_WORKFLOW_PLATFORM = "linux-x86_64"
const MAX_SPECULATIVE_BATCH_SIZE = 8
const PLAN_SCHEMA = "kiln2.autonomous-loop-plan.v1"
const RUN_SCHEMA = "kiln2.autonomous-loop-run.v1"
const VERIFY_SCHEMA = "kiln2.autonomous-loop-verify.v1"
const DISPATCH_SCHEMA = "kiln2.autonomous-dispatch.v1"

const DISPATCH_NON_CLAIMS = [
    "dispatch-ready classifies ready Cairns from cairn-intake-latest.json and admits bounded speculative verification workflows over kiln2 UDS SO_PEERCRED; it does not auto-merge PRs or mutate git/pijul branches"
    "Ban-5/TCB changes (core-infra, kernel, factory tiers or constitutional TCB markers) are escalated to human_ban5_approval_required and are never auto-merged"
    "idempotent deduplication against GET /v1/workflows keys on (repo, cairn:<slug>, revision) and does not prove build, test, or remote host deployment success"
]

const LOOP_NON_CLAIMS = [
    "autonomous-loop exercises live claim acquire/release, Iroh placement, molten compute reserve, CAS-cached Vein/Octet, review-inversion classification, and world-promotion plan verification; it does not auto-merge PRs or restart systemd services"
    "review-inversion gate classifies TCB repos (core-infra, kernel, factory) as requiring human/Ban5 sign-off and non-TCB repos (lab-app, ui) as eligible for deterministic auto-admit"
    "local britton-desktop loop verification does not prove remote aspen3 host execution or multi-host consensus finality"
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
    let hex = ($text | ^b3sum --no-names | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def finalize-receipt [payload: record]: nothing -> record {
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest
}

def lookup-manifest-project [repo: string]: nothing -> record {
    let raw = (^mantle eval deploy/projects.ncl | complete)
    if $raw.exit_code != 0 {
        error make { msg: $"mantle eval deploy/projects.ncl failed: ($raw.stderr)" }
    }
    let parsed = ($raw.stdout | from json)
    let matched = ($parsed.projects | where repo == $repo)
    if ($matched | is-empty) {
        error make { msg: $"repo ($repo) not found in deploy/projects.ncl" }
    }
    $matched | get 0
}

def review-inversion-decision [project: record]: nothing -> record {
    let tier = ($project.tier? | default "core-infra")
    let is_tcb = ($tier in ["core-infra", "kernel", "factory"])
    {
        repo: $project.repo
        tier: $tier
        gate_mode: ($project.gate_mode? | default "observe")
        admission_class: (if $is_tcb { "tcb_required" } else { "review_inversion_auto_admit" })
        human_review_required: $is_tcb
        auto_admit_eligible: (not $is_tcb)
    }
}

def acquire-narrow-claim [endpoint: string, holder: string, repo: string, unit: string]: nothing -> record {
    let ep = ($endpoint | str trim --right --char '/')
    let body = {
        holder: $holder
        scopes: [{ target: $repo, unit: $unit }]
        lease_secs: 120
        purpose: $"autonomous loop verification on ($repo) ($unit)"
    }
    let resp = (
        http post --full --allow-errors --max-time 10sec --redirect-mode error
            --content-type application/json
            $"($ep)/v1/claims/acquire"
            ($body | to json --raw)
    )
    if $resp.status < 200 or $resp.status >= 300 {
        error make { msg: $"claim acquire failed HTTP ($resp.status): ($resp.body | to json --raw)" }
    }
    let claim_id = ($resp.body.lease.id? | default "")
    let fence = ($resp.body.current_fence? | default ($resp.body.lease.fence? | default 1))
    {
        ok: true
        claim_id: $claim_id
        fence: $fence
        target: $repo
        unit: $unit
        state_digest: ($resp.body.state_digest? | default "")
    }
}

def release-narrow-claim [endpoint: string, holder: string, claim_id: string, fence: int]: nothing -> record {
    if ($claim_id | is-empty) {
        return { ok: true, released: false, reason: "no_claim_held" }
    }
    let ep = ($endpoint | str trim --right --char '/')
    let body = {
        claim_id: $claim_id
        fence: $fence
        holder: $holder
    }
    let resp = (
        http post --full --allow-errors --max-time 10sec --redirect-mode error
            --content-type application/json
            $"($ep)/v1/claims/release"
            ($body | to json --raw)
    )
    if $resp.status < 200 or $resp.status >= 300 {
        return { ok: false, released: false, status: $resp.status, body: $resp.body }
    }
    {
        ok: true
        released: true
        claim_id: $claim_id
        fence: $fence
        state_digest: ($resp.body.state_digest? | default "")
    }
}

def read-github-intake-receipt []: nothing -> record {
    let p = ($env.HOME | path join ".local" "state" "kiln2" "github-intake-latest.json")
    if ($p | path exists) {
        let data = (try { open $p } catch { {} })
        {
            present: true
            schema: ($data.schema? | default "")
            receipt_digest: ($data.receipt_digest? | default "")
            polled_repos: ($data.polled_repos? | default ($data.repo_count? | default 0))
        }
    } else {
        { present: false, schema: "", receipt_digest: "", polled_repos: 0 }
    }
}

def execute-loop [repo: string, endpoint: string, dry_run: bool]: nothing -> record {
    let proj = (lookup-manifest-project $repo)
    let narrow_unit = (
        if ($proj.claim_units | any {|u| $u == "verification" }) {
            "verification"
        } else {
            $proj.claim_units | where {|u| $u != "." } | get -o 0 | default "crates"
        }
    )
    let host_name = (sys host | get -o hostname | default "local")
    let holder = $"autonomous-loop-($nu.pid)@($host_name)"

    # Stage 1: Intake (GitHub receipt + live Cairn scan)
    let gh_intake = (read-github-intake-receipt)
    let cairn_res = (^nu scripts/kiln2_cairn_intake.nu scan --endpoint $endpoint --json | complete)
    if $cairn_res.exit_code != 0 {
        error make { msg: $"cairn intake failed: ($cairn_res.stderr)" }
    }
    let cairn_intake = ($cairn_res.stdout | from json)

    if $dry_run {
        let placement_res = (^nu scripts/aspen_compute_placement.nu select-destination --json | complete)
        let placement = (if $placement_res.exit_code == 0 { $placement_res.stdout | from json } else { { admitted: false } })
        let rev_inv = (review-inversion-decision $proj)
        return (finalize-receipt {
            schema: $RUN_SCHEMA
            mode: "dry_run"
            ok: true
            repo: $repo
            narrow_unit: $narrow_unit
            stages: {
                intake: { github: $gh_intake, cairn_schema: ($cairn_intake.schema? | default ""), cairn_repos: ($cairn_intake.repo_count? | default 0) }
                claim: { acquired: false, released: false, dry_run: true }
                placement: { admitted: ($placement.admitted? | default false), destination_host: ($placement.destination_host? | default ""), ssh_invocations: 0 }
                compute_exec: { executed: false, dry_run: true }
                vein_octet: { executed: false, cas_cache_enabled: true, dry_run: true }
                review_inversion: $rev_inv
                world_promote: { executed: false, dry_run: true }
            }
            leftover_claims: 0
            leftover_temp_files: 0
            nix_invocations: 0
            non_claims: $LOOP_NON_CLAIMS
        })
    }

    # Stage 2: Narrow kiln2 claim acquire (guaranteed deterministic release on exit)
    let claim_acq = (acquire-narrow-claim $endpoint $holder $repo $narrow_unit)
    let tmp_plan = ($env.TMPDIR? | default "/tmp" | path join $"kiln2-loop-world-plan-($nu.pid).json")

    let loop_res = (try {
        # Stage 3: Aspen compute placement (iroh-quic, ssh=0)
        let place_res = (^nu scripts/aspen_compute_placement.nu select-destination --json | complete)
        if $place_res.exit_code != 0 {
            error make { msg: $"aspen_compute_placement failed: ($place_res.stderr)" }
        }
        let placement = ($place_res.stdout | from json)
        if not ($placement.admitted? | default false) {
            error make { msg: "aspen_compute_placement did not admit a destination host" }
        }

        # Stage 4: Live molten compute reserve execution
        let exec_res = (^nu scripts/kiln2_compute_exec.nu run --view view:host-cpu-ram --ram-mib 512 --ttl-secs 60 --consumer kiln2-autonomous-loop --cmd "b3sum --version" --json | complete)
        if $exec_res.exit_code != 0 {
            error make { msg: $"kiln2_compute_exec failed: ($exec_res.stderr)" }
        }
        let compute_exec = ($exec_res.stdout | from json)
        let compute_ok = (($compute_exec.reservation_acquired? | default false) and (($compute_exec.exit_code? | default 1) == 0) and ($compute_exec.released? | default false))
        if not $compute_ok {
            error make { msg: "kiln2_compute_exec reservation or command execution failed" }
        }

        # Stage 5: CAS-cached Vein + Octet precommit gate
        let vo_res = (with-env { KILN2_CAS_CACHE: "1" } { ^nu scripts/vein_octet_precommit.nu all | complete })
        if $vo_res.exit_code != 0 {
            error make { msg: $"vein_octet_precommit failed: ($vo_res.stdout) ($vo_res.stderr)" }
        }

        # Stage 6: Review-inversion gate (TCB vs non-TCB)
        let rev_inv = (review-inversion-decision $proj)

        # Stage 7: World promotion plan + verify-plan
        let wp_status_res = (^nu scripts/kiln2_world_promote.nu status --json | complete)
        if $wp_status_res.exit_code != 0 {
            error make { msg: $"kiln2_world_promote status failed: ($wp_status_res.stderr)" }
        }
        let wp_status = ($wp_status_res.stdout | from json)
        let live_bin = ($wp_status.live_binary? | default "")
        if ($live_bin | is-empty) {
            error make { msg: "kiln2_world_promote status did not report live_binary" }
        }

        let wp_plan_res = (^nu scripts/kiln2_world_promote.nu plan --target-bin $live_bin --out $tmp_plan --json | complete)
        if $wp_plan_res.exit_code != 0 {
            error make { msg: $"kiln2_world_promote plan failed: ($wp_plan_res.stderr)" }
        }
        let wp_plan = ($wp_plan_res.stdout | from json)

        let wp_verify_res = (^nu scripts/kiln2_world_promote.nu verify-plan --plan $tmp_plan --json | complete)
        if $wp_verify_res.exit_code != 0 {
            error make { msg: $"kiln2_world_promote verify-plan failed: ($wp_verify_res.stderr)" }
        }
        let wp_verify = ($wp_verify_res.stdout | from json)
        let wp_verified = ($wp_verify.verified? | default false)
        if not $wp_verified {
            error make { msg: "kiln2_world_promote verify-plan returned verified=false" }
        }

        {
            ok: true
            err: ""
            stages: {
                intake: {
                    github_present: $gh_intake.present
                    cairn_schema: ($cairn_intake.schema? | default "")
                    cairn_repos: ($cairn_intake.repo_count? | default 0)
                }
                placement: {
                    admitted: $placement.admitted
                    destination_host: ($placement.destination_host? | default "")
                    ssh_invocations: 0
                }
                compute_exec: {
                    ok: $compute_ok
                    lease_id: ($compute_exec.lease_id? | default "")
                    schema: ($compute_exec.schema? | default "")
                    receipt_digest: ($compute_exec.receipt_digest? | default "")
                }
                vein_octet: {
                    ok: true
                    cas_cache_enabled: true
                }
                review_inversion: $rev_inv
                world_promote: {
                    live_binary: $live_bin
                    plan_digest: ($wp_plan.plan_digest? | default "")
                    verified: $wp_verified
                }
            }
        }
    } catch {|e|
        { ok: false, err: ($e.msg? | default "autonomous loop stage failed"), stages: {} }
    })

    # Stage 8: Deterministic cleanup — ALWAYS release claim & delete temp plan file
    let claim_rel = (release-narrow-claim $endpoint $holder $claim_acq.claim_id $claim_acq.fence)
    if ($tmp_plan | path exists) {
        try { rm -f $tmp_plan } catch { }
    }
    let leftover_temp = (if ($tmp_plan | path exists) { 1 } else { 0 })

    let claims_now = (try { http get --max-time 5sec $"($endpoint | str trim --right --char '/')/v1/claims" } catch { {} })
    let leftover_claims = ($claims_now.active_claims? | default [] | where {|c| ($c.id? | default "") == $claim_acq.claim_id } | length)

    if not $loop_res.ok {
        error make { msg: $"autonomous loop failed [claim_released=($claim_rel.released)]: ($loop_res.err)" }
    }
    if (not ($claim_rel.released? | default false)) or $leftover_claims != 0 or $leftover_temp != 0 {
        error make { msg: $"cleanup invariant failed: released=($claim_rel.released), leftover_claims=($leftover_claims), leftover_temp=($leftover_temp)" }
    }

    finalize-receipt {
        schema: $RUN_SCHEMA
        mode: "live"
        ok: true
        repo: $repo
        narrow_unit: $narrow_unit
        stages: ($loop_res.stages | upsert claim {
            acquired: $claim_acq.ok
            claim_id: $claim_acq.claim_id
            fence: $claim_acq.fence
            released: $claim_rel.released
        })
        leftover_claims: $leftover_claims
        leftover_temp_files: $leftover_temp
        nix_invocations: 0
        non_claims: $LOOP_NON_CLAIMS
    }
}

# Plan the closed-loop Ouroboros factory stages for a repository without mutating live claims.
def "main plan" [
    --repo: string = $DEFAULT_REPO
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $repo) or (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in arguments" }
    }
    let proj = (lookup-manifest-project $repo)
    let rev_inv = (review-inversion-decision $proj)
    finalize-receipt {
        schema: $PLAN_SCHEMA
        ok: true
        repo: $repo
        endpoint: $endpoint
        pipeline: [
            "intake(github+cairn)"
            "claim_acquire(narrow)"
            "aspen_compute_placement(iroh-quic,ssh=0)"
            "kiln2_compute_exec(molten-compute-reserve)"
            "vein_octet_precommit(KILN2_CAS_CACHE=1)"
            "review_inversion_gate(tcb_vs_non_tcb)"
            "kiln2_world_promote(plan+verify-plan)"
            "claim_release(deterministic)"
        ]
        review_inversion: $rev_inv
        nix_invocations: 0
        non_claims: $LOOP_NON_CLAIMS
    } | to json
}

# Execute the closed-loop Ouroboros factory pipeline for a repository.
def "main run" [
    --repo: string = $DEFAULT_REPO
    --endpoint: string = $DEFAULT_ENDPOINT
    --dry-run
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $repo) or (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in arguments" }
    }
    execute-loop $repo $endpoint $dry_run | to json
}

# Run a full live end-to-end smoke cycle leaving 0 leftover claims and 0 temp files.
def "main verify-loop" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let res = (execute-loop $DEFAULT_REPO $endpoint false)
    finalize-receipt {
        schema: $VERIFY_SCHEMA
        ok: ($res.ok and $res.leftover_claims == 0 and $res.leftover_temp_files == 0)
        repo: $res.repo
        narrow_unit: $res.narrow_unit
        stages: $res.stages
        leftover_claims: $res.leftover_claims
        leftover_temp_files: $res.leftover_temp_files
        nix_invocations: 0
        non_claims: $LOOP_NON_CLAIMS
    } | to json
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

def repo-head-source [repo_dir: string]: nothing -> record {
    let source_provider = if (($repo_dir | path join ".pijul") | path exists) { "pijul" } else { "git" }
    let rev = if (($repo_dir | path join ".git") | path exists) {
        let out = (try { ^git -C $repo_dir rev-parse --short=12 HEAD | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
        if $out.exit_code == 0 { $out.stdout | str trim } else { "" }
    } else {
        ""
    }
    {
        source_provider: $source_provider
        revision: $rev
    }
}

def classify-ready-cairn [tier: string, slug: string, groups: list<string>]: nothing -> record {
    let t = ($tier | str lowercase | str trim)
    let s = ($slug | str lowercase | str trim)
    let g_joined = ($groups | each {|g| $g | str lowercase } | str join ",")
    let tcb_markers = ["tcb", "ban5", "constitutional", "vermilion", "kernel", "seccomp"]
    let marker_hit = ($tcb_markers | any {|m| ($s | str contains $m) or ($g_joined | str contains $m) })
    let is_tcb = (($t in ["core-infra", "kernel", "factory"]) or $marker_hit)
    {
        route: (if $is_tcb { "human_ban5_approval_required" } else { "auto_merge_ready" })
        admission_class: (if $is_tcb { "tcb_ban5_required" } else { "standard_non_tcb" })
        human_ban5_required: $is_tcb
        auto_merge_eligible: (not $is_tcb)
        dispatch_priority: (if $is_tcb { 1 } else { 0 })
    }
}

def fetch-existing-workflows-uds [kiln2_bin: string, socket_path: string]: nothing -> record {
    let res = (try {
        ^$kiln2_bin uds-req --socket $socket_path --method GET --path "/v1/workflows" | complete
    } catch {|e|
        { exit_code: 1, stdout: "", stderr: ($e.msg? | default "kiln2 uds-req GET /v1/workflows failed") }
    })
    if $res.exit_code != 0 {
        return {
            ok: false
            count: 0
            exact_keys: []
            error: $"uds GET /v1/workflows failed: ($res.stderr | str trim) ($res.stdout | str trim)"
        }
    }
    let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
    let status = ($parsed.status? | default 0 | into int)
    if $status != 200 {
        return {
            ok: false
            count: 0
            exact_keys: []
            error: $"uds GET /v1/workflows returned HTTP ($status)"
        }
    }
    let body = ($parsed.body? | default {})
    let wfs = ($body.workflows? | default [])
    let keys = (
        $wfs
        | each {|w|
            let req = ($w.request? | default {})
            let src = ($req.source? | default {})
            let r_repo = ($src.repository? | default "")
            let r_rev = ($src.revision? | default "")
            let c_ref = ($req.consumer_ref? | default "")
            $"($r_repo)|($c_ref)|($r_rev)"
        }
        | uniq
    )
    {
        ok: true
        count: ($body.compiled_workflow_count? | default ($wfs | length) | into int)
        exact_keys: $keys
        error: ""
    }
}

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

# Classify ready Cairns from cairn-intake-latest.json (Ban-5/TCB vs standard), admit bounded
# deduplicated speculative workflow batches via kiln2 UDS SO_PEERCRED, and write a BLAKE3 receipt.
def "main dispatch-ready" [
    --max: int = 3
    --socket: string = $DEFAULT_UDS_SOCKET
    --intake-path: string = ""
    --out-path: string = ""
    --json
] {
    let _ = $json
    if ($max <= 0) or ($max > $MAX_SPECULATIVE_BATCH_SIZE) {
        error make { msg: $"--max must be in 1..=($MAX_SPECULATIVE_BATCH_SIZE), got ($max)" }
    }
    if not ($socket | path exists) {
        error make { msg: $"kiln2 UDS socket unavailable: ($socket)" }
    }
    let kiln2_bin = (resolve-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        error make { msg: "kiln2 binary not found for UDS workflow admission" }
    }

    let state_dir = ($env.HOME | path join ".local" "state" "kiln2")
    let src_intake = if ($intake_path | is-empty) {
        $state_dir | path join "cairn-intake-latest.json"
    } else {
        $intake_path
    }
    let dst_receipt = if ($out_path | is-empty) {
        $state_dir | path join "autonomous-dispatch-latest.json"
    } else {
        $out_path
    }
    if not ($src_intake | path exists) {
        error make { msg: $"cairn intake receipt not found: ($src_intake)" }
    }

    let intake = (open $src_intake)
    let intake_schema = ($intake.schema? | default "")
    let intake_digest = ($intake.intake_digest? | default "")
    if ($intake_schema != "kiln2.cairn-intake.v1") {
        error make { msg: $"unexpected intake schema: ($intake_schema)" }
    }
    let intake_hex = ($intake_digest | str replace --regex '^b3:' '')
    if (not ($intake_hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $intake_hex) {
        error make { msg: $"invalid or placeholder intake_digest: ($intake_digest)" }
    }

    let existing = (fetch-existing-workflows-uds $kiln2_bin $socket)
    if not $existing.ok {
        error make { msg: $existing.error }
    }

    mut classified = []
    for r in ($intake.repos? | default []) {
        let checkout_ok = ($r.checkout_exists? | default false)
        let ready_cnt = ($r.ready_count? | default 0 | into int)
        if $checkout_ok and ($ready_cnt > 0) {
            let repo_name = ($r.repo? | default "")
            let repo_tier = ($r.tier? | default "core-infra")
            for c in (($r.open_cairns? | default []) | where {|x| ($x.readiness? | default "") == "ready" }) {
                let slug = ($c.slug? | default "")
                if ($slug | is-not-empty) {
                    let groups = ($c.groups? | default [])
                    let cls = (classify-ready-cairn $repo_tier $slug $groups)
                    $classified = ($classified | append {
                        dispatch_priority: $cls.dispatch_priority
                        route: $cls.route
                        admission_class: $cls.admission_class
                        human_ban5_required: $cls.human_ban5_required
                        auto_merge_eligible: $cls.auto_merge_eligible
                        tier: $repo_tier
                        repo: $repo_name
                        slug: $slug
                    })
                }
            }
        }
    }

    let sorted_ready = ($classified | sort-by dispatch_priority repo slug)
    let standard_count = ($sorted_ready | where route == "auto_merge_ready" | length)
    let ban5_count = ($sorted_ready | where route == "human_ban5_approval_required" | length)
    let selected = ($sorted_ready | first $max)
    let ban5_preview = (
        $sorted_ready
        | where route == "human_ban5_approval_required"
        | first 5
        | each {|x| { repo: $x.repo, change_id: $x.slug, tier: $x.tier, route: $x.route } }
    )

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
            $deduplicated = ($deduplicated | append {
                repo: $cand.repo
                change_id: $cand.slug
                tier: $cand.tier
                route: $cand.route
                revision: $src.revision
                source_provider: $src.source_provider
            })
            continue
        }

        let proposal_txt = (try { open --raw ($change_dir | path join "proposal.md") } catch { "" })
        let tasks_txt = (try { open --raw ($change_dir | path join "tasks.md") } catch { "" })
        let policy_digest = (blake3-text $"kiln2.speculative-dispatch-policy.v1\n($cand.repo)\n($cand.slug)\n($cand.route)\n($proposal_txt)\n($tasks_txt)")
        let pipeline_digest = (blake3-text $"kiln2.speculative-dispatch-pipeline.v1\n($cand.repo)\n($cand.slug)\n($src.revision)")
        let head_b3 = (blake3-text $"kiln2.speculative-head.v1\n($cand.repo)\n($src.revision)")
        let proof_b3 = (blake3-text $"kiln2.cairn-ready-proof.v1\n($intake_digest)\n($cand.repo)\n($cand.slug)\n($proposal_txt)\n($tasks_txt)")
        let rust_tier = match ($cand.tier | str lowercase) {
            "core-infra" | "kernel" | "factory" | "lab-app" | "ui" => ($cand.tier | str lowercase)
            _ => "core-infra"
        }
        let dispatch_req_body = ({
            batch: {
                batch_id: $"dispatch-($cand.slug)"
                policy_digest: $policy_digest
                items: [{
                    change_id: $cand.slug
                    repo: $cand.repo
                    tier: $rust_tier
                    head_digest: $head_b3
                    footprint_units: [$"cairn/($cand.slug)"]
                    proof_receipts: [{
                        receipt_id: $"cairn-intake-($cand.slug)"
                        verifier: "kiln2-cairn-intake"
                        digest: $proof_b3
                    }]
                }]
                non_claims: $DISPATCH_NON_CLAIMS
            }
        } | to json --raw)
        let rust_disp_res = (try {
            ^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/train/dispatch-plan" --body $dispatch_req_body | complete
        } catch {|e|
            { exit_code: 1, stdout: "", stderr: ($e.msg? | default "kiln2 uds-req POST /v1/train/dispatch-plan failed") }
        })
        if $rust_disp_res.exit_code != 0 {
            $errors = ($errors | append $"rust dispatch-plan ($cand.repo)/($cand.slug) failed: ($rust_disp_res.stderr | str trim)")
            continue
        }
        let rust_disp_parsed = (try { $rust_disp_res.stdout | from json } catch { { status: 0, body: {} } })
        let rust_disp_status = ($rust_disp_parsed.status? | default 0 | into int)
        let rust_disp_body = ($rust_disp_parsed.body? | default {})
        if ($rust_disp_status != 200) or (not ($rust_disp_body.ok? | default false)) {
            $errors = ($errors | append $"rust dispatch-plan denied ($cand.repo)/($cand.slug) HTTP ($rust_disp_status): ($rust_disp_body | to json --raw)")
            continue
        }
        let rust_route_kind = ($rust_disp_body.route_kind? | default "human_ban5_approval_required")
        let rust_dispatch_digest = ($rust_disp_body.dispatch_digest? | default "")
        let has_lean = (($repo_dir | path join "verification") | path exists)
        let route_check = if ($rust_route_kind == "human_ban5_approval_required") or $cand.human_ban5_required {
            "ban5-human-approval-required"
        } else {
            "speculative-auto-merge-ready"
        }

        let payload = {
            cairn: {
                change_id: $cand.slug
                repo: $cand.repo
                revision: $src.revision
                source_provider: $src.source_provider
                platform: $DEFAULT_WORKFLOW_PLATFORM
                policy_digest: $policy_digest
                pipeline_revision_digest: $pipeline_digest
                attempt: 1
                run_octet_seams: true
                run_lean_proof_check: $has_lean
                extra_checks: [$route_check]
            }
            non_claims: $DISPATCH_NON_CLAIMS
        }
        let body_json = ($payload | to json --raw)
        let res = (try {
            ^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/workflows" --body $body_json | complete
        } catch {|e|
            { exit_code: 1, stdout: "", stderr: ($e.msg? | default "kiln2 uds-req POST /v1/workflows failed") }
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
                tier: $cand.tier
                route: $rust_route_kind
                rust_dispatch_digest: $rust_dispatch_digest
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

    let observed_at = (date now | format date "%s" | into int)
    let report = (finalize-receipt {
        schema: $DISPATCH_SCHEMA
        observed_at_secs: $observed_at
        ok: ($errors | is-empty)
        transport: "uds_so_peercred"
        socket: $socket
        max_batch: $max
        max_speculative_batch_size: $MAX_SPECULATIVE_BATCH_SIZE
        intake_schema: $intake_schema
        intake_digest: $intake_digest
        existing_workflows_before: $existing.count
        classification: {
            total_ready_cairns: ($sorted_ready | length)
            standard_non_tcb_count: $standard_count
            ban5_tcb_count: $ban5_count
        }
        candidates_selected: ($selected | length)
        admitted_count: ($admitted | length)
        deduplicated_count: ($deduplicated | length)
        failed_count: ($errors | length)
        admitted: $admitted
        deduplicated: $deduplicated
        ban5_escalated_frontier: $ban5_preview
        errors: $errors
        nix_invocations: 0
        non_claims: $DISPATCH_NON_CLAIMS
    })

    write-receipt-atomic $dst_receipt $report
    if not ($errors | is-empty) {
        print ($report | to json)
        error make { msg: $"dispatch-ready encountered ($errors | length) admission error(s)" }
    }
    $report | to json
}

def main [] {
    help main
}
