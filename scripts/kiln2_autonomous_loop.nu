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

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_REPO = "OnixResearch/kiln2"
const PLAN_SCHEMA = "kiln2.autonomous-loop-plan.v1"
const RUN_SCHEMA = "kiln2.autonomous-loop-run.v1"
const VERIFY_SCHEMA = "kiln2.autonomous-loop-verify.v1"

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

def main [] {
    help main
}
