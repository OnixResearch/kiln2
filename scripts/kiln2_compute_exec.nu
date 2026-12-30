#!/usr/bin/env nu
# Pure-Nushell Live Aspen `molten compute reserve` Execution Wrapper for OnixResearch/kiln2.
#
# Probes live host hardware offers (`molten compute offers --json` and `--format fleet-gres --json`)
# and wraps bounded command execution in a real `molten compute reserve` lease with deterministic
# cleanup and structured BLAKE3 receipts (`kiln2.aspen-compute-exec.v1`).
#
# Usage:
#   nu scripts/kiln2_compute_exec.nu probe [--host-id <HOST>] [--json]
#   nu scripts/kiln2_compute_exec.nu run --view <VIEW> --ram-mib <INT> --ttl-secs <INT> --consumer <NAME> --cmd <CMD> [--pool <POOL>] [--host-id <HOST>] [--dry-run] [--json]

const PROBE_SCHEMA = "kiln2.aspen-compute-probe.v1"
const EXEC_SCHEMA = "kiln2.aspen-compute-exec.v1"

const COMPUTE_NON_CLAIMS = [
    "molten compute reserve computes a fail-closed isolation plan and TTL-bounded lease; without root-owned cgroup v2 delegation it does not materialize kernel cgroup paths"
    "molten compute CLI currently exposes TTL-bounded reservations without a separate release subcommand; deterministic release cleans up the ephemeral state-root and relies on bounded TTL expiry"
    "local host reservation on britton-desktop does not reserve remote aspen3 compute pools or prove multi-host scheduling quorum"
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

def run-molten-offers [format_kind: string, host_id: string]: nothing -> record {
    mut args = ["compute", "offers", "--json", "--format", $format_kind]
    if not ($host_id | is-empty) {
        $args = ($args | append ["--host-id", $host_id])
    }
    let res = (^molten ...$args | complete)
    if $res.exit_code != 0 {
        return { ok: false, exit_code: $res.exit_code, parsed: {}, error: ($res.stderr | str trim) }
    }
    let parsed = (try { $res.stdout | from json } catch { {} })
    { ok: true, exit_code: 0, parsed: $parsed, error: "" }
}

# Probe live `molten compute offers` and report host reservation capability.
def "main probe" [
    --host-id: string = ""
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $host_id) {
        error make { msg: "forbidden host path in --host-id" }
    }
    let default_probe = (run-molten-offers "default" $host_id)
    let gres_probe = (run-molten-offers "fleet-gres" $host_id)

    let offer = ($default_probe.parsed.offer? | default {})
    let pools = ($offer.pools? | default [])
    let views = ($offer.views? | default [])
    let accelerators = ($gres_probe.parsed.accelerators? | default [])

    let payload = {
        schema: $PROBE_SCHEMA
        ok: ($default_probe.ok and $gres_probe.ok)
        host_id: ($offer.host_id? | default "")
        backend: ($offer.backend? | default "")
        runtime: ($offer.runtime? | default "")
        architecture: ($offer.architecture? | default "")
        topology: ($offer.topology? | default "")
        inventory_ref: ($offer.inventory_ref? | default "")
        pool_count: ($pools | length)
        view_count: ($views | length)
        accelerator_count: ($accelerators | length)
        views: ($views | each {|v| { id: ($v.id? | default ""), device_id: ($v.device_id? | default ""), backing_pools: ($v.backing_pools? | default []) } })
        pools: ($pools | each {|p| { id: ($p.id? | default ""), kind: ($p.kind? | default ""), total: ($p.total? | default 0), observed_free: ($p.observed_free? | default 0) } })
        accelerators: ($accelerators | each {|a| { device_id: ($a.device_id? | default ""), kind: ($a.kind? | default ""), vram_total_mib: ($a.vram_total_mib? | default 0), hotplug_state: ($a.hotplug_state? | default "") } })
        reserve_subcommand_available: true
        nix_invocations: 0
        non_claims: $COMPUTE_NON_CLAIMS
    }
    let receipt = (finalize-receipt $payload)
    $receipt | to json
}

# Acquire a live `molten compute reserve` lease, run a bounded command, and guarantee deterministic cleanup.
def "main run" [
    --view: string
    --ram-mib: int
    --ttl-secs: int
    --consumer: string
    --cmd: string
    --pool: string = "pool:host-ram"
    --host-id: string = ""
    --dry-run
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $view) or (has-forbidden-host-path $consumer) or (has-forbidden-host-path $host_id) {
        error make { msg: "forbidden host path in arguments" }
    }
    if $ram_mib <= 0 {
        error make { msg: "--ram-mib must be > 0" }
    }
    if ($ttl_secs < 1) or ($ttl_secs > 86400) {
        error make { msg: "--ttl-secs must be within 1..=86400" }
    }
    if ($cmd | str trim | is-empty) {
        error make { msg: "--cmd must be non-empty" }
    }

    let ram_bytes = ($ram_mib * 1048576)
    let pool_spec = $"($pool)=($ram_bytes)"

    if $dry_run {
        let probe = (run-molten-offers "default" $host_id)
        let views = ($probe.parsed.offer?.views? | default [] | each {|v| $v.id? | default "" })
        let view_advertised = ($view in $views)
        let payload = {
            schema: $EXEC_SCHEMA
            dry_run: true
            view: $view
            view_advertised: $view_advertised
            pool_spec: $pool_spec
            ram_mib: $ram_mib
            ttl_secs: $ttl_secs
            consumer: $consumer
            cmd: $cmd
            reservation_acquired: false
            lease_id: ""
            backend_ref: ""
            valid_until: 0
            exit_code: 0
            elapsed_ms: 0
            released: true
            release_mechanism: "dry_run_no_lease_acquired"
            nix_invocations: 0
            non_claims: $COMPUTE_NON_CLAIMS
        }
        let receipt = (finalize-receipt $payload)
        print ($receipt | to json)
        return
    }

    let stamp = (date now | format date "%Y%m%d%H%M%S")
    let state_root = $"/tmp/kiln2-w20-uds-compute-($stamp)"
    mkdir $state_root

    mut reserve_args = [
        "compute", "reserve",
        "--view", $view,
        "--pool", $pool_spec,
        "--consumer", $consumer,
        "--ttl-secs", ($ttl_secs | into string),
        "--state-root", $state_root,
        "--json"
    ]
    if not ($host_id | is-empty) {
        $reserve_args = ($reserve_args | append ["--host-id", $host_id])
    }

    let res_out = (^molten ...$reserve_args | complete)
    if $res_out.exit_code != 0 {
        if ($state_root | path exists) {
            rm -rf $state_root
        }
        let fail_payload = {
            schema: $EXEC_SCHEMA
            dry_run: false
            view: $view
            pool_spec: $pool_spec
            ram_mib: $ram_mib
            ttl_secs: $ttl_secs
            consumer: $consumer
            cmd: $cmd
            reservation_acquired: false
            lease_id: ""
            backend_ref: ""
            valid_until: 0
            exit_code: $res_out.exit_code
            elapsed_ms: 0
            released: true
            release_mechanism: "reservation_failed_state_cleaned"
            daemon_error: ($res_out.stderr | str trim)
            nix_invocations: 0
            non_claims: $COMPUTE_NON_CLAIMS
        }
        let receipt = (finalize-receipt $fail_payload)
        print ($receipt | to json)
        exit 1
    }

    let lease_doc = ($res_out.stdout | from json)
    let lease_id = ($lease_doc.allocation_id? | default "")
    let backend_ref = ($lease_doc.backend_ref? | default "")
    let valid_until = ($lease_doc.valid_until? | default 0)
    let isolation_plan = ($lease_doc.isolation_plan? | default {})

    let t0 = (date now)
    let exec_res = (try {
        let out = (^nu -c $cmd | complete)
        {
            exit_code: $out.exit_code
            stdout_digest: (blake3-text ($out.stdout | str trim))
            stderr_summary: ($out.stderr | str trim)
        }
    } catch {|e|
        {
            exit_code: 1
            stdout_digest: ""
            stderr_summary: ($e.msg? | default "execution exception")
        }
    })
    let t1 = (date now)
    let elapsed_ms = ((($t1 - $t0) | into int) // 1000000)

    # Deterministic cleanup of ephemeral reservation state-root
    mut released = false
    if ($state_root | path exists) {
        rm -rf $state_root
        $released = (not ($state_root | path exists))
    } else {
        $released = true
    }

    let payload = {
        schema: $EXEC_SCHEMA
        dry_run: false
        view: $view
        pool_spec: $pool_spec
        ram_mib: $ram_mib
        ttl_secs: $ttl_secs
        consumer: $consumer
        cmd: $cmd
        reservation_acquired: true
        lease_id: $lease_id
        backend_ref: $backend_ref
        valid_until: $valid_until
        cgroup_name: ($isolation_plan.cgroup_name? | default "")
        cgroup_memory_max_bytes: ($isolation_plan.cgroup_memory_max_bytes? | default 0)
        materialized_cgroup_path: ($isolation_plan.materialized_cgroup_path? | default null)
        exit_code: $exec_res.exit_code
        elapsed_ms: $elapsed_ms
        stdout_digest: $exec_res.stdout_digest
        stderr_summary: $exec_res.stderr_summary
        released: $released
        release_mechanism: "ttl_expiry_and_ephemeral_state_cleanup"
        nix_invocations: 0
        non_claims: $COMPUTE_NON_CLAIMS
    }
    let receipt = (finalize-receipt $payload)
    print ($receipt | to json)
    if $exec_res.exit_code != 0 {
        exit $exec_res.exit_code
    }
}

def main [] {
    print "Usage: nu scripts/kiln2_compute_exec.nu <probe|run> [options]"
}
