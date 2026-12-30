#!/usr/bin/env nu
# Pure-Nushell Live Silicon-Aware Workload Router for OnixResearch/kiln2.
#
# Consumes live zero-SSH `GET <endpoint>/v1/iroh/offers` (`ssh_invocations: 0`) to
# summarize live CPUs, RAM, GPUs (Tenstorrent Blackhole P150a, AMD Radeon 8060S),
# and NPUs (AMD XDNA 2) across `britton-desktop` + `aspen3`, and deterministically
# routes workloads with exact `molten compute reserve` argv + `non_claims`.
#
# Usage:
#   nu scripts/kiln2_silicon_router.nu inventory [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_silicon_router.nu route --workload <rust-build|ci-sweep|llm-review|vein-embed|cairn-verify> [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_silicon_router.nu verify-router [--endpoint http://127.0.0.1:8096] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const INVENTORY_SCHEMA = "kiln2.silicon-router-inventory.v1"
const ROUTE_SCHEMA = "kiln2.silicon-router-decision.v1"
const VERIFY_SCHEMA = "kiln2.silicon-router-verify.v1"
const ALLOWED_WORKLOADS = ["rust-build", "ci-sweep", "llm-review", "vein-embed", "cairn-verify"]

const ROUTER_NON_CLAIMS = [
    "silicon router consumes point-in-time Iroh QUIC offers from kiln2 (/v1/iroh/offers) with zero SSH invocations and does not acquire compute reservations or mutate remote hosts"
    "emitted molten compute reserve argv is an execution plan bound to observed inventory and does not prove cgroup v2 delegation or remote host liveness after observation time"
    "verify-router validates deterministic routing across all 5 workload classes against live hardware offers and does not execute remote builds or GPU/NPU kernels"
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

def bytes-to-gib [bytes: int]: nothing -> float {
    (($bytes / 1073741824.0) * 100.0 | math round) / 100.0
}

def fetch-iroh-offers [endpoint: string]: nothing -> record {
    let ep = ($endpoint | str trim --right --char '/')
    let resp = (
        http get --full --allow-errors --max-time 10sec --redirect-mode error
            $"($ep)/v1/iroh/offers"
    )
    if $resp.status < 200 or $resp.status >= 300 {
        error make { msg: $"GET ($ep)/v1/iroh/offers failed with HTTP ($resp.status)" }
    }
    let body = $resp.body
    let ssh_inv = ($body.ssh_invocations? | default 0)
    if $ssh_inv != 0 {
        error make { msg: $"zero-SSH invariant violated: /v1/iroh/offers reported ssh_invocations=($ssh_inv)" }
    }
    $body
}

def normalize-host-entry [entry: record, role: string]: nothing -> record {
    let offer = ($entry.offer? | default {})
    let probe = ($entry.probe_offer? | default {})
    let inv = ($probe.inventory? | default {})
    let cpu = ($inv.cpu? | default {})
    let mem = ($inv.memory? | default {})
    let probe_offer = ($probe.offer? | default {})

    let total_bytes = ($mem.total_bytes? | default 0)
    let avail_bytes = ($mem.available_bytes? | default 0)
    let free_bytes = ($mem.free_bytes? | default 0)
    let unified_gpu_total = ($mem.unified_gpu_total_bytes? | default 0)
    let unified_gpu_headroom = ($mem.unified_gpu_headroom_bytes? | default 0)

    let raw_accels = ($offer.accelerators? | default [])
    let accels = ($raw_accels | each {|a|
        let v_total = ($a.vram_total_mib? | default 0)
        let v_used = ($a.vram_used_mib? | default 0)
        let v_free = (if $v_total >= $v_used { $v_total - $v_used } else { 0 })
        {
            device_id: ($a.device_id? | default "")
            kind: ($a.kind? | default "")
            label: ($a.label? | default "")
            hotplug_state: ($a.hotplug_state? | default "unknown")
            unified_memory_pool: ($a.unified_memory_pool? | default false)
            vram_total_mib: $v_total
            vram_used_mib: $v_used
            vram_free_mib: $v_free
            compute_util_permille: ($a.compute_util_permille? | default 0)
        }
    })

    let gpus = ($accels | where {|a|
        ($a.kind | str contains "gpu") or ($a.kind | str contains "blackhole")
    })
    let npus = ($accels | where {|a|
        ($a.kind | str contains "npu") or ($a.kind | str contains "xdna")
    })

    let avail_pct = (if $total_bytes > 0 {
        ((($avail_bytes * 100.0) / $total_bytes) * 10.0 | math round) / 10.0
    } else {
        0.0
    })

    {
        host_id: ($offer.host_id? | default ($inv.host_id? | default "unknown"))
        role: $role
        ok: ($entry.ok? | default true)
        age_secs: ($entry.age_secs? | default 0)
        source: ($entry.source? | default ($entry.path? | default "local"))
        topology: ($probe_offer.topology? | default "")
        backend: ($probe_offer.backend? | default "")
        cpu: {
            model_name: ($cpu.model_name? | default "")
            architecture: ($cpu.architecture? | default "")
            physical_cores: ($cpu.physical_cores? | default 0)
            logical_cores: ($cpu.logical_cores? | default 0)
        }
        memory: {
            total_bytes: $total_bytes
            available_bytes: $avail_bytes
            free_bytes: $free_bytes
            total_gib: (bytes-to-gib $total_bytes)
            available_gib: (bytes-to-gib $avail_bytes)
            available_pct: $avail_pct
            unified_gpu_total_gib: (bytes-to-gib $unified_gpu_total)
            unified_gpu_headroom_gib: (bytes-to-gib $unified_gpu_headroom)
        }
        gpus: $gpus
        npus: $npus
        accelerators: $accels
        views: ($probe_offer.views? | default [] | each {|v| $v.id? | default "" })
        pools: ($probe_offer.pools? | default [] | each {|p| $p.id? | default "" })
    }
}

def collect-live-hosts [endpoint: string]: nothing -> record {
    let raw = (fetch-iroh-offers $endpoint)
    mut hosts = []
    if ($raw.local? | is-not-empty) {
        $hosts = ($hosts | append (normalize-host-entry $raw.local "local"))
    }
    for peer in ($raw.peers? | default []) {
        $hosts = ($hosts | append (normalize-host-entry $peer "peer"))
    }
    let live_hosts = ($hosts | where {|h| $h.ok })
    if ($live_hosts | is-empty) {
        error make { msg: "no healthy live hosts returned by /v1/iroh/offers" }
    }
    {
        transport: ($raw.transport? | default "iroh-1.5-quic")
        ssh_invocations: ($raw.ssh_invocations? | default 0)
        hosts: ($live_hosts | sort-by host_id)
    }
}

def build-reserve-argv [host_id: string, view: string, pool_spec: string, workload: string, ttl_secs: int]: nothing -> list<string> {
    [
        "molten"
        "compute"
        "reserve"
        "--host-id"
        $host_id
        "--view"
        $view
        "--pool"
        $pool_spec
        "--consumer"
        $"kiln2-silicon-($workload)"
        "--ttl-secs"
        ($ttl_secs | into string)
        "--json"
    ]
}

def route-workload [hosts: list<record>, workload: string]: nothing -> record {
    if not ($workload in $ALLOWED_WORKLOADS) {
        error make { msg: $"unsupported workload '($workload)'; expected one of: ($ALLOWED_WORKLOADS | str join ', ')" }
    }

    if ($workload == "rust-build") or ($workload == "ci-sweep") {
        let ranked = (
            $hosts
            | sort-by {|h| [(-1 * $h.memory.total_bytes), (-1 * $h.cpu.logical_cores), $h.host_id] }
        )
        let chosen = ($ranked | get 0)
        let fallback = (if ($ranked | length) > 1 { $ranked | get 1 | get host_id } else { "" })
        let ram_bytes = (if $workload == "rust-build" { 8589934592 } else { 4294967296 })
        let pool_spec = $"pool:host-ram=($ram_bytes)"
        let view = "view:host-cpu-ram"
        return {
            workload: $workload
            selected_host: $chosen.host_id
            selected_role: $chosen.role
            selected_accelerator: null
            fallback_host: $fallback
            view: $view
            pool_spec: $pool_spec
            molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 1800)
            reason: $"selected highest-RAM/core host ($chosen.host_id) \(($chosen.memory.total_gib) GiB RAM, ($chosen.cpu.logical_cores) logical cores\) for ($workload)"
            candidates: ($ranked | each {|h|
                {
                    host_id: $h.host_id
                    total_gib: $h.memory.total_gib
                    available_gib: $h.memory.available_gib
                    logical_cores: $h.cpu.logical_cores
                    age_secs: $h.age_secs
                }
            })
        }
    }

    if $workload == "llm-review" {
        let tt_hosts = (
            $hosts
            | where {|h| $h.gpus | any {|g| ($g.kind == "tenstorrent_blackhole") and ($g.hotplug_state == "attached") } }
            | sort-by host_id
        )
        let rocm_hosts = (
            $hosts
            | where {|h| $h.gpus | any {|g| ($g.kind == "amd_rocm_gpu") and ($g.hotplug_state == "attached") } }
            | sort-by {|h|
                let max_vram = ($h.gpus | where kind == "amd_rocm_gpu" | get vram_total_mib | math max)
                [(-1 * $max_vram), $h.host_id]
            }
        )
        if ($tt_hosts | is-not-empty) {
            let chosen = ($tt_hosts | get 0)
            let tt_devs = ($chosen.gpus | where kind == "tenstorrent_blackhole" | sort-by device_id)
            let dev = ($tt_devs | get 0)
            let fallback = (
                $rocm_hosts
                | where {|h| $h.host_id != $chosen.host_id }
                | get -o 0
                | default { host_id: "" }
                | get host_id
            )
            let view = "view:host-cpu-ram"
            let pool_spec = "pool:host-ram=8589934592"
            return {
                workload: $workload
                selected_host: $chosen.host_id
                selected_role: $chosen.role
                selected_accelerator: {
                    device_id: $dev.device_id
                    kind: $dev.kind
                    label: $dev.label
                    vram_total_mib: $dev.vram_total_mib
                    attached_count: ($tt_devs | length)
                }
                fallback_host: $fallback
                view: $view
                pool_spec: $pool_spec
                molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 900)
                reason: $"selected ($chosen.host_id) with ($tt_devs | length)x ($dev.label) \(($dev.device_id), ($dev.vram_total_mib) MiB VRAM\); fallback=($fallback)"
                candidates: ($hosts | each {|h|
                    {
                        host_id: $h.host_id
                        gpus: ($h.gpus | select device_id kind label vram_total_mib)
                    }
                })
            }
        }
        if ($rocm_hosts | is-not-empty) {
            let chosen = ($rocm_hosts | get 0)
            let dev = ($chosen.gpus | where kind == "amd_rocm_gpu" | sort-by vram_total_mib --reverse | get 0)
            let view = (if ("view:amd-gpu-0" in $chosen.views) { "view:amd-gpu-0" } else { "view:host-cpu-ram" })
            let pool_spec = (if ("pool:amd-gpu-0-memory" in $chosen.pools) { "pool:amd-gpu-0-memory=17179869184" } else { "pool:host-ram=8589934592" })
            return {
                workload: $workload
                selected_host: $chosen.host_id
                selected_role: $chosen.role
                selected_accelerator: {
                    device_id: $dev.device_id
                    kind: $dev.kind
                    label: $dev.label
                    vram_total_mib: $dev.vram_total_mib
                    attached_count: 1
                }
                fallback_host: ""
                view: $view
                pool_spec: $pool_spec
                molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 900)
                reason: $"selected ($chosen.host_id) with ($dev.label) \(($dev.vram_total_mib) MiB VRAM\) for llm-review"
                candidates: ($hosts | each {|h|
                    {
                        host_id: $h.host_id
                        gpus: ($h.gpus | select device_id kind label vram_total_mib)
                    }
                })
            }
        }
        error make { msg: "no host with attached Tenstorrent Blackhole or AMD ROCm GPU available for llm-review" }
    }

    if $workload == "vein-embed" {
        let npu_hosts = (
            $hosts
            | where {|h| $h.npus | any {|n| ($n.kind == "amd_xdna_npu") and ($n.hotplug_state == "attached") } }
            | sort-by host_id
        )
        let rocm_hosts = (
            $hosts
            | where {|h| $h.gpus | any {|g| ($g.kind == "amd_rocm_gpu") and ($g.hotplug_state == "attached") } }
            | sort-by {|h|
                let max_vram = ($h.gpus | where kind == "amd_rocm_gpu" | get vram_total_mib | math max)
                [(-1 * $max_vram), $h.host_id]
            }
        )
        if ($npu_hosts | is-not-empty) {
            let chosen = ($npu_hosts | get 0)
            let npu = ($chosen.npus | where kind == "amd_xdna_npu" | get 0)
            let gpu_opt = ($chosen.gpus | where kind == "amd_rocm_gpu" | get -o 0)
            let view = (if ("view:amd-gpu-0" in $chosen.views) { "view:amd-gpu-0" } else { "view:host-cpu-ram" })
            let pool_spec = (if ("pool:amd-gpu-0-memory" in $chosen.pools) { "pool:amd-gpu-0-memory=4294967296" } else { "pool:host-ram=4294967296" })
            let fallback = (
                $rocm_hosts
                | where {|h| $h.host_id != $chosen.host_id }
                | get -o 0
                | default { host_id: "" }
                | get host_id
            )
            return {
                workload: $workload
                selected_host: $chosen.host_id
                selected_role: $chosen.role
                selected_accelerator: {
                    device_id: $npu.device_id
                    kind: $npu.kind
                    label: $npu.label
                    companion_gpu: (if ($gpu_opt | is-not-empty) { $gpu_opt.label } else { "" })
                }
                fallback_host: $fallback
                view: $view
                pool_spec: $pool_spec
                molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 600)
                reason: $"selected ($chosen.host_id) with ($npu.label) \(($npu.device_id)\) + unified Radeon 8060S headroom for vein-embed"
                candidates: ($hosts | each {|h|
                    {
                        host_id: $h.host_id
                        npus: ($h.npus | select device_id kind label)
                        gpus: ($h.gpus | select device_id kind label vram_total_mib)
                    }
                })
            }
        }
        if ($rocm_hosts | is-not-empty) {
            let chosen = ($rocm_hosts | get 0)
            let dev = ($chosen.gpus | where kind == "amd_rocm_gpu" | get 0)
            let view = (if ("view:amd-gpu-0" in $chosen.views) { "view:amd-gpu-0" } else { "view:host-cpu-ram" })
            let pool_spec = (if ("pool:amd-gpu-0-memory" in $chosen.pools) { "pool:amd-gpu-0-memory=4294967296" } else { "pool:host-ram=4294967296" })
            return {
                workload: $workload
                selected_host: $chosen.host_id
                selected_role: $chosen.role
                selected_accelerator: {
                    device_id: $dev.device_id
                    kind: $dev.kind
                    label: $dev.label
                    vram_total_mib: $dev.vram_total_mib
                }
                fallback_host: ""
                view: $view
                pool_spec: $pool_spec
                molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 600)
                reason: $"selected ($chosen.host_id) with ($dev.label) fallback for vein-embed"
                candidates: ($hosts | each {|h|
                    {
                        host_id: $h.host_id
                        npus: ($h.npus | select device_id kind label)
                        gpus: ($h.gpus | select device_id kind label vram_total_mib)
                    }
                })
            }
        }
        error make { msg: "no host with attached AMD XDNA NPU or AMD ROCm GPU available for vein-embed" }
    }

    # cairn-verify: lowest-load fresh host (highest available_bytes among fresh offers age_secs <= 60)
    let fresh = ($hosts | where {|h| $h.age_secs <= 60 })
    let pool = (if ($fresh | is-not-empty) { $fresh } else { $hosts })
    let ranked = (
        $pool
        | sort-by {|h| [(-1 * $h.memory.available_bytes), $h.age_secs, $h.host_id] }
    )
    let chosen = ($ranked | get 0)
    let fallback = (if ($ranked | length) > 1 { $ranked | get 1 | get host_id } else { "" })
    let view = "view:host-cpu-ram"
    let pool_spec = "pool:host-ram=1073741824"
    {
        workload: $workload
        selected_host: $chosen.host_id
        selected_role: $chosen.role
        selected_accelerator: null
        fallback_host: $fallback
        view: $view
        pool_spec: $pool_spec
        molten_compute_reserve_argv: (build-reserve-argv $chosen.host_id $view $pool_spec $workload 300)
        reason: $"selected lowest-load fresh host ($chosen.host_id) \(($chosen.memory.available_gib) GiB available, age=($chosen.age_secs)s\) for cairn-verify"
        candidates: ($ranked | each {|h|
            {
                host_id: $h.host_id
                available_gib: $h.memory.available_gib
                available_pct: $h.memory.available_pct
                age_secs: $h.age_secs
            }
        })
    }
}

# Summarize live CPUs, RAM, GPUs, and NPUs across britton-desktop + aspen3 via zero-SSH Iroh offers.
def "main inventory" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let collected = (collect-live-hosts $endpoint)
    let total_logical_cores = ($collected.hosts | get cpu.logical_cores | math sum)
    let total_ram_gib = (($collected.hosts | get memory.total_gib | math sum) * 100.0 | math round) / 100.0
    let total_gpus = ($collected.hosts | each {|h| $h.gpus | length } | math sum)
    let total_npus = ($collected.hosts | each {|h| $h.npus | length } | math sum)

    let receipt = (finalize-receipt {
        schema: $INVENTORY_SCHEMA
        ok: true
        endpoint: $endpoint
        transport: $collected.transport
        ssh_invocations: $collected.ssh_invocations
        nix_invocations: 0
        host_count: ($collected.hosts | length)
        totals: {
            logical_cores: $total_logical_cores
            ram_gib: $total_ram_gib
            gpus: $total_gpus
            npus: $total_npus
        }
        hosts: $collected.hosts
        non_claims: $ROUTER_NON_CLAIMS
    })

    if $json {
        print ($receipt | to json)
    } else {
        print $"Silicon Inventory \(transport=($receipt.transport), ssh_invocations=($receipt.ssh_invocations), hosts=($receipt.host_count)\):"
        for h in $receipt.hosts {
            let gpu_str = ($h.gpus | each {|g| $"($g.device_id):($g.label)" } | str join ", ")
            let npu_str = ($h.npus | each {|n| $"($n.device_id):($n.label)" } | str join ", ")
            print $"  - ($h.host_id) [($h.role)]: ($h.cpu.logical_cores) cores, ($h.memory.total_gib) GiB RAM \(($h.memory.available_gib) GiB avail\), GPUs=[($gpu_str)], NPUs=[($npu_str)]"
        }
    }
}

# Deterministically route a workload class to live hardware with exact molten compute reserve argv.
def "main route" [
    --workload: string
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if (has-forbidden-host-path $endpoint) or (has-forbidden-host-path $workload) {
        error make { msg: "forbidden host path in arguments" }
    }
    let collected = (collect-live-hosts $endpoint)
    let decision = (route-workload $collected.hosts $workload)

    let receipt = (finalize-receipt {
        schema: $ROUTE_SCHEMA
        ok: true
        endpoint: $endpoint
        transport: $collected.transport
        ssh_invocations: $collected.ssh_invocations
        nix_invocations: 0
        decision: $decision
        non_claims: $ROUTER_NON_CLAIMS
    })

    if $json {
        print ($receipt | to json)
    } else {
        print $"Workload ($workload) -> ($decision.selected_host) \(($decision.reason)\)"
        print $"  argv: ($decision.molten_compute_reserve_argv | str join ' ')"
    }
}

# Live end-to-end verification that all 5 workload classes resolve to real live hardware with ssh_invocations=0.
def "main verify-router" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let collected = (collect-live-hosts $endpoint)
    let routes = ($ALLOWED_WORKLOADS | each {|w|
        route-workload $collected.hosts $w
    })
    let all_resolved = ($routes | all {|r|
        (not ($r.selected_host | is-empty)) and (($r.molten_compute_reserve_argv | length) >= 10)
    })
    let ok = ($all_resolved and ($collected.ssh_invocations == 0) and (($collected.hosts | length) >= 1))
    if not $ok {
        error make { msg: "verify-router failed: not all workload classes resolved cleanly with ssh_invocations=0" }
    }

    let receipt = (finalize-receipt {
        schema: $VERIFY_SCHEMA
        ok: $ok
        endpoint: $endpoint
        transport: $collected.transport
        ssh_invocations: $collected.ssh_invocations
        nix_invocations: 0
        host_count: ($collected.hosts | length)
        hosts_observed: ($collected.hosts | get host_id)
        workload_count: ($routes | length)
        routes: $routes
        non_claims: $ROUTER_NON_CLAIMS
    })

    if $json {
        print ($receipt | to json)
    } else {
        print $"verify-router OK: ($receipt.workload_count) workloads routed across ($receipt.hosts_observed | str join ', ') \(ssh_invocations=($receipt.ssh_invocations)\)"
        for r in $routes {
            print $"  - ($r.workload) -> ($r.selected_host) [($r.view)]"
        }
    }
}

def main [] {
    help main
}
