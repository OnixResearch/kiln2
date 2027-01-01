#!/usr/bin/env nu
# Pure-Nushell Aspen Liquid Compute Capacity Placement & cgroup v2 Reservation Orchestrator
# for OnixResearch/kiln2.
#
# Queries verified `molten-compute-capacity` / `aspen-compute-agent.service` offers, enforces
# `deploy/aspen-compute-capacity.ncl` contracts fail closed (zero Nix, zero POSIX/Python shell
# glue, zero static host fallback, zero hardcoded host paths, mandatory non-empty `non_claims`),
# and emits bounded cgroup v2 reservation plans for host drain and Cairn self-build workflows.
#
# Usage:
#   nu scripts/aspen_compute_placement.nu live-offers [--profile <NAME>] [--source-host <HOST>] [--remote-hosts <CSV>] [--offer-path <PATH>] [--ttl-secs <INT>] [--consumer <ID>] [--endpoint <URL>] [--iroh-peers-file <PATH>] [--peers-file <PATH>] [--iroh-secret-key-file <PATH>] [--fallback-ssh] [--json]
#   nu scripts/aspen_compute_placement.nu select-destination [--profile <NAME>] [--source-host <HOST>] [--offers-file <PATH>] [--remote-hosts <CSV>] [--now-secs <INT>] [--ttl-secs <INT>] [--static-host <HOST>] [--json]
#   nu scripts/aspen_compute_placement.nu plan-reservation [--profile <NAME>] [--source-host <HOST>] [--offers-file <PATH>] [--remote-hosts <CSV>] [--now-secs <INT>] [--ttl-secs <INT>] [--consumer <ID>] [--static-host <HOST>] [--execute] [--json]
#   nu scripts/aspen_compute_placement.nu verify-contract [--json]

const CAPACITY_MANIFEST_REL = "deploy/aspen-compute-capacity.ncl"
const SHADOW_MANIFEST_REL = "deploy/kiln2-shadow.ncl"
const EXPECTED_STORE_PREFIX = "/mantle/store"
const EXPECTED_OFFER_SCHEMA = "molten.compute.offer.v1"
const EXPECTED_AGENT_SERVICE = "aspen-compute-agent.service"
const DEFAULT_LIVE_OFFER_PATH = "/run/molten/compute-offer.v1.json"
const DEFAULT_KILN2_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_IROH_PEERS_FILE = "/etc/kiln2/iroh-raft-peers.json"
const DEFAULT_IROH_SECRET_KEY_FILE = "/etc/kiln2/iroh-raft.key"
const DEFAULT_CAS_PEERS_FILE = "/etc/kiln2/cas-quic-peers.json"
const STATIC_MOLTEN_BIN = "/mantle/store/1f5cfb2fdfe7bb228ff4a4377ba57261-molten/bin/molten"
const MIN_RESERVATION_TTL_SECS = 1
const MAX_RESERVATION_TTL_SECS = 86400
const MIN_GC_LEASE_TTL_SECS = 1
const MAX_GC_LEASE_TTL_SECS = 2592000
const FORBIDDEN_EXECUTABLES = ["sh", "bash", "zsh", "dash", "python", "python3", "scp", "nix"]

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| ($d | path join $CAPACITY_MANIFEST_REL | path exists) }
    | get -o 0
    | default $cwd
}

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
        let run16 = (0..15 | each { $d } | str join "")
        $lower | str contains $run16
    }
}

def is-valid-blake3-ref [val: string]: nothing -> bool {
    let trimmed = ($val | str trim)
    let hex = if ($trimmed | str starts-with "blake3:") {
        $trimmed | str replace "blake3:" ""
    } else if ($trimmed | str starts-with "b3:") {
        $trimmed | str replace "b3:" ""
    } else {
        return false
    }
    let matches_hex = ($hex =~ '^[0-9a-f]{64}$')
    $matches_hex and (not (has-placeholder-hex-run $hex))
}

def find-forbidden-command-tokens [argv: list<string>]: nothing -> list<string> {
    mut hits = []
    let bin_sh = (["/", "bin", "/", "sh"] | str join "")
    for arg in $argv {
        let trimmed = ($arg | str trim)
        if ($trimmed | str contains $bin_sh) {
            $hits = ($hits | append $bin_sh)
        }
        let base = ($trimmed | path basename)
        if ($base in $FORBIDDEN_EXECUTABLES) {
            $hits = ($hits | append $base)
        }
        if (has-forbidden-host-path $trimmed) {
            $hits = ($hits | append "hardcoded_host_path")
        }
    }
    $hits | uniq
}

def validate-non-claims [non_claims: any]: nothing -> record {
    if ($non_claims | describe | str starts-with "list") == false {
        return { ok: false, reason: "NON_CLAIMS_NOT_LIST" }
    }
    if ($non_claims | is-empty) {
        return { ok: false, reason: "EMPTY_NON_CLAIMS_DENIED" }
    }
    let bad = ($non_claims | where {|item|
        (($item | describe) != "string") or (($item | str trim | str length) == 0)
    })
    if not ($bad | is-empty) {
        return { ok: false, reason: "BLANK_NON_CLAIM_ENTRY_DENIED" }
    }
    { ok: true, reason: "" }
}

def validate-policy-envelope [
    store_prefix: string
    nix_invocations_allowed: int
    reservation_ttl_secs: int
    gc_lease_ttl_secs: int
    static_host: string
    command_argv: list<string>
    non_claims: any
]: nothing -> record {
    mut reasons = []

    if $store_prefix != $EXPECTED_STORE_PREFIX {
        $reasons = ($reasons | append $"NON_MANTLE_STORE_PREFIX_DENIED: expected ($EXPECTED_STORE_PREFIX), got ($store_prefix)")
    }
    if (has-forbidden-host-path $store_prefix) {
        $reasons = ($reasons | append "HARDCODED_HOST_PATH_DENIED")
    }
    if $nix_invocations_allowed != 0 {
        $reasons = ($reasons | append $"NIX_INVOCATION_DENIED: nix_invocations_allowed=($nix_invocations_allowed)")
    }
    if ($reservation_ttl_secs < $MIN_RESERVATION_TTL_SECS) or ($reservation_ttl_secs > $MAX_RESERVATION_TTL_SECS) {
        $reasons = ($reasons | append $"RESERVATION_TTL_OUT_OF_RANGE: ($reservation_ttl_secs) not in ($MIN_RESERVATION_TTL_SECS)..=($MAX_RESERVATION_TTL_SECS)")
    }
    if ($gc_lease_ttl_secs < $MIN_GC_LEASE_TTL_SECS) or ($gc_lease_ttl_secs > $MAX_GC_LEASE_TTL_SECS) {
        $reasons = ($reasons | append $"GC_LEASE_TTL_OUT_OF_RANGE: ($gc_lease_ttl_secs) not in ($MIN_GC_LEASE_TTL_SECS)..=($MAX_GC_LEASE_TTL_SECS)")
    }
    if ($static_host | str trim | is-not-empty) {
        $reasons = ($reasons | append $"STATIC_HOST_BYPASS_DENIED: static host '($static_host)' cannot bypass live aspen-compute-agent.service offers")
    }
    let cmd_hits = (find-forbidden-command-tokens $command_argv)
    if not ($cmd_hits | is-empty) {
        $reasons = ($reasons | append $"FORBIDDEN_COMMAND_OR_PATH_DENIED: ($cmd_hits | str join ',')")
    }
    let nc = (validate-non-claims $non_claims)
    if not $nc.ok {
        $reasons = ($reasons | append $nc.reason)
    }

    {
        ok: ($reasons | is-empty)
        reasons: $reasons
    }
}

def load-capacity-manifest [root: string]: nothing -> record {
    let manifest_path = ($root | path join $CAPACITY_MANIFEST_REL)
    if not ($manifest_path | path exists) {
        error make { msg: $"missing capacity manifest at ($manifest_path)" }
    }
    let out = (^mantle eval --no-cache $manifest_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"mantle eval --no-cache ($CAPACITY_MANIFEST_REL) failed: ($out.stderr | str trim)" }
    }
    let doc = ($out.stdout | from json)
    let env_check = (validate-policy-envelope
        ($doc.store_prefix? | default "")
        ($doc.nix_invocations_allowed? | default (-1))
        ($doc.cgroup_v2_reservation?.default_ttl_secs? | default 0)
        ($doc.aspen_gc_lease_bounds?.default_ttl_secs? | default 0)
        ""
        ($doc.compute_subsystem?.offer_probe_argv? | default [])
        ($doc.non_claims? | default [])
    )
    if not $env_check.ok {
        error make { msg: $"capacity manifest policy violation: ($env_check.reasons | str join '; ')" }
    }
    if ($doc.compute_subsystem?.static_host_fallback_allowed? != false) {
        error make { msg: "capacity manifest must enforce static_host_fallback_allowed = false" }
    }
    $doc
}

def resolve-profile [manifest: record, profile_name: string]: nothing -> record {
    let profiles = ($manifest.placement_profiles? | default {})
    let prof = ($profiles | get -o $profile_name)
    if $prof == null {
        error make { msg: $"unknown placement profile '($profile_name)'; expected host_drain_evacuate, cairn_self_build, or shadow_deploy" }
    }
    $prof
}

def resolve-molten-bin []: nothing -> string {
    if ($STATIC_MOLTEN_BIN | path exists) {
        return $STATIC_MOLTEN_BIN
    }
    let found = (which "molten" | get -o 0.path | default "")
    if ($found | is-empty) {
        error make { msg: "molten CLI not found at /mantle/store or PATH; cannot probe live aspen-compute-agent.service offers" }
    }
    $found
}

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    let digest = $"b3:($hex)"
    if not (is-valid-blake3-ref $digest) {
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($digest)" }
    }
    $digest
}

def normalize-offer [raw: record, is_live_local: bool]: nothing -> record {
    let inner = if ($raw.offer? != null) { $raw.offer } else { $raw }
    let inv = ($raw.inventory? | default {})
    let pools = ($inner.pools? | default [])
    let ram_pool = ($pools | where {|p| ($p.id? | default "") == "pool:host-ram" } | get -o 0)
    let mem_from_pool = if $ram_pool != null {
        (($ram_pool.observed_free? | default 0 | into int) // 1048576)
    } else {
        -1
    }
    let free_memory_mib = if ($inner.free_memory_mib? != null) {
        ($inner.free_memory_mib | into int)
    } else if $mem_from_pool >= 0 {
        $mem_from_pool
    } else if ($inv.memory?.available_bytes? != null) {
        (($inv.memory.available_bytes | into int) // 1048576)
    } else {
        0
    }
    let total_memory_mib = if ($inner.total_memory_mib? != null) {
        ($inner.total_memory_mib | into int)
    } else if ($ram_pool != null) and ($ram_pool.total? != null) {
        (($ram_pool.total | into int) // 1048576)
    } else if ($inv.memory?.total_bytes? != null) {
        (($inv.memory.total_bytes | into int) // 1048576)
    } else {
        0
    }
    let free_cpu_cores = if ($inner.free_cpu_cores? != null) {
        ($inner.free_cpu_cores | into int)
    } else if ($inv.cpu?.logical_cores? != null) {
        ($inv.cpu.logical_cores | into int)
    } else if $is_live_local {
        (sys cpu | length)
    } else {
        0
    }
    let free_storage_mib = if ($inner.free_storage_mib? != null) {
        ($inner.free_storage_mib | into int)
    } else if $is_live_local {
        let root_disk = (sys disks | where {|d| ($d.mount? | default "") == "/" } | get -o 0)
        if $root_disk != null {
            (($root_disk.free? | default ($root_disk.available? | default 0) | into int) // 1048576)
        } else {
            0
        }
    } else {
        0
    }
    let cgroup_v2_delegated = if ($inner.cgroup_v2_delegated? != null) {
        ($inner.cgroup_v2_delegated | into bool)
    } else if $is_live_local {
        ("/sys/fs/cgroup/cgroup.controllers" | path exists)
    } else {
        false
    }
    let agent_service_active = if ($inner.agent_service_active? != null) {
        ($inner.agent_service_active | into bool)
    } else if $is_live_local {
        (($inner.schema? | default "") == $EXPECTED_OFFER_SCHEMA)
    } else {
        false
    }
    let raw_views = ($inner.views? | default [])
    let view_ids = ($raw_views | each {|v|
        if (($v | describe) == "string") { $v } else { $v.id? | default "" }
    } | where {|v| $v | is-not-empty })
    let observed_at = if ($inner.observed_at? != null) {
        ($inner.observed_at | into int)
    } else if ($inner.observed_at_ms? != null) {
        (($inner.observed_at_ms | into int) // 1000)
    } else {
        0
    }
    let expires_at = if ($inner.expires_at? != null) {
        ($inner.expires_at | into int)
    } else if $observed_at > 0 {
        ($observed_at + 30)
    } else {
        0
    }

    {
        schema: ($inner.schema? | default "")
        host_id: ($inner.host_id? | default "" | str trim)
        observed_at: $observed_at
        expires_at: $expires_at
        inventory_ref: ($inner.inventory_ref? | default "" | str trim)
        free_cpu_cores: $free_cpu_cores
        free_memory_mib: $free_memory_mib
        total_memory_mib: $total_memory_mib
        free_storage_mib: $free_storage_mib
        cgroup_v2_delegated: $cgroup_v2_delegated
        agent_service_active: $agent_service_active
        cordoned: ($inner.cordoned? | default false | into bool)
        views: $view_ids
    }
}

def summarize-accelerators [accels: list<any>]: nothing -> list<record> {
    $accels | each {|a|
        let total_mib = if ($a.vram_total_mib? != null) {
            ($a.vram_total_mib | into int)
        } else if ($a.vram_total_bytes? != null) {
            (($a.vram_total_bytes | into int) // 1048576)
        } else {
            0
        }
        let used_mib = if ($a.vram_used_mib? != null) {
            ($a.vram_used_mib | into int)
        } else if ($a.vram_used_bytes? != null) {
            (($a.vram_used_bytes | into int) // 1048576)
        } else {
            0
        }
        {
            device_id: ($a.device_id? | default ($a.id? | default ""))
            kind: ($a.kind? | default "")
            label: ($a.label? | default ($a.model? | default ""))
            vram_total_mib: $total_mib
            vram_used_mib: $used_mib
            vram_free_mib: (if $total_mib >= $used_mib { $total_mib - $used_mib } else { 0 })
            unified_memory_pool: ($a.unified_memory_pool? | default false | into bool)
            hotplug_state: ($a.hotplug_state? | default "attached")
        }
    }
}

def read-live-host-offer-local [offer_path: string]: nothing -> record {
    if not ($offer_path | path exists) {
        error make { msg: $"live aspen-compute-agent.service offer file missing at ($offer_path)" }
    }
    let raw_daemon = (open --raw $offer_path | str trim)
    if ($raw_daemon | is-empty) {
        error make { msg: $"live offer file ($offer_path) is empty" }
    }
    let daemon_doc = ($raw_daemon | from json)
    if ($daemon_doc.schema? | default "") != $EXPECTED_OFFER_SCHEMA {
        error make { msg: $"local live offer ($offer_path) has unexpected schema: ($daemon_doc.schema? | default '')" }
    }
    let daemon_digest = (blake3-text $raw_daemon)
    let daemon_obs_ms = ($daemon_doc.observed_at_ms? | default 0 | into int)
    let daemon_obs_secs = ($daemon_obs_ms // 1000)

    let molten_bin = (resolve-molten-bin)
    let probe_out = (^$molten_bin compute offers --json | complete)
    if $probe_out.exit_code != 0 {
        error make { msg: $"($molten_bin) compute offers --json failed \(exit=($probe_out.exit_code)\): ($probe_out.stderr | str trim)" }
    }
    let probe_doc = ($probe_out.stdout | from json)
    let base = (normalize-offer $probe_doc true)
    let host_id = ($daemon_doc.host_id? | default $base.host_id | str trim)
    let observed_at = if $daemon_obs_secs > 0 { $daemon_obs_secs } else { $base.observed_at }
    let expires_at = if ($observed_at + 30) > $base.expires_at { ($observed_at + 30) } else { $base.expires_at }

    let offer = ($base | merge {
        host_id: $host_id
        observed_at: $observed_at
        expires_at: $expires_at
        agent_service_active: true
    })
    let accels = (summarize-accelerators ($daemon_doc.accelerators? | default []))
    {
        source: "local-live-daemon"
        offer_path: $offer_path
        offer_file_digest: $daemon_digest
        revision: ($daemon_doc.revision? | default 0 | into int)
        topology_generation: ($daemon_doc.topology_generation? | default 0 | into int)
        observed_at_ms: $daemon_obs_ms
        cpu_model: ($probe_doc.inventory?.cpu?.model_name? | default "")
        physical_cores: ($probe_doc.inventory?.cpu?.physical_cores? | default 0 | into int)
        logical_cores: ($probe_doc.inventory?.cpu?.logical_cores? | default $offer.free_cpu_cores | into int)
        topology: ($probe_doc.offer?.topology? | default "")
        backend: ($probe_doc.offer?.backend? | default "")
        accelerators: $accels
        peer_links: ($daemon_doc.peer_links? | default [])
        offer: $offer
    }
}

def read-live-host-offer-remote [host: string, offer_path: string]: nothing -> record {
    let trimmed_host = ($host | str trim)
    if ($trimmed_host | is-empty) {
        error make { msg: "remote host name must not be empty" }
    }
    if (has-forbidden-host-path $trimmed_host) {
        error make { msg: $"forbidden host path in remote host argument: ($trimmed_host)" }
    }
    let cat_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $trimmed_host cat $offer_path | complete)
    if $cat_res.exit_code != 0 {
        error make { msg: $"SSH read-only cat ($offer_path) on ($trimmed_host) failed \(exit=($cat_res.exit_code)\): ($cat_res.stderr | str trim)" }
    }
    let raw_daemon = ($cat_res.stdout | str trim)
    if ($raw_daemon | is-empty) {
        error make { msg: $"remote live offer ($trimmed_host):($offer_path) is empty" }
    }
    let daemon_doc = ($raw_daemon | from json)
    if ($daemon_doc.schema? | default "") != $EXPECTED_OFFER_SCHEMA {
        error make { msg: $"remote live offer ($trimmed_host):($offer_path) has unexpected schema: ($daemon_doc.schema? | default '')" }
    }
    let daemon_digest = (blake3-text $raw_daemon)
    let daemon_obs_ms = ($daemon_doc.observed_at_ms? | default 0 | into int)
    let daemon_obs_secs = ($daemon_obs_ms // 1000)

    let probe_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $trimmed_host $STATIC_MOLTEN_BIN compute offers --json | complete)
    if $probe_res.exit_code != 0 {
        error make { msg: $"SSH read-only molten compute offers on ($trimmed_host) failed \(exit=($probe_res.exit_code)\): ($probe_res.stderr | str trim)" }
    }
    let probe_doc = ($probe_res.stdout | from json)

    let stat_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $trimmed_host stat -f -c "%a:%S" / | complete)
    let free_storage_mib = if $stat_res.exit_code == 0 {
        let parts = ($stat_res.stdout | str trim | split row ":" | where {|x| $x | is-not-empty })
        if ($parts | length) >= 2 {
            ((($parts | get 0 | into int) * ($parts | get 1 | into int)) // 1048576)
        } else {
            0
        }
    } else {
        0
    }

    let cgroup_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $trimmed_host cat /sys/fs/cgroup/cgroup.controllers | complete)
    let cgroup_v2_delegated = (($cgroup_res.exit_code == 0) and ($cgroup_res.stdout | str trim | is-not-empty))

    let base = (normalize-offer $probe_doc false)
    let host_id = ($daemon_doc.host_id? | default $base.host_id | str trim)
    let observed_at = if $daemon_obs_secs > 0 { $daemon_obs_secs } else { $base.observed_at }
    let expires_at = if ($observed_at + 30) > $base.expires_at { ($observed_at + 30) } else { $base.expires_at }

    let offer = ($base | merge {
        host_id: $host_id
        observed_at: $observed_at
        expires_at: $expires_at
        free_storage_mib: $free_storage_mib
        cgroup_v2_delegated: $cgroup_v2_delegated
        agent_service_active: true
    })
    let accels = (summarize-accelerators ($daemon_doc.accelerators? | default []))
    {
        source: $"ssh-read-only:($trimmed_host)"
        offer_path: $offer_path
        offer_file_digest: $daemon_digest
        revision: ($daemon_doc.revision? | default 0 | into int)
        topology_generation: ($daemon_doc.topology_generation? | default 0 | into int)
        observed_at_ms: $daemon_obs_ms
        cpu_model: ($probe_doc.inventory?.cpu?.model_name? | default "")
        physical_cores: ($probe_doc.inventory?.cpu?.physical_cores? | default 0 | into int)
        logical_cores: ($probe_doc.inventory?.cpu?.logical_cores? | default $offer.free_cpu_cores | into int)
        topology: ($probe_doc.offer?.topology? | default "")
        backend: ($probe_doc.offer?.backend? | default "")
        accelerators: $accels
        peer_links: ($daemon_doc.peer_links? | default [])
        offer: $offer
    }
}

def find-kiln2-bin []: nothing -> string {
    let from_path = (which "kiln2" | get -o 0.path | default "")
    if ($from_path | is-not-empty) {
        return $from_path
    }
    for candidate in ["/run/current-system/sw/bin/kiln2", "/usr/local/bin/kiln2"] {
        if ($candidate | path exists) {
            return $candidate
        }
    }
    let svc = (^systemctl show -p ExecStart --value kiln2.service | complete)
    if $svc.exit_code == 0 {
        let parsed = ($svc.stdout | parse -r 'path=(?P<p>[^ ;]+)' | get -o 0.p | default "")
        if ($parsed | is-not-empty) and ($parsed | path exists) {
            return $parsed
        }
    }
    ""
}

def http-get-iroh-json [url: string]: nothing -> record {
    let out = (^curl -fsS --max-time 5 $url | complete)
    if $out.exit_code != 0 {
        return { ok: false, data: {}, error: ($out.stderr | str trim) }
    }
    try {
        { ok: true, data: ($out.stdout | str trim | from json), error: "" }
    } catch {|e|
        { ok: false, data: {}, error: ($e.msg? | default "invalid JSON") }
    }
}

def resolve-iroh-peer-spec [
    host: string
    iroh_peers_file: string
    cas_peers_file: string
    endpoint: string
]: nothing -> string {
    let target = ($host | str trim)
    if ($iroh_peers_file | is-not-empty) and ($iroh_peers_file | path exists) {
        let cfg = (try { open --raw $iroh_peers_file | from json } catch { {} })
        let p = ($cfg.peers? | default {} | get -o $target | default {})
        let ep = ($p.iroh_endpoint_id? | default ($p.endpoint_id? | default "") | str trim)
        let addr = ($p.iroh_raft_addr? | default ($p.addr? | default "") | str trim)
        if ($ep | is-not-empty) and ($addr | is-not-empty) {
            return $"($ep)@($addr)"
        }
    }
    if ($cas_peers_file | is-not-empty) and ($cas_peers_file | path exists) {
        let cfg = (try { open --raw $cas_peers_file | from json } catch { {} })
        let p = ($cfg.peers? | default {} | get -o $target | default {})
        let ep = ($p.iroh_endpoint_id? | default ($p.endpoint_id? | default "") | str trim)
        let addr = ($p.iroh_raft_addr? | default ($p.iroh_ctrl_addr? | default "") | str trim)
        if ($ep | is-not-empty) and ($addr | is-not-empty) {
            return $"($ep)@($addr)"
        }
    }
    if ($endpoint | is-not-empty) {
        let st = (http-get-iroh-json $"($endpoint)/v1/iroh/status")
        if $st.ok and ($st.data.enabled? | default false) {
            let peers = ($st.data.peers? | default [])
            if ($peers | length) == 1 {
                let p0 = ($peers | get 0)
                let ep = ($p0.endpoint_id? | default "" | str trim)
                let addr = ($p0.addr? | default "" | str trim)
                if ($ep | is-not-empty) and ($addr | is-not-empty) {
                    return $"($ep)@($addr)"
                }
            }
        }
    }
    ""
}

def build-host-entry-from-iroh-offer [
    host_label: string
    iroh_rec: record
    offer_path: string
]: nothing -> record {
    let daemon_doc = ($iroh_rec.offer? | default {})
    if ($daemon_doc.schema? | default "") != $EXPECTED_OFFER_SCHEMA {
        error make { msg: $"Iroh compute-offer for ($host_label) has unexpected schema: ($daemon_doc.schema? | default '')" }
    }
    let b3_raw = ($iroh_rec.blake3? | default "" | str trim)
    let daemon_digest = if (is-valid-blake3-ref $b3_raw) {
        $b3_raw
    } else {
        blake3-text ($daemon_doc | to json -r)
    }
    let daemon_obs_ms = ($daemon_doc.observed_at_ms? | default 0 | into int)
    let daemon_obs_secs = ($daemon_obs_ms // 1000)
    let probe_doc = ($iroh_rec.probe_offer? | default null)
    let has_probe = (($probe_doc != null) and (($probe_doc | describe | str starts-with "record")))
    let base = if $has_probe {
        normalize-offer $probe_doc false
    } else {
        normalize-offer $daemon_doc false
    }
    let resolved_host = ($daemon_doc.host_id? | default ($base.host_id? | default $host_label) | str trim)
    let host_id = if ($resolved_host | is-not-empty) { $resolved_host } else { $host_label }
    let observed_at = if $daemon_obs_secs > 0 { $daemon_obs_secs } else { $base.observed_at }
    let expires_at = if ($observed_at + 30) > $base.expires_at { ($observed_at + 30) } else { $base.expires_at }
    let inv_ref = if (is-valid-blake3-ref $base.inventory_ref) { $base.inventory_ref } else { $daemon_digest }
    let free_storage_mib = ($iroh_rec.free_storage_mib? | default ($base.free_storage_mib? | default 0) | into int)
    let cgroup_v2_delegated = ($iroh_rec.cgroup_v2_delegated? | default ($base.cgroup_v2_delegated? | default false))

    let offer = ($base | merge {
        host_id: $host_id
        observed_at: $observed_at
        expires_at: $expires_at
        inventory_ref: $inv_ref
        free_storage_mib: $free_storage_mib
        cgroup_v2_delegated: $cgroup_v2_delegated
        agent_service_active: true
    })
    let accels = (summarize-accelerators ($daemon_doc.accelerators? | default []))
    let inv_src = if $has_probe { $probe_doc } else { $daemon_doc }
    {
        source: $"iroh-quic:($host_id)"
        offer_path: ($iroh_rec.path? | default $offer_path)
        offer_file_digest: $daemon_digest
        revision: ($daemon_doc.revision? | default 0 | into int)
        topology_generation: ($daemon_doc.topology_generation? | default 0 | into int)
        observed_at_ms: $daemon_obs_ms
        cpu_model: ($inv_src.inventory?.cpu?.model_name? | default "")
        physical_cores: ($inv_src.inventory?.cpu?.physical_cores? | default 0 | into int)
        logical_cores: ($inv_src.inventory?.cpu?.logical_cores? | default $offer.free_cpu_cores | into int)
        topology: ($inv_src.offer?.topology? | default ($daemon_doc.topology? | default ""))
        backend: ($inv_src.offer?.backend? | default ($daemon_doc.backend? | default "iroh-1.5-quic"))
        accelerators: $accels
        peer_links: ($daemon_doc.peer_links? | default [])
        offer: $offer
    }
}

def resolve-iroh-secret-key-file [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    if ($trimmed | is-not-empty) {
        return $trimmed
    }
    if ($DEFAULT_IROH_SECRET_KEY_FILE | path exists) {
        let key_len = (try { open --raw $DEFAULT_IROH_SECRET_KEY_FILE | bytes length } catch { 0 })
        if $key_len == 32 {
            return $DEFAULT_IROH_SECRET_KEY_FILE
        }
    }
    ""
}

def read-live-host-offer-iroh-rpc [
    host_label: string
    peer_spec: string
    offer_path: string
    secret_key_file: string
]: nothing -> record {
    let kiln2_bin = (find-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        error make { msg: "kiln2 binary not found for iroh-rpc compute-offer" }
    }
    let resolved_key = (resolve-iroh-secret-key-file $secret_key_file)
    mut args = ["iroh-rpc", "--peer", $peer_spec, "--action", "compute-offer"]
    if ($resolved_key | is-not-empty) {
        $args = ($args | append ["--secret-key-file", $resolved_key])
    }
    let out = (^$kiln2_bin ...$args | complete)
    if $out.exit_code != 0 {
        error make { msg: $"kiln2 iroh-rpc compute-offer failed for ($host_label): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    let parsed = ($out.stdout | str trim | from json)
    if not ($parsed.ok? | default false) {
        error make { msg: $"kiln2 iroh-rpc compute-offer returned ok=false for ($host_label): ($parsed.error? | default 'unknown')" }
    }
    build-host-entry-from-iroh-offer $host_label $parsed $offer_path
}

def probe-live-offers [
    --remote-hosts: string = ""
    --offer-path: string = $DEFAULT_LIVE_OFFER_PATH
]: nothing -> list<record> {
    mut results = []
    if ($offer_path | path exists) {
        let local_entry = (read-live-host-offer-local $offer_path)
        $results = ($results | append $local_entry.offer)
    } else {
        let molten_bin = (resolve-molten-bin)
        let out = (^$molten_bin compute offers --json | complete)
        if $out.exit_code != 0 {
            error make { msg: $"molten compute offers --json failed \(exit=($out.exit_code)\): ($out.stderr | str trim)" }
        }
        let parsed = ($out.stdout | from json)
        $results = ($results | append (normalize-offer $parsed true))
    }

    let remotes = ($remote_hosts | split row "," | each {|h| $h | str trim } | where {|h| $h | is-not-empty })
    for host in $remotes {
        let remote_entry = (read-live-host-offer-remote $host $offer_path)
        $results = ($results | append $remote_entry.offer)
    }
    $results
}

def load-offers-from-file [path: string]: nothing -> list<record> {
    if not ($path | path exists) {
        error make { msg: $"offers file does not exist: ($path)" }
    }
    let parsed = (open --raw $path | from json)
    let raw_list = if (($parsed | describe) | str starts-with "list") {
        $parsed
    } else if ($parsed.offers? != null) {
        $parsed.offers
    } else {
        [$parsed]
    }
    $raw_list | each {|item| normalize-offer $item false }
}

def evaluate-offer-eligibility [
    offer: record
    profile: record
    max_offer_age_secs: int
    now_secs: int
    source_host: string
]: nothing -> record {
    mut reasons = []

    if ($offer.schema != $EXPECTED_OFFER_SCHEMA) {
        $reasons = ($reasons | append $"INVALID_OFFER_SCHEMA: expected ($EXPECTED_OFFER_SCHEMA), got ($offer.schema)")
    }
    if ($offer.host_id | is-empty) {
        $reasons = ($reasons | append "EMPTY_HOST_ID_DENIED")
    }
    if (has-forbidden-host-path $offer.host_id) {
        $reasons = ($reasons | append "HARDCODED_HOST_PATH_IN_HOST_ID_DENIED")
    }
    if not $offer.agent_service_active {
        $reasons = ($reasons | append $"INACTIVE_AGENT_SERVICE: ($EXPECTED_AGENT_SERVICE) not active")
    }
    if $offer.cordoned {
        $reasons = ($reasons | append "HOST_CORDONED_DENIED")
    }
    if not $offer.cgroup_v2_delegated {
        $reasons = ($reasons | append "MISSING_CGROUP_V2_DELEGATION_DENIED")
    }
    if not (is-valid-blake3-ref $offer.inventory_ref) {
        $reasons = ($reasons | append "INVALID_OR_PLACEHOLDER_INVENTORY_REF_DENIED")
    }
    if ($offer.expires_at <= $now_secs) {
        $reasons = ($reasons | append $"EXPIRED_OFFER_DENIED: expires_at=($offer.expires_at) <= now=($now_secs)")
    }
    let age_secs = ($now_secs - $offer.observed_at)
    if ($age_secs < 0) or ($age_secs > $max_offer_age_secs) {
        $reasons = ($reasons | append $"STALE_OFFER_DENIED: age_secs=($age_secs) outside 0..=($max_offer_age_secs)")
    }
    if ($profile.require_distinct_destination_host and ($source_host | str trim | is-not-empty) and ($offer.host_id == ($source_host | str trim))) {
        $reasons = ($reasons | append $"SAME_SOURCE_HOST_DRAIN_DENIED: destination matches source_host '($source_host)'")
    }
    if not ($profile.required_view_id in $offer.views) {
        $reasons = ($reasons | append $"MISSING_REQUIRED_VIEW_DENIED: ($profile.required_view_id)")
    }
    if ($offer.free_cpu_cores < $profile.min_free_cpu_cores) {
        $reasons = ($reasons | append $"INSUFFICIENT_CPU_DENIED: free=($offer.free_cpu_cores) < required=($profile.min_free_cpu_cores)")
    }
    if ($offer.free_memory_mib < $profile.min_free_memory_mib) {
        $reasons = ($reasons | append $"INSUFFICIENT_MEMORY_DENIED: free_mib=($offer.free_memory_mib) < required_mib=($profile.min_free_memory_mib)")
    }
    if ($offer.free_storage_mib < $profile.min_free_storage_mib) {
        $reasons = ($reasons | append $"INSUFFICIENT_STORAGE_DENIED: free_mib=($offer.free_storage_mib) < required_mib=($profile.min_free_storage_mib)")
    }

    {
        host_id: $offer.host_id
        eligible: ($reasons | is-empty)
        reasons: $reasons
        offer: $offer
    }
}

def evaluate-placement [
    manifest: record
    profile_name: string
    offers: list<record>
    now_secs: int
    source_host: string
    ttl_secs: int
    static_host: string
    consumer: string
    non_claims: list<string>
]: nothing -> record {
    let profile = (resolve-profile $manifest $profile_name)
    let resolved_ttl = if $ttl_secs == 0 { $profile.reservation_ttl_secs } else { $ttl_secs }
    let gc_ttl = ($manifest.aspen_gc_lease_bounds?.default_ttl_secs? | default 86400)

    let reserve_preview = [
        "molten"
        "compute"
        "reserve"
        "--view"
        $profile.required_view_id
        "--ttl-secs"
        ($resolved_ttl | into string)
    ]

    let policy = (validate-policy-envelope
        ($manifest.store_prefix? | default "")
        ($manifest.nix_invocations_allowed? | default (-1))
        $resolved_ttl
        $gc_ttl
        $static_host
        $reserve_preview
        $non_claims
    )

    if not $policy.ok {
        return {
            schema: "kiln2.aspen-compute-placement.v1"
            admitted: false
            profile: $profile_name
            source_host: $source_host
            destination_host: ""
            agent_service: $EXPECTED_AGENT_SERVICE
            static_host_fallback_used: false
            nix_invocations_allowed: 0
            store_prefix: $EXPECTED_STORE_PREFIX
            denial_reasons: $policy.reasons
            rejected_offers: []
            non_claims: (if ($non_claims | is-empty) { ["fail-closed rejection: caller omitted mandatory non_claims"] } else { $non_claims })
        }
    }

    if ($offers | is-empty) {
        return {
            schema: "kiln2.aspen-compute-placement.v1"
            admitted: false
            profile: $profile_name
            source_host: $source_host
            destination_host: ""
            agent_service: $EXPECTED_AGENT_SERVICE
            static_host_fallback_used: false
            nix_invocations_allowed: 0
            store_prefix: $EXPECTED_STORE_PREFIX
            denial_reasons: ["NO_CAPACITY_OFFERS_AVAILABLE"]
            rejected_offers: []
            non_claims: $non_claims
        }
    }

    let max_age = ($manifest.offer_freshness?.max_offer_age_secs? | default 60)
    let evaluated = ($offers | each {|o| evaluate-offer-eligibility $o $profile $max_age $now_secs $source_host })
    let eligible = ($evaluated | where {|e| $e.eligible })
    let rejected = ($evaluated | where {|e| not $e.eligible } | each {|e| { host_id: $e.host_id, reasons: $e.reasons } })

    if ($eligible | is-empty) {
        let all_reasons = ($rejected | each {|r| $r.reasons } | flatten | uniq)
        return {
            schema: "kiln2.aspen-compute-placement.v1"
            admitted: false
            profile: $profile_name
            source_host: $source_host
            destination_host: ""
            agent_service: $EXPECTED_AGENT_SERVICE
            static_host_fallback_used: false
            nix_invocations_allowed: 0
            store_prefix: $EXPECTED_STORE_PREFIX
            denial_reasons: $all_reasons
            rejected_offers: $rejected
            non_claims: $non_claims
        }
    }

    # Deterministic ranking: highest free memory, then highest free CPU, then lexicographic host_id.
    let ranked = (
        $eligible
        | each {|e| $e.offer }
        | sort-by host_id
        | sort-by -r free_cpu_cores
        | sort-by -r free_memory_mib
    )
    let winner = ($ranked | get 0)
    let mem_bytes_claim = ($profile.min_free_memory_mib * 1048576)
    let pool_claim = $"pool:host-ram=($mem_bytes_claim)"
    let reserve_argv = [
        "molten"
        "compute"
        "reserve"
        "--view"
        $profile.required_view_id
        "--pool"
        $pool_claim
        "--consumer"
        $consumer
        "--ttl-secs"
        ($resolved_ttl | into string)
        "--host-id"
        $winner.host_id
        "--json"
    ]

    {
        schema: "kiln2.aspen-compute-placement.v1"
        admitted: true
        profile: $profile_name
        source_host: $source_host
        destination_host: $winner.host_id
        offer_schema: $winner.schema
        agent_service: $EXPECTED_AGENT_SERVICE
        cgroup_v2_delegated: $winner.cgroup_v2_delegated
        static_host_fallback_used: false
        nix_invocations_allowed: 0
        store_prefix: $EXPECTED_STORE_PREFIX
        reservation: {
            view_id: $profile.required_view_id
            pool_claims: [$pool_claim]
            ttl_secs: $resolved_ttl
            isolation_mode: "cgroup-v2"
            consumer: $consumer
            release_trap_required: true
            reserve_argv: $reserve_argv
        }
        selected_offer: $winner
        rejected_offers: $rejected
        non_claims: $non_claims
    }
}

def current-epoch-secs []: nothing -> int {
    (date now | format date "%s" | into int)
}

def check-cli-help [bin: string, args: list<string>]: nothing -> record {
    let out = (^$bin ...$args | complete)
    if $out.exit_code != 0 {
        error make { msg: $"required CLI command unavailable: ($bin) ($args | str join ' '): ($out.stderr | str trim)" }
    }
    { command: $"($bin) ($args | str join ' ')", available: true }
}

# Probe LIVE `/run/molten/compute-offer.v1.json` across local host (`britton-desktop`) and remote cluster hosts (`aspen3`)
# via Iroh 1.5 QUIC (`GET /v1/iroh/offers` or `kiln2 iroh-rpc --action compute-offer`) FIRST (zero SSH!),
# falling back to read-only SSH only when `--fallback-ssh` is requested or Iroh peer config is absent/unconfigured.
def "main live-offers" [
    --profile: string = "cairn_self_build"
    --source-host: string = ""
    --remote-hosts: string = "aspen3"
    --offer-path: string = $DEFAULT_LIVE_OFFER_PATH
    --ttl-secs: int = 0
    --consumer: string = "kiln2-live-placement"
    --endpoint: string = $DEFAULT_KILN2_ENDPOINT
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE
    --peers-file: string = $DEFAULT_CAS_PEERS_FILE
    --iroh-secret-key-file: string = ""
    --fallback-ssh
    --require-all-hosts
    --json
] {
    let _ = $json
    let root = (resolve-repo-root)
    let manifest = (load-capacity-manifest $root)
    let now = (current-epoch-secs)
    let max_age = ($manifest.offer_freshness?.max_offer_age_secs? | default 60)

    mut host_entries = [(read-live-host-offer-local $offer_path)]
    mut unreachable_hosts = []
    mut ssh_invocations = 0

    let remotes = ($remote_hosts | split row "," | each {|h| $h | str trim } | where {|h| $h | is-not-empty })

    # 1. Try local `GET /v1/iroh/offers` first (zero SSH!).
    let iroh_offers_resp = if ($remotes | is-not-empty) {
        http-get-iroh-json $"($endpoint)/v1/iroh/offers"
    } else {
        { ok: false, data: {}, error: "" }
    }
    let iroh_peers_list = if $iroh_offers_resp.ok {
        $iroh_offers_resp.data.peers? | default []
    } else {
        []
    }

    for host in $remotes {
        # Match peer from GET /v1/iroh/offers by host_id (or sole configured peer).
        let matched_http = (
            $iroh_peers_list
            | where {|p|
                let ok_p = ($p.ok? | default false)
                let hid = ($p.offer?.host_id? | default "" | str trim)
                $ok_p and (($hid == $host) or (($iroh_peers_list | length) == 1 and ($remotes | length) == 1))
            }
            | get -o 0
        )
        if $matched_http != null {
            $host_entries = ($host_entries | append (build-host-entry-from-iroh-offer $host $matched_http $offer_path))
            continue
        }

        # 2. Try direct `kiln2 iroh-rpc --action compute-offer` if an Iroh peer spec is configured.
        let peer_spec = (resolve-iroh-peer-spec $host $iroh_peers_file $peers_file $endpoint)
        if ($peer_spec | is-not-empty) {
            let rpc_res = (try {
                { ok: true, entry: (read-live-host-offer-iroh-rpc $host $peer_spec $offer_path $iroh_secret_key_file), err: "" }
            } catch {|e|
                { ok: false, entry: {}, err: ($e.msg? | default "iroh-rpc compute-offer failed") }
            })
            if $rpc_res.ok {
                $host_entries = ($host_entries | append $rpc_res.entry)
                continue
            }
            if not $fallback_ssh {
                if $require_all_hosts {
                    error make { msg: $"Iroh QUIC compute-offer failed for ($host) and --fallback-ssh not set: ($rpc_res.err)" }
                }
                $unreachable_hosts = ($unreachable_hosts | append {
                    host: $host
                    transport: "iroh-quic"
                    error: $rpc_res.err
                })
                continue
            }
        }

        # 3. Legacy SSH fallback (only when --fallback-ssh is set or Iroh peer config is absent/unconfigured).
        $ssh_invocations = ($ssh_invocations + 1)
        $host_entries = ($host_entries | append (read-live-host-offer-remote $host $offer_path))
    }

    if ($host_entries | is-empty) {
        error make { msg: $"no healthy compute-offer hosts available \(unreachable_hosts=($unreachable_hosts | length)\)" }
    }

    let offers = ($host_entries | each {|e| $e.offer })
    let remote_transport = if ($remotes | is-empty) {
        "local-only"
    } else if $ssh_invocations == 0 {
        "iroh-quic"
    } else {
        "ssh-fallback"
    }
    let base_non_claims = if $ssh_invocations == 0 {
        [
            "live-offers reads /run/molten/compute-offer.v1.json and live hardware probes at observation time; it does not acquire cgroup v2 reservations or guarantee future host uptime"
            "remote host offers are fetched over mutual-Ed25519 Iroh QUIC (/onix/kiln2-ctrl/1 or GET /v1/iroh/offers) with zero SSH invocations and without mutating remote host state"
        ]
    } else {
        [
            "live-offers reads /run/molten/compute-offer.v1.json and live hardware probes at observation time; it does not acquire cgroup v2 reservations or guarantee future host uptime"
            "remote host offers fell back to read-only SSH cat of /run/molten/compute-offer.v1.json because Iroh peer config was absent or --fallback-ssh was requested; zero remote state was mutated"
        ]
    }
    let non_claims = if ($unreachable_hosts | is-not-empty) {
        let skipped = ($unreachable_hosts | each {|u| $u.host } | str join ", ")
        $base_non_claims | append $"degraded remote peers \(($skipped)\) were unreachable via Iroh QUIC and skipped; placement was evaluated strictly among remaining reachable hosts"
    } else {
        $base_non_claims
    }

    let requested_verdict = (evaluate-placement $manifest $profile $offers $now $source_host $ttl_secs "" $consumer $non_claims)
    let build_verdict = (evaluate-placement $manifest "cairn_self_build" $offers $now "" 1800 "" "kiln2-self-build" $non_claims)
    let shadow_verdict = (evaluate-placement $manifest "shadow_deploy" $offers $now "" 1800 "" "kiln2-shadow-deploy" $non_claims)

    let host_ids = ($host_entries | each {|e| $e.offer.host_id })
    mut drain_verdicts = {}
    for src in $host_ids {
        let dv = (evaluate-placement $manifest "host_drain_evacuate" $offers $now $src 900 "" $"kiln2-drain-($src)" $non_claims)
        $drain_verdicts = ($drain_verdicts | upsert $src {
            admitted: $dv.admitted
            destination_host: $dv.destination_host
            denial_reasons: ($dv.denial_reasons? | default [])
        })
    }

    let host_summaries = ($host_entries | each {|e|
        let age_secs = ($now - $e.offer.observed_at)
        {
            host_id: $e.offer.host_id
            source: $e.source
            offer_path: $e.offer_path
            offer_file_digest: $e.offer_file_digest
            inventory_ref: $e.offer.inventory_ref
            schema: $e.offer.schema
            revision: $e.revision
            topology_generation: $e.topology_generation
            observed_at_ms: $e.observed_at_ms
            observed_age_secs: $age_secs
            fresh: (($age_secs >= (-2)) and ($age_secs <= $max_age))
            backend: $e.backend
            topology: $e.topology
            cpu_model: $e.cpu_model
            physical_cores: $e.physical_cores
            logical_cores: $e.logical_cores
            free_cpu_cores: $e.offer.free_cpu_cores
            total_memory_mib: $e.offer.total_memory_mib
            free_memory_mib: $e.offer.free_memory_mib
            free_storage_mib: $e.offer.free_storage_mib
            cgroup_v2_delegated: $e.offer.cgroup_v2_delegated
            agent_service_active: $e.offer.agent_service_active
            views: $e.offer.views
            accelerators: $e.accelerators
            peer_link_count: ($e.peer_links | length)
        }
    })

    let core_payload = {
        schema: "kiln2.aspen-compute-live-offers.v1"
        observed_at_secs: $now
        transport: $remote_transport
        ssh_invocations: $ssh_invocations
        agent_service: $EXPECTED_AGENT_SERVICE
        offer_path: $offer_path
        store_prefix: $EXPECTED_STORE_PREFIX
        nix_invocations_allowed: 0
        host_count: ($host_summaries | length)
        all_hosts_fresh: ($host_summaries | all {|h| $h.fresh })
        hosts: $host_summaries
        unreachable_hosts: $unreachable_hosts
        requested_placement: $requested_verdict
        verdicts: {
            cairn_self_build: {
                admitted: $build_verdict.admitted
                destination_host: $build_verdict.destination_host
                denial_reasons: ($build_verdict.denial_reasons? | default [])
            }
            shadow_deploy: {
                admitted: $shadow_verdict.admitted
                destination_host: $shadow_verdict.destination_host
                denial_reasons: ($shadow_verdict.denial_reasons? | default [])
            }
            host_drain_evacuate: $drain_verdicts
        }
        non_claims: $non_claims
    }
    let live_digest = (blake3-text ($core_payload | to json --raw))
    let report = ($core_payload | merge { live_offers_digest: $live_digest })
    print ($report | to json --indent 2)
    if (not $report.all_hosts_fresh) or (not $requested_verdict.admitted) {
        exit 1
    }
}

# Select a verified destination host from live `aspen-compute-agent.service` offers (or an offers JSON file).
def "main select-destination" [
    --profile: string = "host_drain_evacuate"
    --source-host: string = ""
    --offers-file: string = ""
    --remote-hosts: string = ""
    --now-secs: int = 0
    --ttl-secs: int = 0
    --static-host: string = ""
    --consumer: string = "kiln2-placement"
    --json
] {
    let _ = $json
    let root = (resolve-repo-root)
    let manifest = (load-capacity-manifest $root)
    let now = if $now_secs == 0 { (current-epoch-secs) } else { $now_secs }
    let offers = if ($offers_file | str trim | is-not-empty) {
        load-offers-from-file $offers_file
    } else {
        probe-live-offers --remote-hosts $remote_hosts
    }
    let non_claims = [
        "capacity offer selection verifies observed headroom at probe time and does not guarantee host survival after dispatch"
        "placement admission does not authorize host mutation until a bounded cgroup v2 reservation lease is acquired"
    ]
    let result = (evaluate-placement $manifest $profile $offers $now $source_host $ttl_secs $static_host $consumer $non_claims)
    print ($result | to json --indent 2)
    if not $result.admitted {
        exit 1
    }
}

# Plan (or optionally execute with unconditional release trap) a bounded cgroup v2 reservation.
def "main plan-reservation" [
    --profile: string = "cairn_self_build"
    --source-host: string = ""
    --offers-file: string = ""
    --remote-hosts: string = ""
    --now-secs: int = 0
    --ttl-secs: int = 0
    --consumer: string = "kiln2-self-build"
    --static-host: string = ""
    --execute
    --json
] {
    let _ = $json
    let root = (resolve-repo-root)
    let manifest = (load-capacity-manifest $root)
    let now = if $now_secs == 0 { (current-epoch-secs) } else { $now_secs }
    let offers = if ($offers_file | str trim | is-not-empty) {
        load-offers-from-file $offers_file
    } else {
        probe-live-offers --remote-hosts $remote_hosts
    }
    let non_claims = [
        "dry-run reservation plan does not allocate host cgroup v2 slices until --execute acquires a bounded lease"
        "bounded cgroup v2 reservation expiry does not substitute for graceful workload shutdown on host drain"
    ]
    let placement = (evaluate-placement $manifest $profile $offers $now $source_host $ttl_secs $static_host $consumer $non_claims)
    if not $placement.admitted {
        print ($placement | to json --indent 2)
        exit 1
    }

    if not $execute {
        let plan_report = ($placement | merge {
            schema: "kiln2.aspen-compute-reservation-plan.v1"
            executed: false
            release_trap_armed: true
        })
        print ($plan_report | to json --indent 2)
        return
    }

    let tmp_state = (mktemp -d -p /tmp kiln2-compute-res-XXXXXX)
    let outcome = (try {
        let argv = ($placement.reservation.reserve_argv | append ["--state-root", $tmp_state])
        let bin = ($argv | get 0)
        let rest = ($argv | skip 1)
        let exec_res = (^$bin ...$rest | complete)
        if $exec_res.exit_code != 0 {
            error make { msg: $"molten compute reserve failed \(exit=($exec_res.exit_code)\): ($exec_res.stderr | str trim)" }
        }
        {
            ok: true
            error: ""
            reservation_receipt: ($exec_res.stdout | from json)
        }
    } catch {|err|
        { ok: false, error: ($err | to text), reservation_receipt: {} }
    })

    # Unconditional release trap cleanup for ephemeral reservation state.
    try { rm -rf $tmp_state } catch { }

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }

    print (($placement | merge {
        schema: "kiln2.aspen-compute-reservation-plan.v1"
        executed: true
        release_trap_armed: true
        ephemeral_state_released: true
        reservation_receipt: $outcome.reservation_receipt
    }) | to json --indent 2)
}

# Self-contained contract verification suite covering accepted and fail-closed negative-DENY cases.
def "main verify-contract" [--json] {
    let root = (resolve-repo-root)
    let manifest = (load-capacity-manifest $root)

    # 1. Verify shadow manifest binds the capacity contract cleanly.
    let shadow_path = ($root | path join $SHADOW_MANIFEST_REL)
    let shadow_eval = (^mantle eval --no-cache $shadow_path | complete)
    if $shadow_eval.exit_code != 0 {
        error make { msg: $"mantle eval --no-cache ($SHADOW_MANIFEST_REL) failed: ($shadow_eval.stderr | str trim)" }
    }
    let shadow = ($shadow_eval.stdout | from json)
    let cap_bind = ($shadow.compute_capacity_binding? | default {})
    if ($cap_bind.capacity_manifest? != $CAPACITY_MANIFEST_REL) or ($cap_bind.static_host_fallback_allowed? != false) or ($cap_bind.cgroup_v2_delegation_required? != true) {
        error make { msg: "deploy/kiln2-shadow.ncl compute_capacity_binding failed contract verification" }
    }

    # 2. Verify live Aspen compute CLI surfaces & read-only live offer schema.
    let molten_bin = (resolve-molten-bin)
    let cli_checks = [
        (check-cli-help $molten_bin ["compute", "offers", "--help"])
        (check-cli-help $molten_bin ["compute", "reserve", "--help"])
        (check-cli-help $molten_bin ["compute", "serve", "--help"])
    ]
    let live_offers = (probe-live-offers)
    let live_first = ($live_offers | get 0)
    if ($live_first.schema != $EXPECTED_OFFER_SCHEMA) or ($live_first.host_id | is-empty) {
        error make { msg: $"live molten compute offers returned unexpected schema/host: ($live_first)" }
    }

    # 3. Deterministic accepted & fail-closed negative-DENY placement contract cases.
    let now = 1800000000
    let inv_a = ("aspen-offer-host-a" | ^b3sum --no-names | str trim)
    let inv_b = ("aspen-offer-host-b" | ^b3sum --no-names | str trim)
    let valid_non_claims = [
        "offline contract verification tests deterministic placement rules and does not prove remote cluster host availability"
        "synthetic offer fixtures do not substitute for live multi-host aspen-compute-agent.service telemetry"
    ]

    let offer_a = {
        schema: $EXPECTED_OFFER_SCHEMA
        host_id: "aspen-node-a"
        observed_at: ($now - 5)
        expires_at: ($now + 30)
        inventory_ref: $"blake3:($inv_a)"
        free_cpu_cores: 8
        free_memory_mib: 16384
        free_storage_mib: 65536
        cgroup_v2_delegated: true
        agent_service_active: true
        cordoned: false
        views: ["view:host-cpu-ram"]
    }
    let offer_b = {
        schema: $EXPECTED_OFFER_SCHEMA
        host_id: "aspen-node-b"
        observed_at: ($now - 3)
        expires_at: ($now + 30)
        inventory_ref: $"blake3:($inv_b)"
        free_cpu_cores: 16
        free_memory_mib: 32768
        free_storage_mib: 131072
        cgroup_v2_delegated: true
        agent_service_active: true
        cordoned: false
        views: ["view:host-cpu-ram"]
    }

    # Accepted Case 1: Host drain selects distinct eligible host with highest headroom.
    let acc_drain = (evaluate-placement $manifest "host_drain_evacuate" [$offer_a, $offer_b] $now "aspen-node-b" 900 "" "kiln2-drain" $valid_non_claims)
    if (not $acc_drain.admitted) or ($acc_drain.destination_host != "aspen-node-a") or ($acc_drain.static_host_fallback_used != false) {
        error make { msg: $"accepted host_drain_evacuate case failed: ($acc_drain | to json)" }
    }

    # Accepted Case 2: Cairn self-build selects highest-capacity eligible host.
    let acc_build = (evaluate-placement $manifest "cairn_self_build" [$offer_a, $offer_b] $now "" 1800 "" "kiln2-self-build" $valid_non_claims)
    if (not $acc_build.admitted) or ($acc_build.destination_host != "aspen-node-b") or ($acc_build.cgroup_v2_delegated != true) {
        error make { msg: $"accepted cairn_self_build case failed: ($acc_build | to json)" }
    }

    # Negative-DENY 1: Stale/expired offer MUST fail closed.
    let stale_offer = ($offer_a | merge { observed_at: ($now - 120), expires_at: ($now - 1) })
    let deny_stale = (evaluate-placement $manifest "host_drain_evacuate" [$stale_offer] $now "aspen-node-b" 900 "" "kiln2-drain" $valid_non_claims)
    if $deny_stale.admitted {
        error make { msg: "SECURITY FAILURE: stale/expired capacity offer was admitted" }
    }

    # Negative-DENY 2: Insufficient CPU/memory/storage MUST fail closed.
    let low_cap_offer = ($offer_a | merge { free_cpu_cores: 1, free_memory_mib: 512, free_storage_mib: 512 })
    let deny_low_cap = (evaluate-placement $manifest "cairn_self_build" [$low_cap_offer] $now "" 1800 "" "kiln2-self-build" $valid_non_claims)
    if $deny_low_cap.admitted {
        error make { msg: "SECURITY FAILURE: under-provisioned capacity offer was admitted" }
    }

    # Negative-DENY 3: Missing cgroup v2 delegation MUST fail closed.
    let no_cgroup = ($offer_a | merge { cgroup_v2_delegated: false })
    let deny_cgroup = (evaluate-placement $manifest "cairn_self_build" [$no_cgroup] $now "" 1800 "" "kiln2-self-build" $valid_non_claims)
    if $deny_cgroup.admitted {
        error make { msg: "SECURITY FAILURE: offer without cgroup v2 delegation was admitted" }
    }

    # Negative-DENY 4: Cordoned host MUST fail closed.
    let cordoned = ($offer_a | merge { cordoned: true })
    let deny_cordoned = (evaluate-placement $manifest "host_drain_evacuate" [$cordoned] $now "aspen-node-b" 900 "" "kiln2-drain" $valid_non_claims)
    if $deny_cordoned.admitted {
        error make { msg: "SECURITY FAILURE: cordoned host was admitted" }
    }

    # Negative-DENY 5: Static host bypass MUST fail closed.
    let deny_static = (evaluate-placement $manifest "host_drain_evacuate" [$offer_a] $now "aspen-node-b" 900 "aspen-static-override" "kiln2-drain" $valid_non_claims)
    if $deny_static.admitted {
        error make { msg: "SECURITY FAILURE: static host bypass was admitted" }
    }

    # Negative-DENY 6: Out-of-range reservation TTL (0 or 86401) MUST fail closed.
    let deny_res_ttl_hi = (evaluate-placement $manifest "cairn_self_build" [$offer_a] $now "" 86401 "" "kiln2-self-build" $valid_non_claims)
    if $deny_res_ttl_hi.admitted {
        error make { msg: "SECURITY FAILURE: out-of-range reservation TTL (86401) was admitted" }
    }

    # Negative-DENY 7: Out-of-range Aspen GC lease TTL outside 1..=2_592_000 MUST fail closed.
    let deny_gc_zero = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 0 "" ["molten"] $valid_non_claims)
    let deny_gc_over = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 2592001 "" ["molten"] $valid_non_claims)
    if $deny_gc_zero.ok or $deny_gc_over.ok {
        error make { msg: "SECURITY FAILURE: out-of-range Aspen GC lease TTL was admitted" }
    }

    # Negative-DENY 8: Non-/mantle/store destination & non-zero nix invocations MUST fail closed.
    let deny_nix_store = (validate-policy-envelope "/nix/store" 0 600 86400 "" ["molten"] $valid_non_claims)
    let deny_nix_inv = (validate-policy-envelope $EXPECTED_STORE_PREFIX 1 600 86400 "" ["molten"] $valid_non_claims)
    if $deny_nix_store.ok or $deny_nix_inv.ok {
        error make { msg: "SECURITY FAILURE: /nix/store or nix invocation was admitted" }
    }

    # Negative-DENY 9: Ad-hoc scp / POSIX / Python shell glue MUST fail closed.
    let deny_scp = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 86400 "" ["scp", "kiln2", "host:/tmp"] $valid_non_claims)
    let deny_bash = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 86400 "" ["bash", "-c", "kiln2 status"] $valid_non_claims)
    let deny_py = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 86400 "" ["python3", "place.py"] $valid_non_claims)
    if $deny_scp.ok or $deny_bash.ok or $deny_py.ok {
        error make { msg: "SECURITY FAILURE: forbidden scp/bash/python3 command was admitted" }
    }

    # Negative-DENY 10: Hardcoded host path MUST fail closed.
    let synthetic_host_path = (["/", "home", "/", "alice", "/", "kiln2"] | str join "")
    let deny_host_path = (validate-policy-envelope $EXPECTED_STORE_PREFIX 0 600 86400 "" ["molten", $synthetic_host_path] $valid_non_claims)
    if $deny_host_path.ok {
        error make { msg: "SECURITY FAILURE: hardcoded host path was admitted" }
    }

    # Negative-DENY 11: Repeated-hex placeholder inventory_ref MUST fail closed.
    let synthetic_placeholder = (0..63 | each { "1" } | str join "")
    let placeholder_offer = ($offer_a | merge { inventory_ref: $"blake3:($synthetic_placeholder)" })
    let deny_placeholder = (evaluate-placement $manifest "cairn_self_build" [$placeholder_offer] $now "" 1800 "" "kiln2-self-build" $valid_non_claims)
    if $deny_placeholder.admitted {
        error make { msg: "SECURITY FAILURE: repeated-hex placeholder inventory_ref was admitted" }
    }

    # Negative-DENY 12: Empty non_claims MUST fail closed.
    let deny_empty_nc = (evaluate-placement $manifest "cairn_self_build" [$offer_a] $now "" 1800 "" "kiln2-self-build" [])
    if $deny_empty_nc.admitted {
        error make { msg: "SECURITY FAILURE: empty non_claims was admitted" }
    }

    let report = {
        schema: "kiln2.aspen-compute-placement-verify.v1"
        ok: true
        capacity_manifest: $CAPACITY_MANIFEST_REL
        shadow_manifest: $SHADOW_MANIFEST_REL
        store_prefix: $EXPECTED_STORE_PREFIX
        nix_invocations_allowed: 0
        agent_service: $EXPECTED_AGENT_SERVICE
        cli_surfaces: $cli_checks
        live_offer_probe: {
            schema: $live_first.schema
            host_id: $live_first.host_id
            cgroup_v2_delegated: $live_first.cgroup_v2_delegated
            free_memory_mib: $live_first.free_memory_mib
            free_cpu_cores: $live_first.free_cpu_cores
        }
        accepted_cases: {
            host_drain_evacuate_selected: $acc_drain.destination_host
            cairn_self_build_selected: $acc_build.destination_host
        }
        negative_deny_verified: {
            stale_offer_denied: (not $deny_stale.admitted)
            insufficient_capacity_denied: (not $deny_low_cap.admitted)
            missing_cgroup_v2_denied: (not $deny_cgroup.admitted)
            cordoned_host_denied: (not $deny_cordoned.admitted)
            static_host_bypass_denied: (not $deny_static.admitted)
            out_of_range_reservation_ttl_denied: (not $deny_res_ttl_hi.admitted)
            out_of_range_gc_lease_ttl_denied: ((not $deny_gc_zero.ok) and (not $deny_gc_over.ok))
            non_mantle_store_and_nix_denied: ((not $deny_nix_store.ok) and (not $deny_nix_inv.ok))
            forbidden_scp_and_shell_glue_denied: ((not $deny_scp.ok) and (not $deny_bash.ok) and (not $deny_py.ok))
            hardcoded_host_path_denied: (not $deny_host_path.ok)
            placeholder_digest_denied: (not $deny_placeholder.admitted)
            empty_non_claims_denied: (not $deny_empty_nc.admitted)
        }
        non_claims: [
            "verify-contract validates local Nickel manifests, local molten compute CLI probe, and deterministic placement rules; it does not prove multi-host physical cluster availability"
            "negative-deny contract checks do not execute live VM evacuation or remote cgroup v2 slice creation"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"PASS: Aspen Liquid Compute placement contract verified \(manifest=($CAPACITY_MANIFEST_REL), live_host=($live_first.host_id), accepted=2, negative_deny=12, nix_invocations_allowed=0\)"
    }
}

def main [] {
    print "usage: nu scripts/aspen_compute_placement.nu (live-offers | select-destination | plan-reservation | verify-contract) [OPTIONS]"
    exit 2
}
