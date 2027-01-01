#!/usr/bin/env nu
# Pure-Nushell Live Compute Lease Renewer for OnixResearch/kiln2.
#
# Inspects actually running local compute/inference systemd services (such as
# `llamacpp-server-*.service`, `aspen-compute-agent.service`, and `mesh-llm-*.service`),
# maps each live service onto an advertised view/pool from `GET /v1/compute/offers`,
# and renews real `POST /v1/compute/reserve` leases over UDS `SO_PEERCRED`
# (`/run/kiln2/kiln2.sock`, zero static Bearer tokens) so reservations persist in
# Redb and replicate to follower peers (`aspen3`).
#
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero hardcoded host
# home paths, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/kiln2_compute_lease.nu renew [--endpoint http://127.0.0.1:8096] [--socket /run/kiln2/kiln2.sock] [--ttl-secs 900] [--max-services 4] [--json]
#   nu scripts/kiln2_compute_lease.nu install-unit [--interval 10min] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_UDS_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_TTL_SECS = 900
const DEFAULT_MAX_SERVICES = 4
const MIN_RAM_RESERVE_BYTES = 67108864
const MAX_RAM_RESERVE_BYTES = 268435456
const MIN_VRAM_RESERVE_BYTES = 268435456
const MAX_VRAM_RESERVE_BYTES = 2147483648
const NIX_INVOCATIONS = 0

const COMPUTE_LEASE_NON_CLAIMS = [
    "compute lease renewal reflects systemd units observed in running state at scan time and does not enforce cgroup v2 throttling directly"
    "UDS SO_PEERCRED reservation admission records bounded capacity claims in kiln2 Redb and Raft peers; it does not prove GPU or inference model responsiveness"
    "services that are inactive, failed, or activating are excluded and never synthesized into compute reservations"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def state-receipt-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "compute-lease-latest.json"
}

def resolve-repo-root []: nothing -> string {
    let script_dir = ($env.FILE_PWD? | default (pwd | path join "scripts"))
    let candidate = ($script_dir | path dirname)
    if (($candidate | path join "scripts" "kiln2_compute_lease.nu") | path exists) {
        $candidate
    } else {
        pwd
    }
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
    error make { msg: "kiln2 binary not found (set KILN2_BIN or install ~/.local/bin/kiln2)" }
    ""
}

def resolve-mantle-nu []: nothing -> string {
    let mantle = (try { glob /mantle/store/*-nushell/bin/nu | sort | last } catch { "" })
    if ($mantle | is-not-empty) and ($mantle | path exists) {
        return $mantle
    }
    let home_nu = ($env.HOME | path join ".local" "bin" "nu")
    if ($home_nu | path exists) {
        return $home_nu
    }
    error make { msg: "zero-Nix Mantle nushell binary not found under /mantle/store/*-nushell/bin/nu" }
    ""
}

def http-get-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 15sec --redirect-mode error $url)
        let body_type = ($resp.body | describe)
        let parsed = if ($body_type | str starts-with "record") or ($body_type | str starts-with "table") or ($body_type | str starts-with "list") {
            $resp.body
        } else {
            let txt = ($resp.body | into string | str trim)
            try { $txt | from json } catch { { raw: $txt } }
        }
        {
            transport_ok: true
            http_status: $resp.status
            parsed: $parsed
            error: ""
        }
    } catch {|e|
        {
            transport_ok: false
            http_status: 0
            parsed: {}
            error: ($e.msg? | default "http get transport failure")
        }
    }
}

def service-priority [unit: string]: nothing -> int {
    if ($unit | str starts-with "llamacpp-server-") {
        0
    } else if $unit == "aspen-compute-agent.service" {
        1
    } else if ($unit | str starts-with "vllm-") or ($unit | str starts-with "tt-inference-") or ($unit == "ollama.service") {
        2
    } else {
        3
    }
}

def sanitize-consumer [unit: string]: nothing -> string {
    let base = ($unit | str replace -r '\.service$' '' | str replace -r '[^A-Za-z0-9._-]' '-')
    if ($base | str length) > 56 {
        $base | str substring 0..<56
    } else {
        $base
    }
}

def inspect-service-runtime [unit: string]: nothing -> record {
    let mem_res = (try { ^systemctl show $unit -p MemoryCurrent --value | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    let mem_raw = ($mem_res.stdout | str trim)
    let mem_bytes = if ($mem_res.exit_code == 0) and ($mem_raw =~ '^[0-9]+$') {
        let val = (try { $mem_raw | into int } catch { 0 })
        if $val > 0 and $val < 1099511627776 { $val } else { 0 }
    } else {
        0
    }
    let pid_res = (try { ^systemctl show $unit -p MainPID --value | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    let pid_raw = ($pid_res.stdout | str trim)
    let main_pid = if ($pid_res.exit_code == 0) and ($pid_raw =~ '^[0-9]+$') {
        try { $pid_raw | into int } catch { 0 }
    } else {
        0
    }
    {
        unit: $unit
        consumer: (sanitize-consumer $unit)
        priority: (service-priority $unit)
        memory_current_bytes: $mem_bytes
        main_pid: $main_pid
    }
}

def discover-running-compute-services [max_services: int]: nothing -> list<record> {
    let res = (try {
        ^systemctl list-units --type=service --state=running --plain --no-legend --full | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "" }
    })
    if $res.exit_code != 0 {
        return []
    }
    let units = (
        $res.stdout
        | lines
        | each {|line| $line | str trim | split row -r '\s+' | get -o 0 | default "" }
        | where {|u|
            ($u =~ '^(llamacpp-server-.*|aspen-compute-agent|mesh-llm-.*|vllm-.*|ollama|tt-inference-.*)\.service$')
        }
        | uniq
    )
    $units
    | each {|u| inspect-service-runtime $u }
    | sort-by priority unit
    | first $max_services
}

def find-pool-free [pools: list<record>, pool_id: string]: nothing -> int {
    let hits = ($pools | where id == $pool_id)
    if ($hits | is-empty) {
        return 0
    }
    let p = ($hits | get 0)
    try { $p.observed_free? | default 0 | into int } catch { 0 }
}

def has-view [views: list<record>, view_id: string]: nothing -> bool {
    ($views | where id == $view_id | is-not-empty)
}

def clamp-int [val: int, lo: int, hi: int]: nothing -> int {
    let bounded_hi = if $val > $hi { $hi } else { $val }
    if $bounded_hi < $lo { $lo } else { $bounded_hi }
}

def map-service-to-reservation [
    svc: record
    views: list<record>
    pools: list<record>
]: nothing -> record {
    let lower_unit = ($svc.unit | str lowercase)

    let wants_gpu = ($lower_unit =~ 'supreme|rocm|gpu|vllm')
    if $wants_gpu and (has-view $views "view:amd-gpu-0") {
        let gpu_free = (find-pool-free $pools "pool:amd-gpu-0-memory")
        if $gpu_free >= $MIN_VRAM_RESERVE_BYTES {
            let cap = (($gpu_free / 8) | math floor | into int)
            let hi = if $cap > $MAX_VRAM_RESERVE_BYTES { $MAX_VRAM_RESERVE_BYTES } else { $cap }
            let lo = if $MIN_VRAM_RESERVE_BYTES > $hi { $hi } else { $MIN_VRAM_RESERVE_BYTES }
            let desired = if $svc.memory_current_bytes > 0 { $svc.memory_current_bytes } else { $lo }
            let qty = (clamp-int $desired $lo $hi)
            return {
                ok: true
                view: "view:amd-gpu-0"
                pools: [$"pool:amd-gpu-0-memory=($qty)"]
                quantity_bytes: $qty
                reason: ""
            }
        }
    }

    let wants_tt = ($lower_unit =~ 'tt-inference|tenstorrent')
    if $wants_tt and (has-view $views "view:tenstorrent-0") {
        let tt_free = (find-pool-free $pools "pool:tenstorrent-0")
        if $tt_free >= 1 {
            return {
                ok: true
                view: "view:tenstorrent-0"
                pools: ["pool:tenstorrent-0=1"]
                quantity_bytes: 1
                reason: ""
            }
        }
    }

    if (has-view $views "view:host-cpu-ram") {
        let ram_free = (find-pool-free $pools "pool:host-ram")
        let safe_cap = (($ram_free / 8) | math floor | into int)
        let hi = if $safe_cap > $MAX_RAM_RESERVE_BYTES { $MAX_RAM_RESERVE_BYTES } else { $safe_cap }
        if $hi >= 16777216 {
            let lo = if $MIN_RAM_RESERVE_BYTES > $hi { $hi } else { $MIN_RAM_RESERVE_BYTES }
            let desired = if $svc.memory_current_bytes > 0 { $svc.memory_current_bytes } else { $lo }
            let qty = (clamp-int $desired $lo $hi)
            return {
                ok: true
                view: "view:host-cpu-ram"
                pools: [$"pool:host-ram=($qty)"]
                quantity_bytes: $qty
                reason: ""
            }
        }
    }

    {
        ok: false
        view: ""
        pools: []
        quantity_bytes: 0
        reason: "no advertised compute view with sufficient free capacity"
    }
}

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

# Inspect live running local compute/inference services and renew kiln2 compute leases via UDS.
def "main renew" [
    --endpoint: string = $DEFAULT_ENDPOINT     # kiln2 HTTP endpoint for /v1/compute/offers
    --socket: string = $DEFAULT_UDS_SOCKET     # kiln2 UDS socket path (SO_PEERCRED auth)
    --ttl-secs: int = $DEFAULT_TTL_SECS        # Reservation lease TTL in seconds (>= timer interval)
    --max-services: int = $DEFAULT_MAX_SERVICES # Max running compute services to renew per tick
    --json                                     # Emit structured JSON output
] {
    let base = (trim-slash $endpoint)
    let observed_at = (date now | format date "%s" | into int)
    let receipt_path = (state-receipt-path)
    let kiln2_bin = (resolve-kiln2-bin)

    mut violations = []
    if not ($socket | path exists) {
        $violations = ($violations | append $"UDS_SOCKET_NOT_FOUND: ($socket)")
    }

    let offers_resp = (http-get-json $"($base)/v1/compute/offers")
    if (not $offers_resp.transport_ok) or ($offers_resp.http_status != 200) {
        $violations = ($violations | append $"COMPUTE_OFFERS_UNREACHABLE: status=($offers_resp.http_status) ($offers_resp.error)")
    }

    let views = ($offers_resp.parsed.views? | default [])
    let pools = ($offers_resp.parsed.pools? | default [])
    let host_id = ($offers_resp.parsed.host_id? | default "local")
    let services = (discover-running-compute-services $max_services)

    if ($services | is-empty) {
        $violations = ($violations | append "NO_RUNNING_COMPUTE_SERVICES_FOUND")
    }

    mut renewed = []
    mut skipped = []

    if ($violations | is-empty) {
        for svc in $services {
            let plan = (map-service-to-reservation $svc $views $pools)
            if not $plan.ok {
                $skipped = ($skipped | append {
                    unit: $svc.unit
                    consumer: $svc.consumer
                    reason: $plan.reason
                })
                continue
            }
            let payload = {
                view: $plan.view
                pools: $plan.pools
                consumer: $svc.consumer
                ttl_secs: $ttl_secs
            }
            let body_json = ($payload | to json --raw)
            let res = (try {
                ^$kiln2_bin uds-req --socket $socket --method POST --path "/v1/compute/reserve" --body $body_json | complete
            } catch {|e|
                { exit_code: 1, stdout: "", stderr: ($e.msg? | default "kiln2 uds-req failed") }
            })
            if $res.exit_code != 0 {
                $violations = ($violations | append $"RESERVE_EXEC_FAILED: ($svc.consumer): ($res.stderr | str trim)")
                continue
            }
            let parsed = (try { $res.stdout | from json } catch { { status: 0, body: {} } })
            let status = ($parsed.status? | default 0 | into int)
            let body = ($parsed.body? | default {})
            if ($status == 200) and ($body.ok? | default false) {
                let r = ($body.reservation? | default {})
                $renewed = ($renewed | append {
                    unit: $svc.unit
                    consumer_id: ($r.consumer_id? | default $svc.consumer)
                    allocation_id: ($r.allocation_id? | default "")
                    host_id: ($r.host_id? | default $host_id)
                    view_id: ($r.view_id? | default $plan.view)
                    pools: $plan.pools
                    valid_until: ($r.valid_until? | default 0 | into int)
                    redb_durable: ($body.redb_durable? | default false)
                    replicated_peers_ok: ($body.replicated_peers_ok? | default 0 | into int)
                })
            } else {
                $violations = ($violations | append $"RESERVE_HTTP_($status): ($svc.consumer): ($body | to json --raw)")
            }
        }
    }

    let report = {
        schema: "kiln2.compute-lease-renew.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        transport: "uds_so_peercred"
        socket: $socket
        endpoint: $base
        host_id: $host_id
        ttl_secs: $ttl_secs
        ok: (($violations | is-empty) and ($renewed | is-not-empty))
        discovered_services_count: ($services | length)
        renewed_count: ($renewed | length)
        skipped_count: ($skipped | length)
        renewed: $renewed
        skipped: $skipped
        violations: $violations
        receipt_path: $receipt_path
        non_claims: $COMPUTE_LEASE_NON_CLAIMS
    }

    write-receipt-atomic $receipt_path $report

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Compute Lease: ok=($report.ok) host=($host_id) services=($services | length) renewed=($renewed | length) skipped=($skipped | length)"
        for r in $renewed {
            print $"  ($r.consumer_id): ($r.view_id) alloc=($r.allocation_id) valid_until=($r.valid_until) replicated_peers_ok=($r.replicated_peers_ok)"
        }
    }

    if not $report.ok {
        exit 1
    }
}

# Install and enable the zero-Nix user systemd service and 10-minute timer for kiln2-compute-lease.
def "main install-unit" [
    --interval: string = "10min" # Systemd OnUnitActiveSec interval
    --json                       # Emit structured JSON output
] {
    let repo_root = (resolve-repo-root)
    let nu_bin = (resolve-mantle-nu)
    let nu_dir = ($nu_bin | path dirname)
    let path_env = ([
        ($env.HOME | path join ".local" "bin")
        $nu_dir
        "/run/current-system/sw/bin"
    ] | str join ":")
    let unit_dir = ($env.HOME | path join ".config" "systemd" "user")
    mkdir $unit_dir

    let svc_path = ($unit_dir | path join "kiln2-compute-lease.service")
    let tmr_path = ($unit_dir | path join "kiln2-compute-lease.timer")

    let svc_text = ([
        "[Unit]"
        "Description=kiln2 Live Compute Lease Renewer (UDS SO_PEERCRED, zero-Nix)"
        "After=network-online.target"
        ""
        "[Service]"
        "Type=oneshot"
        $"WorkingDirectory=($repo_root)"
        $"Environment=PATH=($path_env)"
        $"ExecStart=($nu_bin) --no-config-file scripts/kiln2_compute_lease.nu renew --json"
        "StandardOutput=journal"
        "StandardError=journal"
        "NoNewPrivileges=yes"
        ""
    ] | str join "\n")

    let tmr_text = ([
        "[Unit]"
        $"Description=Renew live kiln2 compute reservations every ($interval)"
        ""
        "[Timer]"
        "OnBootSec=2min"
        $"OnUnitActiveSec=($interval)"
        "Unit=kiln2-compute-lease.service"
        ""
        "[Install]"
        "WantedBy=timers.target"
        ""
    ] | str join "\n")

    $svc_text | save --force $svc_path
    $tmr_text | save --force $tmr_path

    let reload = (^systemctl --user daemon-reload | complete)
    let enable = (^systemctl --user enable --now kiln2-compute-lease.timer | complete)
    let ok = ($reload.exit_code == 0 and $enable.exit_code == 0)
    let report = {
        schema: "kiln2.compute-lease-install.v1"
        ok: $ok
        nix_invocations: $NIX_INVOCATIONS
        nu_binary: $nu_bin
        service_path: $svc_path
        timer_path: $tmr_path
        interval: $interval
        non_claims: $COMPUTE_LEASE_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2-compute-lease installed: ok=($ok) nu=($nu_bin) timer=($tmr_path)"
    }
    if not $ok {
        exit 1
    }
}

# Live Compute Lease Renewer CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_compute_lease.nu <renew|install-unit> [--json]"
}
