#!/usr/bin/env nu
# Pure-Nushell Wave 15 Local Silicon Accelerator Workload Scheduler for OnixResearch/kiln2.
#
# Reads live `/run/molten/compute-offer.v1.json` inventories locally (`britton-desktop`) and via
# read-only SSH (`aspen3`), evaluates declarative hardware profiles from `deploy/silicon-profiles.ncl`
# via `mantle eval`, computes deterministic BLAKE3 `schedule_digest`, and reports the selected host
# plus exact rejection/non-selection reasons for every non-selected host.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero hardcoded host paths, zero placeholder hex digests,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/silicon_scheduler.nu inventory [--profiles deploy/silicon-profiles.ncl] [--json]
#   nu scripts/silicon_scheduler.nu place --workload <class> [--profiles deploy/silicon-profiles.ncl] [--json]
#   nu scripts/silicon_scheduler.nu plan-all [--profiles deploy/silicon-profiles.ncl] [--json]

const DEFAULT_PROFILES = "deploy/silicon-profiles.ncl"
const EXPECTED_PROFILES_SCHEMA = "kiln2.silicon-profiles.v1"
const EXPECTED_OFFER_SCHEMA = "molten.compute.offer.v1"
const NIX_INVOCATIONS = 0

const SCHEDULER_NON_CLAIMS = [
    "silicon scheduler reads live /run/molten/compute-offer.v1.json and host CPU/RAM telemetry at observation time without acquiring cgroup v2 or accelerator leases"
    "placement verdicts reflect point-in-time hardware headroom and attached accelerator state and do not guarantee uninterrupted remote host availability"
    "remote host probes execute strictly read-only SSH commands and never mutate remote filesystems or systemd services"
]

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
        error make { msg: $"invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def resolve-repo-file [rel_path: string]: nothing -> string {
    if ($rel_path | path exists) {
        $rel_path
    } else {
        let script_dir = ($env.FILE_PWD? | default (pwd))
        let repo_root = ($script_dir | path dirname)
        let candidate = ($repo_root | path join $rel_path)
        if ($candidate | path exists) {
            $candidate
        } else {
            error make { msg: $"required file not found: ($rel_path)" }
        }
    }
}

def load-silicon-profiles [profiles_path: string]: nothing -> record {
    let resolved = (resolve-repo-file $profiles_path)
    let res = (^mantle eval $resolved | complete)
    if $res.exit_code != 0 {
        error make { msg: $"mantle eval failed for ($profiles_path): ($res.stderr | str trim)" }
    }
    let raw_json = ($res.stdout | str trim)
    if ($raw_json | is-empty) {
        error make { msg: $"mantle eval returned empty JSON for ($profiles_path)" }
    }
    let doc = (try { $raw_json | from json } catch {|e|
        error make { msg: $"invalid JSON from mantle eval ($profiles_path): ($e.msg)" }
    })
    let sv = ($doc.schema_version? | default "")
    if $sv != $EXPECTED_PROFILES_SCHEMA {
        error make { msg: $"unexpected silicon profiles schema_version '($sv)'; expected '($EXPECTED_PROFILES_SCHEMA)'" }
    }
    if ($doc.nix_invocations_allowed? | default (-1)) != 0 {
        error make { msg: "silicon profiles contract must enforce nix_invocations_allowed = 0" }
    }
    if (($doc.non_claims? | default []) | is-empty) {
        error make { msg: "silicon profiles contract must declare non-empty non_claims" }
    }
    {
        path: $profiles_path
        schema_version: $sv
        profiles_digest: (blake3-text $raw_json)
        doc: $doc
    }
}

def parse-meminfo-mib [meminfo_text: string]: nothing -> record {
    mut total_kib = 0
    mut avail_kib = 0
    for line in ($meminfo_text | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | str starts-with "MemTotal:") {
            let parts = ($trimmed | split row -r '\s+')
            if ($parts | length) >= 2 {
                $total_kib = (try { $parts | get 1 | into int } catch { 0 })
            }
        } else if ($trimmed | str starts-with "MemAvailable:") {
            let parts = ($trimmed | split row -r '\s+')
            if ($parts | length) >= 2 {
                $avail_kib = (try { $parts | get 1 | into int } catch { 0 })
            }
        }
    }
    {
        total_ram_mib: ($total_kib // 1024)
        available_ram_mib: ($avail_kib // 1024)
    }
}

def normalize-accelerators [raw_accels: list<any>]: nothing -> list<record> {
    $raw_accels | each {|a|
        let total = ($a.vram_total_mib? | default 0 | into int)
        let used = ($a.vram_used_mib? | default 0 | into int)
        {
            device_id: ($a.device_id? | default "")
            kind: ($a.kind? | default "")
            label: ($a.label? | default "")
            vram_total_mib: $total
            vram_used_mib: $used
            vram_free_mib: (if $total >= $used { $total - $used } else { 0 })
            unified_memory_pool: ($a.unified_memory_pool? | default false | into bool)
            hotplug_state: ($a.hotplug_state? | default "attached")
        }
    }
}

def probe-host-inventory [host_spec: record, max_age_secs: int, now_secs: int]: nothing -> record {
    let expected_host = ($host_spec.host_id | str trim)
    let offer_path = ($host_spec.offer_path | str trim)
    let transport = ($host_spec.transport | str trim)
    let ssh_target = ($host_spec.ssh_target? | default "" | str trim)

    mut probe_errors = []
    mut raw_offer = ""
    mut mem_info = { total_ram_mib: 0, available_ram_mib: 0 }
    mut cpu_threads = 0
    mut probe_source = ""

    if $transport == "local" {
        $probe_source = $"local:($offer_path)"
        if not ($offer_path | path exists) {
            $probe_errors = ($probe_errors | append $"OFFER_FILE_MISSING: ($offer_path)")
        } else {
            let read_res = (try {
                { ok: true, text: (open --raw $offer_path | str trim), err: "" }
            } catch {|e|
                { ok: false, text: "", err: ($e.msg? | default "unable to read local offer") }
            })
            if $read_res.ok {
                $raw_offer = $read_res.text
            } else {
                $probe_errors = ($probe_errors | append $"OFFER_READ_FAILED: ($read_res.err)")
            }
        }
        if ("/proc/meminfo" | path exists) {
            $mem_info = (parse-meminfo-mib (open --raw /proc/meminfo))
        }
        $cpu_threads = (sys cpu | length)
    } else if $transport == "ssh_read_only" {
        $probe_source = $"ssh-read-only:($ssh_target):($offer_path)"
        if ($ssh_target | is-empty) {
            $probe_errors = ($probe_errors | append $"SSH_TARGET_EMPTY: host ($expected_host)")
        } else {
            let offer_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target $"cat ($offer_path)" | complete)
            if $offer_res.exit_code != 0 {
                $probe_errors = ($probe_errors | append $"SSH_OFFER_READ_FAILED: exit=($offer_res.exit_code) ($offer_res.stderr | str trim)")
            } else {
                $raw_offer = ($offer_res.stdout | str trim)
            }

            let mem_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target "cat /proc/meminfo" | complete)
            if $mem_res.exit_code == 0 {
                $mem_info = (parse-meminfo-mib $mem_res.stdout)
            } else {
                $probe_errors = ($probe_errors | append $"SSH_MEMINFO_FAILED: exit=($mem_res.exit_code)")
            }

            let cpu_res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target "nproc" | complete)
            if $cpu_res.exit_code == 0 {
                $cpu_threads = (try { $cpu_res.stdout | str trim | into int } catch { 0 })
            } else {
                $probe_errors = ($probe_errors | append $"SSH_NPROC_FAILED: exit=($cpu_res.exit_code)")
            }
        }
    } else {
        $probe_errors = ($probe_errors | append $"UNSUPPORTED_TRANSPORT: ($transport)")
    }

    if ($raw_offer | is-empty) {
        if ($probe_errors | is-empty) {
            $probe_errors = ($probe_errors | append $"EMPTY_OFFER_PAYLOAD: ($probe_source)")
        }
        return {
            host_id: $expected_host
            reachable: false
            source: $probe_source
            offer_schema: ""
            offer_digest: ""
            revision: 0
            topology_generation: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            cpu_threads: $cpu_threads
            total_ram_mib: $mem_info.total_ram_mib
            available_ram_mib: $mem_info.available_ram_mib
            accelerators: []
            peer_link_count: 0
            probe_errors: $probe_errors
        }
    }

    let parsed = (try {
        { ok: true, doc: ($raw_offer | from json), err: "" }
    } catch {|e|
        { ok: false, doc: {}, err: ($e.msg? | default "invalid offer JSON") }
    })

    if not $parsed.ok {
        $probe_errors = ($probe_errors | append $"OFFER_JSON_INVALID: ($parsed.err)")
        return {
            host_id: $expected_host
            reachable: false
            source: $probe_source
            offer_schema: ""
            offer_digest: ""
            revision: 0
            topology_generation: 0
            observed_at_ms: 0
            observed_age_secs: -1
            fresh: false
            cpu_threads: $cpu_threads
            total_ram_mib: $mem_info.total_ram_mib
            available_ram_mib: $mem_info.available_ram_mib
            accelerators: []
            peer_link_count: 0
            probe_errors: $probe_errors
        }
    }

    let doc = $parsed.doc
    let offer_schema = ($doc.schema? | default "")
    let host_id = ($doc.host_id? | default $expected_host | str trim)
    let obs_ms = ($doc.observed_at_ms? | default 0 | into int)
    let obs_secs = ($obs_ms // 1000)
    let age_secs = if $obs_secs > 0 { ($now_secs - $obs_secs) } else { -1 }
    let fresh = (($obs_secs > 0) and ($age_secs >= (-5)) and ($age_secs <= $max_age_secs))
    let accels = (normalize-accelerators ($doc.accelerators? | default []))
    let offer_digest = (blake3-text $raw_offer)

    if $offer_schema != $EXPECTED_OFFER_SCHEMA {
        $probe_errors = ($probe_errors | append $"OFFER_SCHEMA_MISMATCH: expected ($EXPECTED_OFFER_SCHEMA), got ($offer_schema)")
    }
    if not $fresh {
        $probe_errors = ($probe_errors | append $"OFFER_STALE: age_secs=($age_secs) exceeds max_offer_age_secs=($max_age_secs)")
    }

    {
        host_id: $host_id
        reachable: true
        source: $probe_source
        offer_schema: $offer_schema
        offer_digest: $offer_digest
        revision: ($doc.revision? | default 0 | into int)
        topology_generation: ($doc.topology_generation? | default 0 | into int)
        observed_at_ms: $obs_ms
        observed_age_secs: $age_secs
        fresh: $fresh
        cpu_threads: $cpu_threads
        total_ram_mib: $mem_info.total_ram_mib
        available_ram_mib: $mem_info.available_ram_mib
        accelerators: $accels
        peer_link_count: (($doc.peer_links? | default []) | length)
        probe_errors: $probe_errors
    }
}

def collect-fleet-inventory [profiles_doc: record]: nothing -> list<record> {
    let now_secs = (date now | format date "%s" | into int)
    let max_age = ($profiles_doc.max_offer_age_secs | into int)
    $profiles_doc.fleet_hosts | each {|h| probe-host-inventory $h $max_age $now_secs }
}

def normalize-token [tok: string]: nothing -> string {
    $tok | str trim | str lowercase | str replace --all "-" "_"
}

def accelerator-matches-req [accel: record, req: record]: nothing -> bool {
    if ($accel.hotplug_state? | default "attached") != "attached" {
        return false
    }
    let req_tok = (normalize-token ($req.kind_token? | default ""))
    if ($req_tok | is-empty) {
        return false
    }
    let a_kind = (normalize-token ($accel.kind? | default ""))
    let a_id = (normalize-token ($accel.device_id? | default ""))
    let a_label = (normalize-token ($accel.label? | default ""))
    let kind_hit = (($a_kind | str contains $req_tok) or ($a_id | str contains $req_tok) or ($a_label | str contains $req_tok))
    if not $kind_hit {
        return false
    }
    let min_vram = ($req.min_vram_mib_each? | default 0 | into int)
    if ($accel.vram_total_mib | into int) < $min_vram {
        return false
    }
    let req_unified = ($req.require_unified_memory? | default false | into bool)
    if $req_unified and (not ($accel.unified_memory_pool | into bool)) {
        return false
    }
    true
}

def matching-accelerators [host: record, req: record]: nothing -> list<record> {
    if ($req.min_count? | default 0 | into int) <= 0 {
        return []
    }
    $host.accelerators | where {|a| accelerator-matches-req $a $req }
}

def evaluate-host-for-workload [host: record, workload: record, max_age_secs: int]: nothing -> record {
    mut reasons = []
    mut matched_devices = []
    mut match_tier = 99
    mut match_tier_label = "ineligible"

    if not $host.reachable {
        $reasons = ($reasons | append $"HOST_UNREACHABLE: ($host.probe_errors | str join '; ')")
    }
    if $host.offer_schema != $EXPECTED_OFFER_SCHEMA {
        $reasons = ($reasons | append $"INVALID_OFFER_SCHEMA: expected ($EXPECTED_OFFER_SCHEMA), got '($host.offer_schema)'")
    }
    if not $host.fresh {
        $reasons = ($reasons | append $"STALE_COMPUTE_OFFER: observed_age_secs=($host.observed_age_secs) exceeds max_offer_age_secs=($max_age_secs)")
    }
    if ($host.total_ram_mib | into int) < ($workload.min_ram_mib | into int) {
        $reasons = ($reasons | append $"INSUFFICIENT_RAM_MIB: total_ram_mib=($host.total_ram_mib) < required min_ram_mib=($workload.min_ram_mib)")
    }
    if ($host.cpu_threads | into int) < ($workload.min_cpu_threads | into int) {
        $reasons = ($reasons | append $"INSUFFICIENT_CPU_THREADS: cpu_threads=($host.cpu_threads) < required min_cpu_threads=($workload.min_cpu_threads)")
    }

    let req_acc = $workload.required_accelerator
    if ($req_acc.min_count | into int) > 0 {
        let hits = (matching-accelerators $host $req_acc)
        if ($hits | length) < ($req_acc.min_count | into int) {
            $reasons = ($reasons | append $"MISSING_REQUIRED_ACCELERATOR: found ($hits | length) attached '($req_acc.kind_token)' devices, required >= ($req_acc.min_count)")
        } else {
            $matched_devices = ($hits | get device_id)
        }
    }

    let pref_acc = $workload.preferred_accelerator
    let fall_acc = $workload.fallback_accelerator
    mut advisory = ""

    if ($reasons | is-empty) {
        if ($pref_acc.min_count | into int) > 0 {
            let pref_hits = (matching-accelerators $host $pref_acc)
            if ($pref_hits | length) >= ($pref_acc.min_count | into int) {
                $match_tier = 1
                $match_tier_label = $"preferred_accelerator:($pref_acc.kind_token)"
                $matched_devices = ($pref_hits | get device_id)
            } else if ($fall_acc.min_count | into int) > 0 {
                let fall_hits = (matching-accelerators $host $fall_acc)
                if ($fall_hits | length) >= ($fall_acc.min_count | into int) {
                    $match_tier = 2
                    $match_tier_label = $"fallback_accelerator:($fall_acc.kind_token)"
                    $matched_devices = ($fall_hits | get device_id)
                    $advisory = $"PREFERRED_ACCELERATOR_ABSENT: found ($pref_hits | length) '($pref_acc.kind_token)' \(need >= ($pref_acc.min_count)\); eligible only as fallback '($fall_acc.kind_token)' \(($fall_hits | get vram_total_mib | math max) MiB >= ($fall_acc.min_vram_mib_each) MiB\)"
                } else {
                    $reasons = ($reasons | append $"MISSING_PREFERRED_AND_FALLBACK_ACCELERATOR: found ($pref_hits | length) '($pref_acc.kind_token)' \(need >= ($pref_acc.min_count)\) and ($fall_hits | length) unified '($fall_acc.kind_token)' >= ($fall_acc.min_vram_mib_each) MiB")
                }
            } else {
                $match_tier = 2
                $match_tier_label = "baseline_without_preferred_accelerator"
                $advisory = $"PREFERRED_ACCELERATOR_ABSENT: found ($pref_hits | length) '($pref_acc.kind_token)' \(need >= ($pref_acc.min_count)\)"
            }
        } else if ($req_acc.min_count | into int) > 0 {
            $match_tier = 1
            $match_tier_label = $"required_accelerator:($req_acc.kind_token)"
        } else {
            $match_tier = 1
            $match_tier_label = "cpu_ram_headroom"
        }
    }

    {
        host_id: $host.host_id
        eligible: ($reasons | is-empty)
        match_tier: $match_tier
        match_tier_label: $match_tier_label
        matched_devices: $matched_devices
        total_ram_mib: $host.total_ram_mib
        available_ram_mib: $host.available_ram_mib
        cpu_threads: $host.cpu_threads
        observed_age_secs: $host.observed_age_secs
        offer_revision: $host.revision
        offer_digest: $host.offer_digest
        rejection_reasons: $reasons
        advisory: $advisory
    }
}

def schedule-workload [
    profiles_meta: record
    workload_name: string
    inventory: list<record>
]: nothing -> record {
    let workloads = $profiles_meta.doc.workloads
    let workload = ($workloads | get -o $workload_name)
    if $workload == null {
        let valid_names = ($workloads | columns | sort | str join ", ")
        error make { msg: $"unknown workload class '($workload_name)'; expected one of: ($valid_names)" }
    }
    let max_age = ($profiles_meta.doc.max_offer_age_secs | into int)
    let evals = ($inventory | each {|h| evaluate-host-for-workload $h $workload $max_age })
    let eligible = ($evals | where eligible == true)

    let ranked = (
        $eligible
        | sort-by host_id
        | sort-by -r cpu_threads
        | sort-by -r total_ram_mib
        | sort-by -r available_ram_mib
        | sort-by match_tier
    )

    let admitted = ($ranked | is-not-empty)
    let selected = if $admitted { ($ranked | get 0) } else { null }
    let selected_host = if $admitted { $selected.host_id } else { "" }

    let non_selected = (
        $evals
        | where {|e| $e.host_id != $selected_host }
        | each {|e|
            let final_reasons = if not $e.eligible {
                $e.rejection_reasons
            } else if $admitted {
                if $e.match_tier > $selected.match_tier {
                    let base = $"OUTRANKED_BY_ACCELERATOR_TIER: host matched ($e.match_tier_label) \(tier ($e.match_tier)\) while selected host '($selected.host_id)' matched ($selected.match_tier_label) \(tier ($selected.match_tier)\)"
                    if ($e.advisory | is-not-empty) { [$base, $e.advisory] } else { [$base] }
                } else {
                    [
                        $"OUTRANKED_BY_RAM_HEADROOM: available_ram_mib=($e.available_ram_mib) \(total=($e.total_ram_mib) MiB\) < selected host '($selected.host_id)' available_ram_mib=($selected.available_ram_mib) \(total=($selected.total_ram_mib) MiB\)"
                    ]
                }
            } else {
                $e.rejection_reasons
            }
            {
                host_id: $e.host_id
                eligible: $e.eligible
                match_tier: $e.match_tier
                match_tier_label: $e.match_tier_label
                total_ram_mib: $e.total_ram_mib
                available_ram_mib: $e.available_ram_mib
                cpu_threads: $e.cpu_threads
                rejection_reasons: $final_reasons
            }
        }
        | sort-by host_id
    )

    let canonical_payload = ({
        schema: "kiln2.silicon-schedule.v1"
        profiles_digest: $profiles_meta.profiles_digest
        workload: $workload_name
        admitted: $admitted
        selected_host: $selected_host
        selected_tier: (if $admitted { $selected.match_tier_label } else { "none" })
        selected_devices: (if $admitted { $selected.matched_devices } else { [] })
        non_selected: ($non_selected | each {|n| { host_id: $n.host_id, eligible: $n.eligible, reasons: $n.rejection_reasons } })
    } | to json --raw)
    let schedule_digest = (blake3-text $canonical_payload)

    {
        schema: "kiln2.silicon-schedule.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        profiles_schema: $profiles_meta.schema_version
        profiles_digest: $profiles_meta.profiles_digest
        workload: $workload_name
        description: $workload.description
        admitted: $admitted
        selected_host: $selected_host
        match_tier: (if $admitted { $selected.match_tier } else { 0 })
        match_tier_label: (if $admitted { $selected.match_tier_label } else { "none" })
        matched_devices: (if $admitted { $selected.matched_devices } else { [] })
        selected_host_metrics: (if $admitted {
            {
                cpu_threads: $selected.cpu_threads
                total_ram_mib: $selected.total_ram_mib
                available_ram_mib: $selected.available_ram_mib
                observed_age_secs: $selected.observed_age_secs
                offer_revision: $selected.offer_revision
                offer_digest: $selected.offer_digest
            }
        } else {
            {}
        })
        non_selected_hosts: $non_selected
        schedule_digest: $schedule_digest
        non_claims: $SCHEDULER_NON_CLAIMS
    }
}

# Read live `/run/molten/compute-offer.v1.json` inventories across local and remote fleet hosts.
def "main inventory" [
    --profiles: string = $DEFAULT_PROFILES # Path to silicon profiles Nickel contract
    --json                                 # Emit structured JSON output
] {
    let profiles_meta = (load-silicon-profiles $profiles)
    let inv = (collect-fleet-inventory $profiles_meta.doc)
    let canonical_inv = ($inv | sort-by host_id | each {|h|
        {
            host_id: $h.host_id
            reachable: $h.reachable
            fresh: $h.fresh
            cpu_threads: $h.cpu_threads
            total_ram_mib: $h.total_ram_mib
            offer_digest: $h.offer_digest
            accelerators: ($h.accelerators | get device_id)
        }
    } | to json --raw)
    let report = {
        schema: "kiln2.silicon-inventory.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        profiles_schema: $profiles_meta.schema_version
        profiles_digest: $profiles_meta.profiles_digest
        inventory_digest: (blake3-text $canonical_inv)
        host_count: ($inv | length)
        all_fresh: ($inv | all {|h| $h.reachable and $h.fresh })
        hosts: $inv
        non_claims: $SCHEDULER_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        let rows = ($inv | each {|h|
            {
                host_id: $h.host_id
                reachable: $h.reachable
                fresh: $h.fresh
                age_s: $h.observed_age_secs
                threads: $h.cpu_threads
                total_ram_mib: $h.total_ram_mib
                avail_ram_mib: $h.available_ram_mib
                accelerators: ($h.accelerators | each {|a| $"($a.device_id):($a.kind)" } | str join ", ")
            }
        })
        print $rows
    }
}

# Place a single workload class onto the best matching live silicon host.
def "main place" [
    --workload: string                     # Workload class from deploy/silicon-profiles.ncl
    --profiles: string = $DEFAULT_PROFILES # Path to silicon profiles Nickel contract
    --json                                 # Emit structured JSON output
] {
    let profiles_meta = (load-silicon-profiles $profiles)
    let inv = (collect-fleet-inventory $profiles_meta.doc)
    let result = (schedule-workload $profiles_meta $workload $inv)
    if $json {
        print ($result | to json --indent 2)
    } else {
        print $"Workload: ($result.workload) -> selected_host=($result.selected_host) \(($result.match_tier_label)\) digest=($result.schedule_digest)"
        for ns in $result.non_selected_hosts {
            print $"  non-selected ($ns.host_id): ($ns.rejection_reasons | str join '; ')"
        }
    }
    if not $result.admitted {
        exit 1
    }
}

# Plan live silicon placement across all workload classes declared in deploy/silicon-profiles.ncl.
def "main plan-all" [
    --profiles: string = $DEFAULT_PROFILES # Path to silicon profiles Nickel contract
    --json                                 # Emit structured JSON output
] {
    let profiles_meta = (load-silicon-profiles $profiles)
    let inv = (collect-fleet-inventory $profiles_meta.doc)
    let workload_names = ($profiles_meta.doc.workloads | columns | sort)
    let placements = ($workload_names | each {|w| schedule-workload $profiles_meta $w $inv })
    let all_admitted = ($placements | all {|p| $p.admitted })
    let canonical_all = ($placements | each {|p|
        {
            workload: $p.workload
            admitted: $p.admitted
            selected_host: $p.selected_host
            schedule_digest: $p.schedule_digest
        }
    } | to json --raw)
    let plan_digest = (blake3-text $canonical_all)

    let routing_map = ($placements | reduce -f {} {|p, acc|
        $acc | upsert $p.workload $p.selected_host
    })

    let report = {
        schema: "kiln2.silicon-plan-all.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        profiles_schema: $profiles_meta.schema_version
        profiles_digest: $profiles_meta.profiles_digest
        schedule_digest: $plan_digest
        all_admitted: $all_admitted
        workload_count: ($placements | length)
        routing_map: $routing_map
        hosts: ($inv | each {|h|
            {
                host_id: $h.host_id
                reachable: $h.reachable
                fresh: $h.fresh
                observed_age_secs: $h.observed_age_secs
                cpu_threads: $h.cpu_threads
                total_ram_mib: $h.total_ram_mib
                available_ram_mib: $h.available_ram_mib
                accelerators: $h.accelerators
            }
        })
        placements: $placements
        non_claims: $SCHEDULER_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        let rows = ($placements | each {|p|
            {
                workload: $p.workload
                admitted: $p.admitted
                selected_host: $p.selected_host
                tier: $p.match_tier_label
                devices: ($p.matched_devices | str join ",")
                rejected: ($p.non_selected_hosts | each {|ns| $"($ns.host_id): ($ns.rejection_reasons | str join ' | ')" } | str join " ; ")
            }
        })
        print $rows
        print $"schedule_digest: ($plan_digest)"
    }
    if not $all_admitted {
        exit 1
    }
}

# Local Silicon Accelerator Workload Scheduler CLI.
def main [] {
    print "Usage: nu scripts/silicon_scheduler.nu <inventory|place|plan-all> [flags]"
    print $"Default profiles: ($DEFAULT_PROFILES)"
}
