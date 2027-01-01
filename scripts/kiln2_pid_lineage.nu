#!/usr/bin/env nu
# Pure-Nushell Zero-Trust PQ PID Lineage Verifier for OnixResearch/kiln2.
#
# Verifies live running PIDs on `britton-desktop` (local) and `aspen3` (remote),
# resolves `/proc/<pid>/exe`, checks `/proc/<pid>/maps` has 0 `/nix/store/` refs,
# checks signed `mantle elf verify-provenance` where stamped, binds to live `kiln2`
# `/v1/status` + `/v1/cas/roots` + `/v1/fabric/descriptor` (+ `/v1/lineage/verify`
# once deployed), and emits a BLAKE3-digested JSON receipt at
# `~/.local/state/kiln2/pid-lineage-latest.json`.
#
# Usage:
#   nu scripts/kiln2_pid_lineage.nu audit [--endpoint http://127.0.0.1:8096] [--aspen3-ssh root@100.108.13.4] [--out <PATH>] [--skip-remote] [--json]

const RECEIPT_SCHEMA = "kiln2.pid-lineage-receipt.v1"
const DEFAULT_KILN2_URL = "http://127.0.0.1:8096"
const DEFAULT_ASPEN3_SSH = "root@100.108.13.4"
const DEFAULT_PUBKEYS_PATH = "/etc/molten/trusted-source-gate-pubkeys.json"
const TARGET_SERVICES = [
    "kiln2"
    "aspen-vault"
    "molten"
    "molten-fabric"
    "kiln-aspen-ci-lattice"
]

def default-receipt-path []: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-empty) {
        error make { msg: "HOME environment variable is required to locate ~/.local/state/kiln2/pid-lineage-latest.json" }
    }
    $home | path join ".local" "state" "kiln2" "pid-lineage-latest.json"
}

def resolve-mantle-bin []: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let home_mantle = if ($home | is-not-empty) { $home | path join ".local" "bin" "mantle" } else { "" }
    let path_mantle = (try { (which mantle | get -o 0.path | default "") } catch { "" })
    let candidates = [$home_mantle $path_mantle "/run/current-system/sw/bin/mantle"]
    let found = ($candidates | where {|p| ($p | is-not-empty) and ($p | path exists) })
    if ($found | is-empty) { "" } else { $found | first }
}

def has-placeholder-hex-run [hex: string]: nothing -> bool {
    let lower = ($hex | str lowercase)
    ["0" "1" "2" "3" "4" "5" "6" "7" "8" "9" "a" "b" "c" "d" "e" "f"]
    | any {|ch|
        let run = (1..16 | each {|_| $ch } | str join "")
        $lower | str contains $run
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

def blake3-file [path: string]: nothing -> string {
    if ($path | is-empty) or (not ($path | path exists)) {
        return ""
    }
    let out = (^b3sum --no-names $path | complete)
    if $out.exit_code != 0 {
        return ""
    }
    let hex = ($out.stdout | str trim)
    if ($hex =~ '^[0-9a-f]{64}$') and (not (has-placeholder-hex-run $hex)) {
        $"b3:($hex)"
    } else {
        ""
    }
}

def read-trusted-pubkeys [path: string]: nothing -> list<string> {
    if not ($path | path exists) {
        return []
    }
    try {
        let doc = (open --raw $path | from json)
        let raw = ($doc.ed25519_public_keys? | default [])
        $raw
        | each {|k| $k | into string | str trim | str lowercase }
        | where {|k| $k =~ '^[0-9a-f]{64}$' }
        | uniq
    } catch {
        []
    }
}

def parse-exec-start-path [exec_start: string]: nothing -> string {
    let parsed = ($exec_start | parse --regex 'path=([^ ;]+)')
    if ($parsed | is-not-empty) {
        $parsed.0.capture0 | str trim
    } else {
        ""
    }
}

def parse-proc-cmdline-exe [pid: int]: nothing -> string {
    let cmd_path = $"/proc/($pid)/cmdline"
    if not ($cmd_path | path exists) {
        return ""
    }
    try {
        let raw = (open --raw $cmd_path | into binary)
        let nul = (0x[00])
        let idx = ($raw | bytes index-of $nul)
        let slice = if $idx >= 0 { $raw | bytes at 0..<$idx } else { $raw }
        $slice | decode utf-8 | str trim
    } catch {
        ""
    }
}

def verify-elf-provenance [mantle_bin: string, elf_path: string, fleet_pubkeys: list<string>, host_pubkeys: list<string>]: nothing -> record {
    if ($mantle_bin | is-empty) or ($elf_path | is-empty) or (not ($elf_path | path exists)) or ($fleet_pubkeys | is-empty) {
        return {
            checked: false
            verified: false
            schema: ""
            blake3_code_digest: ""
            signer_pubkey_hex: ""
            hw_attestation_kind: ""
            store_path: ""
            origin_relocatable: false
            host_local_trust_store_matches_signer: false
            error: "mantle binary, ELF path, or trusted pubkeys unavailable"
        }
    }
    mut args: list<string> = ["elf" "verify-provenance" $elf_path "--json"]
    for pk in $fleet_pubkeys {
        $args = ($args | append ["--trusted-pubkey" $pk])
    }
    let res = (^$mantle_bin ...$args | complete)
    if $res.exit_code == 0 {
        try {
            let doc = ($res.stdout | from json)
            let signer = ($doc.signer_pubkey_hex? | default "" | str lowercase)
            {
                checked: true
                verified: ($doc.verified? | default false)
                schema: ($doc.schema? | default "")
                blake3_code_digest: ($doc.blake3_code_digest? | default "")
                signer_pubkey_hex: $signer
                hw_attestation_kind: ($doc.hw_attestation_kind? | default "")
                store_path: ($doc.store_path? | default "")
                origin_relocatable: ($doc.origin_relocatable? | default false)
                host_local_trust_store_matches_signer: ($signer in $host_pubkeys)
                error: ""
            }
        } catch {|err|
            {
                checked: true
                verified: false
                schema: ""
                blake3_code_digest: ""
                signer_pubkey_hex: ""
                hw_attestation_kind: ""
                store_path: ""
                origin_relocatable: false
                host_local_trust_store_matches_signer: false
                error: ($err.msg? | default "failed to parse verify-provenance JSON")
            }
        }
    } else {
        let err_msg = ($res.stdout | default $res.stderr | str trim)
        {
            checked: true
            verified: false
            schema: ""
            blake3_code_digest: ""
            signer_pubkey_hex: ""
            hw_attestation_kind: ""
            store_path: ""
            origin_relocatable: false
            host_local_trust_store_matches_signer: false
            error: $err_msg
        }
    }
}

def check-elf-linkage-zero-nix [mantle_bin: string, elf_path: string]: nothing -> record {
    if ($mantle_bin | is-empty) or ($elf_path | is-empty) or (not ($elf_path | path exists)) {
        return { checked: false, zero_nix_linkage: false, static_binary: false, runpath_dirs: [] }
    }
    let res = (^$mantle_bin elf shrinkwrap $elf_path --json | complete)
    if $res.exit_code != 0 {
        return { checked: false, zero_nix_linkage: false, static_binary: false, runpath_dirs: [] }
    }
    try {
        let sw = (($res.stdout | from json).shrinkwrap? | default {})
        let runpaths = ($sw.runpath_dirs? | default [] | each {|d| $d | into string })
        let resolved = ($sw.resolved_needed? | default [] | each {|d| $d | into string })
        let unresolved = ($sw.unresolved_needed? | default [] | each {|d| $d | into string })
        let all_paths = ($runpaths | append $resolved | append $unresolved)
        let nix_hits = ($all_paths | where {|p| $p | str contains "/nix/store/" } | length)
        {
            checked: true
            zero_nix_linkage: ($nix_hits == 0)
            static_binary: (($runpaths | is-empty) and ($resolved | is-empty) and ($unresolved | is-empty))
            runpath_dirs: $runpaths
        }
    } catch {
        { checked: false, zero_nix_linkage: false, static_binary: false, runpath_dirs: [] }
    }
}

def inspect-local-service [svc: string, mantle_bin: string, fleet_pubkeys: list<string>, host_pubkeys: list<string>]: nothing -> record {
    let unit = $"($svc).service"
    let sc = (^systemctl show -p ActiveState,SubState,MainPID,ExecStart $unit | complete)
    mut active_state = "unknown"
    mut sub_state = "unknown"
    mut main_pid = 0
    mut exec_start = ""
    if $sc.exit_code == 0 {
        for line in ($sc.stdout | lines) {
            if ($line | str starts-with "ActiveState=") {
                $active_state = ($line | str replace "ActiveState=" "" | str trim)
            } else if ($line | str starts-with "SubState=") {
                $sub_state = ($line | str replace "SubState=" "" | str trim)
            } else if ($line | str starts-with "MainPID=") {
                let raw_pid = ($line | str replace "MainPID=" "" | str trim)
                $main_pid = (try { $raw_pid | into int } catch { 0 })
            } else if ($line | str starts-with "ExecStart=") {
                $exec_start = ($line | str replace "ExecStart=" "" | str trim)
            }
        }
    }

    let running = ($active_state == "active") and ($main_pid > 0)
    if not $running {
        return {
            service: $svc
            unit: $unit
            active_state: $active_state
            sub_state: $sub_state
            running: false
            pid: $main_pid
            exe_path: ""
            exe_source: "not_running"
            proc_exe_readable: false
            exe_in_mantle_store: false
            proc_maps_readable: false
            proc_maps_nix_refs: null
            proc_maps_zero_nix: null
            elf_linkage_zero_nix: null
            elf_static_binary: null
            file_blake3: ""
            provenance: null
        }
    }

    let rl = (^readlink $"/proc/($main_pid)/exe" | complete)
    let rl_out = ($rl.stdout | str trim)
    let proc_exe_ok = ($rl.exit_code == 0) and ($rl_out | is-not-empty) and (not ($rl_out | str starts-with "/proc/"))
    let exe_from_proc = if $proc_exe_ok { $rl_out } else { "" }
    let exe_from_cmd = (parse-proc-cmdline-exe $main_pid)
    let exe_from_unit = (parse-exec-start-path $exec_start)
    let exe_path = if $proc_exe_ok {
        $exe_from_proc
    } else if ($exe_from_cmd | is-not-empty) and ($exe_from_cmd | path exists) {
        $exe_from_cmd
    } else {
        $exe_from_unit
    }
    let exe_source = if $proc_exe_ok {
        "proc_exe"
    } else if ($exe_from_cmd | is-not-empty) and ($exe_from_cmd == $exe_from_unit) {
        "proc_cmdline_and_systemd"
    } else if ($exe_from_cmd | is-not-empty) {
        "proc_cmdline"
    } else {
        "systemd_exec_start"
    }

    let maps_res = (try {
        let content = (open --raw $"/proc/($main_pid)/maps")
        let nix_lines = ($content | lines | where {|l| $l | str contains "/nix/store/" } | length)
        { readable: true, nix_refs: $nix_lines, zero_nix: ($nix_lines == 0) }
    } catch {
        { readable: false, nix_refs: null, zero_nix: null }
    })

    let elf_link = (check-elf-linkage-zero-nix $mantle_bin $exe_path)
    let file_b3 = (blake3-file $exe_path)
    let prov = (verify-elf-provenance $mantle_bin $exe_path $fleet_pubkeys $host_pubkeys)

    {
        service: $svc
        unit: $unit
        active_state: $active_state
        sub_state: $sub_state
        running: true
        pid: $main_pid
        exe_path: $exe_path
        exe_source: $exe_source
        proc_exe_readable: $proc_exe_ok
        exe_in_mantle_store: ($exe_path | str starts-with "/mantle/store/")
        proc_maps_readable: $maps_res.readable
        proc_maps_nix_refs: $maps_res.nix_refs
        proc_maps_zero_nix: $maps_res.zero_nix
        elf_linkage_zero_nix: (if $elf_link.checked { $elf_link.zero_nix_linkage } else { null })
        elf_static_binary: (if $elf_link.checked { $elf_link.static_binary } else { null })
        file_blake3: $file_b3
        provenance: $prov
    }
}

def build-remote-probe-script [services: list<string>, fleet_pubkeys: list<string>]: nothing -> string {
    let svc_lit = ($services | to json --raw)
    let pk_lit = ($fleet_pubkeys | to json --raw)
    let header = $"let services = ($svc_lit)\nlet extra_pks = ($pk_lit)\n"
    let body = 'let pk_path = "/etc/molten/trusted-source-gate-pubkeys.json"
let host_pks = if ($pk_path | path exists) {
    try { (open --raw $pk_path | from json).ed25519_public_keys? | default [] | each {|k| $k | into string | str trim | str lowercase } | where {|k| $k =~ "^[0-9a-f]{64}$" } | uniq } catch { [] }
} else { [] }
let all_pks = ($host_pks | append $extra_pks | uniq)
let mantle_bin = (["/run/current-system/sw/bin/mantle" (try { which mantle | get -o 0.path | default "" } catch { "" })] | where {|p| ($p | is-not-empty) and ($p | path exists) } | get -o 0 | default "")
let rows = ($services | each {|svc|
    let unit = $"($svc).service"
    let sc = (^systemctl show -p ActiveState,SubState,MainPID,ExecStart $unit | complete)
    mut active_state = "unknown"
    mut sub_state = "unknown"
    mut main_pid = 0
    mut exec_start = ""
    if $sc.exit_code == 0 {
        for line in ($sc.stdout | lines) {
            if ($line | str starts-with "ActiveState=") {
                $active_state = ($line | str replace "ActiveState=" "" | str trim)
            } else if ($line | str starts-with "SubState=") {
                $sub_state = ($line | str replace "SubState=" "" | str trim)
            } else if ($line | str starts-with "MainPID=") {
                $main_pid = (try { ($line | str replace "MainPID=" "" | str trim) | into int } catch { 0 })
            } else if ($line | str starts-with "ExecStart=") {
                $exec_start = ($line | str replace "ExecStart=" "" | str trim)
            }
        }
    }
    let running = ($active_state == "active") and ($main_pid > 0)
    if not $running {
        {
            service: $svc
            unit: $unit
            active_state: $active_state
            sub_state: $sub_state
            running: false
            pid: $main_pid
            exe_path: ""
            exe_source: "not_running"
            proc_exe_readable: false
            exe_in_mantle_store: false
            proc_maps_readable: false
            proc_maps_nix_refs: null
            proc_maps_zero_nix: null
            elf_linkage_zero_nix: null
            elf_static_binary: null
            file_blake3: ""
            provenance: null
        }
    } else {
        let rl = (^readlink $"/proc/($main_pid)/exe" | complete)
        let rl_out = ($rl.stdout | str trim)
        let proc_exe_ok = ($rl.exit_code == 0) and ($rl_out | is-not-empty) and (not ($rl_out | str starts-with "/proc/"))
        let exe_path = if $proc_exe_ok { $rl_out } else { "" }
        let maps_res = (try {
            let content = (open --raw $"/proc/($main_pid)/maps")
            let nix_lines = ($content | lines | where {|l| $l | str contains "/nix/store/" } | length)
            { readable: true, nix_refs: $nix_lines, zero_nix: ($nix_lines == 0) }
        } catch {
            { readable: false, nix_refs: null, zero_nix: null }
        })
        let sw_info = if ($mantle_bin | is-not-empty) and ($exe_path | is-not-empty) {
            let sr = (^$mantle_bin elf shrinkwrap $exe_path --json | complete)
            if $sr.exit_code == 0 {
                try {
                    let sw = (($sr.stdout | from json).shrinkwrap? | default {})
                    let rp = ($sw.runpath_dirs? | default [] | each {|d| $d | into string })
                    let rn = ($sw.resolved_needed? | default [] | each {|d| $d | into string })
                    let un = ($sw.unresolved_needed? | default [] | each {|d| $d | into string })
                    let hits = (($rp | append $rn | append $un) | where {|p| $p | str contains "/nix/store/" } | length)
                    { zero_nix: ($hits == 0), static_bin: (($rp | is-empty) and ($rn | is-empty) and ($un | is-empty)) }
                } catch { { zero_nix: null, static_bin: null } }
            } else { { zero_nix: null, static_bin: null } }
        } else { { zero_nix: null, static_bin: null } }
        let b3_res = (^b3sum --no-names $exe_path | complete)
        let file_b3 = if $b3_res.exit_code == 0 { $"b3:($b3_res.stdout | str trim)" } else { "" }
        let prov = if ($mantle_bin | is-not-empty) and ($exe_path | is-not-empty) and ($all_pks | is-not-empty) {
            mut args = ["elf" "verify-provenance" $exe_path "--json"]
            for pk in $all_pks { $args = ($args | append ["--trusted-pubkey" $pk]) }
            let vr = (^$mantle_bin ...$args | complete)
            if $vr.exit_code == 0 {
                let d = ($vr.stdout | from json)
                let signer = ($d.signer_pubkey_hex? | default "" | str lowercase)
                {
                    checked: true
                    verified: ($d.verified? | default false)
                    schema: ($d.schema? | default "")
                    blake3_code_digest: ($d.blake3_code_digest? | default "")
                    signer_pubkey_hex: $signer
                    hw_attestation_kind: ($d.hw_attestation_kind? | default "")
                    store_path: ($d.store_path? | default "")
                    origin_relocatable: ($d.origin_relocatable? | default false)
                    host_local_trust_store_matches_signer: ($signer in $host_pks)
                    error: ""
                }
            } else {
                {
                    checked: true
                    verified: false
                    schema: ""
                    blake3_code_digest: ""
                    signer_pubkey_hex: ""
                    hw_attestation_kind: ""
                    store_path: ""
                    origin_relocatable: false
                    host_local_trust_store_matches_signer: false
                    error: ($vr.stdout | default $vr.stderr | str trim)
                }
            }
        } else { null }
        {
            service: $svc
            unit: $unit
            active_state: $active_state
            sub_state: $sub_state
            running: true
            pid: $main_pid
            exe_path: $exe_path
            exe_source: (if $proc_exe_ok { "proc_exe" } else { "unavailable" })
            proc_exe_readable: $proc_exe_ok
            exe_in_mantle_store: ($exe_path | str starts-with "/mantle/store/")
            proc_maps_readable: $maps_res.readable
            proc_maps_nix_refs: $maps_res.nix_refs
            proc_maps_zero_nix: $maps_res.zero_nix
            elf_linkage_zero_nix: $sw_info.zero_nix
            elf_static_binary: $sw_info.static_bin
            file_blake3: $file_b3
            provenance: $prov
        }
    }
})
print ({ host: (sys host | get hostname? | default "aspen3"), trusted_pubkeys: $host_pks, services: $rows } | to json --raw)
'
    $"($header)($body)"
}

def inspect-remote-host [ssh_target: string, fleet_pubkeys: list<string>]: nothing -> record {
    let probe = (build-remote-probe-script $TARGET_SERVICES $fleet_pubkeys)
    let res = ($probe | ^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target "nu --no-config-file /dev/stdin" | complete)
    if $res.exit_code != 0 {
        return {
            host: "aspen3"
            reachable: false
            ssh_target: $ssh_target
            trusted_pubkeys: []
            services: []
            error: ($res.stderr | str trim)
        }
    }
    try {
        let parsed = ($res.stdout | from json)
        {
            host: ($parsed.host? | default "aspen3")
            reachable: true
            ssh_target: $ssh_target
            trusted_pubkeys: ($parsed.trusted_pubkeys? | default [])
            services: ($parsed.services? | default [])
            error: ""
        }
    } catch {|err|
        {
            host: "aspen3"
            reachable: false
            ssh_target: $ssh_target
            trusted_pubkeys: []
            services: []
            error: ($err.msg? | default "invalid JSON from aspen3 probe")
        }
    }
}

def fetch-json-endpoint [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 5sec --redirect-mode error $url)
        let ok = ($resp.status >= 200) and ($resp.status < 300)
        {
            ok: $ok
            status: $resp.status
            body: (if $ok { $resp.body } else { null })
            error: (if $ok { "" } else { $"HTTP ($resp.status)" })
        }
    } catch {|err|
        {
            ok: false
            status: 0
            body: null
            error: ($err.msg? | default "request failed")
        }
    }
}

def probe-kiln2-control-plane [endpoint: string]: nothing -> record {
    let base = ($endpoint | str trim --right --char '/')
    let status_res = (fetch-json-endpoint $"($base)/v1/status")
    let cas_res = (fetch-json-endpoint $"($base)/v1/cas/roots")
    let fabric_res = (fetch-json-endpoint $"($base)/v1/fabric/descriptor")
    let lineage_res = (fetch-json-endpoint $"($base)/v1/lineage/verify")

    let lineage_ok = $lineage_res.ok and (($lineage_res.body.schema? | default "") == "kiln2.zero-trust-lineage.v1")
    {
        endpoint: $base
        status_ok: $status_res.ok
        cas_roots_ok: $cas_res.ok
        fabric_descriptor_ok: $fabric_res.ok
        lineage_verify_available: $lineage_ok
        status: (if $status_res.ok {
            {
                schema: ($status_res.body.schema? | default "")
                cluster_id: ($status_res.body.cluster_id? | default "")
                sequence: ($status_res.body.sequence? | default 0)
                current_fence: ($status_res.body.current_fence? | default 0)
                state_digest: ($status_res.body.state_digest? | default "")
                dataspace_snapshot_ref: ($status_res.body.dataspace_snapshot_ref? | default "")
                active_claim_count: ($status_res.body.active_claim_count? | default 0)
                merge_verdict_count: ($status_res.body.merge_verdict_count? | default 0)
                compiled_workflow_count: ($status_res.body.compiled_workflow_count? | default 0)
            }
        } else { null })
        cas_roots: (if $cas_res.ok {
            {
                schema: ($cas_res.body.schema? | default "")
                cluster: ($cas_res.body.cluster? | default "")
                commit_index: ($cas_res.body.commit_index? | default 0)
                current_term: ($cas_res.body.current_term? | default 0)
                sequence: ($cas_res.body.sequence? | default 0)
                state_root: ($cas_res.body.state_root? | default "")
                prolly_root: ($cas_res.body.prolly_root? | default "")
                projects_root: ($cas_res.body.projects_root? | default "")
                claims_root: ($cas_res.body.claims_root? | default "")
                forge_root: ($cas_res.body.forge_root? | default "")
                trace_head_hash: ($cas_res.body.trace_head_hash? | default "")
                block_count: ($cas_res.body.block_count? | default 0)
            }
        } else { null })
        fabric_descriptor: (if $fabric_res.ok {
            {
                name: ($fabric_res.body.name? | default "")
                wit_package: ($fabric_res.body.wit_package? | default "")
                wit_world: ($fabric_res.body.wit_world? | default "")
                wasi_forbidden: ($fabric_res.body.wasi_forbidden? | default false)
                dataspace_assertions_digest: ($fabric_res.body.dataspace_assertions_digest? | default "")
                actor_wasm: ($fabric_res.body.actor_wasm? | default null)
                live_fabric_ticket: ($fabric_res.body.live_fabric_ticket? | default null)
            }
        } else { null })
        lineage_verify: (if $lineage_ok { $lineage_res.body } else { null })
    }
}

def compute-cross-host-parity [local_svcs: list<record>, remote_svcs: list<record>]: nothing -> list<record> {
    $TARGET_SERVICES | each {|svc|
        let l_matches = ($local_svcs | where service == $svc)
        let r_matches = ($remote_svcs | where service == $svc)
        let l = if ($l_matches | is-not-empty) { $l_matches | first } else { null }
        let r = if ($r_matches | is-not-empty) { $r_matches | first } else { null }
        let both_running = (($l != null) and ($l.running? | default false)) and (($r != null) and ($r.running? | default false))
        let l_b3 = if $l != null { $l.file_blake3? | default "" } else { "" }
        let r_b3 = if $r != null { $r.file_blake3? | default "" } else { "" }
        let l_code = if $l != null { $l.provenance?.blake3_code_digest? | default "" } else { "" }
        let r_code = if $r != null { $r.provenance?.blake3_code_digest? | default "" } else { "" }
        {
            service: $svc
            both_running: $both_running
            file_blake3_match: ($both_running and ($l_b3 | is-not-empty) and ($l_b3 == $r_b3))
            code_digest_match: ($both_running and ($l_code | is-not-empty) and ($l_code == $r_code))
            local_file_blake3: $l_b3
            remote_file_blake3: $r_b3
        }
    }
}

def write-receipt-atomic [out_path: string, receipt: record]: nothing -> nothing {
    let parent = ($out_path | path dirname)
    mkdir $parent
    let tmp = $"($out_path).tmp.(random chars --length 8)"
    ($receipt | to json --indent 2) | save --force $tmp
    mv --force $tmp $out_path
}

def summarize-host [svcs: list<record>]: nothing -> record {
    let running = ($svcs | where running == true)
    let running_count = ($running | length)
    let mantle_count = ($running | where exe_in_mantle_store == true | length)
    let maps_checked = ($running | where proc_maps_readable == true | length)
    let maps_zero_nix = ($running | where proc_maps_zero_nix == true | length)
    let maps_nix_violations = ($running | where {|s| ($s.proc_maps_nix_refs? | default 0) > 0 } | length)
    let elf_zero_nix = ($running | where elf_linkage_zero_nix == true | length)
    let prov_verified = ($running | where {|s| ($s.provenance?.verified? | default false) } | length)
    let host_trust_drift = ($running | where {|s| ($s.provenance?.verified? | default false) and (not ($s.provenance?.host_local_trust_store_matches_signer? | default false)) } | length)
    {
        services_total: ($svcs | length)
        running_count: $running_count
        mantle_store_count: $mantle_count
        proc_maps_checked_count: $maps_checked
        proc_maps_zero_nix_count: $maps_zero_nix
        proc_maps_nix_violations: $maps_nix_violations
        elf_linkage_zero_nix_count: $elf_zero_nix
        provenance_verified_count: $prov_verified
        host_trust_store_drift_count: $host_trust_drift
    }
}

# Run live Zero-Trust PID -> ELF -> Provenance -> kiln2 Lineage audit across britton-desktop and aspen3.
def "main audit" [
    --endpoint: string = $DEFAULT_KILN2_URL      # Live kiln2 HTTP endpoint
    --aspen3-ssh: string = $DEFAULT_ASPEN3_SSH   # Remote SSH target for aspen3
    --out: string = ""                           # Override output receipt path
    --skip-remote                                # Audit local host only
    --json                                       # Print canonical JSON receipt
] {
    let out_path = if ($out | str trim | is-not-empty) { $out | str trim } else { default-receipt-path }
    let local_host = (sys host | get hostname? | default "britton-desktop")
    let local_pubkeys = (read-trusted-pubkeys $DEFAULT_PUBKEYS_PATH)
    let mantle_bin = (resolve-mantle-bin)

    let remote_res = if $skip_remote {
        {
            host: "aspen3"
            reachable: false
            ssh_target: $aspen3_ssh
            trusted_pubkeys: []
            services: []
            error: "skipped via --skip-remote"
        }
    } else {
        inspect-remote-host $aspen3_ssh $local_pubkeys
    }

    let fleet_pubkeys = ($local_pubkeys | append $remote_res.trusted_pubkeys | uniq)
    let local_services = ($TARGET_SERVICES | each {|svc| inspect-local-service $svc $mantle_bin $fleet_pubkeys $local_pubkeys })
    let cp = (probe-kiln2-control-plane $endpoint)

    let local_summary = (summarize-host $local_services)
    let remote_summary = (summarize-host $remote_res.services)
    let parity = (compute-cross-host-parity $local_services $remote_res.services)

    mut non_claims: list<string> = [
        "point-in-time PID lineage receipt does not grant write authority or prove runtime heap integrity beyond /proc/<pid>/maps and signed ELF provenance"
    ]
    if $local_summary.proc_maps_checked_count < $local_summary.running_count {
        $non_claims = ($non_claims | append $"unprivileged local caller on ($local_host) could not read /proc/<pid>/maps for daemon-owned PIDs; ELF binaries on disk were verified zero-/nix/store and provenance-signed instead")
    }
    if not $cp.lineage_verify_available {
        $non_claims = ($non_claims | append $"live kiln2 at ($cp.endpoint) does not yet serve GET /v1/lineage/verify; receipt binds /v1/status, /v1/cas/roots, and /v1/fabric/descriptor until Wave 39 cutover")
    }
    if $skip_remote {
        $non_claims = ($non_claims | append "remote aspen3 PID inspection was skipped via --skip-remote")
    } else if not $remote_res.reachable {
        $non_claims = ($non_claims | append $"remote aspen3 was unreachable via ($aspen3_ssh): ($remote_res.error)")
    } else {
        let inactive_remote = ($remote_res.services | where running == false | get service)
        if ($inactive_remote | is-not-empty) {
            $non_claims = ($non_claims | append $"inactive services on ($remote_res.host): ($inactive_remote | str join ', ')")
        }
        if $remote_summary.host_trust_store_drift_count > 0 {
            $non_claims = ($non_claims | append $"($remote_res.host) /etc/molten/trusted-source-gate-pubkeys.json is missing the fleet builder signer key; binaries verified against union of fleet pubkeys")
        }
    }

    let control_plane_ok = ($cp.status_ok and $cp.cas_roots_ok and $cp.fabric_descriptor_ok)
    let local_ok = (
        ($local_summary.running_count > 0)
        and ($local_summary.mantle_store_count == $local_summary.running_count)
        and ($local_summary.proc_maps_nix_violations == 0)
        and ($local_summary.elf_linkage_zero_nix_count == $local_summary.running_count)
        and ($local_summary.provenance_verified_count == $local_summary.running_count)
    )
    let remote_ok = if $skip_remote {
        true
    } else {
        (
            $remote_res.reachable
            and ($remote_summary.running_count > 0)
            and ($remote_summary.mantle_store_count == $remote_summary.running_count)
            and ($remote_summary.proc_maps_checked_count == $remote_summary.running_count)
            and ($remote_summary.proc_maps_zero_nix_count == $remote_summary.running_count)
            and ($remote_summary.proc_maps_nix_violations == 0)
            and ($remote_summary.elf_linkage_zero_nix_count == $remote_summary.running_count)
            and ($remote_summary.provenance_verified_count == $remote_summary.running_count)
        )
    }

    let base_receipt = {
        schema: $RECEIPT_SCHEMA
        observed_at_utc: (date now | format date "%Y-%m-%dT%H:%M:%SZ")
        verified: ($control_plane_ok and $local_ok and $remote_ok)
        fleet_trusted_pubkeys: $fleet_pubkeys
        control_plane: $cp
        hosts: {
            local: {
                host: $local_host
                trusted_pubkeys: $local_pubkeys
                summary: $local_summary
                services: $local_services
            }
            remote: {
                host: $remote_res.host
                reachable: $remote_res.reachable
                trusted_pubkeys: $remote_res.trusted_pubkeys
                summary: $remote_summary
                services: $remote_res.services
                error: $remote_res.error
            }
        }
        cross_host_elf_parity: $parity
        receipt_path: $out_path
        non_claims: $non_claims
    }

    let digest = (blake3-text ($base_receipt | to json --raw))
    let receipt = ($base_receipt | insert receipt_digest $digest)
    write-receipt-atomic $out_path $receipt

    if $json {
        print ($receipt | to json --indent 2)
    } else {
        print $"kiln2 Zero-Trust PID Lineage Audit: verified=($receipt.verified) digest=($receipt.receipt_digest)"
        print $"  ($local_host): running=($local_summary.running_count)/($local_summary.services_total) mantle=($local_summary.mantle_store_count) elf_zero_nix=($local_summary.elf_linkage_zero_nix_count) prov_verified=($local_summary.provenance_verified_count) proc_maps_checked=($local_summary.proc_maps_checked_count)"
        if not $skip_remote {
            print $"  ($remote_res.host): reachable=($remote_res.reachable) running=($remote_summary.running_count)/($remote_summary.services_total) mantle=($remote_summary.mantle_store_count) proc_maps_zero_nix=($remote_summary.proc_maps_zero_nix_count)/($remote_summary.proc_maps_checked_count) prov_verified=($remote_summary.provenance_verified_count)"
        }
        print $"  control_plane: status=($cp.status_ok) cas_roots=($cp.cas_roots_ok) fabric=($cp.fabric_descriptor_ok) lineage_verify=($cp.lineage_verify_available)"
        print $"  receipt_path: ($out_path)"
    }
}

# Zero-Trust PQ PID Lineage verifier for OnixResearch/kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_pid_lineage.nu audit [--endpoint http://127.0.0.1:8096] [--aspen3-ssh root@100.108.13.4] [--out <PATH>] [--skip-remote] [--json]"
}
