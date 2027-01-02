#!/usr/bin/env nu
# Cross-Host Shared Rust Cache Audit (`kiln2_rust_cache_audit.nu`).
#
# Wave 43 Pillar #2 (strictly read-only):
#   - `status [--json] [--last 30] [--aspen3-ssh aspen3]`:
#       Inspects `britton-desktop` (local) and `aspen3` (read-only SSH):
#         * `mantle-rust-cache.service` active state, effective `--policy`, `InaccessiblePaths`, `LoadCredential`
#         * `mantle-cas-http.service` active state, listening TCP binds (`ss -tln`), `--bind` / `--iroh-bind` / `--peers`
#         * `/etc/mantle/rust-cache-policy.json` (and active policy path) `result_sources[].endpoint` vs listening binds
#         * `InaccessiblePaths` vs `publication.signing_key_path`
#         * Recent receipt disposition counts from `/var/lib/kiln-mantle/rust-cache-receipts`
#       Emits `kiln2.rust-cache-audit.v1` JSON with exact actionable blockers for cross-host `shared-hit`.
#   - `receipts [--last 30] [--json] [--aspen3-ssh aspen3]`:
#       Summarizes recent receipt dispositions and top reason codes on both hosts.

const AUDIT_SCHEMA = "kiln2.rust-cache-audit.v1"
const DEFAULT_POLICY_PATH = "/etc/mantle/rust-cache-policy.json"
const DEFAULT_RECEIPT_DIR = "/var/lib/kiln-mantle/rust-cache-receipts"
const DEFAULT_ASPEN3_SSH = "aspen3"
const NON_CLAIMS = [
    "strictly read-only audit; mutates zero systemd units, policies, keys, or cache entries"
    "receipt disposition counts reflect the sampled recent receipt window, not unbounded historical totals"
    "reachable listening socket checks do not prove remote peer signature acceptance until a live cross-host shared-hit receipt is observed"
]

def run-cmd [ssh_target: string, argv: list<string>]: nothing -> record {
    let res = (try {
        if ($ssh_target | is-empty) {
            let bin = ($argv | first)
            let args = ($argv | skip 1)
            ^$bin ...$args | complete
        } else {
            ^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target ...$argv | complete
        }
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg | default "command failed") }
    })
    {
        ok: ($res.exit_code == 0)
        exit_code: $res.exit_code
        stdout: ($res.stdout | default "" | str trim)
        stderr: ($res.stderr | default "" | str trim)
    }
}

def parse-unit-fields [unit_text: string]: nothing -> record {
    let lines = ($unit_text | lines)
    let inaccessible = ($lines
        | where {|l| $l | str starts-with "InaccessiblePaths=" }
        | each {|l| $l | str replace "InaccessiblePaths=" "" | str trim }
        | where {|p| not ($p | is-empty) }
    )
    let credentials = ($lines
        | where {|l| $l | str starts-with "LoadCredential=" }
        | each {|l| $l | str replace "LoadCredential=" "" | str trim }
        | where {|p| not ($p | is-empty) }
    )
    let exec_starts = ($lines
        | where {|l| $l | str starts-with "ExecStart=" }
        | each {|l| $l | str replace "ExecStart=" "" | str trim }
        | where {|p| not ($p | is-empty) }
    )
    let effective_exec = (if ($exec_starts | is-empty) { "" } else { $exec_starts | last })
    let tokens = ($effective_exec | split row " " | where {|t| not ($t | is-empty) })
    let policy_idx = ($tokens | enumerate | where {|it| $it.item == "--policy" } | get -o 0.index)
    let policy_path = (if $policy_idx != null and (($policy_idx + 1) < ($tokens | length)) {
        $tokens | get ($policy_idx + 1)
    } else { "" })
    let bind_idx = ($tokens | enumerate | where {|it| $it.item == "--bind" } | get -o 0.index)
    let cas_bind_arg = (if $bind_idx != null and (($bind_idx + 1) < ($tokens | length)) {
        $tokens | get ($bind_idx + 1)
    } else { "" })
    let iroh_idx = ($tokens | enumerate | where {|it| $it.item == "--iroh-bind" } | get -o 0.index)
    let iroh_bind_arg = (if $iroh_idx != null and (($iroh_idx + 1) < ($tokens | length)) {
        $tokens | get ($iroh_idx + 1)
    } else { "" })
    let peers_idx = ($tokens | enumerate | where {|it| $it.item == "--peers" } | get -o 0.index)
    let peers_arg = (if $peers_idx != null and (($peers_idx + 1) < ($tokens | length)) {
        $tokens | get ($peers_idx + 1)
    } else { "" })
    {
        effective_exec: $effective_exec
        policy_path: $policy_path
        inaccessible_paths: $inaccessible
        load_credentials: $credentials
        cas_bind_arg: $cas_bind_arg
        iroh_bind_arg: $iroh_bind_arg
        peers_arg: $peers_arg
    }
}

def parse-listening-778x [ss_out: string]: nothing -> list<string> {
    $ss_out
    | lines
    | where {|l| ($l | str contains "LISTEN") and (($l | str contains ":7780") or ($l | str contains ":7781")) }
    | each {|l|
        let cols = ($l | split row -r '\s+' | where {|c| not ($c | is-empty) })
        if ($cols | length) >= 4 { $cols | get 3 } else { "" }
    }
    | where {|a| not ($a | is-empty) }
    | uniq
}

def endpoint-hostport [ep: string]: nothing -> string {
    $ep
    | str replace -r '^https?://' ''
    | split row '/'
    | first
    | str trim
}

def bind-matches-endpoint [listening: list<string>, ep: string]: nothing -> bool {
    let target = (endpoint-hostport $ep)
    if ($target | is-empty) { return false }
    let port = (if ($target | str contains ":") { $target | split row ":" | last } else { "" })
    $listening | any {|addr|
        ($addr == $target) or ($addr == $"0.0.0.0:($port)") or ($addr == $"[::]:($port)") or ($addr == $"*:($port)")
    }
}

def path-blocked-by-inaccessible [inaccessible: list<string>, target_path: string]: nothing -> list<string> {
    if ($target_path | is-empty) { return [] }
    $inaccessible | where {|prefix|
        let clean = ($prefix | str trim --left --char '-' | str trim --right --char '/')
        if ($clean | is-empty) {
            false
        } else {
            ($target_path == $clean) or ($target_path | str starts-with $"($clean)/")
        }
    }
}

def read-text-local [path: string]: nothing -> record {
    try {
        {
            ok: true
            exit_code: 0
            stdout: (open --raw $path | str trim)
            stderr: ""
        }
    } catch {|e|
        {
            ok: false
            exit_code: 1
            stdout: ""
            stderr: ($e.msg? | default "read failed")
        }
    }
}

def empty-receipt-counts []: nothing -> record {
    {
        "local-hit": 0
        "shared-hit": 0
        "compiled": 0
        "compiled-shared-publish-degraded": 0
        "bypass": 0
        "other": 0
    }
}

def tally-receipts-local [receipt_dir: string, last_n: int]: nothing -> record {
    if not ($receipt_dir | path exists) {
        return {
            ok: false
            receipt_dir: $receipt_dir
            sampled: 0
            counts: (empty-receipt-counts)
            top_reasons: []
            error: "receipt directory missing"
        }
    }
    let files = (try {
        ls -f $receipt_dir
        | where {|it| $it.type == "file" and ($it.name | str ends-with ".json") }
        | sort-by modified --reverse
        | first $last_n
    } catch { [] })

    let docs = (
        $files
        | each {|f| try { open $f.name } catch { null } }
        | where {|d| $d != null }
    )
    let disps = ($docs | each {|d| $d | get -o disposition | default "other" | into string })
    let reason_list = (
        $docs
        | each {|d| $d | get -o reason_codes | default [] }
        | flatten
        | each {|r| $r | into string }
    )

    let c_local = ($disps | where {|x| $x == "local-hit" } | length)
    let c_shared = ($disps | where {|x| $x == "shared-hit" } | length)
    let c_compiled = ($disps | where {|x| $x == "compiled" } | length)
    let c_degraded = ($disps | where {|x| $x == "compiled-shared-publish-degraded" } | length)
    let c_bypass = ($disps | where {|x| $x == "bypass" } | length)
    let c_other = (($disps | length) - $c_local - $c_shared - $c_compiled - $c_degraded - $c_bypass)

    let top_reasons = (if ($reason_list | is-empty) {
        []
    } else {
        $reason_list
        | uniq --count
        | sort-by count --reverse
        | first 8
        | each {|it| { reason: $it.value, count: $it.count } }
    })

    {
        ok: true
        receipt_dir: $receipt_dir
        sampled: ($files | length)
        counts: {
            "local-hit": $c_local
            "shared-hit": $c_shared
            "compiled": $c_compiled
            "compiled-shared-publish-degraded": $c_degraded
            "bypass": $c_bypass
            "other": $c_other
        }
        top_reasons: $top_reasons
    }
}

def tally-receipts-ssh [ssh_target: string, receipt_dir: string, last_n: int]: nothing -> record {
    let nu_expr = $"let d = '($receipt_dir)'
if not \($d | path exists\) {
  {ok: false, receipt_dir: $d, sampled: 0, counts: {'local-hit': 0, 'shared-hit': 0, 'compiled': 0, 'compiled-shared-publish-degraded': 0, 'bypass': 0, 'other': 0}, top_reasons: [], error: 'receipt directory missing'} | to json -r | print
} else {
  let files = \(ls -f $d | where {|it| $it.type == 'file' and \($it.name | str ends-with '.json'\) } | sort-by modified --reverse | first ($last_n)\)
  let docs = \($files | each {|f| try { open $f.name } catch { null } } | where {|x| $x != null }\)
  let disps = \($docs | each {|x| $x | get -o disposition | default 'other' | into string }\)
  let reasons = \($docs | each {|x| $x | get -o reason_codes | default [] } | flatten | each {|r| $r | into string }\)
  let c_local = \($disps | where {|x| $x == 'local-hit'} | length\)
  let c_shared = \($disps | where {|x| $x == 'shared-hit'} | length\)
  let c_compiled = \($disps | where {|x| $x == 'compiled'} | length\)
  let c_degraded = \($disps | where {|x| $x == 'compiled-shared-publish-degraded'} | length\)
  let c_bypass = \($disps | where {|x| $x == 'bypass'} | length\)
  let c_other = \(\($disps | length\) - $c_local - $c_shared - $c_compiled - $c_degraded - $c_bypass\)
  let top_r = \(if \($reasons | is-empty\) { [] } else { $reasons | uniq --count | sort-by count --reverse | first 8 | each {|it| {reason: $it.value, count: $it.count} } }\)
  {ok: true, receipt_dir: $d, sampled: \($docs | length\), counts: {'local-hit': $c_local, 'shared-hit': $c_shared, 'compiled': $c_compiled, 'compiled-shared-publish-degraded': $c_degraded, 'bypass': $c_bypass, 'other': $c_other}, top_reasons: $top_r} | to json -r | print
}
"
    let raw = (try {
        $nu_expr | ^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target "nu --no-config-file /dev/stdin" | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg | default "ssh receipt probe failed") }
    })
    let res = {
        ok: ($raw.exit_code == 0)
        stdout: ($raw.stdout | default "" | str trim)
        stderr: ($raw.stderr | default "" | str trim)
    }
    if not $res.ok or ($res.stdout | is-empty) {
        return {
            ok: false
            receipt_dir: $receipt_dir
            sampled: 0
            counts: (empty-receipt-counts)
            top_reasons: []
            error: (if ($res.stderr | is-empty) { "ssh receipt probe failed" } else { $res.stderr })
        }
    }
    try {
        $res.stdout | from json
    } catch {|e|
        {
            ok: false
            receipt_dir: $receipt_dir
            sampled: 0
            counts: (empty-receipt-counts)
            top_reasons: []
            error: $"invalid remote receipt json: ($e.msg)"
        }
    }
}

def collect-host-raw-local [last_n: int]: nothing -> record {
    let probes = ([
        "rc_active"
        "cas_active"
        "rc_cat"
        "cas_cat"
        "ss_res"
        "etc_pol_res"
        "receipts"
    ] | par-each --threads 7 {|key|
        let val = if $key == "rc_active" {
            run-cmd "" ["systemctl" "is-active" "mantle-rust-cache.service"]
        } else if $key == "cas_active" {
            run-cmd "" ["systemctl" "is-active" "mantle-cas-http.service"]
        } else if $key == "rc_cat" {
            run-cmd "" ["systemctl" "cat" "mantle-rust-cache.service"]
        } else if $key == "cas_cat" {
            run-cmd "" ["systemctl" "cat" "mantle-cas-http.service"]
        } else if $key == "ss_res" {
            run-cmd "" ["ss" "-tln"]
        } else if $key == "etc_pol_res" {
            read-text-local $DEFAULT_POLICY_PATH
        } else {
            tally-receipts-local $DEFAULT_RECEIPT_DIR $last_n
        }
        { key: $key, val: $val }
    })
    let by_key = ($probes | reduce -f {} {|it, acc| $acc | upsert $it.key $it.val })
    let rc_unit = (parse-unit-fields $by_key.rc_cat.stdout)
    let active_policy_path = (if ($rc_unit.policy_path | is-empty) { $DEFAULT_POLICY_PATH } else { $rc_unit.policy_path })
    let active_pol_res = (if $active_policy_path == $DEFAULT_POLICY_PATH {
        $by_key.etc_pol_res
    } else {
        read-text-local $active_policy_path
    })
    {
        reachable: ($by_key.rc_active.exit_code != 255 and $by_key.rc_active.exit_code != 127)
        rc_active: $by_key.rc_active
        cas_active: $by_key.cas_active
        rc_cat: $by_key.rc_cat
        cas_cat: $by_key.cas_cat
        ss_res: $by_key.ss_res
        etc_pol_res: $by_key.etc_pol_res
        active_pol_res: $active_pol_res
        receipts: $by_key.receipts
    }
}

def collect-host-raw-ssh [ssh_target: string, last_n: int]: nothing -> record {
    let remote_script = $"def run_one [argv: list<string>] {
  let res = \(try {
    let bin = \($argv | first\)
    let args = \($argv | skip 1\)
    ^$bin ...$args | complete
  } catch {|e|
    { exit_code: 127, stdout: '', stderr: \($e.msg | default 'command failed'\) }
  }\)
  { ok: \($res.exit_code == 0\), exit_code: $res.exit_code, stdout: \($res.stdout | default '' | str trim\), stderr: \($res.stderr | default '' | str trim\) }
}
def read_text [p: string] {
  try {
    { ok: true, exit_code: 0, stdout: \(open --raw $p | str trim\), stderr: '' }
  } catch {|e|
    { ok: false, exit_code: 1, stdout: '', stderr: \($e.msg? | default 'read failed'\) }
  }
}
let default_pol = '($DEFAULT_POLICY_PATH)'
let receipt_dir = '($DEFAULT_RECEIPT_DIR)'
let probes = \(['rc_active' 'cas_active' 'rc_cat' 'cas_cat' 'ss_res' 'etc_pol_res' 'receipts'] | par-each --threads 7 {|key|
  let val = if $key == 'rc_active' {
    run_one ['systemctl' 'is-active' 'mantle-rust-cache.service']
  } else if $key == 'cas_active' {
    run_one ['systemctl' 'is-active' 'mantle-cas-http.service']
  } else if $key == 'rc_cat' {
    run_one ['systemctl' 'cat' 'mantle-rust-cache.service']
  } else if $key == 'cas_cat' {
    run_one ['systemctl' 'cat' 'mantle-cas-http.service']
  } else if $key == 'ss_res' {
    run_one ['ss' '-tln']
  } else if $key == 'etc_pol_res' {
    read_text $default_pol
  } else {
    if not \($receipt_dir | path exists\) {
      { ok: false, receipt_dir: $receipt_dir, sampled: 0, counts: {'local-hit': 0, 'shared-hit': 0, 'compiled': 0, 'compiled-shared-publish-degraded': 0, 'bypass': 0, 'other': 0}, top_reasons: [], error: 'receipt directory missing' }
    } else {
      let files = \(try { ls -f $receipt_dir | where {|it| $it.type == 'file' and \($it.name | str ends-with '.json'\) } | sort-by modified --reverse | first ($last_n) } catch { [] }\)
      let docs = \($files | each {|f| try { open $f.name } catch { null } } | where {|x| $x != null }\)
      let disps = \($docs | each {|x| $x | get -o disposition | default 'other' | into string }\)
      let reasons = \($docs | each {|x| $x | get -o reason_codes | default [] } | flatten | each {|r| $r | into string }\)
      let c_local = \($disps | where {|x| $x == 'local-hit'} | length\)
      let c_shared = \($disps | where {|x| $x == 'shared-hit'} | length\)
      let c_compiled = \($disps | where {|x| $x == 'compiled'} | length\)
      let c_degraded = \($disps | where {|x| $x == 'compiled-shared-publish-degraded'} | length\)
      let c_bypass = \($disps | where {|x| $x == 'bypass'} | length\)
      let c_other = \(\($disps | length\) - $c_local - $c_shared - $c_compiled - $c_degraded - $c_bypass\)
      let top_r = \(if \($reasons | is-empty\) { [] } else { $reasons | uniq --count | sort-by count --reverse | first 8 | each {|it| {reason: $it.value, count: $it.count} } }\)
      { ok: true, receipt_dir: $receipt_dir, sampled: \($docs | length\), counts: {'local-hit': $c_local, 'shared-hit': $c_shared, 'compiled': $c_compiled, 'compiled-shared-publish-degraded': $c_degraded, 'bypass': $c_bypass, 'other': $c_other}, top_reasons: $top_r }
    }
  }
  { key: $key, val: $val }
}\)
let by_key = \($probes | reduce -f {} {|it, acc| $acc | upsert $it.key $it.val }\)
let exec_starts = \($by_key.rc_cat.stdout | lines | where {|l| $l | str starts-with 'ExecStart=' } | each {|l| $l | str replace 'ExecStart=' '' | str trim } | where {|p| not \($p | is-empty\) }\)
let eff_exec = \(if \($exec_starts | is-empty\) { '' } else { $exec_starts | last }\)
let toks = \($eff_exec | split row ' ' | where {|t| not \($t | is-empty\) }\)
let pidx = \($toks | enumerate | where {|it| $it.item == '--policy' } | get -o 0.index\)
let active_path = \(if $pidx != null and \(\($pidx + 1\) < \($toks | length\)\) { $toks | get \($pidx + 1\) } else { $default_pol }\)
let active_pol_res = \(if $active_path == $default_pol { $by_key.etc_pol_res } else { read_text $active_path }\)
{
  rc_active: $by_key.rc_active
  cas_active: $by_key.cas_active
  rc_cat: $by_key.rc_cat
  cas_cat: $by_key.cas_cat
  ss_res: $by_key.ss_res
  etc_pol_res: $by_key.etc_pol_res
  active_pol_res: $active_pol_res
  receipts: $by_key.receipts
} | to json -r | print
"
    let raw = (try {
        $remote_script | ^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target "nu --no-config-file /dev/stdin" | complete
    } catch {|e|
        { exit_code: 127, stdout: "", stderr: ($e.msg? | default "ssh batch probe failed") }
    })
    let empty_cmd = { ok: false, exit_code: $raw.exit_code, stdout: "", stderr: ($raw.stderr? | default "" | str trim) }
    let parsed = if $raw.exit_code == 0 and (($raw.stdout? | default "" | str trim) | is-not-empty) {
        try { $raw.stdout | str trim | from json } catch { null }
    } else {
        null
    }
    if $parsed == null {
        return {
            reachable: false
            rc_active: $empty_cmd
            cas_active: $empty_cmd
            rc_cat: $empty_cmd
            cas_cat: $empty_cmd
            ss_res: $empty_cmd
            etc_pol_res: $empty_cmd
            active_pol_res: $empty_cmd
            receipts: {
                ok: false
                receipt_dir: $DEFAULT_RECEIPT_DIR
                sampled: 0
                counts: (empty-receipt-counts)
                top_reasons: []
                error: (if ($empty_cmd.stderr | is-empty) { "ssh batch probe failed" } else { $empty_cmd.stderr })
            }
        }
    }
    let rc_active = $parsed.rc_active
    {
        reachable: ($rc_active.exit_code != 255 and $rc_active.exit_code != 127)
        rc_active: $rc_active
        cas_active: $parsed.cas_active
        rc_cat: $parsed.rc_cat
        cas_cat: $parsed.cas_cat
        ss_res: $parsed.ss_res
        etc_pol_res: $parsed.etc_pol_res
        active_pol_res: $parsed.active_pol_res
        receipts: $parsed.receipts
    }
}

def audit-host [host_label: string, ssh_target: string, last_n: int]: nothing -> record {
    let raw = (if ($ssh_target | is-empty) {
        collect-host-raw-local $last_n
    } else {
        collect-host-raw-ssh $ssh_target $last_n
    })
    let reachable = $raw.reachable
    let rc_active = $raw.rc_active
    let cas_active = $raw.cas_active
    let rc_cat = $raw.rc_cat
    let cas_cat = $raw.cas_cat
    let ss_res = $raw.ss_res
    let etc_pol_res = $raw.etc_pol_res
    let active_pol_res = $raw.active_pol_res
    let receipts = $raw.receipts

    let rc_unit = (parse-unit-fields $rc_cat.stdout)
    let cas_unit = (parse-unit-fields $cas_cat.stdout)
    let listening_binds = (parse-listening-778x $ss_res.stdout)

    let active_policy_path = (if ($rc_unit.policy_path | is-empty) { $DEFAULT_POLICY_PATH } else { $rc_unit.policy_path })

    let policy = (try {
        if not ($active_pol_res.stdout | is-empty) {
            $active_pol_res.stdout | from json
        } else if not ($etc_pol_res.stdout | is-empty) {
            $etc_pol_res.stdout | from json
        } else { null }
    } catch { null })

    let result_sources = (if $policy != null {
        $policy | get -o result_sources | default []
    } else { [] })
    let endpoints = ($result_sources | each {|s| $s | get -o endpoint | default "" | into string } | where {|e| not ($e | is-empty) })
    let signing_key_path = (if $policy != null {
        $policy | get -o publication.signing_key_path | default "" | into string
    } else { "" })
    let pub_enabled = (if $policy != null {
        $policy | get -o publication.enabled | default false
    } else { false })
    let shared_reads = (if $policy != null {
        $policy | get -o shared_reads_enabled | default false
    } else { false })
    let shared_writes = (if $policy != null {
        $policy | get -o shared_writes_enabled | default false
    } else { false })
    let cache_mode = (if $policy != null {
        $policy | get -o cache_mode | default "" | into string
    } else { "" })
    let signer_name = (if $policy != null {
        $policy | get -o publication.signer_name | default "" | into string
    } else { "" })

    let endpoint_checks = ($endpoints | each {|ep|
        {
            endpoint: $ep
            host_port: (endpoint-hostport $ep)
            listening_match: (bind-matches-endpoint $listening_binds $ep)
        }
    })
    let blocked_inaccessible = (path-blocked-by-inaccessible $rc_unit.inaccessible_paths $signing_key_path)

    mut blockers = []
    if not $reachable {
        $blockers = ($blockers | append {
            host: $host_label
            code: "host_unreachable"
            severity: "critical"
            detail: $"Unable to inspect ($host_label) over read-only SSH"
            remediation: $"Verify SSH connectivity to ($host_label) and re-run audit"
        })
    } else {
        if $rc_active.stdout != "active" {
            $blockers = ($blockers | append {
                host: $host_label
                code: "rust_cache_service_inactive"
                severity: "critical"
                detail: $"mantle-rust-cache.service state is '($rc_active.stdout)'"
                remediation: $"Start/repair mantle-rust-cache.service on ($host_label)"
            })
        }
        if $cas_active.stdout != "active" {
            $blockers = ($blockers | append {
                host: $host_label
                code: "cas_http_service_inactive"
                severity: "critical"
                detail: $"mantle-cas-http.service state is '($cas_active.stdout)'"
                remediation: $"Start/repair mantle-cas-http.service on ($host_label)"
            })
        }
        for chk in $endpoint_checks {
            if not $chk.listening_match {
                let binds_str = ($listening_binds | str join ", ")
                $blockers = ($blockers | append {
                    host: $host_label
                    code: "cas_bind_endpoint_mismatch"
                    severity: "critical"
                    detail: $"Policy result_sources endpoint '($chk.endpoint)' [target=($chk.host_port)] does not match any active mantle-cas-http listening socket [($binds_str)]"
                    remediation: $"Align mantle-cas-http --bind and ($active_policy_path) result_sources[].endpoint so the local daemon reaches CAS HTTP directly"
                })
            }
        }
        if ($blocked_inaccessible | is-not-empty) {
            let blocked_str = ($blocked_inaccessible | str join ", ")
            $blockers = ($blockers | append {
                host: $host_label
                code: "signing_key_blocked_by_inaccessible_paths"
                severity: "critical"
                detail: $"mantle-rust-cache.service InaccessiblePaths [($blocked_str)] blocks publication.signing_key_path '($signing_key_path)'"
                remediation: $"Point publication.signing_key_path to systemd LoadCredential path or narrow InaccessiblePaths so ($host_label) can sign shared cache publications"
            })
        }
        if ($cas_unit.iroh_bind_arg | is-empty) or ($cas_unit.peers_arg | is-empty) {
            $blockers = ($blockers | append {
                host: $host_label
                code: "cas_missing_iroh_peer_mesh"
                severity: "high"
                detail: $"mantle-cas-http.service on ($host_label) lacks cross-host --iroh-bind/--peers mesh flags [bind='($cas_unit.cas_bind_arg)', iroh_bind='($cas_unit.iroh_bind_arg)', peers='($cas_unit.peers_arg)']"
                remediation: $"Configure mantle-cas-http.service on ($host_label) with --iroh-bind and --peers so CAS objects replicate between britton-desktop and aspen3"
            })
        }
        if (($receipts.counts | get -o "compiled-shared-publish-degraded" | default 0) > 0) {
            $blockers = ($blockers | append {
                host: $host_label
                code: "shared_publish_degraded_receipts"
                severity: "high"
                detail: $"Observed ($receipts.counts.compiled-shared-publish-degraded) compiled-shared-publish-degraded receipts in last ($receipts.sampled) samples"
                remediation: $"Resolve signing key accessibility and CAS HTTP reachability on ($host_label), then verify shared-hit receipts"
            })
        }
    }

    {
        host: $host_label
        transport: (if ($ssh_target | is-empty) { "local" } else { "ssh-readonly" })
        reachable: $reachable
        services: {
            mantle_rust_cache: {
                active_state: $rc_active.stdout
                effective_policy_path: $active_policy_path
                etc_policy_present: $etc_pol_res.ok
                inaccessible_paths: $rc_unit.inaccessible_paths
                load_credentials: $rc_unit.load_credentials
            }
            mantle_cas_http: {
                active_state: $cas_active.stdout
                bind_arg: $cas_unit.cas_bind_arg
                iroh_bind_arg: $cas_unit.iroh_bind_arg
                peers_arg: $cas_unit.peers_arg
                listening_binds: $listening_binds
            }
        }
        policy: {
            path: $active_policy_path
            cache_mode: $cache_mode
            shared_reads_enabled: $shared_reads
            shared_writes_enabled: $shared_writes
            publication_enabled: $pub_enabled
            signer_name: $signer_name
            signing_key_path: $signing_key_path
            signing_key_blocked_by_inaccessible: ($blocked_inaccessible | is-not-empty)
            blocked_inaccessible_paths: $blocked_inaccessible
            result_source_checks: $endpoint_checks
        }
        receipts: $receipts
        blockers: $blockers
    }
}

def build-audit-report [last_n: int, aspen3_ssh: string]: nothing -> record {
    let hosts = ([
        { host_label: "britton-desktop", ssh_target: "" }
        { host_label: "aspen3", ssh_target: $aspen3_ssh }
    ] | par-each --threads 2 --keep-order {|h|
        audit-host $h.host_label $h.ssh_target $last_n
    })
    let all_blockers = ($hosts | each {|h| $h.blockers } | flatten)
    let total_shared_hits = ($hosts | each {|h| $h.receipts.counts."shared-hit" } | math sum)
    {
        schema: $AUDIT_SCHEMA
        checked_at: (date now | format date "%Y-%m-%dT%H:%M:%SZ")
        read_only: true
        nix_invocations: 0
        receipt_window: $last_n
        cross_host_shared_hit_ready: (($all_blockers | is-empty) and ($total_shared_hits > 0))
        blocker_count: ($all_blockers | length)
        blockers: $all_blockers
        hosts: $hosts
        non_claims: $NON_CLAIMS
    }
}

# Cross-host shared Rust cache audit (`status`, `receipts`)
def main [] {
    print "Usage: kiln2_rust_cache_audit.nu <status|receipts> [--last 30] [--json] [--aspen3-ssh aspen3]"
}

# Inspect britton-desktop and aspen3 mantle-rust-cache + mantle-cas-http + policy + receipt health
def "main status" [
    --json                     # Emit kiln2.rust-cache-audit.v1 JSON
    --last: int = 30           # Number of most-recent receipts to sample per host
    --aspen3-ssh: string = $DEFAULT_ASPEN3_SSH  # Read-only SSH target for aspen3
] {
    let report = (build-audit-report $last $aspen3_ssh)
    if $json {
        $report | to json
    } else {
        print $"schema: ($report.schema) | blockers: ($report.blocker_count) | shared_hit_ready: ($report.cross_host_shared_hit_ready) | nix_invocations: ($report.nix_invocations)"
        for h in $report.hosts {
            let c = $h.receipts.counts
            print $"  [($h.host)] rust-cache=($h.services.mantle_rust_cache.active_state) cas-http=($h.services.mantle_cas_http.active_state) binds=($h.services.mantle_cas_http.listening_binds | str join ',') sampled=($h.receipts.sampled) local-hit=($c.local-hit) shared-hit=($c.shared-hit) compiled=($c.compiled) degraded=($c.compiled-shared-publish-degraded) bypass=($c.bypass)"
        }
        for b in $report.blockers {
            print $"  BLOCKER [($b.severity)] ($b.host)/($b.code): ($b.detail)"
            print $"    -> ($b.remediation)"
        }
    }
}

# Inspect recent rust-cache receipt disposition counts on britton-desktop and aspen3
def "main receipts" [
    --last: int = 30           # Number of most-recent receipts to sample per host
    --json                     # Emit kiln2.rust-cache-audit.v1 JSON
    --aspen3-ssh: string = $DEFAULT_ASPEN3_SSH  # Read-only SSH target for aspen3
] {
    let hosts = ([
        { host: "britton-desktop", ssh: "" }
        { host: "aspen3", ssh: $aspen3_ssh }
    ] | par-each --threads 2 --keep-order {|h|
        let r = if ($h.ssh | is-empty) {
            tally-receipts-local $DEFAULT_RECEIPT_DIR $last
        } else {
            tally-receipts-ssh $h.ssh $DEFAULT_RECEIPT_DIR $last
        }
        { host: $h.host, receipts: $r }
    })
    let out = {
        schema: $AUDIT_SCHEMA
        mode: "receipts"
        checked_at: (date now | format date "%Y-%m-%dT%H:%M:%SZ")
        read_only: true
        nix_invocations: 0
        receipt_window: $last
        hosts: $hosts
        non_claims: $NON_CLAIMS
    }
    if $json {
        $out | to json
    } else {
        print $"schema: ($out.schema) | mode: receipts | window: ($last)"
        for h in $out.hosts {
            let c = $h.receipts.counts
            print $"  [($h.host)] sampled=($h.receipts.sampled) local-hit=($c.local-hit) shared-hit=($c.shared-hit) compiled=($c.compiled) degraded=($c.compiled-shared-publish-degraded) bypass=($c.bypass) other=($c.other)"
        }
    }
}
