#!/usr/bin/env nu
# Pre-Activation Host & Systemd Contract Gate (`kiln2_host_preflight.nu`).
#
# Wave 43 Pillar #1 + Wave 44 Fail-Closed Hardening:
#   - `check [--units "..."] [--fail-on-blocker] [--advisory|--allow-blockers] [--json]`:
#       Statically inspects live systemd units, `/etc/passwd`, `/etc/group`,
#       `ExecStart=` binaries (existence, executable bit, zero `/nix/store/` for
#       Mantle services, `mantle elf verify-provenance` for `/mantle/store/*`),
#       `mantle-rust-cache.service` `InaccessiblePaths=` vs
#       `/etc/mantle/rust-cache-policy.json` `publication.signing_key_path`, and
#       `result_sources[].endpoint` host:port vs live listening sockets (`ss -tln`).
#       Emits deterministic `kiln2.host-preflight.v1` JSON with BLAKE3 `receipt_digest`.
#       Fail-closed by default: exits 1 whenever `blocker_count > 0` (`ok == false`)
#       unless `--advisory` / `--allow-blockers` is explicitly passed.
#   - `self-test [--json]`:
#       Runs pure negative-deny checks over synthetic unit/policy/socket specs proving
#       `MISSING_USER_217`, `MASKED_SIGNING_KEY_PATH`, `CAS_ENDPOINT_BIND_MISMATCH`,
#       and fail-closed default enforcement (`NIX_STORE_EXEC_PATH`) are rejected with
#       `ok: false` and specific codes.

const PREFLIGHT_SCHEMA = "kiln2.host-preflight.v1"
const SELF_TEST_SCHEMA = "kiln2.host-preflight-self-test.v1"
const DEFAULT_UNITS = "kiln2.service,molten.service,molten-fabric.service,aspen-vault.service,aspen-compute-agent.service,mantle-rust-cache.service,mantle-cas-http.service"
const DEFAULT_PUBKEYS_PATH = "/etc/molten/trusted-source-gate-pubkeys.json"
const DEFAULT_RUST_CACHE_POLICY_PATH = "/etc/mantle/rust-cache-policy.json"
const NON_CLAIMS = [
    "static-preflight-not-runtime-liveness-proof"
    "local-host-inspection-only-not-remote-fleet-attestation"
    "zero-nix-invocations"
]

# ============================================================================
# Pure Core (Functional Core — deterministic, I/O-free)
# ============================================================================

def compute-blake3 [text: string]: nothing -> string {
    let res = ($text | ^b3sum --no-names | complete)
    if $res.exit_code == 0 {
        $res.stdout | str trim
    } else {
        ""
    }
}

def parse-passwd-content [raw: string]: nothing -> record<names: list<string>, uids: list<string>> {
    mut names = []
    mut uids = []
    for line in ($raw | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | is-empty) or ($trimmed | str starts-with "#") {
            continue
        }
        let cols = ($trimmed | split row ":")
        if ($cols | length) >= 3 {
            $names = ($names | append ($cols | get 0))
            $uids = ($uids | append ($cols | get 2))
        }
    }
    { names: $names, uids: $uids }
}

def parse-group-content [raw: string]: nothing -> record<names: list<string>, gids: list<string>> {
    mut names = []
    mut gids = []
    for line in ($raw | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | is-empty) or ($trimmed | str starts-with "#") {
            continue
        }
        let cols = ($trimmed | split row ":")
        if ($cols | length) >= 3 {
            $names = ($names | append ($cols | get 0))
            $gids = ($gids | append ($cols | get 2))
        }
    }
    { names: $names, gids: $gids }
}

def extract-exec-binary [exec_start: string]: nothing -> string {
    let trimmed = ($exec_start | str trim)
    if ($trimmed | is-empty) {
        return ""
    }
    if ($trimmed | str contains "path=") {
        let after_path = ($trimmed | split row "path=" | get 1)
        let raw_path = ($after_path | split row ";" | first | str trim)
        return $raw_path
    }
    let first_tok = ($trimmed | split row -r '\s+' | first | str trim)
    $first_tok | str trim --left --char '-' | str trim --left --char '@' | str trim --left --char '+' | str trim --left --char '!' | str trim --left --char ':'
}

def parse-systemctl-show [unit_name: string, raw: string]: nothing -> record {
    mut id = $unit_name
    mut load_state = ""
    mut active_state = ""
    mut user = ""
    mut group = ""
    mut exec_starts = []
    mut inaccessible_paths = []
    mut read_write_paths = []
    mut load_credential = ""
    mut fragment_path = ""

    for line in ($raw | lines) {
        if not ($line | str contains "=") {
            continue
        }
        let idx = ($line | str index-of "=")
        let key = ($line | str substring 0..<$idx)
        let val = ($line | str substring ($idx + 1)..)
        match $key {
            "Id" => { if ($val | is-not-empty) { $id = $val } }
            "LoadState" => { $load_state = $val }
            "ActiveState" => { $active_state = $val }
            "User" => { $user = ($val | str trim) }
            "Group" => { $group = ($val | str trim) }
            "ExecStart" => {
                if ($val | str trim | is-not-empty) {
                    $exec_starts = ($exec_starts | append $val)
                }
            }
            "InaccessiblePaths" => {
                let items = ($val | str trim | split row -r '\s+' | where {|p| $p | is-not-empty })
                $inaccessible_paths = ($inaccessible_paths | append $items)
            }
            "ReadWritePaths" => {
                let items = ($val | str trim | split row -r '\s+' | where {|p| $p | is-not-empty })
                $read_write_paths = ($read_write_paths | append $items)
            }
            "LoadCredential" => { $load_credential = $val }
            "FragmentPath" => { $fragment_path = $val }
            _ => {}
        }
    }

    let exec_bins = ($exec_starts | each {|e| extract-exec-binary $e } | where {|b| $b | is-not-empty })
    {
        id: $id
        load_state: $load_state
        active_state: $active_state
        user: $user
        group: $group
        exec_starts: $exec_starts
        exec_bins: $exec_bins
        inaccessible_paths: $inaccessible_paths
        read_write_paths: $read_write_paths
        load_credential: $load_credential
        fragment_path: $fragment_path
    }
}

def normalize-abs-path [p: string]: nothing -> string {
    let clean = ($p | str trim | str trim --left --char '-' | str trim --left --char '+')
    if $clean == "/" {
        "/"
    } else {
        $clean | str trim --right --char '/'
    }
}

def path-masks-target [mask_path: string, target_path: string]: nothing -> bool {
    let m = (normalize-abs-path $mask_path)
    let t = (normalize-abs-path $target_path)
    if ($m | is-empty) or ($t | is-empty) {
        return false
    }
    if $m == "/" {
        return true
    }
    if $t == $m {
        return true
    }
    $t | str starts-with ($m + "/")
}

def parse-endpoint-host-port [endpoint: string]: nothing -> record<ok: bool, host: string, port: int, raw: string> {
    let trimmed = ($endpoint | str trim)
    if ($trimmed | is-empty) {
        return { ok: false, host: "", port: 0, raw: $endpoint }
    }
    let default_port = (if ($trimmed | str starts-with "https://") { 443 } else { 80 })
    let without_scheme = (
        if ($trimmed | str contains "://") {
            $trimmed | split row "://" | get 1
        } else {
            $trimmed
        }
    )
    let authority = ($without_scheme | split row "/" | first)
    if ($authority | str starts-with "[") {
        let parts = ($authority | split row "]")
        let host = ($parts | first | str trim --left --char '[')
        let rest = (if ($parts | length) > 1 { $parts | get 1 } else { "" })
        let port = (
            if ($rest | str starts-with ":") {
                try { ($rest | str substring 1..) | into int } catch { 0 }
            } else {
                $default_port
            }
        )
        return { ok: (($host | is-not-empty) and ($port > 0)), host: $host, port: $port, raw: $endpoint }
    }
    if ($authority | str contains ":") {
        let parts = ($authority | split row ":")
        let host = ($parts | first)
        let port = (try { ($parts | last) | into int } catch { 0 })
        return { ok: (($host | is-not-empty) and ($port > 0)), host: $host, port: $port, raw: $endpoint }
    }
    { ok: ($authority | is-not-empty), host: $authority, port: $default_port, raw: $endpoint }
}

def parse-ss-tln [raw: string]: nothing -> list<record<host: string, port: int, raw: string>> {
    mut sockets = []
    for line in ($raw | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | is-empty) or ($trimmed | str starts-with "State") {
            continue
        }
        let cols = ($trimmed | split row -r '\s+')
        if ($cols | length) < 4 {
            continue
        }
        let local_addr = ($cols | get 3)
        let colon_parts = ($local_addr | split row ":")
        if ($colon_parts | length) < 2 {
            continue
        }
        let port_str = ($colon_parts | last)
        let port = (try { $port_str | into int } catch { 0 })
        if $port <= 0 {
            continue
        }
        let raw_host = ($colon_parts | drop 1 | str join ":")
        let no_scope = ($raw_host | split row "%" | first)
        let host = ($no_scope | str trim --left --char '[' | str trim --right --char ']')
        $sockets = ($sockets | append { host: $host, port: $port, raw: $local_addr })
    }
    $sockets
}

def socket-matches-endpoint [sockets: list<record>, host: string, port: int]: nothing -> bool {
    for sock in $sockets {
        if $sock.port != $port {
            continue
        }
        if $sock.host == $host {
            return true
        }
        if ($sock.host in ["0.0.0.0", "*", "::"]) {
            return true
        }
        if ($host == "localhost") and ($sock.host in ["127.0.0.1", "::1"]) {
            return true
        }
    }
    false
}

def evaluate-unit-contracts [
    unit_spec: record
    passwd: record<names: list<string>, uids: list<string>>
    group_db: record<names: list<string>, gids: list<string>>
    binary_probes: record
]: nothing -> list<record> {
    mut findings = []
    let unit = $unit_spec.id

    if ($unit_spec.load_state | is-not-empty) and ($unit_spec.load_state != "loaded") {
        $findings = ($findings | append {
            severity: "warning"
            code: "UNIT_NOT_LOADED"
            unit: $unit
            detail: $"systemd LoadState=($unit_spec.load_state) ActiveState=($unit_spec.active_state)"
        })
    }

    if ($unit_spec.user | is-not-empty) {
        let user_ok = (($unit_spec.user in $passwd.names) or ($unit_spec.user in $passwd.uids))
        if not $user_ok {
            $findings = ($findings | append {
                severity: "blocker"
                code: "MISSING_USER_217"
                unit: $unit
                detail: $"User=($unit_spec.user) does not exist in /etc/passwd; would fail activation with status=217/USER"
            })
        }
    }

    if ($unit_spec.group | is-not-empty) {
        let group_ok = (($unit_spec.group in $group_db.names) or ($unit_spec.group in $group_db.gids))
        if not $group_ok {
            $findings = ($findings | append {
                severity: "blocker"
                code: "MISSING_GROUP_216"
                unit: $unit
                detail: $"Group=($unit_spec.group) does not exist in /etc/group; would fail activation with status=216/GROUP"
            })
        }
    }

    for bin in $unit_spec.exec_bins {
        if ($bin | str starts-with "/nix/store/") {
            $findings = ($findings | append {
                severity: "blocker"
                code: "NIX_STORE_EXEC_PATH"
                unit: $unit
                detail: $"ExecStart binary uses forbidden /nix/store/ path for Mantle service: ($bin)"
            })
        }

        let probe = ($binary_probes | get -o $bin)
        if ($probe == null) {
            $findings = ($findings | append {
                severity: "blocker"
                code: "EXEC_START_UNPROBED"
                unit: $unit
                detail: $"ExecStart binary was not probed: ($bin)"
            })
            continue
        }

        if not $probe.exists {
            $findings = ($findings | append {
                severity: "blocker"
                code: "EXEC_START_MISSING"
                unit: $unit
                detail: $"ExecStart binary does not exist on disk: ($bin)"
            })
        } else if not $probe.executable {
            $findings = ($findings | append {
                severity: "blocker"
                code: "EXEC_START_NOT_EXECUTABLE"
                unit: $unit
                detail: $"ExecStart binary is not executable: ($bin) [mode=($probe.mode)]"
            })
        } else if ($bin | str starts-with "/mantle/store/") and (not $probe.provenance_ok) {
            $findings = ($findings | append {
                severity: "blocker"
                code: "ELF_PROVENANCE_FAILED"
                unit: $unit
                detail: $"mantle elf verify-provenance failed for ($bin): ($probe.provenance_detail)"
            })
        }
    }

    $findings
}

def evaluate-rust-cache-policy [
    unit_specs: list<record>
    policy: record
    sockets: list<record>
]: nothing -> list<record> {
    mut findings = []

    let rc_units = ($unit_specs | where {|u| $u.id == "mantle-rust-cache.service" })
    let signing_key_path = ($policy.publication?.signing_key_path? | default "")
    if ($rc_units | is-not-empty) and ($signing_key_path | is-not-empty) {
        let rc_unit = ($rc_units | first)
        for mask_path in $rc_unit.inaccessible_paths {
            if (path-masks-target $mask_path $signing_key_path) {
                $findings = ($findings | append {
                    severity: "blocker"
                    code: "MASKED_SIGNING_KEY_PATH"
                    unit: "mantle-rust-cache.service"
                    detail: $"InaccessiblePaths=($mask_path) masks publication.signing_key_path=($signing_key_path)"
                })
            }
        }
    }

    let sources = ($policy.result_sources? | default [])
    for src in $sources {
        let endpoint = ($src.endpoint? | default "")
        if ($endpoint | is-empty) {
            continue
        }
        let parsed = (parse-endpoint-host-port $endpoint)
        if not $parsed.ok {
            $findings = ($findings | append {
                severity: "blocker"
                code: "CAS_ENDPOINT_INVALID"
                unit: "mantle-rust-cache.service"
                detail: $"Could not parse result_sources endpoint: ($endpoint)"
            })
            continue
        }
        if not (socket-matches-endpoint $sockets $parsed.host $parsed.port) {
            let same_port = (
                $sockets
                | where {|s| $s.port == $parsed.port }
                | each {|s| $"($s.host):($s.port)" }
                | uniq
                | sort
            )
            let detail = (
                if ($same_port | is-not-empty) {
                    $"result_sources endpoint ($endpoint) expects ($parsed.host):($parsed.port), but live sockets on port ($parsed.port) are bound to [($same_port | str join ', ')]"
                } else {
                    $"result_sources endpoint ($endpoint) expects ($parsed.host):($parsed.port), but no listening TCP socket matches"
                }
            )
            $findings = ($findings | append {
                severity: "blocker"
                code: "CAS_ENDPOINT_BIND_MISMATCH"
                unit: "mantle-rust-cache.service"
                detail: $detail
            })
        }
    }

    $findings
}

def build-preflight-report [
    units_checked: list<string>
    findings: list<record>
]: nothing -> record {
    let sorted_findings = ($findings | sort-by unit code detail)
    let blocker_count = ($sorted_findings | where {|f| $f.severity == "blocker" } | length)
    let warning_count = ($sorted_findings | where {|f| $f.severity == "warning" } | length)
    let base = {
        schema: $PREFLIGHT_SCHEMA
        ok: ($blocker_count == 0)
        blocker_count: $blocker_count
        warning_count: $warning_count
        units_checked: $units_checked
        findings: $sorted_findings
        nix_invocations: 0
        non_claims: $NON_CLAIMS
    }
    let digest = (compute-blake3 ($base | to json --raw))
    $base | insert receipt_digest $digest
}

def should-fail-closed [
    report_ok: bool
    advisory: bool
    allow_blockers: bool
    fail_on_blocker: bool
]: nothing -> bool {
    if $report_ok {
        return false
    }
    if $fail_on_blocker {
        return true
    }
    not ($advisory or $allow_blockers)
}

# ============================================================================
# Imperative Shell (Host Inspection Adapters)
# ============================================================================

def inspect-systemd-unit [unit: string]: nothing -> record {
    let props = "Id,LoadState,ActiveState,User,Group,ExecStart,InaccessiblePaths,ReadWritePaths,LoadCredential,FragmentPath"
    let res = (try {
        ^systemctl show $unit $"--property=($props)" | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "systemctl_unavailable" }
    })
    parse-systemctl-show $unit $res.stdout
}

def load-trusted-pubkeys [pubkeys_path: string]: nothing -> list<string> {
    if not ($pubkeys_path | path exists) {
        return []
    }
    let parsed = (try { open --raw $pubkeys_path | from json } catch { {} })
    $parsed.ed25519_public_keys? | default []
}

def probe-binary [bin_path: string, trusted_pubkeys: list<string>]: nothing -> record {
    if not ($bin_path | path exists) {
        return {
            exists: false
            executable: false
            mode: ""
            provenance_ok: false
            provenance_detail: "binary_missing"
        }
    }
    let mode = (try {
        ls -lD $bin_path | first | get mode
    } catch {
        ""
    })
    let executable = (($mode | str contains "x") or ($mode | str contains "s"))
    if not ($bin_path | str starts-with "/mantle/store/") {
        return {
            exists: true
            executable: $executable
            mode: $mode
            provenance_ok: true
            provenance_detail: "not_mantle_store_binary"
        }
    }
    if ($trusted_pubkeys | is-empty) {
        return {
            exists: true
            executable: $executable
            mode: $mode
            provenance_ok: false
            provenance_detail: $"no trusted Ed25519 pubkeys found in ($DEFAULT_PUBKEYS_PATH)"
        }
    }
    mut args = ["elf", "verify-provenance", $bin_path, "--json"]
    for pk in $trusted_pubkeys {
        $args = ($args | append ["--trusted-pubkey", $pk])
    }
    let res = (try {
        ^mantle ...$args | complete
    } catch {
        { exit_code: 1, stdout: "", stderr: "mantle_exec_failed" }
    })
    if $res.exit_code != 0 {
        let err_msg = (if ($res.stderr | str trim | is-not-empty) { $res.stderr | str trim } else { $res.stdout | str trim })
        return {
            exists: true
            executable: $executable
            mode: $mode
            provenance_ok: false
            provenance_detail: $err_msg
        }
    }
    let parsed = (try { $res.stdout | from json } catch { {} })
    let verified = ($parsed.verified? | default false)
    {
        exists: true
        executable: $executable
        mode: $mode
        provenance_ok: $verified
        provenance_detail: (if $verified { "verified" } else { "verified_false" })
    }
}

def read-live-sockets []: nothing -> list<record<host: string, port: int, raw: string>> {
    let res = (try { ^ss -tln | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    if $res.exit_code != 0 {
        return []
    }
    parse-ss-tln $res.stdout
}

def run-live-check [units_csv: string]: nothing -> record {
    let units = ($units_csv | split row "," | each {|u| $u | str trim } | where {|u| $u | is-not-empty })
    let passwd_raw = (if ("/etc/passwd" | path exists) { open --raw "/etc/passwd" } else { "" })
    let group_raw = (if ("/etc/group" | path exists) { open --raw "/etc/group" } else { "" })
    let passwd = (parse-passwd-content $passwd_raw)
    let group_db = (parse-group-content $group_raw)
    let trusted_pubkeys = (load-trusted-pubkeys $DEFAULT_PUBKEYS_PATH)

    let unit_specs = ($units | each {|u| inspect-systemd-unit $u })

    let unique_bins = ($unit_specs | each {|u| $u.exec_bins } | flatten | uniq)
    mut binary_probes = {}
    for bin in $unique_bins {
        let probe = (probe-binary $bin $trusted_pubkeys)
        $binary_probes = ($binary_probes | insert $bin $probe)
    }

    mut findings = []
    for spec in $unit_specs {
        $findings = ($findings | append (evaluate-unit-contracts $spec $passwd $group_db $binary_probes))
    }

    let policy = (
        if ($DEFAULT_RUST_CACHE_POLICY_PATH | path exists) {
            try { open --raw $DEFAULT_RUST_CACHE_POLICY_PATH | from json } catch { {} }
        } else {
            {}
        }
    )
    let sockets = (read-live-sockets)
    $findings = ($findings | append (evaluate-rust-cache-policy $unit_specs $policy $sockets))

    build-preflight-report $units $findings
}

# ============================================================================
# Self-Test Suite (Pure Negative-Deny Verification)
# ============================================================================

def run-self-test []: nothing -> record {
    let synth_passwd = (parse-passwd-content "root:x:0:0:root:/root:/bin/sh\nmolten:x:959:959:molten:/var/lib/molten:/sbin/nologin\noperator:x:1555:1555:operator:/var/empty:/bin/sh\n")
    let synth_group = (parse-group-content "root:x:0:\nmolten:x:959:\noperator:x:1555:\n")
    let ok_bin = "/mantle/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-kiln2/bin/kiln2"
    let ok_probes = {
        "/mantle/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-kiln2/bin/kiln2": {
            exists: true
            executable: true
            mode: "rwxr-xr-x"
            provenance_ok: true
            provenance_detail: "verified"
        }
    }

    # Case 1: MISSING_USER_217
    let c1_spec = {
        id: "kiln2.service"
        load_state: "loaded"
        active_state: "inactive"
        user: "ghost-nonexistent-user-217"
        group: "molten"
        exec_starts: [$"\{ path=($ok_bin) ; argv[]=($ok_bin) \}"]
        exec_bins: [$ok_bin]
        inaccessible_paths: []
        read_write_paths: ["/var/lib/kiln2"]
        load_credential: ""
        fragment_path: "/usr/local/lib/systemd/system/kiln2.service"
    }
    let c1_report = (build-preflight-report ["kiln2.service"] (evaluate-unit-contracts $c1_spec $synth_passwd $synth_group $ok_probes))
    let c1_codes = ($c1_report.findings | get code)
    let c1_passed = ((not $c1_report.ok) and ("MISSING_USER_217" in $c1_codes))

    # Case 2: MASKED_SIGNING_KEY_PATH
    let c2_spec = {
        id: "mantle-rust-cache.service"
        load_state: "loaded"
        active_state: "active"
        user: "operator"
        group: "operator"
        exec_starts: [$"\{ path=($ok_bin) ; argv[]=($ok_bin) \}"]
        exec_bins: [$ok_bin]
        inaccessible_paths: ["/var/lib/kiln-mantle/cas"]
        read_write_paths: ["/var/lib/kiln-mantle/work"]
        load_credential: ""
        fragment_path: "/etc/systemd/system/mantle-rust-cache.service"
    }
    let c2_policy = {
        publication: {
            enabled: true
            signing_key_path: "/var/lib/kiln-mantle/cas/iroh-secret.key"
        }
        result_sources: [
            { endpoint: "http://127.0.0.1:7780", kind: "http", priority: 1 }
        ]
    }
    let c2_sockets = [
        { host: "127.0.0.1", port: 7780, raw: "127.0.0.1:7780" }
    ]
    let c2_findings = (
        (evaluate-unit-contracts $c2_spec $synth_passwd $synth_group $ok_probes)
        | append (evaluate-rust-cache-policy [$c2_spec] $c2_policy $c2_sockets)
    )
    let c2_report = (build-preflight-report ["mantle-rust-cache.service"] $c2_findings)
    let c2_codes = ($c2_report.findings | get code)
    let c2_passed = ((not $c2_report.ok) and ("MASKED_SIGNING_KEY_PATH" in $c2_codes))

    # Case 3: CAS_ENDPOINT_BIND_MISMATCH
    let c3_spec = {
        id: "mantle-rust-cache.service"
        load_state: "loaded"
        active_state: "active"
        user: "operator"
        group: "operator"
        exec_starts: [$"\{ path=($ok_bin) ; argv[]=($ok_bin) \}"]
        exec_bins: [$ok_bin]
        inaccessible_paths: []
        read_write_paths: ["/var/lib/kiln-mantle/work"]
        load_credential: ""
        fragment_path: "/etc/systemd/system/mantle-rust-cache.service"
    }
    let c3_policy = {
        publication: {
            enabled: true
            signing_key_path: "/var/lib/kiln-mantle/cas/iroh-secret.key"
        }
        result_sources: [
            { endpoint: "http://127.0.0.1:7780", kind: "http", priority: 1 }
        ]
    }
    let c3_sockets = (parse-ss-tln "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 100.110.43.11:7780 0.0.0.0:*\n")
    let c3_findings = (
        (evaluate-unit-contracts $c3_spec $synth_passwd $synth_group $ok_probes)
        | append (evaluate-rust-cache-policy [$c3_spec] $c3_policy $c3_sockets)
    )
    let c3_report = (build-preflight-report ["mantle-rust-cache.service"] $c3_findings)
    let c3_codes = ($c3_report.findings | get code)
    let c3_passed = ((not $c3_report.ok) and ("CAS_ENDPOINT_BIND_MISMATCH" in $c3_codes))

    # Case 4: CLEAN_PASS (positive control)
    let c4_sockets = (parse-ss-tln "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 127.0.0.1:7780 0.0.0.0:*\n")
    let c4_findings = (
        (evaluate-unit-contracts $c3_spec $synth_passwd $synth_group $ok_probes)
        | append (evaluate-rust-cache-policy [$c3_spec] $c3_policy $c4_sockets)
    )
    let c4_report = (build-preflight-report ["mantle-rust-cache.service"] $c4_findings)
    let c4_passed = ($c4_report.ok and ($c4_report.blocker_count == 0))

    # Case 5: FAIL_CLOSED_DEFAULT_ENFORCEMENT (blocker_count > 0 => ok == false and default exits non-zero)
    let nix_bin = "/nix/store/00000000000000000000000000000000-kiln2/bin/kiln2"
    let c5_spec = {
        id: "kiln2.service"
        load_state: "loaded"
        active_state: "active"
        user: "molten"
        group: "molten"
        exec_starts: [$"\{ path=($nix_bin) ; argv[]=($nix_bin) \}"]
        exec_bins: [$nix_bin]
        inaccessible_paths: []
        read_write_paths: ["/var/lib/kiln2"]
        load_credential: ""
        fragment_path: "/usr/local/lib/systemd/system/kiln2.service"
    }
    let c5_probes = {
        "/nix/store/00000000000000000000000000000000-kiln2/bin/kiln2": {
            exists: true
            executable: true
            mode: "rwxr-xr-x"
            provenance_ok: true
            provenance_detail: "not_mantle_store_binary"
        }
    }
    let c5_report = (build-preflight-report ["kiln2.service"] (evaluate-unit-contracts $c5_spec $synth_passwd $synth_group $c5_probes))
    let c5_codes = ($c5_report.findings | get code)
    let c5_fail_default = (should-fail-closed $c5_report.ok false false false)
    let c5_fail_explicit = (should-fail-closed $c5_report.ok false false true)
    let c5_advisory_ok = (not (should-fail-closed $c5_report.ok true false false))
    let c5_allow_blockers_ok = (not (should-fail-closed $c5_report.ok false true false))
    let c5_clean_ok = (not (should-fail-closed $c4_report.ok false false false))
    let c5_passed = (
        ($c5_report.blocker_count > 0)
        and (not $c5_report.ok)
        and ("NIX_STORE_EXEC_PATH" in $c5_codes)
        and $c5_fail_default
        and $c5_fail_explicit
        and $c5_advisory_ok
        and $c5_allow_blockers_ok
        and $c5_clean_ok
    )

    let cases = [
        {
            name: "negative_deny_missing_user_217"
            expected_code: "MISSING_USER_217"
            expected_ok: false
            observed_ok: $c1_report.ok
            observed_codes: $c1_codes
            passed: $c1_passed
        }
        {
            name: "negative_deny_masked_signing_key_path"
            expected_code: "MASKED_SIGNING_KEY_PATH"
            expected_ok: false
            observed_ok: $c2_report.ok
            observed_codes: $c2_codes
            passed: $c2_passed
        }
        {
            name: "negative_deny_cas_endpoint_bind_mismatch"
            expected_code: "CAS_ENDPOINT_BIND_MISMATCH"
            expected_ok: false
            observed_ok: $c3_report.ok
            observed_codes: $c3_codes
            passed: $c3_passed
        }
        {
            name: "positive_control_clean_host_contract"
            expected_code: ""
            expected_ok: true
            observed_ok: $c4_report.ok
            observed_codes: ($c4_report.findings | get code)
            passed: $c4_passed
        }
        {
            name: "negative_deny_fail_closed_default_enforcement"
            expected_code: "NIX_STORE_EXEC_PATH"
            expected_ok: false
            observed_ok: $c5_report.ok
            observed_codes: $c5_codes
            passed: $c5_passed
        }
    ]
    let cases_passed = ($cases | where {|c| $c.passed } | length)
    let cases_total = ($cases | length)
    let base = {
        schema: $SELF_TEST_SCHEMA
        ok: ($cases_passed == $cases_total)
        cases_passed: $cases_passed
        cases_total: $cases_total
        cases: $cases
        nix_invocations: 0
        non_claims: $NON_CLAIMS
    }
    let digest = (compute-blake3 ($base | to json --raw))
    $base | insert receipt_digest $digest
}

# ============================================================================
# CLI Entrypoints
# ============================================================================

# Pre-activation host & systemd contract preflight gate.
def main [] {
    print "Usage: kiln2_host_preflight.nu <check|self-test> [--json]"
}

# Inspect live systemd unit contracts, ELF provenance, signing-key masking, and CAS socket bindings.
def "main check" [
    --units: string = $DEFAULT_UNITS # Comma-separated list of systemd units to verify
    --fail-on-blocker                # Backwards-compatible flag; fail-closed is now the default
    --advisory                       # Advisory mode: exit 0 even when blockers are detected
    --allow-blockers                 # Alias for --advisory: exit 0 even when blockers are detected
    --json                           # Emit deterministic kiln2.host-preflight.v1 JSON
] {
    let report = (run-live-check $units)
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"Host Preflight: ok=($report.ok) blockers=($report.blocker_count) warnings=($report.warning_count) digest=($report.receipt_digest)"
        if ($report.findings | is-not-empty) {
            print ($report.findings | select severity code unit detail)
        }
    }
    if (should-fail-closed $report.ok $advisory $allow_blockers $fail_on_blocker) {
        exit 1
    }
}

# Run pure negative-deny self-tests for MISSING_USER_217, MASKED_SIGNING_KEY_PATH, and CAS_ENDPOINT_BIND_MISMATCH.
def "main self-test" [
    --json # Emit deterministic JSON self-test report
] {
    let report = (run-self-test)
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"Host Preflight Self-Test: ok=($report.ok) passed=($report.cases_passed)/($report.cases_total) digest=($report.receipt_digest)"
        print ($report.cases | select name expected_code observed_ok passed)
    }
    if not $report.ok {
        exit 1
    }
}
