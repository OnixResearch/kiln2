#!/usr/bin/env nu
# Pure-Nushell Systemd User Timer Installer, Status Auditor, and Live Runner
# for Autonomous `kiln2` Timers (Mantle/Redb-native, zero SQLite).
#
# Installs & enables 4 reboot-safe systemd user timers in `~/.config/systemd/user/`:
#   1. kiln2-factory-sweep.{service,timer}  (OnUnitActiveSec=10min -> factory_orchestrator.nu sweep --json)
#   2. kiln2-drift-sentinel.{service,timer} (OnUnitActiveSec=5min  -> fleet_drift_sentinel.nu scan --json)
#   3. kiln2-github-intake.{service,timer}  (OnUnitActiveSec=3min  -> kiln2_github_intake.nu poll --json)
#   4. kiln2-cairn-intake.{service,timer}   (OnUnitActiveSec=5min  -> kiln2_cairn_intake.nu scan --json)
#
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero hardcoded host
# home paths, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/kiln2_timers_install.nu install [--json]
#   nu scripts/kiln2_timers_install.nu status [--json]
#   nu scripts/kiln2_timers_install.nu run-once [--json]

const NIX_INVOCATIONS = 0
const OUROBOROS_TIMER = "kiln2-lattice-ouroboros.timer"

const TIMERS_NON_CLAIMS = [
    "kiln2 timer installer manages only the 4 kiln2 user systemd timer/service pairs under ~/.config/systemd/user and never modifies legacy kiln-fleet services or system-wide /etc/systemd units"
    "run-once proves each systemd service completed with Result=success and ExecMainStatus=0 and emitted a valid JSON receipt at verification time; it does not guarantee future network or GitHub availability"
    "systemd user timer persistence across reboots relies on loginctl Linger=yes for the active user account"
]

def timer-specs []: nothing -> list<record> {
    [
        {
            name: "kiln2-factory-sweep"
            description: "kiln2 Autonomous 10-Repo Software Factory Sweep (read-only proof receipt)"
            timer_description: "Run kiln2 Factory Orchestrator sweep every 10 minutes"
            on_boot_sec: "1min"
            on_unit_active_sec: "10min"
            script_args: "scripts/factory_orchestrator.nu sweep --json"
            receipt_filename: "factory-sweep-latest.json"
            capture_stdout: true
        }
        {
            name: "kiln2-drift-sentinel"
            description: "kiln2 Continuous Fleet Drift Sentinel (read-only local + aspen3 audit)"
            timer_description: "Run kiln2 Fleet Drift Sentinel scan every 5 minutes"
            on_boot_sec: "1min 15s"
            on_unit_active_sec: "5min"
            script_args: "scripts/fleet_drift_sentinel.nu scan --json"
            receipt_filename: "drift-latest.json"
            capture_stdout: true
        }
        {
            name: "kiln2-github-intake"
            description: "kiln2 Autonomous GitHub Intake Poller (read-only gh api -> HMAC-SHA256 webhook)"
            timer_description: "Run kiln2 GitHub Intake poll every 3 minutes"
            on_boot_sec: "1min 30s"
            on_unit_active_sec: "3min"
            script_args: "scripts/kiln2_github_intake.nu poll --json"
            receipt_filename: "github-intake-latest.json"
            capture_stdout: false
        }
        {
            name: "kiln2-cairn-intake"
            description: "kiln2 Autonomous Cairn Intake Scanner (read-only .cairn/changes BLAKE3 digest)"
            timer_description: "Run kiln2 Cairn Intake scan every 5 minutes"
            on_boot_sec: "1min 45s"
            on_unit_active_sec: "5min"
            script_args: "scripts/kiln2_cairn_intake.nu scan --json"
            receipt_filename: "cairn-intake-latest.json"
            capture_stdout: false
        }
    ]
}

def resolve-repo-root []: nothing -> string {
    let script_dir = ($env.FILE_PWD? | default (pwd | path join "scripts"))
    let candidate = ($script_dir | path dirname)
    if (($candidate | path join "scripts" "factory_orchestrator.nu") | path exists) {
        $candidate
    } else if (((pwd) | path join "scripts" "factory_orchestrator.nu") | path exists) {
        pwd
    } else {
        error make { msg: "could not locate kiln2 repository root containing scripts/factory_orchestrator.nu" }
    }
}

def resolve-user-name []: nothing -> string {
    let u = ($env.USER? | default "")
    if ($u | is-not-empty) {
        $u
    } else {
        $env.HOME | path basename
    }
}

def resolve-nu-binary [user_name: string]: nothing -> string {
    let candidates = [
        $"/etc/profiles/per-user/($user_name)/bin/nu"
        "/run/current-system/sw/bin/nu"
        ($env.HOME | path join ".local" "bin" "nu")
        (which nu | get -o 0.path | default "")
    ]
    let found = ($candidates | where {|p| ($p | is-not-empty) and ($p | path exists) })
    if ($found | is-empty) {
        error make { msg: "unable to resolve a reboot-safe nu binary path" }
    }
    $found | get 0
}

def build-service-path-env [user_name: string]: nothing -> string {
    [
        ($env.HOME | path join ".local" "bin")
        ($env.HOME | path join ".cargo" "bin")
        $"/etc/profiles/per-user/($user_name)/bin"
        "/run/current-system/sw/bin"
    ] | str join ":"
}

def systemd-user-dir []: nothing -> string {
    $env.HOME | path join ".config" "systemd" "user"
}

def state-dir []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2"
}

def check-linger [user_name: string]: nothing -> record {
    let res = (try {
        ^loginctl show-user $user_name -p Linger --value | complete
    } catch {|e|
        { exit_code: 1, stdout: "", stderr: ($e.msg? | default "loginctl failed") }
    })
    let val = ($res.stdout | str trim | str lowercase)
    {
        user: $user_name
        linger_value: $val
        linger_enabled: ($res.exit_code == 0 and $val == "yes")
        error: (if $res.exit_code == 0 { "" } else { $res.stderr | str trim })
    }
}

def render-service-unit [
    spec: record
    repo_root: string
    nu_bin: string
    path_env: string
    receipt_path: string
]: nothing -> string {
    let stdout_lines = if $spec.capture_stdout {
        [
            $"StandardOutput=truncate:($receipt_path)"
            "StandardError=journal"
        ]
    } else {
        [
            "StandardOutput=journal"
            "StandardError=journal"
        ]
    }
    (
        [
            "[Unit]"
            $"Description=($spec.description)"
            "After=network-online.target"
            ""
            "[Service]"
            "Type=oneshot"
            $"WorkingDirectory=($repo_root)"
            $"Environment=PATH=($path_env)"
            $"ExecStart=($nu_bin) ($spec.script_args)"
        ]
        | append $stdout_lines
        | append [
            "NoNewPrivileges=yes"
            ""
        ]
        | str join "\n"
    )
}

def render-timer-unit [spec: record]: nothing -> string {
    [
        "[Unit]"
        $"Description=($spec.timer_description)"
        ""
        "[Timer]"
        $"OnBootSec=($spec.on_boot_sec)"
        $"OnUnitActiveSec=($spec.on_unit_active_sec)"
        $"Unit=($spec.name).service"
        ""
        "[Install]"
        "WantedBy=timers.target"
        ""
    ] | str join "\n"
}

def systemctl-show-props [unit: string, props: list<string>]: nothing -> record {
    mut args = ["--user", "show", $unit]
    for p in $props {
        $args = ($args | append ["-p", $p])
    }
    let res = (try {
        ^systemctl ...$args | complete
    } catch {|e|
        { exit_code: 1, stdout: "", stderr: ($e.msg? | default "systemctl show failed") }
    })
    mut kv = {}
    for line in ($res.stdout | lines) {
        let idx = ($line | str index-of "=")
        if $idx > 0 {
            let k = ($line | str substring 0..<$idx)
            let v = ($line | str substring ($idx + 1)..)
            $kv = ($kv | upsert $k $v)
        }
    }
    {
        ok: ($res.exit_code == 0)
        props: $kv
        error: ($res.stderr | str trim)
    }
}

def inspect-timer-unit [unit: string]: nothing -> record {
    let shown = (systemctl-show-props $unit [
        "LoadState"
        "ActiveState"
        "SubState"
        "UnitFileState"
        "NextElapseUSecRealtime"
        "NextElapseUSecMonotonic"
        "LastTriggerUSec"
    ])
    let p = $shown.props
    let active_state = ($p.ActiveState? | default "")
    let sub_state = ($p.SubState? | default "")
    let unit_file_state = ($p.UnitFileState? | default "")
    let next_rt = ($p.NextElapseUSecRealtime? | default "")
    let next_mono = ($p.NextElapseUSecMonotonic? | default "")
    {
        unit: $unit
        load_state: ($p.LoadState? | default "")
        active_state: $active_state
        sub_state: $sub_state
        unit_file_state: $unit_file_state
        active_ok: ($active_state == "active" and ($sub_state in ["waiting", "running"]))
        active_waiting: ($active_state == "active" and $sub_state == "waiting")
        next_elapse: (if ($next_rt | is-not-empty) { $next_rt } else { $next_mono })
        last_trigger: ($p.LastTriggerUSec? | default "")
    }
}

def inspect-service-unit [unit: string]: nothing -> record {
    let shown = (systemctl-show-props $unit [
        "LoadState"
        "ActiveState"
        "SubState"
        "Result"
        "ExecMainStatus"
        "ExecMainCode"
        "ExecMainExitTimestamp"
        "FragmentPath"
    ])
    let p = $shown.props
    let result = ($p.Result? | default "")
    let exit_status = (try { $p.ExecMainStatus? | default "-1" | into int } catch { -1 })
    {
        unit: $unit
        load_state: ($p.LoadState? | default "")
        active_state: ($p.ActiveState? | default "")
        sub_state: ($p.SubState? | default "")
        result: $result
        exec_main_status: $exit_status
        exec_main_exit_timestamp: ($p.ExecMainExitTimestamp? | default "")
        fragment_path: ($p.FragmentPath? | default "")
        succeeded: ($result == "success" and $exit_status == 0)
    }
}

def inspect-receipt-file [receipt_path: string, min_observed_secs: int]: nothing -> record {
    if not ($receipt_path | path exists) {
        return {
            path: $receipt_path
            exists: false
            valid_json: false
            size_bytes: 0
            schema: ""
            observed_at_secs: 0
            fresh: false
            has_non_claims: false
            error: "receipt file does not exist"
        }
    }
    let raw = (try { open --raw $receipt_path } catch {|e|
        return {
            path: $receipt_path
            exists: true
            valid_json: false
            size_bytes: 0
            schema: ""
            observed_at_secs: 0
            fresh: false
            has_non_claims: false
            error: ($e.msg? | default "unreadable receipt")
        }
    })
    let size = ($raw | str length)
    let parsed_res = (try {
        { ok: true, doc: ($raw | from json), error: "" }
    } catch {|e|
        { ok: false, doc: {}, error: ($e.msg? | default "invalid JSON") }
    })
    if not $parsed_res.ok {
        return {
            path: $receipt_path
            exists: true
            valid_json: false
            size_bytes: $size
            schema: ""
            observed_at_secs: 0
            fresh: false
            has_non_claims: false
            error: $parsed_res.error
        }
    }
    let doc = $parsed_res.doc
    let obs = (try { $doc.observed_at_secs? | default 0 | into int } catch { 0 })
    let nc = ($doc.non_claims? | default [])
    let has_nc = ($nc | is-not-empty)
    let is_fresh = if $min_observed_secs > 0 { $obs >= $min_observed_secs } else { $obs > 0 }
    {
        path: $receipt_path
        exists: true
        valid_json: true
        size_bytes: $size
        schema: ($doc.schema? | default "")
        observed_at_secs: $obs
        fresh: $is_fresh
        has_non_claims: $has_nc
        error: ""
    }
}

# Install and enable the 4 reboot-safe kiln2 systemd user timers and services.
def "main install" [
    --json # Emit structured JSON output
] {
    let observed_at = (date now | format date "%s" | into int)
    let repo_root = (resolve-repo-root)
    let user_name = (resolve-user-name)
    let nu_bin = (resolve-nu-binary $user_name)
    let path_env = (build-service-path-env $user_name)
    let unit_dir = (systemd-user-dir)
    let s_dir = (state-dir)
    let linger = (check-linger $user_name)
    let specs = (timer-specs)

    mkdir $unit_dir
    mkdir $s_dir

    mut written_units = []
    mut violations = []

    if not $linger.linger_enabled {
        $violations = ($violations | append $"LINGER_NOT_ENABLED: user=($user_name) linger=($linger.linger_value)")
    }

    for spec in $specs {
        let receipt_path = ($s_dir | path join $spec.receipt_filename)
        let svc_path = ($unit_dir | path join $"($spec.name).service")
        let tmr_path = ($unit_dir | path join $"($spec.name).timer")

        let svc_text = (render-service-unit $spec $repo_root $nu_bin $path_env $receipt_path)
        let tmr_text = (render-timer-unit $spec)

        $svc_text | save --force $svc_path
        $tmr_text | save --force $tmr_path

        $written_units = ($written_units | append {
            name: $spec.name
            service_path: $svc_path
            timer_path: $tmr_path
            receipt_path: $receipt_path
            on_unit_active_sec: $spec.on_unit_active_sec
        })
    }

    let reload_res = (^systemctl --user daemon-reload | complete)
    if $reload_res.exit_code != 0 {
        $violations = ($violations | append $"DAEMON_RELOAD_FAILED: ($reload_res.stderr | str trim)")
    }

    let timer_names = ($specs | each {|s| $"($s.name).timer" })
    let enable_res = (^systemctl --user enable --now ...$timer_names | complete)
    if $enable_res.exit_code != 0 {
        $violations = ($violations | append $"TIMER_ENABLE_FAILED: ($enable_res.stderr | str trim)")
    }

    let timer_statuses = ($timer_names | each {|t| inspect-timer-unit $t })
    for ts in $timer_statuses {
        if not $ts.active_ok {
            $violations = ($violations | append $"TIMER_NOT_ACTIVE: ($ts.unit) state=($ts.active_state)/($ts.sub_state)")
        }
    }
    let ouroboros_status = (inspect-timer-unit $OUROBOROS_TIMER)

    let report = {
        schema: "kiln2.timers-install.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        repo_root: $repo_root
        nu_binary: $nu_bin
        service_path_env: $path_env
        systemd_user_dir: $unit_dir
        state_dir: $s_dir
        linger: $linger
        installed_units: $written_units
        timers: $timer_statuses
        ouroboros_timer: $ouroboros_status
        violations: $violations
        non_claims: $TIMERS_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Timers Install: ok=($report.ok) linger=($linger.linger_enabled) nu=($nu_bin)"
        for ts in $timer_statuses {
            print $"  ($ts.unit): ($ts.active_state) \(($ts.sub_state)\) [($ts.unit_file_state)]"
        }
        print $"  ($ouroboros_status.unit): ($ouroboros_status.active_state) \(($ouroboros_status.sub_state)\)"
    }

    if not $report.ok {
        exit 1
    }
}

# Report live status of all kiln2 timers, services, and state receipts.
def "main status" [
    --json # Emit structured JSON output
] {
    let observed_at = (date now | format date "%s" | into int)
    let user_name = (resolve-user-name)
    let s_dir = (state-dir)
    let linger = (check-linger $user_name)
    let specs = (timer-specs)

    let unit_rows = ($specs | each {|spec|
        let t_status = (inspect-timer-unit $"($spec.name).timer")
        let s_status = (inspect-service-unit $"($spec.name).service")
        let receipt = (inspect-receipt-file ($s_dir | path join $spec.receipt_filename) 0)
        {
            name: $spec.name
            timer: $t_status
            service: $s_status
            receipt: $receipt
        }
    })
    let ouroboros_status = (inspect-timer-unit $OUROBOROS_TIMER)

    mut violations = []
    if not $linger.linger_enabled {
        $violations = ($violations | append $"LINGER_NOT_ENABLED: user=($user_name)")
    }
    for row in $unit_rows {
        if not $row.timer.active_waiting {
            $violations = ($violations | append $"TIMER_NOT_ACTIVE_WAITING: ($row.timer.unit) ($row.timer.active_state)/($row.timer.sub_state)")
        }
        if not $row.receipt.valid_json {
            $violations = ($violations | append $"RECEIPT_INVALID: ($row.receipt.path) ($row.receipt.error)")
        }
    }
    if not $ouroboros_status.active_ok {
        $violations = ($violations | append $"OUROBOROS_TIMER_NOT_ACTIVE: ($ouroboros_status.active_state)/($ouroboros_status.sub_state)")
    }

    let report = {
        schema: "kiln2.timers-status.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        linger: $linger
        ouroboros_timer: $ouroboros_status
        units: $unit_rows
        violations: $violations
        non_claims: $TIMERS_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Timers Status: ok=($report.ok) linger=($linger.linger_enabled)"
        print $"  ($ouroboros_status.unit): ($ouroboros_status.active_state) \(($ouroboros_status.sub_state)\)"
        for row in $unit_rows {
            print $"  ($row.name): timer=($row.timer.active_state)/($row.timer.sub_state) svc_result=($row.service.result) exit=($row.service.exec_main_status) receipt_valid=($row.receipt.valid_json)"
        }
    }

    if not $report.ok {
        exit 1
    }
}

# Trigger all 4 kiln2 systemd services once and verify Result=success, ExecMainStatus=0, and fresh JSON receipts.
def "main run-once" [
    --json # Emit structured JSON output
] {
    let run_started_at = (date now | format date "%s" | into int)
    let user_name = (resolve-user-name)
    let s_dir = (state-dir)
    let linger = (check-linger $user_name)
    let specs = (timer-specs)

    mut runs = []
    mut violations = []

    for spec in $specs {
        let svc_unit = $"($spec.name).service"
        let tmr_unit = $"($spec.name).timer"
        let receipt_path = ($s_dir | path join $spec.receipt_filename)

        let start_res = (^systemctl --user start $svc_unit | complete)
        let svc_status = (inspect-service-unit $svc_unit)
        let tmr_status = (inspect-timer-unit $tmr_unit)
        let receipt = (inspect-receipt-file $receipt_path ($run_started_at - 5))

        let run_ok = (
            ($start_res.exit_code == 0)
            and $svc_status.succeeded
            and $tmr_status.active_waiting
            and $receipt.valid_json
            and $receipt.fresh
            and $receipt.has_non_claims
        )

        if $start_res.exit_code != 0 {
            $violations = ($violations | append $"SERVICE_START_FAILED: ($svc_unit) ($start_res.stderr | str trim)")
        }
        if not $svc_status.succeeded {
            $violations = ($violations | append $"SERVICE_RESULT_NOT_SUCCESS: ($svc_unit) Result=($svc_status.result) ExecMainStatus=($svc_status.exec_main_status)")
        }
        if not $tmr_status.active_waiting {
            $violations = ($violations | append $"TIMER_NOT_ACTIVE_WAITING: ($tmr_unit) ($tmr_status.active_state)/($tmr_status.sub_state)")
        }
        if not $receipt.valid_json {
            $violations = ($violations | append $"RECEIPT_INVALID_JSON: ($receipt_path) ($receipt.error)")
        } else if not $receipt.fresh {
            $violations = ($violations | append $"RECEIPT_STALE: ($receipt_path) observed_at_secs=($receipt.observed_at_secs) < ($run_started_at - 5)")
        }
        if not $receipt.has_non_claims {
            $violations = ($violations | append $"RECEIPT_MISSING_NON_CLAIMS: ($receipt_path)")
        }

        $runs = ($runs | append {
            name: $spec.name
            service_unit: $svc_unit
            timer_unit: $tmr_unit
            start_exit_code: $start_res.exit_code
            service: $svc_status
            timer: $tmr_status
            receipt: $receipt
            ok: $run_ok
        })
    }

    let ouroboros_status = (inspect-timer-unit $OUROBOROS_TIMER)
    if not $ouroboros_status.active_ok {
        $violations = ($violations | append $"OUROBOROS_TIMER_NOT_ACTIVE: ($ouroboros_status.active_state)/($ouroboros_status.sub_state)")
    }

    let observed_at = (date now | format date "%s" | into int)
    let report = {
        schema: "kiln2.timers-run-once.v1"
        started_at_secs: $run_started_at
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        linger: $linger
        ouroboros_timer: $ouroboros_status
        runs: $runs
        violations: $violations
        non_claims: $TIMERS_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Timers Run-Once: ok=($report.ok)"
        for r in $runs {
            print $"  ($r.name): Result=($r.service.result) ExecMainStatus=($r.service.exec_main_status) timer=($r.timer.active_state)/($r.timer.sub_state) receipt_valid=($r.receipt.valid_json) fresh=($r.receipt.fresh)"
        }
        print $"  ($ouroboros_status.unit): ($ouroboros_status.active_state) \(($ouroboros_status.sub_state)\)"
    }

    if not $report.ok {
        exit 1
    }
}

# Systemd User Timer Installer & Runner CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_timers_install.nu <install|status|run-once> [--json]"
}
