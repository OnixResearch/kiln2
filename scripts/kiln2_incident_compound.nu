#!/usr/bin/env nu
# Pure-Nushell Automatic Failure-to-Invariant Compounding Scanner for OnixResearch/kiln2.
#
# Implements the Pillar #6 `lattice -> mneme -> octet -> vein` compounding pipeline:
#   1. Reads `~/.local/state/kiln2/drift-latest.json` for fleet drift alerts.
#   2. Queries recent persisted runs from `lattice --data-dir ~/.local/share/kiln2/lattice runs list`.
#   3. Deduplicates incidents by BLAKE3 fingerprint against already-exported artifacts in
#      `~/.local/state/kiln2/incidents/` and within the current scan window.
#   4. Exports any newly discovered failed runs via `lattice runs export-incident` (writing both
#      the `mneme` incident guard JSON and deterministic `lattice sim` regression fixture JSON).
#   5. Verifies `mneme` (plus `octet` and `vein`) toolchain readiness dynamically via PATH / `$env.HOME`
#      and checks `docs/architecture.mneme` strict consistency when present.
#   6. Emits an atomic, deterministic BLAKE3 receipt to `~/.local/state/kiln2/incident-compound-latest.json`
#      with mandatory non-empty `non_claims`.
#
# Zero `.py`/`.sh`, zero hardcoded host home paths, zero `nix` invocations.
#
# Usage:
#   nu --no-config-file scripts/kiln2_incident_compound.nu scan [--max-failed-runs 25] [--json]
#   nu --no-config-file scripts/kiln2_incident_compound.nu install-unit [--interval 15min] [--json]

const DEFAULT_MAX_FAILED_RUNS = 25
const NIX_INVOCATIONS = 0

const INCIDENT_COMPOUND_NON_CLAIMS = [
    "incident compounding exports and deduplicates observed fleet drift and failed Lattice runs into guard artifacts; it does not auto-modify production code or mutate TCB conformance files without review"
    "deduplication across the bounded recent-run window proves coverage only for inspected runs and does not prove absence of unrecorded or older failure modes"
    "mneme availability and architecture consistency checks verify local toolchain readiness at scan time and do not guarantee downstream host deployment convergence"
]

def default-drift-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "drift-latest.json"
}

def default-lattice-data-dir []: nothing -> string {
    $env.HOME | path join ".local" "share" "kiln2" "lattice"
}

def default-incidents-dir []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "incidents"
}

def default-receipt-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "incident-compound-latest.json"
}

def resolve-repo-root []: nothing -> string {
    let script_dir = ($env.FILE_PWD? | default (pwd | path join "scripts"))
    let candidate = ($script_dir | path dirname)
    if (($candidate | path join "scripts" "kiln2_incident_compound.nu") | path exists) {
        $candidate
    } else {
        pwd
    }
}

def resolve-tool-bin [name: string]: nothing -> string {
    let from_path = (try { which $name | get -o 0.path | default "" } catch { "" })
    if ($from_path | is-not-empty) and ($from_path | path exists) {
        return $from_path
    }
    let local_bin = ($env.HOME | path join ".local" "bin" $name)
    if ($local_bin | path exists) {
        return $local_bin
    }
    let cargo_bin = ($env.HOME | path join ".cargo" "bin" $name)
    if ($cargo_bin | path exists) {
        return $cargo_bin
    }
    let sys_bin = ($"/run/current-system/sw/bin/($name)")
    if ($sys_bin | path exists) {
        return $sys_bin
    }
    ""
}

def resolve-mantle-nu []: nothing -> string {
    let mantle = (try { glob /mantle/store/*-nushell/bin/nu | sort | last } catch { "" })
    if ($mantle | is-not-empty) and ($mantle | path exists) {
        return $mantle
    }
    let local_nu = ($env.HOME | path join ".local" "bin" "nu")
    if ($local_nu | path exists) {
        return $local_nu
    }
    error make { msg: "zero-Nix Mantle nushell binary not found under /mantle/store/*-nushell/bin/nu" }
    ""
}

def blake3-hex [text: string]: nothing -> string {
    let b3_bin = (resolve-tool-bin "b3sum")
    if ($b3_bin | is-empty) {
        error make { msg: "b3sum binary not found in PATH or /run/current-system/sw/bin" }
    }
    let out = ($text | ^$b3_bin --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim | str lowercase)
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid BLAKE3 hex digest from b3sum: ($hex)" }
    }
    $hex
}

def normalize-b3-hex [raw: string]: nothing -> string {
    let cleaned = ($raw | str trim | str replace -r '^(b3:|blake3:)' '' | str lowercase)
    if ($cleaned =~ '^[0-9a-f]{64}$') {
        $cleaned
    } else {
        ""
    }
}

def short-fp [hex: string]: nothing -> string {
    if ($hex | str length) >= 16 {
        $hex | str substring 0..<16
    } else {
        $hex
    }
}

def write-json-atomic [path: string, doc: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($doc | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

def load-existing-incident-fingerprints [incidents_dir: string]: nothing -> list<string> {
    if not ($incidents_dir | path exists) {
        return []
    }
    let files = (try { glob $"($incidents_dir)/*.json" } catch { [] })
    mut fps: list<string> = []
    for f in $files {
        if ($f | str ends-with ".sim.json") or ($f | str ends-with ".tmp") {
            continue
        }
        let parsed = (try { open $f } catch { null })
        if $parsed == null {
            continue
        }
        let raw_fp = (
            $parsed.incident_blake3?
            | default ($parsed.incident_fingerprint? | default ($parsed.mneme_incident?.incident_blake3? | default ""))
            | into string
        )
        let norm = (normalize-b3-hex $raw_fp)
        if ($norm | is-not-empty) and ($norm not-in $fps) {
            $fps = ($fps | append $norm)
        }
    }
    $fps | sort
}

def inspect-drift-report [drift_path: string]: nothing -> record {
    if not ($drift_path | path exists) {
        return {
            path: $drift_path
            readable: false
            drift_detected: false
            drift_count: 0
            scan_digest: ""
            observed_at_secs: 0
            drifts: []
            error: "drift-latest.json not found"
        }
    }
    let parsed = (try { open $drift_path } catch { null })
    if $parsed == null {
        return {
            path: $drift_path
            readable: false
            drift_detected: false
            drift_count: 0
            scan_digest: ""
            observed_at_secs: 0
            drifts: []
            error: "failed to parse drift-latest.json"
        }
    }
    let drifts = ($parsed.drifts? | default [])
    let drift_count = ($parsed.drift_count? | default ($drifts | length) | into int)
    let drift_detected = (($parsed.drift_detected? | default false) or ($drift_count > 0) or ($drifts | is-not-empty))
    {
        path: $drift_path
        readable: true
        drift_detected: $drift_detected
        drift_count: $drift_count
        scan_digest: ($parsed.scan_digest? | default "" | into string)
        observed_at_secs: ($parsed.observed_at_secs? | default 0 | into int)
        drifts: $drifts
        error: ""
    }
}

def probe-mneme [repo_root: string]: nothing -> record {
    let mneme_bin = (resolve-tool-bin "mneme")
    if ($mneme_bin | is-empty) {
        return {
            available: false
            path: ""
            version: ""
            architecture_checked: false
            architecture_consistent: false
            diagnostics_count: 0
        }
    }
    let ver_res = (try { ^$mneme_bin --version | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    let ver = if $ver_res.exit_code == 0 { $ver_res.stdout | str trim } else { "" }
    let arch_path = ($repo_root | path join "docs" "architecture.mneme")
    if not ($arch_path | path exists) {
        return {
            available: true
            path: $mneme_bin
            version: $ver
            architecture_checked: false
            architecture_consistent: false
            diagnostics_count: 0
        }
    }
    let chk_res = (try { ^$mneme_bin check --strict --json $arch_path | complete } catch { { exit_code: 1, stdout: "", stderr: "" } })
    let parsed = if $chk_res.exit_code == 0 {
        try { $chk_res.stdout | from json } catch { {} }
    } else {
        {}
    }
    {
        available: true
        path: $mneme_bin
        version: $ver
        architecture_checked: true
        architecture_consistent: ($parsed.consistent? | default false)
        diagnostics_count: ($parsed.diagnostics? | default [] | length)
    }
}

def probe-simple-tool [name: string]: nothing -> record {
    let bin = (resolve-tool-bin $name)
    {
        available: ($bin | is-not-empty)
        path: $bin
    }
}

# Scan fleet drift + recent failed Lattice runs, deduplicate by BLAKE3 fingerprint, export new
# incidents, verify mneme/octet/vein availability, and write a deterministic BLAKE3 receipt.
def "main scan" [
    --drift-file: string                         # Override path to drift-latest.json
    --lattice-data-dir: string                   # Override Lattice data directory
    --incidents-dir: string                      # Override exported incidents directory
    --receipt-out: string                        # Override receipt output path
    --max-failed-runs: int = $DEFAULT_MAX_FAILED_RUNS # Max recent failed Lattice runs to inspect
    --json                                       # Emit structured JSON receipt to stdout
] {
    let repo_root = (resolve-repo-root)
    let observed_at = (date now | format date "%s" | into int)
    let drift_path = if (($drift_file | default "" | str trim) | is-not-empty) {
        $drift_file | str trim
    } else {
        default-drift-path
    }
    let lattice_dir = if (($lattice_data_dir | default "" | str trim) | is-not-empty) {
        $lattice_data_dir | str trim
    } else {
        default-lattice-data-dir
    }
    let inc_dir = if (($incidents_dir | default "" | str trim) | is-not-empty) {
        $incidents_dir | str trim
    } else {
        default-incidents-dir
    }
    let receipt_path = if (($receipt_out | default "" | str trim) | is-not-empty) {
        $receipt_out | str trim
    } else {
        default-receipt-path
    }

    mkdir $inc_dir
    mut known_fps = (load-existing-incident-fingerprints $inc_dir)
    let existing_count = ($known_fps | length)

    let drift = (inspect-drift-report $drift_path)
    mut exported_incidents: list<record> = []
    mut seen_unique_fps: list<string> = []
    mut drift_exported_count = 0
    mut lattice_exported_count = 0
    mut dedup_count = 0
    mut warnings: list<string> = []

    if not $drift.readable {
        $warnings = ($warnings | append $"drift report unavailable: ($drift.error)")
    }

    # 1. Fingerprint and deduplicate any fleet drift alerts into incidents/.
    for d in $drift.drifts {
        let canonical_drift = ({ source: "fleet_drift_sentinel", drift: $d } | to json --raw)
        let fp = (blake3-hex $canonical_drift)
        if $fp not-in $seen_unique_fps {
            $seen_unique_fps = ($seen_unique_fps | append $fp)
        }
        if $fp in $known_fps {
            $dedup_count = ($dedup_count + 1)
            continue
        }
        let fp_short = (short-fp $fp)
        let out_path = ($inc_dir | path join $"drift-($fp_short).json")
        let drift_doc = {
            schema: "kiln2.drift-incident.v1"
            incident_blake3: $fp
            incident_fingerprint: $"b3:($fp)"
            source: "fleet_drift_sentinel"
            drift_scan_digest: $drift.scan_digest
            observed_at_secs: $observed_at
            drift: $d
            non_claims: $INCIDENT_COMPOUND_NON_CLAIMS
        }
        write-json-atomic $out_path $drift_doc
        $known_fps = ($known_fps | append $fp)
        $drift_exported_count = ($drift_exported_count + 1)
        $exported_incidents = ($exported_incidents | append {
            fingerprint: $"b3:($fp)"
            source: "fleet_drift_sentinel"
            run_id: ""
            workflow_id: ""
            failed_node_id: ""
            incident_path: $out_path
            sim_fixture_path: ""
        })
    }

    # 2. Query recent failed Lattice runs and export new unique incident fingerprints.
    let lattice_bin = (resolve-tool-bin "lattice")
    mut total_runs = 0
    mut total_failed_runs = 0
    mut inspected_failed_runs = 0
    let lattice_available = (($lattice_bin | is-not-empty) and ($lattice_dir | path exists))

    if not $lattice_available {
        $warnings = ($warnings | append $"lattice unavailable or data-dir missing: ($lattice_dir)")
    } else {
        let list_res = (try {
            ^$lattice_bin --data-dir $lattice_dir runs list --output json | complete
        } catch {|e|
            { exit_code: 1, stdout: "", stderr: ($e.msg? | default "lattice runs list failed") }
        })
        if $list_res.exit_code != 0 {
            $warnings = ($warnings | append $"lattice runs list failed: ($list_res.stderr | str trim)")
        } else {
            let runs = (try { $list_res.stdout | from json } catch { [] })
            $total_runs = ($runs | length)
            let failed_runs = (
                $runs
                | where {|r| ($r.status? | default "" | str lowercase) == "failed" }
                | sort-by {|r| $r.run_id? | default 0 | into int } --reverse
            )
            $total_failed_runs = ($failed_runs | length)
            let window = ($failed_runs | first $max_failed_runs)
            $inspected_failed_runs = ($window | length)

            for run in $window {
                let rid = ($run.run_id? | default "" | into string | str trim)
                if ($rid | is-empty) {
                    continue
                }
                let exp_res = (try {
                    ^$lattice_bin --data-dir $lattice_dir runs export-incident --run-id $rid --json | complete
                } catch {|e|
                    { exit_code: 1, stdout: "", stderr: ($e.msg? | default "export-incident failed") }
                })
                if $exp_res.exit_code != 0 {
                    $warnings = ($warnings | append $"export-incident failed for run ($rid): ($exp_res.stderr | str trim)")
                    continue
                }
                let exp_doc = (try { $exp_res.stdout | from json } catch { null })
                if $exp_doc == null {
                    $warnings = ($warnings | append $"invalid JSON from export-incident for run ($rid)")
                    continue
                }
                let raw_fp = ($exp_doc.incident_blake3? | default "" | into string)
                let norm_fp = (normalize-b3-hex $raw_fp)
                let fp = if ($norm_fp | is-not-empty) {
                    $norm_fp
                } else {
                    blake3-hex ({
                        workflow_id: ($exp_doc.workflow_id? | default "")
                        workflow_revision: ($exp_doc.workflow_revision? | default "")
                        failed_node_id: ($exp_doc.failed_node_id? | default "")
                        failed_node_kind: ($exp_doc.failed_node_kind? | default "")
                    } | to json --raw)
                }

                if $fp not-in $seen_unique_fps {
                    $seen_unique_fps = ($seen_unique_fps | append $fp)
                }
                if $fp in $known_fps {
                    $dedup_count = ($dedup_count + 1)
                    continue
                }

                let fp_short = (short-fp $fp)
                let inc_out = ($inc_dir | path join $"lattice-($fp_short).json")
                let sim_out = ($inc_dir | path join $"lattice-($fp_short).sim.json")
                let write_res = (try {
                    ^$lattice_bin --data-dir $lattice_dir runs export-incident --run-id $rid --out $inc_out --sim-out $sim_out --json | complete
                } catch {|e|
                    { exit_code: 1, stdout: "", stderr: ($e.msg? | default "export-incident write failed") }
                })
                if $write_res.exit_code != 0 {
                    $warnings = ($warnings | append $"export-incident write failed for run ($rid): ($write_res.stderr | str trim)")
                    continue
                }

                $known_fps = ($known_fps | append $fp)
                $lattice_exported_count = ($lattice_exported_count + 1)
                $exported_incidents = ($exported_incidents | append {
                    fingerprint: $"b3:($fp)"
                    source: "lattice_run_failure"
                    run_id: $rid
                    workflow_id: ($exp_doc.workflow_id? | default "" | into string)
                    failed_node_id: ($exp_doc.failed_node_id? | default "" | into string)
                    incident_path: $inc_out
                    sim_fixture_path: $sim_out
                })
            }
        }
    }

    # 3. Probe compounding toolchain readiness (`mneme`, `cargo-octet`, `vein`).
    let mneme_info = (probe-mneme $repo_root)
    let octet_info = (probe-simple-tool "cargo-octet")
    let vein_info = (probe-simple-tool "vein")

    let sorted_seen_fps = ($seen_unique_fps | sort | each {|h| $"b3:($h)" })
    let sorted_known_fps = ($known_fps | sort | each {|h| $"b3:($h)" })

    let deterministic_core = {
        schema: "kiln2.incident-compound-scan.v1"
        drift_detected: $drift.drift_detected
        drift_count: $drift.drift_count
        drift_scan_digest: $drift.scan_digest
        seen_unique_fingerprints: $sorted_seen_fps
        known_fingerprints: $sorted_known_fps
        mneme_available: $mneme_info.available
        mneme_architecture_consistent: $mneme_info.architecture_consistent
        octet_available: $octet_info.available
        vein_available: $vein_info.available
    }
    let state_digest_hex = (blake3-hex ($deterministic_core | to json --raw))

    let report_body = {
        schema: "kiln2.incident-compound-scan.v1"
        observed_at_secs: $observed_at
        nix_invocations: $NIX_INVOCATIONS
        ok: true
        deterministic_state_digest: $"b3:($state_digest_hex)"
        drift_report: {
            path: $drift.path
            readable: $drift.readable
            drift_detected: $drift.drift_detected
            drift_count: $drift.drift_count
            scan_digest: $drift.scan_digest
            new_incidents_exported: $drift_exported_count
        }
        lattice_runs: {
            data_dir: $lattice_dir
            lattice_available: $lattice_available
            total_runs: $total_runs
            total_failed_runs: $total_failed_runs
            inspected_failed_runs: $inspected_failed_runs
            max_failed_runs: $max_failed_runs
            unique_fingerprints_seen: ($sorted_seen_fps | length)
            new_incidents_exported: $lattice_exported_count
            deduplicated_count: $dedup_count
        }
        incidents_dir: $inc_dir
        existing_incident_count: $existing_count
        total_known_incident_count: ($sorted_known_fps | length)
        new_incidents_exported: ($exported_incidents | length)
        exported_incidents: $exported_incidents
        tooling: {
            lattice: { available: $lattice_available, path: $lattice_bin }
            mneme: $mneme_info
            octet: $octet_info
            vein: $vein_info
        }
        warnings: $warnings
        receipt_path: $receipt_path
        non_claims: $INCIDENT_COMPOUND_NON_CLAIMS
    }
    let receipt_digest_hex = (blake3-hex ($report_body | to json --raw))
    let report = ($report_body | insert receipt_digest $"b3:($receipt_digest_hex)")

    write-json-atomic $receipt_path $report

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2 Incident Compound: ok=($report.ok) drift=($drift.drift_count) failed_inspected=($inspected_failed_runs)/($total_failed_runs) new_exported=($exported_incidents | length) dedup=($dedup_count) mneme=($mneme_info.available) digest=($report.deterministic_state_digest)"
    }
}

# Install and enable the zero-Nix user systemd service and timer for kiln2-incident-compound.
def "main install-unit" [
    --interval: string = "15min" # Systemd OnUnitActiveSec interval
    --json                       # Emit structured JSON output
] {
    let repo_root = (resolve-repo-root)
    let nu_bin = (resolve-mantle-nu)
    let nu_dir = ($nu_bin | path dirname)
    let path_env = ([
        ($env.HOME | path join ".local" "bin")
        ($env.HOME | path join ".cargo" "bin")
        $nu_dir
        "/run/current-system/sw/bin"
    ] | str join ":")
    let unit_dir = ($env.HOME | path join ".config" "systemd" "user")
    mkdir $unit_dir

    let svc_path = ($unit_dir | path join "kiln2-incident-compound.service")
    let tmr_path = ($unit_dir | path join "kiln2-incident-compound.timer")

    let svc_text = ([
        "[Unit]"
        "Description=kiln2 Automatic Failure-to-Invariant Compounding Scanner (zero-Nix)"
        "After=network-online.target"
        ""
        "[Service]"
        "Type=oneshot"
        $"WorkingDirectory=($repo_root)"
        $"Environment=PATH=($path_env)"
        $"ExecStart=($nu_bin) --no-config-file scripts/kiln2_incident_compound.nu scan --json"
        "StandardOutput=journal"
        "StandardError=journal"
        "NoNewPrivileges=yes"
        ""
    ] | str join "\n")

    let tmr_text = ([
        "[Unit]"
        $"Description=Run kiln2 incident compounding scan every ($interval)"
        ""
        "[Timer]"
        "OnBootSec=3min"
        $"OnUnitActiveSec=($interval)"
        "Unit=kiln2-incident-compound.service"
        ""
        "[Install]"
        "WantedBy=timers.target"
        ""
    ] | str join "\n")

    $svc_text | save --force $svc_path
    $tmr_text | save --force $tmr_path

    let reload = (^systemctl --user daemon-reload | complete)
    let enable = (^systemctl --user enable --now kiln2-incident-compound.timer | complete)
    let ok = ($reload.exit_code == 0 and $enable.exit_code == 0)
    let report = {
        schema: "kiln2.incident-compound-install.v1"
        ok: $ok
        nix_invocations: $NIX_INVOCATIONS
        nu_binary: $nu_bin
        service_path: $svc_path
        timer_path: $tmr_path
        interval: $interval
        non_claims: $INCIDENT_COMPOUND_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2-incident-compound installed: ok=($ok) nu=($nu_bin) timer=($tmr_path)"
    }
    if not $ok {
        exit 1
    }
}

# Automatic Failure-to-Invariant Compounding CLI for kiln2.
def main [] {
    print "Usage: nu --no-config-file scripts/kiln2_incident_compound.nu <scan|install-unit> [--json]"
}
