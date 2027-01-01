#!/usr/bin/env nu
# Pure-Nushell Persistent SSE Cockpit Event Watcher for OnixResearch/kiln2.
#
# Maintains a persistent Server-Sent Events subscription against
# `GET <endpoint>/v1/events/stream`, logs concise structured event receipts to
# stdout (systemd journal), and writes atomic state receipts to
# `~/.local/state/kiln2/cockpit-watch-latest.json` so `active_sse_conns >= 1`
# continuously and live mutations stream end-to-end.
#
# Zero `.py`/`.sh`, zero SQLite, zero `nix` invocations, zero static Bearer
# tokens, zero hardcoded host home paths, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/kiln2_cockpit_watch.nu watch [--endpoint http://127.0.0.1:8096]
#   nu scripts/kiln2_cockpit_watch.nu install-unit [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_RECONNECT_SECS = 3
const NIX_INVOCATIONS = 0

const COCKPIT_WATCH_NON_CLAIMS = [
    "receiving SSE cockpit frames proves live event-stream connectivity and sequence observation only; it does not grant write authority or verify downstream workflow completion"
    "local cockpit-watch-latest.json is an observational receipt and never acts as consensus state"
]

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def state-receipt-path []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "cockpit-watch-latest.json"
}

def resolve-repo-root []: nothing -> string {
    let script_dir = ($env.FILE_PWD? | default (pwd | path join "scripts"))
    let candidate = ($script_dir | path dirname)
    if (($candidate | path join "scripts" "kiln2_cockpit_watch.nu") | path exists) {
        $candidate
    } else {
        pwd
    }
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

def write-receipt-atomic [path: string, report: record]: nothing -> nothing {
    let dir = ($path | path dirname)
    mkdir $dir
    let tmp_path = $"($path).tmp"
    ($report | to json --indent 2) | save --force $tmp_path
    mv --force $tmp_path $path
}

def summarize-sse-data [event_name: string, event_id: string, raw_data: string]: nothing -> record {
    let parsed = (try { $raw_data | from json } catch { {} })
    let seq = (
        try {
            let s1 = ($parsed.sequence? | default null)
            let s2 = ($parsed.snapshot?.sequence? | default null)
            if $s1 != null {
                $s1 | into int
            } else if $s2 != null {
                $s2 | into int
            } else if ($event_id =~ '^[0-9]+$') {
                $event_id | into int
            } else {
                0
            }
        } catch {
            0
        }
    )
    let digest = (
        $parsed.state_digest?
        | default ($parsed.snapshot?.state_digest? | default "")
        | into string
    )
    let schema = ($parsed.schema? | default "" | into string)
    {
        event: $event_name
        id: $event_id
        sequence: $seq
        state_digest: $digest
        payload_schema: $schema
        bytes: ($raw_data | str length)
    }
}

# Subscribe continuously to kiln2's live SSE event stream and log structured event receipts.
def "main watch" [
    --endpoint: string = $DEFAULT_ENDPOINT          # kiln2 HTTP endpoint serving /v1/events/stream
    --reconnect-secs: int = $DEFAULT_RECONNECT_SECS # Backoff seconds before reconnecting after stream EOF
    --max-events: int = 0                           # Optional bounded event count for smoke tests (0 = persistent)
] {
    let base = (trim-slash $endpoint)
    let stream_url = $"($base)/v1/events/stream"
    let receipt_path = (state-receipt-path)

    mut total_events = 0
    mut reconnects = 0

    loop {
        let connect_ts = (date now | format date "%Y-%m-%dT%H:%M:%SZ")
        print $"[($connect_ts)] kiln2-cockpit-watch connecting url=($stream_url) reconnects=($reconnects)"

        mut cur_event = "message"
        mut cur_id = ""
        mut stop_now = false

        try {
            for line in (http get --raw $stream_url | lines) {
                if ($line | str starts-with "event:") {
                    $cur_event = ($line | str substring 6.. | str trim)
                } else if ($line | str starts-with "id:") {
                    $cur_id = ($line | str substring 3.. | str trim)
                } else if ($line | str starts-with "data:") {
                    let raw_data = ($line | str substring 5.. | str trim)
                    let summary = (summarize-sse-data $cur_event $cur_id $raw_data)
                    $total_events = $total_events + 1
                    let now_secs = (date now | format date "%s" | into int)
                    let now_iso = (date now | format date "%Y-%m-%dT%H:%M:%SZ")
                    print $"[($now_iso)] sse_receipt count=($total_events) event=($summary.event) id=($summary.id) seq=($summary.sequence) bytes=($summary.bytes) digest=($summary.state_digest)"
                    let receipt = {
                        schema: "kiln2.cockpit-watch.v1"
                        ok: true
                        nix_invocations: $NIX_INVOCATIONS
                        stream_url: $stream_url
                        observed_at_secs: $now_secs
                        events_received: $total_events
                        reconnects: $reconnects
                        last_event: $summary
                        non_claims: $COCKPIT_WATCH_NON_CLAIMS
                    }
                    write-receipt-atomic $receipt_path $receipt
                    if ($max_events > 0) and ($total_events >= $max_events) {
                        $stop_now = true
                        break
                    }
                } else if ($line | str starts-with ": keepalive") {
                    let now_secs = (date now | format date "%s" | into int)
                    let now_iso = (date now | format date "%Y-%m-%dT%H:%M:%SZ")
                    print $"[($now_iso)] sse_keepalive count=($total_events) last_id=($cur_id)"
                    let receipt = {
                        schema: "kiln2.cockpit-watch.v1"
                        ok: true
                        nix_invocations: $NIX_INVOCATIONS
                        stream_url: $stream_url
                        observed_at_secs: $now_secs
                        events_received: $total_events
                        reconnects: $reconnects
                        last_keepalive_secs: $now_secs
                        non_claims: $COCKPIT_WATCH_NON_CLAIMS
                    }
                    write-receipt-atomic $receipt_path $receipt
                }
            }
        } catch {|e|
            let err_iso = (date now | format date "%Y-%m-%dT%H:%M:%SZ")
            print -e $"[($err_iso)] kiln2-cockpit-watch stream error: ($e.msg? | default 'unknown')"
        }

        if $stop_now {
            break
        }
        $reconnects = $reconnects + 1
        sleep ($reconnect_secs * 1sec)
    }
}

# Install and enable the zero-Nix persistent user systemd service for kiln2-cockpit-watch.
def "main install-unit" [
    --endpoint: string = $DEFAULT_ENDPOINT # kiln2 HTTP endpoint for /v1/events/stream
    --json                                 # Emit structured JSON output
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

    let svc_path = ($unit_dir | path join "kiln2-cockpit-watch.service")
    let base = (trim-slash $endpoint)

    let svc_text = ([
        "[Unit]"
        "Description=kiln2 Persistent SSE Cockpit Event Stream Watcher (zero-Nix)"
        "After=network-online.target"
        ""
        "[Service]"
        "Type=simple"
        $"WorkingDirectory=($repo_root)"
        $"Environment=PATH=($path_env)"
        $"ExecStart=($nu_bin) --no-config-file scripts/kiln2_cockpit_watch.nu watch --endpoint ($base)"
        "Restart=always"
        "RestartSec=3s"
        "StandardOutput=journal"
        "StandardError=journal"
        "NoNewPrivileges=yes"
        ""
        "[Install]"
        "WantedBy=default.target"
        ""
    ] | str join "\n")

    $svc_text | save --force $svc_path

    let reload = (^systemctl --user daemon-reload | complete)
    let enable = (^systemctl --user enable --now kiln2-cockpit-watch.service | complete)
    let ok = ($reload.exit_code == 0 and $enable.exit_code == 0)
    let report = {
        schema: "kiln2.cockpit-watch-install.v1"
        ok: $ok
        nix_invocations: $NIX_INVOCATIONS
        nu_binary: $nu_bin
        service_path: $svc_path
        endpoint: $base
        non_claims: $COCKPIT_WATCH_NON_CLAIMS
    }
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"kiln2-cockpit-watch installed: ok=($ok) nu=($nu_bin) service=($svc_path)"
    }
    if not $ok {
        exit 1
    }
}

# Persistent SSE Cockpit Event Watcher CLI for kiln2.
def main [] {
    print "Usage: nu scripts/kiln2_cockpit_watch.nu <watch|install-unit> [--endpoint http://127.0.0.1:8096]"
}
