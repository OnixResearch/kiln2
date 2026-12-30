#!/usr/bin/env nu
# Pure-Nushell Wave 18 Leap #2: Ed25519 QUIC FastCDC Delta Service & Zero-`cat|ssh` Deploy CLI.
#
# Operates over live `kiln2-cas-quic.service` (`mantle store delta serve --transport quic`,
# ALPN `/onix/mantle-delta/1`) across `britton-desktop` and `aspen3`, verified by pinned
# 32-byte Ed25519 endpoint IDs and BLAKE3 content addressing.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero hardcoded host home paths, zero `scp`,
# zero `cat | ssh` payload piping, zero placeholder hex digests, zero echoed secrets,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/mantle_quic_delta.nu status [--peers-file /etc/kiln2/cas-quic-peers.json] [--aspen3-ssh root@100.108.13.4] [--json]
#   nu scripts/mantle_quic_delta.nu publish --file <path> [--cas-dir /var/lib/kiln2/cas] [--json]
#   nu scripts/mantle_quic_delta.nu pull --addr <host:9455> --endpoint-id <ed25519_hex> --hash <64-hex> --out <path> [--basis <prev_file>] [--min-savings-bps 0] [--max-payload-bytes 67108864] [--json]
#   nu scripts/mantle_quic_delta.nu deploy-delta --file <new_bin> --basis <prev_bin> --remote-host aspen3 --dest <store_path> [--peers-file /etc/kiln2/cas-quic-peers.json] [--cas-dir /var/lib/kiln2/cas] [--remote-ssh root@100.108.13.4] [--min-savings-bps 0] [--executable] [--json]

const DEFAULT_CAS_DIR = "/var/lib/kiln2/cas"
const DEFAULT_PEERS_FILE = "/etc/kiln2/cas-quic-peers.json"
const DEFAULT_ASPEN3_SSH = "root@100.108.13.4"
const DEFAULT_LOCAL_ROOT_SSH = "root@localhost"
const DEFAULT_SERVICE_NAME = "kiln2-cas-quic.service"
const DEFAULT_SYSTEM_MANTLE = "/run/current-system/sw/bin/mantle"
const DEFAULT_MAX_PAYLOAD_BYTES = 67108864
const QUIC_ALPN = "/onix/mantle-delta/1"
const NIX_INVOCATIONS = 0

const DELTA_NON_CLAIMS = [
    "Ed25519 QUIC FastCDC delta transfer verifies transport peer identity and target BLAKE3 parity but does not itself authorize service cutover or systemd unit mutation"
    "FastCDC chunk reuse across independently compiled static musl ELF binaries depends on instruction/symbol layout stability; passing --min-savings-bps 0 exercises VerifiedDelta whenever wire_bytes < target_bytes"
    "deploy-delta uses SSH solely as a control-plane trigger for remote mantle store delta pull and b3sum verification; zero artifact payload bytes are sent via scp or cat|ssh pipes"
    "status checks reflect live systemd and CAS directory state at observation time only and do not guarantee future uptime across network partitions"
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

def normalize-hex64 [raw: string, label: string]: nothing -> string {
    let cleaned = ($raw | str trim | str replace -r '^b3:' '' | str lowercase)
    if (not ($cleaned =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $cleaned) {
        error make { msg: $"invalid or placeholder 64-hex ($label): ($raw)" }
    }
    $cleaned
}

def find-mantle []: nothing -> string {
    if ($DEFAULT_SYSTEM_MANTLE | path exists) {
        $DEFAULT_SYSTEM_MANTLE
    } else {
        let path_hit = (which mantle | get -o 0.path | default "")
        if ($path_hit | is-not-empty) {
            $path_hit
        } else {
            error make { msg: "mantle CLI not found at /run/current-system/sw/bin/mantle or in PATH" }
        }
    }
}

def blake3-file [file_path: string]: nothing -> string {
    if not ($file_path | path exists) {
        error make { msg: $"file does not exist: ($file_path)" }
    }
    let out = (^b3sum --no-names $file_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed for ($file_path): ($out.stderr | str trim)" }
    }
    normalize-hex64 ($out.stdout | str trim) "BLAKE3 digest"
}

def parse-kv-lines [raw: string]: nothing -> record {
    mut acc = {
        Id: ""
        ActiveState: ""
        SubState: ""
        NRestarts: "0"
        FragmentPath: ""
        ExecStart: ""
    }
    for line in ($raw | lines) {
        let trimmed = ($line | str trim)
        if ($trimmed | is-empty) { continue }
        let idx = ($trimmed | str index-of "=")
        if $idx <= 0 { continue }
        let key = ($trimmed | str substring 0..<$idx)
        let val = ($trimmed | str substring ($idx + 1)..)
        if $key in ["Id", "ActiveState", "SubState", "NRestarts", "FragmentPath", "ExecStart"] {
            $acc = ($acc | upsert $key $val)
        }
    }
    $acc
}

def extract-endpoint-id-from-journal [journal_text: string]: nothing -> string {
    let matches = (
        $journal_text
        | lines
        | where {|l| ($l | str contains "endpoint_id=") }
    )
    if ($matches | is-empty) {
        return ""
    }
    let last_line = ($matches | last)
    let captured = ($last_line | parse -r 'endpoint_id=(?P<id>[0-9a-f]{64})')
    if ($captured | is-empty) {
        return ""
    }
    $captured.0.id
}

def read-peers-config [peers_file: string]: nothing -> record {
    if not ($peers_file | path exists) {
        error make { msg: $"peers config not found: ($peers_file)" }
    }
    let cfg = (open --raw $peers_file | from json)
    let peers = ($cfg.peers? | default {})
    if ($peers | is-empty) {
        error make { msg: $"peers config ($peers_file) has no peers entries" }
    }
    $cfg
}

def inspect-local-host [peers_cfg: record, cas_dir: string]: nothing -> record {
    let show_out = (^systemctl show -p Id,ActiveState,SubState,NRestarts,FragmentPath,ExecStart $DEFAULT_SERVICE_NAME | complete)
    if $show_out.exit_code != 0 {
        error make { msg: $"local systemctl show failed: ($show_out.stderr | str trim)" }
    }
    let kv = (parse-kv-lines $show_out.stdout)
    let n_restarts = (try { $kv.NRestarts | into int } catch { -1 })
    let wants_link = "/usr/local/lib/systemd/system/multi-user.target.wants/kiln2-cas-quic.service"
    let enabled_reboot_safe = ($wants_link | path exists)

    let cas_blobs = if ($cas_dir | path exists) {
        ls -a $cas_dir
        | where {|e|
            let base = ($e.name | path basename)
            ($e.type == "file") and ($base =~ '^[0-9a-f]{64}$')
        }
    } else {
        []
    }
    let blob_count = ($cas_blobs | length)
    let total_bytes = if $blob_count > 0 {
        ($cas_blobs | get size | math sum | into int)
    } else {
        0
    }

    let peer_rec = ($peers_cfg.peers? | get -o "britton-desktop" | default {})
    let configured_ep = ($peer_rec.endpoint_id? | default "")
    let configured_addr = ($peer_rec.addr? | default "")
    let journal_out = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $DEFAULT_LOCAL_ROOT_SSH "journalctl -u kiln2-cas-quic.service -n 20 --no-pager" | complete)
    let live_ep = if $journal_out.exit_code == 0 {
        extract-endpoint-id-from-journal $journal_out.stdout
    } else {
        ""
    }
    let endpoint_matches_live = if ($live_ep | is-not-empty) {
        $live_ep == $configured_ep
    } else {
        false
    }

    let healthy = (
        ($kv.ActiveState == "active")
        and ($kv.SubState == "running")
        and ($n_restarts == 0)
        and $enabled_reboot_safe
        and ($configured_ep =~ '^[0-9a-f]{64}$')
        and (not (has-placeholder-hex-run $configured_ep))
    )

    {
        host: "britton-desktop"
        service: $DEFAULT_SERVICE_NAME
        active_state: $kv.ActiveState
        sub_state: $kv.SubState
        n_restarts: $n_restarts
        fragment_path: $kv.FragmentPath
        enabled_reboot_safe: $enabled_reboot_safe
        addr: $configured_addr
        endpoint_id: $configured_ep
        live_journal_endpoint_id: $live_ep
        endpoint_matches_live_journal: $endpoint_matches_live
        cas_dir: $cas_dir
        cas_blob_count: $blob_count
        cas_total_bytes: $total_bytes
        healthy: $healthy
    }
}

def inspect-remote-host [peers_cfg: record, remote_ssh: string, cas_dir: string]: nothing -> record {
    let nu_blob_expr = (
        'let d = "' + $cas_dir + '"; '
        + 'if ($d | path exists) { '
        + 'ls -a $d | where {|e| ($e.type == "file") and (($e.name | path basename) =~ "^[0-9a-f]{64}$") } '
        + '| select name size | to json -r } else { "[]" }'
    )
    let remote_cmd = (
        $"systemctl show -p Id,ActiveState,SubState,NRestarts,FragmentPath,ExecStart ($DEFAULT_SERVICE_NAME); "
        + "echo '---WANTS---'; "
        + "test -L /usr/local/lib/systemd/system/multi-user.target.wants/kiln2-cas-quic.service && echo yes || echo no; "
        + "echo '---BLOBS---'; "
        + "nu --no-config-file -c '" + $nu_blob_expr + "'; "
        + "echo '---JOURNAL---'; "
        + "journalctl -u kiln2-cas-quic.service -n 20 --no-pager"
    )
    let out = (^ssh -o BatchMode=yes -o ConnectTimeout=8 $remote_ssh $remote_cmd | complete)
    if $out.exit_code != 0 {
        error make { msg: $"remote status inspection failed on ($remote_ssh): ($out.stderr | str trim)" }
    }

    let parts_w = ($out.stdout | split row "---WANTS---")
    let show_raw = ($parts_w | get -o 0 | default "")
    let after_w = ($parts_w | get -o 1 | default "")
    let parts_b = ($after_w | split row "---BLOBS---")
    let wants_raw = ($parts_b | get -o 0 | default "" | str trim)
    let after_b = ($parts_b | get -o 1 | default "")
    let parts_j = ($after_b | split row "---JOURNAL---")
    let blobs_raw = ($parts_j | get -o 0 | default "[]" | str trim)
    let journal_raw = ($parts_j | get -o 1 | default "")

    let kv = (parse-kv-lines $show_raw)
    let n_restarts = (try { $kv.NRestarts | into int } catch { -1 })
    let enabled_reboot_safe = ($wants_raw == "yes")
    let blobs = (try { $blobs_raw | from json } catch { [] })
    let blob_count = ($blobs | length)
    let total_bytes = if $blob_count > 0 {
        ($blobs | get size | math sum | into int)
    } else {
        0
    }

    let peer_rec = ($peers_cfg.peers? | get -o "aspen3" | default {})
    let configured_ep = ($peer_rec.endpoint_id? | default "")
    let configured_addr = ($peer_rec.addr? | default "")
    let live_ep = (extract-endpoint-id-from-journal $journal_raw)
    let endpoint_matches_live = if ($live_ep | is-not-empty) {
        $live_ep == $configured_ep
    } else {
        false
    }

    let healthy = (
        ($kv.ActiveState == "active")
        and ($kv.SubState == "running")
        and ($n_restarts == 0)
        and $enabled_reboot_safe
        and ($configured_ep =~ '^[0-9a-f]{64}$')
        and (not (has-placeholder-hex-run $configured_ep))
    )

    {
        host: "aspen3"
        service: $DEFAULT_SERVICE_NAME
        active_state: $kv.ActiveState
        sub_state: $kv.SubState
        n_restarts: $n_restarts
        fragment_path: $kv.FragmentPath
        enabled_reboot_safe: $enabled_reboot_safe
        addr: $configured_addr
        endpoint_id: $configured_ep
        live_journal_endpoint_id: $live_ep
        endpoint_matches_live_journal: $endpoint_matches_live
        cas_dir: $cas_dir
        cas_blob_count: $blob_count
        cas_total_bytes: $total_bytes
        healthy: $healthy
    }
}

def try-direct-publish [src_abs: string, cas_dir: string, hex: string]: nothing -> bool {
    let dest = ($cas_dir | path join $hex)
    let tmp = ($cas_dir | path join $".tmp-($hex)-(date now | format date '%s%f')")
    let cp_res = (try {
        cp $src_abs $tmp
        true
    } catch {
        false
    })
    if not $cp_res {
        return false
    }
    let ch_out = (^chmod 0444 $tmp | complete)
    if $ch_out.exit_code != 0 {
        try { rm -f $tmp }
        return false
    }
    let mv_out = (^mv -f $tmp $dest | complete)
    if $mv_out.exit_code != 0 {
        try { rm -f $tmp }
        return false
    }
    true
}

def publish-blob [file_path: string, cas_dir: string]: nothing -> record {
    if not ($file_path | path exists) {
        error make { msg: $"source file does not exist: ($file_path)" }
    }
    let src_abs = ($file_path | path expand)
    let meta = (ls -D $src_abs | get -o 0)
    if ($meta == null) or ($meta.type != "file") {
        error make { msg: $"source path is not a regular file: ($file_path)" }
    }
    let byte_len = ($meta.size | into int)
    let hex = (blake3-file $src_abs)
    let dest = ($cas_dir | path join $hex)

    mut already_present = false
    if ($dest | path exists) {
        let existing_hex = (blake3-file $dest)
        if $existing_hex == $hex {
            $already_present = true
        }
    }

    if not $already_present {
        if not ($cas_dir | path exists) {
            try { mkdir $cas_dir }
        }
        let direct_ok = (try-direct-publish $src_abs $cas_dir $hex)
        if not $direct_ok {
            if $cas_dir != $DEFAULT_CAS_DIR {
                error make { msg: $"unable to write CAS blob to ($cas_dir) (not writable)" }
            }
            let tmp_name = $".tmp-($hex)-(date now | format date '%s%f')"
            let tmp_path = ($cas_dir | path join $tmp_name)
            let remote_args = [
                "-o" "BatchMode=yes"
                "-o" "ConnectTimeout=5"
                $DEFAULT_LOCAL_ROOT_SSH
                "install" "-m" "0444" "-o" "molten" "-g" "brittonr" $src_abs $tmp_path
                "&&" "mv" "-f" $tmp_path $dest
            ]
            let inst_out = (^ssh ...$remote_args | complete)
            if $inst_out.exit_code != 0 {
                error make { msg: $"atomic CAS install failed: ($inst_out.stderr | str trim)" }
            }
        }
        let verified_hex = (blake3-file $dest)
        if $verified_hex != $hex {
            error make { msg: $"post-publish BLAKE3 verification mismatch: expected ($hex), got ($verified_hex)" }
        }
    }

    {
        schema: "kiln2.mantle-quic-publish.v1"
        ok: true
        blake3: $"b3:($hex)"
        hex: $hex
        bytes: $byte_len
        cas_path: $dest
        mode: "0444"
        already_present: $already_present
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $DELTA_NON_CLAIMS
    }
}

def compute-savings-metrics [pull_json: record]: nothing -> record {
    let target_bytes = ($pull_json.target_bytes? | default 0 | into int)
    let wire_bytes = ($pull_json.wire_bytes? | default $target_bytes | into int)
    let framed_wire_bytes = ($pull_json.framed_wire_bytes? | default $wire_bytes | into int)
    let wire_saved = ($target_bytes - $wire_bytes)
    let framed_saved = ($target_bytes - $framed_wire_bytes)
    let savings_bps = ($pull_json.savings_bps? | default 0 | into int)
    let wire_saved_pct = if $target_bytes > 0 {
        (($wire_saved | into float) * 100.0 / ($target_bytes | into float)) | math round --precision 3
    } else {
        0.0
    }
    {
        mode: ($pull_json.mode? | default "unknown")
        target_bytes: $target_bytes
        wire_bytes: $wire_bytes
        framed_wire_bytes: $framed_wire_bytes
        wire_bytes_saved: $wire_saved
        framed_bytes_saved: $framed_saved
        savings_bps: $savings_bps
        wire_saved_pct: $wire_saved_pct
        wire_ratio_ppm: ($pull_json.wire_ratio_ppm? | default 1000000 | into int)
        framed_wire_ratio_ppm: ($pull_json.framed_wire_ratio_ppm? | default 1000000 | into int)
        fallback_reason: ($pull_json.fallback_reason? | default null)
    }
}

# Pure-Nushell Wave 18 Ed25519 QUIC FastCDC Delta CLI.
def main [] {
    help main
}

# Inspect live kiln2-cas-quic.service, Ed25519 endpoint IDs, and CAS blob counts on britton-desktop and aspen3.
def "main status" [
    --peers-file: string = "/etc/kiln2/cas-quic-peers.json"
    --cas-dir: string = "/var/lib/kiln2/cas"
    --aspen3-ssh: string = "root@100.108.13.4"
    --json
] {
    let peers_cfg = (read-peers-config $peers_file)
    let local_host = (inspect-local-host $peers_cfg $cas_dir)
    let remote_host = (inspect-remote-host $peers_cfg $aspen3_ssh $cas_dir)
    let all_ok = ($local_host.healthy and $remote_host.healthy)

    let report = {
        schema: "kiln2.mantle-quic-status.v1"
        ok: $all_ok
        observed_at_secs: ((date now | into int) // 1_000_000_000)
        transport: "quic"
        alpn: $QUIC_ALPN
        peers_file: $peers_file
        nix_invocations: $NIX_INVOCATIONS
        hosts: {
            britton_desktop: $local_host
            aspen3: $remote_host
        }
        non_claims: $DELTA_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"kiln2-cas-quic status: ok=($all_ok)"
        print $"  britton-desktop: ($local_host.active_state)/($local_host.sub_state) restarts=($local_host.n_restarts) blobs=($local_host.cas_blob_count) ep=($local_host.endpoint_id)"
        print $"  aspen3:          ($remote_host.active_state)/($remote_host.sub_state) restarts=($remote_host.n_restarts) blobs=($remote_host.cas_blob_count) ep=($remote_host.endpoint_id)"
    }

    if not $all_ok {
        exit 1
    }
}

# Compute real BLAKE3 digest and atomically publish a file as 0444 into <cas-dir>/<64-hex>.
def "main publish" [
    --file: string
    --cas-dir: string = "/var/lib/kiln2/cas"
    --json
] {
    let res = (publish-blob $file $cas_dir)
    if $json {
        print ($res | to json -i 2)
    } else {
        print $"published ($res.blake3) \(($res.bytes) B\) -> ($res.cas_path) already_present=($res.already_present)"
    }
}

# Pull a verified blob or FastCDC delta over Ed25519-authenticated QUIC (ALPN /onix/mantle-delta/1).
def "main pull" [
    --addr: string
    --endpoint-id: string
    --hash: string
    --out: string
    --basis: string = ""
    --min-savings-bps: int = 0
    --max-payload-bytes: int = 67108864
    --json
] {
    let ep_hex = (normalize-hex64 $endpoint_id "Ed25519 endpoint_id")
    let target_hex = (normalize-hex64 $hash "target BLAKE3 hash")
    let mantle_bin = (find-mantle)

    let out_parent = ($out | path dirname)
    if ($out_parent | is-not-empty) and (not ($out_parent | path exists)) {
        mkdir $out_parent
    }

    mut args = [
        "store" "delta" "pull"
        "--transport" "quic"
        "--from" $addr
        "--endpoint-id" $ep_hex
        "--target-digest" $target_hex
        "--output" $out
        "--min-savings-bps" ($min_savings_bps | into string)
        "--max-payload-bytes" ($max_payload_bytes | into string)
        "--json"
    ]
    if ($basis | is-not-empty) {
        if not ($basis | path exists) {
            error make { msg: $"local basis file does not exist: ($basis)" }
        }
        $args = ($args | append ["--base" $basis])
    }

    let pull_out = (^$mantle_bin ...$args | complete)
    if $pull_out.exit_code != 0 {
        error make {
            msg: $"mantle store delta pull failed \(exit=($pull_out.exit_code)\): ($pull_out.stderr | str trim) ($pull_out.stdout | str trim)"
        }
    }

    let pull_json = (try {
        $pull_out.stdout | str trim | from json
    } catch {
        error make { msg: $"failed to parse mantle pull JSON: ($pull_out.stdout | str trim)" }
    })

    let actual_hex = (blake3-file $out)
    if $actual_hex != $target_hex {
        try { rm -f $out }
        error make { msg: $"fail-closed BLAKE3 mismatch on pulled artifact: expected ($target_hex), got ($actual_hex)" }
    }

    let metrics = (compute-savings-metrics $pull_json)
    let report = {
        schema: "kiln2.mantle-quic-pull.v1"
        ok: true
        transport: "quic"
        alpn: ($pull_json.alpn? | default $QUIC_ALPN)
        addr: $addr
        endpoint_id: $ep_hex
        blake3: $"b3:($target_hex)"
        hex: $target_hex
        output_path: $out
        basis_path: (if ($basis | is-not-empty) { $basis } else { null })
        source_blake3: ($pull_json.source_blake3? | default null)
        b3sum_verified: true
        mantle_verified: ($pull_json.verified? | default false)
        nix_invocations: $NIX_INVOCATIONS
        metrics: $metrics
        non_claims: $DELTA_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"pulled ($report.blake3) via QUIC ($metrics.mode): wire=($metrics.wire_bytes) B / target=($metrics.target_bytes) B \(saved ($metrics.wire_bytes_saved) B, ($metrics.wire_saved_pct)%\)"
    }
}

# Publish locally and trigger remote host to pull ONLY the FastCDC delta over Ed25519 QUIC (zero scp, zero cat|ssh pipe).
def "main deploy-delta" [
    --file: string
    --basis: string
    --remote-host: string = "aspen3"
    --dest: string
    --peers-file: string = "/etc/kiln2/cas-quic-peers.json"
    --cas-dir: string = "/var/lib/kiln2/cas"
    --remote-ssh: string = "root@100.108.13.4"
    --min-savings-bps: int = 0
    --max-payload-bytes: int = 67108864
    --executable
    --json
] {
    if ($dest | is-empty) or (not ($dest | str starts-with "/")) {
        error make { msg: $"--dest must be an absolute target path on ($remote_host): ($dest)" }
    }
    if ($dest | str contains "..") {
        error make { msg: $"--dest must not contain path traversal segments: ($dest)" }
    }

    let peers_cfg = (read-peers-config $peers_file)
    let local_peer = ($peers_cfg.peers? | get -o "britton-desktop")
    if $local_peer == null {
        error make { msg: $"peers file ($peers_file) missing britton-desktop entry" }
    }
    let source_addr = ($local_peer.addr? | default "")
    let source_ep = (normalize-hex64 ($local_peer.endpoint_id? | default "") "britton-desktop endpoint_id")

    # 1. Publish new artifact into local CAS (0444, atomic).
    let pub = (publish-blob $file $cas_dir)
    let target_hex = $pub.hex

    # 2. Trigger remote Ed25519 QUIC FastCDC delta pull directly into --dest (zero scp, zero payload pipe).
    let dest_parent = ($dest | path dirname)
    let chmod_clause = if $executable { $"chmod 0555 '($dest)'; " } else { "" }
    let remote_cmd = (
        $"mkdir -p '($dest_parent)'; "
        + $"/run/current-system/sw/bin/mantle store delta pull "
        + $"--transport quic "
        + $"--from '($source_addr)' "
        + $"--endpoint-id '($source_ep)' "
        + $"--target-digest '($target_hex)' "
        + $"--base '($basis)' "
        + $"--min-savings-bps ($min_savings_bps) "
        + $"--max-payload-bytes ($max_payload_bytes) "
        + $"--output '($dest)' "
        + $"--json; "
        + $chmod_clause
        + "echo '---REMOTE-B3SUM---'; "
        + $"b3sum --no-names '($dest)'"
    )

    let ssh_out = (^ssh -o BatchMode=yes -o ConnectTimeout=15 $remote_ssh $remote_cmd | complete)
    if $ssh_out.exit_code != 0 {
        error make {
            msg: $"remote Ed25519 QUIC delta deploy failed on ($remote_host): ($ssh_out.stderr | str trim) ($ssh_out.stdout | str trim)"
        }
    }

    let parts = ($ssh_out.stdout | split row "---REMOTE-B3SUM---")
    let pull_raw = ($parts | get -o 0 | default "" | str trim)
    let remote_b3 = (normalize-hex64 ($parts | get -o 1 | default "" | str trim) "remote b3sum")

    if $remote_b3 != $target_hex {
        error make { msg: $"fail-closed remote BLAKE3 mismatch on ($remote_host): expected ($target_hex), got ($remote_b3)" }
    }

    let pull_json = (try {
        $pull_raw | from json
    } catch {
        error make { msg: $"failed to parse remote mantle pull JSON: ($pull_raw)" }
    })
    let metrics = (compute-savings-metrics $pull_json)

    let report = {
        schema: "kiln2.mantle-quic-deploy-delta.v1"
        ok: true
        transport: "quic"
        alpn: ($pull_json.alpn? | default $QUIC_ALPN)
        zero_scp: true
        zero_cat_ssh_pipe: true
        nix_invocations: $NIX_INVOCATIONS
        blake3: $"b3:($target_hex)"
        hex: $target_hex
        source_host: "britton-desktop"
        source_addr: $source_addr
        endpoint_id: $source_ep
        remote_host: $remote_host
        dest: $dest
        basis: $basis
        source_blake3: ($pull_json.source_blake3? | default null)
        remote_b3sum_verified: true
        cas_path: $pub.cas_path
        metrics: $metrics
        non_claims: $DELTA_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"deployed ($report.blake3) to ($remote_host):($dest) via Ed25519 QUIC ($metrics.mode): wire=($metrics.wire_bytes) B / ($metrics.target_bytes) B \(saved ($metrics.wire_bytes_saved) B, ($metrics.wire_saved_pct)%\)"
    }
}
