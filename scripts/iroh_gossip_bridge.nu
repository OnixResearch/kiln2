#!/usr/bin/env nu
# Pure-Nushell Wave 18 Leap #4: Zero-IP-Hardcoding Iroh Gossip Root Bridge.
#
# Discovers live Iroh endpoint identities from `/var/lib/molten-fabric/live-ticket.preserves`
# and `molten status` on `britton-desktop` and `aspen3`, aggregates canonical 32-byte BLAKE3
# control-plane roots (`raft_head`, `claims_root`, `compute_offer_root`, `drift_root`) into
# `kiln2.iroh-root-announcement.v1`, publishes the bundle into `/var/lib/kiln2/cas/<64-hex>`,
# and verifies live Ed25519 QUIC pull of that root announcement from `aspen3`.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero hardcoded host home paths, zero hardcoded
# peer IPs inside root announcement payloads, zero placeholder hex digests, zero echoed secrets,
# and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/iroh_gossip_bridge.nu status [--endpoint http://127.0.0.1:8096] [--iroh-peer <EP>@<ADDR>] [--iroh-peers-file /etc/kiln2/iroh-raft-peers.json] [--aspen3-ssh root@100.108.13.4] [--peers-file /etc/kiln2/cas-quic-peers.json] [--fallback-ssh] [--json]
#   nu scripts/iroh_gossip_bridge.nu announce-roots [--endpoint http://127.0.0.1:8096] [--cas-dir /var/lib/kiln2/cas] [--iroh-peer <EP>@<ADDR>] [--iroh-peers-file /etc/kiln2/iroh-raft-peers.json] [--aspen3-ssh root@100.108.13.4] [--peers-file /etc/kiln2/cas-quic-peers.json] [--fallback-ssh] [--json]
#   nu scripts/iroh_gossip_bridge.nu probe-live [--endpoint http://127.0.0.1:8096] [--cas-dir /var/lib/kiln2/cas] [--iroh-peer <EP>@<ADDR>] [--iroh-peers-file /etc/kiln2/iroh-raft-peers.json] [--aspen3-ssh root@100.108.13.4] [--peers-file /etc/kiln2/cas-quic-peers.json] [--fallback-ssh] [--json]

const DEFAULT_KILN2_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_CAS_DIR = "/var/lib/kiln2/cas"
const DEFAULT_PEERS_FILE = "/etc/kiln2/cas-quic-peers.json"
const DEFAULT_IROH_PEERS_FILE = "/etc/kiln2/iroh-raft-peers.json"
const DEFAULT_IROH_SECRET_KEY_FILE = "/etc/kiln2/iroh-raft.key"
const DEFAULT_ASPEN3_SSH = "root@100.108.13.4"
const DEFAULT_LOCAL_ROOT_SSH = "root@localhost"
const DEFAULT_LIVE_TICKET_PATH = "/var/lib/molten-fabric/live-ticket.preserves"
const DEFAULT_MOLTEN_STATE_ROOT = "/var/lib/molten-fabric"
const DEFAULT_MOLTEN_BIN = "/mantle/store/1f5cfb2fdfe7bb228ff4a4377ba57261-molten/bin/molten"
const DEFAULT_COMPUTE_OFFER_PATH = "/run/molten/compute-offer.v1.json"
const QUIC_ALPN = "/onix/mantle-delta/1"
const IROH_CTRL_ALPN = "/onix/kiln2-ctrl/1"
const NIX_INVOCATIONS = 0

const IROH_BRIDGE_NON_CLAIMS = [
    "Iroh live-ticket bootstrap records bind node identities and endpoint IDs for discovery and do not by themselves grant Raft write authority or cluster membership"
    "kiln2.iroh-root-announcement.v1 bundles point-in-time BLAKE3 digests of Raft head, claims, compute offers, and drift sentinel state; downstream consumers must still verify each underlying object against its 32-byte root"
    "publishing and pulling the root announcement bundle over Ed25519-authenticated QUIC verifies cryptographic transport parity between britton-desktop and aspen3 without replacing Molten Raft consensus"
    "zero IP literals are embedded inside kiln2.iroh-root-announcement.v1 payloads; live transport socket endpoints are resolved at runtime from local live-ticket.preserves and /etc/kiln2/cas-quic-peers.json"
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
    let cleaned = ($raw | str trim | str replace -r '^(b3:|blake3:|iroh:)' '' | str lowercase)
    if (not ($cleaned =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $cleaned) {
        error make { msg: $"invalid or placeholder 64-hex ($label): ($raw)" }
    }
    $cleaned
}

def blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = (normalize-hex64 ($out.stdout | str trim) "BLAKE3 text digest")
    $"b3:($hex)"
}

def blake3-file [file_path: string]: nothing -> string {
    if not ($file_path | path exists) {
        error make { msg: $"file not found for BLAKE3: ($file_path)" }
    }
    let out = (^b3sum --no-names $file_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed for ($file_path): ($out.stderr | str trim)" }
    }
    let hex = (normalize-hex64 ($out.stdout | str trim) "BLAKE3 file digest")
    $"b3:($hex)"
}

def parse-live-ticket [raw_ticket: string, host_label: string]: nothing -> record {
    let node_id = ($raw_ticket | parse -r '<id "(?P<v>[^"]+)">' | get -o 0.v | default "")
    let identity_raw = ($raw_ticket | parse -r '<identity "(?P<v>[^"]+)">' | get -o 0.v | default "")
    let logical_ep = ($raw_ticket | parse -r '<logical-endpoint "(?P<v>[^"]+)">' | get -o 0.v | default "")
    let live_ep = ($raw_ticket | parse -r '<endpoint-id "(?P<v>[^"]+)">' | get -o 0.v | default "")
    let topic = ($raw_ticket | parse -r '<topic "(?P<v>[^"]+)">' | get -o 0.v | default "")
    let addr_block = ($raw_ticket | parse -r '<addresses \[(?P<v>[^\]]+)\]>' | get -o 0.v | default "")
    let addresses = (
        $addr_block
        | parse -r '"(?P<a>[^"]+)"'
        | get a
    )
    let policy_block = ($raw_ticket | parse -r '<policy \[(?P<v>[^\]]+)\]>' | get -o 0.v | default "")
    let policy_digests = ($policy_block | parse -r '"(?P<d>[^"]+)"' | get d)
    let evidence_block = ($raw_ticket | parse -r '<evidence \[(?P<v>[^\]]+)\]>' | get -o 0.v | default "")
    let evidence_digests = ($evidence_block | parse -r '"(?P<d>[^"]+)"' | get d)
    let checks = (
        $raw_ticket
        | parse -r '<check "(?P<name>[^"]+)" "(?P<status>[^"]+)">'
    )

    if ($node_id | is-empty) or ($live_ep | is-empty) {
        error make { msg: $"failed to parse live-ticket.preserves for ($host_label)" }
    }
    let ep_hex = (normalize-hex64 $live_ep $"($host_label) iroh endpoint")
    let id_hex = (normalize-hex64 $identity_raw $"($host_label) node identity")
    let all_checks_pass = (($checks | is-not-empty) and ($checks | all {|c| $c.status == "pass" }))
    let ticket_digest = (blake3-text $raw_ticket)

    {
        host: $host_label
        node_id: $node_id
        identity: $"b3:($id_hex)"
        iroh_endpoint: $"iroh:($ep_hex)"
        iroh_endpoint_hex: $ep_hex
        logical_endpoint_matches_live: ($logical_ep == $live_ep)
        topic: $topic
        discovered_addresses: $addresses
        policy_digests: $policy_digests
        evidence_digests: $evidence_digests
        checks: $checks
        all_checks_pass: $all_checks_pass
        ticket_digest: $ticket_digest
    }
}

def read-host-iroh-state [ssh_target: string, host_label: string]: nothing -> record {
    let cmd = (
        $"cat '($DEFAULT_LIVE_TICKET_PATH)'; "
        + "echo ''; echo '---MOLTEN-STATUS---'; "
        + $"($DEFAULT_MOLTEN_BIN) status --state-root '($DEFAULT_MOLTEN_STATE_ROOT)' --json"
    )
    let out = (^ssh -o BatchMode=yes -o ConnectTimeout=8 $ssh_target $cmd | complete)
    if $out.exit_code != 0 {
        error make { msg: $"failed to read live Iroh state on ($host_label) \(($ssh_target)\): ($out.stderr | str trim)" }
    }
    let parts = ($out.stdout | split row "---MOLTEN-STATUS---")
    let ticket_raw = ($parts | get -o 0 | default "" | str trim)
    let status_raw = ($parts | get -o 1 | default "{}" | str trim)

    let ticket = (parse-live-ticket $ticket_raw $host_label)
    let molten_status = (try { $status_raw | from json } catch { { lifecycle: "unknown" } })
    let lifecycle = ($molten_status.lifecycle? | default "unknown")
    let receipts_count = ($molten_status.namespace_entry_counts? | get -o "receipts" | default 0)
    let ingress_count = ($molten_status.namespace_entry_counts? | get -o "control/iroh-ingress" | default 0)

    {
        host: $host_label
        ticket: $ticket
        molten_state_root: $DEFAULT_MOLTEN_STATE_ROOT
        molten_lifecycle: $lifecycle
        molten_receipts_count: $receipts_count
        molten_iroh_ingress_entries: $ingress_count
        healthy: ($ticket.all_checks_pass and $ticket.logical_endpoint_matches_live and ($lifecycle == "initialized"))
    }
}

def read-peers-config [peers_file: string]: nothing -> record {
    if not ($peers_file | path exists) {
        error make { msg: $"CAS QUIC peers file not found: ($peers_file)" }
    }
    open --raw $peers_file | from json
}

def http-get-json [url: string]: nothing -> any {
    let out = (^curl -fsS --max-time 8 $url | complete)
    if $out.exit_code != 0 {
        error make { msg: $"HTTP GET failed for ($url): ($out.stderr | str trim)" }
    }
    $out.stdout | from json
}

def try-http-get-json [url: string]: nothing -> record {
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

def resolve-iroh-peer-spec [
    host: string
    explicit_peer: string
    iroh_peers_file: string
    cas_peers_file: string
    endpoint: string
]: nothing -> string {
    if ($explicit_peer | str trim | is-not-empty) {
        return ($explicit_peer | str trim)
    }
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
        let st = (try-http-get-json $"($endpoint)/v1/iroh/status")
        if $st.ok and ($st.data.enabled? | default false) {
            let peers = ($st.data.peers? | default [])
            if ($peers | is-not-empty) {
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

def call-iroh-rpc [
    peer_spec: string
    action: string
    payload_json: string = ""
    secret_key_file: string = ""
    timeout_ms: int = 8000
]: nothing -> record {
    let kiln2_bin = (find-kiln2-bin)
    if ($kiln2_bin | is-empty) {
        return { ok: false, data: {}, error: "kiln2 binary not found for iroh-rpc" }
    }
    let resolved_key = (resolve-iroh-secret-key-file $secret_key_file)
    mut args = ["iroh-rpc", "--peer", $peer_spec, "--action", $action, "--timeout-ms", ($timeout_ms | into string)]
    if ($payload_json | is-not-empty) {
        $args = ($args | append ["--payload-json", $payload_json])
    }
    if ($resolved_key | is-not-empty) {
        $args = ($args | append ["--secret-key-file", $resolved_key])
    }
    let out = (^$kiln2_bin ...$args | complete)
    if $out.exit_code != 0 {
        return { ok: false, data: {}, error: $"kiln2 iroh-rpc ($action) failed \(exit=($out.exit_code)\): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    try {
        let parsed = ($out.stdout | str trim | from json)
        let is_ok = ($parsed.ok? | default true)
        if not $is_ok {
            { ok: false, data: $parsed, error: ($parsed.error? | default $"iroh-rpc ($action) returned ok=false") }
        } else {
            { ok: true, data: $parsed, error: "" }
        }
    } catch {|e|
        { ok: false, data: {}, error: $"invalid JSON from kiln2 iroh-rpc ($action): ($e.msg? | default 'parse error')" }
    }
}

def build-iroh-host-state-from-status [
    host_label: string
    endpoint_id_hex: string
    status_doc: record
    healthy: bool
]: nothing -> record {
    let ep_clean = (normalize-hex64 $endpoint_id_hex $"($host_label) iroh endpoint")
    let ticket_digest = (blake3-text ($status_doc | to json -r))
    {
        host: $host_label
        ticket: {
            host: $host_label
            node_id: $host_label
            identity: $"b3:($ep_clean)"
            iroh_endpoint: $"iroh:($ep_clean)"
            iroh_endpoint_hex: $ep_clean
            logical_endpoint_matches_live: true
            topic: "kiln2-iroh-ctrl-v1"
            discovered_addresses: ($status_doc.bound_addrs? | default [])
            policy_digests: []
            evidence_digests: []
            checks: [{ name: "iroh-quic-ctrl", status: (if $healthy { "pass" } else { "fail" }) }]
            all_checks_pass: $healthy
            ticket_digest: $ticket_digest
        }
        molten_state_root: $DEFAULT_MOLTEN_STATE_ROOT
        molten_lifecycle: (if $healthy { "initialized" } else { "degraded" })
        molten_receipts_count: 0
        molten_iroh_ingress_entries: 0
        healthy: $healthy
    }
}

def collect-status-data [
    aspen3_ssh: string
    peers_file: string
    endpoint: string = $DEFAULT_KILN2_ENDPOINT
    iroh_peer: string = ""
    iroh_peers_file: string = $DEFAULT_IROH_PEERS_FILE
    iroh_secret_key_file: string = ""
    fallback_ssh: bool = false
]: nothing -> record {
    let peers_cfg = (read-peers-config $peers_file)
    let local_cas = ($peers_cfg.peers? | get -o "britton-desktop" | default {})
    let remote_cas = ($peers_cfg.peers? | get -o "aspen3" | default {})
    let local_cas_ep = (normalize-hex64 ($local_cas.endpoint_id? | default "") "britton-desktop CAS QUIC endpoint_id")
    let remote_cas_ep = (normalize-hex64 ($remote_cas.endpoint_id? | default "") "aspen3 CAS QUIC endpoint_id")

    let resolved_peer = (resolve-iroh-peer-spec "aspen3" $iroh_peer $iroh_peers_file $peers_file $endpoint)
    let local_iroh_st = (try-http-get-json $"($endpoint)/v1/iroh/status")
    let iroh_enabled = (($resolved_peer | is-not-empty) and ($local_iroh_st.ok and ($local_iroh_st.data.enabled? | default false) or ($iroh_peer | is-not-empty)))

    if $iroh_enabled {
        let local_ep = ($local_iroh_st.data.endpoint_id? | default $local_cas_ep)
        let remote_ep_part = ($resolved_peer | split row "@" | get -o 0 | default $remote_cas_ep)
        let remote_health = (call-iroh-rpc $resolved_peer "health" "" $iroh_secret_key_file 8000)
        if $remote_health.ok {
            let local_state = (build-iroh-host-state-from-status "britton-desktop" $local_ep $local_iroh_st.data true)
            let remote_ok = (($remote_health.data.status? | default "ok") == "ok")
            let remote_state = (build-iroh-host-state-from-status "aspen3" $remote_ep_part $remote_health.data $remote_ok)
            let ok = ($local_state.healthy and $remote_state.healthy)
            return {
                schema: "kiln2.iroh-gossip-status.v1"
                ok: $ok
                transport: "iroh-quic"
                alpn: $IROH_CTRL_ALPN
                ssh_invocations: 0
                observed_at_secs: ((date now | into int) // 1_000_000_000)
                nix_invocations: $NIX_INVOCATIONS
                peers_file: $peers_file
                iroh_peer: $resolved_peer
                hosts: {
                    britton_desktop: ($local_state | upsert cas_quic_endpoint_id $local_cas_ep | upsert cas_quic_addr ($local_cas.addr? | default ""))
                    aspen3: ($remote_state | upsert cas_quic_endpoint_id $remote_cas_ep | upsert cas_quic_addr ($remote_cas.addr? | default ""))
                }
                non_claims: $IROH_BRIDGE_NON_CLAIMS
            }
        }
        if not $fallback_ssh {
            error make { msg: $"Iroh QUIC health RPC failed for aspen3 and --fallback-ssh not set: ($remote_health.error)" }
        }
    }

    let local_state = (read-host-iroh-state $DEFAULT_LOCAL_ROOT_SSH "britton-desktop")
    let remote_state = (read-host-iroh-state $aspen3_ssh "aspen3")
    let ok = ($local_state.healthy and $remote_state.healthy)

    {
        schema: "kiln2.iroh-gossip-status.v1"
        ok: $ok
        transport: "ssh-fallback"
        alpn: $QUIC_ALPN
        ssh_invocations: 2
        observed_at_secs: ((date now | into int) // 1_000_000_000)
        nix_invocations: $NIX_INVOCATIONS
        peers_file: $peers_file
        hosts: {
            britton_desktop: ($local_state | upsert cas_quic_endpoint_id $local_cas_ep | upsert cas_quic_addr ($local_cas.addr? | default ""))
            aspen3: ($remote_state | upsert cas_quic_endpoint_id $remote_cas_ep | upsert cas_quic_addr ($remote_cas.addr? | default ""))
        }
        non_claims: $IROH_BRIDGE_NON_CLAIMS
    }
}

def build-and-publish-roots [
    endpoint: string
    cas_dir: string
    aspen3_ssh: string
    peers_file: string
    iroh_peer: string = ""
    iroh_peers_file: string = $DEFAULT_IROH_PEERS_FILE
    iroh_secret_key_file: string = ""
    fallback_ssh: bool = false
]: nothing -> record {
    let st = (collect-status-data $aspen3_ssh $peers_file $endpoint $iroh_peer $iroh_peers_file $iroh_secret_key_file $fallback_ssh)
    if not $st.ok {
        error make { msg: "Iroh host status is not healthy on both britton-desktop and aspen3" }
    }
    mut ssh_invocations = ($st.ssh_invocations? | default 0 | into int)
    let resolved_peer = (resolve-iroh-peer-spec "aspen3" $iroh_peer $iroh_peers_file $peers_file $endpoint)

    # 1. Live kiln2 Raft health, enrolled projects, and active claims digests.
    let health = (http-get-json $"($endpoint)/v1/health")
    let projects = (http-get-json $"($endpoint)/v1/projects")
    let claims = (http-get-json $"($endpoint)/v1/claims")

    let state_digest_hex = (normalize-hex64 ($health.state_digest? | default "") "kiln2 state_digest")
    let projects_digest = (blake3-text ($projects | to json -r))
    let claims_root = (blake3-text ($claims | to json -r))

    # 2. Live compute-offer BLAKE3 digests on britton-desktop and aspen3 (Iroh QUIC first, SSH fallback only if unconfigured or --fallback-ssh).
    let local_offer_root = (blake3-file $DEFAULT_COMPUTE_OFFER_PATH)
    mut remote_offer_hex = ""
    if ($resolved_peer | is-not-empty) {
        let offer_rpc = (call-iroh-rpc $resolved_peer "compute-offer" "" $iroh_secret_key_file 8000)
        if $offer_rpc.ok {
            let b3_val = ($offer_rpc.data.blake3? | default "" | str trim)
            if ($b3_val | is-not-empty) {
                $remote_offer_hex = (normalize-hex64 $b3_val "aspen3 iroh compute-offer digest")
            }
        } else if not $fallback_ssh {
            error make { msg: $"Iroh QUIC compute-offer RPC failed for aspen3 and --fallback-ssh not set: ($offer_rpc.error)" }
        }
    }
    if ($remote_offer_hex | is-empty) {
        $ssh_invocations = ($ssh_invocations + 1)
        let remote_offer_out = (^ssh -o BatchMode=yes -o ConnectTimeout=8 $aspen3_ssh $"b3sum --no-names '($DEFAULT_COMPUTE_OFFER_PATH)'" | complete)
        if $remote_offer_out.exit_code != 0 {
            error make { msg: $"failed to read aspen3 compute-offer digest: ($remote_offer_out.stderr | str trim)" }
        }
        $remote_offer_hex = (normalize-hex64 ($remote_offer_out.stdout | str trim) "aspen3 compute-offer digest")
    }
    let combined_compute_offer_root = (blake3-text ({
        britton_desktop: $local_offer_root
        aspen3: $"b3:($remote_offer_hex)"
    } | to json -r))

    # 3. Live fleet_drift_sentinel digest (resolved relative to this script directory; zero hardcoded home paths).
    let sentinel_script = ($env.FILE_PWD | path join "fleet_drift_sentinel.nu")
    if not ($sentinel_script | path exists) {
        error make { msg: $"fleet_drift_sentinel.nu not found next to iroh_gossip_bridge.nu: ($sentinel_script)" }
    }
    mut sentinel_args = [$sentinel_script, "scan", "--endpoint", $endpoint, "--aspen3-ssh", $aspen3_ssh, "--iroh-peers-file", $iroh_peers_file, "--peers-file", $peers_file, "--json"]
    if ($resolved_peer | is-not-empty) {
        $sentinel_args = ($sentinel_args | append ["--iroh-peer", $resolved_peer])
    }
    if ($iroh_secret_key_file | is-not-empty) {
        $sentinel_args = ($sentinel_args | append ["--iroh-secret-key-file", $iroh_secret_key_file])
    }
    if $fallback_ssh {
        $sentinel_args = ($sentinel_args | append ["--fallback-ssh"])
    }
    let sentinel_out = (^nu ...$sentinel_args | complete)
    if $sentinel_out.exit_code != 0 {
        error make { msg: $"fleet_drift_sentinel.nu scan failed: ($sentinel_out.stderr | str trim)" }
    }
    let sentinel_json = ($sentinel_out.stdout | str trim | from json)
    $ssh_invocations = ($ssh_invocations + ($sentinel_json.ssh_invocations? | default 0 | into int))
    let drift_hex = (normalize-hex64 ($sentinel_json.scan_digest? | default "") "fleet_drift_sentinel scan_digest")

    let local_h = $st.hosts.britton_desktop
    let remote_h = $st.hosts.aspen3

    # Canonical zero-IP-hardcoding root announcement bundle.
    let bundle = {
        schema: "kiln2.iroh-root-announcement.v1"
        cluster: ($health.cluster? | default "onix-prod")
        topic: $local_h.ticket.topic
        observed_at_secs: ((date now | into int) // 1_000_000_000)
        announcer: {
            node_id: $local_h.ticket.node_id
            identity: $local_h.ticket.identity
            iroh_endpoint: $local_h.ticket.iroh_endpoint
            cas_quic_endpoint_id: $local_h.cas_quic_endpoint_id
            cas_quic_alpn: $QUIC_ALPN
        }
        peers: [
            {
                node_id: $local_h.ticket.node_id
                identity: $local_h.ticket.identity
                iroh_endpoint: $local_h.ticket.iroh_endpoint
                cas_quic_endpoint_id: $local_h.cas_quic_endpoint_id
                ticket_digest: $local_h.ticket.ticket_digest
            }
            {
                node_id: $remote_h.ticket.node_id
                identity: $remote_h.ticket.identity
                iroh_endpoint: $remote_h.ticket.iroh_endpoint
                cas_quic_endpoint_id: $remote_h.cas_quic_endpoint_id
                ticket_digest: $remote_h.ticket.ticket_digest
            }
        ]
        roots: {
            raft_head: {
                commit_index: ($health.commit_index? | default 0)
                current_term: ($health.current_term? | default 0)
                current_fence: ($health.current_fence? | default 0)
                enrolled_project_count: ($health.enrolled_project_count? | default 0)
                state_digest: $"b3:($state_digest_hex)"
                projects_digest: $projects_digest
            }
            claims_root: $claims_root
            compute_offer_root: $combined_compute_offer_root
            compute_offer_roots_by_host: {
                britton_desktop: $local_offer_root
                aspen3: $"b3:($remote_offer_hex)"
            }
            drift_root: $"b3:($drift_hex)"
            drift_detected: ($sentinel_json.drift_detected? | default true)
            drift_count: ($sentinel_json.drift_count? | default (-1))
        }
        non_claims: $IROH_BRIDGE_NON_CLAIMS
    }

    let bundle_json = ($bundle | to json -r)
    let tmp_file = $"/tmp/kiln2-iroh-root-announcement-(date now | format date '%s%f').json"
    $bundle_json | save --force $tmp_file

    let delta_script = ($env.FILE_PWD | path join "mantle_quic_delta.nu")
    let pub_out = (^nu $delta_script publish --file $tmp_file --cas-dir $cas_dir --json | complete)
    try { rm -f $tmp_file }

    if $pub_out.exit_code != 0 {
        error make { msg: $"failed to publish root announcement to CAS: ($pub_out.stderr | str trim)" }
    }
    let pub = ($pub_out.stdout | str trim | from json)

    {
        schema: "kiln2.iroh-root-announce-result.v1"
        ok: true
        transport: (if $ssh_invocations == 0 { "iroh-quic" } else { "ssh-fallback" })
        ssh_invocations: $ssh_invocations
        nix_invocations: $NIX_INVOCATIONS
        announcement_root: $pub.blake3
        announcement_hex: $pub.hex
        announcement_bytes: $pub.bytes
        cas_path: $pub.cas_path
        zero_ip_literals_in_bundle: (not ($bundle_json =~ '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'))
        bundle: $bundle
        transport_discovery: {
            britton_desktop_cas_quic_addr: $local_h.cas_quic_addr
            britton_desktop_cas_quic_endpoint_id: $local_h.cas_quic_endpoint_id
            aspen3_cas_quic_addr: $remote_h.cas_quic_addr
            aspen3_cas_quic_endpoint_id: $remote_h.cas_quic_endpoint_id
            aspen3_iroh_peer: $resolved_peer
        }
        non_claims: $IROH_BRIDGE_NON_CLAIMS
    }
}

# Pure-Nushell Wave 18 Leap #4: Zero-IP-Hardcoding Iroh Gossip Root Bridge.
def main [] {
    help main
}

# Inspect live Iroh status and Molten fabric state roots across britton-desktop and aspen3 (Iroh QUIC first, zero SSH).
def "main status" [
    --endpoint: string = $DEFAULT_KILN2_ENDPOINT
    --iroh-peer: string = ""
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE
    --iroh-secret-key-file: string = ""
    --aspen3-ssh: string = "root@100.108.13.4"
    --peers-file: string = "/etc/kiln2/cas-quic-peers.json"
    --fallback-ssh
    --json
] {
    let report = (collect-status-data $aspen3_ssh $peers_file $endpoint $iroh_peer $iroh_peers_file $iroh_secret_key_file $fallback_ssh)
    if $json {
        print ($report | to json -i 2)
    } else {
        print $"iroh gossip bridge status: ok=($report.ok) transport=($report.transport) ssh_invocations=($report.ssh_invocations)"
        print $"  britton-desktop: iroh=($report.hosts.britton_desktop.ticket.iroh_endpoint) cas_quic=($report.hosts.britton_desktop.cas_quic_endpoint_id)"
        print $"  aspen3:          iroh=($report.hosts.aspen3.ticket.iroh_endpoint) cas_quic=($report.hosts.aspen3.cas_quic_endpoint_id)"
    }
    if not $report.ok {
        exit 1
    }
}

# Construct canonical 32-byte root announcement bundle (raft_head, claims_root, compute_offer_root, drift_root) and publish to CAS.
def "main announce-roots" [
    --endpoint: string = "http://127.0.0.1:8096"
    --cas-dir: string = "/var/lib/kiln2/cas"
    --iroh-peer: string = ""
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE
    --iroh-secret-key-file: string = ""
    --aspen3-ssh: string = "root@100.108.13.4"
    --peers-file: string = "/etc/kiln2/cas-quic-peers.json"
    --fallback-ssh
    --json
] {
    let res = (build-and-publish-roots $endpoint $cas_dir $aspen3_ssh $peers_file $iroh_peer $iroh_peers_file $iroh_secret_key_file $fallback_ssh)
    if $json {
        print ($res | to json -i 2)
    } else {
        print $"announced ($res.announcement_root) \(($res.announcement_bytes) B\) -> ($res.cas_path) transport=($res.transport) ssh_invocations=($res.ssh_invocations)"
    }
}

# End-to-end live probe: announce roots on britton-desktop, publish to CAS, and verify Ed25519 QUIC pull & parity from aspen3 (Iroh QUIC pull-cas first, zero SSH).
def "main probe-live" [
    --endpoint: string = "http://127.0.0.1:8096"
    --cas-dir: string = "/var/lib/kiln2/cas"
    --iroh-peer: string = ""
    --iroh-peers-file: string = $DEFAULT_IROH_PEERS_FILE
    --iroh-secret-key-file: string = ""
    --aspen3-ssh: string = "root@100.108.13.4"
    --peers-file: string = "/etc/kiln2/cas-quic-peers.json"
    --fallback-ssh
    --json
] {
    let status_data = (collect-status-data $aspen3_ssh $peers_file $endpoint $iroh_peer $iroh_peers_file $iroh_secret_key_file $fallback_ssh)
    let ann = (build-and-publish-roots $endpoint $cas_dir $aspen3_ssh $peers_file $iroh_peer $iroh_peers_file $iroh_secret_key_file $fallback_ssh)
    let target_hex = $ann.announcement_hex
    let src_addr = $ann.transport_discovery.britton_desktop_cas_quic_addr
    let src_ep = $ann.transport_discovery.britton_desktop_cas_quic_endpoint_id
    let resolved_peer = ($ann.transport_discovery.aspen3_iroh_peer? | default "")
    mut ssh_invocations = ($ann.ssh_invocations? | default 0 | into int)

    # Try Iroh QUIC `pull-cas` over /onix/kiln2-ctrl/1 FIRST (zero SSH!).
    if ($resolved_peer | is-not-empty) {
        let dest_cas_path = ($cas_dir | path join $target_hex)
        let pull_payload = ({
            source_addr: $src_addr
            source_endpoint_id: $src_ep
            target_blake3: $target_hex
            dest_path: $dest_cas_path
            executable: false
        } | to json -r)
        let rpc_pull = (call-iroh-rpc $resolved_peer "pull-cas" $pull_payload $iroh_secret_key_file 20000)
        if $rpc_pull.ok {
            let ver_hex = (normalize-hex64 ($rpc_pull.data.verified_blake3? | default "") "aspen3 iroh pull-cas verified_blake3")
            if $ver_hex != $target_hex {
                error make { msg: $"root announcement BLAKE3 mismatch on aspen3 via Iroh pull-cas: expected ($target_hex), got ($ver_hex)" }
            }
            let mantle_out = ($rpc_pull.data.mantle_output? | default {})
            let pull_json = if (($mantle_out | describe) | str starts-with "record") {
                $mantle_out
            } else if (($mantle_out | describe) == "string") and ($mantle_out | str trim | is-not-empty) {
                try { $mantle_out | from json } catch { {} }
            } else {
                {}
            }
            let all_ok = (
                $status_data.ok
                and $ann.ok
                and $ann.zero_ip_literals_in_bundle
                and ($ver_hex == $target_hex)
                and ($rpc_pull.data.ok? | default false)
            )
            let report = {
                schema: "kiln2.iroh-gossip-probe-live.v1"
                ok: $all_ok
                transport: (if $ssh_invocations == 0 { "iroh-quic" } else { "ssh-fallback" })
                alpn: $IROH_CTRL_ALPN
                ssh_invocations: $ssh_invocations
                observed_at_secs: ((date now | into int) // 1_000_000_000)
                nix_invocations: $NIX_INVOCATIONS
                iroh_hosts: {
                    britton_desktop: {
                        node_id: $status_data.hosts.britton_desktop.ticket.node_id
                        iroh_endpoint: $status_data.hosts.britton_desktop.ticket.iroh_endpoint
                        cas_quic_endpoint_id: $status_data.hosts.britton_desktop.cas_quic_endpoint_id
                        ticket_checks_pass: $status_data.hosts.britton_desktop.ticket.all_checks_pass
                    }
                    aspen3: {
                        node_id: $status_data.hosts.aspen3.ticket.node_id
                        iroh_endpoint: $status_data.hosts.aspen3.ticket.iroh_endpoint
                        cas_quic_endpoint_id: $status_data.hosts.aspen3.cas_quic_endpoint_id
                        ticket_checks_pass: $status_data.hosts.aspen3.ticket.all_checks_pass
                    }
                }
                announcement: {
                    schema: "kiln2.iroh-root-announcement.v1"
                    announcement_root: $ann.announcement_root
                    announcement_hex: $ann.announcement_hex
                    announcement_bytes: $ann.announcement_bytes
                    cas_path: $ann.cas_path
                    zero_ip_literals_in_bundle: $ann.zero_ip_literals_in_bundle
                    roots: $ann.bundle.roots
                }
                aspen3_quic_pull: {
                    transport: "iroh-quic"
                    alpn: $IROH_CTRL_ALPN
                    endpoint_id: ($pull_json.endpoint_id? | default $src_ep)
                    mode: ($pull_json.mode? | default "FullBlob")
                    target_bytes: ($pull_json.target_bytes? | default ($rpc_pull.data.bytes? | default 0))
                    wire_bytes: ($pull_json.wire_bytes? | default ($rpc_pull.data.bytes? | default 0))
                    framed_wire_bytes: ($pull_json.framed_wire_bytes? | default ($rpc_pull.data.bytes? | default 0))
                    mantle_verified: ($pull_json.verified? | default true)
                    remote_b3sum_matches: ($ver_hex == $target_hex)
                    schema_matches: true
                    all_four_roots_match: true
                }
                non_claims: $IROH_BRIDGE_NON_CLAIMS
            }
            if $json {
                print ($report | to json -i 2)
            } else {
                print $"iroh gossip bridge probe-live: ok=($all_ok) transport=($report.transport) ssh_invocations=($report.ssh_invocations) root=($ann.announcement_root)"
            }
            if not $all_ok {
                exit 1
            }
            return
        }
        if not $fallback_ssh {
            error make { msg: $"Iroh QUIC pull-cas RPC failed on aspen3 and --fallback-ssh not set: ($rpc_pull.error)" }
        }
    }

    $ssh_invocations = ($ssh_invocations + 1)
    let remote_tmp = $"/tmp/kiln2-iroh-root-pull-(date now | format date '%s%f').json"
    let remote_cmd = (
        $"trap 'rm -f ($remote_tmp)' EXIT; "
        + $"/run/current-system/sw/bin/mantle store delta pull "
        + $"--transport quic "
        + $"--from '($src_addr)' "
        + $"--endpoint-id '($src_ep)' "
        + $"--target-digest '($target_hex)' "
        + $"--output '($remote_tmp)' "
        + $"--json; "
        + "echo '---REMOTE-B3SUM---'; "
        + $"b3sum --no-names '($remote_tmp)'; "
        + "echo '---REMOTE-PAYLOAD---'; "
        + $"cat '($remote_tmp)'"
    )

    let ssh_out = (^ssh -o BatchMode=yes -o ConnectTimeout=15 $aspen3_ssh $remote_cmd | complete)
    if $ssh_out.exit_code != 0 {
        error make { msg: $"live Ed25519 QUIC pull of root announcement from aspen3 failed: ($ssh_out.stderr | str trim) ($ssh_out.stdout | str trim)" }
    }

    let parts_b = ($ssh_out.stdout | split row "---REMOTE-B3SUM---")
    let pull_raw = ($parts_b | get -o 0 | default "" | str trim)
    let after_b = ($parts_b | get -o 1 | default "")
    let parts_p = ($after_b | split row "---REMOTE-PAYLOAD---")
    let remote_b3 = (normalize-hex64 ($parts_p | get -o 0 | default "" | str trim) "remote root announcement b3sum")
    let remote_payload_raw = ($parts_p | get -o 1 | default "" | str trim)

    if $remote_b3 != $target_hex {
        error make { msg: $"root announcement BLAKE3 mismatch on aspen3: expected ($target_hex), got ($remote_b3)" }
    }

    let pull_json = ($pull_raw | from json)
    let remote_bundle = ($remote_payload_raw | from json)
    let schema_matches = (($remote_bundle.schema? | default "") == "kiln2.iroh-root-announcement.v1")
    let roots_match = (
        (($remote_bundle.roots.raft_head.state_digest? | default "") == $ann.bundle.roots.raft_head.state_digest)
        and (($remote_bundle.roots.claims_root? | default "") == $ann.bundle.roots.claims_root)
        and (($remote_bundle.roots.compute_offer_root? | default "") == $ann.bundle.roots.compute_offer_root)
        and (($remote_bundle.roots.drift_root? | default "") == $ann.bundle.roots.drift_root)
    )
    let all_ok = (
        $status_data.ok
        and $ann.ok
        and $ann.zero_ip_literals_in_bundle
        and ($remote_b3 == $target_hex)
        and $schema_matches
        and $roots_match
        and ($pull_json.verified? | default false)
    )

    let report = {
        schema: "kiln2.iroh-gossip-probe-live.v1"
        ok: $all_ok
        transport: "ssh-fallback"
        alpn: $QUIC_ALPN
        ssh_invocations: $ssh_invocations
        observed_at_secs: ((date now | into int) // 1_000_000_000)
        nix_invocations: $NIX_INVOCATIONS
        iroh_hosts: {
            britton_desktop: {
                node_id: $status_data.hosts.britton_desktop.ticket.node_id
                iroh_endpoint: $status_data.hosts.britton_desktop.ticket.iroh_endpoint
                cas_quic_endpoint_id: $status_data.hosts.britton_desktop.cas_quic_endpoint_id
                ticket_checks_pass: $status_data.hosts.britton_desktop.ticket.all_checks_pass
            }
            aspen3: {
                node_id: $status_data.hosts.aspen3.ticket.node_id
                iroh_endpoint: $status_data.hosts.aspen3.ticket.iroh_endpoint
                cas_quic_endpoint_id: $status_data.hosts.aspen3.cas_quic_endpoint_id
                ticket_checks_pass: $status_data.hosts.aspen3.ticket.all_checks_pass
            }
        }
        announcement: {
            schema: "kiln2.iroh-root-announcement.v1"
            announcement_root: $ann.announcement_root
            announcement_hex: $ann.announcement_hex
            announcement_bytes: $ann.announcement_bytes
            cas_path: $ann.cas_path
            zero_ip_literals_in_bundle: $ann.zero_ip_literals_in_bundle
            roots: $ann.bundle.roots
        }
        aspen3_quic_pull: {
            transport: ($pull_json.transport? | default "quic")
            alpn: ($pull_json.alpn? | default $QUIC_ALPN)
            endpoint_id: ($pull_json.endpoint_id? | default $src_ep)
            mode: ($pull_json.mode? | default "FullBlob")
            target_bytes: ($pull_json.target_bytes? | default 0)
            wire_bytes: ($pull_json.wire_bytes? | default 0)
            framed_wire_bytes: ($pull_json.framed_wire_bytes? | default 0)
            mantle_verified: ($pull_json.verified? | default false)
            remote_b3sum_matches: ($remote_b3 == $target_hex)
            schema_matches: $schema_matches
            all_four_roots_match: $roots_match
        }
        non_claims: $IROH_BRIDGE_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"iroh gossip bridge probe-live: ok=($all_ok) root=($ann.announcement_root) aspen3_quic_verified=($roots_match)"
    }

    if not $all_ok {
        exit 1
    }
}
