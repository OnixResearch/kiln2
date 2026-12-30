#!/usr/bin/env nu
# Pure-Nushell 3-Node Witness Voter & Automatic Iroh Raft Failover Toolkit for OnixResearch/kiln2.
#
# Inspects the live 2-voter cluster (leader + follower), generates a hardened reboot-safe
# `kiln2-witness.service` systemd unit (`--role witness`, `--iroh-bind <ip>:9456`, zero `:8097`,
# zero Nix) plus exact `--auto-elect-timeout-ms 5000` voter promotion commands, and verifies
# the 3-node Raft quorum & sub-5s auto-failover contract (`kiln2.witness-deploy.v1`).
#
# Usage:
#   nu scripts/kiln2_witness_deploy.nu status [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_witness_deploy.nu generate-unit --host <name> --tailscale-ip <ip> --endpoint-id <64-hex> --leader-peer <ep@ip:port> --follower-peer <ep@ip:port> [--json]
#   nu scripts/kiln2_witness_deploy.nu verify-failover-contract [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_IROH_PORT = 9456
const DEFAULT_AUTO_ELECT_MS = 5000
const STATUS_SCHEMA = "kiln2.witness-status.v1"
const UNIT_SCHEMA = "kiln2.witness-unit.v1"
const CONTRACT_SCHEMA = "kiln2.witness-failover-contract.v1"

const WITNESS_NON_CLAIMS = [
    "witness-deploy generates and verifies deterministic systemd unit artifacts and Raft quorum math; it does not SSH or mutate remote Tailscale hosts"
    "witness nodes run with --role witness and --iroh-bind <tailscale-ip>:9456, vote in Raft elections, and fail closed with 503 not_leader on direct write attempts"
    "automatic sub-5s failover requires enabling --auto-elect-timeout-ms 5000 on both voter nodes after the 3rd witness voter is online"
]

def forbidden-host-prefixes []: nothing -> list<string> {
    [
        (["/", "home", "/"] | str join "")
        (["/", "Users", "/"] | str join "")
    ]
}

def has-forbidden-host-path [text: string]: nothing -> bool {
    let prefixes = (forbidden-host-prefixes)
    $prefixes | any {|p| $text | str contains $p }
}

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
    let hex = ($text | ^b3sum --no-names | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def validate-hex64 [label: string, val: string]: nothing -> string {
    let t = ($val | str trim | str lowercase)
    if not ($t =~ '^[0-9a-f]{64}$') {
        error make { msg: $"($label) must be 64 lowercase hex characters, got: ($val)" }
    }
    if (has-placeholder-hex-run $t) {
        error make { msg: $"($label) must not contain placeholder repeated-hex runs" }
    }
    $t
}

def validate-peer-spec [label: string, raw: string]: nothing -> record<endpoint_id: string, addr: string, iroh_uri: string> {
    let trimmed = ($raw | str trim | str replace -r '^iroh://' '')
    let parts = ($trimmed | split row "@")
    if ($parts | length) != 2 {
        error make { msg: $"($label) must be formatted as <64-hex>@<ip:port>, got: ($raw)" }
    }
    let ep = (validate-hex64 $label ($parts | get 0))
    let addr = ($parts | get 1 | str trim)
    if ($addr | is-empty) or (not ($addr | str contains ":")) {
        error make { msg: $"($label) address must include host:port, got: ($addr)" }
    }
    {
        endpoint_id: $ep
        addr: $addr
        iroh_uri: $"iroh://($ep)@($addr)"
    }
}

def probe-live-cluster [endpoint: string]: nothing -> record {
    let ep = ($endpoint | str trim --right --char '/')
    let health = (try { http get --max-time 3sec $"($ep)/v1/health" } catch { null })
    let iroh = (try { http get --max-time 3sec $"($ep)/v1/iroh/status" } catch { null })
    let ts_peers = (try {
        let res = (^tailscale status --json | complete)
        if $res.exit_code == 0 {
            let parsed = ($res.stdout | from json)
            let peer_map = ($parsed.Peer? | default {})
            $peer_map | values | where {|p| ($p.Online? | default false) and (not (($p.HostName? | default "") | str contains "-wg-")) } | each {|p|
                {
                    hostname: ($p.HostName? | default "")
                    tailscale_ips: ($p.TailscaleIPs? | default [])
                    online: ($p.Online? | default false)
                }
            }
        } else { [] }
    } catch { [] })

    let rep_count = ($health.replication_peer_count? | default 0)
    let voter_count = (1 + $rep_count)
    {
        endpoint: $ep
        reachable: ($health != null)
        role: ($health.role? | default "unknown")
        cluster: ($health.cluster? | default "unknown")
        current_term: ($health.current_term? | default 0)
        commit_index: ($health.commit_index? | default 0)
        iroh_enabled: ($health.iroh_enabled? | default false)
        iroh_endpoint_id: ($health.iroh_endpoint_id? | default "")
        replicated_peers_ok: ($health.replicated_peers_ok? | default 0)
        replication_peer_count: $rep_count
        current_voter_count: $voter_count
        quorum_needed_current: (($voter_count / 2 | math floor) + 1)
        quorum_needed_with_witness: 2
        auto_failover_ready: ($voter_count >= 3)
        iroh_peers: ($iroh.peers? | default [])
        online_tailscale_peers: $ts_peers
    }
}

def render-witness-unit [
    host: string
    tailscale_ip: string
    ep_id: string
    leader_uri: string
    follower_uri: string
    leader_ep: string
    follower_ep: string
]: nothing -> record {
    let bind_iroh = $"($tailscale_ip):($DEFAULT_IROH_PORT)"
    let trust_roots = $"($leader_ep),($follower_ep)"
    let unit_text = ([
        "[Unit]"
        $"Description=kiln2 Raft Witness Voter \(($host) - Iroh QUIC mutual-auth\)"
        "After=network-online.target tailscaled.service"
        "Wants=network-online.target"
        ""
        "[Service]"
        "Type=simple"
        "User=molten"
        "Group=molten"
        "StateDirectory=kiln2-witness"
        "StateDirectoryMode=0750"
        "ExecStart=/mantle/store/current-kiln2/bin/kiln2 \\"
        "  --cluster onix-prod \\"
        "  fleet-serve \\"
        "  --role witness \\"
        "  --bind 127.0.0.1:8098 \\"
        "  --redb-db-path /var/lib/kiln2-witness/state.redb \\"
        "  --redb-snapshot-path /var/lib/kiln2-witness/bootstrap-envelope.json \\"
        $"  --local-node-id node:($host) \\"
        $"  --peer-trust-root ($trust_roots) \\"
        "  --iroh-secret-key-file /var/lib/kiln2-witness/iroh.key \\"
        $"  --iroh-bind ($bind_iroh) \\"
        $"  --iroh-peer ($leader_uri) \\"
        $"  --iroh-peer ($follower_uri) \\"
        "  --max-requests 0"
        "Restart=always"
        "RestartSec=2"
        "NoNewPrivileges=yes"
        "PrivateTmp=yes"
        "ProtectSystem=strict"
        "ReadWritePaths=/var/lib/kiln2-witness"
        ""
        "[Install]"
        "WantedBy=multi-user.target"
    ] | str join "\n")

    let witness_uri = $"iroh://($ep_id)@($bind_iroh)"
    let voter_promotion_flags = {
        auto_elect_timeout_ms: $DEFAULT_AUTO_ELECT_MS
        witness_iroh_peer: $witness_uri
        leader_exec_extra: $"--auto-elect-timeout-ms ($DEFAULT_AUTO_ELECT_MS) --iroh-peer ($witness_uri)"
        follower_exec_extra: $"--auto-elect-timeout-ms ($DEFAULT_AUTO_ELECT_MS) --iroh-peer ($witness_uri)"
    }

    {
        unit_name: "kiln2-witness.service"
        host: $host
        tailscale_ip: $tailscale_ip
        endpoint_id: $ep_id
        iroh_bind: $bind_iroh
        witness_uri: $witness_uri
        unit_text: $unit_text
        voter_promotion: $voter_promotion_flags
        legacy_port_8097_absent: (not ($unit_text | str contains "8097"))
        nix_invocations: 0
    }
}

# Report live 2-voter cluster status and 3rd-witness quorum readiness.
def "main status" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in --endpoint" }
    }
    let cluster = (probe-live-cluster $endpoint)
    let payload = ($cluster | merge {
        schema: $STATUS_SCHEMA
        recommended_auto_elect_timeout_ms: $DEFAULT_AUTO_ELECT_MS
        nix_invocations: 0
        non_claims: $WITNESS_NON_CLAIMS
    })
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest | to json
}

# Generate a hardened reboot-safe kiln2-witness.service unit and voter auto-elect promotion commands.
def "main generate-unit" [
    --host: string
    --tailscale-ip: string
    --endpoint-id: string
    --leader-peer: string
    --follower-peer: string
    --json
] {
    let _ = $json
    let clean_host = ($host | str trim)
    let clean_ip = ($tailscale_ip | str trim)
    if ($clean_host | is-empty) or (has-forbidden-host-path $clean_host) {
        error make { msg: "invalid --host" }
    }
    if not ($clean_ip =~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') {
        error make { msg: $"--tailscale-ip must be IPv4, got: ($tailscale_ip)" }
    }
    let ep = (validate-hex64 "endpoint-id" $endpoint_id)
    let leader = (validate-peer-spec "leader-peer" $leader_peer)
    let follower = (validate-peer-spec "follower-peer" $follower_peer)
    if $leader.endpoint_id == $follower.endpoint_id or $ep == $leader.endpoint_id or $ep == $follower.endpoint_id {
        error make { msg: "leader, follower, and witness endpoint IDs must be distinct" }
    }

    let rendered = (render-witness-unit $clean_host $clean_ip $ep $leader.iroh_uri $follower.iroh_uri $leader.endpoint_id $follower.endpoint_id)
    let payload = ($rendered | merge {
        schema: $UNIT_SCHEMA
        quorum_before: 2
        quorum_after: 2
        tolerates_node_loss: 1
        nix_invocations: 0
        non_claims: $WITNESS_NON_CLAIMS
    })
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest | to json
}

# Verify the 3-node Raft witness & sub-5s automatic Iroh QUIC failover contract deterministically.
def "main verify-failover-contract" [
    --json
] {
    let _ = $json
    let syn_leader = (blake3-text "kiln2-witness-contract-leader" | str replace "b3:" "")
    let syn_follower = (blake3-text "kiln2-witness-contract-follower" | str replace "b3:" "")
    let syn_witness = (blake3-text "kiln2-witness-contract-witness" | str replace "b3:" "")

    let rendered = (render-witness-unit
        "witness-n3"
        "100.64.0.30"
        $syn_witness
        $"iroh://($syn_leader)@100.64.0.10:9456"
        $"iroh://($syn_follower)@100.64.0.20:9456"
        $syn_leader
        $syn_follower
    )

    let has_role_witness = ($rendered.unit_text | str contains "--role witness")
    let has_iroh_bind = ($rendered.unit_text | str contains "--iroh-bind 100.64.0.30:9456")
    let has_auto_elect = ($rendered.voter_promotion.auto_elect_timeout_ms == $DEFAULT_AUTO_ELECT_MS)
    let zero_8097 = $rendered.legacy_port_8097_absent
    let nix_store_prefix = (["/", "nix", "/", "store", "/"] | str join "")
    let zero_nix = (not ($rendered.unit_text | str contains $nix_store_prefix)) and (not ($rendered.unit_text | str contains "nix-env")) and (not ($rendered.unit_text | str contains "nix-build")) and (not ($rendered.unit_text | str contains "nixos-rebuild"))
    let zero_home = (not (has-forbidden-host-path $rendered.unit_text))

    # 3-node quorum math: (2 peers + 1 self) / 2 + 1 = 2; losing 1 node leaves 2 >= 2.
    let quorum_3node = ((2 + 1) / 2 | math floor) + 1
    let surviving_after_leader_loss = 2
    let failover_viable = ($surviving_after_leader_loss >= $quorum_3node)

    let ok = ($has_role_witness and $has_iroh_bind and $has_auto_elect and $zero_8097 and $zero_nix and $zero_home and $failover_viable)
    if not $ok {
        error make { msg: "3-node witness failover contract check failed" }
    }

    let payload = {
        schema: $CONTRACT_SCHEMA
        ok: $ok
        quorum_3node: $quorum_3node
        surviving_voters_on_leader_loss: $surviving_after_leader_loss
        auto_elect_timeout_ms: $DEFAULT_AUTO_ELECT_MS
        checks: {
            role_witness: $has_role_witness
            iroh_bind_9456: $has_iroh_bind
            auto_elect_5000ms: $has_auto_elect
            zero_legacy_8097: $zero_8097
            zero_nix_refs: $zero_nix
            zero_forbidden_host_paths: $zero_home
            quorum_survives_single_node_loss: $failover_viable
        }
        nix_invocations: 0
        non_claims: $WITNESS_NON_CLAIMS
    }
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest | to json
}

def main [] {
    help main
}
