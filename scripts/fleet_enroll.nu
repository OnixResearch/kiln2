#!/usr/bin/env nu
# Pure-Nushell Fleet Enrollment, Bind-Mode Switching & Verification CLI for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero POSIX/bash shell glue, zero `nix` invocations, zero local SQLite.
#
# Usage:
#   nu scripts/fleet_enroll.nu inventory [--json]
#   nu scripts/fleet_enroll.nu profiles [--direct-lan] [--roaming] [--json]
#   nu scripts/fleet_enroll.nu check <host> [--json]
#   nu scripts/fleet_enroll.nu plan <host> [--direct-lan] [--roaming] [--role <leader|follower|witness>] [--json]
#   nu scripts/fleet_enroll.nu enroll <host> [--dry-run] [--direct-lan] [--roaming] [--role <leader|follower|witness>] [--json]

const NIX_INVOCATIONS = 0
const CLUSTER_ID = "onix-prod"
const STORE_PREFIX = "/mantle/store"
const PERSISTENT_UNIT_DIR = "/usr/local/lib/systemd/system"
const KILN2_BINARY = "/mantle/store/a0a6cbb41a94b701a7de2b7cb4c49591-kiln2/bin/kiln2"
const KILN2_STORE_DIR = "/mantle/store/a0a6cbb41a94b701a7de2b7cb4c49591-kiln2"
const KILN2_EXPECTED_BLAKE3 = "4eabd55407d5ccf25f7cc5a7557e696d20dca451fc29e8e30ac80bf47d505352"
const KILN2_COCKPIT_WEB_DIR = "/mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web"
const KILN2_GITHUB_WEBHOOK_SECRET_PATH = "/etc/kiln2/github-webhook.secret"
const KILN2_CONFIG_DIR = "/etc/kiln2"
const KILN2_HTTP_BIND = "127.0.0.1:8096"
const KILN2_REPLICATION_PORT = 8097
const KILN2_STATE_DIR = "/var/lib/kiln2"
const KILN2_REDB_DB = "/var/lib/kiln2/state.redb"
const KILN2_REDB_SNAPSHOT = "/var/lib/kiln2/redb-snapshot.json"
const VAULT_HTTP_BIND = "127.0.0.1:8443"
const FABRIC_PORT = 9444
const VAULT_PORT = 8444
const HOME_LAN_PREFIX = "192.168.1."
const TAILSCALE_PREFIX = "100."
const SSH_CONNECT_TIMEOUT = 3
const FLEET_TCB_CA_PATH = "/mantle/store/611e7831d72e8be615d37b921f78b262-noble-fleet-tcb-npkg-v3-74855007"
const FLEET_TCB_MANIFEST_BLAKE3 = "611e7831d72e8be615d37b921f78b26283e150e416b40ed6dd673e5028e7fe69"
const VALID_RAFT_ROLES = ["leader", "follower", "witness"]

def fleet-hosts []: nothing -> table {
    [
        {
            host: "britton-desktop"
            iroh_endpoint_id: "1dad48e5d69bc0c5b1ae2d6982719a231097fbb13d5e0f7411a89e3bbead39a5"
            lan_ip: "192.168.1.252"
            tailscale_ip: "100.110.43.11"
            os: "nixos"
            role: "leader"
            raft_role: "leader"
            quorum_voter: true
            default_fabric_peer: "aspen3"
            quorum_replication_peers: ["aspen3", "britton-mac-pro"]
            trusted_peer_hosts: ["aspen3", "britton-mac-pro", "aspen1", "aspen2"]
            serve_cockpit_web: true
            enable_webhook_secret: true
            trusted_source_gate_pubkey: "791690b59e613b4bfd3bd17120bf106b824d37fd0cb67f4265180c225f316e1a"
        }
        {
            host: "aspen1"
            iroh_endpoint_id: "1188c84b9d6e88f43d06d1a929e4a6f358b18da855ac9cfbbbea0572b3b76a94"
            lan_ip: "192.168.1.239"
            tailscale_ip: "100.100.103.95"
            os: "nixos"
            role: "follower"
            raft_role: "follower"
            quorum_voter: true
            default_fabric_peer: "britton-desktop"
            quorum_replication_peers: ["britton-desktop", "aspen3"]
            trusted_peer_hosts: ["britton-desktop", "aspen3", "aspen2", "britton-mac-pro"]
            serve_cockpit_web: true
            enable_webhook_secret: true
            trusted_source_gate_pubkey: ""
        }
        {
            host: "aspen2"
            iroh_endpoint_id: "7599556b6d604900f95517cc868add59230f6abbf2751ade715664cebb5212fa"
            lan_ip: "192.168.1.130"
            tailscale_ip: "100.82.25.30"
            os: "nixos"
            role: "follower"
            raft_role: "follower"
            quorum_voter: true
            default_fabric_peer: "britton-desktop"
            quorum_replication_peers: ["britton-desktop", "aspen3"]
            trusted_peer_hosts: ["britton-desktop", "aspen3", "aspen1", "britton-mac-pro"]
            serve_cockpit_web: true
            enable_webhook_secret: true
            trusted_source_gate_pubkey: ""
        }
        {
            host: "aspen3"
            iroh_endpoint_id: "3e0e5afd9d07a21907ebe6e5701727c8258943026ada068d30295916186cf85b"
            lan_ip: "192.168.1.132"
            tailscale_ip: "100.108.13.4"
            os: "nixos"
            role: "follower"
            raft_role: "follower"
            quorum_voter: true
            default_fabric_peer: "britton-desktop"
            quorum_replication_peers: ["britton-desktop", "britton-mac-pro"]
            trusted_peer_hosts: ["britton-desktop", "britton-mac-pro", "aspen1", "aspen2"]
            serve_cockpit_web: true
            enable_webhook_secret: true
            trusted_source_gate_pubkey: "fdefe85311d2294f18ed9bafb6efdcd39b0b9f4b2a82b37476346b274de5ce9f"
        }
        {
            host: "britton-mac-pro"
            iroh_endpoint_id: "9d8990824c42f3bd230c210d04ecb348d9b8895ee119623a99a84cda0d90c846"
            lan_ip: "192.168.1.52"
            tailscale_ip: "100.106.23.67"
            os: "macos"
            role: "witness"
            raft_role: "witness"
            quorum_voter: true
            default_fabric_peer: "britton-desktop"
            quorum_replication_peers: ["britton-desktop", "aspen3"]
            trusted_peer_hosts: ["britton-desktop", "aspen3", "aspen1", "aspen2"]
            serve_cockpit_web: false
            enable_webhook_secret: false
            trusted_source_gate_pubkey: ""
        }
    ]
}

def lookup-host [host: string]: nothing -> record {
    let matches = (fleet-hosts | where host == $host)
    if ($matches | is-empty) {
        let valid = (fleet-hosts | get host | str join ", ")
        error make { msg: $"unknown fleet host '($host)'; valid hosts: ($valid)" }
    }
    $matches | get 0
}

def local-hostname []: nothing -> string {
    (sys host).hostname? | default "" | str trim
}

def is-local-host [host: string]: nothing -> bool {
    (local-hostname) == $host
}

def ssh-run [target: string, remote_argv: list<string>]: nothing -> record {
    let res = (^ssh -o BatchMode=yes -o $"ConnectTimeout=($SSH_CONNECT_TIMEOUT)" $target ...$remote_argv | complete)
    {
        exit_code: $res.exit_code
        stdout: ($res.stdout | str trim)
        stderr: ($res.stderr | str trim)
    }
}

def ssh-run-nu [target: string, nu_script: string]: nothing -> record {
    let res = ($nu_script | ^ssh -o BatchMode=yes -o $"ConnectTimeout=($SSH_CONNECT_TIMEOUT)" $target nu --no-config-file /dev/stdin | complete)
    {
        exit_code: $res.exit_code
        stdout: ($res.stdout | str trim)
        stderr: ($res.stderr | str trim)
    }
}

def pick-roaming-lan-ip [addrs: list<string>]: nothing -> string {
    $addrs
    | where {|a|
        ((not ($a | str starts-with $HOME_LAN_PREFIX)) and (not ($a | str starts-with $TAILSCALE_PREFIX)) and (($a | str starts-with "192.168.") or ($a | str starts-with "10.")))
    }
    | get -o 0
    | default ""
}

def parse-ip-addrs [ip_output: string]: nothing -> list<string> {
    $ip_output
    | lines
    | each {|line|
        let m = ($line | parse --regex 'inet (?P<addr>[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/')
        if ($m | is-empty) { "" } else { $m | get 0.addr }
    }
    | where {|ip| not ($ip | is-empty) and ($ip != "127.0.0.1") }
    | uniq
}

def probe-host-reachability [entry: record]: nothing -> record {
    if (is-local-host $entry.host) {
        let ip_out = (^ip -4 -o addr show | complete)
        let addrs = if $ip_out.exit_code == 0 {
            parse-ip-addrs $ip_out.stdout
        } else {
            []
        }
        let lan_addrs = ($addrs | where {|a| $a | str starts-with $HOME_LAN_PREFIX })
        let ts_addrs = ($addrs | where {|a| $a | str starts-with $TAILSCALE_PREFIX })
        let on_home_lan = ($lan_addrs | is-not-empty)
        return {
            reachable: true
            transport: "local"
            ssh_target: $entry.host
            lan_ssh_reachable: $on_home_lan
            tailscale_ssh_reachable: ($ts_addrs | is-not-empty)
            observed_ipv4: $addrs
            observed_home_lan_ip: ($lan_addrs | get -o 0 | default "")
            observed_tailscale_ip: ($ts_addrs | get -o 0 | default "")
            observed_roaming_lan_ip: (pick-roaming-lan-ip $addrs)
            on_home_lan: $on_home_lan
            recommended_bind_mode: (if $on_home_lan { "direct-lan" } else { "roaming" })
            error: ""
        }
    }

    let probe_cmd = if $entry.os == "macos" {
        ["ifconfig"]
    } else {
        ["ip", "-4", "-o", "addr", "show"]
    }

    let lan_probe = (ssh-run $entry.lan_ip $probe_cmd)
    let ts_probe = if $lan_probe.exit_code == 0 {
        { exit_code: -1, stdout: "", stderr: "" }
    } else {
        ssh-run $entry.tailscale_ip $probe_cmd
    }

    let best = if $lan_probe.exit_code == 0 {
        { ok: true, transport: "direct-lan", target: $entry.lan_ip, out: $lan_probe.stdout, err: "" }
    } else if $ts_probe.exit_code == 0 {
        { ok: true, transport: "tailscale", target: $entry.tailscale_ip, out: $ts_probe.stdout, err: "" }
    } else {
        {
            ok: false
            transport: "unreachable"
            target: ""
            out: ""
            err: $"lan=($lan_probe.stderr); tailscale=($ts_probe.stderr)"
        }
    }

    if not $best.ok {
        return {
            reachable: false
            transport: "unreachable"
            ssh_target: ""
            lan_ssh_reachable: false
            tailscale_ssh_reachable: false
            observed_ipv4: []
            observed_home_lan_ip: ""
            observed_tailscale_ip: ""
            observed_roaming_lan_ip: ""
            on_home_lan: false
            recommended_bind_mode: "direct-lan"
            error: $best.err
        }
    }

    let addrs = (parse-ip-addrs $best.out)
    let lan_addrs = ($addrs | where {|a| $a | str starts-with $HOME_LAN_PREFIX })
    let ts_addrs = ($addrs | where {|a| $a | str starts-with $TAILSCALE_PREFIX })
    let on_home_lan = ($lan_addrs | is-not-empty)

    {
        reachable: true
        transport: $best.transport
        ssh_target: $best.target
        lan_ssh_reachable: ($lan_probe.exit_code == 0)
        tailscale_ssh_reachable: ($ts_probe.exit_code == 0 or ($ts_addrs | is-not-empty))
        observed_ipv4: $addrs
        observed_home_lan_ip: ($lan_addrs | get -o 0 | default "")
        observed_tailscale_ip: ($ts_addrs | get -o 0 | default "")
        observed_roaming_lan_ip: (pick-roaming-lan-ip $addrs)
        on_home_lan: $on_home_lan
        recommended_bind_mode: (if $on_home_lan { "direct-lan" } else { "roaming" })
        error: ""
    }
}

def count-nix-store-refs-local [bin_path: string]: nothing -> int {
    let raw = (open --raw $bin_path | into binary)
    let needle = ("/nix/store/" | into binary)
    let hits = ($raw | bytes index-of --all $needle)
    let total_len = ($raw | length)
    let valid_hits = ($hits | where {|pos|
        let end = ($pos + 44)
        if $end > $total_len {
            false
        } else {
            let slice = ($raw | bytes at ($pos)..($end) | decode utf-8)
            ($slice =~ '^/nix/store/[0-9a-z]{32}-$')
        }
    })
    $valid_hits | length
}

def inspect-binary-local [bin_path: string]: nothing -> record {
    if not ($bin_path | path exists) {
        return {
            path: $bin_path
            exists: false
            under_mantle_store: ($bin_path | str starts-with $"($STORE_PREFIX)/")
            blake3: ""
            blake3_matches_canonical: false
            needed_count: -1
            nix_store_refs: -1
            static_musl_verified: false
            error: "binary missing"
        }
    }

    let b3_res = (^b3sum --no-names $bin_path | complete)
    let b3 = if $b3_res.exit_code == 0 { $b3_res.stdout | str trim } else { "" }

    let elf_res = (^readelf -d $bin_path | complete)
    let needed_count = if $elf_res.exit_code == 0 {
        $elf_res.stdout | lines | where {|l| $l | str contains "(NEEDED)" } | length
    } else {
        -1
    }

    let nix_refs = (count-nix-store-refs-local $bin_path)
    let under_mantle = ($bin_path | str starts-with $"($STORE_PREFIX)/")
    let b3_ok = ($b3 == $KILN2_EXPECTED_BLAKE3)

    {
        path: $bin_path
        exists: true
        under_mantle_store: $under_mantle
        blake3: $b3
        blake3_matches_canonical: $b3_ok
        needed_count: $needed_count
        nix_store_refs: $nix_refs
        static_musl_verified: ($under_mantle and $b3_ok and ($needed_count == 0) and ($nix_refs == 0))
        error: ""
    }
}

def inspect-systemd-unit-local [unit: string]: nothing -> record {
    let unit_path = ($PERSISTENT_UNIT_DIR | path join $unit)
    let wants_link = ($PERSISTENT_UNIT_DIR | path join "multi-user.target.wants" $unit)
    let show = (^systemctl show -p ActiveState,SubState,NRestarts,FragmentPath $unit | complete)
    mut fields = {
        ActiveState: "unknown"
        SubState: "unknown"
        NRestarts: "-1"
        FragmentPath: ""
    }
    if $show.exit_code == 0 {
        for line in ($show.stdout | lines) {
            let parts = ($line | split row "=" -n 2)
            if ($parts | length) == 2 {
                $fields = ($fields | upsert ($parts | get 0) ($parts | get 1))
            }
        }
    }
    let nrestarts = (try { $fields.NRestarts | into int } catch { -1 })
    {
        unit: $unit
        persistent_unit_exists: ($unit_path | path exists)
        persistent_wants_enabled: ($wants_link | path exists)
        fragment_path: $fields.FragmentPath
        active_state: $fields.ActiveState
        sub_state: $fields.SubState
        n_restarts: $nrestarts
        healthy: (($fields.ActiveState == "active") and ($nrestarts == 0))
    }
}

def detect-active-binds-local []: nothing -> record {
    let fabric_nu_candidates = ["/etc/molten/fabric-serve-mantle.nu", "/etc/molten/fabric-serve.nu"]
    let fabric_file = ($fabric_nu_candidates | where {|p| $p | path exists } | get -o 0 | default "")
    let fabric_bind = if ($fabric_file | is-empty) {
        ""
    } else {
        let content = (open --raw $fabric_file)
        let m = ($content | parse --regex '--live-bind (?P<addr>[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+)')
        if ($m | is-empty) { "" } else { $m | get 0.addr }
    }

    let vault_candidates = [
        "/etc/systemd/system.control/aspen-vault.service.d/20-roaming-bind.conf"
        "/etc/systemd/system.control/aspen-vault.service.d/30-mantle.conf"
        "/usr/local/lib/systemd/system/aspen-vault.service"
    ]
    let vault_file = ($vault_candidates | where {|p| $p | path exists } | get -o 0 | default "")
    let vault_bind = if ($vault_file | is-empty) {
        ""
    } else {
        let content = (open --raw $vault_file)
        let m = ($content | parse --regex '--iroh-listen (?P<addr>[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+)')
        if ($m | is-empty) { "" } else { $m | get 0.addr }
    }

    let kiln2_unit = ($PERSISTENT_UNIT_DIR | path join "kiln2.service")
    let kiln2_content = if ($kiln2_unit | path exists) { open --raw $kiln2_unit } else { "" }
    let kiln2_peer = if ($kiln2_content | is-empty) {
        ""
    } else {
        let m = ($kiln2_content | parse --regex '--fabric-peer (?P<uri>iroh://[0-9a-f]{64}@[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+)')
        if ($m | is-empty) { "" } else { $m | get 0.uri }
    }
    let kiln2_role = if ($kiln2_content | is-empty) {
        ""
    } else {
        let m = ($kiln2_content | parse --regex '--role (?P<role>leader|follower|witness)')
        if ($m | is-empty) { "" } else { $m | get 0.role }
    }
    let kiln2_rep_bind = if ($kiln2_content | is-empty) {
        ""
    } else {
        let m = ($kiln2_content | parse --regex '--replication-bind (?P<addr>[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+)')
        if ($m | is-empty) { "" } else { $m | get 0.addr }
    }

    let peer_map_path = "/etc/aspen-vault/peer-map.json"
    let peer_map_count = if ($peer_map_path | path exists) {
        try { (open $peer_map_path | get peers | columns | length) } catch { 0 }
    } else {
        0
    }

    {
        molten_fabric_live_bind: $fabric_bind
        aspen_vault_iroh_listen: $vault_bind
        kiln2_fabric_peer: $kiln2_peer
        kiln2_raft_role: $kiln2_role
        kiln2_replication_bind: $kiln2_rep_bind
        peer_map_entries: $peer_map_count
    }
}

def inspect-host-remote [target: string]: nothing -> record {
    # Single pure-Nushell read-only inspection call on the remote host (zero sh/bash/python/nix).
    let remote_nu = $"
let bin = '($KILN2_BINARY)'
let expected_b3 = '($KILN2_EXPECTED_BLAKE3)'
let unit_dir = '($PERSISTENT_UNIT_DIR)'
let exists = \($bin | path exists\)
let b3 = if $exists { \(^b3sum --no-names $bin | complete | get stdout | str trim\) } else { '' }
let needed_count = if $exists { \(^readelf -d $bin | complete | get stdout | lines | where {|l| $l | str contains '\(NEEDED\)' } | length\) } else { -1 }
let nix_refs = if $exists {
    let raw = \(open --raw $bin | into binary\)
    let hits = \($raw | bytes index-of --all \('/nix/store/' | into binary\)\)
    let total = \($raw | length\)
    \($hits | where {|p| if \($p + 44\) > $total { false } else { \($raw | bytes at \($p\)..\($p + 44\) | decode utf-8\) =~ '^/nix/store/[0-9a-z]{32}-$' } } | length\)
} else { -1 }
let units = \(['kiln2.service', 'molten-fabric.service', 'aspen-vault.service'] | each {|u|
    let show = \(^systemctl show -p ActiveState,SubState,NRestarts,FragmentPath $u | complete\)
    mut f = { ActiveState: 'unknown', SubState: 'unknown', NRestarts: '-1', FragmentPath: '' }
    if $show.exit_code == 0 {
        for line in \($show.stdout | lines\) {
            let parts = \($line | split row '=' -n 2\)
            if \($parts | length\) == 2 { $f = \($f | upsert \($parts | get 0\) \($parts | get 1\)\) }
        }
    }
    let nr = \(try { $f.NRestarts | into int } catch { -1 }\)
    {
        unit: $u
        persistent_unit_exists: \(\($unit_dir | path join $u\) | path exists\)
        persistent_wants_enabled: \(\($unit_dir | path join 'multi-user.target.wants' $u\) | path exists\)
        fragment_path: $f.FragmentPath
        active_state: $f.ActiveState
        sub_state: $f.SubState
        n_restarts: $nr
        healthy: \(\($f.ActiveState == 'active'\) and \($nr == 0\)\)
    }
}\)
let f_file = \(['/etc/molten/fabric-serve-mantle.nu', '/etc/molten/fabric-serve.nu'] | where {|p| $p | path exists } | get -o 0 | default ''\)
let f_bind = if \($f_file | is-empty\) { '' } else { \(open --raw $f_file | parse --regex '--live-bind \(?P<addr>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+:[0-9]+\)' | get -o 0.addr | default ''\) }
let v_file = \(['/etc/systemd/system.control/aspen-vault.service.d/20-roaming-bind.conf', '/etc/systemd/system.control/aspen-vault.service.d/30-mantle.conf', '/usr/local/lib/systemd/system/aspen-vault.service'] | where {|p| $p | path exists } | get -o 0 | default ''\)
let v_bind = if \($v_file | is-empty\) { '' } else { \(open --raw $v_file | parse --regex '--iroh-listen \(?P<addr>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+:[0-9]+\)' | get -o 0.addr | default ''\) }
let k_file = \($unit_dir | path join 'kiln2.service'\)
let k_txt = if \($k_file | path exists\) { open --raw $k_file } else { '' }
let k_peer = if \($k_txt | is-empty\) { '' } else { \($k_txt | parse --regex '--fabric-peer \(?P<uri>iroh://[0-9a-f]{64}@[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+:[0-9]+\)' | get -o 0.uri | default ''\) }
let k_role = if \($k_txt | is-empty\) { '' } else { \($k_txt | parse --regex '--role \(?P<role>leader|follower|witness\)' | get -o 0.role | default ''\) }
let k_rep = if \($k_txt | is-empty\) { '' } else { \($k_txt | parse --regex '--replication-bind \(?P<addr>[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+:[0-9]+\)' | get -o 0.addr | default ''\) }
let pm = if \('/etc/aspen-vault/peer-map.json' | path exists\) { \(try { open /etc/aspen-vault/peer-map.json | get peers | columns | length } catch { 0 }\) } else { 0 }
print \({
    binary: {
        path: $bin
        exists: $exists
        under_mantle_store: \($bin | str starts-with '/mantle/store/'\)
        blake3: $b3
        blake3_matches_canonical: \($b3 == $expected_b3\)
        needed_count: $needed_count
        nix_store_refs: $nix_refs
        static_musl_verified: \(\($bin | str starts-with '/mantle/store/'\) and \($b3 == $expected_b3\) and \($needed_count == 0\) and \($nix_refs == 0\)\)
        error: ''
    }
    units: $units
    active_binds: {
        molten_fabric_live_bind: $f_bind
        aspen_vault_iroh_listen: $v_bind
        kiln2_fabric_peer: $k_peer
        kiln2_raft_role: $k_role
        kiln2_replication_bind: $k_rep
        peer_map_entries: $pm
    }
} | to json -r\)
"
    let res = (ssh-run-nu $target $remote_nu)
    if $res.exit_code != 0 {
        error make { msg: $"remote Nu inspection failed on ($target): ($res.stderr)" }
    }
    $res.stdout | from json
}

def resolve-bind-mode [entry: record, reach: record, direct_lan: bool, roaming: bool]: nothing -> string {
    if $direct_lan and $roaming {
        error make { msg: "cannot specify both --direct-lan and --roaming" }
    }
    if $direct_lan {
        return "direct-lan"
    }
    if $roaming {
        return "roaming"
    }
    # Auto-switch rule: when host is observed on home LAN 192.168.1.0/24 (e.g. aspen3 back at 192.168.1.132),
    # prefer direct-lan; when reachable off home LAN (roaming), select Tailscale roaming mode.
    if $reach.reachable {
        if $reach.on_home_lan { "direct-lan" } else { "roaming" }
    } else {
        "direct-lan"
    }
}

def resolve-raft-role [entry: record, role_override: string]: nothing -> string {
    if ($role_override | is-empty) {
        $entry.raft_role
    } else if $role_override in $VALID_RAFT_ROLES {
        $role_override
    } else {
        let allowed = ($VALID_RAFT_ROLES | str join ", ")
        error make { msg: $"invalid --role '($role_override)'; valid roles: ($allowed)" }
    }
}

def host-ip-for-mode [entry: record, mode: string]: nothing -> string {
    if $mode == "direct-lan" { $entry.lan_ip } else { $entry.tailscale_ip }
}

def build-peer-trust-root-csv [entry: record]: nothing -> string {
    let ordered_hosts = ([$entry.default_fabric_peer] | append $entry.trusted_peer_hosts | uniq)
    $ordered_hosts
    | each {|h| (lookup-host $h).iroh_endpoint_id }
    | uniq
    | str join ","
}

def build-replication-peer-addrs [entry: record, mode: string]: nothing -> list<string> {
    $entry.quorum_replication_peers
    | each {|h|
        let p = (lookup-host $h)
        let ip = (host-ip-for-mode $p $mode)
        $"($ip):($KILN2_REPLICATION_PORT)"
    }
}

def render-kiln2-exec-args [entry: record, peer_entry: record, mode: string, raft_role: string]: nothing -> list<string> {
    let local_ip = (host-ip-for-mode $entry $mode)
    let peer_ip = (host-ip-for-mode $peer_entry $mode)
    let fabric_peer_uri = $"iroh://($peer_entry.iroh_endpoint_id)@($peer_ip):($FABRIC_PORT)"
    let peer_trust_root_csv = (build-peer-trust-root-csv $entry)
    let rep_bind = $"($local_ip):($KILN2_REPLICATION_PORT)"
    let rep_peers = (build-replication-peer-addrs $entry $mode)
    let binary = if $entry.os == "macos" { "kiln2" } else { $KILN2_BINARY }

    mut args = [
        $binary
        "--cluster"
        $CLUSTER_ID
        "--fabric-peer"
        $fabric_peer_uri
        "fleet-serve"
        "--bind"
        $KILN2_HTTP_BIND
        "--replication-bind"
        $rep_bind
    ]
    for rp in $rep_peers {
        $args = ($args | append ["--replication-peer", $rp])
    }
    $args = ($args | append [
        "--role"
        $raft_role
        "--generation"
        "1"
        "--max-requests"
        "0"
        "--redb-db-path"
        $KILN2_REDB_DB
        "--redb-snapshot-path"
        $KILN2_REDB_SNAPSHOT
        "--peer-trust-root"
        $peer_trust_root_csv
        "--local-node-id"
        $entry.iroh_endpoint_id
    ])
    if $entry.enable_webhook_secret and ($raft_role != "witness") {
        $args = ($args | append ["--github-webhook-secret-path", $KILN2_GITHUB_WEBHOOK_SECRET_PATH])
    }
    if $entry.serve_cockpit_web and ($raft_role != "witness") {
        $args = ($args | append ["--cockpit-web-dir", $KILN2_COCKPIT_WEB_DIR])
    }
    $args
}

def render-kiln2-unit [entry: record, peer_entry: record, mode: string, raft_role: string]: nothing -> string {
    let exec_line = ((render-kiln2-exec-args $entry $peer_entry $mode $raft_role) | str join " ")
    mut ro_paths = [$KILN2_STORE_DIR]
    if $entry.serve_cockpit_web and ($raft_role != "witness") {
        $ro_paths = ($ro_paths | append $KILN2_COCKPIT_WEB_DIR)
    }
    if $entry.enable_webhook_secret and ($raft_role != "witness") {
        $ro_paths = ($ro_paths | append $KILN2_CONFIG_DIR)
    }
    let ro_joined = ($ro_paths | uniq | str join " ")
    [
        "[Unit]"
        $"Description=kiln2 Wave 15 Live Raft-($raft_role)+Delta+FlightRecorder+WebCockpit Cluster Service \(Mantle static musl, zero Nix, zero SQLite\)"
        "After=network-online.target molten-fabric.service aspen-vault.service"
        "Wants=network-online.target"
        $"ConditionPathExists=($KILN2_REDB_SNAPSHOT)"
        ""
        "[Service]"
        "Type=simple"
        "User=molten"
        "Group=molten"
        $"WorkingDirectory=($KILN2_STATE_DIR)"
        $"ExecStart=($exec_line)"
        "Restart=on-failure"
        "RestartSec=2s"
        "NoNewPrivileges=yes"
        "PrivateDevices=yes"
        "PrivateTmp=yes"
        "ProtectHome=yes"
        "ProtectSystem=strict"
        $"ReadOnlyPaths=($ro_joined)"
        $"ReadWritePaths=($KILN2_STATE_DIR)"
        "UMask=0077"
        ""
        "[Install]"
        "WantedBy=multi-user.target"
    ] | str join "\n"
}

def render-macos-witness-plist [exec_args: list<string>]: nothing -> string {
    let arg_tags = ($exec_args | each {|a| $"        <string>($a)</string>" } | str join "\n")
    [
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        '<plist version="1.0">'
        '<dict>'
        '    <key>Label</key>'
        '    <string>dev.onix.kiln2.witness</string>'
        '    <key>ProgramArguments</key>'
        '    <array>'
        $arg_tags
        '    </array>'
        '    <key>WorkingDirectory</key>'
        $"    <string>($KILN2_STATE_DIR)</string>"
        '    <key>RunAtLoad</key>'
        '    <true/>'
        '    <key>KeepAlive</key>'
        '    <true/>'
        '</dict>'
        '</plist>'
    ] | str join "\n"
}

def build-host-profile [entry: record, mode: string, role_override: string]: nothing -> record {
    let peer_entry = (lookup-host $entry.default_fabric_peer)
    let raft_role = (resolve-raft-role $entry $role_override)
    let target_local_ip = (host-ip-for-mode $entry $mode)
    let target_peer_ip = (host-ip-for-mode $peer_entry $mode)
    let target_fabric_bind = $"($target_local_ip):($FABRIC_PORT)"
    let target_vault_bind = $"($target_local_ip):($VAULT_PORT)"
    let target_replication_bind = $"($target_local_ip):($KILN2_REPLICATION_PORT)"
    let target_replication_peers = (build-replication-peer-addrs $entry $mode)
    let target_fabric_peer_uri = $"iroh://($peer_entry.iroh_endpoint_id)@($target_peer_ip):($FABRIC_PORT)"
    let peer_trust_root_csv = (build-peer-trust-root-csv $entry)
    let exec_args = (render-kiln2-exec-args $entry $peer_entry $mode $raft_role)
    let exec_command = ($exec_args | str join " ")
    let unit_text = if $entry.os == "nixos" {
        render-kiln2-unit $entry $peer_entry $mode $raft_role
    } else {
        ""
    }
    let launchd_plist = if $entry.os == "macos" {
        render-macos-witness-plist $exec_args
    } else {
        ""
    }
    let join_command = if $entry.os == "macos" {
        $exec_command
    } else {
        let mode_flag = if $mode == "direct-lan" { "--direct-lan" } else { "--roaming" }
        $"nu scripts/fleet_enroll.nu enroll ($entry.host) ($mode_flag) --role ($raft_role) --json"
    }
    let voter_count = (($target_replication_peers | length) + 1)
    let quorum_needed = (($voter_count // 2) + 1)

    {
        host: $entry.host
        os: $entry.os
        raft_role: $raft_role
        quorum_voter: $entry.quorum_voter
        voter_count: $voter_count
        quorum_needed: $quorum_needed
        bind_mode: $mode
        iroh_endpoint_id: $entry.iroh_endpoint_id
        lan_ip: $entry.lan_ip
        tailscale_ip: $entry.tailscale_ip
        target_binds: {
            molten_fabric_live_bind: $target_fabric_bind
            aspen_vault_iroh_listen: $target_vault_bind
            kiln2_http_bind: $KILN2_HTTP_BIND
            kiln2_replication_bind: $target_replication_bind
            kiln2_replication_peers: $target_replication_peers
            kiln2_fabric_peer: $target_fabric_peer_uri
            peer_trust_root: $peer_trust_root_csv
            trusted_peer_count: ($peer_trust_root_csv | split row "," | length)
            local_node_id: $entry.iroh_endpoint_id
            redb_db_path: $KILN2_REDB_DB
            redb_snapshot_path: $KILN2_REDB_SNAPSHOT
            github_webhook_secret_path: (if $entry.enable_webhook_secret and ($raft_role != "witness") { $KILN2_GITHUB_WEBHOOK_SECRET_PATH } else { "" })
            cockpit_web_dir: (if $entry.serve_cockpit_web and ($raft_role != "witness") { $KILN2_COCKPIT_WEB_DIR } else { "" })
            raft_catchup_endpoint: "GET /v1/raft/log?since=<commit_index>"
        }
        one_command_join: $join_command
        rendered_kiln2_command: $exec_command
        rendered_kiln2_service: $unit_text
        rendered_launchd_plist: $launchd_plist
    }
}

def build-enroll-plan [host: string, direct_lan: bool, roaming: bool, role_override: string]: nothing -> record {
    let entry = (lookup-host $host)
    let reach = (probe-host-reachability $entry)
    let mode = (resolve-bind-mode $entry $reach $direct_lan $roaming)
    let profile = (build-host-profile $entry $mode $role_override)

    let aspen3_home_lan_auto_switch = if $entry.host == "aspen3" {
        {
            applies: true
            home_lan_fabric_bind: $"($entry.lan_ip):($FABRIC_PORT)"
            home_lan_vault_bind: $"($entry.lan_ip):($VAULT_PORT)"
            roaming_fabric_bind: $"($entry.tailscale_ip):($FABRIC_PORT)"
            roaming_vault_bind: $"($entry.tailscale_ip):($VAULT_PORT)"
            detected_on_home_lan: $reach.on_home_lan
            selected_bind_mode: $mode
            action_summary: (if $mode == "direct-lan" {
                $"switch aspen3 molten-fabric back to ($entry.lan_ip):($FABRIC_PORT) and aspen-vault to ($entry.lan_ip):($VAULT_PORT) on home LAN"
            } else {
                $"keep aspen3 on roaming Tailscale bind ($entry.tailscale_ip):($FABRIC_PORT) until returned to 192.168.1.0/24"
            })
        }
    } else {
        {
            applies: false
            selected_bind_mode: $mode
            action_summary: $"bind ($entry.host) to ($profile.target_binds.molten_fabric_live_bind) \(($mode)\)"
        }
    }

    let steps = if $entry.os == "macos" {
        [
            $"1. Verify ($entry.host) endpoint ($entry.iroh_endpoint_id) is included in comma-separated --peer-trust-root on leader/follower peers"
            $"2. Ensure durable ($KILN2_REDB_SNAPSHOT) and ($KILN2_STATE_DIR) exist on ($entry.host)"
            $"3. Start lightweight Wave 15 Raft witness voter \(--role ($profile.raft_role), --replication-bind ($profile.target_binds.kiln2_replication_bind)\) via one_command_join or rendered_launchd_plist"
            "4. Witness automatically runs startup GET /v1/raft/log catch-up against leader/follower peers and participates in 3-voter quorum elections"
        ]
    } else {
        [
            $"1. Sync Wave 15 static musl ($KILN2_BINARY) \(b3:($KILN2_EXPECTED_BLAKE3)\) and ($KILN2_COCKPIT_WEB_DIR) via signed Aspen Iroh QUIC DAG sync \(zero ad-hoc scp, zero nix\)"
            $"2. Verify 0 NEEDED ELF entries, 0 /nix/store/[0-9a-z]{32}- refs, and exact BLAKE3 match on ($entry.host)"
            $"3. Ensure Ed25519 /var/lib/molten-fabric/source-gate-trust.json, /etc/aspen-vault/peer-map.json \(5 fleet peers\), ($KILN2_GITHUB_WEBHOOK_SECRET_PATH), and durable ($KILN2_REDB_SNAPSHOT) \(zero SQLite\)"
            $"4. Bind molten-fabric to ($profile.target_binds.molten_fabric_live_bind), aspen-vault to ($profile.target_binds.aspen_vault_iroh_listen), and kiln2 replication to ($profile.target_binds.kiln2_replication_bind) \(mode=($mode), role=($profile.raft_role)\)"
            $"5. Install persistent ($PERSISTENT_UNIT_DIR)/kiln2.service with comma-separated multi-peer --peer-trust-root and multi-user.target.wants/kiln2.service symlink"
            "6. Reload systemd; kiln2 automatically executes GET /v1/raft/log catch-up on boot and verify ActiveState=active with NRestarts=0"
        ]
    }

    {
        schema: "kiln2.fleet-enroll-plan.v2"
        nix_invocations: $NIX_INVOCATIONS
        cluster_id: $CLUSTER_ID
        host: $entry.host
        os: $entry.os
        role: $profile.raft_role
        raft_role: $profile.raft_role
        quorum_topology: {
            voter_count: $profile.voter_count
            quorum_needed: $profile.quorum_needed
            replication_peers: $profile.target_binds.kiln2_replication_peers
            trusted_peer_count: $profile.target_binds.trusted_peer_count
        }
        iroh_endpoint_id: $entry.iroh_endpoint_id
        lan_ip: $entry.lan_ip
        tailscale_ip: $entry.tailscale_ip
        reachability: $reach
        bind_mode: $mode
        target_binds: $profile.target_binds
        binary_requirement: {
            path: $KILN2_BINARY
            expected_blake3: $KILN2_EXPECTED_BLAKE3
            cockpit_web_dir: $KILN2_COCKPIT_WEB_DIR
            max_needed_entries: 0
            max_nix_store_refs: 0
            store_prefix: $STORE_PREFIX
            fleet_tcb_ca_path: $FLEET_TCB_CA_PATH
            fleet_tcb_manifest_blake3: $FLEET_TCB_MANIFEST_BLAKE3
        }
        persistent_unit_path: ($PERSISTENT_UNIT_DIR | path join "kiln2.service")
        persistent_wants_symlink: ($PERSISTENT_UNIT_DIR | path join "multi-user.target.wants" "kiln2.service")
        aspen3_home_lan_switch: $aspen3_home_lan_auto_switch
        one_command_join: $profile.one_command_join
        rendered_kiln2_command: $profile.rendered_kiln2_command
        rendered_kiln2_service: $profile.rendered_kiln2_service
        rendered_launchd_plist: $profile.rendered_launchd_plist
        steps: $steps
        non_claims: [
            "enrollment planning does not mutate remote host systemd units, credentials, or /mantle/store binaries"
            "cross-host binary distribution requires signed Aspen Iroh QUIC DAG sync via scripts/aspen_dag_sync.nu and never ad-hoc scp"
        ]
    }
}

# Show canonical 5-host fleet inventory and live read-only SSH reachability (LAN vs Tailscale).
def "main inventory" [--json] {
    let _ = $json
    let rows = (fleet-hosts | each {|entry|
        let reach = (probe-host-reachability $entry)
        {
            host: $entry.host
            os: $entry.os
            role: $entry.role
            iroh_endpoint_id: $entry.iroh_endpoint_id
            home_lan_ip: $entry.lan_ip
            tailscale_ip: $entry.tailscale_ip
            reachable: $reach.reachable
            transport: $reach.transport
            on_home_lan: $reach.on_home_lan
            observed_ipv4: $reach.observed_ipv4
            observed_home_lan_ip: $reach.observed_home_lan_ip
            observed_tailscale_ip: $reach.observed_tailscale_ip
            observed_roaming_lan_ip: $reach.observed_roaming_lan_ip
            recommended_bind_mode: $reach.recommended_bind_mode
            error: $reach.error
        }
    })
    let reachable_count = ($rows | where reachable == true | length)
    let home_lan_count = ($rows | where on_home_lan == true | length)
    let report = {
        schema: "kiln2.fleet-inventory.v1"
        nix_invocations: $NIX_INVOCATIONS
        cluster_id: $CLUSTER_ID
        canonical_kiln2_binary: $KILN2_BINARY
        canonical_kiln2_blake3: $KILN2_EXPECTED_BLAKE3
        total_hosts: ($rows | length)
        reachable_hosts: $reachable_count
        home_lan_hosts: $home_lan_count
        hosts: $rows
        non_claims: [
            "read-only SSH BatchMode reachability probe does not prove full Iroh QUIC peer handshake or service cutover across unreachable hosts"
        ]
    }
    print ($report | to json --indent 2)
}

# Inspect a fleet host for /mantle/store static musl binary integrity, persistent systemd units, and LAN/Tailscale bind state.
def "main check" [host: string, --json] {
    let _ = $json
    let entry = (lookup-host $host)
    let reach = (probe-host-reachability $entry)

    if not $reach.reachable {
        let report = {
            schema: "kiln2.fleet-host-check.v1"
            nix_invocations: $NIX_INVOCATIONS
            host: $entry.host
            os: $entry.os
            iroh_endpoint_id: $entry.iroh_endpoint_id
            home_lan_ip: $entry.lan_ip
            tailscale_ip: $entry.tailscale_ip
            reachable: false
            reachability: $reach
            overall_ok: false
            non_claims: [
                "host was unreachable over both home LAN and Tailscale SSH within 3s BatchMode timeout; binary and unit invariants were not verified"
            ]
        }
        print ($report | to json --indent 2)
        return
    }

    let inspected = if (is-local-host $entry.host) {
        {
            binary: (inspect-binary-local $KILN2_BINARY)
            units: (["kiln2.service", "molten-fabric.service", "aspen-vault.service"] | each {|u| inspect-systemd-unit-local $u })
            active_binds: (detect-active-binds-local)
        }
    } else if $entry.os == "macos" {
        {
            binary: { path: $KILN2_BINARY, exists: false, static_musl_verified: false, error: "macos vault-peer only" }
            units: []
            active_binds: { molten_fabric_live_bind: "", aspen_vault_iroh_listen: "", kiln2_fabric_peer: "", peer_map_entries: 0 }
        }
    } else {
        inspect-host-remote $reach.ssh_target
    }

    let expected_mode = $reach.recommended_bind_mode
    let expected_fabric_bind = if $expected_mode == "direct-lan" {
        $"($entry.lan_ip):($FABRIC_PORT)"
    } else {
        $"($entry.tailscale_ip):($FABRIC_PORT)"
    }
    let active_fabric_bind = ($inspected.active_binds.molten_fabric_live_bind? | default "")
    let bind_switch_recommended = (($active_fabric_bind | is-not-empty) and ($active_fabric_bind != $expected_fabric_bind))
    let all_units_healthy = (($inspected.units | is-not-empty) and ($inspected.units | all {|u| $u.healthy }))
    let kiln2_persistent = ($inspected.units | where unit == "kiln2.service" | get -o 0.persistent_unit_exists | default false)
    let peer_map_ok = (($inspected.active_binds.peer_map_entries? | default 0) == 5)

    let report = {
        schema: "kiln2.fleet-host-check.v1"
        nix_invocations: $NIX_INVOCATIONS
        cluster_id: $CLUSTER_ID
        host: $entry.host
        os: $entry.os
        role: $entry.role
        iroh_endpoint_id: $entry.iroh_endpoint_id
        home_lan_ip: $entry.lan_ip
        tailscale_ip: $entry.tailscale_ip
        reachable: true
        reachability: $reach
        binary: $inspected.binary
        systemd_units: $inspected.units
        active_binds: $inspected.active_binds
        bind_alignment: {
            expected_bind_mode: $expected_mode
            expected_molten_fabric_bind: $expected_fabric_bind
            active_molten_fabric_bind: $active_fabric_bind
            bind_switch_recommended: $bind_switch_recommended
            aspen3_home_lan_return_ready: (($entry.host == "aspen3") and $reach.on_home_lan and ($active_fabric_bind != $"($entry.lan_ip):($FABRIC_PORT)"))
        }
        invariants: {
            static_musl_verified: ($inspected.binary.static_musl_verified? | default false)
            zero_needed: (($inspected.binary.needed_count? | default (-1)) == 0)
            zero_nix_store_refs: (($inspected.binary.nix_store_refs? | default (-1)) == 0)
            kiln2_persistent_unit_installed: $kiln2_persistent
            all_core_units_active_zero_restarts: $all_units_healthy
            peer_map_has_all_5_hosts: $peer_map_ok
        }
        overall_ok: (($inspected.binary.static_musl_verified? | default false) and $kiln2_persistent and $all_units_healthy and $peer_map_ok)
        non_claims: [
            "read-only host verification checks static musl ELF invariants, persistent systemd unit paths, and active bind config without restarting live services"
        ]
    }
    print ($report | to json --indent 2)
}

# Emit ready-to-run Wave 15 3-voter quorum + waking-host 1-command join profiles for all 5 fleet hosts (zero SSH, zero mutation).
def "main profiles" [
    --direct-lan
    --roaming
    --json
] {
    let _ = $json
    if $direct_lan and $roaming {
        error make { msg: "cannot specify both --direct-lan and --roaming" }
    }
    let mode = if $direct_lan { "direct-lan" } else { "roaming" }
    let profiles = (fleet-hosts | each {|entry| build-host-profile $entry $mode "" })
    let report = {
        schema: "kiln2.fleet-quorum-profiles.v1"
        nix_invocations: $NIX_INVOCATIONS
        cluster_id: $CLUSTER_ID
        bind_mode: $mode
        canonical_kiln2_binary: $KILN2_BINARY
        canonical_kiln2_blake3: $KILN2_EXPECTED_BLAKE3
        cockpit_web_dir: $KILN2_COCKPIT_WEB_DIR
        github_webhook_secret_path: $KILN2_GITHUB_WEBHOOK_SECRET_PATH
        quorum_kit: {
            primary_three_voters: ["britton-desktop", "aspen3", "britton-mac-pro"]
            quorum_size: 2
            total_voters: 3
            catchup_protocol: "automatic startup GET /v1/raft/log?since=<commit_index> with multi-peer comma-separated --peer-trust-root"
        }
        profiles: $profiles
        non_claims: [
            "profile rendering is purely deterministic and offline; live 3-voter quorum requires starting the witness or waking follower host and verifying /v1/health commit_index parity"
        ]
    }
    print ($report | to json --indent 2)
}

# Compute deterministic enrollment & bind-switch plan for a fleet host (direct-LAN vs roaming).
def "main plan" [
    host: string
    --direct-lan
    --roaming
    --role: string = ""
    --json
] {
    let _ = $json
    let plan = (build-enroll-plan $host $direct_lan $roaming $role)
    print ($plan | to json --indent 2)
}

# Enroll or switch bind mode on a fleet host (use --dry-run to preview without mutating host state).
def "main enroll" [
    host: string
    --dry-run
    --direct-lan
    --roaming
    --role: string = ""
    --json
] {
    let _ = $json
    let plan = (build-enroll-plan $host $direct_lan $roaming $role)

    if $dry_run {
        let receipt = {
            schema: "kiln2.fleet-enroll-receipt.v2"
            dry_run: true
            mutated: false
            nix_invocations: $NIX_INVOCATIONS
            host: $plan.host
            os: $plan.os
            raft_role: $plan.raft_role
            quorum_topology: $plan.quorum_topology
            reachable: $plan.reachability.reachable
            transport: $plan.reachability.transport
            bind_mode: $plan.bind_mode
            target_binds: $plan.target_binds
            binary_requirement: $plan.binary_requirement
            persistent_unit_path: $plan.persistent_unit_path
            persistent_wants_symlink: $plan.persistent_wants_symlink
            aspen3_home_lan_switch: $plan.aspen3_home_lan_switch
            one_command_join: $plan.one_command_join
            steps: $plan.steps
            rendered_kiln2_command: $plan.rendered_kiln2_command
            rendered_kiln2_service: $plan.rendered_kiln2_service
            rendered_launchd_plist: $plan.rendered_launchd_plist
            non_claims: [
                "dry-run enrollment emits the exact deterministic unit and bind-switch plan without modifying remote files or restarting services"
                "target host reachability and signed /mantle/store binary replication must hold before non-dry-run activation"
            ]
        }
        print ($receipt | to json --indent 2)
        return
    }

    if $plan.os != "nixos" {
        error make { msg: $"live systemd enrollment is only supported on NixOS cluster hosts; ($plan.host) is ($plan.os)" }
    }
    if not $plan.reachability.reachable {
        error make { msg: $"cannot enroll unreachable host ($plan.host): ($plan.reachability.error)" }
    }

    let target = $plan.reachability.ssh_target
    let precheck = if (is-local-host $plan.host) {
        inspect-binary-local $KILN2_BINARY
    } else {
        (inspect-host-remote $target).binary
    }
    if not ($precheck.static_musl_verified? | default false) {
        error make { msg: $"fail-closed: ($KILN2_BINARY) on ($plan.host) failed static musl verification \(needed=($precheck.needed_count?), nix_refs=($precheck.nix_store_refs?), b3_ok=($precheck.blake3_matches_canonical?)\)" }
    }

    let unit_b64 = ($plan.rendered_kiln2_service | encode base64)
    let target_fabric_bind = $plan.target_binds.molten_fabric_live_bind
    let apply_nu = $"
let unit_dir = '($PERSISTENT_UNIT_DIR)'
let wants_dir = \($unit_dir | path join 'multi-user.target.wants'\)
mkdir $unit_dir
mkdir $wants_dir
let unit_path = \($unit_dir | path join 'kiln2.service'\)
\('($unit_b64)' | decode base64 | decode utf-8\) | save --force $unit_path
let link_path = \($wants_dir | path join 'kiln2.service'\)
if not \($link_path | path exists\) { ^ln -s ../kiln2.service $link_path }
for f in ['/etc/molten/fabric-serve-mantle.nu', '/etc/molten/fabric-serve.nu'] {
    if \($f | path exists\) {
        let cur = \(open --raw $f\)
        let updated = \($cur | str replace --regex '--live-bind [0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+:[0-9]+' '--live-bind ($target_fabric_bind)'\)
        if $updated != $cur { $updated | save --force $f }
    }
}
^systemctl daemon-reload
^systemctl restart kiln2.service
let state = \(^systemctl show -p ActiveState,SubState,NRestarts kiln2.service | complete | get stdout | str trim\)
print $state
"
    let apply_res = if (is-local-host $plan.host) {
        ^nu --no-config-file -c $apply_nu | complete
    } else {
        ssh-run-nu $"root@($target)" $apply_nu
    }
    if $apply_res.exit_code != 0 {
        error make { msg: $"live enrollment failed on ($plan.host): ($apply_res.stderr)" }
    }

    let receipt = {
        schema: "kiln2.fleet-enroll-receipt.v1"
        dry_run: false
        mutated: true
        nix_invocations: $NIX_INVOCATIONS
        host: $plan.host
        bind_mode: $plan.bind_mode
        target_binds: $plan.target_binds
        binary_verified: $precheck
        systemd_post_check: ($apply_res.stdout | str trim)
        non_claims: [
            "single-host enrollment updates kiln2.service and molten-fabric bind on the target host; full fleet quorum requires verifying peer connectivity across >= 2 physical hosts"
        ]
    }
    print ($receipt | to json --indent 2)
}

def main [] {
    print "usage: nu scripts/fleet_enroll.nu (inventory | profiles [--direct-lan] [--roaming] | check <host> | plan <host> [--direct-lan] [--roaming] [--role <leader|follower|witness>] | enroll <host> [--dry-run] [--direct-lan] [--roaming] [--role <leader|follower|witness>]) [--json]"
    exit 2
}
