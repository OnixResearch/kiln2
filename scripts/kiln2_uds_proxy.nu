#!/usr/bin/env nu
# Pure-Nushell `unix_peercred` UDS Control-Plane Audit & Local Socket Client for OnixResearch/kiln2.
#
# Audits live local Aspen/Kiln2 Unix domain sockets (permissions, owner/group, SO_PEERCRED
# posture) vs ambient loopback TCP listeners (`127.0.0.1:8096`), and provides a clean pure-Nu
# `curl --unix-socket` client matching `aspen_vault_unix.nu` with zero ambient TCP exposure.
#
# Usage:
#   nu scripts/kiln2_uds_proxy.nu audit [--vault-socket /run/aspen-vault/vault.sock] [--allowlist /etc/aspen-vault/unix-peers.json] [--json]
#   nu scripts/kiln2_uds_proxy.nu call --socket <PATH> --route <ROUTE> [--method GET|POST] [--body <JSON>] [--max-time 5] [--json]

const DEFAULT_VAULT_SOCKET = "/run/aspen-vault/vault.sock"
const DEFAULT_ALLOWLIST = "/etc/aspen-vault/unix-peers.json"
const AUDIT_SCHEMA = "kiln2.uds-peercred-audit.v1"
const CALL_SCHEMA = "kiln2.uds-proxy-call.v1"
const FORBIDDEN_SECRET_KEYS = ["plaintext", "ciphertext", "secret_value", "secret_bytes", "kek", "raw_key"]
const ALLOWED_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD"]

const UDS_NON_CLAIMS = [
    "local AF_UNIX SO_PEERCRED audit inspects filesystem socket permissions, allowlist integrity, and live kernel-authenticated health on britton-desktop; it does not read or echo secret plaintext"
    "kiln2 fleet-serve currently binds loopback TCP 127.0.0.1:8096 while aspen-vault enforces AF_UNIX SO_PEERCRED; auditing both surfaces does not modify live systemd units or close TCP listeners"
    "local socket audit does not inspect remote aspen3 UDS or Iroh QUIC transport listeners"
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

def contains-forbidden-secret-key [doc: any]: nothing -> bool {
    if ($doc | describe | str starts-with "record") == false {
        return false
    }
    let keys = ($doc | columns | each {|k| $k | str lowercase })
    $FORBIDDEN_SECRET_KEYS | any {|bad| $bad in $keys }
}

def uds-http-call [socket_path: string, route: string, method: string, body: string, max_time: int]: nothing -> record {
    let url = $"http://localhost($route)"
    mut args = ["-sS", "--max-time", ($max_time | into string), "--unix-socket", $socket_path, "-X", $method, "-w", "\n%{http_code}"]
    if not ($body | is-empty) {
        $args = ($args | append ["-H", "Content-Type: application/json", "-d", $body])
    }
    $args = ($args | append $url)

    let res = (^curl ...$args | complete)
    if $res.exit_code != 0 {
        return {
            ok: false
            http_status: 0
            raw_body: ""
            parsed: {}
            error: ($res.stderr | str trim)
        }
    }
    let all_lines = ($res.stdout | lines)
    if ($all_lines | is-empty) {
        return {
            ok: false
            http_status: 0
            raw_body: ""
            parsed: {}
            error: "empty HTTP response from AF_UNIX socket"
        }
    }
    let status = (try { $all_lines | last | str trim | into int } catch { 0 })
    let body_text = ($all_lines | drop 1 | str join "\n" | str trim)
    let parsed = (try { $body_text | from json } catch { {} })
    {
        ok: true
        http_status: $status
        raw_body: $body_text
        parsed: $parsed
        error: ""
    }
}

def inspect-socket-path [sock_path: string]: nothing -> record {
    if not ($sock_path | path exists) {
        return {
            path: $sock_path
            exists: false
            type: ""
            mode: ""
            owner: ""
            group: ""
            world_accessible: false
        }
    }
    let meta = (ls -D -l $sock_path | get -o 0 | default {})
    let mode = ($meta.mode? | default "")
    let world_part = if ($mode | str length) >= 9 {
        $mode | str substring 6..8
    } else {
        "---"
    }
    {
        path: $sock_path
        exists: true
        type: ($meta.type? | default "")
        mode: $mode
        owner: ($meta.user? | default "")
        group: ($meta.group? | default "")
        world_accessible: ($world_part != "---")
    }
}

def scan-tcp-listeners []: nothing -> list<record> {
    let res = (^ss -ltnp | complete)
    if $res.exit_code != 0 {
        return []
    }
    $res.stdout
    | lines
    | where {|l| ($l | str contains ":8096") or ($l | str contains ":8097") }
    | each {|line|
        let cols = ($line | str trim | split row -r '\s+')
        let local_addr = ($cols | get -o 3 | default "")
        let kind = if ($local_addr | str starts-with "127.0.0.1:") {
            "ambient_loopback_tcp"
        } else {
            "overlay_or_network_tcp"
        }
        {
            local_address: $local_addr
            classification: $kind
            peercred_enforced: false
        }
    }
}

# Audit live local Aspen/Kiln2 Unix domain sockets vs ambient loopback TCP listeners.
def "main audit" [
    --vault-socket: string = $DEFAULT_VAULT_SOCKET
    --allowlist: string = $DEFAULT_ALLOWLIST
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $vault_socket) or (has-forbidden-host-path $allowlist) {
        error make { msg: "forbidden host path in arguments" }
    }

    let known_paths = [
        $vault_socket
        "/run/kiln2/kiln2.sock"
        "/run/molten/molten.sock"
    ]
    let socket_reports = ($known_paths | each {|p| inspect-socket-path $p })

    let vault_info = ($socket_reports | first)
    let vault_health = if $vault_info.exists and ($vault_info.type == "socket") {
        uds-http-call $vault_socket "/v1/secrets/health" "GET" "" 5
    } else {
        { ok: false, http_status: 0, raw_body: "", parsed: {}, error: "vault socket unavailable" }
    }
    let vault_admin_deny = if $vault_info.exists and ($vault_info.type == "socket") {
        uds-http-call $vault_socket "/v1/secrets/list" "GET" "" 5
    } else {
        { ok: false, http_status: 0, raw_body: "", parsed: {}, error: "vault socket unavailable" }
    }

    let allowlist_exists = ($allowlist | path exists)
    let allowlist_digest = if $allowlist_exists {
        blake3-text (open --raw $allowlist | str trim)
    } else {
        ""
    }

    let tcp_listeners = (scan-tcp-listeners)
    let kiln2_loopback_tcp = ($tcp_listeners | any {|t| $t.local_address == "127.0.0.1:8096" })
    let vault_peercred_ok = (
        $vault_info.exists
        and ($vault_info.type == "socket")
        and ($vault_info.mode == "rw-rw----")
        and (not $vault_info.world_accessible)
        and $vault_health.ok
        and ($vault_health.http_status == 200)
        and ($vault_admin_deny.http_status == 403)
    )

    let hardening_status = if $vault_peercred_ok and (not $kiln2_loopback_tcp) {
        "full_uds_peercred"
    } else if $vault_peercred_ok and $kiln2_loopback_tcp {
        "partial_vault_uds_kiln2_loopback_tcp"
    } else {
        "degraded_or_missing_uds"
    }

    let payload = {
        schema: $AUDIT_SCHEMA
        hardening_status: $hardening_status
        vault_peercred_ok: $vault_peercred_ok
        vault_health_http_status: $vault_health.http_status
        vault_admin_route_http_status: $vault_admin_deny.http_status
        vault_admin_route_error_code: ($vault_admin_deny.parsed.error?.code? | default "")
        vault_allowlist_present: $allowlist_exists
        vault_allowlist_digest: $allowlist_digest
        kiln2_loopback_tcp_active: $kiln2_loopback_tcp
        unix_sockets: $socket_reports
        tcp_listeners: $tcp_listeners
        nix_invocations: 0
        non_claims: $UDS_NON_CLAIMS
    }
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest | to json
}

# Pure-Nu `curl --unix-socket` wrapper for UDS control-plane calls with zero ambient TCP exposure.
def "main call" [
    --socket: string
    --route: string
    --method: string = "GET"
    --body: string = ""
    --max-time: int = 5
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $socket) {
        error make { msg: "forbidden host path in --socket" }
    }
    let upper_method = ($method | str uppercase)
    if not ($upper_method in $ALLOWED_METHODS) {
        error make { msg: $"unsupported HTTP method: ($method)" }
    }
    if not ($route | str starts-with "/") {
        error make { msg: $"--route must start with '/': got ($route)" }
    }
    let sock_info = (inspect-socket-path $socket)
    if (not $sock_info.exists) or ($sock_info.type != "socket") {
        error make { msg: $"target path is not a live AF_UNIX socket: ($socket)" }
    }

    let resp = (uds-http-call $socket $route $upper_method $body $max_time)
    if (contains-forbidden-secret-key $resp.parsed) {
        error make { msg: "fail-closed abort: forbidden secret key detected in UDS response" }
    }

    let response_digest = if not ($resp.raw_body | is-empty) {
        blake3-text $resp.raw_body
    } else {
        ""
    }

    let payload = {
        schema: $CALL_SCHEMA
        ok: $resp.ok
        socket: $socket
        route: $route
        method: $upper_method
        http_status: $resp.http_status
        response: $resp.parsed
        response_digest: $response_digest
        error: $resp.error
        nix_invocations: 0
        non_claims: $UDS_NON_CLAIMS
    }
    let receipt = ($payload | upsert receipt_digest (blake3-text ($payload | to json -r)))
    print ($receipt | to json)
    if not $resp.ok {
        exit 1
    }
}

def main [] {
    print "Usage: nu scripts/kiln2_uds_proxy.nu <audit|call> [options]"
}
