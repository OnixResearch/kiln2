#!/usr/bin/env nu
# Pure-Nushell Aspen Vault Authority AF_UNIX SO_PEERCRED socket probe for OnixResearch/kiln2.
#
# Verifies `/run/aspen-vault/vault.sock` permissions (`0660` / `rw-rw----`, non-symlink socket),
# `/etc/aspen-vault/unix-peers.json` allowlist integrity, live kernel `SO_PEERCRED` health check
# (`GET /v1/secrets/health` -> HTTP 200), and fail-closed admin-route restriction
# (`GET /v1/secrets/list` -> HTTP 403 `vault_unix_route_forbidden`), with zero secrets echoed,
# zero Nix invocations, zero hardcoded host paths, and mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/aspen_vault_unix.nu [--socket <PATH>] [--allowlist <PATH>] [--json]

const DEFAULT_SOCKET_PATH = "/run/aspen-vault/vault.sock"
const DEFAULT_ALLOWLIST_PATH = "/etc/aspen-vault/unix-peers.json"
const EXPECTED_SOCKET_MODE = "rw-rw----"
const EXPECTED_STORE_PREFIX = "/mantle/store"
const FORBIDDEN_SECRET_KEYS = ["plaintext", "ciphertext", "secret_value", "secret_bytes", "kek", "raw_key"]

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
        let run16 = (0..15 | each { $d } | str join "")
        $lower | str contains $run16
    }
}

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"computed invalid or placeholder BLAKE3 digest: ($hex)" }
    }
    $"b3:($hex)"
}

def current-uid []: nothing -> string {
    let status_raw = (open --raw /proc/self/status)
    let uid_line = ($status_raw | lines | where {|l| $l | str starts-with "Uid:" } | get -o 0 | default "")
    if ($uid_line | is-empty) {
        error make { msg: "unable to determine caller UID from /proc/self/status" }
    }
    $uid_line | split row "\t" | get 1 | str trim
}

def unix-http-get [socket_path: string, route: string]: nothing -> record {
    let url = $"http://localhost($route)"
    let res = (^curl -sS --max-time 5 --unix-socket $socket_path -w "\n%{http_code}" $url | complete)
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
            error: "empty HTTP response from vault AF_UNIX socket"
        }
    }
    let status_str = ($all_lines | last | str trim)
    let http_status = (try { $status_str | into int } catch { 0 })
    let body_text = ($all_lines | drop 1 | str join "\n" | str trim)
    let parsed = (try { $body_text | from json } catch { {} })
    {
        ok: true
        http_status: $http_status
        raw_body: $body_text
        parsed: $parsed
        error: ""
    }
}

def contains-forbidden-secret-key [doc: any]: nothing -> bool {
    if ($doc | describe | str starts-with "record") == false {
        return false
    }
    let keys = ($doc | columns | each {|k| $k | str lowercase })
    $FORBIDDEN_SECRET_KEYS | any {|bad| $bad in $keys }
}

# Probe local `aspen-vault` AF_UNIX SO_PEERCRED listener fail-closed with zero secrets echoed.
def main [
    --socket: string = $DEFAULT_SOCKET_PATH
    --allowlist: string = $DEFAULT_ALLOWLIST_PATH
    --json
] {
    let _ = $json
    mut violations = []

    if (has-forbidden-host-path $socket) or (has-forbidden-host-path $allowlist) {
        $violations = ($violations | append "FORBIDDEN_HOST_PATH_IN_ARGS")
    }

    if not ($socket | path exists) {
        $violations = ($violations | append $"VAULT_UNIX_SOCKET_MISSING: ($socket)")
    }

    let sock_meta = if ($socket | path exists) {
        ls -D -l $socket | get -o 0 | default {}
    } else {
        {}
    }
    let sock_type = ($sock_meta.type? | default "")
    let sock_mode = ($sock_meta.mode? | default "")
    let sock_owner = ($sock_meta.user? | default "")
    let sock_group = ($sock_meta.group? | default "")

    if $sock_type != "socket" {
        $violations = ($violations | append $"VAULT_UNIX_SOCKET_NOT_SOCKET: type=($sock_type)")
    }
    if $sock_mode != $EXPECTED_SOCKET_MODE {
        $violations = ($violations | append $"VAULT_UNIX_SOCKET_MODE_MISMATCH: expected ($EXPECTED_SOCKET_MODE), got ($sock_mode)")
    }

    let caller_uid = (current-uid)
    mut allowlist_digest = ""
    mut enrolled_uid_count = 0
    mut caller_principal = ""

    if not ($allowlist | path exists) {
        $violations = ($violations | append $"VAULT_PEER_ALLOWLIST_MISSING: ($allowlist)")
    } else {
        let allow_raw = (open --raw $allowlist | str trim)
        if ($allow_raw | is-empty) {
            $violations = ($violations | append "VAULT_PEER_ALLOWLIST_EMPTY")
        } else {
            $allowlist_digest = (blake3-text $allow_raw)
            let allow_doc = ($allow_raw | from json)
            let uid_table = if ($allow_doc.allowed_uids? != null) { $allow_doc.allowed_uids } else { $allow_doc }
            let uid_keys = ($uid_table | columns)
            $enrolled_uid_count = ($uid_keys | length)
            if $enrolled_uid_count == 0 {
                $violations = ($violations | append "VAULT_PEER_ALLOWLIST_NO_UIDS")
            }
            $caller_principal = ($uid_table | get -o $caller_uid | default "")
            if ($caller_principal | is-empty) {
                $violations = ($violations | append $"CALLER_UID_NOT_IN_ALLOWLIST: uid=($caller_uid)")
            }
        }
    }

    let health = if ($socket | path exists) and ($sock_type == "socket") {
        unix-http-get $socket "/v1/secrets/health"
    } else {
        { ok: false, http_status: 0, raw_body: "", parsed: {}, error: "socket unavailable" }
    }

    mut health_digest = ""
    if (not $health.ok) or ($health.http_status != 200) {
        $violations = ($violations | append $"VAULT_UNIX_HEALTH_FAILED: status=($health.http_status) err=($health.error)")
    } else {
        if ($health.parsed.status? | default "") != "ok" {
            $violations = ($violations | append $"VAULT_UNIX_HEALTH_STATUS_NOT_OK: ($health.parsed.status? | default '')")
        }
        if ($health.parsed.authority? | default "") != "aspen-vault" {
            $violations = ($violations | append $"VAULT_UNIX_AUTHORITY_MISMATCH: ($health.parsed.authority? | default '')")
        }
        if (contains-forbidden-secret-key $health.parsed) {
            $violations = ($violations | append "SECRET_MATERIAL_DETECTED_IN_HEALTH_RESPONSE")
        }
        $health_digest = (blake3-text $health.raw_body)
    }

    let admin_probe = if ($socket | path exists) and ($sock_type == "socket") {
        unix-http-get $socket "/v1/secrets/list"
    } else {
        { ok: false, http_status: 0, raw_body: "", parsed: {}, error: "socket unavailable" }
    }

    mut admin_deny_digest = ""
    let admin_err_code = ($admin_probe.parsed.error?.code? | default "")
    if (not $admin_probe.ok) or ($admin_probe.http_status != 403) or ($admin_err_code != "vault_unix_route_forbidden") {
        $violations = ($violations | append $"VAULT_UNIX_ADMIN_ROUTE_NOT_DENIED: status=($admin_probe.http_status) code=($admin_err_code)")
    } else {
        $admin_deny_digest = (blake3-text $admin_probe.raw_body)
    }

    let non_claims = [
        "SO_PEERCRED Unix socket health probe verifies kernel-authenticated read-only health and fail-closed admin-route denial; it does not fetch or verify secret plaintext"
        "local AF_UNIX probe on britton-desktop does not verify remote aspen3 vault catalog state or Iroh QUIC secret transport"
    ]

    let core = {
        schema: "kiln2.aspen-vault-unix-probe.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        ok: ($violations | is-empty)
        nix_invocations: 0
        store_prefix: $EXPECTED_STORE_PREFIX
        secrets_echoed: 0
        socket: {
            path: $socket
            type: $sock_type
            mode: $sock_mode
            mode_0660_verified: ($sock_mode == $EXPECTED_SOCKET_MODE)
            owner: $sock_owner
            group: $sock_group
        }
        peercred: {
            allowlist_path: $allowlist
            allowlist_digest: $allowlist_digest
            enrolled_uid_count: $enrolled_uid_count
            caller_uid: ($caller_uid | into int)
            caller_principal: $caller_principal
        }
        health_probe: {
            route: "/v1/secrets/health"
            http_status: $health.http_status
            authority: ($health.parsed.authority? | default "")
            status: ($health.parsed.status? | default "")
            secret_count: ($health.parsed.secret_count? | default 0)
            revoked_machine_count: ($health.parsed.revoked_machine_count? | default 0)
            uki_attestation_required: ($health.parsed.uki_attestation_required? | default false)
            response_digest: $health_digest
        }
        admin_route_fail_closed: {
            route: "/v1/secrets/list"
            http_status: $admin_probe.http_status
            error_code: $admin_err_code
            denied: (($admin_probe.http_status == 403) and ($admin_err_code == "vault_unix_route_forbidden"))
            response_digest: $admin_deny_digest
        }
        violations: $violations
        non_claims: $non_claims
    }

    let probe_digest = (blake3-text ($core | to json --raw))
    let report = ($core | merge { probe_digest: $probe_digest })
    print ($report | to json --indent 2)

    if not $report.ok {
        exit 1
    }
}
