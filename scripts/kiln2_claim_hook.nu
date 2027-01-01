#!/usr/bin/env nu
# Pure-Nushell live claim lifecycle hook for OnixResearch/kiln2.
#
# Replaces legacy kiln-fleet claim hook commands against live kiln2 HTTP
# (`KILN2_URL`, default `http://127.0.0.1:8096`) with zero POSIX/Python/Nix.
#
# Usage:
#   nu scripts/kiln2_claim_hook.nu --help
#   nu scripts/kiln2_claim_hook.nu claim --holder <ID> --purpose <TEXT> "<target> <unit>" ...
#   nu scripts/kiln2_claim_hook.nu guard [--holder <ID>] [--target <REPO>] <path-or-scope>
#   nu scripts/kiln2_claim_hook.nu touched --claim <ID> [--fence <N>] <path> ...
#   nu scripts/kiln2_claim_hook.nu renew --claim <ID> [--extra-secs <N>] [--fence <N>]
#   nu scripts/kiln2_claim_hook.nu release --claim <ID> --fence <N> [--holder <ID>]
#   nu scripts/kiln2_claim_hook.nu widen --claim <ID> [--fence <N>] "<target> <unit>" ...
#   nu scripts/kiln2_claim_hook.nu narrow --claim <ID> [--fence <N>] "<target> <unit>" ...
#   nu scripts/kiln2_claim_hook.nu status

const DEFAULT_KILN2_URL = "http://127.0.0.1:8096"

def base-url [url?: string]: nothing -> string {
    let raw = ($url | default ($env.KILN2_URL? | default $DEFAULT_KILN2_URL) | str trim)
    if ($raw | is-empty) {
        $DEFAULT_KILN2_URL
    } else {
        $raw | str trim --right --char '/'
    }
}

def default-holder []: nothing -> string {
    let from_env = ($env.KILN2_HOLDER? | default ($env.SWARM_SESSION? | default "") | str trim)
    if ($from_env | is-not-empty) {
        $from_env
    } else {
        $"agent-(sys host | get hostname? | default 'local')"
    }
}

def parse-scope-spec [raw: string, fallback_target?: string]: nothing -> record<target: string, unit: string> {
    let trimmed = ($raw | str trim)
    if ($trimmed | is-empty) {
        error make { msg: "scope must not be empty; expected '<target> <unit>'" }
    }
    let parts = ($trimmed | split row -r '\s+' --number 2)
    if ($parts | length) == 2 {
        {
            target: ($parts | get 0 | str trim)
            unit: ($parts | get 1 | str trim)
        }
    } else if (($fallback_target | default "" | str trim) | is-not-empty) {
        {
            target: ($fallback_target | default "" | str trim)
            unit: $trimmed
        }
    } else {
        error make { msg: $"scope '($raw)' must be formatted as '<target> <unit>' (or pass --target)" }
    }
}

def path-is-prefix [prefix: string, candidate: string]: nothing -> bool {
    if ($candidate | str starts-with $prefix) {
        let rest = ($candidate | str substring ($prefix | str length)..)
        $rest | str starts-with "/"
    } else {
        false
    }
}

def scope-covers [outer: record, inner: record]: nothing -> bool {
    ($outer.target == $inner.target) and (
        ($outer.unit == ".")
        or ($outer.unit == $inner.unit)
        or (path-is-prefix $outer.unit $inner.unit)
    )
}

def scope-overlaps [a: record, b: record]: nothing -> bool {
    ($a.target == $b.target) and (
        ($a.unit == ".")
        or ($b.unit == ".")
        or ($a.unit == $b.unit)
        or (path-is-prefix $a.unit $b.unit)
        or (path-is-prefix $b.unit $a.unit)
    )
}

def kiln2-get [url: string]: nothing -> any {
    let resp = (http get --full --allow-errors --max-time 10sec --redirect-mode error $url)
    if $resp.status >= 200 and $resp.status < 300 {
        $resp.body
    } else {
        print -e ($resp.body | to json --raw)
        if $resp.status == 409 {
            exit 2
        } else if $resp.status == 403 {
            exit 3
        } else {
            exit 1
        }
    }
}

def is-loopback-url [url: string]: nothing -> bool {
    let stripped = ($url | str trim | str replace -r '^https?://' '')
    let authority = ($stripped | split row '/' | get 0 | str lowercase)
    ($authority | str starts-with "127.0.0.1:") or ($authority == "127.0.0.1") or ($authority | str starts-with "localhost:") or ($authority == "localhost") or ($authority | str starts-with "[::1]:") or ($authority == "[::1]")
}

def write-auth-headers [url: string]: nothing -> record {
    if not (is-loopback-url $url) {
        return {}
    }
    let cap_tok = ($env.KILN2_CAPABILITY_TOKEN? | default "" | str trim)
    if ($cap_tok | is-not-empty) {
        return { Authorization: $"Capability ($cap_tok)" }
    }
    let from_env = ($env.KILN2_WRITE_TOKEN? | default "" | str trim)
    if ($from_env | is-not-empty) {
        return { Authorization: $"Bearer ($from_env)" }
    }
    let token_file = ($env.KILN2_WRITE_TOKEN_FILE? | default "/etc/kiln2/local-write.token" | str trim)
    if ($token_file | is-not-empty) and ($token_file | path exists) {
        let tok = (try { open --raw $token_file | str trim } catch { "" })
        if ($tok | is-not-empty) {
            return { Authorization: $"Bearer ($tok)" }
        }
    }
    {}
}

def kiln2-uds-post [url: string, payload: record]: nothing -> record {
    if not (is-loopback-url $url) { return { used: false } }
    if (($env.KILN2_CAPABILITY_TOKEN? | default "" | str trim) | is-not-empty) { return { used: false } }
    let explicit_sock = ($env.KILN2_UDS_SOCKET? | default "" | str trim)
    let sock = if ($explicit_sock | is-not-empty) {
        $explicit_sock
    } else if ($url =~ '^https?://(127\.0\.0\.1|localhost|\[::1\]):8096(/|$)') {
        "/run/kiln2/kiln2.sock"
    } else {
        ""
    }
    if ($sock | is-empty) or (not ($sock | path exists)) { return { used: false } }
    let home_bin = if ($env.HOME? | default "" | is-not-empty) { $"($env.HOME)/.local/bin/kiln2" } else { "" }
    let path_bin = (try { (which kiln2 | get -o 0.path | default "") } catch { "" })
    let bin = ([$home_bin $path_bin] | where {|p| ($p | is-not-empty) and ($p | path exists) } | get -o 0 | default "")
    if ($bin | is-empty) { return { used: false } }
    let parsed_path = ($url | parse --regex '^https?://[^/]+(/.*)$')
    if ($parsed_path | is-empty) { return { used: false } }
    let req_path = $parsed_path.0.capture0
    let r = (^$bin uds-req --socket $sock --method POST --path $req_path --body ($payload | to json --raw) | complete)
    if $r.exit_code != 0 { return { used: false } }
    let parsed = (try { $r.stdout | from json } catch { null })
    if $parsed == null { return { used: false } }
    { used: true, status: ($parsed.status? | default 500 | into int), body: $parsed.body }
}

def kiln2-post [url: string, payload: record]: nothing -> any {
    let uds = (kiln2-uds-post $url $payload)
    let resp = if $uds.used {
        { status: $uds.status, body: $uds.body }
    } else {
        let hdrs = (write-auth-headers $url)
        (
            http post --full --allow-errors --max-time 10sec --redirect-mode error
                --content-type application/json
                --headers $hdrs
                $url
                ($payload | to json --raw)
        )
    }
    if $resp.status >= 200 and $resp.status < 300 {
        $resp.body
    } else {
        print -e ($resp.body | to json --raw)
        if $resp.status == 409 {
            exit 2
        } else if $resp.status == 403 {
            exit 3
        } else {
            exit 1
        }
    }
}

# Acquire a fenced claim lease on live kiln2 (`POST /v1/claims/acquire`).
def "main claim" [
    --holder: string                 # Claim holder session id (or session@host)
    --host: string                   # Explicit host for structured holder id
    --lease-secs: int = 3600         # Lease duration in seconds
    --lease-minutes: int             # Optional lease duration in minutes (overrides --lease-secs)
    --purpose: string = "coordinated agent work" # Plain-English claim purpose
    --now-secs: int                  # Optional logical timestamp in seconds
    --target: string                 # Optional default repo target for bare unit args
    --force-whole                    # Required when claiming whole-repo '.'
    --whole-reason: string           # Required plain-English reason for whole-repo '.'
    --url: string                    # Override KILN2_URL
    ...scopes: string                # One or more '<target> <unit>' scope strings
] {
    if ($scopes | is-empty) {
        print -e "claim requires at least one '<target> <unit>' scope"
        exit 1
    }
    let parsed_scopes = ($scopes | each {|s| parse-scope-spec $s $target })
    let holder_label = ($holder | default (default-holder))
    let holder_val = if (($host | default "" | str trim) | is-not-empty) {
        { session_id: $holder_label, host: ($host | str trim) }
    } else {
        $holder_label
    }
    let lease_s = if ($lease_minutes != null) { $lease_minutes * 60 } else { $lease_secs }
    mut body = {
        holder: $holder_val
        scopes: $parsed_scopes
        lease_secs: $lease_s
        purpose: $purpose
        force_whole: $force_whole
    }
    if ($now_secs != null) {
        $body = ($body | insert now_secs $now_secs)
    }
    if (($whole_reason | default "" | str trim) | is-not-empty) {
        $body = ($body | insert whole_reason ($whole_reason | str trim))
    }
    let out = (kiln2-post $"((base-url $url))/v1/claims/acquire" $body)
    print ($out | to json)
}

# Guard a file or scope against conflicting live kiln2 claims (`GET /v1/claims`).
def "main guard" [
    scope: string       # '<target> <unit>' or unit path (with --target)
    --holder: string    # Current session id (verifies coverage & checks other holders)
    --target: string    # Optional target repo when passing a bare path
    --url: string       # Override KILN2_URL
] {
    let want = (parse-scope-spec $scope $target)
    let view = (kiln2-get $"((base-url $url))/v1/claims")
    let claims = ($view.claims? | default [])
    let want_holder = ($holder | default "" | str trim)
    mut conflicts = []
    mut covered_by: string = ""

    for c in $claims {
        let c_sess = ($c.session_id? | default "")
        let c_scopes = (
            ($c.scopes? | default [])
            | each {|s| parse-scope-spec $s }
        )
        for cs in $c_scopes {
            if ($want_holder | is-not-empty) and ($c_sess == $want_holder) {
                if (scope-covers $cs $want) {
                    $covered_by = ($c.claim_id? | default "")
                }
            } else if (scope-overlaps $cs $want) {
                $conflicts = ($conflicts | append {
                    claim_id: ($c.claim_id? | default "")
                    session_id: $c_sess
                    host: ($c.host? | default "")
                    scope: $cs
                })
            }
        }
    }

    if ($conflicts | is-not-empty) {
        let verdict = { allowed: false, reason: "scope_conflict", scope: $want, conflicts: $conflicts }
        print ($verdict | to json)
        exit 2
    }
    if ($want_holder | is-not-empty) and ($covered_by | is-empty) {
        let verdict = { allowed: false, reason: "unclaimed_by_holder", holder: $want_holder, scope: $want }
        print ($verdict | to json)
        exit 2
    }
    let verdict = { allowed: true, scope: $want, covered_by: (if ($covered_by | is-empty) { null } else { $covered_by }) }
    print ($verdict | to json)
}

# Record touched paths on an active claim (`POST /v1/claims/touch`).
def "main touched" [
    --claim: string     # Claim ID (e.g. claim-000001)
    --fence: int        # Optional fencing token check
    --target: string    # Optional target repo for bare paths
    --url: string       # Override KILN2_URL
    ...paths: string    # One or more touched paths
] {
    if (($claim | default "" | str trim) | is-empty) or ($paths | is-empty) {
        print -e "touched requires --claim <ID> and at least one path"
        exit 1
    }
    mut body = { claim_id: ($claim | str trim), paths: $paths }
    if ($fence != null) { $body = ($body | insert fence $fence) }
    if (($target | default "" | str trim) | is-not-empty) { $body = ($body | insert target ($target | str trim)) }
    let out = (kiln2-post $"((base-url $url))/v1/claims/touch" $body)
    print ($out | to json)
}

# Renew an active claim lease (`POST /v1/claims/renew`).
def "main renew" [
    --claim: string          # Claim ID
    --extra-secs: int = 1800 # Additional lease duration in seconds
    --fence: int             # Optional fencing token check
    --now-secs: int          # Optional logical timestamp in seconds
    --url: string            # Override KILN2_URL
] {
    if (($claim | default "" | str trim) | is-empty) {
        print -e "renew requires --claim <ID>"
        exit 1
    }
    mut body = { claim_id: ($claim | str trim), extra_secs: $extra_secs }
    if ($fence != null) { $body = ($body | insert fence $fence) }
    if ($now_secs != null) { $body = ($body | insert now_secs $now_secs) }
    let out = (kiln2-post $"((base-url $url))/v1/claims/renew" $body)
    print ($out | to json)
}

# Release an active claim with fence verification (`POST /v1/claims/release`).
def "main release" [
    --claim: string  # Claim ID
    --fence: int     # Required current fencing token
    --holder: string # Optional holder verification
    --url: string    # Override KILN2_URL
] {
    if (($claim | default "" | str trim) | is-empty) or ($fence == null) {
        print -e "release requires --claim <ID> and --fence <N>"
        exit 1
    }
    mut body = { claim_id: ($claim | str trim), fence: $fence }
    if (($holder | default "" | str trim) | is-not-empty) { $body = ($body | insert holder ($holder | str trim)) }
    let out = (kiln2-post $"((base-url $url))/v1/claims/release" $body)
    print ($out | to json)
}

# Idempotently widen an active claim's scopes (`POST /v1/claims/widen`).
def "main widen" [
    --claim: string        # Claim ID
    --fence: int           # Optional fencing token check
    --target: string       # Optional default target for bare unit args
    --force-whole          # Required when widening to whole-repo '.'
    --whole-reason: string # Required plain-English reason for whole-repo '.'
    --url: string          # Override KILN2_URL
    ...scopes: string      # One or more '<target> <unit>' scopes to add
] {
    if (($claim | default "" | str trim) | is-empty) or ($scopes | is-empty) {
        print -e "widen requires --claim <ID> and at least one scope"
        exit 1
    }
    let parsed_scopes = ($scopes | each {|s| parse-scope-spec $s $target })
    mut body = { claim_id: ($claim | str trim), scopes: $parsed_scopes, force_whole: $force_whole }
    if ($fence != null) { $body = ($body | insert fence $fence) }
    if (($whole_reason | default "" | str trim) | is-not-empty) { $body = ($body | insert whole_reason ($whole_reason | str trim)) }
    let out = (kiln2-post $"((base-url $url))/v1/claims/widen" $body)
    print ($out | to json)
}

# Idempotently narrow an active claim's scopes (`POST /v1/claims/narrow`).
def "main narrow" [
    --claim: string   # Claim ID
    --fence: int      # Optional fencing token check
    --target: string  # Optional default target for bare unit args
    --url: string     # Override KILN2_URL
    ...scopes: string # Target narrower '<target> <unit>' scopes
] {
    if (($claim | default "" | str trim) | is-empty) or ($scopes | is-empty) {
        print -e "narrow requires --claim <ID> and at least one scope"
        exit 1
    }
    let parsed_scopes = ($scopes | each {|s| parse-scope-spec $s $target })
    mut body = { claim_id: ($claim | str trim), scopes: $parsed_scopes }
    if ($fence != null) { $body = ($body | insert fence $fence) }
    let out = (kiln2-post $"((base-url $url))/v1/claims/narrow" $body)
    print ($out | to json)
}

# Query live kiln2 health, fleet status, and active claims.
def "main status" [
    --url: string # Override KILN2_URL
] {
    let base = (base-url $url)
    let health = (kiln2-get $"($base)/v1/health")
    let fleet = (kiln2-get $"($base)/v1/status")
    let claims = (kiln2-get $"($base)/v1/claims")
    print ({ url: $base, health: $health, status: $fleet, claims: $claims } | to json)
}

# Pure-Nushell live kiln2 claim hook (claim, guard, touched, renew, release, widen, narrow, status).
def main [] {
    print "Usage: nu scripts/kiln2_claim_hook.nu <claim|guard|touched|renew|release|widen|narrow|status> [flags]"
    print $"Default endpoint: ($DEFAULT_KILN2_URL) (override via KILN2_URL or --url)"
}
