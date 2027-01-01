#!/usr/bin/env nu
# Pure-Nushell Zero-Nix CA-Pinned Toolchain Discovery & Cross-Host Parity Gate
# for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero POSIX/bash shell glue, zero `nix` invocations, zero literal home paths.
#
# Usage:
#   nu scripts/kiln2_ca_toolchain.nu discover [--json]
#   nu scripts/kiln2_ca_toolchain.nu env [--json]
#   nu scripts/kiln2_ca_toolchain.nu verify-parity [--remote-ssh root@aspen3] [--json]

const SCHEMA_DISCOVER = "kiln2.ca-toolchain.v1"
const SCHEMA_ENV = "kiln2.ca-toolchain-env.v1"
const SCHEMA_PARITY = "kiln2.ca-toolchain-parity.v1"
const NIX_INVOCATIONS = 0
const MANTLE_STORE_PREFIX = "/mantle/store/"
const PREFERRED_RUST_VERSION = "1.97.1"
const DEFAULT_REMOTE_SSH = "root@aspen3"

const DISCOVER_NON_CLAIMS = [
    "local CA-pinned toolchain discovery does not by itself prove remote peer parity or cache hit eligibility"
    "sandbox_hash reflects the current process environment profile reported by mantle store sandbox-hash"
]

const ENV_NON_CLAIMS = [
    "emitting CA-pinned toolchain environment variables does not mutate shell state or invoke cargo"
]

const PARITY_NON_CLAIMS = [
    "toolchain parity confirms identical /mantle/store rustc path and BLAKE3 digest across hosts, not end-to-end cache hit delivery"
    "strictly read-only check; mutates zero store entries, pins, or remote host state"
]

def detect-active-rustc-version []: nothing -> string {
    let res = (try { ^rustc -vV | complete } catch { { exit_code: 127, stdout: "", stderr: "" } })
    if $res.exit_code != 0 {
        return ""
    }
    let rel_line = (
        $res.stdout
        | lines
        | where {|l| $l | str starts-with "release:" }
        | get -o 0
        | default ""
    )
    if ($rel_line | is-empty) {
        return ""
    }
    $rel_line | str replace "release:" "" | str trim
}

def glob-existing-files [pattern: string]: nothing -> list<string> {
    try {
        glob $pattern
        | where {|p| ($p | path exists) and (($p | path type) == "file") }
        | sort
    } catch {
        []
    }
}

def discover-rustc-bin []: nothing -> string {
    let active_ver = (detect-active-rustc-version)
    let minimal_hits = (glob-existing-files "/mantle/store/*-rust-minimal-*/bin/rustc")

    # 1. Prefer rust-minimal-1.97.1 (canonical pinned version).
    let preferred_minimal = (
        $minimal_hits
        | where {|p| $p | str contains $"rust-minimal-($PREFERRED_RUST_VERSION)" }
    )
    if ($preferred_minimal | is-not-empty) {
        return ($preferred_minimal | last)
    }

    # 2. Next prefer rust-minimal matching active rustc version.
    if ($active_ver | is-not-empty) {
        let active_minimal = (
            $minimal_hits
            | where {|p| $p | str contains $"rust-minimal-($active_ver)" }
        )
        if ($active_minimal | is-not-empty) {
            return ($active_minimal | last)
        }
    }

    # 3. Any CA-pinned rust-minimal in /mantle/store.
    if ($minimal_hits | is-not-empty) {
        return ($minimal_hits | last)
    }

    # 4. Fallback to /mantle/store/*-rustc-*/bin/rustc (preferring non-wrapper & matching version).
    let rustc_hits = (glob-existing-files "/mantle/store/*-rustc-*/bin/rustc")
    let direct_rustc_hits = ($rustc_hits | where {|p| not ($p | str contains "-rustc-wrapper-") })

    let preferred_direct = (
        $direct_rustc_hits
        | where {|p| $p | str contains $"rustc-($PREFERRED_RUST_VERSION)" }
    )
    if ($preferred_direct | is-not-empty) {
        return ($preferred_direct | last)
    }
    if ($active_ver | is-not-empty) {
        let active_direct = (
            $direct_rustc_hits
            | where {|p| $p | str contains $"rustc-($active_ver)" }
        )
        if ($active_direct | is-not-empty) {
            return ($active_direct | last)
        }
    }
    if ($direct_rustc_hits | is-not-empty) {
        return ($direct_rustc_hits | last)
    }
    if ($rustc_hits | is-not-empty) {
        return ($rustc_hits | last)
    }

    # 5. Non-CA fallback to PATH rustc.
    try { which rustc | get -o 0.path | default "" } catch { "" }
}

def discover-musl-cc-bin []: nothing -> string {
    let mantle_hits = (glob-existing-files "/mantle/store/*-musl-gcc*/bin/x86_64-unknown-linux-musl-gcc")
    if ($mantle_hits | is-not-empty) {
        return ($mantle_hits | last)
    }
    let cross_hit = (try { which x86_64-unknown-linux-musl-gcc | get -o 0.path | default "" } catch { "" })
    if ($cross_hit | is-not-empty) {
        return $cross_hit
    }
    try { which musl-gcc | get -o 0.path | default "" } catch { "" }
}

def discover-rustc-wrapper-bin []: nothing -> string {
    let mantle_hits = (glob-existing-files "/mantle/store/*-mantle-rustc-wrapper*/bin/mantle-rustc-wrapper")
    if ($mantle_hits | is-not-empty) {
        return ($mantle_hits | last)
    }
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-not-empty) {
        let local_bin = ($home | path join ".local" "bin" "mantle-rustc-wrapper")
        if ($local_bin | path exists) and (($local_bin | path type) == "file") {
            return $local_bin
        }
    }
    try { which mantle-rustc-wrapper | get -o 0.path | default "" } catch { "" }
}

def find-mantle-bin []: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-not-empty) {
        let local_bin = ($home | path join ".local" "bin" "mantle")
        if ($local_bin | path exists) and (($local_bin | path type) == "file") {
            return $local_bin
        }
    }
    try { which mantle | get -o 0.path | default "" } catch { "" }
}

def compute-b3sum [file_path: string]: nothing -> string {
    if ($file_path | is-empty) or (not ($file_path | path exists)) {
        return ""
    }
    let res = (try { ^b3sum --no-names $file_path | complete } catch { { exit_code: 127, stdout: "", stderr: "" } })
    if $res.exit_code != 0 {
        return ""
    }
    $res.stdout | str trim
}

def query-rustc-version [rustc_bin: string]: nothing -> record {
    if ($rustc_bin | is-empty) or (not ($rustc_bin | path exists)) {
        return { version: "", verbose: "", release: "" }
    }
    let res = (try { ^$rustc_bin -vV | complete } catch { { exit_code: 127, stdout: "", stderr: "" } })
    if $res.exit_code != 0 {
        return { version: "", verbose: "", release: "" }
    }
    let verbose = ($res.stdout | str trim)
    let version = ($verbose | lines | get -o 0 | default "" | str trim)
    let release = (
        $verbose
        | lines
        | where {|l| $l | str starts-with "release:" }
        | get -o 0
        | default ""
        | str replace "release:" ""
        | str trim
    )
    {
        version: $version
        verbose: $verbose
        release: $release
    }
}

def query-sandbox-hash []: nothing -> record {
    let mantle_bin = (find-mantle-bin)
    if ($mantle_bin | is-empty) {
        return { digest: "", domain: "" }
    }
    let res = (try { ^$mantle_bin store sandbox-hash --json | complete } catch { { exit_code: 127, stdout: "", stderr: "" } })
    if $res.exit_code != 0 {
        return { digest: "", domain: "" }
    }
    try {
        let parsed = ($res.stdout | from json)
        {
            digest: ($parsed.digest? | default "")
            domain: ($parsed.domain? | default "")
        }
    } catch {
        { digest: "", domain: "" }
    }
}

def build-discover-record []: nothing -> record {
    let rustc_bin = (discover-rustc-bin)
    let ca_store_pinned = ($rustc_bin | str starts-with $MANTLE_STORE_PREFIX)
    let rustc_store_dir = if $ca_store_pinned {
        $rustc_bin | path dirname | path dirname
    } else {
        ""
    }
    let rustc_blake3 = (compute-b3sum $rustc_bin)
    let ver = (query-rustc-version $rustc_bin)
    let musl_cc_bin = (discover-musl-cc-bin)
    let rustc_wrapper_bin = (discover-rustc-wrapper-bin)
    let sandbox = (query-sandbox-hash)
    let hostname = (try { sys host | get hostname } catch { "unknown" })

    {
        schema: $SCHEMA_DISCOVER
        host: $hostname
        rustc_bin: $rustc_bin
        rustc_store_dir: $rustc_store_dir
        rustc_blake3: $rustc_blake3
        rustc_version: $ver.version
        rustc_version_verbose: $ver.verbose
        rustc_release: $ver.release
        ca_store_pinned: $ca_store_pinned
        musl_cc_bin: $musl_cc_bin
        rustc_wrapper_bin: $rustc_wrapper_bin
        sandbox_hash: $sandbox.digest
        sandbox_domain: $sandbox.domain
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $DISCOVER_NON_CLAIMS
    }
}

def build-env-record [disc: record]: nothing -> record {
    {
        schema: $SCHEMA_ENV
        ca_store_pinned: $disc.ca_store_pinned
        rustc_store_dir: $disc.rustc_store_dir
        env: {
            RUSTC: $disc.rustc_bin
            RUSTC_WRAPPER: $disc.rustc_wrapper_bin
            CC_x86_64_unknown_linux_musl: $disc.musl_cc_bin
            CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER: $disc.musl_cc_bin
        }
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $ENV_NON_CLAIMS
    }
}

# Discover local CA-pinned Rust/musl toolchain under /mantle/store.
def "main discover" [
    --json
] {
    let rec = (build-discover-record)
    if $json {
        print ($rec | to json --indent 2)
        return
    }
    print $"host: ($rec.host)"
    print $"ca_store_pinned: ($rec.ca_store_pinned)"
    print $"rustc_bin: ($rec.rustc_bin)"
    print $"rustc_store_dir: ($rec.rustc_store_dir)"
    print $"rustc_blake3: ($rec.rustc_blake3)"
    print $"rustc_version: ($rec.rustc_version)"
    print $"rustc_wrapper_bin: ($rec.rustc_wrapper_bin)"
    print $"musl_cc_bin: ($rec.musl_cc_bin)"
    print $"sandbox_hash: ($rec.sandbox_hash)"
}

# Emit deterministic CA-pinned toolchain environment map.
def "main env" [
    --json
] {
    let disc = (build-discover-record)
    let rec = (build-env-record $disc)
    if $json {
        print ($rec | to json --indent 2)
        return
    }
    for item in ($rec.env | transpose key value) {
        if ($item.value | is-not-empty) {
            print $"($item.key)=($item.value)"
        }
    }
}

# Compare local CA-pinned toolchain discovery against a remote peer over read-only SSH.
def "main verify-parity" [
    --remote-ssh: string = "root@aspen3"
    --json
] {
    let local = (build-discover-record)
    let script_path = $env.CURRENT_FILE
    let script_src = (open --raw $script_path)

    let ssh_res = (try {
        $script_src
        | ^ssh -o BatchMode=yes -o ConnectTimeout=5 $remote_ssh "nu /dev/stdin discover --json"
        | complete
    } catch {|e|
        { exit_code: 255, stdout: "", stderr: ($e.msg | default "ssh invocation failed") }
    })

    let parsed_remote = if $ssh_res.exit_code == 0 {
        try {
            let doc = ($ssh_res.stdout | from json)
            { reachable: true, data: $doc, error: "" }
        } catch {|e|
            { reachable: false, data: {}, error: $"remote discover JSON parse failed: ($e.msg | default 'invalid json')" }
        }
    } else {
        let err_msg = ($ssh_res.stderr | str trim)
        let msg = if ($err_msg | is-empty) { $"ssh exited with code ($ssh_res.exit_code)" } else { $err_msg }
        { reachable: false, data: {}, error: $msg }
    }

    let remote_reachable = $parsed_remote.reachable
    let remote = if $remote_reachable {
        $parsed_remote.data
    } else {
        {
            reachable: false
            remote_ssh: $remote_ssh
            error: $parsed_remote.error
            rustc_bin: ""
            rustc_store_dir: ""
            rustc_blake3: ""
            rustc_version: ""
            ca_store_pinned: false
        }
    }

    let remote_store_dir = ($remote.rustc_store_dir? | default "")
    let remote_blake3 = ($remote.rustc_blake3? | default "")
    let remote_version = ($remote.rustc_version? | default "")
    let remote_pinned = ($remote.ca_store_pinned? | default false)

    let store_dir_match = (
        $remote_reachable
        and $local.ca_store_pinned
        and $remote_pinned
        and ($local.rustc_store_dir | str starts-with $MANTLE_STORE_PREFIX)
        and ($remote_store_dir | str starts-with $MANTLE_STORE_PREFIX)
        and ($local.rustc_store_dir == $remote_store_dir)
    )
    let blake3_match = (
        $remote_reachable
        and ($local.rustc_blake3 | is-not-empty)
        and ($local.rustc_blake3 == $remote_blake3)
    )
    let version_match = (
        $remote_reachable
        and ($local.rustc_version | is-not-empty)
        and ($local.rustc_version == $remote_version)
    )

    let toolchain_parity = ($store_dir_match and $blake3_match)
    let shared_hit_eligible = (
        $toolchain_parity
        and $version_match
        and ($local.rustc_wrapper_bin | is-not-empty)
    )

    let report = {
        schema: $SCHEMA_PARITY
        remote_ssh: $remote_ssh
        remote_reachable: $remote_reachable
        toolchain_parity: $toolchain_parity
        shared_hit_eligible: $shared_hit_eligible
        checks: {
            store_dir_match: $store_dir_match
            blake3_match: $blake3_match
            version_match: $version_match
        }
        local: $local
        remote: $remote
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $PARITY_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
        return
    }
    print $"remote_ssh: ($report.remote_ssh)"
    print $"remote_reachable: ($report.remote_reachable)"
    print $"toolchain_parity: ($report.toolchain_parity)"
    print $"shared_hit_eligible: ($report.shared_hit_eligible)"
    print $"local_store_dir: ($local.rustc_store_dir)"
    print $"remote_store_dir: ($remote_store_dir)"
    print $"local_blake3: ($local.rustc_blake3)"
    print $"remote_blake3: ($remote_blake3)"
}

def main [] {
    print $"usage: nu scripts/kiln2_ca_toolchain.nu \(discover | env | verify-parity [--remote-ssh ($DEFAULT_REMOTE_SSH)]\) [--json]"
    exit 2
}
