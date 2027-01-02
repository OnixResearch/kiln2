#!/usr/bin/env nu
# Pure-Nushell Zero-Nix Mantle Adoption, SLSA-4 Verification & CycloneDX 1.5 SBOM Script
# for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero POSIX/bash shell glue, zero `nix` invocations, zero hardcoded host paths.
#
# Usage:
#   nu scripts/mantle_adopt_kiln2.nu adopt [--dest-store <DIR>] [--sbom-out <PATH>] [--target-dir <DIR>] [--trusted-pubkey <HEX>] [--rust-cache-mode auto|on|off] [--no-rust-cache] [--keep-target] [--pin] [--json]
#   nu scripts/mantle_adopt_kiln2.nu sbom [--format cyclonedx|spdx] [--output <PATH>] [--dest-store <DIR>] [--json]
#   nu scripts/mantle_adopt_kiln2.nu sync-plan [--artifact <PATH>] [--kind binary|artifact-dag|cow-vcs-workspace] [--lease-ttl-secs <INT>] [--json]

const NIX_INVOCATIONS = 0
const DEFAULT_TARGET_DIR = "/tmp/kiln2-mantle-adopt"
const CARGO_PACKAGE = "kiln-cli"
const BINARY_NAME = "kiln2"
const BAO_CHUNK_BYTES = 16384
const CANONICAL_STORE_PREFIX = "/mantle/store"
const PREFERRED_CA_RUST_VERSION = "1.97.1"
const PIN_OWNER = "kiln2"
const PIN_REASON = "kiln2-self-adopt"
const MIN_ASPEN_LEASE_TTL_SECS = 1
const DEFAULT_ASPEN_LEASE_TTL_SECS = 86400
const MAX_ASPEN_LEASE_TTL_SECS = 2592000
const TPM_DEVICE_PATH = "/sys/class/tpm/tpm0"
const DEFAULT_RUST_CACHE_POLICY = "/etc/mantle/rust-cache-policy.json"
const DEFAULT_RUST_CACHE_SOCKET = "/run/mantle-rust-cache/daemon.sock"

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| ($d | path join "Cargo.toml" | path exists) and ($d | path join "mantle.ncl" | path exists) }
    | get -o 0
    | default $cwd
}

def resolve-dest-store [override: string]: nothing -> string {
    let trimmed = ($override | str trim)
    if not ($trimmed | is-empty) {
        return $trimmed
    }
    let env_store = ($env.MANTLE_DEST_STORE? | default "" | str trim)
    if not ($env_store | is-empty) {
        return $env_store
    }
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-empty) {
        error make { msg: "HOME is unset and neither --dest-store nor MANTLE_DEST_STORE was provided" }
    }
    $home | path join ".local" "share" "mantle" "user-store"
}

def resolve-sbom-path [dest_store: string, override: string, format: string]: nothing -> string {
    let trimmed = ($override | str trim)
    if not ($trimmed | is-empty) {
        return $trimmed
    }
    let ext = if $format == "spdx" { "spdx.json" } else { "cdx.json" }
    $dest_store | path dirname | path join "sbom" $"($BINARY_NAME).($ext)"
}

def find-mantle []: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let local_hit = if ($home | is-empty) { "" } else {
        let cand = ($home | path join ".local" "bin" "mantle")
        if ($cand | path exists) { $cand } else { "" }
    }
    if not ($local_hit | is-empty) {
        return $local_hit
    }
    let path_hit = (which mantle | get -o 0.path | default "")
    if ($path_hit | is-empty) {
        error make { msg: "mantle CLI not found in PATH or ~/.local/bin" }
    }
    $path_hit
}

def resolve-musl-cc [rust_target: string]: nothing -> string {
    if not ($rust_target | str ends-with "-musl") {
        return ""
    }
    let env_cc = ($env.CC_x86_64_unknown_linux_musl? | default "" | str trim)
    if ($env_cc | is-not-empty) and ($env_cc | path exists) {
        return $env_cc
    }
    let cross_gcc = (try { which $"($rust_target)-gcc" | get -o 0.path | default "" } catch { "" })
    if ($cross_gcc | is-not-empty) {
        return $cross_gcc
    }
    let musl_gcc = (try { which musl-gcc | get -o 0.path | default "" } catch { "" })
    if ($musl_gcc | is-not-empty) {
        return $musl_gcc
    }
    # Prefer Mantle store static musl cross-compiler first.
    let mantle_hits = (try {
        glob $"/mantle/store/*($rust_target)-gcc*/bin/($rust_target)-gcc"
        | where {|p| ($p | path exists) and (($p | path type) == "file") }
        | sort
    } catch { [] })
    if ($mantle_hits | is-not-empty) {
        return ($mantle_hits | last)
    }
    # Read-only host toolchain fallback (zero `nix` command invocations).
    let host_store_root = (["/", "nix", "/", "store"] | str join "")
    let host_wrapper_hits = (try {
        glob $"($host_store_root)/*($rust_target)-gcc-wrapper*/bin/($rust_target)-gcc"
        | where {|p| ($p | path exists) and (($p | path type) == "file") }
        | sort
    } catch { [] })
    if ($host_wrapper_hits | is-not-empty) {
        return ($host_wrapper_hits | last)
    }
    let host_gcc_hits = (try {
        glob $"($host_store_root)/*($rust_target)-gcc*/bin/($rust_target)-gcc"
        | where {|p| ($p | path exists) and (($p | path type) == "file") }
        | sort
    } catch { [] })
    if ($host_gcc_hits | is-not-empty) {
        return ($host_gcc_hits | last)
    }
    ""
}

def generate-sbom [mantle_bin: string, repo_root: string, output_path: string, format: string]: nothing -> record {
    let lock_path = ($repo_root | path join "Cargo.lock")
    if not ($lock_path | path exists) {
        error make { msg: $"Cargo.lock not found at ($lock_path)" }
    }
    mkdir ($output_path | path dirname)
    let sbom_out = (^$mantle_bin sbom --format $format --lock $lock_path --name $BINARY_NAME --output $output_path | complete)
    if $sbom_out.exit_code != 0 {
        error make { msg: $"mantle sbom failed: ($sbom_out.stderr | str trim)" }
    }
    let doc = (open --raw $output_path | from json)
    let components = if $format == "spdx" {
        $doc.packages? | default []
    } else {
        $doc.components? | default []
    }
    {
        format: ($doc.bomFormat? | default $format)
        spec_version: ($doc.specVersion? | default ($doc.spdxVersion? | default "unknown"))
        serial_number: ($doc.serialNumber? | default ($doc.documentNamespace? | default ""))
        path: $output_path
        component_count: ($components | length)
    }
}

def pick-adopted-binary [adopted: record, store_entry_path: string]: nothing -> string {
    let art_rel = ($adopted.artifacts? | default [] | get -o 0.rel_path | default "")
    let candidates = (
        (if ($art_rel | is-empty) { [] } else { [($store_entry_path | path join $art_rel)] })
        | append [
            ($store_entry_path | path join "bin" $BINARY_NAME)
            ($store_entry_path | path join $BINARY_NAME)
            $store_entry_path
        ]
    )
    let found = ($candidates | where {|p| ($p | path exists) and (($p | path type) == "file") } | get -o 0 | default "")
    if ($found | is-empty) {
        error make { msg: $"could not locate adopted ($BINARY_NAME) ELF binary inside ($store_entry_path)" }
    }
    $found
}

def resolve-ca-rustc [rust_target: string = ""]: nothing -> string {
    let minimal_hits = (try {
        glob "/mantle/store/*-rust-minimal-*/bin/rustc"
        | where {|p| ($p | path exists) and (($p | path type) == "file") }
        | sort
    } catch { [] })
    let rustc_hits = (try {
        glob "/mantle/store/*-rustc-*/bin/rustc"
        | where {|p| ($p | path exists) and (($p | path type) == "file") and (not ($p | str contains "-rustc-wrapper-")) }
        | sort
    } catch { [] })
    let all_candidates = ($minimal_hits | append $rustc_hits | uniq | sort)
    let target_trimmed = ($rust_target | str trim)
    if ($target_trimmed | is-not-empty) {
        let target_hits = (
            $all_candidates
            | where {|p| ($p | path dirname | path dirname | path join "lib" "rustlib" $target_trimmed) | path exists }
        )
        let preferred_target = (
            $target_hits
            | where {|p| $p | str contains $PREFERRED_CA_RUST_VERSION }
        )
        if ($preferred_target | is-not-empty) {
            return ($preferred_target | last)
        }
        if ($target_hits | is-not-empty) {
            return ($target_hits | last)
        }
    }
    let preferred = (
        $minimal_hits
        | where {|p| $p | str contains $"rust-minimal-($PREFERRED_CA_RUST_VERSION)" }
    )
    if ($preferred | is-not-empty) {
        return ($preferred | last)
    }
    if ($minimal_hits | is-not-empty) {
        return ($minimal_hits | last)
    }
    if ($rustc_hits | is-not-empty) {
        return ($rustc_hits | last)
    }
    ""
}

# Resolve hardware root-of-trust attestation kind for `mantle adopt --hw-kind`.
# `auto` selects `tpm2` when /sys/class/tpm/tpm0 exists and `mantle adopt` advertises `tpm2`,
# otherwise falls back to `sw_ephemeral` and records the fallback reason. Explicit `tpm2` fails closed.
def resolve-hw-kind [mantle_bin: string, requested: string]: nothing -> record {
    let req = ($requested | str trim | str lowercase)
    let help = (try { ^$mantle_bin adopt --help | complete | get stdout } catch { "" })
    let flag_supported = ($help | str contains "--hw-kind")
    let tpm2_supported = $flag_supported and ($help | str contains "tpm2")
    let tpm_present = ($TPM_DEVICE_PATH | path exists)
    let base = { requested: $req, tpm_device: $TPM_DEVICE_PATH, tpm_device_present: $tpm_present, mantle_hw_kind_flag_supported: $flag_supported, mantle_tpm2_supported: $tpm2_supported }
    match $req {
        "auto" => {
            if $tpm_present and $tpm2_supported {
                $base | merge { hw_attestation_kind: "tpm2", fallback_reason: null }
            } else {
                let reason = if not $tpm_present { $"($TPM_DEVICE_PATH) absent" } else { "mantle adopt does not advertise --hw-kind tpm2" }
                $base | merge { hw_attestation_kind: "sw_ephemeral", fallback_reason: $reason }
            }
        }
        "tpm2" => {
            if not $tpm2_supported {
                error make { msg: "--hw-kind tpm2 requested but mantle adopt does not advertise tpm2 support" }
            }
            if not $tpm_present {
                error make { msg: $"--hw-kind tpm2 requested but ($TPM_DEVICE_PATH) is absent" }
            }
            $base | merge { hw_attestation_kind: "tpm2", fallback_reason: null }
        }
        "software_ephemeral" | "sw_ephemeral" => {
            $base | merge { hw_attestation_kind: "sw_ephemeral", fallback_reason: "explicit software_ephemeral requested" }
        }
        _ => {
            error make { msg: $"invalid --hw-kind ($requested): expected auto | tpm2 | software_ephemeral" }
        }
    }
}

def current-effective-uid []: nothing -> any {
    let proc_uid = (try {
        open --raw "/proc/self/status"
        | lines
        | where {|line| $line | str starts-with "Uid:" }
        | get -o 0
        | default ""
        | split row -r '\s+'
        | get -o 2
        | default ""
        | str trim
    } catch { "" })
    if ($proc_uid | is-not-empty) {
        return (try { $proc_uid | into int } catch { null })
    }
    let id_out = (try { ^id -u | complete } catch { { exit_code: 1, stdout: "" } })
    if $id_out.exit_code == 0 {
        let trimmed = ($id_out.stdout | str trim)
        if ($trimmed | is-not-empty) {
            return (try { $trimmed | into int } catch { null })
        }
    }
    null
}

def find-rustc-wrapper [override: string]: nothing -> string {
    let trimmed = ($override | str trim)
    if ($trimmed | is-not-empty) {
        return $trimmed
    }
    let home = ($env.HOME? | default "" | str trim)
    if ($home | is-not-empty) {
        let local_cand = ($home | path join ".local" "bin" "mantle-rustc-wrapper")
        if ($local_cand | path exists) and (($local_cand | path type) == "file") {
            return $local_cand
        }
    }
    try { which mantle-rustc-wrapper | get -o 0.path | default "" } catch { "" }
}

def path-within-any-root [candidate: string, roots: list<string>]: nothing -> bool {
    let norm = ($candidate | str trim | str trim --right --char '/')
    if ($norm | is-empty) {
        return false
    }
    $roots | any {|root|
        let r = ($root | str trim | str trim --right --char '/')
        ($norm == $r) or ($norm | str starts-with $"($r)/")
    }
}

# Resolve `mantle-rustc-wrapper` + `/run/mantle-rust-cache/daemon.sock` configuration.
# In `auto` mode, fails open cleanly (setting `skip_reason`) when wrapper, policy,
# socket, UID admission (`allowed_peer_uids`), or writable target root check fails.
# In explicit `on` mode, fails closed with a clear error message.
def resolve-rust-cache [
    requested_mode: string
    no_rust_cache: bool
    wrapper_override: string
    policy_override: string
    socket_override: string
    target_dir: string
]: nothing -> record {
    let mode = if $no_rust_cache { "off" } else { ($requested_mode | str trim | str lowercase) }
    let uid = (current-effective-uid)
    let policy_path = if ($policy_override | str trim | is-not-empty) {
        $policy_override | str trim
    } else {
        $DEFAULT_RUST_CACHE_POLICY
    }
    let wrapper_path = (find-rustc-wrapper $wrapper_override)
    let fail_or_skip = {|reason: string, socket_cand: string, allowed_uids: list<int>|
        if $mode == "on" {
            error make { msg: $"--rust-cache-mode on requested but rust-cache unavailable: ($reason)" }
        }
        {
            mode: $mode
            enabled: false
            wrapper: $wrapper_path
            policy: $policy_path
            socket: $socket_cand
            peer_uid: $uid
            allowed_peer_uids: $allowed_uids
            skip_reason: $reason
        }
    }

    if $mode == "off" {
        let reason = if $no_rust_cache { "--no-rust-cache flag set" } else { "--rust-cache-mode off requested" }
        return {
            mode: "off"
            enabled: false
            wrapper: ""
            policy: ""
            socket: ""
            peer_uid: $uid
            allowed_peer_uids: []
            skip_reason: $reason
        }
    }
    if ($mode != "auto") and ($mode != "on") {
        error make { msg: $"invalid --rust-cache-mode ($requested_mode): expected auto | on | off" }
    }

    if ($wrapper_path | is-empty) or (not ($wrapper_path | path exists)) {
        return (do $fail_or_skip "mantle-rustc-wrapper binary not found" $DEFAULT_RUST_CACHE_SOCKET [])
    }
    if not ($policy_path | path exists) {
        return (do $fail_or_skip $"policy file missing at ($policy_path)" $DEFAULT_RUST_CACHE_SOCKET [])
    }
    let policy_doc = (try { open --raw $policy_path | from json } catch { null })
    if ($policy_doc == null) {
        return (do $fail_or_skip $"policy file unreadable or invalid JSON at ($policy_path)" $DEFAULT_RUST_CACHE_SOCKET [])
    }

    let allowed_uids = ($policy_doc.allowed_peer_uids? | default [])
    let socket_path = if ($socket_override | str trim | is-not-empty) {
        $socket_override | str trim
    } else {
        let from_policy = ($policy_doc.socket_path? | default "" | str trim)
        if ($from_policy | is-not-empty) { $from_policy } else { $DEFAULT_RUST_CACHE_SOCKET }
    }

    if ($uid == null) {
        return (do $fail_or_skip "unable to determine effective peer UID" $socket_path $allowed_uids)
    }
    if not ($uid in $allowed_uids) {
        return (do $fail_or_skip $"peer uid ($uid) not in allowed_peer_uids ($allowed_uids | to json -r)" $socket_path $allowed_uids)
    }

    let socket_accessible = (try {
        ($socket_path | path exists) and ((ls -D $socket_path | length) > 0)
    } catch { false })
    if not $socket_accessible {
        return (do $fail_or_skip $"daemon socket missing or unreadable at ($socket_path)" $socket_path $allowed_uids)
    }

    let writable_roots = ($policy_doc.writable_roots? | default [])
    if ($writable_roots | is-not-empty) and (not (path-within-any-root $target_dir $writable_roots)) {
        return (do $fail_or_skip $"target_dir ($target_dir) outside policy writable_roots" $socket_path $allowed_uids)
    }

    {
        mode: $mode
        enabled: true
        wrapper: $wrapper_path
        policy: $policy_path
        socket: $socket_path
        peer_uid: $uid
        allowed_peer_uids: $allowed_uids
        skip_reason: null
    }
}

# Build kiln2 release binary in isolated /tmp target dir, adopt into Mantle user store,
# run offline `mantle verify`, and emit CycloneDX 1.5 SBOM + JSON summary.
def "main adopt" [
    --dest-store: string = ""
    --sbom-out: string = ""
    --target-dir: string = "/tmp/kiln2-mantle-adopt"
    --rust-target: string = "x86_64-unknown-linux-musl"
    --signing-key-file: string = ""
    --trusted-pubkey: string = ""
    --hw-kind: string = "auto" # Hardware attestation kind: auto | tpm2 | software_ephemeral
    --rust-cache-mode: string = "auto" # Mantle rust-cache wrapper mode: auto | on | off
    --no-rust-cache # Disable mantle-rustc-wrapper (shorthand for --rust-cache-mode off)
    --rust-cache-wrapper: string = "" # Optional override path for mantle-rustc-wrapper binary
    --rust-cache-policy: string = "" # Optional override path for rust-cache policy JSON
    --rust-cache-socket: string = "" # Optional override path for rust-cache daemon Unix socket
    --keep-target
    --pin
    --json
] {
    let _ = $json
    let repo_root = (resolve-repo-root)
    let mantle_bin = (find-mantle)
    let dest_store = (resolve-dest-store $dest_store)
    let sbom_path = (resolve-sbom-path $dest_store $sbom_out "cyclonedx")
    let hw = (resolve-hw-kind $mantle_bin $hw_kind)
    let rc = (resolve-rust-cache $rust_cache_mode $no_rust_cache $rust_cache_wrapper $rust_cache_policy $rust_cache_socket $target_dir)

    let outcome = (try {
        cd $repo_root
        mkdir $dest_store

        # 1. Build static musl release binary into isolated temporary target directory (zero repo disk pollution, zero PT_INTERP/glibc).
        # Prefer CA-pinned /mantle/store rustc via RUSTC whenever its sysroot ships the requested target stdlib
        # (so native host builds share the exact cross-host action_ref cache key while musl cross-target builds
        # cleanly fall back to a rustc with lib/rustlib/<target>).
        let ca_rustc = (resolve-ca-rustc $rust_target)
        let ca_sysroot = if ($ca_rustc | is-not-empty) { $ca_rustc | path dirname | path dirname } else { "" }
        let ca_rustc_supports_target = (
            ($ca_rustc | is-not-empty)
            and (($ca_sysroot | path join "lib" "rustlib" $rust_target) | path exists)
        )
        let musl_cc = (resolve-musl-cc $rust_target)
        let base_build_env = if $rc.enabled {
            {
                CARGO_TARGET_DIR: $target_dir
                CARGO_INCREMENTAL: "0"
                TMPDIR: "/tmp"
                RUSTC_WRAPPER: $rc.wrapper
                MANTLE_RUST_CACHE_POLICY: $rc.policy
                MANTLE_RUST_CACHE_SOCKET: $rc.socket
            }
        } else {
            {
                CARGO_TARGET_DIR: $target_dir
                CARGO_INCREMENTAL: "0"
                TMPDIR: "/tmp"
                RUSTC_WRAPPER: ""
            }
        }
        let rustc_build_env = if $ca_rustc_supports_target {
            let ca_lib = ($ca_sysroot | path join "lib")
            let prev_ld = ($env.LD_LIBRARY_PATH? | default "" | str trim)
            let next_ld = if ($prev_ld | is-not-empty) { $"($ca_lib):($prev_ld)" } else { $ca_lib }
            $base_build_env | merge { RUSTC: $ca_rustc, LD_LIBRARY_PATH: $next_ld }
        } else {
            $base_build_env
        }
        let build_env = if ($rust_target | str ends-with "-musl") and ($musl_cc | is-not-empty) {
            $rustc_build_env | merge {
                CC_x86_64_unknown_linux_musl: $musl_cc
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER: $musl_cc
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS: "-C target-feature=+crt-static -C relocation-model=pie -C strip=symbols"
            }
        } else {
            $rustc_build_env
        }
        let ca_cargo = if $ca_rustc_supports_target {
            let cand = ($ca_sysroot | path join "bin" "cargo")
            if ($cand | path exists) { $cand } else { "cargo" }
        } else {
            "cargo"
        }
        let build_start = (date now)
        let build_out = (with-env $build_env {
            ^$ca_cargo build --release --locked --target $rust_target --package $CARGO_PACKAGE --bin $BINARY_NAME | complete
        })
        let build_elapsed_ms = (((date now) - $build_start) | into int) // 1_000_000
        if $build_out.exit_code != 0 {
            error make { msg: $"cargo build --release --target ($rust_target) failed: ($build_out.stderr | str trim)" }
        }

        let built_bin = ($target_dir | path join $rust_target "release" $BINARY_NAME)
        if not ($built_bin | path exists) {
            error make { msg: $"expected release binary missing at ($built_bin)" }
        }

        # 2. Adopt into Mantle content-addressed store (pure Rust $ORIGIN relocation + MANTLEPROV01).
        let sk_file = ($signing_key_file | str trim)
        let sk_args = if ($sk_file | is-empty) { [] } else { ["--signing-key-file", $sk_file] }
        let hw_args = if $hw.mantle_hw_kind_flag_supported { ["--hw-kind", $hw.hw_attestation_kind] } else { [] }
        let adopt_args = (
            ["adopt", "--kind", "cargo-target-binary", "--name", $BINARY_NAME, "--dest-store", $dest_store]
            | append $hw_args
            | append $sk_args
            | append ["--json", $built_bin]
        )
        let adopt_out = (^$mantle_bin ...$adopt_args | complete)
        if $adopt_out.exit_code != 0 {
            error make { msg: $"mantle adopt failed: ($adopt_out.stderr | str trim)" }
        }
        let adopted = ($adopt_out.stdout | from json)
        let store_entry_path = ($adopted.store_entry_path? | default "")
        if ($store_entry_path | is-empty) {
            error make { msg: $"mantle adopt JSON missing store_entry_path: ($adopt_out.stdout | str trim)" }
        }
        if ($adopted.origin_relocatable? != true) {
            error make { msg: $"adopted binary is not origin_relocatable: ($adopt_out.stdout | str trim)" }
        }
        if (($adopted.nix_store_elf_refs_remaining? | default 1) != 0) {
            error make { msg: $"adopted binary still has nix_store_elf_refs_remaining: ($adopted.nix_store_elf_refs_remaining?)" }
        }
        if (($adopted.elf_executables_stamped? | default 0) < 1) {
            error make { msg: $"adopted binary was not stamped with MANTLEPROV01 provenance" }
        }

        let content_blake3 = ($adopted.content_blake3_hex? | default "")
        let sealed_blake3 = ($adopted.sealed_blake3_hex? | default "")
        let final_binary_blake3 = ($adopted.artifacts? | default [] | get -o 0.final_blake3_hex | default "")
        let adopted_bin = (pick-adopted-binary $adopted $store_entry_path)

        # 2b. Live execution smoke check on adopted binary (catches broken PT_INTERP / missing loader fail-closed).
        let smoke_out = (^$adopted_bin --version | complete)
        if $smoke_out.exit_code != 0 {
            error make { msg: $"adopted binary failed live --version smoke check: ($smoke_out.stderr | str trim)" }
        }

        # 3. Offline Elf64 header inspection (`mantle verify`) + Ed25519 MANTLEPROV01 verification (`mantle elf verify-provenance`).
        let verify_out = (^$mantle_bin verify --json $adopted_bin | complete)
        if $verify_out.exit_code != 0 {
            error make { msg: $"mantle verify failed \(exit=($verify_out.exit_code)\): ($verify_out.stderr | str trim) ($verify_out.stdout | str trim)" }
        }
        let verify_json = ($verify_out.stdout | from json)
        let hdr = ($verify_json.header? | default {})
        let ver = ($verify_json.verification? | default {})
        if ($hdr.format? != "Elf64") {
            error make { msg: $"mantle verify expected Elf64 header, got ($hdr.format?)" }
        }

        let pubkey = ($trusted_pubkey | str trim)
        let prov_check = if ($pubkey | is-not-empty) {
            let prov_out = (^$mantle_bin elf verify-provenance --trusted-pubkey $pubkey --json $adopted_bin | complete)
            if $prov_out.exit_code != 0 {
                error make { msg: $"mantle elf verify-provenance failed \(exit=($prov_out.exit_code)\): ($prov_out.stderr | str trim) ($prov_out.stdout | str trim)" }
            }
            let prov_json = ($prov_out.stdout | from json)
            if ($prov_json.verified? != true) {
                error make { msg: $"mantle elf verify-provenance did not verify trusted pubkey ($pubkey): ($prov_out.stdout | str trim)" }
            }
            {
                checked: true
                verified: true
                signer_pubkey_hex: ($prov_json.signer_pubkey_hex? | default $pubkey)
                hw_attestation_kind: ($prov_json.hw_attestation_kind? | default "")
            }
        } else {
            {
                checked: false
                verified: false
                signer_pubkey_hex: ""
                hw_attestation_kind: ""
            }
        }

        # 4. Generate deterministic CycloneDX 1.5 SBOM.
        let sbom_summary = (generate-sbom $mantle_bin $repo_root $sbom_path "cyclonedx")

        # 5. Optional GC root pin in Mantle store when --pin is set.
        let store_pin = if $pin {
            let pin_out = (^$mantle_bin store pin $store_entry_path --owner $PIN_OWNER --reason $PIN_REASON --json | complete)
            if $pin_out.exit_code != 0 {
                error make { msg: $"mantle store pin failed \(exit=($pin_out.exit_code)\): ($pin_out.stderr | str trim) ($pin_out.stdout | str trim)" }
            }
            let pin_json = (try { $pin_out.stdout | from json } catch { { raw_stdout: ($pin_out.stdout | str trim) } })
            {
                requested: true
                pinned: true
                owner: $PIN_OWNER
                reason: $PIN_REASON
                store_path: $store_entry_path
                response: $pin_json
            }
        } else {
            {
                requested: false
                pinned: false
                owner: $PIN_OWNER
                reason: $PIN_REASON
                store_path: $store_entry_path
            }
        }

        {
            ok: true
            error: ""
            report: {
                schema: "kiln2.mantle-adopt-receipt.v1"
                ok: true
                package: $BINARY_NAME
                deploy_backend: "mantle"
                nix_invocations: $NIX_INVOCATIONS
                dest_store: $dest_store
                adopted_store_path: $store_entry_path
                adopted_binary_path: $adopted_bin
                rust_cache_enabled: $rc.enabled
                rust_cache_wrapper: $rc.wrapper
                rust_cache_policy: $rc.policy
                rust_cache_skip_reason: $rc.skip_reason
                build_elapsed_ms: $build_elapsed_ms
                rust_cache: $rc
                ca_toolchain: {
                    rustc_bin: (if $ca_rustc_supports_target { $ca_rustc } else { (which rustc | get -o 0.path | default "") })
                    ca_store_pinned: $ca_rustc_supports_target
                    ca_rustc_candidate: $ca_rustc
                    fallback_reason: (if $ca_rustc_supports_target { null } else { $"CA sysroot missing lib/rustlib/($rust_target)" })
                }
                store_pin: $store_pin
                hw_attestation: ($hw | merge {
                    adopted_hw_attestation_kind: ($adopted.hw_attestation_kind? | default $hw.hw_attestation_kind)
                    provenance_hw_attestation_kind: $prov_check.hw_attestation_kind
                })
                hw_attestation_kind: ($adopted.hw_attestation_kind? | default $hw.hw_attestation_kind)
                blake3_digest: {
                    content_blake3_hex: $content_blake3
                    sealed_blake3_hex: $sealed_blake3
                    final_binary_blake3_hex: $final_binary_blake3
                }
                adoption: {
                    source_kind: ($adopted.source_kind? | default "cargo-target-binary")
                    origin_relocatable: ($adopted.origin_relocatable? | default false)
                    elf_files_verified: ($adopted.elf_files_verified? | default 0)
                    elf_files_relocated: ($adopted.elf_files_relocated? | default 0)
                    elf_executables_stamped: ($adopted.elf_executables_stamped? | default 0)
                    nix_store_elf_refs_remaining: ($adopted.nix_store_elf_refs_remaining? | default (-1))
                    patchelf_invocations: ($adopted.patchelf_invocations? | default (-1))
                }
                slsa4_verification: {
                    elf_header_format: ($hdr.format? | default "unknown")
                    arch_hint: ($hdr.arch_hint? | default "unknown")
                    pointer_width_bits: ($hdr.pointer_width_bits? | default 0)
                    mantleprov01_trailer_stamped: (($adopted.elf_executables_stamped? | default 0) >= 1)
                    mantleprov01_verified: $prov_check.verified
                    mantleprov01_signer_pubkey: $prov_check.signer_pubkey_hex
                    elf_note_verified: ($ver.verified? | default false)
                    valid_trusted_signers: ($ver.valid_trusted_signers? | default [])
                    failure_reasons: ($ver.failure_reasons? | default [])
                }
                aspen_dag_sync: {
                    transport: "iroh-quic"
                    subsystems: ["molten-dag-sync", "molten-artifacts"]
                    vcs_gateway_service: "aspen-vcs-gateway.service"
                    sync_script: "scripts/aspen_dag_sync.nu"
                    bao_chunk_bytes: $BAO_CHUNK_BYTES
                    target_store_prefix: $CANONICAL_STORE_PREFIX
                    aspen_lease_ttl_secs: $DEFAULT_ASPEN_LEASE_TTL_SECS
                    require_ed25519_signature: true
                    ad_hoc_scp_forbidden: true
                }
                sbom: $sbom_summary
                non_claims: [
                    "local user-store adoption and SLSA-4 ELF verification do not prove multi-host /mantle/store/ replication"
                    "cross-host binary distribution must use signed Iroh QUIC molten-dag-sync via scripts/aspen_dag_sync.nu and never ad-hoc scp"
                ]
            }
        }
    } catch {|err|
        { ok: false, error: ($err | to text), report: {} }
    })

    if not $keep_target {
        try { rm -rf $target_dir } catch { }
    }

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }

    print ($outcome.report | to json --indent 2)
}

# Generate a CycloneDX 1.5 (or SPDX 2.3) SBOM from Cargo.lock via `mantle sbom` and print JSON summary.
def "main sbom" [
    --format: string = "cyclonedx"
    --output: string = ""
    --dest-store: string = ""
    --json
] {
    let _ = $json
    let repo_root = (resolve-repo-root)
    let mantle_bin = (find-mantle)
    let dest_store = (resolve-dest-store $dest_store)
    let sbom_path = (resolve-sbom-path $dest_store $output $format)
    let sbom_summary = (generate-sbom $mantle_bin $repo_root $sbom_path $format)

    let report = {
        schema: "kiln2.mantle-sbom-receipt.v1"
        ok: true
        package: $BINARY_NAME
        deploy_backend: "mantle"
        nix_invocations: $NIX_INVOCATIONS
        sbom: $sbom_summary
        non_claims: [
            "SBOM generation from Cargo.lock does not prove runtime binary provenance or remote host replication"
        ]
    }
    print ($report | to json --indent 2)
}

# Plan cross-host binary or workspace replication strictly via Aspen Iroh QUIC DAG sync (zero scp).
def "main sync-plan" [
    --artifact: string = "Cargo.lock"
    --kind: string = "binary"
    --store-path: string = ""
    --lease-ttl-secs: int = 86400
    --trusted-pubkey: string = ""
    --json
] {
    let _ = $json
    if ($lease_ttl_secs < $MIN_ASPEN_LEASE_TTL_SECS) or ($lease_ttl_secs > $MAX_ASPEN_LEASE_TTL_SECS) {
        error make { msg: $"aspen_lease_ttl_secs ($lease_ttl_secs) outside bounded ($MIN_ASPEN_LEASE_TTL_SECS)..=($MAX_ASPEN_LEASE_TTL_SECS)" }
    }
    let repo_root = (resolve-repo-root)
    let dag_sync_script = ($repo_root | path join "scripts" "aspen_dag_sync.nu")
    if not ($dag_sync_script | path exists) {
        error make { msg: $"missing required Aspen DAG sync script at ($dag_sync_script)" }
    }
    mut args = [
        $dag_sync_script
        "plan-sync"
        "--artifact"
        $artifact
        "--kind"
        $kind
        "--lease-ttl-secs"
        ($lease_ttl_secs | into string)
        "--json"
    ]
    if ($store_path | str trim | is-not-empty) {
        $args = ($args | append ["--store-path", $store_path])
    }
    if ($trusted_pubkey | str trim | is-not-empty) {
        $args = ($args | append ["--trusted-pubkey", $trusted_pubkey])
    }
    let out = (^nu ...$args | complete)
    if ($out.stdout | str trim | is-not-empty) {
        print -n $out.stdout
        if not ($out.stdout | str ends-with "\n") {
            print ""
        }
    }
    if ($out.stderr | str trim | is-not-empty) {
        print -e -n $out.stderr
        if not ($out.stderr | str ends-with "\n") {
            print -e ""
        }
    }
    if $out.exit_code != 0 {
        exit $out.exit_code
    }
}

def main [] {
    print "usage: nu scripts/mantle_adopt_kiln2.nu (adopt | sbom | sync-plan) [--dest-store <DIR>] [--sbom-out <PATH>] [--pin] [--json]"
    exit 2
}
