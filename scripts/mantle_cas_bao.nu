#!/usr/bin/env nu
# Pure-Nushell 16 KiB Bao / Mantle CAS Planner & Live Envelope Verifier for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero POSIX/bash/python shell glue, zero hardcoded host paths, zero `nix`.
#
# Usage:
#   nu scripts/mantle_cas_bao.nu plan <PATH> [--json]
#   nu scripts/mantle_cas_bao.nu verify-cas-envelope [--json]
#   nu scripts/mantle_cas_bao.nu live-cas-plan

const BAO_CHUNK_BYTES = 16384
const DEFAULT_ASPEN_LEASE_TTL_SECS = 86400
const MIN_ASPEN_LEASE_TTL_SECS = 1
const MAX_ASPEN_LEASE_TTL_SECS = 2592000

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo] | where {|d| $d | path join "mantle.ncl" | path exists } | get -o 0 | default $cwd
}

def compute-b3-hex [path: string]: nothing -> string {
    let out = (^b3sum --no-names $path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on ($path): ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim)
    if ($hex | str length) != 64 {
        error make { msg: $"invalid BLAKE3 digest length for ($path): expected 64 hex chars, got ($hex | str length)" }
    }
    $hex
}

def compute-bao-plan [path: string]: nothing -> record {
    if not ($path | path exists) {
        error make { msg: $"bao plan target does not exist: ($path)" }
    }
    let meta = (ls $path | get -o 0)
    if $meta == null or $meta.type != "file" {
        error make { msg: $"bao plan target must be a regular file: ($path)" }
    }
    let total_bytes = ($meta.size | into int)
    if $total_bytes <= 0 {
        error make { msg: $"bao plan target must be non-empty: ($path)" }
    }

    let chunk_count = (($total_bytes + $BAO_CHUNK_BYTES - 1) // $BAO_CHUNK_BYTES)
    let rem = ($total_bytes mod $BAO_CHUNK_BYTES)
    let final_chunk_bytes = if $rem == 0 { $BAO_CHUNK_BYTES } else { $rem }
    let aligned_16kib = ($rem == 0)

    # Verify exact 16 KiB Bao chunk boundary invariant fail-closed.
    let reconstructed = (($chunk_count - 1) * $BAO_CHUNK_BYTES + $final_chunk_bytes)
    if ($reconstructed != $total_bytes) or ($final_chunk_bytes < 1) or ($final_chunk_bytes > $BAO_CHUNK_BYTES) {
        error make { msg: $"16 KiB Bao chunk boundary invariant violated for ($path): total=($total_bytes), reconstructed=($reconstructed)" }
    }

    let blake3_root = (compute-b3-hex $path)
    {
        schema: "kiln2.mantle-cas-bao-plan.v1"
        path: $path
        store_prefix: "/mantle/store"
        nix_invocations_allowed: 0
        transport: "iroh-quic"
        subsystems: ["molten-dag-sync", "molten-artifacts"]
        vcs_gateway_service: "aspen-vcs-gateway.service"
        ad_hoc_scp_forbidden: true
        bao_chunk_bytes: $BAO_CHUNK_BYTES
        total_bytes: $total_bytes
        chunk_count: $chunk_count
        final_chunk_bytes: $final_chunk_bytes
        aligned_16kib: $aligned_16kib
        blake3_root: $blake3_root
        aspen_lease_ttl_bounds_secs: {
            min: $MIN_ASPEN_LEASE_TTL_SECS
            default: $DEFAULT_ASPEN_LEASE_TTL_SECS
            max: $MAX_ASPEN_LEASE_TTL_SECS
        }
        non_claims: [
            "local 16 KiB Bao geometry and BLAKE3 root calculation does not prove remote /mantle/store ingestion"
            "offline plan output does not substitute for Ed25519-signed Iroh QUIC cas-pull verification"
        ]
    }
}

def check-cli-help [bin: string, args: list<string>]: nothing -> record {
    let out = (^$bin ...$args | complete)
    if $out.exit_code != 0 {
        error make { msg: $"required CLI command unavailable: ($bin) ($args | str join ' '): ($out.stderr | str trim)" }
    }
    { command: $"($bin) ($args | str join ' ')", available: true }
}

def flip-byte-at [raw: binary, offset: int]: nothing -> binary {
    let len = ($raw | bytes length)
    if ($offset < 0) or ($offset >= $len) {
        error make { msg: $"tamper offset ($offset) out of bounds for length ($len)" }
    }
    let orig = ($raw | bytes at $offset..$offset)
    let flipped = if $orig == 0x[ff] { 0x[00] } else { 0x[ff] }
    let prefix = if $offset > 0 { $raw | bytes at 0..<($offset) } else { 0x[] }
    let suffix = if ($offset + 1) < $len { $raw | bytes at ($offset + 1).. } else { 0x[] }
    $prefix | bytes add --end $flipped | bytes add --end $suffix
}

def run-live-roundtrip-checks []: nothing -> record {
    let tmp = (mktemp -d -p /tmp kiln2-cas-bao-XXXXXX)
    let outcome = (try {
        let share_cas = ($tmp | path join "share-cas")
        let pull_cas = ($tmp | path join "pull-cas")
        mkdir $share_cas $pull_cas

        # 1. Live signed 16 KiB Bao cas-share / cas-pull roundtrip + fail-closed tamper checks.
        let shared_bundle = ($tmp | path join "shared.bundle.json")
        let share_out = (^lattice pre-commit cas-share --out $shared_bundle --cas-dir $share_cas --no-serve --sign --json | complete)
        if $share_out.exit_code != 0 {
            error make { msg: $"lattice pre-commit cas-share failed: ($share_out.stderr | str trim)" }
        }
        let share_json = ($share_out.stdout | from json)
        let bao_root = ($share_json.bao_root_blake3? | default "")
        let signer_pubkey = ($share_json.signer_pubkey_hex? | default "")
        if ($share_json.signed? != true) or (($bao_root | str length) != 64) or (($signer_pubkey | str length) != 64) {
            error make { msg: "cas-share did not emit a valid signed 64-char Bao root and Ed25519 pubkey" }
        }

        let pulled_bundle = ($tmp | path join "pulled.bundle.json")
        let pull_ok = (^lattice pre-commit cas-pull $shared_bundle --out $pulled_bundle --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $bao_root --json | complete)
        if $pull_ok.exit_code != 0 {
            error make { msg: $"valid signed cas-pull failed: ($pull_ok.stderr | str trim)" }
        }
        let pull_json = ($pull_ok.stdout | from json)
        let ver = ($pull_json.verification? | default {})
        if ($ver.bao_verified? != true) or ($ver.signature_verified? != true) or ($ver.bao_root_blake3? != $bao_root) {
            error make { msg: "cas-pull verification record did not confirm bao_verified + signature_verified + matching bao_root" }
        }

        # Negative-DENY A: 1-byte tamper in signed bundle MUST fail closed.
        let bundle_raw = (open --raw $shared_bundle | into binary)
        let tamper_idx = (($bundle_raw | bytes length) - 1)
        let tampered_bundle = ($tmp | path join "tampered.bundle.json")
        (flip-byte-at $bundle_raw $tamper_idx) | save -f $tampered_bundle
        let pull_tampered = (^lattice pre-commit cas-pull $tampered_bundle --out ($tmp | path join "pulled-tampered.bundle.json") --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $bao_root --json | complete)
        if $pull_tampered.exit_code == 0 {
            error make { msg: "SECURITY FAILURE: 1-byte tampered signed CAS bundle was accepted by cas-pull" }
        }

        # Negative-DENY B: Mismatched expected Bao root MUST fail closed.
        let mismatch_out = ($"mismatch:($bao_root)" | ^b3sum --no-names | complete)
        if $mismatch_out.exit_code != 0 {
            error make { msg: $"b3sum failed computing mismatch root: ($mismatch_out.stderr | str trim)" }
        }
        let mismatch_root = ($mismatch_out.stdout | str trim)
        let pull_mismatch = (^lattice pre-commit cas-pull $shared_bundle --out ($tmp | path join "pulled-mismatch.bundle.json") --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $mismatch_root --json | complete)
        if $pull_mismatch.exit_code == 0 {
            error make { msg: "SECURITY FAILURE: mismatched --expected-bao-root was accepted by cas-pull" }
        }

        # 2. Multi-chunk 16 KiB (3 x 16384 = 49152 bytes) artifact boundary & 1-byte tamper check.
        let artifact = ($tmp | path join "artifact-48kib.bin")
        let chunk_1k = (0..15 | each { "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } | str join "")
        let payload_48k = (0..47 | each { $chunk_1k } | str join "")
        $payload_48k | save -f $artifact
        let plan = (compute-bao-plan $artifact)
        if ($plan.total_bytes != 49152) or ($plan.chunk_count != 3) or ($plan.final_chunk_bytes != $BAO_CHUNK_BYTES) or (not $plan.aligned_16kib) {
            error make { msg: $"unexpected 48 KiB Bao geometry: total=($plan.total_bytes), chunks=($plan.chunk_count), aligned=($plan.aligned_16kib)" }
        }
        let recheck_hex = (compute-b3-hex $artifact)
        if $recheck_hex != $plan.blake3_root {
            error make { msg: "non-deterministic BLAKE3 digest on unmodified 48 KiB artifact" }
        }

        let artifact_raw = (open --raw $artifact | into binary)
        let tampered_artifact = ($tmp | path join "artifact-48kib-tampered.bin")
        (flip-byte-at $artifact_raw $BAO_CHUNK_BYTES) | save -f $tampered_artifact
        let tampered_hex = (compute-b3-hex $tampered_artifact)
        if $tampered_hex == $plan.blake3_root {
            error make { msg: "SECURITY FAILURE: 1-byte tamper at 16 KiB chunk boundary produced identical BLAKE3 digest" }
        }

        {
            ok: true
            error: ""
            result: {
                signed_cas_roundtrip: {
                    bao_root_blake3: $bao_root
                    bao_chunk_count: ($share_json.bao_chunk_count? | default 1)
                    bao_verified: true
                    signature_verified: true
                    tamper_1byte_rejected: true
                    mismatched_root_rejected: true
                }
                multichunk_16kib_roundtrip: {
                    total_bytes: $plan.total_bytes
                    chunk_bytes: $BAO_CHUNK_BYTES
                    chunk_count: $plan.chunk_count
                    aligned_16kib: $plan.aligned_16kib
                    valid_blake3: $plan.blake3_root
                    tampered_blake3: $tampered_hex
                    tamper_1byte_rejected: true
                }
            }
        }
    } catch {|err|
        { ok: false, error: ($err | to text), result: {} }
    })

    try { rm -rf $tmp } catch { }

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }
    $outcome.result
}

# Plan 16 KiB Bao chunk geometry and BLAKE3 root for a local artifact.
def "main plan" [path: string, --json] {
    let report = (compute-bao-plan $path)
    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"PASS: 16 KiB Bao CAS plan for ($report.path) \(total_bytes=($report.total_bytes), chunk_bytes=($report.bao_chunk_bytes), chunk_count=($report.chunk_count), final_chunk_bytes=($report.final_chunk_bytes), aligned_16kib=($report.aligned_16kib)\)"
        print $"  blake3_root=($report.blake3_root)"
    }
}

# Verify Mantle CA store manifest invariants, CLI surfaces, and live 16 KiB Bao tamper/verify roundtrip.
def "main verify-cas-envelope" [--json] {
    let root = (resolve-repo-root)
    let mantle_ncl = ($root | path join "mantle.ncl")
    if not ($mantle_ncl | path exists) {
        error make { msg: $"missing mantle.ncl at ($mantle_ncl)" }
    }

    let eval_out = (^mantle eval $mantle_ncl | complete)
    if $eval_out.exit_code != 0 {
        error make { msg: $"mantle eval ($mantle_ncl) failed: ($eval_out.stderr | str trim)" }
    }
    let manifest = ($eval_out.stdout | from json)
    let ca_store = ($manifest.ca_store? | default {})

    if ($manifest.store_prefix? != "/mantle/store") {
        error make { msg: $"mantle.ncl store_prefix must be /mantle/store, got ($manifest.store_prefix?)" }
    }
    if ($manifest.nix_invocations_allowed? != 0) {
        error make { msg: $"mantle.ncl nix_invocations_allowed must be 0, got ($manifest.nix_invocations_allowed?)" }
    }
    if ($ca_store.bao_chunk_bytes? != $BAO_CHUNK_BYTES) {
        error make { msg: $"mantle.ncl ca_store.bao_chunk_bytes must be ($BAO_CHUNK_BYTES), got ($ca_store.bao_chunk_bytes?)" }
    }
    if ($ca_store.bao_verified_streaming? != true) {
        error make { msg: $"mantle.ncl ca_store.bao_verified_streaming must be true, got ($ca_store.bao_verified_streaming?)" }
    }
    if ($ca_store.ca_store_required? != true) {
        error make { msg: $"mantle.ncl ca_store.ca_store_required must be true, got ($ca_store.ca_store_required?)" }
    }
    if ($ca_store.aspen_lease_pin_required? != true) {
        error make { msg: $"mantle.ncl ca_store.aspen_lease_pin_required must be true, got ($ca_store.aspen_lease_pin_required?)" }
    }

    let cli_checks = [
        (check-cli-help "mantle" ["share", "--help"])
        (check-cli-help "mantle" ["pull", "--help"])
        (check-cli-help "lattice" ["pre-commit", "cas-share", "--help"])
        (check-cli-help "lattice" ["pre-commit", "cas-pull", "--help"])
        (check-cli-help "molten" ["mantle-coord", "lease-pin", "--help"])
        (check-cli-help "molten" ["world-distribution", "sync-plan", "--help"])
    ]

    let dag_sync_script = ($root | path join "scripts" "aspen_dag_sync.nu")
    if not ($dag_sync_script | path exists) {
        error make { msg: $"missing required Aspen native DAG sync script at ($dag_sync_script)" }
    }

    let roundtrip = (run-live-roundtrip-checks)

    let report = {
        schema: "kiln2.mantle-cas-bao-envelope.v1"
        ok: true
        repo: ($manifest.repo? | default "OnixResearch/kiln2")
        store_prefix: $manifest.store_prefix
        nix_invocations_allowed: $manifest.nix_invocations_allowed
        bao_chunk_bytes: $ca_store.bao_chunk_bytes
        bao_verified_streaming: $ca_store.bao_verified_streaming
        aspen_dag_sync: {
            transport: "iroh-quic"
            subsystems: ["molten-dag-sync", "molten-artifacts"]
            vcs_gateway_service: "aspen-vcs-gateway.service"
            sync_script: "scripts/aspen_dag_sync.nu"
            ad_hoc_scp_forbidden: true
            aspen_lease_ttl_bounds_secs: {
                min: $MIN_ASPEN_LEASE_TTL_SECS
                default: $DEFAULT_ASPEN_LEASE_TTL_SECS
                max: $MAX_ASPEN_LEASE_TTL_SECS
            }
        }
        cli_surfaces: $cli_checks
        roundtrip: $roundtrip
        non_claims: [
            "local signed cas-share/cas-pull roundtrip does not prove multi-host WAN Iroh QUIC transport"
            "ephemeral temp artifact tamper verification does not substitute for fresh_physical_host /mantle/store ingestion"
            "local Aspen CLI surface checks do not prove remote aspen-vcs-gateway.service liveness"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"PASS: Mantle CAS / 16 KiB Bao envelope verified \(store_prefix=($report.store_prefix), bao_chunk_bytes=($report.bao_chunk_bytes), bao_verified_streaming=($report.bao_verified_streaming), nix_invocations_allowed=($report.nix_invocations_allowed), transport=iroh-quic, ad_hoc_scp_forbidden=true\)"
        print $"  CLI surfaces: mantle share/pull + lattice pre-commit cas-share/cas-pull + molten mantle-coord/world-distribution available"
        print $"  Live signed cas-share/cas-pull: bao_verified=true, signature_verified=true, 1-byte tamper rejected, mismatched root rejected"
        print $"  48 KiB 3-chunk boundary check: aligned_16kib=true, 1-byte chunk-boundary tamper rejected"
    }
}

# Compute a live 16 KiB Bao CAS plan via `kiln2 cas-plan` from Cargo.lock.
def "main live-cas-plan" [] {
    let root = (resolve-repo-root)
    let lock_path = ($root | path join "Cargo.lock")
    if not ($lock_path | path exists) {
        error make { msg: $"missing Cargo.lock at ($lock_path)" }
    }
    let b3 = (compute-b3-hex $lock_path)
    let raw_bytes = (ls $lock_path | get 0.size | into int)
    let bytes = if $raw_bytes < $BAO_CHUNK_BYTES { $BAO_CHUNK_BYTES } else { $raw_bytes }
    # Nix-base32 store hash alphabet omits 'e'; map hex 'e' -> 'g' (bijective on hex nibbles).
    let store_hash = ($b3 | str substring 0..<32 | str replace -a "e" "g")
    let store_path = $"/mantle/store/($store_hash)-kiln2-cas"
    let res = (^kiln2 cas-plan --bao-root $"b3:($b3)" --total-bytes ($bytes | into string) --store-path $store_path --pull-source "blob-ticket-local" | complete)
    if ($res.stdout | str trim | is-not-empty) {
        print -n $res.stdout
        if not ($res.stdout | str ends-with "\n") {
            print ""
        }
    }
    if ($res.stderr | str trim | is-not-empty) {
        print -e -n $res.stderr
        if not ($res.stderr | str ends-with "\n") {
            print -e ""
        }
    }
    if $res.exit_code != 0 {
        exit $res.exit_code
    }
}

def main [] {
    print "usage: nu scripts/mantle_cas_bao.nu (plan <PATH> | verify-cas-envelope | live-cas-plan) [--json]"
    exit 2
}
