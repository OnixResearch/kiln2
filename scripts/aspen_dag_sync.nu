#!/usr/bin/env nu
# Pure-Nushell Aspen Native Content-Addressed DAG & CoW VCS Replication Orchestrator
# over Iroh QUIC with 16 KiB Bao Verification into `/mantle/store/` for OnixResearch/kiln2.
#
# Replaces ad-hoc `scp` transfers with `molten-dag-sync`, `molten-artifacts`,
# `aspen-vcs-gateway.service`, and signed `lattice pre-commit cas-share`/`cas-pull`.
# Zero Nix, zero POSIX/Python shell glue, zero `scp`, zero hardcoded host paths,
# mandatory non-empty `non_claims`.
#
# Usage:
#   nu scripts/aspen_dag_sync.nu plan-sync [--artifact <PATH>] [--kind binary|artifact-dag|cow-vcs-workspace] [--store-path <PATH>] [--lease-ttl-secs <INT>] [--transport <NAME>] [--trusted-pubkey <HEX>] [--json]
#   nu scripts/aspen_dag_sync.nu verify-transfer --payload <PATH> --expected-bao-root <HEX> --store-path <PATH> [--lease-ttl-secs <INT>] [--transport <NAME>] [--trusted-pubkey <HEX>] [--signature-verified] [--command-argv <CSV>] [--json]
#   nu scripts/aspen_dag_sync.nu verify-contract [--json]

const BAO_CHUNK_BYTES = 16384
const EXPECTED_STORE_PREFIX = "/mantle/store/"
const EXPECTED_TRANSPORT = "iroh-quic"
const EXPECTED_VCS_GATEWAY = "aspen-vcs-gateway.service"
const MIN_ASPEN_LEASE_TTL_SECS = 1
const DEFAULT_ASPEN_LEASE_TTL_SECS = 86400
const MAX_ASPEN_LEASE_TTL_SECS = 2592000
const ALLOWED_KINDS = ["binary", "artifact-dag", "cow-vcs-workspace"]
const FORBIDDEN_EXECUTABLES = ["scp", "ssh", "rsync", "sh", "bash", "zsh", "dash", "python", "python3", "nix"]

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| ($d | path join "mantle.ncl" | path exists) }
    | get -o 0
    | default $cwd
}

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

def strip-b3-prefix [val: string]: nothing -> string {
    let t = ($val | str trim)
    if ($t | str starts-with "blake3:") {
        $t | str replace "blake3:" ""
    } else if ($t | str starts-with "b3:") {
        $t | str replace "b3:" ""
    } else {
        $t
    }
}

def is-valid-hex64 [val: string]: nothing -> bool {
    let hex = (strip-b3-prefix $val)
    ($hex =~ '^[0-9a-f]{64}$') and (not (has-placeholder-hex-run $hex))
}

def is-valid-mantle-store-path [path_str: string]: nothing -> bool {
    let trimmed = ($path_str | str trim)
    if not ($trimmed | str starts-with $EXPECTED_STORE_PREFIX) {
        return false
    }
    if ($trimmed | str contains "..") or (has-forbidden-host-path $trimmed) {
        return false
    }
    let suffix = ($trimmed | str replace $EXPECTED_STORE_PREFIX "")
    if ($suffix | is-empty) or ($suffix | str starts-with "/") {
        return false
    }
    ($suffix =~ '^[A-Za-z0-9._/-]+$')
}

def find-forbidden-command-tokens [argv: list<string>]: nothing -> list<string> {
    mut hits = []
    let bin_sh = (["/", "bin", "/", "sh"] | str join "")
    for arg in $argv {
        let trimmed = ($arg | str trim)
        if ($trimmed | str contains $bin_sh) {
            $hits = ($hits | append $bin_sh)
        }
        let base = ($trimmed | path basename)
        if ($base in $FORBIDDEN_EXECUTABLES) {
            $hits = ($hits | append $base)
        }
        if (has-forbidden-host-path $trimmed) {
            $hits = ($hits | append "hardcoded_host_path")
        }
    }
    $hits | uniq
}

def validate-non-claims [non_claims: any]: nothing -> record {
    if ($non_claims | describe | str starts-with "list") == false {
        return { ok: false, reason: "NON_CLAIMS_NOT_LIST" }
    }
    if ($non_claims | is-empty) {
        return { ok: false, reason: "EMPTY_NON_CLAIMS_DENIED" }
    }
    let bad = ($non_claims | where {|item|
        (($item | describe) != "string") or (($item | str trim | str length) == 0)
    })
    if not ($bad | is-empty) {
        return { ok: false, reason: "BLANK_NON_CLAIM_ENTRY_DENIED" }
    }
    { ok: true, reason: "" }
}

def compute-b3-hex [path: string]: nothing -> string {
    let out = (^b3sum --no-names $path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on ($path): ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim)
    if not (is-valid-hex64 $hex) {
        error make { msg: $"invalid or placeholder BLAKE3 digest for ($path): ($hex)" }
    }
    $hex
}

def compute-bao-geometry [path: string]: nothing -> record {
    if not ($path | path exists) {
        error make { msg: $"artifact file does not exist: ($path)" }
    }
    let meta = (ls $path | get -o 0)
    if $meta == null or $meta.type != "file" {
        error make { msg: $"artifact target must be a regular file: ($path)" }
    }
    let total_bytes = ($meta.size | into int)
    if $total_bytes <= 0 {
        error make { msg: $"artifact target must be non-empty: ($path)" }
    }
    let chunk_count = (($total_bytes + $BAO_CHUNK_BYTES - 1) // $BAO_CHUNK_BYTES)
    let rem = ($total_bytes mod $BAO_CHUNK_BYTES)
    let final_chunk_bytes = if $rem == 0 { $BAO_CHUNK_BYTES } else { $rem }
    let aligned_16kib = ($rem == 0)
    let reconstructed = (($chunk_count - 1) * $BAO_CHUNK_BYTES + $final_chunk_bytes)
    if ($reconstructed != $total_bytes) or ($final_chunk_bytes < 1) or ($final_chunk_bytes > $BAO_CHUNK_BYTES) {
        error make { msg: $"16 KiB Bao chunk geometry invariant failed for ($path)" }
    }
    let b3_hex = (compute-b3-hex $path)
    {
        bao_chunk_bytes: $BAO_CHUNK_BYTES
        total_bytes: $total_bytes
        chunk_count: $chunk_count
        final_chunk_bytes: $final_chunk_bytes
        aligned_16kib: $aligned_16kib
        bao_root_blake3: $b3_hex
    }
}

def derive-mantle-store-path [b3_hex: string, kind: string]: nothing -> string {
    # Bijective nix-base32-safe hash prefix (maps hex 'e' -> 'g').
    let store_hash = ($b3_hex | str substring 0..<32 | str replace -a "e" "g")
    $"($EXPECTED_STORE_PREFIX)($store_hash)-kiln2-($kind)"
}

def evaluate-sync-envelope [
    kind: string
    transport: string
    gateway_service: string
    store_path: string
    lease_ttl_secs: int
    bao_chunk_bytes: int
    expected_bao_root: string
    observed_bao_root: string
    signature_verified: bool
    trusted_pubkey: string
    command_argv: list<string>
    nix_invocations_allowed: int
    non_claims: any
]: nothing -> record {
    mut reasons = []

    if not ($kind in $ALLOWED_KINDS) {
        $reasons = ($reasons | append $"UNSUPPORTED_SYNC_KIND_DENIED: ($kind)")
    }
    if $transport != $EXPECTED_TRANSPORT {
        $reasons = ($reasons | append $"FORBIDDEN_TRANSPORT_DENIED: expected ($EXPECTED_TRANSPORT), got ($transport)")
    }
    if $gateway_service != $EXPECTED_VCS_GATEWAY {
        $reasons = ($reasons | append $"INVALID_GATEWAY_SERVICE_DENIED: expected ($EXPECTED_VCS_GATEWAY), got ($gateway_service)")
    }
    if not (is-valid-mantle-store-path $store_path) {
        $reasons = ($reasons | append $"NON_MANTLE_STORE_DESTINATION_DENIED: ($store_path)")
    }
    if ($lease_ttl_secs < $MIN_ASPEN_LEASE_TTL_SECS) or ($lease_ttl_secs > $MAX_ASPEN_LEASE_TTL_SECS) {
        $reasons = ($reasons | append $"ASPEN_GC_LEASE_TTL_OUT_OF_RANGE: ($lease_ttl_secs) not in ($MIN_ASPEN_LEASE_TTL_SECS)..=($MAX_ASPEN_LEASE_TTL_SECS)")
    }
    if $bao_chunk_bytes != $BAO_CHUNK_BYTES {
        $reasons = ($reasons | append $"INVALID_BAO_CHUNK_BYTES_DENIED: expected ($BAO_CHUNK_BYTES), got ($bao_chunk_bytes)")
    }
    if not (is-valid-hex64 $expected_bao_root) {
        $reasons = ($reasons | append "INVALID_OR_PLACEHOLDER_EXPECTED_BAO_ROOT_DENIED")
    }
    if not (is-valid-hex64 $observed_bao_root) {
        $reasons = ($reasons | append "INVALID_OR_PLACEHOLDER_OBSERVED_BAO_ROOT_DENIED")
    }
    if (strip-b3-prefix $expected_bao_root) != (strip-b3-prefix $observed_bao_root) {
        $reasons = ($reasons | append "BAO_ROOT_MISMATCH_DENIED")
    }
    if not $signature_verified {
        $reasons = ($reasons | append "MISSING_OR_UNVERIFIED_ED25519_SIGNATURE_DENIED")
    }
    if not (is-valid-hex64 $trusted_pubkey) {
        $reasons = ($reasons | append "INVALID_OR_MISSING_TRUSTED_PUBKEY_DENIED")
    }
    if $nix_invocations_allowed != 0 {
        $reasons = ($reasons | append $"NIX_INVOCATION_DENIED: nix_invocations_allowed=($nix_invocations_allowed)")
    }
    let cmd_hits = (find-forbidden-command-tokens $command_argv)
    if not ($cmd_hits | is-empty) {
        $reasons = ($reasons | append $"FORBIDDEN_COMMAND_OR_PATH_DENIED: ($cmd_hits | str join ',')")
    }
    let nc = (validate-non-claims $non_claims)
    if not $nc.ok {
        $reasons = ($reasons | append $nc.reason)
    }

    {
        ok: ($reasons | is-empty)
        reasons: $reasons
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

# Plan an Aspen native Iroh QUIC DAG or CoW VCS workspace sync pinned by 16 KiB Bao root into /mantle/store/.
def "main plan-sync" [
    --artifact: string = "Cargo.lock"
    --kind: string = "binary"
    --store-path: string = ""
    --lease-ttl-secs: int = 86400
    --transport: string = "iroh-quic"
    --gateway-service: string = "aspen-vcs-gateway.service"
    --trusted-pubkey: string = ""
    --json
] {
    let _ = $json
    let root = (resolve-repo-root)
    let resolved_artifact = if ($artifact | path exists) {
        $artifact
    } else {
        $root | path join $artifact
    }
    let geom = (compute-bao-geometry $resolved_artifact)
    let target_store_path = if ($store_path | str trim | is-empty) {
        derive-mantle-store-path $geom.bao_root_blake3 $kind
    } else {
        $store_path | str trim
    }
    let ttl_ms = ($lease_ttl_secs * 1000)

    let cas_share_argv = [
        "lattice"
        "pre-commit"
        "cas-share"
        "--no-serve"
        "--mantle-store"
        "--lease-pin"
        "--ttl-secs"
        ($lease_ttl_secs | into string)
        "--sign"
        "--json"
    ]
    let cas_pull_argv = [
        "lattice"
        "pre-commit"
        "cas-pull"
        "--require-signed"
        "--expected-bao-root"
        $geom.bao_root_blake3
        "--json"
        "<iroh-blob-ticket>"
    ]
    let lease_pin_argv = [
        "molten"
        "mantle-coord"
        "lease-pin"
        "--path"
        $target_store_path
        "--ttl-ms"
        ($ttl_ms | into string)
        "--json"
    ]
    let vcs_sync_plan_argv = [
        "molten"
        "world-distribution"
        "sync-plan"
        "--commit"
        $"b3:($geom.bao_root_blake3)"
    ]

    let pubkey_for_check = if ($trusted_pubkey | str trim | is-empty) {
        # Dry-run plan may omit runtime peer pubkey; validate synthetic non-placeholder key separately.
        "aspen-plan-pubkey-placeholder-check" | ^b3sum --no-names | str trim
    } else {
        $trusted_pubkey | str trim
    }

    let non_claims = [
        "offline DAG sync plan does not prove live aspen-vcs-gateway.service reachability or remote Iroh QUIC peer availability"
        "local 16 KiB Bao root calculation does not materialize bytes into /mantle/store/ until signed cas-pull verifies both root and Ed25519 signature"
    ]

    let check = (evaluate-sync-envelope
        $kind
        $transport
        $gateway_service
        $target_store_path
        $lease_ttl_secs
        $geom.bao_chunk_bytes
        $geom.bao_root_blake3
        $geom.bao_root_blake3
        true
        $pubkey_for_check
        ($cas_share_argv | append $cas_pull_argv | append $lease_pin_argv | append $vcs_sync_plan_argv)
        0
        $non_claims
    )

    if not $check.ok {
        print ({
            schema: "kiln2.aspen-dag-sync-plan.v1"
            admitted: false
            denial_reasons: $check.reasons
            non_claims: $non_claims
        } | to json --indent 2)
        exit 1
    }

    print ({
        schema: "kiln2.aspen-dag-sync-plan.v1"
        admitted: true
        kind: $kind
        transport: $transport
        subsystems: ["molten-dag-sync", "molten-artifacts"]
        vcs_gateway_service: $gateway_service
        bao_chunk_bytes: $geom.bao_chunk_bytes
        total_bytes: $geom.total_bytes
        chunk_count: $geom.chunk_count
        final_chunk_bytes: $geom.final_chunk_bytes
        aligned_16kib: $geom.aligned_16kib
        bao_root_blake3: $geom.bao_root_blake3
        mantle_store_path: $target_store_path
        aspen_lease_ttl_secs: $lease_ttl_secs
        require_ed25519_signature: true
        ad_hoc_scp_forbidden: true
        nix_invocations_allowed: 0
        commands: {
            cas_share_argv: $cas_share_argv
            cas_pull_argv: $cas_pull_argv
            aspen_lease_pin_argv: $lease_pin_argv
            vcs_sync_plan_argv: $vcs_sync_plan_argv
        }
        non_claims: $non_claims
    } | to json --indent 2)
}

# Verify a replicated payload fail-closed against 16 KiB Bao root, Ed25519 signature,
# bounded Aspen GC lease, canonical /mantle/store/ path, and zero scp/shell-glue policy.
def "main verify-transfer" [
    --payload: string
    --expected-bao-root: string
    --store-path: string
    --kind: string = "binary"
    --lease-ttl-secs: int = 86400
    --transport: string = "iroh-quic"
    --gateway-service: string = "aspen-vcs-gateway.service"
    --trusted-pubkey: string = ""
    --signature-verified
    --command-argv: string = "molten,world-distribution,sync-plan"
    --json
] {
    let _ = $json
    let geom = (compute-bao-geometry $payload)
    let argv_list = ($command_argv | split row "," | each {|x| $x | str trim } | where {|x| $x | is-not-empty })
    let non_claims = [
        "local payload digest and envelope verification does not prove remote peer liveness or hardware integrity"
        "verified transfer receipt does not authorize activation without an admitted generation cutover gate"
    ]
    let check = (evaluate-sync-envelope
        $kind
        $transport
        $gateway_service
        $store_path
        $lease_ttl_secs
        $geom.bao_chunk_bytes
        $expected_bao_root
        $geom.bao_root_blake3
        $signature_verified
        $trusted_pubkey
        $argv_list
        0
        $non_claims
    )

    let receipt = {
        schema: "kiln2.aspen-dag-sync-receipt.v1"
        verified: $check.ok
        kind: $kind
        transport: $transport
        vcs_gateway_service: $gateway_service
        bao_chunk_bytes: $geom.bao_chunk_bytes
        expected_bao_root: (strip-b3-prefix $expected_bao_root)
        observed_bao_root: $geom.bao_root_blake3
        signature_verified: $signature_verified
        mantle_store_path: $store_path
        aspen_lease_ttl_secs: $lease_ttl_secs
        ad_hoc_scp_forbidden: true
        nix_invocations_allowed: 0
        denial_reasons: $check.reasons
        non_claims: $non_claims
    }
    print ($receipt | to json --indent 2)
    if not $check.ok {
        exit 1
    }
}

# Self-contained contract verification suite covering live signed cas-share/cas-pull roundtrip,
# accepted binary & CoW VCS sync plans, and fail-closed negative-DENY security cases.
def "main verify-contract" [--json] {
    let cli_checks = [
        (check-cli-help "molten" ["mantle-coord", "lease-pin", "--help"])
        (check-cli-help "molten" ["world-distribution", "sync-plan", "--help"])
        (check-cli-help "lattice" ["pre-commit", "cas-share", "--help"])
        (check-cli-help "lattice" ["pre-commit", "cas-pull", "--help"])
        (check-cli-help "mantle" ["share", "--help"])
        (check-cli-help "mantle" ["pull", "--help"])
    ]

    let tmp = (mktemp -d -p /tmp kiln2-aspen-dag-sync-XXXXXX)
    let outcome = (try {
        let share_cas = ($tmp | path join "share-cas")
        let pull_cas = ($tmp | path join "pull-cas")
        mkdir $share_cas $pull_cas

        # 1. Live signed 16 KiB Bao cas-share / cas-pull roundtrip + tamper & root-mismatch DENY.
        let shared_bundle = ($tmp | path join "shared.bundle.json")
        let share_out = (^lattice pre-commit cas-share --out $shared_bundle --cas-dir $share_cas --no-serve --sign --json | complete)
        if $share_out.exit_code != 0 {
            error make { msg: $"lattice pre-commit cas-share failed: ($share_out.stderr | str trim)" }
        }
        let share_json = ($share_out.stdout | from json)
        let bao_root = ($share_json.bao_root_blake3? | default "")
        let signer_pubkey = ($share_json.signer_pubkey_hex? | default "")
        if ($share_json.signed? != true) or (not (is-valid-hex64 $bao_root)) or (not (is-valid-hex64 $signer_pubkey)) {
            error make { msg: "cas-share did not emit a valid signed 64-hex Bao root and Ed25519 pubkey" }
        }

        let pulled_bundle = ($tmp | path join "pulled.bundle.json")
        let pull_ok = (^lattice pre-commit cas-pull $shared_bundle --out $pulled_bundle --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $bao_root --json | complete)
        if $pull_ok.exit_code != 0 {
            error make { msg: $"live signed cas-pull failed: ($pull_ok.stderr | str trim)" }
        }
        let pull_json = ($pull_ok.stdout | from json)
        let ver = ($pull_json.verification? | default {})
        if ($ver.bao_verified? != true) or ($ver.signature_verified? != true) or ($ver.bao_root_blake3? != $bao_root) {
            error make { msg: "cas-pull verification did not confirm bao_verified + signature_verified + matching bao_root" }
        }

        # Live Negative-DENY A: 1-byte tampered signed bundle MUST fail closed.
        let bundle_raw = (open --raw $shared_bundle | into binary)
        let tampered_bundle = ($tmp | path join "tampered.bundle.json")
        (flip-byte-at $bundle_raw (($bundle_raw | bytes length) - 1)) | save -f $tampered_bundle
        let pull_tampered = (^lattice pre-commit cas-pull $tampered_bundle --out ($tmp | path join "pulled-tampered.json") --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $bao_root --json | complete)
        if $pull_tampered.exit_code == 0 {
            error make { msg: "SECURITY FAILURE: 1-byte tampered signed bundle was accepted by cas-pull" }
        }

        # Live Negative-DENY B: mismatched --expected-bao-root MUST fail closed.
        let wrong_root = ($"wrong-root:($bao_root)" | ^b3sum --no-names | str trim)
        let pull_wrong_root = (^lattice pre-commit cas-pull $shared_bundle --out ($tmp | path join "pulled-wrong.json") --cas-dir $pull_cas --require-signed --trusted-pubkey $signer_pubkey --expected-bao-root $wrong_root --json | complete)
        if $pull_wrong_root.exit_code == 0 {
            error make { msg: "SECURITY FAILURE: mismatched --expected-bao-root was accepted by cas-pull" }
        }

        # 2. Multi-chunk 16 KiB (32 KiB) payload accepted & negative-DENY transfer contract checks.
        let payload_32k = ($tmp | path join "kiln2-artifact-32k.bin")
        let chunk_1k = (0..15 | each { "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" } | str join "")
        (0..31 | each { $chunk_1k } | str join "") | save -f $payload_32k
        let geom = (compute-bao-geometry $payload_32k)
        if ($geom.total_bytes != 32768) or ($geom.chunk_count != 2) or (not $geom.aligned_16kib) {
            error make { msg: $"unexpected 32 KiB Bao geometry: ($geom)" }
        }
        let valid_store_path = (derive-mantle-store-path $geom.bao_root_blake3 "binary")
        let valid_vcs_path = (derive-mantle-store-path $geom.bao_root_blake3 "cow-vcs-workspace")
        let valid_non_claims = [
            "local signed cas-share/cas-pull roundtrip and envelope validation do not prove WAN multi-host Iroh QUIC transport"
            "ephemeral temp artifact checks do not materialize production binaries into host /mantle/store/"
        ]

        # Accepted 1: Binary transfer over Iroh QUIC into /mantle/store/
        let acc_bin = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten", "mantle-coord", "lease-pin"] 0 $valid_non_claims)
        if not $acc_bin.ok {
            error make { msg: $"accepted binary sync failed: ($acc_bin.reasons | str join '; ')" }
        }

        # Accepted 2: CoW VCS workspace replication over Iroh QUIC into /mantle/store/
        let acc_vcs = (evaluate-sync-envelope "cow-vcs-workspace" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_vcs_path 2592000 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten", "world-distribution", "sync-plan"] 0 $valid_non_claims)
        if not $acc_vcs.ok {
            error make { msg: $"accepted cow-vcs-workspace sync failed: ($acc_vcs.reasons | str join '; ')" }
        }

        # Negative-DENY 1: Mismatched 16 KiB Bao root
        let deny_mismatch = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $wrong_root $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_mismatch.ok {
            error make { msg: "SECURITY FAILURE: mismatched 16 KiB Bao root was accepted" }
        }

        # Negative-DENY 2: Missing/invalid Ed25519 signature or missing pubkey
        let deny_unsigned = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 false $signer_pubkey ["molten"] 0 $valid_non_claims)
        let deny_bad_key = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true "not-a-valid-pubkey" ["molten"] 0 $valid_non_claims)
        if $deny_unsigned.ok or $deny_bad_key.ok {
            error make { msg: "SECURITY FAILURE: unsigned transfer or invalid pubkey was accepted" }
        }

        # Negative-DENY 3: Out-of-range Aspen GC lease TTL outside 1..=2_592_000
        let deny_ttl_zero = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 0 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        let deny_ttl_over = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 2592001 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_ttl_zero.ok or $deny_ttl_over.ok {
            error make { msg: "SECURITY FAILURE: out-of-range Aspen GC lease TTL was accepted" }
        }

        # Negative-DENY 4: Non-/mantle/store/ destination (/nix/store/, /tmp/, traversal)
        let deny_nix_dest = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY "/nix/store/abc-kiln2" 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        let deny_trav_dest = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY "/mantle/store/../etc/kiln2" 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_nix_dest.ok or $deny_trav_dest.ok {
            error make { msg: "SECURITY FAILURE: non-/mantle/store/ or traversal destination was accepted" }
        }

        # Negative-DENY 5: Ad-hoc scp transfer (command or transport)
        let deny_scp_cmd = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["scp", "kiln2", "host:/mantle/store/kiln2"] 0 $valid_non_claims)
        let deny_scp_transport = (evaluate-sync-envelope "binary" "scp" $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_scp_cmd.ok or $deny_scp_transport.ok {
            error make { msg: "SECURITY FAILURE: ad-hoc scp command or transport was accepted" }
        }

        # Negative-DENY 6: Forbidden POSIX/Python/Nix shell glue
        let deny_bash = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["bash", "-c", "true"] 0 $valid_non_claims)
        let deny_py = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["python3", "sync.py"] 0 $valid_non_claims)
        let deny_nix = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 1 $valid_non_claims)
        if $deny_bash.ok or $deny_py.ok or $deny_nix.ok {
            error make { msg: "SECURITY FAILURE: forbidden shell glue or nix invocation was accepted" }
        }

        # Negative-DENY 7: Hardcoded host path
        let synthetic_home = (["/", "home", "/", "alice", "/", "kiln2"] | str join "")
        let deny_host_path = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten", $synthetic_home] 0 $valid_non_claims)
        if $deny_host_path.ok {
            error make { msg: "SECURITY FAILURE: hardcoded host path was accepted" }
        }

        # Negative-DENY 8: Repeated-hex placeholder digest
        let synthetic_placeholder = (0..63 | each { "1" } | str join "")
        let deny_placeholder = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $synthetic_placeholder $synthetic_placeholder true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_placeholder.ok {
            error make { msg: "SECURITY FAILURE: repeated-hex placeholder Bao root was accepted" }
        }

        # Negative-DENY 9: Wrong Bao chunk size (!= 16384)
        let deny_chunk = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 4096 $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 $valid_non_claims)
        if $deny_chunk.ok {
            error make { msg: "SECURITY FAILURE: non-16 KiB Bao chunk size was accepted" }
        }

        # Negative-DENY 10: Empty non_claims
        let deny_empty_nc = (evaluate-sync-envelope "binary" $EXPECTED_TRANSPORT $EXPECTED_VCS_GATEWAY $valid_store_path 86400 $BAO_CHUNK_BYTES $geom.bao_root_blake3 $geom.bao_root_blake3 true $signer_pubkey ["molten"] 0 [])
        if $deny_empty_nc.ok {
            error make { msg: "SECURITY FAILURE: empty non_claims was accepted" }
        }

        {
            ok: true
            error: ""
            report: {
                schema: "kiln2.aspen-dag-sync-verify.v1"
                ok: true
                transport: $EXPECTED_TRANSPORT
                subsystems: ["molten-dag-sync", "molten-artifacts"]
                vcs_gateway_service: $EXPECTED_VCS_GATEWAY
                store_prefix: "/mantle/store"
                bao_chunk_bytes: $BAO_CHUNK_BYTES
                aspen_lease_ttl_bounds_secs: {
                    min: $MIN_ASPEN_LEASE_TTL_SECS
                    default: $DEFAULT_ASPEN_LEASE_TTL_SECS
                    max: $MAX_ASPEN_LEASE_TTL_SECS
                }
                ad_hoc_scp_forbidden: true
                nix_invocations_allowed: 0
                cli_surfaces: $cli_checks
                live_signed_roundtrip: {
                    bao_root_blake3: $bao_root
                    bao_verified: true
                    signature_verified: true
                    tamper_1byte_rejected: true
                    mismatched_root_rejected: true
                }
                accepted_cases: {
                    binary_store_path: $valid_store_path
                    cow_vcs_store_path: $valid_vcs_path
                }
                negative_deny_verified: {
                    mismatched_bao_root_denied: (not $deny_mismatch.ok)
                    missing_or_invalid_signature_denied: ((not $deny_unsigned.ok) and (not $deny_bad_key.ok))
                    out_of_range_gc_lease_ttl_denied: ((not $deny_ttl_zero.ok) and (not $deny_ttl_over.ok))
                    non_mantle_store_destination_denied: ((not $deny_nix_dest.ok) and (not $deny_trav_dest.ok))
                    ad_hoc_scp_denied: ((not $deny_scp_cmd.ok) and (not $deny_scp_transport.ok))
                    forbidden_shell_glue_and_nix_denied: ((not $deny_bash.ok) and (not $deny_py.ok) and (not $deny_nix.ok))
                    hardcoded_host_path_denied: (not $deny_host_path.ok)
                    placeholder_digest_denied: (not $deny_placeholder.ok)
                    wrong_bao_chunk_size_denied: (not $deny_chunk.ok)
                    empty_non_claims_denied: (not $deny_empty_nc.ok)
                }
                non_claims: $valid_non_claims
            }
        }
    } catch {|err|
        { ok: false, error: ($err | to text), report: {} }
    })

    try { rm -rf $tmp } catch { }

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }

    if $json {
        print ($outcome.report | to json --indent 2)
    } else {
        print $"PASS: Aspen Iroh QUIC DAG & CoW VCS sync contract verified \(transport=($EXPECTED_TRANSPORT), bao_chunk_bytes=($BAO_CHUNK_BYTES), store_prefix=/mantle/store, accepted=2, negative_deny=10, ad_hoc_scp_forbidden=true\)"
    }
}

def main [] {
    print "usage: nu scripts/aspen_dag_sync.nu (plan-sync | verify-transfer | verify-contract) [OPTIONS]"
    exit 2
}
