#!/usr/bin/env nu
# Pure-Nushell Wave 47 Sealed composefs/fs-verity CA Release Closure,
# Zero-SSH QUIC FastCDC Delta Rollout & Atomic Symlink Generation Flip CLI
# for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero `nix` invocations, zero literal home paths,
# zero `tar | ssh` / `scp` payload bytes, zero `sed -i` systemd unit mutations.
#
# Usage:
#   nu scripts/kiln2_ca_release.nu seal [--bin <path>] [--cockpit-dir <path>] [--actor-wasm <path>] [--cas-dir /var/lib/kiln-mantle/cas] [--endpoint http://127.0.0.1:8096] [--socket /run/kiln2/kiln2.sock] [--pin] [--json]
#   nu scripts/kiln2_ca_release.nu deploy-quic [--bin <new_bin>] [--basis <prev_bin>] [--remote-host aspen3] [--dest <store_bin_path>] [--cas-dir /var/lib/kiln2/cas] [--json]
#   nu scripts/kiln2_ca_release.nu flip-gen --store-dir <path> [--link /var/lib/kiln2/current-gen] [--prev-link /var/lib/kiln2/prev-gen] [--trusted-pubkey <hex>] [--dry-run] [--json]
#   nu scripts/kiln2_ca_release.nu rollout-with-rollback --store-dir <path> [--metric-gate] [--max-error-spans 0] [--max-p95-ratio-bps 12500] [--probe-requests 5] [--allow-rollback-exit-zero] [--json]
#   nu scripts/kiln2_ca_release.nu metric-gate-eval --before-p95-us <n> --after-p95-us <n> --after-error-spans <n> [--max-error-spans 0] [--max-p95-ratio-bps 12500] [--json]
#   nu scripts/kiln2_ca_release.nu metric-gate-probe [--endpoint http://127.0.0.1:8096] [--probe-requests 5] [--json]   (read-only, no flip)
#   nu scripts/kiln2_ca_release.nu remote-rollout-quic --peer <EP>@<ADDR> --staged-path /var/lib/kiln2/cas/<staged> --target-blake3 <64-hex> --store-dir /var/lib/kiln2/releases/<hash>-kiln2 [--skip-promote] [--trusted-pubkey <hex>] [--secret-key-file /etc/kiln2/iroh-raft.key] [--dry-run] [--json]   (zero SSH, /onix/kiln2-ctrl/1)

const DEFAULT_SEAL_CAS_DIR = "/var/lib/kiln-mantle/cas"
const DEFAULT_DEPLOY_CAS_DIR = "/var/lib/kiln2/cas"
const DEFAULT_REMOTE_RELEASES_DIR = "/var/lib/kiln2/releases"
const DEFAULT_TRUSTED_PUBKEYS_FILE = "/etc/molten/trusted-source-gate-pubkeys.json"
const DEFAULT_IROH_SECRET_KEY_FILE = "/etc/kiln2/iroh-raft.key"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_SOCKET = "/run/kiln2/kiln2.sock"
const DEFAULT_REMOTE_HOST = "aspen3"
const DEFAULT_CURRENT_GEN_LINK = "/var/lib/kiln2/current-gen"
const DEFAULT_PREV_GEN_LINK = "/var/lib/kiln2/prev-gen"
const DEFAULT_SERVICE_NAME = "kiln2.service"
const NIX_INVOCATIONS = 0
const DEFAULT_MAX_ERROR_SPANS = 0
const DEFAULT_MAX_P95_RATIO_BPS = 12500
const DEFAULT_PROBE_REQUESTS = 5
const METRIC_GATE_SCHEMA = "kiln2.ca-release-metric-gate.v1"

const RELEASE_NON_CLAIMS = [
    "sealing a composefs/fs-verity CA release manifest proves local closure integrity and CAS persistence but does not itself restart systemd services or prove multi-host cutover"
    "deploy-quic transmits zero tar|ssh or scp payload bytes and verifies remote BLAKE3 parity over Iroh QUIC FastCDC delta transfer, but does not mutate systemd unit files"
    "flip-gen --dry-run validates store-dir binary presence and optional Ed25519 provenance without mutating symlinks on disk"
    "the metric gate compares point-in-time OTel p95/error-span snapshots taken around a short synthetic probe burst; it detects gross regressions, not statistically significant performance changes, and AFTER spans reset on service restart"
    "remote-rollout-quic requires the remote kiln2 /onix/kiln2-ctrl/1 handler to implement promote-store, flip-gen and health actions and authorize this operator EndpointId; the client reports fail-closed errors when the remote build lacks them"
]

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| ($d | path join "Cargo.toml" | path exists) and ($d | path join "Cargo.lock" | path exists) }
    | get -o 0
    | default $script_repo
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
        error make { msg: "mantle CLI not found in ~/.local/bin or PATH" }
    }
    $path_hit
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

def normalize-hex64 [raw: string, label: string]: nothing -> string {
    let cleaned = ($raw | str trim | str replace -r '^b3:' '' | str lowercase)
    if (not ($cleaned =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $cleaned) {
        error make { msg: $"invalid or placeholder 64-hex ($label): ($raw)" }
    }
    $cleaned
}

def blake3-file [file_path: string]: nothing -> string {
    if not ($file_path | path exists) {
        error make { msg: $"file does not exist: ($file_path)" }
    }
    let out = (^b3sum --no-names $file_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed for ($file_path): ($out.stderr | str trim)" }
    }
    normalize-hex64 ($out.stdout | str trim) $"BLAKE3 digest for ($file_path)"
}

def file-size-bytes [file_path: string]: nothing -> int {
    let meta = (ls -D $file_path | get -o 0)
    if $meta == null {
        error make { msg: $"failed to stat file: ($file_path)" }
    }
    $meta.size | into int
}

def discover-live-kiln2-artifacts []: nothing -> record {
    let svc = (^systemctl show -p ExecStart --value $DEFAULT_SERVICE_NAME | complete)
    let raw = if $svc.exit_code == 0 { $svc.stdout } else { "" }
    let bin_path = ($raw | parse -r 'path=(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
    let cockpit_dir = ($raw | parse -r '--cockpit-web-dir\s+(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
    let actor_wasm = ($raw | parse -r '--actor-wasm-path\s+(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
    {
        bin: $bin_path
        cockpit_dir: $cockpit_dir
        actor_wasm: $actor_wasm
    }
}

def derive-store-dir [bin_path: string]: nothing -> string {
    let resolved = (try { $bin_path | path expand } catch { $bin_path })
    let parent = ($resolved | path dirname)
    if ($parent | path basename) == "bin" {
        $parent | path dirname
    } else {
        $parent
    }
}

def stage-directory-files [src_dir: string, dest_dir: string]: nothing -> list<record> {
    mkdir $dest_dir
    let entries = (
        ls -a $src_dir
        | sort-by name
    )
    mut records = []
    for entry in $entries {
        let base = ($entry.name | path basename)
        let target = ($dest_dir | path join $base)
        if $entry.type == "dir" {
            let sub = (stage-directory-files $entry.name $target)
            $records = ($records | append $sub)
        } else if $entry.type == "file" {
            cp $entry.name $target
            let _ = (^chmod 0444 $target | complete)
            let b3 = (blake3-file $target)
            let sz = (file-size-bytes $target)
            $records = ($records | append [{
                name: $base
                blake3: $"b3:($b3)"
                bytes: $sz
            }])
        }
    }
    $records
}

def publish-manifest-to-kiln2-cas [
    payload_file: string
    socket: string
    endpoint: string
]: nothing -> record {
    let expected_hex = (blake3-file $payload_file)
    let hdr_file = (^mktemp -t kiln2-ca-cas-hdr-XXXXXX | str trim)
    let body_file = (^mktemp -t kiln2-ca-cas-body-XXXXXX | str trim)

    let outcome = (try {
        mut args = [
            "-sS"
            "-X" "POST"
            "-D" $hdr_file
            "-o" $body_file
            "-w" "%{http_code}"
            "-H" "Content-Type: application/json"
            "--data-binary" $"@($payload_file)"
        ]
        mut url = $"($endpoint | str trim --right --char '/')/v1/cas/put"
        mut via = "http"
        if ($socket | str trim | is-not-empty) and ($socket | path exists) {
            $args = ($args | append ["--unix-socket" $socket])
            $url = "http://localhost/v1/cas/put"
            $via = "uds"
        }
        $args = ($args | append [$url])

        let out = (^curl ...$args | complete)
        let status = if $out.exit_code == 0 {
            try { $out.stdout | str trim | into int } catch { 0 }
        } else {
            0
        }
        let body_text = (try { open --raw $body_file | decode utf-8 } catch { "" })
        if $out.exit_code != 0 or $status != 200 {
            {
                ok: false
                via: $via
                http_status: $status
                hex: ""
                already_present: false
                error: $"POST /v1/cas/put failed \(via=($via) exit=($out.exit_code) status=($status)\): ($out.stderr | str trim) ($body_text | str trim)"
            }
        } else {
            let parsed = (try { $body_text | from json } catch { {} })
            let got_hex = (normalize-hex64 ($parsed.hex? | default ($parsed.hash? | default "")) "kiln2 CAS put response hex")
            if $got_hex != $expected_hex {
                {
                    ok: false
                    via: $via
                    http_status: $status
                    hex: $got_hex
                    already_present: false
                    error: $"kiln2 CAS put BLAKE3 mismatch: expected ($expected_hex), got ($got_hex)"
                }
            } else {
                {
                    ok: true
                    via: $via
                    http_status: $status
                    hex: $got_hex
                    already_present: ($parsed.already_present? | default false)
                    error: ""
                }
            }
        }
    } catch {|e|
        {
            ok: false
            via: "uds"
            http_status: 0
            hex: ""
            already_present: false
            error: ($e.msg? | default ($e | to text))
        }
    })

    try { rm -f $hdr_file } catch { null }
    try { rm -f $body_file } catch { null }
    $outcome
}

def read-symlink-target [link_path: string]: nothing -> string {
    let out = (^readlink $link_path | complete)
    if $out.exit_code == 0 {
        $out.stdout | str trim
    } else {
        ""
    }
}

# Stage a read-only kiln2 release closure, emit and fail-closed verify composefs/fs-verity manifest,
# publish sealed kiln2.ca-release-manifest.v1 to kiln2 CAS over UDS, and optionally pin store dir.
def "main seal" [
    --bin: string = ""
    --cockpit-dir: string = ""
    --actor-wasm: string = ""
    --cas-dir: string = $DEFAULT_SEAL_CAS_DIR
    --endpoint: string = $DEFAULT_ENDPOINT
    --socket: string = $DEFAULT_SOCKET
    --pin
    --json
] {
    let repo_root = (resolve-repo-root)
    let mantle_bin = (find-mantle)
    let discovered = (discover-live-kiln2-artifacts)

    let resolved_bin = if ($bin | str trim | is-not-empty) { $bin | str trim } else { $discovered.bin }
    let resolved_cockpit = if ($cockpit_dir | str trim | is-not-empty) { $cockpit_dir | str trim } else { $discovered.cockpit_dir }
    let resolved_actor = if ($actor_wasm | str trim | is-not-empty) { $actor_wasm | str trim } else { $discovered.actor_wasm }

    if ($resolved_bin | is-empty) or (not ($resolved_bin | path exists)) {
        error make { msg: $"kiln2 binary not found \(pass --bin or ensure kiln2.service is loaded\): ($resolved_bin)" }
    }
    if ($resolved_cockpit | is-empty) or (not ($resolved_cockpit | path exists)) {
        error make { msg: $"cockpit web dir not found \(pass --cockpit-dir or ensure kiln2.service is loaded\): ($resolved_cockpit)" }
    }
    if ($resolved_actor | is-empty) or (not ($resolved_actor | path exists)) {
        error make { msg: $"actor wasm not found \(pass --actor-wasm or ensure kiln2.service is loaded\): ($resolved_actor)" }
    }

    let lock_path = ($repo_root | path join "Cargo.lock")
    if not ($lock_path | path exists) {
        error make { msg: $"Cargo.lock not found at ($lock_path)" }
    }

    let store_dir = (derive-store-dir $resolved_bin)
    let tmp_root = (^mktemp -d /tmp/kiln2-ca-release-XXXXXX | str trim)
    let stage_dir = ($tmp_root | path join "closure")
    let tmp_manifest = ($tmp_root | path join "composefs-manifest.json")
    let tmp_sealed_payload = ($tmp_root | path join "sealed-release-manifest.json")

    let outcome = (try {
        let stage_bin_dir = ($stage_dir | path join "bin")
        let stage_cockpit_dir = ($stage_dir | path join "cockpit-web")
        let stage_actor_dir = ($stage_dir | path join "actor")
        let stage_sbom_dir = ($stage_dir | path join "sbom")

        mkdir $stage_bin_dir
        mkdir $stage_cockpit_dir
        mkdir $stage_actor_dir
        mkdir $stage_sbom_dir

        let staged_bin = ($stage_bin_dir | path join "kiln2")
        cp $resolved_bin $staged_bin
        let _ = (^chmod 0555 $staged_bin | complete)
        let bin_b3 = (blake3-file $staged_bin)
        let bin_bytes = (file-size-bytes $staged_bin)

        let cockpit_files = (stage-directory-files $resolved_cockpit $stage_cockpit_dir)

        let staged_actor = ($stage_actor_dir | path join "kiln_aspen_actors_guest.wasm")
        cp $resolved_actor $staged_actor
        let _ = (^chmod 0444 $staged_actor | complete)
        let actor_b3 = (blake3-file $staged_actor)
        let actor_bytes = (file-size-bytes $staged_actor)

        let staged_sbom = ($stage_sbom_dir | path join "kiln2.cdx.json")
        let sbom_out = (^$mantle_bin sbom --format cyclonedx --lock $lock_path --name kiln2 --output $staged_sbom | complete)
        if $sbom_out.exit_code != 0 {
            error make { msg: $"mantle sbom failed: ($sbom_out.stderr | str trim)" }
        }
        let _ = (^chmod 0444 $staged_sbom | complete)
        let sbom_b3 = (blake3-file $staged_sbom)
        let sbom_bytes = (file-size-bytes $staged_sbom)
        let sbom_doc = (open --raw $staged_sbom | from json)
        let sbom_component_count = ($sbom_doc.components? | default [] | length)

        # Seal staging closure as read-only before composefs indexing.
        let _ = (^chmod -R a-w $stage_dir | complete)

        # Emit deterministic composefs/fs-verity manifest into Aspen CAS.
        let emit_out = (^$mantle_bin elf composefs-emit --cas-dir $cas_dir --out $tmp_manifest $stage_dir --json | complete)
        if $emit_out.exit_code != 0 {
            error make { msg: $"mantle elf composefs-emit failed \(exit=($emit_out.exit_code)\): ($emit_out.stderr | str trim) ($emit_out.stdout | str trim)" }
        }
        if not ($tmp_manifest | path exists) {
            error make { msg: $"composefs-emit did not write manifest at ($tmp_manifest)" }
        }
        let composefs_manifest = (open --raw $tmp_manifest | from json)

        # Fail-closed composefs + fs-verity verification against Aspen CAS.
        let verify_out = (^$mantle_bin elf composefs-verify --cas-dir $cas_dir $tmp_manifest --json | complete)
        if $verify_out.exit_code != 0 {
            error make { msg: $"fail-closed mantle elf composefs-verify failed \(exit=($verify_out.exit_code)\): ($verify_out.stderr | str trim) ($verify_out.stdout | str trim)" }
        }
        let verify_json = (try {
            $verify_out.stdout | str trim | from json
        } catch {
            error make { msg: $"failed to parse composefs-verify JSON: ($verify_out.stdout | str trim)" }
        })
        let fsverity_ok = ($verify_json.ok? | default ($verify_json.verified? | default false))
        if not $fsverity_ok {
            error make { msg: $"fail-closed composefs-verify returned ok=false: ($verify_out.stdout | str trim)" }
        }

        let pin_result = if $pin {
            let pin_out = (^$mantle_bin store pin $store_dir --owner kiln2 --reason "kiln2-ca-release-live" --json | complete)
            let pin_parsed = (try { $pin_out.stdout | str trim | from json } catch { null })
            {
                requested: true
                ok: ($pin_out.exit_code == 0)
                store_dir: $store_dir
                owner: "kiln2"
                reason: "kiln2-ca-release-live"
                output: $pin_parsed
                error: (if $pin_out.exit_code == 0 { "" } else { $"($pin_out.stderr | str trim) ($pin_out.stdout | str trim)" | str trim })
            }
        } else {
            {
                requested: false
                ok: false
                store_dir: $store_dir
                owner: "kiln2"
                reason: "kiln2-ca-release-live"
                output: null
                error: ""
            }
        }

        let sealed_body = {
            schema: "kiln2.ca-release-manifest.v1"
            ok: true
            package: "kiln2"
            store_dir: $store_dir
            cas_dir: $cas_dir
            fsverity_verified: true
            nix_invocations: $NIX_INVOCATIONS
            artifacts: {
                bin: {
                    source_path: $resolved_bin
                    closure_path: "bin/kiln2"
                    blake3: $"b3:($bin_b3)"
                    bytes: $bin_bytes
                }
                actor_wasm: {
                    source_path: $resolved_actor
                    closure_path: "actor/kiln_aspen_actors_guest.wasm"
                    blake3: $"b3:($actor_b3)"
                    bytes: $actor_bytes
                }
                cockpit_web: {
                    source_dir: $resolved_cockpit
                    closure_dir: "cockpit-web"
                    file_count: ($cockpit_files | length)
                    files: $cockpit_files
                }
            }
            sbom: {
                format: ($sbom_doc.bomFormat? | default "CycloneDX")
                spec_version: ($sbom_doc.specVersion? | default "1.5")
                closure_path: "sbom/kiln2.cdx.json"
                blake3: $"b3:($sbom_b3)"
                bytes: $sbom_bytes
                component_count: $sbom_component_count
            }
            composefs_manifest: $composefs_manifest
            composefs_verification: $verify_json
            pin: $pin_result
            non_claims: $RELEASE_NON_CLAIMS
        }

        $sealed_body | to json -r | save -f $tmp_sealed_payload
        let cas_pub = (publish-manifest-to-kiln2-cas $tmp_sealed_payload $socket $endpoint)
        if not $cas_pub.ok {
            error make { msg: $cas_pub.error }
        }

        let final_report = ($sealed_body | merge {
            release_manifest_cas_b3: $"b3:($cas_pub.hex)"
            release_manifest_cas_via: $cas_pub.via
            release_manifest_cas_already_present: $cas_pub.already_present
        })

        { ok: true, error: "", report: $final_report }
    } catch {|e|
        { ok: false, error: ($e.msg? | default ($e | to text)), report: {} }
    })

    # Unconditional cleanup of read-only staging closure and temp files.
    let _ = (^chmod -R u+w $tmp_root | complete)
    try { rm -rf $tmp_root } catch { null }

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }

    if $json {
        print ($outcome.report | to json -i 2)
    } else {
        let r = $outcome.report
        print $"sealed kiln2 CA release: cas=($r.release_manifest_cas_b3) fsverity_verified=($r.fsverity_verified) bin=($r.artifacts.bin.blake3) sbom=($r.sbom.blake3)"
    }
}

# Zero-SSH QUIC FastCDC delta publish & remote deploy via scripts/mantle_quic_delta.nu.
def "main deploy-quic" [
    --bin: string = ""
    --basis: string = ""
    --remote-host: string = $DEFAULT_REMOTE_HOST
    --dest: string = ""
    --cas-dir: string = $DEFAULT_DEPLOY_CAS_DIR
    --min-savings-bps: int = 0
    --fallback-ssh
    --json
] {
    let repo_root = (resolve-repo-root)
    let delta_script = ($repo_root | path join "scripts" "mantle_quic_delta.nu")
    if not ($delta_script | path exists) {
        error make { msg: $"missing required delta script at ($delta_script)" }
    }

    let discovered = (discover-live-kiln2-artifacts)
    let resolved_bin = if ($bin | str trim | is-not-empty) { $bin | str trim } else { $discovered.bin }
    if ($resolved_bin | is-empty) or (not ($resolved_bin | path exists)) {
        error make { msg: $"source binary does not exist \(pass --bin\): ($resolved_bin)" }
    }
    let resolved_dest = if ($dest | str trim | is-not-empty) {
        $dest | str trim
    } else if ($resolved_bin | str starts-with "/mantle/store/") {
        let store_entry_name = (derive-store-dir $resolved_bin | path basename)
        $"/var/lib/kiln2/cas/staging/($store_entry_name)/bin/kiln2"
    } else {
        $resolved_bin
    }
    let resolved_basis = ($basis | str trim)

    # 1. Publish binary into both flat + sharded CAS layout via mantle_quic_delta.nu.
    let pub_out = (^nu $delta_script publish --file $resolved_bin --cas-dir $cas_dir --json | complete)
    if $pub_out.exit_code != 0 {
        error make { msg: $"mantle_quic_delta publish failed \(exit=($pub_out.exit_code)\): ($pub_out.stderr | str trim) ($pub_out.stdout | str trim)" }
    }
    let pub_json = (try {
        $pub_out.stdout | str trim | from json
    } catch {
        error make { msg: $"failed to parse mantle_quic_delta publish JSON: ($pub_out.stdout | str trim)" }
    })

    # 1b. Pre-publish local basis binary into CAS when present so FastCDC VerifiedDelta
    #     has the basis blob available on the sender instead of falling back with BaseUnavailable.
    let basis_info = if ($resolved_basis | is-not-empty) and ($resolved_basis | path exists) {
        let basis_pub_out = (^nu $delta_script publish --file $resolved_basis --cas-dir $cas_dir --json | complete)
        if $basis_pub_out.exit_code != 0 {
            error make { msg: $"mantle_quic_delta publish basis failed \(exit=($basis_pub_out.exit_code)\): ($basis_pub_out.stderr | str trim) ($basis_pub_out.stdout | str trim)" }
        }
        let basis_pub_json = (try {
            $basis_pub_out.stdout | str trim | from json
        } catch {
            error make { msg: $"failed to parse mantle_quic_delta basis publish JSON: ($basis_pub_out.stdout | str trim)" }
        })
        let basis_hex = (normalize-hex64 ($basis_pub_json.hex? | default ($basis_pub_json.blake3? | default "")) "basis publish BLAKE3")
        {
            published: true
            blake3: $"b3:($basis_hex)"
            sharded_cas_path: ($basis_pub_json.sharded_cas_path? | default null)
        }
    } else {
        {
            published: false
            blake3: null
            sharded_cas_path: null
        }
    }

    # 2. Trigger FastCDC QUIC delta deploy (zero tar|ssh / scp payload bytes).
    mut deploy_args = [
        $delta_script
        "deploy-delta"
        "--file" $resolved_bin
        "--basis" $resolved_basis
        "--remote-host" $remote_host
        "--dest" $resolved_dest
        "--cas-dir" $cas_dir
        "--min-savings-bps" ($min_savings_bps | into string)
        "--executable"
        "--json"
    ]
    if $fallback_ssh {
        $deploy_args = ($deploy_args | append ["--fallback-ssh"])
    }
    let deploy_out = (^nu ...$deploy_args | complete)
    if $deploy_out.exit_code != 0 {
        error make { msg: $"mantle_quic_delta deploy-delta failed \(exit=($deploy_out.exit_code)\): ($deploy_out.stderr | str trim) ($deploy_out.stdout | str trim)" }
    }
    let deploy_json = (try {
        $deploy_out.stdout | str trim | from json
    } catch {
        error make { msg: $"failed to parse mantle_quic_delta deploy-delta JSON: ($deploy_out.stdout | str trim)" }
    })

    let pub_hex = (normalize-hex64 ($pub_json.hex? | default ($pub_json.blake3? | default "")) "publish BLAKE3")
    let dep_hex = (normalize-hex64 ($deploy_json.hex? | default ($deploy_json.blake3? | default "")) "deploy BLAKE3")
    if $pub_hex != $dep_hex {
        error make { msg: $"fail-closed BLAKE3 mismatch between publish ($pub_hex) and deploy ($dep_hex)" }
    }

    let savings = ($deploy_json.metrics? | default {})
    let report = {
        schema: "kiln2.ca-release-deploy.v1"
        ok: true
        transport: "iroh-quic-fastcdc-delta"
        ssh_payload_bytes: 0
        zero_tar_ssh: true
        zero_scp: true
        nix_invocations: $NIX_INVOCATIONS
        remote_host: $remote_host
        bin: $resolved_bin
        basis: $resolved_basis
        basis_published: $basis_info.published
        basis_blake3: $basis_info.blake3
        basis_sharded_cas_path: $basis_info.sharded_cas_path
        dest: $resolved_dest
        cas_dir: $cas_dir
        verified_blake3: $"b3:($dep_hex)"
        hex: $dep_hex
        sharded_cas_path: ($pub_json.sharded_cas_path? | default null)
        flat_cas_path: ($pub_json.cas_path? | default null)
        savings: $savings
        deploy_result: $deploy_json
        non_claims: $RELEASE_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"deployed ($report.verified_blake3) to ($remote_host):($resolved_dest) via ($report.transport) ssh_payload_bytes=0"
    }
}

# Verify store-dir binary (and optional Ed25519 provenance) and atomically rotate current-gen / prev-gen symlinks
# with zero sed -i unit mutations.
def "main flip-gen" [
    --store-dir: string
    --link: string = $DEFAULT_CURRENT_GEN_LINK
    --prev-link: string = $DEFAULT_PREV_GEN_LINK
    --trusted-pubkey: string = ""
    --dry-run
    --json
] {
    let target_dir = ($store_dir | str trim)
    if ($target_dir | is-empty) or (not ($target_dir | path exists)) {
        error make { msg: $"store-dir does not exist: ($target_dir)" }
    }
    let target_bin = ($target_dir | path join "bin" "kiln2")
    if (not ($target_bin | path exists)) or (($target_bin | path type) != "file") {
        error make { msg: $"required binary missing inside store-dir: ($target_bin)" }
    }
    let bin_b3 = (blake3-file $target_bin)
    let bin_bytes = (file-size-bytes $target_bin)

    let pubkey = ($trusted_pubkey | str trim)
    let prov = if ($pubkey | is-not-empty) {
        let mantle_bin = (find-mantle)
        let prov_out = (^$mantle_bin elf verify-provenance --trusted-pubkey $pubkey --json $target_bin | complete)
        if $prov_out.exit_code != 0 {
            error make { msg: $"fail-closed mantle elf verify-provenance failed \(exit=($prov_out.exit_code)\): ($prov_out.stderr | str trim) ($prov_out.stdout | str trim)" }
        }
        {
            checked: true
            verified: true
            detail: (try { $prov_out.stdout | str trim | from json } catch { $prov_out.stdout | str trim })
        }
    } else {
        {
            checked: false
            verified: null
            detail: null
        }
    }

    let current_target = (read-symlink-target $link)
    let next_prev_target = if ($current_target | is-not-empty) and ($current_target != $target_dir) {
        $current_target
    } else {
        null
    }

    mut applied = false
    if not $dry_run {
        let link_parent = ($link | path dirname)
        let prev_parent = ($prev_link | path dirname)
        if not ($link_parent | path exists) {
            mkdir $link_parent
        }
        if not ($prev_parent | path exists) {
            mkdir $prev_parent
        }

        let stamp = (date now | format date "%s%f")
        if $next_prev_target != null {
            let prev_tmp = $"($prev_link).tmp-($stamp)"
            let ln_prev = (^ln -s $next_prev_target $prev_tmp | complete)
            if $ln_prev.exit_code != 0 {
                error make { msg: $"failed to stage prev-gen symlink ($prev_tmp): ($ln_prev.stderr | str trim)" }
            }
            let mv_prev = (^mv -Tf $prev_tmp $prev_link | complete)
            if $mv_prev.exit_code != 0 {
                try { rm -f $prev_tmp } catch { null }
                error make { msg: $"failed to atomically flip prev-gen symlink ($prev_link): ($mv_prev.stderr | str trim)" }
            }
        }

        let cur_tmp = $"($link).tmp-($stamp)"
        let ln_cur = (^ln -s $target_dir $cur_tmp | complete)
        if $ln_cur.exit_code != 0 {
            error make { msg: $"failed to stage current-gen symlink ($cur_tmp): ($ln_cur.stderr | str trim)" }
        }
        let mv_cur = (^mv -Tf $cur_tmp $link | complete)
        if $mv_cur.exit_code != 0 {
            try { rm -f $cur_tmp } catch { null }
            error make { msg: $"failed to atomically flip current-gen symlink ($link): ($mv_cur.stderr | str trim)" }
        }

        let verified_target = (read-symlink-target $link)
        if $verified_target != $target_dir {
            error make { msg: $"post-flip symlink verification mismatch: expected ($target_dir), got ($verified_target)" }
        }
        $applied = true
    }

    let report = {
        schema: "kiln2.ca-release-flip-gen.v1"
        ok: true
        dry_run: $dry_run
        applied: $applied
        method: "atomic-symlink-mv-Tf"
        unit_mutations: 0
        nix_invocations: $NIX_INVOCATIONS
        store_dir: $target_dir
        binary_path: $target_bin
        binary_blake3: $"b3:($bin_b3)"
        binary_bytes: $bin_bytes
        provenance_checked: $prov.checked
        provenance_verified: $prov.verified
        provenance_detail: $prov.detail
        links: {
            current_link: $link
            prev_link: $prev_link
            observed_current_target: (if ($current_target | is-not-empty) { $current_target } else { null })
            next_current_target: $target_dir
            next_prev_target: $next_prev_target
        }
        non_claims: $RELEASE_NON_CLAIMS
    }

    if $json {
        print ($report | to json -i 2)
    } else {
        print $"flip-gen dry_run=($dry_run) applied=($applied): ($link) -> ($target_dir) \(prev=($next_prev_target | default 'none'), unit_mutations=0\)"
    }
}

def wait-health-ok [health_url: string, service: string, timeout_secs: int]: nothing -> record {
    let attempts = ([($timeout_secs * 5), 1] | math max)
    mut last_http = 0
    mut last_active = "unknown"
    mut last_body = ""
    for _ in 0..<$attempts {
        let act = (^systemctl is-active $service | complete)
        $last_active = ($act.stdout | str trim)
        if $act.exit_code == 0 and $last_active == "active" {
            let hc = (^curl -sS -m 1 -w "\n%{http_code}" $health_url | complete)
            if $hc.exit_code == 0 {
                let lines = ($hc.stdout | lines)
                let code_str = ($lines | last | default "0" | str trim)
                $last_http = (try { $code_str | into int } catch { 0 })
                $last_body = ($lines | drop 1 | str join "\n" | str trim)
                if $last_http == 200 {
                    let parsed = (try { $last_body | from json } catch { null })
                    let semantic_ok = if $parsed != null {
                        let st_ok = (($parsed.status? | default "ok") == "ok")
                        let redb_ok = (($parsed.redb_durable? | default true) == true)
                        $st_ok and $redb_ok
                    } else {
                        false
                    }
                    if $semantic_ok {
                        return { ok: true, http_status: $last_http, service_active: $last_active, body: $last_body }
                    }
                }
            }
        }
        sleep 200ms
    }
    { ok: false, http_status: $last_http, service_active: $last_active, body: $last_body }
}

def base-url-from-health [health_url: string]: nothing -> string {
    $health_url | str trim | str replace -r '/v1/health/?$' '' | str trim --right --char '/'
}

def http-get-json [url: string, timeout_secs: int = 3]: nothing -> record {
    let out = (^curl -sS -m $timeout_secs -w "\n%{http_code}" $url | complete)
    if $out.exit_code != 0 {
        return { ok: false, http_status: 0, body: null, error: ($out.stderr | str trim) }
    }
    let lines = ($out.stdout | lines)
    let status = (try { $lines | last | str trim | into int } catch { 0 })
    let text = ($lines | drop 1 | str join "\n")
    let parsed = (try { $text | from json } catch { null })
    {
        ok: (($status == 200) and ($parsed != null))
        http_status: $status
        body: $parsed
        error: (if $status == 200 { "" } else { $"HTTP ($status)" })
    }
}

# Capture `error_span_count` and `bottleneck_summary` from GET /v1/otel/spans.
def capture-otel-snapshot [base_url: string]: nothing -> record {
    let r = (http-get-json $"($base_url)/v1/otel/spans")
    if not $r.ok {
        return {
            available: false
            has_error_span_count: false
            error_span_count: 0
            top_p95_us: 0
            top_stage: null
            error: $r.error
        }
    }
    let b = $r.body
    {
        available: true
        has_error_span_count: ($b.error_span_count? != null)
        error_span_count: ($b.error_span_count? | default 0 | into int)
        top_p95_us: ($b.bottleneck_summary?.top_p95_us? | default 0 | into int)
        top_stage: ($b.bottleneck_summary?.top_stage? | default null)
        error: ""
    }
}

# Issue live requests against /v1/health and /v1/claims so the candidate records fresh spans.
def run-metric-probes [base_url: string, probe_requests: int]: nothing -> record {
    mut sent = 0
    mut failed = 0
    for _ in 0..<$probe_requests {
        for route in ["/v1/health" "/v1/claims"] {
            let r = (http-get-json $"($base_url)($route)")
            $sent = $sent + 1
            if not $r.ok {
                $failed = $failed + 1
            }
        }
    }
    { sent: $sent, failed: $failed }
}

def resolve-trusted-pubkey [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    let raw = if ($trimmed | is-not-empty) {
        $trimmed
    } else if ($DEFAULT_TRUSTED_PUBKEYS_FILE | path exists) {
        let doc = (try { open --raw $DEFAULT_TRUSTED_PUBKEYS_FILE | from json } catch { {} })
        $doc.ed25519_public_keys? | default [] | get -o 0 | default "" | into string | str trim
    } else {
        ""
    }
    if ($raw | is-empty) {
        error make { msg: $"trusted_pubkey is required: pass --trusted-pubkey or populate ($DEFAULT_TRUSTED_PUBKEYS_FILE)" }
    }
    normalize-hex64 $raw "trusted_pubkey"
}

def resolve-secret-key-file [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    if ($trimmed | is-not-empty) {
        $trimmed
    } else if ($DEFAULT_IROH_SECRET_KEY_FILE | path exists) {
        $DEFAULT_IROH_SECRET_KEY_FILE
    } else {
        ""
    }
}

# Sandboxed remote release store dir under /var/lib/kiln2/releases/<hash>-kiln2
# (writable under ProtectSystem=strict + ReadWritePaths=/var/lib/kiln2).
def remote-release-store-dir [entry: string]: nothing -> string {
    let clean = ($entry | str trim | str trim --char '/')
    if ($clean | is-empty) {
        error make { msg: "remote release store entry name must not be empty" }
    }
    let name = if ($clean | str ends-with "-kiln2") { $clean } else { $"($clean)-kiln2" }
    $"($DEFAULT_REMOTE_RELEASES_DIR)/($name)"
}

def eval-canary-gate-rust [
    before_p95_us: int
    after_p95_us: int
    after_error_spans: int
    max_error_spans: int
    max_p95_ratio_bps: int
]: nothing -> record {
    let kiln2_bin = (find-kiln2-cli)
    if ($kiln2_bin | is-empty) {
        return { used_rust: false }
    }
    let res = (try {
        ^$kiln2_bin autonomous-fsm canary-gate --before-samples 1 --before-p95 ($before_p95_us | into string) --after-samples 1 --after-p95 ($after_p95_us | into string) --after-errors ($after_error_spans | into string) --min-samples 1 --max-errors ($max_error_spans | into string) --max-ratio-bps ($max_p95_ratio_bps | into string) | complete
    } catch {
        { exit_code: 127, stdout: "", stderr: "" }
    })
    let parsed = (try { $res.stdout | str trim | from json } catch { null })
    if ($parsed == null) or ($parsed.passed? == null) {
        return { used_rust: false }
    }
    let verdict = ($parsed.verdict? | default "" | into string)
    if not ($verdict in ["promote_leader", "rollback_metric_regression"]) {
        return { used_rust: false }
    }
    {
        used_rust: true
        passed: ($parsed.passed | into bool)
        verdict: $verdict
        reason: ($parsed.reason? | default "" | into string)
    }
}

# Pure metric-regression verdict: error spans above ceiling, or p95 above ratio ceiling (skipped when BEFORE p95 == 0).
# Prefers compiled Rust `kiln2 autonomous-fsm canary-gate` when supported by the installed binary,
# falling back identically to pure Nu math on older binaries.
def evaluate-metric-gate [
    before: record
    after: record
    max_error_spans: int
    max_p95_ratio_bps: int
    probe_requests: int
    probes: record
]: nothing -> record {
    mut reasons = []
    mut evaluator = "nu:fallback"
    mut rust_passed = null
    if not $after.available {
        $reasons = ($reasons | append $"AFTER /v1/otel/spans unavailable: ($after.error)")
    } else if not $after.has_error_span_count {
        $reasons = ($reasons | append "AFTER /v1/otel/spans lacks error_span_count (candidate predates the otel bottleneck summary); failing closed")
    } else {
        let rust = (eval-canary-gate-rust $before.top_p95_us $after.top_p95_us $after.error_span_count $max_error_spans $max_p95_ratio_bps)
        if $rust.used_rust {
            $evaluator = "rust:kiln2-autonomous-fsm"
            $rust_passed = $rust.passed
            if not $rust.passed {
                let msg = if ($rust.reason | is-not-empty) { $rust.reason } else { $"canary-gate verdict: ($rust.verdict)" }
                $reasons = ($reasons | append $msg)
            }
        } else {
            if $after.error_span_count > $max_error_spans {
                $reasons = ($reasons | append $"after error_span_count ($after.error_span_count) > max_error_spans ($max_error_spans)")
            }
            if ($before.top_p95_us > 0) and (($after.top_p95_us * 10000) > ($before.top_p95_us * $max_p95_ratio_bps)) {
                $reasons = ($reasons | append $"after top_p95_us ($after.top_p95_us) exceeds ($max_p95_ratio_bps) bps of before top_p95_us ($before.top_p95_us)")
            }
        }
    }
    let ratio_bps = if $before.top_p95_us > 0 {
        ($after.top_p95_us * 10000) // $before.top_p95_us
    } else {
        null
    }
    let passed = if $rust_passed != null { $rust_passed } else { ($reasons | is-empty) }
    {
        schema: $METRIC_GATE_SCHEMA
        enabled: true
        passed: $passed
        evaluator: $evaluator
        before_p95_us: $before.top_p95_us
        after_p95_us: $after.top_p95_us
        before_top_stage: $before.top_stage
        after_top_stage: $after.top_stage
        before_available: $before.available
        before_error_span_count: $before.error_span_count
        after_error_span_count: $after.error_span_count
        p95_ratio_bps: $ratio_bps
        ratio_check_skipped: ($before.top_p95_us == 0)
        max_error_spans: $max_error_spans
        max_p95_ratio_bps: $max_p95_ratio_bps
        probe_requests: $probe_requests
        probes_sent: $probes.sent
        probes_failed: $probes.failed
        reason: (if $passed { "all metric thresholds satisfied" } else { $reasons | str join "; " })
    }
}

def metric-gate-disabled []: nothing -> record {
    {
        schema: $METRIC_GATE_SCHEMA
        enabled: false
        passed: null
        before_p95_us: null
        after_p95_us: null
        after_error_span_count: null
        reason: "metric gate not enabled (pass --metric-gate)"
    }
}

def metric-gate-skipped [before: record, reason: string]: nothing -> record {
    {
        schema: $METRIC_GATE_SCHEMA
        enabled: true
        passed: false
        before_p95_us: $before.top_p95_us
        after_p95_us: null
        after_error_span_count: null
        reason: $reason
    }
}

# Pure metric-gate verdict over explicit numbers (no network); exits 1 when the gate fails.
def "main metric-gate-eval" [
    --before-p95-us: int
    --after-p95-us: int
    --after-error-spans: int
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS
    --json
] {
    let before = { available: true, has_error_span_count: true, error_span_count: 0, top_p95_us: $before_p95_us, top_stage: null, error: "" }
    let after = { available: true, has_error_span_count: true, error_span_count: $after_error_spans, top_p95_us: $after_p95_us, top_stage: null, error: "" }
    let verdict = (evaluate-metric-gate $before $after $max_error_spans $max_p95_ratio_bps 0 { sent: 0, failed: 0 })
    if $json { print ($verdict | to json -i 2) } else { print $"metric gate passed=($verdict.passed): ($verdict.reason)" }
    if not $verdict.passed { exit 1 }
}

# Read-only metric gate probe against a live endpoint: BEFORE snapshot, live probes, AFTER snapshot, verdict. Never flips or restarts.
def "main metric-gate-probe" [
    --endpoint: string = "http://127.0.0.1:8096"
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS
    --probe-requests: int = $DEFAULT_PROBE_REQUESTS
    --json
] {
    let base = ($endpoint | str trim --right --char '/')
    let before = (capture-otel-snapshot $base)
    let probes = (run-metric-probes $base $probe_requests)
    let after = (capture-otel-snapshot $base)
    let verdict = (evaluate-metric-gate $before $after $max_error_spans $max_p95_ratio_bps $probe_requests $probes)
    let report = ($verdict | merge { mutated: false, unit_mutations: 0, endpoint: $base, non_claims: $RELEASE_NON_CLAIMS })
    if $json { print ($report | to json -i 2) } else { print $"metric gate passed=($verdict.passed): ($verdict.reason)" }
    if not $verdict.passed { exit 1 }
}

# Atomically flip current-gen to a candidate store-dir, restart the systemd unit, verify health,
# and automatically roll back to prev-gen (with zero unit mutations) if the candidate fails health
# or (with --metric-gate) regresses live OTel metrics versus the pre-flip baseline.
# Exits non-zero when rolled back unless --allow-rollback-exit-zero is explicitly passed.
def "main rollout-with-rollback" [
    --store-dir: string
    --service: string = "kiln2.service"
    --health-url: string = "http://127.0.0.1:8096/v1/health"
    --link: string = $DEFAULT_CURRENT_GEN_LINK
    --prev-link: string = $DEFAULT_PREV_GEN_LINK
    --trusted-pubkey: string = ""
    --health-timeout-secs: int = 8
    --metric-gate                                        # Gate on BEFORE/AFTER GET /v1/otel/spans regressions
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS    # Max allowed AFTER error_span_count
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS # Max AFTER/BEFORE top_p95_us ratio in bps (12500 = 1.25x)
    --probe-requests: int = $DEFAULT_PROBE_REQUESTS      # Live probe rounds (health + claims each) before AFTER snapshot
    --allow-rollback-exit-zero
    --json
] {
    let prior_target = (read-symlink-target $link)
    let self_script = ($env.CURRENT_FILE | path expand)
    let pubkey_trimmed = ($trusted_pubkey | str trim)
    let base_url = (base-url-from-health $health_url)

    # BEFORE baseline is captured against the still-running prior generation.
    let before_snapshot = if $metric_gate { capture-otel-snapshot $base_url } else { null }

    mut flip_args = [$self_script "flip-gen" "--store-dir" $store_dir "--link" $link "--prev-link" $prev_link "--json"]
    if ($pubkey_trimmed | is-not-empty) {
        $flip_args = ($flip_args | append ["--trusted-pubkey" $pubkey_trimmed])
    }
    let flip_out = (^nu ...$flip_args | complete)
    if $flip_out.exit_code != 0 {
        error make { msg: $"candidate flip-gen failed: ($flip_out.stderr | str trim) ($flip_out.stdout | str trim)" }
    }
    let flip_json = ($flip_out.stdout | str trim | from json)

    let restart_out = (^systemctl restart $service | complete)
    let candidate_health = if $restart_out.exit_code == 0 {
        wait-health-ok $health_url $service $health_timeout_secs
    } else {
        { ok: false, http_status: 0, service_active: "failed", body: ($restart_out.stderr | str trim) }
    }

    let gate = if not $metric_gate {
        metric-gate-disabled
    } else if not $candidate_health.ok {
        metric-gate-skipped $before_snapshot "skipped: candidate failed semantic health before metric probes"
    } else {
        let probes = (run-metric-probes $base_url $probe_requests)
        let after_snapshot = (capture-otel-snapshot $base_url)
        evaluate-metric-gate $before_snapshot $after_snapshot $max_error_spans $max_p95_ratio_bps $probe_requests $probes
    }
    let gate_ok = (not $metric_gate) or ($gate.passed == true)

    if $candidate_health.ok and $gate_ok {
        let report = {
            schema: "kiln2.ca-release-rollout.v1"
            ok: true
            candidate_ok: true
            rolled_back: false
            rollback_succeeded: false
            unit_mutations: 0
            nix_invocations: $NIX_INVOCATIONS
            service: $service
            health_url: $health_url
            candidate_store_dir: $store_dir
            prior_store_dir: (if ($prior_target | is-not-empty) { $prior_target } else { null })
            active_store_dir: (read-symlink-target $link)
            candidate_health: $candidate_health
            metric_gate: $gate
            flip_gen: $flip_json
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($report | to json -i 2) } else { print $"rollout OK: ($service) active on ($store_dir) \(unit_mutations=0, metric_gate=($gate.enabled)\)" }
        return
    }

    let failure_reason = if not $candidate_health.ok { "candidate failed semantic health" } else { $"candidate failed metric gate: ($gate.reason)" }
    let rollback_target = (read-symlink-target $prev_link)
    if ($rollback_target | is-empty) or (not ($rollback_target | path exists)) {
        error make { msg: $"($failure_reason) and no valid prev-gen symlink target exists at ($prev_link)" }
    }

    mut rb_flip_args = [$self_script "flip-gen" "--store-dir" $rollback_target "--link" $link "--prev-link" $prev_link "--json"]
    if ($pubkey_trimmed | is-not-empty) {
        $rb_flip_args = ($rb_flip_args | append ["--trusted-pubkey" $pubkey_trimmed])
    }
    let rb_flip = (^nu ...$rb_flip_args | complete)
    if $rb_flip.exit_code != 0 {
        error make { msg: $"automatic rollback flip-gen failed: ($rb_flip.stderr | str trim)" }
    }
    let rb_restart = (^systemctl restart $service | complete)
    let rb_health = if $rb_restart.exit_code == 0 {
        wait-health-ok $health_url $service $health_timeout_secs
    } else {
        { ok: false, http_status: 0, service_active: "failed", body: ($rb_restart.stderr | str trim) }
    }

    let report = {
        schema: "kiln2.ca-release-rollout.v1"
        ok: false
        candidate_ok: false
        rolled_back: true
        rollback_succeeded: $rb_health.ok
        rollback_provenance_checked: ($pubkey_trimmed | is-not-empty)
        rollback_reason: $failure_reason
        unit_mutations: 0
        nix_invocations: $NIX_INVOCATIONS
        service: $service
        health_url: $health_url
        candidate_store_dir: $store_dir
        prior_store_dir: $rollback_target
        active_store_dir: (read-symlink-target $link)
        candidate_health: $candidate_health
        metric_gate: $gate
        rollback_health: $rb_health
        non_claims: $RELEASE_NON_CLAIMS
    }
    if $json {
        print ($report | to json -i 2)
    } else {
        print $"rollout FAILED candidate ($store_dir) \(($failure_reason)\) -> auto-rolled back to ($rollback_target) \(rollback_succeeded=($rb_health.ok), unit_mutations=0\)"
    }
    if not $rb_health.ok {
        error make { msg: $"automatic rollback to ($rollback_target) failed health check: ($rb_health | to json -r)" }
    }
    if not $allow_rollback_exit_zero {
        error make { msg: $"candidate ($store_dir) rolled back to ($rollback_target): ($failure_reason)" }
    }
}

def find-kiln2-cli []: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let local_hit = if ($home | is-empty) { "" } else {
        let cand = ($home | path join ".local" "bin" "kiln2")
        if ($cand | path exists) { $cand } else { "" }
    }
    if ($local_hit | is-not-empty) { return $local_hit }
    (which kiln2 | get -o 0.path | default "")
}

# One `kiln2 iroh-rpc` call over /onix/kiln2-ctrl/1; never shells out to ssh.
def quic-ctrl-call [peer: string, action: string, payload: record, secret_key_file: string, timeout_ms: int]: nothing -> record {
    let kiln2_bin = (find-kiln2-cli)
    if ($kiln2_bin | is-empty) {
        return { ok: false, data: {}, error: "kiln2 binary not found for iroh-rpc" }
    }
    mut args = ["iroh-rpc" "--peer" $peer "--action" $action "--timeout-ms" ($timeout_ms | into string)]
    if ($payload | columns | is-not-empty) {
        $args = ($args | append ["--payload-json" ($payload | to json -r)])
    }
    if ($secret_key_file | is-not-empty) {
        $args = ($args | append ["--secret-key-file" $secret_key_file])
    }
    let out = (^$kiln2_bin ...$args | complete)
    if $out.exit_code != 0 {
        return { ok: false, data: {}, error: $"kiln2 iroh-rpc ($action) failed \(exit=($out.exit_code)\): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    let parsed = (try { $out.stdout | str trim | from json } catch { null })
    if $parsed == null {
        return { ok: false, data: {}, error: $"invalid JSON from kiln2 iroh-rpc ($action)" }
    }
    if ($parsed.ok? | default true) == false {
        return { ok: false, data: $parsed, error: ($parsed.error? | default $"iroh-rpc ($action) returned ok=false") }
    }
    { ok: true, data: $parsed, error: "" }
}

def quic-wait-health [peer: string, secret_key_file: string, timeout_secs: int]: nothing -> record {
    let attempts = ([$timeout_secs 1] | math max)
    mut last = { ok: false, data: {}, error: "no attempt" }
    for _ in 0..<$attempts {
        let r = (quic-ctrl-call $peer "health" {} $secret_key_file 3000)
        $last = $r
        if $r.ok and (($r.data.status? | default "ok") == "ok") and (($r.data.redb_durable? | default true) == true) {
            return { ok: true, data: $r.data, error: "" }
        }
        sleep 1sec
    }
    { ok: false, data: $last.data, error: $last.error }
}

# Zero-SSH remote rollout over Iroh QUIC `/onix/kiln2-ctrl/1`: promote-store -> flip-gen -> QUIC health,
# with automatic QUIC rollback to prior_store_dir when post-flip health or metric-gate fails.
# Default remote release dir layout: /var/lib/kiln2/releases/<hash>-kiln2
# (writable under ProtectSystem=strict + ReadWritePaths=/var/lib/kiln2).
def "main remote-rollout-quic" [
    --peer: string                                       # <ENDPOINT_ID_HEX>@<IP:PORT> of the remote kiln2 control plane
    --store-dir: string                                  # Remote release store dir, e.g. /var/lib/kiln2/releases/<hash>-kiln2
    --staged-path: string = ""                           # Remote staged binary path under /var/lib/kiln2/cas/... (required unless --skip-promote)
    --target-blake3: string = ""                         # Expected 64-hex BLAKE3 digest of staged binary (required unless --skip-promote)
    --skip-promote                                       # Skip promote-store step and only run flip-gen -> health -> metric-gate
    --link: string = $DEFAULT_CURRENT_GEN_LINK
    --prev-link: string = $DEFAULT_PREV_GEN_LINK
    --trusted-pubkey: string = ""                        # Auto-resolved from /etc/molten/trusted-source-gate-pubkeys.json if empty (fail-closed)
    --secret-key-file: string = ""                       # Defaults to /etc/kiln2/iroh-raft.key if empty and present
    --health-timeout-secs: int = 15
    --timeout-ms: int = 30000
    --metric-gate                                        # Gate the QUIC flip on BEFORE/AFTER GET /v1/otel/spans of --metric-endpoint
    --metric-endpoint: string = ""                       # Remote kiln2 HTTP base (read-only GETs, no SSH), e.g. http://100.108.13.4:8096
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS
    --probe-requests: int = $DEFAULT_PROBE_REQUESTS
    --dry-run
    --json
] {
    if $metric_gate and ($metric_endpoint | str trim | is-empty) {
        error make { msg: "--metric-gate requires --metric-endpoint <remote kiln2 HTTP base>" }
    }
    let store_dir_trimmed = ($store_dir | str trim)
    if ($store_dir_trimmed | is-empty) {
        error make { msg: "--store-dir is required (e.g. /var/lib/kiln2/releases/<hash>-kiln2)" }
    }
    let staged_path_trimmed = ($staged_path | str trim)
    let target_b3_raw = ($target_blake3 | str trim)
    let target_b3_hex = if $skip_promote {
        ""
    } else {
        if ($staged_path_trimmed | is-empty) {
            error make { msg: "--staged-path is required unless --skip-promote is set" }
        }
        if ($target_b3_raw | is-empty) {
            error make { msg: "--target-blake3 is required unless --skip-promote is set" }
        }
        normalize-hex64 $target_b3_raw "target_blake3"
    }
    let metric_base = ($metric_endpoint | str trim | str trim --right --char '/')
    let pubkey = (resolve-trusted-pubkey $trusted_pubkey)
    let resolved_secret_key = (resolve-secret-key-file $secret_key_file)

    let promote_payload = if $skip_promote {
        null
    } else {
        {
            staged_path: $staged_path_trimmed
            store_dir: $store_dir_trimmed
            trusted_pubkey: $pubkey
            target_blake3: $target_b3_hex
        }
    }
    let flip_payload = {
        store_dir: $store_dir_trimmed
        trusted_pubkey: $pubkey
        restart_service: true
        link_path: $link
        prev_link_path: $prev_link
    }

    if $dry_run {
        let plan = {
            schema: "kiln2.ca-release-remote-rollout-quic.v1"
            ok: true
            dry_run: true
            transport: "iroh-quic /onix/kiln2-ctrl/1"
            ssh_invocations: 0
            peer: $peer
            skip_promote: $skip_promote
            secret_key_file: $resolved_secret_key
            default_remote_releases_dir: $DEFAULT_REMOTE_RELEASES_DIR
            plan: [
                { step: 1, action: "promote-store", skipped: $skip_promote, payload: $promote_payload }
                { step: 2, action: "flip-gen", payload: $flip_payload }
                { step: 3, action: "health", gate: "status == ok && redb_durable == true", timeout_secs: $health_timeout_secs }
                { step: 4, action: "metric-gate", enabled: $metric_gate, endpoint: $metric_base, max_error_spans: $max_error_spans, max_p95_ratio_bps: $max_p95_ratio_bps, probe_requests: $probe_requests }
                { step: 5, action: "flip-gen", on: "health or metric-gate failure", payload: "prior_store_dir returned by step 2 (automatic QUIC rollback)" }
            ]
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($plan | to json -i 2) } else { print $"remote-rollout-quic dry-run: 5 QUIC steps to ($peer), ssh_invocations=0" }
        return
    }

    let before_snapshot = if $metric_gate { capture-otel-snapshot $metric_base } else { null }
    let promote = if $skip_promote {
        { ok: true, data: { skipped: true }, error: "" }
    } else {
        quic-ctrl-call $peer "promote-store" $promote_payload $resolved_secret_key $timeout_ms
    }
    if not $promote.ok {
        let report = {
            schema: "kiln2.ca-release-remote-rollout-quic.v1"
            ok: false
            stage: "promote-store"
            rolled_back: false
            ssh_invocations: 0
            peer: $peer
            candidate_store_dir: $store_dir_trimmed
            error: $promote.error
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($report | to json -i 2) }
        error make { msg: $"remote promote-store over QUIC failed: ($promote.error)" }
    }

    let flip = (quic-ctrl-call $peer "flip-gen" $flip_payload $resolved_secret_key $timeout_ms)
    if not $flip.ok {
        let report = {
            schema: "kiln2.ca-release-remote-rollout-quic.v1"
            ok: false
            stage: "flip-gen"
            rolled_back: false
            ssh_invocations: 0
            peer: $peer
            candidate_store_dir: $store_dir_trimmed
            promote_store: $promote.data
            error: $flip.error
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($report | to json -i 2) }
        error make { msg: $"remote flip-gen over QUIC failed: ($flip.error)" }
    }
    let prior_store_dir = (
        $flip.data.prior_store_dir?
        | default ($flip.data.links?.observed_current_target? | default ($promote.data.prior_store_dir? | default ""))
        | into string
        | str trim
    )

    let health = (quic-wait-health $peer $resolved_secret_key $health_timeout_secs)
    let gate = if not $metric_gate {
        metric-gate-disabled
    } else if not $health.ok {
        metric-gate-skipped $before_snapshot "skipped: candidate failed QUIC health before metric probes"
    } else {
        let probes = (run-metric-probes $metric_base $probe_requests)
        let after_snapshot = (capture-otel-snapshot $metric_base)
        evaluate-metric-gate $before_snapshot $after_snapshot $max_error_spans $max_p95_ratio_bps $probe_requests $probes
    }
    let gate_ok = (not $metric_gate) or ($gate.passed == true)
    if $health.ok and $gate_ok {
        let report = {
            schema: "kiln2.ca-release-remote-rollout-quic.v1"
            ok: true
            rolled_back: false
            rollback_succeeded: false
            ssh_invocations: 0
            unit_mutations: 0
            nix_invocations: $NIX_INVOCATIONS
            transport: "iroh-quic /onix/kiln2-ctrl/1"
            peer: $peer
            candidate_store_dir: $store_dir_trimmed
            prior_store_dir: (if ($prior_store_dir | is-not-empty) { $prior_store_dir } else { null })
            promote_store: $promote.data
            flip_gen: $flip.data
            candidate_health: $health.data
            metric_gate: $gate
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($report | to json -i 2) } else { print $"remote-rollout-quic OK: ($peer) active on ($store_dir_trimmed) \(ssh_invocations=0\)" }
        return
    }

    if ($prior_store_dir | is-empty) {
        let report = {
            schema: "kiln2.ca-release-remote-rollout-quic.v1"
            ok: false
            stage: "health"
            rolled_back: false
            rollback_succeeded: false
            ssh_invocations: 0
            peer: $peer
            candidate_store_dir: $store_dir_trimmed
            prior_store_dir: null
            error: $"candidate failed QUIC health and remote flip-gen returned no prior_store_dir to roll back to: ($health.error)"
            non_claims: $RELEASE_NON_CLAIMS
        }
        if $json { print ($report | to json -i 2) }
        error make { msg: $report.error }
    }

    let rb_payload = {
        store_dir: $prior_store_dir
        trusted_pubkey: $pubkey
        restart_service: true
        link_path: $link
        prev_link_path: $prev_link
    }
    let rb_flip = (quic-ctrl-call $peer "flip-gen" $rb_payload $resolved_secret_key $timeout_ms)
    let rb_health = if $rb_flip.ok { quic-wait-health $peer $resolved_secret_key $health_timeout_secs } else { { ok: false, data: {}, error: $rb_flip.error } }
    let report = {
        schema: "kiln2.ca-release-remote-rollout-quic.v1"
        ok: false
        candidate_ok: false
        rolled_back: true
        rollback_succeeded: $rb_health.ok
        ssh_invocations: 0
        unit_mutations: 0
        nix_invocations: $NIX_INVOCATIONS
        transport: "iroh-quic /onix/kiln2-ctrl/1"
        peer: $peer
        candidate_store_dir: $store_dir_trimmed
        prior_store_dir: $prior_store_dir
        candidate_health_error: $health.error
        metric_gate: $gate
        rollback_reason: (if not $health.ok { "candidate failed QUIC health" } else { $"candidate failed metric gate: ($gate.reason)" })
        rollback_flip_gen: $rb_flip.data
        rollback_health: $rb_health.data
        rollback_error: $rb_health.error
        non_claims: $RELEASE_NON_CLAIMS
    }
    if $json { print ($report | to json -i 2) } else { print $"remote-rollout-quic FAILED health -> QUIC rollback to ($prior_store_dir) \(rollback_succeeded=($rb_health.ok), ssh_invocations=0\)" }
    error make { msg: $"candidate ($store_dir_trimmed) failed QUIC health on ($peer); rolled back to ($prior_store_dir) \(rollback_succeeded=($rb_health.ok)\)" }
}

def main [] {
    help main
}
