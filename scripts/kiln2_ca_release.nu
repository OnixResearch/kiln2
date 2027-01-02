#!/usr/bin/env nu
# Pure-Nushell Sealed composefs/fs-verity CA Release Closure,
# Zero-SSH QUIC FastCDC Delta Rollout & Atomic Symlink Generation Flip CLI for OnixResearch/kiln2.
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
#   nu scripts/kiln2_ca_release.nu metric-gate-probe [--endpoint http://127.0.0.1:8096] [--probe-requests 5] [--json]
#   nu scripts/kiln2_ca_release.nu remote-rollout-quic --peer <EP>@<ADDR> --staged-path /var/lib/kiln2/cas/<staged> --target-blake3 <64-hex> --store-dir /var/lib/kiln2/releases/<hash>-kiln2 [--skip-promote] [--trusted-pubkey <hex>] [--secret-key-file /etc/kiln2/iroh-raft.key] [--deploy-cap-json <json>] [--signing-key-file <path>] [--dry-run] [--json]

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
const REMOTE_ROLLOUT_SCHEMA = "kiln2.ca-release-remote-rollout-quic.v1"
const DEPLOY_CAP_ALLOWED_KEYS = ["version" "action" "store_dir" "target_blake3" "expires_at_ms" "issuer_pubkey_hex" "signature_hex"]

const RELEASE_NON_CLAIMS = [
    "sealing a composefs/fs-verity CA release manifest proves local closure integrity and CAS persistence but does not itself restart systemd services or prove multi-host cutover"
    "deploy-quic transmits zero tar|ssh or scp payload bytes and verifies remote BLAKE3 parity over Iroh QUIC FastCDC delta transfer, but does not mutate systemd unit files"
    "flip-gen --dry-run validates store-dir binary presence and optional Ed25519 provenance without mutating symlinks on disk"
    "the metric gate compares point-in-time OTel p95/error-span snapshots taken around a short synthetic probe burst; it detects gross regressions, not statistically significant performance changes, and AFTER spans reset on service restart"
    "remote-rollout-quic requires the remote kiln2 /onix/kiln2-ctrl/1 handler to implement promote-store, flip-gen and health actions and authorize this operator EndpointId; the client reports fail-closed errors when the remote build lacks them"
]

def resolve-repo-root []: nothing -> string {
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [(pwd), $script_repo]
    | where {|d| ($d | path join "Cargo.toml" | path exists) and ($d | path join "Cargo.lock" | path exists) }
    | get -o 0
    | default $script_repo
}

def find-bin [name: string, required: bool = true]: nothing -> string {
    let home = ($env.HOME? | default "" | str trim)
    let local_cand = if ($home | is-not-empty) { $home | path join ".local" "bin" $name } else { "" }
    if ($local_cand | is-not-empty) and ($local_cand | path exists) { return $local_cand }
    let hit = (which $name | get -o 0.path | default "")
    if $required and ($hit | is-empty) { error make { msg: $"($name) CLI not found in ~/.local/bin or PATH" } }
    $hit
}

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    ["0" "1" "2" "3" "4" "5" "6" "7" "8" "9" "a" "b" "c" "d" "e" "f"] | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        $lower | str contains $"($r4)($r4)($r4)($r4)"
    }
}

def normalize-hex [raw: string, width: int, label: string]: nothing -> string {
    let cleaned = ($raw | str trim | str replace -r '^b3:' '' | str lowercase)
    let pat = $"^[0-9a-f]{($width)}$"
    if (not ($cleaned =~ $pat)) or (has-placeholder-hex-run $cleaned) {
        error make { msg: $"invalid or placeholder ($width)-hex ($label): ($raw)" }
    }
    $cleaned
}

def normalize-hex64 [raw: string, label: string]: nothing -> string {
    normalize-hex $raw 64 $label
}

def blake3-file [file_path: string]: nothing -> string {
    if not ($file_path | path exists) { error make { msg: $"file does not exist: ($file_path)" } }
    let out = (^b3sum --no-names $file_path | complete)
    if $out.exit_code != 0 { error make { msg: $"b3sum failed for ($file_path): ($out.stderr | str trim)" } }
    normalize-hex64 ($out.stdout | str trim) $"BLAKE3 digest for ($file_path)"
}

def file-size-bytes [file_path: string]: nothing -> int {
    let meta = (ls -D $file_path | get -o 0)
    if $meta == null { error make { msg: $"failed to stat file: ($file_path)" } }
    $meta.size | into int
}

def discover-live-kiln2-artifacts []: nothing -> record {
    let svc = (^systemctl show -p ExecStart --value $DEFAULT_SERVICE_NAME | complete)
    let raw = if $svc.exit_code == 0 { $svc.stdout } else { "" }
    {
        bin: ($raw | parse -r 'path=(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
        cockpit_dir: ($raw | parse -r '--cockpit-web-dir\s+(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
        actor_wasm: ($raw | parse -r '--actor-wasm-path\s+(?P<p>[^ ;]+)' | get -o 0.p | default "" | str trim)
    }
}

def derive-store-dir [bin_path: string]: nothing -> string {
    let parent = ((try { $bin_path | path expand } catch { $bin_path }) | path dirname)
    if ($parent | path basename) == "bin" { $parent | path dirname } else { $parent }
}

def stage-directory-files [src_dir: string, dest_dir: string]: nothing -> list<record> {
    mkdir $dest_dir
    mut records = []
    for entry in (ls -a $src_dir | sort-by name) {
        let base = ($entry.name | path basename)
        let target = ($dest_dir | path join $base)
        if $entry.type == "dir" {
            $records = ($records | append (stage-directory-files $entry.name $target))
        } else if $entry.type == "file" {
            cp $entry.name $target
            let _ = (^chmod 0444 $target | complete)
            $records = ($records | append [{ name: $base, blake3: $"b3:(blake3-file $target)", bytes: (file-size-bytes $target) }])
        }
    }
    $records
}

def publish-manifest-to-kiln2-cas [payload_file: string, socket: string, endpoint: string]: nothing -> record {
    let expected_hex = (blake3-file $payload_file)
    let body_file = (^mktemp -t kiln2-ca-cas-body-XXXXXX | str trim)
    let use_uds = (($socket | str trim | is-not-empty) and ($socket | path exists))
    let via = if $use_uds { "uds" } else { "http" }
    let url = if $use_uds { "http://localhost/v1/cas/put" } else { $"($endpoint | str trim --right --char '/')/v1/cas/put" }

    let outcome = (try {
        mut args = ["-sS" "-X" "POST" "-o" $body_file "-w" "%{http_code}" "-H" "Content-Type: application/json" "--data-binary" $"@($payload_file)"]
        if $use_uds { $args = ($args | append ["--unix-socket" $socket]) }
        let out = (^curl ...($args | append [$url]) | complete)
        let status = if $out.exit_code == 0 { try { $out.stdout | str trim | into int } catch { 0 } } else { 0 }
        let body_text = (try { open --raw $body_file | decode utf-8 } catch { "" })
        if $out.exit_code != 0 or $status != 200 {
            { ok: false, via: $via, http_status: $status, hex: "", already_present: false, error: $"POST /v1/cas/put failed \(via=($via) exit=($out.exit_code) status=($status)\): ($out.stderr | str trim) ($body_text | str trim)" }
        } else {
            let parsed = (try { $body_text | from json } catch { {} })
            let got_hex = (normalize-hex64 ($parsed.hex? | default ($parsed.hash? | default "")) "kiln2 CAS put response hex")
            if $got_hex != $expected_hex {
                { ok: false, via: $via, http_status: $status, hex: $got_hex, already_present: false, error: $"kiln2 CAS put BLAKE3 mismatch: expected ($expected_hex), got ($got_hex)" }
            } else {
                { ok: true, via: $via, http_status: $status, hex: $got_hex, already_present: ($parsed.already_present? | default false), error: "" }
            }
        }
    } catch {|e|
        { ok: false, via: $via, http_status: 0, hex: "", already_present: false, error: ($e.msg? | default ($e | to text)) }
    })
    try { rm -f $body_file } catch { null }
    $outcome
}

def read-symlink-target [link_path: string]: nothing -> string {
    let out = (^readlink $link_path | complete)
    if $out.exit_code == 0 { $out.stdout | str trim } else { "" }
}

def atomic-swap-symlink [link_path: string, target: string, stamp: string, label: string] {
    let tmp = $"($link_path).tmp-($stamp)"
    let ln_out = (^ln -s $target $tmp | complete)
    if $ln_out.exit_code != 0 {
        error make { msg: $"failed to stage ($label) symlink ($tmp): ($ln_out.stderr | str trim)" }
    }
    let mv_out = (^mv -Tf $tmp $link_path | complete)
    if $mv_out.exit_code != 0 {
        try { rm -f $tmp } catch { null }
        error make { msg: $"failed to atomically flip ($label) symlink ($link_path): ($mv_out.stderr | str trim)" }
    }
}

def run-json-cmd [bin: string, args: list<string>, label: string]: nothing -> any {
    let out = (^$bin ...$args | complete)
    if $out.exit_code != 0 {
        error make { msg: $"($label) failed \(exit=($out.exit_code)\): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    try { $out.stdout | str trim | from json } catch {
        error make { msg: $"failed to parse ($label) JSON: ($out.stdout | str trim)" }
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
    let mantle_bin = (find-bin "mantle")
    let discovered = (discover-live-kiln2-artifacts)
    let resolved_bin = if ($bin | str trim | is-not-empty) { $bin | str trim } else { $discovered.bin }
    let resolved_cockpit = if ($cockpit_dir | str trim | is-not-empty) { $cockpit_dir | str trim } else { $discovered.cockpit_dir }
    let resolved_actor = if ($actor_wasm | str trim | is-not-empty) { $actor_wasm | str trim } else { $discovered.actor_wasm }

    for req in [
        { label: "kiln2 binary", flag: "--bin", path: $resolved_bin }
        { label: "cockpit web dir", flag: "--cockpit-dir", path: $resolved_cockpit }
        { label: "actor wasm", flag: "--actor-wasm", path: $resolved_actor }
    ] {
        if ($req.path | is-empty) or (not ($req.path | path exists)) {
            error make { msg: $"($req.label) not found \(pass ($req.flag) or ensure kiln2.service is loaded\): ($req.path)" }
        }
    }
    let lock_path = ($repo_root | path join "Cargo.lock")
    if not ($lock_path | path exists) { error make { msg: $"Cargo.lock not found at ($lock_path)" } }

    let store_dir = (derive-store-dir $resolved_bin)
    let tmp_root = (^mktemp -d /tmp/kiln2-ca-release-XXXXXX | str trim)
    let stage_dir = ($tmp_root | path join "closure")
    let tmp_manifest = ($tmp_root | path join "composefs-manifest.json")
    let tmp_sealed = ($tmp_root | path join "sealed-release-manifest.json")

    let outcome = (try {
        for sub in ["bin" "cockpit-web" "actor" "sbom"] { mkdir ($stage_dir | path join $sub) }
        let staged_bin = ($stage_dir | path join "bin" "kiln2")
        cp $resolved_bin $staged_bin
        let _ = (^chmod 0555 $staged_bin | complete)
        let cockpit_files = (stage-directory-files $resolved_cockpit ($stage_dir | path join "cockpit-web"))

        let staged_actor = ($stage_dir | path join "actor" "kiln_aspen_actors_guest.wasm")
        cp $resolved_actor $staged_actor
        let _ = (^chmod 0444 $staged_actor | complete)

        let staged_sbom = ($stage_dir | path join "sbom" "kiln2.cdx.json")
        let sbom_out = (^$mantle_bin sbom --format cyclonedx --lock $lock_path --name kiln2 --output $staged_sbom | complete)
        if $sbom_out.exit_code != 0 { error make { msg: $"mantle sbom failed: ($sbom_out.stderr | str trim)" } }
        let _ = (^chmod 0444 $staged_sbom | complete)
        let sbom_doc = (open --raw $staged_sbom | from json)

        let _ = (^chmod -R a-w $stage_dir | complete)
        let emit_out = (^$mantle_bin elf composefs-emit --cas-dir $cas_dir --out $tmp_manifest $stage_dir --json | complete)
        if $emit_out.exit_code != 0 or (not ($tmp_manifest | path exists)) {
            error make { msg: $"mantle elf composefs-emit failed \(exit=($emit_out.exit_code)\): ($emit_out.stderr | str trim) ($emit_out.stdout | str trim)" }
        }
        let composefs_manifest = (open --raw $tmp_manifest | from json)
        let verify_json = (run-json-cmd $mantle_bin ["elf" "composefs-verify" "--cas-dir" $cas_dir $tmp_manifest "--json"] "fail-closed mantle elf composefs-verify")
        if not ($verify_json.ok? | default ($verify_json.verified? | default false)) {
            error make { msg: $"fail-closed composefs-verify returned ok=false: ($verify_json | to json -r)" }
        }

        let pin_result = if $pin {
            let po = (^$mantle_bin store pin $store_dir --owner kiln2 --reason "kiln2-ca-release-live" --json | complete)
            {
                requested: true, ok: ($po.exit_code == 0), store_dir: $store_dir, owner: "kiln2", reason: "kiln2-ca-release-live"
                output: (try { $po.stdout | str trim | from json } catch { null })
                error: (if $po.exit_code == 0 { "" } else { $"($po.stderr | str trim) ($po.stdout | str trim)" | str trim })
            }
        } else {
            { requested: false, ok: false, store_dir: $store_dir, owner: "kiln2", reason: "kiln2-ca-release-live", output: null, error: "" }
        }

        let sealed_body = {
            schema: "kiln2.ca-release-manifest.v1", ok: true, package: "kiln2", store_dir: $store_dir
            cas_dir: $cas_dir, fsverity_verified: true, nix_invocations: $NIX_INVOCATIONS
            artifacts: {
                bin: { source_path: $resolved_bin, closure_path: "bin/kiln2", blake3: $"b3:(blake3-file $staged_bin)", bytes: (file-size-bytes $staged_bin) }
                actor_wasm: { source_path: $resolved_actor, closure_path: "actor/kiln_aspen_actors_guest.wasm", blake3: $"b3:(blake3-file $staged_actor)", bytes: (file-size-bytes $staged_actor) }
                cockpit_web: { source_dir: $resolved_cockpit, closure_dir: "cockpit-web", file_count: ($cockpit_files | length), files: $cockpit_files }
            }
            sbom: {
                format: ($sbom_doc.bomFormat? | default "CycloneDX"), spec_version: ($sbom_doc.specVersion? | default "1.5")
                closure_path: "sbom/kiln2.cdx.json", blake3: $"b3:(blake3-file $staged_sbom)", bytes: (file-size-bytes $staged_sbom)
                component_count: ($sbom_doc.components? | default [] | length)
            }
            composefs_manifest: $composefs_manifest, composefs_verification: $verify_json, pin: $pin_result, non_claims: $RELEASE_NON_CLAIMS
        }
        $sealed_body | to json -r | save -f $tmp_sealed
        let cas_pub = (publish-manifest-to-kiln2-cas $tmp_sealed $socket $endpoint)
        if not $cas_pub.ok { error make { msg: $cas_pub.error } }
        {
            ok: true, error: ""
            report: ($sealed_body | merge { release_manifest_cas_b3: $"b3:($cas_pub.hex)", release_manifest_cas_via: $cas_pub.via, release_manifest_cas_already_present: $cas_pub.already_present })
        }
    } catch {|e|
        { ok: false, error: ($e.msg? | default ($e | to text)), report: {} }
    })

    let _ = (^chmod -R u+w $tmp_root | complete)
    try { rm -rf $tmp_root } catch { null }
    if not $outcome.ok { error make { msg: $outcome.error } }
    if $json { print ($outcome.report | to json -i 2) } else {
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
    let delta_script = (resolve-repo-root | path join "scripts" "mantle_quic_delta.nu")
    if not ($delta_script | path exists) { error make { msg: $"missing required delta script at ($delta_script)" } }

    let resolved_bin = if ($bin | str trim | is-not-empty) { $bin | str trim } else { (discover-live-kiln2-artifacts).bin }
    if ($resolved_bin | is-empty) or (not ($resolved_bin | path exists)) {
        error make { msg: $"source binary does not exist \(pass --bin\): ($resolved_bin)" }
    }
    let resolved_dest = if ($dest | str trim | is-not-empty) {
        $dest | str trim
    } else if ($resolved_bin | str starts-with "/mantle/store/") {
        $"/var/lib/kiln2/cas/staging/(derive-store-dir $resolved_bin | path basename)/bin/kiln2"
    } else { $resolved_bin }
    let resolved_basis = ($basis | str trim)

    let pub_json = (run-json-cmd "nu" [$delta_script "publish" "--file" $resolved_bin "--cas-dir" $cas_dir "--json"] "mantle_quic_delta publish")
    let basis_info = if ($resolved_basis | is-not-empty) and ($resolved_basis | path exists) {
        let bj = (run-json-cmd "nu" [$delta_script "publish" "--file" $resolved_basis "--cas-dir" $cas_dir "--json"] "mantle_quic_delta publish basis")
        { published: true, blake3: $"b3:(normalize-hex64 ($bj.hex? | default ($bj.blake3? | default '')) 'basis publish BLAKE3')", sharded_cas_path: ($bj.sharded_cas_path? | default null) }
    } else { { published: false, blake3: null, sharded_cas_path: null } }

    mut deploy_args = [$delta_script "deploy-delta" "--file" $resolved_bin "--basis" $resolved_basis "--remote-host" $remote_host "--dest" $resolved_dest "--cas-dir" $cas_dir "--min-savings-bps" ($min_savings_bps | into string) "--executable" "--json"]
    if $fallback_ssh { $deploy_args = ($deploy_args | append ["--fallback-ssh"]) }
    let deploy_json = (run-json-cmd "nu" $deploy_args "mantle_quic_delta deploy-delta")

    let pub_hex = (normalize-hex64 ($pub_json.hex? | default ($pub_json.blake3? | default "")) "publish BLAKE3")
    let dep_hex = (normalize-hex64 ($deploy_json.hex? | default ($deploy_json.blake3? | default "")) "deploy BLAKE3")
    if $pub_hex != $dep_hex { error make { msg: $"fail-closed BLAKE3 mismatch between publish ($pub_hex) and deploy ($dep_hex)" } }

    let report = {
        schema: "kiln2.ca-release-deploy.v1", ok: true, transport: "iroh-quic-fastcdc-delta"
        ssh_payload_bytes: 0, zero_tar_ssh: true, zero_scp: true, nix_invocations: $NIX_INVOCATIONS
        remote_host: $remote_host, bin: $resolved_bin, basis: $resolved_basis
        basis_published: $basis_info.published, basis_blake3: $basis_info.blake3, basis_sharded_cas_path: $basis_info.sharded_cas_path
        dest: $resolved_dest, cas_dir: $cas_dir, verified_blake3: $"b3:($dep_hex)", hex: $dep_hex
        sharded_cas_path: ($pub_json.sharded_cas_path? | default null), flat_cas_path: ($pub_json.cas_path? | default null)
        savings: ($deploy_json.metrics? | default {}), deploy_result: $deploy_json, non_claims: $RELEASE_NON_CLAIMS
    }
    if $json { print ($report | to json -i 2) } else {
        print $"deployed ($report.verified_blake3) to ($remote_host):($resolved_dest) via ($report.transport) ssh_payload_bytes=0"
    }
}

# Verify store-dir binary (and optional Ed25519 provenance) and atomically rotate current-gen / prev-gen symlinks.
def "main flip-gen" [
    --store-dir: string
    --link: string = $DEFAULT_CURRENT_GEN_LINK
    --prev-link: string = $DEFAULT_PREV_GEN_LINK
    --trusted-pubkey: string = ""
    --dry-run
    --json
] {
    let target_dir = ($store_dir | str trim)
    if ($target_dir | is-empty) or (not ($target_dir | path exists)) { error make { msg: $"store-dir does not exist: ($target_dir)" } }
    let target_bin = ($target_dir | path join "bin" "kiln2")
    if (not ($target_bin | path exists)) or (($target_bin | path type) != "file") {
        error make { msg: $"required binary missing inside store-dir: ($target_bin)" }
    }
    let bin_b3 = (blake3-file $target_bin)
    let bin_bytes = (file-size-bytes $target_bin)

    let pubkey = ($trusted_pubkey | str trim)
    let prov = if ($pubkey | is-not-empty) {
        let mantle_bin = (find-bin "mantle")
        let po = (^$mantle_bin elf verify-provenance --trusted-pubkey $pubkey --json $target_bin | complete)
        if $po.exit_code != 0 {
            error make { msg: $"fail-closed mantle elf verify-provenance failed \(exit=($po.exit_code)\): ($po.stderr | str trim) ($po.stdout | str trim)" }
        }
        { checked: true, verified: true, detail: (try { $po.stdout | str trim | from json } catch { $po.stdout | str trim }) }
    } else { { checked: false, verified: null, detail: null } }

    let current_target = (read-symlink-target $link)
    let next_prev_target = if ($current_target | is-not-empty) and ($current_target != $target_dir) { $current_target } else { null }

    mut applied = false
    if not $dry_run {
        for p in [($link | path dirname) ($prev_link | path dirname)] { if not ($p | path exists) { mkdir $p } }
        let stamp = (date now | format date "%s%f")
        if $next_prev_target != null { atomic-swap-symlink $prev_link $next_prev_target $stamp "prev-gen" }
        atomic-swap-symlink $link $target_dir $stamp "current-gen"
        let verified_target = (read-symlink-target $link)
        if $verified_target != $target_dir {
            error make { msg: $"post-flip symlink verification mismatch: expected ($target_dir), got ($verified_target)" }
        }
        $applied = true
    }

    let report = {
        schema: "kiln2.ca-release-flip-gen.v1", ok: true, dry_run: $dry_run, applied: $applied
        method: "atomic-symlink-mv-Tf", unit_mutations: 0, nix_invocations: $NIX_INVOCATIONS
        store_dir: $target_dir, binary_path: $target_bin, binary_blake3: $"b3:($bin_b3)", binary_bytes: $bin_bytes
        provenance_checked: $prov.checked, provenance_verified: $prov.verified, provenance_detail: $prov.detail
        links: {
            current_link: $link, prev_link: $prev_link
            observed_current_target: (if ($current_target | is-not-empty) { $current_target } else { null })
            next_current_target: $target_dir, next_prev_target: $next_prev_target
        }
        non_claims: $RELEASE_NON_CLAIMS
    }
    if $json { print ($report | to json -i 2) } else {
        print $"flip-gen dry_run=($dry_run) applied=($applied): ($link) -> ($target_dir) \(prev=($next_prev_target | default 'none'), unit_mutations=0\)"
    }
}

def http-get-json [url: string, timeout_secs: int = 3]: nothing -> record {
    let out = (^curl -sS -m $timeout_secs -w "\n%{http_code}" $url | complete)
    if $out.exit_code != 0 { return { ok: false, http_status: 0, body: null, error: ($out.stderr | str trim) } }
    let lines = ($out.stdout | lines)
    let status = (try { $lines | last | str trim | into int } catch { 0 })
    let parsed = (try { $lines | drop 1 | str join "\n" | from json } catch { null })
    { ok: (($status == 200) and ($parsed != null)), http_status: $status, body: $parsed, error: (if $status == 200 { "" } else { $"HTTP ($status)" }) }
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
            let r = (http-get-json $health_url 1)
            $last_http = $r.http_status
            $last_body = (if $r.body != null { $r.body | to json -r } else { $r.error })
            if $r.ok and (($r.body.status? | default "ok") == "ok") and (($r.body.redb_durable? | default true) == true) {
                return { ok: true, http_status: $last_http, service_active: $last_active, body: $last_body }
            }
        }
        sleep 200ms
    }
    { ok: false, http_status: $last_http, service_active: $last_active, body: $last_body }
}

def base-url-from-health [health_url: string]: nothing -> string {
    $health_url | str trim | str replace -r '/v1/health/?$' '' | str trim --right --char '/'
}

def capture-otel-snapshot [base_url: string]: nothing -> record {
    let r = (http-get-json $"($base_url)/v1/otel/spans")
    if not $r.ok {
        return { available: false, has_error_span_count: false, error_span_count: 0, top_p95_us: 0, top_stage: null, error: $r.error }
    }
    let b = $r.body
    {
        available: true, has_error_span_count: ($b.error_span_count? != null)
        error_span_count: ($b.error_span_count? | default 0 | into int)
        top_p95_us: ($b.bottleneck_summary?.top_p95_us? | default 0 | into int)
        top_stage: ($b.bottleneck_summary?.top_stage? | default null), error: ""
    }
}

def run-metric-probes [base_url: string, probe_requests: int]: nothing -> record {
    mut sent = 0
    mut failed = 0
    for _ in 0..<$probe_requests {
        for route in ["/v1/health" "/v1/claims"] {
            $sent = $sent + 1
            if not (http-get-json $"($base_url)($route)").ok { $failed = $failed + 1 }
        }
    }
    { sent: $sent, failed: $failed }
}

def resolve-trusted-pubkey [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    let raw = if ($trimmed | is-not-empty) {
        $trimmed
    } else if ($DEFAULT_TRUSTED_PUBKEYS_FILE | path exists) {
        (try { open --raw $DEFAULT_TRUSTED_PUBKEYS_FILE | from json } catch { {} }).ed25519_public_keys? | default [] | get -o 0 | default "" | into string | str trim
    } else { "" }
    if ($raw | is-empty) {
        error make { msg: $"trusted_pubkey is required: pass --trusted-pubkey or populate ($DEFAULT_TRUSTED_PUBKEYS_FILE)" }
    }
    normalize-hex64 $raw "trusted_pubkey"
}

def resolve-secret-key-file [explicit: string]: nothing -> string {
    let trimmed = ($explicit | str trim)
    if ($trimmed | is-not-empty) { $trimmed } else if ($DEFAULT_IROH_SECRET_KEY_FILE | path exists) { $DEFAULT_IROH_SECRET_KEY_FILE } else { "" }
}

def eval-canary-gate-rust [before_p95_us: int, after_p95_us: int, after_error_spans: int, max_error_spans: int, max_p95_ratio_bps: int]: nothing -> record {
    let kiln2_bin = (find-bin "kiln2" false)
    if ($kiln2_bin | is-empty) { return { used_rust: false } }
    let res = (try {
        ^$kiln2_bin autonomous-fsm canary-gate --before-samples 1 --before-p95 ($before_p95_us | into string) --after-samples 1 --after-p95 ($after_p95_us | into string) --after-errors ($after_error_spans | into string) --min-samples 1 --max-errors ($max_error_spans | into string) --max-ratio-bps ($max_p95_ratio_bps | into string) | complete
    } catch { { exit_code: 127, stdout: "", stderr: "" } })
    let parsed = (try { $res.stdout | str trim | from json } catch { null })
    let verdict = ($parsed.verdict? | default "" | into string)
    if ($parsed == null) or ($parsed.passed? == null) or (not ($verdict in ["promote_leader" "rollback_metric_regression"])) {
        return { used_rust: false }
    }
    { used_rust: true, passed: ($parsed.passed | into bool), verdict: $verdict, reason: ($parsed.reason? | default "" | into string) }
}

def evaluate-metric-gate [before: record, after: record, max_error_spans: int, max_p95_ratio_bps: int, probe_requests: int, probes: record]: nothing -> record {
    mut reasons = []
    mut evaluator = "nu:fallback"
    if not $after.available {
        $reasons = ($reasons | append $"AFTER /v1/otel/spans unavailable: ($after.error)")
    } else if not $after.has_error_span_count {
        $reasons = ($reasons | append "AFTER /v1/otel/spans lacks error_span_count (candidate predates the otel bottleneck summary); failing closed")
    } else {
        let rust = (eval-canary-gate-rust $before.top_p95_us $after.top_p95_us $after.error_span_count $max_error_spans $max_p95_ratio_bps)
        if $rust.used_rust {
            $evaluator = "rust:kiln2-autonomous-fsm"
            if not $rust.passed {
                $reasons = ($reasons | append (if ($rust.reason | is-not-empty) { $rust.reason } else { $"canary-gate verdict: ($rust.verdict)" }))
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
    let passed = ($reasons | is-empty)
    {
        schema: $METRIC_GATE_SCHEMA, enabled: true, passed: $passed, evaluator: $evaluator
        before_p95_us: $before.top_p95_us, after_p95_us: $after.top_p95_us
        before_top_stage: $before.top_stage, after_top_stage: $after.top_stage
        before_available: $before.available, before_error_span_count: $before.error_span_count
        after_error_span_count: $after.error_span_count
        p95_ratio_bps: (if $before.top_p95_us > 0 { ($after.top_p95_us * 10000) // $before.top_p95_us } else { null })
        ratio_check_skipped: ($before.top_p95_us == 0)
        max_error_spans: $max_error_spans, max_p95_ratio_bps: $max_p95_ratio_bps
        probe_requests: $probe_requests, probes_sent: $probes.sent, probes_failed: $probes.failed
        reason: (if $passed { "all metric thresholds satisfied" } else { $reasons | str join "; " })
    }
}

def eval-rollout-gate [enabled: bool, health_ok: bool, before: any, base_url: string, max_err: int, max_ratio: int, probe_reqs: int, skip_msg: string]: nothing -> record {
    if not $enabled {
        { schema: $METRIC_GATE_SCHEMA, enabled: false, passed: null, before_p95_us: null, after_p95_us: null, after_error_span_count: null, reason: "metric gate not enabled (pass --metric-gate)" }
    } else if not $health_ok {
        { schema: $METRIC_GATE_SCHEMA, enabled: true, passed: false, before_p95_us: $before.top_p95_us, after_p95_us: null, after_error_span_count: null, reason: $skip_msg }
    } else {
        let probes = (run-metric-probes $base_url $probe_reqs)
        evaluate-metric-gate $before (capture-otel-snapshot $base_url) $max_err $max_ratio $probe_reqs $probes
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

# Read-only metric gate probe against a live endpoint: BEFORE snapshot, live probes, AFTER snapshot, verdict.
def "main metric-gate-probe" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS
    --probe-requests: int = $DEFAULT_PROBE_REQUESTS
    --json
] {
    let base = ($endpoint | str trim --right --char '/')
    let before = (capture-otel-snapshot $base)
    let probes = (run-metric-probes $base $probe_requests)
    let verdict = (evaluate-metric-gate $before (capture-otel-snapshot $base) $max_error_spans $max_p95_ratio_bps $probe_requests $probes)
    let report = ($verdict | merge { mutated: false, unit_mutations: 0, endpoint: $base, non_claims: $RELEASE_NON_CLAIMS })
    if $json { print ($report | to json -i 2) } else { print $"metric gate passed=($verdict.passed): ($verdict.reason)" }
    if not $verdict.passed { exit 1 }
}

def flip-and-restart-local [self_script: string, store_dir: string, link: string, prev_link: string, pubkey: string, service: string, health_url: string, timeout_secs: int, label: string]: nothing -> record {
    mut args = [$self_script "flip-gen" "--store-dir" $store_dir "--link" $link "--prev-link" $prev_link "--json"]
    if ($pubkey | is-not-empty) { $args = ($args | append ["--trusted-pubkey" $pubkey]) }
    let flip_json = (run-json-cmd "nu" $args $"($label) flip-gen")
    let restart = (^systemctl restart $service | complete)
    let health = if $restart.exit_code == 0 {
        wait-health-ok $health_url $service $timeout_secs
    } else { { ok: false, http_status: 0, service_active: "failed", body: ($restart.stderr | str trim) } }
    { flip_gen: $flip_json, health: $health }
}

# Atomically flip current-gen to a candidate store-dir, restart the systemd unit, verify health,
# and automatically roll back to prev-gen (with zero unit mutations) if health or --metric-gate fails.
def "main rollout-with-rollback" [
    --store-dir: string
    --service: string = $DEFAULT_SERVICE_NAME
    --health-url: string = "http://127.0.0.1:8096/v1/health"
    --link: string = $DEFAULT_CURRENT_GEN_LINK
    --prev-link: string = $DEFAULT_PREV_GEN_LINK
    --trusted-pubkey: string = ""
    --health-timeout-secs: int = 8
    --metric-gate
    --max-error-spans: int = $DEFAULT_MAX_ERROR_SPANS
    --max-p95-ratio-bps: int = $DEFAULT_MAX_P95_RATIO_BPS
    --probe-requests: int = $DEFAULT_PROBE_REQUESTS
    --allow-rollback-exit-zero
    --json
] {
    let prior_target = (read-symlink-target $link)
    let self_script = ($env.CURRENT_FILE | path expand)
    let pubkey_trimmed = ($trusted_pubkey | str trim)
    let base_url = (base-url-from-health $health_url)
    let before_snapshot = if $metric_gate { capture-otel-snapshot $base_url } else { null }

    let cand = (flip-and-restart-local $self_script $store_dir $link $prev_link $pubkey_trimmed $service $health_url $health_timeout_secs "candidate")
    let gate = (eval-rollout-gate $metric_gate $cand.health.ok $before_snapshot $base_url $max_error_spans $max_p95_ratio_bps $probe_requests "skipped: candidate failed semantic health before metric probes")
    let common = {
        schema: "kiln2.ca-release-rollout.v1", unit_mutations: 0, nix_invocations: $NIX_INVOCATIONS
        service: $service, health_url: $health_url, candidate_store_dir: $store_dir
        candidate_health: $cand.health, metric_gate: $gate, non_claims: $RELEASE_NON_CLAIMS
    }

    if $cand.health.ok and ((not $metric_gate) or ($gate.passed == true)) {
        let report = ($common | merge {
            ok: true, candidate_ok: true, rolled_back: false, rollback_succeeded: false
            prior_store_dir: (if ($prior_target | is-not-empty) { $prior_target } else { null })
            active_store_dir: (read-symlink-target $link), flip_gen: $cand.flip_gen
        })
        if $json { print ($report | to json -i 2) } else { print $"rollout OK: ($service) active on ($store_dir) \(unit_mutations=0, metric_gate=($gate.enabled)\)" }
        return
    }

    let failure_reason = if not $cand.health.ok { "candidate failed semantic health" } else { $"candidate failed metric gate: ($gate.reason)" }
    let rollback_target = (read-symlink-target $prev_link)
    if ($rollback_target | is-empty) or (not ($rollback_target | path exists)) {
        error make { msg: $"($failure_reason) and no valid prev-gen symlink target exists at ($prev_link)" }
    }
    let rb = (flip-and-restart-local $self_script $rollback_target $link $prev_link $pubkey_trimmed $service $health_url $health_timeout_secs "automatic rollback")
    let report = ($common | merge {
        ok: false, candidate_ok: false, rolled_back: true, rollback_succeeded: $rb.health.ok
        rollback_provenance_checked: ($pubkey_trimmed | is-not-empty), rollback_reason: $failure_reason
        prior_store_dir: $rollback_target, active_store_dir: (read-symlink-target $link), rollback_health: $rb.health
    })
    if $json { print ($report | to json -i 2) } else {
        print $"rollout FAILED candidate ($store_dir) \(($failure_reason)\) -> auto-rolled back to ($rollback_target) \(rollback_succeeded=($rb.health.ok), unit_mutations=0\)"
    }
    if not $rb.health.ok { error make { msg: $"automatic rollback to ($rollback_target) failed health check: ($rb.health | to json -r)" } }
    if not $allow_rollback_exit_zero { error make { msg: $"candidate ($store_dir) rolled back to ($rollback_target): ($failure_reason)" } }
}

# One `kiln2 iroh-rpc` call over /onix/kiln2-ctrl/1; never shells out to ssh.
def quic-ctrl-call [peer: string, action: string, payload: record, secret_key_file: string, timeout_ms: int]: nothing -> record {
    let kiln2_bin = (find-bin "kiln2" false)
    if ($kiln2_bin | is-empty) { return { ok: false, data: {}, error: "kiln2 binary not found for iroh-rpc" } }
    mut args = ["iroh-rpc" "--peer" $peer "--action" $action "--timeout-ms" ($timeout_ms | into string)]
    if ($payload | columns | is-not-empty) { $args = ($args | append ["--payload-json" ($payload | to json -r)]) }
    if ($secret_key_file | is-not-empty) { $args = ($args | append ["--secret-key-file" $secret_key_file]) }
    let out = (^$kiln2_bin ...$args | complete)
    if $out.exit_code != 0 {
        return { ok: false, data: {}, error: $"kiln2 iroh-rpc ($action) failed \(exit=($out.exit_code)\): ($out.stderr | str trim) ($out.stdout | str trim)" }
    }
    let parsed = (try { $out.stdout | str trim | from json } catch { null })
    if $parsed == null { return { ok: false, data: {}, error: $"invalid JSON from kiln2 iroh-rpc ($action)" } }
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

# Validate one DeployCapabilityToken object against the strict #[serde(deny_unknown_fields)] wire contract.
def validate-deploy-cap [raw: any, expected_action: string, expected_store_dir: string, expected_b3: string]: nothing -> record {
    if not (($raw | describe) | str starts-with "record") {
        error make { msg: $"deploy_cap for ($expected_action) must be a JSON object" }
    }
    let cols = ($raw | columns)
    let unknown = ($cols | where {|k| not ($k in $DEPLOY_CAP_ALLOWED_KEYS) })
    if ($unknown | is-not-empty) {
        error make { msg: $"deploy_cap for ($expected_action) contains unknown fields \(forbidden by deny_unknown_fields\): ($unknown | str join ', ')" }
    }
    for req in ["version" "action" "store_dir" "expires_at_ms" "issuer_pubkey_hex" "signature_hex"] {
        if not ($req in $cols) { error make { msg: $"deploy_cap for ($expected_action) missing required field: ($req)" } }
    }
    let act = ($raw.action | into string | str trim)
    if $act != $expected_action {
        error make { msg: $"deploy_cap action mismatch: expected ($expected_action), got ($act)" }
    }
    let sdir = ($raw.store_dir | into string | str trim)
    if ($expected_store_dir | is-not-empty) and ($sdir != $expected_store_dir) {
        error make { msg: $"deploy_cap store_dir mismatch for ($expected_action): expected ($expected_store_dir), got ($sdir)" }
    }
    let _ = (normalize-hex ($raw.issuer_pubkey_hex | into string) 64 "deploy_cap.issuer_pubkey_hex")
    let _ = (normalize-hex ($raw.signature_hex | into string) 128 "deploy_cap.signature_hex")
    let cap_b3 = ($raw.target_blake3? | default "" | into string | str trim)
    if ($expected_action == "promote-store") and ($expected_b3 | is-not-empty) {
        let norm_b3 = (normalize-hex64 $cap_b3 "deploy_cap.target_blake3")
        if $norm_b3 != $expected_b3 {
            error make { msg: $"deploy_cap target_blake3 mismatch: expected ($expected_b3), got ($norm_b3)" }
        }
    }
    $raw
}

# Resolve optional deploy_cap tokens from --deploy-cap-json or --signing-key-file auto-mint hook.
# Returns { source, promote_store: any, flip_gen: any, rollback_flip_gen: any } — null entries are omitted on wire.
def resolve-deploy-caps [cap_json: string, signing_key_file: string, store_dir: string, target_b3: string, skip_promote: bool]: nothing -> record {
    let raw_cap = ($cap_json | str trim)
    if ($raw_cap | is-not-empty) {
        let parsed = (try { $raw_cap | from json } catch {|e|
            error make { msg: $"invalid --deploy-cap-json: ($e.msg? | default 'parse error')" }
        })
        if not (($parsed | describe) | str starts-with "record") {
            error make { msg: "--deploy-cap-json must decode to a JSON object" }
        }
        let cols = ($parsed | columns)
        mut promote_cap: any = null
        mut flip_cap: any = null
        mut rb_cap: any = null
        if ("action" in $cols) {
            let act = ($parsed.action | into string | str trim)
            if $act == "promote-store" {
                $promote_cap = (validate-deploy-cap $parsed "promote-store" $store_dir $target_b3)
            } else if $act == "flip-gen" {
                $flip_cap = (validate-deploy-cap $parsed "flip-gen" $store_dir "")
            } else {
                error make { msg: $"--deploy-cap-json action must be 'promote-store' or 'flip-gen', got: ($act)" }
            }
        } else {
            let p_raw = ($parsed.promote_store? | default ($parsed | get -o "promote-store"))
            let f_raw = ($parsed.flip_gen? | default ($parsed | get -o "flip-gen"))
            let r_raw = ($parsed.rollback_flip_gen? | default ($parsed | get -o "rollback-flip-gen"))
            if ($p_raw == null) and ($f_raw == null) and ($r_raw == null) {
                error make { msg: "--deploy-cap-json must be a DeployCapabilityToken or { promote_store?, flip_gen?, rollback_flip_gen? }" }
            }
            if ($p_raw != null) and (not $skip_promote) { $promote_cap = (validate-deploy-cap $p_raw "promote-store" $store_dir $target_b3) }
            if $f_raw != null { $flip_cap = (validate-deploy-cap $f_raw "flip-gen" $store_dir "") }
            if $r_raw != null { $rb_cap = (validate-deploy-cap $r_raw "flip-gen" "" "") }
        }
        return { source: "deploy_cap_json", promote_store: $promote_cap, flip_gen: $flip_cap, rollback_flip_gen: $rb_cap }
    }

    let sk = ($signing_key_file | str trim)
    if ($sk | is-empty) {
        return { source: "none", promote_store: null, flip_gen: null, rollback_flip_gen: null }
    }
    if not ($sk | path exists) {
        error make { msg: $"--signing-key-file does not exist: ($sk)" }
    }
    let kiln2_bin = (find-bin "kiln2" false)
    let has_mint = if ($kiln2_bin | is-not-empty) { (^$kiln2_bin deploy-cap-mint --help | complete).exit_code == 0 } else { false }
    if not $has_mint {
        if ($env.KILN2_REQUIRE_DEPLOY_CAP? | default "") == "1" {
            error make { msg: "KILN2_REQUIRE_DEPLOY_CAP=1 but installed kiln2 binary lacks deploy-cap-mint; pass --deploy-cap-json" }
        }
        return { source: "signing_key_file_cli_unavailable", promote_store: null, flip_gen: null, rollback_flip_gen: null }
    }
    let p_cap = if $skip_promote { null } else {
        validate-deploy-cap (run-json-cmd $kiln2_bin ["deploy-cap-mint" "--signing-key-file" $sk "--action" "promote-store" "--store-dir" $store_dir "--target-blake3" $target_b3] "kiln2 deploy-cap-mint promote-store") "promote-store" $store_dir $target_b3
    }
    let f_cap = (validate-deploy-cap (run-json-cmd $kiln2_bin ["deploy-cap-mint" "--signing-key-file" $sk "--action" "flip-gen" "--store-dir" $store_dir] "kiln2 deploy-cap-mint flip-gen") "flip-gen" $store_dir "")
    { source: "signing_key_file_auto_mint", promote_store: $p_cap, flip_gen: $f_cap, rollback_flip_gen: null }
}

def emit-quic-fail [json: bool, peer: string, store_dir: string, stage: string, err: string, extra: record = {}] {
    let report = ({
        schema: $REMOTE_ROLLOUT_SCHEMA, ok: false, stage: $stage, rolled_back: false, ssh_invocations: 0
        peer: $peer, candidate_store_dir: $store_dir, error: $err, non_claims: $RELEASE_NON_CLAIMS
    } | merge $extra)
    if $json { print ($report | to json -i 2) }
    error make { msg: $err }
}

# Zero-SSH remote rollout over Iroh QUIC `/onix/kiln2-ctrl/1`: promote-store -> flip-gen -> QUIC health,
# with automatic QUIC rollback to prior_store_dir when post-flip health or metric-gate fails.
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
    --deploy-cap-json: string = ""                       # Optional DeployCapabilityToken JSON (single token or { promote_store, flip_gen })
    --signing-key-file: string = ""                      # Optional Ed25519 signing key file auto-mint hook for deploy_cap
    --health-timeout-secs: int = 15
    --timeout-ms: int = 30000
    --metric-gate                                        # Gate the QUIC flip on BEFORE/AFTER GET /v1/otel/spans of --metric-endpoint
    --metric-endpoint: string = ""                       # Remote kiln2 HTTP base (read-only GETs, no SSH)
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
    if ($store_dir_trimmed | is-empty) { error make { msg: "--store-dir is required (e.g. /var/lib/kiln2/releases/<hash>-kiln2)" } }
    let staged_path_trimmed = ($staged_path | str trim)
    let target_b3_raw = ($target_blake3 | str trim)
    let target_b3_hex = if $skip_promote { "" } else {
        if ($staged_path_trimmed | is-empty) { error make { msg: "--staged-path is required unless --skip-promote is set" } }
        if ($target_b3_raw | is-empty) { error make { msg: "--target-blake3 is required unless --skip-promote is set" } }
        normalize-hex64 $target_b3_raw "target_blake3"
    }
    let metric_base = ($metric_endpoint | str trim | str trim --right --char '/')
    let pubkey = (resolve-trusted-pubkey $trusted_pubkey)
    let resolved_secret_key = (resolve-secret-key-file $secret_key_file)
    let caps = (resolve-deploy-caps $deploy_cap_json $signing_key_file $store_dir_trimmed $target_b3_hex $skip_promote)

    let promote_payload = if $skip_promote { null } else {
        let base_p = { staged_path: $staged_path_trimmed, store_dir: $store_dir_trimmed, trusted_pubkey: $pubkey, target_blake3: $target_b3_hex }
        if $caps.promote_store != null { $base_p | upsert deploy_cap $caps.promote_store } else { $base_p }
    }
    let flip_base = { store_dir: $store_dir_trimmed, trusted_pubkey: $pubkey, restart_service: true, link_path: $link, prev_link_path: $prev_link }
    let flip_payload = if $caps.flip_gen != null { $flip_base | upsert deploy_cap $caps.flip_gen } else { $flip_base }
    let cap_meta = { source: $caps.source, promote_store: ($caps.promote_store != null), flip_gen: ($caps.flip_gen != null), rollback_flip_gen: ($caps.rollback_flip_gen != null) }

    if $dry_run {
        let plan = {
            schema: $REMOTE_ROLLOUT_SCHEMA, ok: true, dry_run: true, transport: "iroh-quic /onix/kiln2-ctrl/1"
            ssh_invocations: 0, peer: $peer, skip_promote: $skip_promote, secret_key_file: $resolved_secret_key
            default_remote_releases_dir: $DEFAULT_REMOTE_RELEASES_DIR, deploy_cap: $cap_meta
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
    let promote = if $skip_promote { { ok: true, data: { skipped: true }, error: "" } } else {
        quic-ctrl-call $peer "promote-store" $promote_payload $resolved_secret_key $timeout_ms
    }
    if not $promote.ok { emit-quic-fail $json $peer $store_dir_trimmed "promote-store" $"remote promote-store over QUIC failed: ($promote.error)" }

    let flip = (quic-ctrl-call $peer "flip-gen" $flip_payload $resolved_secret_key $timeout_ms)
    if not $flip.ok { emit-quic-fail $json $peer $store_dir_trimmed "flip-gen" $"remote flip-gen over QUIC failed: ($flip.error)" { promote_store: $promote.data } }

    let prior_store_dir = ($flip.data.prior_store_dir? | default ($flip.data.links?.observed_current_target? | default ($promote.data.prior_store_dir? | default "")) | into string | str trim)
    let health = (quic-wait-health $peer $resolved_secret_key $health_timeout_secs)
    let gate = (eval-rollout-gate $metric_gate $health.ok $before_snapshot $metric_base $max_error_spans $max_p95_ratio_bps $probe_requests "skipped: candidate failed QUIC health before metric probes")
    let common = {
        schema: $REMOTE_ROLLOUT_SCHEMA, ssh_invocations: 0, unit_mutations: 0, nix_invocations: $NIX_INVOCATIONS
        transport: "iroh-quic /onix/kiln2-ctrl/1", peer: $peer, candidate_store_dir: $store_dir_trimmed
        deploy_cap: $cap_meta, metric_gate: $gate, non_claims: $RELEASE_NON_CLAIMS
    }

    if $health.ok and ((not $metric_gate) or ($gate.passed == true)) {
        let report = ($common | merge {
            ok: true, rolled_back: false, rollback_succeeded: false
            prior_store_dir: (if ($prior_store_dir | is-not-empty) { $prior_store_dir } else { null })
            promote_store: $promote.data, flip_gen: $flip.data, candidate_health: $health.data
        })
        if $json { print ($report | to json -i 2) } else { print $"remote-rollout-quic OK: ($peer) active on ($store_dir_trimmed) \(ssh_invocations=0\)" }
        return
    }
    if ($prior_store_dir | is-empty) {
        emit-quic-fail $json $peer $store_dir_trimmed "health" $"candidate failed QUIC health and remote flip-gen returned no prior_store_dir to roll back to: ($health.error)" { rollback_succeeded: false, prior_store_dir: null }
    }

    let rb_base = { store_dir: $prior_store_dir, trusted_pubkey: $pubkey, restart_service: true, link_path: $link, prev_link_path: $prev_link }
    let rb_payload = if $caps.rollback_flip_gen != null { $rb_base | upsert deploy_cap $caps.rollback_flip_gen } else { $rb_base }
    let rb_flip = (quic-ctrl-call $peer "flip-gen" $rb_payload $resolved_secret_key $timeout_ms)
    let rb_health = if $rb_flip.ok { quic-wait-health $peer $resolved_secret_key $health_timeout_secs } else { { ok: false, data: {}, error: $rb_flip.error } }
    let report = ($common | merge {
        ok: false, candidate_ok: false, rolled_back: true, rollback_succeeded: $rb_health.ok
        prior_store_dir: $prior_store_dir, candidate_health_error: $health.error
        rollback_reason: (if not $health.ok { "candidate failed QUIC health" } else { $"candidate failed metric gate: ($gate.reason)" })
        rollback_flip_gen: $rb_flip.data, rollback_health: $rb_health.data, rollback_error: $rb_health.error
    })
    if $json { print ($report | to json -i 2) } else {
        print $"remote-rollout-quic FAILED health -> QUIC rollback to ($prior_store_dir) \(rollback_succeeded=($rb_health.ok), ssh_invocations=0\)"
    }
    error make { msg: $"candidate ($store_dir_trimmed) failed QUIC health on ($peer); rolled back to ($prior_store_dir) \(rollback_succeeded=($rb_health.ok)\)" }
}

def main [] { help main }
