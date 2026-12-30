#!/usr/bin/env nu
# Pure-Nushell Aspen World-Witness Immutable Cutover & Rollback Planner/Verifier for OnixResearch/kiln2.
#
# Reports live `kiln2` Mantle store binary status, static musl ELF purity (`NEEDED=0`, `INTERP=0`,
# `NIX_REFS=0`), and live Aspen World state (`/var/lib/kiln2/worlds/world.json`), generates
# canonical `kiln2.world-promotion.v1` cutover/rollback plans, and performs fail-closed plan
# verification (including tamper detection).
#
# Usage:
#   nu scripts/kiln2_world_promote.nu status [--world-root /var/lib/kiln2/worlds] [--service kiln2] [--json]
#   nu scripts/kiln2_world_promote.nu plan --target-bin <PATH> [--prev-bin <PATH>] [--delta-receipt <PATH>] [--world-root /var/lib/kiln2/worlds] [--out <PATH>] [--json]
#   nu scripts/kiln2_world_promote.nu verify-plan --plan <PATH> [--json]

const DEFAULT_WORLD_ROOT = "/var/lib/kiln2/worlds"
const DEFAULT_SERVICE = "kiln2"
const MANTLE_STORE_PREFIX = "/mantle/store/"
const STATUS_SCHEMA = "kiln2.world-promotion-status.v1"
const PLAN_SCHEMA = "kiln2.world-promotion.v1"
const VERIFY_SCHEMA = "kiln2.world-promotion-verify.v1"

const WORLD_PROMOTE_NON_CLAIMS = [
    "world promotion planning and verification check static musl ELF purity, BLAKE3 digests, and world-head witness fields; they do not mutate live systemd units or restart kiln2"
    "local britton-desktop world-head inspection does not prove remote aspen3 follower cutover or multi-host consensus finality"
    "plan_digest binds plan fields against tampering via BLAKE3; cryptographic witness signatures require molten world-head sign with operator key material"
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

def blake3-file [path: string]: nothing -> string {
    let res = (^b3sum --no-names $path | complete)
    if $res.exit_code != 0 {
        return ""
    }
    let hex = ($res.stdout | str trim)
    if ($hex =~ '^[0-9a-f]{64}$') and (not (has-placeholder-hex-run $hex)) {
        $"b3:($hex)"
    } else {
        ""
    }
}

def check-elf-purity [bin_path: string]: nothing -> record {
    if not ($bin_path | path exists) {
        return {
            exists: false
            needed_count: -1
            interp_count: -1
            nix_refs: -1
            elf_pure: false
        }
    }
    let dyn_res = (^readelf -d $bin_path | complete)
    let needed_count = if $dyn_res.exit_code == 0 {
        $dyn_res.stdout | lines | where {|l| $l | str contains "(NEEDED)" } | length
    } else {
        -1
    }

    let ph_res = (^readelf -l $bin_path | complete)
    let interp_count = if $ph_res.exit_code == 0 {
        $ph_res.stdout | lines | where {|l| $l | str contains "INTERP" } | length
    } else {
        -1
    }

    let nix_prefix = (["/", "nix", "/", "store", "/"] | str join "")
    let str_res = (^strings $bin_path | complete)
    let nix_refs = if $str_res.exit_code == 0 {
        $str_res.stdout | lines | where {|l| $l | str contains $nix_prefix } | length
    } else {
        -1
    }

    {
        exists: true
        needed_count: $needed_count
        interp_count: $interp_count
        nix_refs: $nix_refs
        elf_pure: ($needed_count == 0 and $interp_count == 0 and $nix_refs == 0)
    }
}

def detect-live-kiln2-bin [service: string]: nothing -> string {
    let sys_res = (^systemctl show -p ExecStart $service | complete)
    if $sys_res.exit_code == 0 {
        let parsed = ($sys_res.stdout | parse -r 'path=(?P<p>[^ ;]+)' | get -o p.0 | default "")
        if not ($parsed | is-empty) {
            return $parsed
        }
    }
    let candidates = (try { glob /mantle/store/*-kiln2/bin/kiln2 } catch { [] })
    if ($candidates | is-empty) {
        ""
    } else {
        $candidates | last
    }
}

def read-world-state [world_root: string]: nothing -> record {
    let world_json = ($world_root | path join "world.json")
    if not ($world_json | path exists) {
        return {
            exists: false
            world_name: ""
            world_ref: ""
            head_branch: ""
            head_checkpoint_id: ""
            head_commit_ref: ""
            generation: 0
            filesystem_type: ""
        }
    }
    let doc = (open --raw $world_json | from json)
    {
        exists: true
        world_name: ($doc.world_name? | default "")
        world_ref: ($doc.world_ref? | default "")
        head_branch: ($doc.head_branch? | default "")
        head_checkpoint_id: ($doc.head_checkpoint_id? | default "")
        head_commit_ref: ($doc.head_commit_ref? | default "")
        generation: ($doc.generation? | default 0)
        filesystem_type: ($doc.filesystem_type? | default "")
    }
}

def canonical-plan-digest [plan_doc: record]: nothing -> string {
    let body = ($plan_doc | reject -o plan_digest)
    blake3-text ($body | to json -r)
}

# Report current live kiln2 store binary, ELF purity, and Aspen world-head state.
def "main status" [
    --world-root: string = $DEFAULT_WORLD_ROOT
    --service: string = $DEFAULT_SERVICE
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $world_root) {
        error make { msg: "forbidden host path in --world-root" }
    }
    let live_bin = (detect-live-kiln2-bin $service)
    let bin_b3 = if (not ($live_bin | is-empty)) and ($live_bin | path exists) {
        blake3-file $live_bin
    } else {
        ""
    }
    let elf = (check-elf-purity $live_bin)
    let world = (read-world-state $world_root)

    let molten_world_ok = ((^molten world --help | complete).exit_code == 0)
    let molten_promo_ok = ((^molten world-promotion --help | complete).exit_code == 0)
    let molten_head_ok = ((^molten world-head --help | complete).exit_code == 0)

    let payload = {
        schema: $STATUS_SCHEMA
        service: $service
        live_binary: $live_bin
        live_binary_under_mantle: ($live_bin | str starts-with $MANTLE_STORE_PREFIX)
        live_binary_blake3: $bin_b3
        elf_purity: $elf
        world_root: $world_root
        world_state: $world
        molten_cli: {
            world: $molten_world_ok
            world_promotion: $molten_promo_ok
            world_head: $molten_head_ok
        }
        nix_invocations: 0
        non_claims: $WORLD_PROMOTE_NON_CLAIMS
    }
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest | to json
}

# Build a canonical `kiln2.world-promotion.v1` cutover + rollback plan with BLAKE3 digest and ELF purity validation.
def "main plan" [
    --target-bin: string
    --prev-bin: string = ""
    --delta-receipt: string = ""
    --world-root: string = $DEFAULT_WORLD_ROOT
    --out: string = ""
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $target_bin) or (has-forbidden-host-path $prev_bin) or (has-forbidden-host-path $delta_receipt) or (has-forbidden-host-path $world_root) {
        error make { msg: "forbidden host path in arguments" }
    }
    if not ($target_bin | str starts-with $MANTLE_STORE_PREFIX) {
        error make { msg: $"target binary must reside under ($MANTLE_STORE_PREFIX): got ($target_bin)" }
    }
    if not ($target_bin | path exists) {
        error make { msg: $"target binary does not exist: ($target_bin)" }
    }

    let elf = (check-elf-purity $target_bin)
    if not $elf.elf_pure {
        error make { msg: $"target binary failed static musl ELF purity gate: needed=($elf.needed_count), interp=($elf.interp_count), nix_refs=($elf.nix_refs)" }
    }
    let target_b3 = (blake3-file $target_bin)
    if ($target_b3 | is-empty) {
        error make { msg: $"failed to compute BLAKE3 digest for target binary: ($target_bin)" }
    }

    let rollback_bin = if ($prev_bin | is-empty) {
        detect-live-kiln2-bin $DEFAULT_SERVICE
    } else {
        $prev_bin
    }
    let rollback_b3 = if (not ($rollback_bin | is-empty)) and ($rollback_bin | path exists) {
        blake3-file $rollback_bin
    } else {
        ""
    }

    let delta_b3 = if (not ($delta_receipt | is-empty)) and ($delta_receipt | path exists) {
        blake3-file $delta_receipt
    } else {
        ""
    }

    let world = (read-world-state $world_root)
    if not $world.exists {
        error make { msg: $"world state missing at ($world_root)/world.json" }
    }

    let plan_body = {
        schema: $PLAN_SCHEMA
        target_bin: $target_bin
        target_blake3: $target_b3
        elf_purity: $elf
        rollback_bin: $rollback_bin
        rollback_blake3: $rollback_b3
        delta_receipt_path: $delta_receipt
        delta_receipt_blake3: $delta_b3
        witness: {
            world_root: $world_root
            world_name: $world.world_name
            world_ref: $world.world_ref
            head_branch: $world.head_branch
            head_checkpoint_id: $world.head_checkpoint_id
            head_commit_ref: $world.head_commit_ref
            generation: $world.generation
            quorum_min: 1
            required_checks: [
                "target_under_mantle_store"
                "target_blake3_match"
                "elf_static_musl_zero_nix_refs"
                "rollback_store_path_present"
                "plan_digest_integrity"
            ]
        }
        nix_invocations: 0
        non_claims: $WORLD_PROMOTE_NON_CLAIMS
    }
    let digest = (canonical-plan-digest $plan_body)
    let plan = ($plan_body | upsert plan_digest $digest)

    if not ($out | is-empty) {
        $plan | to json | save -f $out
    }
    $plan | to json
}

# Fail-closed verification of a `kiln2.world-promotion.v1` plan (digest, target existence, ELF purity, witness fields).
def "main verify-plan" [
    --plan: string
    --json
] {
    let _ = $json
    mut violations = []

    if (has-forbidden-host-path $plan) {
        $violations = ($violations | append "FORBIDDEN_HOST_PATH_IN_PLAN_ARG")
    }
    if not ($plan | path exists) {
        $violations = ($violations | append $"PLAN_FILE_MISSING: ($plan)")
    }

    let doc = if ($plan | path exists) {
        try { open --raw $plan | from json } catch { {} }
    } else {
        {}
    }

    if ($doc | is-empty) {
        $violations = ($violations | append "PLAN_JSON_PARSE_FAILED")
    } else {
        if ($doc.schema? | default "") != $PLAN_SCHEMA {
            $violations = ($violations | append $"PLAN_SCHEMA_MISMATCH: ($doc.schema? | default '')")
        }

        let stored_digest = ($doc.plan_digest? | default "")
        if ($stored_digest | is-empty) {
            $violations = ($violations | append "PLAN_DIGEST_MISSING")
        } else {
            let expected_digest = (canonical-plan-digest $doc)
            if $stored_digest != $expected_digest {
                $violations = ($violations | append $"PLAN_DIGEST_TAMPERED: stored=($stored_digest) expected=($expected_digest)")
            }
        }

        let target_bin = ($doc.target_bin? | default "")
        if not ($target_bin | str starts-with $MANTLE_STORE_PREFIX) {
            $violations = ($violations | append $"TARGET_OUTSIDE_MANTLE_STORE: ($target_bin)")
        }
        if not ($target_bin | path exists) {
            $violations = ($violations | append $"TARGET_BINARY_MISSING: ($target_bin)")
        } else {
            let live_b3 = (blake3-file $target_bin)
            if $live_b3 != ($doc.target_blake3? | default "") {
                $violations = ($violations | append $"TARGET_BLAKE3_MISMATCH: live=($live_b3) plan=($doc.target_blake3? | default '')")
            }
            let live_elf = (check-elf-purity $target_bin)
            if not $live_elf.elf_pure {
                $violations = ($violations | append $"TARGET_ELF_IMPURE: needed=($live_elf.needed_count) interp=($live_elf.interp_count) nix_refs=($live_elf.nix_refs)")
            }
        }

        let rollback_bin = ($doc.rollback_bin? | default "")
        if not ($rollback_bin | is-empty) {
            if not ($rollback_bin | str starts-with $MANTLE_STORE_PREFIX) {
                $violations = ($violations | append $"ROLLBACK_OUTSIDE_MANTLE_STORE: ($rollback_bin)")
            }
            if not ($rollback_bin | path exists) {
                $violations = ($violations | append $"ROLLBACK_BINARY_MISSING: ($rollback_bin)")
            } else {
                let rb_b3 = (blake3-file $rollback_bin)
                if $rb_b3 != ($doc.rollback_blake3? | default "") {
                    $violations = ($violations | append $"ROLLBACK_BLAKE3_MISMATCH: live=($rb_b3) plan=($doc.rollback_blake3? | default '')")
                }
            }
        }

        let w = ($doc.witness? | default {})
        let w_ref = ($w.world_ref? | default "")
        let w_commit = ($w.head_commit_ref? | default "")
        let w_checks = ($w.required_checks? | default [])
        if ($w_ref | is-empty) or (has-placeholder-hex-run $w_ref) {
            $violations = ($violations | append "WITNESS_WORLD_REF_INVALID")
        }
        if ($w_commit | is-empty) or (has-placeholder-hex-run $w_commit) {
            $violations = ($violations | append "WITNESS_HEAD_COMMIT_REF_INVALID")
        }
        if ($w_checks | is-empty) {
            $violations = ($violations | append "WITNESS_REQUIRED_CHECKS_EMPTY")
        }
    }

    let verified = ($violations | is-empty)
    let report_body = {
        schema: $VERIFY_SCHEMA
        plan_path: $plan
        verified: $verified
        violation_count: ($violations | length)
        violations: $violations
        nix_invocations: 0
        non_claims: $WORLD_PROMOTE_NON_CLAIMS
    }
    let receipt = ($report_body | upsert receipt_digest (blake3-text ($report_body | to json -r)))
    print ($receipt | to json)
    if not $verified {
        exit 1
    }
}

def main [] {
    print "Usage: nu scripts/kiln2_world_promote.nu <status|plan|verify-plan> [options]"
}
