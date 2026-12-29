#!/usr/bin/env nu
# Pure-Nushell Live Track A/B ChaosControl Deterministic VM Run, 4-Step Staging
# Rollback Drill, and Fail-Closed `kiln2 cutover-gate` Evidence Harness.
#
# Invariants:
#   - Pure Nushell only: zero POSIX shell, zero Python, zero Nix invocations.
#   - Zero hardcoded host paths in script or emitted evidence receipt.
#   - Rising-Tide Honesty Mandate: records actual single-host local staging facts
#     (`fresh_physical_hosts = 1`, legacy writers active), asserts `kiln2 cutover-gate`
#     fails closed on production activation, and verifies staging rollback drill
#     schema + deterministic `verdict_digest` with explicit `rehearsal_only` non_claims.
#   - Disk hygiene: isolates temporary artifacts to `/tmp/kiln2-cc-run` and
#     `/tmp/kiln2-drill-build` and deletes both unconditionally on exit.
#
# Usage:
#   nu scripts/run_staging_drill.nu
#   nu scripts/run_staging_drill.nu --json
#   nu scripts/run_staging_drill.nu --rounds 4 --branches 2 --ticks 100 --seed 42

const CC_TMP_DIR = "/tmp/kiln2-cc-run"
const DRILL_BUILD_DIR = "/tmp/kiln2-drill-build"

const REQUIRED_ROLLBACK_STEPS = [
    "revoke_kiln2_write_credentials"
    "switch_kiln2_read_only_shadow"
    "reconcile_journal"
    "restore_legacy_kiln_single_writer"
]

const KILN2_WRITE_CREDENTIAL_VARS = [
    "KILN2_WRITE_TOKEN"
    "KILN2_ASPEN_WRITE_TOKEN"
    "KILN2_FORGE_WRITE_TOKEN"
    "KILN2_GITHUB_WRITE_TOKEN"
    "KILN2_RADICLE_WRITE_TOKEN"
]

const STAGING_SCHEMA_VIOLATION_CODES = [
    "shadow_parity_digest_invalid"
    "chaoscontrol_vm_not_passed"
    "kiln2_epoch_not_strictly_greater"
    "rollback_drill_sequence_invalid"
    "deploy_tool_not_onix_deploy"
    "deploy_branch_not_main"
    "system_claim_minutes_out_of_range"
    "prev_gen_rollback_disabled"
    "non_claims_missing_or_blank"
]

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| $d | path join "mantle.ncl" | path exists }
    | get -o 0
    | default $cwd
}

def b3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = ($out.stdout | str trim)
    if ($hex | str length) != 64 {
        error make { msg: $"invalid BLAKE3 digest length: expected 64, got ($hex | str length)" }
    }
    $hex
}

def cleanup-tmp-dirs []: nothing -> nothing {
    if ($CC_TMP_DIR | path exists) {
        rm -rf $CC_TMP_DIR
    }
    if ($DRILL_BUILD_DIR | path exists) {
        rm -rf $DRILL_BUILD_DIR
    }
}

def assert-zero-host-paths [payload: string, label: string]: nothing -> nothing {
    let forbidden_prefixes = [
        (["" "home" ""] | str join "/")
        (["" "Users" ""] | str join "/")
        (["" "nix" "store" ""] | str join "/")
    ]
    for prefix in $forbidden_prefixes {
        if ($payload | str contains $prefix) {
            error make { msg: $"host-path hygiene violation in ($label): forbidden path prefix detected" }
        }
    }
}

def discover-chaoscontrol-kernel [repo_root: string, explicit_kernel: string] {
    if ($explicit_kernel | str trim | is-not-empty) {
        if not ($explicit_kernel | path exists) {
            error make { msg: "explicit --kernel path does not exist" }
        }
        return { path: $explicit_kernel, discovery_source: "cli_arg" }
    }
    let env_kernel = ($env.CHAOSCONTROL_KERNEL? | default "" | str trim)
    if ($env_kernel | is-not-empty) {
        if not ($env_kernel | path exists) {
            error make { msg: "CHAOSCONTROL_KERNEL env path does not exist" }
        }
        return { path: $env_kernel, discovery_source: "env_var" }
    }

    let cc_repo = ($repo_root | path dirname | path join "chaoscontrol")
    for rel in ["result-kcov", "result-blk-kernel", "result-dev", "result-net"] {
        let candidate_dir = ($cc_repo | path join $rel)
        let candidate_vmlinux = ($candidate_dir | path join "vmlinux")
        if ($candidate_vmlinux | path exists) {
            return { path: $candidate_vmlinux, discovery_source: $"sibling_chaoscontrol_($rel)" }
        }
    }

    # Fallback: derive artifact store directory from sibling symlink target without hardcoding store prefix.
    let link_entry = ($cc_repo | path join "result-kcov")
    let link_target = (try { ls -al $link_entry | get -o 0.target } catch { null })
    if ($link_target != null) {
        let store_dir = ($link_target | path dirname)
        if ($store_dir | path exists) {
            let pattern = ($store_dir | path join "*-chaoscontrol-vmlinux" "vmlinux")
            let found = (glob $pattern --depth 2 | sort | get -o 0)
            if ($found != null) and ($found | path exists) {
                return { path: $found, discovery_source: "sibling_store_vmlinux_glob" }
            }
        }
    }

    error make { msg: "unable to locate a valid chaoscontrol vmlinux kernel; pass --kernel or set CHAOSCONTROL_KERNEL" }
}

def prepare-chaoscontrol-initrd [repo_root: string, explicit_initrd: string]: nothing -> record {
    if ($explicit_initrd | str trim | is-not-empty) {
        if not ($explicit_initrd | path exists) {
            error make { msg: "explicit --initrd path does not exist" }
        }
        return {
            path: $explicit_initrd
            discovery_source: "cli_arg"
            guest_crate: "external"
            guest_bin_blake3: null
            pack_schema: null
        }
    }
    let env_initrd = ($env.CHAOSCONTROL_INITRD? | default "" | str trim)
    if ($env_initrd | is-not-empty) {
        if not ($env_initrd | path exists) {
            error make { msg: "CHAOSCONTROL_INITRD env path does not exist" }
        }
        return {
            path: $env_initrd
            discovery_source: "env_var"
            guest_crate: "external"
            guest_bin_blake3: null
            pack_schema: null
        }
    }

    let cc_repo = ($repo_root | path dirname | path join "chaoscontrol")
    let raft_link = ($cc_repo | path join "result-initrd-raft")
    if ($raft_link | path exists) {
        let nested = ($raft_link | path join "initrd")
        if ($nested | path exists) {
            return {
                path: $nested
                discovery_source: "sibling_chaoscontrol_result_initrd_raft"
                guest_crate: "chaoscontrol-raft-guest"
                guest_bin_blake3: null
                pack_schema: null
            }
        }
        let meta = (ls $raft_link | get -o 0)
        if ($meta != null) and ($meta.type == "file") {
            return {
                path: $raft_link
                discovery_source: "sibling_chaoscontrol_result_initrd_raft"
                guest_crate: "chaoscontrol-raft-guest"
                guest_bin_blake3: null
                pack_schema: null
            }
        }
    }

    # Build sibling `chaoscontrol-raft-guest` cleanly in /tmp and pack via `chaoscontrol-explore pack-initrd`.
    let cc_manifest = ($cc_repo | path join "Cargo.toml")
    if not ($cc_manifest | path exists) {
        error make { msg: "sibling chaoscontrol Cargo.toml not found; pass --initrd or set CHAOSCONTROL_INITRD" }
    }
    let guest_build_dir = ($CC_TMP_DIR | path join "guest-build")
    mkdir $guest_build_dir
    let build_out = (
        with-env {
            CARGO_TARGET_DIR: $guest_build_dir
            CARGO_INCREMENTAL: "0"
            TMPDIR: "/tmp"
        } {
            ^cargo build --manifest-path $cc_manifest -p chaoscontrol-raft-guest --bin chaoscontrol-raft-guest --release | complete
        }
    )
    if $build_out.exit_code != 0 {
        error make { msg: $"failed building chaoscontrol-raft-guest: ($build_out.stderr | str trim)" }
    }
    let guest_bin = ($guest_build_dir | path join "release" "chaoscontrol-raft-guest")
    let packed_initrd = ($CC_TMP_DIR | path join "raft-guest.initrd")
    let pack_out = (^chaoscontrol-explore pack-initrd --guest-bin $guest_bin --output $packed_initrd --bundle-shared-libs --json | complete)
    if $pack_out.exit_code != 0 {
        error make { msg: $"chaoscontrol-explore pack-initrd failed: ($pack_out.stderr | str trim)" }
    }
    let pack_json = ($pack_out.stdout | from json)
    {
        path: $packed_initrd
        discovery_source: "live_cargo_build_and_pack_initrd"
        guest_crate: "chaoscontrol-raft-guest"
        guest_bin_blake3: $pack_json.guest_bin_blake3
        pack_schema: $pack_json.schema
    }
}

def run-live-chaoscontrol [
    repo_root: string
    explicit_kernel: string
    explicit_initrd: string
    vms: int
    rounds: int
    branches: int
    ticks: int
    seed: int
]: nothing -> record {
    if not ("/dev/kvm" | path exists) {
        error make { msg: "/dev/kvm is unavailable; live Track B deterministic VM run requires KVM" }
    }
    mkdir $CC_TMP_DIR

    let kernel_info = (discover-chaoscontrol-kernel $repo_root $explicit_kernel)
    let initrd_info = (prepare-chaoscontrol-initrd $repo_root $explicit_initrd)

    # 1. Capture real cryptographic guest artifact identity digests.
    let id_out = (^chaoscontrol-explore candidate-identity --kernel $kernel_info.path --initrd $initrd_info.path | complete)
    if $id_out.exit_code != 0 {
        error make { msg: $"chaoscontrol-explore candidate-identity failed: ($id_out.stderr | str trim)" }
    }
    let id_raw = ($id_out.stdout | from json)
    let sanitized_artifacts = (
        $id_raw.artifacts
        | each {|a|
            let role = if $a.kind == "kernel" {
                "chaoscontrol-vmlinux"
            } else if $a.kind == "initrd" {
                $"($initrd_info.guest_crate)-initrd"
            } else {
                $a.kind
            }
            {
                kind: $a.kind
                artifact_role: $role
                digest: $a.digest
                size_bytes: $a.size
            }
        }
    )
    let candidate_identity_bundle = {
        schema: $id_raw.schema
        artifacts: $sanitized_artifacts
        non_claims: $id_raw.non_claims
    }
    let candidate_identity_digest = $"b3:(b3-text ($candidate_identity_bundle | to json --raw))"

    # 2. Execute real bounded KVM deterministic exploration campaign.
    let run_out_dir = ($CC_TMP_DIR | path join "out")
    mkdir $run_out_dir
    let started = (date now)
    let run_res = (
        ^chaoscontrol-explore run
            --kernel $kernel_info.path
            --initrd $initrd_info.path
            --vms ($vms | into string)
            --rounds ($rounds | into string)
            --branches ($branches | into string)
            --ticks ($ticks | into string)
            --seed ($seed | into string)
            --output $run_out_dir
            --json
        | complete
    )
    let finished = (date now)
    let elapsed_ms = ((($finished - $started) | into int) // 1_000_000)

    let summary_path = ($run_out_dir | path join "run_summary.json")
    if not ($summary_path | path exists) {
        error make { msg: $"chaoscontrol-explore exited ($run_res.exit_code) without writing run_summary.json: ($run_res.stderr | str trim)" }
    }
    let summary_raw = (open --raw $summary_path)
    let summary = ($summary_raw | from json)
    let run_summary_digest = $"b3:(b3-text $summary_raw)"

    let vm_passed = ($run_res.exit_code == 0 and $summary.outcome == "clean" and $summary.bugs_found == 0)

    {
        executed_live_on_kvm: true
        kvm_device_present: true
        kernel_discovery_source: $kernel_info.discovery_source
        initrd_discovery_source: $initrd_info.discovery_source
        guest_crate: $initrd_info.guest_crate
        guest_bin_blake3: $initrd_info.guest_bin_blake3
        pack_schema: $initrd_info.pack_schema
        candidate_identity: $candidate_identity_bundle
        candidate_identity_digest: $candidate_identity_digest
        campaign_parameters: {
            vms: $vms
            rounds: $rounds
            branches_per_round: $branches
            ticks_per_branch: $ticks
            seed: $seed
        }
        exit_code: $run_res.exit_code
        elapsed_ms: $elapsed_ms
        chaoscontrol_vm_passed: $vm_passed
        run_summary_digest: $run_summary_digest
        run_summary: {
            schema: $summary.schema
            outcome: $summary.outcome
            exit_code: $summary.exit_code
            seed: $summary.seed
            num_vms: $summary.num_vms
            rounds_completed: $summary.rounds_completed
            total_branches: $summary.total_branches
            total_edges: $summary.total_edges
            bugs_found: $summary.bugs_found
            distinct_failing_assertions: $summary.distinct_failing_assertions
            liveness_gaps_count: $summary.liveness_gaps_count
            assertion_catalog_status: $summary.assertion_catalog_status
            collision_safe_assertion_evidence: $summary.collision_safe_assertion_evidence
            assertions_total: $summary.assertions_total
            assertions_passed: $summary.assertions_passed
            assertions_failed: $summary.assertions_failed
            assertions_unexercised: $summary.assertions_unexercised
            min_assertion_exercise: $summary.min_assertion_exercise
            assertion_floor_failures: $summary.assertion_floor_failures
            frontier_policy: $summary.frontier_policy
            random_faults: $summary.random_faults
            exploration_mode: $summary.exploration_mode
            kernel_blake3: $summary.kernel_blake3
            initrd_blake3: $summary.initrd_blake3
            non_claims: $summary.non_claims
        }
    }
}

def resolve-kiln2-bin [repo_root: string]: nothing -> record {
    let env_bin = ($env.KILN2_BIN? | default "" | str trim)
    if ($env_bin | is-not-empty) {
        if not ($env_bin | path exists) {
            error make { msg: "KILN2_BIN points to a missing binary" }
        }
        return { path: $env_bin, source: "env_KILN2_BIN", built_ephemerally: false }
    }

    mkdir $DRILL_BUILD_DIR
    let manifest = ($repo_root | path join "Cargo.toml")
    let build_out = (
        with-env {
            CARGO_TARGET_DIR: $DRILL_BUILD_DIR
            CARGO_INCREMENTAL: "0"
            TMPDIR: "/tmp"
        } {
            ^cargo build --manifest-path $manifest -p kiln-cli --locked | complete
        }
    )
    if $build_out.exit_code != 0 {
        error make { msg: $"failed to build kiln2 CLI: ($build_out.stderr | str trim)" }
    }
    let bin_path = ($DRILL_BUILD_DIR | path join "debug" "kiln2")
    if not ($bin_path | path exists) {
        error make { msg: "built kiln2 binary missing at expected target location" }
    }
    { path: $bin_path, source: "ephemeral_cargo_build_kiln_cli", built_ephemerally: true }
}

def run-step1-revoke-kiln2-write-credentials [repo_root: string]: nothing -> record {
    let present_write_vars = (
        $KILN2_WRITE_CREDENTIAL_VARS
        | where {|k|
            let v = ($env | get -o $k | default "" | into string | str trim)
            $v | is-not-empty
        }
    )
    let aspen_src = (open --raw ($repo_root | path join "aspen.ncl"))
    let receipt_grants_authority_false = ($aspen_src | str contains "receipt_grants_authority = false")
    let local_sqlite_forbidden_true = ($aspen_src | str contains "local_sqlite_forbidden = true")

    let passed = (
        ($present_write_vars | is-empty)
        and $receipt_grants_authority_false
        and $local_sqlite_forbidden_true
    )
    if not $passed {
        error make { msg: $"step 1 [revoke_kiln2_write_credentials] failed: present_vars=($present_write_vars)" }
    }

    let observation = {
        step_order: 1
        step_token: "revoke_kiln2_write_credentials"
        checked_env_vars: $KILN2_WRITE_CREDENTIAL_VARS
        present_write_token_count: ($present_write_vars | length)
        aspen_receipt_grants_authority_false: $receipt_grants_authority_false
        aspen_local_sqlite_forbidden_true: $local_sqlite_forbidden_true
        passed: $passed
    }
    $observation | insert observation_blake3 (b3-text ($observation | to json --raw))
}

def run-step2-switch-kiln2-read-only-shadow [kiln2_bin: string, cluster: string]: nothing -> record {
    let status_res = (^$kiln2_bin --cluster $cluster status | complete)
    if $status_res.exit_code != 0 {
        error make { msg: $"kiln2 status failed: ($status_res.stderr | str trim)" }
    }
    let triad_res = (^$kiln2_bin --cluster $cluster triad-status | complete)
    if $triad_res.exit_code != 0 {
        error make { msg: $"kiln2 triad-status failed: ($triad_res.stderr | str trim)" }
    }
    let cockpit_res = (^$kiln2_bin --cluster $cluster cockpit-contract | complete)
    if $cockpit_res.exit_code != 0 {
        error make { msg: $"kiln2 cockpit-contract failed: ($cockpit_res.stderr | str trim)" }
    }

    let status_json = ($status_res.stdout | from json)
    let triad_json = ($triad_res.stdout | from json)
    let cockpit_json = ($cockpit_res.stdout | from json)

    if ($status_json.cluster_id != $cluster) or ($triad_json.cluster_id != $cluster) {
        error make { msg: "kiln2 shadow projection cluster_id mismatch" }
    }
    if not $triad_json.rising_tide_mandate_enforced {
        error make { msg: "kiln2 triad-status reported rising_tide_mandate_enforced = false" }
    }

    let status_b3 = (b3-text $status_res.stdout)
    let triad_b3 = (b3-text $triad_res.stdout)
    let cockpit_b3 = (b3-text $cockpit_res.stdout)
    let combined_bundle = ($"status:($status_b3)\ntriad_status:($triad_b3)\ncockpit_contract:($cockpit_b3)\n")
    let bundle_b3 = (b3-text $combined_bundle)

    {
        step_order: 2
        step_token: "switch_kiln2_read_only_shadow"
        cluster: $cluster
        mode: "read_only_offline_shadow"
        passed: true
        projections: {
            status: {
                exit_code: $status_res.exit_code
                cluster_id: $status_json.cluster_id
                active_claim_count: $status_json.active_claim_count
                stdout_blake3: $status_b3
            }
            triad_status: {
                exit_code: $triad_res.exit_code
                schema: $triad_json.schema
                store_prefix: $triad_json.store_prefix
                bao_chunk_bytes: $triad_json.bao_chunk_bytes
                rising_tide_mandate_enforced: $triad_json.rising_tide_mandate_enforced
                dataspace_state_digest: $triad_json.dataspace_state_digest
                stdout_blake3: $triad_b3
            }
            cockpit_contract: {
                exit_code: $cockpit_res.exit_code
                contract_schema: $cockpit_json.contract_schema
                identity_scheme: $cockpit_json.identity_scheme
                schema_blake3: $cockpit_json.schema_blake3
                envelope_digest: $cockpit_json.envelope_digest
                stdout_blake3: $cockpit_b3
            }
        }
        shadow_projection_bundle_blake3: $bundle_b3
    }
}

def run-step3-reconcile-journal [repo_root: string]: nothing -> record {
    let cairn_res = (
        do {
            cd $repo_root
            ^cairn validate --root . --strict | complete
        }
    )
    if $cairn_res.exit_code != 0 {
        error make { msg: $"cairn validate failed: ($cairn_res.stderr | str trim)" }
    }
    let cairn_json = ($cairn_res.stdout | from json)
    if not $cairn_json.valid {
        error make { msg: "cairn validate reported valid = false" }
    }

    let mneme_shadow_res = (
        do {
            cd $repo_root
            ^mneme check docs/architecture.mneme --strict --json | complete
        }
    )
    if $mneme_shadow_res.exit_code != 0 {
        error make { msg: $"mneme shadow check failed: ($mneme_shadow_res.stderr | str trim)" }
    }
    let mneme_shadow = ($mneme_shadow_res.stdout | from json)
    if (not $mneme_shadow.consistent) or (($mneme_shadow.diagnostics | length) != 0) {
        error make { msg: "mneme shadow check reported inconsistencies or diagnostics" }
    }

    let mneme_certain_res = (
        do {
            cd $repo_root
            ^mneme check docs/architecture.mneme --layer certain --strict --json | complete
        }
    )
    if $mneme_certain_res.exit_code != 0 {
        error make { msg: $"mneme certain check failed: ($mneme_certain_res.stderr | str trim)" }
    }
    let mneme_certain = ($mneme_certain_res.stdout | from json)
    if (not $mneme_certain.consistent) or (($mneme_certain.diagnostics | length) != 0) {
        error make { msg: "mneme certain check reported inconsistencies or diagnostics" }
    }

    let mantle_res = (
        do {
            cd $repo_root
            ^nu scripts/mantle_shell.nu --check | complete
        }
    )
    if $mantle_res.exit_code != 0 {
        error make { msg: $"mantle_shell.nu --check failed: ($mantle_res.stderr | str trim)" }
    }
    let mantle_project_ok = ($mantle_res.stdout | str contains "Mantle project check: OK (valid=true, issues=0)")
    let mantle_zero_nix = ($mantle_res.stdout | str contains "nix_invocations=0, store_prefix=/mantle/store")
    if (not $mantle_project_ok) or (not $mantle_zero_nix) {
        error make { msg: "mantle_shell.nu --check did not confirm zero-Nix valid project state" }
    }

    {
        step_order: 3
        step_token: "reconcile_journal"
        passed: true
        cairn: {
            exit_code: $cairn_res.exit_code
            valid: $cairn_json.valid
            specs_validated: $cairn_json.specs_validated
            changes: $cairn_json.changes
            receipt_hash: $cairn_json.receipt_hash
            stdout_blake3: (b3-text $cairn_res.stdout)
        }
        mneme_shadow: {
            exit_code: $mneme_shadow_res.exit_code
            scope: $mneme_shadow.scope
            layer: $mneme_shadow.layer
            consistent: $mneme_shadow.consistent
            statements: $mneme_shadow.statements
            assertions: $mneme_shadow.assertions
            rules: $mneme_shadow.rules
            diagnostics_count: ($mneme_shadow.diagnostics | length)
            stdout_blake3: (b3-text $mneme_shadow_res.stdout)
        }
        mneme_certain: {
            exit_code: $mneme_certain_res.exit_code
            scope: $mneme_certain.scope
            layer: $mneme_certain.layer
            consistent: $mneme_certain.consistent
            statements: $mneme_certain.statements
            assertions: $mneme_certain.assertions
            rules: $mneme_certain.rules
            diagnostics_count: ($mneme_certain.diagnostics | length)
            stdout_blake3: (b3-text $mneme_certain_res.stdout)
        }
        mantle: {
            exit_code: $mantle_res.exit_code
            project_valid: $mantle_project_ok
            nix_invocations: 0
            store_prefix: "/mantle/store"
        }
    }
}

def run-step4-restore-legacy-kiln-single-writer []: nothing -> record {
    let legacy_available = ((which kiln-fleet | length) > 0)
    if not $legacy_available {
        error make { msg: "legacy kiln-fleet binary not found on PATH for rollback readiness check" }
    }
    let profile_res = (^kiln-fleet render-verification-profile --repository OnixResearch/kiln2 | complete)
    if $profile_res.exit_code != 0 {
        error make { msg: $"kiln-fleet render-verification-profile failed: ($profile_res.stderr | str trim)" }
    }
    let profile_json = ($profile_res.stdout | from json)
    if $profile_json.schema != "kiln.verification-profile.v1" {
        error make { msg: $"unexpected legacy kiln-fleet schema: ($profile_json.schema)" }
    }

    {
        step_order: 4
        step_token: "restore_legacy_kiln_single_writer"
        passed: true
        production_mutated: false
        legacy_binary: "kiln-fleet"
        legacy_binary_available: $legacy_available
        read_only_probe: {
            command: "kiln-fleet render-verification-profile --repository OnixResearch/kiln2"
            exit_code: $profile_res.exit_code
            schema: $profile_json.schema
            repository: $profile_json.repository
            environment_identity: $profile_json.environment_identity
            stdout_blake3: (b3-text $profile_res.stdout)
        }
        legacy_writer_revoked: false
        legacy_forge_tokens_revoked: false
    }
}

def invoke-cutover-gate [
    kiln2_bin: string
    shadow_digest: string
    fresh_physical_hosts: int
    chaoscontrol_vm_passed: bool
    legacy_epoch: int
    kiln2_epoch: int
    rollback_steps: list<string>
    deploy_tool: string
    deploy_branch: string
    system_claim_minutes: int
    prev_gen_rollback_enabled: bool
    non_claims: list<string>
]: nothing -> record {
    mut args = [
        "cutover-gate"
        "--shadow-parity-digest" $shadow_digest
        "--fresh-physical-hosts" ($fresh_physical_hosts | into string)
        "--legacy-epoch" ($legacy_epoch | into string)
        "--kiln2-epoch" ($kiln2_epoch | into string)
        "--deploy-tool" $deploy_tool
        "--deploy-branch" $deploy_branch
        "--system-claim-minutes" ($system_claim_minutes | into string)
    ]
    if $chaoscontrol_vm_passed {
        $args = ($args | append "--chaoscontrol-vm-passed")
    }
    if $prev_gen_rollback_enabled {
        $args = ($args | append "--prev-gen-rollback-enabled")
    }
    for step in $rollback_steps {
        $args = ($args | append ["--rollback-step", $step])
    }
    for nc in $non_claims {
        $args = ($args | append ["--non-claim", $nc])
    }

    let res = (^$kiln2_bin ...$args | complete)
    let parsed = ($res.stdout | from json)
    {
        exit_code: $res.exit_code
        verdict: $parsed
        stdout_blake3: (b3-text $res.stdout)
    }
}

def run-cutover-gate-checks [
    kiln2_bin: string
    shadow_digest: string
    chaoscontrol_vm_passed: bool
    executed_steps: list<string>
]: nothing -> record {
    # Gate Check A: Honest Production Readiness Check (fresh_physical_hosts = 1, legacy writers NOT revoked).
    let gate_a_non_claims = [
        "local single-host staging drill (fresh_physical_hosts=1) cannot admit production cutover"
        "legacy kiln write authority and forge write tokens remain unrevoked during staging drill"
    ]
    let gate_a = (
        invoke-cutover-gate
            $kiln2_bin
            $shadow_digest
            1
            $chaoscontrol_vm_passed
            1
            2
            $executed_steps
            "onix-deploy"
            "main"
            25
            true
            $gate_a_non_claims
    )

    # Assert Gate Check A honestly fails closed (exit != 0) with the real missing production preconditions.
    if ($gate_a.exit_code == 0) or $gate_a.verdict.admitted {
        error make { msg: "Gate Check A violation: kiln2 cutover-gate must fail closed when fresh_physical_hosts=1 and legacy writers are not revoked" }
    }
    for required_code in ["fresh_physical_hosts_below_minimum", "legacy_writer_not_revoked", "legacy_forge_tokens_not_revoked", "shadow_parity_not_admitted"] {
        if not ($required_code in $gate_a.verdict.violation_codes) {
            error make { msg: $"Gate Check A missing expected honest violation code: ($required_code)" }
        }
    }
    for forbidden_staging_code in $STAGING_SCHEMA_VIOLATION_CODES {
        if ($forbidden_staging_code in $gate_a.verdict.violation_codes) {
            error make { msg: $"Gate Check A reported unexpected staging/drill/deploy violation code: ($forbidden_staging_code)" }
        }
    }

    # Gate Check B: Staging Rollback Drill Rehearsal Verification (strictly honest fresh_physical_hosts = 1,
    # explicit `rehearsal_only` non_claims, determinism check across two invocations, plus negative-DENY
    # verification that out-of-order rollback steps trigger `rollback_drill_sequence_invalid`).
    let gate_b_non_claims = [
        "rehearsal_only: single-host staging rollback drill schema and deterministic verdict_digest check does not substitute for 2+ fresh physical hosts or legacy writer revocation"
        "rehearsal_only: production single-writer activation remains denied until multi-host physical qualification and Phase 2 differential shadow parity are admitted"
    ]
    let gate_b_run1 = (
        invoke-cutover-gate
            $kiln2_bin
            $shadow_digest
            1
            $chaoscontrol_vm_passed
            1
            2
            $executed_steps
            "onix-deploy"
            "main"
            25
            true
            $gate_b_non_claims
    )
    let gate_b_run2 = (
        invoke-cutover-gate
            $kiln2_bin
            $shadow_digest
            1
            $chaoscontrol_vm_passed
            1
            2
            $executed_steps
            "onix-deploy"
            "main"
            25
            true
            $gate_b_non_claims
    )
    if ($gate_b_run1.verdict.verdict_digest != $gate_b_run2.verdict.verdict_digest) {
        error make { msg: "Gate Check B determinism failure: verdict_digest differed across identical rehearsal invocations" }
    }
    if ($gate_b_run1.exit_code == 0) or $gate_b_run1.verdict.admitted {
        error make { msg: "Gate Check B honesty failure: single-host rehearsal must not fabricate production admission" }
    }
    for forbidden_staging_code in $STAGING_SCHEMA_VIOLATION_CODES {
        if ($forbidden_staging_code in $gate_b_run1.verdict.violation_codes) {
            error make { msg: $"Gate Check B staging drill schema violation: ($forbidden_staging_code)" }
        }
    }

    let reordered_steps = [
        "revoke_kiln2_write_credentials"
        "switch_kiln2_read_only_shadow"
        "restore_legacy_kiln_single_writer"
        "reconcile_journal"
    ]
    let gate_b_negative_deny = (
        invoke-cutover-gate
            $kiln2_bin
            $shadow_digest
            1
            $chaoscontrol_vm_passed
            1
            2
            $reordered_steps
            "onix-deploy"
            "main"
            25
            true
            $gate_b_non_claims
    )
    if (not ("rollback_drill_sequence_invalid" in $gate_b_negative_deny.verdict.violation_codes)) or ($gate_b_negative_deny.exit_code == 0) {
        error make { msg: "Gate Check B negative-DENY failure: reordered rollback drill sequence was not rejected" }
    }
    if ($gate_b_negative_deny.verdict.verdict_digest == $gate_b_run1.verdict.verdict_digest) {
        error make { msg: "Gate Check B negative-DENY failure: reordered rollback sequence did not change verdict_digest" }
    }

    {
        gate_check_a_honest_production_readiness: {
            description: "Honest single-host production readiness evaluation (fresh_physical_hosts=1, legacy writers unrevoked, 72h production shadow soak not yet admitted)"
            expected_fail_closed: true
            fail_closed_verified: true
            inputs: {
                fresh_physical_hosts: 1
                chaoscontrol_vm_passed: $chaoscontrol_vm_passed
                shadow_parity_admitted: false
                legacy_writer_revoked: false
                legacy_forge_tokens_revoked: false
                legacy_epoch: 1
                kiln2_epoch: 2
                rollback_drill_steps: $executed_steps
                deploy_tool: "onix-deploy"
                deploy_branch: "main"
                system_claim_minutes: 25
                prev_gen_rollback_enabled: true
            }
            exit_code: $gate_a.exit_code
            admitted: $gate_a.verdict.admitted
            violation_codes: $gate_a.verdict.violation_codes
            verdict_digest: $gate_a.verdict.verdict_digest
            verdict: $gate_a.verdict
        }
        gate_check_b_staging_rehearsal_verification: {
            description: "Staging rollback drill schema, deploy invariants, Track B VM pass, deterministic verdict_digest, and negative-DENY step-ordering verification (rehearsal_only, fresh_physical_hosts=1)"
            rehearsal_only: true
            staging_schema_checks_passed: true
            deterministic_verdict_digest_verified: true
            verified_zero_staging_violation_codes: $STAGING_SCHEMA_VIOLATION_CODES
            exit_code: $gate_b_run1.exit_code
            admitted_for_production: $gate_b_run1.verdict.admitted
            remaining_production_precondition_violations: $gate_b_run1.verdict.violation_codes
            verdict_digest: $gate_b_run1.verdict.verdict_digest
            repeat_verdict_digest: $gate_b_run2.verdict.verdict_digest
            verdict: $gate_b_run1.verdict
            negative_deny_reordered_rollback_steps: {
                tested_steps: $reordered_steps
                exit_code: $gate_b_negative_deny.exit_code
                admitted: $gate_b_negative_deny.verdict.admitted
                rollback_drill_sequence_invalid_triggered: ("rollback_drill_sequence_invalid" in $gate_b_negative_deny.verdict.violation_codes)
                violation_codes: $gate_b_negative_deny.verdict.violation_codes
                verdict_digest: $gate_b_negative_deny.verdict.verdict_digest
            }
        }
    }
}

def main [
    --output (-o): string = "evidence/staging-drill-and-chaoscontrol-receipt.json"
    --kernel: string = ""
    --initrd: string = ""
    --vms: int = 2
    --rounds: int = 4
    --branches: int = 2
    --ticks: int = 100
    --seed: int = 42
    --cluster: string = "onix-staging-shadow"
    --json
] {
    let repo_root = (resolve-repo-root)
    let out_path = if ($output | str starts-with "/") {
        $output
    } else {
        $repo_root | path join $output
    }

    let result = (
        try {
            let cc_receipt = (run-live-chaoscontrol $repo_root $kernel $initrd $vms $rounds $branches $ticks $seed)
            let kiln2_info = (resolve-kiln2-bin $repo_root)

            let step1 = (run-step1-revoke-kiln2-write-credentials $repo_root)
            let step2 = (run-step2-switch-kiln2-read-only-shadow $kiln2_info.path $cluster)
            let step3 = (run-step3-reconcile-journal $repo_root)
            let step4 = (run-step4-restore-legacy-kiln-single-writer)

            let executed_steps = [
                $step1.step_token
                $step2.step_token
                $step3.step_token
                $step4.step_token
            ]
            if $executed_steps != $REQUIRED_ROLLBACK_STEPS {
                error make { msg: "executed rollback drill steps do not match required exact sequence" }
            }

            let gates = (
                run-cutover-gate-checks
                    $kiln2_info.path
                    $step2.shadow_projection_bundle_blake3
                    $cc_receipt.chaoscontrol_vm_passed
                    $executed_steps
            )

            let receipt_core = {
                schema: "kiln2.staging-drill-and-chaoscontrol-receipt.v1"
                recorded_at_utc: (date now | date to-timezone utc | format date "%Y-%m-%dT%H:%M:%SZ")
                repository: "OnixResearch/kiln2"
                host_environment: {
                    fresh_physical_hosts: 1
                    staging_mode: "single_host_local_staging_rehearsal"
                    nix_invocations: 0
                    posix_shell_invocations: 0
                    kiln2_binary_source: $kiln2_info.source
                }
                chaoscontrol_deterministic_vm: $cc_receipt
                staging_rollback_drill: {
                    ordered_steps_verified: true
                    executed_steps: $executed_steps
                    steps: {
                        step_1_revoke_kiln2_write_credentials: $step1
                        step_2_switch_kiln2_read_only_shadow: $step2
                        step_3_reconcile_journal: $step3
                        step_4_restore_legacy_kiln_single_writer: $step4
                    }
                }
                cutover_gate_checks: $gates
                non_claims: [
                    "rehearsal_only: single-host local staging drill (fresh_physical_hosts=1) does not satisfy the 2+ distinct fresh physical host Rising-Tide requirement"
                    "bounded 4-round KVM chaoscontrol-explore campaign does not prove absence of bugs outside the explored schedules, ticks, and fault budgets"
                    "local offline shadow projection digests do not substitute for a 72-hour multi-host Phase 2 five-domain differential shadow parity soak"
                    "legacy kiln write authority and forge write tokens were not revoked and production state was not mutated"
                ]
            }
            let receipt_digest = $"b3:(b3-text ($receipt_core | to json --raw))"
            let receipt = ($receipt_core | insert receipt_digest $receipt_digest)
            let rendered = ($receipt | to json --indent 2)
            assert-zero-host-paths $rendered "staging-drill-and-chaoscontrol-receipt.json"

            mkdir ($out_path | path dirname)
            $rendered | save --force $out_path

            cleanup-tmp-dirs
            { receipt: $receipt, rendered: $rendered }
        } catch {|err|
            cleanup-tmp-dirs
            error make $err
        }
    )

    if $json {
        print $result.rendered
    } else {
        let r = $result.receipt
        print $"Receipt written: ($output) [digest=($r.receipt_digest)]"
        print $"ChaosControl KVM run: exit=($r.chaoscontrol_deterministic_vm.exit_code) outcome=($r.chaoscontrol_deterministic_vm.run_summary.outcome) bugs=($r.chaoscontrol_deterministic_vm.run_summary.bugs_found) edges=($r.chaoscontrol_deterministic_vm.run_summary.total_edges) elapsed_ms=($r.chaoscontrol_deterministic_vm.elapsed_ms)"
        print $"Staging 4-step drill: ($r.staging_rollback_drill.executed_steps | str join ' -> ')"
        print $"Gate Check A [honest prod]: exit=($r.cutover_gate_checks.gate_check_a_honest_production_readiness.exit_code) admitted=($r.cutover_gate_checks.gate_check_a_honest_production_readiness.admitted) violations=($r.cutover_gate_checks.gate_check_a_honest_production_readiness.violation_codes | str join ',')"
        print $"Gate Check B [rehearsal_only]: schema_ok=($r.cutover_gate_checks.gate_check_b_staging_rehearsal_verification.staging_schema_checks_passed) deterministic_digest=($r.cutover_gate_checks.gate_check_b_staging_rehearsal_verification.verdict_digest) neg_deny_triggered=($r.cutover_gate_checks.gate_check_b_staging_rehearsal_verification.negative_deny_reordered_rollback_steps.rollback_drill_sequence_invalid_triggered)"
    }
}
