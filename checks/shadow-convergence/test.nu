#!/usr/bin/env nu
# Pure-Nushell test suite for `checks/shadow-convergence/verify.nu`.
#
# Exercises a complete valid dual-track greenfield qualification fixture (admitted=true,
# exit 0, deterministic real BLAKE3 qualification_digest) AND comprehensive fail-closed
# negative-DENY fixtures (all exiting non-zero under --strict with exact violation codes),
# plus verifying that the honest live baseline bundle fails closed under --strict.
#
# Zero Python/POSIX, zero Nix, zero hardcoded user home paths, zero literal placeholder hex.

const EXPECTED_SCHEMA_BLAKE3 = "f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0"

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d| $d | path join "checks" "shadow-convergence" "verify.nu" | path exists }
    | get -o 0
    | default $cwd
}

def b3-digest [label: string]: nothing -> string {
    let out = ($label | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    $"b3:($out.stdout | str trim)"
}

def make-valid-service [unit: string, bin_name: string]: nothing -> record {
    {
        unit: $unit
        scope: "system"
        load_state: "loaded"
        active_state: "active"
        sub_state: "running"
        n_restarts: 0
        exec_path: $"/mantle/store/15e3851f1c4f14edd089f837008ace33-($bin_name)/bin/($bin_name)"
        healthy: true
        reachable: true
    }
}

def make-valid-host [host_id: string, addr: string]: nothing -> record {
    {
        host_id: $host_id
        transport: "live"
        provenance_class: "fresh_physical_host"
        routable_address: $addr
        nix_invocations: 0
        mantle_store_present: true
        kiln2_binary_path: "/mantle/store/15e3851f1c4f14edd089f837008ace33-kiln2/bin/kiln2"
        kiln2_binary_blake3: (b3-digest $"kiln2-static-musl-bin:($host_id)")
        binary_target: "x86_64-unknown-linux-musl"
        static_musl: true
        nix_store_elf_refs_remaining: 0
        local_sqlite_forbidden: true
        local_sqlite_detected: false
        services: {
            molten: (make-valid-service "molten.service" "molten")
            molten_fabric: (make-valid-service "molten-fabric.service" "molten-fabric")
            aspen_vault: (make-valid-service "aspen-vault.service" "aspen-vault")
            kiln2: (make-valid-service "kiln2.service" "kiln2")
        }
    }
}

def make-valid-bundle []: nothing -> record {
    {
        schema: "kiln2.phase2-dual-track-qualification.v1"
        recorded_utc: "2026-12-29T17:00:00Z"
        repository: "OnixResearch/kiln2"
        change_id: "aspen-live-cluster-shadow-convergence"
        track_a: {
            provenance_class: "deterministic_chaoscontrol_vm"
            source_receipt: "evidence/staging-drill-and-chaoscontrol-receipt.json"
            executed_live_on_kvm: true
            kvm_device_present: true
            bugs_found: 0
            exit_code: 0
            chaoscontrol_vm_passed: true
            run_summary_digest: (b3-digest "track-a-chaoscontrol-clean-run-summary-v1")
            non_claims: [
                "Bounded exploration does not prove absence of bugs outside explored schedules and fault budgets."
            ]
        }
        track_b: {
            provenance_class: "fresh_physical_host"
            legacy_kiln_soak_dependency: false
            nix_invocations: 0
            local_sqlite_detected: false
            multi_raft_quorum_healthy: true
            aspen_vault_connected_all_hosts: true
            hosts: [
                (make-valid-host "britton-desktop" "100.110.43.11")
                (make-valid-host "aspen3" "100.108.13.4")
            ]
            five_domains: {
                claims: {
                    domain: "claims"
                    passed: true
                    cross_host_replication_verified: true
                    lifecycle_ops_verified: true
                    overlap_rejection_verified: true
                    evidence_digest: (b3-digest "domain-claims-live-functional-v1")
                }
                host_drains: {
                    domain: "host_drains"
                    passed: true
                    cross_host_replication_verified: true
                    fsm_transitions_verified: true
                    uncertain_halt_verified: true
                    evidence_digest: (b3-digest "domain-host-drains-live-functional-v1")
                }
                merge_train: {
                    domain: "merge_train"
                    passed: true
                    cross_host_replication_verified: true
                    proof_carrying_admission_verified: true
                    unverified_candidate_rejected: true
                    evidence_digest: (b3-digest "domain-merge-train-live-functional-v1")
                }
                cockpit_gui_dtos: {
                    domain: "cockpit_gui_dtos"
                    passed: true
                    cross_host_replication_verified: true
                    schema_blake3: $EXPECTED_SCHEMA_BLAKE3
                    type_count: 17
                    stream_monotonicity_verified: true
                    stream_sequences: [0, 1, 2, 3]
                    evidence_digest: (b3-digest "domain-cockpit-gui-dtos-live-functional-v1")
                }
                cairn_lifecycle: {
                    domain: "cairn_lifecycle"
                    passed: true
                    cross_host_replication_verified: true
                    dag_ingestion_verified: true
                    cairn_validate_passed: true
                    cairn_validate_findings: 0
                    evidence_digest: (b3-digest "domain-cairn-lifecycle-live-functional-v1")
                }
            }
        }
        governance: {
            mneme_file: "docs/architecture.mneme"
            mneme_strict_consistent: true
            mneme_diagnostics_count: 0
            workspace_crates: 8
            shipped_prod_loc: 9400
            cve_count: 0
            deny_toml_ignore_count: 0
            posix_shell_invocations: 0
            python_invocations: 0
            nix_invocations: 0
        }
        non_claims: [
            "Synthetic greenfield acceptance fixture exercises verify.nu admission logic and does not represent live cluster state.",
            "Dual-track qualification does not prove absence of undisclosed hardware faults outside tested physical hosts."
        ]
    }
}

def run-verify-fixture [verify_script: string, tmp_dir: string, name: string, fixture: record]: nothing -> record {
    let fixture_path = ($tmp_dir | path join $"($name).json")
    $fixture | to json --indent 2 | save -f $fixture_path
    let res = (^nu $verify_script --bundle $fixture_path --strict --json | complete)
    let doc = (try { $res.stdout | from json } catch { null })
    {
        name: $name
        exit_code: $res.exit_code
        doc: $doc
        stderr: ($res.stderr | str trim)
    }
}

def assert-deny [
    verify_script: string
    tmp_dir: string
    name: string
    fixture: record
    expected_codes: list<string>
]: nothing -> string {
    let run = (run-verify-fixture $verify_script $tmp_dir $name $fixture)
    if $run.exit_code == 0 {
        error make { msg: $"[FAIL] ($name): expected non-zero exit under --strict, got 0" }
    }
    if $run.doc == null {
        error make { msg: $"[FAIL] ($name): stdout was not valid JSON: ($run.stderr)" }
    }
    if ($run.doc.admitted? | default true) != false {
        error make { msg: $"[FAIL] ($name): expected admitted=false, got ($run.doc.admitted?)" }
    }
    if ($run.doc.admitted_qualification_digest? != null) {
        error make { msg: $"[FAIL] ($name): expected admitted_qualification_digest=null on deny" }
    }
    let observed_codes = ($run.doc.violation_codes? | default [])
    for code in $expected_codes {
        if not ($code in $observed_codes) {
            error make { msg: $"[FAIL] ($name): expected violation code '($code)' not found in ($observed_codes | to json --raw)" }
        }
    }
    $"PASS [DENY] ($name) -> ($expected_codes | str join ', ')"
}

def main [] {
    let root = (resolve-repo-root)
    let verify_script = ($root | path join "checks" "shadow-convergence" "verify.nu")
    let tmp_dir = (mktemp -d -p /tmp kiln2-sc-test-XXXXXX)

    let err_msg = (try {
        let base = (make-valid-bundle)
        mut passed = []

        # 1. Accepted complete valid dual-track greenfield fixture + deterministic digest check
        let ok1 = (run-verify-fixture $verify_script $tmp_dir "accepted_valid" $base)
        let ok2 = (run-verify-fixture $verify_script $tmp_dir "accepted_valid_repeat" $base)
        if ($ok1.exit_code != 0) or ($ok2.exit_code != 0) {
            error make { msg: $"[FAIL] accepted_valid: expected exit 0, got ($ok1.exit_code) / ($ok2.exit_code): ($ok1.doc | to json --raw)" }
        }
        if ($ok1.doc.admitted != true) or ($ok1.doc.greenfield_qualified != true) or ($ok1.doc.promoted != true) or ($ok1.doc.five_domain_functional_pass != true) or ($ok1.doc.chaoscontrol_vm_passed != true) {
            error make { msg: $"[FAIL] accepted_valid: expected all qualification booleans true" }
        }
        if ($ok1.doc.violation_count != 0) {
            error make { msg: $"[FAIL] accepted_valid: expected 0 violations, got ($ok1.doc.violation_count)" }
        }
        if not ($ok1.doc.qualification_digest =~ '^b3:[0-9a-f]{64}$') {
            error make { msg: $"[FAIL] accepted_valid: invalid qualification_digest ($ok1.doc.qualification_digest)" }
        }
        if ($ok1.doc.qualification_digest != $ok2.doc.qualification_digest) or ($ok1.doc.qualification_digest != $ok1.doc.admitted_qualification_digest) {
            error make { msg: "[FAIL] accepted_valid: qualification_digest not deterministic or mismatched" }
        }
        $passed = ($passed | append $"PASS [ADMIT] accepted_complete_dual_track_greenfield -> ($ok1.doc.qualification_digest)")

        # 2. Negative-DENY: < 2 physical hosts
        let f_single_host = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_single_host_collapse" $f_single_host ["E_INSUFFICIENT_PHYSICAL_HOSTS"]))

        # 3. Negative-DENY: duplicate routable addresses
        let dup_host_2 = ($base.track_b.hosts | get 1 | upsert routable_address "100.110.43.11")
        let f_dup_addr = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0), $dup_host_2])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_duplicate_routable_address" $f_dup_addr ["E_DUPLICATE_ROUTABLE_ADDRESS"]))

        # 4. Negative-DENY: loopback routable address
        let lb_host_2 = ($base.track_b.hosts | get 1 | upsert routable_address "127.0.0.1")
        let f_lb_addr = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0), $lb_host_2])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_loopback_routable_address" $f_lb_addr ["E_DUPLICATE_ROUTABLE_ADDRESS"]))

        # 5. Negative-DENY: NRestarts > 0
        let restart_h1 = ($base.track_b.hosts | get 0 | upsert services.molten.n_restarts 2)
        let f_restarts = ($base | upsert track_b.hosts [$restart_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_service_nrestarts_nonzero" $f_restarts ["E_SERVICE_NRESTARTS_NONZERO"]))

        # 6. Negative-DENY: Nix / non-/mantle/store binary
        let nix_bin_h1 = ($base.track_b.hosts | get 0 | upsert kiln2_binary_path "/nix/store/0000abcd-kiln2/bin/kiln2")
        let f_nix_bin = ($base | upsert track_b.hosts [$nix_bin_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_non_mantle_store_binary" $f_nix_bin ["E_HOST_BINARY_NOT_MANTLE_STORE"]))

        # 7. Negative-DENY: nix_invocations > 0
        let nix_inv_h1 = ($base.track_b.hosts | get 0 | upsert nix_invocations 1)
        let f_nix_inv = ($base | upsert track_b.hosts [$nix_inv_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_nix_invocations_nonzero" $f_nix_inv ["E_HOST_NIX_INVOCATIONS_NONZERO"]))

        # 8. Negative-DENY: nix_store_elf_refs_remaining > 0
        let nix_elf_h2 = ($base.track_b.hosts | get 1 | upsert nix_store_elf_refs_remaining 4)
        let f_nix_elf = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0), $nix_elf_h2])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_nix_elf_refs_nonzero" $f_nix_elf ["E_HOST_NIX_ELF_REFS_NONZERO"]))

        # 9. Negative-DENY: non-static / glibc binary target
        let dyn_h1 = ($base.track_b.hosts | get 0 | upsert static_musl false | upsert binary_target "x86_64-unknown-linux-gnu")
        let f_dyn_bin = ($base | upsert track_b.hosts [$dyn_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_dynamic_non_musl_binary" $f_dyn_bin ["E_HOST_BINARY_NOT_STATIC_MUSL"]))

        # 10. Negative-DENY: local SQLite usage
        let sql_h1 = ($base.track_b.hosts | get 0 | upsert local_sqlite_detected true)
        let f_sqlite = ($base | upsert track_b.local_sqlite_detected true | upsert track_b.hosts [$sql_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_local_sqlite_usage" $f_sqlite ["E_HOST_LOCAL_SQLITE_DETECTED"]))

        # 11. Negative-DENY: inactive molten.service
        let down_molten_h1 = ($base.track_b.hosts | get 0 | upsert services.molten.active_state "activating" | upsert services.molten.healthy false)
        let f_down_molten = ($base | upsert track_b.hosts [$down_molten_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_inactive_molten_service" $f_down_molten ["E_SERVICE_INACTIVE_OR_UNHEALTHY"]))

        # 12. Negative-DENY: inactive molten-fabric.service
        let down_fab_h2 = ($base.track_b.hosts | get 1 | upsert services.molten_fabric.active_state "inactive" | upsert services.molten_fabric.healthy false)
        let f_down_fab = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0), $down_fab_h2])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_inactive_molten_fabric_service" $f_down_fab ["E_SERVICE_INACTIVE_OR_UNHEALTHY"]))

        # 13. Negative-DENY: unreachable aspen-vault.service
        let down_vault_h1 = ($base.track_b.hosts | get 0 | upsert services.aspen_vault.reachable false | upsert services.aspen_vault.healthy false)
        let f_down_vault = ($base | upsert track_b.hosts [$down_vault_h1, ($base.track_b.hosts | get 1)])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_unreachable_aspen_vault_service" $f_down_vault ["E_SERVICE_INACTIVE_OR_UNHEALTHY"]))

        # 14. Negative-DENY: /nix/store service ExecStart
        let nix_svc_h2 = ($base.track_b.hosts | get 1 | upsert services.aspen_vault.exec_path "/nix/store/abcd-aspen-vault/bin/aspen-vault")
        let f_nix_svc = ($base | upsert track_b.hosts [($base.track_b.hosts | get 0), $nix_svc_h2])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_nix_store_service_exec" $f_nix_svc ["E_SERVICE_NIX_STORE_EXEC"]))

        # 15. Negative-DENY: failing claims domain + overlap rejection skipped
        let f_bad_claims = ($base | upsert track_b.five_domains.claims.passed false | upsert track_b.five_domains.claims.overlap_rejection_verified false)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_failing_claims_domain" $f_bad_claims ["E_DOMAIN_FAILED", "E_CLAIMS_INVARIANT_FAILED"]))

        # 16. Negative-DENY: host_drains Uncertain halt skipped
        let f_bad_drains = ($base | upsert track_b.five_domains.host_drains.uncertain_halt_verified false)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_host_drains_uncertain_halt_skipped" $f_bad_drains ["E_HOST_DRAINS_INVARIANT_FAILED"]))

        # 17. Negative-DENY: omitted native domain (merge_train)
        let f_omit_mt = ($base | upsert track_b.five_domains ($base.track_b.five_domains | reject merge_train))
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_omitted_merge_train_domain" $f_omit_mt ["E_DOMAIN_OMITTED"]))

        # 18. Negative-DENY: COCKPIT_DTO_SCHEMA_BLAKE3 drift
        let drifted_b3 = (b3-digest "drifted-cockpit-schema" | str replace "b3:" "")
        let f_dto_drift = ($base | upsert track_b.five_domains.cockpit_gui_dtos.schema_blake3 $drifted_b3)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_cockpit_dto_schema_blake3_drift" $f_dto_drift ["E_COCKPIT_DTO_SCHEMA_DRIFT"]))

        # 19. Negative-DENY: Cockpit stream monotonicity violation
        let f_stream_mono = ($base | upsert track_b.five_domains.cockpit_gui_dtos.stream_sequences [0, 4, 2, 5])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_cockpit_stream_monotonicity_regression" $f_stream_mono ["E_COCKPIT_STREAM_MONOTONICITY_VIOLATION"]))

        # 20. Negative-DENY: cairn_lifecycle findings > 0
        let f_bad_cairn = ($base | upsert track_b.five_domains.cairn_lifecycle.cairn_validate_findings 2)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_cairn_lifecycle_findings_nonzero" $f_bad_cairn ["E_CAIRN_LIFECYCLE_INVARIANT_FAILED"]))

        # 21. Negative-DENY: Track A chaoscontrol-explore bugs_found > 0
        let f_ta_bugs = ($base | upsert track_a.bugs_found 1)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_track_a_bugs_found_nonzero" $f_ta_bugs ["E_TRACK_A_BUGS_FOUND"]))

        # 22. Negative-DENY: Track A chaoscontrol-explore exit_code != 0
        let f_ta_exit = ($base | upsert track_a.exit_code 1)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_track_a_exit_code_nonzero" $f_ta_exit ["E_TRACK_A_EXIT_NONZERO"]))

        # 23. Negative-DENY: missing Track A section
        let f_ta_missing = ($base | reject track_a)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_track_a_missing" $f_ta_missing ["E_TRACK_A_MISSING"]))

        # 24. Negative-DENY: cassette_replay provenance substitution
        let f_cassette = ($base | upsert track_b.provenance_class "cassette_replay")
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_cassette_replay_provenance_substitution" $f_cassette ["E_PROVENANCE_SUBSTITUTION", "E_TRACK_B_PROVENANCE_SUBSTITUTION"]))

        # 25. Negative-DENY: VM provenance substitution for Track B
        let f_vm_sub = ($base | upsert track_b.provenance_class "deterministic_chaoscontrol_vm")
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_vm_provenance_substitution_for_track_b" $f_vm_sub ["E_TRACK_B_PROVENANCE_SUBSTITUTION"]))

        # 26. Negative-DENY: repeated-hex placeholder digest (constructed dynamically so source has zero placeholder literals)
        let synthetic_placeholder = $"b3:(("" | fill -c "1" -w 64))"
        let f_placeholder = ($base | upsert track_a.run_summary_digest $synthetic_placeholder)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_placeholder_digest_in_track_a" $f_placeholder ["E_TRACK_A_DIGEST_INVALID_OR_PLACEHOLDER", "E_PLACEHOLDER_DIGEST"]))

        # 27. Negative-DENY: empty non_claims
        let f_empty_nc = ($base | upsert non_claims [])
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_empty_non_claims" $f_empty_nc ["E_NON_CLAIMS_EMPTY"]))

        # 28. Negative-DENY: Mneme strict check failed
        let f_mneme = ($base | upsert governance.mneme_strict_consistent false | upsert governance.mneme_diagnostics_count 1)
        $passed = ($passed | append (assert-deny $verify_script $tmp_dir "deny_mneme_check_failed" $f_mneme ["E_MNEME_CHECK_FAILED"]))

        # 29. Verify checked-in live qualification bundle under --strict matches its recorded verdict
        let live_bundle = ($root | path join "evidence" "phase2-dual-track-qualification.json")
        if ($live_bundle | path exists) {
            let expected_admitted = ((open $live_bundle).admitted? | default false)
            let live_res = (^nu $verify_script --bundle $live_bundle --strict --json | complete)
            let live_doc = (try { $live_res.stdout | from json } catch { null })
            if $live_doc == null {
                error make { msg: "[FAIL] live bundle verification did not emit valid JSON verdict" }
            }
            if $expected_admitted {
                if ($live_res.exit_code != 0) or (($live_doc.admitted? | default false) != true) or (($live_doc.violation_count? | default (-1)) != 0) or (($live_doc.admitted_qualification_digest? | default null) == null) {
                    error make { msg: $"[FAIL] admitted live bundle failed --strict verification: ($live_res.stdout)" }
                }
                $passed = ($passed | append $"PASS [ADMIT-LIVE] live two-host dual-track bundle passes --strict [hosts=($live_doc.fresh_physical_host_count), digest=($live_doc.admitted_qualification_digest)]")
            } else {
                if ($live_res.exit_code == 0) or (($live_doc.admitted? | default true) != false) {
                    error make { msg: "[FAIL] non-admitted live bundle unexpectedly passed --strict" }
                }
                $passed = ($passed | append $"PASS [DENY-LIVE] honest live baseline bundle fails closed under --strict [violations=($live_doc.violation_count)]")
            }
        }

        for line in $passed {
            print $line
        }
        print $"PASS: shadow-convergence verification harness [($passed | length) cases verified]"
        ""
    } catch {|err|
        $err.msg? | default ($err | to text)
    })

    try { rm -rf $tmp_dir } catch { }

    if not ($err_msg | is-empty) {
        print -e $err_msg
        exit 1
    }
}
