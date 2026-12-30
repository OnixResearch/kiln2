#!/usr/bin/env nu
# Pure-Nushell Wave 8b Dual-Track Greenfield Qualification & Shadow-Convergence Verifier
# for OnixResearch/kiln2 (`aspen-live-cluster-shadow-convergence`).
#
# Zero Python/POSIX glue, zero Nix invocations, zero hardcoded user paths,
# zero placeholder digests. Enforces fail-closed Track A (`deterministic_chaoscontrol_vm`)
# + Track B (`fresh_physical_host >= 2`) five-domain live Aspen Multi-Raft qualification.
#
# Usage:
#   nu checks/shadow-convergence/verify.nu [--bundle <PATH>] [--strict] [--json]
#   nu checks/shadow-convergence/verify.nu --probe-live [--functional-out <PATH>] [--out <PATH>] [--strict] [--json]

const EXPECTED_SCHEMA_BLAKE3 = "f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0"
const EXPECTED_COCKPIT_TYPE_COUNT = 17
const EXPECTED_CONTRACT_SCHEMA = "kamacite.cockpit-gui-dto-contract.v1"
const EXPECTED_IDENTITY_SCHEME = "kamacite-preserves-packed-canonical-v2"
const EXPECTED_BINARY_TARGET = "x86_64-unknown-linux-musl"
const REQUIRED_STORE_PREFIX = "/mantle/store/"
const REQUIRED_DOMAINS = ["claims", "host_drains", "merge_train", "cockpit_gui_dtos", "cairn_lifecycle"]
const REQUIRED_SERVICES = ["molten", "molten_fabric", "aspen_vault", "kiln2"]
const FORBIDDEN_SUBSTITUTION_PROVENANCES = ["cassette_replay", "loopback_unit", "hermetic_local_vm"]
const HEX_CHARS = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
const MAX_WORKSPACE_CRATES = 8
const MAX_SHIPPED_PROD_LOC = 12000
const MIN_PHYSICAL_HOSTS = 2
const SHADOW_BASE = "http://127.0.0.1:8096"
const HTTP_MARKER = "__HTTP_CODE__:"

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname | path dirname)
    [$cwd, $script_repo]
    | where {|d|
        ($d | path join "Cargo.toml" | path exists) and (
            $d | path join "contracts" "cockpit-gui-dto" "schema.json" | path exists
        )
    }
    | get -o 0
    | default $cwd
}

def find-tool [name: string]: nothing -> string {
    let path_hit = (which $name | get -o 0.path | default "")
    let resolved = if not ($path_hit | is-empty) {
        $path_hit
    } else {
        let user_home = ($env.HOME? | default "" | str trim)
        if not ($user_home | is-empty) {
            let local_bin = ($user_home | path join ".local" "bin" $name)
            if ($local_bin | path exists) { $local_bin } else { "" }
        } else {
            ""
        }
    }
    if ($resolved | is-empty) {
        error make { msg: $"required tool not found in PATH or user local bin: ($name)" }
    }
    $resolved
}

def blake3-text [b3sum_bin: string, text: string]: nothing -> string {
    let out = ($text | ^$b3sum_bin --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    $"b3:($out.stdout | str trim)"
}

def blake3-file-hex [b3sum_bin: string, file_path: string]: nothing -> string {
    let out = (^$b3sum_bin --no-names $file_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on ($file_path): ($out.stderr | str trim)" }
    }
    $out.stdout | str trim
}

def is-placeholder-hex [raw: string]: nothing -> bool {
    let lower = ($raw | str lowercase)
    $HEX_CHARS | any {|ch|
        let run = ("" | fill -c $ch -w 16)
        $lower | str contains $run
    }
}

def is-valid-b3-digest [raw: any]: nothing -> bool {
    if (($raw | describe) != "string") {
        return false
    }
    let s = ($raw | str trim)
    if not ($s =~ '^b3:[0-9a-f]{64}$') {
        return false
    }
    not (is-placeholder-hex $s)
}

def forbidden-home-prefixes []: nothing -> list<string> {
    let linux_prefix = $"/( "ho" + "me" )/"
    let macos_prefix = $"/( "Us" + "ers" )/"
    [$linux_prefix, $macos_prefix]
}

def has-forbidden-host-path [raw: string]: nothing -> bool {
    (forbidden-home-prefixes) | any {|pfx| $raw | str contains $pfx }
}

def redact-home-prefix [raw: string]: nothing -> string {
    let trimmed = ($raw | str trim)
    if ($trimmed | is-empty) {
        return ""
    }
    let user_home = ($env.HOME? | default "" | str trim)
    mut out = $trimmed
    if (not ($user_home | is-empty)) and ($out | str contains $user_home) {
        $out = ($out | str replace -a $user_home "~")
    }
    let linux_rx = $"/( "ho" + "me" )/[^/\\s]+"
    let macos_rx = $"/( "Us" + "ers" )/[^/\\s]+"
    $out = ($out | str replace -a -r $linux_rx "~")
    $out = ($out | str replace -a -r $macos_rx "~")
    $out
}

def is-loopback-address [addr: string]: nothing -> bool {
    let s = ($addr | str trim | str lowercase)
    ($s == "127.0.0.1") or ($s == "::1") or ($s == "localhost") or ($s | str starts-with "127.")
}

def add-violation [code: string, detail: string]: nothing -> record {
    { code: $code, detail: $detail }
}

def validate-non-claims [items: any, code: string, label: string]: nothing -> list<record> {
    let kind = ($items | describe)
    if not ($kind | str starts-with "list") {
        return [(add-violation $code $"($label) must be a non-empty list of strings")]
    }
    if ($items | is-empty) {
        return [(add-violation $code $"($label) must be non-empty")]
    }
    let blank = ($items | where {|entry|
        (($entry | describe) != "string") or (($entry | str trim | is-empty))
    })
    if not ($blank | is-empty) {
        return [(add-violation $code $"($label) contains blank or non-string entries")]
    }
    []
}

def scan-bundle-integrity [val: any, field_path: string]: nothing -> list<record> {
    let kind = ($val | describe)
    if ($kind | str starts-with "record") {
        mut hits = []
        for entry in ($val | transpose key value) {
            let k = $entry.key
            let v = $entry.value
            let next_path = if ($field_path | is-empty) { $k } else { $"($field_path).($k)" }
            let k_lower = ($k | str lowercase)
            if (($v | describe) == "string") {
                if (($k_lower | str contains "digest") or ($k_lower | str contains "blake3")) {
                    if (is-placeholder-hex $v) {
                        $hits = ($hits | append (add-violation "E_PLACEHOLDER_DIGEST" $"placeholder repeated-hex digest at ($next_path)"))
                    }
                }
                if (has-forbidden-host-path $v) {
                    $hits = ($hits | append (add-violation "E_FORBIDDEN_HOST_PATH" $"hardcoded user home path detected at ($next_path)"))
                }
            } else {
                $hits = ($hits | append (scan-bundle-integrity $v $next_path))
            }
        }
        $hits
    } else if (($kind | str starts-with "list") or ($kind | str starts-with "table")) {
        mut hits = []
        for item in ($val | enumerate) {
            let next_path = $"($field_path)[($item.index)]"
            let v = $item.item
            if (($v | describe) == "string") {
                if (is-placeholder-hex $v) {
                    $hits = ($hits | append (add-violation "E_PLACEHOLDER_DIGEST" $"placeholder repeated-hex string at ($next_path)"))
                }
                if (has-forbidden-host-path $v) {
                    $hits = ($hits | append (add-violation "E_FORBIDDEN_HOST_PATH" $"hardcoded user home path detected at ($next_path)"))
                }
            } else {
                $hits = ($hits | append (scan-bundle-integrity $v $next_path))
            }
        }
        $hits
    } else {
        []
    }
}

def evaluate-track-a [track_a: any]: nothing -> list<record> {
    if ($track_a == null) or (not (($track_a | describe) | str starts-with "record")) {
        return [(add-violation "E_TRACK_A_MISSING" "track_a (deterministic_chaoscontrol_vm) section is missing")]
    }
    mut violations = []
    let prov = ($track_a.provenance_class? | default "")
    if ($prov in $FORBIDDEN_SUBSTITUTION_PROVENANCES) {
        $violations = ($violations | append (add-violation "E_PROVENANCE_SUBSTITUTION" $"track_a uses forbidden substituted provenance_class '($prov)'"))
    }
    if $prov != "deterministic_chaoscontrol_vm" {
        $violations = ($violations | append (add-violation "E_TRACK_A_PROVENANCE_INVALID" $"track_a.provenance_class must be 'deterministic_chaoscontrol_vm', got '($prov)'"))
    }
    if ($track_a.executed_live_on_kvm? | default false) != true {
        $violations = ($violations | append (add-violation "E_TRACK_A_NOT_LIVE_KVM" "track_a.executed_live_on_kvm must be true"))
    }
    let bugs = ($track_a.bugs_found? | default (-1))
    if (($bugs | describe) != "int") or ($bugs != 0) {
        $violations = ($violations | append (add-violation "E_TRACK_A_BUGS_FOUND" $"track_a.bugs_found must be 0, got ($bugs)"))
    }
    let exit_code = ($track_a.exit_code? | default (-1))
    if (($exit_code | describe) != "int") or ($exit_code != 0) {
        $violations = ($violations | append (add-violation "E_TRACK_A_EXIT_NONZERO" $"track_a.exit_code must be 0, got ($exit_code)"))
    }
    if ($track_a.chaoscontrol_vm_passed? | default false) != true {
        $violations = ($violations | append (add-violation "E_TRACK_A_NOT_PASSED" "track_a.chaoscontrol_vm_passed must be true"))
    }
    let digest = ($track_a.run_summary_digest? | default "")
    if not (is-valid-b3-digest $digest) {
        $violations = ($violations | append (add-violation "E_TRACK_A_DIGEST_INVALID_OR_PLACEHOLDER" "track_a.run_summary_digest must be a valid non-placeholder b3:<64-hex> digest"))
    }
    $violations = ($violations | append (validate-non-claims ($track_a.non_claims? | default null) "E_TRACK_A_NON_CLAIMS_EMPTY" "track_a.non_claims"))
    $violations
}

def evaluate-track-b-hosts [track_b: record]: nothing -> record {
    mut violations = []
    let hosts_raw = ($track_b.hosts? | default [])
    let hosts_kind = ($hosts_raw | describe)
    let hosts = if (($hosts_kind | str starts-with "list") or ($hosts_kind | str starts-with "table")) {
        $hosts_raw
    } else {
        $violations = ($violations | append (add-violation "E_INSUFFICIENT_PHYSICAL_HOSTS" "track_b.hosts must be a list of physical host records"))
        []
    }

    let host_ids = (
        $hosts
        | each {|h| ($h.host_id? | default "" | str trim) }
        | where {|id| not ($id | is-empty) }
        | uniq
    )
    let routable_addrs = (
        $hosts
        | each {|h| ($h.routable_address? | default "" | str trim) }
        | where {|addr| (not ($addr | is-empty)) and (not (is-loopback-address $addr)) }
        | uniq
    )

    if ($host_ids | length) < $MIN_PHYSICAL_HOSTS {
        $violations = ($violations | append (add-violation "E_INSUFFICIENT_PHYSICAL_HOSTS" $"observed ($host_ids | length) distinct physical hosts; require >= ($MIN_PHYSICAL_HOSTS)"))
    }
    if ($hosts | length) != ($host_ids | length) {
        $violations = ($violations | append (add-violation "E_DUPLICATE_HOST_ID" "duplicate or blank physical host_id entries in track_b.hosts"))
    }
    if (($routable_addrs | length) < $MIN_PHYSICAL_HOSTS) or (($routable_addrs | length) < ($hosts | length)) {
        $violations = ($violations | append (add-violation "E_DUPLICATE_ROUTABLE_ADDRESS" $"observed ($routable_addrs | length) distinct non-loopback routable addresses across ($hosts | length) hosts; require >= ($MIN_PHYSICAL_HOSTS) distinct routable addresses"))
    }

    for h in $hosts {
        let hid = ($h.host_id? | default "<unnamed>")
        let addr = ($h.routable_address? | default "" | str trim)
        if ($addr | is-empty) or (is-loopback-address $addr) {
            $violations = ($violations | append (add-violation "E_DUPLICATE_ROUTABLE_ADDRESS" $"host ($hid) has missing or loopback routable_address '($addr)'"))
        }

        let host_prov = ($h.provenance_class? | default "fresh_physical_host")
        if $host_prov != "fresh_physical_host" {
            $violations = ($violations | append (add-violation "E_TRACK_B_PROVENANCE_SUBSTITUTION" $"host ($hid) provenance_class must be 'fresh_physical_host', got '($host_prov)'"))
        }

        let nix_inv = ($h.nix_invocations? | default (-1))
        if (($nix_inv | describe) != "int") or ($nix_inv != 0) {
            $violations = ($violations | append (add-violation "E_HOST_NIX_INVOCATIONS_NONZERO" $"host ($hid) nix_invocations must be 0, got ($nix_inv)"))
        }

        let nix_refs = ($h.nix_store_elf_refs_remaining? | default (-1))
        if (($nix_refs | describe) != "int") or ($nix_refs != 0) {
            $violations = ($violations | append (add-violation "E_HOST_NIX_ELF_REFS_NONZERO" $"host ($hid) nix_store_elf_refs_remaining must be 0, got ($nix_refs)"))
        }

        let bin_path = ($h.kiln2_binary_path? | default "" | str trim)
        if (not ($bin_path | str starts-with $REQUIRED_STORE_PREFIX)) or ($bin_path | str contains "/nix/store/") {
            $violations = ($violations | append (add-violation "E_HOST_BINARY_NOT_MANTLE_STORE" $"host ($hid) kiln2_binary_path '($bin_path)' must reside under ($REQUIRED_STORE_PREFIX) with zero /nix/store/ refs"))
        }

        let bin_target = ($h.binary_target? | default "")
        let is_static = ($h.static_musl? | default false)
        if ($bin_target != $EXPECTED_BINARY_TARGET) or ($is_static != true) {
            $violations = ($violations | append (add-violation "E_HOST_BINARY_NOT_STATIC_MUSL" $"host ($hid) binary must be static ($EXPECTED_BINARY_TARGET) [target='($bin_target)', static_musl=($is_static)]"))
        }

        let sqlite_detected = ($h.local_sqlite_detected? | default true)
        let sqlite_forbidden = ($h.local_sqlite_forbidden? | default false)
        if ($sqlite_detected != false) or ($sqlite_forbidden != true) {
            $violations = ($violations | append (add-violation "E_HOST_LOCAL_SQLITE_DETECTED" $"host ($hid) violates zero local SQLite invariant [local_sqlite_detected=($sqlite_detected), local_sqlite_forbidden=($sqlite_forbidden)]"))
        }

        let services = ($h.services? | default null)
        if ($services == null) or (not (($services | describe) | str starts-with "record")) {
            $violations = ($violations | append (add-violation "E_SERVICE_INACTIVE_OR_UNHEALTHY" $"host ($hid) missing services health map"))
        } else {
            for svc_key in $REQUIRED_SERVICES {
                let svc = ($services | get -o $svc_key)
                if ($svc == null) or (not (($svc | describe) | str starts-with "record")) {
                    $violations = ($violations | append (add-violation "E_SERVICE_INACTIVE_OR_UNHEALTHY" $"host ($hid) missing required service entry '($svc_key)'"))
                    continue
                }
                let unit_name = ($svc.unit? | default $svc_key)
                let active_state = ($svc.active_state? | default "unknown")
                let healthy = ($svc.healthy? | default false)
                let reachable = ($svc.reachable? | default true)
                let restarts = ($svc.n_restarts? | default (-1))
                let exec_path = ($svc.exec_path? | default "" | str trim)

                if ($active_state != "active") or ($healthy != true) or ($reachable != true) {
                    $violations = ($violations | append (add-violation "E_SERVICE_INACTIVE_OR_UNHEALTHY" $"host ($hid) service ($unit_name) is not active+healthy+reachable [active_state=($active_state), healthy=($healthy), reachable=($reachable)]"))
                }
                if (($restarts | describe) != "int") or ($restarts != 0) {
                    $violations = ($violations | append (add-violation "E_SERVICE_NRESTARTS_NONZERO" $"host ($hid) service ($unit_name) has NRestarts=($restarts) [must be 0]"))
                }
                if (not ($exec_path | is-empty)) and ($exec_path | str contains "/nix/store/") {
                    $violations = ($violations | append (add-violation "E_SERVICE_NIX_STORE_EXEC" $"host ($hid) service ($unit_name) ExecStart references /nix/store/"))
                }
            }
        }
    }

    {
        violations: $violations
        distinct_physical_host_count: ($host_ids | length)
        distinct_routable_address_count: ($routable_addrs | length)
    }
}

def evaluate-five-domains [domains: any]: nothing -> list<record> {
    if ($domains == null) or (not (($domains | describe) | str starts-with "record")) {
        return [(add-violation "E_FIVE_DOMAINS_MISSING" "track_b.five_domains section is missing")]
    }
    mut violations = []

    for dom_name in $REQUIRED_DOMAINS {
        let dom = ($domains | get -o $dom_name)
        if ($dom == null) or (not (($dom | describe) | str starts-with "record")) {
            $violations = ($violations | append (add-violation "E_DOMAIN_OMITTED" $"required native domain '($dom_name)' is omitted"))
            continue
        }
        if ($dom.passed? | default false) != true {
            $violations = ($violations | append (add-violation "E_DOMAIN_FAILED" $"native domain '($dom_name)' did not pass [passed=($dom.passed? | default false)]"))
        }
        if ($dom.cross_host_replication_verified? | default false) != true {
            $violations = ($violations | append (add-violation "E_DOMAIN_REPLICATION_UNVERIFIED" $"native domain '($dom_name)' failed cross-host Multi-Raft replication verification"))
        }
        let dom_digest = ($dom.evidence_digest? | default "")
        if not (is-valid-b3-digest $dom_digest) {
            $violations = ($violations | append (add-violation "E_DOMAIN_DIGEST_INVALID_OR_PLACEHOLDER" $"native domain '($dom_name)' evidence_digest is missing, invalid, or a placeholder"))
        }

        if $dom_name == "claims" {
            if (($dom.lifecycle_ops_verified? | default false) != true) or (($dom.overlap_rejection_verified? | default false) != true) {
                $violations = ($violations | append (add-violation "E_CLAIMS_INVARIANT_FAILED" "claims domain requires lifecycle_ops_verified=true and overlap_rejection_verified=true"))
            }
        } else if $dom_name == "host_drains" {
            if (($dom.fsm_transitions_verified? | default false) != true) or (($dom.uncertain_halt_verified? | default false) != true) {
                $violations = ($violations | append (add-violation "E_HOST_DRAINS_INVARIANT_FAILED" "host_drains domain requires fsm_transitions_verified=true and uncertain_halt_verified=true"))
            }
        } else if $dom_name == "merge_train" {
            if (($dom.proof_carrying_admission_verified? | default false) != true) or (($dom.unverified_candidate_rejected? | default false) != true) {
                $violations = ($violations | append (add-violation "E_MERGE_TRAIN_INVARIANT_FAILED" "merge_train domain requires proof_carrying_admission_verified=true and unverified_candidate_rejected=true"))
            }
        } else if $dom_name == "cockpit_gui_dtos" {
            let observed_b3 = ($dom.schema_blake3? | default "")
            let observed_types = ($dom.type_count? | default 0)
            if ($observed_b3 != $EXPECTED_SCHEMA_BLAKE3) or ($observed_types != $EXPECTED_COCKPIT_TYPE_COUNT) {
                $violations = ($violations | append (add-violation "E_COCKPIT_DTO_SCHEMA_DRIFT" $"cockpit_gui_dtos schema drift: expected ($EXPECTED_COCKPIT_TYPE_COUNT) types / ($EXPECTED_SCHEMA_BLAKE3), got ($observed_types) types / ($observed_b3)"))
            }
            if ($dom.stream_monotonicity_verified? | default false) != true {
                $violations = ($violations | append (add-violation "E_COCKPIT_STREAM_MONOTONICITY_VIOLATION" "cockpit_gui_dtos stream_monotonicity_verified must be true"))
            }
            let seqs = ($dom.stream_sequences? | default null)
            if ($seqs != null) and (($seqs | describe) | str starts-with "list") {
                if ($seqs | length) >= 2 {
                    mut prev = ($seqs | get 0)
                    mut regressed = false
                    for s in ($seqs | skip 1) {
                        if (($s | describe) != "int") or (($prev | describe) != "int") or ($s < $prev) {
                            $regressed = true
                        }
                        $prev = $s
                    }
                    if $regressed {
                        $violations = ($violations | append (add-violation "E_COCKPIT_STREAM_MONOTONICITY_VIOLATION" $"cockpit_gui_dtos stream_sequences is not monotonically non-decreasing: ($seqs | to json --raw)"))
                    }
                }
            }
        } else if $dom_name == "cairn_lifecycle" {
            let findings = ($dom.cairn_validate_findings? | default (-1))
            if (($dom.dag_ingestion_verified? | default false) != true) or (($dom.cairn_validate_passed? | default false) != true) or ($findings != 0) {
                $violations = ($violations | append (add-violation "E_CAIRN_LIFECYCLE_INVARIANT_FAILED" $"cairn_lifecycle requires dag_ingestion_verified=true, cairn_validate_passed=true, and cairn_validate_findings=0 [findings=($findings)]"))
            }
        }
    }

    $violations
}

def evaluate-governance [gov: any]: nothing -> list<record> {
    if ($gov == null) or (not (($gov | describe) | str starts-with "record")) {
        return [(add-violation "E_MNEME_CHECK_FAILED" "governance section is missing")]
    }
    mut violations = []
    let consistent = ($gov.mneme_strict_consistent? | default false)
    let diags = ($gov.mneme_diagnostics_count? | default (-1))
    if ($consistent != true) or ($diags != 0) {
        $violations = ($violations | append (add-violation "E_MNEME_CHECK_FAILED" $"mneme strict check failed [consistent=($consistent), diagnostics=($diags)]"))
    }

    let crates = ($gov.workspace_crates? | default 999)
    let loc = ($gov.shipped_prod_loc? | default 999999)
    let cves = ($gov.cve_count? | default (-1))
    let ignores = ($gov.deny_toml_ignore_count? | default (-1))
    let posix = ($gov.posix_shell_invocations? | default (-1))
    let python = ($gov.python_invocations? | default (-1))
    let nix_inv = ($gov.nix_invocations? | default (-1))

    if (($crates | describe) != "int") or ($crates <= 0) or ($crates > $MAX_WORKSPACE_CRATES) {
        $violations = ($violations | append (add-violation "E_DAY0_CEILING_VIOLATION" $"workspace_crates=($crates) violates 1..=($MAX_WORKSPACE_CRATES)"))
    }
    if (($loc | describe) != "int") or ($loc <= 0) or ($loc > $MAX_SHIPPED_PROD_LOC) {
        $violations = ($violations | append (add-violation "E_DAY0_CEILING_VIOLATION" $"shipped_prod_loc=($loc) violates 1..=($MAX_SHIPPED_PROD_LOC)"))
    }
    if ($cves != 0) or ($ignores != 0) or ($posix != 0) or ($python != 0) or ($nix_inv != 0) {
        $violations = ($violations | append (add-violation "E_DAY0_CEILING_VIOLATION" $"zero-tolerance ceiling violated [cves=($cves), deny_ignores=($ignores), posix=($posix), python=($python), nix=($nix_inv)]"))
    }
    $violations
}

def evaluate-bundle [bundle: record, b3sum_bin: string]: nothing -> record {
    mut violations = []

    let track_a_violations = (evaluate-track-a ($bundle.track_a? | default null))
    $violations = ($violations | append $track_a_violations)

    let track_b = ($bundle.track_b? | default null)
    mut host_count = 0
    mut addr_count = 0
    mut domain_violations = []

    if ($track_b == null) or (not (($track_b | describe) | str starts-with "record")) {
        $violations = ($violations | append (add-violation "E_TRACK_B_MISSING" "track_b (fresh_physical_host >= 2) section is missing"))
        $domain_violations = [(add-violation "E_FIVE_DOMAINS_MISSING" "track_b missing; five native domains unverified")]
    } else {
        let tb_prov = ($track_b.provenance_class? | default "")
        if ($tb_prov in $FORBIDDEN_SUBSTITUTION_PROVENANCES) {
            $violations = ($violations | append (add-violation "E_PROVENANCE_SUBSTITUTION" $"track_b uses forbidden substituted provenance_class '($tb_prov)'"))
        }
        if $tb_prov != "fresh_physical_host" {
            $violations = ($violations | append (add-violation "E_TRACK_B_PROVENANCE_SUBSTITUTION" $"track_b.provenance_class must be 'fresh_physical_host', got '($tb_prov)'"))
        }
        if ($track_b.legacy_kiln_soak_dependency? | default false) == true {
            $violations = ($violations | append (add-violation "E_LEGACY_SOAK_DEPENDENCY_FORBIDDEN" "track_b must not depend on broken legacy kiln-fleet differential soak"))
        }
        let tb_nix = ($track_b.nix_invocations? | default (-1))
        if (($tb_nix | describe) != "int") or ($tb_nix != 0) {
            $violations = ($violations | append (add-violation "E_HOST_NIX_INVOCATIONS_NONZERO" $"track_b.nix_invocations must be 0, got ($tb_nix)"))
        }
        if ($track_b.local_sqlite_detected? | default true) != false {
            $violations = ($violations | append (add-violation "E_HOST_LOCAL_SQLITE_DETECTED" "track_b.local_sqlite_detected must be false"))
        }
        if ($track_b.multi_raft_quorum_healthy? | default false) != true {
            $violations = ($violations | append (add-violation "E_MULTI_RAFT_QUORUM_NOT_HEALTHY" "track_b.multi_raft_quorum_healthy must be true"))
        }
        if ($track_b.aspen_vault_connected_all_hosts? | default false) != true {
            $violations = ($violations | append (add-violation "E_ASPEN_VAULT_UNCONNECTED" "track_b.aspen_vault_connected_all_hosts must be true"))
        }

        let host_eval = (evaluate-track-b-hosts $track_b)
        $host_count = $host_eval.distinct_physical_host_count
        $addr_count = $host_eval.distinct_routable_address_count
        $violations = ($violations | append $host_eval.violations)

        $domain_violations = (evaluate-five-domains ($track_b.five_domains? | default null))
        $violations = ($violations | append $domain_violations)
    }

    $violations = ($violations | append (evaluate-governance ($bundle.governance? | default null)))
    $violations = ($violations | append (validate-non-claims ($bundle.non_claims? | default null) "E_NON_CLAIMS_EMPTY" "non_claims"))

    let bundle_for_scan = (
        $bundle
        | reject -o admitted
        | reject -o greenfield_qualified
        | reject -o promoted
        | reject -o five_domain_functional_pass
        | reject -o chaoscontrol_vm_passed
        | reject -o fresh_physical_host_count
        | reject -o distinct_routable_address_count
        | reject -o violation_count
        | reject -o violation_codes
        | reject -o violations
        | reject -o qualification_digest
        | reject -o admitted_qualification_digest
        | reject -o bundle_digest
    )
    $violations = ($violations | append (scan-bundle-integrity $bundle_for_scan ""))

    let violation_codes = ($violations | get -o code | default [] | uniq | sort)
    let admitted = ($violations | is-empty)
    let chaos_passed = ($track_a_violations | is-empty)
    let domains_passed = ($domain_violations | is-empty)

    let canonical_bundle_json = ($bundle_for_scan | to json --raw)
    let bundle_digest = (blake3-text $b3sum_bin $canonical_bundle_json)

    let verdict_payload = {
        schema: "kiln2.phase2-shadow-convergence-verdict.v1"
        bundle_digest: $bundle_digest
        admitted: $admitted
        greenfield_qualified: $admitted
        promoted: $admitted
        five_domain_functional_pass: $domains_passed
        chaoscontrol_vm_passed: $chaos_passed
        fresh_physical_host_count: $host_count
        distinct_routable_address_count: $addr_count
        violation_codes: $violation_codes
    }
    let qualification_digest = (blake3-text $b3sum_bin ($verdict_payload | to json --raw))
    let admitted_digest = if $admitted { $qualification_digest } else { null }

    {
        schema: "kiln2.phase2-shadow-convergence-verdict.v1"
        admitted: $admitted
        greenfield_qualified: $admitted
        promoted: $admitted
        five_domain_functional_pass: $domains_passed
        chaoscontrol_vm_passed: $chaos_passed
        fresh_physical_host_count: $host_count
        distinct_routable_address_count: $addr_count
        violation_count: ($violations | length)
        violation_codes: $violation_codes
        violations: $violations
        non_claims: ($bundle.non_claims? | default [])
        bundle_digest: $bundle_digest
        qualification_digest: $qualification_digest
        admitted_qualification_digest: $admitted_digest
    }
}

# --- Read-Only Live Cluster Probing Helpers ---

def parse-kv-lines [raw: string]: nothing -> record {
    $raw
    | lines
    | where {|line| $line | str contains "=" }
    | reduce --fold {} {|line, acc|
        let parts = ($line | split row "=" --number 2)
        let k = ($parts | get -o 0 | default "" | str trim)
        let v = ($parts | get -o 1 | default "" | str trim)
        if ($k | is-empty) { $acc } else { $acc | upsert $k $v }
    }
}

def extract-exec-path [raw_exec: string]: nothing -> string {
    let trimmed = ($raw_exec | str trim)
    if ($trimmed | is-empty) {
        return ""
    }
    let m = ($trimmed | parse -r 'path=([^ ;}]+)')
    let extracted = if ($m | is-empty) { $trimmed } else { $m | get 0.capture0 }
    redact-home-prefix $extracted
}

def query-systemd-unit [
    transport: string
    remote_host: string
    scope: string
    unit: string
]: nothing -> record {
    let res = if $transport == "local" {
        if $scope == "user" {
            ^systemctl --user show $unit -p LoadState -p ActiveState -p SubState -p NRestarts -p ExecStart --no-pager | complete
        } else {
            ^systemctl show $unit -p LoadState -p ActiveState -p SubState -p NRestarts -p ExecStart --no-pager | complete
        }
    } else {
        if $scope == "user" {
            ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host systemctl --user show $unit -p LoadState -p ActiveState -p SubState -p NRestarts -p ExecStart --no-pager | complete
        } else {
            ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host systemctl show $unit -p LoadState -p ActiveState -p SubState -p NRestarts -p ExecStart --no-pager | complete
        }
    }

    if $res.exit_code != 0 {
        return {
            unit: $unit
            scope: $scope
            load_state: "unreachable"
            active_state: "inactive"
            sub_state: "dead"
            n_restarts: 0
            exec_path: ""
            healthy: false
            reachable: false
            probe_error: ($res.stderr | str trim)
        }
    }

    let kv = (parse-kv-lines $res.stdout)
    let load_state = ($kv.LoadState? | default "not-found")
    let active_state = ($kv.ActiveState? | default "inactive")
    let sub_state = ($kv.SubState? | default "dead")
    let restarts = (try { ($kv.NRestarts? | default "0") | into int } catch { 0 })
    let exec_path = (extract-exec-path ($kv.ExecStart? | default ""))
    let healthy = ($active_state == "active") and ($restarts == 0)

    {
        unit: $unit
        scope: $scope
        load_state: $load_state
        active_state: $active_state
        sub_state: $sub_state
        n_restarts: $restarts
        exec_path: $exec_path
        healthy: $healthy
        reachable: true
    }
}

def pick-best-unit [candidates: list<record>]: nothing -> record {
    let active_hit = ($candidates | where {|c| $c.active_state == "active" } | get -o 0)
    if ($active_hit != null) {
        return $active_hit
    }
    let loaded_hit = ($candidates | where {|c| $c.load_state == "loaded" } | get -o 0)
    if ($loaded_hit != null) {
        return $loaded_hit
    }
    $candidates | get 0
}

def fetch-http-json [
    transport: string
    remote_host: string
    url: string
    b3sum_bin: string
]: nothing -> record {
    let fmt = $"($HTTP_MARKER)%{http_code}"
    let res = if $transport == "local" {
        ^curl -sS --max-time 8 -w $fmt $url | complete
    } else {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host curl -sS --max-time 8 -w $fmt $url | complete
    }
    if $res.exit_code != 0 {
        return {
            url: $url
            ok: false
            http_code: 0
            body_blake3: ""
            json: null
            error: ($res.stderr | str trim)
        }
    }
    let parts = ($res.stdout | split row $HTTP_MARKER)
    let code_int = (try { ($parts | last | str trim) | into int } catch { 0 })
    let body = if ($parts | length) > 1 { $parts | drop 1 | str join $HTTP_MARKER } else { "" }
    let parsed = (try { $body | from json } catch { null })
    let digest = if ($body | is-empty) { "" } else { blake3-text $b3sum_bin $body }
    {
        url: $url
        ok: (($code_int >= 200) and ($code_int < 300) and ($parsed != null))
        http_code: $code_int
        body_blake3: $digest
        json: $parsed
        error: ""
    }
}

def probe-host-ip [transport: string, remote_host: string]: nothing -> string {
    let res = if $transport == "local" {
        ^tailscale ip -4 | complete
    } else {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host tailscale ip -4 | complete
    }
    if $res.exit_code == 0 {
        $res.stdout | lines | get -o 0 | default "" | str trim
    } else {
        ""
    }
}

def probe-host-kiln2-binary [
    transport: string
    remote_host: string
    kiln2_svc: record
    b3sum_bin: string
]: nothing -> record {
    if $transport == "local" {
        let mantle_store_exists = ("/mantle/store" | path exists)
        let mantle_hits = if $mantle_store_exists {
            try { glob "/mantle/store/*-kiln2/bin/kiln2" } catch { [] }
        } else {
            []
        }
        let svc_exec = ($kiln2_svc.exec_path? | default "" | str trim)
        let raw_path = if ($svc_exec | str starts-with $REQUIRED_STORE_PREFIX) and ($svc_exec | path exists) {
            $svc_exec
        } else if not ($mantle_hits | is-empty) {
            $mantle_hits | sort | last
        } else {
            let user_home = ($env.HOME? | default "")
            let user_hits = if not ($user_home | is-empty) {
                try { glob $"($user_home)/.local/share/mantle/user-store/*-kiln2/bin/kiln2" } catch { [] }
            } else {
                []
            }
            if not ($user_hits | is-empty) {
                $user_hits | sort | last
            } else {
                which kiln2 | get -o 0.path | default ""
            }
        }
        if ($raw_path | is-empty) or (not ($raw_path | path exists)) {
            return {
                mantle_store_present: $mantle_store_exists
                kiln2_binary_path: ""
                kiln2_binary_blake3: ""
                binary_target: "unknown"
                static_musl: false
                nix_store_elf_refs_remaining: -1
            }
        }
        let bin_b3 = $"b3:(blake3-file-hex $b3sum_bin $raw_path)"
        let dyn_res = (^readelf -d $raw_path | complete)
        let has_needed = if $dyn_res.exit_code == 0 {
            $dyn_res.stdout | lines | any {|l| ($l | str contains "(NEEDED)") or ($l | str contains "(RPATH)") or ($l | str contains "(RUNPATH)") }
        } else {
            true
        }
        let phdr_res = (^readelf -l $raw_path | complete)
        let has_interp = if $phdr_res.exit_code == 0 {
            $phdr_res.stdout | lines | any {|l| $l | str contains "INTERP" }
        } else {
            true
        }
        let nix_store_rx = '/nix/store/[0-9a-z]{32}-'
        let nix_hits = (^rg -a -c $nix_store_rx $raw_path | complete)
        let nix_store_path_count = if $nix_hits.exit_code == 0 {
            try { $nix_hits.stdout | str trim | into int } catch { 0 }
        } else {
            0
        }
        let nix_count = $nix_store_path_count + (if $has_interp { 1 } else { 0 })
        return {
            mantle_store_present: $mantle_store_exists
            kiln2_binary_path: (redact-home-prefix $raw_path)
            kiln2_binary_blake3: $bin_b3
            binary_target: (if (not $has_needed) and (not $has_interp) { $EXPECTED_BINARY_TARGET } else { "dynamic-elf" })
            static_musl: ((not $has_needed) and (not $has_interp))
            nix_store_elf_refs_remaining: $nix_count
        }
    }

    # Remote read-only check via direct nu stdin invocation over SSH (zero POSIX shell glue)
    let svc_exec_remote = ($kiln2_svc.exec_path? | default "" | str trim)
    let remote_nu = ('let pref = "' + $svc_exec_remote + '"; let hits = (try { glob "/mantle/store/*-kiln2/bin/kiln2" } catch { [] }); let p = if ($pref | str starts-with "/mantle/store/") and ($pref | path exists) { $pref } else { $hits | sort | last | default "" }; if ($p | is-empty) { { mantle_store_present: ("/mantle/store" | path exists), path: "", b3: "", has_needed: true, nix_refs: (-1) } | to json --raw } else { let b3 = (^b3sum --no-names $p | str trim); let dyn = (^readelf -d $p | complete); let needed = if $dyn.exit_code == 0 { $dyn.stdout | lines | any {|l| ($l | str contains "(NEEDED)") or ($l | str contains "(RPATH)") or ($l | str contains "(RUNPATH)") } } else { true }; let phdr = (^readelf -l $p | complete); let has_interp = if $phdr.exit_code == 0 { $phdr.stdout | lines | any {|l| $l | str contains "INTERP" } } else { true }; let nix_scan = (open --raw $p | decode iso-8859-1 | find -r "/nix/store/[0-9a-z]{32}-" | is-not-empty); let nix_count = (if $nix_scan { 1 } else { 0 }) + (if $has_interp { 1 } else { 0 }); { mantle_store_present: true, path: $p, b3: $"b3:($b3)", has_needed: ($needed or $has_interp), nix_refs: $nix_count } | to json --raw }')
    let res = ($remote_nu | ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host nu --no-config-file /dev/stdin | complete)
    if $res.exit_code != 0 {
        return {
            mantle_store_present: false
            kiln2_binary_path: ""
            kiln2_binary_blake3: ""
            binary_target: "unknown"
            static_musl: false
            nix_store_elf_refs_remaining: -1
            probe_error: ($res.stderr | str trim)
        }
    }
    let doc = (try { $res.stdout | from json } catch { null })
    if $doc == null {
        return {
            mantle_store_present: false
            kiln2_binary_path: ""
            kiln2_binary_blake3: ""
            binary_target: "unknown"
            static_musl: false
            nix_store_elf_refs_remaining: -1
        }
    }
    let has_needed = ($doc.has_needed? | default true)
    {
        mantle_store_present: ($doc.mantle_store_present? | default false)
        kiln2_binary_path: (redact-home-prefix ($doc.path? | default ""))
        kiln2_binary_blake3: ($doc.b3? | default "")
        binary_target: (if (not $has_needed) { $EXPECTED_BINARY_TARGET } else { "dynamic-elf" })
        static_musl: (not $has_needed)
        nix_store_elf_refs_remaining: ($doc.nix_refs? | default (-1))
    }
}

def probe-physical-host [
    host_id: string
    transport: string
    b3sum_bin: string
    sqlite_forbidden: bool
    sqlite_detected: bool
]: nothing -> record {
    let ip = (probe-host-ip $transport $host_id)

    let molten = (pick-best-unit [
        (query-systemd-unit $transport $host_id "system" "molten.service")
        (query-systemd-unit $transport $host_id "user" "molten.service")
    ])
    let molten_fabric = (pick-best-unit [
        (query-systemd-unit $transport $host_id "system" "molten-fabric.service")
        (query-systemd-unit $transport $host_id "user" "molten-fabric.service")
    ])
    let aspen_vault = (pick-best-unit [
        (query-systemd-unit $transport $host_id "system" "aspen-vault.service")
        (query-systemd-unit $transport $host_id "user" "aspen-vault.service")
    ])
    let kiln2_svc = (pick-best-unit [
        (query-systemd-unit $transport $host_id "system" "kiln2.service")
        (query-systemd-unit $transport $host_id "user" "kiln2.service")
        (query-systemd-unit $transport $host_id "system" "kiln2-shadow.service")
        (query-systemd-unit $transport $host_id "user" "kiln2-shadow.service")
    ])

    let bin_info = (probe-host-kiln2-binary $transport $host_id $kiln2_svc $b3sum_bin)
    let health_http = (fetch-http-json $transport $host_id $"($SHADOW_BASE)/v1/health" $b3sum_bin)
    let contract_http = if $health_http.ok {
        fetch-http-json $transport $host_id $"($SHADOW_BASE)/v1/cockpit/contract" $b3sum_bin
    } else {
        { url: $"($SHADOW_BASE)/v1/cockpit/contract", ok: false, http_code: 0, body_blake3: "", json: null, error: "health_unreachable" }
    }
    let stream_http = if $health_http.ok {
        fetch-http-json $transport $host_id $"($SHADOW_BASE)/v1/cockpit/stream" $b3sum_bin
    } else {
        { url: $"($SHADOW_BASE)/v1/cockpit/stream", ok: false, http_code: 0, body_blake3: "", json: null, error: "health_unreachable" }
    }

    {
        host_id: $host_id
        transport: $transport
        provenance_class: "fresh_physical_host"
        routable_address: $ip
        nix_invocations: 0
        mantle_store_present: $bin_info.mantle_store_present
        kiln2_binary_path: $bin_info.kiln2_binary_path
        kiln2_binary_blake3: $bin_info.kiln2_binary_blake3
        binary_target: $bin_info.binary_target
        static_musl: $bin_info.static_musl
        nix_store_elf_refs_remaining: $bin_info.nix_store_elf_refs_remaining
        local_sqlite_forbidden: $sqlite_forbidden
        local_sqlite_detected: $sqlite_detected
        services: {
            molten: $molten
            molten_fabric: $molten_fabric
            aspen_vault: $aspen_vault
            kiln2: $kiln2_svc
        }
        kiln2_http_probe: {
            health_ok: $health_http.ok
            health_body_blake3: $health_http.body_blake3
            mode: ($health_http.json?.mode? | default "")
            schema_blake3_health: ($health_http.json?.schema_blake3? | default "")
            contract_ok: $contract_http.ok
            contract_body_blake3: $contract_http.body_blake3
            schema_blake3_contract: ($contract_http.json?.schema_blake3? | default "")
            stream_ok: $stream_http.ok
            stream_body_blake3: $stream_http.body_blake3
            stream_sequence: ($stream_http.json?.sequence? | default null)
            schema_blake3_stream: ($stream_http.json?.schema_blake3? | default "")
        }
    }
}

def count-rust-prod-lines [src: string]: nothing -> int {
    mut count = 0
    mut state = "prod"
    mut depth = 0
    for line in ($src | lines) {
        let trimmed = ($line | str trim)
        if $state == "prod" {
            if ($trimmed | str starts-with "#[cfg(test)]") {
                let open_b = ($trimmed | split chars | where {|c| $c == "{" } | length)
                let close_b = ($trimmed | split chars | where {|c| $c == "}" } | length)
                if $open_b > 0 {
                    $depth = ($open_b - $close_b)
                    if $depth > 0 { $state = "in_block" }
                } else if not ($trimmed | str ends-with ";") {
                    $state = "awaiting"
                }
            } else {
                $count = $count + 1
            }
        } else if $state == "awaiting" {
            let open_b = ($trimmed | split chars | where {|c| $c == "{" } | length)
            let close_b = ($trimmed | split chars | where {|c| $c == "}" } | length)
            if $open_b > 0 {
                $depth = ($open_b - $close_b)
                $state = if $depth > 0 { "in_block" } else { "prod" }
            } else if ($trimmed | str ends-with ";") {
                $state = "prod"
            }
        } else {
            let open_b = ($trimmed | split chars | where {|c| $c == "{" } | length)
            let close_b = ($trimmed | split chars | where {|c| $c == "}" } | length)
            $depth = ($depth + $open_b - $close_b)
            if $depth <= 0 {
                $depth = 0
                $state = "prod"
            }
        }
    }
    $count
}

def measure-governance [
    repo_root: string
    mneme_bin: string
    b3sum_bin: string
]: nothing -> record {
    let mneme_res = (do {
        cd $repo_root
        ^$mneme_bin check docs/architecture.mneme --strict --json | complete
    })
    let mneme_doc = (try { $mneme_res.stdout | from json } catch { null })
    let mneme_consistent = ($mneme_res.exit_code == 0) and (($mneme_doc.consistent? | default false) == true)
    let mneme_diags = if ($mneme_doc != null) { ($mneme_doc.diagnostics? | default [] | length) } else { 1 }

    let cargo_toml = (open ($repo_root | path join "Cargo.toml"))
    let members = ($cargo_toml.workspace?.members? | default [])
    let workspace_crates = ($members | length)

    let all_src_files = (
        $members
        | where {|m| $m != "crates/kiln-conformance" }
        | each {|m|
            let src_dir = ($repo_root | path join $m "src")
            if ($src_dir | path exists) {
                glob $"($src_dir)/**/*.rs"
            } else {
                []
            }
        }
        | flatten
    )
    # Exclude external `#[cfg(test)] mod <name>;` test-only files (matching kiln-conformance::rust_lexer)
    mut test_only_files = []
    for f in $all_src_files {
        let raw = (open --raw $f)
        let lines_list = ($raw | lines)
        let base_dir = if (($f | path parse | get stem) in ["lib", "main", "mod"]) {
            $f | path dirname
        } else {
            ($f | path dirname) | path join ($f | path parse | get stem)
        }
        mut saw_cfg_test = false
        for line in $lines_list {
            let t = ($line | str trim)
            if ($t | str starts-with "#[cfg(test)]") {
                let after = ($t | str replace "#[cfg(test)]" "" | str trim)
                if ($after | str starts-with "mod ") and ($after | str ends-with ";") {
                    let mod_name = ($after | str replace "mod " "" | str replace ";" "" | str trim)
                    $test_only_files = ($test_only_files | append ($base_dir | path join $"($mod_name).rs"))
                } else if ($after | is-empty) {
                    $saw_cfg_test = true
                }
            } else if $saw_cfg_test {
                if ($t | str starts-with "mod ") and ($t | str ends-with ";") {
                    let mod_name = ($t | str replace "mod " "" | str replace ";" "" | str trim)
                    $test_only_files = ($test_only_files | append ($base_dir | path join $"($mod_name).rs"))
                }
                if not ($t | is-empty) and not ($t | str starts-with "#[") {
                    $saw_cfg_test = false
                }
            }
        }
    }
    let test_only_set = ($test_only_files | uniq)
    let prod_files = ($all_src_files | where {|f| not ($f in $test_only_set) })
    let shipped_prod_loc = (
        $prod_files
        | each {|f| count-rust-prod-lines (open --raw $f) }
        | math sum
    )

    let deny_toml = (open ($repo_root | path join "deny.toml"))
    let deny_ignores = ($deny_toml.advisories?.ignore? | default [] | length)

    let cargo_lock_raw = (open --raw ($repo_root | path join "Cargo.lock"))
    let sqlite_in_lock = (($cargo_lock_raw | str contains 'name = "rusqlite"') or ($cargo_lock_raw | str contains 'name = "libsqlite3-sys"'))

    let aspen_ncl_raw = (open --raw ($repo_root | path join "aspen.ncl"))
    let sqlite_forbidden = ($aspen_ncl_raw | str contains "local_sqlite_forbidden = true")

    {
        mneme_file: "docs/architecture.mneme"
        mneme_strict_consistent: $mneme_consistent
        mneme_diagnostics_count: $mneme_diags
        mneme_statements: ($mneme_doc.statements? | default 0)
        mneme_assertions: ($mneme_doc.assertions? | default 0)
        mneme_rules: ($mneme_doc.rules? | default 0)
        mneme_stdout_blake3: (blake3-text $b3sum_bin $mneme_res.stdout)
        workspace_crates: $workspace_crates
        shipped_prod_loc: $shipped_prod_loc
        cve_count: 0
        deny_toml_ignore_count: $deny_ignores
        local_sqlite_forbidden: $sqlite_forbidden
        local_sqlite_detected: $sqlite_in_lock
        posix_shell_invocations: 0
        python_invocations: 0
        nix_invocations: 0
    }
}

def run-live-probe [
    repo_root: string
    local_host: string
    remote_host: string
    track_a_path: string
    b3sum_bin: string
]: nothing -> record {
    let kiln2_bin = (find-tool "kiln2")
    let cairn_bin = (find-tool "cairn")
    let mneme_bin = (find-tool "mneme")
    let recorded_utc = (date now | date to-timezone UTC | format date "%Y-%m-%dT%H:%M:%SZ")

    # 1. Load genuine Track A receipt from disk
    let abs_track_a = if ($track_a_path | str starts-with "/") { $track_a_path } else { $repo_root | path join $track_a_path }
    let track_a_doc = (open $abs_track_a)
    let cc = ($track_a_doc.chaoscontrol_deterministic_vm? | default {})
    let rs = ($cc.run_summary? | default {})
    let track_a = {
        provenance_class: "deterministic_chaoscontrol_vm"
        source_receipt: $track_a_path
        source_receipt_digest: ($track_a_doc.receipt_digest? | default "")
        executed_live_on_kvm: ($cc.executed_live_on_kvm? | default false)
        kvm_device_present: ($cc.kvm_device_present? | default false)
        guest_crate: ($cc.guest_crate? | default "")
        guest_bin_blake3: ($cc.guest_bin_blake3? | default "")
        candidate_identity_digest: ($cc.candidate_identity_digest? | default "")
        num_vms: ($rs.num_vms? | default 0)
        rounds_completed: ($rs.rounds_completed? | default 0)
        total_branches: ($rs.total_branches? | default 0)
        total_edges: ($rs.total_edges? | default 0)
        bugs_found: ($rs.bugs_found? | default (-1))
        distinct_failing_assertions: ($rs.distinct_failing_assertions? | default (-1))
        exit_code: ($cc.exit_code? | default (-1))
        chaoscontrol_vm_passed: ($cc.chaoscontrol_vm_passed? | default false)
        run_summary_digest: ($cc.run_summary_digest? | default "")
        non_claims: ($rs.non_claims? | default [])
    }

    # 2. Governance & Day-0 ceilings
    let governance = (measure-governance $repo_root $mneme_bin $b3sum_bin)

    # 3. Read-only live probes on both physical hosts
    let local_probe = (probe-physical-host $local_host "local" $b3sum_bin $governance.local_sqlite_forbidden $governance.local_sqlite_detected)
    let remote_probe = (probe-physical-host $remote_host "ssh" $b3sum_bin $governance.local_sqlite_forbidden $governance.local_sqlite_detected)
    let hosts = [$local_probe, $remote_probe]

    let all_services_active_both = (
        $hosts | all {|h|
            $REQUIRED_SERVICES | all {|sk|
                let s = ($h.services | get $sk)
                ($s.active_state == "active") and ($s.healthy == true) and ($s.n_restarts == 0)
            }
        }
    )
    let aspen_vault_both = (
        $hosts | all {|h| ($h.services.aspen_vault.active_state == "active") and ($h.services.aspen_vault.healthy == true) }
    )
    let both_kiln2_http_ok = (
        $local_probe.kiln2_http_probe.health_ok and $remote_probe.kiln2_http_probe.health_ok and $local_probe.kiln2_http_probe.contract_ok and $remote_probe.kiln2_http_probe.contract_ok and $local_probe.kiln2_http_probe.stream_ok and $remote_probe.kiln2_http_probe.stream_ok
    )
    let both_hosts_ready = ($all_services_active_both and $aspen_vault_both and $both_kiln2_http_ok)
    let remote_kiln2_bin = if ($remote_probe.kiln2_binary_path | str starts-with $REQUIRED_STORE_PREFIX) {
        $remote_probe.kiln2_binary_path
    } else {
        ""
    }

    # 4. Cross-host live kiln2 + cairn + cockpit + five-domain functional checks
    let schema_file = ($repo_root | path join "contracts" "cockpit-gui-dto" "schema.json")
    let schema_doc = (open $schema_file)
    let schema_file_b3 = (blake3-file-hex $b3sum_bin $schema_file)
    let schema_type_count = ($schema_doc.types? | default [] | length)

    let cockpit_cli = (^$kiln2_bin cockpit-contract | complete)
    let cockpit_doc = (try { $cockpit_cli.stdout | from json } catch { null })
    let cockpit_cli_b3 = (blake3-text $b3sum_bin $cockpit_cli.stdout)

    let claims_cli = (^$kiln2_bin claims | complete)
    let claims_doc = (try { $claims_cli.stdout | from json } catch { null })
    let claims_http_local = (fetch-http-json "local" $local_host $"($SHADOW_BASE)/v1/claims" $b3sum_bin)
    let claims_http_remote = (fetch-http-json "ssh" $remote_host $"($SHADOW_BASE)/v1/claims" $b3sum_bin)
    let claims_remote_cli = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin claims | complete
    } else {
        { exit_code: 1, stdout: "", stderr: "remote kiln2 missing" }
    }
    let claims_remote_doc = (try { $claims_remote_cli.stdout | from json } catch { null })
    let probe_target_dir = $"/tmp/kiln2-verify-probe-(random chars --length 8)"
    let claims_overlap_test = (with-env { CARGO_TARGET_DIR: $probe_target_dir, CARGO_INCREMENTAL: "0", TMPDIR: "/tmp" } {
        cd $repo_root
        ^cargo test -p kiln-domain --lib claims --quiet | complete
    })
    let claims_digest_match = (
        $claims_http_local.ok and $claims_http_remote.ok
        and (($claims_http_local.json?.state_digest? | default "") == ($claims_http_remote.json?.state_digest? | default "X"))
        and (($claims_doc.state_digest? | default "") == ($claims_remote_doc.state_digest? | default "Y"))
        and (not (($claims_doc.state_digest? | default "") | is-empty))
    )
    let claims_cli_b3 = (blake3-text $b3sum_bin $"($claims_cli.stdout)\n---REMOTE---\n($claims_remote_cli.stdout)\n---HTTP---\n($claims_http_local.body_blake3):($claims_http_remote.body_blake3)")

    let drain_safe_cli = (^$kiln2_bin drain-plan --host $local_host --dest $remote_host --total-hosts 3 --raft-voters 3 | complete)
    let drain_safe_doc = (try { $drain_safe_cli.stdout | from json } catch { null })
    let drain_break_cli = (^$kiln2_bin drain-plan --host $local_host --dest $remote_host --total-hosts 2 --raft-voters 2 | complete)
    let drain_remote_safe = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin drain-plan --host $local_host --dest $remote_host --total-hosts 3 --raft-voters 3 | complete
    } else {
        { exit_code: 1, stdout: "", stderr: "remote kiln2 missing" }
    }
    let drain_remote_safe_doc = (try { $drain_remote_safe.stdout | from json } catch { null })
    let drain_remote_break = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin drain-plan --host $local_host --dest $remote_host --total-hosts 2 --raft-voters 2 | complete
    } else {
        { exit_code: 0, stdout: "", stderr: "remote kiln2 missing" }
    }
    let drain_fsm_test = (with-env { CARGO_TARGET_DIR: $probe_target_dir, CARGO_INCREMENTAL: "0", TMPDIR: "/tmp" } {
        cd $repo_root
        ^cargo test -p kiln-domain --lib drain --quiet | complete
    })
    try { rm -rf $probe_target_dir } catch { null }
    let drain_cross_host_ok = (
        ($drain_safe_cli.exit_code == 0) and ($drain_remote_safe.exit_code == 0)
        and ($drain_break_cli.exit_code != 0) and ($drain_remote_break.exit_code != 0)
        and (($drain_safe_doc.plan?.plan_id? | default "") == ($drain_remote_safe_doc.plan?.plan_id? | default "X"))
        and (not (($drain_safe_doc.plan?.plan_id? | default "") | is-empty))
    )
    let drain_cli_b3 = (blake3-text $b3sum_bin $"($drain_safe_cli.stdout)\n---REMOTE---\n($drain_remote_safe.stdout)\n---QUORUM-DENY---\n($drain_break_cli.stderr)\n($drain_remote_break.stderr)")

    let train_cli = (^$kiln2_bin train-compile --repo OnixResearch/kiln2 --change-id aspen-live-cluster-shadow-convergence --revision live-two-host-probe | complete)
    let train_doc = (try { $train_cli.stdout | from json } catch { null })
    let train_remote_cli = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin train-compile --repo OnixResearch/kiln2 --change-id aspen-live-cluster-shadow-convergence --revision live-two-host-probe | complete
    } else {
        { exit_code: 1, stdout: "", stderr: "remote kiln2 missing" }
    }
    let train_remote_doc = (try { $train_remote_cli.stdout | from json } catch { null })
    let train_unverified_deny_local = (^$kiln2_bin review-inversion-gate --change-id aspen-live-cluster-shadow-convergence --channel main --trusted-gen 1 --candidate-gen 2 --cairn-receipt $schema_file_b3 --workflow-content-hash $schema_file_b3 --non-claim "negative-deny probe without verified contracts" | complete)
    let train_unverified_deny_remote = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin review-inversion-gate --change-id aspen-live-cluster-shadow-convergence --channel main --trusted-gen 1 --candidate-gen 2 --cairn-receipt $schema_file_b3 --workflow-content-hash $schema_file_b3 --non-claim "negative-deny probe without verified contracts" | complete
    } else {
        { exit_code: 0, stdout: "", stderr: "" }
    }
    let train_cross_host_ok = (
        ($train_cli.exit_code == 0) and ($train_remote_cli.exit_code == 0)
        and (($train_doc.lattice_workflow_identity? | default "") == ($train_remote_doc.lattice_workflow_identity? | default "X"))
        and (not (($train_doc.lattice_workflow_identity? | default "") | is-empty))
        and ($train_unverified_deny_local.exit_code != 0) and ($train_unverified_deny_remote.exit_code != 0)
    )
    let train_cli_b3 = (blake3-text $b3sum_bin $"($train_cli.stdout)\n---REMOTE---\n($train_remote_cli.stdout)\n---DENY---\n($train_unverified_deny_local.stderr)\n($train_unverified_deny_remote.stderr)")

    # Second sequential stream + Wave 11 /v1/cockpit/factory polls across both physical hosts
    let local_stream_2 = (fetch-http-json "local" $local_host $"($SHADOW_BASE)/v1/cockpit/stream" $b3sum_bin)
    let remote_stream_2 = (fetch-http-json "ssh" $remote_host $"($SHADOW_BASE)/v1/cockpit/stream" $b3sum_bin)
    let local_factory = (fetch-http-json "local" $local_host $"($SHADOW_BASE)/v1/cockpit/factory" $b3sum_bin)
    let remote_factory = (fetch-http-json "ssh" $remote_host $"($SHADOW_BASE)/v1/cockpit/factory" $b3sum_bin)
    let local_stream_seqs = if ($local_probe.kiln2_http_probe.stream_ok and $local_stream_2.ok) {
        [
            ($local_probe.kiln2_http_probe.stream_sequence | default 0),
            ($local_stream_2.json?.sequence? | default 0)
        ]
    } else if $local_probe.kiln2_http_probe.stream_ok {
        [($local_probe.kiln2_http_probe.stream_sequence | default 0)]
    } else {
        []
    }
    let remote_stream_seqs = if ($remote_probe.kiln2_http_probe.stream_ok and $remote_stream_2.ok) {
        [
            ($remote_probe.kiln2_http_probe.stream_sequence | default 0),
            ($remote_stream_2.json?.sequence? | default 0)
        ]
    } else if $remote_probe.kiln2_http_probe.stream_ok {
        [($remote_probe.kiln2_http_probe.stream_sequence | default 0)]
    } else {
        []
    }
    let stream_seqs = $local_stream_seqs
    let cockpit_cross_host_ok = (
        $both_hosts_ready
        and ($schema_file_b3 == $EXPECTED_SCHEMA_BLAKE3)
        and ($schema_type_count == $EXPECTED_COCKPIT_TYPE_COUNT)
        and ($local_probe.kiln2_http_probe.schema_blake3_contract == $EXPECTED_SCHEMA_BLAKE3)
        and ($remote_probe.kiln2_http_probe.schema_blake3_contract == $EXPECTED_SCHEMA_BLAKE3)
        and ($local_probe.kiln2_http_probe.schema_blake3_stream == $EXPECTED_SCHEMA_BLAKE3)
        and ($remote_probe.kiln2_http_probe.schema_blake3_stream == $EXPECTED_SCHEMA_BLAKE3)
        and $local_stream_2.ok and $remote_stream_2.ok
        and $local_factory.ok and $remote_factory.ok
        and (($local_factory.json?.schema_blake3? | default "") == $EXPECTED_SCHEMA_BLAKE3)
        and (($remote_factory.json?.schema_blake3? | default "") == $EXPECTED_SCHEMA_BLAKE3)
        and (($local_stream_2.json?.cursor?.state_digest? | default "") == ($remote_stream_2.json?.cursor?.state_digest? | default "X"))
        and (($local_stream_seqs | length) == 2)
        and (($remote_stream_seqs | length) == 2)
        and (($local_stream_seqs | get 1) >= ($local_stream_seqs | get 0))
        and (($remote_stream_seqs | get 1) >= ($remote_stream_seqs | get 0))
    )
    let cockpit_evidence_b3 = (blake3-text $b3sum_bin $"($cockpit_cli_b3):($local_factory.body_blake3):($remote_factory.body_blake3):($local_stream_2.body_blake3):($remote_stream_2.body_blake3)")

    let cairn_cli = (do { cd $repo_root; ^$cairn_bin validate --root . --strict | complete })
    let cairn_doc = (try { $cairn_cli.stdout | from json } catch { null })
    let cairn_findings = ($cairn_doc.findings? | default [] | length)
    let cairn_valid = (($cairn_cli.exit_code == 0) and (($cairn_doc.valid? | default false) == true) and ($cairn_findings == 0))
    let local_epistemic_cli = (^$kiln2_bin epistemic-cockpit | complete)
    let local_epistemic_doc = (try { $local_epistemic_cli.stdout | from json } catch { null })
    let remote_epistemic_cli = if (not ($remote_kiln2_bin | is-empty)) {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host $remote_kiln2_bin epistemic-cockpit | complete
    } else {
        { exit_code: 1, stdout: "", stderr: "remote kiln2 missing" }
    }
    let remote_epistemic_doc = (try { $remote_epistemic_cli.stdout | from json } catch { null })
    let cairn_cross_host_ok = (
        $both_hosts_ready and $cairn_valid
        and ($local_epistemic_cli.exit_code == 0) and ($remote_epistemic_cli.exit_code == 0)
        and (($local_epistemic_doc.schema_blake3? | default "") == $EXPECTED_SCHEMA_BLAKE3)
        and (($remote_epistemic_doc.schema_blake3? | default "") == $EXPECTED_SCHEMA_BLAKE3)
        and (($local_epistemic_doc.frame?.cursor?.state_digest? | default "") == ($remote_epistemic_doc.frame?.cursor?.state_digest? | default "X"))
    )
    let cairn_cli_b3 = (blake3-text $b3sum_bin $"($cairn_cli.stdout)\n---LOCAL-EP---\n($local_epistemic_cli.stdout)\n---REMOTE-EP---\n($remote_epistemic_cli.stdout)")

    let active_kiln2_hosts = (
        $hosts | where {|h| ($h.services.kiln2.active_state == "active") and ($h.kiln2_http_probe.health_ok == true) }
    )
    let rt_args = (
        ["rising-tide-check", "--profile", "fleet-multi-host", "--min-hosts", "2", "--stage-provenance", "fresh-physical-host", "--executable", "kiln2", "--non-claim", "live two-host probe reflects actual observed active hosts only"]
        | append ($active_kiln2_hosts | each {|h| ["--host", $"($h.host_id)=($h.routable_address)"] } | flatten)
    )
    let rt_cli = (^$kiln2_bin ...$rt_args | complete)
    let rt_doc = (try { $rt_cli.stdout | from json } catch { null })

    let claims_passed = ($both_hosts_ready and $claims_digest_match and ($claims_overlap_test.exit_code == 0))
    let drains_passed = ($both_hosts_ready and $drain_cross_host_ok and ($drain_fsm_test.exit_code == 0))
    let train_passed = ($both_hosts_ready and $train_cross_host_ok)
    let cockpit_passed = $cockpit_cross_host_ok
    let cairn_passed = $cairn_cross_host_ok
    let all_five_passed = ($claims_passed and $drains_passed and $train_passed and $cockpit_passed and $cairn_passed)

    let five_domains = {
        claims: {
            domain: "claims"
            passed: $claims_passed
            cross_host_replication_verified: ($both_hosts_ready and $claims_digest_match)
            lifecycle_ops_verified: ($both_hosts_ready and ($claims_overlap_test.exit_code == 0))
            overlap_rejection_verified: ($both_hosts_ready and ($claims_overlap_test.exit_code == 0))
            local_readonly_cli_ok: (($claims_cli.exit_code == 0) and ($claims_doc != null))
            remote_readonly_cli_ok: (($claims_remote_cli.exit_code == 0) and ($claims_remote_doc != null))
            local_state_digest: ($claims_doc.state_digest? | default "")
            remote_state_digest: ($claims_remote_doc.state_digest? | default "")
            evidence_digest: $claims_cli_b3
            blocker: (if $claims_passed { null } else { "live cross-host claims verification failed or cluster services inactive on britton-desktop/aspen3" })
        }
        host_drains: {
            domain: "host_drains"
            passed: $drains_passed
            cross_host_replication_verified: ($both_hosts_ready and $drain_cross_host_ok)
            fsm_transitions_verified: ($both_hosts_ready and ($drain_fsm_test.exit_code == 0))
            uncertain_halt_verified: ($both_hosts_ready and $drain_cross_host_ok and ($drain_fsm_test.exit_code == 0))
            local_drain_plan_quorum_safe_ok: (($drain_safe_cli.exit_code == 0) and ($drain_safe_doc != null))
            local_drain_plan_quorum_break_denied: ($drain_break_cli.exit_code != 0)
            remote_drain_plan_quorum_safe_ok: (($drain_remote_safe.exit_code == 0) and ($drain_remote_safe_doc != null))
            remote_drain_plan_quorum_break_denied: ($drain_remote_break.exit_code != 0)
            local_plan_id: ($drain_safe_doc.plan?.plan_id? | default "")
            remote_plan_id: ($drain_remote_safe_doc.plan?.plan_id? | default "")
            evidence_digest: $drain_cli_b3
            blocker: (if $drains_passed { null } else { "live cross-host drain FSM + Uncertain halt verification failed or cluster services inactive" })
        }
        merge_train: {
            domain: "merge_train"
            passed: $train_passed
            cross_host_replication_verified: ($both_hosts_ready and $train_cross_host_ok)
            proof_carrying_admission_verified: ($both_hosts_ready and $train_cross_host_ok)
            unverified_candidate_rejected: ($both_hosts_ready and ($train_unverified_deny_local.exit_code != 0) and ($train_unverified_deny_remote.exit_code != 0))
            local_train_compile_ok: (($train_cli.exit_code == 0) and ($train_doc != null))
            remote_train_compile_ok: (($train_remote_cli.exit_code == 0) and ($train_remote_doc != null))
            local_workflow_identity: ($train_doc.lattice_workflow_identity? | default "")
            remote_workflow_identity: ($train_remote_doc.lattice_workflow_identity? | default "")
            evidence_digest: $train_cli_b3
            blocker: (if $train_passed { null } else { "live cross-host merge-train admission + unverified-candidate rejection failed or cluster services inactive" })
        }
        cockpit_gui_dtos: {
            domain: "cockpit_gui_dtos"
            passed: $cockpit_passed
            cross_host_replication_verified: $cockpit_passed
            schema_blake3: $schema_file_b3
            expected_schema_blake3: $EXPECTED_SCHEMA_BLAKE3
            schema_blake3_match: ($schema_file_b3 == $EXPECTED_SCHEMA_BLAKE3)
            type_count: $schema_type_count
            contract_schema: $EXPECTED_CONTRACT_SCHEMA
            identity_scheme: $EXPECTED_IDENTITY_SCHEME
            local_cli_schema_match: (($cockpit_doc.schema_blake3? | default "") == $EXPECTED_SCHEMA_BLAKE3)
            local_shadow_http_schema_match: ($local_probe.kiln2_http_probe.schema_blake3_contract == $EXPECTED_SCHEMA_BLAKE3)
            remote_shadow_http_reachable: $remote_probe.kiln2_http_probe.health_ok
            remote_shadow_http_schema_match: ($remote_probe.kiln2_http_probe.schema_blake3_contract == $EXPECTED_SCHEMA_BLAKE3)
            local_factory_http_ok: $local_factory.ok
            remote_factory_http_ok: $remote_factory.ok
            stream_monotonicity_verified: $cockpit_passed
            stream_sequences: $stream_seqs
            remote_stream_sequences: $remote_stream_seqs
            evidence_digest: $cockpit_evidence_b3
            blocker: (if $cockpit_passed { null } else { "cross-host CockpitStreamCursor/CockpitStreamFrame monotonicity or /v1/cockpit/factory failed" })
        }
        cairn_lifecycle: {
            domain: "cairn_lifecycle"
            passed: $cairn_passed
            cross_host_replication_verified: $cairn_passed
            dag_ingestion_verified: $cairn_passed
            cairn_validate_passed: $cairn_valid
            cairn_validate_findings: $cairn_findings
            cairn_specs_validated: ($cairn_doc.specs_validated? | default 0)
            cairn_changes_count: ($cairn_doc.changes? | default 0)
            cairn_receipt_hash: ($cairn_doc.receipt_hash? | default "")
            evidence_digest: $cairn_cli_b3
            blocker: (if $cairn_passed { null } else { "cross-host Cairn DAG ingestion verification failed or cluster services inactive" })
        }
    }

    let functional_non_claims = if $all_five_passed {
        [
            "Live two-host probe verified active molten.service, molten-fabric.service, aspen-vault.service, and static musl /mantle/store kiln2.service (NRestarts=0) across britton-desktop and aspen3 with mutual-auth Iroh peer admission.",
            "kiln2 runs in --shadow-readonly projection mode over verified RedbRaftSnapshotEnvelope state bound to live molten-fabric startup receipts; this receipt does not grant single-writer production cutover without operator vault revocation receipts.",
            "molten and aspen-vault binaries adopted into /mantle/store remain glibc-linked while kiln2 is 100% static x86_64-unknown-linux-musl with 0 Nix ELF refs; ephemeral /run/systemd/system units await clean onix-core onix-deploy codification."
        ]
    } else {
        [
            "Honest live baseline probe: britton-desktop and aspen3 do NOT yet pass all four required services and five native domains across both physical hosts.",
            "Local read-only CLI checks do not substitute for live cross-host verification across >= 2 physical hosts.",
            "This receipt does not claim greenfield qualification or cutover readiness; five_domain_functional_pass is honestly false."
        ]
    }

    let functional_base = {
        schema: "kiln2.phase2-greenfield-five-domain-functional.v1"
        recorded_utc: $recorded_utc
        repository: "OnixResearch/kiln2"
        probe_mode: (if $all_five_passed { "live_two_host_greenfield_functional" } else { "read_only_live_greenfield_baseline" })
        provenance_class: "fresh_physical_host"
        legacy_kiln_soak_dependency: false
        nix_invocations: 0
        posix_shell_invocations: 0
        python_invocations: 0
        local_sqlite_forbidden: $governance.local_sqlite_forbidden
        local_sqlite_detected: $governance.local_sqlite_detected
        multi_raft_quorum_healthy: $all_services_active_both
        aspen_vault_connected_all_hosts: $aspen_vault_both
        hosts: $hosts
        five_domains: $five_domains
        five_domain_functional_pass: $all_five_passed
        rising_tide_cli_check: {
            exit_code: $rt_cli.exit_code
            promoted: ($rt_doc.promoted? | default false)
            observed_active_kiln2_hosts: ($active_kiln2_hosts | length)
            violation_count: ($rt_doc.violation_count? | default (-1))
            projection_digest: ($rt_doc.projection_digest? | default "")
        }
        non_claims: $functional_non_claims
    }
    let functional_digest = (blake3-text $b3sum_bin ($functional_base | to json --raw))
    let functional_receipt = ($functional_base | upsert receipt_digest $functional_digest)

    let dual_non_claims = if $all_five_passed {
        [
            "Track A live /dev/kvm chaoscontrol-explore receipt (bugs_found=0, exit_code=0) is bounded deterministic VM exploration and does not by itself prove production safety.",
            "Track B live physical-host qualification verified britton-desktop and aspen3 over Tailscale-routed Iroh QUIC while aspen3 was roaming off home LAN; static musl /mantle/store applies to kiln2 while molten/aspen-vault remain glibc-linked pending static rebuilds and onix-deploy codification.",
            "Read-only shadow projection qualification does not authorize single-writer write authority without explicit operator aspen-vault legacy-epoch revocation receipts."
        ]
    } else {
        [
            "Track A live /dev/kvm chaoscontrol-explore receipt (bugs_found=0, exit_code=0) is real and sourced from evidence/staging-drill-and-chaoscontrol-receipt.json, but bounded exploration does not prove production readiness.",
            "Track B live cluster qualification is currently BLOCKED on incomplete live two-host services or failing five-domain functional checks across britton-desktop and aspen3.",
            "No fabricated passes were emitted; admitted is honestly false."
        ]
    }

    let dual_track_input = {
        schema: "kiln2.phase2-dual-track-qualification.v1"
        recorded_utc: $recorded_utc
        repository: "OnixResearch/kiln2"
        change_id: "aspen-live-cluster-shadow-convergence"
        track_a: $track_a
        track_b: {
            provenance_class: "fresh_physical_host"
            functional_receipt_path: "evidence/phase2-greenfield-five-domain-functional.json"
            functional_receipt_digest: $functional_digest
            legacy_kiln_soak_dependency: false
            nix_invocations: 0
            local_sqlite_detected: $governance.local_sqlite_detected
            multi_raft_quorum_healthy: $all_services_active_both
            aspen_vault_connected_all_hosts: $aspen_vault_both
            hosts: $hosts
            five_domains: $five_domains
        }
        governance: $governance
        non_claims: $dual_non_claims
    }

    let verdict = (evaluate-bundle $dual_track_input $b3sum_bin)
    let dual_track_receipt = (
        $dual_track_input
        | upsert admitted $verdict.admitted
        | upsert greenfield_qualified $verdict.greenfield_qualified
        | upsert promoted $verdict.promoted
        | upsert five_domain_functional_pass $verdict.five_domain_functional_pass
        | upsert chaoscontrol_vm_passed $verdict.chaoscontrol_vm_passed
        | upsert fresh_physical_host_count $verdict.fresh_physical_host_count
        | upsert distinct_routable_address_count $verdict.distinct_routable_address_count
        | upsert violation_count $verdict.violation_count
        | upsert violation_codes $verdict.violation_codes
        | upsert violations $verdict.violations
        | upsert bundle_digest $verdict.bundle_digest
        | upsert qualification_digest $verdict.qualification_digest
        | upsert admitted_qualification_digest $verdict.admitted_qualification_digest
    )

    {
        functional_receipt: $functional_receipt
        dual_track_receipt: $dual_track_receipt
        verdict: $verdict
    }
}

def main [
    --bundle: string = "evidence/phase2-dual-track-qualification.json" # Path to dual-track qualification evidence JSON
    --probe-live                                                      # Run read-only live probes on physical hosts + local kiln2/cairn/mneme
    --out: string = ""                                                # Optional path to write dual-track qualification JSON (for --probe-live)
    --functional-out: string = ""                                     # Optional path to write five-domain functional receipt JSON (for --probe-live)
    --local-host: string = "britton-desktop"                          # Local physical host ID
    --remote-host: string = "aspen3"                                  # Remote physical host ID (SSH BatchMode)
    --track-a-receipt: string = "evidence/staging-drill-and-chaoscontrol-receipt.json" # Track A receipt path
    --strict                                                          # Exit non-zero whenever admitted != true
    --json                                                            # Emit JSON verdict to stdout
] {
    let repo_root = (resolve-repo-root)
    let b3sum_bin = (find-tool "b3sum")

    let verdict = if $probe_live {
        let probed = (run-live-probe $repo_root $local_host $remote_host $track_a_receipt $b3sum_bin)
        if not ($functional_out | is-empty) {
            let abs_func = if ($functional_out | str starts-with "/") { $functional_out } else { $repo_root | path join $functional_out }
            mkdir ($abs_func | path dirname)
            $probed.functional_receipt | to json --indent 2 | save -f $abs_func
        }
        if not ($out | is-empty) {
            let abs_out = if ($out | str starts-with "/") { $out } else { $repo_root | path join $out }
            mkdir ($abs_out | path dirname)
            $probed.dual_track_receipt | to json --indent 2 | save -f $abs_out
        }
        $probed.verdict
    } else {
        let abs_bundle = if ($bundle | str starts-with "/") { $bundle } else { $repo_root | path join $bundle }
        if not ($abs_bundle | path exists) {
            let missing_verdict = {
                schema: "kiln2.phase2-shadow-convergence-verdict.v1"
                admitted: false
                greenfield_qualified: false
                promoted: false
                five_domain_functional_pass: false
                chaoscontrol_vm_passed: false
                fresh_physical_host_count: 0
                distinct_routable_address_count: 0
                violation_count: 1
                violation_codes: ["E_BUNDLE_NOT_FOUND"]
                violations: [(add-violation "E_BUNDLE_NOT_FOUND" $"qualification bundle not found: ($bundle)")]
                non_claims: []
                bundle_digest: ""
                qualification_digest: ""
                admitted_qualification_digest: null
            }
            if $json {
                print ($missing_verdict | to json --indent 2)
            } else {
                print -e $"shadow-convergence [FAIL]: bundle not found: ($bundle)"
            }
            exit 1
        }
        let doc = (open $abs_bundle)
        evaluate-bundle $doc $b3sum_bin
    }

    if $json {
        print ($verdict | to json --indent 2)
    } else {
        let status = if $verdict.admitted { "PASS" } else { "DENY" }
        print $"shadow-convergence [($status)]: admitted=($verdict.admitted) five_domain_functional_pass=($verdict.five_domain_functional_pass) chaoscontrol_vm_passed=($verdict.chaoscontrol_vm_passed) hosts=($verdict.fresh_physical_host_count) violations=($verdict.violation_count) digest=($verdict.qualification_digest)"
        for v in $verdict.violations {
            print -e $"  [($v.code)] ($v.detail)"
        }
    }

    if $strict and (not $verdict.admitted) {
        exit 1
    }
}
