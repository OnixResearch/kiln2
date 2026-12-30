#!/usr/bin/env nu
# Pure-Nushell Phase 3 Legacy kiln-fleet Sunset & Bao Archive Verifier for OnixResearch/kiln2.
#
# Zero POSIX/Python/Nix invocations, zero hardcoded user home paths.
#
# Usage:
#   nu scripts/legacy_kiln_sunset.nu status [--skip-remote] [--json]
#   nu scripts/legacy_kiln_sunset.nu verify [--skip-remote] [--json]
#   nu scripts/legacy_kiln_sunset.nu rollback-plan [--json]

const BAO_CHUNK_BYTES = 16384
const DEFAULT_ARCHIVE_PATH = "/var/lib/kiln2/archives/legacy-kiln-fleet-20261229.tar.zst"
const DEFAULT_MANIFEST_PATH = "/var/lib/kiln2/archives/legacy-kiln-fleet-20261229.bao-manifest.json"
const DEFAULT_KILN2_URL = "http://127.0.0.1:8096"
const DEFAULT_LEGACY_URL = "http://127.0.0.1:8095"
const ASPEN3_SSH_TARGET = "root@100.108.13.4"

const LOCAL_LEGACY_UNITS = [
    "kiln-fleet.service"
    "kiln-fleet-spec-sync.timer"
    "kiln-fleet-cairn-intake.timer"
    "kiln-fleet-status-reporter.timer"
    "kiln-fleet-github-poll.timer"
]

const ASPEN3_LEGACY_UNITS = [
    "kiln-fleet.service"
    "kiln-fleet-status-reporter.timer"
]

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo]
        | where {|d| $d | path join "evidence" | path exists }
        | get -o 0
        | default $script_repo
}

def is-valid-b3-wire [raw: string]: nothing -> bool {
    let trimmed = ($raw | str trim)
    if not ($trimmed | str starts-with "b3:") {
        return false
    }
    let hex = ($trimmed | str substring 3..)
    if ($hex | str length) != 64 {
        return false
    }
    if ($hex | find -r '^[0-9a-f]{64}$' | is-empty) {
        return false
    }
    let uniq_chars = ($hex | split chars | uniq | length)
    $uniq_chars > 1
}

def inspect-local-unit [unit: string]: nothing -> record {
    let res = (^systemctl show $unit -p LoadState -p ActiveState -p SubState -p NRestarts --no-pager | complete)
    if $res.exit_code != 0 {
        return {
            unit: $unit
            host: "britton-desktop"
            reachable: false
            load_state: "error"
            active_state: "unknown"
            sub_state: "unknown"
            n_restarts: -1
            error: ($res.stderr | str trim)
        }
    }
    mut props = {}
    for line in ($res.stdout | lines) {
        let kv = ($line | split row "=" --number 2)
        if ($kv | length) == 2 {
            $props = ($props | upsert ($kv | get 0) ($kv | get 1))
        }
    }
    {
        unit: $unit
        host: "britton-desktop"
        reachable: true
        load_state: ($props.LoadState? | default "unknown")
        active_state: ($props.ActiveState? | default "unknown")
        sub_state: ($props.SubState? | default "unknown")
        n_restarts: (($props.NRestarts? | default "0") | into int)
    }
}

def inspect-remote-units [ssh_target: string, host_label: string, units: list<string>]: nothing -> list<record> {
    let unit_args = ($units | str join " ")
    let remote_cmd = $"systemctl show ($unit_args) -p Id -p LoadState -p ActiveState -p SubState -p NRestarts --no-pager"
    let res = (^ssh -o BatchMode=yes -o ConnectTimeout=5 $ssh_target $remote_cmd | complete)
    if $res.exit_code != 0 {
        return ($units | each {|u|
            {
                unit: $u
                host: $host_label
                reachable: false
                load_state: "unreachable"
                active_state: "unknown"
                sub_state: "unknown"
                n_restarts: -1
                error: ($res.stderr | str trim)
            }
        })
    }

    let blocks = ($res.stdout | str trim | split row "\n\n")
    mut by_id = {}
    for blk in $blocks {
        mut props = {}
        for line in ($blk | lines) {
            let kv = ($line | split row "=" --number 2)
            if ($kv | length) == 2 {
                $props = ($props | upsert ($kv | get 0) ($kv | get 1))
            }
        }
        let id = ($props.Id? | default "")
        if ($id | is-not-empty) {
            $by_id = ($by_id | upsert $id $props)
        }
    }

    let by_id_map = $by_id
    $units | each {|u|
        let p = ($by_id_map | get -o $u | default {})
        if ($p | is-empty) {
            {
                unit: $u
                host: $host_label
                reachable: true
                load_state: "not-found"
                active_state: "inactive"
                sub_state: "dead"
                n_restarts: 0
            }
        } else {
            {
                unit: $u
                host: $host_label
                reachable: true
                load_state: ($p.LoadState? | default "unknown")
                active_state: ($p.ActiveState? | default "unknown")
                sub_state: ($p.SubState? | default "unknown")
                n_restarts: (($p.NRestarts? | default "0") | into int)
            }
        }
    }
}

def probe-http-claims [url: string]: nothing -> record {
    let endpoint = $"($url)/v1/claims"
    let attempt = (try {
        let resp = (http get --full --allow-errors --max-time 5sec --redirect-mode error $endpoint)
        let body = $resp.body
        let total = if (($body | describe) | str starts-with "record") {
            let t = ($body.total_active? | default null)
            if $t != null {
                ($t | into int)
            } else {
                ($body.claims? | default [] | length)
            }
        } else {
            -1
        }
        {
            endpoint: $endpoint
            reachable: true
            status: $resp.status
            ok: ($resp.status >= 200 and $resp.status < 300)
            active_claims: $total
        }
    } catch {|err|
        {
            endpoint: $endpoint
            reachable: false
            status: 0
            ok: false
            active_claims: 0
            error: ($err.msg? | default "unreachable")
        }
    })
    $attempt
}

def verify-archive-bao [archive_path: string, manifest_path: string, expected_bao_root: string]: nothing -> record {
    if not ($archive_path | path exists) {
        return {
            exists: false
            verified: false
            archive_path: $archive_path
            error: "archive file does not exist"
        }
    }

    let meta = (ls $archive_path | get -o 0)
    if $meta == null or $meta.type != "file" {
        return {
            exists: false
            verified: false
            archive_path: $archive_path
            error: "archive path is not a regular file"
        }
    }

    let total_bytes = ($meta.size | into int)
    if $total_bytes <= 0 {
        return {
            exists: true
            verified: false
            archive_path: $archive_path
            total_bytes: $total_bytes
            error: "archive file is empty"
        }
    }

    let b3_out = (^b3sum --no-names $archive_path | complete)
    if $b3_out.exit_code != 0 {
        return {
            exists: true
            verified: false
            archive_path: $archive_path
            total_bytes: $total_bytes
            error: $"b3sum failed: ($b3_out.stderr | str trim)"
        }
    }

    let computed_root = $"b3:($b3_out.stdout | str trim)"
    let chunk_count = (($total_bytes + $BAO_CHUNK_BYTES - 1) // $BAO_CHUNK_BYTES)
    let rem = ($total_bytes mod $BAO_CHUNK_BYTES)
    let final_chunk_bytes = if $rem == 0 { $BAO_CHUNK_BYTES } else { $rem }
    let geometry_ok = (
        ((($chunk_count - 1) * $BAO_CHUNK_BYTES + $final_chunk_bytes) == $total_bytes)
        and ($final_chunk_bytes >= 1)
        and ($final_chunk_bytes <= $BAO_CHUNK_BYTES)
    )

    let root_matches_receipt = (
        (is-valid-b3-wire $computed_root)
        and ($computed_root == $expected_bao_root)
    )

    let manifest_check = if ($manifest_path | path exists) {
        let m = (try { open $manifest_path } catch { null })
        if $m == null {
            { present: true, ok: false, error: "failed to parse bao manifest" }
        } else {
            let m_ok = (
                (($m.archive_bao_root? | default "") == $computed_root)
                and (($m.archive_bytes? | default 0 | into int) == $total_bytes)
                and (($m.bao_chunk_bytes? | default 0 | into int) == $BAO_CHUNK_BYTES)
                and (($m.bao_chunk_count? | default 0 | into int) == $chunk_count)
                and (($m.bao_final_chunk_bytes? | default 0 | into int) == $final_chunk_bytes)
            )
            {
                present: true
                ok: $m_ok
                manifest_path: $manifest_path
                plan_digest: ($m.cas_plan?.plan_digest? | default "")
            }
        }
    } else {
        { present: false, ok: true, manifest_path: $manifest_path }
    }

    {
        exists: true
        verified: ($geometry_ok and $root_matches_receipt and $manifest_check.ok)
        archive_path: $archive_path
        total_bytes: $total_bytes
        bao_chunk_bytes: $BAO_CHUNK_BYTES
        chunk_count: $chunk_count
        final_chunk_bytes: $final_chunk_bytes
        geometry_ok: $geometry_ok
        computed_bao_root: $computed_root
        expected_bao_root: $expected_bao_root
        root_matches_receipt: $root_matches_receipt
        manifest: $manifest_check
    }
}

def inspect-receipt [receipt_path: string]: nothing -> record {
    let display_path = "evidence/phase3-legacy-archival-receipt.json"
    if not ($receipt_path | path exists) {
        return {
            exists: false
            admitted: false
            receipt_path: $display_path
            error: "phase3 receipt file missing"
        }
    }
    let parsed = (try { open $receipt_path } catch { null })
    if $parsed == null {
        return {
            exists: true
            admitted: false
            receipt_path: $display_path
            error: "phase3 receipt JSON parse error"
        }
    }

    let schema = ($parsed.schema? | default "")
    let phase = ($parsed.phase? | default "")
    let admitted_flag = ($parsed.admitted? | default false)
    let legacy_epoch = ($parsed.legacy_epoch? | default 0 | into int)
    let kiln2_epoch = ($parsed.kiln2_epoch? | default 0 | into int)
    let violations = ($parsed.violation_codes? | default [])
    let non_claims = ($parsed.non_claims? | default [])
    let archive_root = ($parsed.archive_bao_root? | default "")
    let shadow_digest = ($parsed.shadow_parity_digest? | default "")
    let rev_digest = ($parsed.revocation_receipt_digest? | default "")
    let verdict_digest = ($parsed.verdict_digest? | default "")

    let digests_valid = (
        (is-valid-b3-wire $archive_root)
        and (is-valid-b3-wire $shadow_digest)
        and (is-valid-b3-wire $rev_digest)
        and (is-valid-b3-wire $verdict_digest)
    )

    let admitted_ok = (
        ($schema == "kiln2.single-writer-cutover.v1")
        and ($phase == "legacy_archival")
        and ($admitted_flag == true)
        and ($kiln2_epoch > $legacy_epoch)
        and ($violations | is-empty)
        and (($non_claims | length) > 0)
        and $digests_valid
    )

    {
        exists: true
        admitted: $admitted_ok
        receipt_path: $display_path
        schema: $schema
        phase: $phase
        legacy_epoch: $legacy_epoch
        kiln2_epoch: $kiln2_epoch
        archive_bao_root: $archive_root
        revocation_receipt_digest: $rev_digest
        shadow_parity_digest: $shadow_digest
        verdict_digest: $verdict_digest
        violation_codes: $violations
        non_claims_count: ($non_claims | length)
        digests_valid: $digests_valid
    }
}

def inspect-harness-rules []: nothing -> record {
    let home_dir = ($env.HOME? | default "")
    if ($home_dir | is-empty) {
        return { ok: false, error: "HOME environment variable unset" }
    }
    let rules_path = ($home_dir | path join ".gemini" "config" "rules" "swarm.md")
    let backup_path = ($home_dir | path join ".local" "state" "kiln2" "cutover" "backups" "swarm.md.orig")
    let restore_path = ($home_dir | path join ".local" "state" "kiln2" "cutover" "restore-legacy.nu")

    let rules_exists = ($rules_path | path exists)
    let backup_exists = ($backup_path | path exists)
    let restore_exists = ($restore_path | path exists)

    let content = if $rules_exists { open --raw $rules_path } else { "" }
    let has_kiln2_mcp = ($content | str contains "kiln2_claim_acquire")
    let has_kiln2_url = ($content | str contains "127.0.0.1:8096")
    let has_hook = ($content | str contains "kiln2_claim_hook.nu")

    {
        ok: ($rules_exists and $backup_exists and $restore_exists and $has_kiln2_mcp and $has_kiln2_url and $has_hook)
        rules_exists: $rules_exists
        backup_exists: $backup_exists
        restore_script_exists: $restore_exists
        has_kiln2_mcp: $has_kiln2_mcp
        has_kiln2_url: $has_kiln2_url
        has_hook: $has_hook
    }
}

def collect-snapshot [skip_remote: bool]: nothing -> record {
    let repo_root = (resolve-repo-root)
    let receipt_path = ($repo_root | path join "evidence" "phase3-legacy-archival-receipt.json")

    let local_legacy = ($LOCAL_LEGACY_UNITS | each {|u| inspect-local-unit $u })
    let local_kiln2 = (inspect-local-unit "kiln2.service")

    let remote_units = if $skip_remote {
        []
    } else {
        inspect-remote-units $ASPEN3_SSH_TARGET "aspen3" ($ASPEN3_LEGACY_UNITS | append "kiln2.service")
    }
    let remote_legacy = ($remote_units | where {|r| $r.unit != "kiln2.service" })
    let remote_kiln2 = ($remote_units | where {|r| $r.unit == "kiln2.service" } | get -o 0 | default null)

    let legacy_http = (probe-http-claims $DEFAULT_LEGACY_URL)
    let kiln2_http = (probe-http-claims $DEFAULT_KILN2_URL)
    let receipt = (inspect-receipt $receipt_path)
    let archive = (verify-archive-bao $DEFAULT_ARCHIVE_PATH $DEFAULT_MANIFEST_PATH ($receipt.archive_bao_root? | default ""))
    let harness = (inspect-harness-rules)

    let local_legacy_stopped = ($local_legacy | all {|u| $u.reachable and ($u.active_state == "inactive") and ($u.load_state == "masked") })
    let remote_legacy_stopped = if $skip_remote {
        true
    } else {
        ($remote_legacy | all {|u| $u.reachable and ($u.active_state == "inactive") and ($u.load_state == "masked") })
    }
    let legacy_stopped = ($local_legacy_stopped and $remote_legacy_stopped and (not $legacy_http.reachable))

    let local_kiln2_ok = ($local_kiln2.reachable and ($local_kiln2.active_state == "active") and ($local_kiln2.sub_state == "running") and ($local_kiln2.n_restarts == 0))
    let remote_kiln2_ok = if $skip_remote {
        true
    } else if $remote_kiln2 == null {
        false
    } else {
        ($remote_kiln2.reachable and ($remote_kiln2.active_state == "active") and ($remote_kiln2.sub_state == "running") and ($remote_kiln2.n_restarts == 0))
    }
    let kiln2_active = ($local_kiln2_ok and $remote_kiln2_ok and $kiln2_http.ok)

    let archive_bao_verified = ($archive.verified? | default false)
    let cutover_gate_admitted = ($receipt.admitted? | default false)
    let harness_rules_cutover = ($harness.ok? | default false)

    mut violations = []
    if not $legacy_stopped { $violations = ($violations | append "legacy_kiln_fleet_not_stopped_and_masked") }
    if not $kiln2_active { $violations = ($violations | append "kiln2_service_not_active_healthy") }
    if not $archive_bao_verified { $violations = ($violations | append "archive_bao_verification_failed") }
    if not $cutover_gate_admitted { $violations = ($violations | append "cutover_gate_receipt_not_admitted") }
    if not $harness_rules_cutover { $violations = ($violations | append "harness_rules_cutover_incomplete") }

    {
        schema: "kiln2.phase3-legacy-sunset.v1"
        ok: ($violations | is-empty)
        legacy_stopped: $legacy_stopped
        kiln2_active: $kiln2_active
        archive_bao_verified: $archive_bao_verified
        cutover_gate_admitted: $cutover_gate_admitted
        harness_rules_cutover: $harness_rules_cutover
        remote_checked: (not $skip_remote)
        violations: $violations
        kiln2: {
            britton_desktop: $local_kiln2
            aspen3: $remote_kiln2
            http: $kiln2_http
        }
        legacy: {
            britton_desktop: $local_legacy
            aspen3: $remote_legacy
            http: $legacy_http
        }
        archive: $archive
        receipt: $receipt
        harness_rules: $harness
    }
}

# Report live status of kiln2 vs stopped/archived legacy kiln-fleet.
def "main status" [
    --skip-remote   # Skip SSH checks against aspen3
    --json          # Emit structured JSON output
] {
    let snap = (collect-snapshot $skip_remote)
    if $json {
        print ($snap | to json)
    } else {
        print $snap
    }
}

# Verify Phase 3 legacy sunset, Bao archive integrity, cutover-gate receipt, and kiln2 liveness fail-closed.
def "main verify" [
    --skip-remote   # Skip SSH checks against aspen3
    --json          # Emit structured JSON output
] {
    let snap = (collect-snapshot $skip_remote)
    if $json {
        print ($snap | to json)
    } else {
        print $snap
    }
    if not $snap.ok {
        exit 1
    }
}

# Print exact reversible 1-command rollback instructions for Phase 3 legacy sunset.
def "main rollback-plan" [
    --json          # Emit structured JSON output
] {
    let repo_root = (resolve-repo-root)
    let receipt_path = ($repo_root | path join "evidence" "phase3-legacy-archival-receipt.json")
    let receipt = (inspect-receipt $receipt_path)
    let plan = {
        schema: "kiln2.phase3-rollback-plan.v1"
        one_command_rollback: "nu ~/.local/state/kiln2/cutover/restore-legacy.nu --apply --json"
        dry_run_command: "nu ~/.local/state/kiln2/cutover/restore-legacy.nu --json"
        archive_path: $DEFAULT_ARCHIVE_PATH
        expected_archive_bao_root: ($receipt.archive_bao_root? | default "")
        steps: [
            "1. Preview rollback safely: `nu ~/.local/state/kiln2/cutover/restore-legacy.nu --json`"
            "2. If reverting single-writer authority from kiln2 back to legacy kiln-fleet, follow the 4-step drill: revoke_kiln2_write_credentials -> switch_kiln2_read_only_shadow -> reconcile_journal -> restore_legacy_kiln_single_writer."
            "3. Unmask & restart legacy kiln-fleet units on britton-desktop and aspen3 and restore ~/.gemini/config/rules/swarm.md in 1 command: `nu ~/.local/state/kiln2/cutover/restore-legacy.nu --apply --json`"
            "4. If /var/lib/kiln-fleet ever needs restoration from the Bao-verified archive, first verify `b3sum --no-names /var/lib/kiln2/archives/legacy-kiln-fleet-20261229.tar.zst` matches `archive_bao_root` in `evidence/phase3-legacy-archival-receipt.json`, then extract with `tar --zstd -xf /var/lib/kiln2/archives/legacy-kiln-fleet-20261229.tar.zst -C /var/lib`."
        ]
    }
    if $json {
        print ($plan | to json)
    } else {
        print $plan
    }
}

def main [] {
    print "Usage: nu scripts/legacy_kiln_sunset.nu <status|verify|rollback-plan> [--skip-remote] [--json]"
}
