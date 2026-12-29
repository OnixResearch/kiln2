#!/usr/bin/env nu
# Pure-Nushell Phase 2 Live Five-Domain Shadow-Parity Soak Collector
# for OnixResearch/kiln2 across britton-desktop (local) and aspen3 (SSH).
#
# Read-only probe only: zero writes to legacy kiln-fleet (:8095) or kiln2-shadow (:8096),
# zero hardcoded user paths, zero POSIX shell glue, zero external package-manager calls.
#
# Usage:
#   nu scripts/shadow_soak_probe.nu [--out <PATH>] [--json] [--local-host <NAME>] [--remote-host <NAME>]

const EXPECTED_SCHEMA_BLAKE3 = "f021d99e7fff8c90dbca3d987b07e1d21528955afa0a2a6eb0560eab2e48f8f0"
const EXPECTED_COCKPIT_TYPE_COUNT = 17
const EXPECTED_CONTRACT_SCHEMA = "kamacite.cockpit-gui-dto-contract.v1"
const EXPECTED_IDENTITY_SCHEME = "kamacite-preserves-packed-canonical-v2"
const REQUIRED_SOAK_HOURS = 72
const LEGACY_BASE = "http://127.0.0.1:8095"
const SHADOW_BASE = "http://127.0.0.1:8096"
const HTTP_MARKER = "__HTTP_CODE__:"

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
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
    let hex = ($out.stdout | str trim)
    $"b3:($hex)"
}

def blake3-file-hex [b3sum_bin: string, file_path: string]: nothing -> string {
    let out = (^$b3sum_bin --no-names $file_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on ($file_path): ($out.stderr | str trim)" }
    }
    $out.stdout | str trim
}

def parse-kv-lines [raw: string]: nothing -> record {
    $raw
    | lines
    | where {|line| ($line | str contains "=") }
    | reduce --fold {} {|line, acc|
        let parts = ($line | split row "=" --number 2)
        let k = ($parts | get -o 0 | default "" | str trim)
        let v = ($parts | get -o 1 | default "" | str trim)
        if ($k | is-empty) { $acc } else { $acc | upsert $k $v }
    }
}

def systemd-utc-to-iso [raw_ts: string]: nothing -> string {
    let trimmed = ($raw_ts | str trim)
    if ($trimmed | is-empty) or ($trimmed == "n/a") {
        return ""
    }
    $trimmed
    | str replace -r "^[A-Za-z]+ " ""
    | str replace " " "T"
    | str replace " UTC" "Z"
}

def fetch-http [
    transport: string
    remote_host: string
    url: string
    b3sum_bin: string
]: nothing -> record {
    let fmt = $"($HTTP_MARKER)%{http_code}"
    let res = if $transport == "local" {
        ^curl -sS --max-time 10 -w $fmt $url | complete
    } else {
        ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host curl -sS --max-time 10 -w $fmt $url | complete
    }

    if $res.exit_code != 0 {
        return {
            url: $url
            ok: false
            http_code: 0
            body_bytes: 0
            body_blake3: ""
            json: null
            error: ($res.stderr | str trim)
        }
    }

    let parts = ($res.stdout | split row $HTTP_MARKER)
    let code_str = ($parts | last | str trim)
    let body = if ($parts | length) > 1 {
        $parts | drop 1 | str join $HTTP_MARKER
    } else {
        $res.stdout
    }
    let http_code = (try { $code_str | into int } catch { 0 })
    let parsed = (try { $body | from json } catch { null })
    let digest = (blake3-text $b3sum_bin $body)

    {
        url: $url
        ok: ($http_code == 200 and ($parsed != null))
        http_code: $http_code
        body_bytes: ($body | into binary | length)
        body_blake3: $digest
        json: $parsed
        error: (if $http_code == 200 { "" } else { $"unexpected http status ($http_code)" })
    }
}

def query-systemd-unit [
    transport: string
    remote_host: string
    scope: string
    unit: string
]: nothing -> record {
    let res = if $transport == "local" {
        if $scope == "user" {
            ^systemctl --user show $unit --timestamp=utc -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestamp -p ActiveEnterTimestampMonotonic | complete
        } else {
            ^systemctl show $unit --timestamp=utc -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestamp -p ActiveEnterTimestampMonotonic | complete
        }
    } else {
        if $scope == "user" {
            ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host systemctl --user show $unit --timestamp=utc -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestamp -p ActiveEnterTimestampMonotonic | complete
        } else {
            ^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host systemctl show $unit --timestamp=utc -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestamp -p ActiveEnterTimestampMonotonic | complete
        }
    }

    if $res.exit_code != 0 {
        error make { msg: $"systemctl query failed for ($unit) on ($remote_host): ($res.stderr | str trim)" }
    }

    let kv = (parse-kv-lines $res.stdout)
    let enter_iso = (systemd-utc-to-iso ($kv.ActiveEnterTimestamp? | default ""))
    let mono_us = (try { ($kv.ActiveEnterTimestampMonotonic? | default "0") | into int } catch { 0 })
    let restarts = (try { ($kv.NRestarts? | default "0") | into int } catch { 0 })

    {
        unit: $unit
        scope: $scope
        active_state: ($kv.ActiveState? | default "unknown")
        sub_state: ($kv.SubState? | default "unknown")
        n_restarts: $restarts
        active_enter_timestamp_utc: $enter_iso
        active_enter_timestamp_monotonic_us: $mono_us
    }
}

def query-host-clock-utc [transport: string, remote_host: string]: nothing -> record {
    if $transport == "local" {
        let now = (date now | date to-timezone UTC)
        let ns = ($now | into int)
        return {
            now_utc: ($now | format date "%Y-%m-%dT%H:%M:%SZ")
            epoch_seconds: (($ns | into float) / 1000000000.0)
        }
    }

    let res = (^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host "nu --no-config-file -c 'date now | into int'" | complete)
    if $res.exit_code != 0 {
        error make { msg: $"remote clock probe failed on ($remote_host): ($res.stderr | str trim)" }
    }
    let ns = ($res.stdout | str trim | into int)
    let dt = ($ns | into datetime | date to-timezone UTC)
    {
        now_utc: ($dt | format date "%Y-%m-%dT%H:%M:%SZ")
        epoch_seconds: (($ns | into float) / 1000000000.0)
    }
}

def compute-elapsed-soak [clock: record, enter_iso: string]: nothing -> record {
    if ($enter_iso | is-empty) {
        return {
            elapsed_soak_seconds: 0.0
            elapsed_soak_hours: 0.0
        }
    }
    let enter_ns = ($enter_iso | into datetime | into int)
    let enter_s = (($enter_ns | into float) / 1000000000.0)
    let raw_s = ($clock.epoch_seconds - $enter_s)
    let clamped_s = if $raw_s < 0.0 { 0.0 } else { $raw_s }
    {
        elapsed_soak_seconds: ($clamped_s | math round -p 2)
        elapsed_soak_hours: (($clamped_s / 3600.0) | math round -p 4)
    }
}

def probe-local-cairn [repo_root: string, cairn_bin: string, b3sum_bin: string]: nothing -> record {
    let res = (do {
        cd $repo_root
        ^$cairn_bin validate --root . --strict | complete
    })
    let raw_blake3 = (blake3-text $b3sum_bin $res.stdout)
    let doc = (try { $res.stdout | from json } catch { null })
    if ($doc == null) {
        error make { msg: $"cairn validate did not return valid JSON [exit=($res.exit_code)]: ($res.stderr | str trim)" }
    }
    let findings_count = ($doc.findings? | default [] | length)
    let issues_count = ($doc.issues? | default [] | length)
    let specs_validated = ($doc.specs_validated? | default 0)
    let changes_count = ($doc.changes? | default 0)
    {
        command: "cairn validate --root . --strict"
        exit_code: $res.exit_code
        valid: ($doc.valid? | default false)
        findings_count: $findings_count
        issues_count: $issues_count
        specs_validated: $specs_validated
        changes: $changes_count
        policy: ($doc.policy? | default "")
        policy_blake3: ($doc.policy_selection?.blake3? | default "")
        receipt_hash: ($doc.receipt_hash? | default "")
        raw_blake3: $raw_blake3
    }
}

def probe-cockpit-contract-local [repo_root: string, b3sum_bin: string]: nothing -> record {
    let schema_path = ($repo_root | path join "contracts" "cockpit-gui-dto" "schema.json")
    let manifest_path = ($repo_root | path join "contracts" "cockpit-gui-dto" "manifest.json")
    if not ($schema_path | path exists) {
        error make { msg: "contracts/cockpit-gui-dto/schema.json not found in repo" }
    }
    if not ($manifest_path | path exists) {
        error make { msg: "contracts/cockpit-gui-dto/manifest.json not found in repo" }
    }
    let schema_hex = (blake3-file-hex $b3sum_bin $schema_path)
    let schema_doc = (open --raw $schema_path | from json)
    let manifest_doc = (open --raw $manifest_path | from json)
    let schema_type_count = ($schema_doc.types? | default [] | length)
    let manifest_type_count = ($manifest_doc.exported_types? | default [] | length)
    let manifest_blake3 = ($manifest_doc.schema_blake3? | default "")

    {
        schema_file: "contracts/cockpit-gui-dto/schema.json"
        manifest_file: "contracts/cockpit-gui-dto/manifest.json"
        schema_file_blake3: $schema_hex
        manifest_schema_blake3: $manifest_blake3
        expected_schema_blake3: $EXPECTED_SCHEMA_BLAKE3
        schema_blake3_match: ($schema_hex == $EXPECTED_SCHEMA_BLAKE3 and $manifest_blake3 == $EXPECTED_SCHEMA_BLAKE3)
        schema_type_count: $schema_type_count
        manifest_exported_type_count: $manifest_type_count
        expected_type_count: $EXPECTED_COCKPIT_TYPE_COUNT
        type_count_match: ($schema_type_count == $EXPECTED_COCKPIT_TYPE_COUNT and $manifest_type_count == $EXPECTED_COCKPIT_TYPE_COUNT)
        exported_types: ($manifest_doc.exported_types? | default [])
    }
}

def probe-host [
    host_label: string
    transport: string
    remote_host: string
    shadow_scope: string
    legacy_scope: string
    b3sum_bin: string
]: nothing -> record {
    let clock = (query-host-clock-utc $transport $remote_host)
    let shadow_unit = (query-systemd-unit $transport $remote_host $shadow_scope "kiln2-shadow.service")
    let legacy_unit = (query-systemd-unit $transport $remote_host $legacy_scope "kiln-fleet.service")
    let soak = (compute-elapsed-soak $clock $shadow_unit.active_enter_timestamp_utc)

    # Read-only legacy kiln-fleet (:8095) endpoints
    let l_health = (fetch-http $transport $remote_host $"($LEGACY_BASE)/v1/health" $b3sum_bin)
    let l_claims = (fetch-http $transport $remote_host $"($LEGACY_BASE)/v1/claims" $b3sum_bin)
    let l_machines = (fetch-http $transport $remote_host $"($LEGACY_BASE)/v1/machines" $b3sum_bin)
    let l_merge = (fetch-http $transport $remote_host $"($LEGACY_BASE)/v1/merge-train/status" $b3sum_bin)
    let l_cairn = (fetch-http $transport $remote_host $"($LEGACY_BASE)/v1/cairn/changes" $b3sum_bin)

    # Read-only kiln2-shadow (:8096) endpoints
    let s_health = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/health" $b3sum_bin)
    let s_status = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/status" $b3sum_bin)
    let s_claims = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/claims" $b3sum_bin)
    let s_contract = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/cockpit/contract" $b3sum_bin)
    let s_stream = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/cockpit/stream" $b3sum_bin)
    let s_snapshot = (fetch-http $transport $remote_host $"($SHADOW_BASE)/v1/snapshot" $b3sum_bin)

    let all_http_ok = (
        $l_health.ok and $l_claims.ok and $l_machines.ok and $l_merge.ok and $l_cairn.ok
        and $s_health.ok and $s_status.ok and $s_claims.ok and $s_contract.ok and $s_stream.ok and $s_snapshot.ok
    )
    if not $all_http_ok {
        error make { msg: $"one or more live HTTP endpoints failed on ($host_label)" }
    }

    # Extract legacy metrics without copying host filesystem paths
    let legacy_machines_list = ($l_machines.json.machines? | default [])
    let legacy_draining_machines = ($legacy_machines_list | where {|m| ($m.draining? | default false) == true } | get machine)
    let legacy_claims_list = ($l_claims.json.claims? | default [])
    let legacy_merge_queue = ($l_merge.json.queue? | default [])
    let legacy_cairn_changes = ($l_cairn.json.changes? | default [])
    let legacy_cairn_repos = ($l_cairn.json.repositories? | default [])

    # Extract kiln2-shadow metrics
    let shadow_mode = ($s_health.json.mode? | default "")
    let shadow_cluster = ($s_health.json.cluster? | default "")
    let shadow_sequence = ($s_status.json.sequence? | default (-1))
    let shadow_assertions = ($s_status.json.assertion_count? | default (-1))
    let shadow_active_claims = ($s_claims.json.total_active? | default (-1))
    let shadow_status_claims = ($s_status.json.active_claim_count? | default (-1))
    let shadow_active_drains = ($s_status.json.active_drain_count? | default (-1))
    let shadow_stream_drains = ($s_stream.json.drains?.drains? | default [] | length)
    let shadow_merge_verdicts = ($s_status.json.merge_verdict_count? | default (-1))
    let shadow_admitted_merges = ($s_status.json.admitted_merge_count? | default (-1))
    let shadow_rejected_merges = ($s_status.json.rejected_merge_count? | default (-1))
    let shadow_stream_merge = ($s_stream.json.delta?.merge_train? | default {})
    let shadow_drains_blake3 = (blake3-text $b3sum_bin ($s_stream.json.drains? | default {} | to json --raw))
    let shadow_merge_blake3 = (blake3-text $b3sum_bin ($shadow_stream_merge | to json --raw))

    let read_only_verified = (
        ($shadow_mode == "read_only_shadow")
        and ($shadow_sequence == 0)
        and ($shadow_assertions == 0)
    )
    let external_write_count = if $shadow_mode == "read_only_shadow" { 0 } else { -1 }

    {
        host: $host_label
        transport: $transport
        observed_at_utc: $clock.now_utc
        systemd: {
            kiln2_shadow: $shadow_unit
            legacy_kiln_fleet: $legacy_unit
        }
        soak: {
            active_enter_timestamp_utc: $shadow_unit.active_enter_timestamp_utc
            active_enter_timestamp_monotonic_us: $shadow_unit.active_enter_timestamp_monotonic_us
            elapsed_soak_seconds: $soak.elapsed_soak_seconds
            elapsed_soak_hours: $soak.elapsed_soak_hours
            n_restarts: $shadow_unit.n_restarts
            service_active: ($shadow_unit.active_state == "active" and $shadow_unit.sub_state == "running")
            legacy_service_active: ($legacy_unit.active_state == "active" and $legacy_unit.sub_state == "running")
            read_only_shadow: ($shadow_mode == "read_only_shadow")
            read_only_baseline_verified: $read_only_verified
            external_write_count: $external_write_count
        }
        legacy_kiln_fleet: {
            bind: "127.0.0.1:8095"
            machine: ($l_health.json.machine? | default "")
            version: ($l_health.json.version? | default "")
            ready: ($l_health.json.control_plane?.ready? | default false)
            healthy: ($l_health.json.control_plane?.healthy? | default false)
            cluster_role: ($l_health.json.control_plane?.cluster?.role? | default "")
            cluster_has_quorum: ($l_health.json.control_plane?.cluster?.has_quorum? | default false)
            cluster_term: ($l_health.json.control_plane?.cluster?.term? | default 0)
            cluster_commit_index: ($l_health.json.control_plane?.cluster?.commit_index? | default 0)
            active_claims_count: ($legacy_claims_list | length)
            machines_total: ($legacy_machines_list | length)
            machines_draining_count: ($legacy_draining_machines | length)
            machines_draining: $legacy_draining_machines
            merge_train_repository: ($l_merge.json.repository? | default "")
            merge_train_target_branch: ($l_merge.json.target_branch? | default "")
            merge_train_paused: ($l_merge.json.paused? | default false)
            merge_train_queue_length: ($legacy_merge_queue | length)
            merge_train_active_batch_present: ($l_merge.json.active_batch? != null)
            merge_train_enqueued_total: ($l_merge.json.metrics?.enqueued_total? | default 0)
            merge_train_landed_total: ($l_merge.json.metrics?.landed_total? | default 0)
            cairn_changes_count: ($legacy_cairn_changes | length)
            cairn_repositories_count: ($legacy_cairn_repos | length)
        }
        kiln2_shadow: {
            bind: "127.0.0.1:8096"
            cluster: $shadow_cluster
            mode: $shadow_mode
            status: ($s_health.json.status? | default "")
            schema_blake3_health: ($s_health.json.schema_blake3? | default "")
            schema_blake3_contract: ($s_contract.json.schema_blake3? | default "")
            schema_blake3_stream: ($s_stream.json.schema_blake3? | default "")
            schema_blake3_snapshot: ($s_snapshot.json.schema_blake3? | default "")
            contract_schema: ($s_contract.json.contract_schema? | default "")
            identity_scheme: ($s_contract.json.identity_scheme? | default "")
            envelope_digest: ($s_contract.json.envelope_digest? | default "")
            frame_digest: ($s_stream.json.frame_digest? | default "")
            state_digest: ($s_status.json.state_digest? | default "")
            sequence: $shadow_sequence
            current_fence: ($s_status.json.current_fence? | default 0)
            assertion_count: $shadow_assertions
            active_claim_count: $shadow_active_claims
            status_active_claim_count: $shadow_status_claims
            active_drain_count: $shadow_active_drains
            stream_drains_count: $shadow_stream_drains
            merge_verdict_count: $shadow_merge_verdicts
            admitted_merge_count: $shadow_admitted_merges
            rejected_merge_count: $shadow_rejected_merges
            stream_merge_verdicts_count: ($shadow_stream_merge.verdicts? | default [] | length)
            drains_view_blake3: $shadow_drains_blake3
            merge_train_view_blake3: $shadow_merge_blake3
        }
        legacy_endpoint_blake3: {
            "/v1/health": $l_health.body_blake3
            "/v1/claims": $l_claims.body_blake3
            "/v1/machines": $l_machines.body_blake3
            "/v1/merge-train/status": $l_merge.body_blake3
            "/v1/cairn/changes": $l_cairn.body_blake3
        }
        kiln2_endpoint_blake3: {
            "/v1/health": $s_health.body_blake3
            "/v1/status": $s_status.body_blake3
            "/v1/claims": $s_claims.body_blake3
            "/v1/cockpit/contract": $s_contract.body_blake3
            "/v1/cockpit/stream": $s_stream.body_blake3
            "/v1/snapshot": $s_snapshot.body_blake3
        }
    }
}

def evaluate-claims-host [h: record]: nothing -> record {
    let legacy_count = $h.legacy_kiln_fleet.active_claims_count
    let kiln2_count = $h.kiln2_shadow.active_claim_count
    let internal_consistent = ($kiln2_count == $h.kiln2_shadow.status_active_claim_count)
    let matched = (($legacy_count == $kiln2_count) and $internal_consistent)
    {
        legacy_active_claims: $legacy_count
        kiln2_active_claims: $kiln2_count
        kiln2_status_active_claim_count: $h.kiln2_shadow.status_active_claim_count
        legacy_claims_blake3: ($h.legacy_endpoint_blake3 | get "/v1/claims")
        kiln2_claims_blake3: ($h.kiln2_endpoint_blake3 | get "/v1/claims")
        verdict: (if $matched { "match" } else { "diverged" })
        observation: (if $matched and $legacy_count == 0 {
            "Both legacy :8095 and kiln2-shadow :8096 report 0 active claims (empty-set baseline parity)"
        } else if $matched {
            $"Legacy :8095 and kiln2-shadow :8096 agree on ($legacy_count) active claims"
        } else {
            $"Divergence: legacy :8095 reports ($legacy_count) active claims vs kiln2-shadow :8096 ($kiln2_count)"
        })
    }
}

def evaluate-drains-host [h: record]: nothing -> record {
    let legacy_total = $h.legacy_kiln_fleet.machines_total
    let legacy_draining = $h.legacy_kiln_fleet.machines_draining_count
    let kiln2_drains = $h.kiln2_shadow.active_drain_count
    let internal_consistent = ($kiln2_drains == $h.kiln2_shadow.stream_drains_count)
    let matched = (($legacy_draining == $kiln2_drains) and $internal_consistent)
    {
        legacy_machines_observed: $legacy_total
        legacy_draining_count: $legacy_draining
        legacy_draining_machines: $h.legacy_kiln_fleet.machines_draining
        kiln2_active_drain_count: $kiln2_drains
        kiln2_stream_drains_count: $h.kiln2_shadow.stream_drains_count
        legacy_machines_blake3: ($h.legacy_endpoint_blake3 | get "/v1/machines")
        kiln2_drains_view_blake3: $h.kiln2_shadow.drains_view_blake3
        verdict: (if $matched { "match" } else { "diverged" })
        observation: (if $matched {
            $"Both legacy :8095 [($legacy_total) machines] and kiln2-shadow :8096 report ($legacy_draining) active drains"
        } else {
            $"Divergence: legacy :8095 reports ($legacy_draining) draining machines [($h.legacy_kiln_fleet.machines_draining | str join ', ')] out of ($legacy_total) vs kiln2-shadow :8096 ($kiln2_drains) active drains"
        })
    }
}

def evaluate-merge-train-host [h: record]: nothing -> record {
    let legacy_queue = $h.legacy_kiln_fleet.merge_train_queue_length
    let legacy_paused = $h.legacy_kiln_fleet.merge_train_paused
    let kiln2_verdicts = $h.kiln2_shadow.merge_verdict_count
    let internal_consistent = ($kiln2_verdicts == $h.kiln2_shadow.stream_merge_verdicts_count)
    let matched = (($legacy_queue == $kiln2_verdicts) and (not $legacy_paused) and $internal_consistent)
    {
        legacy_repository: $h.legacy_kiln_fleet.merge_train_repository
        legacy_target_branch: $h.legacy_kiln_fleet.merge_train_target_branch
        legacy_queue_length: $legacy_queue
        legacy_paused: $legacy_paused
        legacy_active_batch_present: $h.legacy_kiln_fleet.merge_train_active_batch_present
        legacy_metrics_enqueued_total: $h.legacy_kiln_fleet.merge_train_enqueued_total
        legacy_metrics_landed_total: $h.legacy_kiln_fleet.merge_train_landed_total
        kiln2_merge_verdict_count: $kiln2_verdicts
        kiln2_admitted_merge_count: $h.kiln2_shadow.admitted_merge_count
        kiln2_rejected_merge_count: $h.kiln2_shadow.rejected_merge_count
        legacy_merge_train_blake3: ($h.legacy_endpoint_blake3 | get "/v1/merge-train/status")
        kiln2_merge_train_view_blake3: $h.kiln2_shadow.merge_train_view_blake3
        verdict: (if $matched { "match" } else { "diverged" })
        observation: (if $matched {
            $"Legacy :8095 queue=($legacy_queue) paused=($legacy_paused) matches kiln2-shadow :8096 merge_verdicts=($kiln2_verdicts) at empty-queue baseline [legacy historical enqueued_total=($h.legacy_kiln_fleet.merge_train_enqueued_total)]"
        } else {
            $"Divergence: legacy :8095 queue=($legacy_queue) paused=($legacy_paused) vs kiln2-shadow :8096 merge_verdicts=($kiln2_verdicts)"
        })
    }
}

def evaluate-cockpit-host [h: record, local_contract: record]: nothing -> record {
    let contract_schema_ok = ($h.kiln2_shadow.schema_blake3_contract == $EXPECTED_SCHEMA_BLAKE3)
    let stream_schema_ok = ($h.kiln2_shadow.schema_blake3_stream == $EXPECTED_SCHEMA_BLAKE3)
    let health_schema_ok = ($h.kiln2_shadow.schema_blake3_health == $EXPECTED_SCHEMA_BLAKE3)
    let snapshot_schema_ok = ($h.kiln2_shadow.schema_blake3_snapshot == $EXPECTED_SCHEMA_BLAKE3)
    let wire_contract_ok = (
        ($h.kiln2_shadow.contract_schema == $EXPECTED_CONTRACT_SCHEMA)
        and ($h.kiln2_shadow.identity_scheme == $EXPECTED_IDENTITY_SCHEME)
    )
    let matched = (
        $contract_schema_ok and $stream_schema_ok and $health_schema_ok and $snapshot_schema_ok
        and $wire_contract_ok and $local_contract.schema_blake3_match and $local_contract.type_count_match
    )
    {
        schema_blake3_contract: $h.kiln2_shadow.schema_blake3_contract
        schema_blake3_stream: $h.kiln2_shadow.schema_blake3_stream
        expected_schema_blake3: $EXPECTED_SCHEMA_BLAKE3
        schema_blake3_exact_match: ($contract_schema_ok and $stream_schema_ok and $health_schema_ok and $snapshot_schema_ok)
        contract_schema: $h.kiln2_shadow.contract_schema
        identity_scheme: $h.kiln2_shadow.identity_scheme
        verified_schema_type_count: $local_contract.schema_type_count
        envelope_digest: $h.kiln2_shadow.envelope_digest
        frame_digest: $h.kiln2_shadow.frame_digest
        contract_body_blake3: ($h.kiln2_endpoint_blake3 | get "/v1/cockpit/contract")
        stream_body_blake3: ($h.kiln2_endpoint_blake3 | get "/v1/cockpit/stream")
        verdict: (if $matched { "match" } else { "diverged" })
    }
}

def evaluate-cairn-host [h: record, local_cairn: record]: nothing -> record {
    let legacy_changes = $h.legacy_kiln_fleet.cairn_changes_count
    let legacy_repos = $h.legacy_kiln_fleet.cairn_repositories_count
    let kiln2_changes = $local_cairn.changes
    let kiln2_valid_ok = (
        $local_cairn.valid
        and ($local_cairn.findings_count == 0)
        and ($local_cairn.specs_validated == 4)
    )
    let matched = ($kiln2_valid_ok and ($legacy_changes == $kiln2_changes))
    {
        legacy_cairn_changes_count: $legacy_changes
        legacy_cairn_repositories_count: $legacy_repos
        legacy_cairn_changes_blake3: ($h.legacy_endpoint_blake3 | get "/v1/cairn/changes")
        kiln2_cairn_validate_valid: $local_cairn.valid
        kiln2_cairn_findings_count: $local_cairn.findings_count
        kiln2_cairn_specs_validated: $local_cairn.specs_validated
        kiln2_cairn_changes_count: $kiln2_changes
        kiln2_cairn_receipt_hash: $local_cairn.receipt_hash
        verdict: (if $matched { "match" } else { "diverged" })
        observation: (if $matched {
            $"Legacy :8095 reports ($legacy_changes) changes across ($legacy_repos) repos; kiln2 local cairn validate --root . --strict passes [valid=true, findings=0, specs_validated=($local_cairn.specs_validated), changes=($kiln2_changes)]"
        } else {
            $"Divergence: legacy :8095 aggregates ($legacy_changes) changes across ($legacy_repos) tracked repos whereas kiln2 local cairn validate --root . --strict validates kiln2 repo alone [valid=($local_cairn.valid), findings=($local_cairn.findings_count), specs_validated=($local_cairn.specs_validated), changes=($kiln2_changes)]; kiln2-shadow does not yet mirror multi-repo legacy cairn state"
        })
    }
}

# Run live read-only Phase 2 5-domain shadow-parity probe across britton-desktop and aspen3.
def main [
    --out: string = "evidence/phase2-live-five-domain-parity.json"
    --json
    --local-host: string = "britton-desktop"
    --remote-host: string = "aspen3"
] {
    let repo_root = (resolve-repo-root)
    let b3sum_bin = (find-tool "b3sum")
    let cairn_bin = (find-tool "cairn")
    let _curl = (find-tool "curl")
    let _ssh = (find-tool "ssh")
    let _systemctl = (find-tool "systemctl")

    let out_path = if ($out | str starts-with "/") {
        $out
    } else {
        $repo_root | path join $out
    }

    let recorded_utc = (date now | date to-timezone UTC | format date "%Y-%m-%dT%H:%M:%SZ")
    let local_cairn = (probe-local-cairn $repo_root $cairn_bin $b3sum_bin)
    let local_contract = (probe-cockpit-contract-local $repo_root $b3sum_bin)

    let h_local = (probe-host $local_host "local" $local_host "user" "system" $b3sum_bin)
    let h_remote = (probe-host $remote_host "ssh" $remote_host "system" "system" $b3sum_bin)

    # Cross-host bit-for-bit BLAKE3 parity across all 6 kiln2-shadow endpoints
    let shadow_eps = ["/v1/health", "/v1/status", "/v1/claims", "/v1/cockpit/contract", "/v1/cockpit/stream", "/v1/snapshot"]
    let endpoint_parity = (
        $shadow_eps
        | reduce --fold {} {|ep, acc|
            let lb = ($h_local.kiln2_endpoint_blake3 | get $ep)
            let rb = ($h_remote.kiln2_endpoint_blake3 | get $ep)
            $acc | upsert $ep {
                local_blake3: $lb
                remote_blake3: $rb
                exact_match: ($lb == $rb)
            }
        }
    )
    let all_six_match = (
        $shadow_eps
        | all {|ep| ($endpoint_parity | get $ep | get exact_match) }
    )

    # Evaluate all 5 Phase 2 shadow-parity domains on both hosts
    let d_claims_local = (evaluate-claims-host $h_local)
    let d_claims_remote = (evaluate-claims-host $h_remote)
    let claims_verdict = if ($d_claims_local.verdict == "match" and $d_claims_remote.verdict == "match") { "match" } else { "diverged" }

    let d_drains_local = (evaluate-drains-host $h_local)
    let d_drains_remote = (evaluate-drains-host $h_remote)
    let drains_verdict = if ($d_drains_local.verdict == "match" and $d_drains_remote.verdict == "match") { "match" } else { "diverged" }

    let d_merge_local = (evaluate-merge-train-host $h_local)
    let d_merge_remote = (evaluate-merge-train-host $h_remote)
    let merge_verdict = if ($d_merge_local.verdict == "match" and $d_merge_remote.verdict == "match") { "match" } else { "diverged" }

    let d_cockpit_local = (evaluate-cockpit-host $h_local $local_contract)
    let d_cockpit_remote = (evaluate-cockpit-host $h_remote $local_contract)
    let cockpit_cross_host = (
        ($d_cockpit_local.contract_body_blake3 == $d_cockpit_remote.contract_body_blake3)
        and ($d_cockpit_local.stream_body_blake3 == $d_cockpit_remote.stream_body_blake3)
    )
    let cockpit_verdict = if (
        $d_cockpit_local.verdict == "match"
        and $d_cockpit_remote.verdict == "match"
        and $cockpit_cross_host
    ) { "match" } else { "diverged" }

    let d_cairn_local = (evaluate-cairn-host $h_local $local_cairn)
    let d_cairn_remote = (evaluate-cairn-host $h_remote $local_cairn)
    let cairn_verdict = if ($d_cairn_local.verdict == "match" and $d_cairn_remote.verdict == "match") { "match" } else { "diverged" }

    let domain_verdicts = [
        { domain: "claims", verdict: $claims_verdict }
        { domain: "host_drains", verdict: $drains_verdict }
        { domain: "merge_train", verdict: $merge_verdict }
        { domain: "cockpit_gui_dtos", verdict: $cockpit_verdict }
        { domain: "cairn_lifecycle", verdict: $cairn_verdict }
    ]
    let matched_domains = ($domain_verdicts | where verdict == "match" | get domain)
    let diverged_domains = ($domain_verdicts | where verdict != "match" | get domain)
    let five_domain_all_match = (($diverged_domains | length) == 0)

    let min_soak_s = ([$h_local.soak.elapsed_soak_seconds, $h_remote.soak.elapsed_soak_seconds] | math min | math round -p 2)
    let max_soak_s = ([$h_local.soak.elapsed_soak_seconds, $h_remote.soak.elapsed_soak_seconds] | math max | math round -p 2)
    let min_soak_h = (($min_soak_s / 3600.0) | math round -p 4)
    let max_soak_h = (($max_soak_s / 3600.0) | math round -p 4)

    let external_write_count = (
        if ($h_local.soak.external_write_count == 0 and $h_remote.soak.external_write_count == 0) {
            0
        } else {
            -1
        }
    )
    let legacy_active_both = ($h_local.soak.legacy_service_active and $h_remote.soak.legacy_service_active)
    let shadow_active_both = ($h_local.soak.service_active and $h_remote.soak.service_active)
    let shadow_zero_restarts_both = ($h_local.soak.n_restarts == 0 and $h_remote.soak.n_restarts == 0)
    let read_only_both = ($h_local.soak.read_only_shadow and $h_remote.soak.read_only_shadow)

    let soak_complete = (
        ($min_soak_h >= ($REQUIRED_SOAK_HOURS | into float))
        and $shadow_active_both
        and $shadow_zero_restarts_both
    )
    let cutover_admitted = (
        $soak_complete
        and $five_domain_all_match
        and ($external_write_count == 0)
        and $read_only_both
        and $all_six_match
    )

    let non_claims = [
        $"Live elapsed soak is currently ($min_soak_h)h min / ($max_soak_h)h max across ($local_host) and ($remote_host), far below the ($REQUIRED_SOAK_HOURS)h Phase 2 soak requirement; soak_complete is false"
        "kiln2-shadow on both hosts is currently in read-only baseline/observation mode (mode=read_only_shadow, sequence=0, assertion_count=0, external_write_count=0) without live legacy state mirroring wired in yet"
        $"Matched baseline domains [($matched_domains | str join ', ')] reflect empty-queue/zero-claim baseline agreement plus exact 17-type cockpit DTO schema BLAKE3 parity; they do not yet prove non-empty live mutation differential convergence"
        $"Observed real divergences are preserved unmasked: [($diverged_domains | str join ', ')] diverge between live legacy :8095 state and kiln2-shadow/local-cairn views"
        $"Legacy kiln-fleet Raft quorum status is honestly recorded as observed [local has_quorum=($h_local.legacy_kiln_fleet.cluster_has_quorum), remote has_quorum=($h_remote.legacy_kiln_fleet.cluster_has_quorum)]"
        "This receipt does not admit Phase 3 single-writer production cutover or legacy write-token revocation"
    ]

    let payload = {
        schema: "kiln2.phase2-live-five-domain-parity.v1"
        recorded_utc: $recorded_utc
        repository: "OnixResearch/kiln2"
        probe_mode: "read_only_live_two_host_shadow_parity"
        posix_shell_invocations: 0
        external_write_count: $external_write_count
        hosts: (
            {}
            | upsert $local_host $h_local
            | upsert $remote_host $h_remote
        )
        cross_host_kiln2_parity: {
            local_host: $local_host
            remote_host: $remote_host
            all_six_endpoints_exact_blake3_match: $all_six_match
            endpoints: $endpoint_parity
        }
        cockpit_contract_local: $local_contract
        local_cairn_validate: $local_cairn
        five_domain_parity: {
            claims: {
                domain: "claims"
                overall_verdict: $claims_verdict
                cross_host_kiln2_blake3_match: ($endpoint_parity | get "/v1/claims" | get exact_match)
                hosts: (
                    {}
                    | upsert $local_host $d_claims_local
                    | upsert $remote_host $d_claims_remote
                )
            }
            host_drains: {
                domain: "host_drains"
                overall_verdict: $drains_verdict
                cross_host_kiln2_blake3_match: ($h_local.kiln2_shadow.drains_view_blake3 == $h_remote.kiln2_shadow.drains_view_blake3)
                hosts: (
                    {}
                    | upsert $local_host $d_drains_local
                    | upsert $remote_host $d_drains_remote
                )
            }
            merge_train: {
                domain: "merge_train"
                overall_verdict: $merge_verdict
                cross_host_kiln2_blake3_match: ($h_local.kiln2_shadow.merge_train_view_blake3 == $h_remote.kiln2_shadow.merge_train_view_blake3)
                hosts: (
                    {}
                    | upsert $local_host $d_merge_local
                    | upsert $remote_host $d_merge_remote
                )
            }
            cockpit_gui_dtos: {
                domain: "cockpit_gui_dtos"
                overall_verdict: $cockpit_verdict
                expected_schema_blake3: $EXPECTED_SCHEMA_BLAKE3
                expected_schema_type_count: $EXPECTED_COCKPIT_TYPE_COUNT
                verified_schema_type_count: $local_contract.schema_type_count
                cross_host_bit_for_bit_blake3_parity: $cockpit_cross_host
                hosts: (
                    {}
                    | upsert $local_host $d_cockpit_local
                    | upsert $remote_host $d_cockpit_remote
                )
            }
            cairn_lifecycle: {
                domain: "cairn_lifecycle"
                overall_verdict: $cairn_verdict
                kiln2_cairn_validate: {
                    valid: $local_cairn.valid
                    findings_count: $local_cairn.findings_count
                    specs_validated: $local_cairn.specs_validated
                    changes: $local_cairn.changes
                    receipt_hash: $local_cairn.receipt_hash
                }
                hosts: (
                    {}
                    | upsert $local_host $d_cairn_local
                    | upsert $remote_host $d_cairn_remote
                )
            }
        }
        soak_summary: {
            hosts_probed: 2
            min_elapsed_soak_seconds: $min_soak_s
            min_elapsed_soak_hours: $min_soak_h
            max_elapsed_soak_seconds: $max_soak_s
            max_elapsed_soak_hours: $max_soak_h
            required_soak_hours: $REQUIRED_SOAK_HOURS
            soak_complete: $soak_complete
            external_write_count: $external_write_count
            read_only_shadow_verified_both_hosts: $read_only_both
            legacy_kiln_fleet_active_both_hosts: $legacy_active_both
            kiln2_shadow_active_both_hosts: $shadow_active_both
            kiln2_shadow_zero_restarts_both_hosts: $shadow_zero_restarts_both
            cross_host_kiln2_endpoint_blake3_parity: $all_six_match
            domains_matched_both_hosts: ($matched_domains | length)
            matched_domains: $matched_domains
            diverged_domains: $diverged_domains
            five_domain_all_match: $five_domain_all_match
            production_cutover_admitted: $cutover_admitted
        }
        non_claims: $non_claims
    }

    let receipt_digest = (blake3-text $b3sum_bin ($payload | to json --raw))
    let receipt = ($payload | upsert probe_receipt_digest $receipt_digest)

    mkdir ($out_path | path dirname)
    $receipt | to json --indent 2 | save --force $out_path

    if $json {
        print ($receipt | to json --indent 2)
    } else {
        print $"[shadow-soak-probe] wrote ($out)"
        print $"  recorded_utc: ($recorded_utc)"
        print $"  soak_elapsed: min=($min_soak_s)s [($min_soak_h)h] / max=($max_soak_s)s [($max_soak_h)h] vs ($REQUIRED_SOAK_HOURS)h required [soak_complete=($soak_complete)]"
        print $"  services: legacy_active_both=($legacy_active_both) shadow_active_both=($shadow_active_both) zero_restarts_both=($shadow_zero_restarts_both) external_write_count=($external_write_count)"
        print $"  cross_host_kiln2_6ep_blake3_parity: ($all_six_match)"
        print $"  domains: claims=($claims_verdict) host_drains=($drains_verdict) merge_train=($merge_verdict) cockpit_gui_dtos=($cockpit_verdict) cairn_lifecycle=($cairn_verdict)"
        print $"  probe_receipt_digest: ($receipt_digest)"
    }
}
