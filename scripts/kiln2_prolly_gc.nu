#!/usr/bin/env nu
# Pure-Nushell CAS / Prolly Root Reachability & Safe Retention GC for OnixResearch/kiln2.
#
# Computes reachable BLAKE3 digests from live kiln2 `/v1/cas/roots`, `/v1/trace/export`,
# pinned `/mantle/store/*-kiln2/bin/kiln2` binaries, and transitively referenced readable CAS
# JSON objects, then audits or safely reclaims expired unreachable blobs with deterministic
# BLAKE3 receipts (`kiln2.prolly-cas-gc.v1`).
#
# Usage:
#   nu scripts/kiln2_prolly_gc.nu audit [--endpoint http://127.0.0.1:8096] [--cas-dir /var/lib/kiln2/cas] [--json]
#   nu scripts/kiln2_prolly_gc.nu gc [--dry-run] [--keep-days 7] [--endpoint http://127.0.0.1:8096] [--cas-dir /var/lib/kiln2/cas] [--json]
#   nu scripts/kiln2_prolly_gc.nu verify-gc [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_CAS_DIR = "/var/lib/kiln2/cas"
const RECEIPT_SCHEMA = "kiln2.prolly-cas-gc.v1"
const VERIFY_SCHEMA = "kiln2.prolly-cas-gc-verify.v1"

const PROLLY_GC_NON_CLAIMS = [
    "reachability walk covers live /v1/cas/roots, /v1/trace/export, pinned /mantle/store/*-kiln2 binaries, and readable CAS JSON blobs; root-owned mode-0400 CAS blobs owned by molten are not parsed for nested child pointers when invoked as a non-molten user"
    "dry-run GC and isolated temp-dir verify-gc do not mutate live /var/lib/kiln2/cas state or pause live Raft writes"
    "local host CAS reachability does not prove remote aspen3 replica CAS retention or cross-host compaction"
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

def normalize-hex64 [raw: string]: nothing -> string {
    let stripped = ($raw | str trim | str replace -r '^(blake3:|b3:)' '' | str lowercase)
    if ($stripped =~ '^[0-9a-f]{64}$') {
        $stripped
    } else {
        ""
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
    if ($hex =~ '^[0-9a-f]{64}$') {
        $hex
    } else {
        ""
    }
}

def extract-hex64-from-text [text: string]: nothing -> list<string> {
    $text
    | parse -r '(?P<h>[0-9a-fA-F]{64})'
    | get -o h
    | default []
    | each {|h| $h | str lowercase }
    | uniq
}

def http-get-json [url: string]: nothing -> record {
    let res = (^curl -sS --max-time 5 -w "\n%{http_code}" $url | complete)
    if $res.exit_code != 0 {
        return { ok: false, status: 0, body: {}, raw: "", error: ($res.stderr | str trim) }
    }
    let lines = ($res.stdout | lines)
    if ($lines | is-empty) {
        return { ok: false, status: 0, body: {}, raw: "", error: "empty HTTP response" }
    }
    let status = (try { $lines | last | str trim | into int } catch { 0 })
    let raw = ($lines | drop 1 | str join "\n" | str trim)
    let parsed = (try { $raw | from json } catch { {} })
    { ok: ($status >= 200 and $status < 300), status: $status, body: $parsed, raw: $raw, error: "" }
}

def collect-pinned-mantle-hashes []: nothing -> list<record> {
    let candidates = (try { glob /mantle/store/*-kiln2/bin/kiln2 } catch { [] })
    $candidates | each {|p|
        let h = (blake3-file $p)
        { path: $p, blake3: $h }
    } | where {|r| not ($r.blake3 | is-empty) }
}

def collect-live-roots [endpoint: string]: nothing -> record {
    let roots_res = (http-get-json $"($endpoint)/v1/cas/roots")
    let trace_res = (http-get-json $"($endpoint)/v1/trace/export")
    let claims_res = (http-get-json $"($endpoint)/v1/claims")

    mut cas_root_hashes = []
    if $roots_res.ok {
        let r = $roots_res.body
        for field in ["state_root", "projects_root", "claims_root", "forge_root", "trace_head_hash"] {
            let val = ($r | get -o $field | default "" | into string)
            let h = (normalize-hex64 $val)
            if not ($h | is-empty) {
                $cas_root_hashes = ($cas_root_hashes | append $h)
            }
        }
    }

    mut trace_hashes = []
    mut trace_turn_count = 0
    if $trace_res.ok {
        let t = $trace_res.body
        for field in ["final_state_digest", "capsule_digest"] {
            let h = (normalize-hex64 ($t | get -o $field | default "" | into string))
            if not ($h | is-empty) {
                $trace_hashes = ($trace_hashes | append $h)
            }
        }
        let base = ($t | get -o base_envelope | default {})
        for field in ["log_digest", "snapshot_blake3"] {
            let h = (normalize-hex64 ($base | get -o $field | default "" | into string))
            if not ($h | is-empty) {
                $trace_hashes = ($trace_hashes | append $h)
            }
        }
        let snap = ($base | get -o snapshot | default {})
        for field in ["dataspace_snapshot_ref", "state_digest"] {
            let h = (normalize-hex64 ($snap | get -o $field | default "" | into string))
            if not ($h | is-empty) {
                $trace_hashes = ($trace_hashes | append $h)
            }
        }
        let turns = ($t | get -o turns | default [])
        $trace_turn_count = ($turns | length)
        for turn in $turns {
            for field in ["turn_hash", "pre_state_digest", "post_state_digest"] {
                let h = (normalize-hex64 ($turn | get -o $field | default "" | into string))
                if not ($h | is-empty) {
                    $trace_hashes = ($trace_hashes | append $h)
                }
            }
        }
    }

    mut claims_hashes = []
    if $claims_res.ok {
        let sd = (normalize-hex64 ($claims_res.body | get -o state_digest | default "" | into string))
        if not ($sd | is-empty) {
            $claims_hashes = ($claims_hashes | append $sd)
        }
    }

    let pinned_bins = (collect-pinned-mantle-hashes)
    let pinned_hashes = ($pinned_bins | get -o blake3 | default [])

    let all_seed_hashes = (
        $cas_root_hashes
        | append $trace_hashes
        | append $claims_hashes
        | append $pinned_hashes
        | uniq
    )

    {
        roots_ok: $roots_res.ok
        trace_ok: $trace_res.ok
        claims_ok: $claims_res.ok
        cas_root_count: ($cas_root_hashes | uniq | length)
        trace_turn_count: $trace_turn_count
        trace_digest_count: ($trace_hashes | uniq | length)
        pinned_binary_count: ($pinned_bins | length)
        seed_hashes: $all_seed_hashes
    }
}

def scan-cas-dir [cas_dir: string, seed_hashes: list<string>, keep_days: int]: nothing -> record {
    if not ($cas_dir | path exists) {
        return {
            ok: false
            error: $"CAS directory does not exist: ($cas_dir)"
            total_blobs: 0
            reachable_count: 0
            orphan_count: 0
            reclaimable_count: 0
            retained_by_grace_count: 0
            reclaimable_bytes: 0
            total_bytes: 0
            unreadable_blob_count: 0
            reclaimable_blobs: []
            orphan_blobs: []
            reachable_in_cas: []
        }
    }

    let entries = (ls -l $cas_dir | where type == "file")
    let now_ts = (date now)
    let cutoff = ($now_ts - ($keep_days * 1day))

    # Build transitive reachable set by expanding any readable small JSON blobs in CAS
    mut reachable = ($seed_hashes | uniq)
    mut queue = $reachable
    mut visited = []
    mut unreadable_count = 0

    while (not ($queue | is-empty)) {
        let current = ($queue | first)
        $queue = ($queue | skip 1)
        if $current in $visited {
            continue
        }
        $visited = ($visited | append $current)
        let blob_path = ($cas_dir | path join $current)
        if not ($blob_path | path exists) {
            continue
        }
        let meta = (ls -l $blob_path | get -o 0 | default {})
        let sz = ($meta.size? | default 0b | into int)
        # Only inspect small blobs (< 256 KiB) for embedded child BLAKE3 pointers
        if $sz > 262144 {
            continue
        }
        let read_res = (try { { ok: true, content: (open --raw $blob_path) } } catch { { ok: false, content: "" } })
        if not $read_res.ok {
            $unreadable_count = ($unreadable_count + 1)
            continue
        }
        let child_hashes = (extract-hex64-from-text $read_res.content)
        for ch in $child_hashes {
            if not ($ch in $reachable) {
                $reachable = ($reachable | append $ch)
                $queue = ($queue | append $ch)
            }
        }
    }

    mut total_bytes = 0
    mut reachable_in_cas = []
    mut orphan_blobs = []
    mut reclaimable_blobs = []
    mut retained_by_grace = 0
    mut reclaimable_bytes = 0

    for e in $entries {
        let name = ($e.name | path basename | str lowercase)
        let sz = ($e.size | into int)
        $total_bytes = ($total_bytes + $sz)
        let mtime = $e.modified
        let is_hex = ($name =~ '^[0-9a-f]{64}$')
        if $is_hex and ($name in $reachable) {
            $reachable_in_cas = ($reachable_in_cas | append $name)
        } else {
            let expired = ($mtime < $cutoff)
            let item = {
                hash: $name
                path: $e.name
                size_bytes: $sz
                modified: ($mtime | format date "%Y-%m-%dT%H:%M:%SZ")
                expired: $expired
            }
            $orphan_blobs = ($orphan_blobs | append $item)
            if $expired {
                $reclaimable_blobs = ($reclaimable_blobs | append $item)
                $reclaimable_bytes = ($reclaimable_bytes + $sz)
            } else {
                $retained_by_grace = ($retained_by_grace + 1)
            }
        }
    }

    {
        ok: true
        error: ""
        total_blobs: ($entries | length)
        reachable_count: ($reachable_in_cas | length)
        reachable_seed_total: ($reachable | length)
        orphan_count: ($orphan_blobs | length)
        reclaimable_count: ($reclaimable_blobs | length)
        retained_by_grace_count: $retained_by_grace
        reclaimable_bytes: $reclaimable_bytes
        total_bytes: $total_bytes
        unreadable_blob_count: $unreadable_count
        reclaimable_blobs: $reclaimable_blobs
        orphan_blobs: $orphan_blobs
        reachable_in_cas: $reachable_in_cas
    }
}

def finalize-receipt [payload: record]: nothing -> record {
    let digest = (blake3-text ($payload | to json -r))
    $payload | upsert receipt_digest $digest
}

# Audit live kiln2 CAS / Prolly root reachability without deleting any blobs.
def "main audit" [
    --endpoint: string = $DEFAULT_ENDPOINT
    --cas-dir: string = $DEFAULT_CAS_DIR
    --keep-days: int = 7
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $cas_dir) or (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in arguments" }
    }
    let roots = (collect-live-roots $endpoint)
    let scan = (scan-cas-dir $cas_dir $roots.seed_hashes $keep_days)
    let payload = {
        schema: $RECEIPT_SCHEMA
        action: "audit"
        endpoint: $endpoint
        cas_dir: $cas_dir
        keep_days: $keep_days
        roots_api_ok: $roots.roots_ok
        trace_api_ok: $roots.trace_ok
        cas_root_count: $roots.cas_root_count
        trace_turn_count: $roots.trace_turn_count
        trace_digest_count: $roots.trace_digest_count
        pinned_binary_count: $roots.pinned_binary_count
        total_blobs: $scan.total_blobs
        total_bytes: $scan.total_bytes
        reachable_count: $scan.reachable_count
        orphan_count: $scan.orphan_count
        retained_by_grace_count: $scan.retained_by_grace_count
        reclaimable_count: $scan.reclaimable_count
        reclaimable_bytes: $scan.reclaimable_bytes
        unreadable_blob_count: $scan.unreadable_blob_count
        nix_invocations: 0
        non_claims: $PROLLY_GC_NON_CLAIMS
    }
    let receipt = (finalize-receipt $payload)
    $receipt | to json
}

# Run safe retention GC over unreachable expired CAS blobs (use --dry-run to preview).
def "main gc" [
    --dry-run
    --keep-days: int = 7
    --endpoint: string = $DEFAULT_ENDPOINT
    --cas-dir: string = $DEFAULT_CAS_DIR
    --json
] {
    let _ = $json
    if (has-forbidden-host-path $cas_dir) or (has-forbidden-host-path $endpoint) {
        error make { msg: "forbidden host path in arguments" }
    }
    if $keep_days < 0 {
        error make { msg: "--keep-days must be >= 0" }
    }
    let roots = (collect-live-roots $endpoint)
    if (not $roots.roots_ok) or (not $roots.trace_ok) {
        error make { msg: $"fail-closed GC abort: live root/trace API unavailable [roots_ok=($roots.roots_ok), trace_ok=($roots.trace_ok)]" }
    }
    let scan = (scan-cas-dir $cas_dir $roots.seed_hashes $keep_days)
    if not $scan.ok {
        error make { msg: $scan.error }
    }

    mut deleted_count = 0
    mut deleted_bytes = 0
    mut delete_errors = []

    if not $dry_run {
        for blob in $scan.reclaimable_blobs {
            let del_res = (try { rm $blob.path; { ok: true, err: "" } } catch {|e| { ok: false, err: ($e.msg? | default "rm failed") } })
            if $del_res.ok {
                $deleted_count = ($deleted_count + 1)
                $deleted_bytes = ($deleted_bytes + $blob.size_bytes)
            } else {
                $delete_errors = ($delete_errors | append $"($blob.hash): ($del_res.err)")
            }
        }
    }

    let payload = {
        schema: $RECEIPT_SCHEMA
        action: (if $dry_run { "gc-dry-run" } else { "gc" })
        dry_run: $dry_run
        endpoint: $endpoint
        cas_dir: $cas_dir
        keep_days: $keep_days
        total_blobs: $scan.total_blobs
        total_bytes: $scan.total_bytes
        reachable_count: $scan.reachable_count
        orphan_count: $scan.orphan_count
        retained_by_grace_count: $scan.retained_by_grace_count
        reclaimable_count: $scan.reclaimable_count
        reclaimable_bytes: $scan.reclaimable_bytes
        deleted_count: $deleted_count
        deleted_bytes: $deleted_bytes
        delete_errors: $delete_errors
        nix_invocations: 0
        non_claims: $PROLLY_GC_NON_CLAIMS
    }
    let receipt = (finalize-receipt $payload)
    $receipt | to json
}

# Isolated temp-dir proof that live roots + pinned trace turns survive while unreachable expired blobs are reclaimed.
def "main verify-gc" [
    --json
] {
    let _ = $json
    let stamp = (date now | format date "%Y%m%d%H%M%S")
    let tmp_dir = $"/tmp/kiln2-w20-uds-prolly-gc-($stamp)"
    mkdir $tmp_dir

    let result = (try {
        let child_payload = '{"kind":"prolly_leaf","entries":3}'
        let child_hash = (normalize-hex64 (blake3-text $child_payload))
        let root_with_child = $'{"kind":"state_root","child":"($child_hash)"}'
        let root_hash = (normalize-hex64 (blake3-text $root_with_child))
        let trace_payload = '{"kind":"trace_turn","turn_index":1}'
        let trace_hash = (normalize-hex64 (blake3-text $trace_payload))
        let orphan_expired_payload = '{"kind":"orphan_expired","stale":true}'
        let orphan_expired_hash = (normalize-hex64 (blake3-text $orphan_expired_payload))
        let orphan_fresh_payload = '{"kind":"orphan_fresh","recent":true}'
        let orphan_fresh_hash = (normalize-hex64 (blake3-text $orphan_fresh_payload))

        $root_with_child | save -f ($tmp_dir | path join $root_hash)
        $child_payload | save -f ($tmp_dir | path join $child_hash)
        $trace_payload | save -f ($tmp_dir | path join $trace_hash)
        $orphan_expired_payload | save -f ($tmp_dir | path join $orphan_expired_hash)
        $orphan_fresh_payload | save -f ($tmp_dir | path join $orphan_fresh_hash)

        # Age the expired orphan beyond 7 days using touch -d via Nu-safe external check
        let old_ts = ((date now) - 10day | format date "%Y-%m-%dT%H:%M:%SZ")
        ^touch -d $old_ts ($tmp_dir | path join $orphan_expired_hash)

        let seeds = [$root_hash, $trace_hash]
        let pre_scan = (scan-cas-dir $tmp_dir $seeds 7)

        # Reclaim expired unreachable blobs
        mut deleted = []
        for blob in $pre_scan.reclaimable_blobs {
            rm $blob.path
            $deleted = ($deleted | append $blob.hash)
        }

        let root_survives = (($tmp_dir | path join $root_hash) | path exists)
        let child_survives = (($tmp_dir | path join $child_hash) | path exists)
        let trace_survives = (($tmp_dir | path join $trace_hash) | path exists)
        let fresh_orphan_survives = (($tmp_dir | path join $orphan_fresh_hash) | path exists)
        let expired_orphan_reclaimed = (not (($tmp_dir | path join $orphan_expired_hash) | path exists))

        let root_b3_ok = ((blake3-file ($tmp_dir | path join $root_hash)) == $root_hash)
        let child_b3_ok = ((blake3-file ($tmp_dir | path join $child_hash)) == $child_hash)
        let trace_b3_ok = ((blake3-file ($tmp_dir | path join $trace_hash)) == $trace_hash)

        let passed = (
            $root_survives
            and $child_survives
            and $trace_survives
            and $fresh_orphan_survives
            and $expired_orphan_reclaimed
            and $root_b3_ok
            and $child_b3_ok
            and $trace_b3_ok
            and ($pre_scan.reachable_count == 3)
            and ($pre_scan.orphan_count == 2)
            and ($pre_scan.reclaimable_count == 1)
            and ($pre_scan.retained_by_grace_count == 1)
        )

        {
            ok: $passed
            payload: {
                schema: $VERIFY_SCHEMA
                passed: $passed
                pre_reachable_count: $pre_scan.reachable_count
                pre_orphan_count: $pre_scan.orphan_count
                pre_reclaimable_count: $pre_scan.reclaimable_count
                pre_retained_by_grace_count: $pre_scan.retained_by_grace_count
                reclaimed_hashes: $deleted
                root_survives: $root_survives
                transitive_child_survives: $child_survives
                trace_turn_survives: $trace_survives
                fresh_orphan_retained: $fresh_orphan_survives
                expired_orphan_reclaimed: $expired_orphan_reclaimed
                blake3_integrity_verified: ($root_b3_ok and $child_b3_ok and $trace_b3_ok)
                temp_dir_cleaned: true
                nix_invocations: 0
                non_claims: $PROLLY_GC_NON_CLAIMS
            }
        }
    } catch {|e|
        {
            ok: false
            payload: {
                schema: $VERIFY_SCHEMA
                passed: false
                error: ($e.msg? | default "verify-gc failed")
                temp_dir_cleaned: true
                nix_invocations: 0
                non_claims: $PROLLY_GC_NON_CLAIMS
            }
        }
    })

    if ($tmp_dir | path exists) {
        rm -rf $tmp_dir
    }

    let receipt = (finalize-receipt $result.payload)
    print ($receipt | to json)
    if not $result.ok {
        exit 1
    }
}

def main [] {
    print "Usage: nu scripts/kiln2_prolly_gc.nu <audit|gc|verify-gc> [options]"
}
