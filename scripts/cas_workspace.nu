#!/usr/bin/env nu
# Pure-Nushell Content-Addressed CoW Agent Workspace CLI (Wave 18 Leap #6) for OnixResearch/kiln2.
#
# Identifies, diffs, and materializes entire agent workspaces by a single 32-byte BLAKE3
# Merkle tree root (`b3:<64-hex>`), with atomic CAS blob storage, CoW-capable copy,
# optional Ed25519-authenticated Mantle QUIC delta pull, and fail-closed verification.
#
# Zero `.py`/`.sh`, zero POSIX shell glue, zero `nix` invocations, zero hardcoded host paths.
#
# Usage:
#   nu scripts/cas_workspace.nu snapshot --repo-dir <path> [--cas-dir <dir>] [--json]
#   nu scripts/cas_workspace.nu diff-roots --from <root_a> --to <root_b> [--cas-dir <dir>] [--json]
#   nu scripts/cas_workspace.nu materialize --root <b3_or_hex> --dest <dir> [--cas-dir <dir>] [--peer-addr <host:9455>] [--peer-endpoint-id <hex>] [--json]
#   nu scripts/cas_workspace.nu verify-roundtrip [--repo-dir .] [--json]

const TREE_SCHEMA = "kiln2.cas-workspace-tree.v1"
const SNAPSHOT_SCHEMA = "kiln2.cas-workspace-snapshot.v1"
const DIFF_SCHEMA = "kiln2.cas-workspace-diff.v1"
const MATERIALIZE_SCHEMA = "kiln2.cas-workspace-materialize.v1"
const VERIFY_SCHEMA = "kiln2.cas-workspace-roundtrip-verify.v1"
const SKIP_DIRS = [".git", ".pijul", ".jj", "target", "node_modules", ".mantle", ".direnv", ".kiln"]
const BATCH_SIZE = 200

def default-cas-dir []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "cas-blobs"
}

def resolve-cas-dir [cas_dir: string]: nothing -> string {
    let trimmed = ($cas_dir | str trim)
    if ($trimmed | is-empty) {
        default-cas-dir
    } else {
        $trimmed | path expand
    }
}

def normalize-b3-hex [raw: string, label: string]: nothing -> string {
    let trimmed = ($raw | str trim)
    let stripped = if ($trimmed | str starts-with "b3:") {
        $trimmed | str substring 3..
    } else if ($trimmed | str starts-with "blake3:") {
        $trimmed | str substring 7..
    } else {
        $trimmed
    }
    if not ($stripped =~ '^[0-9a-f]{64}$') {
        error make { msg: $"INVALID_BLAKE3_HEX \(($label)\): expected 64 lowercase hex chars \(optional b3: prefix\), got '($raw)'" }
    }
    $stripped
}

def validate-endpoint-id [raw: string]: nothing -> string {
    let trimmed = ($raw | str trim)
    if not ($trimmed =~ '^[0-9a-f]{64}$') {
        error make { msg: $"INVALID_ENDPOINT_ID: expected 64 lowercase hex chars, got '($raw)'" }
    }
    $trimmed
}

def validate-rel-path [rel: string]: nothing -> string {
    if ($rel | is-empty) {
        error make { msg: "INVALID_WORKSPACE_PATH: empty path rejected fail-closed" }
    }
    if ($rel | str starts-with "/") or ($rel | str starts-with "\\") {
        error make { msg: $"INVALID_WORKSPACE_PATH: absolute path rejected fail-closed: '($rel)'" }
    }
    if ($rel | str contains "..") {
        error make { msg: $"INVALID_WORKSPACE_PATH: path containing '..' rejected fail-closed: '($rel)'" }
    }
    if ($rel | str contains "\\") or ($rel | str contains "\n") or ($rel | str contains "\r") {
        error make { msg: $"INVALID_WORKSPACE_PATH: forbidden path separator or control char rejected fail-closed: '($rel)'" }
    }
    if ($rel =~ '^[A-Za-z]:') {
        error make { msg: $"INVALID_WORKSPACE_PATH: drive-qualified path rejected fail-closed: '($rel)'" }
    }
    let segments = ($rel | split row "/")
    for seg in $segments {
        if ($seg | is-empty) or ($seg == ".") or ($seg == "..") {
            error make { msg: $"INVALID_WORKSPACE_PATH: malformed segment '($seg)' in '($rel)' rejected fail-closed" }
        }
    }
    $rel
}

def compute-b3-file [path: string]: nothing -> string {
    let out = (^b3sum --no-names $path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"B3SUM_FAILED on ($path): ($out.stderr | str trim)" }
    }
    normalize-b3-hex ($out.stdout | str trim) $path
}

def compute-b3-files-batched [paths: list<string>]: nothing -> list<string> {
    if ($paths | is-empty) {
        return []
    }
    mut digests: list<string> = []
    for chunk in ($paths | chunks $BATCH_SIZE) {
        let out = (^b3sum --no-names ...$chunk | complete)
        if $out.exit_code != 0 {
            error make { msg: $"B3SUM_BATCH_FAILED: ($out.stderr | str trim)" }
        }
        let lines = ($out.stdout | lines | where {|l| not ($l | str trim | is-empty) })
        if ($lines | length) != ($chunk | length) {
            error make { msg: $"B3SUM_BATCH_COUNT_MISMATCH: expected ($chunk | length) digests, got ($lines | length)" }
        }
        for line in $lines {
            let hex = (normalize-b3-hex $line "b3sum-batch")
            $digests = ($digests | append $hex)
        }
    }
    $digests
}

def compute-b3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"B3SUM_TEXT_FAILED: ($out.stderr | str trim)" }
    }
    normalize-b3-hex ($out.stdout | str trim) "stdin"
}

def collect-file-metadata-batched [paths: list<string>]: nothing -> record {
    mut by_path = {}
    if ($paths | is-empty) {
        return $by_path
    }
    for chunk in ($paths | chunks $BATCH_SIZE) {
        let rows = (ls -a -D -l ...$chunk | select name size mode)
        for row in $rows {
            let mode_str = ($row.mode? | default "")
            let is_exec = (($mode_str | str length) >= 3) and (($mode_str | str substring 2..2) in ["x", "s"])
            $by_path = ($by_path | upsert $row.name {
                bytes: ($row.size | into int)
                executable: $is_exec
            })
        }
    }
    $by_path
}

def walk-workspace-files [repo_abs: string]: nothing -> list<record> {
    if not ($repo_abs | path exists) {
        error make { msg: $"WORKSPACE_NOT_FOUND: ($repo_abs)" }
    }
    if ($repo_abs | path type) != "dir" {
        error make { msg: $"WORKSPACE_NOT_DIR: ($repo_abs)" }
    }
    let excludes = ($SKIP_DIRS | each {|d| $"**/($d)/**" })
    let raw_files = (
        glob ($repo_abs | path join "**/*") --no-dir --no-symlink --exclude $excludes
    )
    mut items: list<record> = []
    for abs_path in $raw_files {
        let rel_raw = ($abs_path | path relative-to $repo_abs | str replace --all "\\" "/")
        let segs = ($rel_raw | split row "/")
        let skipped = ($segs | any {|seg| $seg in $SKIP_DIRS })
        if not $skipped {
            let rel_clean = (validate-rel-path $rel_raw)
            $items = ($items | append { rel: $rel_clean, abs: $abs_path })
        }
    }
    $items | sort-by rel
}

def store-text-atomic [content: string, cas_dir: string, hex: string]: nothing -> bool {
    let target = ($cas_dir | path join $hex)
    if ($target | path exists) {
        return false
    }
    let tmp_path = ($cas_dir | path join $".tmp-manifest-($hex)-(random uuid)")
    try {
        $content | save -f $tmp_path
        let written_hex = (compute-b3-file $tmp_path)
        if $written_hex != $hex {
            error make { msg: $"MANIFEST_ATOMIC_WRITE_HASH_MISMATCH: expected ($hex), got ($written_hex)" }
        }
        mv -f $tmp_path $target
    } catch {|err|
        try { rm -f $tmp_path } catch { }
        error make { msg: $"CAS_MANIFEST_WRITE_FAILED for ($hex): ($err.msg? | default ($err | to text))" }
    }
    true
}

def ensure-blob-local-or-quic [
    cas_dir: string
    expected_hex: string
    peer_addr: string
    peer_endpoint_id: string
]: nothing -> record {
    let blob_path = ($cas_dir | path join $expected_hex)
    if ($blob_path | path exists) {
        return { path: $blob_path, fetched_via_quic: false }
    }
    if ($peer_addr | is-empty) or ($peer_endpoint_id | is-empty) {
        error make { msg: $"CAS_BLOB_MISSING: blob ($expected_hex) absent from CAS store and no QUIC peer specified" }
    }
    let tmp_pull = ($cas_dir | path join $".quic-pull-($expected_hex)-(random uuid)")
    let pull_res = (
        ^mantle store delta pull
            --transport quic
            --from $peer_addr
            --endpoint-id $peer_endpoint_id
            --target-digest $expected_hex
            --output $tmp_pull
        | complete
    )
    if $pull_res.exit_code != 0 {
        try { rm -f $tmp_pull } catch { }
        error make { msg: $"QUIC_DELTA_PULL_FAILED for ($expected_hex) from ($peer_addr): ($pull_res.stderr | str trim)" }
    }
    let actual_hex = (compute-b3-file $tmp_pull)
    if $actual_hex != $expected_hex {
        try { rm -f $tmp_pull } catch { }
        error make { msg: $"QUIC_PULLED_BLOB_BLAKE3_MISMATCH: expected ($expected_hex), got ($actual_hex)" }
    }
    try {
        mv -f $tmp_pull $blob_path
    } catch {|err|
        try { rm -f $tmp_pull } catch { }
        error make { msg: $"QUIC_BLOB_PROMOTE_FAILED for ($expected_hex): ($err.msg? | default ($err | to text))" }
    }
    { path: $blob_path, fetched_via_quic: true }
}

def validate-manifest-entries [doc: record]: nothing -> list<record> {
    if ($doc.schema? | default "") != $TREE_SCHEMA {
        error make { msg: $"INVALID_TREE_MANIFEST_SCHEMA: expected ($TREE_SCHEMA), got ($doc.schema? | default '<missing>')" }
    }
    let entries = ($doc.entries? | default null)
    if $entries == null or (($entries | describe) | str starts-with "list" | not $in) and (($entries | describe) | str starts-with "table" | not $in) {
        error make { msg: "INVALID_TREE_MANIFEST: missing or non-list entries field" }
    }
    mut seen_paths = {}
    mut validated: list<record> = []
    for entry in $entries {
        let rel = (validate-rel-path ($entry.path? | default ""))
        if ($rel in $seen_paths) {
            error make { msg: $"INVALID_TREE_MANIFEST: duplicate entry path '($rel)'" }
        }
        $seen_paths = ($seen_paths | insert $rel true)
        let hex = (normalize-b3-hex ($entry.blake3? | default "") $"entry:($rel)")
        let bytes = ($entry.bytes? | default (-1) | into int)
        if $bytes < 0 {
            error make { msg: $"INVALID_TREE_MANIFEST: negative byte size for '($rel)'" }
        }
        let is_exec = ($entry.executable? | default false)
        if ($is_exec | describe) != "bool" {
            error make { msg: $"INVALID_TREE_MANIFEST: non-boolean executable flag for '($rel)'" }
        }
        $validated = ($validated | append {
            path: $rel
            blake3: $hex
            bytes: $bytes
            executable: $is_exec
        })
    }
    $validated
}

def load-verified-manifest [
    cas_dir: string
    root_hex: string
    peer_addr: string
    peer_endpoint_id: string
]: nothing -> record {
    let ensured = (ensure-blob-local-or-quic $cas_dir $root_hex $peer_addr $peer_endpoint_id)
    let actual_hex = (compute-b3-file $ensured.path)
    if $actual_hex != $root_hex {
        error make { msg: $"TREE_MANIFEST_BLAKE3_MISMATCH: expected ($root_hex), got ($actual_hex)" }
    }
    let raw = (open --raw $ensured.path)
    let doc = ($raw | from json)
    let entries = (validate-manifest-entries $doc)
    {
        schema: $TREE_SCHEMA
        root_hex: $root_hex
        entries: $entries
        fetched_via_quic: $ensured.fetched_via_quic
    }
}

def do-snapshot [repo_abs: string, cas_dir: string]: nothing -> record {
    mkdir $cas_dir
    let files = (walk-workspace-files $repo_abs)
    let abs_paths = ($files | get abs)
    let initial_digests = (compute-b3-files-batched $abs_paths)
    let meta_by_path = (collect-file-metadata-batched $abs_paths)

    mut raw_records: list<record> = []
    mut unique_src_by_hex = {}

    for idx in 0..<($files | length) {
        let item = ($files | get $idx)
        let hex = ($initial_digests | get $idx)
        let meta = ($meta_by_path | get $item.abs)
        if not ($hex in $unique_src_by_hex) {
            $unique_src_by_hex = ($unique_src_by_hex | insert $hex $item.abs)
        }
        $raw_records = ($raw_records | append {
            path: $item.rel
            initial_hex: $hex
            executable: $meta.executable
        })
    }

    # Stage new blobs into private temp files, then hash the immutable staged copies before atomic promote.
    # This eliminates TOCTOU corruption even if a concurrent writer modifies a file in the live repo.
    let initial_unique_hashes = ($unique_src_by_hex | columns | sort)
    mut staged: list<record> = []
    mut new_blobs_written = 0
    mut dedup_blobs_reused = 0
    mut hex_remap = {}

    for hex in $initial_unique_hashes {
        let target = ($cas_dir | path join $hex)
        if ($target | path exists) {
            $dedup_blobs_reused = ($dedup_blobs_reused + 1)
        } else {
            let src = ($unique_src_by_hex | get $hex)
            let tmp_path = ($cas_dir | path join $".tmp-($hex)-(random uuid)")
            try {
                cp --preserve [] -f $src $tmp_path
            } catch {|err|
                try { rm -f $tmp_path } catch { }
                error make { msg: $"CAS_BLOB_STAGE_FAILED for ($hex): ($err.msg? | default ($err | to text))" }
            }
            $staged = ($staged | append { expected_hex: $hex, tmp_path: $tmp_path })
        }
    }

    if ($staged | is-not-empty) {
        let staged_paths = ($staged | get tmp_path)
        let verified_digests = (try {
            compute-b3-files-batched $staged_paths
        } catch {|err|
            for sp in $staged_paths {
                try { rm -f $sp } catch { }
            }
            error make { msg: $"CAS_BLOB_VERIFY_FAILED: ($err.msg? | default ($err | to text))" }
        })
        for idx in 0..<($staged | length) {
            let item = ($staged | get $idx)
            let actual_hex = ($verified_digests | get $idx)
            let final_target = ($cas_dir | path join $actual_hex)
            if $actual_hex != $item.expected_hex {
                $hex_remap = ($hex_remap | upsert $item.expected_hex $actual_hex)
            }
            if ($final_target | path exists) {
                try { rm -f $item.tmp_path } catch { }
                $dedup_blobs_reused = ($dedup_blobs_reused + 1)
            } else {
                try {
                    mv -f $item.tmp_path $final_target
                } catch {|err|
                    try { rm -f $item.tmp_path } catch { }
                    error make { msg: $"CAS_BLOB_PROMOTE_FAILED for ($actual_hex): ($err.msg? | default ($err | to text))" }
                }
                $new_blobs_written = ($new_blobs_written + 1)
            }
        }
    }

    # Resolve final verified hashes and read exact byte sizes from immutable CAS blobs.
    mut final_unique_map = {}
    mut resolved_records: list<record> = []
    for rec in $raw_records {
        let final_hex = if ($rec.initial_hex in $hex_remap) {
            $hex_remap | get $rec.initial_hex
        } else {
            $rec.initial_hex
        }
        $final_unique_map = ($final_unique_map | upsert $final_hex true)
        $resolved_records = ($resolved_records | append {
            path: $rec.path
            blake3: $final_hex
            executable: $rec.executable
        })
    }

    let final_unique_hashes = ($final_unique_map | columns | sort)
    let blob_paths = ($final_unique_hashes | each {|h| $cas_dir | path join $h })
    let blob_meta = (collect-file-metadata-batched $blob_paths)

    mut entries: list<record> = []
    mut total_bytes = 0
    for rec in $resolved_records {
        let bpath = ($cas_dir | path join $rec.blake3)
        let bytes = ($blob_meta | get $bpath | get bytes)
        $total_bytes = ($total_bytes + $bytes)
        $entries = ($entries | append {
            path: $rec.path
            blake3: $rec.blake3
            bytes: $bytes
            executable: $rec.executable
        })
    }

    let sorted_entries = ($entries | sort-by path)

    let manifest = {
        schema: $TREE_SCHEMA
        entries: $sorted_entries
    }
    let manifest_json = ($manifest | to json --raw)
    let root_hex = (compute-b3-text $manifest_json)
    let _ = (store-text-atomic $manifest_json $cas_dir $root_hex)

    {
        schema: $SNAPSHOT_SCHEMA
        tree_schema: $TREE_SCHEMA
        workspace_root: $"b3:($root_hex)"
        root_hex: $root_hex
        file_count: ($sorted_entries | length)
        unique_blob_count: ($final_unique_hashes | length)
        total_bytes: $total_bytes
        new_blobs_written: $new_blobs_written
        dedup_blobs_reused: $dedup_blobs_reused
        non_claims: [
            "local BLAKE3 CAS workspace snapshot proves content-addressed tree integrity on this host only and does not prove remote peer replication"
            "snapshot excludes VCS metadata and build directories (.git, .pijul, .jj, target, node_modules, .mantle, .direnv, .kiln) and symbolic links"
        ]
    }
}

def do-diff-roots [from_root: string, to_root: string, cas_dir: string]: nothing -> record {
    let from_hex = (normalize-b3-hex $from_root "from")
    let to_hex = (normalize-b3-hex $to_root "to")

    let from_m = (load-verified-manifest $cas_dir $from_hex "" "")
    let to_m = (load-verified-manifest $cas_dir $to_hex "" "")

    mut from_by_path = {}
    mut from_blobs = {}
    for e in $from_m.entries {
        $from_by_path = ($from_by_path | insert $e.path $e)
        $from_blobs = ($from_blobs | upsert $e.blake3 true)
    }

    mut to_by_path = {}
    mut total_target_bytes = 0
    for e in $to_m.entries {
        $to_by_path = ($to_by_path | insert $e.path $e)
        $total_target_bytes = ($total_target_bytes + $e.bytes)
    }

    mut added: list<string> = []
    mut modified: list<string> = []
    mut deleted: list<string> = []
    mut unchanged_count = 0
    mut transfer_bytes_by_hash = {}

    for e in $to_m.entries {
        if not ($e.blake3 in $from_blobs) and not ($e.blake3 in $transfer_bytes_by_hash) {
            $transfer_bytes_by_hash = ($transfer_bytes_by_hash | insert $e.blake3 $e.bytes)
        }
        if not ($e.path in $from_by_path) {
            $added = ($added | append $e.path)
        } else {
            let prev = ($from_by_path | get $e.path)
            if ($prev.blake3 == $e.blake3) and ($prev.executable == $e.executable) {
                $unchanged_count = ($unchanged_count + 1)
            } else {
                $modified = ($modified | append $e.path)
            }
        }
    }

    for e in $from_m.entries {
        if not ($e.path in $to_by_path) {
            $deleted = ($deleted | append $e.path)
        }
    }

    let transfer_blob_hashes = ($transfer_bytes_by_hash | columns | sort)
    mut transfer_bytes = 0
    for h in $transfer_blob_hashes {
        $transfer_bytes = ($transfer_bytes + ($transfer_bytes_by_hash | get $h))
    }

    let bandwidth_saved_pct = if $total_target_bytes <= 0 {
        if $transfer_bytes == 0 { 100.0 } else { 0.0 }
    } else {
        let raw_pct = (100.0 * (($total_target_bytes - $transfer_bytes) / ($total_target_bytes | into float)))
        if $raw_pct < 0.0 { 0.0 } else { $raw_pct | math round --precision 4 }
    }

    {
        schema: $DIFF_SCHEMA
        from_root: $"b3:($from_hex)"
        to_root: $"b3:($to_hex)"
        added: ($added | sort)
        modified: ($modified | sort)
        deleted: ($deleted | sort)
        unchanged_count: $unchanged_count
        transfer_blob_hashes: $transfer_blob_hashes
        transfer_bytes: $transfer_bytes
        total_target_bytes: $total_target_bytes
        bandwidth_saved_pct: $bandwidth_saved_pct
        non_claims: [
            "diff-roots computes content-addressed whole-blob delta transfer requirements between two verified local tree manifests and excludes QUIC framing and manifest metadata overhead"
            "diff-roots does not perform network transmission by itself"
        ]
    }
}

def apply-mode-batched [mode: string, paths: list<string>]: nothing -> nothing {
    if ($paths | is-empty) {
        return
    }
    for chunk in ($paths | chunks $BATCH_SIZE) {
        let res = (^chmod $mode ...$chunk | complete)
        if $res.exit_code != 0 {
            error make { msg: $"CHMOD_FAILED \(($mode)\): ($res.stderr | str trim)" }
        }
    }
}

def do-materialize [
    root_input: string
    dest_abs: string
    cas_dir: string
    peer_addr: string
    peer_endpoint_id: string
]: nothing -> record {
    let peer_addr_clean = ($peer_addr | str trim)
    let peer_id_raw = ($peer_endpoint_id | str trim)
    let has_addr = (not ($peer_addr_clean | is-empty))
    let has_id = (not ($peer_id_raw | is-empty))
    if $has_addr != $has_id {
        error make { msg: "INVALID_PEER_ARGS: --peer-addr and --peer-endpoint-id must be provided together" }
    }
    let peer_id_clean = if $has_id { validate-endpoint-id $peer_id_raw } else { "" }

    let root_hex = (normalize-b3-hex $root_input "root")
    mkdir $cas_dir

    if ($dest_abs | path exists) and (($dest_abs | path type) != "dir") {
        error make { msg: $"MATERIALIZE_DEST_NOT_DIR: ($dest_abs)" }
    }

    let loaded = (load-verified-manifest $cas_dir $root_hex $peer_addr_clean $peer_id_clean)
    let entries = $loaded.entries
    mut quic_blobs_fetched = if $loaded.fetched_via_quic { 1 } else { 0 }

    # Pre-validate all target paths stay strictly within dest_abs before any filesystem write.
    let dest_prefix = $"($dest_abs)/"
    mut planned_targets: list<record> = []
    mut unique_blob_hashes_map = {}
    mut parent_dirs_map = {}

    for entry in $entries {
        let rel = (validate-rel-path $entry.path)
        let target_path = ($dest_abs | path join $rel | path expand --no-symlink)
        if not ($target_path | str starts-with $dest_prefix) {
            error make { msg: $"PATH_TRAVERSAL_ESCAPED_DEST: '($rel)' resolved outside destination directory" }
        }
        let parent = ($target_path | path dirname)
        $parent_dirs_map = ($parent_dirs_map | upsert $parent true)
        $unique_blob_hashes_map = ($unique_blob_hashes_map | upsert $entry.blake3 true)
        $planned_targets = ($planned_targets | append {
            rel: $rel
            dest_path: $target_path
            blake3: $entry.blake3
            bytes: $entry.bytes
            executable: $entry.executable
        })
    }

    # Ensure every required blob exists in CAS (pulling via QUIC if configured) and verify every source blob fail-closed.
    let unique_hashes = ($unique_blob_hashes_map | columns | sort)
    mut blob_paths: list<string> = []
    for hex in $unique_hashes {
        let ensured = (ensure-blob-local-or-quic $cas_dir $hex $peer_addr_clean $peer_id_clean)
        if $ensured.fetched_via_quic {
            $quic_blobs_fetched = ($quic_blobs_fetched + 1)
        }
        $blob_paths = ($blob_paths | append $ensured.path)
    }

    let source_digests = (compute-b3-files-batched $blob_paths)
    for idx in 0..<($unique_hashes | length) {
        let expected = ($unique_hashes | get $idx)
        let actual = ($source_digests | get $idx)
        if $actual != $expected {
            error make { msg: $"CAS_BLOB_BLAKE3_MISMATCH: cached blob ($expected) failed integrity verification \(actual=($actual)\)" }
        }
    }

    # Materialize destination directories and files.
    mkdir $dest_abs
    for pdir in ($parent_dirs_map | columns | sort) {
        mkdir $pdir
    }

    mut exec_paths: list<string> = []
    mut non_exec_paths: list<string> = []
    mut dest_paths: list<string> = []
    mut verified_bytes = 0

    for item in $planned_targets {
        let blob_path = ($cas_dir | path join $item.blake3)
        cp --preserve [] -f $blob_path $item.dest_path
        $dest_paths = ($dest_paths | append $item.dest_path)
        if $item.executable {
            $exec_paths = ($exec_paths | append $item.dest_path)
        } else {
            $non_exec_paths = ($non_exec_paths | append $item.dest_path)
        }
    }

    apply-mode-batched "0644" $non_exec_paths
    apply-mode-batched "0755" $exec_paths

    # Verify BLAKE3 digest and exact byte size of EVERY materialized file fail-closed.
    let mat_digests = (compute-b3-files-batched $dest_paths)
    let mat_meta = (collect-file-metadata-batched $dest_paths)
    for idx in 0..<($planned_targets | length) {
        let item = ($planned_targets | get $idx)
        let actual_hex = ($mat_digests | get $idx)
        if $actual_hex != $item.blake3 {
            error make { msg: $"MATERIALIZED_FILE_BLAKE3_MISMATCH for '($item.rel)': expected ($item.blake3), got ($actual_hex)" }
        }
        let actual_bytes = ($mat_meta | get $item.dest_path | get bytes)
        if $actual_bytes != $item.bytes {
            error make { msg: $"MATERIALIZED_FILE_SIZE_MISMATCH for '($item.rel)': expected ($item.bytes) bytes, got ($actual_bytes)" }
        }
        $verified_bytes = ($verified_bytes + $actual_bytes)
    }

    {
        schema: $MATERIALIZE_SCHEMA
        ok: true
        workspace_root: $"b3:($root_hex)"
        root_hex: $root_hex
        files_materialized: ($planned_targets | length)
        verified_bytes: $verified_bytes
        quic_blobs_fetched: $quic_blobs_fetched
        non_claims: [
            "materialize verifies BLAKE3 integrity of the tree manifest and every materialized file against the requested root, not upstream VCS commit signatures"
            "local CAS cache hits do not exercise remote QUIC transport unless missing blobs are fetched via --peer-addr and --peer-endpoint-id"
        ]
    }
}

def flip-byte-at [raw: binary, offset: int]: nothing -> binary {
    let len = ($raw | bytes length)
    if ($offset < 0) or ($offset >= $len) {
        error make { msg: $"TAMPER_OFFSET_OUT_OF_BOUNDS: offset=($offset), len=($len)" }
    }
    let orig = ($raw | bytes at $offset..$offset)
    let flipped = if $orig == 0x[ff] { 0x[00] } else { 0x[ff] }
    let prefix = if $offset > 0 { $raw | bytes at 0..<($offset) } else { 0x[] }
    let suffix = if ($offset + 1) < $len { $raw | bytes at ($offset + 1).. } else { 0x[] }
    $prefix | bytes add --end $flipped | bytes add --end $suffix
}

# Show CLI usage summary for CAS CoW workspace operations.
def main [] {
    print "Usage:"
    print "  nu scripts/cas_workspace.nu snapshot --repo-dir <path> [--cas-dir <dir>] [--json]"
    print "  nu scripts/cas_workspace.nu diff-roots --from <root_a> --to <root_b> [--cas-dir <dir>] [--json]"
    print "  nu scripts/cas_workspace.nu materialize --root <b3_or_hex> --dest <dir> [--cas-dir <dir>] [--peer-addr <host:9455>] [--peer-endpoint-id <hex>] [--json]"
    print "  nu scripts/cas_workspace.nu verify-roundtrip [--repo-dir .] [--json]"
}

# Snapshot a workspace into content-addressed BLAKE3 blobs and a canonical Merkle tree manifest.
def "main snapshot" [
    --repo-dir: string = "."   # Workspace directory to snapshot
    --cas-dir: string = ""     # CAS blob store directory (default: ~/.local/state/kiln2/cas-blobs)
    --json                     # Emit machine-readable JSON output
] {
    if ($repo_dir | str trim | is-empty) {
        error make { msg: "INVALID_ARGS: --repo-dir must not be empty" }
    }
    let repo_abs = ($repo_dir | path expand)
    let cas_abs = (resolve-cas-dir $cas_dir)
    let result = (do-snapshot $repo_abs $cas_abs)
    if $json {
        print ($result | to json --indent 2)
    } else {
        print $"PASS: snapshot ($result.workspace_root) files=($result.file_count) unique_blobs=($result.unique_blob_count) total_bytes=($result.total_bytes) new=($result.new_blobs_written) reused=($result.dedup_blobs_reused)"
    }
}

# Compute content-addressed blob delta between two verified BLAKE3 workspace roots.
def "main diff-roots" [
    --from: string             # Base workspace root (b3:<hex> or 64-char hex)
    --to: string               # Target workspace root (b3:<hex> or 64-char hex)
    --cas-dir: string = ""     # CAS blob store directory (default: ~/.local/state/kiln2/cas-blobs)
    --json                     # Emit machine-readable JSON output
] {
    let cas_abs = (resolve-cas-dir $cas_dir)
    let result = (do-diff-roots $from $to $cas_abs)
    if $json {
        print ($result | to json --indent 2)
    } else {
        print $"PASS: diff ($result.from_root) -> ($result.to_root) added=($result.added | length) modified=($result.modified | length) deleted=($result.deleted | length) unchanged=($result.unchanged_count) transfer_blobs=($result.transfer_blob_hashes | length) transfer_bytes=($result.transfer_bytes) saved=($result.bandwidth_saved_pct)%"
    }
}

# Materialize a workspace from a verified BLAKE3 tree root with fail-closed integrity and path-traversal checks.
def "main materialize" [
    --root: string                   # Workspace root (b3:<hex> or 64-char hex)
    --dest: string                   # Target destination directory
    --cas-dir: string = ""           # CAS blob store directory (default: ~/.local/state/kiln2/cas-blobs)
    --peer-addr: string = ""         # Optional Mantle QUIC peer address (<host:9455>) for missing blobs
    --peer-endpoint-id: string = ""  # Optional 64-hex Ed25519 endpoint ID for QUIC peer
    --json                           # Emit machine-readable JSON output
] {
    if ($dest | str trim | is-empty) {
        error make { msg: "INVALID_ARGS: --dest must not be empty" }
    }
    let dest_abs = ($dest | path expand)
    let cas_abs = (resolve-cas-dir $cas_dir)
    let result = (do-materialize $root $dest_abs $cas_abs $peer_addr $peer_endpoint_id)
    if $json {
        print ($result | to json --indent 2)
    } else {
        print $"PASS: materialized ($result.workspace_root) files=($result.files_materialized) verified_bytes=($result.verified_bytes) quic_blobs_fetched=($result.quic_blobs_fetched)"
    }
}

# Run live end-to-end CAS snapshot, 100% dedup, bit-identical roundtrip, 1-file delta, and tamper-rejection verification.
def "main verify-roundtrip" [
    --repo-dir: string = "."   # Repository directory to verify roundtrip against
    --json                     # Emit machine-readable JSON output
] {
    let repo_abs = ($repo_dir | path expand)
    let tmp = (mktemp -d -p /tmp kiln2-cas-ws-XXXXXX)

    let outcome = (try {
        let cas_dir = ($tmp | path join "cas-blobs")
        let mat_a = ($tmp | path join "mat-a")
        let mat_tamper = ($tmp | path join "mat-tamper")
        let mat_trav_rel = ($tmp | path join "mat-trav-rel")
        let mat_trav_abs = ($tmp | path join "mat-trav-abs")

        # 1. Snapshot repo -> root_a, then 2nd snapshot proves 100% blob dedup.
        # If a concurrent writer mutates the live repo between snap1 and snap2, retry once
        # against the stabilized workspace so the 100% dedup proof remains deterministic.
        mut snap1 = (do-snapshot $repo_abs $cas_dir)
        if $snap1.file_count <= 0 {
            error make { msg: "VERIFY_FAILED: workspace snapshot captured 0 files" }
        }
        if ($snap1.new_blobs_written != $snap1.unique_blob_count) or ($snap1.dedup_blobs_reused != 0) {
            error make { msg: $"VERIFY_FAILED: fresh CAS snapshot expected new=($snap1.unique_blob_count), reused=0; got new=($snap1.new_blobs_written), reused=($snap1.dedup_blobs_reused)" }
        }
        mut snap2 = (do-snapshot $repo_abs $cas_dir)
        if $snap2.workspace_root != $snap1.workspace_root {
            $snap1 = $snap2
            $snap2 = (do-snapshot $repo_abs $cas_dir)
        }
        if ($snap2.workspace_root != $snap1.workspace_root) or ($snap2.new_blobs_written != 0) or ($snap2.dedup_blobs_reused != $snap1.unique_blob_count) {
            error make { msg: $"VERIFY_FAILED: 2nd snapshot dedup invariant broken \(new=($snap2.new_blobs_written), reused=($snap2.dedup_blobs_reused)\)" }
        }

        # 2. Materialize root_a into clean mat_a -> re-snapshot -> prove exact bit-identical root.
        let mat1 = (do-materialize $snap1.workspace_root $mat_a $cas_dir "" "")
        if (not $mat1.ok) or ($mat1.files_materialized != $snap1.file_count) or ($mat1.verified_bytes != $snap1.total_bytes) {
            error make { msg: "VERIFY_FAILED: materialize_a counts or bytes mismatched snapshot_1" }
        }
        let snap_mat = (do-snapshot $mat_a $cas_dir)
        let bit_identical_roundtrip = ($snap_mat.workspace_root == $snap1.workspace_root)
        if not $bit_identical_roundtrip {
            error make { msg: $"VERIFY_FAILED: roundtrip root mismatch: expected ($snap1.workspace_root), got ($snap_mat.workspace_root)" }
        }
        if $snap_mat.new_blobs_written != 0 {
            error make { msg: $"VERIFY_FAILED: re-snapshot of materialized tree unexpectedly wrote ($snap_mat.new_blobs_written) new blobs" }
        }

        # 3. Mutate 1 small file in mat_a -> snapshot -> root_b -> diff-roots proves 1 modified blob and >99% bandwidth saved.
        let tree_a = (load-verified-manifest $cas_dir $snap1.root_hex "" "")
        let non_empty_sorted = ($tree_a.entries | where {|e| $e.bytes > 0 } | sort-by bytes path)
        if ($non_empty_sorted | is-empty) {
            error make { msg: "VERIFY_FAILED: workspace has no non-empty files for delta mutation test" }
        }
        let target_entry = ($non_empty_sorted | get 0)
        let mutated_file = ($mat_a | path join $target_entry.path)
        let orig_bytes = (open --raw $mutated_file | into binary)
        let delta_suffix = ("\n# wave18-cas-delta-check\n" | encode utf-8)
        ($orig_bytes | bytes add --end $delta_suffix) | save -f $mutated_file

        let snap_b = (do-snapshot $mat_a $cas_dir)
        if $snap_b.workspace_root == $snap1.workspace_root {
            error make { msg: "VERIFY_FAILED: mutating 1 file did not change workspace_root" }
        }
        if $snap_b.new_blobs_written != 1 {
            error make { msg: $"VERIFY_FAILED: mutating 1 file expected 1 new blob, got ($snap_b.new_blobs_written)" }
        }
        let diff_ab = (do-diff-roots $snap1.workspace_root $snap_b.workspace_root $cas_dir)
        if (($diff_ab.added | length) != 0) or (($diff_ab.deleted | length) != 0) or (($diff_ab.modified | length) != 1) {
            error make { msg: $"VERIFY_FAILED: diff-roots expected 0 added / 1 modified / 0 deleted, got added=($diff_ab.added | length) modified=($diff_ab.modified | length) deleted=($diff_ab.deleted | length)" }
        }
        if (($diff_ab.transfer_blob_hashes | length) != 1) {
            error make { msg: $"VERIFY_FAILED: diff-roots expected exactly 1 transfer blob, got ($diff_ab.transfer_blob_hashes | length)" }
        }
        if $diff_ab.bandwidth_saved_pct <= 99.0 {
            error make { msg: $"VERIFY_FAILED: expected bandwidth_saved_pct > 99.0, got ($diff_ab.bandwidth_saved_pct)" }
        }

        # 4a. Negative security test: tamper 1 byte of the mutated cached blob -> materialize MUST fail closed.
        let mutated_blob_hex = ($diff_ab.transfer_blob_hashes | get 0)
        let mutated_blob_path = ($cas_dir | path join $mutated_blob_hex)
        let blob_raw = (open --raw $mutated_blob_path | into binary)
        (flip-byte-at $blob_raw 0) | save -f $mutated_blob_path

        let tamper_check = (try {
            let _ = (do-materialize $snap_b.workspace_root $mat_tamper $cas_dir "" "")
            { rejected: false, error: "" }
        } catch {|err|
            { rejected: true, error: ($err.msg? | default ($err | to text)) }
        })
        if not $tamper_check.rejected {
            error make { msg: "SECURITY_FAILURE: materialize accepted a 1-byte tampered cached CAS blob" }
        }

        # 4b. Negative security test: path traversal ('..') and absolute paths in manifest MUST fail closed.
        let bad_blob_hex = (compute-b3-text "escape-payload")
        let _ = (store-text-atomic "escape-payload" $cas_dir $bad_blob_hex)

        let bad_manifest_rel = ({ schema: $TREE_SCHEMA, entries: [{ path: "../escape.txt", blake3: $bad_blob_hex, bytes: 14, executable: false }] } | to json --raw)
        let bad_root_rel = (compute-b3-text $bad_manifest_rel)
        let _ = (store-text-atomic $bad_manifest_rel $cas_dir $bad_root_rel)
        let trav_rel_check = (try {
            let _ = (do-materialize $bad_root_rel $mat_trav_rel $cas_dir "" "")
            { rejected: false, error: "" }
        } catch {|err|
            { rejected: true, error: ($err.msg? | default ($err | to text)) }
        })
        if not $trav_rel_check.rejected {
            error make { msg: "SECURITY_FAILURE: materialize accepted a manifest path containing '..'" }
        }

        let bad_manifest_abs = ({ schema: $TREE_SCHEMA, entries: [{ path: "/etc/passwd", blake3: $bad_blob_hex, bytes: 14, executable: false }] } | to json --raw)
        let bad_root_abs = (compute-b3-text $bad_manifest_abs)
        let _ = (store-text-atomic $bad_manifest_abs $cas_dir $bad_root_abs)
        let trav_abs_check = (try {
            let _ = (do-materialize $bad_root_abs $mat_trav_abs $cas_dir "" "")
            { rejected: false, error: "" }
        } catch {|err|
            { rejected: true, error: ($err.msg? | default ($err | to text)) }
        })
        if not $trav_abs_check.rejected {
            error make { msg: "SECURITY_FAILURE: materialize accepted an absolute manifest path" }
        }

        {
            ok: true
            error: ""
            data: {
                root_a: $snap1.workspace_root
                root_a_hex: $snap1.root_hex
                root_b: $snap_b.workspace_root
                root_b_hex: $snap_b.root_hex
                file_count: $snap1.file_count
                unique_blob_count: $snap1.unique_blob_count
                total_bytes: $snap1.total_bytes
                dedup_blobs_reused: $snap2.dedup_blobs_reused
                second_snapshot_new_blobs_written: $snap2.new_blobs_written
                bit_identical_roundtrip: $bit_identical_roundtrip
                mutated_file_rel: $target_entry.path
                modified_blob_count: ($diff_ab.transfer_blob_hashes | length)
                transfer_bytes: $diff_ab.transfer_bytes
                total_target_bytes: $diff_ab.total_target_bytes
                bandwidth_saved_pct: $diff_ab.bandwidth_saved_pct
                tamper_rejected: $tamper_check.rejected
                tamper_rejection_reason: $tamper_check.error
                path_traversal_dotdot_rejected: $trav_rel_check.rejected
                path_traversal_absolute_rejected: $trav_abs_check.rejected
                path_traversal_rejected: ($trav_rel_check.rejected and $trav_abs_check.rejected)
                snapshot_1: $snap1
                snapshot_2: $snap2
                materialize_a: $mat1
                resnapshot_a: $snap_mat
                delta_diff: $diff_ab
            }
        }
    } catch {|err|
        { ok: false, error: ($err.msg? | default ($err | to text)), data: {} }
    })

    # 5. Deterministic scratch cleanup and verification of zero leftovers.
    try { rm -rf $tmp } catch { }
    let scratch_exists = ($tmp | path exists)
    let leftover_tmp_dirs = (if $scratch_exists { 1 } else { 0 })

    if not $outcome.ok {
        error make { msg: $outcome.error }
    }
    if $scratch_exists {
        error make { msg: "CLEANUP_FAILED: temporary scratch directory still exists after rm -rf" }
    }

    let report = {
        schema: $VERIFY_SCHEMA
        verified_at_utc: (date now | date to-timezone utc | format date "%Y-%m-%dT%H:%M:%SZ")
        ok: true
        root_a: $outcome.data.root_a
        root_a_hex: $outcome.data.root_a_hex
        root_b: $outcome.data.root_b
        root_b_hex: $outcome.data.root_b_hex
        file_count: $outcome.data.file_count
        unique_blob_count: $outcome.data.unique_blob_count
        total_bytes: $outcome.data.total_bytes
        dedup_blobs_reused: $outcome.data.dedup_blobs_reused
        second_snapshot_new_blobs_written: $outcome.data.second_snapshot_new_blobs_written
        bit_identical_roundtrip: $outcome.data.bit_identical_roundtrip
        mutated_file_rel: $outcome.data.mutated_file_rel
        modified_blob_count: $outcome.data.modified_blob_count
        transfer_bytes: $outcome.data.transfer_bytes
        total_target_bytes: $outcome.data.total_target_bytes
        bandwidth_saved_pct: $outcome.data.bandwidth_saved_pct
        tamper_rejected: $outcome.data.tamper_rejected
        tamper_rejection_reason: $outcome.data.tamper_rejection_reason
        path_traversal_dotdot_rejected: $outcome.data.path_traversal_dotdot_rejected
        path_traversal_absolute_rejected: $outcome.data.path_traversal_absolute_rejected
        path_traversal_rejected: $outcome.data.path_traversal_rejected
        nix_invocations: 0
        leftover_tmp_dirs: $leftover_tmp_dirs
        steps: {
            snapshot_1: $outcome.data.snapshot_1
            snapshot_2: $outcome.data.snapshot_2
            materialize_a: $outcome.data.materialize_a
            resnapshot_a: $outcome.data.resnapshot_a
            delta_diff: $outcome.data.delta_diff
        }
        non_claims: [
            "verify-roundtrip proves local content-addressed BLAKE3 snapshot, 100% dedup, bit-identical materialization roundtrip, 1-file delta transfer math, 1-byte tamper fail-closed rejection, and path-traversal rejection in an isolated temporary CAS store"
            "verify-roundtrip does not exercise live multi-host QUIC peer transfer across physical machines (which requires --peer-addr and --peer-endpoint-id pointing to a running Mantle QUIC delta peer)"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"PASS: verify-roundtrip root_a=($report.root_a) root_b=($report.root_b) files=($report.file_count) dedup_reused=($report.dedup_blobs_reused) bit_identical=($report.bit_identical_roundtrip) saved=($report.bandwidth_saved_pct)% tamper_rejected=($report.tamper_rejected) leftover_tmp_dirs=($report.leftover_tmp_dirs)"
    }
}
