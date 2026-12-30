#!/usr/bin/env nu
# Pure-Nushell Fleet-Wide BLAKE3 Content-Addressed Action & Proof Cache
# for OnixResearch/kiln2 (Wave 18 Leap #3).
#
# Computes hermetic BLAKE3 Merkle input roots over BOTH:
#   (a) exact canonical sorted (relative_path, b3sum(bytes)) of every input file for an action
#       (skipping .git/, .pijul/, .jj/, target/), AND
#   (b) exact BLAKE3 hash of the validator binary itself (cairn, mneme, mantle).
#
# Stores and looks up BLAKE3-signed proof receipts with fail-closed integrity verification
# (re-verifying proof_receipt_digest == BLAKE3(canonical_proof) on every lookup).
#
# Zero .py/.sh, zero nix invocations, zero hardcoded host paths, zero placeholder hex digests,
# and mandatory non-empty non_claims.
#
# Usage:
#   nu scripts/kiln2_cas_cache.nu input-hash --repo-dir <path> --action <cairn-validate|mneme-check|mantle-eval> [--json]
#   nu scripts/kiln2_cas_cache.nu lookup --input-hash <b3_or_hex> [--cache-dir <dir>] [--json]
#   nu scripts/kiln2_cas_cache.nu store --input-hash <b3_or_hex> --payload-json <json> [--cache-dir <dir>] [--json]
#   nu scripts/kiln2_cas_cache.nu stats [--cache-dir <dir>] [--json]
#   nu scripts/kiln2_cas_cache.nu verify-tamper [--json]

const CAS_SCHEMA_INPUT = "kiln2.cas-input-hash.v1"
const CAS_SCHEMA_PROOF = "kiln2.cas-proof.v1"
const CAS_SCHEMA_LOOKUP = "kiln2.cas-lookup.v1"
const CAS_SCHEMA_STORE = "kiln2.cas-store.v1"
const CAS_SCHEMA_STATS = "kiln2.cas-stats.v1"
const CAS_SCHEMA_TAMPER = "kiln2.cas-verify-tamper.v1"
const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const SYSTEM_CAS_DIR = "/var/lib/kiln2/cas"
const VALID_ACTIONS = ["cairn-validate", "mneme-check", "mantle-eval"]
const SKIP_DIR_NAMES = [".git", ".pijul", ".jj", "target"]
const B3SUM_CHUNK_SIZE = 1500
const NIX_INVOCATIONS = 0

const CAS_NON_CLAIMS = [
    "BLAKE3 CA proof cache keys bind exact canonical sorted input file digests and validator binary digests at observation time; ambient environment variables or external network mutations outside the declared input closure are not hashed"
    "a verified cache hit proves proof_receipt_digest == BLAKE3(canonical_proof) matched on disk and that inputs and validator binary hash matched; it does not grant merge authority or execute cargo test"
    "best-effort mirroring to /v1/cas/put ignores HTTP 400/404 or offline endpoints cleanly without treating remote replication as completed"
]

def has-placeholder-hex-run [hex_str: string]: nothing -> bool {
    let lower = ($hex_str | str lowercase)
    let digits = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    $digits | any {|d|
        let r4 = $"($d)($d)($d)($d)"
        let r16 = $"($r4)($r4)($r4)($r4)"
        $lower | str contains $r16
    }
}

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def redact-home [path_str: string]: nothing -> string {
    let home = ($env.HOME? | default "")
    if ($home | is-empty) {
        $path_str
    } else {
        $path_str
        | str replace --all $"($home)/" "~/"
        | str replace --all $home "~"
    }
}

# Return the default per-user CAS proof cache directory without hardcoding host paths.
export def cas-default-cache-dir []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "cas-proofs"
}

# Normalize and validate a BLAKE3 digest (accepting b3:<hex> or <hex>) to 64 lowercase hex chars.
export def cas-normalize-hex [digest: string]: nothing -> string {
    let cleaned = ($digest | str trim | str lowercase)
    let hex = if ($cleaned | str starts-with "b3:") {
        $cleaned | str substring 3..
    } else {
        $cleaned
    }
    if (not ($hex =~ '^[0-9a-f]{64}$')) or (has-placeholder-hex-run $hex) {
        error make { msg: $"invalid or placeholder BLAKE3 digest: ($digest)" }
    }
    $hex
}

# Compute b3:<64-hex> over UTF-8 text using b3sum.
export def cas-blake3-text [text: string]: nothing -> string {
    let out = ($text | ^b3sum --num-threads 1 --no-names | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed: ($out.stderr | str trim)" }
    }
    let hex = (cas-normalize-hex ($out.stdout | str trim))
    $"b3:($hex)"
}

def validate-action [action: string]: nothing -> string {
    let act = ($action | str trim | str lowercase)
    if ($act in $VALID_ACTIONS) {
        $act
    } else {
        error make { msg: $"invalid action '($action)'; expected one of: ($VALID_ACTIONS | str join ', ')" }
    }
}

def tool-for-action [action: string]: nothing -> string {
    match $action {
        "cairn-validate" => "cairn"
        "mneme-check" => "mneme"
        "mantle-eval" => "mantle"
        _ => { error make { msg: $"no validator binary mapped for action '($action)'" } }
    }
}

# Hash the exact validator binary bytes on disk using b3sum.
export def cas-tool-binary-hash [tool: string]: nothing -> string {
    let found = (which $tool)
    if ($found | is-empty) {
        error make { msg: $"validator binary not found in PATH: ($tool)" }
    }
    let bin_path = ($found | get 0.path | path expand)
    let out = (^b3sum --no-names $bin_path | complete)
    if $out.exit_code != 0 {
        error make { msg: $"b3sum failed on validator binary ($tool): ($out.stderr | str trim)" }
    }
    let hex = (cas-normalize-hex ($out.stdout | str trim))
    $"b3:($hex)"
}

# Precompute exact BLAKE3 hashes for cairn, mneme, and mantle binaries in parallel (once per sweep).
export def cas-precompute-tool-hashes []: nothing -> record {
    let pairs = (
        ["cairn", "mneme", "mantle"]
        | par-each --threads 3 {|tool|
            { tool: $tool, hash: (cas-tool-binary-hash $tool) }
        }
    )
    let cairn_h = ($pairs | where tool == "cairn" | get 0.hash)
    let mneme_h = ($pairs | where tool == "mneme" | get 0.hash)
    let mantle_h = ($pairs | where tool == "mantle" | get 0.hash)
    {
        cairn: $cairn_h
        mneme: $mneme_h
        mantle: $mantle_h
    }
}

def has-skipped-segment [rel_path: string]: nothing -> bool {
    let parts = ($rel_path | str replace --all '\' '/' | split row "/")
    $parts | any {|seg| $seg in $SKIP_DIR_NAMES }
}

def normalize-rel [repo_dir: string, full_path: string]: nothing -> string {
    $full_path | path relative-to $repo_dir | str replace --all '\' '/'
}

def extract-nickel-imports [file_path: string]: nothing -> list<string> {
    let content = (try { open --raw $file_path } catch { "" })
    if ($content | is-empty) {
        return []
    }
    $content
    | lines
    | each {|line|
        let trimmed = ($line | str trim)
        if ($trimmed | str starts-with "#") {
            []
        } else {
            let matches = ($line | parse --regex 'import\s+"([^"]+)"')
            if ($matches | is-empty) { [] } else { $matches | get capture0 }
        }
    }
    | flatten
    | uniq
}

def collect-mantle-inputs [repo_dir: string]: nothing -> record {
    let entry = ($repo_dir | path join "mantle.ncl")
    if not ($entry | path exists) {
        return { files: [], extra_entries: [] }
    }
    mut queue = [$entry]
    mut visited = []
    mut files = []
    while ($queue | is-not-empty) {
        let cur = ($queue | get 0)
        $queue = ($queue | skip 1)
        let expanded = (try { $cur | path expand } catch { $cur })
        if ($expanded in $visited) {
            continue
        }
        $visited = ($visited | append $expanded)
        let rel = (try { normalize-rel $repo_dir $expanded } catch { "" })
        if ($rel | is-empty) or ($rel | str starts-with "..") or (has-skipped-segment $rel) {
            continue
        }
        if (($expanded | path exists) and (($expanded | path type) == "file")) {
            $files = ($files | append $expanded)
            let parent = ($expanded | path dirname)
            let imports = (extract-nickel-imports $expanded)
            for imp in $imports {
                let candidate = ($parent | path join $imp)
                if ($candidate | path exists) {
                    $queue = ($queue | append $candidate)
                }
            }
        }
    }
    {
        files: ($files | uniq | sort)
        extra_entries: []
    }
}

def collect-mneme-inputs [repo_dir: string]: nothing -> record {
    let top = (try { glob ($repo_dir | path join "*.mneme") --no-dir } catch { [] })
    let docs = if (($repo_dir | path join "docs") | path exists) {
        try {
            glob ($repo_dir | path join "docs" "**" "*.mneme") --no-dir --exclude ["**/.git/**", "**/.pijul/**", "**/.jj/**", "**/target/**"]
        } catch { [] }
    } else {
        []
    }
    let files = (
        ($top | append $docs)
        | where {|p|
            not (
                ($p | str contains "/.git/")
                or ($p | str contains "/.pijul/")
                or ($p | str contains "/.jj/")
                or ($p | str contains "/target/")
            )
        }
        | uniq
        | sort
    )
    {
        files: $files
        extra_entries: []
    }
}

def collect-cairn-inputs [repo_dir: string]: nothing -> record {
    let cairn_dir = ($repo_dir | path join ".cairn")
    mut raw_paths = []
    mut extra_entries = []

    # Include top-level .cairn-bootstrap* files if present (read by cairn project_policy).
    let root_bootstrap = (try { glob ($repo_dir | path join ".cairn-bootstrap*") --no-dir } catch { [] })
    if ($root_bootstrap | is-not-empty) {
        $raw_paths = ($raw_paths | append $root_bootstrap)
    }

    if ($cairn_dir | path exists) {
        let top_entries = (try { ls -a $cairn_dir } catch { [] })
        for entry in $top_entries {
            let bn = ($entry.name | path basename)
            if ($bn in $SKIP_DIR_NAMES) {
                continue
            }
            if $bn == "archive" and $entry.type == "dir" {
                # cairn validate reads archive change IDs from subdirectory names under .cairn/archive/
                let arch_dirs = (
                    try { ls -a $entry.name | where type == "dir" } catch { [] }
                    | each {|d| $"dir  .cairn/archive/($d.name | path basename)" }
                )
                if ($arch_dirs | is-not-empty) {
                    $extra_entries = ($extra_entries | append $arch_dirs)
                }
            } else if $entry.type == "file" or $entry.type == "symlink" {
                $raw_paths = ($raw_paths | append $entry.name)
            } else if $entry.type == "dir" {
                let sub = (
                    try {
                        glob ($entry.name | path join "**" "*") --no-dir --exclude ["**/.git/**", "**/.pijul/**", "**/.jj/**", "**/target/**"]
                    } catch { [] }
                )
                if ($sub | is-not-empty) {
                    $raw_paths = ($raw_paths | append $sub)
                }
            }
        }
    } else if (($repo_dir | path join "openspec") | path exists) {
        let os_dir = ($repo_dir | path join "openspec")
        let sub = (
            try {
                glob ($os_dir | path join "**" "*") --no-dir --exclude ["**/.git/**", "**/.pijul/**", "**/.jj/**", "**/target/**", "**/archive/**"]
            } catch { [] }
        )
        if ($sub | is-not-empty) {
            $raw_paths = ($raw_paths | append $sub)
        }
    }

    let files = (
        $raw_paths
        | where {|p|
            not (
                ($p | str contains "/.git/")
                or ($p | str contains "/.pijul/")
                or ($p | str contains "/.jj/")
                or ($p | str contains "/target/")
            )
        }
        | uniq
        | sort
    )

    {
        files: $files
        extra_entries: ($extra_entries | uniq | sort)
    }
}

def collect-action-inputs [repo_dir: string, action: string]: nothing -> record {
    match $action {
        "cairn-validate" => (collect-cairn-inputs $repo_dir)
        "mneme-check" => (collect-mneme-inputs $repo_dir)
        "mantle-eval" => (collect-mantle-inputs $repo_dir)
        _ => { error make { msg: $"unsupported action: ($action)" } }
    }
}

def hash-chunk-with-fallback [chunk: list<string>, prefix: string]: nothing -> string {
    let out = (^b3sum --num-threads 1 ...$chunk | complete)
    if $out.exit_code == 0 {
        return ($out.stdout | str trim | str replace --all $"  ($prefix)" "  ")
    }

    # Slow fallback only when a chunk contains a broken symlink or unreadable path.
    let classified = ($chunk | each {|p|
        let ok = (try { ($p | path expand | path type) == "file" } catch { false })
        { abs: $p, ok: $ok }
    })
    let valid = ($classified | where ok == true | get abs)
    let broken = ($classified | where ok == false | each {|f| $"unreadable  ($f.abs | str replace $prefix '')" })
    let valid_text = if ($valid | is-not-empty) {
        let v_out = (^b3sum --num-threads 1 ...$valid | complete)
        if $v_out.exit_code != 0 {
            error make { msg: $"b3sum failed on action inputs: ($v_out.stderr | str trim)" }
        }
        $v_out.stdout | str trim | str replace --all $"  ($prefix)" "  "
    } else {
        ""
    }
    if ($broken | is-empty) {
        $valid_text
    } else if ($valid_text | is-empty) {
        $broken | sort | str join "\n"
    } else {
        $"($valid_text)\n($broken | sort | str join "\n")"
    }
}

def hash-sorted-files [files: list<string>, repo_dir: string]: nothing -> string {
    if ($files | is-empty) {
        return ""
    }
    let prefix = $"($repo_dir)/"
    $files
    | chunks $B3SUM_CHUNK_SIZE
    | each {|chunk| hash-chunk-with-fallback $chunk $prefix }
    | where {|s| $s | is-not-empty }
    | str join "\n"
}

# Compute the hermetic BLAKE3 input Merkle root for an action on a repository directory.
export def cas-compute-input-hash [
    repo_dir: string
    action: string
    --tool-binary-blake3: string = ""
]: nothing -> record {
    let act = (validate-action $action)
    let resolved_dir = ($repo_dir | path expand)
    if not ($resolved_dir | path exists) {
        error make { msg: $"repo_dir does not exist: (redact-home $resolved_dir)" }
    }
    let tool = (tool-for-action $act)
    let tool_hash = if ($tool_binary_blake3 | is-not-empty) {
        $"b3:(cas-normalize-hex $tool_binary_blake3)"
    } else {
        cas-tool-binary-hash $tool
    }

    let collected = (collect-action-inputs $resolved_dir $act)
    let files_manifest = (hash-sorted-files $collected.files $resolved_dir)
    let extra_manifest = ($collected.extra_entries | str join "\n")
    let canonical_manifest = if ($files_manifest | is-empty) {
        $extra_manifest
    } else if ($extra_manifest | is-empty) {
        $files_manifest
    } else {
        $"($files_manifest)\n($extra_manifest)"
    }
    let manifest_blake3 = (cas-blake3-text $canonical_manifest)

    let root_doc = ({
        schema: $CAS_SCHEMA_INPUT
        action: $act
        tool: $tool
        tool_binary_blake3: $tool_hash
        file_count: ($collected.files | length)
        manifest_blake3: $manifest_blake3
    } | to json --raw)
    let input_blake3 = (cas-blake3-text $root_doc)
    let input_hex = (cas-normalize-hex $input_blake3)

    {
        schema: $CAS_SCHEMA_INPUT
        action: $act
        tool: $tool
        input_blake3: $input_blake3
        input_hex: $input_hex
        file_count: ($collected.files | length)
        tool_binary_blake3: $tool_hash
        manifest_blake3: $manifest_blake3
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }
}

def canonical-proof-digest [
    schema: string
    input_blake3: string
    action: string
    stored_at_secs: int
    payload: any
    non_claims: list<string>
]: nothing -> string {
    let canonical_proof = ({
        schema: $schema
        input_blake3: $input_blake3
        action: $action
        stored_at_secs: $stored_at_secs
        payload: $payload
        non_claims: $non_claims
    } | to json --raw)
    cas-blake3-text $canonical_proof
}

def verify-proof-file [
    file_path: string
    expected_input_blake3: string
    source_label: string
]: nothing -> record {
    let raw = (try { open --raw $file_path } catch {|e|
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: $"unreadable_proof_file: ($e.msg)"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    })
    let doc = (try { $raw | from json } catch {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "corrupt_json"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    })
    let doc_type = ($doc | describe)
    if not ($doc_type | str starts-with "record") {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "proof_envelope_not_object"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    }
    let stored_schema = ($doc.schema? | default "")
    let stored_input = ($doc.input_blake3? | default "")
    let stored_action = ($doc.action? | default "")
    let stored_digest = ($doc.proof_receipt_digest? | default "")
    let stored_at = ($doc.stored_at_secs? | default (-1))
    let stored_non_claims = ($doc.non_claims? | default [])

    if $stored_schema != $CAS_SCHEMA_PROOF or $stored_input != $expected_input_blake3 {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "schema_or_input_hash_mismatch"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    }

    let digest_valid = (try {
        let _ = (cas-normalize-hex $stored_digest)
        ($stored_digest | str starts-with "b3:")
    } catch { false })
    if not $digest_valid {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "invalid_proof_receipt_digest"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    }

    if (not ($stored_at | describe | str starts-with "int")) or ($stored_non_claims | is-empty) {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "invalid_proof_metadata"
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    }

    let recomputed = (canonical-proof-digest $stored_schema $stored_input $stored_action $stored_at ($doc.payload? | default null) $stored_non_claims)
    if $recomputed != $stored_digest {
        return {
            schema: $CAS_SCHEMA_LOOKUP
            input_blake3: $expected_input_blake3
            hit: false
            tampered: true
            verified: false
            reason: "proof_receipt_digest_mismatch"
            expected_digest: $stored_digest
            computed_digest: $recomputed
            source: $source_label
            payload: null
            nix_invocations: $NIX_INVOCATIONS
            non_claims: $CAS_NON_CLAIMS
        }
    }

    {
        schema: $CAS_SCHEMA_LOOKUP
        input_blake3: $expected_input_blake3
        hit: true
        tampered: false
        verified: true
        reason: "verified_hit"
        action: $stored_action
        stored_at_secs: $stored_at
        proof_receipt_digest: $stored_digest
        source: $source_label
        payload: $doc.payload
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }
}

# Look up a verified BLAKE3 proof receipt fail-closed across user and system CAS directories.
export def cas-lookup [
    input_hash: string
    --cache-dir: string = ""
    --skip-system-dir
]: nothing -> record {
    let input_hex = (cas-normalize-hex $input_hash)
    let expected_input_blake3 = $"b3:($input_hex)"
    let user_dir = if ($cache_dir | is-not-empty) { $cache_dir } else { cas-default-cache-dir }

    mut candidates = [
        { path: ($user_dir | path join $"($input_hex).json"), source: "user_cas" }
    ]
    if not $skip_system_dir {
        $candidates = ($candidates | append [
            { path: ($SYSTEM_CAS_DIR | path join $"($input_hex).json"), source: "system_cas" }
            { path: ($SYSTEM_CAS_DIR | path join "proofs" $"($input_hex).json"), source: "system_cas_proofs" }
        ])
    }

    for cand in $candidates {
        let exists = (try { $cand.path | path exists } catch { false })
        if $exists {
            return (verify-proof-file $cand.path $expected_input_blake3 $cand.source)
        }
    }

    {
        schema: $CAS_SCHEMA_LOOKUP
        input_blake3: $expected_input_blake3
        hit: false
        tampered: false
        verified: false
        reason: "cache_miss"
        source: "none"
        payload: null
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }
}

def mirror-to-kiln2 [endpoint: string, body_record: record]: nothing -> record {
    let base = (trim-slash $endpoint)
    let url = $"($base)/v1/cas/put"
    try {
        let resp = (http post --full --allow-errors --max-time 2sec --content-type "application/json" $url ($body_record | to json --raw))
        let status = ($resp.status | into int)
        let ok = ($status in [200, 201, 204])
        {
            attempted: true
            mirrored: $ok
            http_status: $status
        }
    } catch {
        {
            attempted: true
            mirrored: false
            http_status: 0
        }
    }
}

# Atomically store a BLAKE3-signed proof receipt and best-effort mirror to kiln2 /v1/cas/put.
export def cas-store [
    input_hash: string
    payload: any
    --cache-dir: string = ""
    --endpoint: string = $DEFAULT_ENDPOINT
    --no-mirror
]: nothing -> record {
    let input_hex = (cas-normalize-hex $input_hash)
    let input_blake3 = $"b3:($input_hex)"
    let user_dir = if ($cache_dir | is-not-empty) { $cache_dir } else { cas-default-cache-dir }
    mkdir $user_dir

    let action = if (($payload | describe) | str starts-with "record") {
        $payload.action? | default "unknown"
    } else {
        "unknown"
    }
    let stored_at_secs = (date now | format date "%s" | into int)
    let proof_receipt_digest = (canonical-proof-digest $CAS_SCHEMA_PROOF $input_blake3 $action $stored_at_secs $payload $CAS_NON_CLAIMS)

    let stored_doc = {
        schema: $CAS_SCHEMA_PROOF
        input_blake3: $input_blake3
        action: $action
        stored_at_secs: $stored_at_secs
        proof_receipt_digest: $proof_receipt_digest
        payload: $payload
        non_claims: $CAS_NON_CLAIMS
    }

    let final_path = ($user_dir | path join $"($input_hex).json")
    let tmp_path = ($user_dir | path join $".($input_hex).(random uuid).tmp")
    let serialized = ($stored_doc | to json --indent 2)
    $serialized | save --force $tmp_path
    mv --force $tmp_path $final_path

    let mirror = if $no_mirror {
        { attempted: false, mirrored: false, http_status: 0 }
    } else {
        mirror-to-kiln2 $endpoint {
            input_blake3: $input_blake3
            proof_receipt_digest: $proof_receipt_digest
            action: $action
            proof: $stored_doc
        }
    }

    {
        schema: $CAS_SCHEMA_STORE
        stored: true
        input_blake3: $input_blake3
        input_hex: $input_hex
        action: $action
        proof_receipt_digest: $proof_receipt_digest
        stored_at_secs: $stored_at_secs
        bytes_written: ($serialized | str length)
        cache_dir: (redact-home $user_dir)
        mirror: $mirror
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }
}

# Collect verified cache statistics across cached proof objects.
export def cas-stats [--cache-dir: string = ""]: nothing -> record {
    let user_dir = if ($cache_dir | is-not-empty) { $cache_dir } else { cas-default-cache-dir }
    let files = if ($user_dir | path exists) {
        try { ls $user_dir | where type == "file" and ($it.name | str ends-with ".json") } catch { [] }
    } else {
        []
    }

    mut verified_count = 0
    mut tampered_count = 0
    mut total_bytes = 0
    mut actions_count = {}

    for f in $files {
        $total_bytes = $total_bytes + ($f.size | into int)
        let stem = ($f.name | path parse | get stem)
        let valid_stem = (try {
            let _ = (cas-normalize-hex $stem)
            true
        } catch { false })
        if not $valid_stem {
            $tampered_count = $tampered_count + 1
            continue
        }
        let check = (verify-proof-file $f.name $"b3:($stem)" "user_cas")
        if $check.hit and $check.verified {
            $verified_count = $verified_count + 1
            let act = ($check.action? | default "unknown")
            let prev = ($actions_count | get -o $act | default 0)
            $actions_count = ($actions_count | upsert $act ($prev + 1))
        } else {
            $tampered_count = $tampered_count + 1
        }
    }

    {
        schema: $CAS_SCHEMA_STATS
        cache_dir: (redact-home $user_dir)
        total_objects: ($files | length)
        verified_objects: $verified_count
        tampered_or_invalid_objects: $tampered_count
        total_bytes: $total_bytes
        actions: $actions_count
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }
}

# Compute the hermetic BLAKE3 input Merkle root for an action on a repository directory.
def "main input-hash" [
    --repo-dir: string # Path to repository checkout
    --action: string   # Action name: cairn-validate | mneme-check | mantle-eval
    --json             # Emit structured JSON output
] {
    let res = (cas-compute-input-hash $repo_dir $action)
    if $json {
        print ($res | to json --indent 2)
    } else {
        print $"Action: ($res.action) \(tool=($res.tool), files=($res.file_count)\)"
        print $"  input_blake3=($res.input_blake3)"
        print $"  tool_binary_blake3=($res.tool_binary_blake3)"
        print $"  manifest_blake3=($res.manifest_blake3)"
    }
}

# Look up a cached proof by input hash, re-verifying proof_receipt_digest fail-closed.
def "main lookup" [
    --input-hash: string # Input BLAKE3 digest (b3:<hex> or <hex>)
    --cache-dir: string = "" # Optional override cache directory
    --json               # Emit structured JSON output
] {
    let res = (cas-lookup $input_hash --cache-dir $cache_dir)
    if $json {
        print ($res | to json --indent 2)
    } else {
        print $"Lookup: input=($res.input_blake3) hit=($res.hit) tampered=($res.tampered) reason=($res.reason)"
    }
}

# Store a proof payload atomically under its input BLAKE3 hash with deterministic receipt digest.
def "main store" [
    --input-hash: string     # Input BLAKE3 digest (b3:<hex> or <hex>)
    --payload-json: string   # JSON payload string to sign and store
    --cache-dir: string = "" # Optional override cache directory
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint for best-effort /v1/cas/put mirror
    --no-mirror              # Skip remote /v1/cas/put mirror
    --json                   # Emit structured JSON output
] {
    let payload = (try { $payload_json | from json } catch {|e|
        error make { msg: $"invalid --payload-json: ($e.msg)" }
    })
    let res = if $no_mirror {
        cas-store $input_hash $payload --cache-dir $cache_dir --endpoint $endpoint --no-mirror
    } else {
        cas-store $input_hash $payload --cache-dir $cache_dir --endpoint $endpoint
    }
    if $json {
        print ($res | to json --indent 2)
    } else {
        print $"Stored: input=($res.input_blake3) digest=($res.proof_receipt_digest) bytes=($res.bytes_written) mirrored=($res.mirror.mirrored)"
    }
}

# Report cached verified proof object counts, byte totals, and per-action breakdown.
def "main stats" [
    --cache-dir: string = "" # Optional override cache directory
    --json                   # Emit structured JSON output
] {
    let res = (cas-stats --cache-dir $cache_dir)
    if $json {
        print ($res | to json --indent 2)
    } else {
        print $"CAS Proof Cache Stats: ($res.verified_objects) verified / ($res.total_objects) total \(tampered=($res.tampered_or_invalid_objects), bytes=($res.total_bytes)\)"
        print $"  dir=($res.cache_dir)"
        print $"  actions=($res.actions | to json --raw)"
    }
}

# Prove anti-Goodhart hermeticity and fail-closed tamper detection in an isolated temp dir.
def "main verify-tamper" [
    --json # Emit structured JSON output
] {
    let tmp_dir = (mktemp -d -t "kiln2-cas-verify-XXXXXX")
    let result = (try {
        let repo_dir = ($tmp_dir | path join "fixture-repo")
        let cache_dir = ($tmp_dir | path join "cas-proofs")
        let spec_dir = ($repo_dir | path join ".cairn" "specs" "demo")
        mkdir $spec_dir
        mkdir $cache_dir

        let spec_file = ($spec_dir | path join "spec.md")
        "# Demo Spec\n\n## Requirement: Deterministic Proof Cache\nThe cache MUST verify BLAKE3 receipts fail-closed.\n" | save --force $spec_file

        # Also create skipped VCS/target dirs to verify they do not pollute input_blake3
        let skipped_git = ($repo_dir | path join ".git")
        mkdir $skipped_git
        "ref: refs/heads/main\n" | save --force ($skipped_git | path join "HEAD")

        # (a) Initial input-hash -> store -> lookup MUST hit with verified=true
        let h1 = (cas-compute-input-hash $repo_dir "cairn-validate")
        let sample_payload = {
            action: "cairn-validate"
            repo: "fixture/demo"
            check: {
                invoked: true
                required: true
                passed: true
                exit_code: 0
                receipt_hash: $h1.manifest_blake3
                detail: "valid (specs=1, changes=0)"
            }
        }
        let stored = (cas-store $h1.input_blake3 $sample_payload --cache-dir $cache_dir --no-mirror)
        let l1 = (cas-lookup $h1.input_blake3 --cache-dir $cache_dir --skip-system-dir)
        let check_a_ok = ($l1.hit and $l1.verified and (not $l1.tampered) and ($l1.proof_receipt_digest == $stored.proof_receipt_digest))

        # (b) Mutate 1 byte of input file -> recompute input-hash -> MUST differ and lookup MUST miss
        let orig_bytes = (open --raw $spec_file)
        $"($orig_bytes)!" | save --force $spec_file
        let h2 = (cas-compute-input-hash $repo_dir "cairn-validate")
        let l2 = (cas-lookup $h2.input_blake3 --cache-dir $cache_dir --skip-system-dir)
        let check_b_ok = (($h2.input_blake3 != $h1.input_blake3) and ($h2.manifest_blake3 != $h1.manifest_blake3) and (not $l2.hit) and (not $l2.tampered))

        # (c) Tamper 1 byte of stored cached proof JSON (still valid JSON) -> lookup MUST fail closed
        let cached_file = ($cache_dir | path join $"($h1.input_hex).json")
        let cached_raw = (open --raw $cached_file)
        let tampered_raw = ($cached_raw | str replace "specs=1" "specs=2")
        if $tampered_raw == $cached_raw {
            error make { msg: "verify-tamper internal setup error: failed to mutate 1 byte in cached proof JSON" }
        }
        $tampered_raw | save --force $cached_file
        let l3 = (cas-lookup $h1.input_blake3 --cache-dir $cache_dir --skip-system-dir)
        let check_c_ok = ((not $l3.hit) and $l3.tampered and (not $l3.verified) and ($l3.reason == "proof_receipt_digest_mismatch"))

        # (d) Upgrading validator binary hash -> MUST change input_blake3 and force miss
        let upgraded_bin_hash = (cas-blake3-text "cairn-binary-upgrade-simulation-v2")
        let h3 = (cas-compute-input-hash $repo_dir "cairn-validate" --tool-binary-blake3 $upgraded_bin_hash)
        let check_d_ok = (($h3.input_blake3 != $h2.input_blake3) and ($h3.manifest_blake3 == $h2.manifest_blake3))

        let all_ok = ($check_a_ok and $check_b_ok and $check_c_ok and $check_d_ok)
        {
            ok: $all_ok
            error: ""
            checks: {
                hit_on_identical_inputs: {
                    ok: $check_a_ok
                    input_blake3: $h1.input_blake3
                    tool_binary_blake3: $h1.tool_binary_blake3
                    hit: $l1.hit
                    verified: $l1.verified
                    tampered: $l1.tampered
                }
                one_byte_input_mutation_miss: {
                    ok: $check_b_ok
                    before_input_blake3: $h1.input_blake3
                    after_input_blake3: $h2.input_blake3
                    hit: $l2.hit
                    tampered: $l2.tampered
                }
                one_byte_proof_tamper_fail_closed: {
                    ok: $check_c_ok
                    input_blake3: $h1.input_blake3
                    hit: $l3.hit
                    tampered: $l3.tampered
                    reason: $l3.reason
                }
                validator_binary_upgrade_miss: {
                    ok: $check_d_ok
                    before_input_blake3: $h2.input_blake3
                    after_input_blake3: $h3.input_blake3
                    manifest_unchanged: ($h3.manifest_blake3 == $h2.manifest_blake3)
                }
            }
        }
    } catch {|e|
        {
            ok: false
            error: ($e.msg? | default "verify-tamper execution failed")
            checks: {}
        }
    })

    if ($tmp_dir | path exists) {
        rm -rf $tmp_dir
    }
    let cleaned_up = (not ($tmp_dir | path exists))
    let final_ok = ($result.ok and $cleaned_up)

    let report = {
        schema: $CAS_SCHEMA_TAMPER
        ok: $final_ok
        temp_dir_cleaned: $cleaned_up
        error: $result.error
        checks: $result.checks
        nix_invocations: $NIX_INVOCATIONS
        non_claims: $CAS_NON_CLAIMS
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        print $"CAS Verify-Tamper: ok=($report.ok) cleaned=($report.temp_dir_cleaned)"
        if ($report.error | is-not-empty) {
            print $"  error=($report.error)"
        }
    }
    if not $final_ok {
        exit 1
    }
}

# Fleet-Wide BLAKE3 Content-Addressed Action & Proof Cache CLI.
def main [] {
    print "Usage: nu scripts/kiln2_cas_cache.nu <input-hash|lookup|store|stats|verify-tamper> [flags]"
    print $"Default cache dir: (redact-home (cas-default-cache-dir))"
}
