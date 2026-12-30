#!/usr/bin/env nu
# Pure-Nushell F5 Epistemic WASM Cockpit Bundle & Live Same-Origin Verification CLI
# for OnixResearch/kiln2.
#
# Zero `.py`/`.sh`, zero Nix/POSIX shell glue, zero hardcoded operator paths.
#
# Usage:
#   nu scripts/cockpit_web_verify.nu verify [--endpoint http://127.0.0.1:8096] [--web-dir /mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web] [--json]
#   nu scripts/cockpit_web_verify.nu bundle-info [--web-dir /mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web] [--remote-host root@100.108.13.4] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_WEB_DIR = "/mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web"
const REQUIRED_ASSETS = ["index.html", "kiln_cockpit_gui.js", "kiln_cockpit_gui_bg.wasm"]
const WASM_MAGIC = 0x[00 61 73 6d]
const STORE_PREFIX = "/mantle/store"
const STORE_SUFFIX = "kiln-cockpit-web"

def blake3-file [path: string]: nothing -> string {
    let res = (^b3sum --no-names $path | complete)
    if $res.exit_code != 0 {
        error make { msg: $"b3sum failed on ($path): ($res.stderr | str trim)" }
    }
    let hex = ($res.stdout | str trim)
    if (($hex | str length) != 64) {
        error make { msg: $"unexpected BLAKE3 digest length for ($path): ($hex)" }
    }
    $hex
}

def blake3-bytes [data: binary]: nothing -> string {
    let res = ($data | ^b3sum --no-names | complete)
    if $res.exit_code != 0 {
        error make { msg: $"b3sum failed on binary input: ($res.stderr | str trim)" }
    }
    let hex = ($res.stdout | str trim)
    if (($hex | str length) != 64) {
        error make { msg: $"unexpected BLAKE3 digest length for binary input: ($hex)" }
    }
    $hex
}

def blake3-text [text: string]: nothing -> string {
    let res = ($text | ^b3sum --no-names | complete)
    if $res.exit_code != 0 {
        error make { msg: $"b3sum failed on text input: ($res.stderr | str trim)" }
    }
    let hex = ($res.stdout | str trim)
    if (($hex | str length) != 64) {
        error make { msg: $"unexpected BLAKE3 digest length for text input: ($hex)" }
    }
    $hex
}

def header-value [headers: list<record>, target: string]: nothing -> string {
    let needle = ($target | str lowercase)
    $headers
    | where {|h| (($h.name? | default "" | str lowercase) == $needle) }
    | get -o 0.value
    | default ""
}

def inspect-bundle [web_dir: string]: nothing -> record {
    let exists = ($web_dir | path exists)
    let is_dir = if $exists { (($web_dir | path type) == "dir") } else { false }
    if (not $exists) or (not $is_dir) {
        return {
            ok: false
            web_dir: $web_dir
            resolved_web_dir: $web_dir
            exists: $exists
            is_dir: $is_dir
            expected_store_path: ""
            store_path_hash_matches: false
            bundle_digest: ""
            file_count: 0
            total_bytes: 0
            wasm_magic_ok: false
            index_references_ok: false
            missing_required: $REQUIRED_ASSETS
            files: []
            error: $"web bundle directory does not exist: ($web_dir)"
        }
    }

    let resolved = ($web_dir | path expand)
    let entries = (
        ls --full-paths $resolved
        | where type == "file"
        | each {|row|
            let fname = ($row.name | path basename)
            let digest = (blake3-file $row.name)
            let size_bytes = ($row.size | into int)
            let is_wasm = ($fname | str ends-with ".wasm")
            let magic_ok = if $is_wasm {
                let raw = (open --raw $row.name | into binary)
                (($raw | bytes length) >= 4) and (($raw | bytes at 0..<4) == $WASM_MAGIC)
            } else {
                null
            }
            {
                name: $fname
                path: $row.name
                size_bytes: $size_bytes
                blake3: $"b3:($digest)"
                blake3_hex: $digest
                wasm_magic_ok: $magic_ok
            }
        }
        | sort-by name
    )

    let present_names = ($entries | get name)
    let missing = ($REQUIRED_ASSETS | where {|req| not ($req in $present_names) })

    let manifest_lines = (
        $entries
        | each {|f| $"($f.blake3_hex)  ($f.name)" }
        | str join "\n"
    )
    let bundle_hex = if ($entries | is-empty) { "" } else { blake3-text $"($manifest_lines)\n" }
    let b3_32 = if ($bundle_hex | is-empty) { "" } else { $bundle_hex | str substring 0..<32 }
    let expected_store_path = if ($b3_32 | is-empty) { "" } else { $"($STORE_PREFIX)/($b3_32)-($STORE_SUFFIX)" }
    let store_path_hash_matches = (not ($expected_store_path | is-empty)) and (($resolved | path basename) == $"($b3_32)-($STORE_SUFFIX)")

    let wasm_entry = ($entries | where name == "kiln_cockpit_gui_bg.wasm" | get -o 0)
    let wasm_magic_ok = if ($wasm_entry == null) {
        false
    } else {
        ($wasm_entry.wasm_magic_ok == true) and ($wasm_entry.size_bytes > 0)
    }

    let index_path = ($resolved | path join "index.html")
    let index_references_ok = if ($index_path | path exists) {
        let html = (open --raw $index_path | into string)
        ($html | str contains "kiln_cockpit_gui.js") and ($html | str contains "kiln_cockpit_gui_bg.wasm")
    } else {
        false
    }

    let total_bytes = if ($entries | is-empty) { 0 } else { $entries | get size_bytes | math sum }
    let all_non_empty = ($entries | all {|f| $f.size_bytes > 0 })
    let ok = ($missing | is-empty) and $all_non_empty and $wasm_magic_ok and $index_references_ok and $store_path_hash_matches

    {
        ok: $ok
        web_dir: $web_dir
        resolved_web_dir: $resolved
        exists: true
        is_dir: true
        expected_store_path: $expected_store_path
        store_path_hash_matches: $store_path_hash_matches
        bundle_digest: (if ($bundle_hex | is-empty) { "" } else { $"b3:($bundle_hex)" })
        file_count: ($entries | length)
        total_bytes: $total_bytes
        wasm_magic_ok: $wasm_magic_ok
        index_references_ok: $index_references_ok
        missing_required: $missing
        files: ($entries | each {|f| $f | reject blake3_hex })
        error: null
    }
}

def check-remote-parity [remote_host: string, resolved_dir: string, local_files: list<record>]: nothing -> record {
    let file_args = ($local_files | each {|f| $"($resolved_dir)/($f.name)" })
    let res = (^ssh -o BatchMode=yes -o ConnectTimeout=10 $remote_host b3sum ...$file_args | complete)
    if $res.exit_code != 0 {
        return {
            checked: true
            remote_host: $remote_host
            ok: false
            mismatches: []
            error: ($res.stderr | str trim)
        }
    }
    let remote_map = (
        $res.stdout
        | lines
        | where {|l| not ($l | str trim | is-empty) }
        | each {|l|
            let parts = ($l | str trim | split row -r '\s+' -n 2)
            let hex = ($parts | get -o 0 | default "")
            let path = ($parts | get -o 1 | default "")
            { name: ($path | path basename), blake3: $"b3:($hex)" }
        }
    )
    let mismatches = (
        $local_files
        | each {|lf|
            let rf = ($remote_map | where name == $lf.name | get -o 0)
            let remote_b3 = if ($rf == null) { "" } else { $rf.blake3 }
            if $remote_b3 != $lf.blake3 {
                { name: $lf.name, local: $lf.blake3, remote: $remote_b3 }
            } else {
                null
            }
        }
        | where {|x| $x != null }
    )
    {
        checked: true
        remote_host: $remote_host
        ok: (($mismatches | is-empty) and (($remote_map | length) == ($local_files | length)))
        file_count: ($remote_map | length)
        mismatches: $mismatches
        error: null
    }
}

def http-get-raw [url: string, timeout: duration]: nothing -> record {
    try {
        let resp = (http get --raw --full --allow-errors --max-time $timeout --redirect-mode error $url)
        let status = ($resp.status | into int)
        let ct = (header-value ($resp.headers.response? | default []) "content-type")
        {
            ok: true
            status: $status
            content_type: $ct
            body: $resp.body
            error: null
        }
    } catch {|err|
        {
            ok: false
            status: 0
            content_type: ""
            body: 0x[]
            error: ($err.msg? | default "http get transport failure")
        }
    }
}

def probe-path-traversal [base_url: string]: nothing -> record {
    let url = $"($base_url)/../etc/passwd"
    let res = (^curl -sS --path-as-is --max-time 5 -w "\n%{http_code}" $url | complete)
    if $res.exit_code != 0 {
        return {
            ok: false
            url: $url
            status: 0
            rejected: false
            leaked_passwd: false
            error: ($res.stderr | str trim)
        }
    }
    let out_lines = ($res.stdout | lines)
    let status_str = ($out_lines | last | default "0" | str trim)
    let status = (try { $status_str | into int } catch { 0 })
    let body = if (($out_lines | length) > 1) {
        $out_lines | slice 0..<((($out_lines | length) - 1)) | str join "\n"
    } else {
        ""
    }
    let rejected = ($status == 400) or ($status == 404)
    let leaked_passwd = ($body | str contains "root:")
    {
        ok: ($rejected and (not $leaked_passwd))
        url: $url
        status: $status
        rejected: $rejected
        leaked_passwd: $leaked_passwd
        error: null
    }
}

def body-as-binary [body: any]: nothing -> binary {
    let kind = ($body | describe)
    if $kind == "binary" {
        $body
    } else {
        $body | into string | encode utf8
    }
}

def body-as-string [body: any]: nothing -> string {
    let kind = ($body | describe)
    if $kind == "binary" {
        $body | decode utf-8
    } else {
        $body | into string
    }
}

# Inspect adopted /mantle/store/<b3_32>-kiln-cockpit-web bundle on disk (and optional remote parity).
def "main bundle-info" [
    --web-dir: string = "/mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web"
    --remote-host: string = ""
    --json
] {
    let info = (inspect-bundle $web_dir)
    let remote = if ($remote_host | str trim | is-empty) {
        { checked: false, remote_host: null, ok: null, mismatches: [], error: null }
    } else if $info.ok {
        check-remote-parity ($remote_host | str trim) $info.resolved_web_dir $info.files
    } else {
        { checked: false, remote_host: ($remote_host | str trim), ok: false, mismatches: [], error: "skipped because local bundle check failed" }
    }

    let overall_ok = $info.ok and ((not $remote.checked) or ($remote.ok == true))
    let report = {
        schema: "kiln2.cockpit-web-bundle-info.v1"
        ok: $overall_ok
        web_dir: $info.web_dir
        resolved_web_dir: $info.resolved_web_dir
        expected_store_path: $info.expected_store_path
        store_path_hash_matches: $info.store_path_hash_matches
        bundle_digest: $info.bundle_digest
        file_count: $info.file_count
        total_bytes: $info.total_bytes
        wasm_magic_ok: $info.wasm_magic_ok
        index_references_ok: $info.index_references_ok
        missing_required: $info.missing_required
        files: $info.files
        remote_parity: $remote
        error: $info.error
        non_claims: [
            "on-disk bundle inspection verifies file existence, deterministic BLAKE3 digests, and WASM magic header only; it does not prove live HTTP serving or WebGL2 browser rendering"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        let status_label = if $overall_ok { "PASS" } else { "FAIL" }
        print $"[($status_label)] cockpit web bundle: ($report.resolved_web_dir)"
        print $"  bundle_digest: ($report.bundle_digest) \(hash_match=($report.store_path_hash_matches)\)"
        print $"  files: ($report.file_count) total_bytes=($report.total_bytes) wasm_magic_ok=($report.wasm_magic_ok) index_refs_ok=($report.index_references_ok)"
        for f in $report.files {
            print $"    - ($f.name): ($f.size_bytes) bytes ($f.blake3)"
        }
        if $remote.checked {
            print $"  remote_parity \(($remote.remote_host)\): ok=($remote.ok) mismatches=($remote.mismatches | length)"
        }
    }

    if not $overall_ok {
        exit 1
    }
}

# Verify live served WASM cockpit assets, path-traversal denial, and same-origin /v1/cockpit/{factory,events}.
def "main verify" [
    --endpoint: string = "http://127.0.0.1:8096"
    --web-dir: string = "/mantle/store/85191b418738537ecf9b21d025539110-kiln-cockpit-web"
    --json
] {
    let base = ($endpoint | str trim | str trim --right --char '/')
    let local_bundle = (inspect-bundle $web_dir)
    let expected_by_name = (
        $local_bundle.files
        | reduce --fold {} {|f, acc| $acc | upsert $f.name $f.blake3 }
    )

    # 1. GET / -> 200 text/html containing kiln_cockpit_gui
    let root_resp = (http-get-raw $"($base)/" 10sec)
    let root_text = if $root_resp.ok { body-as-string $root_resp.body } else { "" }
    let root_b3 = if $root_resp.ok { $"b3:(blake3-bytes (body-as-binary $root_resp.body))" } else { "" }
    let expected_index_b3 = ($expected_by_name | get -o "index.html" | default "")
    let root_digest_match = if ($expected_index_b3 | is-empty) { null } else { $root_b3 == $expected_index_b3 }
    let root_check = {
        ok: (
            $root_resp.ok
            and ($root_resp.status == 200)
            and (($root_resp.content_type | str lowercase) | str contains "text/html")
            and ($root_text | str contains "kiln_cockpit_gui")
            and (($root_digest_match == null) or ($root_digest_match == true))
        )
        url: $"($base)/"
        status: $root_resp.status
        content_type: $root_resp.content_type
        contains_kiln_cockpit_gui: ($root_text | str contains "kiln_cockpit_gui")
        bytes: (if $root_resp.ok { body-as-binary $root_resp.body | bytes length } else { 0 })
        blake3: $root_b3
        matches_web_dir: $root_digest_match
        error: $root_resp.error
    }

    # 2. GET /kiln_cockpit_gui.js -> 200 application/javascript
    let js_resp = (http-get-raw $"($base)/kiln_cockpit_gui.js" 15sec)
    let js_bytes = if $js_resp.ok { body-as-binary $js_resp.body } else { 0x[] }
    let js_b3 = if ($js_bytes | bytes length) > 0 { $"b3:(blake3-bytes $js_bytes)" } else { "" }
    let expected_js_b3 = ($expected_by_name | get -o "kiln_cockpit_gui.js" | default "")
    let js_digest_match = if ($expected_js_b3 | is-empty) { null } else { $js_b3 == $expected_js_b3 }
    let js_check = {
        ok: (
            $js_resp.ok
            and ($js_resp.status == 200)
            and (($js_resp.content_type | str lowercase) | str contains "javascript")
            and (($js_bytes | bytes length) > 0)
            and (($js_digest_match == null) or ($js_digest_match == true))
        )
        url: $"($base)/kiln_cockpit_gui.js"
        status: $js_resp.status
        content_type: $js_resp.content_type
        bytes: ($js_bytes | bytes length)
        blake3: $js_b3
        matches_web_dir: $js_digest_match
        error: $js_resp.error
    }

    # 3. GET /kiln_cockpit_gui_bg.wasm -> 200 application/wasm + \x00asm magic
    let wasm_resp = (http-get-raw $"($base)/kiln_cockpit_gui_bg.wasm" 20sec)
    let wasm_bytes = if $wasm_resp.ok { body-as-binary $wasm_resp.body } else { 0x[] }
    let wasm_magic_ok = (($wasm_bytes | bytes length) >= 4) and (($wasm_bytes | bytes at 0..<4) == $WASM_MAGIC)
    let wasm_b3 = if ($wasm_bytes | bytes length) > 0 { $"b3:(blake3-bytes $wasm_bytes)" } else { "" }
    let expected_wasm_b3 = ($expected_by_name | get -o "kiln_cockpit_gui_bg.wasm" | default "")
    let wasm_digest_match = if ($expected_wasm_b3 | is-empty) { null } else { $wasm_b3 == $expected_wasm_b3 }
    let wasm_check = {
        ok: (
            $wasm_resp.ok
            and ($wasm_resp.status == 200)
            and (($wasm_resp.content_type | str lowercase) | str contains "application/wasm")
            and $wasm_magic_ok
            and (($wasm_digest_match == null) or ($wasm_digest_match == true))
        )
        url: $"($base)/kiln_cockpit_gui_bg.wasm"
        status: $wasm_resp.status
        content_type: $wasm_resp.content_type
        bytes: ($wasm_bytes | bytes length)
        wasm_magic_ok: $wasm_magic_ok
        blake3: $wasm_b3
        matches_web_dir: $wasm_digest_match
        error: $wasm_resp.error
    }

    # 4. Path-traversal rejection: GET /../etc/passwd -> 404 or 400
    let traversal_check = (probe-path-traversal $base)

    # 5. Same-origin live GET /v1/cockpit/factory
    let factory_resp = (http-get-raw $"($base)/v1/cockpit/factory" 10sec)
    let factory_text = if $factory_resp.ok { body-as-string $factory_resp.body } else { "" }
    let factory_parsed = (try { $factory_text | from json } catch { null })
    let factory_schema = if ($factory_parsed == null) { "" } else { $factory_parsed.schema? | default "" }
    let factory_digest = if ($factory_parsed == null) { "" } else { $factory_parsed.epistemic_frame_digest? | default "" }
    let factory_check = {
        ok: (
            $factory_resp.ok
            and ($factory_resp.status == 200)
            and (($factory_resp.content_type | str lowercase) | str contains "application/json")
            and ($factory_schema == "kiln2.epistemic-cockpit-frame.v1")
            and (not ($factory_digest | is-empty))
        )
        url: $"($base)/v1/cockpit/factory"
        status: $factory_resp.status
        content_type: $factory_resp.content_type
        schema: $factory_schema
        epistemic_frame_digest: $factory_digest
        error: $factory_resp.error
    }

    # 6. Same-origin live GET /v1/cockpit/events (text/event-stream)
    let events_resp = (http-get-raw $"($base)/v1/cockpit/events" 10sec)
    let events_text = if $events_resp.ok { body-as-string $events_resp.body } else { "" }
    let has_sse_event = ($events_text | str contains "event:") and ($events_text | str contains "data:")
    let events_check = {
        ok: (
            $events_resp.ok
            and ($events_resp.status == 200)
            and (($events_resp.content_type | str lowercase) | str contains "text/event-stream")
            and $has_sse_event
        )
        url: $"($base)/v1/cockpit/events"
        status: $events_resp.status
        content_type: $events_resp.content_type
        has_sse_frames: $has_sse_event
        bytes: ($events_text | encode utf8 | bytes length)
        error: $events_resp.error
    }

    let checks = {
        root_html: $root_check
        js_asset: $js_check
        wasm_asset: $wasm_check
        path_traversal_rejected: $traversal_check
        same_origin_factory: $factory_check
        same_origin_events: $events_check
    }

    let overall_ok = (
        $root_check.ok
        and $js_check.ok
        and $wasm_check.ok
        and $traversal_check.ok
        and $factory_check.ok
        and $events_check.ok
    )

    let report = {
        schema: "kiln2.cockpit-web-verify.v1"
        ok: $overall_ok
        endpoint: $base
        web_dir: $web_dir
        web_dir_bundle_digest: $local_bundle.bundle_digest
        checks: $checks
        non_claims: [
            "HTTP asset, WASM magic, traversal denial, and same-origin API checks do not execute headless browser WebGL2 canvas rendering or user interaction flows"
        ]
    }

    if $json {
        print ($report | to json --indent 2)
    } else {
        let label = if $overall_ok { "PASS" } else { "FAIL" }
        print $"[($label)] live cockpit web verify against ($base)"
        print $"  GET /                       : status=($root_check.status) ct=($root_check.content_type) ok=($root_check.ok)"
        print $"  GET /kiln_cockpit_gui.js    : status=($js_check.status) bytes=($js_check.bytes) ok=($js_check.ok)"
        print $"  GET /kiln_cockpit_gui_bg.wasm: status=($wasm_check.status) bytes=($wasm_check.bytes) magic=($wasm_check.wasm_magic_ok) ok=($wasm_check.ok)"
        print $"  GET /../etc/passwd          : status=($traversal_check.status) rejected=($traversal_check.rejected) ok=($traversal_check.ok)"
        print $"  GET /v1/cockpit/factory     : status=($factory_check.status) schema=($factory_check.schema) ok=($factory_check.ok)"
        print $"  GET /v1/cockpit/events      : status=($events_check.status) ct=($events_check.content_type) ok=($events_check.ok)"
    }

    if not $overall_ok {
        exit 1
    }
}

def main [] {
    print "Usage:"
    print $"  nu scripts/cockpit_web_verify.nu verify [--endpoint ($DEFAULT_ENDPOINT)] [--web-dir ($DEFAULT_WEB_DIR)] [--json]"
    print $"  nu scripts/cockpit_web_verify.nu bundle-info [--web-dir ($DEFAULT_WEB_DIR)] [--remote-host <user@host>] [--json]"
}
