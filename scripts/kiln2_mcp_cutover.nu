#!/usr/bin/env nu
# Pure-Nushell Safe, Reversible MCP & Claim-Hook Cutover CLI for OnixResearch/kiln2.
#
# Prepares, verifies, stages, and rolls back cutover from legacy `kiln-fleet` MCP/hooks
# to Mantle-native `kiln2` without stopping legacy `kiln-fleet.service` or clobbering
# live agent MCP configs.
#
# Zero `.py`/`.sh`, zero POSIX/bash shell glue, zero `nix` invocations, zero hardcoded
# host home paths, zero placeholder hex digests.
#
# Usage:
#   nu scripts/kiln2_mcp_cutover.nu status [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_mcp_cutover.nu plan [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_mcp_cutover.nu apply [--dry-run] [--out-dir <path>] [--endpoint http://127.0.0.1:8096] [--json]
#   nu scripts/kiln2_mcp_cutover.nu rollback [--out-dir <path>] [--json]
#   nu scripts/kiln2_mcp_cutover.nu verify [--endpoint http://127.0.0.1:8096] [--json]

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const STORE_PREFIX = "/mantle/store"
const LEGACY_SERVICE = "kiln-fleet.service"
const KILN2_SERVICE = "kiln2.service"
const CLAIM_HOOK_REL = "scripts/kiln2_claim_hook.nu"
const STAGED_FILENAMES = ["mcp-server-kiln2.json", "claim-hook-env.nu", "rollback-manifest.json"]
const NIX_INVOCATIONS = 0

def trim-slash [url: string]: nothing -> string {
    $url | str trim | str trim --right --char '/'
}

def default-out-dir []: nothing -> string {
    $env.HOME | path join ".local" "state" "kiln2" "cutover"
}

def resolve-out-dir [out_dir?: string]: nothing -> string {
    let raw = ($out_dir | default "" | str trim)
    if ($raw | is-empty) {
        default-out-dir
    } else {
        $raw
    }
}

def display-path [p: string]: nothing -> string {
    let home = ($env.HOME? | default "")
    if ($home | is-not-empty) and ($p | str starts-with $home) {
        $"~($p | str substring ($home | str length)..)"
    } else {
        $p
    }
}

def blake3-text [text: string]: nothing -> string {
    let hex = ($text | ^b3sum --no-names | str trim)
    if not ($hex =~ '^[0-9a-f]{64}$') {
        error make { msg: $"invalid BLAKE3 digest from b3sum: ($hex)" }
    }
    $"b3:($hex)"
}

def blake3-file [path: string]: nothing -> string {
    if not ($path | path exists) {
        return ""
    }
    let res = (^b3sum --no-names $path | complete)
    if $res.exit_code == 0 {
        let hex = ($res.stdout | str trim)
        if ($hex =~ '^[0-9a-f]{64}$') { $"b3:($hex)" } else { "" }
    } else {
        ""
    }
}

def resolve-claim-hook-path []: nothing -> string {
    if ($CLAIM_HOOK_REL | path exists) {
        $CLAIM_HOOK_REL
    } else {
        let repo_root = ($env.FILE_PWD? | default (pwd) | path dirname)
        $repo_root | path join $CLAIM_HOOK_REL
    }
}

def inspect-systemd-unit [unit: string]: nothing -> record {
    let show = (^systemctl show -p ActiveState,SubState,NRestarts,FragmentPath,ExecStart $unit | complete)
    mut fields = {
        ActiveState: "unknown"
        SubState: "unknown"
        NRestarts: "-1"
        FragmentPath: ""
        ExecStart: ""
    }
    if $show.exit_code == 0 {
        for line in ($show.stdout | lines) {
            let parts = ($line | split row "=" -n 2)
            if ($parts | length) == 2 {
                $fields = ($fields | upsert ($parts | get 0) ($parts | get 1))
            }
        }
    }
    let nrestarts = (try { $fields.NRestarts | into int } catch { -1 })
    {
        unit: $unit
        active_state: $fields.ActiveState
        sub_state: $fields.SubState
        running: ($fields.ActiveState == "active")
        n_restarts: $nrestarts
        fragment_path: $fields.FragmentPath
        exec_start: $fields.ExecStart
    }
}

def detect-active-kiln2-binary []: nothing -> record {
    let svc = (inspect-systemd-unit $KILN2_SERVICE)
    let from_unit = if ($svc.exec_start | is-not-empty) {
        let m = ($svc.exec_start | parse --regex 'path=(?P<bin>/mantle/store/[^\s;]+/bin/kiln2)')
        if ($m | is-empty) { "" } else { $m | get 0.bin }
    } else {
        ""
    }

    let resolved = if ($from_unit | is-not-empty) and ($from_unit | path exists) {
        { path: $from_unit, source: "systemd:kiln2.service" }
    } else {
        let candidates = (
            try {
                ls ($"($STORE_PREFIX)/*-kiln2/bin/kiln2" | into glob)
                | sort-by modified --reverse
                | get name
            } catch {
                []
            }
        )
        if ($candidates | is-not-empty) {
            { path: ($candidates | get 0), source: "mantle-store-scan" }
        } else {
            { path: "", source: "not-found" }
        }
    }

    let exists = (($resolved.path | is-not-empty) and ($resolved.path | path exists))
    let under_mantle = ($resolved.path | str starts-with $"($STORE_PREFIX)/")
    let digest = if $exists { blake3-file $resolved.path } else { "" }

    {
        path: $resolved.path
        source: $resolved.source
        exists: $exists
        under_mantle_store: $under_mantle
        blake3: $digest
        service_active: $svc.running
        service_fragment_path: $svc.fragment_path
    }
}

def http-get-json [url: string]: nothing -> record {
    try {
        let resp = (http get --full --allow-errors --max-time 10sec --redirect-mode error $url)
        let body_type = ($resp.body | describe)
        let parsed = if ($body_type | str starts-with "record") or ($body_type | str starts-with "table") or ($body_type | str starts-with "list") {
            $resp.body
        } else {
            let txt = ($resp.body | into string | str trim)
            try { $txt | from json } catch { { raw: $txt } }
        }
        {
            transport_ok: true
            http_status: $resp.status
            parsed: $parsed
            error: ""
        }
    } catch {|e|
        {
            transport_ok: false
            http_status: 0
            parsed: {}
            error: ($e.msg? | default "http get transport failure")
        }
    }
}

def build-cutover-plan [endpoint: string]: nothing -> record {
    let base = (trim-slash $endpoint)
    let bin = (detect-active-kiln2-binary)
    let hook_path = (resolve-claim-hook-path)
    let hook_exists = ($hook_path | path exists)

    let mcp_stanza = {
        mcpServers: {
            kiln2: {
                command: $bin.path
                args: ["mcp-serve", "--dev-domain"]
                env: {
                    KILN2_ENDPOINT: $base
                }
            }
        }
    }

    let claim_hook_table = [
        {
            operation: "claim"
            legacy_command: "kiln-fleet claim --scope \"<target> <unit>\" --purpose \"<reason>\" --lease-minutes 60"
            kiln2_command: $"nu ($CLAIM_HOOK_REL) claim --url ($base) --holder <session-id> --lease-minutes 60 --purpose \"<reason>\" \"<target> <unit>\""
            http_route: "POST /v1/claims/acquire"
        }
        {
            operation: "guard"
            legacy_command: "kiln-fleet guard <file>"
            kiln2_command: $"nu ($CLAIM_HOOK_REL) guard --url ($base) --holder <session-id> --target <org/repo> <path>"
            http_route: "GET /v1/claims"
        }
        {
            operation: "touched"
            legacy_command: "kiln-fleet touched --claim <ID> <path>"
            kiln2_command: $"nu ($CLAIM_HOOK_REL) touched --url ($base) --claim <ID> --fence <N> <path>"
            http_route: "POST /v1/claims/touch"
        }
        {
            operation: "renew"
            legacy_command: "kiln-fleet renew --claim <ID>"
            kiln2_command: $"nu ($CLAIM_HOOK_REL) renew --url ($base) --claim <ID> --extra-secs 1800 --fence <N>"
            http_route: "POST /v1/claims/renew"
        }
        {
            operation: "release"
            legacy_command: "kiln-fleet release --claim <ID> --fence <N>"
            kiln2_command: $"nu ($CLAIM_HOOK_REL) release --url ($base) --claim <ID> --fence <N>"
            http_route: "POST /v1/claims/release"
        }
    ]

    let rollback_steps = [
        $"1. Legacy ($LEGACY_SERVICE) remains running and untouched during staged cutover \(zero-downtime parallel operation\)"
        "2. Run `nu scripts/kiln2_mcp_cutover.nu rollback --json` to remove staged cutover bundle files from ~/.local/state/kiln2/cutover"
        "3. If an agent harness manually imported staged `mcp-server-kiln2.json`, revert its MCP entry back to legacy `kiln-fleet` and unset `KILN2_ENDPOINT`"
        $"4. Verify `systemctl is-active ($LEGACY_SERVICE)` reports `active` and existing claim hooks continue targeting legacy kiln-fleet"
    ]

    {
        schema: "kiln2.mcp-cutover-plan.v1"
        nix_invocations: $NIX_INVOCATIONS
        endpoint: $base
        kiln2_binary: $bin
        claim_hook: {
            relative_path: $CLAIM_HOOK_REL
            exists: $hook_exists
            blake3: (if $hook_exists { blake3-file $hook_path } else { "" })
        }
        mcp_server_stanza: $mcp_stanza
        claim_hook_commands: $claim_hook_table
        rollback_steps: $rollback_steps
        safety_invariants: {
            stops_legacy_kiln_fleet_service: false
            mutates_live_agent_mcp_config: false
            reversible_staging_only: true
        }
        non_claims: [
            "cutover plan renders the exact Mantle-store MCP stanza and claim-hook mappings without modifying live agent MCP configs or stopping legacy kiln-fleet.service"
        ]
    }
}

def render-claim-hook-env-nu [plan: record]: nothing -> string {
    let base = $plan.endpoint
    let bin_path = $plan.kiln2_binary.path
    [
        "# Staged kiln2 claim-hook environment shim generated by scripts/kiln2_mcp_cutover.nu."
        "# Source inside Nushell (`source <staged>/claim-hook-env.nu`) to point helpers at live kiln2."
        "# Zero hardcoded host home paths; legacy kiln-fleet.service remains untouched."
        ""
        "export-env {"
        $"    $env.KILN2_ENDPOINT = \"($base)\""
        $"    $env.KILN2_URL = \"($base)\""
        $"    $env.KILN2_BINARY = \"($bin_path)\""
        '    $env.KILN2_CLAIM_HOOK = ($env.HOME | path join "git" "OnixResearch" "kiln2" "scripts" "kiln2_claim_hook.nu")'
        "}"
        ""
        "export def kiln2-hook [...args: string] {"
        "    ^nu $env.KILN2_CLAIM_HOOK ...$args"
        "}"
    ] | str join "\n"
}

def build-staged-bundle [plan: record, out_dir: string]: nothing -> list<record> {
    let mcp_json = ($plan.mcp_server_stanza | to json --indent 2) + "\n"
    let hook_nu = (render-claim-hook-env-nu $plan) + "\n"

    let mcp_b3 = (blake3-text $mcp_json)
    let hook_b3 = (blake3-text $hook_nu)

    let rollback_doc = {
        schema: "kiln2.mcp-cutover-rollback.v1"
        generated_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        endpoint: $plan.endpoint
        kiln2_binary: $plan.kiln2_binary.path
        kiln2_binary_blake3: $plan.kiln2_binary.blake3
        out_dir_display: (display-path $out_dir)
        staged_files: [
            { filename: "mcp-server-kiln2.json", blake3: $mcp_b3 }
            { filename: "claim-hook-env.nu", blake3: $hook_b3 }
        ]
        legacy_service: $LEGACY_SERVICE
        legacy_service_stopped: false
        live_agent_mcp_mutated: false
        rollback_command: "nu scripts/kiln2_mcp_cutover.nu rollback --json"
        rollback_steps: $plan.rollback_steps
    }
    let rollback_json = ($rollback_doc | to json --indent 2) + "\n"
    let rollback_b3 = (blake3-text $rollback_json)

    [
        {
            filename: "mcp-server-kiln2.json"
            bytes: ($mcp_json | into binary | bytes length)
            blake3: $mcp_b3
            content: $mcp_json
        }
        {
            filename: "claim-hook-env.nu"
            bytes: ($hook_nu | into binary | bytes length)
            blake3: $hook_b3
            content: $hook_nu
        }
        {
            filename: "rollback-manifest.json"
            bytes: ($rollback_json | into binary | bytes length)
            blake3: $rollback_b3
            content: $rollback_json
        }
    ]
}

# Inspect live kiln2 health, active Mantle binary, claim hook, legacy kiln-fleet.service, and cutover readiness.
def "main status" [
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let _ = $json
    let base = (trim-slash $endpoint)
    let health = (http-get-json $"($base)/v1/health")
    let bin = (detect-active-kiln2-binary)
    let hook_path = (resolve-claim-hook-path)
    let hook_exists = ($hook_path | path exists)
    let legacy = (inspect-systemd-unit $LEGACY_SERVICE)

    let health_ok = ($health.transport_ok and ($health.http_status == 200) and (($health.parsed.status? | default "") == "ok"))
    let mode = ($health.parsed.mode? | default "")
    let ready = ($health_ok and $bin.exists and $bin.under_mantle_store and $hook_exists and ($mode == "live_read_write"))

    let report = {
        schema: "kiln2.mcp-cutover-status.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        endpoint: $base
        kiln2_health: {
            ok: $health_ok
            http_status: $health.http_status
            status: ($health.parsed.status? | default "")
            cluster: ($health.parsed.cluster? | default "")
            mode: $mode
            redb_durable: ($health.parsed.redb_durable? | default false)
            sequence: ($health.parsed.sequence? | default 0)
            commit_index: ($health.parsed.commit_index? | default 0)
            active_claim_count: ($health.parsed.active_claim_count? | default 0)
            state_digest: ($health.parsed.state_digest? | default "")
            error: $health.error
        }
        kiln2_binary: $bin
        claim_hook: {
            relative_path: $CLAIM_HOOK_REL
            exists: $hook_exists
            blake3: (if $hook_exists { blake3-file $hook_path } else { "" })
        }
        legacy_kiln_fleet: {
            unit: $legacy.unit
            active_state: $legacy.active_state
            sub_state: $legacy.sub_state
            running: $legacy.running
            fragment_path: $legacy.fragment_path
            mutated: false
        }
        ready_for_cutover: $ready
        non_claims: [
            "read-only cutover status probes live kiln2 health, Mantle binary presence, claim hook script, and legacy kiln-fleet.service state without mutating any service or live agent config"
        ]
    }
    print ($report | to json --indent 2)
    if not $ready {
        exit 1
    }
}

# Render exact kiln2 MCP server stanza, claim-hook command table, and zero-downtime rollback steps.
def "main plan" [
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let _ = $json
    let plan = (build-cutover-plan $endpoint)
    print ($plan | to json --indent 2)
}

# Stage reversible kiln2 MCP cutover bundle (never mutates live agent configs or legacy kiln-fleet.service).
def "main apply" [
    --dry-run                              # Preview staged files without writing to disk
    --out-dir: string                      # Staging directory (default ~/.local/state/kiln2/cutover)
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let _ = $json
    let target_dir = (resolve-out-dir $out_dir)
    let plan = (build-cutover-plan $endpoint)
    if not $plan.kiln2_binary.exists {
        error make { msg: "cannot stage cutover bundle: active /mantle/store kiln2 binary not found" }
    }
    let bundle = (build-staged-bundle $plan $target_dir)

    if $dry_run {
        let report = {
            schema: "kiln2.mcp-cutover-apply.v1"
            observed_at_secs: (date now | format date "%s" | into int)
            nix_invocations: $NIX_INVOCATIONS
            dry_run: true
            mutated: false
            out_dir_display: (display-path $target_dir)
            legacy_service_stopped: false
            live_agent_mcp_mutated: false
            staged_files: ($bundle | each {|f|
                {
                    filename: $f.filename
                    bytes: $f.bytes
                    blake3: $f.blake3
                    would_write: true
                }
            })
            non_claims: [
                "dry-run apply previews exact staged cutover files and digests without writing to disk, modifying live agent MCP configs, or stopping legacy kiln-fleet.service"
            ]
        }
        print ($report | to json --indent 2)
        return
    }

    mkdir $target_dir
    for f in $bundle {
        let dest = ($target_dir | path join $f.filename)
        $f.content | save --force $dest
    }

    let verified_files = ($bundle | each {|f|
        let dest = ($target_dir | path join $f.filename)
        let on_disk_b3 = (blake3-file $dest)
        {
            filename: $f.filename
            bytes: $f.bytes
            blake3: $on_disk_b3
            digest_matches: ($on_disk_b3 == $f.blake3)
            written: ($dest | path exists)
        }
    })
    let legacy = (inspect-systemd-unit $LEGACY_SERVICE)

    let report = {
        schema: "kiln2.mcp-cutover-apply.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        dry_run: false
        mutated: true
        ok: ($verified_files | all {|f| $f.written and $f.digest_matches })
        out_dir_display: (display-path $target_dir)
        legacy_service_stopped: false
        legacy_kiln_fleet_active: $legacy.running
        live_agent_mcp_mutated: false
        staged_files: $verified_files
        non_claims: [
            "staged cutover bundle writes only to the staging directory; operator or harness activation is explicit, and legacy kiln-fleet.service plus live agent MCP configs remain untouched"
        ]
    }
    print ($report | to json --indent 2)
    if not $report.ok {
        exit 1
    }
}

# Remove staged cutover bundle cleanly and confirm legacy kiln-fleet.service remains intact.
def "main rollback" [
    --out-dir: string # Staging directory (default ~/.local/state/kiln2/cutover)
    --json            # Emit structured JSON output
] {
    let _ = $json
    let target_dir = (resolve-out-dir $out_dir)
    mut removed = []

    for name in $STAGED_FILENAMES {
        let p = ($target_dir | path join $name)
        if ($p | path exists) {
            rm $p
            $removed = ($removed | append $name)
        }
    }

    mut dir_removed = false
    if ($target_dir | path exists) {
        let remaining = (try { ls -a $target_dir } catch { [] })
        if ($remaining | is-empty) {
            rm $target_dir
            $dir_removed = true
        }
    }

    let legacy = (inspect-systemd-unit $LEGACY_SERVICE)
    let report = {
        schema: "kiln2.mcp-cutover-rollback-receipt.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        ok: true
        out_dir_display: (display-path $target_dir)
        removed_files: $removed
        out_dir_removed: $dir_removed
        legacy_kiln_fleet: {
            unit: $legacy.unit
            active_state: $legacy.active_state
            sub_state: $legacy.sub_state
            intact: $legacy.running
        }
        non_claims: [
            "rollback removes staged cutover bundle files and confirms legacy kiln-fleet.service state without modifying external agent configuration files"
        ]
    }
    print ($report | to json --indent 2)
}

# Spawn kiln2 mcp-serve --dev-domain with live JSON-RPC initialize + tools/list and verify read-only claim hook.
def "main verify" [
    --endpoint: string = $DEFAULT_ENDPOINT # Live kiln2 HTTP endpoint
    --json                                 # Emit structured JSON output
] {
    let _ = $json
    let base = (trim-slash $endpoint)
    let bin = (detect-active-kiln2-binary)
    let hook_path = (resolve-claim-hook-path)
    mut violations = []

    if (not $bin.exists) or (not $bin.under_mantle_store) {
        $violations = ($violations | append $"KILN2_BINARY_UNAVAILABLE: path=($bin.path)")
    }
    if not ($hook_path | path exists) {
        $violations = ($violations | append $"CLAIM_HOOK_MISSING: ($CLAIM_HOOK_REL)")
    }

    # Capture active claim count before read-only hook verification so we prove zero leaked claims.
    let pre_health = (http-get-json $"($base)/v1/health")
    let pre_claims = ($pre_health.parsed.active_claim_count? | default (-1))

    # 1. Live JSON-RPC 2.0 stdio handshake against `kiln2 mcp-serve --dev-domain`
    mut init_ok = false
    mut protocol_version = ""
    mut server_name = ""
    mut server_version = ""
    mut tools_ok = false
    mut discovered_tools = []
    mut mcp_exit_code = -1
    mut mcp_stderr = ""

    if $bin.exists {
        let frames = ([
            ({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} } | to json --raw)
            ({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} } | to json --raw)
        ] | str join "\n") + "\n"
        let mcp_res = ($frames | ^$bin.path mcp-serve --dev-domain | complete)
        $mcp_exit_code = $mcp_res.exit_code
        $mcp_stderr = ($mcp_res.stderr | str trim)

        if $mcp_exit_code != 0 {
            $violations = ($violations | append $"MCP_SERVE_EXIT_NONZERO: code=($mcp_exit_code) err=($mcp_stderr)")
        } else {
            let rpc_msgs = (
                $mcp_res.stdout
                | lines
                | each {|line| try { $line | from json } catch { null } }
                | where {|m| ($m != null) and (($m.jsonrpc? | default "") == "2.0") }
            )
            let init_msg = ($rpc_msgs | where {|m| ($m.id? | default 0) == 1 } | get -o 0)
            let list_msg = ($rpc_msgs | where {|m| ($m.id? | default 0) == 2 } | get -o 0)

            if $init_msg != null and ($init_msg.result? != null) {
                $protocol_version = ($init_msg.result.protocolVersion? | default "")
                $server_name = ($init_msg.result.serverInfo?.name? | default "")
                $server_version = ($init_msg.result.serverInfo?.version? | default "")
                $init_ok = (($protocol_version | is-not-empty) and ($server_name == "kiln2"))
            }
            if not $init_ok {
                $violations = ($violations | append "MCP_INITIALIZE_FAILED")
            }

            if $list_msg != null and ($list_msg.result?.tools? != null) {
                $discovered_tools = ($list_msg.result.tools | get name)
                let required_tools = [
                    "kiln2_status"
                    "kiln2_claims"
                    "kiln2_claim_acquire"
                    "kiln2_claim_touch"
                    "kiln2_claim_renew"
                    "kiln2_claim_release"
                    "kiln2_claim_widen"
                    "kiln2_claim_narrow"
                ]
                let missing_tools = ($required_tools | where {|t| not ($t in $discovered_tools) })
                $tools_ok = ($missing_tools | is-empty)
                if not $tools_ok {
                    $violations = ($violations | append $"MCP_REQUIRED_TOOLS_MISSING: ($missing_tools | str join ',')")
                }
            } else {
                $violations = ($violations | append "MCP_TOOLS_LIST_FAILED")
            }
        }
    }

    # 2. Read-only check of scripts/kiln2_claim_hook.nu against live endpoint
    mut hook_ok = false
    mut hook_health_status = ""
    mut hook_active_claims = -1
    mut hook_error = ""

    if ($hook_path | path exists) {
        let hook_res = (^nu $hook_path status --url $base | complete)
        if $hook_res.exit_code != 0 {
            $hook_error = ($hook_res.stderr | str trim)
            $violations = ($violations | append $"CLAIM_HOOK_STATUS_FAILED: code=($hook_res.exit_code) err=($hook_error)")
        } else {
            let parsed = (try { $hook_res.stdout | from json } catch { {} })
            $hook_health_status = ($parsed.health?.status? | default "")
            $hook_active_claims = ($parsed.claims?.claims? | default [] | length)
            $hook_ok = ($hook_health_status == "ok")
            if not $hook_ok {
                $violations = ($violations | append $"CLAIM_HOOK_HEALTH_NOT_OK: status=($hook_health_status)")
            }
        }
    }

    let post_health = (http-get-json $"($base)/v1/health")
    let post_claims = ($post_health.parsed.active_claim_count? | default (-1))
    let leaked_claims = if ($pre_claims >= 0) and ($post_claims >= 0) {
        $post_claims - $pre_claims
    } else {
        0
    }
    if $leaked_claims != 0 {
        $violations = ($violations | append $"CLAIMS_LEAKED_DURING_VERIFY: delta=($leaked_claims)")
    }

    let report = {
        schema: "kiln2.mcp-cutover-verify.v1"
        observed_at_secs: (date now | format date "%s" | into int)
        nix_invocations: $NIX_INVOCATIONS
        ok: ($violations | is-empty)
        endpoint: $base
        kiln2_binary: $bin
        mcp_stdio_probe: {
            exit_code: $mcp_exit_code
            initialize_ok: $init_ok
            protocol_version: $protocol_version
            server_name: $server_name
            server_version: $server_version
            tools_list_ok: $tools_ok
            tool_count: ($discovered_tools | length)
            has_kiln2_claim_acquire: ("kiln2_claim_acquire" in $discovered_tools)
            has_kiln2_status: ("kiln2_status" in $discovered_tools)
            has_kiln2_health: ("kiln2_health" in $discovered_tools)
            discovered_tools: $discovered_tools
        }
        claim_hook_probe: {
            relative_path: $CLAIM_HOOK_REL
            ok: $hook_ok
            health_status: $hook_health_status
            observed_active_claims: $hook_active_claims
            pre_active_claims: $pre_claims
            post_active_claims: $post_claims
            leaked_claims: $leaked_claims
            error: $hook_error
        }
        violations: $violations
        non_claims: [
            "cutover verification exercises live kiln2 mcp-serve JSON-RPC initialize + tools/list and read-only claim hook health/status with zero leaked claims; it does not mutate live agent MCP configs or stop legacy kiln-fleet.service"
        ]
    }
    print ($report | to json --indent 2)
    if not $report.ok {
        exit 1
    }
}

# Safe, reversible kiln2 MCP and claim-hook cutover CLI (status, plan, apply, rollback, verify).
def main [] {
    print "Usage: nu scripts/kiln2_mcp_cutover.nu <status|plan|apply|rollback|verify> [flags]"
    print $"Default endpoint: ($DEFAULT_ENDPOINT)"
}
