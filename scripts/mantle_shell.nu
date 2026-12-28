#!/usr/bin/env nu
# Pure-Nushell Zero-Nix Mantle DevShell Launcher & Checker for OnixResearch/kiln2.
# Evaluates `mantle.devshell.ncl` in-process via `mantle eval` (zero `nix`/`nickel`
# subprocesses when `mantle` is present) and runs `mantle check` during `--check`.
#
# Usage:
#   nu scripts/mantle_shell.nu --check [--json]
#   nu scripts/mantle_shell.nu --print-env [--with-ca-wrapper] [--json]
#   nu scripts/mantle_shell.nu --exec [--with-ca-wrapper] <cmd...>

const NIX_INVOCATIONS = 0

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    [$cwd, $script_repo] | where {|d| $d | path join "mantle.devshell.ncl" | path exists } | get -o 0 | default $cwd
}

def local-priority-dirs []: nothing -> list<string> {
    let home = ($env.HOME? | default "")
    if ($home | is-empty) { [] } else { [".local/bin", ".elan/bin", ".cargo/bin"] | each {|sub| $home | path join $sub } }
}

def profile-dirs []: nothing -> list<string> {
    let user = ($env.USER? | default "")
    let user_prof = if ($user | is-empty) { [] } else { [$"/etc/profiles/per-user/($user)/bin"] }
    (local-priority-dirs) | append $user_prof | append "/run/current-system/sw/bin"
}

def find-in-dirs [bin: string, dirs: list<string>]: nothing -> string {
    $dirs | each {|d| $d | path join $bin } | where {|p| $p | path exists } | get -o 0 | default ""
}

def find-mantle []: nothing -> string {
    let hit = (find-in-dirs "mantle" (local-priority-dirs))
    if not ($hit | is-empty) { $hit } else { which mantle | get -o 0.path | default "" }
}

def load-spec [repo_root: string, mantle_bin: string]: nothing -> record {
    let spec_path = ($repo_root | path join "mantle.devshell.ncl")
    let out = if not ($mantle_bin | is-empty) {
        ^$mantle_bin eval $spec_path | complete
    } else {
        let nickel_bin = (which nickel | get -o 0.path | default "")
        if ($nickel_bin | is-empty) { error make { msg: $"neither mantle nor nickel found; cannot evaluate ($spec_path)" } }
        ^$nickel_bin export --format json $spec_path | complete
    }
    if $out.exit_code != 0 { error make { msg: $"failed to evaluate ($spec_path): ($out.stderr | str trim)" } }
    $out.stdout | from json
}

def scan-store-roots [bin: string, store_roots: list<string>, prefixes: list<string>, excludes: list<string>]: nothing -> string {
    for root in ($store_roots | where {|r| $r | path exists }) {
        let candidates = if $root == "/nix/store" and ("/nix/var/nix/db/db.sqlite" | path exists) {
            let clauses = ($prefixes | each {|p| let s = ($"-($p)" | str replace --all "'" "''"); $"instr\(path, '($s)'\) > 0" } | str join " OR ")
            try { open /nix/var/nix/db/db.sqlite | query db $"SELECT path FROM ValidPaths WHERE ($clauses)" | get path } catch { [] }
        } else {
            $prefixes | each {|p| try { glob --depth 1 ($root | path join $"*-($p)*") } catch { [] } } | flatten
        }
        let hit = (
            $candidates
            | where {|full|
                let name = ($full | path basename)
                let stem = if ($name | str length) > 33 and (($name | str substring 32..<33) == "-") { $name | str substring 33.. } else { $name }
                ($prefixes | any {|p| $stem | str starts-with $p }) and (not ($excludes | any {|ex| $name | str contains $ex }))
            }
            | sort --reverse | each {|full| $full | path join "bin" $bin } | where {|p| $p | path exists } | get -o 0 | default ""
        )
        if not ($hit | is-empty) { return $hit }
    }
    ""
}

def resolve-tool [name: string, tool: record, store_roots: list<string>]: nothing -> record {
    let bin = $tool.bin
    let env_key = (($name | str replace --all "-" "_" | str uppercase) + "_BIN")
    let env_hit = ($env | get -o $env_key | default "" | str trim)
    if (not ($env_hit | is-empty)) and ($env_hit | path exists) {
        return { name: $name, bin: $bin, found: true, path: ($env_hit | path expand), source: $"env:($env_key)" }
    }
    if ($tool.prefer_local_bin? | default false) {
        let hit = (find-in-dirs $bin (local-priority-dirs))
        if not ($hit | is-empty) { return { name: $name, bin: $bin, found: true, path: $hit, source: "local-priority" } }
    }
    let path_hit = (which $bin | get -o 0.path | default "")
    if (not ($path_hit | is-empty)) and ($path_hit | path exists) {
        return { name: $name, bin: $bin, found: true, path: $path_hit, source: "PATH" }
    }
    let prof_hit = (find-in-dirs $bin (profile-dirs))
    if not ($prof_hit | is-empty) { return { name: $name, bin: $bin, found: true, path: $prof_hit, source: "profile" } }
    let store_hit = (scan-store-roots $bin $store_roots $tool.store_name_prefixes $tool.exclude_patterns)
    if not ($store_hit | is-empty) { return { name: $name, bin: $bin, found: true, path: $store_hit, source: "store" } }
    { name: $name, bin: $bin, found: false, path: "", source: "missing" }
}

def run-mantle-check [repo_root: string, mantle_bin: string]: nothing -> record {
    if ($mantle_bin | is-empty) { return { ran: false, ok: true, valid: null, issue_count: 0, detail: "mantle absent" } }
    cd $repo_root
    let out = (^$mantle_bin check --json | complete)
    if $out.exit_code != 0 {
        let err = ($out.stderr | str trim)
        return { ran: true, ok: false, valid: false, issue_count: 1, detail: (if ($err | is-empty) { $out.stdout | str trim } else { $err }) }
    }
    let parsed = try { $out.stdout | from json } catch { { valid: true, issue_count: 0 } }
    let valid = ($parsed.valid? | default true)
    let issues = ($parsed.issue_count? | default 0)
    { ran: true, ok: $valid, valid: $valid, issue_count: $issues, detail: $"valid=($valid), issues=($issues)" }
}

def build-env-state [repo_root: string, mantle_bin: string, with_ca_wrapper: bool]: nothing -> record {
    let spec = (load-spec $repo_root $mantle_bin)
    let roots = $spec.store_roots
    let required = ($spec.required_tools | items {|k, t| resolve-tool $k $t $roots })
    let optional = ($spec.optional_tools | items {|k, t| resolve-tool $k $t $roots })
    let missing = ($required | where {|r| not $r.found } | get name)
    let local_dirs = (local-priority-dirs | where {|d| $d | path exists })
    let tool_dirs = ($required | append $optional | where {|r| $r.found } | each {|r| $r.path | path dirname } | uniq)
    let merged_path = ($local_dirs | append $tool_dirs | append ($env.PATH? | default []) | uniq)
    let wrapper = ($optional | where {|r| $r.name == "mantle-rustc-wrapper" } | get -o 0)
    let rustc_wrapper = if $with_ca_wrapper and ($wrapper != null) and $wrapper.found { $wrapper.path } else { $spec.env_policy.RUSTC_WRAPPER }
    {
        schema: "mantle.devshell-status.v2",
        repo: $spec.repo,
        nix_invocations: $NIX_INVOCATIONS,
        store_prefix: $spec.store_prefix,
        required: $required,
        optional: $optional,
        missing_required: $missing,
        ok: ($missing | is-empty),
        env: {
            PATH: $merged_path,
            MANTLE_STORE_PREFIX: $spec.env_policy.MANTLE_STORE_PREFIX,
            MANTLE_RUST_CACHE_CAS_URL: $spec.env_policy.MANTLE_RUST_CACHE_CAS_URL,
            CARGO_INCREMENTAL: $spec.env_policy.CARGO_INCREMENTAL,
            TMPDIR: $spec.env_policy.TMPDIR,
            RUSTC_WRAPPER: $rustc_wrapper,
        },
    }
}

def --wrapped main [--check, --print-env, --exec, --json, --with-ca-wrapper, ...cmd: string] {
    let repo_root = (resolve-repo-root)
    let mantle_bin = (find-mantle)
    let state = (build-env-state $repo_root $mantle_bin $with_ca_wrapper)

    if $check {
        let mc = (run-mantle-check $repo_root $mantle_bin)
        let ok = ($state.ok and $mc.ok)
        if $json {
            print ($state | reject env | upsert mantle_check $mc | upsert ok $ok | to json --indent 2)
        } else {
            print $"Mantle DevShell check for ($state.repo) \(nix_invocations=($state.nix_invocations), store_prefix=($state.store_prefix)\):"
            for r in $state.required { print $"  [(if $r.found { 'OK' } else { 'MISSING' })] ($r.name) -> ($r.path) \(($r.source)\)" }
            for o in $state.optional { print $"  [(if $o.found { 'OK' } else { 'OPT-MISSING' })] ($o.name) -> ($o.path) \(($o.source)\)" }
            print $"Mantle project check: (if $mc.ok { 'OK' } else { 'FAIL' }) \(($mc.detail)\)"
        }
        if not $state.ok { print -e $"FAIL: missing required tools: ($state.missing_required | str join ', ')"; exit 1 }
        if not $mc.ok { print -e $"FAIL: mantle check failed: ($mc.detail)"; exit 1 }
        return
    }

    if $print_env {
        if $json {
            print ($state.env | to json --indent 2)
        } else {
            for k in ["MANTLE_STORE_PREFIX", "MANTLE_RUST_CACHE_CAS_URL", "CARGO_INCREMENTAL", "TMPDIR", "RUSTC_WRAPPER"] {
                print $"($k)=($state.env | get $k)"
            }
            print $"PATH=($state.env.PATH | str join ':')"
        }
        return
    }

    if $exec {
        if not $state.ok { print -e $"FAIL: missing required tools: ($state.missing_required | str join ', ')"; exit 1 }
        if ($cmd | is-empty) { print -e "usage: nu scripts/mantle_shell.nu --exec [--with-ca-wrapper] <cmd...>"; exit 2 }
        let env_map = if ($state.env.RUSTC_WRAPPER | is-empty) { $state.env | reject RUSTC_WRAPPER } else { $state.env }
        with-env $env_map { ^($cmd | first) ...($cmd | skip 1) }
        return
    }

    print "usage: nu scripts/mantle_shell.nu (--check | --print-env | --exec <cmd...>) [--json] [--with-ca-wrapper]"
    exit 2
}
