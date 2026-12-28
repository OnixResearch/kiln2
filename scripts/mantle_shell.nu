#!/usr/bin/env nu
# Pure-Nushell Zero-Nix Mantle DevShell Launcher & Checker for OnixResearch/kiln2.
#
# Reads declarative `mantle.devshell.ncl` (via `nickel export`), resolves tools from
# `~/.local/bin`, `~/.elan/bin`, `~/.cargo/bin`, PATH, `/mantle/store`, or `/nix/store`
# with ZERO `nix` invocations, activates Mantle CA store policy when opt-in is enabled,
# and guarantees `~/.local/bin` precedence for shift-left tools (`cargo-octet`, `lattice`,
# `mantle`, `vein`, `cairn`, `mantle-rustc-wrapper`).
#
# Usage:
#   nu scripts/mantle_shell.nu --check [--json]
#   nu scripts/mantle_shell.nu --print-env [--with-ca-wrapper]
#   nu scripts/mantle_shell.nu --exec [--with-ca-wrapper] <cmd...>

const NIX_INVOCATIONS = 0

def resolve-repo-root []: nothing -> string {
    let cwd = (pwd)
    if ($cwd | path join "mantle.devshell.ncl" | path exists) {
        return $cwd
    }
    let script_repo = ($env.CURRENT_FILE | path dirname | path dirname)
    if ($script_repo | path join "mantle.devshell.ncl" | path exists) {
        return $script_repo
    }
    $cwd
}

def local-priority-dirs []: nothing -> list<string> {
    let home = ($env.HOME? | default "")
    mut dirs = []
    if not ($home | is-empty) {
        $dirs = ($dirs | append ($home | path join ".local" "bin"))
        $dirs = ($dirs | append ($home | path join ".elan" "bin"))
        $dirs = ($dirs | append ($home | path join ".cargo" "bin"))
    }
    $dirs
}

def system-profile-dirs []: nothing -> list<string> {
    let user = ($env.USER? | default "")
    mut dirs = []
    if not ($user | is-empty) {
        $dirs = ($dirs | append $"/etc/profiles/per-user/($user)/bin")
    }
    $dirs = ($dirs | append "/run/current-system/sw/bin")
    $dirs
}

def find-in-dirs [bin: string, dirs: list<string>]: nothing -> string {
    for d in $dirs {
        let candidate = ($d | path join $bin)
        if ($candidate | path exists) {
            return $candidate
        }
    }
    ""
}

def scan-store-roots [
    bin: string
    store_roots: list<string>
    prefixes: list<string>
    excludes: list<string>
]: nothing -> string {
    for root in $store_roots {
        if not ($root | path exists) {
            continue
        }
        let candidates = (
            if $root == "/nix/store" and ("/nix/var/nix/db/db.sqlite" | path exists) {
                let clauses = ($prefixes | each {|pref|
                    let safe = ($"-($pref)" | str replace --all "'" "''")
                    $"instr\(path, '($safe)'\) > 0"
                } | str join " OR ")
                let sql = $"SELECT path FROM ValidPaths WHERE ($clauses)"
                try {
                    open /nix/var/nix/db/db.sqlite | query db $sql | get path
                } catch {
                    []
                }
            } else {
                mut hits = []
                for pref in $prefixes {
                    let found = try {
                        glob --depth 1 ($root | path join $"*-($pref)*")
                    } catch {
                        []
                    }
                    $hits = ($hits | append $found)
                }
                $hits
            }
        )
        let matching = (
            $candidates
            | where {|full|
                let name = ($full | path basename)
                let after_hash = (
                    if ($name | str length) > 33 and (($name | str substring 32..<33) == "-") {
                        $name | str substring 33..
                    } else {
                        $name
                    }
                )
                let matches_prefix = ($prefixes | any {|p| $after_hash | str starts-with $p })
                let excluded = ($excludes | any {|ex| $name | str contains $ex })
                $matches_prefix and (not $excluded)
            }
            | sort --reverse
        )
        for full in $matching {
            let candidate = ($full | path join "bin" $bin)
            if ($candidate | path exists) {
                return $candidate
            }
        }
    }
    ""
}

def resolve-tool [
    name: string
    tool: record
    store_roots: list<string>
]: nothing -> record {
    let bin = $tool.bin
    let prefer_local = ($tool.prefer_local_bin? | default false)
    let env_key = (($name | str replace --all "-" "_" | str uppercase) + "_BIN")
    let env_override = ($env | get -o $env_key | default "" | str trim)
    if (not ($env_override | is-empty)) and ($env_override | path exists) {
        return { name: $name, bin: $bin, found: true, path: ($env_override | path expand), source: $"env:($env_key)" }
    }

    let local_dirs = (local-priority-dirs)
    if $prefer_local {
        let local_hit = (find-in-dirs $bin $local_dirs)
        if not ($local_hit | is-empty) {
            return { name: $name, bin: $bin, found: true, path: $local_hit, source: "local-priority" }
        }
    }

    let path_hit = (which $bin | get -o 0.path | default "")
    if (not ($path_hit | is-empty)) and ($path_hit | path exists) {
        return { name: $name, bin: $bin, found: true, path: $path_hit, source: "PATH" }
    }

    let prof_hit = (find-in-dirs $bin ($local_dirs | append (system-profile-dirs)))
    if not ($prof_hit | is-empty) {
        return { name: $name, bin: $bin, found: true, path: $prof_hit, source: "profile" }
    }

    let store_hit = (scan-store-roots $bin $store_roots $tool.store_name_prefixes $tool.exclude_patterns)
    if not ($store_hit | is-empty) {
        return { name: $name, bin: $bin, found: true, path: $store_hit, source: "store" }
    }

    { name: $name, bin: $bin, found: false, path: "", source: "missing" }
}

def load-spec [repo_root: string]: nothing -> record {
    let spec_path = ($repo_root | path join "mantle.devshell.ncl")
    let nickel_direct = (which nickel | get -o 0.path | default "")
    let nickel_bin = (
        if not ($nickel_direct | is-empty) {
            $nickel_direct
        } else {
            let prof = (find-in-dirs "nickel" ((local-priority-dirs) | append (system-profile-dirs)))
            if not ($prof | is-empty) {
                $prof
            } else {
                scan-store-roots "nickel" ["/mantle/store", "/nix/store"] ["nickel-1.", "nickel-lang-1."] [".drv", "-musl-", "-aarch64-", "-doc", "-man", "-nls", "-dev"]
            }
        }
    )
    if ($nickel_bin | is-empty) {
        error make { msg: "nickel binary not found in PATH, profiles, or store roots; cannot evaluate mantle.devshell.ncl" }
    }
    let exported = (^$nickel_bin export --format json $spec_path | complete)
    if $exported.exit_code != 0 {
        error make { msg: $"nickel export failed for ($spec_path): ($exported.stderr)" }
    }
    $exported.stdout | from json
}

def build-env-state [repo_root: string, with_ca_wrapper: bool]: nothing -> record {
    let spec = (load-spec $repo_root)
    let roots = $spec.store_roots

    mut resolved_required = []
    for k in ($spec.required_tools | columns) {
        let t = ($spec.required_tools | get $k)
        $resolved_required = ($resolved_required | append (resolve-tool $k $t $roots))
    }

    mut resolved_optional = []
    for k in ($spec.optional_tools | columns) {
        let t = ($spec.optional_tools | get $k)
        $resolved_optional = ($resolved_optional | append (resolve-tool $k $t $roots))
    }

    let missing_required = ($resolved_required | where {|r| not $r.found } | get name)

    # Keep ~/.local/bin and ~/.elan/bin ahead of store paths so shift-left binaries are never shadowed.
    let local_dirs = (local-priority-dirs | where {|d| $d | path exists })
    let tool_dirs = (
        ($resolved_required | append $resolved_optional)
        | where {|r| $r.found }
        | each {|r| $r.path | path dirname }
        | uniq
    )
    let existing_path = ($env.PATH? | default [])
    let merged_path = ($local_dirs | append $tool_dirs | append $existing_path | uniq)

    let wrapper_rec = ($resolved_optional | where {|r| $r.name == "mantle-rustc-wrapper" } | get -o 0)
    let wrapper_path = (
        if $with_ca_wrapper and ($wrapper_rec != null) and $wrapper_rec.found {
            $wrapper_rec.path
        } else {
            $spec.env_policy.RUSTC_WRAPPER
        }
    )

    {
        schema: "mantle.devshell-status.v2",
        repo: $spec.repo,
        nix_invocations: $NIX_INVOCATIONS,
        store_prefix: $spec.store_prefix,
        required: $resolved_required,
        optional: $resolved_optional,
        missing_required: $missing_required,
        ok: ($missing_required | is-empty),
        env: {
            PATH: $merged_path,
            MANTLE_STORE_PREFIX: $spec.env_policy.MANTLE_STORE_PREFIX,
            MANTLE_RUST_CACHE_CAS_URL: $spec.env_policy.MANTLE_RUST_CACHE_CAS_URL,
            CARGO_INCREMENTAL: $spec.env_policy.CARGO_INCREMENTAL,
            TMPDIR: $spec.env_policy.TMPDIR,
            RUSTC_WRAPPER: $wrapper_path,
        },
    }
}

def --wrapped main [
    --check
    --print-env
    --exec
    --json
    --with-ca-wrapper
    ...cmd: string
] {
    let repo_root = (resolve-repo-root)
    let state = (build-env-state $repo_root $with_ca_wrapper)

    if $check {
        if $json {
            print ($state | reject env | to json --indent 2)
        } else {
            print $"Mantle DevShell check for ($state.repo) \(nix_invocations=($state.nix_invocations), store_prefix=($state.store_prefix)\):"
            for r in $state.required {
                let tag = if $r.found { "OK" } else { "MISSING" }
                print $"  [($tag)] ($r.name) -> ($r.path) \(($r.source)\)"
            }
            for o in $state.optional {
                let tag = if $o.found { "OK" } else { "OPT-MISSING" }
                print $"  [($tag)] ($o.name) -> ($o.path) \(($o.source)\)"
            }
        }
        if not $state.ok {
            print -e $"FAIL: missing required tools: ($state.missing_required | str join ', ')"
            exit 1
        }
        return
    }

    if $print_env {
        if $json {
            print ($state.env | to json --indent 2)
        } else {
            print $"MANTLE_STORE_PREFIX=($state.env.MANTLE_STORE_PREFIX)"
            print $"MANTLE_RUST_CACHE_CAS_URL=($state.env.MANTLE_RUST_CACHE_CAS_URL)"
            print $"CARGO_INCREMENTAL=($state.env.CARGO_INCREMENTAL)"
            print $"TMPDIR=($state.env.TMPDIR)"
            print $"RUSTC_WRAPPER=($state.env.RUSTC_WRAPPER)"
            print $"PATH=($state.env.PATH | str join ':')"
        }
        return
    }

    if $exec {
        if not $state.ok {
            print -e $"FAIL: missing required tools: ($state.missing_required | str join ', ')"
            exit 1
        }
        if ($cmd | is-empty) {
            print -e "usage: nu scripts/mantle_shell.nu --exec [--with-ca-wrapper] <cmd...>"
            exit 2
        }
        let prog = ($cmd | first)
        let args = ($cmd | skip 1)
        let env_map = (
            if ($state.env.RUSTC_WRAPPER | is-empty) {
                $state.env | reject RUSTC_WRAPPER
            } else {
                $state.env
            }
        )
        with-env $env_map {
            ^$prog ...$args
        }
        return
    }

    print "usage: nu scripts/mantle_shell.nu (--check | --print-env | --exec <cmd...>) [--json] [--with-ca-wrapper]"
    exit 2
}
