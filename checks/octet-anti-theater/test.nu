#!/usr/bin/env nu
# Sub-second content-addressed runner for Octet anti-theater Bans 1-4 and quality-ratchet checks.
#
# Computes a deterministic BLAKE3 fingerprint over the `kiln-conformance` anti-theater sources,
# standalone binary entrypoint, manifest, lockfile, allowlist ratchet, and `rustc` version.
# On cache hit, verifies the cached `kiln2-anti-theater` binary's BLAKE3 digest fail-closed and
# executes it directly (< 100ms). On cache miss or digest mismatch, rebuilds `--locked` in an
# ephemeral `/tmp/kiln2-at-XXXXXX` target directory (`CARGO_INCREMENTAL=0`), atomically installs
# into XDG cache, cleans stale hashes and the ephemeral build tree even on error, then executes.

const INPUT_FILES = [
    "crates/kiln-conformance/src/anti_theater.rs"
    "crates/kiln-conformance/src/bin/kiln2-anti-theater.rs"
    "crates/kiln-conformance/src/rust_lexer.rs"
    "crates/kiln-conformance/src/types.rs"
    "crates/kiln-conformance/src/lib.rs"
    "crates/kiln-conformance/Cargo.toml"
    "Cargo.lock"
    "checks/octet-anti-theater/allowlist-ratchet.json"
]

def resolve-cache-bin-dir []: nothing -> string {
    let xdg = ($env.XDG_CACHE_HOME? | default "" | str trim)
    let base = if ($xdg | is-empty) {
        let home = ($env.HOME? | default "" | str trim)
        if ($home | is-empty) {
            error make { msg: "HOME and XDG_CACHE_HOME are unset; cannot resolve kiln2 cache directory" }
        }
        $home | path join ".cache"
    } else {
        $xdg
    }
    $base | path join "kiln2" "bin"
}

def compute-fingerprint [root: string]: nothing -> string {
    let abs_files = ($INPUT_FILES | each {|rel| $root | path join $rel })
    for path in $abs_files {
        if not ($path | path exists) {
            error make { msg: $"anti-theater cache fingerprint input missing: ($path)" }
        }
    }
    let file_hashes = (^b3sum --no-names ...$abs_files | complete)
    if $file_hashes.exit_code != 0 {
        error make { msg: $"b3sum failed while fingerprinting inputs: ($file_hashes.stderr | str trim)" }
    }
    let rustc_ver = (^rustc --version | complete)
    let ver_line = if $rustc_ver.exit_code == 0 { $rustc_ver.stdout | str trim } else { "rustc-unknown" }
    let manifest = $"profile=release\n($file_hashes.stdout | str trim)\n($ver_line)\n"
    let digest = ($manifest | ^b3sum --no-names | complete)
    if $digest.exit_code != 0 {
        error make { msg: $"b3sum failed while hashing fingerprint manifest: ($digest.stderr | str trim)" }
    }
    $digest.stdout | str trim | str substring 0..<16
}

def verify-cached-binary [cached_bin: string, cached_b3: string]: nothing -> bool {
    if not (($cached_bin | path exists) and ($cached_b3 | path exists)) {
        return false
    }
    let expected = (open --raw $cached_b3 | str trim)
    if ($expected | str length) != 64 {
        return false
    }
    let actual = (^b3sum --no-names $cached_bin | complete)
    if $actual.exit_code != 0 {
        return false
    }
    ($actual.stdout | str trim) == $expected
}

def prune-stale-binaries [bin_dir: string, keep_bin_name: string, keep_b3_name: string] {
    if not ($bin_dir | path exists) { return }
    let entries = try { ls -a $bin_dir | get name } catch { [] }
    for entry in $entries {
        let base = ($entry | path basename)
        let is_managed = ($base | str starts-with "kiln2-anti-theater-")
        if $is_managed and ($base != $keep_bin_name) and ($base != $keep_b3_name) {
            try { rm -f $entry } catch { }
        }
    }
}

def build-and-install [root: string, bin_dir: string, bin_name: string, cached_bin: string, cached_b3: string] {
    mkdir $bin_dir
    let target_dir = (mktemp -d -p /tmp kiln2-at-XXXXXX)
    let build_res = (try {
        with-env {
            CARGO_TARGET_DIR: $target_dir
            CARGO_INCREMENTAL: "0"
            TMPDIR: "/tmp"
        } {
            cd $root
            ^cargo build -p kiln-conformance --bin kiln2-anti-theater --release --locked | complete
        }
    } catch {|err|
        { exit_code: 1, stdout: "", stderr: ($err | to text) }
    })

    if $build_res.exit_code != 0 {
        try { rm -rf $target_dir } catch { }
        if ($build_res.stdout | is-not-empty) { print -n $build_res.stdout }
        if ($build_res.stderr | is-not-empty) { print -e -n $build_res.stderr }
        exit $build_res.exit_code
    }

    let built_bin = ($target_dir | path join "release" "kiln2-anti-theater")
    let tmp_bin = ($bin_dir | path join $".($bin_name).tmp.($nu.pid)")
    let tmp_b3 = ($bin_dir | path join $".($bin_name).b3.tmp.($nu.pid)")
    let install_err = (try {
        if not ($built_bin | path exists) {
            error make { msg: $"expected compiled binary missing at ($built_bin)" }
        }
        cp -f $built_bin $tmp_bin
        let bin_hash = (^b3sum --no-names $tmp_bin | complete)
        if $bin_hash.exit_code != 0 {
            error make { msg: $"b3sum failed on compiled binary: ($bin_hash.stderr | str trim)" }
        }
        $bin_hash.stdout | str trim | save -f $tmp_b3
        mv -f $tmp_bin $cached_bin
        mv -f $tmp_b3 $cached_b3
        ""
    } catch {|err|
        try { rm -f $tmp_bin } catch { }
        try { rm -f $tmp_b3 } catch { }
        $err | to text
    })

    try { rm -rf $target_dir } catch { }

    if ($install_err | is-not-empty) {
        print -e $"kiln2-anti-theater [FAIL]: cache install failed: ($install_err)"
        exit 1
    }

    prune-stale-binaries $bin_dir $bin_name $"($bin_name).b3"
}

def main [--repo-root: string = "."] {
    let root = ($repo_root | path expand)
    let hash16 = (compute-fingerprint $root)
    let bin_dir = (resolve-cache-bin-dir)
    let bin_name = $"kiln2-anti-theater-($hash16)"
    let cached_bin = ($bin_dir | path join $bin_name)
    let cached_b3 = ($bin_dir | path join $"($bin_name).b3")

    if not (verify-cached-binary $cached_bin $cached_b3) {
        if ($cached_bin | path exists) or ($cached_b3 | path exists) {
            print -e $"kiln2-anti-theater [WARN]: cached binary digest mismatch or incomplete entry for ($bin_name); rebuilding fail-closed"
            try { rm -f $cached_bin } catch { }
            try { rm -f $cached_b3 } catch { }
        }
        build-and-install $root $bin_dir $bin_name $cached_bin $cached_b3
    }

    let run_res = (^$cached_bin $root | complete)
    if ($run_res.stdout | is-not-empty) { print -n $run_res.stdout }
    if ($run_res.stderr | is-not-empty) { print -e -n $run_res.stderr }
    if $run_res.exit_code != 0 { exit $run_res.exit_code }
}
