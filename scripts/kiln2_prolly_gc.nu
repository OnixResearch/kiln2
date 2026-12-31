#!/usr/bin/env nu
# Thin Nushell wrapper delegating Prolly/CAS GC operations to native Rust `kiln2 prolly-gc`.

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"
const DEFAULT_CAS_DIR = "/var/lib/kiln2/cas"

def resolve-kiln2 []: nothing -> string {
    if ($env.KILN2_BIN? | default "" | is-not-empty) { return $env.KILN2_BIN }
    let from_path = (which kiln2 | get -o 0.path | default "")
    if ($from_path | is-not-empty) { return $from_path }
    let mantle = (try { glob /mantle/store/*-kiln2/bin/kiln2 | sort | last } catch { "" })
    if ($mantle | is-not-empty) { return $mantle }
    error make { msg: "kiln2 binary not found (set KILN2_BIN or add kiln2 to PATH)" }
    ""
}

def "main audit" [--endpoint: string = $DEFAULT_ENDPOINT, --cas-dir: string = $DEFAULT_CAS_DIR, --keep-days: int = 7, --json] {
    mut args = ["prolly-gc", "--endpoint", $endpoint, "--cas-dir", $cas_dir, "--keep-days", ($keep_days | into string)]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "audit")
}

def "main gc" [--dry-run, --keep-days: int = 7, --endpoint: string = $DEFAULT_ENDPOINT, --cas-dir: string = $DEFAULT_CAS_DIR, --json] {
    mut args = ["prolly-gc", "--endpoint", $endpoint, "--cas-dir", $cas_dir, "--keep-days", ($keep_days | into string)]
    if $dry_run { $args = ($args | append "--dry-run") }
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "gc")
}

def "main verify-gc" [--json] {
    mut args = ["prolly-gc", "verify-gc"]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...$args
}

def main [] { print "Usage: nu scripts/kiln2_prolly_gc.nu <audit|gc|verify-gc> [options]" }
