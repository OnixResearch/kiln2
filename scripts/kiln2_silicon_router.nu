#!/usr/bin/env nu
# Thin Nushell wrapper delegating silicon routing to native Rust `kiln2 silicon-route`.

const DEFAULT_ENDPOINT = "http://127.0.0.1:8096"

def resolve-kiln2 []: nothing -> string {
    if ($env.KILN2_BIN? | default "" | is-not-empty) { return $env.KILN2_BIN }
    let from_path = (which kiln2 | get -o 0.path | default "")
    if ($from_path | is-not-empty) { return $from_path }
    let mantle = (try { glob /mantle/store/*-kiln2/bin/kiln2 | sort | last } catch { "" })
    if ($mantle | is-not-empty) { return $mantle }
    error make { msg: "kiln2 binary not found (set KILN2_BIN or add kiln2 to PATH)" }
    ""
}

def "main inventory" [--endpoint: string = $DEFAULT_ENDPOINT, --json] {
    mut args = ["silicon-route", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "inventory")
}

def "main route" [--workload: string, --endpoint: string = $DEFAULT_ENDPOINT, --json] {
    mut args = ["silicon-route", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append ["route", "--workload", $workload])
}

def "main verify-router" [--endpoint: string = $DEFAULT_ENDPOINT, --json] {
    mut args = ["silicon-route", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "verify-router")
}

def main [] { help main }
