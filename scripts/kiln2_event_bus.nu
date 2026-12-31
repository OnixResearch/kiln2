#!/usr/bin/env nu
# Thin Nushell wrapper delegating event-bus operations to native Rust `kiln2 event-bus`.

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

def "main status" [--endpoint: string = $DEFAULT_ENDPOINT, --json] {
    mut args = ["event-bus", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "status")
}

def "main dispatch-event" [--event: string, --repo: string, --ref: string = "HEAD", --endpoint: string = $DEFAULT_ENDPOINT, --dry-run, --json] {
    mut args = ["event-bus", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    $args = ($args | append ["dispatch-event", "--event", $event, "--repo", $repo, "--ref", $ref])
    if $dry_run { $args = ($args | append "--dry-run") }
    ^(resolve-kiln2) ...$args
}

def "main verify-bus" [--endpoint: string = $DEFAULT_ENDPOINT, --json] {
    mut args = ["event-bus", "--endpoint", $endpoint]
    if $json { $args = ($args | append "--json") }
    ^(resolve-kiln2) ...($args | append "verify-bus")
}

def main [] { help main }
