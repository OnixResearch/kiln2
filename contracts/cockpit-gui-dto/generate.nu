#!/usr/bin/env nu
# Deterministic Kamacite TypeScript Cockpit DTO exporter and `--check` drift gate.
# Delegates pure TS rendering to `render.ncl` via in-process `mantle eval` (zero Node/JS).

def blake3_hex_bytes [content: string] {
  let hash = ($content | b3sum --no-names | str trim)
  if (($hash | str length) != 64) or (not ($hash =~ '^[0-9a-f]{64}$')) {
    error make { msg: $"non-canonical BLAKE3 hex digest from b3sum: ($hash)" }
  }
  $hash
}

def extract_rust_members [source: string, header_re: string, item_re: string] {
  mut in_block = false
  mut depth = 0
  mut items = []
  for raw_line in ($source | lines) {
    let line = ($raw_line | str trim)
    let delta = (($line | split chars | where {|c| $c == "{" } | length) - ($line | split chars | where {|c| $c == "}" } | length))
    if not $in_block {
      if ($line =~ $header_re) { $in_block = true; $depth = $delta }
      continue
    }
    if $depth == 1 {
      let m = ($line | parse --regex $item_re)
      if ($m | is-not-empty) { $items = ($items | append ($m | first | get item)) }
    }
    $depth = ($depth + $delta)
    if $depth <= 0 { break }
  }
  $items
}

def check_rust_source_parity [repo_root: string, schema: record] {
  mut drift = []
  for entry in $schema.types {
    if not ("rust_source" in ($entry | columns)) { continue }
    let rust_path = ($repo_root | path join $entry.rust_source)
    if not ($rust_path | path exists) {
      $drift = ($drift | append $"missing rust source ($rust_path) for ($entry.name)")
      continue
    }
    let source = (open --raw $rust_path)
    if $entry.kind == "interface" {
      let rust_fields = (extract_rust_members $source $'pub struct ($entry.name)\b' '^pub\s+(?P<item>[a-z_][a-z0-9_]*)\s*:')
      let schema_fields = ($entry.fields | each {|f| $f.name })
      if $rust_fields != $schema_fields {
        $drift = ($drift | append $"STRUCT DRIFT in ($entry.name) \(($entry.rust_source)\):\n  rust:   ($rust_fields | to json -r)\n  schema: ($schema_fields | to json -r)")
      }
    } else {
      let rust_variants = (extract_rust_members $source $'pub enum ($entry.name)\b' '^(?P<item>[A-Z][A-Za-z0-9_]*)\b')
      let schema_variants = ($entry.variants | each {|v| $v.rust })
      if $rust_variants != $schema_variants {
        $drift = ($drift | append $"ENUM DRIFT in ($entry.name) \(($entry.rust_source)\):\n  rust:   ($rust_variants | to json -r)\n  schema: ($schema_variants | to json -r)")
      }
    }
  }
  $drift
}

def main [
  --check # Fail closed if checked-in TypeScript DTOs or Rust source definitions drifted
  --repo-root: string = "." # Repository root containing crates/ and contracts/
  --contract-dir: string = "contracts/cockpit-gui-dto" # Contract directory relative to repo-root
] {
  let cdir = ($repo_root | path join $contract_dir)
  let dts_path = ($cdir | path join "index.d.ts")
  let manifest_path = ($cdir | path join "manifest.json")

  let raw_schema = (open --raw ($cdir | path join "schema.json"))
  let schema = ($raw_schema | from json)
  let schema_blake3 = (blake3_hex_bytes $raw_schema)
  let rendered = (^mantle eval ($cdir | path join "render.ncl") | from json)
  let rendered_dts = ($rendered.dts_template | str replace --all "__SCHEMA_BLAKE3__" $schema_blake3)
  let dts_blake3 = (blake3_hex_bytes $rendered_dts)

  let manifest_obj = {
    schema: $rendered.schema
    identity_scheme: $rendered.identity_scheme
    producer_repo: $rendered.producer_repo
    consumer_repo: $rendered.consumer_repo
    schema_blake3: $schema_blake3
    dts_file: "index.d.ts"
    dts_blake3: $dts_blake3
    exported_types: $rendered.exported_types
  }
  let rendered_manifest = (($manifest_obj | to json --indent 2) + "\n")

  if $check {
    let rust_drift = (check_rust_source_parity $repo_root $schema)
    if ($rust_drift | is-not-empty) {
      print -e "FAIL: cockpit-gui-dto Rust <-> Kamacite schema drift detected:"
      for d in $rust_drift { print -e $"  ($d)" }
      exit 1
    }
    if not ($dts_path | path exists) { print -e $"FAIL: missing generated DTO artifact ($dts_path)"; exit 1 }
    let existing_dts = (open --raw $dts_path)
    if $existing_dts != $rendered_dts {
      print -e $"FAIL: ($dts_path) drifted from Kamacite schema:"
      let exp_lines = ($rendered_dts | lines)
      let act_lines = ($existing_dts | lines)
      let max_len = ([$exp_lines $act_lines] | each {|x| $x | length } | math max)
      for i in 0..<$max_len {
        let e = ($exp_lines | get -o $i | default "<EOF>")
        let a = ($act_lines | get -o $i | default "<EOF>")
        if $e != $a { print -e $"  line ($i + 1):\n    - expected: ($e)\n    + actual:   ($a)" }
      }
      exit 1
    }
    if not ($manifest_path | path exists) { print -e $"FAIL: missing generated DTO manifest ($manifest_path)"; exit 1 }
    if (open --raw $manifest_path) != $rendered_manifest {
      print -e $"FAIL: ($manifest_path) drifted from generated BLAKE3 manifest"
      exit 1
    }
    let cockpit_rs = ($repo_root | path join "crates/kiln-projections/src/cockpit.rs")
    if not ($cockpit_rs | path exists) { print -e $"FAIL: missing ($cockpit_rs)"; exit 1 }
    if not ((open --raw $cockpit_rs) | str contains $schema_blake3) {
      print -e $"FAIL: COCKPIT_DTO_SCHEMA_BLAKE3 in ($cockpit_rs) drifted from schema.json BLAKE3 ($schema_blake3)"
      exit 1
    }
    print $"PASS: cockpit-gui-dto matches Kamacite schema byte-for-byte \(types=($rendered.exported_types | length), dts_blake3=($dts_blake3)\)"
  } else {
    $rendered_dts | save --force $dts_path
    $rendered_manifest | save --force $manifest_path
    print $"GENERATED: ($dts_path) \(dts_blake3=($dts_blake3)\)"
  }
}
