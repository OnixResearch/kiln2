#!/usr/bin/env nu
# Full Vein + Octet pre-commit and CI gate runner for OnixResearch/kiln2.
#
# Zero POSIX/Python glue; invokes the latest `cargo-octet` and `vein` CLIs
# directly (with ambient Kamacite/quantity receipts, Mneme compiled guards,
# fleet index, Valence proof cache, and resident daemon sockets when present).

const PURE_CORE_PREFIXES = [
  "crates/kiln-domain/src/"
  "crates/kiln-aspen-actors/src/"
  "crates/kiln-lattice-compiler/src/"
  "crates/kiln-projections/src/"
]

const WORKSPACE_SHIPPED_PREFIXES = [
  "crates/kiln-forge-github/src/"
  "crates/kiln-forge-radicle/src/"
  "crates/kiln-cli/src/"
]

const BLOCKING_SEAM_RULES = [
  "octet.seams.raw_domain_validator"
  "octet.seams.raw_domain_string_field"
  "vein/semantic-drift"
  "vein/rust-nickel-drift"
  "vein/nickel-drift"
]

def require-tool [tool: string] {
  if (which $tool | is-empty) {
    print -e $"vein-octet-gate [FAIL]: required tool '($tool)' not found in PATH"
    exit 1
  }
}

def kamacite-receipt-args []: nothing -> list<string> {
  let home = ($env.HOME? | default "")
  mut args = []

  let domain_receipt = ($env.VEIN_KAMACITE_RECEIPT? | default (if ($home | is-not-empty) { $"($home)/.cache/vein/fleet-domain-types-receipt.json" } else { "" }))
  if (($domain_receipt | is-not-empty) and ($domain_receipt | path exists)) {
    $args = ($args | append ["--kamacite-receipt" $domain_receipt])
  }

  let qty_receipt = ($env.VEIN_QUANTITY_RECEIPT? | default (if ($home | is-not-empty) { $"($home)/.cache/vein/fleet-quantities-receipt.json" } else { "" }))
  if (($qty_receipt | is-not-empty) and ($qty_receipt | path exists)) {
    $args = ($args | append ["--quantity-receipt" $qty_receipt])
  }

  $args
}

def octet-daemon-args []: nothing -> list<string> {
  let xdg = ($env.XDG_RUNTIME_DIR? | default "")
  let sock = ($env.OCTET_DAEMON_SOCKET? | default (if ($xdg | is-not-empty) { $"($xdg)/octet-guardd.sock" } else { "" }))
  if (($sock | is-not-empty) and ($sock | path exists)) {
    ["--daemon-socket" $sock]
  } else {
    []
  }
}

def default-native-cas-dir []: nothing -> string {
  let shared = "/var/lib/kiln2/cas"
  let shared_writable = if ($shared | path exists) {
    try {
      let probe = ($shared | path join $".kiln2-cas-probe-(date now | format date '%s%f')")
      "" | save --force $probe
      rm -f $probe
      true
    } catch {
      false
    }
  } else {
    false
  }

  if $shared_writable {
    $shared
  } else {
    let home = ($env.HOME? | default "")
    if ($home | is-not-empty) {
      let local_dir = ($home | path join ".local" "state" "kiln2" "cas-proofs" "native")
      if not ($local_dir | path exists) {
        mkdir $local_dir
      }
      $local_dir
    } else {
      ""
    }
  }
}

def native-cas-env []: nothing -> record {
  let use_cache = (($env.KILN2_CAS_CACHE? | default "0") == "1")
  let explicit_vein = ($env.VEIN_CAS_DIR? | default "")
  let explicit_octet = ($env.OCTET_CAS_DIR? | default "")

  if (not $use_cache) and ($explicit_vein | is-empty) and ($explicit_octet | is-empty) {
    return {}
  }

  let fallback = if $use_cache {
    default-native-cas-dir
  } else {
    ""
  }

  let vein_dir = if ($explicit_vein | is-not-empty) {
    $explicit_vein
  } else {
    $fallback
  }

  let octet_dir = if ($explicit_octet | is-not-empty) {
    $explicit_octet
  } else {
    $fallback
  }

  mut env_map = {}
  if ($vein_dir | is-not-empty) {
    if not ($vein_dir | path exists) {
      mkdir $vein_dir
    }
    $env_map = ($env_map | insert VEIN_CAS_DIR $vein_dir)
  }
  if ($octet_dir | is-not-empty) {
    if not ($octet_dir | path exists) {
      mkdir $octet_dir
    }
    $env_map = ($env_map | insert OCTET_CAS_DIR $octet_dir)
  }
  $env_map
}

def list-target-rs-files [prefixes: list<string>, staged: bool]: nothing -> list<string> {
  let raw_files = if $staged {
    let res = (^git -c core.quotePath=false -c diff.renames=false diff --cached --name-only --no-renames --diff-filter=ACMT -- "crates/**/*.rs" | complete)
    if $res.exit_code != 0 {
      print -e $"vein-octet-gate [FAIL]: git diff --cached failed: ($res.stderr)"
      exit 1
    }
    ($res.stdout | lines | where {|f| not ($f | str trim | is-empty) })
  } else {
    ($prefixes | each {|p| glob $"($p)**/*.rs" } | flatten | each {|f| $f | path relative-to (pwd) } | sort)
  }

  $raw_files | where {|rel|
    ($prefixes | any {|prefix| $rel | str starts-with $prefix })
  }
}

# Run Tier-0 `cargo-octet guard` over pure-core or workspace Rust files.
def "main octet-guard" [
  --mode: string = "pure-core" # pure-core | workspace
  --staged                     # Read exact staged blobs from the Git index
] {
  require-tool "cargo-octet"

  let is_pure = ($mode == "pure-core")
  let prefixes = if $is_pure {
    $PURE_CORE_PREFIXES
  } else if ($mode == "workspace") {
    $WORKSPACE_SHIPPED_PREFIXES
  } else {
    print -e $"vein-octet-gate [FAIL]: unknown --mode '($mode)' (expected pure-core or workspace)"
    exit 1
  }

  let files = (list-target-rs-files $prefixes $staged)
  if ($files | is-empty) {
    print $"octet-guard[($mode)]: PASS \(0 files in scope\)"
    return
  }

  let receipt_args = (kamacite-receipt-args)
  let daemon_args = (octet-daemon-args)
  let pure_args = if $is_pure { ["--pure-core"] } else { [] }
  let cas_env = (native-cas-env)

  mut failed = false
  for rel in $files {
    let res = if $staged {
      let blob = (^git show $":($rel)" | complete)
      if $blob.exit_code != 0 {
        print -e $"octet-guard[($mode)] [FAIL]: unable to read staged blob ($rel): ($blob.stderr)"
        $failed = true
        continue
      }
      with-env $cas_env {
        ($blob.stdout | ^cargo-octet guard $rel --stdin ...$pure_args ...$receipt_args ...$daemon_args --fail-on-findings | complete)
      }
    } else {
      with-env $cas_env {
        (^cargo-octet guard $rel ...$pure_args ...$receipt_args ...$daemon_args --fail-on-findings | complete)
      }
    }

    if ($res.stdout | str trim | is-not-empty) {
      print -n $res.stdout
    }
    if ($res.stderr | str trim | is-not-empty) {
      print -e -n $res.stderr
    }
    if $res.exit_code != 0 {
      $failed = true
    }
  }

  if $failed {
    print -e $"octet-guard[($mode)] [FAIL]: one or more files reported Octet findings"
    exit 1
  }
  print $"octet-guard[($mode)]: PASS \(($files | length) file\(s\) checked\)"
}

# Run full `cargo-octet seams` (Vein + Octet seam/drift/domain-boundary scan).
def "main octet-seams" [
  --staged # Scope seam scan to diff against HEAD when HEAD exists
] {
  require-tool "cargo-octet"

  let home = ($env.HOME? | default "")
  let domain_receipt = ($env.VEIN_KAMACITE_RECEIPT? | default (if ($home | is-not-empty) { $"($home)/.cache/vein/fleet-domain-types-receipt.json" } else { "" }))
  mut extra = []
  if (($domain_receipt | is-not-empty) and ($domain_receipt | path exists)) {
    $extra = ($extra | append ["--kamacite-receipt" $domain_receipt])
  }

  if $staged {
    let head_ok = ((^git rev-parse --verify HEAD | complete).exit_code == 0)
    if $head_ok {
      $extra = ($extra | append ["--diff-base" "HEAD" "--changed-only"])
    }
  }

  let extra_args = $extra
  let cas_env = (native-cas-env)
  let res = (
    with-env $cas_env {
      (
        ^cargo-octet seams .
          --include-same-repo
          --algo-equiv
          --semantic-drift
          --rust-nickel-drift
          --nickel-drift
          --ban-raw-domain-validators
          --ban-raw-domain-strings
          ...$extra_args
          --output-format json
        | complete
      )
    }
  )

  if $res.exit_code != 0 {
    print -e $"octet-seams [FAIL]: cargo-octet seams exited ($res.exit_code): ($res.stderr)"
    exit 1
  }

  let parsed = ($res.stdout | from json)
  let diags = ($parsed.diagnostics? | default [])
  let blocking = ($diags | where {|d| ($d.rule_id? | default "") in $BLOCKING_SEAM_RULES })

  if ($blocking | is-not-empty) {
    print -e $"octet-seams [FAIL]: ($blocking | length) blocking seam/drift/domain-boundary diagnostic\(s\):"
    for d in $blocking {
      let path = ($d.path? | default "<unknown>")
      let line = ($d.start_line? | default 0)
      let rule = ($d.rule_id? | default "unknown")
      let msg = ($d.message? | default "")
      print -e $"  [($rule)] ($path):($line) — ($msg)"
    }
    exit 1
  }

  let total = ($diags | length)
  print $"octet-seams: PASS \(0 blocking drift/domain-boundary findings; ($total) advisory structural seam note\(s\)\)"
}

# Run latest V4 `vein pre-commit` staged-file guard (weaker drift, pure-core effect leaks, fleet duplicates, Mneme guards).
def "main vein-precommit" [] {
  require-tool "vein"
  let cas_env = (native-cas-env)

  let res = (
    with-env $cas_env {
      (
        ^vein pre-commit
          --repo .
          --pure-scope crates/kiln-domain/src
          --pure-scope crates/kiln-aspen-actors/src
          --pure-scope crates/kiln-lattice-compiler/src
          --pure-scope crates/kiln-projections/src
          --json
        | complete
      )
    }
  )

  if ($res.stdout | str trim | is-not-empty) {
    print -n $res.stdout
  }
  if ($res.stderr | str trim | is-not-empty) {
    print -e -n $res.stderr
  }
  if $res.exit_code != 0 {
    print -e $"vein-precommit [FAIL]: vein pre-commit exited ($res.exit_code)"
    exit 1
  }
}

# Minimum cross-language schema groups verified by `vein --check-schema-drift`
# (11 Kamacite Cockpit DTO records + 6 Lean 4 formally verified domain records).
const MIN_VEIN_CROSS_LANGUAGE_GROUPS = 17

# Run latest Vein fail-closed semantic, Nickel-contract, and Rust<->Nickel drift regression gates.
def "main vein-drift" [] {
  require-tool "vein"
  let cas_env = (native-cas-env)

  let checks = [
    { name: "semantic-drift", args: ["--include-same-repo", "--find-semantic-drift", "--fail-on-weaker-drift"] }
    { name: "nickel-drift", args: ["--include-same-repo", "--find-nickel-drift", "--fail-on-weaker-drift"] }
    { name: "rust-nickel-drift", args: ["--include-same-repo", "--check-rust-nickel-drift", "--fail-on-weaker-rust-nickel-drift"] }
    { name: "schema-drift", args: ["--include-same-repo", "--check-schema-drift", "--fail-on-schema-drift"] }
  ]

  for chk in $checks {
    let res = (with-env $cas_env { ^vein . ...$chk.args | complete })
    if ($res.stdout | str trim | is-not-empty) {
      print -n $res.stdout
    }
    if ($res.stderr | str trim | is-not-empty) {
      print -e -n $res.stderr
    }
    if $res.exit_code != 0 {
      print -e $"vein-drift[($chk.name)] [FAIL]: vein exited ($res.exit_code)"
      exit 1
    }
    if $chk.name == "schema-drift" {
      let json_res = (with-env $cas_env { ^vein . --include-same-repo --check-schema-drift --json | complete })
      if $json_res.exit_code != 0 {
        print -e $"vein-drift[schema-drift] [FAIL]: vein --json exited ($json_res.exit_code)"
        exit 1
      }
      let report = ($json_res.stdout | from json | get report)
      let groups = ($report.cross_language_groups? | default 0)
      let aligned = ($report.aligned_groups? | default 0)
      if ($groups < $MIN_VEIN_CROSS_LANGUAGE_GROUPS) or ($aligned < $MIN_VEIN_CROSS_LANGUAGE_GROUPS) {
        print -e $"vein-drift[schema-drift] [FAIL]: cross-language schema coverage regressed \(groups=($groups), aligned=($aligned), required>=($MIN_VEIN_CROSS_LANGUAGE_GROUPS)\); do not hide Lean/Kamacite structs inside macros"
        exit 1
      }
    }
  }
  print $"vein-drift: PASS \(semantic-drift=0, nickel-drift=0, rust-nickel-drift=0, schema-drift=0, groups>=($MIN_VEIN_CROSS_LANGUAGE_GROUPS)\)"
}

def compute-vein-octet-cas-key []: nothing -> string {
  let patterns = [
    "crates/**/*.rs"
    "contracts/**/*.ncl"
    "schemas/**/*.ncl"
    "workflows/**/*.ncl"
    "checks/**/*.nu"
    "docs/**/*.mneme"
    "Cargo.toml"
    "Cargo.lock"
  ]
  mut files = []
  for pat in $patterns {
    let found = (try { glob $pat } catch { [] })
    $files = ($files | append $found)
  }
  let sorted = ($files | uniq | where {|f| ($f | path type) == "file" } | sort)
  let file_lines = ($sorted | each {|f|
    let h = (^b3sum --no-names $f | str trim)
    $"file:($f)=($h)"
  })
  let bin_lines = (["vein", "cargo-octet"] | each {|b|
    let resolved = (try { which $b | get -o 0.path | default "" } catch { "" })
    let bh = if ($resolved | is-not-empty) and ($resolved | path exists) {
      ^b3sum --no-names $resolved | str trim
    } else {
      "missing"
    }
    $"bin:($b)=($bh)"
  })
  ($file_lines | append $bin_lines | str join "\n" | ^b3sum --no-names | str trim)
}

# Run the entire full-repo Vein + Octet verification suite (for CI and audits).
def "main all" [] {
  let use_cache = (($env.KILN2_CAS_CACHE? | default "0") == "1")
  let cas_key = if $use_cache { compute-vein-octet-cas-key } else { "" }
  let cache_file = if $use_cache {
    $env.HOME | path join ".local" "state" "kiln2" "cas-proofs" $"vein-octet-($cas_key).json"
  } else { "" }
  if $use_cache and ($cache_file | path exists) {
    let entry = (try { open $cache_file } catch { null })
    if ($entry != null) and (($entry.input_blake3? | default "") == $cas_key) and (($entry.passed? | default false) == true) {
      let expected = ($entry.proof_digest? | default "")
      let recomputed = ({ input_blake3: $cas_key, passed: true, schema: "kiln2.vein-octet-cas-proof.v1" } | to json --raw | ^b3sum --no-names | str trim)
      if $expected == $"b3:($recomputed)" {
        print $"vein-octet-cas-cache: HIT \(input_blake3=b3:($cas_key), groups>=($MIN_VEIN_CROSS_LANGUAGE_GROUPS)\)"
        return
      }
    }
  }

  main octet-guard --mode pure-core
  main octet-guard --mode workspace
  main octet-seams
  main vein-precommit
  main vein-drift

  let anti = (^nu checks/octet-anti-theater/test.nu | complete)
  if ($anti.stdout | str trim | is-not-empty) {
    print -n $anti.stdout
  }
  if ($anti.stderr | str trim | is-not-empty) {
    print -e -n $anti.stderr
  }
  if $anti.exit_code != 0 {
    exit $anti.exit_code
  }

  if $use_cache {
    mkdir ($cache_file | path dirname)
    let digest = ({ input_blake3: $cas_key, passed: true, schema: "kiln2.vein-octet-cas-proof.v1" } | to json --raw | ^b3sum --no-names | str trim)
    let tmp = $"($cache_file).tmp.(date now | format date '%s%f')"
    {
      schema: "kiln2.vein-octet-cas-proof.v1"
      input_blake3: $cas_key
      passed: true
      proof_digest: $"b3:($digest)"
    } | to json --indent 2 | save --force $tmp
    mv --force $tmp $cache_file
  }
}

def main [] {
  print "Usage: nu scripts/vein_octet_precommit.nu <octet-guard|octet-seams|vein-precommit|vein-drift|all>"
  exit 1
}
