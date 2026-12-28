#!/usr/bin/env nu
# Positive and negative drift-gate self-tests for contracts/cockpit-gui-dto/generate.nu (kiln2)

def main [--repo-root: string = "."] {
  let gen = ($repo_root | path join "contracts/cockpit-gui-dto/generate.nu")

  # 1. Positive clean check on live repository.
  let clean = (do -i { nu $gen --check --repo-root $repo_root } | complete)
  if $clean.exit_code != 0 {
    print -e $"FAIL: positive clean --check failed:\n($clean.stderr)"
    exit 1
  }

  let tmp = (mktemp -d)
  try {
    mkdir ($tmp | path join "crates/kiln-projections/src")
    mkdir ($tmp | path join "contracts/cockpit-gui-dto")
    cp ($repo_root | path join "crates/kiln-projections/src/cockpit.rs") ($tmp | path join "crates/kiln-projections/src/cockpit.rs")
    cp ($repo_root | path join "crates/kiln-projections/src/views.rs") ($tmp | path join "crates/kiln-projections/src/views.rs")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/schema.json") ($tmp | path join "contracts/cockpit-gui-dto/schema.json")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/render.ncl") ($tmp | path join "contracts/cockpit-gui-dto/render.ncl")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/index.d.ts") ($tmp | path join "contracts/cockpit-gui-dto/index.d.ts")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/manifest.json") ($tmp | path join "contracts/cockpit-gui-dto/manifest.json")

    # 2. Negative test: mutating ReceiptVerdict in Rust without updating DTO MUST fail.
    let ck_path = ($tmp | path join "crates/kiln-projections/src/cockpit.rs")
    let orig_ck = (open --raw $ck_path)
    ($orig_ck | str replace "pub enum ReceiptVerdict {" "pub enum ReceiptVerdict {\n    DriftedVerdict,") | save --force $ck_path
    let neg_ck = (do -i { nu $gen --check --repo-root $tmp } | complete)
    if $neg_ck.exit_code == 0 {
      error make { msg: "FAIL: adding variant to ReceiptVerdict unexpectedly passed --check" }
    }
    if not ($neg_ck.stderr | str contains "ReceiptVerdict") {
      error make { msg: $"FAIL: missing ReceiptVerdict diff in stderr: ($neg_ck.stderr)" }
    }
    $orig_ck | save --force $ck_path

    # 3. Negative test: mutating FleetStatusView in Rust without updating DTO MUST fail.
    let vw_path = ($tmp | path join "crates/kiln-projections/src/views.rs")
    let orig_vw = (open --raw $vw_path)
    ($orig_vw | str replace "pub struct FleetStatusView {" "pub struct FleetStatusView {\n    pub rogue_field: usize,") | save --force $vw_path
    let neg_vw = (do -i { nu $gen --check --repo-root $tmp } | complete)
    if $neg_vw.exit_code == 0 {
      error make { msg: "FAIL: adding field to FleetStatusView unexpectedly passed --check" }
    }
    if not ($neg_vw.stderr | str contains "FleetStatusView") {
      error make { msg: $"FAIL: missing FleetStatusView diff in stderr: ($neg_vw.stderr)" }
    }
    $orig_vw | save --force $vw_path

    # 4. Negative test: tampering with checked-in index.d.ts MUST fail with line diff.
    let dts_path = ($tmp | path join "contracts/cockpit-gui-dto/index.d.ts")
    let orig_dts = (open --raw $dts_path)
    ($orig_dts + "\nexport type RogueDrift = string;\n") | save --force $dts_path
    let neg_dts = (do -i { nu $gen --check --repo-root $tmp } | complete)
    if $neg_dts.exit_code == 0 {
      error make { msg: "FAIL: drifted index.d.ts unexpectedly passed --check" }
    }
    if not ($neg_dts.stderr | str contains "RogueDrift") {
      error make { msg: $"FAIL: missing exact DTO diff in stderr: ($neg_dts.stderr)" }
    }
  } catch {|err|
    rm -rf $tmp
    print -e $err.msg
    exit 1
  }
  rm -rf $tmp
  print "PASS: cockpit-gui-dto positive + 3 negative drift tests passed"
}
