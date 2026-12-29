#!/usr/bin/env nu
# Positive and negative drift-gate self-tests for contracts/cockpit-gui-dto/generate.nu (kiln2)

def assert_drift_fails [gen: string, tmp: string, label: string, needle: string] {
  let res = (do -i { nu $gen --check --repo-root $tmp } | complete)
  if $res.exit_code == 0 {
    error make { msg: $"FAIL: ($label) unexpectedly passed --check" }
  }
  if not ($res.stderr | str contains $needle) {
    error make { msg: $"FAIL: missing ($needle) diff in stderr for ($label): ($res.stderr)" }
  }
}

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
    mkdir ($tmp | path join "crates/kiln-domain/src")
    mkdir ($tmp | path join "contracts/cockpit-gui-dto")
    cp ($repo_root | path join "crates/kiln-projections/src/cockpit.rs") ($tmp | path join "crates/kiln-projections/src/cockpit.rs")
    cp ($repo_root | path join "crates/kiln-projections/src/views.rs") ($tmp | path join "crates/kiln-projections/src/views.rs")
    cp ($repo_root | path join "crates/kiln-domain/src/drain.rs") ($tmp | path join "crates/kiln-domain/src/drain.rs")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/schema.json") ($tmp | path join "contracts/cockpit-gui-dto/schema.json")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/render.ncl") ($tmp | path join "contracts/cockpit-gui-dto/render.ncl")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/index.d.ts") ($tmp | path join "contracts/cockpit-gui-dto/index.d.ts")
    cp ($repo_root | path join "contracts/cockpit-gui-dto/manifest.json") ($tmp | path join "contracts/cockpit-gui-dto/manifest.json")

    let ck_path = ($tmp | path join "crates/kiln-projections/src/cockpit.rs")
    let orig_ck = (open --raw $ck_path)

    # 2. Negative test: mutating ReceiptVerdict in Rust without updating DTO MUST fail.
    ($orig_ck | str replace "pub enum ReceiptVerdict {" "pub enum ReceiptVerdict {\n    DriftedVerdict,") | save --force $ck_path
    assert_drift_fails $gen $tmp "ReceiptVerdict drift" "ReceiptVerdict"
    $orig_ck | save --force $ck_path

    # 3. Negative test: mutating CockpitStreamFrame in Rust without updating DTO MUST fail.
    ($orig_ck | str replace "pub struct CockpitStreamFrame {" "pub struct CockpitStreamFrame {\n    pub rogue_stream_field: u64,") | save --force $ck_path
    assert_drift_fails $gen $tmp "CockpitStreamFrame drift" "CockpitStreamFrame"
    $orig_ck | save --force $ck_path

    # 4. Negative test: mutating CockpitStreamDelta in Rust without updating DTO MUST fail.
    ($orig_ck | str replace "pub enum CockpitStreamDelta {" "pub enum CockpitStreamDelta {\n    RogueVariant,") | save --force $ck_path
    assert_drift_fails $gen $tmp "CockpitStreamDelta drift" "CockpitStreamDelta"
    $orig_ck | save --force $ck_path

    # 5. Negative test: stale COCKPIT_DTO_SCHEMA_BLAKE3 in cockpit.rs MUST fail.
    let manifest = (open ($tmp | path join "contracts/cockpit-gui-dto/manifest.json"))
    ($orig_ck | str replace $manifest.schema_blake3 "0000000000000000000000000000000000000000000000000000000000000000") | save --force $ck_path
    assert_drift_fails $gen $tmp "stale COCKPIT_DTO_SCHEMA_BLAKE3" "COCKPIT_DTO_SCHEMA_BLAKE3"
    $orig_ck | save --force $ck_path

    # 6. Negative test: mutating FleetStatusView & DrainStatusView in Rust MUST fail.
    let vw_path = ($tmp | path join "crates/kiln-projections/src/views.rs")
    let orig_vw = (open --raw $vw_path)
    ($orig_vw | str replace "pub struct FleetStatusView {" "pub struct FleetStatusView {\n    pub rogue_field: usize,") | save --force $vw_path
    assert_drift_fails $gen $tmp "FleetStatusView drift" "FleetStatusView"
    $orig_vw | save --force $vw_path

    ($orig_vw | str replace "pub struct DrainStatusView {" "pub struct DrainStatusView {\n    pub rogue_drain_field: usize,") | save --force $vw_path
    assert_drift_fails $gen $tmp "DrainStatusView drift" "DrainStatusView"
    $orig_vw | save --force $vw_path

    # 7. Negative test: tampering with checked-in index.d.ts MUST fail with line diff.
    let dts_path = ($tmp | path join "contracts/cockpit-gui-dto/index.d.ts")
    let orig_dts = (open --raw $dts_path)
    ($orig_dts + "\nexport type RogueDrift = string;\n") | save --force $dts_path
    assert_drift_fails $gen $tmp "index.d.ts tamper" "RogueDrift"
  } catch {|err|
    rm -rf $tmp
    print -e $err.msg
    exit 1
  }
  rm -rf $tmp
  print "PASS: cockpit-gui-dto positive + 7 negative drift tests passed"
}
